import asyncio
import os
import unittest
from contextlib import ExitStack
from uuid import uuid4
from unittest.mock import AsyncMock, patch

import httpx
from sqlalchemy import event, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.schema import CreateSchema, DropSchema

from backend.main import app
from backend.schemas import InvestigationStart
from services.errors import InvestigationAlreadyExists
from services.repository.models import Base, DiscoveryRun, Entity, Investigation, SourceResult
from services.repository.uow import UnitOfWork


API = "/api/investigations"
TEST_DATABASE_URL = os.getenv("LAIN_TEST_DATABASE_URL")


class ApiValidationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        )
        self.addAsyncCleanup(self.client.aclose)

    async def test_domain_validation(self):
        self.assertEqual(InvestigationStart(domain=" EXAMPLE.COM. ").domain, "example.com")
        self.assertEqual(InvestigationStart(domain="пример.рф").domain, "xn--e1afmkfd.xn--p1ai")
        for value in ("", "https://example.com", "example.com/path", "a..b", "127.0.0.1"):
            with self.subTest(value=value):
                response = await self.client.post(API, json={"domain": value})
                self.assertEqual(response.status_code, 422)

    async def test_update_and_source_validation(self):
        for body in ({}, {"domain": "other.example"}, {"title": "a" * 121}):
            response = await self.client.patch(f"{API}/1", json=body)
            self.assertEqual(response.status_code, 422)

        response = await self.client.post(f"{API}/1/sources/unknown/retry")
        self.assertEqual(response.status_code, 422)

        response = await self.client.get(f"{API}/0")
        self.assertEqual(response.status_code, 422)

    async def test_legacy_writing_get_endpoints_removed(self):
        for path in ("/api/dns-graph", "/api/retry/dns"):
            self.assertEqual((await self.client.get(path)).status_code, 404)

    async def test_swagger_contains_crud_and_retry(self):
        response = await self.client.get("/openapi.json")
        paths = response.json()["paths"]
        self.assertEqual(set(paths[API]), {"get", "post"})
        self.assertEqual(set(paths[f"{API}/{{investigation_id}}"]), {"get", "patch", "delete"})
        self.assertIn(f"{API}/network", paths)
        self.assertIn(f"{API}/{{investigation_id}}/sources/{{source}}/retry", paths)


@unittest.skipUnless(TEST_DATABASE_URL, "Для интеграционных тестов задай LAIN_TEST_DATABASE_URL")
class InvestigationIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        # Каждый тест получает отдельную схему PostgreSQL, чужие таблицы не изменяются
        self.schema = f"lain_test_{uuid4().hex}"
        self.engine = create_async_engine(
            TEST_DATABASE_URL,
            connect_args={"server_settings": {"search_path": self.schema}},
        )
        self.addAsyncCleanup(self.engine.dispose)

        async with self.engine.begin() as conn:
            await conn.execute(CreateSchema(self.schema))
            await conn.run_sync(Base.metadata.create_all)

        async def drop_schema():
            async with self.engine.begin() as conn:
                await conn.execute(DropSchema(self.schema, cascade=True))

        self.addAsyncCleanup(drop_schema)

        self.factory = async_sessionmaker(self.engine, expire_on_commit=False)

        def uow():
            return UnitOfWork(self.factory)

        # Подменяем только источники данных и подключение к тестовой БД
        # HTTP роутеры, сервисы, транзакции и SQL запросы работают по-настоящему
        mocks = ExitStack()
        self.addCleanup(mocks.close)
        for module in ("services.investigations", "services.service", "services.retry"):
            mocks.enter_context(patch(f"{module}.UnitOfWork", uow))

        self.dns = mocks.enter_context(patch(
            "services.service.discover_dns",
            AsyncMock(return_value={"records": {"A": ["192.0.2.1"]}, "errors": {}}),
        ))
        mocks.enter_context(patch("services.service.discover_mail", AsyncMock(return_value={})))
        mocks.enter_context(patch("services.service.discover_subdomains", AsyncMock(return_value={})))
        for name in ("_enrich_with_http_probe", "_enrich_with_ripe"):
            mocks.enter_context(patch(
                f"services.service.{name}",
                AsyncMock(return_value={"ok": True, "message": None, "ms": 1}),
            ))

        self.retry_dns = mocks.enter_context(patch(
            "services.retry.discover_dns",
            AsyncMock(return_value={"records": {"A": ["192.0.2.2"]}, "errors": {}}),
        ))

        self.client = httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app),
            base_url="http://test",
        )
        self.addAsyncCleanup(self.client.aclose)

    async def create_case(self, domain: str) -> int:
        response = await self.client.post(API, json={"domain": domain})
        self.assertEqual(response.status_code, 201, response.text)
        return response.json()["meta"]["investigation_id"]

    async def test_crud_and_shared_graph(self):
        first = await self.create_case("alpha.example")
        second = await self.create_case("beta.example")

        duplicate = await self.client.post(API, json={"domain": "ALPHA.EXAMPLE."})
        self.assertEqual(duplicate.status_code, 409)
        self.assertEqual(self.dns.await_count, 2)

        cases = (await self.client.get(API)).json()
        self.assertEqual(len(cases), 2)
        self.assertEqual({item["entities_count"] for item in cases}, {2})

        network = (await self.client.get(f"{API}/network")).json()
        shared = next(node for node in network["nodes"] if node["id"] == "192.0.2.1")
        self.assertEqual(shared["case_ids"], sorted([first, second]))
        self.assertEqual(len(network["links"]), 2)

        item = await self.client.patch(f"{API}/{first}", json={"title": "Дело A", "notes": "Проверка"})
        self.assertEqual(item.status_code, 200, item.text)
        self.assertEqual(item.json()["title"], "Дело A")

        item = await self.client.patch(f"{API}/{first}", json={"notes": None})
        self.assertIsNone(item.json()["notes"])
        self.assertEqual(item.json()["title"], "Дело A")

        graph = (await self.client.get(f"{API}/{first}")).json()
        self.assertEqual(graph["meta"]["investigation"]["title"], "Дело A")
        self.assertEqual(len(graph["nodes"]), 2)
        self.assertTrue(graph["meta"]["sources"]["dns"]["ok"])

        deleted = await self.client.delete(f"{API}/{first}")
        self.assertEqual(deleted.status_code, 204, deleted.text)
        self.assertEqual(deleted.content, b"")
        self.assertEqual((await self.client.get(f"{API}/{first}")).status_code, 404)

        remaining = (await self.client.get(f"{API}/network")).json()
        shared = next(node for node in remaining["nodes"] if node["id"] == "192.0.2.1")
        self.assertEqual(shared["case_ids"], [second])

        async with self.factory() as session:
            count = await session.scalar(select(func.count()).select_from(DiscoveryRun).where(
                DiscoveryRun.investigation_id == first
            ))
            self.assertEqual(count, 0)
            count = await session.scalar(select(func.count()).select_from(SourceResult))
            self.assertEqual(count, 5)

    async def test_retry_uses_saved_domain_and_persists_failure(self):
        case_id = await self.create_case("alpha.example")
        retry_url = f"{API}/{case_id}/sources/dns/retry"

        response = await self.client.post(retry_url)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertTrue(response.json()["data"]["ok"])
        self.retry_dns.assert_awaited_once_with("alpha.example")

        graph = (await self.client.get(f"{API}/{case_id}")).json()
        self.assertEqual({node["id"] for node in graph["nodes"]}, {
            "alpha.example", "192.0.2.1", "192.0.2.2",
        })

        self.retry_dns.side_effect = TimeoutError("Не ответил")
        with self.assertLogs("services.retry", level="ERROR"):
            response = await self.client.post(retry_url)

        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["data"]["ok"])

        graph = (await self.client.get(f"{API}/network", params={"active_id": case_id})).json()
        self.assertFalse(graph["meta"]["sources"]["dns"]["ok"])
        self.assertTrue(graph["meta"]["sources"]["mail"]["ok"])
        self.assertEqual(len(graph["nodes"]), 3)

        response = await self.client.post(f"{API}/99999/sources/dns/retry")
        self.assertEqual(response.status_code, 404)
        self.assertEqual(self.retry_dns.await_count, 2)

    async def test_unique_constraint_and_rollback(self):
        case_id = await self.create_case("alpha.example")

        # Проверяем защиту непосредственно в БД, даже если проверку сервиса обошли
        with self.assertRaises(InvestigationAlreadyExists):
            async with UnitOfWork(self.factory) as uow:
                existing = await uow.investigation.get_by_id(case_id)
                await uow.entity.insert_nodes([{"id": "rollback.example", "group": "root"}])
                await uow.investigation.create(existing["root_entity_id"])

        async with self.factory() as session:
            self.assertEqual(await session.scalar(select(func.count()).select_from(Investigation)), 1)
            self.assertIsNone(await session.scalar(select(Entity.id).where(Entity.value == "rollback.example")))

    async def test_concurrent_create_keeps_one_case(self):
        both_started = asyncio.Event()
        calls = 0

        async def collect(domain):
            nonlocal calls
            calls += 1
            if calls == 2:
                both_started.set()
            await asyncio.wait_for(both_started.wait(), timeout=5)
            return {"records": {"A": ["192.0.2.1"]}, "errors": {}}

        self.dns.side_effect = collect
        first, second = await asyncio.gather(
            self.client.post(API, json={"domain": "alpha.example"}),
            self.client.post(API, json={"domain": "alpha.example"}),
        )

        self.assertEqual(sorted([first.status_code, second.status_code]), [201, 409])
        cases = (await self.client.get(API)).json()
        self.assertEqual(len(cases), 1)
        graph = (await self.client.get(f"{API}/{cases[0]['id']}")).json()
        self.assertEqual(len(graph["nodes"]), 2)
        self.assertEqual(len(graph["links"]), 1)

    async def test_shared_edges_are_grouped_by_case(self):
        self.dns.return_value = {
            "records": {},
            "nameservers": [{"host": "ns.example", "ips": ["192.0.2.1"]}],
        }
        first = await self.create_case("alpha.example")
        second = await self.create_case("beta.example")

        graph = (await self.client.get(f"{API}/network")).json()
        shared_links = [
            link for link in graph["links"]
            if link["source"] == "ns.example" and link["target"] == "192.0.2.1"
        ]
        self.assertEqual(len(shared_links), 1)
        self.assertEqual(shared_links[0]["case_ids"], sorted([first, second]))

    async def test_failed_crt_dependency_does_not_mark_http_as_successful(self):
        case_id = await self.create_case("alpha.example")
        with patch("services.retry.discover_subdomains", AsyncMock(return_value={
            "resolved": [],
            "unresolved": [],
            "source": {"ok": False, "message": "Таймаут crt.sh", "ms": 10},
        })):
            response = await self.client.post(f"{API}/{case_id}/sources/probe_http/retry")

        self.assertEqual(response.status_code, 200, response.text)
        self.assertFalse(response.json()["data"]["ok"])
        self.assertEqual(response.json()["nodes"], [])
        graph = (await self.client.get(f"{API}/{case_id}")).json()
        self.assertFalse(graph["meta"]["sources"]["probe_http"]["ok"])
        self.assertEqual(len(graph["nodes"]), 2)

    async def test_network_query_count_does_not_depend_on_cases(self):
        for domain in ("alpha.example", "beta.example", "gamma.example"):
            await self.create_case(domain)

        queries = []

        def capture(conn, cursor, statement, params, context, executemany):
            queries.append(statement)

        event.listen(self.engine.sync_engine, "before_cursor_execute", capture)
        try:
            response = await self.client.get(f"{API}/network")
        finally:
            event.remove(self.engine.sync_engine, "before_cursor_execute", capture)

        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(len(response.json()["meta"]["cases"]), 3)
        self.assertEqual(len(queries), 3)


if __name__ == "__main__":
    unittest.main()
