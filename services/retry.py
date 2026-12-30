import logging
import time
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any

from services.crtsh import discover_subdomains
from services.dns_records import discover_dns
from services.graph import GraphBuilder, _add_subdomains_to_graph, build_dns_graph
from services.investigations import require_investigation
from services.ip_info import build_ip_graph, enrich_ips
from services.mail import discover_mail
from services.repository.uow import UnitOfWork
from services.service import _enrich_with_http_probe


logger = logging.getLogger(__name__)


class Source(StrEnum):
    DNS = "dns"
    MAIL = "mail"
    CERTIFICATES = "crt.sh"
    HTTP = "probe_http"
    RIPE = "ripestat"


def _status(ok: bool, started: float, message: str | None = None) -> dict[str, Any]:
    return {
        "ok": ok,
        "message": message,
        "ms": int((time.perf_counter() - started) * 1000),
    }


async def _retry_dns(domain: str) -> tuple[GraphBuilder, dict[str, Any]]:
    started = time.perf_counter()
    data = await discover_dns(domain)
    errors = data.get("errors", {})
    graph = build_dns_graph(domain, data, {}, {})
    return graph, _status(not bool(errors), started, "; ".join(errors.values()) or None)


async def _retry_mail(domain: str) -> tuple[GraphBuilder, dict[str, Any]]:
    started = time.perf_counter()
    data = await discover_mail(domain)
    graph = build_dns_graph(domain, {}, data, {})
    return graph, _status(True, started)


async def _retry_certificates(
    domain: str,
    source: Source,
) -> tuple[GraphBuilder, dict[str, Any], dict[str, Any] | None]:
    started = time.perf_counter()
    subdomains = await discover_subdomains(domain)
    certificate_status = subdomains.get("source", _status(True, started))
    graph = GraphBuilder()

    # HTTP-проверке нужен список поддоменов из crt.sh
    # Если получить список не смогли, проверка HTTP тоже не считается успешной
    if not certificate_status["ok"]:
        failed = certificate_status if source == Source.CERTIFICATES else _status(
            False, started, "Не удалось получить поддомены из crt.sh"
        )
        return graph, failed, None

    graph.add_node(domain, domain, "root")
    _add_subdomains_to_graph(graph, domain, subdomains)
    probe_status = await _enrich_with_http_probe(graph, domain, subdomains)

    if source == Source.HTTP:
        return graph, probe_status, None
    return graph, certificate_status, probe_status


async def _retry_ripe(nodes: list[dict[str, Any]]) -> tuple[GraphBuilder, dict[str, Any]]:
    started = time.perf_counter()
    graph = GraphBuilder()

    for node in nodes:
        graph.add_node(
            node["id"],
            node["label"],
            node["group"],
            title=node.get("title"),
            details=node.get("details"),
        )

    ips = [node["id"] for node in nodes if node["group"] == "ip"]
    data = await enrich_ips(ips)
    build_ip_graph(data, graph.add_node, graph.add_link, graph.update_node)
    errors = data.get("errors", [])
    return graph, _status(not bool(errors), started, f"{len(errors)} запросов не удались" if errors else None)


async def retry_source(investigation_id: int, source: Source) -> dict[str, Any]:
    # Домен берём из БД, клиент не может подставить чужой домен для заданного id
    async with UnitOfWork() as uow:
        investigation = await require_investigation(uow, investigation_id)
        nodes = []
        if source == Source.RIPE:
            graph = await uow.investigation.get_graph(investigation_id)
            nodes = graph["nodes"]

    domain = investigation["root_entity_value"]
    started = time.perf_counter()
    started_at = datetime.now(timezone.utc).replace(tzinfo=None)
    probe = None

    # Здесь выполняются внешние запросы, сессия БД уже закрыта
    try:
        if source == Source.DNS:
            graph, source_status = await _retry_dns(domain)
        elif source == Source.MAIL:
            graph, source_status = await _retry_mail(domain)
        elif source in (Source.CERTIFICATES, Source.HTTP):
            graph, source_status, probe = await _retry_certificates(domain, source)
        else:
            graph, source_status = await _retry_ripe(nodes)
    except Exception:
        logger.exception("Ошибка сбора источника %s для дела %s", source, investigation_id)
        graph = GraphBuilder()
        source_status = _status(False, started, "Источник не ответил или вернул ошибку")

    async with UnitOfWork() as uow:
        # Пока шёл внешний запрос, дело могли удалить
        # Блокируем строку перед сохранением, чтобы DELETE и retry не конфликтовали
        current = await require_investigation(uow, investigation_id, for_update=True)

        if graph.nodes:
            mapping = await uow.entity.insert_nodes(graph.nodes)
            await uow.investigation.attach_entities(investigation_id, list(mapping.values()), current["root_entity_id"])
            await uow.relationships.insert_links(graph.links, mapping, investigation_id)

        sources = {source.value: source_status}
        if probe is not None:
            sources[Source.HTTP.value] = probe

        # Сохраняем статус даже при отказе внешнего источника
        run_id = await uow.discovery.create_run(investigation_id, started_at=started_at)
        await uow.discovery.insert_source_results(run_id, sources)
        await uow.investigation.touch(investigation_id)
        await uow.commit()

    return {
        "nodes": graph.nodes,
        "links": graph.links,
        "data": source_status,
        "probe": probe,
    }
