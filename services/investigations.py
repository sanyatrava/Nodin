from typing import Any

from services.errors import InvestigationAlreadyExists, InvestigationNotFound
from services.repository.uow import UnitOfWork
from services.service import investigate_domain


async def require_investigation(
    uow: UnitOfWork,
    investigation_id: int,
    *,
    for_update: bool = False,
) -> dict[str, Any]:
    """Общая проверка существования дела перед чтением или изменением"""
    investigation = await uow.investigation.get_by_id(investigation_id, for_update=for_update)
    if investigation is None:
        raise InvestigationNotFound("Расследование не найдено")
    return investigation


def _graph_counts(graph: dict[str, Any]) -> dict[str, int]:
    return {
        "entities": len(graph["nodes"]),
        "relationships": len(graph["links"]),
        "ips": sum(node["group"] == "ip" for node in graph["nodes"]),
    }


def _mark_roots(graph: dict[str, Any], investigations: list[dict[str, Any]]) -> None:
    # Тип общей сущности мог измениться при сборе другого дела
    # Корневой домен определяется принадлежностью к расследованиям
    roots = {item["root_entity_value"] for item in investigations}
    for node in graph["nodes"]:
        if node["id"] in roots:
            node["group"] = "root"


async def start_investigation(domain: str) -> dict[str, Any]:
    async with UnitOfWork() as uow:
        if await uow.investigation.exists_by_domain(domain):
            raise InvestigationAlreadyExists(f"Расследование для {domain} уже существует, открой его из списка")

    return await investigate_domain(domain)


async def list_investigations() -> list[dict[str, Any]]:
    async with UnitOfWork() as uow:
        return await uow.investigation.get_all()


async def get_investigation(investigation_id: int) -> dict[str, Any]:
    async with UnitOfWork() as uow:
        investigation = await require_investigation(uow, investigation_id)
        graph = await uow.investigation.get_graph(investigation_id)
        run_id, sources = await uow.discovery.latest_sources(investigation_id)

    _mark_roots(graph, [investigation])
    return {
        **graph,
        "meta": {
            "investigation_id": investigation_id,
            "investigation": investigation,
            "run_id": run_id,
            "sources": sources,
            "source": "DataBase",
            "counts": _graph_counts(graph),
        },
    }


async def get_network(active_id: int | None = None) -> dict[str, Any]:
    async with UnitOfWork() as uow:
        investigations = await uow.investigation.get_all()

        if active_id is not None and not any(item["id"] == active_id for item in investigations):
            raise InvestigationNotFound("Расследование не найдено")

        # Количество SQL запросов не зависит от количества сохранённых дел
        graph = await uow.investigation.get_graph()
        run_id, sources = (None, {})
        if active_id is not None:
            run_id, sources = await uow.discovery.latest_sources(active_id)

    _mark_roots(graph, investigations)

    cases = [
        {
            **item,
            "domain": item["root_entity_value"],
        }
        for item in investigations
    ]

    return {
        **graph,
        "meta": {
            "investigation_id": active_id,
            "network": True,
            "cases": cases,
            "run_id": run_id,
            "sources": sources,
            "counts": _graph_counts(graph),
        },
    }


async def update_investigation(investigation_id: int, changes: dict[str, Any]) -> dict[str, Any]:
    async with UnitOfWork() as uow:
        await require_investigation(uow, investigation_id, for_update=True)
        await uow.investigation.update(investigation_id, changes)
        investigation = await require_investigation(uow, investigation_id)
        await uow.commit()
        return investigation


async def delete_investigation(investigation_id: int) -> None:
    async with UnitOfWork() as uow:
        await require_investigation(uow, investigation_id, for_update=True)
        await uow.investigation.delete(investigation_id)
        await uow.commit()
