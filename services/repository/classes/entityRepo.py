from typing import Any

from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql import func

from services.repository.models import Entity

class EntityRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def insert_nodes(self, items: list[dict[str, Any]]) -> dict[str, int]:
        """
        Сохраняет узлы и их полный JSON-объект в Entity.details за один запрос
        Возвращает словарь {value: entity_id}
        """
        if not items:
            return {}

        uniq_nodes: dict[str, dict[str, Any]] = {}
        for item in items:
            value = item.get("id", "")
            if value:
                uniq_nodes[value] = item

        if not uniq_nodes:
            return {}

        ent_rows = [
            {
                "type": node.get("group", ""),
                "value": value,
                "details": node,
            }
            for value, node in uniq_nodes.items()
        ]

        stmt = pg_insert(Entity).values(ent_rows)
        upsert_stmt = stmt.on_conflict_do_update(
            index_elements=["value"],
            set_={
                "type": stmt.excluded.type,
                "details": stmt.excluded.details,
                "updated_at": func.now(),
            },
        ).returning(Entity.id, Entity.value)

        result = await self.session.execute(upsert_stmt)
        return {row.value: int(row.id) for row in result.all()}
