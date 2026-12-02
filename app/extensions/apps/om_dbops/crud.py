# Copyright (C) 2026 Percona LLC
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""Define reads and writes for :class:`DbopsRun`.

A plain :class:`~app.core.db.crud.BaseSQLModelManager`: a run is written whole on
create and again when reconciliation sets its result, so the generic ``save`` needs
no override.
"""

from uuid import UUID

from sqlmodel import col, select
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.db.crud import BaseSQLModelManager
from app.core.exceptions import HTTPNotFoundException
from app.extensions.apps.om_dbops.models import DbopsRun

__all__ = ["DbopsRunManager"]


class DbopsRunManager(BaseSQLModelManager):
    """Manage :class:`DbopsRun` CRUD operations.

    :cvar Model: The SQLModel class this manager is responsible for.
    """

    Model = DbopsRun

    @classmethod
    async def get_run(
        cls, session: AsyncSession, run_id: UUID, *, for_update: bool = False
    ) -> DbopsRun:
        """Return one run, or 404.

        With ``for_update`` the row is locked until the transaction ends, so a read
        that reconciles the run back serialises against a concurrent one rather than
        the later save overwriting the earlier. ``populate_existing`` makes the
        locked read replace any copy the session already holds. On SQLite the clause
        is a no-op, writes already serialising at the database level.

        :param session: The database session.
        :param run_id: The run's id.
        :param for_update: Whether to lock the row for the rest of the transaction.
        :raises HTTPNotFoundException: When there is no such run.
        :return: The run.
        """
        query = select(DbopsRun).where(col(DbopsRun.id) == run_id)
        if for_update:
            query = query.with_for_update().execution_options(populate_existing=True)
        run = (await cls._exec(session, query)).first()
        if run is None:
            raise HTTPNotFoundException(detail=f"Run {run_id} not found")
        return run

    @classmethod
    async def find_by_idempotency_key(
        cls, session: AsyncSession, idempotency_key: str
    ) -> DbopsRun | None:
        """Return the run a dispatch key already created, or ``None``.

        The trigger route dedupes on this: a re-sent body for a key that already has
        a run returns it rather than dispatching a second ``createUser``.

        :param session: The database session.
        :param idempotency_key: The dispatch key to look up.
        :return: The existing run, or ``None`` when the key is new.
        """
        query = select(DbopsRun).where(col(DbopsRun.idempotency_key) == idempotency_key)
        return (await cls._exec(session, query)).first()
