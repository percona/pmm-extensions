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

"""Define reads for :class:`BackupHostStep`.

A plain :class:`~app.core.db.crud.BaseSQLModelManager`: a step's row is written
once when it is first dispatched and again when its submission is accepted, both
through the generic ``save``.
"""

from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.db.crud import BaseSQLModelManager
from app.extensions.apps.om_backup.models import BackupHostStep

__all__ = ["BackupHostStepManager"]


class BackupHostStepManager(BaseSQLModelManager):
    """Manage :class:`BackupHostStep` CRUD operations.

    :cvar Model: The SQLModel class this manager is responsible for.
    """

    Model = BackupHostStep

    @classmethod
    async def find_by_idempotency_key(
        cls, session: AsyncSession, idempotency_key: str
    ) -> BackupHostStep | None:
        """Return the step a dispatch key already recorded, or ``None``.

        :param session: The database session.
        :param idempotency_key: The dispatch key to look up.
        :return: The step, or ``None`` when the key is new.
        """
        return await cls.first(session, idempotency_key=idempotency_key)

    @classmethod
    async def get_by_submission_id(
        cls, session: AsyncSession, submission_id: str
    ) -> BackupHostStep:
        """Return the step an accepted submission belongs to, or 404.

        :param session: The database session.
        :param submission_id: The submission, the Tasks history id.
        :raises HTTPNotFoundException: When no step of this app has the submission.
        :return: The step.
        """
        return await cls.get_or_404(session, submission_id=submission_id)
