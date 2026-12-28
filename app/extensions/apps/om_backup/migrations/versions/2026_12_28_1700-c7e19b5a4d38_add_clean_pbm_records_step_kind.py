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
"""admit the clean_pbm_records step kind on backup_host_step

Revision ID: c7e19b5a4d38
Revises: a4c86f1d2e70
Create Date: 2026-12-28 17:00:00.000000

``clean_pbm_records`` joins ``BackupStepKind``. The ``step_kind`` column is a
non-native enum persisted by member name, sized to the longest name when it was created, 20
characters, which the new name fits, so only its ``backupstepkind`` CHECK is replaced by
one admitting it.
Batch mode, so SQLite gets the new constraint too: it cannot alter a constraint in
place, and batch mode rebuilds the table to do it.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings


# revision identifiers, used by Alembic.
revision: str = "c7e19b5a4d38"
down_revision: Union[str, None] = "a4c86f1d2e70"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TABLE = "backup_host_step"
_COLUMN = "step_kind"
#: The name SQLAlchemy gives the model's CHECK constraint.
_CONSTRAINT = "backupstepkind"
#: ``BackupStepKind``'s member names before this revision.
_BEFORE = (
    "PBM_INSTALL_MEMBER",
    "PBM_UNINSTALL_MEMBER",
    "PBM_AGENTS",
    "PBM_CONFIG_APPLY",
    "PBM_FS_CHECK_WRITE",
    "PBM_FS_CHECK_READ",
    "PBM_FS_CHECK_CLEANUP",
    "PBM_STATUS",
    "PBM_BACKUP_START",
    "PBM_DESCRIBE_BACKUP",
    "PBM_DELETE_BACKUP",
    "BACKUP_MANIFEST",
    "CLUSTER_INVENTORY",
    "PBM_RESTORE_START",
    "RESTORE_STATE",
    "PBM_RESTORE_WITHDRAW",
    "PBM_AGENT_RESTART",
    "WRITE_BLOCK",
    "USERS_UPSERT",
    "USER_LOGIN",
    "PBM_STORAGE_KEY",
)
#: The member name this revision adds.
_ADDED = ("CLEAN_PBM_RECORDS",)


def _replace_check(after: tuple[str, ...]) -> None:
    """Replace the step kind's CHECK by one admitting ``after``.

    :param after: The member names the column admits once this returns.
    """
    schema = om_schema(sep_settings.DATABASE)
    with op.batch_alter_table(_TABLE, schema=schema) as batch_op:
        batch_op.drop_constraint(_CONSTRAINT, type_="check")
        batch_op.create_check_constraint(_CONSTRAINT, sa.column(_COLUMN).in_(after))


def upgrade() -> None:
    _replace_check(_BEFORE + _ADDED)


def downgrade() -> None:
    """Delete the ``clean_pbm_records`` rows, then narrow the CHECK back.

    The narrower constraint would refuse those rows.
    """
    schema = om_schema(sep_settings.DATABASE)
    table = sa.table(_TABLE, sa.column(_COLUMN), schema=schema)
    op.execute(table.delete().where(table.c[_COLUMN].in_(_ADDED)))
    _replace_check(_BEFORE)
