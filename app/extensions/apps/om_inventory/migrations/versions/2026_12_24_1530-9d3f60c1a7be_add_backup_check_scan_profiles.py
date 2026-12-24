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

"""add the backup check scan profiles

Revision ID: 9d3f60c1a7be
Revises: 52a8674ba2bb
Create Date: 2026-12-24 15:30:00.000000

``backup.run_check`` and ``backup.delete_check`` join ``ScanProfile``. Both ``profile``
columns, on ``om_inventory_run`` and on ``om_observation``, already fit them, as
``32eef78cbcff`` sized them to ``pbm.uninstall_check``, which is as long as the longer
one, so only each column's ``scanprofile`` CHECK is replaced by one admitting them.
Batch mode, so SQLite gets the new constraints too: it cannot alter a constraint in
place, and batch mode rebuilds the table to do it.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings


# revision identifiers, used by Alembic.
revision: str = "9d3f60c1a7be"
down_revision: Union[str, None] = "52a8674ba2bb"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: The tables whose ``profile`` column carries the constraint, the observations first
#: since they reference the runs.
_TABLES = ("om_observation", "om_inventory_run")
_COLUMN = "profile"
#: The name SQLAlchemy gives the model's CHECK constraint on both tables.
_CONSTRAINT = "scanprofile"
#: ``ScanProfile``'s values before this revision.
_BEFORE = (
    "monitored",
    "import_check",
    "managed",
    "install_check",
    "uninstall_check",
    "pbm.install_check",
    "pbm.uninstall_check",
    "pbm.configure_check",
)
#: The values this revision adds.
_ADDED = ("backup.run_check", "backup.delete_check")


def _replace_check(after: tuple[str, ...]) -> None:
    """Replace both tables' profile CHECK by one admitting ``after``.

    :param after: The values the column admits once this returns.
    """
    schema = om_schema(sep_settings.DATABASE)
    for table in _TABLES:
        with op.batch_alter_table(table, schema=schema) as batch_op:
            batch_op.drop_constraint(_CONSTRAINT, type_="check")
            batch_op.create_check_constraint(_CONSTRAINT, sa.column(_COLUMN).in_(after))


def upgrade() -> None:
    _replace_check(_BEFORE + _ADDED)


def downgrade() -> None:
    """Delete the profiles' observations and runs, then narrow the CHECKs back.

    The narrower constraints would refuse those rows; the observations go first since
    SQLite enforces no foreign key to cascade the runs' deletion to them.
    """
    schema = om_schema(sep_settings.DATABASE)
    for name in _TABLES:
        table = sa.table(name, sa.column(_COLUMN), schema=schema)
        op.execute(table.delete().where(table.c[_COLUMN].in_(_ADDED)))
    _replace_check(_BEFORE)
