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

"""add the PBM install and uninstall check scan profiles

Revision ID: 32eef78cbcff
Revises: e7b1c4a9f2d3
Create Date: 2026-12-22 12:00:00.000000

``pbm.install_check`` and ``pbm.uninstall_check`` join ``ScanProfile``. Both
``profile`` columns, on ``om_inventory_run`` and on ``om_observation``, are a
non-native enum whose length ``b4a80b222f57`` sized to the longest profile then, so
each column is widened to fit the new values and its ``scanprofile`` CHECK replaced
by one admitting them. Batch mode, so SQLite gets the new constraints too: it cannot
alter a constraint in place, and batch mode rebuilds the table to do it.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings


# revision identifiers, used by Alembic.
revision: str = "32eef78cbcff"
down_revision: Union[str, None] = "e7b1c4a9f2d3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: The tables whose ``profile`` column carries the constraint, the observations first
#: since they reference the runs.
_TABLES = ("om_observation", "om_inventory_run")
_COLUMN = "profile"
#: The name SQLAlchemy gives the model's CHECK constraint on both tables.
_CONSTRAINT = "scanprofile"
#: ``ScanProfile``'s values before this revision.
_BEFORE = ("monitored", "import_check", "managed", "install_check", "uninstall_check")
#: The values this revision adds.
_ADDED = ("pbm.install_check", "pbm.uninstall_check")


def _profile_type(profiles: tuple[str, ...]) -> sa.Enum:
    """Build the column's type over ``profiles``, sized to the longest of them.

    ``create_constraint`` is off and :func:`_replace_check` creates the CHECK
    explicitly instead, so each engine gets it once.

    :param profiles: The values the column admits.
    :return: The type.
    """
    return sa.Enum(*profiles, name=_CONSTRAINT, native_enum=False, create_constraint=False)


def _replace_check(before: tuple[str, ...], after: tuple[str, ...]) -> None:
    """Resize both tables' profile column and replace its CHECK, ``before`` to ``after``.

    :param before: The values the column admits now.
    :param after: The values it admits once this returns.
    """
    schema = om_schema(sep_settings.DATABASE)
    for table in _TABLES:
        with op.batch_alter_table(table, schema=schema) as batch_op:
            batch_op.drop_constraint(_CONSTRAINT, type_="check")
            batch_op.alter_column(
                _COLUMN,
                type_=_profile_type(after),
                existing_type=_profile_type(before),
                existing_nullable=False,
            )
            batch_op.create_check_constraint(_CONSTRAINT, sa.column(_COLUMN).in_(after))


def upgrade() -> None:
    _replace_check(_BEFORE, _BEFORE + _ADDED)


def downgrade() -> None:
    """Delete the two profiles' observations and runs, then narrow the columns back.

    The narrower constraints would refuse those rows; the observations go first since
    SQLite enforces no foreign key to cascade the runs' deletion to them.
    """
    schema = om_schema(sep_settings.DATABASE)
    for name in _TABLES:
        table = sa.table(name, sa.column(_COLUMN), schema=schema)
        op.execute(table.delete().where(table.c[_COLUMN].in_(_ADDED)))
    _replace_check(_BEFORE + _ADDED, _BEFORE)
