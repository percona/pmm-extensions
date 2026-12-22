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

"""add fix_elevation_check scan profile

Revision ID: a1d9c3e5f7b2
Revises: e7b1c4a9f2d3
Create Date: 2026-12-15 13:00:00.000000

``ScanProfile`` gains ``fix_elevation_check``, the capability scan the fix-elevation
operation reads each target member's agent elevation from. On both ``om_inventory_run``
and ``om_observation`` the ``profile`` column widens to hold the longer value and its
``scanprofile`` CHECK widens to admit it, so a fix-elevation run and its observations
can be stored.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings


# revision identifiers, used by Alembic.
revision: str = "a1d9c3e5f7b2"
down_revision: Union[str, None] = "e7b1c4a9f2d3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: ``ScanProfile``'s values after ``fix_elevation_check`` is added, the domain of both
#: profile CHECK constraints.
_PROFILES = (
    "monitored",
    "import_check",
    "managed",
    "install_check",
    "uninstall_check",
    "fix_elevation_check",
)
#: ``ScanProfile``'s values before ``fix_elevation_check``, restored on downgrade.
_PROFILES_BEFORE = _PROFILES[:-1]
#: The tables carrying a ``scanprofile`` CHECK over their ``profile`` column.
_TABLES = ("om_inventory_run", "om_observation")


def _reconstrain(profiles: tuple[str, ...], schema: str | None) -> None:
    """Resize each table's ``profile`` column and rebuild its ``scanprofile`` CHECK over ``profiles``.

    The column is a non-native ``Enum`` stored as ``VARCHAR`` whose width is the
    longest admitted value; ``fix_elevation_check`` overflows the width the prior
    profiles sized, so the resize rides alongside the CHECK. Widening on upgrade
    never truncates, and the downgrade deletes the fix-elevation rows before this
    narrows the column back.

    :param profiles: The profile values the rebuilt CHECK admits and the column is sized for.
    :param schema: The schema the om_inventory tables live in, or ``None``.
    """
    profile_type = sa.Enum(
        *profiles, name="scanprofile", native_enum=False, create_constraint=False
    )
    for table in _TABLES:
        with op.batch_alter_table(table, schema=schema) as batch_op:
            batch_op.alter_column(
                "profile", type_=profile_type, existing_nullable=False
            )
            batch_op.drop_constraint("scanprofile", type_="check")
            batch_op.create_check_constraint(
                "scanprofile", sa.column("profile").in_(profiles)
            )


def upgrade() -> None:
    _reconstrain(_PROFILES, om_schema(sep_settings.DATABASE))


def downgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    prefix = f"{schema}." if schema else ""
    # A fix-elevation row outside the narrowed domain would abort the rebuilt CHECK, so
    # drop the observations first and then the runs they cite.
    op.execute(
        f"DELETE FROM {prefix}om_observation WHERE profile = 'fix_elevation_check'"
    )
    op.execute(
        f"DELETE FROM {prefix}om_inventory_run WHERE profile = 'fix_elevation_check'"
    )
    _reconstrain(_PROFILES_BEFORE, schema)
