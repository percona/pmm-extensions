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

"""add release_check scan profile

Revision ID: f4c2e8a1d6b9
Revises: e7b1c4a9f2d3
Create Date: 2026-12-15 12:00:00.000000

``ScanProfile`` gains ``release_check``, the capability scan the release gate reads
each data-bearing member's agent elevation from. Both ``scanprofile`` CHECK
constraints - on ``om_inventory_run.profile`` and ``om_observation.profile`` - widen
to admit it so a release-readiness run and its observations can be stored.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings


# revision identifiers, used by Alembic.
revision: str = "f4c2e8a1d6b9"
down_revision: Union[str, None] = "e7b1c4a9f2d3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: ``ScanProfile``'s values after ``release_check`` is added, the domain of both
#: profile CHECK constraints.
_PROFILES = (
    "monitored",
    "import_check",
    "managed",
    "install_check",
    "uninstall_check",
    "release_check",
)
#: ``ScanProfile``'s values before ``release_check``, restored on downgrade.
_PROFILES_BEFORE = _PROFILES[:-1]
#: The tables carrying a ``scanprofile`` CHECK over their ``profile`` column.
_TABLES = ("om_inventory_run", "om_observation")


def _reconstrain(profiles: tuple[str, ...], schema: str | None) -> None:
    """Replace each table's ``scanprofile`` CHECK with one over ``profiles``.

    :param profiles: The profile values the rebuilt CHECK admits.
    :param schema: The schema the om_inventory tables live in, or ``None``.
    """
    for table in _TABLES:
        with op.batch_alter_table(table, schema=schema) as batch_op:
            batch_op.drop_constraint("scanprofile", type_="check")
            batch_op.create_check_constraint(
                "scanprofile", sa.column("profile").in_(profiles)
            )


def upgrade() -> None:
    _reconstrain(_PROFILES, om_schema(sep_settings.DATABASE))


def downgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    prefix = f"{schema}." if schema else ""
    # A release-readiness row outside the narrowed domain would abort the rebuilt
    # CHECK, so drop the observations first and then the runs they cite.
    op.execute(f"DELETE FROM {prefix}om_observation WHERE profile = 'release_check'")
    op.execute(f"DELETE FROM {prefix}om_inventory_run WHERE profile = 'release_check'")
    _reconstrain(_PROFILES_BEFORE, schema)
