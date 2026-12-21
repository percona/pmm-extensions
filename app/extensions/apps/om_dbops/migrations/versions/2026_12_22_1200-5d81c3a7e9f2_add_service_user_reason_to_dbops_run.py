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

"""add service_user and result_reason to dbops_run

Revision ID: 5d81c3a7e9f2
Revises: c7a2e4f9b831
Create Date: 2026-12-22 12:00:00.000000

Hand-written, matching this table's first migration's note on why: autogenerate
proposes a wrong diff against OM's symbolic schema.

``service_user`` marks a run that manages a service user, whose result keeps no
text from the member; existing rows backfill to ``false`` through the server
default, which stays so a release still running the previous code keeps inserting
runs without it. ``result_reason`` is why such a run ended without its effect.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings


# revision identifiers, used by Alembic.
revision: str = "5d81c3a7e9f2"
down_revision: Union[str, None] = "c7a2e4f9b831"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

#: ``ServiceUserReason``'s member names, which the non-native enum persists.
_REASONS = ("NOT_PRIMARY", "UNAUTHORIZED", "NO_OUTCOME")


def upgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)

    # ``create_constraint`` is off and the CHECK is created explicitly, so each
    # engine gets it once (on PostgreSQL ``ADD COLUMN`` would emit it as well).
    with op.batch_alter_table("dbops_run", schema=schema) as batch_op:
        batch_op.add_column(
            sa.Column(
                "service_user",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )
        batch_op.add_column(
            sa.Column(
                "result_reason",
                sa.Enum(
                    *_REASONS,
                    name="serviceuserreason",
                    native_enum=False,
                    create_constraint=False,
                ),
                nullable=True,
            )
        )
        batch_op.create_check_constraint(
            "serviceuserreason", sa.column("result_reason").in_(_REASONS)
        )


def downgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    with op.batch_alter_table("dbops_run", schema=schema) as batch_op:
        batch_op.drop_constraint("serviceuserreason", type_="check")
        batch_op.drop_column("result_reason")
        batch_op.drop_column("service_user")
