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

"""add bootstrap_run.create_admin_user

Revision ID: e6ad42050b77
Revises: 4d7a2e9c1b6f
Create Date: 2026-12-10 12:00:00.000000

Hand-written, matching this table's own prior migrations' note on why:
autogenerate proposes a wrong diff against it.

Whether the administrator the run creates is the customer's own, kept once
the run ends. Defaults to ``false``: a temporary administrator, dropped once
the replica set is formed.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings


# revision identifiers, used by Alembic.
revision: str = "e6ad42050b77"
down_revision: Union[str, None] = "4d7a2e9c1b6f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    op.add_column(
        "bootstrap_run",
        sa.Column(
            "create_admin_user",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        schema=schema,
    )


def downgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    op.drop_column("bootstrap_run", "create_admin_user", schema=schema)
