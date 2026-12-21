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
"""create mongo_pitr_setting table

Revision ID: 5e2b7c9d1a40
Revises:
Create Date: 2026-12-16 12:00:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
import sqlmodel


# revision identifiers, used by Alembic.
revision: str = "5e2b7c9d1a40"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = ("backup_mongo",)
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    bind = op.get_bind()
    existing_tables = sa.inspect(bind).get_table_names()
    if "mongo_pitr_setting" not in existing_tables:
        op.create_table(
            "mongo_pitr_setting",
            sa.Column(
                "scope_kind",
                sa.Enum(
                    "CLUSTER",
                    "SERVICE",
                    name="pitrscopekind",
                    native_enum=False,
                    create_constraint=True,
                ),
                nullable=False,
            ),
            sa.Column(
                "scope_value", sqlmodel.sql.sqltypes.AutoString(), nullable=False
            ),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("oplog_span_min", sa.Integer(), nullable=True),
            sa.Column(
                "compression",
                sa.Enum(
                    "GZIP",
                    "SNAPPY",
                    "LZ4",
                    "S2",
                    "PGZIP",
                    "ZSTD",
                    name="pitrcompression",
                    native_enum=False,
                    create_constraint=True,
                ),
                nullable=False,
            ),
            sa.Column("service_id", sa.Integer(), nullable=False),
            sa.Column("hostname", sqlmodel.sql.sqltypes.AutoString(), nullable=False),
            sa.Column(
                "credentials_path", sqlmodel.sql.sqltypes.AutoString(), nullable=True
            ),
            sa.Column("apply_task_history_id", sa.Integer(), nullable=True),
            sa.Column(
                "apply_error", sqlmodel.sql.sqltypes.AutoString(), nullable=True
            ),
            sa.Column("revision", sa.Integer(), nullable=False),
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=True),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint(
                "scope_kind", "scope_value", name="uq_mongo_pitr_setting_scope"
            ),
        )


def downgrade() -> None:
    bind = op.get_bind()
    existing_tables = sa.inspect(bind).get_table_names()
    if "mongo_pitr_setting" in existing_tables:
        op.drop_table("mongo_pitr_setting")
