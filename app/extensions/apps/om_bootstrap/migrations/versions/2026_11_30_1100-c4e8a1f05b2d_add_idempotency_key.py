"""add bootstrap_run.idempotency_key

Revision ID: c4e8a1f05b2d
Revises: 4d7a2e9c1b6f
Create Date: 2026-11-30 11:00:00.000000

Hand-written, matching this table's own prior migrations' note on why:
autogenerate proposes a wrong diff against the symbolically-named schema.

The caller's canonical identity for a trigger, unique across runs so a repeat
under the same key resolves to the run the first call created. Nullable: runs
triggered without a key carry ``None``, and a unique index treats NULLs as
distinct, so any number of them coexist.
"""

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings

revision: str = "c4e8a1f05b2d"
down_revision: Union[str, None] = "4d7a2e9c1b6f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    op.add_column(
        "bootstrap_run",
        sa.Column("idempotency_key", sa.Text(), nullable=True),
        schema=schema,
    )
    op.create_index(
        "ix_bootstrap_run_idempotency_key",
        "bootstrap_run",
        ["idempotency_key"],
        unique=True,
        schema=schema,
    )


def downgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    op.drop_index(
        "ix_bootstrap_run_idempotency_key",
        table_name="bootstrap_run",
        schema=schema,
    )
    op.drop_column("bootstrap_run", "idempotency_key", schema=schema)
