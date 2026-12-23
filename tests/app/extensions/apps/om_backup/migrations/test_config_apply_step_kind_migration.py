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

"""Test the migration that admits the configure step on ``backup_host_step``.

The revision replaces the ``backupstepkind`` CHECK; its downgrade deletes the
configure steps' rows before narrowing it back. SQLite rebuilds the table to replace
a constraint, so the test also proves the rebuild keeps the table's other CHECKs.
SQLite is checked on every run, and PostgreSQL where the test job supplies one.
"""

from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import column, create_engine, inspect, select, table
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError
from sqlalchemy.sql.expression import TableClause

from app.extensions.apps.om_backup.models import BackupStepKind
from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings
from tests.app.alembic_paths import ALEMBIC_INI

REVISION = "ec0adc292586"
PREVIOUS = "f49cdbaa431f"
TABLE = "backup_host_step"
#: The member names the column persists, never the values.
APPLY = BackupStepKind.PBM_CONFIG_APPLY.name
AGENTS = BackupStepKind.PBM_AGENTS.name


def _steps() -> TableClause:
    """Name the table's columns a test row fills, in the schema OM's tables resolve to.

    :return: The table clause.
    """
    return table(
        TABLE,
        column("id"),
        column("created_at"),
        column("idempotency_key"),
        column("run_id"),
        column("step_kind"),
        column("nonce"),
        schema=om_schema(extensions_settings.DATABASE),
    )


def _shape(url: str | URL) -> tuple[int, bool]:
    """Report the table's CHECKs and whether the step kind's CHECK admits the apply step.

    :param url: The database.
    :return: ``(CHECKs on the table, whether backupstepkind names the apply step)``.
    """
    engine = create_engine(url)
    try:
        checks = inspect(engine).get_check_constraints(
            TABLE, schema=om_schema(extensions_settings.DATABASE)
        )
        step_kind = next(c for c in checks if c["name"] == "backupstepkind")
        return len(checks), APPLY in step_kind["sqltext"]
    finally:
        engine.dispose()


def _insert(url: str | URL, step_kind: str) -> None:
    """Insert one step row of ``step_kind``.

    :param url: The database.
    :param step_kind: The member name the row carries.
    """
    engine = create_engine(url)
    steps = _steps()
    try:
        with engine.begin() as connection:
            connection.execute(
                steps.insert().values(
                    id=uuid4().hex,
                    created_at="2026-12-23 12:00:00+00",
                    idempotency_key=f"key-{uuid4()}",
                    run_id=uuid4().hex,
                    step_kind=step_kind,
                    nonce="beef",
                )
            )
    finally:
        engine.dispose()


def _kinds(url: str | URL) -> list[str]:
    """Return the step kinds the table's rows carry.

    :param url: The database.
    :return: The sorted member names.
    """
    engine = create_engine(url)
    steps = _steps()
    try:
        with engine.connect() as connection:
            return sorted(connection.scalars(select(steps.c.step_kind)))
    finally:
        engine.dispose()


def _round_trip(config: Config, url: str | URL) -> None:
    """Upgrade, downgrade and upgrade again, checking shape and rows at each step.

    :param config: The extensions Alembic track.
    :param url: The database it migrates.
    """
    command.upgrade(config, PREVIOUS)
    checks, admitted = _shape(url)
    assert admitted is False
    _insert(url, AGENTS)
    with pytest.raises(IntegrityError):
        _insert(url, APPLY)

    command.upgrade(config, REVISION)
    assert _shape(url) == (checks, True)
    _insert(url, APPLY)
    with pytest.raises(IntegrityError):
        _insert(url, "PBM_BACKUP")

    command.downgrade(config, PREVIOUS)
    assert _shape(url) == (checks, False)
    assert _kinds(url) == [AGENTS]
    with pytest.raises(IntegrityError):
        _insert(url, APPLY)

    command.upgrade(config, REVISION)
    assert _shape(url) == (checks, True)


def test_the_revision_round_trips_on_sqlite(
    extensions_alembic_config: tuple[Config, str],
) -> None:
    """Admit, refuse and re-admit the apply step on SQLite.

    :param extensions_alembic_config: The track, on a temporary SQLite file.
    """
    config, url = extensions_alembic_config

    _round_trip(config, url)


@pytest.mark.xdist_group("shared_postgres_db")
@pytest.mark.postgres
def test_the_revision_round_trips_on_postgresql(extensions_postgres_db: URL) -> None:
    """Admit, refuse and re-admit the apply step on PostgreSQL.

    :param extensions_postgres_db: The real test database.
    """
    _round_trip(
        Config(str(ALEMBIC_INI), ini_section="extensions"), extensions_postgres_db
    )
