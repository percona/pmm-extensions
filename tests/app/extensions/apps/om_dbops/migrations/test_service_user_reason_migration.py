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

"""Test the migration that adds ``service_user`` and ``result_reason`` to DB-ops runs.

The revision backfills ``service_user`` to false through its server default and
creates the reason's CHECK itself, so each engine gets exactly one; its downgrade
drops the CHECK before the columns. SQLite is checked on every run, and PostgreSQL,
where ``ADD COLUMN`` would emit a second CHECK, where the test job supplies one.
"""

from datetime import datetime, UTC
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, insert, inspect, MetaData, select, Table
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings
from tests.app.alembic_paths import ALEMBIC_INI

REVISION = "5d81c3a7e9f2"
PREVIOUS = "c7a2e4f9b831"
TABLE = "dbops_run"
CHECK = "serviceuserreason"


def _shape(url: str | URL) -> tuple[set[str], list[str]]:
    """Report the new columns the table has and the reason CHECKs it carries.

    :param url: The database.
    :return: Which of ``service_user`` and ``result_reason`` exist, and the names of
        the CHECKs called :data:`CHECK`.
    """
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        schema = om_schema(extensions_settings.DATABASE)
        columns = {column["name"] for column in inspector.get_columns(TABLE, schema)}
        checks = inspector.get_check_constraints(TABLE, schema=schema)
        return columns & {"service_user", "result_reason"}, [
            check["name"] for check in checks if check["name"] == CHECK
        ]
    finally:
        engine.dispose()


def _insert(url: str | URL, **values: object) -> None:
    """Insert one running run with ``values`` on top of its required columns.

    :param url: The database.
    :param values: The further columns to set.
    """
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            table = Table(
                TABLE,
                MetaData(),
                schema=om_schema(extensions_settings.DATABASE),
                autoload_with=connection,
            )
            now = datetime.now(UTC)
            connection.execute(
                insert(table).values(
                    id=uuid4().hex,
                    created_at=now,
                    idempotency_key=str(uuid4()),
                    replica_set_name="rs0",
                    target_host="node01",
                    port=27017,
                    nonce="n0nce",
                    status="RUNNING",
                    started_at=now,
                    **values,
                )
            )
    finally:
        engine.dispose()


def _service_users(url: str | URL) -> list[bool]:
    """Return every run's ``service_user``.

    :param url: The database.
    :return: The values, in no set order.
    """
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            table = Table(
                TABLE,
                MetaData(),
                schema=om_schema(extensions_settings.DATABASE),
                autoload_with=connection,
            )
            return list(connection.scalars(select(table.c.service_user)))
    finally:
        engine.dispose()


def _round_trip(config: Config, url: str | URL) -> None:
    """Upgrade, downgrade and upgrade again, checking shape and rows at each step.

    :param config: The extensions Alembic track.
    :param url: The database it migrates.
    """
    command.upgrade(config, PREVIOUS)
    assert _shape(url) == (set(), [])
    _insert(url)

    command.upgrade(config, REVISION)
    assert _shape(url) == ({"service_user", "result_reason"}, [CHECK])
    assert _service_users(url) == [False]
    _insert(url, service_user=True, result_reason="NO_OUTCOME")
    with pytest.raises(IntegrityError):
        _insert(url, service_user=True, result_reason="no_outcome")

    command.downgrade(config, PREVIOUS)
    assert _shape(url) == (set(), [])

    command.upgrade(config, REVISION)
    assert _shape(url) == ({"service_user", "result_reason"}, [CHECK])


def test_the_revision_round_trips_on_sqlite(
    extensions_alembic_config: tuple[Config, str],
) -> None:
    """Add, refuse and drop the columns and their CHECK on SQLite.

    :param extensions_alembic_config: The track, on a temporary SQLite file.
    """
    config, url = extensions_alembic_config

    _round_trip(config, url)


@pytest.mark.xdist_group("shared_postgres_db")
@pytest.mark.postgres
def test_the_revision_round_trips_on_postgresql(extensions_postgres_db: URL) -> None:
    """Add, refuse and drop the columns and their one CHECK on PostgreSQL.

    :param extensions_postgres_db: The real test database.
    """
    _round_trip(
        Config(str(ALEMBIC_INI), ini_section="extensions"), extensions_postgres_db
    )
