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

"""Test the migration that admits the PBM check profiles on runs and observations.

The revision widens both ``profile`` columns and replaces their ``scanprofile``
CHECKs; its downgrade deletes the two profiles' rows before narrowing them back.
SQLite rebuilds each table to replace a constraint, so the test also proves the
rebuild keeps every other CHECK. SQLite is checked on every run, and PostgreSQL,
which enforces the column's length, where the test job supplies one.
"""

from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import DataError, IntegrityError

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings
from tests.app.alembic_paths import ALEMBIC_INI
from tests.app.extensions.apps.om_inventory.migrations.conftest import om_table

REVISION = "32eef78cbcff"
PREVIOUS = "e7b1c4a9f2d3"
TABLES = ("om_inventory_run", "om_observation")
INSTALL_CHECK = "pbm.install_check"
UNINSTALL_CHECK = "pbm.uninstall_check"


def _shape(url: str | URL) -> dict[str, tuple[int, int, bool]]:
    """Report, per table, the profile column's length and the table's CHECKs.

    :param url: The database.
    :return: ``(profile length, CHECKs on the table, whether the scanprofile CHECK
        names a PBM profile)`` by table.
    """
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        schema = om_schema(extensions_settings.DATABASE)
        shape = {}
        for table in TABLES:
            column = next(
                column
                for column in inspector.get_columns(table, schema=schema)
                if column["name"] == "profile"
            )
            checks = inspector.get_check_constraints(table, schema=schema)
            profile_check = next(c for c in checks if c["name"] == "scanprofile")
            shape[table] = (
                column["type"].length,
                len(checks),
                UNINSTALL_CHECK in profile_check["sqltext"],
            )
        return shape
    finally:
        engine.dispose()


def _insert(url: str | URL, profile: str) -> None:
    """Insert a run of ``profile`` and one observation citing it.

    :param url: The database.
    :param profile: The profile both rows carry.
    """
    engine = create_engine(url)
    try:
        with engine.begin() as connection:
            run_id = str(uuid4())
            connection.execute(
                text(
                    f"INSERT INTO {om_table('om_inventory_run')} (id, created_at, "
                    "started_at, status, services_total, services_resolved, "
                    "services_orphaned, services_answered, hosts_total, "
                    "hosts_probeable, hosts_answered, profile) VALUES (:id, "
                    "CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 'SUCCESS', 1, 1, 0, 1, 1, "
                    "1, 1, :profile)"
                ),
                {"id": run_id, "profile": profile},
            )
            connection.execute(
                text(
                    f"INSERT INTO {om_table('om_observation')} (created_at, "
                    "subject_kind, subject_key, profile, scan_id, collected_at, "
                    "facts, digest) VALUES (CURRENT_TIMESTAMP, 'member', :key, "
                    ":profile, :id, CURRENT_TIMESTAMP, '{}', 'digest')"
                ),
                {"key": f"m-{run_id}", "profile": profile, "id": run_id},
            )
    finally:
        engine.dispose()


def _profiles(url: str | URL) -> dict[str, list[str]]:
    """Return the profiles each table's rows carry.

    :param url: The database.
    :return: The sorted profiles by table.
    """
    engine = create_engine(url)
    try:
        with engine.connect() as connection:
            return {
                table: sorted(
                    connection.scalars(text(f"SELECT profile FROM {om_table(table)}"))
                )
                for table in TABLES
            }
    finally:
        engine.dispose()


def _round_trip(config: Config, url: str | URL) -> None:
    """Upgrade, downgrade and upgrade again, checking shape and rows at each step.

    :param config: The extensions Alembic track.
    :param url: The database it migrates.
    """
    command.upgrade(config, PREVIOUS)
    before = _shape(url)
    _insert(url, "managed")
    widened = {
        table: (len(UNINSTALL_CHECK), checks, True)
        for table, (_, checks, _) in before.items()
    }

    command.upgrade(config, REVISION)
    assert _shape(url) == widened
    _insert(url, INSTALL_CHECK)
    _insert(url, UNINSTALL_CHECK)
    with pytest.raises(IntegrityError):
        _insert(url, "pbm.backup_check")

    command.downgrade(config, PREVIOUS)
    assert _shape(url) == before
    assert _profiles(url) == {table: ["managed"] for table in TABLES}
    with pytest.raises((IntegrityError, DataError)):
        _insert(url, INSTALL_CHECK)

    command.upgrade(config, REVISION)
    assert _shape(url) == widened


def test_the_revision_round_trips_on_sqlite(
    extensions_alembic_config: tuple[Config, str],
) -> None:
    """Admit, refuse and re-admit the PBM profiles on SQLite.

    :param extensions_alembic_config: The track, on a temporary SQLite file.
    """
    config, url = extensions_alembic_config

    _round_trip(config, url)


@pytest.mark.xdist_group("shared_postgres_db")
@pytest.mark.postgres
def test_the_revision_round_trips_on_postgresql(extensions_postgres_db: URL) -> None:
    """Admit, refuse and re-admit the PBM profiles on PostgreSQL.

    PostgreSQL is where the column's length binds: without the widening a PBM
    profile is refused before its CHECK is read.

    :param extensions_postgres_db: The real test database.
    """
    _round_trip(
        Config(str(ALEMBIC_INI), ini_section="extensions"), extensions_postgres_db
    )
