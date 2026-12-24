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

"""Share the om_inventory migration tests' table naming and scan-profile rows."""

from uuid import uuid4

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.engine import URL

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings

#: The tables whose ``profile`` column carries the ``scanprofile`` CHECK.
PROFILE_TABLES = ("om_inventory_run", "om_observation")


def om_table(table: str) -> str:
    """Name a table as raw SQL has to, with the schema OM's tables resolve to.

    :param table: The table.
    :return: Its name, schema-qualified where OM has a schema of its own.
    """
    schema = om_schema(extensions_settings.DATABASE)
    return f"{schema}.{table}" if schema else table


def profile_shape(url: str | URL, profile: str) -> dict[str, tuple[int, int, bool]]:
    """Report, per profile table, its ``profile`` column's length and its CHECKs.

    :param url: The database.
    :param profile: The profile to look for in the ``scanprofile`` CHECK.
    :return: ``(profile length, CHECKs on the table, whether the scanprofile CHECK
        names ``profile``)`` by table.
    """
    engine = create_engine(url)
    try:
        inspector = inspect(engine)
        schema = om_schema(extensions_settings.DATABASE)
        shape: dict[str, tuple[int, int, bool]] = {}
        for table in PROFILE_TABLES:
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
                profile in profile_check["sqltext"],
            )
        return shape
    finally:
        engine.dispose()


def insert_profile_rows(url: str | URL, profile: str) -> None:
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


def stored_profiles(url: str | URL) -> dict[str, list[str]]:
    """Return the profiles each profile table's rows carry.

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
                for table in PROFILE_TABLES
            }
    finally:
        engine.dispose()
