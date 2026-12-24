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

"""Test the migration that admits the PBM configure check on runs and observations.

The revision replaces both ``scanprofile`` CHECKs without touching the columns, which
already fit the new value; its downgrade deletes the profile's rows before narrowing
the CHECKs back. SQLite rebuilds each table to replace a constraint, so the test
also proves the rebuild keeps every other CHECK and the column's length. SQLite is
checked on every run, and PostgreSQL where the test job supplies one.
"""

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError

from app.extensions.apps.om_inventory.models import ScanProfile
from tests.app.alembic_paths import ALEMBIC_INI
from tests.app.extensions.apps.om_inventory.migrations.conftest import (
    insert_profile_rows,
    profile_shape,
    PROFILE_TABLES,
    stored_profiles,
)

REVISION = "52a8674ba2bb"
PREVIOUS = "32eef78cbcff"
CONFIGURE_CHECK = ScanProfile.PBM_CONFIGURE_CHECK.value


def _round_trip(config: Config, url: str | URL) -> None:
    """Upgrade, downgrade and upgrade again, checking shape and rows at each step.

    :param config: The extensions Alembic track.
    :param url: The database it migrates.
    """
    command.upgrade(config, PREVIOUS)
    before = profile_shape(url, CONFIGURE_CHECK)
    insert_profile_rows(url, ScanProfile.PBM_INSTALL_CHECK.value)
    with pytest.raises(IntegrityError):
        insert_profile_rows(url, CONFIGURE_CHECK)
    admitted = {
        table: (length, checks, True) for table, (length, checks, _) in before.items()
    }

    command.upgrade(config, REVISION)
    assert profile_shape(url, CONFIGURE_CHECK) == admitted
    insert_profile_rows(url, CONFIGURE_CHECK)
    with pytest.raises(IntegrityError):
        insert_profile_rows(url, "pbm.backup_check")

    command.downgrade(config, PREVIOUS)
    assert profile_shape(url, CONFIGURE_CHECK) == before
    assert stored_profiles(url) == {
        table: [ScanProfile.PBM_INSTALL_CHECK.value] for table in PROFILE_TABLES
    }
    with pytest.raises(IntegrityError):
        insert_profile_rows(url, CONFIGURE_CHECK)

    command.upgrade(config, REVISION)
    assert profile_shape(url, CONFIGURE_CHECK) == admitted


def test_the_revision_round_trips_on_sqlite(
    extensions_alembic_config: tuple[Config, str],
) -> None:
    """Admit, refuse and re-admit the configure check on SQLite.

    :param extensions_alembic_config: The track, on a temporary SQLite file.
    """
    config, url = extensions_alembic_config

    _round_trip(config, url)


@pytest.mark.xdist_group("shared_postgres_db")
@pytest.mark.postgres
def test_the_revision_round_trips_on_postgresql(extensions_postgres_db: URL) -> None:
    """Admit, refuse and re-admit the configure check on PostgreSQL.

    :param extensions_postgres_db: The real test database.
    """
    _round_trip(
        Config(str(ALEMBIC_INI), ini_section="extensions"), extensions_postgres_db
    )
