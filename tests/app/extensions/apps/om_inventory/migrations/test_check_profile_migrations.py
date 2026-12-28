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

"""Test the migrations that admit more check profiles on runs and observations.

Each revision replaces both ``scanprofile`` CHECKs without touching the columns, which
already fit the new values; its downgrade deletes the added profiles' rows before
narrowing the CHECKs back. SQLite rebuilds each table to replace a constraint, so the
test also proves the rebuild keeps every other CHECK and the column's length. SQLite is
checked on every run, and PostgreSQL where the test job supplies one.
"""

from dataclasses import dataclass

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


@dataclass(frozen=True, slots=True)
class ProfileRevision:
    """Describe one revision that admits a check profile.

    :param revision: The revision.
    :param previous: The revision before it.
    :param added: One profile it admits.
    :param kept: A profile the column admitted before it.
    """

    revision: str
    previous: str
    added: ScanProfile
    kept: ScanProfile


REVISIONS = [
    ProfileRevision(
        revision="52a8674ba2bb",
        previous="32eef78cbcff",
        added=ScanProfile.PBM_CONFIGURE_CHECK,
        kept=ScanProfile.PBM_INSTALL_CHECK,
    ),
    ProfileRevision(
        revision="9d3f60c1a7be",
        previous="52a8674ba2bb",
        added=ScanProfile.BACKUP_RUN_CHECK,
        kept=ScanProfile.PBM_CONFIGURE_CHECK,
    ),
    ProfileRevision(
        revision="9d3f60c1a7be",
        previous="52a8674ba2bb",
        added=ScanProfile.BACKUP_DELETE_CHECK,
        kept=ScanProfile.PBM_CONFIGURE_CHECK,
    ),
    ProfileRevision(
        revision="c60f18e3b7d5",
        previous="9d3f60c1a7be",
        added=ScanProfile.RESTORE_CHECK_CHECK,
        kept=ScanProfile.BACKUP_RUN_CHECK,
    ),
    ProfileRevision(
        revision="48d2a7f05e9b",
        previous="c60f18e3b7d5",
        added=ScanProfile.RESTORE_RUN_CHECK,
        kept=ScanProfile.RESTORE_CHECK_CHECK,
    ),
]
#: Each revision under test, by the profile it admits.
each_revision = pytest.mark.parametrize(
    "step", REVISIONS, ids=[step.added.value for step in REVISIONS]
)


def _round_trip(config: Config, url: str | URL, step: ProfileRevision) -> None:
    """Upgrade, downgrade and upgrade again, checking shape and rows at each step.

    :param config: The extensions Alembic track.
    :param url: The database it migrates.
    :param step: The revision.
    """
    added = step.added.value
    command.upgrade(config, step.previous)
    before = profile_shape(url, added)
    insert_profile_rows(url, step.kept.value)
    with pytest.raises(IntegrityError):
        insert_profile_rows(url, added)
    admitted = {
        table: (length, checks, True) for table, (length, checks, _) in before.items()
    }

    command.upgrade(config, step.revision)
    assert profile_shape(url, added) == admitted
    insert_profile_rows(url, added)
    with pytest.raises(IntegrityError):
        insert_profile_rows(url, "pbm.backup_check")

    command.downgrade(config, step.previous)
    assert profile_shape(url, added) == before
    assert stored_profiles(url) == {
        table: [step.kept.value] for table in PROFILE_TABLES
    }
    with pytest.raises(IntegrityError):
        insert_profile_rows(url, added)

    command.upgrade(config, step.revision)
    assert profile_shape(url, added) == admitted


@each_revision
def test_the_revision_round_trips_on_sqlite(
    extensions_alembic_config: tuple[Config, str], step: ProfileRevision
) -> None:
    """Admit, refuse and re-admit each check profile on SQLite.

    :param extensions_alembic_config: The track, on a temporary SQLite file.
    :param step: The revision.
    """
    config, url = extensions_alembic_config

    _round_trip(config, url, step)


@pytest.mark.xdist_group("shared_postgres_db")
@pytest.mark.postgres
@each_revision
def test_the_revision_round_trips_on_postgresql(
    extensions_postgres_db: URL, step: ProfileRevision
) -> None:
    """Admit, refuse and re-admit each check profile on PostgreSQL.

    :param extensions_postgres_db: The real test database.
    :param step: The revision.
    """
    _round_trip(
        Config(str(ALEMBIC_INI), ini_section="extensions"), extensions_postgres_db, step
    )
