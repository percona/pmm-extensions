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

"""Test the migrations that admit new step kinds on ``backup_host_step``.

Each revision replaces the ``backupstepkind`` CHECK; its downgrade deletes the rows of
the kinds it added before narrowing it back. SQLite rebuilds the table to replace a
constraint, so the test also proves the rebuild keeps the table's other CHECKs.
SQLite is checked on every run, and PostgreSQL where the test job supplies one.
"""

from typing import NamedTuple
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

TABLE = "backup_host_step"


class StepKindRevision(NamedTuple):
    """Name one revision that admits step kinds.

    :param revision: The revision.
    :param previous: The revision before it.
    :param added: The member names it admits; the column persists names, never
        values.
    :param kept: A member name admitted before it, whose row its downgrade keeps.
    """

    revision: str
    previous: str
    added: tuple[str, ...]
    kept: str


REVISIONS = [
    StepKindRevision(
        revision="ec0adc292586",
        previous="f49cdbaa431f",
        added=(BackupStepKind.PBM_CONFIG_APPLY.name,),
        kept=BackupStepKind.PBM_AGENTS.name,
    ),
    StepKindRevision(
        revision="b0b1b3a4866d",
        previous="ec0adc292586",
        added=(
            BackupStepKind.PBM_FS_CHECK_WRITE.name,
            BackupStepKind.PBM_FS_CHECK_READ.name,
            BackupStepKind.PBM_FS_CHECK_CLEANUP.name,
        ),
        kept=BackupStepKind.PBM_CONFIG_APPLY.name,
    ),
    StepKindRevision(
        revision="c41d7e90b2a5",
        previous="b0b1b3a4866d",
        added=(
            BackupStepKind.PBM_STATUS.name,
            BackupStepKind.PBM_BACKUP_START.name,
            BackupStepKind.PBM_DESCRIBE_BACKUP.name,
            BackupStepKind.PBM_DELETE_BACKUP.name,
            BackupStepKind.BACKUP_MANIFEST.name,
        ),
        kept=BackupStepKind.PBM_FS_CHECK_READ.name,
    ),
    StepKindRevision(
        revision="7a52e0c9d148",
        previous="c41d7e90b2a5",
        added=(BackupStepKind.CLUSTER_INVENTORY.name,),
        kept=BackupStepKind.BACKUP_MANIFEST.name,
    ),
    StepKindRevision(
        revision="e93b5d1f6c07",
        previous="7a52e0c9d148",
        added=(
            BackupStepKind.PBM_RESTORE_START.name,
            BackupStepKind.RESTORE_STATE.name,
            BackupStepKind.PBM_RESTORE_WITHDRAW.name,
            BackupStepKind.PBM_AGENT_RESTART.name,
            BackupStepKind.WRITE_BLOCK.name,
            BackupStepKind.USERS_UPSERT.name,
        ),
        kept=BackupStepKind.CLUSTER_INVENTORY.name,
    ),
    StepKindRevision(
        revision="5d0e7c93ab14",
        previous="e93b5d1f6c07",
        added=(BackupStepKind.USER_LOGIN.name,),
        kept=BackupStepKind.USERS_UPSERT.name,
    ),
    StepKindRevision(
        revision="a4c86f1d2e70",
        previous="5d0e7c93ab14",
        added=(BackupStepKind.PBM_STORAGE_KEY.name,),
        kept=BackupStepKind.USER_LOGIN.name,
    ),
    StepKindRevision(
        revision="c7e19b5a4d38",
        previous="a4c86f1d2e70",
        added=(BackupStepKind.CLEAN_PBM_RECORDS.name,),
        kept=BackupStepKind.PBM_STORAGE_KEY.name,
    ),
]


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


def _shape(url: str | URL, names: tuple[str, ...]) -> tuple[int, list[bool]]:
    """Report the table's CHECKs and which names the step kind's CHECK admits.

    :param url: The database.
    :param names: The member names to look for.
    :return: ``(CHECKs on the table, whether backupstepkind names each of names)``.
    """
    engine = create_engine(url)
    try:
        checks = inspect(engine).get_check_constraints(
            TABLE, schema=om_schema(extensions_settings.DATABASE)
        )
        step_kind = next(c for c in checks if c["name"] == "backupstepkind")
        return len(checks), [f"'{name}'" in step_kind["sqltext"] for name in names]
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


def _refused(url: str | URL, names: tuple[str, ...]) -> None:
    """Assert the column refuses a row of each name.

    :param url: The database.
    :param names: The member names.
    """
    for name in names:
        with pytest.raises(IntegrityError):
            _insert(url, name)


def _round_trip(config: Config, url: str | URL, step: StepKindRevision) -> None:
    """Upgrade, downgrade and upgrade again, checking shape and rows at each step.

    :param config: The extensions Alembic track.
    :param url: The database it migrates.
    :param step: The revision under test.
    """
    none, every = [False] * len(step.added), [True] * len(step.added)
    command.upgrade(config, step.previous)
    checks, admitted = _shape(url, step.added)
    assert admitted == none
    _insert(url, step.kept)
    _refused(url, step.added)

    command.upgrade(config, step.revision)
    assert _shape(url, step.added) == (checks, every)
    for name in step.added:
        _insert(url, name)
    _refused(url, ("PBM_BACKUP",))

    command.downgrade(config, step.previous)
    assert _shape(url, step.added) == (checks, none)
    assert _kinds(url) == [step.kept]
    _refused(url, step.added)

    command.upgrade(config, step.revision)
    assert _shape(url, step.added) == (checks, every)


@pytest.mark.parametrize("step", REVISIONS, ids=lambda step: step.revision)
def test_the_revision_round_trips_on_sqlite(
    extensions_alembic_config: tuple[Config, str], step: StepKindRevision
) -> None:
    """Admit, refuse and re-admit the revision's step kinds on SQLite.

    :param extensions_alembic_config: The track, on a temporary SQLite file.
    :param step: The revision under test.
    """
    config, url = extensions_alembic_config

    _round_trip(config, url, step)


@pytest.mark.xdist_group("shared_postgres_db")
@pytest.mark.postgres
@pytest.mark.parametrize("step", REVISIONS, ids=lambda step: step.revision)
def test_the_revision_round_trips_on_postgresql(
    extensions_postgres_db: URL, step: StepKindRevision
) -> None:
    """Admit, refuse and re-admit the revision's step kinds on PostgreSQL.

    :param extensions_postgres_db: The real test database.
    :param step: The revision under test.
    """
    _round_trip(
        Config(str(ALEMBIC_INI), ini_section="extensions"),
        extensions_postgres_db,
        step,
    )
