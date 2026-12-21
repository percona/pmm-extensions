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

"""Drive the host-step route end to end against the real dispatch function.

The route records the dispatch through ``om_record_dispatch``, which is PL/pgSQL,
so the happy path runs on a real engine with the migration applied. The Tasks API
and the artifact-URL signer are mocked at the boundary; the point is that the
route reaches the real record-and-submit path and that a repeat under one
idempotency key records one receipt and submits one job.
"""

import asyncio
from contextlib import nullcontext
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
import pytest_asyncio
from alembic import command
from alembic.config import Config
from pydantic import SecretStr
from sqlalchemy import create_engine, func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.utils.fields import AsyncDatabaseEngine
from app.extensions.apps.om_bootstrap import dispatch
from app.extensions.apps.om_bootstrap.api_routes import (
    dispatch_operation_host_step,
    HostStepParams,
    HostStepStatus,
    HostStepWrite,
    observe_operation_host_step,
)
from app.extensions.apps.om_bootstrap.strategy import (
    OperatingSystem,
    UninstallStepKind,
)
from app.extensions.apps.shared.models import (
    OM_SCHEMA_SYMBOL,
    OmDispatchReceipt,
    OmRun,
)
from app.extensions.apps.shared.om.config import om_schema
from app.extensions.apps.shared.om.step_contract import AgentElevation
from app.extensions.config import extensions_settings
from app.tasks.task_status import TaskHistoryStatusEnum
from tests.app.alembic_paths import ALEMBIC_INI

pytestmark = [pytest.mark.postgres, pytest.mark.asyncio]

#: The Tasks history id the mocked dispatch hands back.
_TASK_HISTORY_ID = 77


@pytest_asyncio.fixture
async def dispatch_session(postgres_async_url, monkeypatch):
    # scaffolding-dup-ok: the same migrated-OM-schema session as
    # tests/app/extensions/apps/shared/test_om_dispatch_postgres.py::dispatch_session;
    # promoting it to a shared apps/ conftest is a follow-up.
    """Apply the migration to the test database and yield a session on it.

    :param postgres_async_url: The test database's async URL.
    :param monkeypatch: The fixture used to redirect the Extensions database.
    :return: A session bound to the upgraded test database.
    """
    database = extensions_settings.DATABASE
    monkeypatch.setattr(database, "ENGINE", AsyncDatabaseEngine.POSTGRESQL)
    monkeypatch.setattr(database, "USER", postgres_async_url.username)
    monkeypatch.setattr(
        database,
        "PASSWORD",
        SecretStr(postgres_async_url.password) if postgres_async_url.password else None,
    )
    monkeypatch.setattr(database, "HOST", postgres_async_url.host)
    monkeypatch.setattr(database, "PORT", postgres_async_url.port)
    monkeypatch.setattr(database, "NAME", postgres_async_url.database)

    await asyncio.to_thread(
        command.upgrade, Config(str(ALEMBIC_INI), ini_section="extensions"), "heads"
    )

    engine = create_async_engine(postgres_async_url).execution_options(
        schema_translate_map={OM_SCHEMA_SYMBOL: om_schema(database)}
    )
    maker = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    try:
        async with maker() as session:
            yield session
    finally:
        await engine.dispose()
        sync = create_engine(postgres_async_url.set(drivername="postgresql+psycopg2"))
        try:
            with sync.begin() as conn:
                conn.exec_driver_sql("DROP SCHEMA public CASCADE")
                conn.exec_driver_sql("CREATE SCHEMA public")
        finally:
            sync.dispose()


# scaffolding-dup-ok: om_bootstrap and om_dbops move onto the shared fixtures later
def _tasks_client() -> MagicMock:
    """Build a Tasks API stand-in whose ``auth()`` is a real context manager.

    :return: The client.
    """
    client = MagicMock()
    client.auth.return_value = nullcontext()
    return client


def _body(run_id, owner_run_id) -> HostStepWrite:
    """Build a host-step request removing a member's install.

    :param run_id: The operation run the dispatch belongs to.
    :param owner_run_id: The install run the host marker holds.
    :return: The request.
    """
    return HostStepWrite(
        run_id=run_id,
        idempotency_key="op/run/remove/1",
        epoch=1,
        catalogue_version=1,
        node_id="node-1",
        step_kind=UninstallStepKind.UNINSTALL_REMOVE,
        target="node00",
        params=HostStepParams(
            owner_run_id=owner_run_id,
            os=OperatingSystem.UBUNTU,
            data_path="/var/lib/mongo",
        ),
        measured=AgentElevation.ROOT,
    )


async def test_the_route_records_and_submits_through_the_real_dispatch(
    dispatch_session: AsyncSession,
) -> None:
    """Record one receipt and submit one job, and stay idempotent on a repeat."""
    run = OmRun(id=uuid4(), kind="uninstall", catalogue_version=1, epoch=1)
    dispatch_session.add(run)
    await dispatch_session.commit()
    body = _body(run.id, uuid4())
    tasks_client = _tasks_client()

    try:
        with (
            patch.object(
                dispatch, "build_artifact_download_url", return_value="https://x/a/t"
            ),
            patch.object(
                dispatch,
                "post_task_execution",
                AsyncMock(return_value=_TASK_HISTORY_ID),
            ) as post,
        ):
            first = await dispatch_operation_host_step(
                body=body,
                session=dispatch_session,
                request=None,
                tasks_client=tasks_client,
            )
            second = await dispatch_operation_host_step(
                body=body,
                session=dispatch_session,
                request=None,
                tasks_client=tasks_client,
            )
    finally:
        dispatch.cleanup_token_script(
            (
                await dispatch_session.exec(select(OmDispatchReceipt.executor_token))
            ).one()[0]
        )

    assert first.refusal is None
    assert first.submission_id == str(_TASK_HISTORY_ID)
    assert second.submission_id == first.submission_id
    assert post.await_count == 1
    assert (
        await dispatch_session.exec(select(func.count()).select_from(OmDispatchReceipt))
    ).one()[0] == 1


async def test_a_step_goes_submit_then_in_flight_then_ok_end_to_end(
    dispatch_session: AsyncSession,
) -> None:
    """Submit a step through POST, then read it in flight and then ok through GET."""
    run = OmRun(id=uuid4(), kind="uninstall", catalogue_version=1, epoch=1)
    dispatch_session.add(run)
    await dispatch_session.commit()
    body = _body(run.id, uuid4())
    submit_tasks = _tasks_client()

    try:
        with (
            patch.object(
                dispatch, "build_artifact_download_url", return_value="https://x/a/t"
            ),
            patch.object(
                dispatch,
                "post_task_execution",
                AsyncMock(return_value=_TASK_HISTORY_ID),
            ),
        ):
            submitted = await dispatch_operation_host_step(
                body=body,
                session=dispatch_session,
                request=None,
                tasks_client=submit_tasks,
            )
        submission_id = submitted.submission_id
        assert submission_id == str(_TASK_HISTORY_ID)

        running = await observe_operation_host_step(
            submission_id=submission_id,
            session=dispatch_session,
            request=None,
            tasks_client=_reading_tasks(TaskHistoryStatusEnum.RUNNING.value),
        )
        assert running.status is HostStepStatus.IN_FLIGHT

        succeeded = await observe_operation_host_step(
            submission_id=submission_id,
            session=dispatch_session,
            request=None,
            tasks_client=_reading_tasks(TaskHistoryStatusEnum.SUCCESS.value),
        )
        assert succeeded.status is HostStepStatus.OK
    finally:
        dispatch.cleanup_token_script(
            (
                await dispatch_session.exec(select(OmDispatchReceipt.executor_token))
            ).one()[0]
        )


def _reading_tasks(status: str) -> MagicMock:
    """Build a Tasks API stand-in whose history read returns ``status``.

    :param status: The history status to answer with.
    :return: The client.
    """
    client = _tasks_client()
    client.get = AsyncMock(return_value={"status": status})
    return client
