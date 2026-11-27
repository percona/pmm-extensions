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

"""Exercise the exec-artifact adapter's submit against a real dispatch receipt.

Submit reads and updates the ``om_dispatch_receipt`` row the record function
committed, so the receipt lives on real PostgreSQL rather than a mocked session.
The Tasks API and the artifact-URL signer are mocked at the boundary; the point
is that a repeat under one token re-reads the receipt and starts no second job.
"""

from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from app.extensions.apps.om_bootstrap import dispatch
from app.extensions.apps.om_bootstrap.executor import ExecArtifactAdapter
from app.extensions.apps.shared.models import OmDispatchReceipt, OmRun
from app.extensions.apps.shared.om.executor_adapter import ExecutorTarget

pytestmark = [pytest.mark.postgres, pytest.mark.asyncio]

#: The Tasks history id the mocked dispatch hands back.
_TASK_HISTORY_ID = 55
#: The token the record function stored on the seeded receipt.
_TOKEN = "tok-a"
#: The step argv a submit runs on the host.
_ARGV = ["systemctl", "stop", "mongod"]


@pytest_asyncio.fixture
async def seeded_receipt(postgres_session: AsyncSession) -> OmDispatchReceipt:
    """Seed a run and one dispatch receipt on it, keyed by :data:`_TOKEN`.

    :param postgres_session: The real-PostgreSQL session.
    :return: The committed receipt, its transport facts not yet written.
    """
    run = OmRun(id=uuid4(), kind="uninstall", catalogue_version=1, epoch=1)
    postgres_session.add(run)
    await postgres_session.commit()
    receipt = OmDispatchReceipt(
        idempotency_key="op/run/remove/1",
        run_id=run.id,
        epoch=1,
        executor_token=_TOKEN,
        descriptor_fingerprint="fp-a",
        node_id="node-1",
    )
    postgres_session.add(receipt)
    await postgres_session.commit()
    return receipt


async def _submission_id(session: AsyncSession) -> str | None:
    """Return the submission id recorded on the seeded receipt.

    :param session: The session to read through.
    :return: The receipt's submission id, or ``None`` when none is recorded.
    """
    receipt = (
        await session.exec(
            select(OmDispatchReceipt).where(OmDispatchReceipt.executor_token == _TOKEN)
        )
    ).one()
    return receipt.submission_id


async def test_submit_records_the_history_id_onto_the_receipt(
    postgres_session: AsyncSession, seeded_receipt: OmDispatchReceipt
) -> None:
    """Dispatch the argv and record its Tasks history id as the submission id."""
    tasks_api = AsyncMock()
    adapter = ExecArtifactAdapter(postgres_session, tasks_api, None)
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
            submission_id = await adapter.submit(
                _TOKEN, ExecutorTarget(identifier="node-1"), _ARGV
            )
    finally:
        dispatch.cleanup_token_script(_TOKEN)

    assert submission_id == str(_TASK_HISTORY_ID)
    assert await _submission_id(postgres_session) == str(_TASK_HISTORY_ID)


async def test_a_repeat_under_one_token_starts_no_second_job(
    postgres_session: AsyncSession, seeded_receipt: OmDispatchReceipt
) -> None:
    """Return the recorded submission on a repeat and dispatch only once."""
    tasks_api = AsyncMock()
    adapter = ExecArtifactAdapter(postgres_session, tasks_api, None)
    target = ExecutorTarget(identifier="node-1")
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
            first = await adapter.submit(_TOKEN, target, _ARGV)
            second = await adapter.submit(_TOKEN, target, _ARGV)
    finally:
        dispatch.cleanup_token_script(_TOKEN)

    assert first == second == str(_TASK_HISTORY_ID)
    assert post.await_count == 1
