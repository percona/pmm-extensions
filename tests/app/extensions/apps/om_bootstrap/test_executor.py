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

"""Test the exec-artifact adapter's observe, cancel, refusal, and identity."""

from unittest.mock import AsyncMock

import pytest

from app.core.exceptions import (
    HTTPBadGatewayException,
    HTTPGoneException,
    HTTPNotFoundException,
)
from app.extensions.apps.om_bootstrap.executor import (
    ExecArtifactAdapter,
    WORKLOAD_IDENTITY,
)
from app.extensions.apps.shared.om.executor_adapter import ExecutorAdapter
from app.extensions.apps.shared.om.step_contract import StepResultKind
from app.tasks.task_status import TaskHistoryStatusEnum

#: A submission id the adapter maps to a Tasks history id.
_SUBMISSION = "55"
#: A terminal, non-success status, derived so a status rename moves the test.
_FAILED = TaskHistoryStatusEnum.FAILED.value
#: An in-flight status, derived the same way.
_RUNNING = TaskHistoryStatusEnum.RUNNING.value


def _adapter(tasks_api: AsyncMock) -> ExecArtifactAdapter:
    """Build an adapter over a mocked Tasks API with no session or request.

    :param tasks_api: The Tasks API boundary mock.
    :return: The adapter under test.
    """
    return ExecArtifactAdapter(AsyncMock(), tasks_api, None)


def test_the_adapter_satisfies_the_executor_protocol() -> None:
    """Conform to :class:`ExecutorAdapter` structurally."""
    assert isinstance(_adapter(AsyncMock()), ExecutorAdapter)


def test_workload_identity_is_the_exec_artifact_identity() -> None:
    """Report the exec-artifact workload identity."""
    assert _adapter(AsyncMock()).workload_identity() == WORKLOAD_IDENTITY


@pytest.mark.asyncio
async def test_secret_sink_refuses() -> None:
    """Refuse a per-job secret sink: exec-artifact delivers no secret channel."""
    with pytest.raises(NotImplementedError):
        await _adapter(AsyncMock()).secret_sink(_SUBMISSION)


class TestObserve:
    """Map a submission's Tasks history status to a typed result."""

    @pytest.mark.asyncio
    async def test_an_in_flight_history_reads_with_no_result(self) -> None:
        """Report no result while the Tasks history is still in flight."""
        tasks_api = AsyncMock()
        tasks_api.get.return_value = {"status": _RUNNING}

        observation = await _adapter(tasks_api).observe(_SUBMISSION)

        assert observation.result is None
        assert observation.gone is False
        assert observation.task_history_id == int(_SUBMISSION)

    @pytest.mark.asyncio
    async def test_a_success_reads_ok(self) -> None:
        """Report OK with a completion time when the history succeeded."""
        tasks_api = AsyncMock()
        tasks_api.get.return_value = {"status": TaskHistoryStatusEnum.SUCCESS.value}

        observation = await _adapter(tasks_api).observe(_SUBMISSION)

        assert observation.result is not None
        assert observation.result.kind is StepResultKind.OK
        assert observation.completed_at is not None

    @pytest.mark.asyncio
    async def test_a_failure_reads_failed_with_the_reason(self) -> None:
        """Report FAILED with the Tasks service's reason when the history failed."""
        tasks_api = AsyncMock()
        tasks_api.get.return_value = {
            "status": _FAILED,
            "failure_reason": "dnf could not reach the repo",
        }

        observation = await _adapter(tasks_api).observe(_SUBMISSION)

        assert observation.result is not None
        assert observation.result.kind is StepResultKind.FAILED
        assert observation.result.detail == "dnf could not reach the repo"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [HTTPNotFoundException, HTTPGoneException])
    async def test_a_vanished_history_reads_gone_and_unknown(
        self, error: type[Exception]
    ) -> None:
        """Report a vanished Tasks history as gone with an unknown result."""
        tasks_api = AsyncMock()
        tasks_api.get.side_effect = error(detail="gone")

        observation = await _adapter(tasks_api).observe(_SUBMISSION)

        assert observation.gone is True
        assert observation.result is not None
        assert observation.result.kind is StepResultKind.UNKNOWN

    @pytest.mark.asyncio
    async def test_a_status_less_history_is_a_bad_gateway(self) -> None:
        """Refuse a history answer that carries no string status."""
        tasks_api = AsyncMock()
        tasks_api.get.return_value = {"status": None}

        with pytest.raises(HTTPBadGatewayException, match="has no status"):
            await _adapter(tasks_api).observe(_SUBMISSION)

    @pytest.mark.asyncio
    async def test_a_non_string_failure_reason_is_a_bad_gateway(self) -> None:
        """Refuse a failed history whose failure_reason is not a string."""
        tasks_api = AsyncMock()
        tasks_api.get.return_value = {"status": _FAILED, "failure_reason": 123}

        with pytest.raises(HTTPBadGatewayException, match="non-string failure_reason"):
            await _adapter(tasks_api).observe(_SUBMISSION)


class TestCancel:
    """Stop a submission and report terminal evidence, idempotently."""

    @pytest.mark.asyncio
    async def test_a_still_running_stop_is_not_yet_terminal(self) -> None:
        """Report not-yet-terminal when the history is still in flight after stop."""
        tasks_api = AsyncMock()
        tasks_api.get.return_value = {"status": _RUNNING}

        evidence = await _adapter(tasks_api).cancel(_SUBMISSION)

        assert evidence.terminal is False
        tasks_api.post.assert_awaited_once_with(f"/history/{_SUBMISSION}/stop/")

    @pytest.mark.asyncio
    async def test_a_terminal_stop_reports_terminal(self) -> None:
        """Report terminal once the stopped history reads a terminal status."""
        tasks_api = AsyncMock()
        tasks_api.get.return_value = {"status": TaskHistoryStatusEnum.STOPPED.value}

        evidence = await _adapter(tasks_api).cancel(_SUBMISSION)

        assert evidence.terminal is True

    @pytest.mark.asyncio
    async def test_a_vanished_history_is_terminal(self) -> None:
        """Report terminal when the history to stop no longer exists."""
        tasks_api = AsyncMock()
        tasks_api.post.side_effect = HTTPGoneException(detail="gone")

        evidence = await _adapter(tasks_api).cancel(_SUBMISSION)

        assert evidence.terminal is True
        assert evidence.detail is not None
