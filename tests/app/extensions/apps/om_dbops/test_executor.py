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

"""Test ``observe_create_user`` and ``observe_service_user`` against a stand-in Tasks API.

The route tests mock the observe; these exercise its real logic: reading the Tasks
history status, parsing the one outcome marker off the ``run-script`` stdout, and
mapping a vanished or markerless terminal job to the right typed result, which for a
service-user job carries a reason and no text from the member.
"""

from collections.abc import AsyncIterator

import pytest

from app.core.exceptions import HTTPNotFoundException
from app.extensions.apps.om_dbops.executor import (
    NO_OUTCOME_DETAIL,
    observe_create_user,
    observe_service_user,
)
from app.extensions.apps.om_dbops.models import ServiceUserReason
from app.extensions.apps.shared.om.step_contract import StepResultKind
from app.tasks.execution.executors.nomad.steps import NomadStep
from app.tasks.models import TaskLog, TaskLogType
from app.tasks.task_status import TaskHistoryStatusEnum

_NONCE = "n0nce"
_SUBMISSION = "7"


def _marker_log(outcome: str) -> str:
    """Build a ``run-script`` stdout log line carrying an outcome marker.

    :param outcome: The outcome value the marker reports.
    :return: The serialized task log entry.
    """
    return TaskLog(
        step=NomadStep.RUN_SCRIPT,
        type=TaskLogType.STDOUT,
        msg=f"OM_DBOPS_RESULT:{_NONCE}:{outcome}",
    ).model_dump_json()


class _FakeTasksApi:
    """Stand in for the Tasks API with a fixed history payload and log stream.

    :param status: The history ``status`` to report, or ``None`` to raise
        not-found from :meth:`get`.
    :param logs: The serialized log entries :meth:`stream` yields.
    :param failure_reason: The history ``failure_reason`` to report, if any.
    """

    def __init__(
        self,
        *,
        status: str | None,
        logs: list[str] | None = None,
        failure_reason: str | None = None,
    ) -> None:
        self._status = status
        self._logs = logs or []
        self._failure_reason = failure_reason

    async def get(self, _path: str) -> dict[str, object]:
        """Return the history payload, or raise not-found when there is no status.

        :param _path: The history path, ignored.
        :raises HTTPNotFoundException: When the history is gone.
        :return: The history payload.
        """
        if self._status is None:
            raise HTTPNotFoundException(detail="gone")
        return {"status": self._status, "failure_reason": self._failure_reason}

    async def stream(self, _path: str) -> AsyncIterator[str]:
        """Yield the history's log entries.

        :param _path: The logs path, ignored.
        :return: Each serialized log entry.
        """
        for entry in self._logs:
            yield entry


@pytest.mark.asyncio
async def test_a_running_job_has_no_result_yet() -> None:
    """Return ``None`` while the job is still in flight."""
    in_flight = next(iter(TaskHistoryStatusEnum.active_statuses())).value
    api = _FakeTasksApi(status=in_flight)
    assert await observe_create_user(api, _SUBMISSION, _NONCE) is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("outcome", "kind"),
    [
        ("created", StepResultKind.OK),
        ("updated", StepResultKind.OK),
        ("not_primary", StepResultKind.TIMED_OUT),
        ("unauthorized", StepResultKind.BLOCKED),
    ],
    ids=["created", "updated", "not_primary", "unauthorized"],
)
async def test_a_terminal_job_maps_its_marker_to_a_result(
    outcome: str, kind: StepResultKind
) -> None:
    """Map the outcome marker on a succeeded job to its typed result."""
    api = _FakeTasksApi(
        status=TaskHistoryStatusEnum.SUCCESS.value, logs=[_marker_log(outcome)]
    )
    result = await observe_create_user(api, _SUBMISSION, _NONCE)
    assert result is not None
    assert result.kind is kind


@pytest.mark.asyncio
async def test_a_terminal_job_without_a_marker_fails_with_the_reason() -> None:
    """Fail a terminal job that printed no marker, carrying the node's reason."""
    api = _FakeTasksApi(
        status=TaskHistoryStatusEnum.FAILED.value,
        logs=[],
        failure_reason="mongosh: command not found",
    )
    result = await observe_create_user(api, _SUBMISSION, _NONCE)
    assert result is not None
    assert result.kind is StepResultKind.FAILED
    assert result.detail is not None
    assert "mongosh" in result.detail


@pytest.mark.asyncio
async def test_a_terminal_job_with_nothing_to_say_keeps_the_create_user_text() -> None:
    """Fall back to the ``createUser`` text when neither marker nor reason exists."""
    api = _FakeTasksApi(status=TaskHistoryStatusEnum.SUCCESS.value)

    result = await observe_create_user(api, _SUBMISSION, _NONCE)

    assert result is not None
    assert result.kind is StepResultKind.FAILED
    assert result.detail == "createUser reported no outcome"


@pytest.mark.asyncio
async def test_a_vanished_job_is_unknown() -> None:
    """Read a vanished history as an unknown result for the driver to resolve."""
    api = _FakeTasksApi(status=None)
    result = await observe_create_user(api, _SUBMISSION, _NONCE)
    assert result is not None
    assert result.kind is StepResultKind.UNKNOWN


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("outcome", "kind", "reason"),
    [
        ("created", StepResultKind.OK, None),
        ("dropped", StepResultKind.OK, None),
        ("not_primary", StepResultKind.TIMED_OUT, ServiceUserReason.NOT_PRIMARY),
        ("unauthorized", StepResultKind.BLOCKED, ServiceUserReason.UNAUTHORIZED),
    ],
    ids=["created", "dropped", "not_primary", "unauthorized"],
)
async def test_a_service_user_job_carries_the_reason_it_ended_without_effect(
    outcome: str, kind: StepResultKind, reason: ServiceUserReason | None
) -> None:
    """Give a service-user outcome that did not take effect its reason."""
    api = _FakeTasksApi(
        status=TaskHistoryStatusEnum.SUCCESS.value, logs=[_marker_log(outcome)]
    )

    observed = await observe_service_user(api, _SUBMISSION, _NONCE)

    assert observed is not None
    result, got = observed
    assert result.kind is kind
    assert result.detail == outcome
    assert got is reason


@pytest.mark.asyncio
async def test_a_service_user_job_without_a_marker_keeps_no_member_text() -> None:
    """Fail a markerless service-user job with fixed text, not the node's account."""
    member_text = "MongoServerError: bad auth for om_svc"
    api = _FakeTasksApi(
        status=TaskHistoryStatusEnum.FAILED.value,
        logs=[
            TaskLog(
                step=NomadStep.RUN_SCRIPT, type=TaskLogType.STDERR, msg=member_text
            ).model_dump_json()
        ],
        failure_reason=member_text,
    )

    observed = await observe_service_user(api, _SUBMISSION, _NONCE)

    assert observed is not None
    result, reason = observed
    assert result.kind is StepResultKind.FAILED
    assert result.detail == NO_OUTCOME_DETAIL
    assert reason is ServiceUserReason.NO_OUTCOME


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "logs", "kind", "reason"),
    [
        (
            TaskHistoryStatusEnum.SUCCESS.value,
            [],
            StepResultKind.FAILED,
            ServiceUserReason.NO_OUTCOME,
        ),
        (
            TaskHistoryStatusEnum.FAILED.value,
            [_marker_log("unauthorized")],
            StepResultKind.BLOCKED,
            ServiceUserReason.UNAUTHORIZED,
        ),
    ],
    ids=["succeeded-without-marker", "failed-with-marker"],
)
async def test_a_service_user_reason_follows_the_outcome_not_the_job_status(
    status: str, logs: list[str], kind: StepResultKind, reason: ServiceUserReason
) -> None:
    """Decide the reason from the reported outcome, whatever the job's own status."""
    observed = await observe_service_user(
        _FakeTasksApi(status=status, logs=logs), _SUBMISSION, _NONCE
    )

    assert observed is not None
    assert observed[0].kind is kind
    assert observed[1] is reason


@pytest.mark.asyncio
async def test_a_vanished_service_user_job_is_unknown_without_a_reason() -> None:
    """Read a vanished service-user history as unknown, with no reason."""
    observed = await observe_service_user(
        _FakeTasksApi(status=None), _SUBMISSION, _NONCE
    )

    assert observed is not None
    assert observed[0].kind is StepResultKind.UNKNOWN
    assert observed[1] is None


@pytest.mark.asyncio
async def test_a_running_service_user_job_has_no_result_yet() -> None:
    """Return ``None`` while a service-user job is still in flight."""
    in_flight = next(iter(TaskHistoryStatusEnum.active_statuses())).value

    assert (
        await observe_service_user(_FakeTasksApi(status=in_flight), _SUBMISSION, _NONCE)
        is None
    )
