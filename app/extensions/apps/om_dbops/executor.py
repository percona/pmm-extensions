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

"""Observe a dispatched ``createUser`` job and read back its typed outcome.

The generic executor adapter maps a job to ``ok`` or ``failed`` from its exit code
alone, which cannot carry this step's four outcomes: ``exec-artifact`` runs the
script through ``xargs``, which collapses every non-zero status to one, so the
script reports its outcome on stdout instead. This module reads that stdout once
the job is terminal and maps the one nonce-keyed marker line to a typed result; a
job that reached a terminal state without printing a recognisable marker crashed
before reporting and reads as :attr:`~app.extensions.apps.shared.om.step_contract.
StepResultKind.FAILED`, carrying the node's own account of why.
"""

from app.core.exceptions import (
    HTTPBadGatewayException,
    HTTPGoneException,
    HTTPNotFoundException,
)
from app.core.requests import as_json_object, RemoteAPI
from app.extensions.apps.om_dbops.create_user import outcome_result, parse_outcome
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind
from app.extensions.apps.shared.om.task_failure import (
    describe_task_failure,
    read_step_logs,
)
from app.tasks.execution.executors.nomad.steps import NomadStep
from app.tasks.models import TaskLogType
from app.tasks.task_status import TaskHistoryStatusEnum

__all__ = ["observe_create_user"]

#: ``TaskHistory`` status values that mean "still in flight"; every other value is
#: terminal. Derived from the enum, the single source of truth.
_IN_FLIGHT_STATUS_VALUES = frozenset(
    status.value for status in TaskHistoryStatusEnum.active_statuses()
)

#: The ``(step, stream)`` the script prints its outcome marker on - the main
#: ``run-script`` step's stdout - kept whole so the marker is parsed, not tailed.
_STDOUT = (NomadStep.RUN_SCRIPT, TaskLogType.STDOUT)


async def observe_create_user(
    tasks_api: RemoteAPI, submission_id: str, nonce: str
) -> StepResult | None:
    """Observe a dispatched ``createUser`` job and return its typed result, or ``None``.

    Reads the backing Tasks history: a still-running job returns ``None``; a
    vanished one returns an :attr:`~app.extensions.apps.shared.om.step_contract.
    StepResultKind.UNKNOWN` result; a terminal one has its ``run-script`` stdout
    read and the one marker line keyed by ``nonce`` mapped to a typed result. A
    terminal job with no recognisable marker reads
    :attr:`~app.extensions.apps.shared.om.step_contract.StepResultKind.FAILED` with
    the node's bounded, redacted account of why.

    :param tasks_api: The Tasks API client, authenticated by the caller.
    :param submission_id: The submission to observe, the Tasks history id.
    :param nonce: The dispatch nonce the script's marker carries.
    :return: The typed result once terminal, or ``None`` while the job is in flight.
    :raises HTTPBadGatewayException: When the Tasks API answers without a string
        ``status``.
    """
    try:
        payload = await tasks_api.get(f"/history/{submission_id}")
    except (HTTPNotFoundException, HTTPGoneException):
        return StepResult.redacted(
            StepResultKind.UNKNOWN, f"task history {submission_id} no longer exists"
        )
    status = as_json_object(payload).get("status")
    if not isinstance(status, str):
        raise HTTPBadGatewayException(
            detail=f"Task history {submission_id} has no status"
        )
    if status in _IN_FLIGHT_STATUS_VALUES:
        return None

    logs = await read_step_logs(
        tasks_api, int(submission_id), keep_whole=frozenset({_STDOUT})
    )
    stdout = (logs.get(NomadStep.RUN_SCRIPT) or {}).get(TaskLogType.STDOUT, "")
    outcome = parse_outcome(stdout, nonce)
    if outcome is not None:
        return outcome_result(outcome)

    failure_reason = as_json_object(payload).get("failure_reason")
    reason = failure_reason if isinstance(failure_reason, str) else None
    detail = describe_task_failure(reason, logs, default_step=NomadStep.RUN_SCRIPT)
    return StepResult.redacted(
        StepResultKind.FAILED, detail or "createUser reported no outcome"
    )
