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

"""Observe a dispatched DB-ops job and read back its typed outcome.

The generic executor adapter maps a job to ``ok`` or ``failed`` from its exit code
alone, which cannot carry a step's four outcomes: ``exec-artifact`` runs the
script through ``xargs``, which collapses every non-zero status to one, so the
script reports its outcome on stdout instead. This module reads that stdout once
the job is terminal and maps the one nonce-keyed marker line to a typed result; a
job that reached a terminal state without printing a recognisable marker crashed
before reporting and reads as :attr:`~app.extensions.apps.shared.om.step_contract.
StepResultKind.FAILED`, carrying the node's own account of why. A service-user run
is read through :func:`observe_service_user` instead, whose result carries only
fixed text and a :class:`~app.extensions.apps.om_dbops.models.ServiceUserReason`.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field

from app.core.exceptions import (
    HTTPBadGatewayException,
    HTTPGoneException,
    HTTPNotFoundException,
)
from app.core.requests import as_json_object, RemoteAPI
from app.extensions.apps.om_dbops.create_user import (
    DbopsOutcome,
    outcome_result,
    parse_outcome,
)
from app.extensions.apps.om_dbops.models import ServiceUserReason
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind
from app.extensions.apps.shared.om.task_failure import (
    describe_task_failure,
    read_step_logs,
)
from app.tasks.execution.executors.nomad.steps import NomadStep
from app.tasks.models import TaskLogType
from app.tasks.task_status import TaskHistoryStatusEnum

__all__ = ["NO_OUTCOME_DETAIL", "observe_create_user", "observe_service_user"]

#: ``TaskHistory`` status values that mean "still in flight"; every other value is
#: terminal. Derived from the enum, the single source of truth.
_IN_FLIGHT_STATUS_VALUES = frozenset(
    status.value for status in TaskHistoryStatusEnum.active_statuses()
)

#: The ``(step, stream)`` the script prints its outcome marker on - the main
#: ``run-script`` step's stdout - kept whole so the marker is parsed, not tailed.
_STDOUT = (NomadStep.RUN_SCRIPT, TaskLogType.STDOUT)
#: The fixed detail of a service-user run whose script reported no outcome.
NO_OUTCOME_DETAIL = "the step reported no outcome"
#: The reason of each outcome that ends a service-user run without its effect.
_SERVICE_USER_REASONS: Mapping[DbopsOutcome, ServiceUserReason] = {
    DbopsOutcome.NOT_PRIMARY: ServiceUserReason.NOT_PRIMARY,
    DbopsOutcome.UNAUTHORIZED: ServiceUserReason.UNAUTHORIZED,
}


@dataclass(frozen=True, slots=True)
class _Ended:
    """Carry what a job left once it stopped running or its history vanished.

    :param gone: Whether the job's history no longer exists.
    :param outcome: The outcome the script reported, or ``None``.
    :param failure_reason: The history's failure reason, or ``None``.
    :param logs: The job's step logs by step and stream; empty for a vanished job.
    """

    gone: bool
    outcome: DbopsOutcome | None = None
    failure_reason: str | None = None
    logs: dict[str, dict[str, str]] = field(default_factory=dict)


async def observe_create_user(
    tasks_api: RemoteAPI, submission_id: str, nonce: str
) -> StepResult | None:
    """Observe a dispatched DB-ops job and return its typed result, or ``None``.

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
    :raises HTTPException: Propagated from the Tasks API when it answers a history
        or log read with an error status other than a vanished history.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    """
    ended = await _observe(tasks_api, submission_id, nonce)
    if ended is None:
        return None
    if ended.gone:
        return _gone(submission_id)
    if ended.outcome is not None:
        return outcome_result(ended.outcome)
    detail = describe_task_failure(
        ended.failure_reason, ended.logs, default_step=NomadStep.RUN_SCRIPT
    )
    return StepResult.redacted(
        StepResultKind.FAILED, detail or "createUser reported no outcome"
    )


async def observe_service_user(
    tasks_api: RemoteAPI, submission_id: str, nonce: str
) -> tuple[StepResult, ServiceUserReason | None] | None:
    """Observe a dispatched service-user job, keeping no text from the member.

    Reads the job as :func:`observe_create_user` does. A terminal job whose script
    reported no outcome reads :attr:`~app.extensions.apps.shared.om.step_contract.
    StepResultKind.FAILED` with :data:`NO_OUTCOME_DETAIL`, never the node's account,
    and a non-primary or unauthorized outcome carries its reason. A vanished job
    reads :attr:`~app.extensions.apps.shared.om.step_contract.StepResultKind.UNKNOWN`
    with no reason.

    :param tasks_api: The Tasks API client, authenticated by the caller.
    :param submission_id: The submission to observe, the Tasks history id.
    :param nonce: The dispatch nonce the script's marker carries.
    :return: The typed result and the reason the run ended without its effect, or
        ``None`` for that reason when it did not; ``None`` while the job is in
        flight.
    :raises HTTPBadGatewayException: When the Tasks API answers without a string
        ``status``.
    :raises HTTPException: Propagated from the Tasks API when it answers a history
        or log read with an error status other than a vanished history.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    """
    ended = await _observe(tasks_api, submission_id, nonce)
    if ended is None:
        return None
    if ended.gone:
        return _gone(submission_id), None
    if ended.outcome is None:
        return (
            StepResult.redacted(StepResultKind.FAILED, NO_OUTCOME_DETAIL),
            ServiceUserReason.NO_OUTCOME,
        )
    return outcome_result(ended.outcome), _SERVICE_USER_REASONS.get(ended.outcome)


def _gone(submission_id: str) -> StepResult:
    """Return the result of a job whose Tasks history no longer exists.

    :param submission_id: The vanished submission's Tasks history id.
    :return: An :attr:`~app.extensions.apps.shared.om.step_contract.StepResultKind.
        UNKNOWN` result naming the history.
    """
    return StepResult.redacted(
        StepResultKind.UNKNOWN, f"task history {submission_id} no longer exists"
    )


async def _observe(
    tasks_api: RemoteAPI, submission_id: str, nonce: str
) -> _Ended | None:
    """Read a job's history and, once it is terminal, its outcome and logs.

    :param tasks_api: The Tasks API client, authenticated by the caller.
    :param submission_id: The submission to observe, the Tasks history id.
    :param nonce: The dispatch nonce the script's marker carries.
    :return: What the ended or vanished job left, or ``None`` while it is in flight.
    :raises HTTPBadGatewayException: When the Tasks API answers without a string
        ``status``.
    :raises HTTPException: Propagated from the Tasks API when it answers a history
        or log read with an error status other than a vanished history.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    """
    try:
        payload = await tasks_api.get(f"/history/{submission_id}")
    except HTTPNotFoundException, HTTPGoneException:
        return _Ended(gone=True)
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
    failure_reason = as_json_object(payload).get("failure_reason")
    return _Ended(
        gone=False,
        outcome=parse_outcome(stdout, nonce),
        failure_reason=failure_reason if isinstance(failure_reason, str) else None,
        logs=logs,
    )
