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

"""Expose the PBM host steps pmm-managed dispatches and observes.

``POST /host-steps`` dispatches one step through the shared dispatch: the privilege
gate first, fail-closed, then the record function and the submit under the recorded
token, so a repeat of a dispatch key re-submits the same job rather than a second.
A step the privilege gate refuses, or whose member the executor has no connected
target for, is answered with a typed refusal rather than an error.
``GET /host-steps/{submission_id}`` reads the step back: in flight, or its outcome as
the script reported it, after which the step's script is removed from the scratch
directory. Both authenticate to the Tasks API with PMM Extensions' internal token
rather than the caller's.

Request validation errors are reported without the values that failed
(:class:`~app.extensions.apps.shared.om.secret_route.SecretBodyRoute`), since an
install body carries a password and a configure body a configuration that may hold
storage keys. An error of a dispatch that stores a storage key passes on without either
half of it, and one of a clean-up of PBM's records without the login's password
(:func:`~app.extensions.apps.shared.om.scrub.scrubbed_errors`).
"""

import secrets
from datetime import datetime, UTC
from typing import Annotated

from fastapi import APIRouter, Request
from fastapi import status as http_status
from pydantic import StringConstraints
from sqlalchemy.exc import DBAPIError

from app.api.deps import admit_service_principal, require_minimum_role
from app.core.auth.models import UserRole
from app.core.exceptions import HTTPConflictException
from app.core.security import get_internal_token
from app.core.utils.date_time import make_datetime_utc
from app.extensions.apps.framework.api import schema_endpoint
from app.extensions.apps.om_backup.crud import BackupHostStepManager
from app.extensions.apps.om_backup.deps import IsAdminOrServicePrincipal
from app.extensions.apps.om_backup.dispatch import plan_step, SCRATCH
from app.extensions.apps.om_backup.models import (
    BackupHostStep,
    HostStepObservation,
    HostStepReason,
    HostStepWrite,
)
from app.extensions.apps.om_backup.outcome import (
    CommandTimes,
    read_command_times,
    read_outcome,
)
from app.extensions.apps.om_backup.schema import om_backup_schema
from app.extensions.apps.shared.om.dispatch import dispatch_host_step, ensure_run
from app.extensions.apps.shared.om.exec_artifact import (
    ExecArtifactRunner,
    step_stdout,
    TargetUnavailableError,
)
from app.extensions.apps.shared.om.executor_adapter import ExecutorTarget
from app.extensions.apps.shared.om.host_step import (
    HOST_STEP_STATUS_BY_RESULT_KIND,
    HostStepRefusal,
    HostStepRefusalReason,
    HostStepResponse,
    HostStepStatus,
    REFUSED_DISPATCH_DETAIL,
)
from app.extensions.apps.shared.om.scrub import scrubbed_errors
from app.extensions.apps.shared.om.secret_route import SecretBodyRoute
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind
from app.extensions.deps import SessionDep, TasksClient

__all__ = ["router"]

router = APIRouter(route_class=SecretBodyRoute)
schema_endpoint(router=router, plugin_schema=om_backup_schema)

#: The detail of a step whose script ended without reporting an outcome.
_NO_OUTCOME = "the step reported no outcome"
#: The refusal of a step whose member the executor has no connected target for.
_TARGET_UNAVAILABLE = HostStepRefusal(
    kind=StepResultKind.BLOCKED,
    reason=HostStepRefusalReason.TARGET_UNAVAILABLE,
    detail="the executor has no connected target for the member's host",
)


async def _recorded_step(session: SessionDep, body: HostStepWrite) -> BackupHostStep:
    """Return the step row of the body's dispatch key, recording it when new.

    :param session: The database session.
    :param body: The validated request.
    :raises HTTPConflictException: When the key already names a different step or
        run.
    :return: The row, whose nonce every dispatch under the key reuses.
    """
    step = await BackupHostStepManager.find_by_idempotency_key(
        session, body.idempotency_key
    )
    if step is None:
        step = BackupHostStep(
            idempotency_key=body.idempotency_key,
            run_id=body.run_id,
            step_kind=body.step_kind,
            nonce=secrets.token_hex(16),
            # The default has whole seconds, and the member orders two steps by this time.
            created_at=datetime.now(UTC),
        )
        return await BackupHostStepManager.save(session, step)
    if step.step_kind is not body.step_kind or step.run_id != body.run_id:
        raise HTTPConflictException(
            detail="the idempotency key already names another step"
        )
    return step


@router.post("/host-steps", status_code=http_status.HTTP_202_ACCEPTED)
@require_minimum_role(UserRole.ADMIN)
@admit_service_principal
async def dispatch_backup_host_step(
    body: HostStepWrite,
    session: SessionDep,
    request: Request,
    tasks_client: TasksClient,
) -> HostStepResponse:
    """Dispatch one PBM host step to one member.

    The step's ``root`` privilege is gated against the host's measured elevation
    before the dispatch is recorded or submitted. An accepted step returns at once;
    its outcome is read by observing the returned submission. A refused step returns
    a blocked refusal naming why: ``privilege``, or ``target_unavailable`` when the
    Tasks API refuses the dispatch because the executor has no connected target for
    the host; a later dispatch under the same key submits it once the host is back.

    :param body: The step to dispatch.
    :param session: The database session the dispatch is recorded through.
    :param request: The current request, whose host builds the URL the executor
        fetches the step's script from.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :raises HTTPConflictException: When the dispatch key names another step, or the
        record function refuses the dispatch: a stale leader epoch, a drifted
        descriptor, or a cancelled key.
    :raises HTTPBadGatewayException: When the Tasks API's history lookup answers out
        of contract.
    :raises HTTPServiceUnavailableException: When another request under the same key
        still submits the step, or the lock that orders them cannot be taken or was
        lost; this request dispatched nothing.
    :raises HTTPException: Propagated from the Tasks API when it refuses the history
        lookup, or the dispatch for any other reason, or from the URL signer when no
        base URL is configured.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
        history id.
    :raises OSError: When the step's script cannot be written.
    :return: The accepted submission to observe, or the refusal.
    """
    step = await _recorded_step(session, body)
    recorded_at = int(make_datetime_utc(step.created_at).timestamp() * 1000)
    plan = plan_step(body, step.nonce, recorded_at)
    runner = ExecArtifactRunner(
        session,
        tasks_client,
        request,
        SCRATCH,
        timeout_s=plan.timeout_s,
        secret=plan.secret,
    )
    try:
        with (
            scrubbed_errors(plan.scrubbed),
            tasks_client.auth(get_internal_token()),
        ):
            await ensure_run(
                session,
                body.run_id,
                kind=body.kind,
                catalogue_version=body.catalogue_version,
            )
            outcome = await dispatch_host_step(
                session,
                runner,
                plan.request,
                run_id=body.run_id,
                idempotency_key=body.idempotency_key,
                epoch=body.epoch,
                catalogue_version=body.catalogue_version,
                node_id=body.node_id,
                target=ExecutorTarget(identifier=body.target),
                measured=body.measured,
            )
    except DBAPIError as exc:
        raise HTTPConflictException(detail=REFUSED_DISPATCH_DETAIL) from exc
    except TargetUnavailableError:
        return HostStepResponse(submission_id=None, refusal=_TARGET_UNAVAILABLE)
    if outcome.refusal is not None:
        return HostStepResponse(
            submission_id=None,
            refusal=HostStepRefusal(
                kind=outcome.refusal.kind,
                reason=HostStepRefusalReason.PRIVILEGE,
                detail=outcome.refusal.detail,
            ),
        )
    if outcome.submission_id is not None and step.submission_id is None:
        step.submission_id = outcome.submission_id
        await BackupHostStepManager.save(session, step)
    return HostStepResponse(submission_id=outcome.submission_id, refusal=None)


@router.get("/host-steps/{submission_id}", dependencies=[IsAdminOrServicePrincipal])
async def observe_backup_host_step(
    submission_id: Annotated[str, StringConstraints(pattern=r"^\d+$")],
    session: SessionDep,
    request: Request,
    tasks_client: TasksClient,
) -> HostStepObservation:
    """Read one dispatched PBM host step's status and, once it ended, its outcome.

    A finished step's outcome is what its script reported on stdout; a script that
    reported none failed before it could. A step that ended without its effect
    carries fixed text and a reason, never what the member or the runner printed,
    which stays in the task log. Once the step is terminal, or its history vanished,
    the step's script is removed. Only an admin or PMM Extensions' service principal
    may read it: the answer describes a root step on a database host.

    :param submission_id: The submission to observe, the Tasks history id the
        dispatch returned.
    :param session: The database session the step's row is read through.
    :param request: The current request.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :raises HTTPNotFoundException: When this app dispatched no step with the
        submission.
    :raises HTTPBadGatewayException: When the step's task history is not a JSON
        object, or has no status or a malformed failure reason.
    :raises HTTPException: Propagated from the Tasks API when it answers a history
        or log read with an error status other than a vanished history.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    :return: The step's status, a fixed detail and the reason it ended without its
        effect, its task history id, for a finished install, agents, backup or restore
        step its summary or for a check's clean-up the members it names, and for a start
        when it ran its command.
    """
    step = await BackupHostStepManager.get_by_submission_id(session, submission_id)
    runner = ExecArtifactRunner(session, tasks_client, request, SCRATCH)
    summary = None
    reason = None
    times = CommandTimes(None, None)
    with tasks_client.auth(get_internal_token()):
        observation = await runner.observe(submission_id)
        result = observation.result
        if result is not None and not observation.gone:
            stdout = step_stdout(await runner.read_logs(submission_id))
            times = read_command_times(step.nonce, stdout)
            reported = read_outcome(step.step_kind, step.nonce, stdout)
            if reported is None:
                result = StepResult.redacted(StepResultKind.FAILED, _NO_OUTCOME)
                reason = HostStepReason.NO_OUTCOME
            else:
                result, summary, reason = reported
    if result is None:
        return HostStepObservation(
            status=HostStepStatus.IN_FLIGHT,
            detail=None,
            task_history_id=observation.task_history_id,
        )
    await runner.cleanup_submission(submission_id)
    return HostStepObservation(
        status=HOST_STEP_STATUS_BY_RESULT_KIND[result.kind],
        detail=result.detail,
        reason=reason,
        task_history_id=observation.task_history_id,
        result=summary,
        command_started_at=times.started_at,
        command_ended_at=times.ended_at,
    )
