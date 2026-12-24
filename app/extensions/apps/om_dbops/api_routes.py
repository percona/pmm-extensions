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

"""Serve DB-ops runs: dispatch one user-management step and read its outcome.

PMM's ``om`` service is the only intended caller. It resolves the current primary,
triggers one run per attempt against it, and polls the run for the typed result;
when a run reports the target was no longer primary, it re-resolves and triggers a
fresh run. This router decides none of that -- it dispatches what it is asked and
reports what it reads.

Auth is applied at the mount level: ``/api/apps`` carries the ``IsApiAuthenticated``
router guard, and every mutating route registers
:attr:`~app.core.auth.models.UserRole.ADMIN` explicitly, since a dispatch creates a
privileged user on a customer's database.

The credentials reach the dispatched script and are never persisted: the trigger
unwraps them only to render the script, at the last point before dispatch. The
service-user routes sit on a :class:`~app.extensions.apps.shared.om.secret_route.
SecretBodyRoute` router, so a body that fails validation does not come back with
its passwords, and their script is removed once the run is read terminal. A
service-user run's result keeps no text from the member: its detail is fixed and a
:class:`~app.extensions.apps.om_dbops.models.ServiceUserReason` says why it ended
without its effect.
"""

import asyncio
from collections.abc import Awaitable, Callable
from typing import Protocol
from uuid import UUID

from fastapi import APIRouter, Request
from fastapi import status as http_status

from app.api.deps import admit_service_principal, require_minimum_role
from app.core.auth.models import UserRole
from app.core.requests import RemoteAPI
from app.core.security import get_internal_token
from app.core.utils.date_time import utc_now
from app.extensions.apps.framework.api import schema_endpoint
from app.extensions.apps.om_dbops.create_user import (
    build_create_user_script,
    build_drop_service_user_script,
    build_drop_user_script,
    build_service_user_script,
    new_dispatch_nonce,
)
from app.extensions.apps.om_dbops.crud import DbopsRunManager
from app.extensions.apps.om_dbops.deps import LockedRun
from app.extensions.apps.om_dbops.dispatch import (
    cleanup_run_script,
    cleanup_service_user_script,
    dispatch_create_user,
    dispatch_service_user,
    SERVICE_USER_SCRATCH,
)
from app.extensions.apps.om_dbops.executor import (
    observe_create_user,
    observe_service_user,
)
from app.extensions.apps.om_dbops.models import (
    DbopsRun,
    DbopsRunBase,
    DbopsRunResponse,
    DbopsRunStatus,
    DbopsRunWrite,
    DropUserWrite,
    ServiceUserDropWrite,
    ServiceUserReason,
    ServiceUserWrite,
)
from app.extensions.apps.om_dbops.schema import om_dbops_schema
from app.extensions.apps.shared.om.secret_route import SecretBodyRoute
from app.extensions.apps.shared.om.step_contract import StepResult
from app.extensions.deps import SessionDep, TasksClient

__all__ = ["router"]


def _run_response(run: DbopsRun) -> DbopsRunResponse:
    """Build the response DTO from a persisted run.

    :param run: The run to serialize.
    :return: The response DTO.
    """
    return DbopsRunResponse(
        id=run.id,
        status=run.status,
        result_kind=run.result_kind,
        result_detail=run.result_detail,
        result_reason=run.result_reason,
        replica_set_name=run.replica_set_name,
        target_host=run.target_host,
        started_at=run.started_at,
        finished_at=run.finished_at,
    )


router = APIRouter()
schema_endpoint(router=router, plugin_schema=om_dbops_schema)
#: The service-user routes, whose 422s carry no request value.
service_user_router = APIRouter(route_class=SecretBodyRoute)


class _Dispatch(Protocol):
    """Serve a run's script and dispatch it, returning the Tasks history id."""

    def __call__(
        self,
        tasks_api: RemoteAPI,
        request: Request | None,
        *,
        run_id: UUID,
        target_host: str,
        script: str,
    ) -> Awaitable[int]:
        """Dispatch one run's script to its target member.

        :param tasks_api: The Tasks API client, authenticated by the caller.
        :param request: The current request, or ``None``.
        :param run_id: The run being dispatched.
        :param target_host: The member the script runs on.
        :param script: The script's full text.
        :return: The dispatched job's Tasks history id, once awaited.
        """


async def _ensure_dispatched(
    session: SessionDep,
    body: DbopsRunBase,
    request: Request,
    tasks_client: TasksClient,
    build_script: Callable[[str, int], str],
    dispatch: _Dispatch,
    *,
    service_user: bool = False,
) -> DbopsRun:
    """Create a run for ``body`` and dispatch its step once, idempotent on the key.

    A body whose ``idempotency_key`` already has a run returns that run rather than
    dispatching again. A run created by an earlier attempt that failed before
    dispatch (no submission recorded) is dispatched now, so a retried trigger makes
    progress rather than stalling. ``build_script`` renders the step's script from
    the run's nonce and port and is the only place the credentials are unwrapped,
    at the last point before dispatch; they are never persisted.

    :param session: The database session.
    :param body: The requested run's shared inputs.
    :param request: The current request, whose host builds the artifact download URL.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :param build_script: Render the step's script from the run's nonce and port.
    :param dispatch: Serve the script and dispatch it.
    :param service_user: Whether a new run is a service-user run, whose result
        keeps no text from the member.
    :return: The run, dispatched.
    :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
        history id.
    """
    run = await DbopsRunManager.find_by_idempotency_key(session, body.idempotency_key)
    if run is None:
        run = await DbopsRunManager.save(
            session,
            DbopsRun(
                idempotency_key=body.idempotency_key,
                replica_set_name=body.replica_set_name,
                target_host=body.target_host,
                port=body.port,
                nonce=new_dispatch_nonce(),
                service_user=service_user,
            ),
        )
    if run.submission_id is None:
        script = build_script(run.nonce, run.port)
        with tasks_client.auth(get_internal_token()):
            task_history_id = await dispatch(
                tasks_client,
                request,
                run_id=run.id,
                target_host=run.target_host,
                script=script,
            )
        run.submission_id = str(task_history_id)
        run = await DbopsRunManager.save(session, run)
    return run


async def _observe(
    run: DbopsRun, tasks_client: TasksClient, submission_id: str
) -> tuple[StepResult, ServiceUserReason | None] | None:
    """Observe a run's dispatch, a service-user run's without text from the member.

    :param run: The run to observe.
    :param tasks_client: The Tasks API client, authenticated by the caller.
    :param submission_id: The run's submission id.
    :return: The typed result and, for a service-user run, the reason it ended
        without its effect; ``None`` while the dispatch is in flight.
    :raises HTTPBadGatewayException: When the Tasks API answers without a string
        ``status``.
    :raises HTTPException: Propagated from the Tasks API when it answers a history
        or log read with an error status other than a vanished history.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    """
    if run.service_user:
        return await observe_service_user(tasks_client, submission_id, run.nonce)
    result = await observe_create_user(tasks_client, submission_id, run.nonce)
    return None if result is None else (result, None)


@router.post("/runs", status_code=http_status.HTTP_201_CREATED)
@require_minimum_role(UserRole.ADMIN)
@admit_service_principal
async def trigger_create_user(
    session: SessionDep,
    body: DbopsRunWrite,
    request: Request,
    tasks_client: TasksClient,
) -> DbopsRunResponse:
    """Create a run and dispatch its ``createUser`` step, idempotent on the key.

    :param session: The database session.
    :param body: The requested run and its transient credentials.
    :param request: The current request, whose host builds the artifact download URL.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :return: The run, dispatched.
    :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
        history id.
    """
    run = await _ensure_dispatched(
        session,
        body,
        request,
        tasks_client,
        lambda nonce, port: build_create_user_script(
            nonce=nonce,
            port=port,
            admin_username=body.admin_username,
            admin_password=body.admin_password.get_secret_value(),
            automation_username=body.automation_username,
            automation_password=body.automation_password.get_secret_value(),
            roles=[role.model_dump() for role in body.roles],
        ),
        dispatch_create_user,
    )
    return _run_response(run)


@router.post("/drop-runs", status_code=http_status.HTTP_201_CREATED)
@require_minimum_role(UserRole.ADMIN)
@admit_service_principal
async def trigger_drop_user(
    session: SessionDep,
    body: DropUserWrite,
    request: Request,
    tasks_client: TasksClient,
) -> DbopsRunResponse:
    """Create a run and dispatch its ``dropUser`` step, idempotent on the key.

    :param session: The database session.
    :param body: The requested run and the automation credential it drops with.
    :param request: The current request, whose host builds the artifact download URL.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :return: The run, dispatched.
    :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
        history id.
    """
    run = await _ensure_dispatched(
        session,
        body,
        request,
        tasks_client,
        lambda nonce, port: build_drop_user_script(
            nonce=nonce,
            port=port,
            automation_username=body.automation_username,
            automation_password=body.automation_password.get_secret_value(),
        ),
        dispatch_create_user,
    )
    return _run_response(run)


@service_user_router.post(
    "/service-user-runs", status_code=http_status.HTTP_201_CREATED
)
@require_minimum_role(UserRole.ADMIN)
@admit_service_principal
async def trigger_service_user(
    session: SessionDep,
    body: ServiceUserWrite,
    request: Request,
    tasks_client: TasksClient,
) -> DbopsRunResponse:
    """Create a run and dispatch its service-user step, idempotent on the key.

    The step authenticates as the automation user, brings each named custom role to
    its template and creates or updates the service user. The run is stored as a
    service-user run from its first write.

    :param session: The database session.
    :param body: The requested run, the service user and its transient password.
    :param request: The current request, whose host builds the artifact download URL.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :return: The run, dispatched.
    :raises HTTPBadGatewayException: When the Tasks API's history lookup answers out
        of contract.
    :raises HTTPException: Propagated from the Tasks API when it refuses the history
        lookup or the dispatch, or from the URL signer when no base URL is configured.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
        history id.
    :raises OSError: When the step's script cannot be written.
    """
    run = await _ensure_dispatched(
        session,
        body,
        request,
        tasks_client,
        lambda nonce, port: build_service_user_script(
            nonce=nonce,
            port=port,
            automation_username=body.automation_username,
            automation_password=body.automation_password.get_secret_value(),
            username=body.username,
            password=body.password.get_secret_value(),
            roles=[role.model_dump() for role in body.roles],
            custom_roles=body.custom_roles,
        ),
        dispatch_service_user,
        service_user=True,
    )
    return _run_response(run)


@service_user_router.post(
    "/service-user-drop-runs", status_code=http_status.HTTP_201_CREATED
)
@require_minimum_role(UserRole.ADMIN)
@admit_service_principal
async def trigger_drop_service_user(
    session: SessionDep,
    body: ServiceUserDropWrite,
    request: Request,
    tasks_client: TasksClient,
) -> DbopsRunResponse:
    """Create a run and dispatch its service-user drop step, idempotent on the key.

    The step authenticates as the automation user and drops the service user and
    each named custom role that is present; absent is success. The run is stored as
    a service-user run from its first write.

    :param session: The database session.
    :param body: The requested run and the automation credential it drops with.
    :param request: The current request, whose host builds the artifact download URL.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :return: The run, dispatched.
    :raises HTTPBadGatewayException: When the Tasks API's history lookup answers out
        of contract.
    :raises HTTPException: Propagated from the Tasks API when it refuses the history
        lookup or the dispatch, or from the URL signer when no base URL is configured.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
        history id.
    :raises OSError: When the step's script cannot be written.
    """
    run = await _ensure_dispatched(
        session,
        body,
        request,
        tasks_client,
        lambda nonce, port: build_drop_service_user_script(
            nonce=nonce,
            port=port,
            automation_username=body.automation_username,
            automation_password=body.automation_password.get_secret_value(),
            username=body.username,
            custom_roles=body.custom_roles,
        ),
        dispatch_service_user,
        service_user=True,
    )
    return _run_response(run)


router.include_router(service_user_router)


@router.get("/runs/{run_id}")
async def get_dbops_run(
    run: LockedRun, session: SessionDep, tasks_client: TasksClient
) -> DbopsRunResponse:
    """Return one run, reconciling its dispatch to a typed result first.

    A running run whose job has reached a terminal transport state has its outcome
    read from the script's output and copied onto the run, which is then marked
    done. Its credential-bearing script is removed on that transition, since a
    finished run is never dispatched again. Reconciling on read means the caller
    sees the real outcome on its next poll. The run is read under its row lock,
    since the reconcile may write it back. A service-user run stores fixed text and
    its reason (:func:`_observe`). A done service-user run's script is removed from
    the scratch directory, and every read first sweeps the service-user scripts
    whose download URL has expired.

    :param run: The path's run, read under its row lock.
    :param session: The database session.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :raises HTTPNotFoundException: When there is no such run.
    :raises HTTPBadGatewayException: When the Tasks API answers without a string
        ``status``.
    :raises HTTPException: Propagated from the Tasks API when it answers a history
        or log read with an error status other than a vanished history.
    :raises aiohttp.ClientError: When the Tasks API cannot be reached.
    :raises TimeoutError: When the Tasks API does not answer in time.
    :raises ValueError: When the Tasks API answers with a body that is not JSON.
    :return: The run, with its current status and result.
    """
    await SERVICE_USER_SCRATCH.sweep()
    if run.status is DbopsRunStatus.RUNNING and run.submission_id is not None:
        with tasks_client.auth(get_internal_token()):
            observed = await _observe(run, tasks_client, run.submission_id)
        if observed is not None:
            result, run.result_reason = observed
            run.result_kind = result.kind
            run.result_detail = result.detail
            run.status = DbopsRunStatus.DONE
            run.finished_at = utc_now()
            run = await DbopsRunManager.save(session, run)
            await asyncio.to_thread(cleanup_run_script, run.id)
    if run.status is DbopsRunStatus.DONE:
        cleanup_service_user_script(run.id)
    return _run_response(run)
