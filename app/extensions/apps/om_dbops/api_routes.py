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

"""Serve DB-ops runs: dispatch one ``createUser`` and read its outcome.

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
unwraps them only to render the script, at the last point before dispatch.
"""

import asyncio
from collections.abc import Callable

from fastapi import APIRouter, Request
from fastapi import status as http_status

from app.api.deps import admit_service_principal, require_minimum_role
from app.core.auth.models import UserRole
from app.core.security import get_internal_token
from app.core.utils.date_time import utc_now
from app.extensions.apps.framework.api import schema_endpoint
from app.extensions.apps.om_dbops.create_user import (
    build_create_user_script,
    build_drop_user_script,
    new_dispatch_nonce,
)
from app.extensions.apps.om_dbops.crud import DbopsRunManager
from app.extensions.apps.om_dbops.deps import LockedRun
from app.extensions.apps.om_dbops.dispatch import (
    cleanup_run_script,
    dispatch_create_user,
)
from app.extensions.apps.om_dbops.executor import observe_create_user
from app.extensions.apps.om_dbops.models import (
    DbopsRun,
    DbopsRunBase,
    DbopsRunResponse,
    DbopsRunStatus,
    DbopsRunWrite,
    DropUserWrite,
)
from app.extensions.apps.om_dbops.schema import om_dbops_schema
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
        replica_set_name=run.replica_set_name,
        target_host=run.target_host,
        started_at=run.started_at,
        finished_at=run.finished_at,
    )


router = APIRouter()
schema_endpoint(router=router, plugin_schema=om_dbops_schema)


async def _ensure_dispatched(
    session: SessionDep,
    body: DbopsRunBase,
    request: Request,
    tasks_client: TasksClient,
    build_script: Callable[[str, int], str],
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
            ),
        )
    if run.submission_id is None:
        script = build_script(run.nonce, run.port)
        with tasks_client.auth(get_internal_token()):
            task_history_id = await dispatch_create_user(
                tasks_client,
                request,
                run_id=run.id,
                target_host=run.target_host,
                script=script,
            )
        run.submission_id = str(task_history_id)
        run = await DbopsRunManager.save(session, run)
    return run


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
    )
    return _run_response(run)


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
    since the reconcile may write it back.

    :param run: The path's run, read under its row lock.
    :param session: The database session.
    :param tasks_client: The Tasks API client, authenticated here with PMM
        Extensions' internal token rather than the caller's.
    :raises HTTPNotFoundException: When there is no such run.
    :return: The run, with its current status and result.
    """
    if run.status is DbopsRunStatus.RUNNING and run.submission_id is not None:
        with tasks_client.auth(get_internal_token()):
            result = await observe_create_user(
                tasks_client, run.submission_id, run.nonce
            )
        if result is not None:
            run.result_kind = result.kind
            run.result_detail = result.detail
            run.status = DbopsRunStatus.DONE
            run.finished_at = utc_now()
            run = await DbopsRunManager.save(session, run)
            await asyncio.to_thread(cleanup_run_script, run.id)
    return _run_response(run)
