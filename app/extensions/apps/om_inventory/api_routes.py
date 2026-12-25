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

"""Serve the estate OM holds, and the sweeps that filled it.

Every read here follows from one constraint: **the caller must never wait for a Nomad
job.** PMM assembles its topology document on the request path in about a tenth of a
second; a probe sweep takes tens of seconds. So nothing on this router probes. It
serves rows, each carrying when it was last collected, and leaves the caller to
decide — which it can, because the age travels with the data and the consumer merges
by precedence rather than by trust.

``GET /services`` is the contract with pmm-managed. It replaced ``GET /facts``, which
served the last sweep's output as a flat fact list: an estate that is *upserted*
answers "what is running on this service" even when the most recent sweep never
reached it, where the last sweep's output answered only "what did the last sweep
see".

Auth is applied at the mount level: ``/api/apps`` carries the ``IsApiAuthenticated``
router guard, and unsafe methods additionally require a bearer and the rank
:func:`app.api.deps.require_minimum_role` registers per route. An unregistered route
resolves to ``DEFAULT_MINIMUM_ROLE`` (admin), so every unsafe route here registers its
rank explicitly rather than inheriting one, except ``PUT /enabled``, which only the
service principal may call. Every other one is admin: in Operations for MongoDB
admins act and every other role only reads. pmm-managed calls on a user's
behalf with that user's own credential, so these ranks hold for PMM's callers too.
``POST /runs`` also admits the service principal, for the scan pmm-managed starts
after an install.

Configuration writes are not served here: an admin changes ``OmInventorySettings``
through ``/api/extensions/admin/settings`` like any other class. The exception is
``ENABLED``, which pmm-managed sets from PMM's own switch with no user behind the call,
so it has a route of its own that only the service principal may use.
"""

import logging
import os
from collections.abc import Iterable
from datetime import timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Query, Request
from fastapi import status as http_status
from kombu.exceptions import KombuError
from pydantic import ValidationError
from sqlmodel import col
from sqlmodel.ext.asyncio.session import AsyncSession

from app.api.deps import (
    admit_service_principal,
    IsServicePrincipalDep,
    require_minimum_role,
)
from app.celery import celery
from app.core.auth.models import BaseUser, UserRole
from app.core.db.utils import try_pg_advisory_xact_lock
from app.core.exceptions import (
    HTTPConflictException,
    HTTPNotFoundException,
    HTTPServiceUnavailableException,
    HTTPUnprocessableEntityException,
)
from app.core.pagination import PaginatedResponse, PaginationDep
from app.core.settings_override.api import (
    apply_class_overrides,
    collect_class_setting_responses,
    SettingResponse,
    SettingsPatch,
)
from app.core.utils.fields import UTCDatetime
from app.extensions.apps.framework.api import schema_endpoint
from app.extensions.apps.om_inventory.celery import run_om_probe, run_om_scan
from app.extensions.apps.om_inventory.config import (
    om_inventory_settings,
    OmInventorySettings,
)
from app.extensions.apps.om_inventory.crud import (
    conflict_detail,
    conflicting_run,
    delete_host,
    delete_service,
    fail_running_run,
    get_host,
    get_observation,
    get_run,
    get_service,
    list_services,
    OmHostManager,
    OmServiceManager,
    ProbeRunManager,
    recent_runs,
    run_by_idempotency_key,
    SCAN_LOCK_NAMESPACE,
    scan_refusal,
)
from app.extensions.apps.om_inventory.models import (
    EnabledWrite,
    HostResponse,
    ObservationResponse,
    ObservationSubjectKind,
    OmHost,
    OmService,
    ProbeCounts,
    ProbeNode,
    ProbeRun,
    ProbeRunAccepted,
    ProbeRunDetail,
    ProbeRunFailingNode,
    ProbeRunResponse,
    ScanProfile,
    ScanWrite,
    ServiceResponse,
    TriggerRequest,
)
from app.extensions.apps.om_inventory.schema import om_inventory_schema
from app.extensions.apps.om_inventory.service import SWITCHED_OFF_DETAIL
from app.extensions.deps import SessionDep

logger = logging.getLogger(__name__)

QUEUE_UNAVAILABLE_DETAIL = (
    "Could not queue the scan: PMM Extensions' task queue is not answering"
)
"""Why a scan was refused before it started, on the run row and the 503 alike. The
broker's own error stays in the log: it names internal addresses."""

router = APIRouter()
schema_endpoint(router=router, plugin_schema=om_inventory_schema)


def _service_response(service: OmService) -> ServiceResponse:
    """Project one service row for the wire.

    :param service: The stored row.
    :return: The response.
    """
    return ServiceResponse(
        service_id=service.service_id,
        node_id=service.node_id,
        name=service.name,
        port=service.port,
        role=service.role,
        observed=service.observed or {},
        first_seen_at=service.first_seen_at,
        last_attempt_at=service.last_attempt_at,
        last_success_at=service.last_success_at,
        failing_since=service.failing_since,
        consecutive_failures=service.consecutive_failures,
        last_error=service.last_error,
        last_error_code=service.last_error_code,
        last_run_id=service.last_run_id,
    )


def _executor_usable(host: OmHost) -> bool:
    """Return whether a payload can actually be dispatched to this host.

    Reads ``observed.executor``, which :func:`~app.extensions.apps.om_inventory.crud.
    upsert_host` writes on every sweep for every host regardless of whether it was
    probed — unlike ``executor_host``, which is set the moment *any* known executor
    matches, usable or not. A missing or absent sub-document reads as not usable,
    which is the honest answer for a host that has never been swept at all.

    :param host: The stored row.
    :return: ``True`` when the host's executor is reachable and driver-healthy.
    """
    executor = (host.observed or {}).get("executor") or {}
    return bool(executor.get("reachable")) and bool(executor.get("driver_healthy"))


def _host_response(host: OmHost, services: list[OmService]) -> HostResponse:
    """Project one host row, with its services nested.

    :param host: The stored row.
    :param services: Its service rows.
    :return: The response.
    """
    return HostResponse(
        node_id=host.node_id,
        name=host.name,
        address=host.address,
        executor_host=host.executor_host,
        observed=host.observed or {},
        first_seen_at=host.first_seen_at,
        last_attempt_at=host.last_attempt_at,
        last_success_at=host.last_success_at,
        failing_since=host.failing_since,
        consecutive_failures=host.consecutive_failures,
        last_error=host.last_error,
        last_error_code=host.last_error_code,
        last_run_id=host.last_run_id,
        services=[_service_response(service) for service in services],
    )


def _counts(run: ProbeRun) -> ProbeCounts:
    """Project a run's counters.

    :param run: The run.
    :return: Its counts.
    """
    return ProbeCounts(
        services_total=run.services_total,
        services_resolved=run.services_resolved,
        services_orphaned=run.services_orphaned,
        services_answered=run.services_answered,
        hosts_total=run.hosts_total,
        hosts_probeable=run.hosts_probeable,
        hosts_answered=run.hosts_answered,
        hosts_finished=run.hosts_finished,
    )


def _receipt(run: ProbeRun, log_level: int = logging.WARNING) -> list[ProbeNode]:
    """Parse a run's stored receipt, skipping any entry that does not parse.

    A malformed entry costs only itself rather than the whole read, which for the run
    list is every run beside it. The skips are logged once per run, at ``log_level``.

    :param run: The run.
    :param log_level: The level to log skipped entries at.
    :return: The receipt's host entries, in stored order.
    """
    receipt: list[ProbeNode] = []
    skipped = 0
    for entry in run.nodes:
        try:
            receipt.append(ProbeNode.model_validate(entry))
        except ValidationError:
            skipped += 1
    if skipped:
        logger.log(
            log_level,
            "OM inventory: skipped %d of %d entries in run %s's receipt -- not host "
            "records",
            skipped,
            len(run.nodes),
            run.id,
        )
    return receipt


def _failing_nodes(receipt: Iterable[ProbeNode]) -> list[ProbeRunFailingNode]:
    """Name the nodes a run's receipt records a failure on, sorted by name.

    A node whose entry recorded no name is named by its node id, so a failure is
    listed whether or not the sweep could name it.

    :param receipt: The run's parsed receipt.
    :return: The failing nodes.
    """
    failing = [
        ProbeRunFailingNode(node_id=node.node_id, name=node.host_name or node.node_id)
        for node in receipt
        if node.failed
    ]
    return sorted(failing, key=lambda node: (node.name, node.node_id))


def _run_response(run: ProbeRun, receipt: Iterable[ProbeNode]) -> ProbeRunResponse:
    """Project one run for the wire.

    :param run: The run.
    :param receipt: Its parsed receipt.
    :return: The response.
    """
    return ProbeRunResponse(
        run_id=run.id,
        status=str(run.status),
        started_at=run.started_at,
        finished_at=run.finished_at,
        counts=_counts(run),
        scope=run.scope,
        error=run.error,
        failing_nodes=_failing_nodes(receipt),
    )


@router.get("/hosts")
async def list_estate_hosts(
    session: SessionDep,
    pagination: PaginationDep,
    *,
    has_service: Annotated[
        bool | None,
        Query(
            description="True for hosts running a MongoDB service, False for those "
            "with none. Omit for all of them.",
        ),
    ] = None,
    failing: Annotated[
        bool | None,
        Query(description="Restrict to hosts that are, or are not, failing."),
    ] = None,
    executor: Annotated[
        bool | None,
        Query(
            description="True for hosts a payload can run on, False for those with "
            "no executor.",
        ),
    ] = None,
) -> PaginatedResponse[HostResponse]:
    """Return every host OM holds, each with its services.

    ``has_service=false`` is the question this table exists to answer: which machines
    carry a PMM client and no database. It is a filter rather than an endpoint of its
    own so there is one list contract to learn, and because the same list with the
    filter inverted is the ordinary estate view.

    Counts describe the *tables*, not the last run. A scoped refresh must not make the
    estate look one host wide.

    ``total`` counts every host matching the filters, not the page, so a caller can
    tell "this is the whole estate" from "this is the first twenty of it".

    :param session: The database session.
    :param pagination: The offset/limit window for the page.
    :param has_service: Filter on whether a MongoDB service is registered here.
    :param failing: Filter on whether the host is currently failing.
    :param executor: Filter on whether an executor serves it.
    :return: One page of hosts, by name, with the matching total.
    """
    clauses = OmHostManager.estate_clauses(has_service=has_service, failing=failing)

    if executor is None:
        page = await OmHostManager.list_paginated(
            session,
            *clauses,
            pagination=pagination,
            order_by=[col(OmHost.name), col(OmHost.node_id)],
        )
        hosts, total = page.items, page.total
    else:
        # executor reads observed.executor, a JSON sub-document — not something
        # worth a dialect-specific path expression for SQLite and PostgreSQL
        # each, unlike has_service and failing above. Still bounded by
        # those two when given, rather than always reading the whole table: this
        # filter is the rare, deliberate query, not the default estate browse.
        candidates = await OmHostManager.list(
            session, *clauses, order_by=[col(OmHost.name), col(OmHost.node_id)]
        )
        matching = [host for host in candidates if _executor_usable(host) is executor]
        total = len(matching)
        hosts = pagination.slice(matching)

    node_ids = [host.node_id for host in hosts]
    services = (
        await OmServiceManager.list(
            session,
            col(OmService.node_id).in_(node_ids),
            order_by=[col(OmService.name)],
        )
        if node_ids
        else []
    )
    by_node: dict[str, list[OmService]] = {}
    for service in services:
        by_node.setdefault(service.node_id, []).append(service)

    items = [_host_response(host, by_node.get(host.node_id, [])) for host in hosts]
    return PaginatedResponse(
        items=items, total=total, offset=pagination.offset, limit=pagination.limit
    )


@router.get("/hosts/{node_id}")
async def get_estate_host(node_id: str, session: SessionDep) -> HostResponse:
    """Return one host, with its services.

    :param node_id: PMM's node id.
    :param session: The database session.
    :raises HTTPNotFoundException: When OM holds no such host.
    :return: The host.
    """
    host = await get_host(session, node_id)
    if host is None:
        raise HTTPNotFoundException(detail=f"Host {node_id} not found")
    return _host_response(host, await list_services(session, node_id=node_id))


@router.get("/services")
async def list_estate_services(
    session: SessionDep,
    pagination: PaginationDep,
    node_id: Annotated[str | None, Query(description="Restrict to one host.")] = None,
    *,
    failing: Annotated[
        bool | None,
        Query(description="Restrict to services that are, or are not, failing."),
    ] = None,
) -> PaginatedResponse[ServiceResponse]:
    """Return the services OM holds, flat.

    For a consumer that works in services and would otherwise walk every host document
    to find them. ``GET /hosts/{node_id}`` already nests a host's services, so there is
    deliberately no ``/hosts/{node_id}/services``: it would be a second spelling of the
    same list, and ``?node_id=`` covers wanting them without the host.

    ``total`` counts every service matching the filters, not the page.

    :param session: The database session.
    :param pagination: The offset/limit window for the page.
    :param node_id: Restrict to one host.
    :param failing: Filter on whether the service is currently failing.
    :return: One page of services, by name, with the matching total.
    """
    clauses = []
    if node_id is not None:
        clauses.append(col(OmService.node_id) == node_id)
    if failing is not None:
        clauses.append(
            col(OmService.failing_since).is_not(None)
            if failing
            else col(OmService.failing_since).is_(None)
        )
    page = await OmServiceManager.list_paginated(
        session,
        *clauses,
        pagination=pagination,
        order_by=[col(OmService.name), col(OmService.service_id)],
    )
    return page.map_items(_service_response)


@router.get("/services/{service_id}")
async def get_estate_service(service_id: str, session: SessionDep) -> ServiceResponse:
    """Return one service, by PMM's service id.

    :param service_id: PMM's service id.
    :param session: The database session.
    :raises HTTPNotFoundException: When OM holds no such service.
    :return: The service.
    """
    service = await get_service(session, service_id)
    if service is None:
        raise HTTPNotFoundException(detail=f"Service {service_id} not found")
    return _service_response(service)


@router.delete("/hosts/{node_id}", status_code=http_status.HTTP_204_NO_CONTENT)
@require_minimum_role(UserRole.ADMIN)
async def delete_estate_host(node_id: str, session: SessionDep) -> None:
    """Forget one host, and by cascade its services.

    For rows PMM no longer has, which is not hypothetical: restarting a node's
    pmm-agent runs ``setup --force``, which *replaces* the node and mints a new id, so
    OM gains a row and keeps the old one. Nothing prunes automatically yet, and the
    alternative to this endpoint is ``psql`` against a schema an operator should never
    need to know exists.

    Deliberately not suppression. An entity PMM still knows about comes straight back
    on the next sweep, because OM's job is to describe what PMM says exists, not to
    hold an opinion about it.

    Its services go with it. That is done explicitly rather than left to the
    ``ON DELETE CASCADE`` on ``om.om_service.node_id``, because SQLite enforces no
    foreign key without a per-connection pragma PMM Extensions never sets — and SQLite is the
    shipped default. See :func:`~app.extensions.apps.om_inventory.crud.delete_host`.

    :param node_id: PMM's node id.
    :param session: The database session.
    :raises HTTPNotFoundException: When OM holds no such host.
    """
    host = await get_host(session, node_id)
    if host is None:
        raise HTTPNotFoundException(detail=f"Host {node_id} not found")
    await delete_host(session, host)


@router.delete("/services/{service_id}", status_code=http_status.HTTP_204_NO_CONTENT)
@require_minimum_role(UserRole.ADMIN)
@admit_service_principal
async def delete_estate_service(service_id: str, session: SessionDep) -> None:
    """Forget one service, leaving its host alone.

    Same contract as deleting a host: for a row PMM no longer has, and no defence
    against one it still does.

    pmm-managed calls this from an uninstall's ``uninstall_forget`` step, which runs
    in its background runner with no user behind it, so the route admits
    ``EXTENSIONS_INTERNAL_TOKEN``'s principal past the admin gate. The host route
    stays admin-only: no background work forgets a whole host.

    :param service_id: PMM's service id.
    :param session: The database session.
    :raises HTTPNotFoundException: When OM holds no such service.
    """
    service = await get_service(session, service_id)
    if service is None:
        raise HTTPNotFoundException(detail=f"Service {service_id} not found")
    await delete_service(session, service)


@router.get("/runs")
async def list_runs(
    session: SessionDep,
    # pagination-ok: bounded by `limit`, which the query applies and caps at 100.
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    since: Annotated[
        UTCDatetime | None,
        Query(
            description="Inclusive lower bound on started_at. Omit for no lower bound."
        ),
    ] = None,
    until: Annotated[
        UTCDatetime | None,
        Query(
            description="Inclusive upper bound on started_at. Omit for no upper bound."
        ),
    ] = None,
) -> list[ProbeRunResponse]:
    """Return recent sweeps, newest first.

    ``since`` / ``until`` filter on ``started_at`` before ``limit`` is applied, so
    asking for last week is last week rather than "the twenty newest, then those
    that happen to fall in the week".

    :param session: The database session.
    :param limit: How many to return.
    :param since: Inclusive lower bound on ``started_at``.
    :param until: Inclusive upper bound on ``started_at``.
    :return: The sweeps.
    """
    if since is not None and until is not None and until < since:
        raise HTTPUnprocessableEntityException(detail="until must not be before since")
    # Debug, not warning: a refreshing history rereads the same old receipts each time.
    return [
        _run_response(run, _receipt(run, logging.DEBUG))
        for run in await recent_runs(session, limit, since=since, until=until)
    ]


@router.get("/runs/{run_id}")
async def get_probe_run(run_id: UUID, session: SessionDep) -> ProbeRunDetail:
    """Return one sweep, with its per-host receipt.

    :param run_id: The sweep's id.
    :param session: The database session.
    :raises HTTPNotFoundException: When there is no such sweep.
    :return: The sweep in full.
    """
    run = await get_run(session, run_id)
    if run is None:
        raise HTTPNotFoundException(detail=f"Scan {run_id} not found")
    receipt = _receipt(run)
    return ProbeRunDetail(**_run_response(run, receipt).model_dump(), nodes=receipt)


@router.post(
    "/runs",
    status_code=http_status.HTTP_202_ACCEPTED,
)
@require_minimum_role(UserRole.ADMIN)
@admit_service_principal
async def trigger_probe(
    session: SessionDep, request: TriggerRequest | None = None
) -> ProbeRunAccepted:
    """Start a probe sweep, over the whole estate or over named hosts.

    A scoped refresh exists because the two questions are different sizes. "What does
    the estate look like" is a sweep of everything and costs a Nomad job per executor
    host — a minute and a half in this sandbox. "I just did something to this host,
    is it healthy now" should not cost that, and it is the question PMM's UI will ask
    after every action it grows.

    The scope is node ids, which is what PMM already holds, so its trigger passes them
    through untranslated — the payoff for keying these tables on PMM's own ids rather
    than minting OM ones.

    Conflict is judged **per host**, not globally. A refresh of one host has no reason
    to be blocked by a refresh of another, and blocking it would make the scoped
    trigger useless exactly when the estate is busiest. Two runs collide only when
    they would touch the same host; a full refresh collides with everything, including
    another full refresh.

    :param session: The database session.
    :param request: The optional scope. Absent, or an empty list, means everything.
    :raises HTTPServiceUnavailableException: When PMM's Operations for MongoDB
        switch has ``ENABLED`` off, or the sweep could not be queued, in which case
        its run is recorded failed.
    :raises HTTPNotFoundException: When a requested node id is not in the estate.
    :raises HTTPConflictException: When a requested host is already being refreshed.
    :return: The queued sweep.
    """
    if not om_inventory_settings.ENABLED:
        raise HTTPServiceUnavailableException(detail=SWITCHED_OFF_DETAIL)

    node_ids = list(dict.fromkeys(request.node_ids)) if request else []

    # An id OM does not hold is answered by name rather than by running a refresh
    # that would quietly do nothing. PMM Extensions' inventory copy can lag PMM's, so this is a
    # real case rather than a typo guard.
    for node_id in node_ids:
        if await get_host(session, node_id) is None:
            raise HTTPNotFoundException(detail=f"Host {node_id} not found")

    # The same check the sweep itself makes, so a caller and the schedule cannot
    # disagree about what counts as a conflict.
    blocking = await conflicting_run(
        session, node_ids, stale_after=om_inventory_settings.STALE_RUN_AFTER
    )
    if blocking is not None:
        raise HTTPConflictException(
            detail=await conflict_detail(session, blocking, node_ids)
        )

    run = await _queue_sweep(session, node_ids)
    return _accepted(run)


async def _queue_sweep(
    session: AsyncSession, node_ids: list[str], *, automatic: bool = False
) -> ProbeRun:
    """Record a sweep and hand it to Celery.

    :param session: The database session.
    :param node_ids: The hosts to sweep; empty means the whole estate.
    :param automatic: Whether the app starts it on its own, so the worker re-checks
        ``AUTO_SCAN`` before sweeping.
    :raises HTTPServiceUnavailableException: When the broker cannot take it, in which
        case the run is recorded failed.
    :return: The queued run.
    """
    run = await ProbeRunManager.save(session, ProbeRun(scope=node_ids or None))
    try:
        run_om_probe.delay(str(run.id), node_ids or None, automatic=automatic)
    except (OSError, KombuError) as exc:
        logger.exception("OM inventory: could not queue sweep %s", run.id)
        await fail_running_run(session, run.id, QUEUE_UNAVAILABLE_DETAIL)
        raise HTTPServiceUnavailableException(detail=QUEUE_UNAVAILABLE_DETAIL) from exc
    return run


def _accepted(run: ProbeRun) -> ProbeRunAccepted:
    """Return a run's acceptance, new or already recorded.

    :param run: The run to report.
    :return: The run's id, status, start and scope, as a ``202`` acceptance.
    """
    return ProbeRunAccepted(
        run_id=run.id,
        status=str(run.status),
        started_at=run.started_at,
        scope=run.scope,
    )


def _operation_uuid(operation_id: str | None) -> UUID | None:
    """Read a scan request's operation id as a UUID for the run's trace link.

    The operation id arrives as an opaque string; a value that is not a UUID is left
    off the run rather than failing the request, since ``requested_by_operation`` is a
    trace link and the idempotency key already identifies the request.

    :param operation_id: The scan request's operation id, or ``None``.
    :return: The id as a UUID, or ``None`` when it is absent or not a UUID.
    """
    if operation_id is None:
        return None
    try:
        return UUID(operation_id)
    except ValueError:
        return None


async def _record_scan(session: AsyncSession, body: ScanWrite) -> tuple[ProbeRun, bool]:
    """Record a scan request's run, or find the one a request under its key recorded.

    ``updated_at`` stays unset until a worker starts the scan, so a queued one is given
    the wait for a worker rather than the lease of a started run.

    :param session: The database session.
    :param body: The scan request.
    :raises HTTPConflictException: When the write is refused for anything but the key.
    :return: The run, and whether this call recorded it.
    """
    try:
        run = await ProbeRunManager.save(
            session,
            ProbeRun(
                profile=body.profile,
                idempotency_key=body.idempotency_key,
                requested_by_operation=_operation_uuid(body.operation_id),
                subjects=[subject.model_dump(mode="json") for subject in body.subjects],
            ),
        )
    except HTTPConflictException:
        # A request under the same key won the unique index between the caller's read
        # and this write; return the run it recorded rather than a conflict.
        won = await run_by_idempotency_key(session, body.idempotency_key)
        if won is None:
            raise
        return won, False
    return run, True


async def _record_scan_unless_open(
    session: AsyncSession, body: ScanWrite
) -> tuple[ProbeRun, bool]:
    """Record a scan request's run, unless :func:`scan_refusal` says to skip it.

    The check and the write run under one advisory lock on PostgreSQL, so two requests
    arriving together cannot both find nothing open. The one that finds the lock taken
    is refused. A repeat of a recorded request is given its run in either case, since
    that run may have been recorded after the caller looked for it.

    :param session: The database session.
    :param body: The scan request.
    :raises HTTPConflictException: When the scan is skipped.
    :raises sqlalchemy.exc.SQLAlchemyError: When the lock connection cannot be opened.
    :return: The run, and whether this call recorded it.
    """
    async with try_pg_advisory_xact_lock(session, SCAN_LOCK_NAMESPACE, 0) as alone:
        existing = await run_by_idempotency_key(session, body.idempotency_key)
        if existing is not None:
            return existing, False
        if not alone:
            raise HTTPConflictException(detail="Another scan is being requested")
        refusal = await scan_refusal(
            session,
            body.profile,
            {subject.subject_key for subject in body.subjects},
            workers=celery.conf.worker_concurrency or os.cpu_count() or 1,
            stale_after=om_inventory_settings.STALE_RUN_AFTER,
            probe_timeout=timedelta(seconds=om_inventory_settings.TASK_TIMEOUT),
            probes_at_once=om_inventory_settings.MAX_CONCURRENT_PROBES,
        )
        if refusal is not None:
            raise HTTPConflictException(detail=refusal)
        return await _record_scan(session, body)


@router.post("/scans", status_code=http_status.HTTP_202_ACCEPTED)
@require_minimum_role(UserRole.ADMIN)
@admit_service_principal
async def request_scan(body: ScanWrite, session: SessionDep) -> ProbeRunAccepted:
    """Request a scan of one subject, fulfilling once per idempotency key.

    pmm-managed posts here to have om_inventory scan a managed cluster on the settings
    cadence, or an operation's subject before a step runs. A repeat carrying the same
    idempotency key finds the run already recorded under it rather than starting a
    second, so a retried request fulfils once; the unique key settles a race between
    two requests arriving together. The cadence asks under a fresh key each time, so it
    sets ``skip_if_open``: its scan is then refused, not queued, behind an open one.
    Admins act in Operations for MongoDB, so the route is admin-gated, and it also
    admits the service principal, which is how the scheduler and the driver call it.

    Answered with ``202``: a scan dispatches host work and is never performed on the
    request path. The subjects the scan collects on are persisted with the run so
    :func:`run_scan` reads them back off the row; an empty list terminates the run
    with nothing scanned.

    :param body: The scan request: its profile, idempotency key, subject and the
        members the subject resolves to.
    :param session: The database session.
    :raises HTTPServiceUnavailableException: When ``ENABLED`` is off, or the scan
        could not be queued, in which case its run is recorded failed.
    :raises HTTPConflictException: When ``skip_if_open`` is set and the scan is
        skipped, in which case nothing is recorded.
    :raises sqlalchemy.exc.SQLAlchemyError: When ``skip_if_open`` is set and its lock
        connection cannot be opened.
    :return: The queued, or already-recorded, scan run.
    """
    if not om_inventory_settings.ENABLED:
        raise HTTPServiceUnavailableException(detail=SWITCHED_OFF_DETAIL)

    existing = await run_by_idempotency_key(session, body.idempotency_key)
    if existing is not None:
        return _accepted(existing)

    record = _record_scan_unless_open if body.skip_if_open else _record_scan
    run, recorded = await record(session, body)
    if not recorded:
        return _accepted(run)

    try:
        run_om_scan.delay(str(run.id))
    except (OSError, KombuError) as exc:
        logger.exception("OM inventory: could not queue scan %s", run.id)
        await fail_running_run(session, run.id, QUEUE_UNAVAILABLE_DETAIL)
        raise HTTPServiceUnavailableException(detail=QUEUE_UNAVAILABLE_DETAIL) from exc
    return _accepted(run)


@router.get("/observations/{subject_key}")
async def get_subject_observation(
    subject_key: str,
    session: SessionDep,
    subject_kind: Annotated[
        ObservationSubjectKind,
        Query(description="What the subject key names."),
    ],
    profile: Annotated[
        ScanProfile,
        Query(description="The scan profile the facts were collected under."),
    ],
) -> ObservationResponse:
    """Return a subject's current facts, and when they were collected.

    The contract pmm-managed's start gate reads: it recomputes its report digest from
    these facts and drops any older than the fact's declared max age, so a subject no
    scan has reported must read as absent. The facts are secret-free, dropped on the
    host before they were stored.

    :param subject_key: The opaque key pmm-managed sent with the scan request.
    :param session: The database session.
    :param subject_kind: What ``subject_key`` names.
    :param profile: The scan profile the facts were collected under.
    :raises HTTPNotFoundException: When no scan has reported the subject, which
        pmm-managed reads as absent rather than an error.
    :return: The subject's facts and their collection time.
    """
    observation = await get_observation(session, subject_kind, subject_key, profile)
    if observation is None:
        raise HTTPNotFoundException(
            detail=f"No {profile.value} observation for {subject_key}"
        )
    return ObservationResponse(
        facts=observation.facts, collected_at=observation.collected_at
    )


@router.get("/config")
# pagination-ok: one row per hot field on OmInventorySettings, so the cardinality is
# the class's field count and cannot grow with the estate.
async def get_config(session: SessionDep) -> list[SettingResponse]:
    """Return this app's configuration: every field, its value and its origin.

    Served here as well as on ``/api/extensions/admin/settings`` because that router
    is admin-gated for reads too, and every PMM role may see this configuration.
    Changing it stays admin-only, on that router.

    Every field is listed, not only the overridden ones, and each row carries
    whether an override is stored and, in ``override_ignored_reason``, the
    cross-field rule that keeps a stored one from applying - so "why is it
    sweeping every 10 minutes" is answerable without also reading the
    deployment's YAML.

    :param session: The database session.
    :return: One row per configuration field.
    """
    return await collect_class_setting_responses(
        session=session,
        setting_class=OmInventorySettings.__name__,
        settings_cls=OmInventorySettings,
        proxy=om_inventory_settings,  # ty: ignore[invalid-argument-type]
    )


@router.put("/enabled")
async def set_enabled(
    request: Request,
    body: EnabledWrite,
    session: SessionDep,
    actor: Annotated[BaseUser, IsServicePrincipalDep],
) -> SettingResponse:
    """Follow PMM's Operations for MongoDB switch.

    pmm-managed calls this at startup, whenever the switch changes, and whenever it
    finds ``ENABLED`` differing from the switch, with no user behind the call, so only
    the service principal may use it; a person changes this app's configuration
    through ``/api/extensions/admin/settings`` instead.

    It flips ``ENABLED`` independently of ``SCHEDULE``, so the configured cadence
    survives the switch being turned off and back on. The change lands without a
    restart, the same way an admin's change on the settings router does.

    With ``scan``, a write of ``true`` also sweeps the whole estate at once, even if
    ``ENABLED`` was already on, so it need not wait out a ``SCHEDULE`` interval,
    unless another sweep is in flight or ``AUTO_SCAN`` is off: an admin who stopped
    automatic scans should not get one from a restart. pmm-managed asks for it when
    it starts and when the switch turns on, repeating the request until a write
    lands, but never when it only corrects ``ENABLED``, so a correction starts no
    sweep. A sweep that cannot be started does not fail the switch, which has
    already landed.

    :param request: The incoming request; its ``app.state`` carries the rebind
        callbacks fired for ``ENABLED``.
    :param body: The switch's new state, and whether to sweep with it.
    :param session: The database session.
    :param actor: The service principal, recorded on the row written.
    :return: The ``ENABLED`` row as written.
    """
    (row,) = await apply_class_overrides(
        request=request,
        session=session,
        setting_class=OmInventorySettings.__name__,
        settings_cls=OmInventorySettings,
        proxy=om_inventory_settings,  # ty: ignore[invalid-argument-type]
        body=SettingsPatch({"ENABLED": body.enabled}),
        actor=actor.username,
    )
    if body.enabled and body.scan and om_inventory_settings.AUTO_SCAN:
        try:
            blocking = await conflicting_run(
                session, [], stale_after=om_inventory_settings.STALE_RUN_AFTER
            )
            if blocking is None:
                await _queue_sweep(session, [], automatic=True)
        except HTTPServiceUnavailableException:
            pass
        except Exception:
            logger.exception("OM inventory: could not start the switch-on sweep")
    return row
