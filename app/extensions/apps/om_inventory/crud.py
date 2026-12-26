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

"""Define reads and writes for the Operations Inventory tables.

The entity upserts here are where the freshness lifecycle ``ObservedEntity``
describes actually lives, and they are written attribute by attribute on purpose.
Nothing in these tables is user-writable *yet*; the moment one field is — an
assigned name, a label, a suppression flag — a blanket "update every column" upsert
wipes it on the next sweep, and the test that catches that has to exist before the
field does, not after.
"""

import math
from collections.abc import Collection, Mapping
from datetime import datetime, timedelta
from typing import Any, Final
from uuid import UUID

from sqlalchemy import and_, case, ColumnElement, literal, or_
from sqlmodel import col, delete, select, update
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.db.crud import BaseSQLModelManager
from app.core.utils.date_time import make_datetime_utc, utc_now
from app.extensions.apps.om_inventory.models import (
    ObservationSubjectKind,
    ObservedEntity,
    OmHost,
    OmObservation,
    OmService,
    ProbeRun,
    ProbeRunStatus,
    ScanFailure,
    ScanProfile,
)

RUN_LEASE = timedelta(minutes=2)
"""How long a started run may go without a write before it is presumed dead."""

START_WAIT = timedelta(minutes=15)
"""How long a run may wait for a worker to start it. Longer than :data:`RUN_LEASE`,
because its message waits out a restart of the worker alone, and a busy worker."""

INTERRUPTED_DETAIL = (
    "interrupted: the scan stopped reporting, most likely because PMM Extensions or "
    "PMM Server restarted"
)
"""Why :func:`fail_expired_runs` failed a started run whose lease ran out."""

NOT_STARTED_DETAIL = (
    f"not started: no worker took the scan within "
    f"{int(START_WAIT.total_seconds()) // 60} minutes"
)
"""Why :func:`fail_expired_runs` failed a run no worker started."""

SCAN_LOCK_NAMESPACE: Final = 0x4F4D5343
"""The advisory-lock space of requests that skip while a scan is open."""

SPARE_WORKERS = 3
"""Workers :func:`scan_refusal` leaves to other work: the monitored sweep, a scan that
does not yield, and the syncs that record a finished probe, without which no scan ends."""


def scan_time_limit(
    hosts: int, *, probe_timeout: timedelta, probes_at_once: int
) -> timedelta:
    """Return how old a scan of so many hosts may be before it is presumed stuck.

    It covers the wait for a worker and twice the time the probes take when every one of
    them runs into its timeout.

    :param hosts: How many hosts the scan probes.
    :param probe_timeout: How long one host's probe may take.
    :param probes_at_once: How many hosts are probed at once.
    :return: The age, measured from the request.
    """
    return START_WAIT + 2 * math.ceil(hosts / probes_at_once) * probe_timeout


def stuck_detail(stale_after: timedelta) -> str:
    """Say why a run older than ``stale_after`` was failed.

    :param stale_after: The age the run reached.
    :return: The failure detail.
    """
    seconds = int(stale_after.total_seconds())
    count, unit = next(
        (seconds // size, unit)
        for size, unit in ((3600, "hour"), (60, "minute"), (1, "second"))
        if seconds % size == 0
    )
    plural = "" if count == 1 else "s"
    return f"stuck: the scan did not finish within {count} {unit}{plural}"


class ProbeRunManager(BaseSQLModelManager):
    """Manage :class:`ProbeRun` CRUD operations.

    :cvar Model: The SQLModel class this manager is responsible for.
    """

    Model = ProbeRun

    @classmethod
    async def update_running(
        cls,
        session: AsyncSession,
        run_id: UUID,
        values: Mapping[str, Any],
        *still: ColumnElement[bool],
    ) -> bool:
        """Write a run, unless it already reached a terminal status or no longer matches.

        :param session: The database session.
        :param run_id: The run to write.
        :param values: The columns to write.
        :param still: Further conditions the run must still meet, checked in the update.
        :return: Whether the run was written.
        """
        # Not ``update_where``: its session sync evaluates the conditions in Python,
        # where SQLite's naive timestamps do not compare with an aware datetime, and
        # it would also update a loaded copy of a row the update did not match.
        result = await cls._exec(
            session,
            update(ProbeRun)
            .where(
                col(ProbeRun.id) == run_id,
                col(ProbeRun.status) == ProbeRunStatus.RUNNING,
                *still,
            )
            .values(**values)
            .returning(col(ProbeRun.id))
            .execution_options(synchronize_session="fetch"),
        )
        written = result.scalars().all()
        await session.commit()
        return bool(written)

    @classmethod
    async def fail_running(
        cls,
        session: AsyncSession,
        run_id: UUID,
        error: str,
        *still: ColumnElement[bool],
    ) -> bool:
        """Fail a run, unless it already reached a terminal status or no longer matches.

        :param session: The database session.
        :param run_id: The run to fail.
        :param error: The failure detail.
        :param still: Further conditions the run must still meet, checked in the update.
        :return: Whether the run was failed.
        """
        return await cls.update_running(
            session,
            run_id,
            {"status": ProbeRunStatus.FAILED, "finished_at": utc_now(), "error": error},
            *still,
        )


class OmHostManager(BaseSQLModelManager):
    """Manage :class:`OmHost` CRUD operations, including paginated estate reads.

    Neither ``OmHost`` nor ``OmService`` extends ``BaseSQLModel``, so the base
    manager's ``created_at``-descending fallback ordering does not apply to them —
    every call here has to pass its own ``order_by``.

    :cvar Model: The SQLModel class this manager is responsible for.
    """

    Model = OmHost

    @staticmethod
    # pagination-ok: SQLAlchemy WHERE clauses, at most one per optional filter,
    # consumed by the caller's own paginated query rather than returned to a client.
    def estate_clauses(*, has_service: bool | None, failing: bool | None) -> list[Any]:
        """Return the ``WHERE`` clauses for the estate list's optional filters.

        Not ``executor``: that filter reads ``observed.executor``, a JSON
        sub-document not worth a dialect-specific path expression for SQLite and
        PostgreSQL each, so it stays a post-query pass over already-fetched rows
        in the route rather than a clause here.

        :param has_service: Filter on whether a MongoDB service is registered,
            or ``None`` for no filter.
        :param failing: Filter on whether the host is currently failing, or
            ``None`` for no filter.
        :return: The clauses, empty when both filters are unset.
        """
        clauses: list[Any] = []
        if has_service is not None:
            exists_clause = has_service_clause()
            clauses.append(exists_clause if has_service else ~exists_clause)
        if failing is not None:
            clauses.append(
                col(OmHost.failing_since).is_not(None)
                if failing
                else col(OmHost.failing_since).is_(None)
            )
        return clauses


class OmServiceManager(BaseSQLModelManager):
    """Manage :class:`OmService` CRUD operations, including paginated estate reads.

    :cvar Model: The SQLModel class this manager is responsible for.
    """

    Model = OmService


class OmObservationManager(BaseSQLModelManager):
    """Manage :class:`OmObservation` CRUD operations.

    :cvar Model: The SQLModel class this manager is responsible for.
    """

    Model = OmObservation


def has_service_clause() -> Any:
    """Return the correlated ``EXISTS`` clause for "this host has a service row".

    A plain FK-existence check, not a JSON one — portable across every dialect OM
    runs on, unlike the ``executor`` filter this deliberately does not join:
    :func:`~app.extensions.apps.om_inventory.api_routes._executor_usable` reads
    ``observed.executor``, and pushing *that* into SQL would mean a dialect-specific
    JSON path expression for SQLite and PostgreSQL each.

    :return: A boolean SQL expression, true for a host with at least one service row.
    """
    return (
        select(literal(1)).where(col(OmService.node_id) == col(OmHost.node_id)).exists()
    )


def _apply_attempt(
    entity: ObservedEntity,
    *,
    observed: dict[str, Any] | None,
    error: str | None,
    run_id: UUID | None,
    error_code: ScanFailure | None = None,
) -> None:
    """Fold one attempt's outcome into an entity's freshness columns.

    Shared by both tables so they cannot drift apart, and the four rules it enforces
    are each cheap here and expensive to discover later:

    * ``failing_since`` is only set when it is unset. Overwriting it on every failure
      turns "since" into "most recent failure", so the duration is always about one
      schedule interval and the column stops being worth reading.
    * A failure does **not** replace ``observed``. The last known good document stays,
      with its own ``collected_at``, because what a host was running when it was last
      reachable is exactly what is wanted while it is not. :func:`upsert_service`
      merges in only what the failed attempt read off the host, and its status.
    * ``last_attempt_at`` moves on every attempt, ``last_success_at`` only on success.
      The gap between them is the answer to "how stale is this".
    * The caller decides what counts as an attempt. An entity a run did not target
      must never reach this function, or a single-host refresh marks the rest of the
      estate failed.

    :param entity: The row to update, already loaded.
    :param observed: The collected document on success; ``None`` on failure.
    :param error: The failure detail; ``None`` on success.
    :param run_id: The run this attempt belongs to.
    :param error_code: What kind of failure it is; ``None`` on success.
    """
    now = utc_now()
    entity.last_attempt_at = now
    entity.last_run_id = run_id
    entity.updated_at = now

    if observed is not None:
        entity.observed = observed
        entity.last_success_at = now
        entity.failing_since = None
        entity.consecutive_failures = 0
        entity.last_error = None
        entity.last_error_code = None
        return

    entity.failing_since = entity.failing_since or now
    entity.consecutive_failures += 1
    entity.last_error = error
    entity.last_error_code = error_code


async def upsert_host(
    session: AsyncSession,
    *,
    node_id: str,
    name: str,
    address: str | None,
    executor_host: str | None,
    observed: dict[str, Any] | None = None,
    executor: dict[str, Any] | None = None,
    error: str | None = None,
    error_code: ScanFailure | None = None,
    run_id: UUID | None = None,
    attempted: bool = True,
) -> OmHost:
    """Record one host, and optionally one attempt against it.

    Written whether or not any MongoDB was found on the host: that is what makes
    "which hosts have no database" a query rather than an absence, and it is the only
    way a host that has never run one appears at all.

    ``attempted`` is the difference between *seeing* an entity and *probing* it, and
    conflating the two is how a sweep starts lying. A host with no executor is seen
    every sweep and probed by none of them: its identity and its ``executor_host``
    are refreshed, and its attempt columns are left exactly where they were, so
    "unreachable for three days" stays readable and does not silently become
    "unreachable since the last sweep".

    :param session: The database session.
    :param node_id: PMM's node id.
    :param name: The node's registered name.
    :param address: The node's registered address.
    :param executor_host: The Nomad client serving it, or ``None``.
    :param observed: The collected document, or ``None`` when the attempt failed.
    :param executor: What the executor backend says about this host. Written on every
        sweep regardless of ``attempted``, because PMM Extensions knows it without running
        anything — and the hosts it cannot run anything on are exactly the ones whose
        document would otherwise be empty with no explanation for it.
    :param error: The failure detail.
    :param error_code: What kind of failure it is.
    :param run_id: The run this attempt belongs to.
    :param attempted: Whether this run actually probed the host.
    :return: The stored row.
    """
    host = await OmHostManager.first(session, node_id=node_id)
    if host is None:
        host = OmHost(node_id=node_id, name=name)
        # Staged, not OmHostManager.create(): every host and service in a sweep
        # commits together in service.py's persist_estate, and the manager's
        # create()/save() would each commit on their own.
        session.add(host)

    # Identity attributes are owned by inventory and refreshed every time the host is
    # seen: a node that was renamed or readdressed should not keep reading as the old
    # one, and whether it currently has an executor is exactly the kind of thing a
    # reader needs even when nothing was run on it.
    host.name = name
    host.address = address
    host.executor_host = executor_host
    host.updated_at = utc_now()

    if attempted:
        _apply_attempt(
            host,
            observed=observed,
            error=error,
            run_id=run_id,
            error_code=error_code,
        )

    # After the attempt, not before: a successful probe replaces ``observed``
    # wholesale, which would drop these on exactly the hosts that did answer.
    if executor is not None:
        host.observed = {**(host.observed or {}), "executor": executor}
    return host


async def upsert_service(
    session: AsyncSession,
    *,
    service_id: str,
    node_id: str,
    name: str | None,
    port: int | None,
    role: str | None,
    observed: dict[str, Any] | None = None,
    error: str | None = None,
    error_code: ScanFailure | None = None,
    process_facts: dict[str, Any] | None = None,
    run_id: UUID | None = None,
    attempted: bool = True,
) -> OmService:
    """Record one MongoDB service PMM has registered, and optionally one attempt.

    Every service PMM knows gets a row, including one whose host has no executor and
    could not be probed. Omitting those would report a healthier estate than exists —
    the PoC measured 17 of 18 services unreachable in a single run, and a listing that
    showed one service would have been worse than useless.

    ``role`` is only written when the probe determined one — a failed attempt must
    not blank out what the last good one saw, for the same reason it must not blank
    out ``observed``.

    What a failed attempt did read off the host is not discarded with the rest, nor is
    its status: a stopped mongod must stop reading as running, and as probed ``ok``,
    even while its database facts stay those of the last scan that could query it.
    ``collected_at`` stays the time of that scan, the one the database facts are from.

    :param session: The database session.
    :param service_id: PMM's service id.
    :param node_id: The host it runs on; its ``om.om_host`` row must exist.
    :param name: The service name.
    :param port: The port it listens on.
    :param role: The observed role, or ``None`` when this attempt did not see one.
    :param observed: The collected document, or ``None`` when the attempt failed.
    :param error: The failure detail.
    :param error_code: What kind of failure it is.
    :param process_facts: What a failed attempt refreshes: its probe status and what
        it saw of the binary and the process, merged into the stored ``observed``. A
        ``None`` value removes that key. Ignored unless the attempt failed, and while
        nothing is stored, since there are no database facts to keep.
    :param run_id: The run this attempt belongs to.
    :param attempted: Whether this run actually probed the service.
    :return: The stored row.
    """
    service = await OmServiceManager.first(session, service_id=service_id)
    if service is None:
        service = OmService(service_id=service_id, node_id=node_id)
        # Staged, not OmServiceManager.create(): see the matching comment in
        # upsert_host.
        session.add(service)

    service.node_id = node_id
    service.name = name
    service.port = port
    service.updated_at = utc_now()
    if role is not None:
        service.role = role

    if attempted:
        _apply_attempt(
            service,
            observed=observed,
            error=error,
            run_id=run_id,
            error_code=error_code,
        )

    # Only a failed attempt merges: success has just replaced ``observed``, and an
    # unattempted service read nothing off the host.
    if (
        attempted
        and observed is None
        and process_facts is not None
        and service.observed
    ):
        merged = {**service.observed, **process_facts}
        service.observed = {
            key: value for key, value in merged.items() if value is not None
        }
    return service


async def get_host(session: AsyncSession, node_id: str) -> OmHost | None:
    """Return one host by PMM's node id.

    :param session: The database session.
    :param node_id: PMM's node id.
    :return: The host, or ``None``.
    """
    return await OmHostManager.first(session, node_id=node_id)


async def get_service(session: AsyncSession, service_id: str) -> OmService | None:
    """Return one service by PMM's service id.

    :param session: The database session.
    :param service_id: PMM's service id.
    :return: The service, or ``None``.
    """
    return await OmServiceManager.first(session, service_id=service_id)


async def get_observation(
    session: AsyncSession,
    subject_kind: ObservationSubjectKind,
    subject_key: str,
    profile: ScanProfile,
) -> OmObservation | None:
    """Return the current observation for a subject under a profile.

    :param session: The database session.
    :param subject_kind: What ``subject_key`` names.
    :param subject_key: The opaque key pmm-managed sent with the scan request.
    :param profile: The scan profile the facts were collected under.
    :return: The observation, or ``None`` when no scan has reported the subject.
    """
    return await OmObservationManager.first(
        session,
        subject_kind=subject_kind,
        subject_key=subject_key,
        profile=profile,
    )


async def run_by_idempotency_key(
    session: AsyncSession, idempotency_key: str
) -> ProbeRun | None:
    """Return the scan run already recorded under an idempotency key.

    :param session: The database session.
    :param idempotency_key: The key a scan request carried.
    :return: The run fulfilling the key, or ``None`` when none has.
    """
    return await ProbeRunManager.first(session, idempotency_key=idempotency_key)


async def delete_host(session: AsyncSession, host: OmHost) -> None:
    """Delete one host row and the services on it.

    The services are deleted **here**, not left to ``ON DELETE CASCADE``, even though
    the constraint says cascade. SQLite enforces no foreign key unless
    ``PRAGMA foreign_keys=ON`` is set per connection, PMM Extensions sets it nowhere, and SQLite
    is the shipped default in ``settings.yaml`` — so on a default deployment the
    cascade is decoration and deleting a host would leave service rows pointing at a
    host that no longer exists.

    The constraint stays as the backstop it is on PostgreSQL. What changes is that the
    *promise* — "forgetting a host forgets what was on it" — no longer depends on
    which database someone configured.

    :param session: The database session.
    :param host: The row to delete.
    """
    for service in await list_services(session, node_id=host.node_id):
        # Staged, not OmServiceManager.delete(): it commits per call, which
        # would split "forget a host" into N+1 transactions instead of one.
        await session.delete(service)
    await OmHostManager.delete(session, host)


async def delete_service(session: AsyncSession, service: OmService) -> None:
    """Delete one service row, leaving its host alone.

    :param session: The database session.
    :param service: The row to delete.
    """
    await OmServiceManager.delete(session, service)


async def prune_services(
    session: AsyncSession,
    node_ids: Collection[str],
    keep_service_ids: Collection[str],
) -> int:
    """Stage deletion of the swept hosts' service rows that the sweep no longer enumerated.

    A sweep enumerates services from the inventory PMM still holds, so a service PMM has
    retired drops out; its ``om_service`` row would otherwise linger forever, since a
    sweep only ever upserts what it sees. Restricted to ``node_ids`` so a sweep of one
    host never drops another's rows, and staged like :func:`delete_host` so the caller's
    sweep stays one transaction.

    :param session: The database session.
    :param node_ids: The hosts the sweep enumerated.
    :param keep_service_ids: The service ids the sweep enumerated on those hosts.
    :return: How many rows were staged for deletion.
    """
    if not node_ids:
        return 0
    keep = set(keep_service_ids)
    candidates = await OmServiceManager.list(
        session, col(OmService.node_id).in_(node_ids)
    )
    stale = [service for service in candidates if service.service_id not in keep]
    for service in stale:
        # Staged, not OmServiceManager.delete(): see the matching comment in delete_host.
        await session.delete(service)
    return len(stale)


async def list_hosts(session: AsyncSession) -> list[OmHost]:
    """Return every host row, by name.

    :param session: The database session.
    :return: The hosts.
    """
    return await OmHostManager.list(session, order_by=[col(OmHost.name)])


async def list_services(
    session: AsyncSession, node_id: str | None = None
) -> list[OmService]:
    """Return service rows, optionally for one host.

    :param session: The database session.
    :param node_id: Restrict to this host when given.
    :return: The services.
    """
    return await OmServiceManager.list(
        session, order_by=[col(OmService.name)], node_id=node_id
    )


async def recent_runs(
    session: AsyncSession,
    limit: int = 20,
    *,
    since: datetime | None = None,
    until: datetime | None = None,
) -> list[ProbeRun]:
    """Return the most recent runs, newest first.

    ``since`` / ``until`` bound ``started_at`` *before* ``limit`` is applied, so a
    week window of twenty-one runs is twenty-one runs rather than "the twenty newest
    overall, then those that happen to fall in the week".

    :param session: The database session.
    :param limit: How many to return.
    :param since: Inclusive lower bound on ``started_at``.
    :param until: Inclusive upper bound on ``started_at``.
    :return: The runs.
    """
    statement = select(ProbeRun).order_by(col(ProbeRun.started_at).desc())
    if since is not None:
        statement = statement.where(col(ProbeRun.started_at) >= since)
    if until is not None:
        statement = statement.where(col(ProbeRun.started_at) <= until)
    result = await session.exec(statement.limit(limit))
    return list(result.all())


async def get_run(session: AsyncSession, run_id: UUID) -> ProbeRun | None:
    """Return one run.

    :param session: The database session.
    :param run_id: The run's id.
    :return: The run, or ``None``.
    """
    return await session.get(ProbeRun, run_id)


async def running_runs(session: AsyncSession) -> list[ProbeRun]:
    """Return every sweep currently in flight, newest first.

    All of them, not the newest, because the conflict question is per host once a
    refresh can be scoped: two runs over different hosts are not in conflict, and
    answering that needs each one's scope.

    :param session: The database session.
    :return: The running runs.
    """
    result = await session.exec(
        select(ProbeRun)
        .where(ProbeRun.status == ProbeRunStatus.RUNNING)
        .order_by(col(ProbeRun.started_at).desc())
    )
    return list(result.all())


async def prune_runs(session: AsyncSession, keep: int) -> int:
    """Delete all but the newest ``keep`` runs, never one still in flight.

    ``ProbeRun`` is a receipt, not a copy of the estate — what the probe found
    lives on ``OmHost``/``OmService`` instead — but its ``nodes`` column still
    carries one record per host per sweep, so the table grows every run and
    needs bounding here rather than by an operator.

    ``RUNNING`` is excluded regardless of age. Retention is by ``started_at``, and a
    long sweep is by definition the oldest row while it runs: enough newer rows — a
    burst of scoped refreshes, or the ``SKIPPED`` rows a schedule collision leaves
    behind — and the pruner deletes a row out from under the worker that owns it,
    which then raises in ``finalise`` on a run that no longer exists. A row nothing
    has finished writing is not history yet.

    A run still named by a current observation is kept too: ``OmObservation.scan_id``
    cascades on delete, so pruning the run that last wrote a member's observation
    would delete the observation with it, leaving the member with no facts and no
    replacement. A later scan rewrites the observation under its own run, which frees
    the old one to be pruned.

    :param session: The database session.
    :param keep: How many runs to keep.
    :return: The number deleted.
    """
    survivors = (
        select(ProbeRun.id).order_by(col(ProbeRun.started_at).desc()).limit(keep)
    )
    referenced = select(OmObservation.scan_id)
    result = await session.exec(
        delete(ProbeRun).where(  # type: ignore[call-overload]
            col(ProbeRun.id).not_in(survivors),
            col(ProbeRun.status) != ProbeRunStatus.RUNNING,
            col(ProbeRun.id).not_in(referenced),
        )
    )
    await session.commit()
    return int(result.rowcount or 0)


async def touch_run(session: AsyncSession, run_id: UUID, **counts: int) -> bool:
    """Record that a running run's sweep is alive, for :func:`fail_expired_runs`.

    ``updated_at`` is stamped here rather than by the column's ``now()``: the lease
    reads it against this process's clock, not the database's.

    :param session: The database session.
    :param run_id: The run.
    :param counts: Host counts to store with it.
    :return: Whether the run is still running, and so still this sweep's.
    """
    return await ProbeRunManager.update_running(
        session, run_id, {"updated_at": utc_now(), **counts}
    )


fail_running_run = ProbeRunManager.fail_running


async def skip_running_run(session: AsyncSession, run_id: UUID, error: str) -> bool:
    """Record a run as skipped, unless it already reached a terminal status.

    :param session: The database session.
    :param run_id: The run to skip.
    :param error: Why it was skipped.
    :return: Whether the run was skipped.
    """
    return await ProbeRunManager.update_running(
        session,
        run_id,
        {"status": ProbeRunStatus.SKIPPED, "finished_at": utc_now(), "error": error},
    )


async def fail_expired_runs(
    session: AsyncSession,
    now: datetime,
    stale_after: timedelta,
    *only: ColumnElement[bool],
) -> None:
    """Fail every running run that was lost, or that runs for too long.

    A started run is lost after :data:`RUN_LEASE` without a write, one no worker started
    after :data:`START_WAIT`, and any run after ``stale_after``, however alive. A last
    write, or the creation of a run no worker started, more than :data:`RUN_LEASE` ahead
    of ``now`` counts as lost too: the clock was set back, and the run would otherwise
    hold its work until the clock catches up. A start ahead does not, because a live
    sweep renews only its last write.

    One statement, so a run its heartbeat or a worker renews first keeps running, and
    thousands of runs left behind cost one write.

    :param session: The database session.
    :param now: The time silence and age are measured to.
    :param stale_after: How old a run may be before it is failed however alive.
    :param only: Conditions that narrow the runs checked.
    """
    ahead = now + RUN_LEASE
    created, updated, started = (
        col(ProbeRun.created_at),
        col(ProbeRun.updated_at),
        col(ProbeRun.started_at),
    )
    not_started = and_(
        updated.is_(None), or_(created <= now - START_WAIT, created > ahead)
    )
    silent = or_(updated <= now - RUN_LEASE, updated > ahead)
    stuck = started <= now - stale_after
    await session.exec(
        update(ProbeRun)
        .where(
            col(ProbeRun.status) == ProbeRunStatus.RUNNING,
            or_(not_started, silent, stuck),
            *only,
        )
        .values(
            status=ProbeRunStatus.FAILED,
            finished_at=now,
            error=case(
                (not_started, NOT_STARTED_DETAIL),
                (silent, INTERRUPTED_DETAIL),
                else_=stuck_detail(stale_after),
            ),
        )
        .execution_options(synchronize_session="fetch")
    )
    await session.commit()


async def scan_refusal(
    session: AsyncSession,
    profile: ScanProfile,
    subject_keys: Collection[str],
    *,
    workers: int,
    stale_after: timedelta,
    probe_timeout: timedelta,
    probes_at_once: int,
) -> str | None:
    """Say why a scan that yields to open ones must not start now, if it must not.

    It yields to an open scan of its own profile that shares a subject, to the scans of
    its profile once they hold all but :data:`SPARE_WORKERS` of the workers, and to open
    runs of any profile once they hold all but one. With nothing open it always starts,
    however few workers there are. A lost run is failed first, not counted, and so is a
    scan of its profile older than :func:`scan_time_limit`, however alive: one that hangs
    would otherwise hold back every other scan of the profile until ``stale_after``.

    Only the asking scan is held back: scans that do not yield can still take every
    worker together, and the syncs then wait until one of them ends.

    A run no worker started counts for :data:`START_WAIT`, because nothing tells one
    that still waits from one whose message was lost with the broker.

    :param session: The database session.
    :param profile: The asking scan's profile.
    :param subject_keys: The keys of the subjects it would collect on.
    :param workers: How many tasks the Celery worker runs at once.
    :param stale_after: How old an open run may be before it is presumed dead.
    :param probe_timeout: How long one host's probe may take.
    :param probes_at_once: How many hosts a scan probes at once.
    :return: The reason, or ``None`` when the scan may start.
    """
    now = utc_now()
    await fail_expired_runs(session, now, stale_after)
    open_runs: list[ProbeRun] = []
    for run in await running_runs(session):
        limit = scan_time_limit(
            len({subject["host"] for subject in run.subjects}),
            probe_timeout=probe_timeout,
            probes_at_once=probes_at_once,
        )
        if run.profile == profile and now - make_datetime_utc(run.started_at) >= limit:
            await fail_running_run(session, run.id, stuck_detail(limit))
        else:
            open_runs.append(run)
    of_profile = [run for run in open_runs if run.profile == profile]
    if any(
        subject["subject_key"] in subject_keys
        for run in of_profile
        for subject in run.subjects
    ):
        return "A scan of the same subject is still open"
    if len(of_profile) >= max(1, workers - SPARE_WORKERS) or len(open_runs) >= max(
        1, workers - 1
    ):
        return f"{len(open_runs)} scans are open, which leaves too few workers"
    return None


async def conflicting_run(
    session: AsyncSession,
    node_ids: list[str] | None,
    *,
    profile: ScanProfile = ScanProfile.MONITORED,
    exclude: UUID | None = None,
    stale_after: timedelta,
) -> ProbeRun | None:
    """Return the in-flight run of this profile that already holds these hosts, if any.

    Single-flight is judged **per host and per profile**, not globally: with a
    ten-minute schedule a global refusal would reject a one-host refresh exactly when
    someone wants one. A run with no scope covers every host, so it overlaps whatever
    is asked — including another full refresh. Only a run of the same profile
    conflicts: a monitored sweep and a managed scan send different payloads to a host,
    so they never collide on the Tasks layer and must not block each other, or a
    cluster scanned on its cadence would starve the estate sweep that feeds it.

    Lives here rather than in the API handler because **both** paths need it. The
    handler is the obvious caller, but the scheduled sweep enters through Celery and
    never touches it: with the check in the handler alone, beat would start a sweep on
    top of one already dispatching, both would enqueue the same job for the same host,
    and the Tasks layer would refuse the duplicate with a 409 recorded against a host
    that is perfectly healthy.

    A run that :func:`fail_expired_runs` finds lost is reaped rather than honoured: its
    sweep is gone, whether its worker was killed or restarted, or PMM Server's restart
    took the database it would have written its failure to. One older than
    ``stale_after`` is reaped however alive, so a sweep that never ends cannot wedge the
    app permanently.

    **The check is not atomic**, and where ``exclude`` is given it does not need to be.
    Creating the row and claiming the work are two statements, so two callers can both
    pass this check and both insert a ``RUNNING`` row — two overlapping ``POST /runs``,
    or beat entering ``run_probe`` beside one. Each worker then re-checks, finds the
    other, and *both* skip: the estate does not refresh at all, and both callers are
    already holding a ``202`` and a run id that will never sweep. Losing a race to
    nobody is worse than either outcome the race was about.

    So a run that is asking on its own behalf only yields to a run that
    :func:`_claimed_first` says was there first. The order is total and both sides
    compute it from the same rows, so exactly one of any pair proceeds without a lock.
    The endpoint's pre-creation check passes no ``exclude`` and is unaffected: an
    in-flight sweep still refuses a new request with a 409, which is the answer a
    caller can act on.

    :param session: The database session.
    :param node_ids: The hosts being asked for, or ``None`` / empty for the estate.
    :param profile: The asking run's profile; only in-flight runs of the same profile
        can conflict, and it defaults to the monitored sweep that owns this guard.
    :param exclude: A run to ignore — the caller's own, when it has already been
        created. Without it a task would find its own row and refuse itself.
    :param stale_after: How old an in-flight run may be before it is presumed dead.
    :return: The blocking run, or ``None``.
    """
    wanted = set(node_ids or [])
    own = await session.get(ProbeRun, exclude) if exclude is not None else None
    others = [col(ProbeRun.profile) == profile]
    if exclude is not None:
        others.append(col(ProbeRun.id) != exclude)
    await fail_expired_runs(session, utc_now(), stale_after, *others)
    for in_flight in await running_runs(session):
        if in_flight.profile != profile:
            continue
        if exclude is not None and in_flight.id == exclude:
            continue
        if not in_flight.scope or not wanted or (set(in_flight.scope) & wanted):
            if own is not None and _claimed_first(own, in_flight):
                # We were here first: the other run will find us and skip itself.
                continue
            return in_flight
    return None


def _claimed_first(one: ProbeRun, other: ProbeRun) -> bool:
    """Return whether ``one`` has the better claim on the hosts both want.

    By start time, and by id where two rows were created inside the same clock tick —
    which a shared-second timestamp makes likely rather than exotic. Any total order
    both sides agree on would do; what matters is that it is a property of the rows,
    so two workers reading them separately reach the same verdict and exactly one
    proceeds.

    :param one: The run asking.
    :param other: The in-flight run it overlaps.
    :return: ``True`` when ``one`` should proceed and ``other`` should stand down.
    """
    mine = make_datetime_utc(one.started_at)
    theirs = make_datetime_utc(other.started_at)
    if mine != theirs:
        return mine < theirs
    return str(one.id) < str(other.id)


async def conflict_detail(
    session: AsyncSession, blocking: ProbeRun, node_ids: list[str] | None
) -> str:
    """Say which hosts are held by a scan already in flight.

    Names them rather than saying "a sweep is already running", which was true of
    anything and useful for nothing once conflict became per-host.

    Written for the operator who reads it in PMM's UI, so it uses that UI's words:
    a "scan" on "nodes", each by its registered name. The blocking run's id, the
    nodes' ids and this app's internal names ("probe", "estate") mean nothing
    there, and PMM shows the message as it is.

    :param session: The database session.
    :param blocking: The run already holding them.
    :param node_ids: The hosts that were asked for.
    :return: The message.
    """
    if not blocking.scope:
        return "A scan is already running on every node"
    overlap = set(blocking.scope) & set(node_ids or [])
    result = await session.exec(
        select(OmHost.name)
        .where(col(OmHost.node_id).in_(overlap))
        .order_by(col(OmHost.name))
    )
    held = ", ".join(result.all()) or "these nodes"
    return f"A scan is already running on {held}"
