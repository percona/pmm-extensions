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

"""Dispatch probe payloads to executor hosts and collect their NDJSON back.

Rides the pre-seeded system ``run-python`` task rather than creating one per app:
``POST /execute/run-python`` with ``meta.target`` naming the executor host,
``meta.config`` carrying the payload's JSON config, and ``payload`` a ``file://``
URI. This is how the ``topology`` app dispatches its collector shards.

Results come back over **stdout**, streamed from the task-log chunk store the way
:meth:`~app.extensions.sync.models.BaseTaskSyncer.wait_for_task_output` does it. That
channel has no total size cap, unlike the 16 KB ``.pmm-extensions-run-result.json`` file.

One dispatch per executor host, carrying every service that host serves — the
payload collects host-level facts once and reuses them across its targets, so
batching by host is both fewer Nomad jobs and less duplicated work.
"""

import asyncio
import json
import logging
import re
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic
from typing import Any, TypeVar
from uuid import UUID

from app.core.exceptions import HTTPConflictException, HTTPServiceUnavailableException
from app.core.requests import RemoteAPI
from app.core.utils.strings import shorten_text
from app.extensions.apps.framework.spec import RUN_PYTHON_TASK
from app.extensions.apps.om_inventory import payload as payload_pkg
from app.extensions.apps.om_inventory.config import om_inventory_settings
from app.extensions.apps.om_inventory.mapping import MappedService
from app.extensions.apps.om_inventory.models import ScanFailure
from app.extensions.apps.shared.om.capability import build_capability_script
from app.extensions.apps.shared.om.task_failure import (
    describe_task_failure,
    failed_step,
    MAX_ERROR_DETAIL,
    read_step_logs,
)
from app.tasks.execution.executors.nomad.steps import NomadStep
from app.tasks.models import TaskHistoryStatusEnum, TaskLogType

logger = logging.getLogger(__name__)

#: The Nomad task inside the ``run-python`` job whose stdout carries the payload's
#: output. The job also runs prestart and poststop steps; their output is read for
#: a failure's reason, but only this step's stdout is parsed as records.
STDOUT_STEP = NomadStep.RUN_SCRIPT
#: The payload's records: the one stream read whole, since they are parsed from it.
RECORDS_STREAM = (STDOUT_STEP, TaskLogType.STDOUT)
#: The prestart step that builds the payload's venv and installs its requirement.
#: When it fails the payload never starts, so its own output is the only account
#: of why.
PREPARE_ENV_STEP = NomadStep.PREPARE_ENV
#: The payload's only third-party import, installed into the executor's venv by the
#: run-python job template's prestart step.
REQUIREMENTS = "pymongo>=4.6,<5"
#: Added to the payload's requirements for a scan that reads PBM facts: the connection
#: resolver parses a PBM agent's config file with it. Imported lazily in the payload.
PBM_REQUIREMENT = "PyYAML"
#: Prefix for this app's Nomad job ids, so a OM run is identifiable in Nomad.
JOB_ID_PREFIX = "om"
#: Meta key naming the run that dispatched a probe. The tasks API compares it when it
#: refuses an identical request, so a sweep adopts only its own retried dispatch, never
#: a probe left running by a run that did not finish. Nomad drops underscore keys.
RUN_META_KEY = "_om_run"
PROBE_PAYLOAD_PATH = Path(payload_pkg.__file__).parent / "probe.py"
#: How long a cancelled probe may take to release its dispatch. Short, since the run is
#: over by then and its worker is wanted for the next one.
CANCELLED_RELEASE_SECONDS = 10.0
#: Marks where a failure detail was cut to ``MAX_ERROR_DETAIL``.
TRUNCATION_MARK = "..."

# Bounds with_capacity_retry both ways, whichever runs out first.
#
# The wall-clock budget is the one that has to be sized deliberately: what a retry
# has to outlast here is the dispatch lock's stale-row sweep in
# `_dispatch_queue_item` (app/tasks/celery.py), which only clears a lock older
# than 30 seconds, so a shorter budget cannot clear an orphaned one at all. An
# attempt count on its own cannot express that, because attempt cost varies by
# four orders of magnitude: an attempt refused by an existing lock row returns a
# 409 in milliseconds, while one that ends in the pool's own connection timeout
# costs a full 10 seconds. The same three attempts therefore span anywhere from
# ~3s to ~33s, and the previous budget of three attempts over 1+2s of backoff
# could not reach 30 seconds by any path.
CAPACITY_RETRY_BUDGET_SECONDS = 40.0
# The attempt cap is the secondary bound, and stops a refusal that returns
# instantly from spinning through the budget.
CAPACITY_RETRY_ATTEMPTS = 8
_CAPACITY_RETRY_BASE_DELAY_SECONDS = 1.0
# Caps the doubling, so the tail of the budget is spent on several late attempts
# rather than on one long sleep that ends just as the budget does.
_CAPACITY_RETRY_MAX_DELAY_SECONDS = 8.0

#: Substring `_dispatch_queue_item` (app/tasks/celery.py) puts in a 409's detail
#: when its own dispatch-lock row collided. Matched rather than the bare status
#: code so a 409 for an unrelated reason (e.g. "Queue item is not in a pending
#: state") still fails immediately instead of being retried into a longer hang.
_DISPATCH_LOCK_CONFLICT_MARKER = "DispatchLock"

#: Matches the 409 `_raise_if_identical_task_conflict` (app/tasks/celery.py) raises
#: when an active queue item already carries this exact request, capturing that
#: item's id. Parsed out of the message because the id is not returned as a field;
#: see `_adopted_queue_item_id` for why it is worth parsing anyway.
#:
#: Deliberately matched on the whole phrase, not on a bare `\((\d+)\)`: the same
#: guard raises a second 409 that also names an id, "In-flight queue item (N)
#: cannot be compared ...", and that one means the requests could *not* be shown
#: identical, so adopting the item it names would be unsound.
_IDENTICAL_QUEUE_ITEM_RE = re.compile(r"Identical queue item already running \((\d+)\)")

T = TypeVar("T")


def _is_pool_capacity_error(err: Exception) -> bool:
    """Return whether ``err`` is the Tasks API's own connection-pool refusal.

    :param err: The exception a retried call raised.
    :return: Whether it is worth retrying.
    """
    return isinstance(err, HTTPServiceUnavailableException)


def _is_dispatch_lock_race(err: Exception) -> bool:
    """Return whether ``err`` is a same-content dispatch racing its own lock row.

    ``_dispatch_queue_item`` computes its lock name as a hash of exactly
    ``{task_id, task, target, payload, meta}``, so a collision means a request
    with byte-identical content, this same host dispatched again, is contending
    with this one rather than a real conflict being hidden. Waiting and asking
    again is the correct response either way.

    What the wait has to cover is not obvious, and is why
    :data:`CAPACITY_RETRY_BUDGET_SECONDS` is sized the way it is. The lock is
    deleted in a ``finally``, but that ``finally`` guards only the dispatch
    itself: the lock row is committed one frame earlier, inside
    ``DispatchLockManager.create``, and ``CRUDBase.save`` then issues a
    post-commit ``session.refresh`` needing a *second* checkout from the same
    pool. When the pool is exhausted that refresh raises, the row is already
    committed, and the ``try`` that would have released it was never entered.
    The lock is then orphaned, and nothing clears it until the caller's own
    30-second stale-row sweep. So the collision a retry meets here can just as
    easily be this probe's own failed first attempt as another dispatch, and it
    can outlive that attempt by the full 30 seconds.

    :param err: The exception a retried call raised.
    :return: Whether it is worth retrying.
    """
    return isinstance(
        err, HTTPConflictException
    ) and _DISPATCH_LOCK_CONFLICT_MARKER in str(err.detail)


def _adopted_queue_item_id(err: Exception) -> int | None:
    """Return the id of an in-flight queue item this dispatch should adopt.

    ``_raise_if_identical_task_conflict`` refuses a request an active queue item
    already carries, naming that item. It is not a failure of this host's probe:
    it says the exact probe being asked for is already running, so the answer is
    on its way and this call need only wait for it.

    Adopting is sound because of what the guard compares before raising: same
    ``task``, same ``target``, the same meta clauses, and
    ``_encrypted_leaves_match`` over the payload. The item it names therefore
    produces the byte-identical result this dispatch would have produced itself.

    Worth handling rather than retrying, because a retry cannot make the
    conflict go away: the item stays active for as long as the probe takes, so
    the attempts are spent waiting for a result already being computed and the
    host is recorded failed anyway. It is also reachable without a second
    caller, since ``with_capacity_retry`` retries the pool's 503 and that retry
    is not idempotent; the enqueue can land while the client sees the refusal,
    and the next attempt then collides with its own earlier item.

    :param err: The exception the dispatch call raised.
    :return: The queue item id to adopt, or ``None`` if this is not that conflict.
    """
    if not isinstance(err, HTTPConflictException):
        return None
    match = _IDENTICAL_QUEUE_ITEM_RE.search(str(err.detail))
    return int(match.group(1)) if match else None


async def with_capacity_retry(call: Callable[[], Awaitable[T]]) -> T:
    """Retry ``call`` a bounded number of times on a known-transient refusal.

    A sweep dispatches up to ``MAX_CONCURRENT_PROBES`` hosts at once, each making
    its own requests to the Tasks API — exactly the burst that can transiently
    exhaust that process's own database connection pool (sized at 5 connections,
    surfaced as a 503) or race two byte-identical dispatches against
    the same dispatch-lock row (surfaced as a 409, see
    :func:`_is_dispatch_lock_race`). Either is a queueing accident, not a fact
    about this host's probe, so neither belongs counted alongside a real dispatch
    or collection failure.

    Left uncapped this would be indistinguishable from a hang: retrying forever
    on a pool that stays saturated blocks the semaphore slot this host holds,
    which is exactly what starves the *other* queued hosts of a turn. So it is
    bounded two ways and stops at whichever runs out first — a wall-clock budget
    sized to outlast the dispatch lock's own stale-row sweep (see
    :data:`CAPACITY_RETRY_BUDGET_SECONDS`), and an attempt cap for a refusal that
    returns too fast for that budget to bound anything on its own.

    The budget is checked against the *next* sleep rather than after it, so this
    never sleeps past the deadline only to give up on waking.

    :param call: Zero-argument async callable to retry.
    :return: Whatever ``call`` returns, once it stops raising.
    :raises Exception: Whatever ``call`` last raised, once either bound is spent,
        or immediately for any exception neither predicate recognises.
    """
    deadline = monotonic() + CAPACITY_RETRY_BUDGET_SECONDS
    for attempt in range(CAPACITY_RETRY_ATTEMPTS):
        try:
            return await call()
        except Exception as err:
            transient = _is_pool_capacity_error(err) or _is_dispatch_lock_race(err)
            if not transient or attempt == CAPACITY_RETRY_ATTEMPTS - 1:
                raise
            delay = min(
                _CAPACITY_RETRY_BASE_DELAY_SECONDS * 2**attempt,
                _CAPACITY_RETRY_MAX_DELAY_SECONDS,
            )
            if monotonic() + delay >= deadline:
                raise
            await asyncio.sleep(delay)
    raise AssertionError("unreachable: the loop above always returns or raises")


@dataclass
class HostProbeResult:
    """Carry the outcome of one executor host's probe dispatch.

    :param executor_host: The host the payload ran on.
    :param task_history_id: The dispatched run's history id, when dispatch succeeded.
    :param records: The parsed NDJSON records, keyed by service name.
    :param host_record: The host's own record — OS, kernel, the installed binary —
        collected once per dispatch. ``None`` when the payload never printed it,
        which is the only way to tell "the host did not answer" from "the host
        answered and has no database on it".
    :param duration_seconds: Wall-clock from dispatch to collected output, including
        the wait for Nomad to schedule the job. Measured here rather than read back
        from the task history because this is the number that explains a slow sweep:
        a host queued behind a busy client costs the sweep just as much as a slow
        payload, and the history's own timestamps would hide that wait.
    :param error: The dispatch or collection failure, when the whole host failed.
    :param error_code: What kind of failure ``error`` is; set whenever it is.
    """

    executor_host: str
    task_history_id: int | None = None
    records: dict[str, dict[str, Any]] = field(default_factory=dict)
    host_record: dict[str, Any] | None = None
    duration_seconds: float | None = None
    error: str | None = None
    error_code: ScanFailure | None = None

    def fail(self, error: str, code: ScanFailure, *, keep_end: int = 0) -> None:
        """Record why this host's scan failed, and what kind of failure that is.

        One call for both, so a failure cannot be left without a code, and the one
        place the detail is bounded.

        :param error: The failure detail.
        :param code: Its kind.
        :param keep_end: How much of the detail's end to keep if it is cut; see
            :func:`bound_error`.
        """
        self.error = bound_error(error, keep_end=keep_end)
        self.error_code = code


class ScanTimeoutError(TimeoutError):
    """Signal that a dispatched scan was still in flight when the wait ran out.

    Carries the status it was stuck in, because the two cases want different things
    done about them: a scan still ``pending`` never started, which is the queue's
    problem; one still ``running`` started and did not finish, which is the node's.

    :param task_history_id: The run that was waited on.
    :param status: The non-terminal status it was last seen in.
    :param timeout: How long it was waited for, in seconds.
    """

    def __init__(self, task_history_id: int, status: str, timeout: int) -> None:
        """Keep the run, the status and the wait.

        :param task_history_id: The run that was waited on.
        :param status: The non-terminal status it was last seen in.
        :param timeout: How long it was waited for, in seconds.
        """
        super().__init__(
            f"task history {task_history_id} still {status} after {timeout}s"
        )
        self.task_history_id = task_history_id
        self.status = status
        self.timeout = timeout


def group_by_executor(mapped: list[MappedService]) -> dict[str, list[MappedService]]:
    """Group resolved services by the executor host that serves them.

    :param mapped: Every mapped service, resolved or orphaned.
    :return: Resolved services keyed by executor host, in inventory order.
    """
    grouped: dict[str, list[MappedService]] = defaultdict(list)
    for entry in mapped:
        if entry.executor_host is not None:
            grouped[entry.executor_host].append(entry)
    return dict(grouped)


def record_key(service_id: str | None, service_name: str | None) -> str:
    """Return the key a target's parsed NDJSON record is stored and looked up under.

    PMM's service id, when the target carries one — the only thing two identically
    named services dispatched to the same host do not share. Keying on the name
    alone, which is what ``build_config`` used to send as a target's whole identity,
    let two same-named services on one host overwrite each other's record: the
    service id never reached the node, so nothing distinguished them once their
    NDJSON lines came back.

    Falls back to the name for the rare target inventory carries with no PMM id —
    the same key this dict used exclusively before ids were echoed back at all, so
    that case is no worse off than before. It is also harmless: an entity with no
    PMM id is never written to the estate (see ``_record_entity``), so a collision
    among such targets loses nothing that would have been kept anyway.

    :param service_id: The target's ``service_id``, or ``None`` when inventory
        carries none.
    :param service_name: The target's ``service`` name.
    :return: The key.
    """
    return service_id or service_name or ""


def build_config(
    entries: list[MappedService],
    scan_units: list[str] | None = None,
    *,
    collect_removal: bool = False,
    collect_capability: bool = False,
    collect_pbm: bool = False,
    pbm_read: bool = False,
) -> str:
    """Build the payload config for one executor host's targets.

    :param entries: The resolved services this host serves.
    :param scan_units: The systemd units a scan reads with ``systemctl show``. ``None``
        on the monitored sweep, which leaves the config, and so the payload's work,
        unchanged.
    :param collect_removal: Whether the payload also reports the install marker, owned
        packages and removal sizes an uninstall-readiness scan needs. ``False`` on every
        other profile, which leaves the payload's work unchanged.
    :param collect_capability: Whether the payload also runs the agent capability probe,
        so the scan measures the agent's elevation and username. ``False`` on a profile
        that does not gate on or surface elevation.
    :param collect_pbm: Whether the payload also collects PBM host facts, credential-free.
        ``True`` on every scan profile, ``False`` on the monitored sweep.
    :param pbm_read: Whether this host reads the cluster's PBM state. ``True`` only on the
        host a cluster subject names, so the cluster read runs once per managed scan.
    :return: The JSON config placed in ``meta.config``.
    """
    config: dict[str, Any] = {
        "targets": [
            {
                "service": entry.service.name,
                # PMM's service id, echoed back by the payload on this target's
                # record and what parse_ndjson / _record_for key on — see
                # record_key. The name alone is not unique per node.
                "service_id": entry.service.external_id,
                # The node name is preferred over the address: in a sidecar
                # deployment pmm-agent registers the node with its own container
                # address while naming it after the database container, so the
                # address reaches the agent where nothing listens on the DB port.
                "host": entry.service.node_name or entry.service.node_address,
                "port": entry.service.port,
            }
            for entry in entries
        ],
        "probe_database": om_inventory_settings.PROBE_DATABASE,
        "connect_timeout_ms": om_inventory_settings.CONNECT_TIMEOUT * 1000,
        "repo_url": om_inventory_settings.REPO_URL,
        "repo_timeout": om_inventory_settings.REPO_TIMEOUT,
    }
    if scan_units is not None:
        config["scan_units"] = list(scan_units)
    if collect_removal:
        config["collect_removal"] = True
    if collect_capability:
        # The elevation and username are host-wide and path-independent, so the
        # per-member file tests are left empty.
        config["capability_probe"] = build_capability_script(
            config_path="", keyfile_path=""
        )
    if collect_pbm:
        config["collect_pbm"] = True
    if pbm_read:
        config["pbm_read"] = True
    return json.dumps(config, separators=(",", ":"), sort_keys=True)


def parse_ndjson(
    stdout: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any] | None]:
    """Parse the payload's stdout into service records and the host's own record.

    The payload emits one line for the host and one per service. They are told apart
    by ``service``: the host's is null, and a service record always carries a name.
    That is the whole discriminator, and it is why the host line cannot be confused
    for a service even on a host running a service called nothing useful.

    Non-JSON lines are skipped rather than failing the host: the run-python job
    template's prestart step and pip itself write to the same stream, so the payload's
    records are interleaved with output it does not control.

    :param stdout: The dispatched run's captured stdout.
    :return: One record per service that reported, keyed by :func:`record_key`, and
        the host record if it came.
    """
    records: dict[str, dict[str, Any]] = {}
    host_record: dict[str, Any] | None = None
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict):
            continue
        if record.get("service"):
            records[record_key(record.get("service_id"), record.get("service"))] = (
                record
            )
        elif "service" in record:
            host_record = record
    return records, host_record


async def _wait_for_terminal(
    tasks_api: RemoteAPI, task_history_id: int
) -> tuple[str, str | None]:
    """Poll a dispatched run until it reaches a terminal status or times out.

    :param tasks_api: The tasks API client.
    :param task_history_id: The run to poll.
    :return: The terminal status value, and the run's ``failure_reason`` - which
        step failed and with what exit code, when the tasks service knows.
    :raises ScanTimeoutError: When the run is still pending or running at the
        deadline.
    """
    waited = 0
    status = TaskHistoryStatusEnum.PENDING.value
    while waited < om_inventory_settings.TASK_TIMEOUT:
        await asyncio.sleep(om_inventory_settings.POLL_INTERVAL)
        waited += om_inventory_settings.POLL_INTERVAL
        history = await with_capacity_retry(
            lambda: tasks_api.get(f"/history/{task_history_id}")
        )
        if not isinstance(history, dict):
            continue
        status = history["status"]
        if status not in (
            TaskHistoryStatusEnum.PENDING.value,
            TaskHistoryStatusEnum.RUNNING.value,
        ):
            return status, history.get("failure_reason")
    raise ScanTimeoutError(task_history_id, status, om_inventory_settings.TASK_TIMEOUT)


async def _release(tasks_api: RemoteAPI, task_history_id: int) -> str | None:
    """Drive an abandoned dispatch to a terminal status.

    Giving up on a probe ends *this sweep's* wait; it does nothing to the queue item,
    which stays ``RUNNING`` with nothing left to advance it, and keeps its job running
    on the node.

    Best-effort by design. The stop can legitimately fail — most sharply when the
    allocation is already gone, which is the case most likely to have caused the
    abandonment in the first place — and a sweep must not fail because its cleanup
    did. The reason comes back so the caller can say the dispatch was left in flight.

    :param tasks_api: The tasks API client.
    :param task_history_id: The run to release.
    :return: The failure detail, or ``None`` when there was nothing to release or the
        run was released.
    """
    try:
        history = await tasks_api.get(f"/history/{task_history_id}")
        # Not every failure after a dispatch leaves the queue item in flight — losing
        # the log stream of a run that already finished is a failure of collection,
        # not of the run. Stopping a terminal item answers 400, and reporting that as
        # "could not be released" would raise an alarm about a queue that is clean.
        if isinstance(history, dict) and history["status"] not in (
            TaskHistoryStatusEnum.PENDING.value,
            TaskHistoryStatusEnum.RUNNING.value,
        ):
            return None
    except Exception:
        # Unreadable status is not a reason to skip the stop: the whole point is to
        # not leave a queue item behind, and an unnecessary stop is harmless.
        logger.exception(
            "OM inventory: could not read probe task history %s before releasing it",
            task_history_id,
        )

    try:
        await tasks_api.post(f"/history/{task_history_id}/stop/")
    except Exception as err:
        logger.exception(
            "OM inventory: could not release probe task history %s", task_history_id
        )
        return f"{type(err).__name__}: {err}"
    logger.info(
        "OM inventory: released abandoned probe task history %s", task_history_id
    )
    return None


def bound_error(error: str, *, keep_end: int = 0) -> str:
    """Cut a failure detail to ``MAX_ERROR_DETAIL`` characters, marking the cut.

    The start is kept: it says what failed and where, and an exception or a driver
    puts what went wrong at the start of its own message. ``keep_end`` keeps that
    much of the end as well, for a detail whose end is what matters.

    :param error: The failure detail.
    :param keep_end: How many characters of its end to keep beside its start.
    :return: The detail, at most ``MAX_ERROR_DETAIL`` characters.
    """
    return shorten_text(
        error,
        max_length=MAX_ERROR_DETAIL,
        keep_last_chars=min(
            max(keep_end, 0), MAX_ERROR_DETAIL - len(TRUNCATION_MARK) - 1
        ),
        ellipsis=TRUNCATION_MARK,
    )


def classify_terminal_failure(status: str, failure_reason: str | None) -> ScanFailure:
    """Return what kind of failure a run that ended without output is.

    :param status: The run's terminal status.
    :param failure_reason: The tasks service's account of it, when it has one.
    :return: The failure's kind.
    """
    if status in TaskHistoryStatusEnum.interrupted_statuses():
        return ScanFailure.SCAN_LOST
    step = failed_step(failure_reason)
    if step == PREPARE_ENV_STEP:
        return ScanFailure.ENVIRONMENT_SETUP_FAILED
    if step == STDOUT_STEP:
        return ScanFailure.SCAN_CRASHED
    return ScanFailure.UNKNOWN


def describe_terminal_failure(
    executor_host: str,
    status: str,
    failure_reason: str | None,
    logs: dict[str, dict[str, str]],
) -> str:
    """Say why a run that ended without output failed, in the run's own words.

    The node, then the tasks service's account of which step failed and its exit
    code, then the failed step's output where the tasks service named one, since that
    is where the reason is; otherwise the payload's. ``stderr`` first, and the step's
    ``stdout`` only when it said nothing on ``stderr`` - ``python3 -m venv`` reports
    a missing ``ensurepip`` there.

    The output is what gives way to ``MAX_ERROR_DETAIL``, from its start: a traceback
    ends with the exception, and ``pip`` prints its whole resolution before the line
    saying it gave up.

    :param executor_host: The node the run was dispatched to.
    :param status: The run's terminal status.
    :param failure_reason: The tasks service's account of it, when it has one.
    :param logs: The run's output, by step and stream.
    :return: The failure detail, at most ``MAX_ERROR_DETAIL`` characters.
    """
    prefix = f"scan {status} on {executor_host}:"
    detail = describe_task_failure(failure_reason, logs, default_step=STDOUT_STEP)
    lead = " ".join(part for part in (prefix, failure_reason) if part)
    return bound_error(
        f"{prefix} {detail or 'no output'}",
        keep_end=MAX_ERROR_DETAIL - len(TRUNCATION_MARK) - len(lead) - 1,
    )


async def _release_abandoned(tasks_api: RemoteAPI, result: HostProbeResult) -> None:
    """Release a dispatch this host's scan gave up on, and say so if that fails.

    Only a dispatch that reached the queue can be left in it; one that failed before
    an id came back never became a queue item, and the callers only get here with an
    id. A failed release outranks the failure that caused it: the scan is still
    running on the node, which the failure that caused it does not say.

    :param tasks_api: The tasks API client.
    :param result: The host's outcome, already carrying its failure.
    """
    if result.task_history_id is None:
        return
    release_error = await _release(tasks_api, result.task_history_id)
    if release_error:
        # The notice is kept whole if the detail has to be cut; the failure before it
        # gives way instead. Its own error is cut first, to half the cap with the
        # notice, or a long one would leave too little room for the notice itself.
        lead = (
            f" -- and task history {result.task_history_id} could not be released, "
            "so it may still be running on this node: "
        )
        notice = lead + shorten_text(
            release_error,
            max_length=MAX_ERROR_DETAIL // 2 - len(lead),
            ellipsis=TRUNCATION_MARK,
        )
        result.fail(
            f"{result.error}{notice}", ScanFailure.BLOCKED, keep_end=len(notice)
        )


async def _release_cancelled(tasks_api: RemoteAPI, result: HostProbeResult) -> None:
    """Release the dispatch of a cancelled probe, within :data:`CANCELLED_RELEASE_SECONDS`.

    :param tasks_api: The tasks API client.
    :param result: The host's outcome so far.
    """
    if result.task_history_id is None:
        return
    try:
        async with asyncio.timeout(CANCELLED_RELEASE_SECONDS):
            await _release(tasks_api, result.task_history_id)
    except TimeoutError:
        logger.warning(
            "OM inventory: gave up releasing probe task history %s of a cancelled scan",
            result.task_history_id,
        )


async def probe_host(
    tasks_api: RemoteAPI,
    executor_host: str,
    entries: list[MappedService],
    run_id: UUID | None = None,
    scan_units: list[str] | None = None,
    *,
    collect_removal: bool = False,
    collect_capability: bool = False,
    collect_pbm: bool = False,
    pbm_read: bool = False,
) -> HostProbeResult:
    """Dispatch the probe to one executor host and collect its records.

    A failure here is scoped to this host: it is recorded on the result and the
    other hosts' probes are unaffected. A cancellation releases the dispatch, if its id
    is known, and propagates.

    :param tasks_api: The tasks API client.
    :param executor_host: The host to run on.
    :param entries: The resolved services this host serves.
    :param run_id: The run dispatching it, stored as :data:`RUN_META_KEY`.
    :param scan_units: The systemd units a scan reads on the host; ``None`` on the
        monitored sweep, which leaves the dispatch unchanged.
    :param collect_removal: Whether to request the uninstall-readiness removal facts;
        ``False`` on every other profile.
    :param collect_capability: Whether to run the agent capability probe; ``False`` on a
        profile that does not gate on or surface elevation.
    :param collect_pbm: Whether to collect PBM host facts; ``True`` on every scan profile.
    :param pbm_read: Whether this host reads the cluster's PBM state; ``True`` only on the
        host a cluster subject names.
    :return: The host's probe outcome.
    :raises asyncio.CancelledError: When the probe is cancelled.
    """
    # PyYAML resolves a PBM agent whose connection string is in a config file; it is
    # imported lazily, so the monitored sweep that reads no PBM facts does not carry it.
    requirements = f"{REQUIREMENTS}\n{PBM_REQUIREMENT}" if collect_pbm else REQUIREMENTS
    result = HostProbeResult(executor_host=executor_host)
    # Monotonic: a wall clock stepped by NTP mid-sweep would report a negative
    # duration, and this number is only ever read as an interval.
    started = monotonic()
    try:
        try:
            created = await with_capacity_retry(
                lambda: tasks_api.post(
                    f"/execute/{RUN_PYTHON_TASK}",
                    json={
                        "meta": {
                            "target": executor_host,
                            "config": build_config(
                                entries,
                                scan_units,
                                collect_removal=collect_removal,
                                collect_capability=collect_capability,
                                collect_pbm=collect_pbm,
                                pbm_read=pbm_read,
                            ),
                            "requirements": requirements,
                            "_job_id_prefix": JOB_ID_PREFIX,
                            **({RUN_META_KEY: str(run_id)} if run_id else {}),
                        },
                        "payload": f"file://{PROBE_PAYLOAD_PATH}",
                        "anonymize_mask": 0,
                    },
                )
            )
        except Exception as err:
            adopted = _adopted_queue_item_id(err)
            if adopted is None:
                raise
            logger.info(
                "OM inventory: %s already has an identical probe in flight, "
                "adopting history %s instead of dispatching a second one",
                executor_host,
                adopted,
            )
            created = {"id": adopted}
        if not isinstance(created, dict) or "id" not in created:
            result.fail(
                f"the tasks API did not return a task history id for the scan on "
                f"{executor_host}",
                ScanFailure.DISPATCH_REJECTED,
            )
            return result
        result.task_history_id = int(created["id"])
        logger.info(
            "OM inventory: dispatched probe to %s for %d service(s), history %s",
            executor_host,
            len(entries),
            result.task_history_id,
        )

        history_id = result.task_history_id
        status, failure_reason = await _wait_for_terminal(tasks_api, history_id)
        logs = await with_capacity_retry(
            lambda: read_step_logs(
                tasks_api, history_id, keep_whole=frozenset({RECORDS_STREAM})
            )
        )
        stdout = (logs.get(STDOUT_STEP) or {}).get(TaskLogType.STDOUT, "")
        result.records, result.host_record = parse_ndjson(stdout)

        # A FAILED status with parsed records still yields those records: the payload
        # exits non-zero only when it could not start, but the job template's own
        # steps can fail after the payload printed. Report the status, keep the data.
        #
        # The host record counts as data: on a host with no database it is the *only*
        # thing the dispatch had to produce, so treating "no service records" as
        # failure would fail every empty host by construction.
        if (
            status != TaskHistoryStatusEnum.SUCCESS.value
            and not result.records
            and result.host_record is None
        ):
            result.fail(
                describe_terminal_failure(executor_host, status, failure_reason, logs),
                classify_terminal_failure(status, failure_reason),
            )
    except asyncio.CancelledError:
        await _release_cancelled(tasks_api, result)
        raise
    except ScanTimeoutError as err:
        logger.warning("OM inventory: probe of %s timed out: %s", executor_host, err)
        never_started = err.status == TaskHistoryStatusEnum.PENDING.value
        verb = "start" if never_started else "finish"
        timed_out = f"the scan on {executor_host} did not {verb} within {err.timeout}s"
        code = ScanFailure.NOT_STARTED if never_started else ScanFailure.TIMED_OUT
        result.fail(timed_out, code)
        await _release_abandoned(tasks_api, result)
        # Said after the release, not before: the run is stopped by then, and a
        # release that failed has already said so in its place.
        if result.error_code != ScanFailure.BLOCKED:
            result.fail(
                f"{timed_out} and was cancelled (task history {err.task_history_id})",
                code,
            )
    except Exception as err:
        logger.exception("OM inventory: probe of %s failed", executor_host)
        if result.task_history_id is None:
            # Nothing was queued: the tasks API refused the dispatch, ran out of
            # capacity retries, or could not be reached.
            result.fail(
                f"could not queue the scan on {executor_host}: "
                f"{type(err).__name__}: {err}",
                ScanFailure.DISPATCH_REJECTED,
            )
        else:
            result.fail(
                f"the scan on {executor_host} failed: {type(err).__name__}: {err}",
                ScanFailure.UNKNOWN,
            )
            await _release_abandoned(tasks_api, result)
    finally:
        # In a finally so a host that failed or returned early is still timed: how
        # long a broken host took before giving up is as diagnostic as how long a
        # working one took. Mutating the object the early return already yielded is
        # visible to the caller — the return value is this reference.
        result.duration_seconds = monotonic() - started
    return result


async def probe_all(
    tasks_api: RemoteAPI,
    mapped: list[MappedService],
    executor_hosts: Iterable[str] = (),
    on_host_done: Callable[[HostProbeResult], Awaitable[None]] | None = None,
    run_id: UUID | None = None,
    scan_units: list[str] | None = None,
    *,
    collect_removal: bool = False,
    collect_capability: bool = False,
    collect_pbm: bool = False,
    pbm_read_hosts: frozenset[str] = frozenset(),
) -> dict[str, HostProbeResult]:
    """Probe every executor host in reach, concurrently.

    Hosts come from two places and the second is the point: the executor hosts of
    resolved services, *and* every executor host the estate knows about. A machine
    with a PMM client and no database has no service to be reached through, and it is
    exactly the machine an install decision is about — so dispatching only to hosts
    that serve a service would leave the interesting ones permanently undescribed.

    Concurrency is bounded by ``max_concurrent_probes``: each dispatch is a Nomad
    job, and a large estate would otherwise submit hundreds at once.

    :param tasks_api: The tasks API client.
    :param mapped: Every mapped service, resolved or orphaned.
    :param executor_hosts: Executor hosts to probe even if they serve no service.
    :param on_host_done: Called with each host's result as it comes back, for a
        caller reporting progress.
    :param run_id: The run dispatching the probes, passed to :func:`probe_host`.
    :param scan_units: The systemd units a scan reads, passed to :func:`probe_host`;
        ``None`` on the monitored sweep.
    :param collect_removal: Whether to request the uninstall-readiness removal facts,
        passed to :func:`probe_host`; ``False`` on every other profile.
    :param collect_capability: Whether to run the agent capability probe, passed to
        :func:`probe_host`; ``False`` on a profile that does not gate on elevation.
    :param collect_pbm: Whether every host collects PBM facts; ``True`` on a scan profile.
    :param pbm_read_hosts: The hosts a cluster subject named, which read the cluster's PBM
        state; empty on a scan with no cluster subject.
    :return: One result per executor host, keyed by host.
    :raises asyncio.CancelledError: When the sweep is cancelled, once every probe has
        ended.
    """
    grouped = group_by_executor(mapped)
    # ``setdefault`` rather than a union: a host that serves services must keep them
    # as its targets, and one that serves none is dispatched to with an empty list.
    for host in executor_hosts:
        grouped.setdefault(host, [])

    if not grouped:
        logger.warning("OM inventory: no executor host to probe")
        return {}

    semaphore = asyncio.Semaphore(om_inventory_settings.MAX_CONCURRENT_PROBES)

    async def guarded(host: str, entries: list[MappedService]) -> HostProbeResult:
        async with semaphore:
            result = await probe_host(
                tasks_api,
                host,
                entries,
                run_id=run_id,
                scan_units=scan_units,
                collect_removal=collect_removal,
                collect_capability=collect_capability,
                collect_pbm=collect_pbm,
                pbm_read=host in pbm_read_hosts,
            )
        if on_host_done is not None:
            await on_host_done(result)
        return result

    probes = [
        asyncio.create_task(guarded(host, entries)) for host, entries in grouped.items()
    ]
    try:
        results = await asyncio.gather(*probes)
    except asyncio.CancelledError:
        # gather raises at the first probe that ends; the others still need the client
        # to release their dispatches.
        await asyncio.wait(probes)
        raise
    return {result.executor_host: result for result in results}
