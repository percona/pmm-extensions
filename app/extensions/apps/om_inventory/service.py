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

"""Run one probe sweep: inventory, executor mapping, dispatch, facts.

This is the half of discovery that cannot be done from PMM. Everything PMM can
derive for itself — identity, versions, replica-set state, reachability, load — it
reads from its own inventory and VictoriaMetrics. What is left needs a process on the
database host to answer: the command line a mongod was started with, the config file
it read, and above all the *installed* binary version as against the *running* server
the metrics report. Their divergence is the upgraded-but-not-restarted case, and no
metric anywhere carries it.

The dispatch machinery lives here: :mod:`~app.extensions.apps.om_inventory.inventory`,
:mod:`~app.extensions.apps.om_inventory.mapping`, :mod:`~app.extensions.apps.om_inventory.dispatch`
and the :mod:`~app.extensions.apps.om_inventory.payload` package. An upgrade app and a restart
app will want exactly the same four, so they will want a shared home; this is where they
live until there is a second caller to justify one.
"""

import asyncio
import logging
from collections import Counter
from collections.abc import AsyncGenerator, Mapping
from contextlib import asynccontextmanager, AsyncExitStack
from dataclasses import dataclass
from dataclasses import field as dc_field
from datetime import datetime, timedelta, UTC
from typing import Any
from uuid import UUID

from aiohttp import ClientConnectionError
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.config import settings
from app.core.requests import RemoteAPI
from app.core.security import get_internal_token
from app.core.settings_override.lifecycle import publish_snapshot
from app.core.utils.date_time import utc_now
from app.extensions.apps.om_inventory.config import (
    om_inventory_settings,
    OmInventorySettings,
)
from app.extensions.apps.om_inventory.crud import (
    conflict_detail,
    conflicting_run,
    fail_running_run,
    get_service,
    ProbeRunManager,
    prune_runs,
    prune_services,
    RUN_LEASE,
    skip_running_run,
    touch_run,
    upsert_host,
    upsert_service,
)
from app.extensions.apps.om_inventory.dispatch import (
    bound_error,
    HostProbeResult,
    probe_all,
    record_key,
)
from app.extensions.apps.om_inventory.enumeration import (
    build_hosts,
    InventoryHost,
    list_inventory_nodes,
)
from app.extensions.apps.om_inventory.inventory import (
    DEFAULT_MONGODB_PORT,
    InventoryService,
    list_mongodb_services,
)
from app.extensions.apps.om_inventory.mapping import (
    ExecutorState,
    get_executor_states,
    map_services,
    MappedService,
    usable_executor_hosts,
)
from app.extensions.apps.om_inventory.models import (
    NodeResolution,
    ObservationSubjectKind,
    OmService,
    ProbeRun,
    ProbeRunStatus,
    ScanFailure,
    ScanProfile,
    ScanSubject,
)
from app.extensions.apps.om_inventory.observations import ingest_collected
from app.extensions.apps.om_inventory.payload.probe import (
    CLUSTER_ROLE_CONFIGSVR,
    STATUS_FAILED,
)
from app.extensions.apps.om_inventory.scan_facts import (
    pbm_cluster_facts,
    pbm_host_facts,
)
from app.extensions.apps.shared.om.capability import (
    capability_facts,
    elevation_runs_anything,
)
from app.extensions.apps.shared.om.classification import FactClass
from app.extensions.config import extensions_settings
from app.extensions.db import get_async_session_maker
from app.inventory.config import inventory_settings
from app.tasks.execution_request_secrets import TASKS_CLIENT_LOG_POLICY

logger = logging.getLogger(__name__)

SWITCHED_OFF_DETAIL = "Operations Inventory is switched off"
"""Why a sweep was refused while ``ENABLED`` is off, on the run row and the 503 alike."""

AUTO_SCAN_OFF_DETAIL = "Automatic scans are off"
"""Why a scheduled sweep was skipped while ``AUTO_SCAN`` is off."""

SCAN_SYSTEMD_UNITS: tuple[str, ...] = ("mongod", "pbm-agent")
"""The systemd units a scan reads with ``systemctl show`` on each member's host."""

PBM_CHECK_PROFILES: frozenset[ScanProfile] = frozenset(
    {
        ScanProfile.PBM_INSTALL_CHECK,
        ScanProfile.PBM_UNINSTALL_CHECK,
        ScanProfile.PBM_CONFIGURE_CHECK,
        ScanProfile.BACKUP_RUN_CHECK,
        ScanProfile.BACKUP_DELETE_CHECK,
        ScanProfile.RESTORE_CHECK_CHECK,
        ScanProfile.RESTORE_RUN_CHECK,
    }
)
"""The readiness checks of PBM's operations, which read only host-level facts: the
agent's elevation and the ``pbm.host.*`` facts."""

CAPABILITY_SCAN_PROFILES: frozenset[ScanProfile] = frozenset(
    {
        ScanProfile.IMPORT_CHECK,
        ScanProfile.INSTALL_CHECK,
        ScanProfile.MANAGED,
        ScanProfile.UNINSTALL_CHECK,
        *PBM_CHECK_PROFILES,
    }
)
"""The scan profiles that run the agent capability probe: the import, install and PBM
gates read it, the managed sweep surfaces it in the nodes view, and uninstall readiness
gates on it."""

HEARTBEAT_INTERVAL = RUN_LEASE / 4
"""How often a sweep writes its run to show it is alive."""


@asynccontextmanager
async def _held_clients() -> AsyncGenerator[tuple[RemoteAPI, RemoteAPI]]:
    """Yield the inventory and tasks API clients, held for the block, outside request context.

    A settings rebind that retires either client mid-sweep defers its close until the
    block exits, rather than failing every request after it. Each client is held as
    soon as it is resolved: resolving the second can wait on a session opening, and a
    rebind in that window must not close the first.

    :return: The inventory and tasks API clients.
    """
    async with AsyncExitStack() as stack:
        inventory_api = await settings.get_remote_api(
            endpoint=extensions_settings.INVENTORY_ENDPOINT,
            ssl_cafile=settings.SSL_CAFILE,
            ssl_keyfile=inventory_settings.SSL_KEYFILE,
            ssl_certfile=inventory_settings.SSL_CERTFILE,
            logger_name="inventory_api",
        )
        await stack.enter_async_context(inventory_api.hold())
        tasks_api = await settings.get_remote_api(
            endpoint=extensions_settings.TASKS_ENDPOINT,
            ssl_cafile=settings.SSL_CAFILE,
            logger_name="tasks_api",
            **TASKS_CLIENT_LOG_POLICY,
        )
        await stack.enter_async_context(tasks_api.hold())
        yield inventory_api, tasks_api


def _dig(record: dict[str, Any], path: tuple[str, ...]) -> Any:
    """Read a nested value out of a probe record.

    :param record: The probe record.
    :param path: The key path.
    :return: The value, or ``None`` when any step is missing.
    """
    node: Any = record
    for key in path:
        if not isinstance(node, dict):
            return None
        node = node.get(key)
    return node


#: How a service's role is read off its probe record.
#:
#: Order matters: an arbiter *is* a ``mongod`` process, so it has to be tested before
#: the ``mongod`` fallback or it would be misclassified as one; mongos is tested before
#: config for the same reason — both run distinct programs, but checking the more
#: specific signal first keeps the table readable top to bottom.
#:
#: ============  =========================================================
#: role          how the record says so
#: ============  =========================================================
#: arbiter       ``database.is_arbiter`` is true (``hello.arbiterOnly``)
#: mongos        ``process.program == "mongos"``, or ``database.msg == "isdbgrid"``
#: config        ``process.cluster_role == "configsvr"`` (``sharding.clusterRole``
#:               in the config file, or ``--configsvr`` in argv)
#: mongod        otherwise, when a server process was found
#: ============  =========================================================
def classify_role(record: dict[str, Any]) -> str | None:
    """Classify a service's role from the credential-free signals the probe saw.

    Deliberately not from ``process.program`` alone: an arbiter is a ``mongod``
    process too, and stopping there would fill the column with a value that is not
    wrong but is not the distinction it exists to make.

    A config server is read from ``process.cluster_role``, which the probe parses
    from the mongod config file's ``sharding.clusterRole`` (and ``--configsvr`` on
    argv) without a login - the same credential-free source it reads the port from.
    PMM's own topology view resolves the role from the exporter's authenticated
    ``cl_role`` metric; this is the estate's honest read of the same fact.

    :param record: One probe record for a service.
    :return: The role, or ``None`` when no server process was found for it.
    """
    database = record.get("database") or {}
    process = record.get("process") or {}

    if database.get("is_arbiter"):
        return "arbiter"
    if process.get("program") == "mongos" or database.get("msg") == "isdbgrid":
        return "mongos"
    if process.get("cluster_role") == CLUSTER_ROLE_CONFIGSVR:
        return "config"
    if process.get("running"):
        return "mongod"
    return None


def _record_for(entry: Any, host_results: dict[str, HostProbeResult]) -> dict | None:
    """Return the probe record for one mapped service, if it answered.

    :param entry: The mapped service.
    :param host_results: Probe results keyed by executor host.
    :return: The record, or ``None``.
    """
    if entry.resolution == NodeResolution.ORPHANED:
        return None
    result = host_results.get(entry.executor_host or "")
    if result is None:
        return None
    # Keyed the same way dispatch.py's parse_ndjson stores these records — PMM's
    # service id where the target carried one, since two same-named services on one
    # host are not two same-id services. See record_key.
    return result.records.get(record_key(entry.service.external_id, entry.service.name))


#: pymongo's exception classes for "could not reach the server at all", as the
#: payload reports them in a failed record's ``error_type``.
_UNREACHABLE_ERRORS = frozenset(
    {
        "AutoReconnect",
        "ConnectionFailure",
        "NetworkTimeout",
        "ServerSelectionTimeoutError",
    }
)
#: What a payload whose interpreter cannot import its one dependency reports. The
#: venv was built but ``pymongo`` is not in it, which is an environment failure, not
#: a database one.
_IMPORT_ERRORS = frozenset({"ImportError", "ModuleNotFoundError"})


def classify_record_failure(record: dict[str, Any]) -> ScanFailure:
    """Return what kind of failure a record the payload marked failed is.

    Keyed off the exception type the payload records beside the message, never the
    message itself.

    :param record: A record with ``status: failed``.
    :return: The failure's kind.
    """
    error_type = record.get("error_type")
    if error_type in _UNREACHABLE_ERRORS:
        return ScanFailure.DATABASE_UNREACHABLE
    if error_type in _IMPORT_ERRORS:
        return ScanFailure.ENVIRONMENT_SETUP_FAILED
    return ScanFailure.DATABASE_ERROR


def _record_failure(record: dict[str, Any] | None) -> tuple[str, ScanFailure] | None:
    """Return why a probe record is a failed attempt, or ``None`` if it is not.

    The payload prints a record for every target, including one it could not query -
    a refused connection, for one - and marks that record
    ``status: failed``. A failed record is not an answer: the caller stores it as a
    failed attempt and keeps the last good document.

    :param record: The probe record, or ``None`` when there was none.
    :return: The failure detail and its kind, or ``None`` for a usable record or no
        record.
    """
    if not record or record.get("status") != STATUS_FAILED:
        return None
    error = str(record.get("error") or "no detail was reported")
    return (
        bound_error(f"could not query the database: {error}"),
        classify_record_failure(record),
    )


def _answered(record: dict[str, Any] | None) -> bool:
    """Return whether a service's probe record is a usable answer.

    :param record: The probe record, or ``None`` when there was none.
    :return: ``True`` for a record that is not a failed attempt.
    """
    return bool(record) and _record_failure(record) is None


#: Probe-record fields that describe the **host** rather than any service on it.
#:
#: Lifted from the payload's own host record, which it prints once per dispatch
#: whether or not the host runs a database. Keeping these on the host row is what
#: stops ``repo.reachable`` being stored three times on a host running three mongods,
#: and those three copies being free to disagree once a partial sweep updates some and
#: not others.
HOST_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("os", ("system", "os_name")),
    # The machine-readable `/etc/os-release` ID ("ubuntu", "rocky"), distinct from
    # ``os``'s human-readable PRETTY_NAME above ("Ubuntu 22.04.3 LTS") — a general
    # inventory fact any task type can use to branch on OS, not specific to any one
    # consumer.
    ("os_id", ("system", "os_id")),
    # The distro's own version string ("22.04", "9.3") alongside os_id, since a
    # strategy keyed on distro alone cannot yet tell an EOL release from a current
    # one, and collecting it only once a second consumer needs it means a second
    # pass over the estate for a field the payload already produces.
    ("os_version_id", ("system", "os_version_id")),
    ("kernel", ("system", "kernel")),
    ("arch", ("system", "arch")),
    # The installed server binary, on the *host* as well as on its services. A
    # machine carrying a PMM client and no database is the one an install decision is
    # about, and it has no service row for this to land on: without it here the
    # payload collected the version, shipped it over the wire, and it was dropped on
    # exactly the hosts the question is asked about. The process facts stay off the
    # host on purpose — they belong to one server process, and a host may run
    # several, so a service takes its own from the process on its port.
    ("installed_version", ("binary_version",)),
    # Mongods running here that PMM has no service for. They are host observations
    # rather than service rows because there is no service id to key a row on — see
    # the payload's find_unregistered. An arbiter is the ordinary case: it holds no
    # data, therefore no user documents, therefore SCRAM cannot authenticate and
    # `pmm-admin add mongodb` fails for it.
    ("unregistered_mongods", ("unregistered_mongods",)),
    # Whether this host can reach Percona's repository. Kept whole rather than
    # flattened to a boolean: "unreachable" is not actionable on its own, and the
    # status code, the latency and the proxy in effect are what tell an operator
    # whether to fix DNS, a certificate, or a proxy allow-list.
    ("repo", ("repo",)),
    # Install-readiness facts, collected the same way and for the same reason as
    # the OS facts above: a machine with nothing installed on it yet is exactly
    # the case an install decision is about, and it has no service row to carry
    # either fact.
    ("package_manager", ("install_readiness", "package_manager")),
    ("data_dir_free_bytes", ("install_readiness", "data_dir_free_bytes")),
)

#: The :data:`SERVICE_FIELDS` read off the host rather than out of the database: the
#: installed binary and the process serving the port. A scan that cannot query the
#: database still collects these, so a failed attempt refreshes them.
PROCESS_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("installed_version", ("binary_version",)),
    ("config_path", ("process", "config_path")),
    ("argv", ("process", "argv")),
    ("server_process", ("process", "program")),
    ("server_running", ("process", "running")),
    ("uptime_seconds", ("process", "uptime_sec")),
)

PROBE_STATUS_FIELD: tuple[str, tuple[str, ...]] = ("probe_status", ("status",))

#: Probe-record fields that belong to one **service**.
SERVICE_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    PROBE_STATUS_FIELD,
    ("version", ("database", "db_version")),
    ("git_version", ("database", "git_version")),
    ("vendor", ("database", "vendor")),
    ("replication_set", ("database", "set_name")),
    *PROCESS_FIELDS,
)

#: What a failed attempt refreshes on a service's stored document: its probe status,
#: so the document does not keep the last good scan's ``ok``, and the
#: :data:`PROCESS_FIELDS`.
FAILED_ATTEMPT_FIELDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    PROBE_STATUS_FIELD,
    *PROCESS_FIELDS,
)

#: How far past the moment a document is built a record's own ``collected_at`` may
#: lie and still be kept: the executor host's clock supplies it, and a clock this
#: close is trusted rather than corrected.
COLLECTED_AT_SKEW = timedelta(seconds=60)


def _lift(
    record: dict[str, Any], fields: tuple[tuple[str, tuple[str, ...]], ...]
) -> dict[str, Any]:
    """Lift ``fields`` out of a probe record, leaving out the ones it has no value for.

    :param record: One probe record.
    :param fields: The ``(key, path)`` pairs to lift out of it.
    :return: The lifted values, keyed as ``fields`` names them.
    """
    lifted: dict[str, Any] = {}
    for key, path in fields:
        value = _dig(record, path)
        if value is None or value in ("", []):
            continue
        lifted[key] = value
    return lifted


def _process_facts(record: dict[str, Any]) -> dict[str, Any]:
    """Lift :data:`FAILED_ATTEMPT_FIELDS` out of a failed record, ``None`` where absent.

    ``None`` rather than absent, so that
    :func:`~app.extensions.apps.om_inventory.crud.upsert_service` drops what the last
    good scan saw of a process that has since stopped, its ``argv`` and uptime among
    them, instead of keeping it beside ``server_running: false``.

    :param record: The failed probe record.
    :return: Every :data:`FAILED_ATTEMPT_FIELDS` key, with its value or ``None``.
    """
    lifted = _lift(record, FAILED_ATTEMPT_FIELDS)
    return {key: lifted.get(key) for key, _ in FAILED_ATTEMPT_FIELDS}


def _record_collected_at(record: dict[str, Any], fallback: str) -> str:
    """Read when a probe record was collected, as ISO 8601 UTC.

    The payload stamps each record with the epoch seconds it was collected at, which
    can be minutes after the sweep began: enumeration retries, and probes queued
    behind one another, all come between the two. That value is kept, normalised to
    the ISO 8601 string ``observed`` has always carried, whenever it is usable: a
    positive count of seconds no later than now plus :data:`COLLECTED_AT_SKEW`.
    Anything else is not clamped but replaced by ``fallback`` whole, because a value
    the executor's clock got that wrong says nothing about when the probe ran.

    "Now" rather than the sweep start bounds it, since a probe answering after the
    sweep began is exactly the observation worth keeping.

    :param record: One probe record.
    :param fallback: The sweep timestamp, ISO 8601, used when the record carries no
        usable ``collected_at``.
    :return: The record's own ``collected_at`` as ISO 8601 UTC, or ``fallback``.
    """
    value = record.get("collected_at")
    # ``bool`` is an ``int``, and ``True`` is not a timestamp.
    if isinstance(value, bool) or not isinstance(value, int | float):
        return fallback
    latest = utc_now() + COLLECTED_AT_SKEW
    # Written so NaN, which compares false either way, falls back too.
    if not 0 < value <= latest.timestamp():
        return fallback
    return datetime.fromtimestamp(value, UTC).replace(microsecond=0).isoformat()


def build_document(
    record: dict[str, Any],
    fields: tuple[tuple[str, tuple[str, ...]], ...],
    fallback_collected_at: str,
) -> dict[str, Any]:
    """Build one ``observed`` document out of a probe record.

    ``collected_at`` sits on the document rather than on each field: everything in one
    probe is collected at the same instant, and the granularity that can genuinely
    differ is the row — a host can be reachable while a mongod on it is not, and those
    are already two rows.

    It is when *this record* was collected, read off the record itself, so two records
    in one sweep collected at different times keep different values. The sweep
    timestamp lands here only when the record carries no usable one of its own; see
    :func:`_record_collected_at`.

    :param record: One probe record.
    :param fields: The ``(key, path)`` pairs to lift out of it.
    :param fallback_collected_at: When the sweep began, ISO 8601, stored in place of a
        missing or unusable record timestamp.
    :return: The document, always carrying at least ``collected_at``.
    """
    return {
        "collected_at": _record_collected_at(record, fallback_collected_at),
        **_lift(record, fields),
    }


@dataclass
class SweepOutcome:
    """Carry everything one sweep produced.

    A dataclass, not a tuple: the counters and the per-service records are different
    things, and positional unpacking at a call site would say which was which only by
    convention.

    :param total: Services inventory reported.
    :param resolved: ...of which mapped to a live executor host.
    :param orphaned: ...of which did not.
    :param answered: Services whose host returned a usable record.
    :param nodes: One record per mapped service; see :class:`ProbeRun`.
    :param hosts: The hosts in scope this sweep, whether or not they carry a service.
    :param host_documents: The ``observed`` document per host that answered, keyed by
        executor host — the level those attributes belong to.
    :param service_documents: The ``observed`` document per service that answered,
        keyed by PMM's service id.
    :param service_roles: The role :func:`classify_role` read off an answering
        service's record, keyed by PMM's service id. Absent where the record carried
        no server process, which :func:`~app.extensions.apps.om_inventory.crud.upsert_service`
        already treats as "this attempt saw nothing" and must not overwrite.
    :param service_errors: Why a service did not answer, keyed by PMM's service id.
        Only for services a run actually attempted: an entity nobody targeted must
        not have its timestamps touched at all.
    :param service_process_facts: What a failed record still refreshes on a service's
        document, keyed by PMM's service id; see :func:`_process_facts`.
    :param seen: ``(service, node_id)`` for every service PMM knows that resolved to
        a host in scope, orphans included — all of them get a row.
    :param attempted: PMM's service ids for the subset this run actually probed. The
        rest keep the freshness columns they already had.
    :param dispatched: Executor hosts a payload was actually sent to — every host with
        a usable executor, whether or not it serves a mapped service: a machine
        carrying a PMM client and no database is exactly the one an install decision is
        about, so it is dispatched to like any other. A host with **no** usable
        executor is not in here, and must not be: recording it as a failed attempt
        would have it accumulate a failure every sweep for a condition that is not a
        failure — there was nothing to dispatch to.
    :param host_errors: Why a host did not answer, keyed by PMM's node id. The
        dispatch's own error where it had one, and otherwise that it answered nothing;
        the estate row and the receipt both read it, so the two cannot give an
        operator two different reasons for one failure.
    :param service_error_codes: What kind of failure each of ``service_errors`` is,
        keyed the same way.
    :param host_error_codes: What kind of failure each of ``host_errors`` is, keyed
        the same way.
    """

    total: int = 0
    resolved: int = 0
    orphaned: int = 0
    answered: int = 0
    nodes: list[dict[str, Any]] = dc_field(default_factory=list)
    hosts: list[InventoryHost] = dc_field(default_factory=list)
    host_documents: dict[str, dict[str, Any]] = dc_field(default_factory=dict)
    service_documents: dict[str, dict[str, Any]] = dc_field(default_factory=dict)
    service_roles: dict[str, str] = dc_field(default_factory=dict)
    service_errors: dict[str, str] = dc_field(default_factory=dict)
    service_process_facts: dict[str, dict[str, Any]] = dc_field(default_factory=dict)
    seen: list[tuple[InventoryService, str]] = dc_field(default_factory=list)
    attempted: set[str] = dc_field(default_factory=set)
    dispatched: set[str] = dc_field(default_factory=set)
    host_errors: dict[str, str] = dc_field(default_factory=dict)
    service_error_codes: dict[str, ScanFailure] = dc_field(default_factory=dict)
    host_error_codes: dict[str, ScanFailure] = dc_field(default_factory=dict)

    def fail_service(self, service_id: str, error: str, code: ScanFailure) -> None:
        """Record why a service did not answer, and what kind of failure that is.

        One call for both, so a service cannot end up with a reason and no code.

        :param service_id: PMM's service id.
        :param error: The failure detail.
        :param code: Its kind.
        """
        self.service_errors[service_id] = error
        self.service_error_codes[service_id] = code

    def fail_host(self, node_id: str, error: str, code: ScanFailure) -> None:
        """Record why a host did not answer, and what kind of failure that is.

        :param node_id: PMM's node id.
        :param error: The failure detail.
        :param code: Its kind.
        """
        self.host_errors[node_id] = error
        self.host_error_codes[node_id] = code


#: How long to wait for PMM Extensions' own APIs before calling a sweep failed, and how often
#: to retry while waiting.
#:
#: The sweep reads the estate over HTTP from PMM Extensions itself, so a restart races its own
#: web server: beat's ``DatabaseScheduler`` sets "last run" to now on startup and fires
#: the sweep on its first tick, seconds before uvicorn has finished binding. Measured
#: on this workspace — the sweep dispatched 6 seconds before "Application startup
#: complete" and wrote a terminal ``FAILED`` carrying ``Cannot connect to host
#: localhost:8000``, on an estate where nothing was wrong. Both consumers lead with the
#: newest run, so a healthy estate presented as a failed sweep until the next tick.
#:
#: Deliberately not an operator setting: "my own web server was not up yet" is not a
#: condition anyone should have to tune, and a sweep that waits half a minute for it
#: costs nothing against a schedule measured in minutes.
STARTUP_RETRIES = 6
STARTUP_RETRY_DELAY = 5


async def enumerate_estate(
    inventory_api: RemoteAPI, tasks_api: RemoteAPI
) -> tuple[list[InventoryService], list[dict], dict[str, ExecutorState]]:
    """Read the estate from PMM Extensions' own APIs, waiting out a cold start.

    A refused connection to *our own* endpoints is not a finding about the estate, so
    it must not become one: it is retried for :data:`STARTUP_RETRIES` attempts and
    only then allowed to fail the run. Everything else raises on the first attempt —
    a 500 from inventory, or an executor backend that predates ``/hosts/states/``, is
    a real failure and waiting cannot improve it.

    Both services are read here rather than only the first, because they are two
    processes and either can be the one still starting.

    :param inventory_api: The inventory API client.
    :param tasks_api: The tasks API client.
    :return: The MongoDB services, the inventory nodes, and every known executor.
    :raises ClientConnectionError: When PMM Extensions' APIs are still unreachable after the
        last attempt.
    """
    for attempt in range(1, STARTUP_RETRIES + 1):
        try:
            services = await list_mongodb_services(inventory_api)
            nodes = await list_inventory_nodes(inventory_api)
            # Every known executor, not only the usable ones: a host served by a
            # registered-but-broken client has to resolve, or its row reports "no
            # executor" and sends the reader after an onboarding problem that is not
            # there. Dispatch still works from the usable subset.
            executor_states = await get_executor_states(tasks_api)
        except ClientConnectionError as err:
            if attempt == STARTUP_RETRIES:
                raise
            logger.info(
                "OM inventory: PMM Extensions' own API is not answering yet (%s); retrying in "
                "%ds, attempt %d of %d",
                err,
                STARTUP_RETRY_DELAY,
                attempt,
                STARTUP_RETRIES,
            )
            await asyncio.sleep(STARTUP_RETRY_DELAY)
            continue
        return services, nodes, executor_states
    raise AssertionError("unreachable: the loop returns or raises")


def _probeable_hosts_per_executor(hosts: list[InventoryHost]) -> Counter[str]:
    """Count the hosts each usable executor serves.

    Two hosts can share one executor, since :func:`build_hosts` also matches by
    address, and one dispatch then scans both.

    :param hosts: The hosts in scope.
    :return: How many hosts with a usable executor each executor serves.
    """
    return Counter(
        host.executor_host for host in hosts if host.has_executor and host.executor_host
    )


class SweepProgress:
    """Report how far a sweep has got; this base records nothing."""

    async def started(self, hosts: list[InventoryHost]) -> None:
        """Note the hosts the sweep covers, once it knows them.

        :param hosts: The hosts in scope.
        """

    async def host_done(self, result: HostProbeResult) -> None:
        """Note one executor's scan as come back.

        :param result: Its outcome.
        """


class RunProgress(SweepProgress):
    """Write a running sweep's progress onto its run row as the sweep makes it.

    Without it the row says nothing but ``running`` until the sweep ends, tens of
    seconds later. The counts are kept here and written whole, under a lock, rather
    than incremented in the database: every result comes back on this event loop, so
    these counts are the true ones and the writes cannot interleave. A result finishes
    every host its executor serves, so ``hosts_finished`` counts the same hosts as
    ``hosts_probeable`` and reaches it when the last one comes back. Best-effort: a
    write that fails is logged and the sweep carries on, since progress is for a
    reader and the outcome is the record.

    :param run_id: The run being swept.
    """

    def __init__(self, run_id: UUID) -> None:
        """Track one run.

        :param run_id: The run being swept.
        """
        self._run_id = run_id
        self._total = 0
        self._per_executor: Counter[str] = Counter()
        self._finished = 0
        self._lock = asyncio.Lock()

    async def started(self, hosts: list[InventoryHost]) -> None:
        """Record how many hosts the sweep covers, and which executors serve them.

        :param hosts: The hosts in scope.
        """
        async with self._lock:
            self._total = len(hosts)
            self._per_executor = _probeable_hosts_per_executor(hosts)
            await self._write()

    async def host_done(self, result: HostProbeResult) -> None:
        """Count every host the result's executor serves as come back.

        :param result: One executor's outcome.
        """
        async with self._lock:
            self._finished += self._per_executor[result.executor_host]
            await self._write()

    async def _write(self) -> None:
        """Store the counts on the run row, logging rather than raising on failure.

        A run no longer running keeps the counts it ended with.
        """
        try:
            async with get_async_session_maker()() as session:
                await touch_run(
                    session,
                    self._run_id,
                    hosts_total=self._total,
                    hosts_probeable=self._per_executor.total(),
                    hosts_finished=self._finished,
                )
        except Exception:
            logger.warning(
                "OM inventory: could not record progress of sweep %s",
                self._run_id,
                exc_info=True,
            )


async def sweep(
    observed_at: str,
    node_ids: list[str] | None = None,
    progress: SweepProgress | None = None,
    run_id: UUID | None = None,
) -> SweepOutcome:
    """Map, probe and collect, without touching the run row.

    Split out so :func:`run_probe` reads as the lifecycle it is — create, work,
    record — rather than interleaving the two.

    A scope narrows *everything downstream of enumeration*, not the enumeration
    itself: hosts are still listed from inventory, because that is how a scoped id is
    recognised as a host at all, and then everything outside the scope is dropped
    before a single dispatch is made. Nothing outside it is written: an entity this
    run did not attempt keeps every timestamp it had, so refreshing one host cannot
    make the rest of the estate look failed.

    :param observed_at: When the sweep began, ISO 8601. It lands only in a document's
        ``collected_at``, and only when the record carries no usable timestamp of its
        own; the run row and the entity freshness columns are stamped separately.
    :param node_ids: The hosts to refresh, or ``None`` for the whole estate.
    :param progress: Where to report how far the sweep has got, if anywhere.
    :param run_id: The run sweeping, recorded on every probe it dispatches.
    :return: What the sweep reached, collected and saw per service.
    """
    progress = progress or SweepProgress()

    # Both services authenticate; outside request context there is no user session to
    # borrow, so the sweep rides the internal service token the same way the scheduled
    # inventory sync does. ``auth`` is a sync context manager setting a header for its
    # block, so every call that needs it has to be made inside.
    token = get_internal_token()
    async with _held_clients() as (inventory_api, tasks_api):
        with inventory_api.auth(token), tasks_api.auth(token):
            services, nodes, executor_states = await enumerate_estate(
                inventory_api, tasks_api
            )
            mapped = map_services(services, usable_executor_hosts(executor_states))
            # Hosts are enumerated from nodes rather than derived from the services just
            # mapped: a host with no database has no service to derive it from, and that
            # is the host worth having a row for.
            hosts = build_hosts(nodes, services, executor_states)
            if node_ids:
                hosts, services, mapped = narrow_to_scope(
                    hosts, services, mapped, node_ids
                )
            await progress.started(hosts)
            # Every host with an executor is dispatched to, service or no service:
            # a machine with a PMM client and no database is the one an install
            # decision is about, and it has no service to be reached through.
            host_results = await probe_all(
                tasks_api,
                mapped,
                executor_hosts=_probeable_hosts_per_executor(hosts),
                on_host_done=progress.host_done,
                run_id=run_id,
                collect_capability=True,
            )

    outcome = SweepOutcome(total=len(mapped), hosts=hosts, dispatched=set(host_results))
    # One document per host that answered, from the host's own record rather than
    # from whichever of its services happened to report.
    for executor_host, result in host_results.items():
        if result.host_record is not None:
            # The agent's elevation rides the estate document so the nodes view reads it
            # like os/kernel, keyed the same way the observation scans flatten it.
            document = build_document(result.host_record, HOST_FIELDS, observed_at)
            document.update(_flatten_record(_agent_facts(result.host_record)))
            outcome.host_documents[executor_host] = document

    # ...and one error per host that did not, keyed by node id because that is what
    # both the estate row and the receipt are keyed by. The dispatch already knows why
    # — a timeout, a 409, a release that failed, a payload that crashed — and losing
    # it here is losing it for good: ``last_error`` is what an operator reads, and a
    # generic string sends them to look for a fault the sweep could already name.
    for host in hosts:
        result = host_results.get(host.executor_host or "")
        if result is None or result.host_record is not None:
            continue
        # The fallback is not decoration: a dispatch that succeeded and printed no
        # host line has no error of its own, and that *is* the finding.
        if result.error:
            outcome.fail_host(
                host.node_id, result.error, result.error_code or ScanFailure.UNKNOWN
            )
        else:
            outcome.fail_host(
                host.node_id,
                "the scan finished but reported nothing about this node",
                ScanFailure.NO_OUTPUT,
            )

    node_ids_by_host = _index_hosts(outcome)

    for entry in mapped:
        host_result = host_results.get(entry.executor_host or "")
        record = _record_for(entry, host_results)

        if entry.resolution == NodeResolution.ORPHANED:
            outcome.orphaned += 1
        else:
            outcome.resolved += 1
            if _answered(record):
                outcome.answered += 1

        _record_entity(
            outcome, entry, record, host_result, node_ids_by_host, observed_at
        )

    outcome.nodes = _build_receipt(outcome, mapped, host_results, node_ids_by_host)
    return outcome


def _build_receipt(
    outcome: SweepOutcome,
    mapped: list[Any],
    host_results: dict[str, Any],
    node_ids: dict[str | None, str],
) -> list[dict[str, Any]]:
    """Record what the sweep attempted, one entry per **host**.

    Host-oriented rather than service-oriented, because a sweep attempts hosts: a
    flat list of services would mean a machine carrying a PMM client and no database
    - the case OM most exists to describe - appears nowhere in it at all, however
    many times it is probed. A reader looking for ``pmm-client-node00`` would find
    the sweep counted it and could not see it.

    One dispatch covers every service on a host, so the host owns the timing and the
    failure; its services carry only what is theirs. That is also why the duration is
    reported once, on the host, rather than repeated identically across its
    services, which would read as several measurements when it is one.

    Outcomes only, deliberately: what the probe *found* belongs to the estate, where
    it is upserted and stays current, and carrying it here too would be a second copy
    that goes stale the moment the next sweep runs. ``task_history_id`` is the
    exception that proves it — not a finding, but a pointer to where the raw output
    of this attempt can still be read, in the Nomad task log the receipt itself never
    holds.

    :param outcome: The sweep in progress.
    :param mapped: The services, each with the executor host it resolved to.
    :param host_results: What each dispatch returned, keyed by executor host.
    :param node_ids: Node ids keyed by the names and addresses a service knows.
    :return: One entry per host, each carrying its services.
    """
    by_node: dict[str, list[dict[str, Any]]] = {}
    for entry in mapped:
        node_id = node_ids.get(entry.service.node_name) or node_ids.get(
            entry.service.node_address
        )
        record = _record_for(entry, host_results)
        by_node.setdefault(node_id or "", []).append(
            {
                # PMM's service UUID, as everywhere else in this app. Null where
                # inventory holds none.
                "service_id": entry.service.external_id,
                "service_name": entry.service.name,
                "answered": _answered(record),
                "error": outcome.service_errors.get(entry.service.external_id or ""),
            }
        )

    receipt = []
    for host in outcome.hosts:
        result = host_results.get(host.executor_host or "")
        receipt.append(
            {
                "node_id": host.node_id,
                "host_name": host.name,
                "executor_host": host.executor_host,
                # How the executor was matched, or that it was not. `orphaned` is why
                # nothing ran, and it is not an error.
                "resolution": str(host.resolution),
                # Whether the *host* answered, which is a different question from
                # whether its services did: a host with no database can answer
                # perfectly well and have no services at all.
                "answered": bool(result and result.host_record is not None),
                "duration_seconds": result.duration_seconds if result else None,
                # The dispatch's own task history id, so a reader can open the
                # probe's raw output — the receipt keeps outcomes only, and this is
                # how it stays reachable rather than gone. ``None`` when the dispatch
                # never got one back (see ``HostProbeResult.task_history_id``).
                "task_history_id": result.task_history_id if result else None,
                "error": (result.error if result else None)
                or outcome.host_errors.get(host.node_id),
                "services": by_node.get(host.node_id, []),
            }
        )
    return receipt


def narrow_to_scope(
    hosts: list[InventoryHost],
    services: list[InventoryService],
    mapped: list[Any],
    node_ids: list[str],
) -> tuple[list[InventoryHost], list[InventoryService], list[Any]]:
    """Drop everything the caller did not ask about.

    Services are matched to hosts by name and address, as everywhere else in this app:
    a service knows its node's name, not PMM's node id, and this is the same join
    :func:`_index_hosts` does in the other direction.

    An id that names no enumerated host silently contributes nothing here, because the
    endpoint has already rejected it with a 404. Reaching this function it can only
    mean the estate changed between the request and the sweep, and refreshing the rest
    of the scope is a better answer than failing the run.

    :param hosts: Every enumerated host.
    :param services: Every MongoDB service.
    :param mapped: Every service paired with its executor.
    :param node_ids: The hosts to keep.
    :return: The hosts, services and mappings inside the scope.
    """
    wanted = set(node_ids)
    scoped_hosts = [host for host in hosts if host.node_id in wanted]

    names = {host.name for host in scoped_hosts}
    names |= {host.address for host in scoped_hosts if host.address}

    def on_scope(service: InventoryService) -> bool:
        return service.node_name in names or service.node_address in names

    scoped_services = [service for service in services if on_scope(service)]
    scoped_mapped = [entry for entry in mapped if on_scope(entry.service)]

    logger.info(
        "OM inventory: scoped to %d host(s) of %d, %d service(s) of %d",
        len(scoped_hosts),
        len(hosts),
        len(scoped_services),
        len(services),
    )
    return scoped_hosts, scoped_services, scoped_mapped


def _index_hosts(outcome: SweepOutcome) -> dict[str | None, str]:
    """Index the enumerated hosts by every name a service might know them by.

    A service carries its node's *name and address*; the host rows carry PMM's node
    id. This is the one place the two are joined, and it is why enumeration keeps
    both.

    :param outcome: The sweep in progress.
    :return: Node ids keyed by host name and address.
    """
    node_ids: dict[str | None, str] = {}
    for host in outcome.hosts:
        node_ids[host.name] = host.node_id
        if host.address:
            node_ids.setdefault(host.address, host.node_id)
    return node_ids


def _record_entity(
    outcome: SweepOutcome,
    entry: Any,
    record: dict[str, Any] | None,
    host_result: HostProbeResult | None,
    node_ids: dict[str | None, str],
    observed_at: str,
) -> None:
    """Fold one mapped service into the entity writes the sweep will make.

    An orphan still gets a row — it is a service PMM knows about, and a listing that
    hid it would report a healthier estate than exists. What it does not get is an
    *attempt*: nothing was run against it, so marking it failed would make a host
    whose executor is simply absent look like a host that refused to answer.

    :param outcome: The sweep in progress.
    :param entry: The mapped service.
    :param record: Its probe record, or ``None`` when it did not answer.
    :param host_result: The dispatch result for its executor host.
    :param node_ids: Node ids keyed by host name and address.
    :param observed_at: When the sweep began, ISO 8601: the ``collected_at`` fallback
        for a record carrying no usable timestamp of its own.
    """
    if entry.service.external_id is None:
        # No PMM service id, no row: the key is what the consumer joins on, and an
        # unkeyable row could never be read back.
        return

    node_id = node_ids.get(entry.service.node_name) or node_ids.get(
        entry.service.node_address
    )
    if node_id is None:
        logger.warning(
            "OM inventory: not storing service %r -- its node (name=%r address=%r) "
            "is not in the enumerated estate",
            entry.service.name,
            entry.service.node_name,
            entry.service.node_address,
        )
        return

    outcome.seen.append((entry.service, node_id))
    if entry.resolution == NodeResolution.ORPHANED:
        return
    outcome.attempted.add(entry.service.external_id)

    if record is None:
        if host_result and host_result.error:
            outcome.fail_service(
                entry.service.external_id,
                host_result.error,
                host_result.error_code or ScanFailure.UNKNOWN,
            )
        else:
            outcome.fail_service(
                entry.service.external_id,
                "the node answered, but the scan reported nothing for this service",
                ScanFailure.NO_OUTPUT,
            )
        return

    failure = _record_failure(record)
    if failure is not None:
        # A failed attempt like any other: no document, so the last good one stays,
        # and no role, so the one it last answered with is not blanked out. Only what
        # it read off the host itself is refreshed.
        outcome.fail_service(entry.service.external_id, *failure)
        outcome.service_process_facts[entry.service.external_id] = _process_facts(
            record
        )
        return

    outcome.service_documents[entry.service.external_id] = build_document(
        record, SERVICE_FIELDS, observed_at
    )
    role = classify_role(record)
    if role is not None:
        outcome.service_roles[entry.service.external_id] = role


async def finalise(
    session: AsyncSession, run_id: UUID, outcome: SweepOutcome
) -> ProbeRun:
    """Write what the sweep did onto its run row, and close it.

    A function rather than a block inside the sweep so the counters can be asserted
    without dispatching anything. They are the run's whole receipt, and every one of
    them is derived - a mistake here is invisible until someone reads a history and
    draws the wrong conclusion from it.

    Both sets are taken from the same lists the estate was written from rather than
    counted independently, so the receipt and the rows cannot disagree about what
    happened.

    :param session: The database session.
    :param run_id: The run being closed.
    :param outcome: What the sweep produced.
    :return: The stored row.
    """
    # call-shape-dup-ok: the manager's own canonical accessor, and the sites fetch the run for unrelated reasons (finalise, progress, the pre-sweep checks), so a wrapper would name none of them and would hide the manager a reader expects to see.
    finished = await ProbeRunManager.get(session, id=run_id)
    finished.status = terminal_status(outcome)
    finished.finished_at = utc_now()
    # Cleared for a run the lease failed before this sweep finished after all.
    finished.error = None
    finished.services_total = outcome.total
    finished.services_resolved = outcome.resolved
    finished.services_orphaned = outcome.orphaned
    finished.services_answered = outcome.answered
    # Hosts as well as services, because a sweep attempts both. A host-only refresh
    # would otherwise report "0 of 0 services", which reads exactly like a run that
    # did nothing — on the one host OM most exists to describe.
    per_executor = _probeable_hosts_per_executor(outcome.hosts)
    finished.hosts_total = len(outcome.hosts)
    finished.hosts_probeable = per_executor.total()
    finished.hosts_answered = sum(
        per_executor[executor] for executor in outcome.host_documents
    )
    finished.hosts_finished = sum(
        per_executor[executor] for executor in outcome.dispatched
    )
    finished.nodes = outcome.nodes
    return await ProbeRunManager.save(session, finished)


async def persist_estate(outcome: SweepOutcome, run_id: UUID) -> None:
    """Write what the sweep saw into ``om.om_host`` and ``om.om_service``.

    Hosts first, and in one transaction with the services: ``om.om_service.node_id`` is
    a real foreign key, so a service whose host row does not exist yet cannot be
    inserted.

    Every enumerated entity is written; only the ones this run actually probed have
    their freshness columns moved. A host with no executor is *seen* every sweep and
    *probed* by none of them, so its row and its ``executor_host`` stay current while
    its failure history stays where it was — which is what keeps "unreachable for
    three days" from resetting to "unreachable since the last sweep".

    A service the sweep no longer enumerates on a swept host, because PMM has retired it,
    is removed so the estate does not keep it forever; the removal is scoped to the hosts
    this sweep covered, so a scoped refresh never drops another host's services.

    :param outcome: What the sweep produced.
    :param run_id: The run being recorded.
    """
    session_maker = get_async_session_maker()
    async with session_maker() as session:
        for host in outcome.hosts:
            document = outcome.host_documents.get(host.executor_host or "")
            attempted = host.executor_host in outcome.dispatched
            await upsert_host(
                session,
                node_id=host.node_id,
                name=host.name,
                address=host.address,
                executor_host=host.executor_host,
                observed=document,
                # Passed separately from ``observed`` because it is not a probe
                # fact: PMM Extensions knows it without running anything, so it is refreshed
                # on every sweep like the host's name and address, including for
                # the hosts no probe was ever dispatched to.
                executor=host.executor_document,
                error=None if document else outcome.host_errors.get(host.node_id),
                error_code=None
                if document
                else outcome.host_error_codes.get(host.node_id),
                run_id=run_id,
                attempted=attempted,
            )
        # Before the services: ``om.om_service.node_id`` is a real foreign key, so the
        # host rows have to be in the transaction first.
        await session.flush()

        for service, node_id in outcome.seen:
            service_id = service.external_id or ""
            await upsert_service(
                session,
                service_id=service_id,
                node_id=node_id,
                name=service.name,
                port=service.port,
                role=outcome.service_roles.get(service_id),
                observed=outcome.service_documents.get(service_id),
                error=outcome.service_errors.get(service_id),
                error_code=outcome.service_error_codes.get(service_id),
                process_facts=outcome.service_process_facts.get(service_id),
                run_id=run_id,
                attempted=service_id in outcome.attempted,
            )
        await prune_services(
            session,
            node_ids=[host.node_id for host in outcome.hosts],
            keep_service_ids={
                service.external_id
                for service, _ in outcome.seen
                if service.external_id
            },
        )
        await session.commit()


def terminal_status(outcome: SweepOutcome) -> ProbeRunStatus:
    """Derive a sweep's terminal status from what it reached.

    Judged on **dispatches and services together**, not services alone. Services alone
    was right while every dispatch existed to reach one, and it stopped being right
    the moment a host could be probed for its own sake: a refresh of a machine with a
    PMM client and no database resolves no services at all, and would have been
    reported ``FAILED`` for doing exactly what it was asked. Measured that way on a
    scoped refresh of ``standalone-node00``, which is what prompted this.

    Orphans still do not count against a run: a service whose node runs no healthy
    executor is a fact about the estate, not a failure of the sweep. Reaching *nothing*
    is different — no host answered and no service resolved — and that is OM's
    infrastructure being unavailable, which is the condition the probe exists to
    surface.

    "Nothing" means nothing *answered*, which is not the same as nothing being tried.
    Reserving ``FAILED`` for having attempted nothing at all would make a run that
    dispatched to twelve hosts and got twelve failures ``PARTIAL`` instead — the one
    status that says "look at OM itself" unreachable in the case that most needs it,
    and a total outage would read as "some of the estate is fine" to anything
    automating against it.

    :param outcome: What the sweep produced.
    :return: The status.
    """
    attempted = len(outcome.dispatched) + outcome.resolved
    answered = len(outcome.host_documents) + outcome.answered

    if not attempted:
        return ProbeRunStatus.FAILED
    if answered == attempted:
        return ProbeRunStatus.SUCCESS
    if not answered:
        return ProbeRunStatus.FAILED
    return ProbeRunStatus.PARTIAL


class RunLostError(Exception):
    """Signal that a sweep's run was failed under it, so the sweep must stop.

    :param run_id: The run.
    """

    def __init__(self, run_id: UUID) -> None:
        """Name the run.

        :param run_id: The run.
        """
        super().__init__(run_id)
        self.run_id = run_id


@asynccontextmanager
async def _heartbeat(run_id: UUID) -> AsyncGenerator[None]:
    """Write the run every :data:`HEARTBEAT_INTERVAL`, and stop the block if it is lost.

    :func:`conflicting_run` fails a running run that goes :data:`RUN_LEASE` without a
    write, so this is what tells a live sweep from one whose worker is gone. A write
    that fails is logged and the next one still made, like :class:`RunProgress`'s.
    A write that finds the run no longer running means the lease ran out while the
    database was away and a newer scan may hold its hosts, so the block is cancelled
    and :class:`RunLostError` raised in its place.

    :param run_id: The run being swept.
    :raises RunLostError: When the run was failed while the block ran.
    """
    block = asyncio.current_task()
    lost = False

    async def beat() -> None:
        nonlocal lost
        while True:
            try:
                async with get_async_session_maker()() as session:
                    if not await touch_run(session, run_id):
                        lost = True
                        if block is not None:
                            block.cancel()
                        return
            except Exception:
                logger.warning(
                    "OM inventory: could not mark sweep %s alive",
                    run_id,
                    exc_info=True,
                )
            await asyncio.sleep(HEARTBEAT_INTERVAL.total_seconds())

    beating = asyncio.create_task(beat())
    try:
        yield
    except asyncio.CancelledError:
        # Only the cancellation the beat made becomes RunLostError; another is kept.
        if not lost or block is None or block.uncancel() > 0:
            raise
        raise RunLostError(run_id) from None
    finally:
        beating.cancel()
        await asyncio.wait({beating})


async def _fail_run(run_id: UUID, error: str) -> None:
    """Drive a run to ``FAILED`` after the sweep raised, unless it already finished.

    :param run_id: The run's id.
    :param error: The failure detail.
    """
    async with get_async_session_maker()() as session:
        await fail_running_run(session, run_id, error)


def _refusal(*, automatic: bool) -> str | None:
    """Say why a sweep must not start now, by the freshly published snapshot.

    ``AUTO_SCAN`` is read again here because a queued message can outlive the
    ``AUTO_SCAN`` it was queued under.

    :param automatic: Whether beat or switching on started it, rather than a request.
    :return: The reason, or ``None`` when it may start.
    """
    if not om_inventory_settings.ENABLED:
        return SWITCHED_OFF_DETAIL
    if automatic and not om_inventory_settings.AUTO_SCAN:
        return AUTO_SCAN_OFF_DETAIL
    return None


async def run_probe(
    execution_id: UUID | None = None,
    node_ids: list[str] | None = None,
    *,
    automatic: bool = False,
) -> UUID:
    """Run one probe sweep and write what it found into the estate.

    The run row is created before the work starts so a caller can be answered with an
    id immediately. Its terminal status is written here, unless its sweep is lost:
    :func:`conflicting_run` then fails it once the run's lease runs out. A run that
    is no longer running when its message arrives is left as it is.

    ``ENABLED`` is re-checked here rather than only at the trigger endpoint because
    beat calls this task directly. A sweep refused for either that or the
    single-flight check is recorded ``SKIPPED`` with the reason named, never left
    ``RUNNING``, where it would hold every host until its lease runs out.

    The check reads the override **as stored**, republishing the snapshot first,
    because a worker's own snapshot advances only at task boundaries and at most
    once per ``SETTINGS_OVERRIDE.REFRESH_INTERVAL``. Reading the snapshot alone is
    sweep, so the estate is not empty for a whole ``SCHEDULE`` interval - and any
    worker child that refreshed less than ``REFRESH_INTERVAL`` ago picks that sweep
    up still holding the pre-change value, so the one sweep whose purpose is to
    spare the wait is refused and a first-time user meets an error on the first
    page they open. In the other
    first-time user meets an error on the first page they open. In the other
    direction a sweep enqueued shortly before the switch went off would run on a
    stale yes.

    :param execution_id: An already-created run's id, passed by the trigger endpoint.
        ``None`` mints a fresh run.
    :param node_ids: The hosts to refresh, or ``None`` for the whole estate. Taken
        from the caller rather than read back off the run row so a scheduled sweep,
        which has no row until this function makes one, takes the same path.
    :param automatic: Whether switching on queued it, so ``AUTO_SCAN`` applies as it
        does to a scheduled sweep.
    :return: The run's id.
    """
    session_maker = get_async_session_maker()
    async with session_maker() as session:
        if execution_id is None:
            # Written now, as this worker starts it, so it is on the lease from the
            # start and not given the wait for a worker to start it.
            run = await ProbeRunManager.save(
                session, ProbeRun(scope=node_ids, updated_at=utc_now())
            )
            run_id = run.id
        else:
            # Renews the run's lease as well as checking it, so the checks below
            # cannot outlast it.
            if not await touch_run(session, execution_id):
                logger.info(
                    "OM inventory: sweep %s not started -- it is no longer running",
                    execution_id,
                )
                return execution_id
            run_id = execution_id

        # ``publish_snapshot`` fires no rebind callback, which is why this is safe
        # here and not from a web process; see
        # ``republish_extensions_settings_snapshot``.
        # ``om_inventory_settings`` is annotated as the settings class it proxies,
        # so passing it where a proxy is expected needs the same ignore
        # ``app_owned_settings.py`` already carries for the identical hand-off.
        await publish_snapshot(
            om_inventory_settings,  # ty: ignore[invalid-argument-type]
            session,
            OmInventorySettings,
        )
        off = _refusal(automatic=automatic or execution_id is None)
        if off is not None:
            if await skip_running_run(session, run_id, off):
                logger.info("OM inventory: sweep %s skipped -- %s", run_id, off)
            return run_id

        # The same single-flight check the trigger endpoint makes, repeated here
        # because **the schedule does not go through the endpoint**. Beat calls this
        # task directly, so with the check only in the handler a scheduled sweep would
        # start on top of one already dispatching. Both then enqueue the same job for
        # the same host, the Tasks layer refuses the duplicate, and the loser records
        # a 409 against a host that is perfectly healthy — moving its failure
        # timestamps for a race rather than a fault. Measured happening on this
        # workspace's sandbox: two full sweeps 31 seconds apart, four healthy hosts
        # marked unanswered.
        #
        # Excluding this run's own row matters: the trigger endpoint creates it before
        # dispatching, so without that the task would refuse itself every time.
        blocking = await conflicting_run(
            session,
            node_ids,
            exclude=run_id,
            stale_after=om_inventory_settings.STALE_RUN_AFTER,
        )
        if blocking is not None:
            detail = await conflict_detail(session, blocking, node_ids)
            if await skip_running_run(session, run_id, detail):
                logger.info("OM inventory: sweep %s skipped -- %s", run_id, detail)
            return run_id

    observed_at = utc_now().isoformat()
    try:
        async with _heartbeat(run_id):
            outcome = await sweep(observed_at, node_ids, RunProgress(run_id), run_id)
            # The estate goes in before the run reaches a terminal status, so a reader
            # that sees a finished run always finds the rows that run produced. Covered
            # by the same try as the sweep itself: a raise here or in ``finalise`` has
            # to reach the failure path too, or the run is failed only when its lease
            # runs out, without the error that ended it.
            await persist_estate(outcome, run_id)
        # Past the heartbeat, whose next write would take the finished run for lost.
        async with session_maker() as session:
            await finalise(session, run_id, outcome)
    except RunLostError:
        logger.warning(
            "OM inventory: sweep %s stopped -- it was failed while it ran",
            run_id,
        )
        return run_id
    except Exception as exc:
        logger.exception("OM inventory: sweep %s failed", run_id)
        await _fail_run(run_id, str(exc))
        return run_id

    # Deliberately outside the failure path above: a run that persisted and
    # finalised successfully is done, and a pruning failure afterwards is its own
    # problem — it must not rewrite a completed run's status to failed.
    async with session_maker() as session:
        await prune_runs(session, om_inventory_settings.RUN_RETENTION)
    status = terminal_status(outcome)

    logger.info(
        "OM inventory: sweep %s %s -- %d service(s), %d resolved, %d answered",
        run_id,
        status,
        outcome.total,
        outcome.resolved,
        outcome.answered,
    )
    return run_id


async def _finish_scan(
    session: AsyncSession,
    run_id: UUID,
    status: ProbeRunStatus,
    *,
    services_total: int = 0,
    services_answered: int = 0,
) -> None:
    """Record a scan run's terminal status and service counts, unless already final.

    :param session: The database session.
    :param run_id: The run to finish.
    :param status: The terminal status to write.
    :param services_total: Subjects this scan asked for that carried a service id.
    :param services_answered: ...of which returned a usable service record.
    """
    await ProbeRunManager.update_running(
        session,
        run_id,
        {
            "status": status,
            "finished_at": utc_now(),
            "services_total": services_total,
            "services_answered": services_answered,
        },
    )


def _scan_terminal_status(observed: int, total: int) -> ProbeRunStatus:
    """Pick a scan's terminal status from how many subjects it observed.

    :param observed: Subjects whose facts were collected and stored.
    :param total: Subjects the scan was asked to collect.
    :return: ``FAILED`` when none were observed, including a scan with no subjects,
        ``SUCCESS`` when every subject was, and ``PARTIAL`` when some were.
    """
    if observed == 0:
        return ProbeRunStatus.FAILED
    if observed == total:
        return ProbeRunStatus.SUCCESS
    return ProbeRunStatus.PARTIAL


#: The probe-record fields a scan keeps as public facts: OS and kernel identity,
#: process liveness, the installed binary, MongoDB topology, version and state, and
#: the config file's own non-secret facts - its path, the TLS mode and the keyFile
#: path (the path alone, never the keyFile's secret contents). The ``uninstall_check``
#: entries are the credential-free removal-readiness facts :func:`_uninstall_check_facts`
#: derives, not raw record leaves - marker presence and its sealed-match run id, host
#: reachability, the owned-package set, the config and binary fingerprints, and the
#: agent's measured elevation (``agent.elevation``) with the ``can_elevate`` the teardown
#: gates on. Every other field a record carries is left unclassified so
#: ``ingestible_facts`` drops it
#: fail-closed - a process ``argv`` (credentials), ``database.raw`` (the raw command
#: output), the database error detail, the host name, and the repository facts.
PROBE_FACT_ALLOWLIST: frozenset[str] = frozenset(
    {
        "system.os_name",
        "system.os_id",
        "system.os_version_id",
        "system.kernel",
        "system.arch",
        "process.running",
        "process.program",
        "process.pid",
        "process.uptime_sec",
        "repo.reachable",
        "install_readiness.package_manager",
        "install_readiness.package_manager_present",
        "install_readiness.data_dir_free_bytes",
        "install_readiness.no_mongod",
        "binary_version",
        "database.db_version",
        "database.git_version",
        "database.vendor",
        "database.storage_engine",
        "database.is_writable_primary",
        "database.is_arbiter",
        "database.set_name",
        "database.state",
        "database.config_sha256",
        "database.config_file",
        "database.tls_mode",
        "database.keyfile_path",
        "uninstall_check.marker_present",
        "uninstall_check.marker_run_id",
        "uninstall_check.host_reachable",
        "uninstall_check.owned_packages",
        "uninstall_check.config_sha256",
        "uninstall_check.binary_version",
        "uninstall_check.can_elevate",
        "import.replset_name",
        "import.replset_config",
        "import.is_arbiter",
        "import.automation_verified",
        "agent.elevation",
        "agent.user",
    }
)


def _scan_target(subject: ScanSubject, service: OmService | None) -> MappedService:
    """Build the probe target for one subject from its host and known port.

    The subject carries the identity a managed scan needs on its own — the host to
    reach and the service id the record is keyed by — so the cached ``service`` is
    only an enrichment, and a subject with none is still a target. The port is taken
    from the subject first, then the cached service, then the MongoDB default, so a
    member the monitored sweep has not yet recorded is still probed on its own port.
    The probe is dispatched to the subject's ``host`` and connects to its
    ``connect_host`` when it carries one, otherwise to ``host``.

    :param subject: The subject to probe, carrying the dispatch host, an optional
        connect host that overrides it for the MongoDB connection, the key its
        observation lands under, and the port when pmm-managed sent one.
    :param service: The cached service for the subject, or ``None`` when the monitored
        sweep has not recorded it; it supplies a name and a port fallback only.
    :return: The subject's service paired with its host, as the probe dispatches one.
    """
    cached_port = service.port if service is not None else None
    cached_name = service.name if service is not None else None
    inventory_service = InventoryService(
        service_id=None,
        external_id=subject.service_id,
        name=cached_name or subject.subject_key,
        port=subject.port or cached_port or DEFAULT_MONGODB_PORT,
        node_name=None,
        node_address=subject.connect_host or subject.host,
    )
    return MappedService(inventory_service, subject.host, NodeResolution.ADDRESS)


def _flatten_record(record: Mapping[str, Any], prefix: str = "") -> dict[str, Any]:
    """Flatten a probe record's nested facts to a flat ``dotted.name`` map.

    :param record: The parsed probe record, or a sub-document of it.
    :param prefix: The dotted path of the sub-document being flattened.
    :return: Every leaf value keyed by its dotted path.
    """
    flat: dict[str, Any] = {}
    for key, value in record.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten_record(value, f"{name}."))
        else:
            flat[name] = value
    return flat


def _probe_facts_from_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """Classify a subject's probe record into the facts and classes a scan folds in.

    Every leaf is carried as a fact; only the fields in :data:`PROBE_FACT_ALLOWLIST`
    are classified :attr:`FactClass.PUBLIC`, so every other field is dropped
    fail-closed when the observation is ingested.

    :param record: The subject's parsed probe record.
    :return: The ``facts`` and ``classes`` mapping ``ingest_collected`` folds in.
    """
    facts = _flatten_record(record)
    classes = {name: FactClass.PUBLIC for name in facts if name in PROBE_FACT_ALLOWLIST}
    return {"facts": facts, "classes": classes}


def _install_readiness_facts(host_record: Mapping[str, Any]) -> dict[str, Any]:
    """Classify an install node's readiness facts from the host's own probe record.

    An install node has no service, so its readiness is the host-level OS, repository,
    package-manager, free-space and process facts the payload collects for every host,
    not a service record's replica-set and database facts. Two booleans are derived so
    the consumer gates on a ready-or-not fact rather than reconstructing the polarity:
    ``package_manager_present`` and ``no_mongod``. The agent's measured elevation is
    folded in under ``agent`` so the install gate reads whether each node's agent can
    become root to install and manage mongod.

    :param host_record: The host's own parsed probe record, carrying the capability report.
    :return: The ``facts`` and ``classes`` mapping ``ingest_collected`` folds in.
    """
    install_readiness = dict(host_record.get("install_readiness") or {})
    process = host_record.get("process") or {}
    install_readiness["package_manager_present"] = (
        install_readiness.get("package_manager") is not None
    )
    install_readiness["no_mongod"] = not process.get("running")
    readiness = {
        "system": host_record.get("system") or {},
        "repo": host_record.get("repo") or {},
        "install_readiness": install_readiness,
        "process": process,
        **_agent_facts(host_record),
    }
    return _probe_facts_from_record(readiness)


def _agent_facts(host_record: Mapping[str, Any]) -> dict[str, Any]:
    """Project the agent's elevation and username from the host's capability report.

    The capability probe is host-wide, so every profile in
    :data:`CAPABILITY_SCAN_PROFILES` reads the agent's elevation (and its username, when
    the probe reported a valid one) from the host record. A host whose probe did not run
    carries no report, and the agent facts are omitted so elevation reads as unmeasured
    rather than as a value.

    :param host_record: The host's own probe record, carrying the capability report.
    :return: ``{"agent": {...}}`` with the elevation and any username, or ``{}`` when no
        capability report was collected.
    """
    capability_report = host_record.get("capability_report")
    if not capability_report:
        return {}
    facts = capability_facts(capability_report)
    agent: dict[str, Any] = {"elevation": facts["agent.elevation"]}
    user = facts.get("agent.user")
    if user is not None:
        agent["user"] = user
    return {"agent": agent}


def _uninstall_check_facts(
    record: Mapping[str, Any] | None, host_record: Mapping[str, Any]
) -> dict[str, Any]:
    """Classify a member's uninstall-readiness facts for an ``uninstall_check`` scan.

    Uninstall readiness is credential-free: the facts a teardown decision needs are the
    on-host install marker (the proof the deployment is PMM's own to remove), the owned
    package set, the installed binary and config fingerprints, and the agent's measured
    elevation - all read without a database login, so they survive a member whose mongod
    is stopped and whose service record reports a failed probe. The member answered the
    dispatch to be ingested at all, so ``host_reachable`` is ``True``; an unreachable
    member yields no observation and reads as missing rather than reachable.
    ``marker_present`` and ``can_elevate`` are derived so the consumer gates on
    ready-or-not facts, and the run id, owned packages, config hash, binary version and
    elevation are carried only when the probe read them.

    :param record: The member's own probe record, or ``None`` when its host answered but
        the member returned none; the marker run id, binary version and config hash are
        read from it.
    :param host_record: The host's own probe record, carrying the owned-package set and
        the capability report the agent's elevation is read from.
    :return: The ``facts`` and ``classes`` mapping ``ingest_collected`` folds in.
    """
    record = record or {}
    database = record.get("database")
    database = database if isinstance(database, dict) else {}
    marker_run_id = record.get("marker_run_id")
    uninstall_check: dict[str, Any] = {
        "host_reachable": True,
        "marker_present": marker_run_id is not None,
        "owned_packages": host_record.get("owned_packages") or [],
    }
    if marker_run_id is not None:
        uninstall_check["marker_run_id"] = marker_run_id
    if record.get("binary_version") is not None:
        uninstall_check["binary_version"] = record["binary_version"]
    if database.get("config_sha256") is not None:
        uninstall_check["config_sha256"] = database["config_sha256"]
    agent_facts = _agent_facts(host_record)
    facts: dict[str, Any] = {"uninstall_check": uninstall_check, **agent_facts}
    agent = agent_facts.get("agent")
    if agent is not None:
        uninstall_check["can_elevate"] = elevation_runs_anything(agent["elevation"])
    return _probe_facts_from_record(facts)


def _import_check_facts(
    record: Mapping[str, Any] | None, host_record: Mapping[str, Any]
) -> dict[str, Any]:
    """Classify an import candidate's replica-set facts for an ``import_check`` scan.

    An import candidate is scanned before PMM knows the cluster's members, so its facts
    are the replica set's name and the member list carried under the ``import`` keys the
    plan seals from. Each member's ``rs_member_id`` is optional, absent when a
    credential-free pass could not read it. ``is_arbiter`` carries the candidate's own
    arbiter role, read credential-free from its hello, so the elevation gate skips an
    arbiter, which holds no data to manage. For the show-a-command route a credentialed
    pass also reports whether the operator's automation user is present with its roles,
    carried under ``automation_check``; the import stays checking until it is verified.
    The agent's measured elevation is carried under ``agent`` so the import gate reads
    whether each member's agent can become root.

    :param record: The candidate's service probe record, carrying the database summary
        under ``database``, or ``None`` when its service did not answer.
    :param host_record: The candidate host's own probe record, carrying the replica-set
        configuration under ``repl_set_config``, the capability report, and, when
        checked, the automation user's verdict under ``automation_check``.
    :return: The ``facts`` and ``classes`` mapping ``ingest_collected`` folds in.
    """
    record = record or {}
    repl_set_config = host_record.get("repl_set_config") or {}
    database = record.get("database")
    database = database if isinstance(database, dict) else {}
    import_check = {
        "replset_name": repl_set_config.get("name"),
        "replset_config": repl_set_config.get("members") or [],
        "is_arbiter": bool(database.get("is_arbiter")),
    }
    automation_check = host_record.get("automation_check")
    if automation_check is not None:
        import_check["automation_verified"] = bool(automation_check.get("verified"))
    facts = {"import": import_check, **_agent_facts(host_record)}
    return _probe_facts_from_record(facts)


def _managed_facts(
    record: Mapping[str, Any] | None, host_record: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Classify a managed member's service record, folding in the agent's elevation.

    A managed scan reads the member's live service record; the host-wide agent elevation
    is folded in from the host record so the nodes view surfaces a member whose agent
    later loses the ability to become root. A member whose service returned no record and
    whose host ran no capability probe yields no facts.

    :param record: The member's service probe record, or ``None`` when it did not answer.
    :param host_record: The member's host probe record, carrying the capability report.
    :return: The ``facts`` and ``classes`` mapping ``ingest_collected`` folds in, or
        ``None`` when neither a service record nor a capability report was collected.
    """
    merged = dict(record) if record is not None else {}
    merged.update(_agent_facts(host_record))
    return _probe_facts_from_record(merged) if merged else None


def _with_pbm_host(
    probe_facts: dict[str, Any] | None, host_record: Mapping[str, Any]
) -> dict[str, Any] | None:
    """Fold a member's ``pbm.host.*`` facts into its observation's facts and classes.

    PBM host facts are collected on every scan profile, so they are merged into whatever
    the profile's own builder produced. A host record carrying none leaves the facts
    unchanged.

    :param probe_facts: The profile builder's ``facts`` and ``classes`` mapping, or
        ``None`` when it produced none.
    :param host_record: The member's host probe record, carrying its ``pbm_host`` facts.
    :return: The merged mapping, or the input unchanged when no PBM host facts were
        collected.
    """
    pbm_host = host_record.get("pbm_host")
    if not pbm_host:
        return probe_facts
    facts, classes = pbm_host_facts(pbm_host)
    base = probe_facts or {"facts": {}, "classes": {}}
    merged_facts = {**(base.get("facts") or {}), **facts}
    merged_classes = {**(base.get("classes") or {}), **classes}
    return {"facts": merged_facts, "classes": merged_classes}


def _pbm_cluster_probe_facts(
    host_record: Mapping[str, Any], subject: ScanSubject, collected_at: datetime
) -> dict[str, Any]:
    """Classify a cluster read into the facts the cluster observation stores.

    The reader's host record carries the ``pbm_cluster`` read; a cluster subject whose
    host answered with none records an unreadable attempt with the host's own read reason,
    so the observation still reflects that a read was tried.

    :param host_record: The reader's host probe record, carrying ``pbm_cluster``.
    :param subject: The cluster subject, whose host named the reader.
    :param collected_at: When the scan began, recorded as the attempt time.
    :return: The ``facts`` and ``classes`` mapping ``ingest_collected`` folds in.
    """
    attempted_at = collected_at.isoformat()
    pbm_cluster = host_record.get("pbm_cluster")
    if not pbm_cluster:
        reason = (host_record.get("pbm_host") or {}).get("read_reason") or (
            "no_connection_string"
        )
        facts: dict[str, Any] = {
            "pbm.cluster.attempted_at": attempted_at,
            "pbm.cluster.reader": subject.host,
            "pbm.cluster.state": "unreadable",
            "pbm.cluster.reason": reason,
        }
        return {"facts": facts, "classes": dict.fromkeys(facts, FactClass.PUBLIC)}
    facts, classes = pbm_cluster_facts(
        pbm_cluster, attempted_at=attempted_at, reader=subject.host
    )
    return {"facts": facts, "classes": classes}


async def _ingest_subjects(
    session: AsyncSession,
    subjects: list[ScanSubject],
    results: dict[str, HostProbeResult],
    *,
    profile: ScanProfile,
    scan_id: UUID,
    collected_at: datetime,
) -> tuple[int, int]:
    """Store one observation per subject that answered, counting what answered.

    A subject whose host did not answer is left unstored. On a managed scan a subject
    whose service returned no usable record is also left unstored: the store keeps the
    newer of two results, so writing a host-only document for a member whose service
    facts did not come back would replace a prior complete observation with a degraded
    one. An ``uninstall_check`` scan and a PBM check (:data:`PBM_CHECK_PROFILES`) store
    regardless of the member's database answer, since their facts are host-level and
    need no database login, and their observations land under their own profile where
    they never degrade a managed one. A subject with no service id is host-only by
    design, and its host record is its answer. The counts reflect what answered rather
    than which write won a race, so a complete answer the store superseded with a newer
    one still counts.

    :param session: The session to record through; committed here.
    :param subjects: The members the scan collected on.
    :param results: The probe results, keyed by host.
    :param profile: The scan profile the observations belong to.
    :param scan_id: The run the observations cite, and the run the miss logs name.
    :param collected_at: When the scan began.
    :return: How many subjects answered and, of those, how many carried a service id
        whose service returned a usable record.
    :raises sqlalchemy.exc.DBAPIError: When a subject's observation write is refused.
    """
    observed = 0
    answered_services = 0
    for subject in subjects:
        result = results.get(subject.host)
        if result is None or result.host_record is None:
            logger.info(
                "OM inventory: scan %s subject %s host %s did not answer",
                scan_id,
                subject.subject_key,
                subject.host,
            )
            continue
        host_record = result.host_record
        record = (
            result.records.get(subject.service_id)
            if subject.service_id is not None
            else None
        )
        if subject.subject_kind is ObservationSubjectKind.CLUSTER:
            # The cluster observation: the reader's host record carries the PBM cluster
            # read, under the managed cluster's own subject rather than a member's.
            probe_facts = _pbm_cluster_probe_facts(host_record, subject, collected_at)
        else:
            if profile is ScanProfile.INSTALL_CHECK:
                probe_facts = _install_readiness_facts(host_record)
            elif profile is ScanProfile.UNINSTALL_CHECK:
                probe_facts = _uninstall_check_facts(record, host_record)
            elif profile is ScanProfile.IMPORT_CHECK:
                probe_facts = _import_check_facts(record, host_record)
            elif profile in PBM_CHECK_PROFILES:
                probe_facts = _probe_facts_from_record(_agent_facts(host_record))
            else:
                if subject.service_id is not None and not _answered(record):
                    logger.info(
                        "OM inventory: scan %s subject %s service %s returned no usable "
                        "record; keeping any prior observation",
                        scan_id,
                        subject.subject_key,
                        subject.service_id,
                    )
                    continue
                probe_facts = _managed_facts(record, host_record)
            # PBM host facts ride every member observation, whatever the profile.
            probe_facts = _with_pbm_host(probe_facts, host_record)
        await ingest_collected(
            session,
            subject_kind=subject.subject_kind,
            subject_key=subject.subject_key,
            profile=profile,
            scan_id=scan_id,
            collected_at=collected_at,
            systemd_units=host_record.get("systemd_units") or {},
            probe_facts=probe_facts,
        )
        observed += 1
        if subject.service_id is not None and _answered(record):
            answered_services += 1
    await session.commit()
    return observed, answered_services


async def run_scan(run_id: UUID) -> UUID:
    """Run one requested scan and record its subjects' observations.

    The run row and its subjects are created by ``POST /scans`` before the work
    starts, so this renews the lease, reads the subjects back off the row, dispatches
    the probe to each subject's host under :data:`SCAN_SYSTEMD_UNITS` to capture its
    systemd and PBM output, folds in the probe facts the run's profile selects
    (:func:`_ingest_subjects`), and stores one observation per subject through
    :func:`~app.extensions.apps.om_inventory.observations.ingest_collected`. A scan
    handed no subjects terminates at once as ``FAILED``, having scanned nothing.

    :param run_id: The scan run's id, created by the scans endpoint.
    :return: The run's id.
    :raises sqlalchemy.exc.DBAPIError: When a subject's observation write is refused.
    """
    session_maker = get_async_session_maker()
    async with session_maker() as session:
        if not await touch_run(session, run_id):
            logger.info(
                "OM inventory: scan %s not started -- it is no longer running", run_id
            )
            return run_id
        run = await ProbeRunManager.get(session, id=run_id)
        if run is None:
            return run_id
        subjects = [ScanSubject.model_validate(subject) for subject in run.subjects]
        profile = run.profile
        # Every subject carrying a service id becomes a probe target, so its replset,
        # version and process facts come back alongside its systemd and PBM output —
        # the cached service is an enrichment, not a precondition, so a member the
        # monitored sweep has not yet recorded is still probed.
        targets: list[MappedService] = []
        for subject in subjects:
            if subject.service_id is None:
                logger.info(
                    "OM inventory: scan %s subject %s carries no service id; "
                    "collecting host facts only",
                    run_id,
                    subject.subject_key,
                )
                continue
            service = await get_service(session, subject.service_id)
            if service is None and subject.port is None:
                logger.info(
                    "OM inventory: scan %s subject %s service %s is not cached and "
                    "the request carried no port; probing the MongoDB default port",
                    run_id,
                    subject.subject_key,
                    subject.service_id,
                )
            targets.append(_scan_target(subject, service))

    if not subjects:
        async with session_maker() as session:
            await _finish_scan(session, run_id, ProbeRunStatus.FAILED)
        logger.info(
            "OM inventory: scan %s failed -- it was asked to scan nothing", run_id
        )
        return run_id

    collected_at = utc_now()
    token = get_internal_token()
    observed = 0
    answered_services = 0
    try:
        async with _heartbeat(run_id):
            async with _held_clients() as (_, tasks_api):
                with tasks_api.auth(token):
                    results = await probe_all(
                        tasks_api,
                        targets,
                        executor_hosts={subject.host for subject in subjects},
                        run_id=run_id,
                        scan_units=list(SCAN_SYSTEMD_UNITS),
                        collect_removal=profile == ScanProfile.UNINSTALL_CHECK,
                        collect_capability=profile in CAPABILITY_SCAN_PROFILES,
                        collect_pbm=True,
                        pbm_read_hosts=frozenset(
                            subject.host
                            for subject in subjects
                            if subject.subject_kind is ObservationSubjectKind.CLUSTER
                        ),
                    )
            async with session_maker() as session:
                observed, answered_services = await _ingest_subjects(
                    session,
                    subjects,
                    results,
                    profile=profile,
                    scan_id=run_id,
                    collected_at=collected_at,
                )
    except RunLostError:
        logger.warning(
            "OM inventory: scan %s stopped -- it was failed while it ran", run_id
        )
        return run_id
    except Exception as exc:
        logger.exception("OM inventory: scan %s failed", run_id)
        await _fail_run(run_id, str(exc))
        return run_id

    status = _scan_terminal_status(observed, len(subjects))
    services_total = sum(1 for subject in subjects if subject.service_id is not None)
    async with session_maker() as session:
        await _finish_scan(
            session,
            run_id,
            status,
            services_total=services_total,
            services_answered=answered_services,
        )
    logger.info(
        "OM inventory: scan %s %s -- %d of %d subject(s) observed, %d of %d "
        "service(s) answered",
        run_id,
        status,
        observed,
        len(subjects),
        answered_services,
        services_total,
    )
    return run_id
