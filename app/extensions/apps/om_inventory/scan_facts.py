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

"""Parse a scan's raw host output into classified observation facts.

A scan profile runs commands on a database host and captures their raw output; this
module turns that output into facts keyed and classified for ``ingest_observation``.
It follows the capability module's split: the host runs the command, and the parse
happens here from the captured text, so each parser is pure and tested over sample
output rather than a live host.

One fact source lives here because the estate payload
(:mod:`~app.extensions.apps.om_inventory.payload.probe`) does not carry it: the systemd
unit state of a mongod or a PBM agent. The replica-set, version and install-readiness
facts a scan also needs are already collected by that payload and are composed in when
the scan dispatch runs them; see :func:`collect_scan_facts`.

The module also turns the payload's credential-free PBM records into facts:
:func:`pbm_host_facts` for a member and :func:`pbm_cluster_facts` for the cluster
observation. Those carry a few admin-only facts -- the connection file path and the
storage location name internal infrastructure -- while the rest stay public; no
credential ever reaches this layer.
"""

from collections.abc import Iterable, Mapping
from typing import Any

from app.extensions.apps.shared.om.classification import FactClass
from app.extensions.apps.shared.om.pbm import (
    operation_stalled,
    parse_status,
    PBM_UNRECORDED_RESTORE,
    PbmBackup,
    PbmError,
    PbmErrorKind,
    PbmRunningOp,
    PbmStatus,
    read_pbm_json,
    storage_not_initialized,
    unrecorded_restore,
)

__all__ = [
    "PBM_SNAPSHOTS_CAP",
    "SYSTEMD_PROPERTIES",
    "classify_cluster_read",
    "collect_scan_facts",
    "parse_systemd_show",
    "pbm_cluster_facts",
    "pbm_host_facts",
    "systemd_unit_facts",
]

#: How many of a cluster's newest backups its observation lists.
PBM_SNAPSHOTS_CAP = 1000

#: The ``systemctl show`` properties a scan reads for a unit, in one query.
SYSTEMD_PROPERTIES = ("ActiveState", "SubState", "UnitFileState", "LoadState")

#: The cluster-read states a scan records. ``read`` is a configured cluster read, and
#: ``not_configured`` a cluster with no PBM config; ``unreadable`` pairs with a reason.
CLUSTER_READ = "read"
CLUSTER_NOT_CONFIGURED = "not_configured"
CLUSTER_UNREADABLE = "unreadable"
#: The ``pbm_host`` fields that name internal infrastructure, or say which storage key PMM
#: put on the host, and so are admin-only; every other host fact is public (the user name
#: and the path flag included, per design 8.1).
_PBM_HOST_SENSITIVE = frozenset(
    {"uri_path", "storage_key_items", "storage_key_ref", "storage_key_ref_running"}
)


def parse_systemd_show(output: str) -> dict[str, str]:
    """Read ``systemctl show`` ``key=value`` lines into a mapping.

    ``systemctl show`` prints one ``Property=value`` per line, a value may be empty,
    and a value may itself contain ``=``; only the first ``=`` splits. A line with no
    ``=`` is skipped.

    :param output: The command's captured standard output.
    :return: The properties by name, values verbatim.
    """
    properties: dict[str, str] = {}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key:
            properties[key] = value
    return properties


def systemd_unit_facts(unit: str, output: str) -> dict[str, Any]:
    """Return one unit's state facts from its ``systemctl show`` output.

    The facts are keyed under the unit so a host carrying both a mongod unit and a
    PBM agent unit keeps them apart. A property the output did not carry is ``None``,
    which reads as "the host did not report it" rather than a guessed default.

    :param unit: The systemd unit the output describes, such as ``mongod.service``.
    :param output: The unit's captured ``systemctl show`` output.
    :return: The unit's ``active_state``, ``sub_state``, ``unit_file_state`` and
        ``load_state``, keyed ``unit.<unit>.<property>``.
    """
    properties = parse_systemd_show(output)
    prefix = f"unit.{unit}"
    return {
        f"{prefix}.active_state": properties.get("ActiveState"),
        f"{prefix}.sub_state": properties.get("SubState"),
        f"{prefix}.unit_file_state": properties.get("UnitFileState"),
        f"{prefix}.load_state": properties.get("LoadState"),
    }


def pbm_host_facts(
    pbm_host: Mapping[str, Any],
) -> tuple[dict[str, Any], dict[str, FactClass]]:
    """Return a member's ``pbm.host.*`` facts and classes from its probe record.

    Every host fact the payload produced is credential-free. The connection file's path
    and which storage key PMM put on the host, in which files, are admin-only; every
    other fact, the user name and the path flag included, is public.

    :param pbm_host: The member's ``pbm_host`` probe record.
    :return: The ``pbm.host.<field>`` facts and the class of each.
    """
    facts: dict[str, Any] = {}
    classes: dict[str, FactClass] = {}
    for field, value in pbm_host.items():
        key = f"pbm.host.{field}"
        facts[key] = value
        classes[key] = (
            FactClass.SENSITIVE if field in _PBM_HOST_SENSITIVE else FactClass.PUBLIC
        )
    return facts, classes


def classify_cluster_read(pbm_cluster: Mapping[str, Any]) -> tuple[str, str | None]:
    """Return the ``(state, reason)`` a cluster read records from its section results.

    The cluster section decides the state: a parseable configured read is
    :data:`CLUSTER_READ`, a cluster with no PBM config, whether read empty or refused
    because PBM has no config to read, is :data:`CLUSTER_NOT_CONFIGURED`, and any other
    failure is :data:`CLUSTER_UNREADABLE` with a reason (``timeout``, ``auth_failed``,
    ``bad_output`` or ``pbm_error``).

    :param pbm_cluster: The reader's ``pbm_cluster`` probe record.
    :return: The cluster state and, when it is unreadable, the reason; otherwise ``None``.
    """
    section = (pbm_cluster.get("sections") or {}).get("cluster") or {}
    lowered = (section.get("stderr") or "").lower()
    if "timeout" in lowered:
        return CLUSTER_UNREADABLE, "timeout"
    if "auth" in lowered or "unauthorized" in lowered:
        return CLUSTER_UNREADABLE, "auth_failed"
    result = read_pbm_json(
        section.get("exit"), section.get("stdout"), section.get("stderr")
    )
    if isinstance(result, PbmError):
        if result.kind is PbmErrorKind.NOT_CONFIGURED:
            return CLUSTER_NOT_CONFIGURED, None
        reason = "bad_output" if result.kind is PbmErrorKind.BAD_OUTPUT else "pbm_error"
        return CLUSTER_UNREADABLE, reason
    status = parse_status(result)
    if not status.configured and not status.agents:
        return CLUSTER_NOT_CONFIGURED, None
    return CLUSTER_READ, None


def _merged_status(pbm_cluster: Mapping[str, Any]) -> dict[str, Any]:
    """Return one ``pbm status`` document of every section that read cleanly.

    The sections are read one per call, so their documents are merged into one before
    parsing; a section that failed contributes nothing.

    :param pbm_cluster: The reader's ``pbm_cluster`` probe record.
    :return: The merged document.
    """
    merged: dict[str, Any] = {}
    for section in (pbm_cluster.get("sections") or {}).values():
        document = read_pbm_json(
            section.get("exit"), section.get("stdout"), section.get("stderr")
        )
        if isinstance(document, dict):
            merged.update(document)
    return merged


def _running_operation(
    pbm_cluster: Mapping[str, Any], status: PbmStatus
) -> PbmRunningOp | None:
    """Return the operation that runs, also a restore that has no record yet.

    :param pbm_cluster: The reader's ``pbm_cluster`` probe record.
    :param status: The status its sections make up.
    :return: The operation, or ``None`` when PBM names none or was not read.
    """
    section = (pbm_cluster.get("sections") or {}).get("running") or {}
    answer = read_pbm_json(
        section.get("exit"), section.get("stdout"), section.get("stderr")
    )
    if isinstance(answer, PbmError) and answer.message == PBM_UNRECORDED_RESTORE:
        return unrecorded_restore(pbm_cluster.get("locks"))
    return status.running


def _storage_location(config: Mapping[str, Any] | None, fallback: str | None) -> Any:
    """Return the storage location as endpoint, bucket and prefix, or a path.

    Drawn from the reduced config when it read, falling back to the status storage path.
    No user info is kept: the reducer already stripped it from every URL.

    :param config: The reduced ``pbm config``, or ``None`` when the config did not read.
    :param fallback: The status's storage path, used when the config is absent.
    :return: A mapping of the location's non-secret parts, or the fallback string.
    """
    storage = (config or {}).get("storage") or {}
    fields = storage.get("fields") or {}
    located = {
        key: fields[source]
        for key, source in (
            ("endpoint", "endpointUrl"),
            ("bucket", "bucket"),
            ("prefix", "prefix"),
            ("path", "path"),
        )
        if fields.get(source) is not None
    }
    return located or fallback


def _agent_fact(agent: Any) -> dict[str, Any]:
    """Return one PBM agent's non-secret facts for the cluster observation.

    The raw ``pbm status`` error text is withheld: a storage-check failure can quote
    the endpoint or bucket, which is the admin-only storage location. ``storage_error``
    carries that an error named a storage-check failure, without its text.

    :param agent: A parsed :class:`PbmAgent`.
    :return: The agent's host, version, role, health and storage-error flag.
    """
    return {
        "host": agent.host,
        "version": agent.version,
        "role": agent.role,
        "ok": agent.ok,
        "storage_error": agent.storage_error,
    }


def _snapshot_facts(snapshots: Iterable[PbmBackup]) -> list[dict[str, Any]]:
    """Return the newest backups' facts for the cluster observation.

    :param snapshots: Every backup PBM lists.
    :return: At most :data:`PBM_SNAPSHOTS_CAP` backups, the newest first by the time PBM
        names each by.
    """
    newest = sorted(snapshots, key=lambda snapshot: snapshot.name, reverse=True)
    return [
        {
            "name": snapshot.name,
            "type": snapshot.backup_type,
            "status": snapshot.status,
            "size": snapshot.size,
            "restore_to": snapshot.restore_to,
            "pbm_version": snapshot.pbm_version,
            "selective": snapshot.selective,
            "error_code": snapshot.error_code,
        }
        for snapshot in newest[:PBM_SNAPSHOTS_CAP]
    ]


def pbm_cluster_facts(
    pbm_cluster: Mapping[str, Any],
    *,
    attempted_at: str,
    reader: str,
) -> tuple[dict[str, Any], dict[str, FactClass]]:
    """Return a cluster's ``pbm.cluster.*`` facts and classes from the reader's record.

    Every attempt records ``attempted_at``, ``reader``, ``state``, ``reason`` and
    ``write_block_mode``, MongoDB's number for whether it blocks users' writes: 1 for
    allowed, 2 or 3 for blocked, and ``None`` when that is not known, never 1. It does
    not depend on PBM, so it is there when the PBM read failed too. A successful read
    adds the storage, agents, running operation, PITR, backups, the reduced config and
    ``storage_not_initialized``, whether PBM's newest resync failed to write its init
    file to the storage, which no agent reports as an error. That flag is ``None`` when
    the resync log was not read, never ``False``, so an unread log does not pass for an
    initialized storage. ``snapshots`` holds the newest :data:`PBM_SNAPSHOTS_CAP`
    backups PBM lists, failed and running ones included, and is ``None`` when the
    backups were not read, never empty, so an unread list does not pass for a cluster
    without backups. A backup's ``error_code`` tells apart why PBM lists it as
    ``error``: only a ``failed`` one failed, and PBM before 2.16.0 also lists a finished
    backup so whose size it cannot read. ``backups_truncated`` says that there are more
    than ``snapshots`` holds, or that the reader cut PBM's output. The running operation's
    ``stalled`` is ``True`` when it gave no sign of life for more than 30 seconds, though
    it may still go on, and ``False`` also when its locks were not read. The storage
    location and the reduced config name internal infrastructure and are admin-only; every
    other fact is public, and no credential reaches this layer.

    :param pbm_cluster: The reader's ``pbm_cluster`` probe record.
    :param attempted_at: When the read was attempted, recorded on every attempt.
    :param reader: The member that ran the read.
    :return: The ``pbm.cluster.*`` facts and the class of each.
    """
    state, reason = classify_cluster_read(pbm_cluster)
    facts: dict[str, Any] = {
        "pbm.cluster.attempted_at": attempted_at,
        "pbm.cluster.reader": reader,
        "pbm.cluster.state": state,
        "pbm.cluster.reason": reason,
        "pbm.cluster.write_block_mode": pbm_cluster.get("write_block_mode"),
    }
    if state != CLUSTER_READ:
        return facts, dict.fromkeys(facts, FactClass.PUBLIC)

    document = _merged_status(pbm_cluster)
    status = parse_status(document)
    config = pbm_cluster.get("config")
    backups = (pbm_cluster.get("sections") or {}).get("backups") or {}
    operation = _running_operation(pbm_cluster, status)
    running = (
        {
            "type": operation.op_type,
            "name": operation.name,
            "status": operation.status,
            "stalled": operation_stalled(operation, pbm_cluster.get("locks")),
        }
        if operation is not None
        else None
    )
    last_backup = (
        {
            "name": status.last_backup.name,
            "type": status.last_backup.backup_type,
            "status": status.last_backup.status,
        }
        if status.last_backup is not None
        else None
    )
    facts.update(
        {
            "pbm.cluster.read_at": attempted_at,
            "pbm.cluster.storage_type": status.storage_type,
            "pbm.cluster.storage_location": _storage_location(
                config, status.storage_path
            ),
            "pbm.cluster.agents": [_agent_fact(agent) for agent in status.agents],
            "pbm.cluster.running": running,
            "pbm.cluster.pitr": {
                "conf": status.pitr_configured,
                "run": status.pitr_running,
            },
            "pbm.cluster.last_backup": last_backup,
            "pbm.cluster.backup_count": status.backup_count,
            "pbm.cluster.snapshots": _snapshot_facts(status.snapshots)
            if "backups" in document
            else None,
            "pbm.cluster.backups_truncated": bool(backups.get("truncated"))
            or status.backup_count > PBM_SNAPSHOTS_CAP,
            "pbm.cluster.config": config,
            "pbm.cluster.storage_not_initialized": storage_not_initialized(
                pbm_cluster.get("resync_log")
            ),
        }
    )
    classes = dict.fromkeys(facts, FactClass.PUBLIC)
    classes["pbm.cluster.storage_location"] = FactClass.SENSITIVE
    # The reduced config carries the storage location's infrastructure for every backend,
    # not just the fields storage_location extracts, so it is admin-only too.
    classes["pbm.cluster.config"] = FactClass.SENSITIVE
    return facts, classes


def collect_scan_facts(
    *,
    systemd_units: Mapping[str, str],
    probe_facts: Mapping[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, FactClass]]:
    """Compose a scan's facts and their classes from its captured host output.

    The systemd facts are parsed here; ``probe_facts`` carries the replica-set, version
    and install-readiness facts the estate payload already produced, folded in unchanged
    so a scan stores one document. Every fact collected here is public, so its class is
    :attr:`FactClass.PUBLIC`; a fact in ``probe_facts`` keeps whatever class its own
    source declared, and one with no class is dropped as secret by ``ingest_observation``.

    :param systemd_units: Each unit's captured ``systemctl show`` output, by unit name.
    :param probe_facts: Facts and classes already produced by the estate payload, as a
        mapping carrying ``facts`` and ``classes``; omitted when the scan collected
        none.
    :return: The facts and the class of each, ready for ``ingest_observation``.
    """
    facts: dict[str, Any] = {}
    for unit, output in systemd_units.items():
        facts.update(systemd_unit_facts(unit, output))
    classes: dict[str, FactClass] = dict.fromkeys(facts, FactClass.PUBLIC)

    if probe_facts:
        facts.update(probe_facts.get("facts") or {})
        classes.update(probe_facts.get("classes") or {})
    return facts, classes
