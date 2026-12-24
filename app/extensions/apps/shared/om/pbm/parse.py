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

"""Parse ``pbm`` CLI JSON output into non-secret structured data, release by release.

The parser reads ``pbm version``, ``pbm status``, ``pbm config`` and ``pbm logs`` output
recorded from every PBM release from 2.6.0 to 2.17.0. PBM only ever adds fields to these
outputs, so a tolerant read over the documents handles every release without branching on
the version; the one release difference the parser encodes is the error channel, which
moved from stdout to stderr at 2.9.0 (:func:`read_pbm_json`). A version is compared
parsed, not as a string, because it reaches the parser in three spellings
(:func:`pbm_version`).

Nothing here reads a credential. :class:`PbmConfig` reports whether storage keys are set,
never their value, and carries the storage location as data for the server to classify as
admin-only; no field is a credential and none is hashed or logged here. A log message can
quote the storage location, so it is only compared with fixed PBM texts and never returned
(:func:`storage_not_initialized`).
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

__all__ = [
    "MIN_SUPPORTED_RELEASE",
    "PbmAgent",
    "PbmBackup",
    "PbmConfig",
    "PbmError",
    "PbmErrorKind",
    "PbmRunningOp",
    "PbmStatus",
    "PbmStorageLocation",
    "PbmVersion",
    "is_supported_release",
    "parse_config",
    "parse_status",
    "parse_version",
    "pbm_version",
    "read_pbm_json",
    "storage_not_initialized",
]

#: The oldest PBM release the parser is tested against; older output is unsupported.
MIN_SUPPORTED_RELEASE = (2, 6, 0)

#: Prefix PBM gives a node error raised by its periodic storage check (3.4, 8.1).
_STORAGE_ERROR_PREFIX = "storage:"

#: Prefix PBM puts before an error on stderr from 2.9.0 (``Error: <message>``).
_STDERR_ERROR_PREFIX = "Error:"

#: The log event of a storage resync, and the message its agent logs when it completes.
_RESYNC_EVENT = "resync"
_RESYNC_SUCCEEDED = "succeed"
#: The error a resync logs, then ``:`` and the cause, when the storage has no init file
#: and the resync cannot write one; the same text in every release from 2.6.0 to 2.17.0.
_RESYNC_INIT_FAILED = "resync: init storage"
#: A ``pbm status`` section's error when its internal config read finds no config:
#: ``get config:`` wrapping the MongoDB driver's ``mongo: no documents in result``.
_MISSING_CONFIG = re.compile(
    r"(?:^|: )get config: (?:get: )?mongo: no documents in result$"
)


class PbmErrorKind(StrEnum):
    """Name why a ``pbm`` command did not yield a document to parse.

    :cvar COMMAND_ERROR: The command exited non-zero and reported an error.
    :cvar NOT_CONFIGURED: A ``pbm status`` section exited non-zero because its
        internal config read (``get config: ...``) found none on the cluster. ``pbm
        config`` itself reports a missing config as :attr:`COMMAND_ERROR`.
    :cvar BAD_OUTPUT: The command's output was not the JSON the command promises.
    """

    COMMAND_ERROR = "command_error"
    NOT_CONFIGURED = "not_configured"
    BAD_OUTPUT = "bad_output"


@dataclass(frozen=True, slots=True)
class PbmError:
    """Represent a ``pbm`` command that yielded no document to parse.

    :param kind: Why the command yielded no document.
    :param message: PBM's error text, or a short reason when PBM gave none; read from
        whichever channel the release uses and already redacted on the host.
    """

    kind: PbmErrorKind
    message: str


@dataclass(frozen=True, slots=True)
class PbmVersion:
    """Represent the PBM release a host runs, from ``pbm version -o json``.

    :param version: The release string, such as ``2.17.0``; ``None`` when the output
        did not carry one.
    """

    version: str | None


@dataclass(frozen=True, slots=True)
class PbmAgent:
    """Represent one node's pbm-agent as ``pbm status`` reports it.

    :param host: The member's ``host:port``.
    :param version: The agent version, such as ``v2.17.0``, or ``None`` when absent.
    :param role: The member's replica-set role as a short code (``P``, ``S``, ``A``), or
        ``None`` when absent.
    :param ok: PBM's health flag for the node, which turns false when its periodic
        storage check fails.
    :param errors: The node's error strings, verbatim and in order; empty when the node
        reported none.
    :param storage_error: Whether any of ``errors`` is a storage-check failure, meaning
        the node could not reach the configured storage (3.4).
    """

    host: str
    version: str | None
    role: str | None
    ok: bool
    errors: tuple[str, ...]
    storage_error: bool


@dataclass(frozen=True, slots=True)
class PbmBackup:
    """Represent one backup snapshot as ``pbm status`` summarises it.

    :param name: The snapshot name, which is its backup time, such as
        ``2026-12-09T13:47:28Z``.
    :param status: PBM's status for the snapshot (``done``, ``running``, ``canceled``,
        ``error``), or ``None`` when absent.
    :param backup_type: The backup type (``logical``, ``physical``, ``incremental``), or
        ``None`` when absent.
    :param restore_to: The snapshot's restore point as a Unix timestamp, or ``None`` when
        absent; the newest snapshot is the one whose ``restore_to`` is greatest, not the
        first in PBM's list.
    """

    name: str
    status: str | None
    backup_type: str | None
    restore_to: int | None


@dataclass(frozen=True, slots=True)
class PbmRunningOp:
    """Represent the operation PBM reports running, or nothing when none runs.

    :param op_type: The operation kind (``backup``, ``restore``, ``resync``), or ``None``
        when PBM did not name one; it tells a backup from a restore.
    :param status: PBM's status text for the operation, or ``None`` when absent.
    """

    op_type: str | None
    status: str | None


@dataclass(frozen=True, slots=True)
class PbmStatus:
    """Represent the non-secret summary of one cluster from ``pbm status -o json``.

    The storage path is the one location field ``pbm status`` carries; it names where
    backups live and is admin-only, so the server classifies it as sensitive and never
    hashes or logs it. Everything else here names what is running, not a secret.

    :param configured: Whether a backup storage is configured.
    :param storage_type: The storage kind, lowercased to match the configuration's
        (``s3``, ``filesystem``), or ``None`` when no storage is configured.
    :param storage_path: The storage location PBM shows, or ``None`` when absent;
        sensitive, admin-only on read.
    :param agents: One :class:`PbmAgent` per member, in PBM's order.
    :param running: The operation PBM reports running, or ``None`` when none runs.
    :param pitr_configured: Whether point-in-time capture is configured.
    :param pitr_running: Whether point-in-time capture is currently running.
    :param backup_count: How many snapshots PBM listed.
    :param last_backup: The newest snapshot by restore point, or ``None`` when none exist.
    """

    configured: bool
    storage_type: str | None
    storage_path: str | None
    agents: tuple[PbmAgent, ...]
    running: PbmRunningOp | None
    pitr_configured: bool
    pitr_running: bool
    backup_count: int
    last_backup: PbmBackup | None


@dataclass(frozen=True, slots=True)
class PbmStorageLocation:
    """Represent a storage's non-secret location fields from ``pbm config -o json``.

    These name where backups are written, so the server classifies them admin-only. No
    field here is a credential; the storage keys PBM holds are never read.

    :param endpoint: The storage endpoint URL, or ``None`` when the storage type has none.
    :param region: The storage region, or ``None`` when absent.
    :param bucket: The bucket or container name, or ``None`` when absent.
    :param prefix: The path prefix within the bucket, or ``None`` when absent.
    :param path: The filesystem path for a filesystem storage, or ``None`` when absent.
    """

    endpoint: str | None
    region: str | None
    bucket: str | None
    prefix: str | None
    path: str | None


@dataclass(frozen=True, slots=True)
class PbmConfig:
    """Represent the non-secret part of ``pbm config -o json``.

    Storage credentials are reported only as set or not set (``credentials_set``), never
    by value. ``lifecycle_enabled`` is ``None`` on a release that predates PBM's
    lifecycle retention (before 2.16.0), which reads as "not reported by this release"
    rather than "off".

    :param storage_type: The configured storage kind (``s3``, ``filesystem``, ``gcs``,
        ``azure``), or ``None`` when no storage is configured.
    :param storage_location: The storage's non-secret location, or ``None`` when no
        storage is configured; sensitive, admin-only on read.
    :param credentials_set: Whether the storage holds credentials, as opposed to keyless
        access; never the credential value.
    :param pitr_enabled: Whether point-in-time capture is enabled in the configuration.
    :param lifecycle_enabled: Whether PBM lifecycle retention is enabled, or ``None`` on a
        release that does not report lifecycle.
    """

    storage_type: str | None
    storage_location: PbmStorageLocation | None
    credentials_set: bool
    pitr_enabled: bool
    lifecycle_enabled: bool | None


def pbm_version(text: str | None) -> tuple[int, int, int] | None:
    """Return a PBM version parsed from any of its spellings, for comparison.

    The same release reaches the parser three ways: ``v2.17.0`` in a status agent field,
    ``2.17.0`` from ``pbm version``, and ``2.17.0-1.jammy`` or similar from a package
    query. Each reduces to its ``MAJOR.MINOR.PATCH`` numbers; a value that does not carry
    three numeric components is unparseable.

    :param text: A version string in any spelling, or ``None``.
    :return: The ``(major, minor, patch)`` numbers, or ``None`` when unparseable.
    """
    if not text:
        return None
    core = text.strip().lstrip("vV").split("-", 1)[0]
    parts = core.split(".")
    if len(parts) < len(MIN_SUPPORTED_RELEASE):
        return None
    try:
        return (int(parts[0]), int(parts[1]), int(parts[2]))
    except ValueError:
        return None


def is_supported_release(version: str | None) -> bool:
    """Return whether a PBM version is one the parser is tested against.

    A release is supported when it parses (:func:`pbm_version`) and is at least
    :data:`MIN_SUPPORTED_RELEASE`. A missing or unparseable version is not supported.

    :param version: A version string in any spelling, such as ``2.17.0`` or ``v2.6.0``.
    :return: ``True`` when the release is at or above the minimum, else ``False``.
    """
    parsed = pbm_version(version)
    return parsed is not None and parsed >= MIN_SUPPORTED_RELEASE


def read_pbm_json(
    exit_code: int | None, stdout: str | None, stderr: str | None
) -> Any | PbmError:
    """Return a ``pbm ... -o json`` command's parsed document, or its error.

    On success PBM writes JSON to stdout. On failure it writes an error to the channel its
    release uses: up to 2.8.0 a ``{"Error": "..."}`` document on stdout, from 2.9.0 an
    ``Error: <message>`` line on stderr with stdout empty, though a 2.17.0 connection
    failure still prints the JSON form on stdout (3.4). The reader does not need the
    release: it checks the exit status, then takes the ``Error`` document when stdout
    carries one, otherwise the stderr line. A ``pbm status`` section's ``get config:
    ...`` error for a config the cluster does not have yet is
    :attr:`PbmErrorKind.NOT_CONFIGURED`; ``pbm config``'s own error for it stays
    :attr:`PbmErrorKind.COMMAND_ERROR`. It never raises; output that is not the
    promised JSON yields a :attr:`PbmErrorKind.BAD_OUTPUT` error.

    :param exit_code: The command's exit status; zero means success, and ``None`` a call
        that never returned one, such as a timeout, which reads as a failure.
    :param stdout: The command's captured standard output, or ``None``.
    :param stderr: The command's captured standard error, or ``None``.
    :return: The parsed JSON document on success, or a :class:`PbmError` otherwise.
    """
    out = (stdout or "").strip()
    if exit_code != 0:
        return _read_pbm_error(out, stderr)
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        return PbmError(
            kind=PbmErrorKind.BAD_OUTPUT, message=out or "pbm produced no output"
        )


def parse_version(document: Mapping[str, Any]) -> PbmVersion:
    """Return the PBM release from a parsed ``pbm version -o json`` document.

    :param document: The parsed ``pbm version -o json`` output.
    :return: The release the output names.
    """
    return PbmVersion(version=_as_optional_str(document.get("Version")))


def parse_status(document: Mapping[str, Any]) -> PbmStatus:
    """Return the non-secret cluster summary from a parsed ``pbm status -o json`` document.

    :param document: The parsed ``pbm status -o json`` output.
    :return: The storage, agents, running operation, PITR state and backup summary PBM
        reports, with no credential.
    """
    backups = _as_mapping(document.get("backups"))
    snapshots = [
        _parse_backup(snapshot) for snapshot in _as_sequence(backups.get("snapshot"))
    ]
    pitr = _as_mapping(document.get("pitr"))
    storage_type = _as_optional_str(backups.get("type"))
    return PbmStatus(
        configured=storage_type is not None,
        storage_type=storage_type.lower() if storage_type else None,
        storage_path=_as_optional_str(backups.get("path")),
        agents=tuple(_parse_agents(document.get("cluster"))),
        running=_parse_running(_as_mapping(document.get("running"))),
        pitr_configured=bool(pitr.get("conf")),
        pitr_running=bool(pitr.get("run")),
        backup_count=len(snapshots),
        last_backup=_newest_backup(snapshots),
    )


def parse_config(document: Mapping[str, Any]) -> PbmConfig:
    """Return the non-secret configuration from a parsed ``pbm config -o json`` document.

    :param document: The parsed ``pbm config -o json`` output.
    :return: The storage type and location, whether credentials are set, and the PITR and
        lifecycle switches, with no credential value.
    """
    storage = _as_mapping(document.get("storage"))
    storage_type = _as_optional_str(storage.get("type"))
    settings = _as_mapping(storage.get(storage_type)) if storage_type else {}
    pitr = _as_mapping(document.get("pitr"))
    lifecycle = document.get("lifecycle")
    return PbmConfig(
        storage_type=storage_type,
        storage_location=_parse_location(settings) if storage_type else None,
        credentials_set="credentials" in settings,
        pitr_enabled=bool(pitr.get("enabled")),
        lifecycle_enabled=(
            bool(_as_mapping(lifecycle).get("enabled"))
            if isinstance(lifecycle, Mapping)
            else None
        ),
    )


def storage_not_initialized(document: Any) -> bool | None:
    """Return whether PBM's newest storage resync failed to initialize the storage.

    A resync writes PBM's init file to a storage that has none. When that write fails, as
    it does for a bucket that does not exist, the resync logs ``resync: init storage:``
    with the cause and ends, while every agent's own storage check still reports OK, so
    ``pbm status`` shows no error. The entries are grouped by operation ID and the resync
    with the latest entry decides: one that succeeded, failed for another reason or has
    not ended yet reads ``False``, so a resync started by a new configuration hides an
    older failure from its first entry on. Only the fixed texts PBM logs are compared,
    and an entry that is not a resync entry with an operation ID and an integer timestamp
    is skipped. PBM prints ``[]`` for a log with no entries, so a document that is not a
    list means the log was not read, and reads as unknown rather than as initialized.

    :param document: The parsed ``pbm logs -e resync -o json`` output, either as PBM
        printed it or with every message other than those fixed texts already dropped,
        or ``None`` when the log was not read.
    :return: ``True`` when the newest resync failed to write the init file, ``False`` when
        it did not or no resync is logged, and ``None`` when ``document`` is not a list.
    """
    if not isinstance(document, list):
        return None
    messages: dict[str, list[str]] = {}
    order: list[tuple[int, int, str]] = []
    for index, value in enumerate(document):
        entry = _as_mapping(value)
        opid = _as_optional_str(entry.get("opid"))
        timestamp = entry.get("ts")
        if entry.get("e") == _RESYNC_EVENT and opid and isinstance(timestamp, int):
            messages.setdefault(opid, []).append(
                _as_optional_str(entry.get("msg")) or ""
            )
            order.append((timestamp, index, opid))
    if not order:
        return False
    newest = messages[max(order)[2]]
    return _RESYNC_SUCCEEDED not in newest and any(
        message == _RESYNC_INIT_FAILED or message.startswith(f"{_RESYNC_INIT_FAILED}:")
        for message in newest
    )


def _read_pbm_error(stdout: str, stderr: str | None) -> PbmError:
    """Return the error a failed ``pbm`` command reported, from either channel.

    :param stdout: The command's stripped standard output.
    :param stderr: The command's captured standard error, or ``None``.
    :return: A :attr:`PbmErrorKind.NOT_CONFIGURED` error when PBM could not read a
        config the cluster does not have, else a :attr:`PbmErrorKind.COMMAND_ERROR`;
        either carries PBM's text.
    """
    message = _pbm_error_text(stdout, stderr)
    kind = (
        PbmErrorKind.NOT_CONFIGURED
        if _MISSING_CONFIG.search(message)
        else PbmErrorKind.COMMAND_ERROR
    )
    return PbmError(kind=kind, message=message)


def _pbm_error_text(stdout: str, stderr: str | None) -> str:
    """Return a failed ``pbm`` command's error text, from either channel.

    :param stdout: The command's stripped standard output.
    :param stderr: The command's captured standard error, or ``None``.
    :return: The ``Error`` of a JSON document on stdout, else the stderr line without
        its ``Error:`` prefix, else a short reason.
    """
    if stdout:
        try:
            document = json.loads(stdout)
        except json.JSONDecodeError:
            document = None
        if isinstance(document, Mapping) and "Error" in document:
            return str(document["Error"])
    err = (stderr or "").strip()
    if err.startswith(_STDERR_ERROR_PREFIX):
        err = err[len(_STDERR_ERROR_PREFIX) :].strip()
    return err or stdout or "pbm exited with a non-zero status"


def _parse_agents(cluster: Any) -> list[PbmAgent]:
    """Return one :class:`PbmAgent` per member across every replica set in ``cluster``.

    :param cluster: The ``cluster`` value from ``pbm status``, a list of replica sets each
        carrying ``nodes``; read as a list so a sharded cluster parses too.
    :return: The agents in PBM's order.
    """
    return [
        _parse_agent(_as_mapping(node))
        for replica_set in _as_sequence(cluster)
        for node in _as_sequence(_as_mapping(replica_set).get("nodes"))
    ]


def _parse_agent(node: Mapping[str, Any]) -> PbmAgent:
    """Return one node's agent facts from its ``pbm status`` entry.

    :param node: One entry from a replica set's ``nodes`` list.
    :return: The agent, with ``storage_error`` set when an error names a storage-check
        failure.
    """
    errors = tuple(
        error for error in _as_sequence(node.get("errors")) if isinstance(error, str)
    )
    return PbmAgent(
        host=_as_optional_str(node.get("host")) or "",
        version=_as_optional_str(node.get("agent")),
        role=_as_optional_str(node.get("role")),
        ok=bool(node.get("ok")),
        errors=errors,
        storage_error=any(error.startswith(_STORAGE_ERROR_PREFIX) for error in errors),
    )


def _parse_backup(snapshot: Any) -> PbmBackup:
    """Return one snapshot's summary from a ``pbm status`` snapshot entry.

    :param snapshot: One entry from ``backups.snapshot``.
    :return: The snapshot's name, status, type and restore point.
    """
    entry = _as_mapping(snapshot)
    restore_to = entry.get("restoreTo")
    return PbmBackup(
        name=_as_optional_str(entry.get("name")) or "",
        status=_as_optional_str(entry.get("status")),
        backup_type=_as_optional_str(entry.get("type")),
        restore_to=restore_to if isinstance(restore_to, int) else None,
    )


def _parse_running(running: Mapping[str, Any]) -> PbmRunningOp | None:
    """Return the running operation, or ``None`` when PBM reports none.

    :param running: The ``running`` value from ``pbm status``, empty when idle.
    :return: The operation, or ``None`` when nothing is running.
    """
    if not running:
        return None
    return PbmRunningOp(
        op_type=_as_optional_str(running.get("type")),
        status=_as_optional_str(running.get("status")),
    )


def _parse_location(settings: Mapping[str, Any]) -> PbmStorageLocation:
    """Return a storage's non-secret location fields from its config settings block.

    :param settings: The active storage block, ``storage[storage.type]``.
    :return: The endpoint, region, bucket, prefix and filesystem path it carries.
    """
    return PbmStorageLocation(
        endpoint=_as_optional_str(settings.get("endpointUrl")),
        region=_as_optional_str(settings.get("region")),
        bucket=_as_optional_str(settings.get("bucket")),
        prefix=_as_optional_str(settings.get("prefix")),
        path=_as_optional_str(settings.get("path")),
    )


def _newest_backup(snapshots: list[PbmBackup]) -> PbmBackup | None:
    """Return the snapshot with the greatest restore point, or ``None`` when none have one.

    PBM does not promise snapshot order, so the newest backup is chosen by restore point
    rather than by position. A snapshot missing a restore point cannot be the newest.

    :param snapshots: The snapshots parsed from ``pbm status``.
    :return: The newest snapshot, or ``None`` when none carry a restore point.
    """
    dated = [snapshot for snapshot in snapshots if snapshot.restore_to is not None]
    if not dated:
        return None
    return max(dated, key=lambda snapshot: snapshot.restore_to or 0)


def _as_mapping(value: Any) -> Mapping[str, Any]:
    """Return ``value`` when it is a mapping, otherwise an empty mapping.

    :param value: A value read from parsed PBM output.
    :return: The mapping, or an empty one when PBM carried ``null`` or another type.
    """
    return value if isinstance(value, Mapping) else {}


def _as_sequence(value: Any) -> list[Any]:
    """Return ``value`` when it is a list, otherwise an empty list.

    PBM writes ``null`` for an absent list (an idle cluster's ``snapshot``), so a
    non-list reads as empty rather than raising.

    :param value: A value read from parsed PBM output.
    :return: The list, or an empty one when PBM carried ``null`` or another type.
    """
    return value if isinstance(value, list) else []


def _as_optional_str(value: Any) -> str | None:
    """Return ``value`` when it is a string, otherwise ``None``.

    :param value: A value read from parsed PBM output.
    :return: The string, or ``None`` when PBM carried another type.
    """
    return value if isinstance(value, str) else None
