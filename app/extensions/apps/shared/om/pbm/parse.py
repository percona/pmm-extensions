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

The parser reads ``pbm version``, ``pbm status``, ``pbm config``, ``pbm logs``, ``pbm
backup``, ``pbm describe-backup`` and ``pbm delete-backup`` output recorded from every PBM
release from 2.6.0 to 2.18.0. PBM only ever adds fields to these
outputs, so a tolerant read over the documents handles every release without branching on
the version; the one release difference the parser encodes is the error channel, which
moved from stdout to stderr at 2.9.0 (:func:`read_pbm_json`). A version is compared
parsed, not as a string, because it reaches the parser in three spellings
(:func:`pbm_version`).

Nothing here reads a credential. :class:`PbmConfig` reports whether storage keys are set,
never their value, and carries the storage location as data for the server to classify as
admin-only; no field is a credential and none is hashed or logged here. A log message can
quote the storage location, so it is only compared with fixed PBM texts and never returned
(:func:`storage_not_initialized`). An error message can quote it too, so a refusal is
named by the fixed PBM text it carries (:func:`pbm_refusal`), and a backup's own error is
reported only as present or not (:attr:`PbmBackupDescription.has_error`).
"""

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Any, NamedTuple

__all__ = [
    "MIN_SUPPORTED_RELEASE",
    "PBM_BUSY_TEXT",
    "PBM_HEARTBEAT_MAX_S",
    "PBM_KNOWN_ERRORS",
    "PBM_RESTORE_ERRORS",
    "PBM_UNRECOGNIZED_ERROR",
    "PBM_UNRECORDED_RESTORE",
    "RESYNC_INIT_FAILED",
    "RESYNC_SUCCEEDED",
    "PbmAgent",
    "PbmBackup",
    "PbmBackupDescription",
    "PbmBackupErrorCode",
    "PbmBackupReplset",
    "PbmBackupStatus",
    "PbmConfig",
    "PbmError",
    "PbmErrorKind",
    "PbmKnownError",
    "PbmRefusal",
    "PbmRestoreError",
    "PbmRestoreErrorCode",
    "PbmRunningOp",
    "PbmStatus",
    "PbmStorageLocation",
    "PbmVersion",
    "backup_status",
    "is_supported_release",
    "operation_stalled",
    "parse_backup_start",
    "parse_config",
    "parse_delete_backup",
    "parse_describe_backup",
    "parse_status",
    "parse_version",
    "pbm_error_text",
    "pbm_refusal",
    "pbm_version",
    "read_pbm_json",
    "read_pbm_trailing_json",
    "storage_not_initialized",
    "unrecorded_restore",
]

#: The oldest PBM release the parser is tested against; older output is unsupported.
MIN_SUPPORTED_RELEASE = (2, 6, 0)

#: Prefix PBM gives a node error raised by its periodic storage check (3.4, 8.1).
_STORAGE_ERROR_PREFIX = "storage:"

#: Prefix PBM puts before an error on stderr from 2.9.0 (``Error: <message>``).
_STDERR_ERROR_PREFIX = "Error:"
#: The key of an error document on stdout: the second one is a busy cluster's, up to
#: 2.8.0.
_ERROR_KEYS = ("Error", "error")

#: The log event of a storage resync, and the message its agent logs when it completes.
_RESYNC_EVENT = "resync"
RESYNC_SUCCEEDED = "succeed"
#: The error a resync logs, then ``:`` and the cause, when the storage has no init file
#: and the resync cannot write one; the same text in every release from 2.6.0 to 2.18.0.
RESYNC_INIT_FAILED = "resync: init storage"
#: A ``pbm status`` section's error when its internal config read finds no config:
#: ``get config:`` wrapping the MongoDB driver's ``mongo: no documents in result``.
_MISSING_CONFIG = re.compile(
    r"(^|: )get config: (get: )?mongo: no documents in result$"
)

#: What every release prints when another PBM operation holds the lock.
PBM_BUSY_TEXT = "another operation in progress"
#: After how many seconds without a heartbeat PBM takes an agent or a lock as stale.
PBM_HEARTBEAT_MAX_S = 30
#: How ``pbm status`` fails while a restore holds its lock and has no record yet.
PBM_UNRECORDED_RESTORE = "get status of running: get restore info: not found"
#: The type of the lock a restore holds.
_RESTORE_LOCK = "restore"
#: The type of the lock point-in-time recovery holds beside any other operation's.
_PITR_LOCK = "pitr"
#: The seconds of the placeholder PBM keeps as a backup's last write until it is known.
_UNSET_LAST_WRITE = 1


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


class PbmRefusal(StrEnum):
    """Name why PBM refused a backup command, by the fixed text of its error.

    :cvar BUSY: Another PBM operation holds the lock.
    :cvar NOT_CONFIGURED: The cluster has no PBM configuration.
    :cvar BACKUP_NOT_FOUND: PBM does not know the backup.
    :cvar BACKUP_RUNNING: The backup to delete still runs.
    :cvar PITR_BASE: The backup to delete is the last base snapshot of enabled
        point-in-time recovery.
    :cvar BACKUP_UNREAD: PBM could not read the backup's record, which ``pbm backup``
        does after it sent its command and ``pbm delete-backup`` before.
    :cvar START_UNCONFIRMED: ``pbm backup`` may have started the backup and could not
        tell.
    :cvar NOT_SENT: ``pbm`` ended before it sent the agents any command.
    :cvar OTHER: Any other error.
    """

    BUSY = "busy"
    NOT_CONFIGURED = "not_configured"
    BACKUP_NOT_FOUND = "backup_not_found"
    BACKUP_RUNNING = "backup_running"
    PITR_BASE = "pitr_base"
    BACKUP_UNREAD = "backup_unread"
    START_UNCONFIRMED = "start_unconfirmed"
    NOT_SENT = "not_sent"
    OTHER = "other"


class PbmKnownError(NamedTuple):
    """Name one error ``pbm`` prints by its fixed text.

    :param refusal: What the error says.
    :param pattern: The extended regular expression that finds it in ``pbm``'s error
        text, in the syntax Python and bash share.
    :param text: The fixed words to keep of it, which the pattern finds too.
    """

    refusal: PbmRefusal
    pattern: str
    text: str


class PbmBackupErrorCode(StrEnum):
    """Name why ``pbm status`` lists a backup with the status ``error``.

    :cvar STALLED: The backup has not ended and its last heartbeat is more than 30
        seconds old. PBM stores no error for it, so ``pbm describe-backup`` still names
        the stage it reached.
    :cvar INCOMPATIBLE: The backup finished, and PBM would not restore it to the
        cluster as it is now, for its release, feature compatibility version or replica
        set names.
    :cvar FAILED: The backup failed, or its error is none PBM is known to work out.
        ``pbm status`` before 2.16.0 also lists a finished backup so when its size was
        never recorded and its files cannot be read; ``pbm describe-backup`` still names
        the status PBM stored.
    """

    STALLED = "stalled"
    INCOMPATIBLE = "incompatible"
    FAILED = "failed"


class _PbmBackupError(NamedTuple):
    """Name one error ``pbm status`` itself gives a backup, by its fixed text.

    :param code: What the error says of the backup.
    :param pattern: The regular expression that finds it, as in :class:`PbmKnownError`.
    :param text: The fixed words to keep of it, which the pattern finds too.
    """

    code: PbmBackupErrorCode
    pattern: str
    text: str


#: The errors ``pbm status`` works out for a backup instead of reading them from its
#: record; the same texts in every release from 2.6.0 to 2.18.0.
_BACKUP_ERRORS = (
    _PbmBackupError(PbmBackupErrorCode.STALLED, "^Backup stuck at", "Backup stuck at"),
    *(
        _PbmBackupError(
            PbmBackupErrorCode.INCOMPATIBLE,
            f"^{subject} (.* )?{verdict}",
            f"{subject} {verdict}",
        )
        for subject, verdict in (
            ("backup FCV", "is incompatible with the running mongo FCV"),
            ("backup mongo version", "is incompatible with the running mongo version"),
            ("backup version", "is not compatible with PBM"),
        )
    ),
    *(
        _PbmBackupError(PbmBackupErrorCode.INCOMPATIBLE, f"^{text}", text)
        for text in (
            "Backup doesn't match current cluster topology",
            "Backup has no data for the config server or sole replicaset",
        )
    ),
)

#: What stands for every part of an error that is not a fixed text.
PBM_UNRECOGNIZED_ERROR = "unrecognized error"
#: The errors ``pbm`` prints that a reader tells apart, tried in order. The first ones
#: name the check that failed on an agent, whatever error follows. A backup PBM does
#: not know is matched whole, so a storage error that ends in ``not found`` is not taken
#: for it. A start is unconfirmed once ``pbm backup`` may have sent its command, while
#: the errors of ``NOT_SENT`` come before any command is sent.
PBM_KNOWN_ERRORS = (
    *(
        PbmKnownError(
            PbmRefusal.OTHER, f"^{text}:", f"{text}: {PBM_UNRECOGNIZED_ERROR}"
        )
        for text in ("storage", "PBM connection", "node connection")
    ),
    PbmKnownError(PbmRefusal.BUSY, PBM_BUSY_TEXT, PBM_BUSY_TEXT),
    PbmKnownError(
        PbmRefusal.NOT_CONFIGURED,
        _MISSING_CONFIG.pattern,
        "get config: mongo: no documents in result",
    ),
    PbmKnownError(
        PbmRefusal.NOT_CONFIGURED,
        "^no config set|(^|: )missed config$",
        "no config set",
    ),
    PbmKnownError(
        PbmRefusal.BACKUP_NOT_FOUND,
        "^(get backup meta(data)?: )+not found$",
        "get backup meta: not found",
    ),
    PbmKnownError(
        PbmRefusal.BACKUP_NOT_FOUND,
        "^backup '[0-9TZ:.-]+' not found$",
        "get backup meta: not found",
    ),
    PbmKnownError(
        PbmRefusal.NOT_SENT,
        "^backup '[0-9TZ:.-]+' didn't finish successfully$",
        "backup didn't finish successfully",
    ),
    PbmKnownError(
        PbmRefusal.BACKUP_RUNNING,
        "(^|: )backup is in progress$",
        "backup is in progress",
    ),
    PbmKnownError(
        PbmRefusal.PITR_BASE,
        "cannot delete the last PITR base snapshot",
        "cannot delete the last PITR base snapshot",
    ),
    PbmKnownError(
        PbmRefusal.BACKUP_UNREAD,
        "^(wait for backup status: )?get backup metadata: ",
        f"get backup metadata: {PBM_UNRECOGNIZED_ERROR}",
    ),
    *(
        PbmKnownError(
            PbmRefusal.START_UNCONFIRMED, f"^(wait for backup status: )?{text}", text
        )
        for text in (
            "send command",
            "read cluster time",
            "backup stuck at",
            "no progress from leader",
            "no confirmation that backup has successfully started",
            "context deadline exceeded",
            "context canceled",
        )
    ),
    *(
        PbmKnownError(PbmRefusal.NOT_SENT, f"^{text}", text)
        for text in (
            "connect to mongodb",
            "init sdk",
            "unable to obtain node info",
            "get operation lock",
            "get cluster time",
            "get epoch",
            "get backup data",
            "backup didn't finish successfully",
            "backup pre-check",
            "backup cannot be deleted",
            "Removing a single incremental backup is not allowed",
        )
    ),
    *(
        PbmKnownError(PbmRefusal.OTHER, f"^{text}", text)
        for text in ("wait for backup status", "get storage", "check read access")
    ),
    *(
        PbmKnownError(PbmRefusal.OTHER, error.pattern, error.text)
        for error in _BACKUP_ERRORS
    ),
)


class PbmRestoreErrorCode(StrEnum):
    """Name why a restore failed, by the error PBM recorded for it.

    :cvar PRIMARY_CHANGED: The replica set's primary changed during the restore.
    :cvar STORAGE_LOST: PBM could not read the storage any more.
    :cvar BACKUP_UNREADABLE: PBM read the backup's files and could not make sense of them.
    :cvar AGENT_LOST: The agent that ran the restore gave no sign of life. It may still go
        on.
    :cvar NAMESPACE_FAILED: The restore of one namespace failed.
    :cvar FAILED: Any other error.
    """

    PRIMARY_CHANGED = "primary_changed"
    STORAGE_LOST = "storage_lost"
    BACKUP_UNREADABLE = "backup_unreadable"
    AGENT_LOST = "agent_lost"
    NAMESPACE_FAILED = "namespace_failed"
    FAILED = "failed"


class PbmRestoreError(NamedTuple):
    """Name one error PBM records for a restore, by its fixed text.

    :param code: What the error says.
    :param pattern: The regular expression that finds it in PBM's error text, in the
        syntax Python and JavaScript share.
    """

    code: PbmRestoreErrorCode
    pattern: str


#: The errors PBM records for a restore that a reader tells apart, tried in order. PBM
#: calls an archive corrupt also when it could not download the rest of it, so the storage
#: comes before the archive. A failed namespace is named in the pattern's group.
PBM_RESTORE_ERRORS = (
    PbmRestoreError(
        PbmRestoreErrorCode.PRIMARY_CHANGED,
        "InterruptedDueToReplStateChange|NotWritablePrimary|PrimarySteppedDown"
        "|not (master|primary)",
    ),
    PbmRestoreError(PbmRestoreErrorCode.AGENT_LOST, "^lost agent"),
    PbmRestoreError(
        PbmRestoreErrorCode.STORAGE_LOST,
        "SourceReader: |download '|GetObject|exceeded maximum number of attempts"
        "|get object|storage: ",
    ),
    PbmRestoreError(
        PbmRestoreErrorCode.BACKUP_UNREADABLE,
        "corruption found in archive|error reading length or terminator",
    ),
    PbmRestoreError(
        PbmRestoreErrorCode.NAMESPACE_FAILED,
        r"fails: [0-9]+\): ([^.]+\..+?): error restoring",
    ),
)


class PbmBackupStatus(StrEnum):
    """Name where a backup stands, from PBM's status word.

    :cvar RUNNING: The backup has not ended: any word but the three below.
    :cvar DONE: The backup finished.
    :cvar CANCELED: The backup was canceled.
    :cvar ERROR: The backup failed.
    """

    RUNNING = "running"
    DONE = "done"
    CANCELED = "canceled"
    ERROR = "error"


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
    :param size: The snapshot's size in bytes, or ``None`` when absent, as it is while
        the backup runs.
    :param pbm_version: The PBM release that took the backup, or ``None`` when absent.
    :param selective: Whether the backup holds only the namespaces it was asked for, or
        ``None`` when PBM's list of them could not be read.
    :param error_code: Why ``status`` is ``error``, or ``None`` for any other status.
    """

    name: str
    status: str | None
    backup_type: str | None
    restore_to: int | None
    size: int | None
    pbm_version: str | None
    selective: bool | None
    error_code: PbmBackupErrorCode | None


@dataclass(frozen=True, slots=True)
class PbmBackupReplset:
    """Represent one replica set's part of a backup.

    :param name: The replica set.
    :param status: Where its part stands.
    :param node: The member PBM reads the backup from, ``host:port``, or ``None`` when
        absent.
    """

    name: str
    status: PbmBackupStatus
    node: str | None


@dataclass(frozen=True, slots=True)
class PbmBackupDescription:
    """Represent one backup as ``pbm describe-backup -o json`` reports it.

    :param name: The backup's name.
    :param status: Where the backup stands.
    :param pbm_status: PBM's own status word, such as ``dumpDone``.
    :param size: The backup's size in bytes; ``0`` while a logical backup runs.
    :param size_uncompressed: Its size before compression in bytes; ``0`` when PBM did
        not record one.
    :param start: When it started, as a Unix timestamp, or ``None`` on a release that
        does not report it (before 2.16.0).
    :param finish: When it ended, as a Unix timestamp, or ``None`` while it runs and on
        a release that does not report it (before 2.16.0).
    :param last_write: The last write it holds, as a Unix timestamp, or ``None`` until
        PBM knows it.
    :param mongodb_version: The MongoDB release it was taken from, or ``None``.
    :param fcv: The feature compatibility version it was taken at, or ``None``.
    :param pbm_version: The PBM release that took it, or ``None``.
    :param replsets: Each replica set's part, in PBM's order.
    :param has_error: Whether PBM recorded an error; its text can quote the storage
        endpoint, so it is not carried.
    :param selective: Whether the backup holds only the namespaces it was asked for, or
        ``None`` when PBM's list of them could not be read.
    :param collections: Every namespace in the archives, sorted and without repeats, or
        ``None`` when the command was not asked for them.
    """

    name: str
    status: PbmBackupStatus
    pbm_status: str
    size: int
    size_uncompressed: int
    start: int | None
    finish: int | None
    last_write: int | None
    mongodb_version: str | None
    fcv: str | None
    pbm_version: str | None
    replsets: tuple[PbmBackupReplset, ...]
    has_error: bool
    selective: bool | None
    collections: tuple[str, ...] | None


@dataclass(frozen=True, slots=True)
class PbmRunningOp:
    """Represent the operation PBM reports running, or nothing when none runs.

    :param op_type: The operation kind (``backup``, ``restore``, ``resync``), or ``None``
        when PBM did not name one; it tells a backup from a restore.
    :param status: PBM's status text for the operation, or ``None`` when absent.
    :param name: The backup being taken or restored, or ``None`` when the operation
        names none.
    :param op_id: PBM's id of the operation, which its locks carry too, or ``None`` when
        absent.
    """

    op_type: str | None
    status: str | None
    name: str | None
    op_id: str | None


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
    :param snapshots: Every snapshot PBM listed, in its order; a backup still running is
        one of them.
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
    snapshots: tuple[PbmBackup, ...]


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
    except ValueError, RecursionError:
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
        snapshots=tuple(snapshots),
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
    return RESYNC_SUCCEEDED not in newest and any(
        message == RESYNC_INIT_FAILED or message.startswith(f"{RESYNC_INIT_FAILED}:")
        for message in newest
    )


def read_pbm_trailing_json(
    exit_code: int | None, stdout: str | None, stderr: str | None
) -> Any | PbmError:
    """Return the JSON document a ``pbm`` command printed after its progress text.

    ``pbm delete-backup --yes -o json`` prints what it deletes and its progress as text,
    then one JSON object ending the last line, which may start with progress dots. A
    failure reads as :func:`read_pbm_json` reads it, with an error document taken from
    that last line too.

    :param exit_code: The command's exit status, or ``None`` when it returned none.
    :param stdout: The command's captured standard output, or ``None``.
    :param stderr: The command's captured standard error, or ``None``.
    :return: The last line's parsed JSON object on success, or a :class:`PbmError`.
    """
    last_line = (stdout or "").strip().rpartition("\n")[2]
    text, brace, rest = last_line.partition("{")
    return read_pbm_json(exit_code, f"{brace}{rest}" if brace else text, stderr)


def pbm_refusal(error: PbmError) -> PbmRefusal:
    """Return why PBM refused a backup command, by the fixed text of its error.

    :param error: The error a ``pbm`` command yielded.
    :return: The refusal the text names, or :attr:`PbmRefusal.OTHER`.
    """
    if error.kind is PbmErrorKind.NOT_CONFIGURED:
        return PbmRefusal.NOT_CONFIGURED
    return next(
        (
            known.refusal
            for known in PBM_KNOWN_ERRORS
            if re.search(known.pattern, error.message)
        ),
        PbmRefusal.OTHER,
    )


def backup_status(word: str | None) -> PbmBackupStatus:
    """Return where a backup stands from PBM's status word.

    :param word: PBM's word, such as ``dumpDone``, or ``None`` when absent.
    :return: The status; :attr:`PbmBackupStatus.RUNNING` for any word that does not end
        a backup, one this parser does not know included.
    """
    return (
        PbmBackupStatus(word)
        if word is not None and word in PbmBackupStatus
        else PbmBackupStatus.RUNNING
    )


def parse_backup_start(document: Any) -> str | None:
    """Return the name of the backup a ``pbm backup -o json`` document says it started.

    The document also carries the storage location, as ``storage`` up to 2.12.0 and
    ``storagePath`` later, which is not read.

    :param document: The parsed ``pbm backup -o json`` output.
    :return: The backup's name, or ``None`` when the document names none.
    """
    return _as_optional_str(_as_mapping(document).get("name")) or None


def parse_describe_backup(document: Any) -> PbmBackupDescription | None:
    """Return a backup from a parsed ``pbm describe-backup -o json`` document.

    :param document: The parsed output, with or without ``--with-collections``.
    :return: The backup, or ``None`` when the document names no backup or no status.
    """
    entry = _as_mapping(document)
    name = _as_optional_str(entry.get("name"))
    word = _as_optional_str(entry.get("status"))
    if not name or not word:
        return None
    replsets = [_as_mapping(value) for value in _as_sequence(entry.get("replsets"))]
    last_write = _as_int(entry.get("last_write_ts")) or 0
    return PbmBackupDescription(
        name=name,
        status=backup_status(word),
        pbm_status=word,
        size=_as_int(entry.get("size")) or 0,
        size_uncompressed=_as_int(entry.get("size_uncompressed")) or 0,
        start=_as_unix_time(entry.get("start")),
        finish=_as_unix_time(entry.get("finish")),
        last_write=last_write if last_write > _UNSET_LAST_WRITE else None,
        mongodb_version=_as_optional_str(entry.get("mongodb_version")),
        fcv=_as_optional_str(entry.get("fcv")),
        pbm_version=_as_optional_str(entry.get("pbm_version")),
        replsets=tuple(
            PbmBackupReplset(
                name=_as_optional_str(replset.get("name")) or "",
                status=backup_status(_as_optional_str(replset.get("status"))),
                node=_as_optional_str(replset.get("node")) or None,
            )
            for replset in replsets
        ),
        has_error=bool(entry.get("error"))
        or any(replset.get("error") for replset in replsets),
        selective=_is_selective(entry.get("namespaces")),
        collections=_parse_collections(replsets),
    )


def parse_delete_backup(document: Any) -> tuple[str, ...] | None:
    """Return the backups PBM still lists after a ``pbm delete-backup``.

    :param document: The document :func:`read_pbm_trailing_json` read from the command's
        output: the ``pbm list`` PBM prints once the delete has ended, or a message that
        it still runs.
    :return: The listed names, or ``None`` when PBM printed no list, so the delete has
        not ended. PBM lists no backup that failed or was canceled.
    """
    entry = _as_mapping(document)
    if "snapshots" not in entry:
        return None
    return tuple(
        _parse_backup(snapshot).name for snapshot in _as_sequence(entry["snapshots"])
    )


def pbm_error_text(stdout: str | None, stderr: str | None) -> str | None:
    """Return the error text a failed ``pbm`` command printed, from either channel.

    :param stdout: The command's captured standard output, or ``None``.
    :param stderr: The command's captured standard error, or ``None``.
    :return: The ``Error`` of a JSON document on stdout, else the first stderr line that
        starts with ``Error:``, without that prefix, as a warning may come before it;
        ``None`` when the command printed neither.
    """
    try:
        document = json.loads(stdout or "")
    except ValueError, RecursionError:
        document = None
    if isinstance(document, Mapping):
        for key in _ERROR_KEYS:
            if key in document:
                return str(document[key])
    for line in (stderr or "").splitlines():
        if line.startswith(_STDERR_ERROR_PREFIX):
            return line.removeprefix(_STDERR_ERROR_PREFIX).strip()
    return None


def _read_pbm_error(stdout: str, stderr: str | None) -> PbmError:
    """Return the error a failed ``pbm`` command reported, from either channel.

    :param stdout: The command's stripped standard output.
    :param stderr: The command's captured standard error, or ``None``.
    :return: A :attr:`PbmErrorKind.NOT_CONFIGURED` error when PBM could not read a
        config the cluster does not have, else a :attr:`PbmErrorKind.COMMAND_ERROR`;
        either carries PBM's text, or what the command printed instead of one.
    """
    message = (
        pbm_error_text(stdout, stderr)
        or (stderr or "").strip()
        or stdout
        or "pbm exited with a non-zero status"
    )
    kind = (
        PbmErrorKind.NOT_CONFIGURED
        if _MISSING_CONFIG.search(message)
        else PbmErrorKind.COMMAND_ERROR
    )
    return PbmError(kind=kind, message=message)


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


def _is_selective(namespaces: Any) -> bool | None:
    """Return whether the namespaces PBM lists for a backup make it a selective one.

    :param namespaces: PBM's list, or ``None`` when absent, as every release leaves it
        out for a full backup.
    :return: Whether the list names more than every namespace (``*.*``), or ``None`` when
        it is not a list of texts.
    """
    if namespaces is None:
        return False
    if not isinstance(namespaces, list) or not all(
        isinstance(namespace, str) for namespace in namespaces
    ):
        return None
    return any(namespace not in {"", "*.*"} for namespace in namespaces)


def _backup_error_code(
    status: str | None, error: str | None
) -> PbmBackupErrorCode | None:
    """Return why ``pbm status`` lists a backup as failed.

    :param status: PBM's status for the backup.
    :param error: PBM's error for it, whole or reduced to its known words.
    :return: The code, or ``None`` when the status is not ``error``.
    """
    if status != PbmBackupStatus.ERROR:
        return None
    return next(
        (
            known.code
            for known in _BACKUP_ERRORS
            if re.search(known.pattern, error or "")
        ),
        PbmBackupErrorCode.FAILED,
    )


def _parse_backup(snapshot: Any) -> PbmBackup:
    """Return one snapshot's summary from a ``pbm status`` snapshot entry.

    :param snapshot: One entry from ``backups.snapshot``.
    :return: The snapshot's summary.
    """
    entry = _as_mapping(snapshot)
    status = _as_optional_str(entry.get("status"))
    return PbmBackup(
        name=_as_optional_str(entry.get("name")) or "",
        status=status,
        backup_type=_as_optional_str(entry.get("type")),
        restore_to=_as_int(entry.get("restoreTo")),
        size=_as_int(entry.get("size")),
        pbm_version=_as_optional_str(entry.get("pbmVersion")),
        selective=_is_selective(entry.get("nss")),
        error_code=_backup_error_code(status, _as_optional_str(entry.get("error"))),
    )


def _parse_collections(
    replsets: list[Mapping[str, Any]],
) -> tuple[str, ...] | None:
    """Return the namespaces ``pbm describe-backup --with-collections`` read.

    :param replsets: The document's ``replsets`` entries.
    :return: Every replica set's namespaces, sorted and without repeats, or ``None``
        when an entry carries no list or there is no entry.
    """
    if not replsets or not all(
        isinstance(replset.get("collections"), list) for replset in replsets
    ):
        return None
    return tuple(
        sorted(
            {
                namespace
                for replset in replsets
                for namespace in replset["collections"]
                if isinstance(namespace, str)
            }
        )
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
        name=_as_optional_str(running.get("name")) or None,
        op_id=_as_optional_str(running.get("opID")) or None,
    )


def unrecorded_restore(reading: Any) -> PbmRunningOp:
    """Return the restore ``pbm status`` failed on with :data:`PBM_UNRECORDED_RESTORE`.

    :param reading: The locks, as :func:`operation_stalled` takes them.
    :return: The restore, with its id when the locks of exactly one were read.
    """
    locks = map(_as_mapping, _as_sequence(_as_mapping(reading).get("locks")))
    ids = {lock.get("id") for lock in locks if lock.get("type") == _RESTORE_LOCK}
    return PbmRunningOp(
        op_type=_RESTORE_LOCK,
        status=None,
        name=None,
        op_id=_as_optional_str(ids.pop()) if len(ids) == 1 else None,
    )


def operation_stalled(running: PbmRunningOp, reading: Any) -> bool:
    """Return whether the operation PBM reports running gives no sign of life.

    PBM reports an operation as long as a lock of it exists, also one a killed agent
    left. An operation is stalled when it has a lock and neither one of its own nor one
    of another operation, but for point-in-time recovery's, had a heartbeat within
    :data:`PBM_HEARTBEAT_MAX_S` seconds of the cluster time.

    It may still go on: a frozen agent can continue, and for a few seconds after a longer
    time without a primary, when no agent could renew its lock, a live operation looks
    stalled too.

    :param running: The operation.
    :param reading: The locks as the host read them: a mapping of ``cluster_time``, in
        seconds, and ``locks``, each with ``id``, ``type`` and ``heartbeat_at``, or
        ``None`` when they were not read.
    :return: ``True`` when it is stalled, ``False`` when it is not or that is not known.
    """
    locks = _as_mapping(reading).get("locks")
    now = _as_seconds(_as_mapping(reading).get("cluster_time"))
    if running.op_id is None or now is None or not isinstance(locks, list):
        return False
    is_found = False
    for lock in map(_as_mapping, locks):
        is_own = lock.get("id") == running.op_id
        if not is_own and lock.get("type") == _PITR_LOCK:
            continue
        heartbeat_at = _as_seconds(lock.get("heartbeat_at"))
        if heartbeat_at is None or now - heartbeat_at <= PBM_HEARTBEAT_MAX_S:
            return False
        is_found = is_found or is_own
    return is_found


def _as_seconds(value: Any) -> int | None:
    """Return a time in whole seconds, or ``None`` for anything else.

    :param value: The parsed JSON value.
    :return: The value when it is a positive integer.
    """
    return value if type(value) is int and value > 0 else None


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


def _as_int(value: Any) -> int | None:
    """Return ``value`` when it is an integer, otherwise ``None``.

    :param value: A value read from parsed PBM output.
    :return: The integer, or ``None`` when PBM carried another type, a boolean included.
    """
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _as_unix_time(value: Any) -> int | None:
    """Return an RFC 3339 time PBM printed as a Unix timestamp, otherwise ``None``.

    :param value: A value read from parsed PBM output.
    :return: The timestamp, or ``None`` when the value is not a time with its offset.
    """
    try:
        parsed = datetime.fromisoformat(_as_optional_str(value) or "")
    except ValueError:
        return None
    return int(parsed.timestamp()) if parsed.tzinfo is not None else None
