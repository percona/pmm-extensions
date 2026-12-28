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

"""Read a finished PBM host step's typed outcome from what its script reported.

``exec-artifact`` collapses a script's exit status, so the step's outcome is the
report lines its script printed on stdout with the dispatch's nonce
(:class:`~app.extensions.apps.om_backup.scripts.StepReport`). Lines without the
nonce are ignored, so nothing a command printed can stand in for a report.

A ``pbm_agents`` step's line is validated here field by field
(:class:`~app.extensions.apps.om_backup.models.PbmAgentsDocument`) and summarised,
each agent's heartbeat age counted against the cluster time read with it, never
this host's clock. A line that does not validate fails the step and is not echoed.
A step that reported nothing yields no outcome, as it ended before it could report
one. A step that ended without its effect carries fixed text and a
:class:`~app.extensions.apps.om_backup.models.HostStepReason`, never what the member
printed.

A backup step prints the document ``pbm`` answered with or the known words of its error,
and every branch on it is here, through the
parser every PBM reader shares (:mod:`~app.extensions.apps.shared.om.pbm`). Its result
carries names, numbers, times, versions and fixed words, never a storage location or
PBM's error text. A backup's start fails as unconfirmed unless PBM's answer proves that
none was started, and a restore's unless PBM's error is one it prints before it sends
anything.

A restore's other steps write their result as it is, and it is validated here whole. One
that does not validate fails the step and is not echoed.
"""

import json
import re
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Set as AbstractSet
from functools import partial
from typing import Any, NamedTuple

from pydantic import TypeAdapter, ValidationError

from app.extensions.apps.om_backup.models import (
    BackupManifestResult,
    BackupStepKind,
    BackupStepResult,
    ClusterInventoryResult,
    CONNECTION_FILE_PATHS,
    ConnectionFileForm,
    HostStepReason,
    LiveChangesDocument,
    LiveInventoryDocument,
    LiveManifestDocument,
    LiveNamespaceDocument,
    ManifestNamespace,
    ManifestWarning,
    MAX_MEMBER_NO,
    MAX_PBM_TEXT,
    MAX_TIMESTAMP,
    NamespacesSource,
    NamespaceState,
    OlderCollectionsDocument,
    PbmAgentHeartbeat,
    PbmAgentsDocument,
    PbmAgentsResult,
    PbmBackupStartResult,
    PbmDeleteBackupResult,
    PbmDescribeBackupResult,
    PbmFsCheckResult,
    PbmInstallResult,
    PbmReplsetBackup,
    PbmRestoreStartResult,
    PbmRunningOperation,
    PbmSnapshot,
    PbmStatusAgent,
    PbmStatusResult,
)
from app.extensions.apps.om_backup.scripts import (
    MANIFEST_MAX,
    REPORT_PREFIX,
    StepReport,
)
from app.extensions.apps.shared.om.pbm import (
    backup_status,
    operation_stalled,
    parse_backup_start,
    parse_delete_backup,
    parse_describe_backup,
    parse_status,
    pbm_error_text,
    pbm_refusal,
    PbmError,
    PbmRefusal,
    read_pbm_json,
    read_pbm_trailing_json,
    storage_not_initialized,
    unrecorded_restore,
)
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind

__all__ = ["CommandTimes", "StepOutcome", "read_command_times", "read_outcome"]


class StepOutcome(NamedTuple):
    """Carry what a finished step reported back.

    :param result: The typed result, whose detail is fixed text.
    :param summary: For a finished install, agents, inventory or backup step, its
        summary; for a check's clean-up that could not write in other members'
        directories, those members; for a storage key step that failed after it began to
        change something, which key the member holds; for a clean-up of PBM's records that
        left a key, its counts; otherwise ``None``.
    :param reason: Why the step ended without its effect, or ``None``.
    """

    result: StepResult
    summary: (
        PbmAgentsResult | PbmInstallResult | PbmFsCheckResult | BackupStepResult | None
    )
    reason: HostStepReason | None


#: The detail of an agents step whose line does not validate.
_UNREADABLE_AGENTS = "the PBM agents read on the member are not in the expected form"

#: The detail of an inventory step whose line does not validate.
_UNREADABLE_INVENTORY = "what the primary has was not read in the expected form"

#: The detail of a restore step whose line does not validate.
_UNREADABLE_ANSWER = "what the step read on the member is not in the expected form"
#: What reads a step's result by its ``kind``.
_RESULT: TypeAdapter[BackupStepResult] = TypeAdapter(BackupStepResult)

#: The detail of a backup step whose result does not validate.
_UNREADABLE_BACKUP = "what PBM answered on the member is not in the expected form"

#: The details of the reports that end a step without its effect, each of which
#: may be followed by ``:<value>`` that is not read.
_FAILURES: Mapping[StepReport, tuple[StepResultKind, str]] = {
    StepReport.DOWNGRADE: (
        StepResultKind.BLOCKED,
        "a newer PBM is installed; refusing to downgrade it",
    ),
    StepReport.VERSION_UNAVAILABLE: (
        StepResultKind.FAILED,
        "the repository has no package of the requested PBM release",
    ),
    StepReport.AGENT_INACTIVE: (
        StepResultKind.FAILED,
        "pbm-agent did not become and stay active",
    ),
    StepReport.NO_CONNECTION: (
        StepResultKind.FAILED,
        "the member holds no readable PBM connection string stored by PMM",
    ),
    StepReport.NO_TMPFS: (
        StepResultKind.FAILED,
        "the member has no tmpfs at /run for the step's temporary files",
    ),
    StepReport.NO_MONGOSH: (
        StepResultKind.BLOCKED,
        "mongosh is not installed on the member",
    ),
    StepReport.NO_CREDENTIALS: (
        StepResultKind.BLOCKED,
        "systemd on the member cannot load a unit's credentials",
    ),
    StepReport.AGENTS_UNREAD: (
        StepResultKind.FAILED,
        "mongosh could not read the PBM agents on the member",
    ),
    StepReport.PBM_BUSY: (
        StepResultKind.FAILED,
        ("PBM was running another operation, which the step's change has to wait for"),
    ),
    StepReport.CONFIG_REFUSED: (
        StepResultKind.FAILED,
        "PBM refused the configuration",
    ),
    StepReport.MASKED_VALUE: (
        StepResultKind.FAILED,
        "the configuration held a masked value and was not applied",
    ),
    StepReport.RESYNC_UNKNOWN: (
        StepResultKind.FAILED,
        (
            "PBM took the configuration, but mongosh could not read whether a "
            "storage resync started"
        ),
    ),
    StepReport.RESYNC_REFUSED: (
        StepResultKind.FAILED,
        "PBM took the configuration but refused the storage resync after it",
    ),
    StepReport.AGENT_NOT_RUNNING: (
        StepResultKind.BLOCKED,
        (
            "pbm-agent is not running on the member as its unit sets: the unit is "
            "not active, its main process is not /usr/bin/pbm-agent or could not be "
            "read, or that process runs with other user or group ids or another "
            "umask than the unit sets, or as root without the capabilities that pass "
            "file modes; restarting pbm-agent may fix it"
        ),
    ),
    StepReport.AGENT_CONTEXT_UNSUPPORTED: (
        StepResultKind.BLOCKED,
        (
            "the storage check cannot reproduce pbm-agent's context: the unit's "
            "properties, umask, user or groups could not be read or resolved; the "
            "unit sets a dynamic user, its own user namespace, a root directory or "
            "image, ambient capabilities, or, for root, fewer capabilities or secure "
            "bits; the storage path leads through a link that cannot be read or "
            "through more than 40 links; or pbm-agent's service sees another "
            "directory, or none, at the storage path"
        ),
    ),
    StepReport.STORAGE_DIR_MISSING: (
        StepResultKind.BLOCKED,
        (
            "pbm-agent's user does not find the storage directory on the member: "
            "it is missing, is not a directory, or a parent directory bars that user"
        ),
    ),
    StepReport.STORAGE_DIR_NOT_WRITABLE: (
        StepResultKind.BLOCKED,
        "pbm-agent's user cannot create and remove a file in the storage directory",
    ),
    StepReport.STORAGE_MARKER_EXISTS: (
        StepResultKind.BLOCKED,
        (
            "a file, directory or link already holds a name the storage check "
            "creates; the check left it in place"
        ),
    ),
    StepReport.STORAGE_NOT_SHARED: (
        StepResultKind.FAILED,
        (
            "the member did not find what another member created in the storage "
            "directory, so the directory is not storage the members share"
        ),
    ),
    StepReport.STORAGE_NOT_READABLE: (
        StepResultKind.FAILED,
        (
            "the member finds the marker another member wrote, but pbm-agent's user "
            "cannot read it: the members' pbm-agent users differ in user or group "
            "id, or pbm-agent's umask bars them"
        ),
    ),
    StepReport.STORAGE_OWNER_MISMATCH: (
        StepResultKind.FAILED,
        (
            "pbm-agent's user on the member cannot write in a directory another "
            "member's pbm-agent created in the storage directory: the storage sees "
            "the two as different users, so they cannot share PBM's backup "
            "directories"
        ),
    ),
    StepReport.STORAGE_CHECK_TIMED_OUT: (
        StepResultKind.TIMED_OUT,
        (
            "the storage check did not end in time, as when the storage directory "
            "does not answer"
        ),
    ),
    StepReport.STORAGE_CHECK_FAILED: (
        StepResultKind.FAILED,
        (
            "the storage check did not run as pbm-agent's user, or pbm-agent's "
            "main process changed during the check"
        ),
    ),
    StepReport.MANIFEST_UNREADABLE: (
        StepResultKind.FAILED,
        "mongosh could not read the namespaces and indexes on the member",
    ),
    StepReport.INVENTORY_UNREADABLE: (
        StepResultKind.FAILED,
        "mongosh could not reach the replica set's primary or read what it has",
    ),
    StepReport.INVENTORY_TIMED_OUT: (
        StepResultKind.FAILED,
        "reading what the replica set's primary has took too long",
    ),
    StepReport.NO_PRIMARY: (
        StepResultKind.FAILED,
        "the replica set has no primary, or the primary changed during the read",
    ),
    StepReport.NOT_PRIMARY: (
        StepResultKind.FAILED,
        "the member is not the replica set's primary",
    ),
    StepReport.LOGIN_FAILED: (
        StepResultKind.FAILED,
        "the user the step logs in as could not log in to MongoDB",
    ),
    StepReport.CLUSTER_UNREADABLE: (
        StepResultKind.FAILED,
        "mongosh could not reach the primary or read what the step needs",
    ),
    StepReport.AGENT_NOT_READY: (
        StepResultKind.FAILED,
        (
            "the primary's pbm-agent is missing, reports an error or is silent; no "
            "restore was sent"
        ),
    ),
    StepReport.START_NOT_RECORDED: (
        StepResultKind.FAILED,
        "the member could not record the start of a restore; none was sent",
    ),
    StepReport.START_TOO_LATE: (
        StepResultKind.FAILED,
        "the time to send the restore had passed; none was sent",
    ),
    StepReport.RESTORE_WAITING: (
        StepResultKind.FAILED,
        "PBM holds a restore command without a record; the step did nothing",
    ),
    StepReport.RESTORE_STARTED: (
        StepResultKind.FAILED,
        "PBM recorded the start of the restore, so it cannot be withdrawn",
    ),
    StepReport.WITHDRAW_UNSUPPORTED: (
        StepResultKind.FAILED,
        "this release of MongoDB cannot delete PBM's restore command",
    ),
    StepReport.WITHDRAW_FAILED: (
        StepResultKind.FAILED,
        "the restore command was not deleted for certain",
    ),
    StepReport.PBM_BUSY_ELSEWHERE: (
        StepResultKind.FAILED,
        "a PBM operation is running, so pbm-agent was not restarted",
    ),
    StepReport.AGENT_NOT_RESTARTED: (
        StepResultKind.FAILED,
        (
            "pbm-agent was not seen replaced by a new process that keeps running, or "
            "another pbm-agent runs outside its systemd unit"
        ),
    ),
    StepReport.WRITE_BLOCK_UNAVAILABLE: (
        StepResultKind.BLOCKED,
        (
            "the server cannot block users' writes, or the user or the operation may "
            "not switch that"
        ),
    ),
    StepReport.WRITE_BLOCK_FAILED: (
        StepResultKind.FAILED,
        "switching the block of users' writes failed or had no effect",
    ),
    StepReport.USERS_NOT_RESTORED: (
        StepResultKind.FAILED,
        "the user was not created or changed, or cannot log in with its password",
    ),
    StepReport.SYSTEMD_TOO_OLD: (
        StepResultKind.BLOCKED,
        "the member's systemd is older than 247 and cannot give a unit a storage key",
    ),
    StepReport.WRITE_FAILED: (
        StepResultKind.FAILED,
        "a file of the storage key could not be written or put in place",
    ),
    StepReport.STORAGE_KEY_REFUSED: (
        StepResultKind.FAILED,
        "the storage refused the key pbm-agent used",
    ),
    StepReport.STORAGE_UNREACHABLE: (
        StepResultKind.FAILED,
        "pbm-agent did not report a working storage in time",
    ),
    StepReport.STORAGE_KEY_OVERRIDDEN: (
        StepResultKind.FAILED,
        "pbm-agent does not use the storage key setting that the step made",
    ),
    StepReport.STORAGE_KEY_UNPROVEN: (
        StepResultKind.FAILED,
        "pbm-agent does not use the stored key, and there is none to put back",
    ),
    StepReport.STORAGE_KEY_UNDECIDED: (
        StepResultKind.FAILED,
        "the member holds two storage keys, and it is not known which one works",
    ),
    StepReport.STORAGE_KEY_LEFTOVER: (
        StepResultKind.FAILED,
        "the step had its effect, but a file of another storage key is left",
    ),
    StepReport.PUT_BACK_FAILED: (
        StepResultKind.FAILED,
        "the change failed, and so did putting the former storage key back",
    ),
    StepReport.STEP_RUNNING: (
        StepResultKind.FAILED,
        "another step still works on the member's storage key, so this one did nothing",
    ),
    StepReport.SUPERSEDED: (
        StepResultKind.FAILED,
        "a later step already worked on the storage key, or PMM's clock was set back",
    ),
    StepReport.SECRETS_LEFT: (
        StepResultKind.FAILED,
        "PBM's collections still hold a storage or encryption key",
    ),
}
#: The details of the reasons read from what ``pbm`` answered a backup step.
_PBM_FAILURES: Mapping[HostStepReason, str] = {
    HostStepReason.NOT_CONFIGURED: "PBM has no storage configured",
    HostStepReason.PBM_BUSY: "PBM was running another operation",
    HostStepReason.PBM_UNREAD: "PBM on the member gave no answer that could be read",
    HostStepReason.BACKUP_REFUSED: "PBM refused to start the backup",
    HostStepReason.START_UNCONFIRMED: (
        "PBM may have started the backup or restore and did not confirm it"
    ),
    HostStepReason.BACKUP_MISSING: "PBM does not know the backup",
    HostStepReason.BACKUP_RUNNING: "the backup is still running",
    HostStepReason.PITR_BASE: (
        "PBM keeps the backup as the base of point-in-time recovery"
    ),
    HostStepReason.DELETE_REFUSED: "PBM refused to delete the backup",
    HostStepReason.RESTORE_REFUSED: "PBM refused the restore before it sent anything",
}
#: Why each step that reads PBM failed, by why PBM refused it; any other refusal is an
#: answer that could not be read, which a later try may fix.
_READ_REFUSALS: Mapping[PbmRefusal, HostStepReason] = {
    PbmRefusal.NOT_CONFIGURED: HostStepReason.NOT_CONFIGURED,
    PbmRefusal.BACKUP_NOT_FOUND: HostStepReason.BACKUP_MISSING,
}
#: Why a start failed, by why PBM refused it; any other error PBM gave is a refusal.
_START_REFUSALS: Mapping[PbmRefusal, HostStepReason] = {
    PbmRefusal.BUSY: HostStepReason.PBM_BUSY,
    PbmRefusal.NOT_CONFIGURED: HostStepReason.NOT_CONFIGURED,
    PbmRefusal.BACKUP_UNREAD: HostStepReason.START_UNCONFIRMED,
    PbmRefusal.START_UNCONFIRMED: HostStepReason.START_UNCONFIRMED,
}
#: Why a delete failed, by why ``pbm`` ended before it asked for the delete; after any
#: other error the delete may still run.
_DELETE_REFUSALS: Mapping[PbmRefusal, HostStepReason] = {
    PbmRefusal.BUSY: HostStepReason.PBM_BUSY,
    PbmRefusal.NOT_CONFIGURED: HostStepReason.NOT_CONFIGURED,
    PbmRefusal.BACKUP_RUNNING: HostStepReason.BACKUP_RUNNING,
    PbmRefusal.PITR_BASE: HostStepReason.PITR_BASE,
    PbmRefusal.BACKUP_UNREAD: HostStepReason.DELETE_REFUSED,
    PbmRefusal.NOT_SENT: HostStepReason.DELETE_REFUSED,
}
#: Why a restore was not sent, by why ``pbm`` ended before it sent its command; after any
#: other error the restore may still run.
_RESTORE_REFUSALS: Mapping[PbmRefusal, HostStepReason] = {
    PbmRefusal.BUSY: HostStepReason.PBM_BUSY,
    PbmRefusal.NOT_CONFIGURED: HostStepReason.NOT_CONFIGURED,
    PbmRefusal.BACKUP_NOT_FOUND: HostStepReason.BACKUP_MISSING,
    PbmRefusal.NOT_SENT: HostStepReason.RESTORE_REFUSED,
}
#: PBM's word for a backup's status in place of one that is not letters alone.
_UNKNOWN_STATUS = "unknown"
#: The longest status word PBM is read by.
_MAX_STATUS_WORD = 20
#: A time a step reports, as a Unix timestamp with no more digits than one can have.
_UNIX_TIME = re.compile(rf"[0-9]{{1,{len(str(MAX_TIMESTAMP))}}}")
#: The databases a manifest leaves out whole.
_UNLISTED_DATABASES = frozenset({"local", "config"})
#: The database PBM keeps its own collections in, and how their names start.
_ADMIN_DATABASE = "admin"
_PBM_COLLECTION_PREFIX = "pbm"
#: How a system collection's name starts, and the one a user's database lists.
_SYSTEM_COLLECTION_PREFIX = "system."
_LISTED_SYSTEM_COLLECTION = "system.js"
#: The report of each step whose effect a single report proves.
_SUCCESSES: Mapping[BackupStepKind, StepReport] = {
    BackupStepKind.PBM_UNINSTALL_MEMBER: StepReport.UNINSTALLED,
    BackupStepKind.PBM_CONFIG_APPLY: StepReport.APPLIED,
    BackupStepKind.PBM_FS_CHECK_WRITE: StepReport.STORAGE_MARKED,
    BackupStepKind.PBM_FS_CHECK_READ: StepReport.STORAGE_SHARED,
    BackupStepKind.PBM_FS_CHECK_CLEANUP: StepReport.STORAGE_CLEANED,
}


class CommandTimes(NamedTuple):
    """Carry the member's clock around a step's ``pbm`` command, as Unix timestamps.

    :param started_at: The time just before it, or ``None`` when the step reported none.
    :param ended_at: The time just after it, or ``None`` when the step reported none.
    """

    started_at: int | None
    ended_at: int | None


def _reports(stdout: str, nonce: str) -> list[str]:
    """Return the step's report lines, each without its prefix and nonce.

    :param stdout: The script's stdout.
    :param nonce: The dispatch's nonce.
    :return: The reports in the order printed.
    """
    prefix = f"{REPORT_PREFIX}:{nonce}:"
    return [
        line.removeprefix(prefix)
        for line in stdout.splitlines()
        if line.startswith(prefix)
    ]


def _section(stdout: str, nonce: str, begin: StepReport, end: StepReport) -> str:
    """Return the lines a step printed between two of its reports.

    :param stdout: The script's stdout.
    :param nonce: The dispatch's nonce.
    :param begin: The report opening the section.
    :param end: The report closing it.
    :return: The section's text, or an empty string when either report is missing. Only
        a line feed ends a line, as a name in JSON may hold any other line separator.
    """
    lines = stdout.split("\n")
    try:
        start = lines.index(f"{REPORT_PREFIX}:{nonce}:{begin}")
        stop = lines.index(f"{REPORT_PREFIX}:{nonce}:{end}", start)
    except ValueError:
        return ""
    return "\n".join(lines[start + 1 : stop])


def _report_value(report: str, name: StepReport) -> str | None:
    """Return what follows ``name:`` in a report, or ``None`` for another report.

    :param report: One report line, without its prefix and nonce.
    :param name: The report expected.
    :return: The report's value, or ``None`` when the line is a different report.
    """
    head, _, value = report.partition(":")
    return value if head == name else None


def _reported_times(reports: list[str], name: StepReport) -> list[int | None]:
    """Return the times a step gave in one of its reports.

    :param reports: The step's reports.
    :param name: The report that carries a time.
    :return: Each time as a Unix timestamp in the order printed, ``None`` for one the
        step could not read and for one outside ``1`` to :data:`MAX_TIMESTAMP`.
    """
    values = (_report_value(report, name) for report in reports)
    return [
        int(value)
        if _UNIX_TIME.fullmatch(value) and 1 <= int(value) <= MAX_TIMESTAMP
        else None
        for value in values
        if value is not None
    ]


def read_command_times(nonce: str, stdout: str) -> CommandTimes:
    """Read when a step ran its ``pbm`` command, whether or not the step finished.

    :param nonce: The dispatch's nonce, which every report carries.
    :param stdout: The script's stdout, as far as it was read.
    :return: The times. For a script that ran more than once, the first start and the
        last end, and no end when one of the runs did not reach it.
    """
    reports = _reports(stdout, nonce)
    started = _reported_times(reports, StepReport.COMMAND_STARTED)
    ended = _reported_times(reports, StepReport.COMMAND_ENDED)
    return CommandTimes(
        started_at=started[0] if started else None,
        ended_at=ended[-1] if ended and len(ended) == len(started) else None,
    )


def _install_outcome(reports: list[str]) -> StepOutcome | None:
    """Read an install step's last report of the form it stored the string in.

    :param reports: The step's reports.
    :return: The outcome, or ``None`` when the step reported no form it knows.
    """
    for report in reversed(reports):
        form = _report_value(report, StepReport.INSTALLED)
        if form is not None and form in ConnectionFileForm:
            stored = ConnectionFileForm(form)
            summary = PbmInstallResult(form=stored, path=CONNECTION_FILE_PATHS[stored])
            return StepOutcome(StepResult(kind=StepResultKind.OK), summary, None)
    return None


def _agents_outcome(stdout: str, nonce: str, reports: list[str]) -> StepOutcome | None:
    """Read an agents step's line and summarise each agent.

    :param stdout: The script's stdout.
    :param nonce: The dispatch's nonce.
    :param reports: The step's reports.
    :return: The outcome, or ``None`` when the step did not report that the agents
        were read.
    """
    if StepReport.AGENTS_END not in reports:
        return None
    line = _section(stdout, nonce, StepReport.AGENTS_BEGIN, StepReport.AGENTS_END)
    try:
        document = PbmAgentsDocument.model_validate_json(line)
    except ValidationError:
        return StepOutcome(
            StepResult.redacted(StepResultKind.FAILED, _UNREADABLE_AGENTS),
            None,
            HostStepReason.INVALID_RESULT,
        )
    summary = PbmAgentsResult(
        configured=document.configured,
        agents=[
            PbmAgentHeartbeat(
                node=agent.n,
                replica_set=agent.rs,
                version=agent.v,
                heartbeat_age_s=max(0, document.cluster_time - agent.hb),
                pbms_ok=agent.pbms.ok,
                nodes_ok=agent.nodes.ok,
                storage_ok=agent.stors.ok,
            )
            for agent in document.agents
        ],
    )
    return StepOutcome(StepResult(kind=StepResultKind.OK), summary, None)


def _inventory_outcome(
    stdout: str, nonce: str, reports: list[str]
) -> StepOutcome | None:
    """Read an inventory step's line.

    :param stdout: The script's stdout.
    :param nonce: The dispatch's nonce.
    :param reports: The step's reports.
    :return: The outcome, or ``None`` when the step did not report that the primary was
        read.
    """
    if StepReport.INVENTORY_END not in reports:
        return None
    line = _section(stdout, nonce, StepReport.INVENTORY_BEGIN, StepReport.INVENTORY_END)
    try:
        live = LiveInventoryDocument.model_validate_json(line)
    except ValidationError:
        return StepOutcome(
            StepResult.redacted(StepResultKind.FAILED, _UNREADABLE_INVENTORY),
            None,
            HostStepReason.INVALID_RESULT,
        )
    members = {entry.ns: entry for entry in live.namespaces}
    return _backup_ok(
        ClusterInventoryResult(
            **live.model_dump(exclude={"namespaces"}),
            kind=BackupStepKind.CLUSTER_INVENTORY,
            namespaces=_namespaces(sorted(members), members),
        )
    )


def _answered(
    step_kind: BackupStepKind, stdout: str, nonce: str, reports: list[str]
) -> StepOutcome | None:
    """Read the one line of a step whose script writes its result as it is.

    :param step_kind: Which step ran.
    :param stdout: The script's stdout.
    :param nonce: The dispatch's nonce.
    :param reports: The step's reports.
    :return: The outcome, or ``None`` when the step did not report its result's end.
    """
    if StepReport.RESULT_END not in reports:
        return None
    line = _section(stdout, nonce, StepReport.RESULT_BEGIN, StepReport.RESULT_END)
    try:
        document = json.loads(line)
        named = {"kind": step_kind, **document} if isinstance(document, dict) else None
        return _backup_ok(_RESULT.validate_python(named))
    except ValueError, RecursionError:
        return StepOutcome(
            StepResult.redacted(StepResultKind.FAILED, _UNREADABLE_ANSWER),
            None,
            HostStepReason.INVALID_RESULT,
        )


#: The steps whose script writes the step's result as it is.
_ANSWERED_STEPS = frozenset(
    {
        BackupStepKind.RESTORE_STATE,
        BackupStepKind.PBM_RESTORE_WITHDRAW,
        BackupStepKind.PBM_AGENT_RESTART,
        BackupStepKind.WRITE_BLOCK,
        BackupStepKind.USERS_UPSERT,
        BackupStepKind.USER_LOGIN,
        BackupStepKind.PBM_STORAGE_KEY,
        BackupStepKind.CLEAN_PBM_RECORDS,
    }
)
#: Those of them that also write it when they fail after they began to change something.
_PARTLY_DONE_STEPS = frozenset(
    {BackupStepKind.PBM_STORAGE_KEY, BackupStepKind.CLEAN_PBM_RECORDS}
)
#: What reads the one line of a step that runs a query and no ``pbm``.
_QUERY_OUTCOMES: Mapping[
    BackupStepKind, Callable[[str, str, list[str]], StepOutcome | None]
] = {
    BackupStepKind.PBM_AGENTS: _agents_outcome,
    BackupStepKind.CLUSTER_INVENTORY: _inventory_outcome,
    **{step_kind: partial(_answered, step_kind) for step_kind in _ANSWERED_STEPS},
}

#: The numbers a check's clean-up can name, as it prints them: every member but the
#: writer, which is ``0``.
_MEMBER_NUMBERS = frozenset(str(number) for number in range(1, MAX_MEMBER_NO + 1))


def _barred_members(report: str) -> PbmFsCheckResult | None:
    """Read the members a check's clean-up named as closed to it.

    :param report: One report line, without its prefix and nonce.
    :return: The members' numbers, or ``None`` when the report names none, or anything
        but different numbers a member can have.
    """
    value = _report_value(report, StepReport.STORAGE_OWNER_MISMATCH)
    if not value:
        return None
    numbers = value.split(",")
    if len(set(numbers)) != len(numbers) or not _MEMBER_NUMBERS.issuperset(numbers):
        return None
    return PbmFsCheckResult(members=[int(number) for number in numbers])


class _PbmAnswer(NamedTuple):
    """Carry what a backup step's ``pbm`` command answered.

    :param exit_code: Its exit status.
    :param stdout: The document it printed, or the known words of its error; empty when
        it printed neither or the step withheld the document.
    :param stderr: The known words of the error it printed on stderr.
    """

    exit_code: int
    stdout: str
    stderr: str


def _pbm_answer(stdout: str, nonce: str, reports: list[str]) -> _PbmAnswer | None:
    """Return what a backup step's ``pbm`` command answered.

    :param stdout: The script's stdout.
    :param nonce: The dispatch's nonce.
    :param reports: The step's reports.
    :return: The answer, or ``None`` when the step did not report that ``pbm`` ended.
    """
    for report in reports:
        code = _report_value(report, StepReport.PBM_EXIT)
        if code is not None and code.isascii() and code.isdecimal():
            return _PbmAnswer(
                exit_code=int(code),
                stdout=_section(
                    stdout,
                    nonce,
                    StepReport.PBM_STDOUT_BEGIN,
                    StepReport.PBM_STDOUT_END,
                ),
                stderr=_section(
                    stdout,
                    nonce,
                    StepReport.PBM_STDERR_BEGIN,
                    StepReport.PBM_STDERR_END,
                ),
            )
    return None


def _pbm_failure(
    reason: HostStepReason,
    summary: PbmBackupStartResult | PbmRestoreStartResult | None = None,
) -> StepOutcome:
    """Return the outcome of a backup step ``pbm`` did not serve.

    :param reason: Why, one of :data:`_PBM_FAILURES`.
    :param summary: The backup or restore a failed start named, or ``None``.
    :return: The failed outcome, with the reason's fixed text.
    """
    return StepOutcome(
        StepResult.redacted(StepResultKind.FAILED, _PBM_FAILURES[reason]),
        summary,
        reason,
    )


def _backup_ok(summary: BackupStepResult) -> StepOutcome:
    """Return the outcome of a backup step that finished.

    :param summary: What it read or did.
    :return: The outcome.
    """
    return StepOutcome(StepResult(kind=StepResultKind.OK), summary, None)


def _status_word(word: str | None) -> str:
    """Return PBM's word for a backup's status, or ``unknown`` for another text.

    :param word: PBM's text, or ``None`` when it gave none.
    :return: The word, when it is at most :data:`_MAX_STATUS_WORD` ASCII letters.
    """
    if word and len(word) <= _MAX_STATUS_WORD and word.isascii() and word.isalpha():
        return word
    return _UNKNOWN_STATUS


def _read_failure(error: PbmError) -> StepOutcome:
    """Return the outcome of a status or describe step whose ``pbm`` failed.

    :param error: The error.
    :return: The failed outcome: no configuration, a backup PBM does not know, or an
        answer that could not be read, which a later try may fix.
    """
    return _pbm_failure(
        _READ_REFUSALS.get(pbm_refusal(error), HostStepReason.PBM_UNREAD)
    )


def _printed_document(
    stdout: str, nonce: str, begin: StepReport, end: StepReport
) -> Any:
    """Return a document a status step printed after ``pbm``'s answer.

    :param stdout: The script's stdout.
    :param nonce: The dispatch's nonce.
    :param begin: The report before the document.
    :param end: The report after it.
    :return: The parsed document, or ``None`` when the step printed none or it is not
        JSON.
    """
    try:
        return json.loads(_section(stdout, nonce, begin, end))
    except ValueError, RecursionError:
        return None


def _status_outcome(answer: _PbmAnswer, resync_log: Any, locks: Any) -> StepOutcome:
    """Read a status step's answer.

    :param answer: What ``pbm status`` answered.
    :param resync_log: The parsed log of PBM's storage resyncs, or ``None``.
    :param locks: The parsed locks of PBM's operations, or ``None``.
    :return: The outcome.
    """
    document = read_pbm_json(*answer)
    if isinstance(document, PbmError):
        return _read_failure(document)
    if not isinstance(document, Mapping) or "backups" not in document:
        return _pbm_failure(HostStepReason.PBM_UNREAD)
    status = parse_status(document)
    # The step leaves this section out only for a restore without a record.
    running = status.running if "running" in document else unrecorded_restore(locks)
    return _backup_ok(
        PbmStatusResult(
            kind=BackupStepKind.PBM_STATUS,
            configured=status.configured,
            storage_not_initialized=storage_not_initialized(resync_log),
            agents=[
                PbmStatusAgent(
                    node=agent.host,
                    version=agent.version or None,
                    role=agent.role or None,
                    ok=agent.ok,
                    storage_error=agent.storage_error,
                )
                for agent in status.agents
            ],
            running=None
            if running is None
            else PbmRunningOperation(
                type=running.op_type or None,
                name=running.name or None,
                stalled=operation_stalled(running, locks),
            ),
            snapshots=[
                PbmSnapshot(
                    name=snapshot.name,
                    type=snapshot.backup_type or None,
                    status=backup_status(snapshot.status),
                    pbm_status=_status_word(snapshot.status),
                    size=snapshot.size,
                    restore_to=snapshot.restore_to,
                    pbm_version=snapshot.pbm_version or None,
                    selective=snapshot.selective,
                    error_code=snapshot.error_code,
                )
                for snapshot in status.snapshots
            ],
        )
    )


def _started_backup(document: Any) -> PbmBackupStartResult | None:
    """Return the backup a ``pbm backup`` document names.

    :param document: The parsed document.
    :return: The backup, or ``None`` when the document names none in PBM's form.
    """
    try:
        return PbmBackupStartResult.model_validate(
            {
                "kind": BackupStepKind.PBM_BACKUP_START,
                "name": parse_backup_start(document),
            }
        )
    except ValidationError:
        return None


def _start_outcome(answer: _PbmAnswer) -> StepOutcome:
    """Read a start step's answer.

    :param answer: What ``pbm backup`` answered.
    :return: The outcome: the started backup; a refusal, only by an error of PBM's own
        and when it named no backup; or, for every other answer, a start that is not
        confirmed, with the backup if PBM named one.
    """
    started = _started_backup(read_pbm_json(0, answer.stdout, None))
    if started is not None and answer.exit_code == 0:
        return _backup_ok(started)
    document = read_pbm_json(*answer)
    if (
        started is None
        and isinstance(document, PbmError)
        and pbm_error_text(answer.stdout, answer.stderr) is not None
    ):
        return _pbm_failure(
            _START_REFUSALS.get(pbm_refusal(document), HostStepReason.BACKUP_REFUSED)
        )
    return _pbm_failure(HostStepReason.START_UNCONFIRMED, started)


def _sent_restore(name: object, backup: str | None) -> PbmRestoreStartResult | None:
    """Return the restore a start step sent.

    :param name: The restore's name as ``pbm`` printed it, or ``None``.
    :param backup: The backup the step was to restore, as it reported it.
    :return: The restore, or ``None`` when a name is not in PBM's form.
    """
    try:
        return PbmRestoreStartResult.model_validate(
            {"kind": BackupStepKind.PBM_RESTORE_START, "name": name, "backup": backup}
        )
    except ValidationError:
        return None


def _restore_start_outcome(answer: _PbmAnswer, backup: str | None) -> StepOutcome:
    """Read a restore start step's answer.

    :param answer: What ``pbm restore`` answered.
    :param backup: The backup the step was to restore, as it reported it.
    :return: The outcome: the restore PBM sent; a refusal, only by an error PBM prints
        before it sends anything and when it named no restore; or, for every other answer,
        a start that is not confirmed, with the restore if PBM named one.
    """
    document = read_pbm_json(0, answer.stdout, None)
    name = document.get("name") if isinstance(document, Mapping) else None
    sent = _sent_restore(name, backup) or _sent_restore(None, backup)
    if sent is not None and sent.name is not None and answer.exit_code == 0:
        return _backup_ok(sent)
    error = read_pbm_json(*answer)
    if name is None and isinstance(error, PbmError):
        refusal = _RESTORE_REFUSALS.get(pbm_refusal(error))
        if refusal is not None:
            return _pbm_failure(refusal)
    return _pbm_failure(HostStepReason.START_UNCONFIRMED, sent)


def _backup_namespaces(archived: Iterable[str] | None) -> dict[str, Any]:
    """Return a describe step's fields on the namespaces of the backup's files.

    :param archived: Every namespace in the files, sorted, or ``None`` when PBM was not
        asked for them or could not read them.
    :return: The fields, or none of them when the namespaces are not known. A name that
        is too long, or past :data:`~app.extensions.apps.om_backup.scripts.MANIFEST_MAX`
        characters of them together, is left out and counted.
    """
    if archived is None:
        return {}
    held = [ns for ns in archived if _is_listed(ns)]
    listed = []
    size = 0
    for ns in held:
        entry = {"ns": ns}
        size += len(json.dumps(entry)) + 1
        if size > MANIFEST_MAX:
            break
        if 0 < len(ns) <= MAX_PBM_TEXT:
            listed.append(entry)
    return {
        "namespaces": listed,
        "namespace_count": len(held),
        "truncated": len(listed) < len(held),
    }


def _describe_outcome(answer: _PbmAnswer) -> StepOutcome:
    """Read a describe step's answer.

    :param answer: What ``pbm describe-backup`` answered.
    :return: The outcome.
    """
    document = read_pbm_json(*answer)
    if isinstance(document, PbmError):
        return _read_failure(document)
    backup = parse_describe_backup(document)
    if backup is None:
        return _pbm_failure(HostStepReason.PBM_UNREAD)
    return _backup_ok(
        PbmDescribeBackupResult(
            kind=BackupStepKind.PBM_DESCRIBE_BACKUP,
            name=backup.name,
            status=backup.status,
            pbm_status=_status_word(backup.pbm_status),
            size=backup.size,
            size_uncompressed=backup.size_uncompressed,
            start=backup.start,
            finish=backup.finish,
            last_write=backup.last_write,
            mongodb_version=backup.mongodb_version or None,
            fcv=backup.fcv or None,
            pbm_version=backup.pbm_version or None,
            replsets=[
                PbmReplsetBackup(
                    name=replset.name, status=replset.status, node=replset.node
                )
                for replset in backup.replsets
            ],
            has_error=backup.has_error,
            selective=backup.selective,
            **_backup_namespaces(backup.collections),
        )
    )


def _backup_name(reports: list[str]) -> str | None:
    """Return the backup a step reported it works on.

    :param reports: The step's reports.
    :return: The name, or ``None`` when the step reported none.
    """
    values = (_report_value(report, StepReport.BACKUP_NAME) for report in reports)
    return next((value for value in values if value is not None), None)


def _delete_outcome(answer: _PbmAnswer, name: str | None) -> StepOutcome:
    """Read a delete step's answer.

    :param answer: What ``pbm delete-backup`` answered.
    :param name: The backup the step deleted, or ``None`` when it named none.
    :return: The outcome. A backup PBM does not know is absent. A command that ended
        without printing its list, or that failed without a word or with an error other
        than those that come before it asks for the delete, leaves the backup listed, for
        a later status to settle.
    """
    document = read_pbm_trailing_json(*answer)
    if not isinstance(document, PbmError):
        listed = parse_delete_backup(document)
        absent = listed is not None and name is not None and name not in listed
    elif answer.exit_code == 0:
        absent = False
    elif (refusal := pbm_refusal(document)) in _DELETE_REFUSALS:
        return _pbm_failure(_DELETE_REFUSALS[refusal])
    else:
        absent = refusal is PbmRefusal.BACKUP_NOT_FOUND
    return _backup_ok(
        PbmDeleteBackupResult(kind=BackupStepKind.PBM_DELETE_BACKUP, absent=absent)
    )


def _is_listed(namespace: str) -> bool:
    """Return whether a manifest lists a namespace of a backup's files.

    :param namespace: The namespace.
    :return: ``False`` for the databases and collections a manifest leaves out, as
        :class:`~app.extensions.apps.om_backup.models.BackupManifestResult` states them.
    """
    database, _, collection = namespace.partition(".")
    if database in _UNLISTED_DATABASES:
        return False
    if database == _ADMIN_DATABASE:
        return not collection.startswith(
            (_PBM_COLLECTION_PREFIX, _SYSTEM_COLLECTION_PREFIX)
        )
    return collection == _LISTED_SYSTEM_COLLECTION or not collection.startswith(
        _SYSTEM_COLLECTION_PREFIX
    )


def _manifest_warnings(
    live: LiveManifestDocument, source: NamespacesSource
) -> list[ManifestWarning]:
    """Return what a reader of a manifest should know about it.

    :param live: What the member has.
    :param source: Where the manifest's namespaces come from.
    :return: The warnings.
    """
    raised = {
        ManifestWarning.DDL_DURING_BACKUP: live.oplog_complete and live.ddl_count > 0,
        ManifestWarning.DDL_UNKNOWN: not live.oplog_complete,
        ManifestWarning.NAMESPACES_FROM_LIVE_READ: source is NamespacesSource.LIVE,
        ManifestWarning.MANIFEST_TRUNCATED: live.truncated,
        ManifestWarning.NAMESPACES_TRUNCATED: len(live.namespaces)
        < live.namespace_count,
    }
    return [warning for warning, applies in raised.items() if applies]


def _namespaces(
    names: Iterable[str], members: Mapping[str, LiveNamespaceDocument]
) -> list[ManifestNamespace]:
    """Describe namespaces as the member has them.

    :param names: The namespaces, in the order to report them.
    :param members: What the member has, by namespace.
    :return: Each namespace, without type, options and indexes when the member lacks it.
    """
    namespaces = []
    for ns in names:
        entry = members.get(ns)
        namespaces.append(
            ManifestNamespace(
                ns=ns,
                type=None if entry is None else entry.type,
                options=None if entry is None else entry.options,
                indexes=[] if entry is None else entry.indexes,
            )
        )
    return namespaces


class _DuringBackup(NamedTuple):
    """Carry how the changes during a backup alter what its files hold.

    :param created: The namespaces a restore brings back though the files lack them.
    :param removed: The namespaces of the files that a restore does not leave.
    :param unsettled: The namespaces that a restore may or may not leave.
    """

    created: list[str]
    removed: list[str]
    unsettled: list[str]


def _changed_during(
    changes: LiveChangesDocument, held: AbstractSet[str]
) -> _DuringBackup:
    """Compare the changes made during a backup with what its files hold.

    A replayed rename does nothing when the collection is not there under its old name, so
    a name renamed to is unsettled unless the files hold it or a former one.

    :param changes: What the changes left.
    :param held: The namespaces of the backup's files.
    :return: The namespaces the changes alter, each list sorted. One created and dropped
        again is in none, unless the files hold it.
    """
    states = {
        ns: changes.databases[ns.partition(".")[0]]
        for ns in held
        if ns.partition(".")[0] in changes.databases
    } | changes.namespaces
    states |= {
        ns: NamespaceState.UNSETTLED
        for ns, former in changes.former_names.items()
        if held.isdisjoint([ns, *former])
    }
    of_state = {
        state: {ns for ns, left in states.items() if left is state}
        for state in NamespaceState
    }
    return _DuringBackup(
        created=sorted(of_state[NamespaceState.PRESENT] - held),
        removed=sorted(of_state[NamespaceState.GONE] & held),
        unsettled=sorted(of_state[NamespaceState.UNSETTLED]),
    )


def _may_stop(older: OlderCollectionsDocument, held: AbstractSet[str]) -> list[str]:
    """Name the older collections whose changes a restore cannot replay.

    :param older: What became of the older collections while the backup ran.
    :param held: The namespaces of the backup's files.
    :return: The names left by a collection the files hold under none of its names until
        then, sorted.
    """
    return sorted(
        ns
        for ns, collections in older.left.items()
        if any(held.isdisjoint([ns, *former]) for former in collections)
    )


def _manifest_result(
    live: LiveManifestDocument,
    archived: Iterable[str] | None,
    *,
    selective: bool | None,
) -> BackupManifestResult:
    """Join what the member has with the namespaces of the backup's files.

    :param live: What the member has.
    :param archived: Every namespace in the backup's files, or ``None`` when PBM could
        not read them.
    :param selective: Whether the backup holds only some namespaces, so that a restore
        replays only their changes, or ``None`` when that is not known.
    :return: The manifest.
    """
    during, at_risk, may_stop = None, None, None
    members = {entry.ns: entry for entry in live.namespaces}
    if archived is None:
        source, names, missing = NamespacesSource.LIVE, sorted(members), []
        namespace_count, index_count = live.namespace_count, live.index_count
    else:
        source = NamespacesSource.ARCHIVE
        held = {ns for ns in archived if _is_listed(ns)}
        names = sorted(held)
        missing = sorted(
            entry.ns
            for entry in live.namespaces
            if live.oplog_complete and not entry.created and entry.ns not in held
        )
        namespace_count = len(names)
        index_count = sum(members[ns].index_count for ns in names if ns in members)
        if live.oplog_complete and live.changed_during and selective is False:
            during = _changed_during(live.changed_during, held)
        if live.older_collections and selective is False:
            may_stop = _may_stop(live.older_collections, held)
    if live.older_collections and selective is False:
        at_risk = sorted(live.older_collections.renamed)
    return BackupManifestResult(
        kind=BackupStepKind.BACKUP_MANIFEST,
        namespaces_source=source,
        namespaces=_namespaces(names, members),
        namespace_count=namespace_count,
        index_count=index_count,
        missing_namespaces=missing,
        ddl_count=live.ddl_count if live.oplog_complete else None,
        warnings=_manifest_warnings(live, source),
        truncated=live.truncated,
        users=live.users,
        roles=live.roles,
        structure_changes_after=live.structure_changes_after,
        account_changes_after=live.account_changes_after,
        namespaces_created=during and during.created,
        namespaces_removed=during and during.removed,
        namespaces_unsettled=during and during.unsettled,
        namespaces_at_risk=at_risk,
        restore_may_stop=may_stop,
    )


def _manifest_outcome(answer: _PbmAnswer, line: str) -> StepOutcome:
    """Read a manifest step's answer and the line its query wrote.

    :param answer: What ``pbm describe-backup --with-collections`` answered.
    :param line: The query's line.
    :return: The outcome.
    """
    document = read_pbm_json(*answer)
    archived, selective = None, None
    if isinstance(document, PbmError):
        if pbm_refusal(document) is PbmRefusal.BACKUP_NOT_FOUND:
            return _pbm_failure(HostStepReason.BACKUP_MISSING)
    else:
        backup = parse_describe_backup(document)
        if backup is not None:
            archived, selective = backup.collections, backup.selective
    live = LiveManifestDocument.model_validate_json(line)
    if archived is None:
        selective = live.selective
    return _backup_ok(_manifest_result(live, archived, selective=selective))


def _backup_outcome(
    step_kind: BackupStepKind, nonce: str, stdout: str, reports: list[str]
) -> StepOutcome | None:
    """Read a backup step's outcome from what ``pbm`` and its query printed.

    :param step_kind: Which backup step ran.
    :param nonce: The dispatch's nonce.
    :param stdout: The script's stdout.
    :param reports: The step's reports.
    :return: The outcome, or ``None`` when the step did not report that ``pbm`` ended,
        or, for a manifest, that its query did.
    """
    answer = _pbm_answer(stdout, nonce, reports)
    if answer is None or (
        step_kind is BackupStepKind.BACKUP_MANIFEST
        and StepReport.MANIFEST_END not in reports
    ):
        return None
    try:
        match step_kind:
            case BackupStepKind.PBM_STATUS:
                outcome = _status_outcome(
                    answer,
                    _printed_document(
                        stdout,
                        nonce,
                        StepReport.RESYNC_LOG_BEGIN,
                        StepReport.RESYNC_LOG_END,
                    ),
                    _printed_document(
                        stdout, nonce, StepReport.LOCKS_BEGIN, StepReport.LOCKS_END
                    ),
                )
            case BackupStepKind.PBM_BACKUP_START:
                outcome = _start_outcome(answer)
            case BackupStepKind.PBM_RESTORE_START:
                outcome = _restore_start_outcome(answer, _backup_name(reports))
            case BackupStepKind.PBM_DESCRIBE_BACKUP:
                outcome = _describe_outcome(answer)
            case BackupStepKind.PBM_DELETE_BACKUP:
                outcome = _delete_outcome(answer, _backup_name(reports))
            case _:
                line = _section(
                    stdout, nonce, StepReport.MANIFEST_BEGIN, StepReport.MANIFEST_END
                )
                outcome = _manifest_outcome(answer, line)
    except ValidationError:
        return StepOutcome(
            StepResult.redacted(StepResultKind.FAILED, _UNREADABLE_BACKUP),
            None,
            HostStepReason.INVALID_RESULT,
        )
    return outcome


def read_outcome(
    step_kind: BackupStepKind, nonce: str, stdout: str
) -> StepOutcome | None:
    """Read a finished step's outcome from its script's stdout.

    :param step_kind: Which step ran.
    :param nonce: The dispatch's nonce, which every report carries.
    :param stdout: The script's stdout, whole.
    :return: The typed result, for an install, agents, inventory or backup step that
        finished its summary, and for a step that ended without its effect its reason and
        the members it names, or, for one of :data:`_PARTLY_DONE_STEPS`, the summary it
        wrote; ``None`` when the step reported no outcome, so it crashed first.
    """
    reports = _reports(stdout, nonce)
    for report in reversed(reports):
        head = report.partition(":")[0]
        if head in _FAILURES:
            failure = StepReport(head)
            kind, detail = _FAILURES[failure]
            partial_outcome = (
                _answered(step_kind, stdout, nonce, reports)
                if step_kind in _PARTLY_DONE_STEPS
                else None
            )
            return StepOutcome(
                StepResult.redacted(kind, detail),
                partial_outcome.summary
                if partial_outcome is not None
                else _barred_members(report),
                HostStepReason(failure),
            )
    if step_kind is BackupStepKind.PBM_INSTALL_MEMBER:
        return _install_outcome(reports)
    if step_kind in _QUERY_OUTCOMES:
        return _QUERY_OUTCOMES[step_kind](stdout, nonce, reports)
    if step_kind not in _SUCCESSES:
        return _backup_outcome(step_kind, nonce, stdout, reports)
    if _SUCCESSES[step_kind] in reports:
        return StepOutcome(StepResult(kind=StepResultKind.OK), None, None)
    return None
