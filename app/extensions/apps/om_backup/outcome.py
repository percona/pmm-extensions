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
"""

from collections.abc import Mapping
from typing import NamedTuple

from pydantic import ValidationError

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    CONNECTION_FILE_PATHS,
    ConnectionFileForm,
    HostStepReason,
    MAX_MEMBER_NO,
    PbmAgentHeartbeat,
    PbmAgentsDocument,
    PbmAgentsResult,
    PbmFsCheckResult,
    PbmInstallResult,
)
from app.extensions.apps.om_backup.scripts import REPORT_PREFIX, StepReport
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind

__all__ = ["StepOutcome", "read_outcome"]


class StepOutcome(NamedTuple):
    """Carry what a finished step reported back.

    :param result: The typed result, whose detail is fixed text.
    :param summary: For a finished install or agents step, its summary; for a check's
        clean-up that could not write in other members' directories, those members;
        otherwise ``None``.
    :param reason: Why the step ended without its effect, or ``None``.
    """

    result: StepResult
    summary: PbmAgentsResult | PbmInstallResult | PbmFsCheckResult | None
    reason: HostStepReason | None


#: The detail of an agents step whose line does not validate.
_UNREADABLE_AGENTS = "the PBM agents read on the member are not in the expected form"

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
        (
            "PBM was running another operation and refused the configuration or "
            "the storage resync after it"
        ),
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
}
#: The report of each step whose effect a single report proves.
_SUCCESSES: Mapping[BackupStepKind, StepReport] = {
    BackupStepKind.PBM_UNINSTALL_MEMBER: StepReport.UNINSTALLED,
    BackupStepKind.PBM_CONFIG_APPLY: StepReport.APPLIED,
    BackupStepKind.PBM_FS_CHECK_WRITE: StepReport.STORAGE_MARKED,
    BackupStepKind.PBM_FS_CHECK_READ: StepReport.STORAGE_SHARED,
    BackupStepKind.PBM_FS_CHECK_CLEANUP: StepReport.STORAGE_CLEANED,
}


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
    :return: The section's text, or an empty string when either report is missing.
    """
    lines = stdout.splitlines()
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


def read_outcome(
    step_kind: BackupStepKind, nonce: str, stdout: str
) -> StepOutcome | None:
    """Read a finished step's outcome from its script's stdout.

    :param step_kind: Which step ran.
    :param nonce: The dispatch's nonce, which every report carries.
    :param stdout: The script's stdout, whole.
    :return: The typed result, for an install or agents step that finished its
        summary, and for a step that ended without its effect its reason and the
        members it names; ``None`` when the step reported no outcome, so it crashed
        first.
    """
    reports = _reports(stdout, nonce)
    for report in reversed(reports):
        head = report.partition(":")[0]
        if head in _FAILURES:
            failure = StepReport(head)
            kind, detail = _FAILURES[failure]
            return StepOutcome(
                StepResult.redacted(kind, detail),
                _barred_members(report),
                HostStepReason(failure),
            )
    if step_kind is BackupStepKind.PBM_INSTALL_MEMBER:
        return _install_outcome(reports)
    if step_kind is BackupStepKind.PBM_AGENTS:
        return _agents_outcome(stdout, nonce, reports)
    if _SUCCESSES[step_kind] in reports:
        return StepOutcome(StepResult(kind=StepResultKind.OK), None, None)
    return None
