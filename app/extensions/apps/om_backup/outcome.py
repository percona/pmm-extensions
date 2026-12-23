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
    PbmAgentHeartbeat,
    PbmAgentsDocument,
    PbmAgentsResult,
    PbmInstallResult,
)
from app.extensions.apps.om_backup.scripts import REPORT_PREFIX, StepReport
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind

__all__ = ["StepOutcome", "read_outcome"]


class StepOutcome(NamedTuple):
    """Carry what a finished step reported back.

    :param result: The typed result, whose detail is fixed text.
    :param summary: For a finished install or agents step, its summary; otherwise
        ``None``.
    :param reason: Why the step ended without its effect, or ``None``.
    """

    result: StepResult
    summary: PbmAgentsResult | PbmInstallResult | None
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


def _apply_outcome(reports: list[str]) -> StepOutcome | None:
    """Read a configure step's report that PBM took the configuration and resynced.

    :param reports: The step's reports.
    :return: The outcome, or ``None`` when the step did not report it applied.
    """
    if StepReport.APPLIED in reports:
        return StepOutcome(StepResult(kind=StepResultKind.OK), None, None)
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


def read_outcome(
    step_kind: BackupStepKind, nonce: str, stdout: str
) -> StepOutcome | None:
    """Read a finished step's outcome from its script's stdout.

    :param step_kind: Which step ran.
    :param nonce: The dispatch's nonce, which every report carries.
    :param stdout: The script's stdout, whole.
    :return: The typed result, for an install or agents step that finished its
        summary, and for a step that ended without its effect its reason; ``None``
        when the step reported no outcome, so it crashed first.
    """
    reports = _reports(stdout, nonce)
    for report in reversed(reports):
        head = report.partition(":")[0]
        if head in _FAILURES:
            failure = StepReport(head)
            kind, detail = _FAILURES[failure]
            return StepOutcome(
                StepResult.redacted(kind, detail), None, HostStepReason(failure)
            )
    if step_kind is BackupStepKind.PBM_INSTALL_MEMBER:
        return _install_outcome(reports)
    if step_kind is BackupStepKind.PBM_AGENTS:
        return _agents_outcome(stdout, nonce, reports)
    if step_kind is BackupStepKind.PBM_CONFIG_APPLY:
        return _apply_outcome(reports)
    if StepReport.UNINSTALLED in reports:
        return StepOutcome(StepResult(kind=StepResultKind.OK), None, None)
    return None
