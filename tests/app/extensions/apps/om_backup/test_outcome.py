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

"""Test reading a finished step's outcome from what its script reported."""

import json
from typing import Any

import pytest

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    CONNECTION_FILE_PATHS,
    ConnectionFileForm,
    HostStepReason,
    PbmAgentHeartbeat,
    PbmAgentsResult,
    PbmFsCheckResult,
    PbmInstallResult,
)
from app.extensions.apps.om_backup.outcome import read_outcome
from app.extensions.apps.om_backup.scripts import REPORT_PREFIX, StepReport
from app.extensions.apps.shared.om.step_contract import StepResultKind
from tests.app.extensions.apps.om_backup.conftest import (
    AGENTS_CONFIGURED,
    AGENTS_ONE_STOPPED,
    AGENTS_UNCONFIGURED,
    FS_CHECK_STEPS,
)

_NONCE = "feedc0de"


def report(text: str, nonce: str = _NONCE) -> str:
    """Spell one report line as a step prints it.

    :param text: The report, with any value.
    :param nonce: The nonce the line carries.
    :return: The line.
    """
    return f"{REPORT_PREFIX}:{nonce}:{text}"


def agents_stdout(line: str) -> str:
    """Spell an agents step's stdout around the line its query wrote.

    :param line: The query's line.
    :return: The step's stdout.
    """
    return "\n".join(
        [report(StepReport.AGENTS_BEGIN), line, report(StepReport.AGENTS_END)]
    )


def agents_changed(change: dict[str, Any], agent: dict[str, Any] | None = None) -> str:
    """Return the recorded unconfigured line with fields replaced.

    :param change: Top-level fields to replace.
    :param agent: Fields to replace in the first agent, if any.
    :return: The changed line.
    """
    document = json.loads(AGENTS_UNCONFIGURED) | change
    if agent is not None:
        document["agents"][0] |= agent
    return json.dumps(document)


class TestReadOutcome:
    """Assert each report reads as its typed result, and nothing else does."""

    @pytest.mark.parametrize("form", list(ConnectionFileForm))
    def test_an_install_reports_its_form(self, form: ConnectionFileForm) -> None:
        """Read the form and its path from a finished install."""
        stdout = f"apt noise\n{report(f'{StepReport.INSTALLED}:{form}')}\n"

        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, stdout)

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary == PbmInstallResult(
            form=form, path=CONNECTION_FILE_PATHS[form]
        )
        assert outcome.reason is None

    def test_a_report_with_another_nonce_is_ignored(self) -> None:
        """Ignore a report line a command printed with any other nonce."""
        stdout = report(f"{StepReport.INSTALLED}:encrypted", nonce="0ther")

        assert read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, stdout) is None

    def test_an_unknown_form_is_no_outcome(self) -> None:
        """Read an install reporting a form that does not exist as no outcome."""
        stdout = report(f"{StepReport.INSTALLED}:plaintext")

        assert read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, stdout) is None

    @pytest.mark.parametrize("step_kind", list(BackupStepKind))
    def test_a_silent_step_is_no_outcome(self, step_kind: BackupStepKind) -> None:
        """Read a step that reported nothing as no outcome."""
        assert read_outcome(step_kind, _NONCE, "Error: something broke\n") is None

    @pytest.mark.parametrize(
        "reason",
        [
            reason
            for reason in HostStepReason
            if reason not in {HostStepReason.NO_OUTCOME, HostStepReason.INVALID_RESULT}
        ],
        ids=lambda reason: reason.value,
    )
    def test_every_reported_reason_reads_with_a_fixed_detail(
        self, reason: HostStepReason
    ) -> None:
        """Read every reason a script reports as itself, with a detail of its own."""
        outcome = read_outcome(
            BackupStepKind.PBM_UNINSTALL_MEMBER, _NONCE, report(reason.value)
        )

        assert outcome is not None
        assert outcome.reason is reason
        assert outcome.result.kind in {
            StepResultKind.BLOCKED,
            StepResultKind.FAILED,
            StepResultKind.TIMED_OUT,
        }
        assert outcome.result.detail

    @pytest.mark.parametrize("installed", ["2.18.0", "$(id)"])
    def test_a_downgrade_is_blocked_quoting_nothing(self, installed: str) -> None:
        """Read a refused downgrade as blocked, naming none of what the host printed."""
        stdout = report(f"{StepReport.DOWNGRADE}:{installed}")

        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, stdout)

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert outcome.result.detail == (
            "a newer PBM is installed; refusing to downgrade it"
        )
        assert outcome.reason is HostStepReason.DOWNGRADE

    def test_an_uninstall_reports_success(self) -> None:
        """Read a finished uninstall as ok, with no summary."""
        stdout = report(StepReport.UNINSTALLED)

        outcome = read_outcome(BackupStepKind.PBM_UNINSTALL_MEMBER, _NONCE, stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary is None
        assert outcome.reason is None

    def test_an_apply_reports_success(self) -> None:
        """Read an apply PBM took as ok, with no summary."""
        stdout = f"pbm noise\n{report(StepReport.APPLIED)}\n"

        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, stdout)

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary is None
        assert outcome.reason is None

    @pytest.mark.parametrize(
        ("step_kind", "success"),
        [
            (BackupStepKind.PBM_FS_CHECK_WRITE, StepReport.STORAGE_MARKED),
            (BackupStepKind.PBM_FS_CHECK_READ, StepReport.STORAGE_SHARED),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, StepReport.STORAGE_CLEANED),
        ],
        ids=lambda value: getattr(value, "value", None),
    )
    def test_a_check_step_reports_success(
        self, step_kind: BackupStepKind, success: StepReport
    ) -> None:
        """Read each check step's own success as ok, with no summary."""
        outcome = read_outcome(step_kind, _NONCE, f"noise\n{report(success)}\n")

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary is None
        assert outcome.reason is None

    @pytest.mark.parametrize(
        ("step_kind", "stdout"),
        [
            (BackupStepKind.PBM_CONFIG_APPLY, report(StepReport.UNINSTALLED)),
            (BackupStepKind.PBM_UNINSTALL_MEMBER, report(StepReport.APPLIED)),
            (BackupStepKind.PBM_CONFIG_APPLY, report(StepReport.APPLIED, "0ther")),
            (BackupStepKind.PBM_FS_CHECK_READ, report(StepReport.STORAGE_MARKED)),
            (BackupStepKind.PBM_FS_CHECK_WRITE, report(StepReport.STORAGE_SHARED)),
            (BackupStepKind.PBM_FS_CHECK_WRITE, report(StepReport.STORAGE_CLEANED)),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, report(StepReport.STORAGE_MARKED)),
            (BackupStepKind.PBM_CONFIG_APPLY, report(StepReport.STORAGE_SHARED)),
        ],
        ids=[
            "uninstalled-on-apply",
            "applied-on-uninstall",
            "other-nonce",
            "marked-on-read",
            "shared-on-write",
            "cleaned-on-write",
            "marked-on-cleanup",
            "shared-on-apply",
        ],
    )
    def test_another_steps_success_is_no_outcome(
        self, step_kind: BackupStepKind, stdout: str
    ) -> None:
        """Read success only from the report of the step that ran, with its nonce."""
        assert read_outcome(step_kind, _NONCE, stdout) is None

    @pytest.mark.parametrize(
        ("step_kind", "failure", "kind", "reason"),
        [
            (
                BackupStepKind.PBM_INSTALL_MEMBER,
                StepReport.VERSION_UNAVAILABLE,
                StepResultKind.FAILED,
                HostStepReason.VERSION_UNAVAILABLE,
            ),
            (
                BackupStepKind.PBM_INSTALL_MEMBER,
                StepReport.AGENT_INACTIVE,
                StepResultKind.FAILED,
                HostStepReason.AGENT_INACTIVE,
            ),
            (
                BackupStepKind.PBM_INSTALL_MEMBER,
                StepReport.NO_CREDENTIALS,
                StepResultKind.BLOCKED,
                HostStepReason.NO_CREDENTIALS,
            ),
            (
                BackupStepKind.PBM_UNINSTALL_MEMBER,
                StepReport.NO_TMPFS,
                StepResultKind.FAILED,
                HostStepReason.NO_TMPFS,
            ),
            (
                BackupStepKind.PBM_AGENTS,
                StepReport.NO_CONNECTION,
                StepResultKind.FAILED,
                HostStepReason.NO_CONNECTION,
            ),
            (
                BackupStepKind.PBM_AGENTS,
                StepReport.NO_MONGOSH,
                StepResultKind.BLOCKED,
                HostStepReason.NO_MONGOSH,
            ),
            (
                BackupStepKind.PBM_AGENTS,
                StepReport.AGENTS_UNREAD,
                StepResultKind.FAILED,
                HostStepReason.AGENTS_UNREAD,
            ),
            (
                BackupStepKind.PBM_CONFIG_APPLY,
                StepReport.PBM_BUSY,
                StepResultKind.FAILED,
                HostStepReason.PBM_BUSY,
            ),
            (
                BackupStepKind.PBM_CONFIG_APPLY,
                StepReport.CONFIG_REFUSED,
                StepResultKind.FAILED,
                HostStepReason.CONFIG_REFUSED,
            ),
            (
                BackupStepKind.PBM_CONFIG_APPLY,
                StepReport.MASKED_VALUE,
                StepResultKind.FAILED,
                HostStepReason.MASKED_VALUE,
            ),
            (
                BackupStepKind.PBM_CONFIG_APPLY,
                StepReport.NO_CONNECTION,
                StepResultKind.FAILED,
                HostStepReason.NO_CONNECTION,
            ),
            *(
                (step_kind, failure, kind, HostStepReason(failure.value))
                for step_kind in FS_CHECK_STEPS
                for failure, kind in (
                    (StepReport.AGENT_NOT_RUNNING, StepResultKind.BLOCKED),
                    (StepReport.AGENT_CONTEXT_UNSUPPORTED, StepResultKind.BLOCKED),
                    (StepReport.STORAGE_DIR_NOT_WRITABLE, StepResultKind.BLOCKED),
                    (StepReport.STORAGE_CHECK_FAILED, StepResultKind.FAILED),
                    (StepReport.STORAGE_CHECK_TIMED_OUT, StepResultKind.TIMED_OUT),
                )
            ),
            (
                BackupStepKind.PBM_FS_CHECK_WRITE,
                StepReport.STORAGE_DIR_MISSING,
                StepResultKind.BLOCKED,
                HostStepReason.STORAGE_DIR_MISSING,
            ),
            (
                BackupStepKind.PBM_FS_CHECK_WRITE,
                StepReport.STORAGE_MARKER_EXISTS,
                StepResultKind.BLOCKED,
                HostStepReason.STORAGE_MARKER_EXISTS,
            ),
            (
                BackupStepKind.PBM_FS_CHECK_READ,
                StepReport.STORAGE_NOT_SHARED,
                StepResultKind.FAILED,
                HostStepReason.STORAGE_NOT_SHARED,
            ),
            (
                BackupStepKind.PBM_FS_CHECK_READ,
                StepReport.STORAGE_NOT_READABLE,
                StepResultKind.FAILED,
                HostStepReason.STORAGE_NOT_READABLE,
            ),
            (
                BackupStepKind.PBM_FS_CHECK_READ,
                StepReport.STORAGE_OWNER_MISMATCH,
                StepResultKind.FAILED,
                HostStepReason.STORAGE_OWNER_MISMATCH,
            ),
        ],
        ids=lambda value: getattr(value, "value", None),
    )
    def test_a_failure_report_ends_the_step_with_its_reason(
        self,
        step_kind: BackupStepKind,
        failure: StepReport,
        kind: StepResultKind,
        reason: HostStepReason,
    ) -> None:
        """Read each failure report as its kind, a fixed detail and its reason."""
        printed = "printed on the member"

        outcome = read_outcome(step_kind, _NONCE, report(f"{failure}:{printed}"))

        assert outcome is not None
        assert outcome.result.kind is kind
        assert outcome.result.detail
        assert printed not in outcome.result.detail
        assert outcome.summary is None
        assert outcome.reason is reason

    @pytest.mark.parametrize(
        ("value", "members"),
        [
            (":2", [2]),
            (":1,12,49", [1, 12, 49]),
            ("", None),
            (":", None),
            (":1,,2", None),
            (":1,x", None),
            (":0", None),
            (":50", None),
            (":01", None),
            (":1,2,1", None),
            (f":{'9' * 5000}", None),
        ],
        ids=[
            "one",
            "several",
            "bare",
            "empty",
            "gap",
            "not-a-number",
            "the-writer",
            "past-the-last",
            "padded",
            "repeated",
            "long",
        ],
    )
    def test_a_cleanup_names_the_members_closed_to_it(
        self, value: str, members: list[int] | None
    ) -> None:
        """Read the members' numbers after an owner mismatch, and nothing else."""
        outcome = read_outcome(
            BackupStepKind.PBM_FS_CHECK_CLEANUP,
            _NONCE,
            report(f"{StepReport.STORAGE_OWNER_MISMATCH}{value}"),
        )

        assert outcome is not None
        assert outcome.reason is HostStepReason.STORAGE_OWNER_MISMATCH
        assert outcome.summary == (
            None if members is None else PbmFsCheckResult(members=members)
        )


class TestAgentsOutcome:
    """Assert what an agents step's line reads as, from lines recorded on PBM 2.17.0."""

    def test_an_unconfigured_cluster_lists_every_agent(self) -> None:
        """Read each agent with its heartbeat age, storage unchecked without a config."""
        outcome = read_outcome(
            BackupStepKind.PBM_AGENTS, _NONCE, agents_stdout(AGENTS_UNCONFIGURED)
        )

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary == PbmAgentsResult(
            configured=False,
            agents=[
                PbmAgentHeartbeat(
                    node=f"localhost:{port}",
                    replica_set="rs3",
                    version="2.17.0",
                    heartbeat_age_s=0,
                    pbms_ok=True,
                    nodes_ok=True,
                    storage_ok=False,
                )
                for port in (27018, 27017, 27019)
            ],
        )

    def test_a_configured_cluster_reaches_its_storage(self) -> None:
        """Read a configured PBM and an agent that reaches its storage."""
        outcome = read_outcome(
            BackupStepKind.PBM_AGENTS, _NONCE, agents_stdout(AGENTS_CONFIGURED)
        )

        assert outcome is not None
        summary = outcome.summary
        assert isinstance(summary, PbmAgentsResult)
        assert summary.configured is True
        assert [(a.storage_ok, a.heartbeat_age_s) for a in summary.agents] == [
            (True, 5)
        ]

    def test_a_stopped_agents_heartbeat_ages_against_the_cluster_time(self) -> None:
        """Count a stopped agent's age from its last heartbeat to the cluster time."""
        outcome = read_outcome(
            BackupStepKind.PBM_AGENTS, _NONCE, agents_stdout(AGENTS_ONE_STOPPED)
        )

        assert outcome is not None
        summary = outcome.summary
        assert isinstance(summary, PbmAgentsResult)
        assert {a.node: a.heartbeat_age_s for a in summary.agents} == {
            "localhost:27018": 80,
            "localhost:27017": 0,
            "localhost:27019": 0,
        }

    def test_a_heartbeat_newer_than_the_cluster_time_is_age_zero(self) -> None:
        """Read a heartbeat ahead of the cluster time read with it as just now."""
        line = agents_changed(
            {"cluster_time": {"$timestamp": {"t": 1797904200, "i": 1}}}
        )

        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, agents_stdout(line))

        assert outcome is not None
        summary = outcome.summary
        assert isinstance(summary, PbmAgentsResult)
        assert {a.heartbeat_age_s for a in summary.agents} == {0}

    @pytest.mark.parametrize(
        "line",
        [
            "not json",
            "[]",
            "{}",
            agents_changed({}, {"e": "get storage: dial s3.internal:9000: refused"}),
            agents_changed({}, {"stors": {"ok": False, "e": "s3.internal:9000"}}),
            agents_changed({}, {"hb": 1797904255}),
            agents_changed({}, {"pbms": {"ok": "true"}}),
            agents_changed({}, {"n": ""}),
            agents_changed({}, {"n": "h" * 513}),
            agents_changed({"cluster_time": None}),
            agents_changed({"configured": 1}),
            agents_changed({"cluster_time": {"$timestamp": {"t": -1, "i": 0}}}),
        ],
        ids=[
            "not-json",
            "not-an-object",
            "empty",
            "agent-error-text",
            "check-error-text",
            "heartbeat-not-a-timestamp",
            "flag-not-a-boolean",
            "empty-node",
            "node-too-long",
            "no-cluster-time",
            "configured-not-a-boolean",
            "negative-time",
        ],
    )
    def test_a_line_that_does_not_validate_fails_unechoed(self, line: str) -> None:
        """Fail the step with a fixed detail that quotes nothing of the line."""
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, agents_stdout(line))

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.result.detail == (
            "the PBM agents read on the member are not in the expected form"
        )
        assert outcome.summary is None
        assert outcome.reason is HostStepReason.INVALID_RESULT

    def test_a_line_without_its_end_report_is_no_outcome(self) -> None:
        """Read an agents step cut off before its end report as no outcome."""
        stdout = "\n".join([report(StepReport.AGENTS_BEGIN), AGENTS_UNCONFIGURED])

        assert read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, stdout) is None

    def test_a_member_without_mongosh_is_blocked(self) -> None:
        """Read a member that has no ``mongosh`` as blocked, saying so."""
        outcome = read_outcome(
            BackupStepKind.PBM_AGENTS, _NONCE, report(StepReport.NO_MONGOSH)
        )

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert outcome.result.detail == "mongosh is not installed on the member"
        assert outcome.summary is None
