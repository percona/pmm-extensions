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
from pathlib import Path
from typing import Any

import pytest

from app.extensions.apps.om_backup.models import (
    BackupManifestResult,
    BackupStepKind,
    CleanPbmRecordsResult,
    ClusterInventoryResult,
    CONNECTION_FILE_PATHS,
    ConnectionFileForm,
    HostStepReason,
    ManifestIndex,
    ManifestIndexField,
    ManifestNamespace,
    ManifestOptions,
    ManifestWarning,
    MAX_PBM_TEXT,
    NamespacesSource,
    PbmAgentHeartbeat,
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
    PbmStorageKeyResult,
)
from app.extensions.apps.om_backup.outcome import (
    read_command_times,
    read_outcome,
    StepOutcome,
)
from app.extensions.apps.om_backup.scripts import (
    MANIFEST_MAX,
    REPORT_PREFIX,
    StepReport,
)
from app.extensions.apps.shared.om.pbm import PbmBackupErrorCode, PbmBackupStatus
from app.extensions.apps.shared.om.step_contract import StepResultKind
from tests.app.extensions.apps.om_backup.conftest import (
    AGENTS_CONFIGURED,
    AGENTS_ONE_STOPPED,
    AGENTS_UNCONFIGURED,
    BACKUP_NAME,
    BACKUP_PARAMS,
    COMMAND_ID,
    FS_CHECK_STEPS,
    KEY_REF,
    LAST_WRITE_TS,
    RESTORE_NAME,
    START_TS,
)
from tests.app.extensions.apps.shared.om import pbm as pbm_tests

_NONCE = "feedc0de"
_PBM_FIXTURES = Path(pbm_tests.__file__).parent / "fixtures" / "2.17.0"
#: The reasons read from what PBM answered, which no script reports by name.
_READ_FROM_PBM = {
    HostStepReason.NOT_CONFIGURED,
    HostStepReason.PBM_BUSY,
    HostStepReason.PBM_UNREAD,
    HostStepReason.BACKUP_REFUSED,
    HostStepReason.START_UNCONFIRMED,
    HostStepReason.BACKUP_MISSING,
    HostStepReason.BACKUP_RUNNING,
    HostStepReason.PITR_BASE,
    HostStepReason.DELETE_REFUSED,
    HostStepReason.RESTORE_REFUSED,
}
#: The error PBM 2.17.0 prints while another operation runs.
_BUSY = (
    "Error: another operation in progress, "
    "Snapshot backup/6b195bf01e830060e83f7fd8 [rs0/node0:27017]"
)
#: The error PBM 2.17.0 prints without a configuration.
_NOT_CONFIGURED = (
    "Error: get status of cluster: get cluster status: get config: get: "
    "mongo: no documents in result"
)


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
            and reason not in _READ_FROM_PBM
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
        ("failure", "result"),
        [
            (
                None,
                {
                    "result": "removed",
                    "key_ref": None,
                    "previous": "none",
                    "no_key_files": True,
                },
            ),
            (
                StepReport.PUT_BACK_FAILED,
                {
                    "result": None,
                    "key_ref": KEY_REF,
                    "previous": "not_restored",
                    "no_key_files": False,
                },
            ),
        ],
        ids=["succeeded", "failed"],
    )
    def test_a_storage_key_step_says_which_key_the_member_has(
        self, failure: StepReport | None, result: dict[str, str | None]
    ) -> None:
        """Keep the result of a step that failed beside its reason."""
        lines = [
            report(StepReport.RESULT_BEGIN),
            json.dumps(result),
            report(StepReport.RESULT_END),
            *([] if failure is None else [report(failure)]),
        ]

        outcome = read_outcome(BackupStepKind.PBM_STORAGE_KEY, _NONCE, "\n".join(lines))

        assert outcome is not None
        assert isinstance(outcome.summary, PbmStorageKeyResult)
        assert outcome.summary.model_dump(mode="json", exclude={"kind"}) == result
        assert outcome.reason == (failure and HostStepReason(failure.value))

    @pytest.mark.parametrize("failure", [None, StepReport.SECRETS_LEFT])
    def test_a_clean_up_of_the_records_always_says_what_it_counted(
        self, failure: StepReport | None
    ) -> None:
        """Keep the counts of a clean-up that left a key beside its reason."""
        counts = [
            {"name": name, "found": 2, "changed": 1, "left": 1}
            for name in ("pbmConfig", "pbmBackups", "pbmCmd")
        ]
        lines = [
            report(StepReport.RESULT_BEGIN),
            json.dumps({"collections": counts}),
            report(StepReport.RESULT_END),
            *([] if failure is None else [report(failure)]),
        ]

        outcome = read_outcome(
            BackupStepKind.CLEAN_PBM_RECORDS, _NONCE, "\n".join(lines)
        )

        assert outcome is not None
        assert isinstance(outcome.summary, CleanPbmRecordsResult)
        assert outcome.summary.model_dump()["collections"] == counts
        assert outcome.reason == (failure and HostStepReason(failure.value))

    def test_a_storage_key_result_that_cannot_be_read_hides_no_failure(self) -> None:
        """Report the failure alone when the document beside it is not a result."""
        lines = [
            report(StepReport.RESULT_BEGIN),
            '{"result": "stored", "secret": "x"}',
            report(StepReport.RESULT_END),
            report(StepReport.STORAGE_KEY_REFUSED),
        ]

        outcome = read_outcome(BackupStepKind.PBM_STORAGE_KEY, _NONCE, "\n".join(lines))

        assert outcome is not None
        assert outcome.reason is HostStepReason.STORAGE_KEY_REFUSED
        assert outcome.summary is None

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


def recorded(filename: str) -> str:
    """Return one output PBM 2.17.0 printed.

    :param filename: The recorded file.
    :return: Its text.
    """
    return (_PBM_FIXTURES / filename).read_text(encoding="utf-8")


def answered(
    step_kind: BackupStepKind,
    stdout: str = "",
    stderr: str = "",
    exit_code: int = 0,
    extra: tuple[str, ...] = (),
) -> StepOutcome:
    """Read the outcome of a backup step whose ``pbm`` answered.

    :param step_kind: The step.
    :param stdout: What ``pbm`` printed on stdout.
    :param stderr: What ``pbm`` printed on stderr.
    :param exit_code: The exit status of ``pbm``.
    :param extra: The lines the step printed after the answer.
    :return: The outcome.
    """
    printed = "\n".join(
        [
            report(f"{StepReport.BACKUP_NAME}:{BACKUP_NAME}"),
            report(StepReport.PBM_STDOUT_BEGIN),
            stdout,
            report(StepReport.PBM_STDOUT_END),
            report(StepReport.PBM_STDERR_BEGIN),
            stderr,
            report(StepReport.PBM_STDERR_END),
            report(f"{StepReport.PBM_EXIT}:{exit_code}"),
            *extra,
        ]
    )
    outcome = read_outcome(step_kind, _NONCE, printed)
    assert outcome is not None
    return outcome


def resync_log(*messages: str) -> tuple[str, ...]:
    """Spell the resync log a status step printed, one resync per message.

    :param messages: The log's messages, oldest first.
    :return: The section's lines.
    """
    entries = [
        {"ts": number, "e": "resync", "opid": f"op{number}", "msg": message}
        for number, message in enumerate(messages)
    ]
    return (
        report(StepReport.RESYNC_LOG_BEGIN),
        json.dumps(entries),
        report(StepReport.RESYNC_LOG_END),
    )


class TestStatusOutcome:
    """Assert a status step reads what PBM holds, and only what its result declares."""

    def test_a_finished_backup_is_listed(self) -> None:
        """Read the agents and the snapshot of an idle cluster, without its storage."""
        outcome = answered(
            BackupStepKind.PBM_STATUS, recorded("11-backup-done-status.json")
        )

        assert outcome.result.kind is StepResultKind.OK
        assert outcome.reason is None
        assert outcome.summary == PbmStatusResult(
            kind=BackupStepKind.PBM_STATUS,
            configured=True,
            storage_not_initialized=None,
            agents=[
                PbmStatusAgent(
                    node="replicaset-single-node00:27017",
                    version="v2.17.0",
                    role="P",
                    ok=True,
                    storage_error=False,
                )
            ],
            running=None,
            snapshots=[
                PbmSnapshot(
                    name=BACKUP_NAME,
                    type="logical",
                    status=PbmBackupStatus.DONE,
                    pbm_status="done",
                    size=95351,
                    restore_to=LAST_WRITE_TS,
                    pbm_version="2.17.0",
                    selective=False,
                    error_code=None,
                )
            ],
        )

    @pytest.mark.parametrize(
        ("error", "code"),
        [
            ("Backup stuck at", PbmBackupErrorCode.STALLED),
            (
                "backup FCV is incompatible with the running mongo FCV",
                PbmBackupErrorCode.INCOMPATIBLE,
            ),
            ("unrecognized error", PbmBackupErrorCode.FAILED),
        ],
    )
    def test_a_backup_in_error_says_why(
        self, error: str, code: PbmBackupErrorCode
    ) -> None:
        """Tell apart the backups PBM lists as failed, from an error's kept words."""
        document = json.loads(recorded("11-backup-done-status.json"))
        document["backups"]["snapshot"][0] |= {"status": "error", "error": error}

        summary = answered(BackupStepKind.PBM_STATUS, json.dumps(document)).summary

        assert isinstance(summary, PbmStatusResult)
        assert summary.snapshots[0].status is PbmBackupStatus.ERROR
        assert summary.snapshots[0].error_code is code

    def test_a_selective_backup_is_marked_without_its_names(self) -> None:
        """Mark a selective backup in the list and by itself, and name no namespace."""
        listed = json.loads(recorded("11-backup-done-status.json"))
        listed["backups"]["snapshot"][0]["nss"] = ["shop.orders"]
        described = json.loads(recorded("09-backup-done-describe.json")) | {
            "namespaces": ["shop.orders"]
        }

        status = answered(BackupStepKind.PBM_STATUS, json.dumps(listed)).summary
        backup = answered(
            BackupStepKind.PBM_DESCRIBE_BACKUP, json.dumps(described)
        ).summary

        assert isinstance(status, PbmStatusResult)
        assert isinstance(backup, PbmDescribeBackupResult)
        assert status.snapshots[0].selective is True
        assert backup.selective is True
        assert "shop" not in status.model_dump_json() + backup.model_dump_json()

    def test_a_running_backup_is_named(self) -> None:
        """Name the backup that runs, so a start without an answer can be found."""
        summary = answered(
            BackupStepKind.PBM_STATUS, recorded("07-backup-running-status.json")
        ).summary

        assert isinstance(summary, PbmStatusResult)
        assert summary.running == PbmRunningOperation(type="backup", name=BACKUP_NAME)
        assert summary.running.stalled is False
        assert summary.snapshots[0].status is PbmBackupStatus.RUNNING

    @pytest.mark.parametrize(
        ("printed", "stalled"),
        [
            ('{"cluster_time":1000,"locks":[%s969}]}', True),
            ('{"cluster_time":1000,"locks":[%s970}]}', False),
            ('{"cluster_time":1000,"locks":[]}', False),
            ("no_primary", False),
            ("", False),
        ],
        ids=["dead", "alive", "no-lock", "no-primary", "withheld"],
    )
    def test_a_running_operation_without_a_sign_of_life_is_stalled(
        self, printed: str, *, stalled: bool
    ) -> None:
        """Mark an operation that gives no sign of life, and never guess."""
        document = json.loads(recorded("11-backup-done-status.json"))
        document["running"] = {"type": "delete", "opID": "op1"}
        lock = '{"id":"op1","type":"delete","heartbeat_at":'

        summary = answered(
            BackupStepKind.PBM_STATUS,
            json.dumps(document),
            extra=(
                report(StepReport.LOCKS_BEGIN),
                printed.replace("%s", lock),
                report(StepReport.LOCKS_END),
            ),
        ).summary

        assert isinstance(summary, PbmStatusResult)
        assert summary.model_dump()["running"] == {
            "type": "delete",
            "name": None,
            "stalled": stalled,
        }

    @pytest.mark.parametrize(
        ("messages", "expected"),
        [
            (("resync: init storage: no bucket",), True),
            (("resync: init storage: no bucket", "succeed"), False),
            ((), False),
        ],
        ids=["failed", "failed-then-succeeded", "no-resync"],
    )
    def test_the_last_resync_tells_whether_the_storage_is_ready(
        self, messages: tuple[str, ...], *, expected: bool
    ) -> None:
        """Read the storage's state from the newest resync, ready without one."""
        summary = answered(
            BackupStepKind.PBM_STATUS,
            recorded("11-backup-done-status.json"),
            extra=resync_log(*messages),
        ).summary

        assert isinstance(summary, PbmStatusResult)
        assert summary.storage_not_initialized is expected

    @pytest.mark.parametrize(
        ("word", "shown"),
        [
            ("dumpDone", "dumpDone"),
            ("s3://bucket/key", "unknown"),
            ("x" * 21, "unknown"),
        ],
    )
    def test_a_status_that_is_not_a_word_is_not_repeated(
        self, word: str, shown: str
    ) -> None:
        """Repeat PBM's status word and no other text it might hold."""
        document = json.loads(recorded("11-backup-done-status.json"))
        document["backups"]["snapshot"][0]["status"] = word

        summary = answered(BackupStepKind.PBM_STATUS, json.dumps(document)).summary

        assert isinstance(summary, PbmStatusResult)
        assert summary.snapshots[0].pbm_status == shown
        assert summary.snapshots[0].status is PbmBackupStatus.RUNNING

    @pytest.mark.parametrize(
        ("stdout", "stderr", "exit_code", "reason"),
        [
            ("", _NOT_CONFIGURED, 1, HostStepReason.NOT_CONFIGURED),
            ("", "Error: connect: refused", 1, HostStepReason.PBM_UNREAD),
            ("", "", 1, HostStepReason.PBM_UNREAD),
            ("not json", "", 0, HostStepReason.PBM_UNREAD),
            ("[]", "", 0, HostStepReason.PBM_UNREAD),
            ("{}", "", 0, HostStepReason.PBM_UNREAD),
        ],
        ids=["not-configured", "error", "silent", "not-json", "a-list", "no-backups"],
    )
    def test_an_answer_that_is_no_status_fails(
        self, stdout: str, stderr: str, exit_code: int, reason: HostStepReason
    ) -> None:
        """Fail on every answer but a status, never read one as an empty cluster."""
        outcome = answered(BackupStepKind.PBM_STATUS, stdout, stderr, exit_code)

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason
        assert outcome.summary is None


class TestStartOutcome:
    """Assert a start is refused only when PBM said so."""

    def test_a_start_names_the_backup(self) -> None:
        """Read the started backup's name, and not where it is stored."""
        outcome = answered(
            BackupStepKind.PBM_BACKUP_START, recorded("06-backup-start.json")
        )

        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary == PbmBackupStartResult(
            kind=BackupStepKind.PBM_BACKUP_START, name=BACKUP_NAME
        )

    @pytest.mark.parametrize(
        ("stdout", "stderr", "reason"),
        [
            ("", _BUSY, HostStepReason.PBM_BUSY),
            ("", _NOT_CONFIGURED, HostStepReason.NOT_CONFIGURED),
            (
                "",
                "Error: backup pre-check: no available agent(s) on replsets: rs0",
                HostStepReason.BACKUP_REFUSED,
            ),
            ("", recorded("25-broken-backup.err"), HostStepReason.BACKUP_REFUSED),
            (
                "",
                "Error: no confirmation that backup has successfully started",
                HostStepReason.START_UNCONFIRMED,
            ),
            (
                "",
                "Error: send command: write exception",
                HostStepReason.START_UNCONFIRMED,
            ),
            ("", "", HostStepReason.START_UNCONFIRMED),
            ("", "Terminated", HostStepReason.START_UNCONFIRMED),
            ("half a docu", "", HostStepReason.START_UNCONFIRMED),
            ('{"Error":"check read access"}', "", HostStepReason.BACKUP_REFUSED),
            ('{"msg":"started"}', "", HostStepReason.START_UNCONFIRMED),
            ("", "unrecognized error", HostStepReason.START_UNCONFIRMED),
            ("", "Error: unrecognized error", HostStepReason.BACKUP_REFUSED),
            (
                "",
                "Error: get backup metadata: unrecognized error",
                HostStepReason.START_UNCONFIRMED,
            ),
            ("[" * 200_000, "", HostStepReason.START_UNCONFIRMED),
        ],
        ids=[
            "busy",
            "not-configured",
            "pre-check",
            "failed-at-once",
            "no-confirmation",
            "send-failed",
            "silent",
            "killed",
            "cut",
            "error-document",
            "another-document",
            "no-error-line",
            "unrecognized",
            "record-unread",
            "too-deep",
        ],
    )
    def test_a_failed_start_is_refused_only_by_pbms_own_error(
        self, stdout: str, stderr: str, reason: HostStepReason
    ) -> None:
        """Read an end without PBM's own reason as a backup that may run."""
        outcome = answered(BackupStepKind.PBM_BACKUP_START, stdout, stderr, 1)

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason
        assert outcome.summary is None

    @pytest.mark.parametrize("stderr", ["", "Error: unrecognized error", _BUSY])
    def test_a_failed_start_that_names_its_backup_is_unconfirmed(
        self, stderr: str
    ) -> None:
        """Keep the backup PBM named before it failed, whatever its error says."""
        outcome = answered(
            BackupStepKind.PBM_BACKUP_START,
            json.dumps({"name": BACKUP_NAME}),
            stderr,
            1,
        )

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is HostStepReason.START_UNCONFIRMED
        assert outcome.summary == PbmBackupStartResult(
            kind=BackupStepKind.PBM_BACKUP_START, name=BACKUP_NAME
        )

    @pytest.mark.parametrize(
        "stdout", ["", "{}", '{"name": ""}', '{"name": "$(id)"}', '{"name": 5}', "[]"]
    )
    def test_a_start_without_a_name_is_unconfirmed(self, stdout: str) -> None:
        """Read a start that ended well and named no backup as one that may run."""
        outcome = answered(BackupStepKind.PBM_BACKUP_START, stdout)

        assert outcome.reason is HostStepReason.START_UNCONFIRMED

    def test_no_failure_repeats_pbms_text(self) -> None:
        """Answer a refusal with a fixed text, without the storage's address."""
        outcome = answered(
            BackupStepKind.PBM_BACKUP_START,
            stderr=recorded("25-broken-backup.err"),
            exit_code=1,
        )

        assert "psmdb-s3" in recorded("25-broken-backup.err")
        assert outcome.result.detail == "PBM refused to start the backup"


class TestRestoreStartOutcome:
    """Assert a restore counts as not sent only by an error PBM prints before it sends."""

    #: The answer PBM 2.18.0 printed for a restore it sent.
    SENT = f'{{"name":"{RESTORE_NAME}","snapshot":"{BACKUP_NAME}"}}'

    def test_a_start_names_the_restore_and_the_backup(self) -> None:
        """Read the name PBM gave the restore, with the backup the step was to restore."""
        outcome = answered(BackupStepKind.PBM_RESTORE_START, self.SENT)

        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary == PbmRestoreStartResult(
            kind=BackupStepKind.PBM_RESTORE_START, name=RESTORE_NAME, backup=BACKUP_NAME
        )

    @pytest.mark.parametrize(
        ("stderr", "reason"),
        [
            (_BUSY, HostStepReason.PBM_BUSY),
            (_NOT_CONFIGURED, HostStepReason.NOT_CONFIGURED),
            (
                "Error: get backup meta: get backup meta: not found",
                HostStepReason.BACKUP_MISSING,
            ),
            (
                f"Error: backup '{BACKUP_NAME}' didn't finish successfully",
                HostStepReason.RESTORE_REFUSED,
            ),
            ("Error: connect to mongodb: EOF", HostStepReason.RESTORE_REFUSED),
        ],
        ids=["busy", "not-configured", "missing", "failed-backup", "no-connection"],
    )
    def test_an_error_before_the_send_is_a_refusal(
        self, stderr: str, reason: HostStepReason
    ) -> None:
        """Name the refusal, with a fixed text and no restore."""
        outcome = answered(BackupStepKind.PBM_RESTORE_START, stderr=stderr, exit_code=1)

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason
        assert outcome.summary is None
        assert BACKUP_NAME not in str(outcome.result.detail)

    @pytest.mark.parametrize(
        ("stdout", "stderr", "exit_code"),
        [
            ("", "", 0),
            ("", "", 1),
            ("", "Terminated", 1),
            ("", "Error: send command: write exception", 1),
            ("", "Error: unrecognized error", 1),
            ('{"Error":"unrecognized error"}', "", 1),
            ('{"name":5}', "", 0),
            ('{"name":"$(id)"}', "", 0),
            ("[]", "", 0),
            ("half a docu", "", 0),
        ],
        ids=[
            "silent",
            "silent-failure",
            "killed",
            "send-failed",
            "unrecognized",
            "unrecognized-document",
            "name-not-text",
            "name-not-a-time",
            "another-document",
            "cut",
        ],
    )
    def test_any_other_end_may_have_sent_a_restore(
        self, stdout: str, stderr: str, exit_code: int
    ) -> None:
        """Keep the backup and no name when nothing proves that none was sent."""
        outcome = answered(BackupStepKind.PBM_RESTORE_START, stdout, stderr, exit_code)

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is HostStepReason.START_UNCONFIRMED
        assert outcome.summary == PbmRestoreStartResult(
            kind=BackupStepKind.PBM_RESTORE_START, name=None, backup=BACKUP_NAME
        )

    @pytest.mark.parametrize("stderr", ["", _BUSY, _NOT_CONFIGURED])
    def test_a_failed_start_that_names_its_restore_is_unconfirmed(
        self, stderr: str
    ) -> None:
        """Keep the restore PBM named before it failed, whatever its error says."""
        outcome = answered(BackupStepKind.PBM_RESTORE_START, self.SENT, stderr, 1)

        assert outcome.reason is HostStepReason.START_UNCONFIRMED
        assert isinstance(outcome.summary, PbmRestoreStartResult)
        assert outcome.summary.name == RESTORE_NAME


#: What each restore step that answers with one line wrote on a real replica set.
RESTORE_ANSWERS: dict[BackupStepKind, dict[str, Any]] = {
    BackupStepKind.RESTORE_STATE: {
        "read_at": 1798280080,
        "member": "node-1:27017",
        "replica_set": "rs0",
        "cluster_time": 1798280087,
        "commands": [
            {
                "id": COMMAND_ID,
                "name": RESTORE_NAME,
                "backup": BACKUP_NAME,
                "sent_at": 1798279287,
                "has_record": True,
            }
        ],
        "commands_truncated": False,
        "records": [
            {
                "id": COMMAND_ID,
                "name": RESTORE_NAME,
                "backup": BACKUP_NAME,
                "type": "logical",
                "status": "error",
                "started_at": 1798279292,
                "changed_at": 1798279452,
                "heartbeat_at": 1798279447,
                "data_dropped": True,
                "error_code": "namespace_failed",
                "error_namespace": "shop.orders",
            }
        ],
        "locks": [
            {
                "id": None,
                "type": "pitr",
                "replica_set": "rs0",
                "node": "node-1:27017",
                "heartbeat_at": 1798280080,
            }
        ],
        "members": [
            {
                "host": "node-1:27017",
                "state": "PRIMARY",
                "arbiter": False,
                "healthy": True,
            }
        ],
        "write_block_mode": 2,
        "clients": None,
        "clients_truncated": False,
        "client_connections": None,
        "connections_left_out": None,
    },
    BackupStepKind.PBM_RESTORE_WITHDRAW: {"deleted": 1, "id": COMMAND_ID},
    BackupStepKind.PBM_AGENT_RESTART: {
        "running": True,
        "pid": 6676,
        "started_at": 1798280272,
        "other_processes": 0,
        "foreign_processes": 1,
        "read_at": 1798280277,
        "previous_pid": 2379,
        "previous_started_at": 1798278871,
    },
    BackupStepKind.WRITE_BLOCK: {
        "mode_before": 1,
        "mode": 2,
        "can_switch": True,
        "auth_enforced": False,
    },
    BackupStepKind.USERS_UPSERT: {"username": "shop app", "created": False},
    BackupStepKind.USER_LOGIN: {
        "username": "shop app",
        "logged_in": False,
        "primary": True,
    },
}


def restore_answer(step_kind: BackupStepKind, *lines: str) -> StepOutcome | None:
    """Read the outcome of a restore step that wrote its result.

    :param step_kind: The step.
    :param lines: What the step printed after its result's begin report.
    :return: The outcome.
    """
    printed = "\n".join([report(StepReport.RESULT_BEGIN), *lines])
    return read_outcome(step_kind, _NONCE, printed)


class TestRestoreAnswers:
    """Assert a restore step's own line reads as its typed result, or as a failure."""

    @pytest.mark.parametrize("step_kind", list(RESTORE_ANSWERS))
    def test_a_written_result_reads_whole(self, step_kind: BackupStepKind) -> None:
        """Read every field, under the step's kind."""
        outcome = restore_answer(
            step_kind,
            json.dumps(RESTORE_ANSWERS[step_kind]),
            report(StepReport.RESULT_END),
        )

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary is not None
        assert outcome.summary.model_dump(mode="json") == {
            "kind": step_kind.value,
            **RESTORE_ANSWERS[step_kind],
        }

    @pytest.mark.parametrize("step_kind", list(RESTORE_ANSWERS))
    @pytest.mark.parametrize(
        "line", ["", "[]", "5", "{}", '{"surprise":"host-name"}', "[" * 200_000]
    )
    def test_a_line_that_does_not_validate_fails_unechoed(
        self, step_kind: BackupStepKind, line: str
    ) -> None:
        """Fail with a fixed text on any line that is not the step's result."""
        outcome = restore_answer(step_kind, line, report(StepReport.RESULT_END))

        assert outcome is not None
        assert outcome.reason is HostStepReason.INVALID_RESULT
        assert outcome.summary is None
        assert outcome.result.detail == (
            "what the step read on the member is not in the expected form"
        )

    @pytest.mark.parametrize("step_kind", list(RESTORE_ANSWERS))
    def test_a_result_without_its_end_is_no_outcome(
        self, step_kind: BackupStepKind
    ) -> None:
        """Read a step killed while it printed as no outcome."""
        line = json.dumps(RESTORE_ANSWERS[step_kind])

        assert restore_answer(step_kind, line) is None

    @pytest.mark.parametrize(
        ("mode", "valid"), [(0, False), (1, True), (3, True), (4, False), (None, True)]
    )
    def test_only_mongodbs_own_modes_are_read(
        self, mode: int | None, *, valid: bool
    ) -> None:
        """Refuse a number MongoDB does not define rather than call it unblocked."""
        answer = RESTORE_ANSWERS[BackupStepKind.WRITE_BLOCK] | {"mode": mode}

        outcome = restore_answer(
            BackupStepKind.WRITE_BLOCK,
            json.dumps(answer),
            report(StepReport.RESULT_END),
        )

        assert outcome is not None
        assert (outcome.reason is None) is valid


class TestDescribeOutcome:
    """Assert a describe step reads one backup."""

    def test_a_finished_backup_reads_whole(self) -> None:
        """Read every declared field of a finished backup."""
        outcome = answered(
            BackupStepKind.PBM_DESCRIBE_BACKUP, recorded("09-backup-done-describe.json")
        )

        assert outcome.summary == PbmDescribeBackupResult(
            kind=BackupStepKind.PBM_DESCRIBE_BACKUP,
            name=BACKUP_NAME,
            status=PbmBackupStatus.DONE,
            pbm_status="done",
            size=95351,
            size_uncompressed=0,
            start=START_TS,
            finish=1796824053,
            last_write=LAST_WRITE_TS,
            mongodb_version="7.0.48-25",
            fcv="7.0",
            pbm_version="2.17.0",
            replsets=[
                PbmReplsetBackup(
                    name="replicaset-single",
                    status="done",
                    node="replicaset-single-node00:27017",
                )
            ],
            has_error=False,
            selective=False,
        )

    @pytest.mark.parametrize("release", ["2.17.0", "2.18.0"])
    def test_the_namespaces_of_a_backups_files_are_listed(self, release: str) -> None:
        """List what a manifest would, of what each release printed."""
        printed = _PBM_FIXTURES.parent / release / "29-collections-describe.json"

        summary = answered(
            BackupStepKind.PBM_DESCRIBE_BACKUP, printed.read_text(encoding="utf-8")
        ).summary

        assert isinstance(summary, PbmDescribeBackupResult)
        listed = [
            "admin.mine",
            "om_fixtures.m",
            "om_fixtures.open",
            "om_fixtures.orders",
            "om_fixtures.system.js",
        ]
        assert summary.model_dump()["namespaces"] == [{"ns": ns} for ns in listed]
        assert summary.namespace_count == len(listed)
        assert summary.truncated is False

    @pytest.mark.parametrize(
        ("collections", "kept"),
        [
            (["shop.a", "shop." + "b" * MAX_PBM_TEXT], 1),
            (["shop." + "é" * 300 + str(n) for n in range(MANIFEST_MAX // 1000)], None),
        ],
        ids=["name-too-long", "too-many"],
    )
    def test_namespaces_that_do_not_fit_are_counted(
        self, collections: list[str], kept: int | None
    ) -> None:
        """Describe the backup with fewer names, and say that some are left out."""
        document = json.loads(recorded("29-collections-describe.json"))
        document["replsets"][0]["collections"] = collections

        summary = answered(
            BackupStepKind.PBM_DESCRIBE_BACKUP, json.dumps(document)
        ).summary

        assert isinstance(summary, PbmDescribeBackupResult)
        assert summary.namespaces is not None
        assert summary.truncated is True
        assert summary.namespace_count == len(collections)
        if kept is not None:
            assert len(summary.namespaces) == kept
        assert (
            0 < len(json.dumps(summary.model_dump(mode="json"))) < MANIFEST_MAX + 4096
        )

    def test_a_failed_backup_says_only_that_it_has_an_error(self) -> None:
        """Say that PBM gave an error, whose text may name the storage, and not which."""
        document = json.loads(recorded("09-backup-done-describe.json")) | {
            "status": "error",
            "error": "upload to s3://bucket",
        }

        summary = answered(
            BackupStepKind.PBM_DESCRIBE_BACKUP, json.dumps(document)
        ).summary

        assert isinstance(summary, PbmDescribeBackupResult)
        assert summary.status is PbmBackupStatus.ERROR
        assert summary.has_error is True
        assert "bucket" not in summary.model_dump_json()

    @pytest.mark.parametrize(
        ("stdout", "stderr", "exit_code", "reason"),
        [
            (
                "",
                "Error: get backup meta: get backup meta: not found",
                1,
                HostStepReason.BACKUP_MISSING,
            ),
            (
                "",
                "Error: get file: bucket not found",
                1,
                HostStepReason.PBM_UNREAD,
            ),
            ("{}", "", 0, HostStepReason.PBM_UNREAD),
        ],
        ids=["unknown-backup", "another-not-found", "empty"],
    )
    def test_a_backup_is_missing_only_when_pbm_does_not_know_it(
        self, stdout: str, stderr: str, exit_code: int, reason: HostStepReason
    ) -> None:
        """Tell a backup PBM does not know from an answer that was not read."""
        outcome = answered(
            BackupStepKind.PBM_DESCRIBE_BACKUP, stdout, stderr, exit_code
        )

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason


class TestDeleteOutcome:
    """Assert a deletion is reported by what PBM still lists."""

    @pytest.mark.parametrize(
        ("stdout", "stderr", "exit_code", "absent"),
        [
            (recorded("20-delete-backup.json"), "", 0, True),
            (
                f'[done]\n{{"snapshots":[{{"name":"{BACKUP_NAME}"}}]}}',
                "",
                0,
                False,
            ),
            ("Waiting for delete to be done ....", "", 0, False),
            (
                "",
                "Error: get backup metadata: get backup meta: not found",
                1,
                True,
            ),
            ("", "Error: unrecognized error", 1, False),
            ("", "Error: context deadline exceeded", 1, False),
            ("", "", 137, False),
        ],
        ids=[
            "deleted",
            "still-listed",
            "no-list",
            "already-gone",
            "failed-after-the-send",
            "timed-out",
            "killed",
        ],
    )
    def test_a_deletion_says_whether_the_backup_is_gone(
        self, stdout: str, stderr: str, exit_code: int, *, absent: bool
    ) -> None:
        """Report the backup absent only when PBM no longer lists or knows it.

        A ``pbm`` that failed once the delete may have been asked for says neither.
        """
        outcome = answered(BackupStepKind.PBM_DELETE_BACKUP, stdout, stderr, exit_code)

        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary == PbmDeleteBackupResult(
            kind=BackupStepKind.PBM_DELETE_BACKUP, absent=absent
        )

    @pytest.mark.parametrize(
        ("stderr", "reason"),
        [
            (_BUSY, HostStepReason.PBM_BUSY),
            (_NOT_CONFIGURED, HostStepReason.NOT_CONFIGURED),
            ("Error: backup is in progress", HostStepReason.BACKUP_RUNNING),
            (
                "Error: cannot delete the last PITR base snapshot while PITR is enabled",
                HostStepReason.PITR_BASE,
            ),
            (
                "Error: backup cannot be deleted: check pitr requirements: EOF",
                HostStepReason.DELETE_REFUSED,
            ),
            ("Error: connect to mongodb: EOF", HostStepReason.DELETE_REFUSED),
            ("Error: get backup metadata: EOF", HostStepReason.DELETE_REFUSED),
        ],
        ids=[
            "busy",
            "not-configured",
            "running",
            "pitr-base",
            "check-failed",
            "not-connected",
            "record-unread",
        ],
    )
    def test_a_refused_deletion_keeps_its_reason(
        self, stderr: str, reason: HostStepReason
    ) -> None:
        """Name why PBM ended before it asked for the delete."""
        outcome = answered(BackupStepKind.PBM_DELETE_BACKUP, stderr=stderr, exit_code=1)

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason


#: The options of a capped collection, as the query writes them.
_CAPPED: dict[str, Any] = {
    "timeseries": None,
    "expire_after_seconds": None,
    "capped": True,
    "clustered": False,
    "has_validator": False,
    "has_collation": False,
}
#: The member's side of a manifest: a collection older than the backup and one created
#: while it ran, the first with an index, as the query writes them.
_LIVE: dict[str, Any] = {
    "namespaces": [
        {
            "ns": "shop.orders",
            "type": "collection",
            "options": _CAPPED,
            "indexes": [
                {
                    "name": "by_i",
                    "key": [{"field": "i", "order": -1}],
                    "unique": True,
                    "sparse": False,
                    "hidden": False,
                    "partial": True,
                    "partial_filter_fields": ["qty"],
                    "expire_after_seconds": None,
                    "collation": None,
                }
            ],
            "index_count": 1,
            "created": False,
        },
        {
            "ns": "shop.new",
            "type": "collection",
            "options": _CAPPED | {"capped": False},
            "indexes": [],
            "index_count": 1,
            "created": True,
        },
    ],
    "namespace_count": 2,
    "index_count": 2,
    "ddl_count": 0,
    "oplog_complete": True,
    "truncated": False,
}


def manifest(
    archived: list[str] | None, stderr: str = "", nss: Any = None, **change: Any
) -> StepOutcome:
    """Read the outcome of a manifest step.

    :param archived: The namespaces PBM read from the backup's files, or ``None`` when
        it failed with ``stderr``.
    :param stderr: What ``pbm`` printed on stderr.
    :param nss: The namespaces the backup was asked for, as PBM lists them.
    :param change: The query's fields to replace.
    :return: The outcome.
    """
    described = json.loads(recorded("09-backup-done-describe.json"))
    described["replsets"][0]["collections"] = archived
    if nss is not None:
        described["namespaces"] = nss
    return answered(
        BackupStepKind.BACKUP_MANIFEST,
        "" if archived is None else json.dumps(described, ensure_ascii=False),
        stderr,
        int(archived is None),
        (
            report(StepReport.MANIFEST_BEGIN),
            json.dumps(_LIVE | change),
            report(StepReport.MANIFEST_END),
        ),
    )


class TestManifestOutcome:
    """Assert a manifest joins the backup's files with what the member has."""

    def test_a_backups_namespaces_come_from_its_files(self) -> None:
        """List the archive's namespaces, each with the member's type and indexes."""
        archived = [
            "shop.orders",
            "shop.dropped",
            "admin.pbmBackups",
            "admin.system.users",
        ]

        outcome = manifest(archived)

        assert outcome.result.kind is StepResultKind.OK
        assert outcome.summary == BackupManifestResult(
            kind=BackupStepKind.BACKUP_MANIFEST,
            namespaces_source=NamespacesSource.ARCHIVE,
            namespaces=[
                ManifestNamespace(
                    ns="shop.dropped", type=None, options=None, indexes=[]
                ),
                ManifestNamespace(
                    ns="shop.orders",
                    type="collection",
                    options=ManifestOptions.model_validate(_CAPPED),
                    indexes=[
                        ManifestIndex(
                            name="by_i",
                            key=[ManifestIndexField(field="i", order=-1)],
                            unique=True,
                            sparse=False,
                            hidden=False,
                            partial=True,
                            partial_filter_fields=["qty"],
                            expire_after_seconds=None,
                            collation=None,
                        )
                    ],
                ),
            ],
            namespace_count=2,
            index_count=1,
            missing_namespaces=[],
            ddl_count=0,
            warnings=[],
            truncated=False,
        )

    def test_a_namespace_older_than_the_backup_and_not_in_it_is_missing(self) -> None:
        """Name the member's collection the files lack, unless it was created since."""
        summary = manifest(["shop.other"]).summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.missing_namespaces == ["shop.orders"]

    def test_nothing_is_missing_when_the_oplog_does_not_tell(self) -> None:
        """Name no missing namespace, and no count of changes, without the oplog."""
        summary = manifest(["shop.other"], oplog_complete=False).summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.missing_namespaces == []
        assert summary.ddl_count is None
        assert summary.warnings == [ManifestWarning.DDL_UNKNOWN]

    @pytest.mark.parametrize(
        ("change", "counts"),
        [
            ({"structure_changes_after": 3, "account_changes_after": 0}, (3, 0)),
            (
                {
                    "oplog_complete": False,
                    "structure_changes_after": 0,
                    "account_changes_after": 1,
                },
                (0, 1),
            ),
            ({"structure_changes_after": None, "account_changes_after": None}, None),
            ({}, None),
        ],
        ids=["known", "known-from-the-last-write", "unknown", "not-recorded"],
    )
    def test_changes_after_the_backup_are_reported(
        self, change: dict[str, Any], counts: tuple[int, int] | None
    ) -> None:
        """Report the counts, and none, never zero, when they are not known."""
        summary = manifest(["shop.orders"], **change).summary

        assert isinstance(summary, BackupManifestResult)
        assert (
            summary.structure_changes_after,
            summary.account_changes_after,
        ) == (counts or (None, None))

    @pytest.mark.parametrize(
        ("changes", "settled"),
        [
            ({"namespaces": {"shop.made": "present"}}, (["shop.made"], [], [])),
            ({"namespaces": {"shop.orders": "present"}}, ([], [], [])),
            ({"namespaces": {"shop.orders": "gone"}}, ([], ["shop.orders"], [])),
            ({"namespaces": {"shop.brief": "gone"}}, ([], [], [])),
            (
                {"namespaces": {"shop.orders": "gone", "shop.sold": "present"}},
                (["shop.sold"], ["shop.orders"], []),
            ),
            (
                {"namespaces": {"shop.orders": "unsettled", "shop.late": "unsettled"}},
                ([], [], ["shop.late", "shop.orders"]),
            ),
            (
                {
                    "namespaces": {"shop.orders": "present"},
                    "databases": {"shop": "gone"},
                },
                ([], ["shop.other"], []),
            ),
            (
                {"databases": {"shop": "unsettled"}},
                ([], [], ["shop.orders", "shop.other"]),
            ),
            (
                {
                    "namespaces": {"shop.orders": "gone", "shop.b": "present"},
                    "former_names": {"shop.b": ["shop.orders"]},
                },
                (["shop.b"], ["shop.orders"], []),
            ),
            (
                {
                    "namespaces": {"shop.a": "gone", "shop.b": "present"},
                    "former_names": {"shop.b": ["shop.a"]},
                },
                ([], [], ["shop.b"]),
            ),
            (
                {
                    "namespaces": {"shop.a": "gone", "shop.orders": "present"},
                    "former_names": {"shop.orders": ["shop.a"]},
                },
                ([], [], []),
            ),
            (
                {
                    "namespaces": {
                        "shop.a": "gone",
                        "shop.orders": "gone",
                        "shop.c": "present",
                    },
                    "former_names": {"shop.c": ["shop.a", "shop.orders"]},
                },
                (["shop.c"], ["shop.orders"], []),
            ),
            (
                {
                    "namespaces": {
                        "shop.a": "gone",
                        "shop.b": "gone",
                        "shop.c": "present",
                    },
                    "former_names": {"shop.c": ["shop.a", "shop.b"]},
                },
                ([], [], ["shop.c"]),
            ),
        ],
        ids=[
            "created",
            "created-and-in-the-files",
            "dropped",
            "created-and-dropped",
            "renamed",
            "in-the-last-second",
            "database-dropped-and-one-created-again",
            "views-dropped",
            "files-read-before-the-rename",
            "files-lack-what-was-renamed",
            "files-read-after-the-rename",
            "files-read-between-two-renames",
            "files-lack-every-former-name",
        ],
    )
    def test_changes_during_the_backup_keep_their_own_lists(
        self,
        changes: dict[str, dict[str, Any]],
        settled: tuple[list[str], list[str], list[str]],
    ) -> None:
        """Say what a restore adds to the files' list, and leaves out, beside it."""
        held = ["shop.orders", "shop.other", "stock.items"]
        document = {"namespaces": {}, "databases": {}, "former_names": {}} | changes

        summary = manifest(held, changed_during=document).summary

        assert isinstance(summary, BackupManifestResult)
        assert [entry.ns for entry in summary.namespaces] == held
        assert (
            summary.namespaces_created,
            summary.namespaces_removed,
            summary.namespaces_unsettled,
        ) == settled

    @pytest.mark.parametrize(
        ("archived", "nss", "change"),
        [
            (["shop.orders"], None, {"changed_during": None}),
            (["shop.orders"], None, {"oplog_complete": False}),
            (["shop.orders"], ["shop.orders"], {}),
            (["shop.orders"], "shop.orders", {}),
            (None, None, {}),
        ],
        ids=["not-recorded", "oplog", "selective", "not-known-if-selective", "files"],
    )
    def test_changes_that_are_not_known_are_not_empty_lists(
        self, archived: list[str] | None, nss: Any, change: dict[str, Any]
    ) -> None:
        """Report no list, never an empty one, when it could lack a name."""
        changes = {
            "namespaces": {"shop.made": "present"},
            "databases": {},
            "former_names": {},
        }

        summary = manifest(
            archived, nss=nss, **({"changed_during": changes} | change)
        ).summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.namespaces_created is None
        assert summary.namespaces_removed is None
        assert summary.namespaces_unsettled is None

    @pytest.mark.parametrize(
        ("held", "renamed", "left", "may_stop"),
        [
            (["shop.a"], ["shop.b"], {"shop.a": [[]]}, []),
            (["shop.b"], ["shop.b"], {"shop.a": [[]]}, ["shop.a"]),
            (["shop.b"], [], {"shop.a": [[]]}, ["shop.a"]),
            (["shop.a"], [], {"shop.a": [[]]}, []),
            (["shop.a"], [], {"shop.a": [[]], "shop.b": [["shop.a"]]}, []),
            (
                ["shop.c"],
                ["shop.c"],
                {"shop.b": [["shop.a"]], "shop.a": [[]]},
                ["shop.a", "shop.b"],
            ),
            (["shop.c"], [], {"shop.a": [["shop.c"], []]}, ["shop.a"]),
            (["shop.a"], ["shop.c", "shop.b"], {}, []),
        ],
        ids=[
            "renamed-after-the-files-were-listed",
            "renamed-before",
            "dropped-before",
            "dropped-after",
            "renamed-and-dropped-after",
            "renamed-twice-before",
            "one-of-two-collections",
            "sorted",
        ],
    )
    def test_older_collections_keep_their_own_lists(
        self,
        held: list[str],
        renamed: list[str],
        left: dict[str, list[list[str]]],
        may_stop: list[str],
    ) -> None:
        """Name the renamed ones, and those left that the files hold under no name."""
        summary = manifest(
            held, older_collections={"renamed": renamed, "left": left}
        ).summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.namespaces_at_risk == sorted(renamed)
        assert summary.restore_may_stop == may_stop

    @pytest.mark.parametrize(
        ("archived", "nss", "change"),
        [
            (["shop.orders"], None, {"older_collections": None}),
            (["shop.orders"], ["shop.orders"], {}),
            (["shop.orders"], "shop.orders", {}),
            (None, None, {}),
        ],
        ids=["not-recorded", "selective", "not-known-if-selective", "files"],
    )
    def test_older_collections_that_are_not_known_are_not_empty_lists(
        self, archived: list[str] | None, nss: Any, change: dict[str, Any]
    ) -> None:
        """Report neither list, never an empty one, when it could lack a name."""
        older = {"older_collections": {"renamed": ["shop.b"], "left": {}}}

        summary = manifest(archived, nss=nss, **(older | change)).summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.namespaces_at_risk is None
        assert summary.restore_may_stop is None

    @pytest.mark.parametrize(
        ("selective", "at_risk"), [(False, ["shop.b"]), (True, None), (None, None)]
    )
    def test_without_the_files_the_renamed_collections_are_still_named(
        self, *, selective: bool | None, at_risk: list[str] | None
    ) -> None:
        """Name them by PBM's record, and never those a restore can stop at."""
        older = {"renamed": ["shop.b"], "left": {"shop.a": [[]]}}

        summary = manifest(None, older_collections=older, selective=selective).summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.namespaces_at_risk == at_risk
        assert summary.restore_may_stop is None

    def test_the_files_say_first_whether_the_backup_is_selective(self) -> None:
        """Follow PBM's description of the backup when it could read the files."""
        older = {"renamed": ["shop.b"], "left": {}}

        summary = manifest(
            ["shop.orders"], nss=["shop.*"], older_collections=older, selective=False
        ).summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.namespaces_at_risk is None

    def test_unread_files_leave_the_members_namespaces(self) -> None:
        """List the member's namespaces, and say so, when PBM cannot read the files."""
        summary = manifest(None, stderr="Error: storage: refused").summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.namespaces_source is NamespacesSource.LIVE
        assert [entry.ns for entry in summary.namespaces] == ["shop.new", "shop.orders"]
        assert summary.missing_namespaces == []
        assert (summary.namespace_count, summary.index_count) == (2, 2)
        assert summary.warnings == [ManifestWarning.NAMESPACES_FROM_LIVE_READ]

    @pytest.mark.parametrize(
        ("archived", "counts"), [(None, (9, 12)), (["shop.orders"], (1, 1))]
    )
    def test_namespaces_the_member_left_out_are_counted(
        self, archived: list[str] | None, counts: tuple[int, int]
    ) -> None:
        """Count every live namespace, and warn, when their names alone did not fit."""
        summary = manifest(
            archived, namespace_count=9, index_count=12, truncated=True
        ).summary

        assert isinstance(summary, BackupManifestResult)
        assert (summary.namespace_count, summary.index_count) == counts
        assert ManifestWarning.NAMESPACES_TRUNCATED in summary.warnings

    def test_a_backup_pbm_does_not_know_has_no_manifest(self) -> None:
        """Fail instead of listing the member's namespaces for a backup that is gone."""
        outcome = manifest(
            None, stderr="Error: get backup meta: get backup meta: not found"
        )

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is HostStepReason.BACKUP_MISSING

    @pytest.mark.parametrize(
        ("change", "warnings"),
        [
            ({"ddl_count": 2}, [ManifestWarning.DDL_DURING_BACKUP]),
            ({"truncated": True}, [ManifestWarning.MANIFEST_TRUNCATED]),
        ],
        ids=["ddl", "truncated"],
    )
    def test_a_manifest_warns_of_what_it_may_miss(
        self, change: dict[str, Any], warnings: list[ManifestWarning]
    ) -> None:
        """Warn of changes during the backup and of a manifest cut to its names."""
        summary = manifest(["shop.orders"], **change).summary

        assert isinstance(summary, BackupManifestResult)
        assert summary.warnings == warnings

    def test_a_name_with_another_line_separator_is_kept(self) -> None:
        """Read a name holding a character Python ends a line at."""
        name = "shop.a\u2028b\x85c"

        summary = manifest([name]).summary

        assert isinstance(summary, BackupManifestResult)
        assert [entry.ns for entry in summary.namespaces] == [name]

    @pytest.mark.parametrize("users", [["shop.app"], [], None])
    def test_a_manifest_carries_the_members_users_and_roles(
        self, users: list[str] | None
    ) -> None:
        """Keep a list that did not fit apart from an empty one."""
        summary = manifest(["shop.orders"], users=users, roles=["shop.r"]).summary

        assert isinstance(summary, BackupManifestResult)
        assert (summary.users, summary.roles) == (users, ["shop.r"])

    def test_a_manifest_recorded_without_users_reads_as_unknown(self) -> None:
        """Read a line from before users were recorded, and name none."""
        summary = manifest(["shop.orders"]).summary

        assert isinstance(summary, BackupManifestResult)
        assert (summary.users, summary.roles) == (None, None)

    def test_a_query_line_that_does_not_validate_fails(self) -> None:
        """Fail on a line the query should not have written, repeating none of it."""
        outcome = manifest(["shop.orders"], ddl_count="secret-text")

        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is HostStepReason.INVALID_RESULT
        assert "secret-text" not in str(outcome.result.detail)

    def test_a_manifest_without_the_queries_end_is_no_outcome(self) -> None:
        """Read a step killed while its query ran as no outcome."""
        printed = "\n".join(
            [
                report(StepReport.PBM_STDOUT_BEGIN),
                "{}",
                report(StepReport.PBM_STDOUT_END),
                report(f"{StepReport.PBM_EXIT}:0"),
                report(StepReport.MANIFEST_BEGIN),
            ]
        )

        assert read_outcome(BackupStepKind.BACKUP_MANIFEST, _NONCE, printed) is None


#: A primary's inventory, as the query writes it.
_INVENTORY: dict[str, Any] = {
    "member": "node-1:27017",
    "replica_set": "rs0",
    "read_started_at": 100,
    "read_ended_at": 101,
    "mongodb_version": "7.0.50-26",
    "fcv": "7.0",
    "fcv_target": None,
    "databases": [{"name": "empty", "size": 0}, {"name": "shop", "size": 4096}],
    "database_count": 2,
    "databases_truncated": False,
    "namespaces": _LIVE["namespaces"],
    "namespace_count": 2,
    "namespaces_truncated": False,
    "index_count": 2,
    "truncated": False,
    "changed_during_read": 0,
    "users": ["shop.app"],
    "users_truncated": False,
    "roles": [],
    "roles_truncated": False,
    "clients": [
        {
            "application": None,
            "user": None,
            "connections": 2,
            "active": 0,
            "name_cut": False,
        }
    ],
    "clients_truncated": False,
    "client_connections": 2,
    "connections_left_out": 3,
    "members": [
        {
            "host": "node-1:27017",
            "state": "PRIMARY",
            "arbiter": False,
            "healthy": True,
        }
    ],
    "last_write": 90,
}


def inventory(*lines: str) -> StepOutcome | None:
    """Read the outcome of an inventory step that reported some lines.

    :param lines: What the step printed.
    :return: The outcome, or ``None`` when the step did not finish.
    """
    return read_outcome(BackupStepKind.CLUSTER_INVENTORY, _NONCE, "\n".join(lines))


class TestInventoryOutcome:
    """Assert an inventory is the whole of what the query wrote, or no inventory."""

    def test_an_inventory_carries_what_the_query_read(self) -> None:
        """Keep every field, the namespaces in the form a manifest has them in."""
        outcome = inventory(
            report(StepReport.INVENTORY_BEGIN),
            json.dumps(_INVENTORY),
            report(StepReport.INVENTORY_END),
        )

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert isinstance(outcome.summary, ClusterInventoryResult)
        written = manifest(None, stderr="Error: storage: refused").summary
        assert isinstance(written, BackupManifestResult)
        assert outcome.summary.namespaces == written.namespaces
        assert outcome.summary.model_dump(mode="json", exclude={"namespaces"}) == {
            "kind": "cluster_inventory",
            **{key: value for key, value in _INVENTORY.items() if key != "namespaces"},
        }

    @pytest.mark.parametrize(
        ("step_report", "reason"),
        [
            (StepReport.NO_PRIMARY, HostStepReason.NO_PRIMARY),
            (StepReport.INVENTORY_UNREADABLE, HostStepReason.INVENTORY_UNREADABLE),
            (StepReport.INVENTORY_TIMED_OUT, HostStepReason.INVENTORY_TIMED_OUT),
        ],
    )
    def test_a_cluster_that_was_not_read_has_no_inventory(
        self, step_report: StepReport, reason: HostStepReason
    ) -> None:
        """Fail with the reason instead of an inventory without databases."""
        outcome = inventory(report(step_report))

        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason
        assert outcome.summary is None

    @pytest.mark.parametrize(
        "line",
        [
            "{}",
            json.dumps(_INVENTORY | {"database_count": "secret-text"}),
            json.dumps(_INVENTORY | {"password": "secret-text"}),
            json.dumps(_INVENTORY | {"clients": [{"application": "secret-text"}]}),
        ],
        ids=["empty", "wrong-type", "another-field", "half-a-client"],
    )
    def test_a_line_that_does_not_validate_fails(self, line: str) -> None:
        """Fail on a line the query should not have written, repeating none of it."""
        outcome = inventory(
            report(StepReport.INVENTORY_BEGIN), line, report(StepReport.INVENTORY_END)
        )

        assert outcome is not None
        assert outcome.reason is HostStepReason.INVALID_RESULT
        assert outcome.summary is None
        assert "secret-text" not in str(outcome.result.detail)

    def test_an_inventory_without_its_end_is_no_outcome(self) -> None:
        """Read a step killed while it printed as no outcome."""
        printed = [report(StepReport.INVENTORY_BEGIN), json.dumps(_INVENTORY)]

        assert inventory(*printed) is None


@pytest.mark.parametrize("step_kind", list(BACKUP_PARAMS))
def test_a_backup_step_killed_before_pbm_ended_is_no_outcome(
    step_kind: BackupStepKind,
) -> None:
    """Read a step without ``pbm``'s exit status as no outcome, whatever it printed."""
    printed = "\n".join(
        [
            report(StepReport.PBM_STDOUT_BEGIN),
            recorded("06-backup-start.json"),
            report(StepReport.PBM_STDOUT_END),
        ]
    )

    assert read_outcome(step_kind, _NONCE, printed) is None


class TestCommandTimes:
    """Assert the member's clock around a step's command is read from its reports."""

    @pytest.mark.parametrize(
        ("reports", "times"),
        [
            (["command_started:100", "command_ended:104", "pbm_exit:0"], (100, 104)),
            (["command_started:100"], (100, None)),
            (["no_connection"], (None, None)),
            ([], (None, None)),
            (["command_started:", "command_ended:104"], (None, 104)),
            (["command_started:-5", "command_ended:1e3"], (None, None)),
            (["command_started:" + "9" * 5000], (None, None)),
            (["command_started:0", "command_ended:4294967296"], (None, None)),
            (["command_started:1", "command_ended:4294967295"], (1, 4294967295)),
            (
                [
                    "command_started:100",
                    "command_ended:104",
                    "command_started:200",
                    "command_ended:204",
                ],
                (100, 204),
            ),
            (
                ["command_started:100", "command_ended:104", "command_started:200"],
                (100, None),
            ),
        ],
        ids=[
            "finished",
            "stopped",
            "before",
            "silent",
            "no-clock",
            "not-a-time",
            "too-long",
            "out-of-range",
            "bounds",
            "ran-twice",
            "stopped-again",
        ],
    )
    def test_times_are_read_from_any_part_of_a_log(
        self, reports: list[str], times: tuple[int | None, int | None]
    ) -> None:
        """Read the widest span the reports prove, and nothing they do not."""
        stdout = "".join(f"{REPORT_PREFIX}:{_NONCE}:{report}\n" for report in reports)

        assert read_command_times(_NONCE, stdout) == times

    def test_another_dispatchs_times_are_ignored(self) -> None:
        """Read only the reports that carry this dispatch's nonce."""
        stdout = f"{REPORT_PREFIX}:other:command_started:100\n"

        assert read_command_times(_NONCE, stdout) == (None, None)
