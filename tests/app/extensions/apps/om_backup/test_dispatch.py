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

"""Test how a PBM host step request becomes what the shared dispatch submits."""

import base64
import json
import re
from collections.abc import Mapping
from typing import Any

import pytest
from pydantic import TypeAdapter

from app.extensions.apps.om_backup.dispatch import (
    DESCRIBE_NAMESPACES_TIMEOUT_S,
    FS_CHECK_PROOF_TIMEOUT_S,
    plan_step,
    STEP_CONTRACTS,
    STEP_TIMEOUTS_S,
)
from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    HostStepWrite,
    PbmOperationKind,
)
from app.extensions.apps.om_backup.scripts import (
    _ARCHIVE_READ_WAIT_S,
    connection_uri,
    STORAGE_KEY_WAITS_S,
)
from app.extensions.apps.shared.om.dispatch import descriptor_fingerprint
from app.extensions.apps.shared.om.step_contract import StepPrivilege, StepTargetKind
from tests.app.extensions.apps.om_backup.conftest import (
    backup_body,
    BACKUP_NAME,
    BACKUP_PARAMS,
    CHECK_ID,
    CHECK_TOKEN,
    clean_records_body,
    CONFIG_DOCUMENT,
    CONFIG_VERSION,
    configure_body,
    fs_check_body,
    FS_CHECK_STEPS,
    install_body,
    KEY_ID,
    LAST_WRITE_TS,
    PASSWORD,
    plain_body,
    RECORDS_LOGIN,
    restore_body,
    RESTORE_NAME,
    RESTORE_PARAMS,
    SECRET_KEY,
    START_TS,
    storage_key_body,
    STORAGE_KEY_PARAMS,
    STORAGE_PATH,
    USER_PASSWORD,
    USER_STEPS,
)

_ADAPTER = TypeAdapter(HostStepWrite)
#: A valid request body for each step.
_BODIES: Mapping[BackupStepKind, dict[str, Any]] = {
    BackupStepKind.PBM_INSTALL_MEMBER: install_body(),
    BackupStepKind.PBM_UNINSTALL_MEMBER: plain_body(
        BackupStepKind.PBM_UNINSTALL_MEMBER
    ),
    BackupStepKind.PBM_AGENTS: plain_body(BackupStepKind.PBM_AGENTS),
    BackupStepKind.CLUSTER_INVENTORY: plain_body(BackupStepKind.CLUSTER_INVENTORY),
    BackupStepKind.PBM_CONFIG_APPLY: configure_body(),
    **{step_kind: fs_check_body(step_kind) for step_kind in FS_CHECK_STEPS},
    **{step_kind: backup_body(step_kind) for step_kind in BACKUP_PARAMS},
    **{step_kind: restore_body(step_kind) for step_kind in RESTORE_PARAMS},
    BackupStepKind.PBM_STORAGE_KEY: storage_key_body(),
    BackupStepKind.CLEAN_PBM_RECORDS: clean_records_body(),
}
#: When a step was recorded, in Unix milliseconds.
_RECORDED_AT = 1798000000000
#: ``PBM_MONGODB_URI`` set as the prefix of a ``pbm`` command, negated or not, that
#: starts a pipeline stage, a list item or a compound command's body.
_URI_PREFIXED_PBM = re.compile(
    r"(?:^|[|;&]|\b(?:then|else|do|if))[ \t]*(?:![ \t]+)?"
    r"PBM_MONGODB_URI=[^\s;&|]+[ \t]+pbm[ \t]",
    re.MULTILINE,
)
#: A variable assigned the step's connection string, and such an assignment prefixing a
#: ``mongosh`` command.
_URI_ASSIGNMENT = re.compile(r"\b[A-Z_]+=\$uri\b")
_URI_TO_MONGOSH = re.compile(r"\b[A-Z_]+=\$uri\b[^;&|]*\bmongosh\b")
#: The test configuration with another secret key, which keeps its version.
_OTHER_DOCUMENT = CONFIG_DOCUMENT.replace(SECRET_KEY, "other")


def _apply_fingerprint(body: dict[str, Any]) -> str:
    """Return the descriptor fingerprint the shared dispatch records for a body.

    :param body: The request body.
    :return: The fingerprint.
    """
    request = plan_step(_ADAPTER.validate_python(body), "n0", _RECORDED_AT).request
    return descriptor_fingerprint(
        1, request.contract, request.params, request.secret_id
    )


class TestContracts:
    """Assert every step's declared contract."""

    @pytest.mark.parametrize("step_kind", list(BackupStepKind))
    def test_every_step_runs_as_root_on_a_member(
        self, step_kind: BackupStepKind
    ) -> None:
        """Declare root on one member."""
        contract = STEP_CONTRACTS[step_kind]

        assert contract.privilege is StepPrivilege.ROOT
        assert contract.target_kind is StepTargetKind.MEMBER

    def test_only_the_starts_do_not_converge(self) -> None:
        """Declare every step idempotent but those a repeat of starts something more."""
        repeating = {
            step_kind
            for step_kind, contract in STEP_CONTRACTS.items()
            if not contract.idempotent
        }

        assert repeating == {
            BackupStepKind.PBM_BACKUP_START,
            BackupStepKind.PBM_RESTORE_START,
        }
        assert all(STEP_CONTRACTS[step_kind].long_running for step_kind in repeating)

    def test_only_the_steps_that_run_pbm_hand_it_a_secret(self) -> None:
        """Claim the ``pbm`` CLI exception on every step whose ``pbm`` gets the URI."""
        claiming = {
            step_kind
            for step_kind, contract in STEP_CONTRACTS.items()
            if contract.pbm_cli_secret_exception
        }

        assert claiming == {
            BackupStepKind.PBM_CONFIG_APPLY,
            BackupStepKind.PBM_RESTORE_START,
            *BACKUP_PARAMS,
        }
        assert STEP_CONTRACTS.keys() == set(BackupStepKind)

    @pytest.mark.parametrize(
        "step_kind",
        [
            step_kind
            for step_kind, contract in STEP_CONTRACTS.items()
            if contract.pbm_cli_secret_exception
        ],
    )
    def test_a_claiming_step_sets_the_uri_only_on_pbm_commands(
        self, step_kind: BackupStepKind
    ) -> None:
        """Hand ``pbm`` the URI only as each command's environment, never on its argv.

        The test above pins the claiming steps, so this one runs on at least one.
        """
        plan = plan_step(
            _ADAPTER.validate_python(_BODIES[step_kind]), "n0", _RECORDED_AT
        )
        script = plan.request.argv[-1]
        assignments = script.count("PBM_MONGODB_URI=")

        assert "--mongodb-uri" not in script
        assert assignments >= 1
        assert len(_URI_PREFIXED_PBM.findall(script)) == assignments

    @pytest.mark.parametrize(
        "step_kind",
        [
            step_kind
            for step_kind, contract in STEP_CONTRACTS.items()
            if contract.pbm_cli_secret_exception
        ],
    )
    def test_a_claiming_step_hands_the_uri_to_one_mongosh_at_most(
        self, step_kind: BackupStepKind
    ) -> None:
        """Hand the URI to no process but ``pbm`` and at most one ``mongosh``."""
        plan = plan_step(
            _ADAPTER.validate_python(_BODIES[step_kind]), "n0", _RECORDED_AT
        )
        handed = [
            line
            for line in plan.request.argv[-1].splitlines()
            if _URI_ASSIGNMENT.search(line) and "PBM_MONGODB_URI=" not in line
        ]

        assert len(handed) <= 1
        # vacuous-ok: a claiming step that runs no mongosh hands the URI to pbm alone.
        assert all(_URI_TO_MONGOSH.search(line) for line in handed)


class TestPlanStep:
    """Assert what each step's plan carries, and what it never does."""

    def test_an_install_carries_the_string_beside_the_request(self) -> None:
        """Hand the connection string over on its own, never in the request."""
        body = _ADAPTER.validate_python(install_body())

        plan = plan_step(body, "n0", _RECORDED_AT)

        expected = connection_uri(body.secret, body.params.mongod_port)
        assert plan.secret is not None
        assert plan.secret.get_secret_value() == expected.get_secret_value()
        assert expected.get_secret_value() not in repr(plan.request.model_dump())
        assert body.secret.get_secret_value() not in repr(plan.request.model_dump())

    @pytest.mark.parametrize(
        "step_kind", [BackupStepKind.PBM_UNINSTALL_MEMBER, BackupStepKind.PBM_AGENTS]
    )
    def test_a_plain_step_carries_no_secret(self, step_kind: BackupStepKind) -> None:
        """Plan an uninstall or agents step with no secret and only the OS."""
        plan = plan_step(
            _ADAPTER.validate_python(plain_body(step_kind)), "n0", _RECORDED_AT
        )

        assert plan.secret is None
        assert plan.request.params == {"step_kind": step_kind.value, "os": "rocky"}

    def test_an_apply_carries_the_document_beside_the_request(self) -> None:
        """Hand the document over on its own; the request names only its version."""
        plan = plan_step(_ADAPTER.validate_python(configure_body()), "n0", _RECORDED_AT)

        assert plan.secret is not None
        assert plan.secret.get_secret_value() == CONFIG_DOCUMENT
        assert plan.request.params == {
            "step_kind": BackupStepKind.PBM_CONFIG_APPLY.value,
            "os": "ubuntu",
            "config_version": CONFIG_VERSION,
        }
        assert plan.request.secret_id is None
        recorded = repr(plan.request.model_dump())
        assert not any(leak in recorded for leak in (KEY_ID, SECRET_KEY))

    def test_an_apply_records_that_the_members_keep_the_keys_only_when_set(
        self,
    ) -> None:
        """Leave an older caller's dispatch as it was recorded before the field."""
        params = configure_body()["params"] | {"storage_keys_on_members": True}
        document = '{"storage":{"type":"s3"}}'

        without = plan_step(
            _ADAPTER.validate_python(configure_body()), "n0", _RECORDED_AT
        )
        with_it = plan_step(
            _ADAPTER.validate_python(configure_body(params=params, secret=document)),
            "n0",
            _RECORDED_AT,
        )

        assert "storage_keys_on_members" not in without.request.params
        assert with_it.request.params["storage_keys_on_members"] is True

    @pytest.mark.parametrize(
        ("overrides", "matches"),
        [
            ({"secret": _OTHER_DOCUMENT}, True),
            ({"params": {"os": "ubuntu", "config_version": "v1:" + "f" * 64}}, False),
        ],
        ids=["other-document", "other-version"],
    )
    def test_a_repeat_matches_on_the_version_not_the_document(
        self, overrides: dict[str, Any], *, matches: bool
    ) -> None:
        """Fingerprint a repeat by the configuration's version, never its content.

        Another version under one key drifts the descriptor, so the record function
        refuses it; another document under one version does not, since no part of
        the document is hashed.
        """
        first = _apply_fingerprint(configure_body())

        repeat = _apply_fingerprint(configure_body(**overrides))

        assert (repeat == first) is matches

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_check_carries_its_fields_and_no_secret(
        self, step_kind: BackupStepKind
    ) -> None:
        """Plan a check step with its directory, id and token, and no secret."""
        plan = plan_step(
            _ADAPTER.validate_python(fs_check_body(step_kind)), "n0", _RECORDED_AT
        )

        assert plan.secret is None
        assert plan.request.secret_id is None
        assert plan.request.params == {
            "step_kind": step_kind.value,
            "os": "ubuntu",
            "storage_path": STORAGE_PATH,
            "check_id": CHECK_ID,
            "token": CHECK_TOKEN,
            "member_no": int(step_kind is BackupStepKind.PBM_FS_CHECK_READ),
            "peers": "",
        }
        assert plan.timeout_s == STEP_TIMEOUTS_S[step_kind]

    def test_a_cleanup_that_proves_peers_carries_them_and_waits_longer(self) -> None:
        """Plan a clean-up naming peers with their numbers and the time to find them."""
        body = fs_check_body(BackupStepKind.PBM_FS_CHECK_CLEANUP)
        body["params"]["peers"] = [2, 1]

        plan = plan_step(_ADAPTER.validate_python(body), "n0", _RECORDED_AT)

        assert plan.request.params["peers"] == "2,1"
        assert plan.timeout_s == FS_CHECK_PROOF_TIMEOUT_S
        assert STEP_TIMEOUTS_S[body["step_kind"]] < FS_CHECK_PROOF_TIMEOUT_S
        assert _apply_fingerprint(body) != _apply_fingerprint(
            fs_check_body(BackupStepKind.PBM_FS_CHECK_CLEANUP)
        )

    @pytest.mark.parametrize("peers", [[], [1]], ids=["no-peers", "peers"])
    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_checks_process_stops_before_its_step_does(
        self, step_kind: BackupStepKind, peers: list[int]
    ) -> None:
        """Stop the check's process early enough for the step to report it."""
        body = fs_check_body(step_kind)
        if step_kind is BackupStepKind.PBM_FS_CHECK_CLEANUP:
            body["params"]["peers"] = peers

        plan = plan_step(_ADAPTER.validate_python(body), "n0", _RECORDED_AT)

        limits = re.search(
            r" -- timeout --kill-after=(\d+) (\d+) bash ", plan.request.argv[-1]
        )
        assert limits is not None
        kill_after, limit = map(int, limits.groups())
        assert 0 < limit + kill_after < plan.timeout_s

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_check_carries_the_directory_as_data(
        self, step_kind: BackupStepKind
    ) -> None:
        """Put the directory in the script only base64-encoded, never as shell text."""
        script = plan_step(
            _ADAPTER.validate_python(fs_check_body(step_kind)), "n0", _RECORDED_AT
        ).request.argv[-1]
        encoded = base64.b64encode(STORAGE_PATH.encode()).decode("ascii")

        assert f"'{encoded}'" in script
        assert STORAGE_PATH not in script
        assert "pwned" not in script

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("storage_path", "/other"),
            ("check_id", "f" * 32),
            ("token", "f" * 32),
            ("member_no", 2),
        ],
        ids=str,
    )
    def test_a_check_repeat_matches_on_every_field(
        self, field: str, value: str | int
    ) -> None:
        """Drift the descriptor when a repeat carries another value in any field.

        A repeat under a later leader epoch, with the same fields, does not drift.
        """
        body = fs_check_body(BackupStepKind.PBM_FS_CHECK_READ)
        other = body | {"params": body["params"] | {field: value}}

        assert _apply_fingerprint(other) != _apply_fingerprint(body)
        assert _apply_fingerprint(body | {"epoch": 9}) == _apply_fingerprint(body)

    @pytest.mark.parametrize("step_kind", list(BACKUP_PARAMS))
    def test_a_backup_step_carries_its_fields_and_no_secret(
        self, step_kind: BackupStepKind
    ) -> None:
        """Plan a backup step with the backup it names, its times and no secret."""
        plan = plan_step(
            _ADAPTER.validate_python(backup_body(step_kind)), "n0", _RECORDED_AT
        )

        assert plan.secret is None
        assert plan.request.secret_id is None
        assert plan.request.params == {
            "step_kind": step_kind.value,
            "os": "rocky",
            **BACKUP_PARAMS[step_kind],
        }

    @pytest.mark.parametrize(
        ("step_kind", "timeout_s"),
        [
            (BackupStepKind.PBM_STATUS, 120),
            (BackupStepKind.PBM_BACKUP_START, 120),
            (BackupStepKind.PBM_DESCRIBE_BACKUP, 120),
            (BackupStepKind.PBM_DELETE_BACKUP, 900),
            (BackupStepKind.BACKUP_MANIFEST, 600),
        ],
    )
    def test_a_backup_step_may_run_as_long_as_pmm_expects(
        self, step_kind: BackupStepKind, timeout_s: int
    ) -> None:
        """Pin the timeouts pmm-managed plans its own waits around."""
        plan = plan_step(
            _ADAPTER.validate_python(backup_body(step_kind)), "n0", _RECORDED_AT
        )

        assert plan.timeout_s == timeout_s

    def test_a_describe_that_lists_namespaces_may_run_longer(self) -> None:
        """Give the read of the backup's files its time, and record that it is asked."""
        body = backup_body(BackupStepKind.PBM_DESCRIBE_BACKUP)
        body["params"] = body["params"] | {"with_namespaces": True}

        plan = plan_step(_ADAPTER.validate_python(body), "n0", _RECORDED_AT)

        assert plan.timeout_s == DESCRIBE_NAMESPACES_TIMEOUT_S
        assert (
            plan.timeout_s
            >= _ARCHIVE_READ_WAIT_S
            + STEP_TIMEOUTS_S[BackupStepKind.PBM_DESCRIBE_BACKUP]
        )
        assert plan.request.params["with_namespaces"] is True
        assert "--with-collections" in plan.request.argv[2]

    def test_an_inventory_carries_the_os_alone(self) -> None:
        """Plan the inventory with no secret and as long to run as a manifest."""
        plan = plan_step(
            _ADAPTER.validate_python(plain_body(BackupStepKind.CLUSTER_INVENTORY)),
            "n0",
            _RECORDED_AT,
        )

        assert plan.secret is None
        assert plan.request.secret_id is None
        assert plan.request.params == {"step_kind": "cluster_inventory", "os": "rocky"}
        assert plan.timeout_s == STEP_TIMEOUTS_S[BackupStepKind.BACKUP_MANIFEST]

    @pytest.mark.parametrize(
        ("step_kind", "field", "value"),
        [
            (BackupStepKind.PBM_DESCRIBE_BACKUP, "name", "2020-01-01T00:00:00Z"),
            (BackupStepKind.PBM_DELETE_BACKUP, "name", "2020-01-01T00:00:00Z"),
            (BackupStepKind.BACKUP_MANIFEST, "name", "2020-01-01T00:00:00Z"),
            (BackupStepKind.BACKUP_MANIFEST, "start_ts", START_TS - 1),
            (BackupStepKind.BACKUP_MANIFEST, "last_write_ts", LAST_WRITE_TS + 1),
        ],
    )
    def test_a_backup_repeat_matches_on_every_field(
        self, step_kind: BackupStepKind, field: str, value: str | int
    ) -> None:
        """Drift the descriptor when a repeat names another backup or time."""
        body = backup_body(step_kind)
        other = body | {"params": body["params"] | {field: value}}

        assert _apply_fingerprint(other) != _apply_fingerprint(body)

    @pytest.mark.parametrize(
        "step_kind",
        [step_kind for step_kind, params in BACKUP_PARAMS.items() if params],
    )
    def test_a_backup_is_named_only_as_a_positional_parameter(
        self, step_kind: BackupStepKind
    ) -> None:
        """Write the name once, as the script's ``$1``, never into a command."""
        plan = plan_step(
            _ADAPTER.validate_python(backup_body(step_kind)), "n0", _RECORDED_AT
        )
        lines = plan.request.argv[-1].splitlines()

        assert [line for line in lines if BACKUP_NAME in line] == [
            f"set -- {BACKUP_NAME}"
        ]
        assert any('-backup "$1" ' in line or '--yes "$1" ' in line for line in lines)

    @pytest.mark.parametrize("step_kind", list(RESTORE_PARAMS))
    def test_a_restore_step_records_its_fields_and_never_a_secret(
        self, step_kind: BackupStepKind
    ) -> None:
        """Record every field as text, the lists and objects as JSON."""
        plan = plan_step(
            _ADAPTER.validate_python(restore_body(step_kind)), "n0", _RECORDED_AT
        )

        assert plan.request.params == {
            "step_kind": step_kind.value,
            "os": "rocky",
            **{
                name: value if isinstance(value, str) else json.dumps(value)
                for name, value in RESTORE_PARAMS[step_kind].items()
            },
        }
        assert USER_PASSWORD not in str(plan.request)
        assert (plan.secret is not None) is (step_kind in USER_STEPS)

    @pytest.mark.parametrize("step_kind", USER_STEPS)
    def test_a_users_password_goes_to_the_runner_alone(
        self, step_kind: BackupStepKind
    ) -> None:
        """Hand the runner the password as it is, however short."""
        body = restore_body(step_kind)

        plan = plan_step(_ADAPTER.validate_python(body), "n0", _RECORDED_AT)

        assert plan.secret is not None
        assert plan.secret.get_secret_value() == USER_PASSWORD
        assert USER_PASSWORD not in repr(plan)
        assert _apply_fingerprint(body | {"secret": "other"}) == _apply_fingerprint(
            body
        )

    def test_an_own_login_becomes_a_connection_string(self) -> None:
        """Build the string of the named user, and record its name and port alone."""
        login = {"username": "it's me", "mongod_port": 27018}
        body = restore_body(
            BackupStepKind.WRITE_BLOCK,
            params={"os": "rocky", "action": "off", "login": login},
            secret=PASSWORD,
        )

        plan = plan_step(_ADAPTER.validate_python(body), "n0", _RECORDED_AT)

        assert plan.secret is not None
        assert plan.secret.get_secret_value() == (
            f"mongodb://it%27s%20me:{PASSWORD}@localhost:27018/?authSource=admin"
        )
        assert plan.request.params["login"] == json.dumps(login)
        assert PASSWORD not in str(plan.request)

    @pytest.mark.parametrize(
        ("kind", "read_only"),
        [
            (PbmOperationKind.RESTORE_CHECK, True),
            (PbmOperationKind.RESTORE_RUN, False),
            (PbmOperationKind.CLUSTER_ALLOW_WRITES, False),
        ],
    )
    def test_the_host_is_told_that_a_check_only_reads(
        self, kind: PbmOperationKind, *, read_only: bool
    ) -> None:
        """Let the query refuse a switch for a restore's check, and only for one."""
        body = restore_body(
            BackupStepKind.WRITE_BLOCK,
            kind=kind.value,
            params={"os": "rocky", "action": "read"},
        )

        script = plan_step(
            _ADAPTER.validate_python(body), "n0", _RECORDED_AT
        ).request.argv[-1]

        assert ("OM_QUERY_READ_ONLY=1 " in script) is read_only

    @pytest.mark.parametrize(
        ("step_kind", "timeout_s"),
        [
            (BackupStepKind.PBM_RESTORE_START, 120),
            (BackupStepKind.RESTORE_STATE, 120),
            (BackupStepKind.PBM_RESTORE_WITHDRAW, 120),
            (BackupStepKind.PBM_AGENT_RESTART, 180),
            (BackupStepKind.WRITE_BLOCK, 120),
            (BackupStepKind.USERS_UPSERT, 120),
            (BackupStepKind.USER_LOGIN, 120),
        ],
    )
    def test_a_restore_step_may_run_as_long_as_pmm_expects(
        self, step_kind: BackupStepKind, timeout_s: int
    ) -> None:
        """Pin the timeouts pmm-managed plans its own waits around."""
        plan = plan_step(
            _ADAPTER.validate_python(restore_body(step_kind)), "n0", _RECORDED_AT
        )

        assert plan.timeout_s == timeout_s

    @pytest.mark.parametrize(
        ("step_kind", "field", "value"),
        [
            (BackupStepKind.PBM_RESTORE_START, "name", "2020-01-01T00:00:00Z"),
            (BackupStepKind.PBM_RESTORE_START, "settled_commands", []),
            (BackupStepKind.PBM_RESTORE_START, "send_before", 1798280000),
            (BackupStepKind.RESTORE_STATE, "name", None),
            (BackupStepKind.PBM_RESTORE_WITHDRAW, "name", "2020-01-01T00:00:00.1Z"),
            (BackupStepKind.PBM_AGENT_RESTART, "action", "read"),
            (BackupStepKind.PBM_AGENT_RESTART, "settled_commands", []),
            (BackupStepKind.WRITE_BLOCK, "action", "off"),
            (BackupStepKind.USERS_UPSERT, "username", "another"),
            (BackupStepKind.USER_LOGIN, "username", "another"),
            (BackupStepKind.USERS_UPSERT, "roles", [{"role": "read", "db": "shop"}]),
            (BackupStepKind.USERS_UPSERT, "roles_mode", "replace"),
        ],
    )
    def test_a_restore_repeat_matches_on_every_field(
        self, step_kind: BackupStepKind, field: str, value: object
    ) -> None:
        """Drift the descriptor when a repeat asks for something else."""
        body = restore_body(step_kind)
        other = body | {"params": body["params"] | {field: value}}

        assert _apply_fingerprint(other) != _apply_fingerprint(body)

    @pytest.mark.parametrize(
        "step_kind",
        [BackupStepKind.RESTORE_STATE, BackupStepKind.PBM_RESTORE_WITHDRAW],
    )
    def test_a_restore_is_named_only_in_the_querys_environment(
        self, step_kind: BackupStepKind
    ) -> None:
        """Hand the name to ``mongosh`` as a variable, never as part of the query."""
        plan = plan_step(
            _ADAPTER.validate_python(restore_body(step_kind)), "n0", _RECORDED_AT
        )
        script = plan.request.argv[-1]

        assert script.count(RESTORE_NAME) == 1
        assert f"OM_QUERY_NAME={RESTORE_NAME} OM_QUERY_URI=$uri " in script

    @pytest.mark.parametrize("action", ["read", "clean"])
    def test_a_clean_up_of_the_records_logs_in_as_the_named_user(
        self, action: str
    ) -> None:
        """Build that user's connection string, and record the rest without the password."""
        body = _ADAPTER.validate_python(clean_records_body(action))
        timeout_s = 300

        plan = plan_step(body, "n0", _RECORDED_AT)

        assert plan.secret is not None
        assert plan.secret.get_secret_value() == (
            f"mongodb://it%27s%20me:{USER_PASSWORD}@localhost:27018/?authSource=admin"
        )
        assert plan.request.params == {
            "step_kind": "clean_pbm_records",
            "os": "rocky",
            "action": action,
            "login": json.dumps(RECORDS_LOGIN),
        }
        assert USER_PASSWORD not in str(plan.request)
        assert [word.get_secret_value() for word in plan.scrubbed] == [USER_PASSWORD]
        assert f"OM_QUERY_ACTION={action} " in plan.request.argv[-1]
        assert plan.timeout_s == timeout_s

    def test_a_storage_key_step_records_its_id_and_never_the_key(self) -> None:
        """Hand the two halves over on their own, and record every parameter as text."""
        plan = plan_step(
            _ADAPTER.validate_python(storage_key_body()), "n0", _RECORDED_AT
        )

        assert plan.secret is not None
        assert plan.secret.get_secret_value() == f"{KEY_ID} {SECRET_KEY}"
        assert [half.get_secret_value() for half in plan.scrubbed] == [
            KEY_ID,
            SECRET_KEY,
        ]
        assert plan.request.params == {
            "step_kind": "pbm_storage_key",
            "os": "rocky",
            **{
                name: value if isinstance(value, str) else json.dumps(value)
                for name, value in STORAGE_KEY_PARAMS.items()
            },
        }
        assert plan.request.secret_id is None
        recorded = repr(plan.request.model_dump())
        assert not any(leak in recorded for leak in (KEY_ID, SECRET_KEY))

    @pytest.mark.parametrize("action", ["remove", "tidy"])
    def test_a_storage_key_step_that_stores_none_has_no_secret(
        self, action: str
    ) -> None:
        """Hand the runner nothing to assign, and the errors nothing to scrub."""
        body = _ADAPTER.validate_python(storage_key_body(action=action))

        plan = plan_step(body, "n0", _RECORDED_AT)

        assert (plan.secret, plan.scrubbed) == (None, ())
        assert "key_ref" not in plan.request.params

    def test_a_storage_key_step_outlasts_its_waits(self) -> None:
        """Leave the put-back time to end, and pin what pmm-managed waits for."""
        expected_s = 600

        assert STEP_TIMEOUTS_S[BackupStepKind.PBM_STORAGE_KEY] == expected_s
        assert expected_s > STORAGE_KEY_WAITS_S

    @pytest.mark.parametrize(
        "write",
        [storage_key_body(), plain_body(BackupStepKind.PBM_UNINSTALL_MEMBER)],
        ids=["storage-key", "uninstall"],
    )
    def test_the_time_a_step_was_recorded_is_only_in_its_script(
        self, write: dict[str, object]
    ) -> None:
        """Tell the member the order of two steps, without a change of the descriptor."""
        body = _ADAPTER.validate_python(write)
        first, second = (plan_step(body, "n0", at).request for at in (100, 200))

        assert " recorded_at=100 " in first.argv[-1]
        assert " recorded_at=200 " in second.argv[-1]
        assert first.params == second.params

    @pytest.mark.parametrize(
        ("field", "value"),
        [
            ("key_ref", "77777777-2222-4333-8444-555555555555"),
            ("storage_id", "cd" * 32),
            ("expected_ref", None),
            ("operation_id", "77777777-2222-4333-8444-555555555555"),
            ("check", False),
            ("settled_commands", []),
        ],
    )
    def test_a_storage_key_repeat_matches_on_every_field(
        self, field: str, value: object
    ) -> None:
        """Drift the descriptor on another field, and not on the key itself."""
        other_key = storage_key_body(
            secret=json.dumps({"access_key_id": "x", "secret_access_key": "y"})
        )

        recorded = _apply_fingerprint(storage_key_body())
        assert _apply_fingerprint(storage_key_body(**{field: value})) != recorded
        assert _apply_fingerprint(other_key) == recorded

    @pytest.mark.parametrize("body", list(_BODIES.values()), ids=list(_BODIES))
    def test_the_script_is_a_bash_body(self, body: dict[str, object]) -> None:
        """Submit every step as one ``bash -c`` body the runner renders."""
        plan = plan_step(_ADAPTER.validate_python(body), "n0", _RECORDED_AT)

        assert plan.request.argv == ["bash", "-c", plan.request.argv[-1]]
