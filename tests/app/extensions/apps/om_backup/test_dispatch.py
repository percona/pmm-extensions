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

from typing import Any

import pytest
from pydantic import TypeAdapter

from app.extensions.apps.om_backup.dispatch import plan_step, STEP_CONTRACTS
from app.extensions.apps.om_backup.models import BackupStepKind, HostStepWrite
from app.extensions.apps.om_backup.scripts import connection_uri
from app.extensions.apps.shared.om.dispatch import descriptor_fingerprint
from app.extensions.apps.shared.om.step_contract import StepPrivilege, StepTargetKind
from tests.app.extensions.apps.om_backup.conftest import (
    CONFIG_DOCUMENT,
    CONFIG_VERSION,
    configure_body,
    install_body,
    KEY_ID,
    plain_body,
    SECRET_KEY,
)

_ADAPTER = TypeAdapter(HostStepWrite)
#: The test configuration with another secret key, which keeps its version.
_OTHER_DOCUMENT = CONFIG_DOCUMENT.replace(SECRET_KEY, "other")


def _apply_fingerprint(body: dict[str, Any]) -> str:
    """Return the descriptor fingerprint the shared dispatch records for a body.

    :param body: The request body.
    :return: The fingerprint.
    """
    request = plan_step(_ADAPTER.validate_python(body), "n0").request
    return descriptor_fingerprint(
        1, request.contract, request.params, request.secret_id
    )


class TestContracts:
    """Assert every step's declared contract."""

    @pytest.mark.parametrize("step_kind", list(BackupStepKind))
    def test_every_step_runs_as_root_on_a_member(
        self, step_kind: BackupStepKind
    ) -> None:
        """Declare root on one member, converging when repeated."""
        contract = STEP_CONTRACTS[step_kind]

        assert contract.privilege is StepPrivilege.ROOT
        assert contract.target_kind is StepTargetKind.MEMBER
        assert contract.idempotent is True

    def test_only_the_configure_step_hands_pbm_a_secret(self) -> None:
        """Claim the ``pbm`` CLI exception on the one step whose ``pbm`` gets the URI."""
        claiming = {
            step_kind
            for step_kind, contract in STEP_CONTRACTS.items()
            if contract.pbm_cli_secret_exception
        }

        assert claiming == {BackupStepKind.PBM_CONFIG_APPLY}
        assert STEP_CONTRACTS.keys() == set(BackupStepKind)


class TestPlanStep:
    """Assert what each step's plan carries, and what it never does."""

    def test_an_install_carries_the_string_beside_the_request(self) -> None:
        """Hand the connection string over on its own, never in the request."""
        body = _ADAPTER.validate_python(install_body())

        plan = plan_step(body, "n0")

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
        plan = plan_step(_ADAPTER.validate_python(plain_body(step_kind)), "n0")

        assert plan.secret is None
        assert plan.request.params == {"step_kind": step_kind.value, "os": "rocky"}

    def test_an_apply_carries_the_document_beside_the_request(self) -> None:
        """Hand the document over on its own; the request names only its version."""
        plan = plan_step(_ADAPTER.validate_python(configure_body()), "n0")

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

    @pytest.mark.parametrize(
        "body",
        [
            install_body(),
            plain_body(BackupStepKind.PBM_UNINSTALL_MEMBER),
            plain_body(BackupStepKind.PBM_AGENTS),
            configure_body(),
        ],
        ids=list(BackupStepKind),
    )
    def test_the_script_is_a_bash_body(self, body: dict[str, object]) -> None:
        """Submit every step as one ``bash -c`` body the runner renders."""
        plan = plan_step(_ADAPTER.validate_python(body), "n0")

        assert plan.request.argv == ["bash", "-c", plan.request.argv[-1]]
