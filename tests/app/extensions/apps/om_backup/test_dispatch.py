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

import pytest
from pydantic import TypeAdapter

from app.extensions.apps.om_backup.dispatch import plan_step, STEP_CONTRACTS
from app.extensions.apps.om_backup.models import BackupStepKind, HostStepWrite
from app.extensions.apps.om_backup.scripts import connection_uri
from app.extensions.apps.shared.om.step_contract import StepPrivilege, StepTargetKind
from tests.app.extensions.apps.om_backup.conftest import install_body, plain_body

_ADAPTER = TypeAdapter(HostStepWrite)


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

    @pytest.mark.parametrize("step_kind", list(BackupStepKind))
    def test_no_step_hands_pbm_a_secret(self, step_kind: BackupStepKind) -> None:
        """Claim the ``pbm`` CLI exception on no step: none runs ``pbm`` with one."""
        assert STEP_CONTRACTS[step_kind].pbm_cli_secret_exception is False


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

    @pytest.mark.parametrize(
        "body",
        [
            install_body(),
            plain_body(BackupStepKind.PBM_UNINSTALL_MEMBER),
            plain_body(BackupStepKind.PBM_AGENTS),
        ],
        ids=list(BackupStepKind),
    )
    def test_the_script_is_a_bash_body(self, body: dict[str, object]) -> None:
        """Submit every step as one ``bash -c`` body the runner renders."""
        plan = plan_step(_ADAPTER.validate_python(body), "n0")

        assert plan.request.argv == ["bash", "-c", plan.request.argv[-1]]
