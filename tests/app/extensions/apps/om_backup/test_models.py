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

"""Test the om_backup request models refuse what the steps must never receive."""

import pytest
from pydantic import TypeAdapter, ValidationError

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    HostStepWrite,
    PbmAgentsStepWrite,
    PbmInstallStepWrite,
    PbmOperationKind,
    PbmUninstallStepWrite,
)
from app.extensions.apps.shared.om.percona_release import OperatingSystem
from tests.app.extensions.apps.om_backup.conftest import (
    install_body,
    PASSWORD,
    plain_body,
)

_ADAPTER = TypeAdapter(HostStepWrite)


class TestHostStepWrite:
    """Assert each step's body admits exactly its own shape."""

    def test_an_install_body_reads_as_the_install_step(self) -> None:
        """Parse an install body into its own model, the password kept secret."""
        body = _ADAPTER.validate_python(install_body())

        assert isinstance(body, PbmInstallStepWrite)
        assert body.secret.get_secret_value() == PASSWORD
        assert PASSWORD not in repr(body)

    @pytest.mark.parametrize(
        ("step_kind", "model"),
        [
            (BackupStepKind.PBM_UNINSTALL_MEMBER, PbmUninstallStepWrite),
            (BackupStepKind.PBM_AGENTS, PbmAgentsStepWrite),
        ],
    )
    def test_a_plain_body_reads_as_its_step(
        self, step_kind: BackupStepKind, model: type
    ) -> None:
        """Parse an uninstall or agents body into its own model, with no secret."""
        body = _ADAPTER.validate_python(plain_body(step_kind))

        assert isinstance(body, model)
        assert body.secret is None
        assert body.params.os is OperatingSystem.ROCKY

    def test_an_install_needs_the_password(self) -> None:
        """Refuse an install body without the PBM user's password."""
        body = install_body()
        del body["secret"]

        with pytest.raises(ValidationError, match="secret"):
            _ADAPTER.validate_python(body)

    @pytest.mark.parametrize(
        "step_kind", [BackupStepKind.PBM_UNINSTALL_MEMBER, BackupStepKind.PBM_AGENTS]
    )
    def test_a_plain_step_refuses_a_secret(self, step_kind: BackupStepKind) -> None:
        """Refuse a secret on a step that reads none, rather than carry it."""
        with pytest.raises(ValidationError, match="secret"):
            _ADAPTER.validate_python(plain_body(step_kind, secret=PASSWORD))

    @pytest.mark.parametrize(
        ("kind", "step_kind"),
        [
            (PbmOperationKind.INSTALL, BackupStepKind.PBM_UNINSTALL_MEMBER),
            (PbmOperationKind.UNINSTALL, BackupStepKind.PBM_AGENTS),
        ],
    )
    def test_a_kind_runs_only_its_own_steps(
        self, kind: PbmOperationKind, step_kind: BackupStepKind
    ) -> None:
        """Refuse a step the operation's kind does not run."""
        with pytest.raises(ValidationError, match="does not run"):
            _ADAPTER.validate_python(plain_body(step_kind, kind=kind.value))

    def test_an_uninstall_kind_cannot_install(self) -> None:
        """Refuse an install step under the uninstall kind."""
        with pytest.raises(ValidationError, match="does not run"):
            _ADAPTER.validate_python(
                install_body(kind=PbmOperationKind.UNINSTALL.value)
            )

    @pytest.mark.parametrize("version", ["2.17.0", "2.18.0"])
    def test_a_supported_release_is_accepted(self, version: str) -> None:
        """Accept 2.17.0 and any later release."""
        params = {"os": "ubuntu", "pbm_version": version, "mongod_port": 27017}

        body = _ADAPTER.validate_python(install_body(params=params))

        assert isinstance(body, PbmInstallStepWrite)
        assert body.params.pbm_version == version

    @pytest.mark.parametrize(
        ("version", "message"),
        [
            ("2.16.1", "PBM 2.16.1 is older than 2.17.0"),
            ("2.9.0", "PBM 2.9.0 is older than 2.17.0"),
            ("2.5.0", "not a supported release"),
            ("2.17", "pattern"),
            ("v2.17.0", "pattern"),
            ("2.17.0; rm -rf /", "pattern"),
        ],
    )
    def test_an_unusable_release_is_refused(self, version: str, message: str) -> None:
        """Refuse a release older than 2.17.0, one the parser rejects, or no release."""
        params = {"os": "ubuntu", "pbm_version": version, "mongod_port": 27017}

        with pytest.raises(ValidationError, match=message):
            _ADAPTER.validate_python(install_body(params=params))

    @pytest.mark.parametrize("port", [0, 65536, -1])
    def test_a_port_out_of_range_is_refused(self, port: int) -> None:
        """Refuse a mongod port no TCP socket listens on."""
        params = {"os": "ubuntu", "pbm_version": "2.17.0", "mongod_port": port}

        with pytest.raises(ValidationError, match="mongod_port"):
            _ADAPTER.validate_python(install_body(params=params))

    @pytest.mark.parametrize("target", ["node;id", "../node", "-node", "node 01", ""])
    def test_a_target_that_is_not_a_host_name_is_refused(self, target: str) -> None:
        """Refuse a target that could act as a shell word or a path."""
        with pytest.raises(ValidationError, match="target"):
            _ADAPTER.validate_python(install_body(target=target))

    def test_an_unknown_os_is_refused(self) -> None:
        """Refuse an OS no step knows the package manager of."""
        with pytest.raises(ValidationError, match="os"):
            _ADAPTER.validate_python(
                plain_body(BackupStepKind.PBM_AGENTS, params={"os": "debian"})
            )
