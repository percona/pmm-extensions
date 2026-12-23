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

import json
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    HostStepWrite,
    PbmAgentsStepWrite,
    PbmConfigApplyStepWrite,
    PbmInstallStepWrite,
    PbmOperationKind,
    PbmUninstallStepWrite,
)
from app.extensions.apps.shared.om.percona_release import OperatingSystem
from tests.app.extensions.apps.om_backup.conftest import (
    CONFIG_DOCUMENT,
    CONFIG_VERSION,
    configure_body,
    install_body,
    KEY_ID,
    PASSWORD,
    plain_body,
    SECRET_KEY,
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
            (PbmOperationKind.CONFIGURE, BackupStepKind.PBM_UNINSTALL_MEMBER),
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


def _with_storage(**s3: Any) -> str:
    """Return the test configuration with fields of its S3 storage replaced.

    :param s3: The fields to replace.
    :return: The document.
    """
    document = json.loads(CONFIG_DOCUMENT)
    document["storage"]["s3"] |= s3
    return json.dumps(document)


class TestConfigApplyStepWrite:
    """Assert a configure body admits a configuration PBM can store, and no other."""

    def test_a_configure_body_reads_as_the_apply_step(self) -> None:
        """Parse a configure body into its own model, the document kept secret."""
        body = _ADAPTER.validate_python(configure_body())

        assert isinstance(body, PbmConfigApplyStepWrite)
        assert body.params.config_version == CONFIG_VERSION
        assert body.secret.get_secret_value() == CONFIG_DOCUMENT
        assert not any(key in repr(body) for key in (KEY_ID, SECRET_KEY))

    def test_a_configure_operation_also_reads_the_agents(self) -> None:
        """Admit the agents step under the configure kind."""
        body = _ADAPTER.validate_python(
            plain_body(BackupStepKind.PBM_AGENTS, kind=PbmOperationKind.CONFIGURE.value)
        )

        assert isinstance(body, PbmAgentsStepWrite)

    @pytest.mark.parametrize(
        "kind", [PbmOperationKind.INSTALL, PbmOperationKind.UNINSTALL]
    )
    def test_only_the_configure_kind_applies(self, kind: PbmOperationKind) -> None:
        """Refuse the apply step under the install and uninstall kinds."""
        with pytest.raises(ValidationError, match="does not run"):
            _ADAPTER.validate_python(configure_body(kind=kind.value))

    @pytest.mark.parametrize(
        "document",
        [
            CONFIG_DOCUMENT,
            json.dumps(
                {"storage": {"type": "filesystem", "filesystem": {"path": "/b"}}}
            ),
            _with_storage(region=""),
        ],
        ids=["every-section", "storage-only", "empty-region"],
    )
    def test_a_document_of_pbm_sections_is_accepted(self, document: str) -> None:
        """Accept a JSON object of PBM's sections that names its storage's type."""
        body = _ADAPTER.validate_python(configure_body(secret=document))

        assert isinstance(body, PbmConfigApplyStepWrite)

    @pytest.mark.parametrize(
        "document",
        [
            _with_storage(credentials={"secret-access-key": "***"}),
            _with_storage(credentials={"access-key-id": "***"}),
            _with_storage(prefix="***"),
            json.dumps({"storage": {"type": "s3", "s3": {"tags": ["a", ["***"]]}}}),
            json.dumps(
                {"storage": {"type": "s3"}, "backup": {"options": [{"key": "***"}]}}
            ),
            (
                '{"storage":{"type":"s3","s3":{"credentials":{"secret-access-key":'
                '"\\u002a**"}}}}'
            ),
            '{"storage":{"type":"s3","a":' + '{"a":' * 2600 + '"***"' + "}" * 2602,
        ],
        ids=[
            "secret-key",
            "key-id",
            "prefix",
            "in-a-list",
            "in-a-list-object",
            "escaped",
            "deep",
        ],
    )
    def test_a_masked_value_is_refused(self, document: str) -> None:
        """Refuse a document holding the mask at any depth, however it is spelled."""
        with pytest.raises(ValidationError, match="holds a masked value"):
            _ADAPTER.validate_python(configure_body(secret=document))

    @pytest.mark.parametrize(
        "document",
        [
            _with_storage(prefix="a***b"),
            _with_storage(prefix="****"),
            json.dumps({"storage": {"type": "s3", "***": "x"}}),
        ],
        ids=["inside-a-value", "longer", "a-key"],
    )
    def test_text_that_is_not_the_mask_is_accepted(self, document: str) -> None:
        """Accept asterisks that are not a whole value, and the mask as a key."""
        body = _ADAPTER.validate_python(configure_body(secret=document))

        assert isinstance(body, PbmConfigApplyStepWrite)

    @pytest.mark.parametrize(
        ("document", "message"),
        [
            ("[]", "not one JSON object"),
            ('"storage"', "not one JSON object"),
            ("storage: {}", "not one JSON object"),
            ("[" * 8000 + "]" * 8000, "not one JSON object"),
            ('{"pitr":{},"pitr":{"enabled":"***"}}', "not one JSON object"),
            ('{"storage":{"type":"s3","type":"filesystem"}}', "not one JSON object"),
            ('{"profiles":{}}', "may set only backup, pitr, storage"),
            ('{"storage":{},"restore":{}}', "may set only backup, pitr, storage"),
            ("{}", "sets no storage with its type"),
            ('{"pitr":{"enabled":false}}', "sets no storage with its type"),
            ('{"storage":"s3"}', "sets no storage with its type"),
            ('{"storage":{"s3":{"bucket":"b"}}}', "sets no storage with its type"),
            ('{"storage":{"type":""}}', "sets no storage with its type"),
            ('{"storage":{"type":1}}', "sets no storage with its type"),
            ("{", "at least 2 items"),
            ('{"storage":"' + "x" * 16372 + '"}', "at most 16384 items"),
        ],
        ids=[
            "array",
            "string",
            "yaml",
            "deep-arrays",
            "repeated-section",
            "repeated-key",
            "profiles",
            "restore",
            "empty",
            "pitr-only",
            "storage-not-an-object",
            "no-type",
            "empty-type",
            "type-not-text",
            "too-short",
            "too-long",
        ],
    )
    def test_a_document_pbm_should_not_take_is_refused(
        self, document: str, message: str
    ) -> None:
        """Refuse what is not one JSON object of PBM's sections naming its storage.

        A document whose size is out of bounds is refused too.
        """
        with pytest.raises(ValidationError, match=message):
            _ADAPTER.validate_python(configure_body(secret=document))

    def test_a_refusal_names_no_value(self) -> None:
        """Keep the document's values out of a refusal's messages."""
        document = _with_storage(credentials={"access-key-id": KEY_ID, "x": "***"})

        with pytest.raises(ValidationError) as refused:
            _ADAPTER.validate_python(configure_body(secret=document))

        messages = " ".join(
            str(error["msg"]) + str(error.get("ctx", ""))
            for error in refused.value.errors()
        )
        assert "masked value" in messages
        assert KEY_ID not in messages
        assert "***" not in messages

    @pytest.mark.parametrize(
        "version",
        [
            CONFIG_VERSION.upper(),
            "v2:" + "0" * 64,
            "v1:" + "0" * 63,
            "v1:" + "0" * 65,
            "0" * 64,
            CONFIG_VERSION + "\n",
        ],
        ids=["upper-case", "v2", "short", "long", "no-prefix", "newline"],
    )
    def test_a_config_version_not_in_v1_form_is_refused(self, version: str) -> None:
        """Refuse a version that is not ``v1:`` and 64 lower-case hex digits."""
        params = {"os": "ubuntu", "config_version": version}

        with pytest.raises(ValidationError, match="config_version"):
            _ADAPTER.validate_python(configure_body(params=params))

    @pytest.mark.parametrize(
        ("body", "missing"),
        [
            (
                {k: v for k, v in configure_body().items() if k != "secret"},
                "secret",
            ),
            (configure_body(params={"os": "ubuntu"}), "config_version"),
        ],
        ids=["no-document", "no-version"],
    )
    def test_an_apply_needs_its_document_and_version(
        self, body: dict[str, Any], missing: str
    ) -> None:
        """Refuse a configure body without its document or its version."""
        with pytest.raises(ValidationError, match=missing):
            _ADAPTER.validate_python(body)
