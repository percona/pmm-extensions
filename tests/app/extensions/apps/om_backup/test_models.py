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
from typing import Any, ClassVar

import pytest
from pydantic import BaseModel, TypeAdapter, ValidationError

from app.extensions.apps.om_backup.models import (
    BackupManifestStepWrite,
    BackupStepKind,
    CleanPbmRecordsStepWrite,
    ClusterInventoryStepWrite,
    HostStepObservation,
    HostStepWrite,
    PbmAgentRestartStepWrite,
    PbmAgentsStepWrite,
    PbmBackupStartStepWrite,
    PbmConfigApplyStepWrite,
    PbmDeleteBackupStepWrite,
    PbmDescribeBackupStepWrite,
    PbmFsCheckStepWrite,
    PbmInstallStepWrite,
    PbmOperationKind,
    PbmRecordsAction,
    PbmRestoreStartStepWrite,
    PbmRestoreWithdrawStepWrite,
    PbmStatusStepWrite,
    PbmStorageKeyStepWrite,
    PbmUninstallStepWrite,
    RestoreStateStepWrite,
    RolesMode,
    STEPS_BY_KIND,
    StorageKey,
    StorageKeyAction,
    UserLoginStepWrite,
    UsersUpsertStepWrite,
    WriteBlockAction,
    WriteBlockStepWrite,
)
from app.extensions.apps.shared.om.percona_release import OperatingSystem
from tests.app.extensions.apps.om_backup.conftest import (
    backup_body,
    BACKUP_NAME,
    BACKUP_PARAMS,
    CHECK_ID,
    CHECK_TOKEN,
    clean_records_body,
    COMMAND_ID,
    CONFIG_DOCUMENT,
    CONFIG_VERSION,
    configure_body,
    fs_check_body,
    FS_CHECK_STEPS,
    install_body,
    KEY_ID,
    KEY_REF,
    PASSWORD,
    plain_body,
    RECORDS_LOGIN,
    restore_body,
    RESTORE_NAME,
    RESTORE_PARAMS,
    SECRET_KEY,
    storage_key_body,
    STORAGE_KEY_DOCUMENT,
    STORAGE_PATH,
    USER_PASSWORD,
    USER_STEPS,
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
            (BackupStepKind.CLUSTER_INVENTORY, ClusterInventoryStepWrite),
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

    @pytest.mark.parametrize("version", ["2.18.0", "2.18.1", "2.19.0"])
    def test_a_supported_release_is_accepted(self, version: str) -> None:
        """Accept 2.18.0 and any later release."""
        params = {"os": "ubuntu", "pbm_version": version, "mongod_port": 27017}

        body = _ADAPTER.validate_python(install_body(params=params))

        assert isinstance(body, PbmInstallStepWrite)
        assert body.params.pbm_version == version

    @pytest.mark.parametrize(
        ("version", "message"),
        [
            ("2.17.0", "PBM 2.17.0 is older than 2.18.0"),
            ("2.9.0", "PBM 2.9.0 is older than 2.18.0"),
            ("2.5.0", "not a supported release"),
            ("2.18", "pattern"),
            ("v2.18.0", "pattern"),
            ("2.18.0; rm -rf /", "pattern"),
        ],
    )
    def test_an_unusable_release_is_refused(self, version: str, message: str) -> None:
        """Refuse a release older than 2.18.0, one the parser rejects, or no release."""
        params = {"os": "ubuntu", "pbm_version": version, "mongod_port": 27017}

        with pytest.raises(ValidationError, match=message):
            _ADAPTER.validate_python(install_body(params=params))

    @pytest.mark.parametrize("port", [0, 65536, -1])
    def test_a_port_out_of_range_is_refused(self, port: int) -> None:
        """Refuse a mongod port no TCP socket listens on."""
        params = {"os": "ubuntu", "pbm_version": "2.18.0", "mongod_port": port}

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


def _without_keys(**s3: Any) -> str:
    """Return the test configuration without its keys and with other S3 fields.

    :param s3: The fields to add or replace.
    :return: The document.
    """
    document = json.loads(CONFIG_DOCUMENT)
    del document["storage"]["s3"]["credentials"]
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

    @pytest.mark.parametrize(
        "document",
        [
            CONFIG_DOCUMENT,
            _with_storage(credentials=None),
            _with_storage(credentials={}),
            _without_keys(Credentials={"access-key-id": KEY_ID}),
            _without_keys(serverSideEncryption={"sseCustomerKey": KEY_ID}),
            _without_keys(region=[{"credentials": KEY_ID}]),
            _without_keys(**{"region.x": KEY_ID}),
            json.dumps(
                {"storage": {"type": "azure", "azure": {"credentials": {"key": "k"}}}}
            ),
            json.dumps(
                {
                    "storage": {"type": "filesystem"},
                    "backup": {"a": [{"CREDENTIALS": 1}]},
                }
            ),
        ],
        ids=[
            "keys",
            "null",
            "empty",
            "other-case",
            "customer-key",
            "in-a-list",
            "dotted-key",
            "azure",
            "outside-the-storage",
        ],
    )
    def test_what_may_be_a_secret_is_refused_only_when_the_members_keep_the_keys(
        self, document: str
    ) -> None:
        """Refuse a key not known as harmless when asked to, not from an older caller."""
        params = {"os": "ubuntu", "config_version": CONFIG_VERSION}
        asked = configure_body(
            secret=document, params=params | {"storage_keys_on_members": True}
        )

        accepted = _ADAPTER.validate_python(configure_body(secret=document))
        with pytest.raises(ValidationError, match="may hold a secret") as no:
            _ADAPTER.validate_python(asked)

        assert accepted.params.storage_keys_on_members is False
        assert KEY_ID not in " ".join(str(error["msg"]) for error in no.value.errors())

    @pytest.mark.parametrize(
        "document",
        [
            {
                "storage": {
                    "type": "s3",
                    "s3": {
                        "region": "us-east-1",
                        "bucket": "b",
                        "prefix": "credentials",
                        "endpointUrl": "https://s3.example.com",
                        "forcePathStyle": True,
                    },
                },
                "pitr": {"enabled": False},
                "backup": {"oplogSpanMin": 0},
            },
            {"storage": {"type": "filesystem", "filesystem": {"path": "/backups"}}},
        ],
        ids=["s3", "filesystem"],
    )
    def test_a_document_without_secrets_is_accepted_when_the_members_keep_the_keys(
        self, document: dict[str, Any]
    ) -> None:
        """Take every key PMM renders, whatever word a value holds."""
        params = {
            "os": "ubuntu",
            "config_version": CONFIG_VERSION,
            "storage_keys_on_members": True,
        }

        body = _ADAPTER.validate_python(
            configure_body(secret=json.dumps(document), params=params)
        )

        assert body.params.storage_keys_on_members is True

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


def _check_params(**fields: object) -> dict[str, object]:
    """Return a check body's params with fields replaced.

    :param fields: The fields to replace.
    :return: The params.
    """
    return {
        "os": "ubuntu",
        "storage_path": STORAGE_PATH,
        "check_id": CHECK_ID,
        "token": CHECK_TOKEN,
        "member_no": 0,
    } | fields


class TestFsCheckStepWrite:
    """Assert a check body admits an absolute directory and fresh ids, and no other."""

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_check_body_reads_as_its_step(self, step_kind: BackupStepKind) -> None:
        """Parse each check step's body into the check model, with no secret."""
        body = _ADAPTER.validate_python(fs_check_body(step_kind))

        assert isinstance(body, PbmFsCheckStepWrite)
        assert body.step_kind is step_kind
        assert body.secret is None
        assert body.params.storage_path == STORAGE_PATH
        assert (body.params.check_id, body.params.token) == (CHECK_ID, CHECK_TOKEN)

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_check_step_refuses_a_secret(self, step_kind: BackupStepKind) -> None:
        """Refuse a secret on a check step, which reads none."""
        with pytest.raises(ValidationError, match="secret"):
            _ADAPTER.validate_python(fs_check_body(step_kind, secret=PASSWORD))

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    @pytest.mark.parametrize(
        "kind", [PbmOperationKind.INSTALL, PbmOperationKind.UNINSTALL]
    )
    def test_only_the_configure_kind_checks(
        self, kind: PbmOperationKind, step_kind: BackupStepKind
    ) -> None:
        """Refuse a check step under the install and uninstall kinds."""
        with pytest.raises(ValidationError, match="does not run"):
            _ADAPTER.validate_python(fs_check_body(step_kind, kind=kind.value))

    @pytest.mark.parametrize(
        "path",
        [
            "/",
            "/srv/pbm",
            "/a b/'c\"$(x)`y`",
            "/" + "d" * 4094,
            "/srv/.pbm",
            "/srv/..pbm",
            "/srv/...",
            "//srv//pbm/",
        ],
    )
    def test_an_absolute_directory_is_accepted(self, path: str) -> None:
        """Accept an absolute path of at most 4095 characters, shell syntax included."""
        body = _ADAPTER.validate_python(
            fs_check_body(
                BackupStepKind.PBM_FS_CHECK_WRITE,
                params=_check_params(storage_path=path),
            )
        )

        assert isinstance(body, PbmFsCheckStepWrite)
        assert body.params.storage_path == path

    @pytest.mark.parametrize(
        "path",
        [
            "",
            "srv/pbm",
            "./pbm",
            "/srv\npbm",
            "/srv\rpbm",
            "/srv\x00pbm",
            "/" + "d" * 4095,
            "/.",
            "/..",
            "/srv/./pbm",
            "/srv/../pbm",
            "/srv/pbm/..",
        ],
        ids=[
            "empty",
            "relative",
            "dot",
            "lf",
            "cr",
            "nul",
            "too-long",
            "only-dot",
            "only-dot-dot",
            "dot-part",
            "dot-dot-part",
            "dot-dot-at-the-end",
        ],
    )
    def test_a_directory_that_is_not_absolute_or_breaks_a_line_is_refused(
        self, path: str
    ) -> None:
        """Refuse a relative or over-long path, NUL, CR or LF, or a ``.`` or ``..`` part."""
        with pytest.raises(ValidationError, match="storage_path"):
            _ADAPTER.validate_python(
                fs_check_body(
                    BackupStepKind.PBM_FS_CHECK_READ,
                    params=_check_params(storage_path=path, member_no=1),
                )
            )

    @pytest.mark.parametrize("field", ["check_id", "token"])
    @pytest.mark.parametrize(
        "value",
        [CHECK_ID.upper(), CHECK_ID[:-1], CHECK_ID + "0", "g" * 32, CHECK_ID + "\n"],
        ids=["upper-case", "short", "long", "not-hex", "newline"],
    )
    def test_an_id_or_token_not_in_hex_form_is_refused(
        self, field: str, value: str
    ) -> None:
        """Refuse an id or token that is not 32 lower-case hex digits."""
        with pytest.raises(ValidationError, match=field):
            _ADAPTER.validate_python(
                fs_check_body(
                    BackupStepKind.PBM_FS_CHECK_CLEANUP,
                    params=_check_params(**{field: value}),
                )
            )

    @pytest.mark.parametrize(
        ("step_kind", "numbers"),
        [
            (BackupStepKind.PBM_FS_CHECK_WRITE, {"member_no": 0}),
            (BackupStepKind.PBM_FS_CHECK_READ, {"member_no": 49}),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, {"member_no": 0}),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, {"member_no": 49}),
            (
                BackupStepKind.PBM_FS_CHECK_CLEANUP,
                {"member_no": 0, "peers": list(range(1, 50))},
            ),
        ],
        ids=["writer", "reader", "writer-cleanup", "reader-cleanup", "proof"],
    )
    def test_a_member_number_that_fits_its_step_is_accepted(
        self, step_kind: BackupStepKind, numbers: dict[str, object]
    ) -> None:
        """Accept the writer as member 0 and up to 49 others, and its peers."""
        body = _ADAPTER.validate_python(
            fs_check_body(step_kind, params=_check_params(**numbers))
        )

        assert isinstance(body, PbmFsCheckStepWrite)
        assert body.params.model_dump(include={"member_no", "peers"}) == (
            {"peers": []} | numbers
        )

    @pytest.mark.parametrize(
        ("step_kind", "numbers", "refusal"),
        [
            (BackupStepKind.PBM_FS_CHECK_WRITE, {"member_no": 1}, "member_no 0"),
            (BackupStepKind.PBM_FS_CHECK_READ, {"member_no": 0}, "member_no 0"),
            (BackupStepKind.PBM_FS_CHECK_READ, {"member_no": 50}, "member_no"),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, {"member_no": -1}, "member_no"),
            (BackupStepKind.PBM_FS_CHECK_WRITE, {"peers": [1]}, "takes peers"),
            (
                BackupStepKind.PBM_FS_CHECK_READ,
                {"member_no": 1, "peers": [2]},
                "takes peers",
            ),
            (
                BackupStepKind.PBM_FS_CHECK_CLEANUP,
                {"member_no": 1, "peers": [2]},
                "takes peers",
            ),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, {"peers": [1, 1]}, "repeats"),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, {"peers": [0]}, "peers"),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, {"peers": [50]}, "peers"),
        ],
        ids=[
            "writer-not-0",
            "reader-0",
            "above-49",
            "negative",
            "write-with-peers",
            "read-with-peers",
            "reader-cleanup-with-peers",
            "repeated-peer",
            "writer-as-peer",
            "peer-above-49",
        ],
    )
    def test_a_member_number_that_does_not_fit_its_step_is_refused(
        self, step_kind: BackupStepKind, numbers: dict[str, object], refusal: str
    ) -> None:
        """Refuse a number out of range or of another step, and peers elsewhere."""
        with pytest.raises(ValidationError, match=refusal):
            _ADAPTER.validate_python(
                fs_check_body(step_kind, params=_check_params(**numbers))
            )

    @pytest.mark.parametrize(
        "field", ["storage_path", "check_id", "token", "member_no"]
    )
    def test_a_check_needs_every_field(self, field: str) -> None:
        """Refuse a check body missing its directory, id, token or member's number."""
        params = _check_params()
        del params[field]

        with pytest.raises(ValidationError, match=field):
            _ADAPTER.validate_python(
                fs_check_body(BackupStepKind.PBM_FS_CHECK_WRITE, params=params)
            )


class TestBackupStepWrite:
    """Assert each backup step's body admits exactly its own shape."""

    @pytest.mark.parametrize(
        ("step_kind", "model"),
        [
            (BackupStepKind.PBM_STATUS, PbmStatusStepWrite),
            (BackupStepKind.PBM_BACKUP_START, PbmBackupStartStepWrite),
            (BackupStepKind.PBM_DESCRIBE_BACKUP, PbmDescribeBackupStepWrite),
            (BackupStepKind.PBM_DELETE_BACKUP, PbmDeleteBackupStepWrite),
            (BackupStepKind.BACKUP_MANIFEST, BackupManifestStepWrite),
        ],
    )
    def test_a_backup_body_reads_as_its_step(
        self, step_kind: BackupStepKind, model: type[BaseModel]
    ) -> None:
        """Parse each body into its own model with the parameters it carries."""
        body = _ADAPTER.validate_python(backup_body(step_kind))

        assert type(body) is model
        assert body.secret is None
        assert body.params.model_dump(mode="json") == {
            "os": "rocky",
            **BACKUP_PARAMS[step_kind],
            **(
                {"with_namespaces": False}
                if step_kind is BackupStepKind.PBM_DESCRIBE_BACKUP
                else {}
            ),
        }

    @pytest.mark.parametrize("step_kind", list(BACKUP_PARAMS))
    def test_a_backup_step_refuses_a_secret(self, step_kind: BackupStepKind) -> None:
        """Refuse a secret on a step that reads none, rather than carry it."""
        with pytest.raises(ValidationError, match="secret"):
            _ADAPTER.validate_python(backup_body(step_kind, secret=PASSWORD))

    def test_the_backup_kinds_run_their_own_steps(self) -> None:
        """Pin what a backup and a deletion may dispatch."""
        assert STEPS_BY_KIND[PbmOperationKind.BACKUP_RUN] == {
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_STATUS,
            BackupStepKind.PBM_BACKUP_START,
            BackupStepKind.PBM_DESCRIBE_BACKUP,
            BackupStepKind.BACKUP_MANIFEST,
        }
        assert STEPS_BY_KIND[PbmOperationKind.BACKUP_DELETE] == {
            BackupStepKind.PBM_DELETE_BACKUP,
            BackupStepKind.PBM_STATUS,
        }

    def test_a_restore_check_runs_only_steps_that_read(self) -> None:
        """Pin what a restore's check may dispatch."""
        assert STEPS_BY_KIND[PbmOperationKind.RESTORE_CHECK] == {
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_STATUS,
            BackupStepKind.PBM_DESCRIBE_BACKUP,
            BackupStepKind.CLUSTER_INVENTORY,
            BackupStepKind.WRITE_BLOCK,
        }

    @pytest.mark.parametrize(
        ("kind", "step_kind"),
        [
            (PbmOperationKind.BACKUP_RUN, BackupStepKind.PBM_DELETE_BACKUP),
            (PbmOperationKind.BACKUP_DELETE, BackupStepKind.PBM_BACKUP_START),
            (PbmOperationKind.CONFIGURE, BackupStepKind.PBM_BACKUP_START),
            (PbmOperationKind.RESTORE_CHECK, BackupStepKind.PBM_BACKUP_START),
            (PbmOperationKind.RESTORE_CHECK, BackupStepKind.PBM_DELETE_BACKUP),
        ],
    )
    def test_a_step_of_another_kind_is_refused(
        self, kind: PbmOperationKind, step_kind: BackupStepKind
    ) -> None:
        """Refuse to delete within a backup, or start one within another operation."""
        with pytest.raises(ValidationError, match="does not run"):
            _ADAPTER.validate_python(backup_body(step_kind, kind=kind.value))

    @pytest.mark.parametrize(
        "name",
        [
            "",
            "--all",
            "2026-12-09T13:47:28",
            "2026-12-09T13:47:28Z\n",
            "2026-12-09T13:47:28Z; id",
            "$(id)",
            "\u0662026-12-09T13:47:28Z",
        ],
    )
    @pytest.mark.parametrize(
        "step_kind", [step for step, params in BACKUP_PARAMS.items() if params]
    )
    def test_a_name_that_is_not_a_time_is_refused(
        self, step_kind: BackupStepKind, name: str
    ) -> None:
        """Refuse a name that is not PBM's time form, an option or shell text included."""
        params = {"os": "rocky", **BACKUP_PARAMS[step_kind], "name": name}

        with pytest.raises(ValidationError, match="name"):
            _ADAPTER.validate_python(backup_body(step_kind, params=params))

    @pytest.mark.parametrize("value", [-1, 0, 2**32, "$(id)"])
    @pytest.mark.parametrize("field", ["start_ts", "last_write_ts"])
    def test_a_time_no_timestamp_holds_is_refused(
        self, field: str, value: str | int
    ) -> None:
        """Refuse a time outside what a BSON timestamp's seconds hold."""
        step_kind = BackupStepKind.BACKUP_MANIFEST
        params = {"os": "rocky", **BACKUP_PARAMS[step_kind], field: value}

        with pytest.raises(ValidationError, match=field):
            _ADAPTER.validate_python(backup_body(step_kind, params=params))

    @pytest.mark.parametrize(
        ("step_kind", "field"),
        [(step, field) for step, params in BACKUP_PARAMS.items() for field in params],
    )
    def test_a_step_on_one_backup_needs_every_field(
        self, step_kind: BackupStepKind, field: str
    ) -> None:
        """Refuse a body without the backup's name or one of its times."""
        params = {"os": "rocky", **BACKUP_PARAMS[step_kind]}
        del params[field]

        with pytest.raises(ValidationError, match=field):
            _ADAPTER.validate_python(backup_body(step_kind, params=params))


class TestRestoreStepWrite:
    """Assert each restore step's body admits exactly its own shape."""

    @pytest.mark.parametrize(
        ("step_kind", "model"),
        [
            (BackupStepKind.PBM_RESTORE_START, PbmRestoreStartStepWrite),
            (BackupStepKind.RESTORE_STATE, RestoreStateStepWrite),
            (BackupStepKind.PBM_RESTORE_WITHDRAW, PbmRestoreWithdrawStepWrite),
            (BackupStepKind.PBM_AGENT_RESTART, PbmAgentRestartStepWrite),
            (BackupStepKind.WRITE_BLOCK, WriteBlockStepWrite),
            (BackupStepKind.USERS_UPSERT, UsersUpsertStepWrite),
            (BackupStepKind.USER_LOGIN, UserLoginStepWrite),
        ],
    )
    def test_a_restore_body_reads_as_its_step(
        self, step_kind: BackupStepKind, model: type[BaseModel]
    ) -> None:
        """Parse each body into its own model with the parameters it carries."""
        body = _ADAPTER.validate_python(restore_body(step_kind))

        assert type(body) is model
        assert body.params.model_dump(mode="json") == {
            "os": "rocky",
            **RESTORE_PARAMS[step_kind],
        }

    def test_the_restore_kinds_run_their_own_steps(self) -> None:
        """Pin what a restore, and allowing writes on its own, may dispatch."""
        assert STEPS_BY_KIND[PbmOperationKind.RESTORE_RUN] == {
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_STATUS,
            BackupStepKind.PBM_DESCRIBE_BACKUP,
            BackupStepKind.CLUSTER_INVENTORY,
            *RESTORE_PARAMS,
        }
        assert STEPS_BY_KIND[PbmOperationKind.CLUSTER_ALLOW_WRITES] == {
            BackupStepKind.WRITE_BLOCK
        }

    @pytest.mark.parametrize(
        "step_kind",
        [step for step in RESTORE_PARAMS if step is not BackupStepKind.WRITE_BLOCK],
    )
    def test_a_check_changes_nothing(self, step_kind: BackupStepKind) -> None:
        """Refuse every other restore step within a restore's check."""
        body = restore_body(step_kind, kind=PbmOperationKind.RESTORE_CHECK.value)

        with pytest.raises(ValidationError, match="does not run"):
            _ADAPTER.validate_python(body)

    @pytest.mark.parametrize("action", ["on", "off"])
    def test_a_check_may_not_switch_the_write_block(self, action: str) -> None:
        """Refuse both switches within a restore's check."""
        body = restore_body(
            BackupStepKind.WRITE_BLOCK,
            kind=PbmOperationKind.RESTORE_CHECK.value,
            params={"os": "rocky", "action": action},
        )

        with pytest.raises(ValidationError, match="only reads the write block"):
            _ADAPTER.validate_python(body)

    @pytest.mark.parametrize(
        "own",
        [
            {},
            {
                "login": {"username": "pmm_automation", "mongod_port": 27017},
                "secret": PASSWORD,
            },
        ],
        ids=["pbms-user", "own-login"],
    )
    def test_a_check_may_read_the_write_block(self, own: dict[str, Any]) -> None:
        """Admit the reading as either user."""
        body = restore_body(
            BackupStepKind.WRITE_BLOCK,
            kind=PbmOperationKind.RESTORE_CHECK.value,
            params={"os": "rocky", "action": "read", "login": own.get("login")},
            secret=own.get("secret"),
        )

        assert _ADAPTER.validate_python(body).params.action is WriteBlockAction.READ

    @pytest.mark.parametrize(
        "step_kind",
        [step for step in RESTORE_PARAMS if step not in USER_STEPS],
    )
    def test_a_step_without_a_login_refuses_a_secret(
        self, step_kind: BackupStepKind
    ) -> None:
        """Refuse a secret no part of the step reads, rather than carry it."""
        with pytest.raises(ValidationError):
            _ADAPTER.validate_python(restore_body(step_kind, secret=PASSWORD))

    @pytest.mark.parametrize("secret", [None, PASSWORD[:15]])
    def test_an_own_login_needs_its_password(self, secret: str | None) -> None:
        """Refuse a login without a password, or with one PMM never generates."""
        login = {"username": "pmm_automation", "mongod_port": 27017}
        params = {"os": "rocky", "action": "off", "login": login}

        with pytest.raises(ValidationError):
            _ADAPTER.validate_python(
                restore_body(BackupStepKind.WRITE_BLOCK, params=params, secret=secret)
            )

    @pytest.mark.parametrize("password", ["x", "pa ss'\"$\\", "\u017c" * 1024])
    def test_a_user_may_have_any_password_mongodb_stores(self, password: str) -> None:
        """Accept the password an existing user has, one of a single character too."""
        body = _ADAPTER.validate_python(
            restore_body(BackupStepKind.USERS_UPSERT, secret=password)
        )

        assert body.secret.get_secret_value() == password

    @pytest.mark.parametrize(
        "password", ["", "y" * 1025, "tab\there", "line\nend", "\x7f", "nul\x00"]
    )
    def test_a_password_mongodb_refuses_is_refused_without_a_word_on_it(
        self, password: str
    ) -> None:
        """Refuse with one text that names neither the password nor its length."""
        with pytest.raises(ValidationError) as refused:
            _ADAPTER.validate_python(
                restore_body(BackupStepKind.USERS_UPSERT, secret=password)
            )

        (error,) = refused.value.errors()
        assert error["loc"][-1] == "secret"
        assert error["msg"] == "Value error, MongoDB would not take the password"

    def test_a_user_step_replaces_the_roles_unless_told_otherwise(self) -> None:
        """Take a request that does not say what becomes of the other roles."""
        params = {"os": "rocky", **RESTORE_PARAMS[BackupStepKind.USERS_UPSERT]}
        del params["roles_mode"]

        body = _ADAPTER.validate_python(
            restore_body(BackupStepKind.USERS_UPSERT, params=params)
        )

        assert body.params.roles_mode is RolesMode.REPLACE

    @pytest.mark.parametrize(
        ("step_kind", "field", "value"),
        [
            (BackupStepKind.PBM_RESTORE_START, "name", RESTORE_NAME),
            (BackupStepKind.PBM_RESTORE_START, "settled_commands", ["$(id)"]),
            (BackupStepKind.PBM_RESTORE_START, "settled_commands", [COMMAND_ID] * 4001),
            (BackupStepKind.PBM_RESTORE_START, "send_before", None),
            (BackupStepKind.PBM_RESTORE_START, "send_before", 0),
            (BackupStepKind.PBM_RESTORE_START, "send_before", 1798280000000),
            (BackupStepKind.RESTORE_STATE, "name", "$(id)"),
            (BackupStepKind.PBM_RESTORE_WITHDRAW, "name", None),
            (BackupStepKind.PBM_RESTORE_WITHDRAW, "name", ""),
            (BackupStepKind.PBM_RESTORE_WITHDRAW, "name", RESTORE_NAME + "\n"),
            (BackupStepKind.PBM_AGENT_RESTART, "action", "stop"),
            (BackupStepKind.PBM_AGENT_RESTART, "settled_commands", [COMMAND_ID[1:]]),
            (BackupStepKind.WRITE_BLOCK, "action", "toggle"),
            (BackupStepKind.USERS_UPSERT, "username", "om_pbm"),
            (BackupStepKind.USERS_UPSERT, "username", "a\nb"),
            (BackupStepKind.USER_LOGIN, "username", ""),
            (BackupStepKind.USERS_UPSERT, "roles", []),
            (BackupStepKind.USERS_UPSERT, "roles", [{"role": "root"}]),
            (BackupStepKind.USERS_UPSERT, "roles_mode", "remove"),
        ],
    )
    def test_a_field_not_in_its_form_is_refused(
        self, step_kind: BackupStepKind, field: str, value: object
    ) -> None:
        """Refuse another shape of a field, shell text and PBM's own user included."""
        params = {"os": "rocky", **RESTORE_PARAMS[step_kind], field: value}

        with pytest.raises(ValidationError, match=field):
            _ADAPTER.validate_python(restore_body(step_kind, params=params))


class TestBackupStepResult:
    """Assert a backup step's result is told apart by its kind and carries no more."""

    #: The least each result carries.
    RESULTS: ClassVar[dict[str, dict[str, Any]]] = {
        "pbm_status": {
            "configured": True,
            "storage_not_initialized": None,
            "agents": [],
            "running": None,
            "snapshots": [],
        },
        "pbm_backup_start": {"name": BACKUP_NAME},
        "pbm_delete_backup": {"absent": True},
        "pbm_storage_key": {
            "result": None,
            "key_ref": KEY_REF,
            "previous": "restored",
            "no_key_files": False,
        },
        "clean_pbm_records": {
            "collections": [
                {"name": name, "found": 2, "changed": 2, "left": 0}
                for name in ("pbmConfig", "pbmBackups", "pbmCmd")
            ]
        },
    }

    @pytest.mark.parametrize("kind", list(RESULTS))
    def test_a_result_reads_back_by_its_kind(self, kind: str) -> None:
        """Read each result as the model its kind names, whatever else the union holds."""
        result = {"kind": kind, **self.RESULTS[kind]}

        observation = HostStepObservation.model_validate(
            {"status": "ok", "detail": None, "task_history_id": 1, "result": result}
        )

        assert observation.model_dump(mode="json")["result"] == result

    @pytest.mark.parametrize("kind", list(RESULTS))
    def test_a_result_admits_no_other_field(self, kind: str) -> None:
        """Refuse a field no result declares, such as the storage's path."""
        result = {"kind": kind, **self.RESULTS[kind], "storagePath": "s3://bucket"}

        with pytest.raises(ValidationError, match="storagePath"):
            HostStepObservation.model_validate(
                {"status": "ok", "detail": None, "task_history_id": 1, "result": result}
            )

    def test_an_install_result_admits_no_other_field(self) -> None:
        """Refuse a field the install result does not declare, as every result does."""
        result = {"form": "encrypted", "path": "/etc/file", "password": "x"}

        with pytest.raises(ValidationError, match="password"):
            HostStepObservation.model_validate(
                {"status": "ok", "detail": None, "task_history_id": 1, "result": result}
            )


class TestStorageKeyStepWrite:
    """Assert the storage key step's body admits exactly its own shape."""

    @pytest.mark.parametrize(
        ("kind", "action"),
        [
            *((PbmOperationKind.INSTALL, action) for action in StorageKeyAction),
            *((PbmOperationKind.CONFIGURE, action) for action in StorageKeyAction),
            (PbmOperationKind.RELEASE, StorageKeyAction.REMOVE),
            (PbmOperationKind.RELEASE, StorageKeyAction.TIDY),
        ],
    )
    def test_each_kind_takes_the_actions_it_may_run(
        self, kind: PbmOperationKind, action: StorageKeyAction
    ) -> None:
        """Admit every action, and at a release every one that stores nothing."""
        body = storage_key_body(action=action.value) | {"kind": kind.value}

        step = _ADAPTER.validate_python(body)

        assert isinstance(step, PbmStorageKeyStepWrite)
        assert step.params.action is action
        assert KEY_ID not in repr(step)

    def test_a_release_stores_no_key(self) -> None:
        """Refuse a new key for a cluster that PMM lets go."""
        body = storage_key_body() | {"kind": PbmOperationKind.RELEASE.value}

        with pytest.raises(ValidationError, match="stores no storage key"):
            _ADAPTER.validate_python(body)

    def test_the_kinds_that_run_the_step_are_pinned(self) -> None:
        """Run it where a key is set, moved in or released, and nowhere else."""
        kinds = {
            kind
            for kind, steps in STEPS_BY_KIND.items()
            if BackupStepKind.PBM_STORAGE_KEY in steps
        }

        assert kinds == {
            PbmOperationKind.INSTALL,
            PbmOperationKind.CONFIGURE,
            PbmOperationKind.RELEASE,
        }

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"key_ref": None}, "key_ref comes with put"),
            ({"action": "remove", "key_ref": KEY_REF}, "key_ref comes with put"),
            ({"storage_id": None}, "needs no storage_id"),
            ({"action": "remove", "storage_id": None}, "needs no storage_id"),
            ({"action": "tidy", "storage_id": None}, "needs no storage_id"),
            ({"storage_id": "AB" * 32}, "storage_id"),
            ({"key_ref": "$(id)"}, "key_ref"),
            ({"operation_id": None}, "operation_id"),
            ({"action": "rotate"}, "action"),
        ],
    )
    def test_parameters_that_do_not_fit_the_action_are_refused(
        self, change: dict[str, Any], message: str
    ) -> None:
        """Refuse a field that is missing, not in its form or of another action."""
        with pytest.raises(ValidationError, match=message):
            _ADAPTER.validate_python(storage_key_body(**change))

    def test_a_remove_without_a_check_needs_no_storage(self) -> None:
        """Admit the removal of a key whose storage PMM no longer knows."""
        body = storage_key_body(action="remove", storage_id=None, check=False)

        assert _ADAPTER.validate_python(body).params.storage_id is None

    @pytest.mark.parametrize(
        "body",
        [
            storage_key_body() | {"secret": None},
            storage_key_body(action="remove", secret=STORAGE_KEY_DOCUMENT),
            storage_key_body(action="tidy", secret=STORAGE_KEY_DOCUMENT),
        ],
        ids=["put-without", "remove-with", "tidy-with"],
    )
    def test_the_key_comes_with_put_alone(self, body: dict[str, Any]) -> None:
        """Refuse to store nothing, and a key no part of the step reads."""
        with pytest.raises(ValidationError, match="the storage key comes with put"):
            _ADAPTER.validate_python(body)


class TestCleanPbmRecordsStepWrite:
    """Assert the body of the step that cleans PBM's records admits its own shape."""

    @pytest.mark.parametrize("action", list(PbmRecordsAction))
    def test_a_body_reads_as_its_step(self, action: PbmRecordsAction) -> None:
        """Take the login of any user, whose password shows nowhere."""
        body = _ADAPTER.validate_python(clean_records_body(action.value))

        assert isinstance(body, CleanPbmRecordsStepWrite)
        assert body.params.action is action
        assert body.secret.get_secret_value() == USER_PASSWORD
        assert USER_PASSWORD not in repr(body)

    def test_only_an_uninstall_runs_it(self) -> None:
        """Take a cluster's keys from PBM's records only when PBM goes."""
        kinds = {
            kind
            for kind, steps in STEPS_BY_KIND.items()
            if BackupStepKind.CLEAN_PBM_RECORDS in steps
        }

        assert kinds == {PbmOperationKind.UNINSTALL}

    @pytest.mark.parametrize(
        ("change", "message"),
        [
            ({"secret": None}, "secret"),
            ({"params": {"os": "rocky", "action": "clean"}}, "login"),
            ({"params": {"os": "rocky", "login": RECORDS_LOGIN}}, "action"),
            ({"action": "drop"}, "action"),
        ],
        ids=["no-password", "no-login", "no-action", "another-action"],
    )
    def test_an_incomplete_body_is_refused(
        self, change: dict[str, Any], message: str
    ) -> None:
        """Refuse a body without its login, its password or one of the two actions."""
        with pytest.raises(ValidationError, match=message):
            _ADAPTER.validate_python(clean_records_body(**change))


class TestStorageKey:
    """Assert a storage key is one a credentials file gives back unchanged."""

    @pytest.mark.parametrize(
        "secret",
        [SECRET_KEY, "#a;b=c%d$e[f]!g~", "k", "k" * 1024],
        ids=["quote-inside", "awkward", "shortest", "longest"],
    )
    def test_a_printable_key_is_accepted(self, secret: str) -> None:
        """Accept what providers hand out, masked wherever it is printed."""
        key = StorageKey.model_validate(
            {"access_key_id": KEY_ID, "secret_access_key": secret}
        )

        assert key.access_key_id.get_secret_value() == KEY_ID
        assert key.secret_access_key.get_secret_value() == secret
        assert KEY_ID not in repr(key)

    @pytest.mark.parametrize("field", ["access_key_id", "secret_access_key"])
    @pytest.mark.parametrize(
        "value",
        [
            "",
            "canary\ncredential_process=/bin/sh",
            "canary\n",
            "canary\rx",
            "canary\x00",
            "canary x",
            "canary\tx",
            "canary\x7f",
            "canary\u2028x",
            "canary\u00e9",
            'canary"',
            "canary\\x",
            "'canary'",
            "canary" + "k" * 1024,
        ],
        ids=[
            "empty",
            "another-setting",
            "final-newline",
            "carriage-return",
            "nul",
            "space",
            "tab",
            "delete",
            "line-separator",
            "not-ascii",
            "double-quote",
            "backslash",
            "quoted",
            "too-long",
        ],
    )
    def test_a_key_that_could_change_the_file_is_refused(
        self, field: str, value: str
    ) -> None:
        """Refuse either half with a text that does not say what was in it."""
        body = {"access_key_id": KEY_ID, "secret_access_key": SECRET_KEY}

        with pytest.raises(ValidationError) as refused:
            StorageKey.model_validate(body | {field: value})

        (error,) = refused.value.errors()
        assert error["loc"] == (field,)
        assert error["msg"] == (
            "Value error, a credentials file would not take the storage key"
        )
