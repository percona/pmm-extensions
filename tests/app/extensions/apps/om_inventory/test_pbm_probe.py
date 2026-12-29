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

"""Test the payload's PBM host facts, connection resolution and cluster read.

The connection string the agent uses is resolved on the host and never enters the
record, a log line or an argument list. Each test that resolves one asserts the string
is absent from what the probe returns, the config reducer keeps only an allowlist of
non-secret fields, and the log reducer only the fixed PBM texts of a message. The
pbm-agent unit read runs against ``systemctl show`` output recorded on real hosts.
"""

import io
import json
import os
import stat
import sys
import time
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any, ClassVar
from unittest.mock import MagicMock

import pytest

from app.extensions.apps.om_backup.scripts import (
    STORAGE_CREDENTIAL_PATHS,
    STORAGE_DROP_IN_PATH,
    STORAGE_KEY_FILE,
    STORAGE_KEY_PREVIOUS_DIR,
    STORAGE_VARIABLES_PATH,
)
from app.extensions.apps.om_inventory.payload import probe
from app.extensions.apps.shared.om.pbm import (
    PBM_UNRECORDED_RESTORE,
    storage_not_initialized,
)

#: A connection string with a password, used across the redaction and resolution tests.
URI = "mongodb://pbm:s3cr3t-pw@127.0.0.1:27017/?authSource=admin"
PASSWORD = "s3cr3t-pw"

#: ``systemctl show -p <PBM_UNIT_PROPERTIES> pbm-agent`` on a host without the unit, as
#: systemd 252 (Rocky Linux 9) and 255 (Ubuntu 24.04) both print it, exiting 0.
_UNIT_NOT_FOUND = (
    "MainPID=0\n"
    "NRestarts=0\n"
    "LoadState=not-found\n"
    "ActiveState=inactive\n"
    "SubState=dead\n"
    "FragmentPath=\n"
    "DropInPaths=\n"
    "UnitFileState="
)
#: The same read of a loaded, stopped pbm-agent whose drop-in sets
#: ``LoadCredentialEncrypted=``, recorded on systemd 252.
_UNIT_LOADED = (
    "MainPID=0\n"
    "NRestarts=0\n"
    "LoadState=loaded\n"
    "ActiveState=inactive\n"
    "SubState=dead\n"
    "FragmentPath=/etc/systemd/system/pbm-agent.service\n"
    "DropInPaths=/etc/systemd/system/pbm-agent.service.d/50-pmm.conf\n"
    "UnitFileState=disabled"
)
#: The same unit loading the package's environment file and the drop-in's storage key
#: file, with the one ``EnvironmentFiles`` line per file systemd 255 prints.
_UNIT_TWO_ENV_FILES = (
    f"{_UNIT_LOADED}\n"
    "EnvironmentFiles=/etc/default/pbm-agent (ignore_errors=yes)\n"
    "EnvironmentFiles=/etc/pbm-agent/storage.env (ignore_errors=yes)"
)
#: ``systemctl show -p ExecStart,LoadState`` of each, in the shape systemd 252 prints,
#: and of a unit whose ``-f`` names a plain file rather than a path in its credentials
#: directory.
_EXEC_NOT_FOUND = "LoadState=not-found"
_EXEC_LOADED = (
    "ExecStart={ path=/usr/bin/pbm-agent ; argv[]=/usr/bin/pbm-agent -f "
    "/run/credentials/pbm-agent.service/pbm_connection.yaml ; ignore_errors=no ; "
    "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
    "LoadState=loaded"
)
_EXEC_FILE = (
    "ExecStart={ path=/usr/bin/pbm-agent ; argv[]=/usr/bin/pbm-agent -f "
    "/etc/pbm-agent/pbm_connection.yaml ; ignore_errors=no ; "
    "start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }\n"
    "LoadState=loaded"
)
#: ``busctl --json=short get-property`` of a pbm-agent ``LoadCredential*`` property that
#: loads the connection file, and of one that loads nothing, as systemd 252 and 255 both
#: print them.
_BUS_ENCRYPTED = (
    '{"type":"a(ss)","data":[["pbm_connection.yaml",'
    '"/etc/credstore.encrypted/pbm_connection.yaml"]]}'
)
_BUS_PLAIN = '{"type":"a(ss)","data":[["pbm_connection.yaml","/etc/credstore/pbm_connection.yaml"]]}'
_BUS_NONE = '{"type":"a(ss)","data":[]}'
#: ``dpkg-query -W -f '${Status}|${Version}' percona-backup-mongodb`` on Ubuntu 24.04 with
#: the package installed, and after ``apt-get remove`` left its configuration files.
_DPKG_INSTALLED = "install ok installed|2.17.0-1.noble"
_DPKG_CONFIG_FILES = "deinstall ok config-files|2.17.0-1.noble"


#: MongoDB's number for a cluster that blocks users' writes.
_WRITES_BLOCKED = 2
#: What the probe reads of a cluster with one lock.
_LOCKS = {
    "cluster_time": 1000,
    "locks": [{"id": "op1", "type": "delete", "heartbeat_at": 900}],
}


class _PyMongoError(Exception):
    """Stand in for ``pymongo.errors.PyMongoError``."""


class TestReducePbmConfig:
    """Reduce a raw ``pbm config`` to the non-secret allowlist, secrets as three states."""

    def test_s3_keeps_allowlisted_fields_and_drops_the_rest(self) -> None:
        """Keep the s3 allowlist, drop an unknown field and a non-storage secret."""
        config = {
            "storage": {
                "type": "s3",
                "s3": {
                    "region": "us-east-1",
                    "bucket": "b",
                    "prefix": "p",
                    "maxUploadParts": 10000,
                    "unknownField": "dropped",
                    "credentials": {"access-key-id": "***", "secret-access-key": "***"},
                },
            },
            "pitr": {"enabled": True},
            "topLevelSecret": "dropped",
        }

        reduced = probe.reduce_pbm_config(config)

        fields = reduced["storage"]["fields"]
        assert fields == {
            "region": "us-east-1",
            "bucket": "b",
            "prefix": "p",
            "maxUploadParts": 10000,
        }
        assert reduced["pitr.enabled"] is True
        assert "topLevelSecret" not in reduced

    def test_endpoint_url_user_info_is_stripped(self) -> None:
        """Strip user info from a kept URL so a credential in it cannot pass through."""
        config = {
            "storage": {
                "type": "s3",
                "s3": {"endpointUrl": "https://key:secret@minio.example:9000"},
            }
        }

        reduced = probe.reduce_pbm_config(config)

        assert (
            reduced["storage"]["fields"]["endpointUrl"]
            == "https://***@minio.example:9000"
        )

    @pytest.mark.parametrize(
        ("present", "expected"),
        [
            ("set", probe.PBM_SECRET_SET),
            ("empty", probe.PBM_SECRET_NOT_SET),
            ("absent", probe.PBM_SECRET_NOT_SET),
        ],
    )
    def test_secret_state_when_credentials_block_present(
        self, present: str, expected: str
    ) -> None:
        """Report a masked value as set, an empty or absent key as not set."""
        credentials: dict[str, str] = {}
        if present == "set":
            credentials["access-key-id"] = "***"
        elif present == "empty":
            credentials["access-key-id"] = ""
        config = {"storage": {"type": "s3", "s3": {"credentials": credentials}}}

        reduced = probe.reduce_pbm_config(config)

        assert reduced["storage"]["secrets"]["credentials.access-key-id"] == expected

    def test_release_before_2_13_omits_credentials_as_not_reported(self) -> None:
        """Report a secret as not reported when the whole credentials block is absent."""
        config = {"storage": {"type": "s3", "s3": {"bucket": "b"}}}

        reduced = probe.reduce_pbm_config(config)

        secrets = reduced["storage"]["secrets"]
        assert secrets["credentials.access-key-id"] == probe.PBM_SECRET_NOT_REPORTED
        assert secrets["credentials.secret-access-key"] == probe.PBM_SECRET_NOT_REPORTED

    @pytest.mark.parametrize(
        ("storage_type", "block", "secret_path"),
        [
            ("azure", {"account": "a", "container": "c"}, "credentials.key"),
            ("gcs", {"bucket": "b"}, "credentials.privateKey"),
            ("filesystem", {"path": "/data"}, None),
            ("oci", {"namespace": "ns", "bucket": "b"}, "privateKey"),
        ],
    )
    def test_every_storage_type_reduces(
        self, storage_type: str, block: dict[str, str], secret_path: str | None
    ) -> None:
        """Reduce each storage type the allowlist knows, reporting its secret paths."""
        config = {"storage": {"type": storage_type, storage_type: block}}

        reduced = probe.reduce_pbm_config(config)

        assert reduced["storage"]["type"] == storage_type
        if secret_path is not None:
            assert secret_path in reduced["storage"]["secrets"]

    def test_non_mapping_input_returns_none(self) -> None:
        """Return None for output that is not a mapping, rather than raising."""
        assert probe.reduce_pbm_config("not a dict") is None


#: A storage endpoint and bucket that a PBM error message can quote.
_STORAGE_ENDPOINT = "https://minio.example:9000"
_STORAGE_BUCKET = "missing-bucket"
#: ``pbm logs -e resync -s I -o json`` of a resync that could not write its init file, in
#: the shape PBM 2.17.0 logged it with an error text that quotes the storage.
_MISSING_BUCKET_LOG = [
    {
        "ts": 1798059504,
        "s": 3,
        "rs": "rs0",
        "node": "h:27017",
        "e": "resync",
        "eobj": "",
        "ep": {"T": 1798059504, "I": 1},
        "opid": "6b2c35f0d9a56d440c6e8716",
        "msg": "started",
    },
    {
        "ts": 1798059504,
        "s": 1,
        "rs": "rs0",
        "node": "h:27017",
        "e": "resync",
        "eobj": "",
        "ep": {"T": 1798059504, "I": 1},
        "opid": "6b2c35f0d9a56d440c6e8716",
        "msg": (
            "resync: init storage: write init file: upload to S3: "
            f"{_STORAGE_ENDPOINT}/{_STORAGE_BUCKET}: api error NoSuchBucket: "
            "The specified bucket does not exist"
        ),
    },
]


class TestReducePbmLog:
    """Reduce ``pbm logs`` entries to their timestamp, event, operation and fixed texts."""

    def test_keeps_the_fixed_texts_and_drops_the_storage(self) -> None:
        """Cut a failure to its fixed text so the endpoint and bucket stay on the host."""
        reduced = probe.reduce_pbm_log(_MISSING_BUCKET_LOG)

        assert reduced == [
            {
                "ts": 1798059504,
                "e": "resync",
                "opid": "6b2c35f0d9a56d440c6e8716",
                "msg": None,
            },
            {
                "ts": 1798059504,
                "e": "resync",
                "opid": "6b2c35f0d9a56d440c6e8716",
                "msg": "resync: init storage",
            },
        ]
        text = json.dumps(reduced)
        assert _STORAGE_ENDPOINT not in text
        assert _STORAGE_BUCKET not in text

    @pytest.mark.parametrize(
        ("entries", "expected"),
        [
            (_MISSING_BUCKET_LOG, True),
            (
                [
                    *_MISSING_BUCKET_LOG,
                    {"ts": 1798059600, "e": "resync", "opid": "b", "msg": "started"},
                    {"ts": 1798059600, "e": "resync", "opid": "b", "msg": "succeed"},
                ],
                False,
            ),
        ],
        ids=["failed-init", "later-success"],
    )
    def test_the_server_parser_reads_the_reduced_log_as_the_raw_one(
        self, entries: list[dict[str, Any]], *, expected: bool
    ) -> None:
        """Keep every text the server's ``storage_not_initialized`` compares."""
        reduced = probe.reduce_pbm_log(entries)

        read = (storage_not_initialized(entries), storage_not_initialized(reduced))
        assert read == (expected, expected)

    @pytest.mark.parametrize(
        ("message", "kept"),
        [
            ("succeed", "succeed"),
            ("resync: init storage: anything", "resync: init storage"),
            ("resync: init storages", None),
            ("resync: check read access: dial tcp minio.example:9000", None),
            ("not a member of the leader rs", None),
            (None, None),
        ],
    )
    def test_keeps_a_message_only_as_a_fixed_text(
        self, message: str | None, kept: str | None
    ) -> None:
        """Keep a message that is a fixed text or starts with one and ``:``, else none."""
        entry = {"ts": 1, "e": "resync", "opid": "a", "msg": message}

        reduced = probe.reduce_pbm_log([entry, "not an entry"])

        assert reduced == [{"ts": 1, "e": "resync", "opid": "a", "msg": kept}]

    def test_non_list_input_returns_none(self) -> None:
        """Return None for output that is not a list, rather than raising."""
        assert probe.reduce_pbm_log({"Error": "no logs"}) is None


class TestRedactPbm:
    """Replace every form of the connection string in captured text with a marker."""

    def test_redacts_exact_string_password_and_any_uri(self) -> None:
        """Redact the exact string, its password and a second unrelated URI."""
        text = f"used {URI}; password {PASSWORD}; also mongodb://other:pw@h:1/db"

        result = probe._redact_pbm(text, URI)

        assert URI not in result
        assert PASSWORD not in result
        assert "other:pw" not in result
        assert "<redacted>" in result

    def test_none_text_passes_through(self) -> None:
        """Return the input unchanged when there is no text to redact."""
        assert probe._redact_pbm("", URI) == ""


class TestRunPbm:
    """Run ``pbm`` with the string in the environment only, redacting both streams."""

    def test_uri_goes_in_env_not_argv_and_streams_are_redacted(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Pass the string through PBM_MONGODB_URI and keep it out of argv and output."""
        captured: dict[str, Any] = {}

        def fake_run(args, **kwargs):
            captured["args"] = args
            captured["env"] = kwargs["env"]
            return type(
                "R",
                (),
                {"stdout": f"connected to {URI}", "stderr": URI, "returncode": 0},
            )()

        monkeypatch.setattr(probe.subprocess, "run", fake_run)

        result = probe.run_pbm(["status", "-o", "json"], URI, time.monotonic() + 60)

        assert URI not in captured["args"]
        assert captured["env"]["PBM_MONGODB_URI"] == URI
        assert URI not in result["stdout"]
        assert URI not in result["stderr"]
        assert "<redacted>" in result["stdout"]

    def test_past_the_deadline_reports_timeout_without_running(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Report a timeout and run nothing once the budget is spent."""
        ran = False

        def fake_run(*args, **kwargs):
            nonlocal ran
            ran = True

        monkeypatch.setattr(probe.subprocess, "run", fake_run)

        result = probe.run_pbm(["status"], URI, time.monotonic() - 1)

        assert ran is False
        assert result["exit"] is None
        assert result["stderr"] == "timeout"

    def test_a_hanging_call_reports_timeout(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Report a timeout when the call exceeds its per-call budget."""

        def fake_run(*args, **kwargs):
            raise probe.subprocess.TimeoutExpired(cmd="pbm", timeout=15)

        monkeypatch.setattr(probe.subprocess, "run", fake_run)

        result = probe.run_pbm(["status"], URI, time.monotonic() + 60)

        assert result["exit"] is None
        assert result["stderr"] == "timeout"


class TestUriParsing:
    """Read the user name and whether a database is named, never the password."""

    @pytest.mark.parametrize(
        ("uri", "user"),
        [
            (URI, "pbm"),
            ("mongodb://127.0.0.1:27017/?authSource=admin", None),
            ("mongodb+srv://u:p@host/db", "u"),
        ],
    )
    def test_uri_user(self, uri: str, user: str | None) -> None:
        """Read the user name, or None when the string carries no user info."""
        assert probe._uri_user(uri) == user

    @pytest.mark.parametrize(
        ("uri", "names_db"),
        [
            ("mongodb://pbm:pw@h:1/?authSource=admin", False),
            ("mongodb://pbm:pw@h:1/admin?authSource=admin", True),
            ("mongodb://pbm:pw@h:1", False),
        ],
    )
    def test_uri_names_database(self, uri: str, *, names_db: bool) -> None:
        """Report a non-empty path after the host list as a named database."""
        assert probe._uri_names_database(uri) is names_db


def _unit(**overrides: str) -> dict[str, str]:
    """Return pbm-agent unit properties with a running main pid, overridable per test."""
    unit = {"MainPID": "400", "ActiveState": "active"}
    unit.update(overrides)
    return unit


def _patch_bus(
    monkeypatch: pytest.MonkeyPatch,
    *,
    encrypted: str = _BUS_NONE,
    plain: str = _BUS_NONE,
) -> None:
    """Answer the pbm-agent credential reads over D-Bus with recorded output.

    :param monkeypatch: The patcher.
    :param encrypted: What ``LoadCredentialEncrypted`` reads.
    :param plain: What ``LoadCredential`` reads.
    """
    answers = {"LoadCredentialEncrypted": encrypted, "LoadCredential": plain}
    monkeypatch.setattr(
        probe,
        "run_command",
        lambda args: answers[args[-1]] if args[0] == "busctl" else None,
    )


class TestResolvePbmConnection:
    """Resolve the string by PBM's precedence, keeping it out of the facts.

    Each case patches the host reads (``_systemd_show``, ``_read_proc_bytes``, the file
    and stat helpers) and asserts the resolved facts carry no connection string.
    """

    def _patch_show(
        self, monkeypatch: pytest.MonkeyPatch, unit: dict[str, str], execstart: str
    ) -> None:
        def fake_show(name: str, properties: str) -> dict[str, str]:
            if "ExecStart" in properties:
                return {"ExecStart": execstart}
            return unit

        monkeypatch.setattr(probe, "_systemd_show", fake_show)

    def test_environment_source(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Resolve from the agent's environment and report the env source."""
        self._patch_show(monkeypatch, _unit(), "/usr/bin/pbm-agent")
        monkeypatch.setattr(
            probe,
            "_read_proc_bytes",
            lambda _pid, name: (
                b"/usr/bin/pbm-agent\x00"
                if name == "cmdline"
                else f"PBM_MONGODB_URI={URI}".encode() + b"\x00"
            ),
        )

        uri, facts = probe._resolve_pbm_connection(_unit())

        assert uri == URI
        assert facts["uri_source"] == "env"
        assert facts["uri_user"] == "pbm"
        assert facts["read_reason"] is None
        assert PASSWORD not in str(facts)

    def test_command_line_is_not_read(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Refuse to read when the string is on the command line, and flag it."""
        self._patch_show(monkeypatch, _unit(), "/usr/bin/pbm-agent --mongodb-uri=x")
        monkeypatch.setattr(
            probe,
            "_read_proc_bytes",
            lambda _pid, _name: b"pbm-agent\x00--mongodb-uri=x\x00",
        )

        uri, facts = probe._resolve_pbm_connection(_unit())

        assert uri is None
        assert facts["uri_on_command_line"] is True
        assert facts["read_reason"] == "uri_on_command_line"

    def test_file_source(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Resolve from the agent's config file and report the file source."""
        self._patch_show(monkeypatch, _unit(), "/usr/bin/pbm-agent -f /etc/pbm.conf")
        monkeypatch.setattr(
            probe, "_read_proc_bytes", lambda _pid, _name: b"pbm-agent\x00"
        )
        monkeypatch.setattr(
            probe, "_connection_file_facts", lambda _path, _pid: ("pbm", "600")
        )
        monkeypatch.setattr(
            probe, "_uri_from_config_file", lambda _path, _pid: (URI, None)
        )

        uri, facts = probe._resolve_pbm_connection(_unit())

        assert uri == URI
        assert facts["uri_source"] == "file"
        assert facts["uri_path"] == "/etc/pbm.conf"
        assert facts["uri_mode"] == "600"

    def test_no_privilege(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Report no privilege when a proc read is refused, with no facts resolved."""
        self._patch_show(monkeypatch, _unit(), "/usr/bin/pbm-agent")

        def deny(pid: int, name: str) -> bytes:
            raise PermissionError

        monkeypatch.setattr(probe, "_read_proc_bytes", deny)

        uri, facts = probe._resolve_pbm_connection(_unit())

        assert uri is None
        assert facts["read_reason"] == "no_privilege"
        assert facts["uri_user"] is None

    def test_bad_connection_file(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Report a bad connection file when the config cannot be parsed."""
        self._patch_show(monkeypatch, _unit(), "/usr/bin/pbm-agent -f /etc/pbm.conf")
        monkeypatch.setattr(
            probe, "_read_proc_bytes", lambda _pid, _name: b"pbm-agent\x00"
        )
        monkeypatch.setattr(
            probe, "_connection_file_facts", lambda _path, _pid: (None, None)
        )
        monkeypatch.setattr(
            probe,
            "_uri_from_config_file",
            lambda _path, _pid: (None, "bad_connection_file"),
        )

        uri, facts = probe._resolve_pbm_connection(_unit())

        assert uri is None
        assert facts["read_reason"] == "bad_connection_file"

    def test_no_connection_string(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Report no connection string when neither env nor a file flag gives one."""
        self._patch_show(monkeypatch, _unit(), "/usr/bin/pbm-agent")
        monkeypatch.setattr(
            probe, "_read_proc_bytes", lambda _pid, _name: b"pbm-agent\x00"
        )

        uri, facts = probe._resolve_pbm_connection(_unit())

        assert uri is None
        assert facts["read_reason"] == "no_connection_string"

    def test_stopped_agent_plain_file(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Resolve the user from a plain file while stopped, without attempting a read."""
        self._patch_show(
            monkeypatch, _unit(MainPID="0"), "/usr/bin/pbm-agent -f /etc/pbm.conf"
        )
        monkeypatch.setattr(
            probe, "_uri_from_config_file", lambda _path, _pid: (URI, None)
        )

        uri, facts = probe._resolve_pbm_connection(_unit(MainPID="0"))

        assert uri is None
        assert facts["read_reason"] == "agent_not_running"
        assert facts["uri_user"] == "pbm"
        assert PASSWORD not in str(facts)

    def test_stopped_agent_encrypted_credential(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Report an encrypted credential as unreadable while the agent is stopped."""
        unit = _unit(MainPID="0")
        self._patch_show(monkeypatch, unit, _EXEC_LOADED)
        _patch_bus(monkeypatch, encrypted=_BUS_ENCRYPTED)
        read: list[str] = []
        monkeypatch.setattr(
            probe,
            "_uri_from_config_file",
            lambda path, _pid: read.append(path) or (None, "bad_connection_file"),
        )

        uri, facts = probe._resolve_pbm_connection(unit)

        assert uri is None
        assert facts["read_reason"] == "encrypted_while_stopped"
        assert facts["uri_user"] is None
        assert read == []

    @pytest.mark.parametrize(
        ("encrypted", "plain", "form"),
        [
            (_BUS_ENCRYPTED, _BUS_NONE, "credential_encrypted"),
            (_BUS_NONE, _BUS_PLAIN, "credential"),
            (_BUS_NONE, _BUS_NONE, None),
        ],
        ids=["encrypted", "load-credential", "neither"],
    )
    def test_a_credential_source_is_named_by_the_property_loading_it(
        self,
        monkeypatch: pytest.MonkeyPatch,
        encrypted: str,
        plain: str,
        form: str | None,
    ) -> None:
        """Name the form of a connection file in the unit's credentials directory."""
        self._patch_show(monkeypatch, _unit(), _EXEC_LOADED)
        _patch_bus(monkeypatch, encrypted=encrypted, plain=plain)
        monkeypatch.setattr(
            probe, "_read_proc_bytes", lambda _pid, _name: b"pbm-agent\x00"
        )
        monkeypatch.setattr(
            probe, "_connection_file_facts", lambda _path, _pid: ("root", "400")
        )
        monkeypatch.setattr(
            probe, "_uri_from_config_file", lambda _path, _pid: (URI, None)
        )

        uri, facts = probe._resolve_pbm_connection(_unit())

        assert uri == URI
        assert facts["uri_source"] == form
        assert (
            facts["uri_path"]
            == "/run/credentials/pbm-agent.service/pbm_connection.yaml"
        )
        assert PASSWORD not in str(facts)

    def test_a_plain_file_is_a_file_whatever_the_unit_loads(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Name a connection file outside the credentials directory a plain file."""
        self._patch_show(monkeypatch, _unit(), _EXEC_FILE)
        _patch_bus(monkeypatch, encrypted=_BUS_ENCRYPTED, plain=_BUS_PLAIN)
        monkeypatch.setattr(
            probe, "_read_proc_bytes", lambda _pid, _name: b"pbm-agent\x00"
        )
        monkeypatch.setattr(
            probe, "_connection_file_facts", lambda _path, _pid: ("root", "400")
        )
        monkeypatch.setattr(
            probe, "_uri_from_config_file", lambda _path, _pid: (URI, None)
        )

        _, facts = probe._resolve_pbm_connection(_unit())

        assert facts["uri_source"] == "file"

    @pytest.mark.parametrize(
        "answer",
        [None, "not json", "[]", '{"type":"a(ss)","data":7}'],
        ids=["failed", "garbled", "not-an-object", "data-not-a-list"],
    )
    def test_an_unreadable_credential_property_loads_nothing(
        self, monkeypatch: pytest.MonkeyPatch, answer: str | None
    ) -> None:
        """Read a failed or malformed D-Bus answer as no credential, never raising."""
        monkeypatch.setattr(probe, "run_command", lambda _args: answer)

        assert probe._unit_credential_names("LoadCredentialEncrypted") == set()


class TestCollectPbmCluster:
    """Read the status sections, the config and the resync log, reducing on the host."""

    @pytest.fixture(autouse=True)
    def _server(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Answer the write block's mode and the locks without a server."""
        monkeypatch.setattr(
            probe, "read_write_block_mode", lambda _uri: _WRITES_BLOCKED
        )
        monkeypatch.setattr(probe, "read_pbm_locks", lambda _uri: _LOCKS)

    @pytest.mark.parametrize(
        ("running", "error", "locks"),
        [
            ('{"running":{"type":"delete","opID":"op1"}}', "", _LOCKS),
            ('{"running":{}}', "", None),
            ("", f"Error: {PBM_UNRECORDED_RESTORE}\n", _LOCKS),
            ("", "Error: connect to mongodb", None),
            ("[]", "", None),
            ("", "", None),
        ],
        ids=[
            "runs",
            "idle",
            "restore-without-a-record",
            "failed",
            "another-shape",
            "empty",
        ],
    )
    def test_the_locks_are_read_only_when_an_operation_is_named(
        self,
        monkeypatch: pytest.MonkeyPatch,
        running: str,
        error: str,
        locks: dict | None,
    ) -> None:
        """Read the locks for the operation PBM shows, and none for an idle cluster."""

        def fake_run_pbm(args: list[str], *_: object) -> dict[str, Any]:
            if args[-1] != "--sections=running":
                return {"stdout": "{}", "stderr": "", "exit": 0, "truncated": False}
            return {
                "stdout": running,
                "stderr": error,
                "exit": int(bool(error)),
                "truncated": False,
            }

        monkeypatch.setattr(probe, "run_pbm", fake_run_pbm)
        monkeypatch.setattr(probe, "_pbm_cli_version", lambda: "2.17.0")

        assert probe.collect_pbm_cluster(URI)["locks"] == locks

    def test_reads_every_section_and_reduces_config(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Return a result per status section, the reduced config and resync log."""
        log_args: list[list[str]] = []

        def fake_run_pbm(args, uri, deadline):
            if args[0] == "config":
                return {
                    "stdout": '{"storage": {"type": "s3", "s3": {"bucket": "b"}}}',
                    "stderr": "",
                    "exit": 0,
                    "truncated": False,
                }
            if args[0] == "logs":
                log_args.append(args)
                return {
                    "stdout": json.dumps(_MISSING_BUCKET_LOG),
                    "stderr": "",
                    "exit": 0,
                    "truncated": False,
                }
            return {"stdout": "{}", "stderr": "", "exit": 0, "truncated": False}

        monkeypatch.setattr(probe, "run_pbm", fake_run_pbm)
        monkeypatch.setattr(probe, "_pbm_cli_version", lambda: "2.17.0")

        cluster = probe.collect_pbm_cluster(URI)

        assert set(cluster["sections"]) == set(probe.PBM_STATUS_SECTIONS)
        assert cluster["config"]["storage"]["fields"]["bucket"] == "b"
        assert cluster["cli_version"] == "2.17.0"
        assert cluster["write_block_mode"] == _WRITES_BLOCKED
        assert log_args == [list(probe.PBM_RESYNC_LOG_ARGS)]
        assert cluster["resync_log"] == probe.reduce_pbm_log(_MISSING_BUCKET_LOG)
        assert _STORAGE_BUCKET not in json.dumps(cluster)

    def test_the_running_operation_is_read_before_the_backups(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Read the backup list last, so a deleted backup has left it by then."""
        reads: list[str] = []

        def fake_run_pbm(args: list[str], *_: object) -> dict[str, Any]:
            reads.append(args[-1])
            return {"stdout": "{}", "stderr": "", "exit": 0, "truncated": False}

        monkeypatch.setattr(probe, "run_pbm", fake_run_pbm)
        monkeypatch.setattr(probe, "_pbm_cli_version", lambda: "2.17.0")

        probe.collect_pbm_cluster(URI)

        assert reads.index("--sections=running") < reads.index("--sections=backups")

    def test_the_resync_log_is_read_before_the_budget_is_spent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Read the resync log first, before status calls can spend the budget."""
        calls: list[str] = []

        def fake_run_pbm(args, uri, deadline):
            calls.append(args[0])
            if len(calls) > 1:
                return {
                    "stdout": "",
                    "stderr": "timeout",
                    "exit": None,
                    "truncated": False,
                }
            return {
                "stdout": json.dumps(_MISSING_BUCKET_LOG),
                "stderr": "",
                "exit": 0,
                "truncated": False,
            }

        monkeypatch.setattr(probe, "run_pbm", fake_run_pbm)
        monkeypatch.setattr(probe, "_pbm_cli_version", lambda: "2.17.0")

        cluster = probe.collect_pbm_cluster(URI)

        assert calls[0] == "logs"
        assert cluster["resync_log"] == probe.reduce_pbm_log(_MISSING_BUCKET_LOG)
        assert cluster["sections"]["cluster"]["exit"] is None
        assert cluster["config"] is None

    def test_a_failed_log_read_records_no_resync_log(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Record no resync log when ``pbm logs`` exits with an error."""

        def fake_run_pbm(args, uri, deadline):
            if args[0] == "logs":
                return {
                    "stdout": "",
                    "stderr": "Error: connect to mongodb",
                    "exit": 1,
                    "truncated": False,
                }
            return {"stdout": "{}", "stderr": "", "exit": 0, "truncated": False}

        monkeypatch.setattr(probe, "run_pbm", fake_run_pbm)
        monkeypatch.setattr(probe, "_pbm_cli_version", lambda: "2.17.0")

        cluster = probe.collect_pbm_cluster(URI)

        assert cluster["resync_log"] is None
        assert cluster["config"] is not None

    def test_bad_config_output_does_not_raise(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Return a null config, an error and no resync log for unparseable output."""

        def fake_run_pbm(args, uri, deadline):
            return {"stdout": "not json", "stderr": "", "exit": 0, "truncated": False}

        monkeypatch.setattr(probe, "run_pbm", fake_run_pbm)
        monkeypatch.setattr(probe, "_pbm_cli_version", lambda: "2.17.0")

        cluster = probe.collect_pbm_cluster(URI)

        assert cluster["config"] is None
        assert cluster["config_error"]
        assert cluster["resync_log"] is None


def _put_pymongo(monkeypatch: pytest.MonkeyPatch, admin: MagicMock) -> MagicMock:
    """Put a stand-in for pymongo in place.

    :param monkeypatch: Puts it in place.
    :param admin: The server's ``admin`` database.
    :return: The stand-in for ``MongoClient``.
    """
    client = MagicMock(admin=admin)
    client.__enter__.return_value = client
    module = ModuleType("pymongo")
    module.MongoClient = MagicMock(  # ty: ignore[unresolved-attribute]
        return_value=client
    )
    module.ReadPreference = MagicMock()  # ty: ignore[unresolved-attribute]
    errors = ModuleType("pymongo.errors")
    errors.PyMongoError = _PyMongoError  # ty: ignore[unresolved-attribute]
    monkeypatch.setitem(sys.modules, "pymongo", module)
    monkeypatch.setitem(sys.modules, "pymongo.errors", errors)
    return module.MongoClient


class TestReadPbmLocks:
    """Read the locks of PBM's operations from the primary."""

    _HELLO: ClassVar[dict[str, Any]] = {
        "isWritablePrimary": True,
        "$clusterTime": {"clusterTime": SimpleNamespace(time=1000)},
    }

    @staticmethod
    def _admin(hello: Any, held: dict[str, Any]) -> MagicMock:
        """Return an ``admin`` database.

        :param hello: What ``hello`` answers, or the error it raises.
        :param held: The locks of each collection, or the error reading it raises.
        :return: The database.
        """
        admin = MagicMock()
        admin.command.side_effect = [hello]
        admin.get_collection.side_effect = lambda name, **_: MagicMock(
            find=MagicMock(side_effect=[held.get(name, [])])
        )
        return admin

    def test_both_collections_are_read_from_the_primary(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Return the id, type and heartbeat of each lock, and nothing else."""
        dead = {"opid": "op1", "type": "delete", "hb": SimpleNamespace(time=900)}
        admin = self._admin(
            self._HELLO, {"pbmLock": [dead], "pbmLockOp": [{"type": "pitr"}]}
        )
        client = _put_pymongo(monkeypatch, admin)

        assert probe.read_pbm_locks(URI) == {
            "cluster_time": 1000,
            "locks": [
                {"id": "op1", "type": "delete", "heartbeat_at": 900},
                {"id": None, "type": "pitr", "heartbeat_at": None},
            ],
        }
        assert client.call_args.kwargs["directConnection"] is False

    @pytest.mark.parametrize(
        ("hello", "held"),
        [
            (_PyMongoError("no server"), {}),
            (ValueError("port"), {}),
            (_HELLO | {"isWritablePrimary": False}, {}),
            ({"isWritablePrimary": True}, {}),
            (_HELLO, {"pbmLock": _PyMongoError("not authorized")}),
            (_HELLO, {"pbmLockOp": _PyMongoError("not authorized")}),
        ],
        ids=[
            "no-server",
            "bad-string",
            "no-primary",
            "no-time",
            "no-permission",
            "half-read",
        ],
    )
    def test_locks_that_were_not_read_in_full_are_unknown(
        self, monkeypatch: pytest.MonkeyPatch, hello: Any, held: dict[str, Any]
    ) -> None:
        """Return ``None``, never a part of the locks, and raise nothing."""
        _put_pymongo(monkeypatch, self._admin(hello, held))

        assert probe.read_pbm_locks(URI) is None


class TestWriteBlockMode:
    """Read from MongoDB whether the cluster blocks users' writes."""

    @staticmethod
    def _read(monkeypatch: pytest.MonkeyPatch, command: MagicMock) -> int | None:
        """Read the mode from a server that answers with ``command``.

        :param monkeypatch: Puts a stand-in for pymongo in place.
        :param command: What ``client.admin.command`` does.
        :return: What the probe read.
        """
        _put_pymongo(monkeypatch, MagicMock(command=command))
        return probe.read_write_block_mode(URI)

    @pytest.mark.parametrize(
        ("answer", "mode"),
        [
            pytest.param({"repl": {"userWriteBlockMode": 1}}, 1, id="allowed"),
            pytest.param({"repl": {"userWriteBlockMode": 2}}, 2, id="blocked"),
            pytest.param(
                {"repl": {"userWriteBlockMode": 3}}, 3, id="blocked-otherwise"
            ),
            pytest.param({"repl": {"userWriteBlockMode": 0}}, None, id="unknown-to-it"),
            pytest.param({"repl": {}}, None, id="no-such-mode"),
            pytest.param({}, None, id="no-replica-set"),
        ],
    )
    def test_reports_only_a_mode_the_server_stated(
        self, monkeypatch: pytest.MonkeyPatch, answer: dict, mode: int | None
    ) -> None:
        """Return the server's number, and ``None`` where it stated none."""
        assert self._read(monkeypatch, MagicMock(return_value=answer)) == mode

    @pytest.mark.parametrize("error", [_PyMongoError("no server"), ValueError("port")])
    def test_a_server_that_does_not_answer_reads_as_unknown(
        self, monkeypatch: pytest.MonkeyPatch, error: Exception
    ) -> None:
        """Return ``None``, never "allowed", when the mode was not read."""
        assert self._read(monkeypatch, MagicMock(side_effect=error)) is None


class TestUnitReadStaysSafe:
    """Keep ExecStart, Environment and SetCredential out of the host-facts unit read."""

    def test_pbm_unit_properties_exclude_the_string_bearing_ones(self) -> None:
        """Request only the leak-safe unit properties for the host facts."""
        requested = probe.PBM_UNIT_PROPERTIES.split(",")

        assert "ExecStart" not in requested
        assert "Environment" not in requested
        assert not any(prop.startswith("SetCredential") for prop in requested)
        assert "ActiveState" in requested
        assert "MainPID" in requested


class TestStorageKeyFile:
    """Report the storage key file's state from its own and its directory's status."""

    def test_it_is_the_file_the_drop_in_loads(self) -> None:
        """Read the file PMM's pbm-agent drop-in loads."""
        assert str(STORAGE_KEY_FILE) == probe.PBM_STORAGE_KEY_FILE

    def test_a_missing_directory_is_absent(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        """Report a host with no directory for the storage key file as absent."""
        monkeypatch.setattr(
            probe, "PBM_STORAGE_KEY_FILE", str(tmp_path / "pbm-agent" / "storage.env")
        )

        assert probe._storage_key_file_state() == "absent"

    @staticmethod
    def _statuses(
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        statuses: dict[str, tuple[int, int] | OSError],
    ) -> None:
        """Point the key file into ``tmp_path`` and answer ``lstat`` with fixed statuses.

        Nothing exists at the paths, only the statuses the stub returns, so reading the
        file's contents would fail the test.

        :param monkeypatch: The patcher.
        :param tmp_path: The test's temporary directory.
        :param statuses: The ``(mode, uid)`` or error ``lstat`` gives for ``"file"`` and
            ``"directory"``.
        """
        directory = str(tmp_path / "pbm-agent")
        path = f"{directory}/storage.env"
        answers = {path: statuses["file"], directory: statuses["directory"]}
        real_lstat = os.lstat

        def fake_lstat(target: str, **kwargs: Any) -> os.stat_result:
            if target not in answers:
                return real_lstat(target, **kwargs)
            answer = answers[target]
            if isinstance(answer, OSError):
                raise answer
            mode, uid = answer
            return os.stat_result((mode, 1, 1, 1, uid, 0, 64, 0, 0, 0))

        monkeypatch.setattr(probe, "PBM_STORAGE_KEY_FILE", path)
        monkeypatch.setattr(probe.os, "lstat", fake_lstat)

    @pytest.mark.parametrize(
        ("file", "directory", "state"),
        [
            (FileNotFoundError(), FileNotFoundError(), "absent"),
            (FileNotFoundError(), (stat.S_IFDIR | 0o755, 0), "absent"),
            (FileNotFoundError(), (stat.S_IFDIR | 0o777, 0), "too_open"),
            (FileNotFoundError(), (stat.S_IFDIR | 0o755, 1000), "too_open"),
            ((stat.S_IFREG | 0o600, 0), (stat.S_IFDIR | 0o755, 0), "ok"),
            ((stat.S_IFREG | 0o400, 0), (stat.S_IFDIR | 0o750, 0), "ok"),
            ((stat.S_IFREG | 0o640, 0), (stat.S_IFDIR | 0o755, 0), "too_open"),
            ((stat.S_IFREG | 0o604, 0), (stat.S_IFDIR | 0o755, 0), "too_open"),
            ((stat.S_IFREG | 0o610, 0), (stat.S_IFDIR | 0o755, 0), "too_open"),
            ((stat.S_IFREG | 0o600, 1000), (stat.S_IFDIR | 0o755, 0), "too_open"),
            ((stat.S_IFLNK | 0o600, 0), (stat.S_IFDIR | 0o755, 0), "too_open"),
            ((stat.S_IFIFO | 0o600, 0), (stat.S_IFDIR | 0o755, 0), "too_open"),
            ((stat.S_IFREG | 0o600, 0), (stat.S_IFDIR | 0o755, 1000), "too_open"),
            ((stat.S_IFREG | 0o600, 0), (stat.S_IFDIR | 0o775, 0), "too_open"),
            ((stat.S_IFREG | 0o600, 0), (stat.S_IFDIR | 0o757, 0), "too_open"),
            ((stat.S_IFREG | 0o600, 0), (stat.S_IFLNK | 0o755, 0), "too_open"),
            (NotADirectoryError(), (stat.S_IFREG | 0o644, 0), "too_open"),
        ],
        ids=[
            "no-directory",
            "no-file",
            "no-file-loose-directory",
            "no-file-other-owner-directory",
            "root-rw",
            "root-r-group-dir",
            "group-read",
            "other-read",
            "group-exec",
            "other-owner",
            "symlink",
            "fifo",
            "directory-other-owner",
            "directory-group-write",
            "directory-other-write",
            "directory-symlink",
            "directory-is-a-file",
        ],
    )
    def test_only_a_root_only_file_in_a_root_only_directory_is_ok(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        file: tuple[int, int] | OSError,
        directory: tuple[int, int] | OSError,
        state: str,
    ) -> None:
        """Accept a root-only regular file in a directory only root can write.

        A directory others can write is too open with no file in it too.
        """
        self._statuses(monkeypatch, tmp_path, {"file": file, "directory": directory})

        assert probe._storage_key_file_state() == state

    @pytest.mark.parametrize(
        ("file", "directory"),
        [
            (NotADirectoryError(), (stat.S_IFDIR | 0o755, 0)),
            ((stat.S_IFREG | 0o600, 0), PermissionError()),
        ],
        ids=["file", "directory"],
    )
    def test_a_status_that_cannot_be_read_is_not_reported(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
        file: tuple[int, int] | OSError,
        directory: tuple[int, int] | OSError,
    ) -> None:
        """Report no state where either status cannot be read."""
        self._statuses(monkeypatch, tmp_path, {"file": file, "directory": directory})

        assert probe._storage_key_file_state() is None


class TestStoredStorageKey:
    """Report the files and the id of a storage key PMM stored, and nothing of the key."""

    REF = "0f8fad5b-d9cb-469f-a165-70867728950e"

    @pytest.fixture
    def items(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> dict[str, tuple[str, ...]]:
        """Move the files the probe looks for under ``tmp_path``.

        :param monkeypatch: The patcher.
        :param tmp_path: The test's temporary directory.
        :return: The moved paths by item; their directories exist.
        """
        moved = {
            item: tuple(f"{tmp_path}{path}" for path in paths)
            for item, paths in probe.PBM_STORAGE_KEY_ITEMS.items()
        }
        for paths in moved.values():
            for path in paths:
                Path(path).parent.mkdir(parents=True, exist_ok=True)
        monkeypatch.setattr(probe, "PBM_STORAGE_KEY_ITEMS", moved)
        return moved

    def test_they_are_the_files_the_uninstall_removes(self) -> None:
        """Look for the files the host steps name."""
        assert {
            "credential": tuple(map(str, STORAGE_CREDENTIAL_PATHS.values())),
            "drop_in": (str(STORAGE_DROP_IN_PATH),),
            "variables": (str(STORAGE_VARIABLES_PATH),),
            "previous": (str(STORAGE_KEY_PREVIOUS_DIR),),
        } == probe.PBM_STORAGE_KEY_ITEMS

    def test_no_file_is_an_empty_list(self, items: dict[str, tuple[str, ...]]) -> None:
        """Tell a member with none of the files from one that cannot be read."""
        assert items
        assert probe._storage_key_items() == []

    @pytest.mark.parametrize("suffix", ["", ".new"], ids=["whole", "half-written"])
    @pytest.mark.parametrize("item", ["credential", "drop_in", "variables", "previous"])
    def test_each_file_reports_its_item(
        self, items: dict[str, tuple[str, ...]], item: str, suffix: str
    ) -> None:
        """Report an item for its last form, and for one an interrupted step left."""
        Path(items[item][-1] + suffix).write_text("a-secret", encoding="utf-8")

        assert probe._storage_key_items() == [item]

    @pytest.mark.parametrize("suffix", ["", ".new"], ids=["whole", "half-written"])
    def test_a_second_form_of_the_key_is_a_former_one(
        self, items: dict[str, tuple[str, ...]], suffix: str
    ) -> None:
        """Report ``previous`` for a key in another form, as after a systemd upgrade."""
        current, older, _ = items["credential"]
        Path(current).touch()
        Path(older + suffix).touch()

        assert probe._storage_key_items() == ["credential", "previous"]

    def test_one_form_half_written_again_is_no_second_one(
        self, items: dict[str, tuple[str, ...]]
    ) -> None:
        """Report one item while a step writes the same form anew."""
        current = items["credential"][0]
        Path(current).touch()
        Path(f"{current}.new").touch()

        assert probe._storage_key_items() == ["credential"]

    def test_a_file_that_cannot_be_looked_for_leaves_the_list_unknown(
        self,
        monkeypatch: pytest.MonkeyPatch,
        items: dict[str, tuple[str, ...]],
    ) -> None:
        """Never report fewer files than there may be."""
        Path(items["drop_in"][0]).touch()
        real_lstat = os.lstat

        def fake_lstat(path: str) -> os.stat_result:
            if path == items["previous"][0]:
                raise PermissionError(path)
            return real_lstat(path)

        monkeypatch.setattr(probe.os, "lstat", fake_lstat)

        assert probe._storage_key_items() is None

    @pytest.mark.parametrize(
        ("lines", "reported"),
        [
            (["PMM_STORAGE_KEY_REF={ref}"], REF),
            (["A=1", "PMM_STORAGE_KEY_REF={ref}", "B=2"], REF),
            (["AWS_SECRET_ACCESS_KEY=canary"], "absent"),
            (["XPMM_STORAGE_KEY_REF={ref}"], "absent"),
            (["PMM_STORAGE_KEY_REF=canary"], "invalid"),
            (["PMM_STORAGE_KEY_REF={ref}canary"], "invalid"),
            (["PMM_STORAGE_KEY_REF="], "invalid"),
            (["PMM_STORAGE_KEY_REF={ref}", "PMM_STORAGE_KEY_REF={ref}"], "invalid"),
        ],
        ids=[
            "alone",
            "among-others",
            "a-key",
            "another-name",
            "not-an-id",
            "longer",
            "empty",
            "twice",
        ],
    )
    def test_only_the_id_is_taken(
        self,
        monkeypatch: pytest.MonkeyPatch,
        items: dict[str, tuple[str, ...]],
        lines: list[str],
        reported: str,
    ) -> None:
        """Report the one variable, only as a UUID, from the file and the process."""
        entries = [line.format(ref=self.REF).encode() for line in lines]
        Path(items["variables"][0]).write_bytes(b"\n".join(entries) + b"\n")
        monkeypatch.setattr(
            probe, "_read_proc_bytes", lambda _pid, _name: b"\0".join(entries) + b"\0"
        )

        refs = probe._storage_key_refs(_unit())

        assert refs == (reported, reported)

    def test_no_file_and_no_agent(self, items: dict[str, tuple[str, ...]]) -> None:
        """Report no stored id, and nothing of an agent that does not run."""
        assert items

        assert probe._storage_key_refs(_unit(MainPID="0")) == ("absent", None)

    def test_what_cannot_be_read_is_unknown(
        self,
        monkeypatch: pytest.MonkeyPatch,
        items: dict[str, tuple[str, ...]],
    ) -> None:
        """Report neither id as absent where reading it is refused."""

        def refuse(*_args: Any, **_kwargs: Any) -> bytes:
            raise PermissionError

        assert items
        monkeypatch.setattr(probe, "open", refuse, raising=False)
        monkeypatch.setattr(probe, "_read_proc_bytes", refuse)

        assert probe._storage_key_refs(_unit()) == (None, None)


class TestPbmAgentUnit:
    """Read the pbm-agent unit, taking one systemd cannot find as absent."""

    @pytest.fixture(autouse=True)
    def no_key_file(self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
        """Point the storage key file into a directory no test host has.

        :param monkeypatch: The patcher.
        :param tmp_path: The test's temporary directory.
        """
        monkeypatch.setattr(
            probe, "PBM_STORAGE_KEY_FILE", str(tmp_path / "pbm-agent" / "storage.env")
        )

    @staticmethod
    def _host(
        monkeypatch: pytest.MonkeyPatch,
        unit: str,
        execstart: str,
        package: str | None,
        encrypted: str = _BUS_NONE,
    ) -> list[list[str]]:
        """Stand in for the host's commands, answering with recorded output.

        :param monkeypatch: The patcher.
        :param unit: The pbm-agent unit read's output.
        :param execstart: The ExecStart read's output.
        :param package: The ``dpkg-query`` read's output, or ``None`` when it fails.
        :param encrypted: The ``LoadCredentialEncrypted`` read's output.
        :return: The argv of every command the probe ran, in order.
        """
        calls: list[list[str]] = []

        def fake_run(args: list[str]) -> str | None:
            calls.append(args)
            if args[:2] == ["systemctl", "show"]:
                return execstart if "ExecStart" in args[3] else unit
            if args == ["systemctl", "--version"]:
                return "systemd 252 (252-79.el9)"
            if args[0] == "dpkg-query":
                return package
            if args[0] == "busctl":
                return encrypted if args[-1] == "LoadCredentialEncrypted" else _BUS_NONE
            if args[0] == "pbm":
                return '{"Version": "2.17.0"}'
            return None

        monkeypatch.setattr(probe, "run_command", fake_run)
        monkeypatch.setattr(
            probe.shutil,
            "which",
            lambda name: "/usr/bin/dpkg-query" if name == "dpkg-query" else None,
        )
        return calls

    def test_a_unit_systemd_cannot_find_is_absent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Read the recorded not-found output as no unit at all."""
        self._host(monkeypatch, _UNIT_NOT_FOUND, _EXEC_NOT_FOUND, None)

        assert probe._systemd_show("pbm-agent", probe.PBM_UNIT_PROPERTIES) == {}

    def test_a_host_without_pbm_reports_no_agent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Report no install and no unit fact where neither package nor unit exists."""
        self._host(monkeypatch, _UNIT_NOT_FOUND, _EXEC_NOT_FOUND, None)

        facts, uri = probe.collect_pbm_host_facts()

        assert uri is None
        assert facts["installed"] is False
        assert facts["cli_version"] is None
        unit_facts = ("unit_active", "unit_sub_state", "unit_file_state")
        assert {name: facts[name] for name in unit_facts} == dict.fromkeys(unit_facts)
        assert facts["unit_restarts"] is None
        assert facts["unit_dropins"] is None
        assert facts["env_file_sets_uri"] is False
        assert facts["storage_key_file"] == "absent"
        assert facts["storage_key_ref"] == "absent"
        assert facts["storage_key_ref_running"] is None
        assert facts["uri_path"] is None
        assert facts["read_reason"] == "agent_not_running"

    def test_a_loaded_unit_reports_the_agent(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Report the install and the unit's state from the recorded loaded unit."""
        self._host(monkeypatch, _UNIT_LOADED, _EXEC_LOADED, _DPKG_INSTALLED)

        facts, _ = probe.collect_pbm_host_facts()

        assert facts["installed"] is True
        assert facts["package_version"] == "2.17.0-1.noble"
        assert facts["cli_version"] == "2.17.0"
        assert facts["unit_active"] == "inactive"
        assert facts["unit_sub_state"] == "dead"
        assert facts["unit_file_state"] == "disabled"
        assert facts["unit_restarts"] == 0
        assert (
            facts["unit_dropins"]
            == "/etc/systemd/system/pbm-agent.service.d/50-pmm.conf"
        )

    @staticmethod
    def _package_file(
        monkeypatch: pytest.MonkeyPatch, content: bytes | OSError
    ) -> None:
        """Answer ``open`` for the package's environment file alone.

        Opening the storage key file fails the test, and any other path is missing.

        :param monkeypatch: The patcher.
        :param content: The package file's bytes, or the error opening it raises.
        """

        def fake_open(
            path: str, mode: str = "r", **kwargs: Any
        ) -> io.BytesIO | io.TextIOWrapper:
            if path == "/etc/pbm-agent/storage.env":
                pytest.fail("the probe opened the storage key file")
            if path != "/etc/default/pbm-agent":
                raise FileNotFoundError(path)
            if isinstance(content, OSError):
                raise content
            data = io.BytesIO(content)
            if "b" in mode:
                return data
            return io.TextIOWrapper(data, encoding=kwargs.get("encoding"))

        monkeypatch.setattr(probe, "open", fake_open, raising=False)

    @pytest.mark.parametrize(
        ("content", "sets_uri"),
        [
            (b'PBM_MONGODB_URI="mongodb://pbm@127.0.0.1:27017"\n', True),
            (b'  export PBM_MONGODB_URI="mongodb://pbm@127.0.0.1:27017"\n', True),
            (b"PBM_MONGODB_URI=\xff\n", True),
            (b'#PBM_MONGODB_URI=""\n', False),
            (FileNotFoundError(), False),
            (PermissionError(), None),
        ],
        ids=["sets", "exported", "not-utf8", "commented", "missing", "unreadable"],
    )
    def test_only_the_package_environment_file_is_read(
        self,
        monkeypatch: pytest.MonkeyPatch,
        content: bytes | OSError,
        *,
        sets_uri: bool | None,
    ) -> None:
        """Judge the package's environment file and never open the storage key file.

        A file that is there but cannot be read leaves the answer unknown.
        """
        self._host(monkeypatch, _UNIT_TWO_ENV_FILES, _EXEC_LOADED, _DPKG_INSTALLED)
        self._package_file(monkeypatch, content)

        facts, _ = probe.collect_pbm_host_facts()

        assert facts["installed"] is True
        assert facts["env_file_sets_uri"] is sets_uri

    def test_a_package_removed_with_its_configuration_is_not_installed(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Report no install for a package dpkg keeps only the configuration of."""
        self._host(monkeypatch, _UNIT_NOT_FOUND, _EXEC_NOT_FOUND, _DPKG_CONFIG_FILES)

        facts, _ = probe.collect_pbm_host_facts()

        assert facts["installed"] is False
        assert facts["package_version"] is None
        assert facts["cli_version"] is None

    @pytest.mark.parametrize(
        ("answer", "version"),
        [("2.17.0", "2.17.0"), (None, None)],
        ids=["installed", "absent"],
    )
    def test_an_rpm_install_reads_its_version(
        self,
        monkeypatch: pytest.MonkeyPatch,
        answer: str | None,
        version: str | None,
    ) -> None:
        """Read the version rpm prints, and none when rpm exits non-zero for an absent package."""
        monkeypatch.setattr(
            probe.shutil,
            "which",
            lambda name: "/usr/bin/rpm" if name == "rpm" else None,
        )
        monkeypatch.setattr(
            probe, "run_command", lambda args: answer if args[0] == "rpm" else None
        )

        assert probe._pbm_package_version() == version

    def test_a_stopped_agent_with_an_encrypted_credential_is_not_read(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Report the recorded stopped unit's encrypted credential as unreadable."""
        self._host(
            monkeypatch, _UNIT_LOADED, _EXEC_LOADED, _DPKG_INSTALLED, _BUS_ENCRYPTED
        )

        facts, uri = probe.collect_pbm_host_facts()

        assert uri is None
        assert facts["read_reason"] == "encrypted_while_stopped"
        assert facts["uri_path"] is None

    def test_every_unit_read_asks_for_the_load_state(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Request LoadState on every read, the ExecStart one included."""
        calls = self._host(monkeypatch, _UNIT_LOADED, _EXEC_LOADED, _DPKG_INSTALLED)

        probe.collect_pbm_host_facts()

        shows = [
            args[3].split(",") for args in calls if args[:2] == ["systemctl", "show"]
        ]
        assert ["ExecStart", "LoadState"] in shows
        assert all("LoadState" in properties for properties in shows)
