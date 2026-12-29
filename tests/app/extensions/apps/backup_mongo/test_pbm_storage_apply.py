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

"""Exercise the ``pbm config`` storage-apply step in the backup payloads.

The logical and physical payloads apply the per-task PBM config (``pbm config
--file``) before running ``pbm backup``, so a per-task S3 bucket/region is honored
end-to-end rather than the backup landing in PBM's cluster-wide storage. These
tests exec the real payloads with ``subprocess.Popen`` stubbed to capture the full
command sequence, and assert each payload's generated ``_apply_pbm_config`` region
matches the one canonical source in ``pbm_creds_common.py``.
"""

import importlib.util
import pathlib
import re
import subprocess
import sys
import time
from typing import Any

import pytest
import yaml

from app.extensions.apps.backup_mongo import pbm_creds_common
from app.extensions.apps.backup_mongo.forms import BackupCreate, BackupType
from app.extensions.apps.backup_mongo.pbm_creds_common import (
    CONFIG_APPLY_BEGIN,
    CONFIG_APPLY_END,
    config_apply_source,
)
from app.extensions.apps.backup_mongo.spec import (
    BackupMongoResolved,
    build_backup_mongo_spec,
)
from tests.app.extensions.apps.backup_mongo.pbm_payload_exec import (
    fake_pbm_config_read,
    FakePopen,
    run_payload,
)

pytestmark = pytest.mark.usefixtures("live_pbm_config")

_PROJECT_ROOT = pathlib.Path(__file__).resolve().parents[5]
_GEN_SCRIPT = _PROJECT_ROOT / "scripts" / "gen_pbm_payloads.py"
_gen_spec = importlib.util.spec_from_file_location("gen_pbm_payloads", _GEN_SCRIPT)
assert _gen_spec is not None
assert _gen_spec.loader is not None
gen_pbm_payloads = importlib.util.module_from_spec(_gen_spec)
sys.modules["gen_pbm_payloads"] = gen_pbm_payloads
_gen_spec.loader.exec_module(gen_pbm_payloads)

_APP_DIR = pathlib.Path(__file__).parents[5] / "app/extensions/apps/backup_mongo"
_BACKUP_PAYLOADS = {
    "logical": _APP_DIR / "pbm_logical_payload",
    "physical": _APP_DIR / "pbm_physical_payload",
}
_ALL_PAYLOADS = {
    "config": _APP_DIR / "pbm_config_payload",
    **_BACKUP_PAYLOADS,
}
_PARAMETRIZE_BACKUP = pytest.mark.parametrize("payload", ["logical", "physical"])
# An s3 backup runs two commands: apply the config, then take the backup.
_APPLY_THEN_BACKUP = 2
# Arbitrary non-zero code PBM reports when it rejects the applied config.
_PBM_REJECT_CODE = 3

_LIVE_PITR = {"enabled": True, "oplogSpanMin": 10, "compression": "s2"}


_S3_CONFIG = {
    "storage": {
        "type": "s3",
        "s3": {"bucket": "backups", "region": "eu-west-1"},
    }
}


def _exec_payload_capture_cmds(
    payload: str,
    config: dict | None,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: pathlib.Path,
    *,
    config_ret: int = 0,
    captured: list[list[str]] | None = None,
    set_task_dir: bool = True,
    popen_error: Exception | None = None,
) -> list[list[str]]:
    """Exec a payload with a stubbed ``Popen`` and capture every command it runs.

    :param payload: Payload key (``config`` / ``logical`` / ``physical``).
    :param config: Config dict serialized to ``NOMAD_META_CONFIG``, or None to omit it.
    :param monkeypatch: pytest monkeypatch fixture.
    :param tmp_path: pytest tmp_path fixture for HOME, the task dir, and creds.
    :param config_ret: Return code the stub reports for a ``pbm config`` command.
    :param captured: Out-parameter the captured commands are appended to; supply one
        to read the commands back on the exit paths where the payload raises
        ``SystemExit`` before this helper can return. A fresh list is used when None.
    :param set_task_dir: Whether to set ``NOMAD_TASK_DIR``; pass False to exercise the
        missing-task-dir abort path.
    :param popen_error: Exception the stubbed ``Popen`` raises on construction, to
        exercise the "``pbm`` binary cannot be run" path. None runs normally.
    :return: The list of argument lists passed to ``subprocess.Popen``, in order.
    """
    monkeypatch.setenv("HOME", str(tmp_path))
    if set_task_dir:
        monkeypatch.setenv("NOMAD_TASK_DIR", str(tmp_path))
    else:
        monkeypatch.delenv("NOMAD_TASK_DIR", raising=False)
    (tmp_path / ".mongodb_uri").write_text("mongodb://localhost:27017/")

    if config is None:
        monkeypatch.delenv("NOMAD_META_CONFIG", raising=False)
    else:
        monkeypatch.setenv("NOMAD_META_CONFIG", yaml.safe_dump(config))

    if captured is None:
        captured = []

    def _stub(cmd: list[str], *args: object, **kwargs: object) -> FakePopen:
        return FakePopen(
            cmd,
            *args,
            captured=captured,
            returncode=lambda c: config_ret if c[:2] == ["pbm", "config"] else 0,
            construction_error=popen_error,
            **kwargs,
        )

    monkeypatch.setattr(subprocess, "Popen", _stub)

    run_payload(_ALL_PAYLOADS[payload])
    return captured


class TestStorageAppliedBeforeBackup:
    """Assert the backup payloads apply the config before running ``pbm backup``."""

    @_PARAMETRIZE_BACKUP
    def test_config_applied_before_backup_for_s3(
        self, payload: str, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ):
        """Run ``pbm config --file`` before ``pbm backup`` when storage is set."""
        cmds = _exec_payload_capture_cmds(payload, _S3_CONFIG, monkeypatch, tmp_path)

        assert len(cmds) == _APPLY_THEN_BACKUP
        assert cmds[0][:3] == ["pbm", "config", "--file"]
        assert cmds[1] == [
            "pbm",
            "backup",
            "--type",
            payload,
            "--wait",
        ]

    @_PARAMETRIZE_BACKUP
    def test_no_config_apply_without_storage(
        self, payload: str, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ):
        """Skip the config apply and run only ``pbm backup`` when no storage is set."""
        cmds = _exec_payload_capture_cmds(
            payload, {"backup": {"compression": "gzip"}}, monkeypatch, tmp_path
        )

        assert cmds == [
            [
                "pbm",
                "backup",
                "--type",
                payload,
                "--wait",
                "--compression",
                "gzip",
            ]
        ]

    @_PARAMETRIZE_BACKUP
    def test_absent_config_runs_backup_only(
        self, payload: str, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ):
        """Run only ``pbm backup`` when NOMAD_META_CONFIG is absent."""
        cmds = _exec_payload_capture_cmds(payload, None, monkeypatch, tmp_path)

        assert cmds == [["pbm", "backup", "--type", payload, "--wait"]]

    @_PARAMETRIZE_BACKUP
    def test_config_failure_aborts_before_backup(
        self,
        payload: str,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture,
    ):
        """Exit non-zero with an actionable error and never reach ``pbm backup``."""
        with pytest.raises(SystemExit) as exc:
            _exec_payload_capture_cmds(
                payload, _S3_CONFIG, monkeypatch, tmp_path, config_ret=1
            )

        assert exc.value.code == 1
        err = capsys.readouterr().err
        assert "storage configuration" in err
        assert "bucket/region/endpoint" in err

    @_PARAMETRIZE_BACKUP
    def test_config_failure_only_runs_config_command(
        self, payload: str, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ):
        """Do not run ``pbm backup`` after a failed config apply."""
        captured: list[list[str]] = []
        with pytest.raises(SystemExit):
            _exec_payload_capture_cmds(
                payload,
                _S3_CONFIG,
                monkeypatch,
                tmp_path,
                config_ret=1,
                captured=captured,
            )

        assert captured == [captured[0]]
        assert captured[0][:2] == ["pbm", "config"]

    @_PARAMETRIZE_BACKUP
    def test_missing_task_dir_aborts_before_backup(
        self,
        payload: str,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture,
    ):
        """Exit non-zero when NOMAD_TASK_DIR is unset so the config file can't be written."""
        captured: list[list[str]] = []
        with pytest.raises(SystemExit) as exc:
            _exec_payload_capture_cmds(
                payload,
                _S3_CONFIG,
                monkeypatch,
                tmp_path,
                captured=captured,
                set_task_dir=False,
            )

        assert exc.value.code == 1
        assert "cannot write the PBM config file" in capsys.readouterr().err
        assert captured == []

    @_PARAMETRIZE_BACKUP
    def test_pbm_binary_missing_aborts_before_backup(
        self,
        payload: str,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture,
    ):
        """Exit non-zero with an actionable error when the ``pbm`` binary can't be run."""
        with pytest.raises(SystemExit) as exc:
            _exec_payload_capture_cmds(
                payload,
                _S3_CONFIG,
                monkeypatch,
                tmp_path,
                popen_error=OSError("No such file or directory: 'pbm'"),
            )

        assert exc.value.code == 1
        assert "Failed to run pbm config" in capsys.readouterr().err


class TestRealSpecThreadsStorageIntoConfigFile:
    """Assert the real spec output applies its S3 storage through the payload's config file."""

    @_PARAMETRIZE_BACKUP
    def test_s3_storage_reaches_applied_config_file(
        self, payload: str, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ):
        """Write the form's bucket/region into the file handed to ``pbm config --file``."""
        form = BackupCreate(
            task_name="mongo-backup",
            hostname="mongo-host",
            service_id=1,
            backup_type=BackupType.PBM_CONFIG,
            storage_type="s3",
            storage_s3_region="eu-west-1",
            storage_s3_bucket="backups",
            storage_s3_prefix="mongo",
            storage_s3_endpoint_url="https://s3.example.com",
        )
        config_yaml = build_backup_mongo_spec(form, BackupMongoResolved()).data["meta"][
            "config"
        ]
        config = yaml.safe_load(config_yaml)

        _exec_payload_capture_cmds(payload, config, monkeypatch, tmp_path)

        applied = yaml.safe_load((tmp_path / "script_config").read_text())
        assert applied["storage"]["s3"]["bucket"] == "backups"
        assert applied["storage"]["s3"]["region"] == "eu-west-1"
        # PMM Extensions only keys must not leak into the PBM config file; ``pbm config``
        # rejects the ``credentials_path`` the payload reads directly.
        assert "credentials_path" not in applied


class TestApplyHelperNoDrift:
    """Assert the ``_apply_pbm_config`` helper tracks one canonical generated source."""

    def _region(self, path: pathlib.Path) -> str:
        """Return the config-apply region carried between the markers in ``path``."""
        lines = path.read_text().split("\n")
        begin = lines.index(CONFIG_APPLY_BEGIN)
        end = lines.index(CONFIG_APPLY_END, begin + 1)
        return "\n".join(lines[begin + 1 : end]).strip("\n")

    @pytest.mark.parametrize("payload", sorted(_ALL_PAYLOADS))
    def test_region_matches_canonical(self, payload: str) -> None:
        """Require each payload's ``_apply_pbm_config`` to equal the canonical source."""
        assert self._region(_ALL_PAYLOADS[payload]) == config_apply_source()

    def test_check_mode_reports_no_drift(self) -> None:
        """Accept the checked-in config-apply region under ``gen_pbm_payloads.py --check``."""
        assert gen_pbm_payloads.main(["--check"]) == 0


class TestApplyPbmConfigCanonical:
    """Exercise the importable ``_apply_pbm_config`` helper directly.

    The payload copies are byte-identical to this canonical source (guarded by
    ``TestApplyHelperNoDrift``), so calling the module helper covers the same
    branches at the single source of truth.
    """

    @staticmethod
    def _stub_popen(
        monkeypatch: pytest.MonkeyPatch,
        captured: list[list[str]],
        *,
        ret_code: int = 0,
    ) -> None:
        """Patch ``subprocess.Popen`` to record commands and report ``ret_code``."""
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda cmd, *a, **kw: FakePopen(
                cmd, *a, captured=captured, returncode=ret_code, **kw
            ),
        )

    def test_writes_config_file_and_runs_pbm_config(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ):
        """Write the config (minus PMM Extensions only/None keys) and run ``pbm config --file``."""
        monkeypatch.setenv("NOMAD_TASK_DIR", str(tmp_path))
        captured: list[list[str]] = []
        self._stub_popen(monkeypatch, captured)

        pbm_creds_common._apply_pbm_config(
            {
                "storage": {"type": "s3", "s3": {"bucket": "backups"}},
                "credentials_path": "/creds/uri",
                "pitr": None,
            }
        )

        assert captured == [["pbm", "config", "--file", f"{tmp_path}/script_config"]]
        written = yaml.safe_load((tmp_path / "script_config").read_text())
        assert written == {"storage": {"type": "s3", "s3": {"bucket": "backups"}}}
        assert "credentials_path" not in written
        assert "pitr" not in written

    def test_strips_selective_backup_keys_before_pbm_config(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ):
        """Strip ``namespaces`` / ``withUsersAndRoles`` from the backup block.

        Those keys drive ``pbm backup --ns`` in runners but are invalid PBM
        config-file keys, so ``pbm config --file`` must not see them.
        """
        monkeypatch.setenv("NOMAD_TASK_DIR", str(tmp_path))
        captured: list[list[str]] = []
        self._stub_popen(monkeypatch, captured)

        pbm_creds_common._apply_pbm_config(
            {
                "storage": {"type": "filesystem", "filesystem": {"path": "/tmp/pbm"}},
                "backup": {
                    "compression": "gzip",
                    "namespaces": "db1.*,db2.coll",
                    "withUsersAndRoles": True,
                },
            }
        )

        assert captured == [["pbm", "config", "--file", f"{tmp_path}/script_config"]]
        written = yaml.safe_load((tmp_path / "script_config").read_text())
        assert written == {
            "storage": {"type": "filesystem", "filesystem": {"path": "/tmp/pbm"}},
            "backup": {"compression": "gzip"},
        }
        assert "namespaces" not in written["backup"]
        assert "withUsersAndRoles" not in written["backup"]

    def test_exits_when_task_dir_unset(
        self,
        monkeypatch: pytest.MonkeyPatch,
        capsys: pytest.CaptureFixture,
    ):
        """Exit 1 when NOMAD_TASK_DIR is unset before touching ``pbm``."""
        monkeypatch.delenv("NOMAD_TASK_DIR", raising=False)

        with pytest.raises(SystemExit) as exc:
            pbm_creds_common._apply_pbm_config({"storage": {"type": "s3"}})

        assert exc.value.code == 1
        assert "cannot write the PBM config file" in capsys.readouterr().err

    def test_exits_with_pbm_return_code_on_rejection(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture,
    ):
        """Propagate PBM's non-zero exit code and emit an actionable error."""
        monkeypatch.setenv("NOMAD_TASK_DIR", str(tmp_path))
        self._stub_popen(monkeypatch, [], ret_code=_PBM_REJECT_CODE)

        with pytest.raises(SystemExit) as exc:
            pbm_creds_common._apply_pbm_config({"storage": {"type": "s3"}})

        assert exc.value.code == _PBM_REJECT_CODE
        err = capsys.readouterr().err
        assert "storage configuration" in err
        assert "bucket/region/endpoint" in err

    def test_exits_when_pbm_binary_missing(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture,
    ):
        """Exit 1 when ``subprocess.Popen`` raises OSError (pbm not executable)."""
        monkeypatch.setenv("NOMAD_TASK_DIR", str(tmp_path))
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda cmd, *a, **kw: FakePopen(
                cmd,
                *a,
                construction_error=OSError("No such file or directory: 'pbm'"),
                **kw,
            ),
        )

        with pytest.raises(SystemExit) as exc:
            pbm_creds_common._apply_pbm_config({"storage": {"type": "s3"}})

        assert exc.value.code == 1
        assert "Failed to run pbm config" in capsys.readouterr().err


class TestLivePitrCarriedThrough:
    """Assert a backup run never changes the cluster's PITR state (SEP-1570).

    ``pbm config --file`` replaces the whole PBM config, so the config-apply region
    reads the live ``pitr`` section first and writes it back in place of the task's.
    """

    @staticmethod
    def _apply(
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        config: dict,
        **read: Any,
    ) -> tuple[list[list[str]], list[list[str]]]:
        """Run the canonical helper; return the ``Popen`` commands and the reads."""
        monkeypatch.setenv("NOMAD_TASK_DIR", str(tmp_path))
        captured: list[list[str]] = []
        reads: list[list[str]] = []
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda cmd, *a, **kw: FakePopen(cmd, *a, captured=captured, **kw),
        )
        monkeypatch.setattr(
            subprocess, "run", fake_pbm_config_read(reads=reads, **read)
        )
        pbm_creds_common._apply_pbm_config(config)
        return captured, reads

    @staticmethod
    def _time_reads(monkeypatch: pytest.MonkeyPatch, seconds: list[int]) -> None:
        """Make each successive live ``pitr`` read appear to take ``seconds``."""
        ticks = iter([tick for taken in seconds for tick in (0.0, float(taken))])
        monkeypatch.setattr(time, "monotonic", lambda: next(ticks))

    def test_live_pitr_replaces_a_legacy_task_pitr_block(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ) -> None:
        """Write the live ``pitr`` section, not the ``pitr`` a legacy task stores."""
        captured, reads = self._apply(
            monkeypatch,
            tmp_path,
            {
                "storage": {"type": "s3", "s3": {"bucket": "backups"}},
                "pitr": {"enabled": False, "compression": "gzip"},
            },
            live_config={
                "storage": {"type": "s3", "s3": {"credentials": "***"}},
                "pitr": _LIVE_PITR,
            },
        )

        assert reads[0] == ["pbm", "config"]
        assert captured == [["pbm", "config", "--file", f"{tmp_path}/script_config"]]
        written = yaml.safe_load((tmp_path / "script_config").read_text())
        assert written == {
            "storage": {"type": "s3", "s3": {"bucket": "backups"}},
            "pitr": _LIVE_PITR,
        }

    def test_never_pins_an_inherited_pitr_compression(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ) -> None:
        """Drop the compression ``pbm config`` filled in from the backup options."""
        captured, reads = self._apply(
            monkeypatch,
            tmp_path,
            {"storage": {"type": "s3", "s3": {"bucket": "backups"}}},
            live_config={
                "pitr": {"enabled": True, "compression": "gzip"},
                "backup": {"compression": "gzip"},
            },
            stored_keys={"pitr.compression": ""},
        )

        assert ["pbm", "config", "--key", "pitr.compression", "--out", "json"] in reads
        assert captured == [["pbm", "config", "--file", f"{tmp_path}/script_config"]]
        written = yaml.safe_load((tmp_path / "script_config").read_text())
        assert written["pitr"] == {"enabled": True}

    def test_takes_only_pitr_from_the_live_read(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ) -> None:
        """Never write back a masked live key other than ``pitr``."""
        self._apply(
            monkeypatch,
            tmp_path,
            {"storage": {"type": "filesystem", "filesystem": {"path": "/b"}}},
            live_config={
                "storage": {"type": "s3", "s3": {"credentials": "***"}},
                "backup": {"compression": "zstd"},
                "pitr": _LIVE_PITR,
            },
        )

        written = yaml.safe_load((tmp_path / "script_config").read_text())
        assert written == {
            "storage": {"type": "filesystem", "filesystem": {"path": "/b"}},
            "pitr": _LIVE_PITR,
        }

    def test_live_config_without_pitr_writes_none(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ) -> None:
        """Write no ``pitr`` section when the live config has none (PITR is off)."""
        self._apply(
            monkeypatch,
            tmp_path,
            {"storage": {"type": "s3"}, "pitr": {"enabled": True, "compression": "s2"}},
        )

        written = yaml.safe_load((tmp_path / "script_config").read_text())
        assert written == {"storage": {"type": "s3"}}

    @pytest.mark.parametrize(
        "stderr",
        [
            "Error: get config: mongo: no documents in result",
            "Error: config is not set",
        ],
    )
    def test_unconfigured_cluster_applies_without_pitr(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, stderr: str
    ) -> None:
        """Treat a never-configured cluster as having no PITR to preserve."""
        captured, _ = self._apply(
            monkeypatch,
            tmp_path,
            {"storage": {"type": "s3"}},
            live_config="",
            returncode=1,
            stderr=stderr,
        )

        assert captured == [["pbm", "config", "--file", f"{tmp_path}/script_config"]]
        written = yaml.safe_load((tmp_path / "script_config").read_text())
        assert written == {"storage": {"type": "s3"}}

    @pytest.mark.parametrize(
        ("read", "exit_code", "message"),
        [
            (
                {"live_config": "", "returncode": 2, "stderr": "connection refused"},
                2,
                "Failed to read the current PBM config",
            ),
            ({"live_config": "storage: [unclosed"}, 1, "Failed to parse"),
            ({"live_config": "- just\n- a list\n"}, 1, "is not a mapping"),
            ({"live_config": {"pitr": "on"}}, 1, "malformed pitr section"),
            (
                {"error": OSError("No such file or directory: 'pbm'")},
                1,
                "Failed to read the current PBM config",
            ),
            (
                {"error": subprocess.TimeoutExpired(["pbm", "config"], 60)},
                1,
                "Timed out reading the current PBM config",
            ),
        ],
        ids=[
            "read-fails",
            "bad-yaml",
            "not-a-mapping",
            "bad-pitr",
            "oserror",
            "timeout",
        ],
    )
    def test_unreadable_live_config_fails_before_writing(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture[str],
        read: dict[str, Any],
        exit_code: int,
        message: str,
    ) -> None:
        """Exit non-zero, saying why, before writing or applying anything."""
        monkeypatch.setenv("NOMAD_TASK_DIR", str(tmp_path))
        captured: list[list[str]] = []
        monkeypatch.setattr(
            subprocess,
            "Popen",
            lambda cmd, *a, **kw: FakePopen(cmd, *a, captured=captured, **kw),
        )
        monkeypatch.setattr(subprocess, "run", fake_pbm_config_read(**read))

        with pytest.raises(SystemExit) as exc:
            pbm_creds_common._apply_pbm_config(
                {"storage": {"type": "s3"}, "pitr": {"enabled": False}}
            )

        assert exc.value.code == exit_code
        assert message in capsys.readouterr().err
        assert captured == []
        assert not (tmp_path / "script_config").exists()

    @pytest.mark.parametrize(
        ("read_seconds", "expected_reads"),
        [([31, 1], 2), ([31, 31, 30], 3)],
        ids=["second-read", "last-attempt"],
    )
    def test_a_slow_read_is_repeated_before_writing(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        read_seconds: list[int],
        expected_reads: int,
    ) -> None:
        """Write back only a ``pitr`` section that was read recently."""
        self._time_reads(monkeypatch, read_seconds)

        captured, reads = self._apply(
            monkeypatch,
            tmp_path,
            {"storage": {"type": "s3"}},
            live_config={"pitr": {"enabled": True}},
        )

        assert reads == [["pbm", "config"]] * expected_reads
        assert len(captured) == 1

    def test_reads_that_stay_slow_fail_before_writing(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        """Exit 1, writing nothing, when no read was recent enough."""
        self._time_reads(monkeypatch, [31, 31, 31])

        with pytest.raises(SystemExit) as exc:
            self._apply(monkeypatch, tmp_path, {"storage": {"type": "s3"}})

        assert exc.value.code == 1
        assert "took over 30 seconds 3 times" in capsys.readouterr().err
        assert not (tmp_path / "script_config").exists()

    def test_an_apply_is_confirmed_after_any_backup_could_overwrite_it(self) -> None:
        """Wait past a backup's oldest section plus PBM's 30 s connection timeout."""
        payload = (_APP_DIR / "pbm_pitr_payload").read_text(encoding="utf-8")
        match = re.search(r"^_VERIFY_DELAY_SECONDS = (\d+)$", payload, re.MULTILINE)
        assert match is not None

        assert int(match.group(1)) > pbm_creds_common._PITR_MAX_AGE_SECONDS + 30

    @_PARAMETRIZE_BACKUP
    def test_backup_run_keeps_cluster_pitr_on(
        self, payload: str, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ) -> None:
        """A legacy task storing ``pitr.enabled: false`` no longer turns PITR off."""
        monkeypatch.setattr(
            subprocess,
            "run",
            fake_pbm_config_read({"pitr": _LIVE_PITR}),
        )
        config = {
            **_S3_CONFIG,
            "pitr": {"enabled": False, "compression": "gzip"},
        }

        cmds = _exec_payload_capture_cmds(payload, config, monkeypatch, tmp_path)

        assert cmds[0][:3] == ["pbm", "config", "--file"]
        assert cmds[1][:2] == ["pbm", "backup"]
        written = yaml.safe_load((tmp_path / "script_config").read_text())
        assert written["pitr"] == _LIVE_PITR


class TestRegionExtraction:
    """Verify ``_region_between`` fails loudly when a generated-region marker is missing."""

    def test_missing_marker_raises(self) -> None:
        """Raise ValueError naming the missing marker when a marker line is absent."""
        with pytest.raises(ValueError, match="missing a generated-region marker"):
            pbm_creds_common._region_between("# NOPE BEGIN", "# NOPE END")
