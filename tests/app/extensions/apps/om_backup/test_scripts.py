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

"""Test the PBM step scripts: the rules every step keeps, and each step run for real.

The real runs execute the rendered script under ``bash`` with every system command
it calls replaced by a stub on ``PATH`` that records its argv and environment, with
``/etc`` moved under a temporary directory and ``mktemp`` handing out a directory
there too. Nothing touches the host.
"""

import json
import os
import shutil
import stat
import subprocess
import time
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, urlsplit

import pytest
from pydantic import SecretStr

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    CONNECTION_FILE_PATHS,
    ConnectionFileForm,
    HostStepReason,
    PbmAgentsResult,
    PbmInstallResult,
)
from app.extensions.apps.om_backup.outcome import read_outcome
from app.extensions.apps.om_backup.scripts import (
    _AGENT_ENVIRONMENT_FILES,
    _RESYNC_QUERY,
    build_agents_script,
    build_config_apply_script,
    build_install_script,
    build_uninstall_script,
    connection_uri,
    DROP_IN_PATH,
    PBM_USER,
    REPORT_PREFIX,
)
from app.extensions.apps.om_inventory.payload import probe
from app.extensions.apps.shared.om.exec_artifact import CREDENTIAL_VAR, render_script
from app.extensions.apps.shared.om.percona_release import OperatingSystem
from app.extensions.apps.shared.om.step_contract import StepResultKind
from tests.app.extensions.apps.om_backup.conftest import (
    AGENTS_UNCONFIGURED,
    CONFIG_DOCUMENT,
    KEY_ID,
    SECRET_KEY,
)

_NONCE = "0a1b2c3d4e5f"
_PASSWORD = "pa:ss@w/rd%25'x"
_ENCODED = quote(_PASSWORD, safe="")
_PORT = 27018
_URI = f"mongodb://{PBM_USER}:{_ENCODED}@localhost:{_PORT}/?authSource=admin"
_RELEASE = "2.17.0"
_TIMEOUT_S = 60
#: Each form and the systemd release that picks it.
_FORM_RELEASES = [
    (ConnectionFileForm.ENCRYPTED, 255),
    (ConnectionFileForm.ENCRYPTED, 250),
    (ConnectionFileForm.LOAD_CREDENTIAL, 249),
    (ConnectionFileForm.LOAD_CREDENTIAL, 247),
    (ConnectionFileForm.GROUP_FILE, 246),
    (ConnectionFileForm.GROUP_FILE, 239),
]
#: How often the install tries the credential probe.
_PROBE_TRIES = 3
#: The mode of a file only its owner reads and writes.
_PRIVATE_FILE = 0o600
#: The commands a step needs from the host when only the stubs stand in for the
#: rest.
_HOST_TOOLS = ("bash", "env", "mkdir", "rm")

#: The stand-ins for every system command a step calls. Each records its argv and
#: environment first; ``STUB_*`` variables steer what it answers.
_STUBS = {
    "timeout": 'while [ "${1#-}" != "$1" ]; do shift; done\nshift\nexec "$@"\n',
    "systemctl": (
        'case "$1" in\n'
        '  --version) printf "systemd %s (%s.1)\\n+PAM\\n" "$STUB_SYSTEMD" '
        '"$STUB_SYSTEMD" ;;\n'
        '  show) printf "%s\\n" "${STUB_UNIT_GROUP-mongod}" ;;\n'
        '  is-active) exit "${STUB_ACTIVE_RC:-0}" ;;\n'
        "esac\n"
    ),
    "systemd-run": (
        'tries=$(( $(cat "$STUB_CAPTURE/probes" 2>/dev/null || echo 0) + 1 ))\n'
        'printf "%s" "$tries" > "$STUB_CAPTURE/probes"\n'
        '[ "$tries" -gt "${STUB_PROBE_FAILS:-0}" ] || exit 1\n'
        'printf "%s\\n" "${STUB_PROBE_OUTPUT-ok}"\nexit "${STUB_PROBE_RC:-0}"\n'
    ),
    "systemd-creds": (
        'case "$1" in\n'
        '  encrypt) cat > "${!#}" ;;\n'
        '  decrypt) [ -z "${STUB_DECRYPT_FAILS:-}" ] && cat -- "$3" ;;\n'
        "esac\n"
    ),
    "install": (
        'if [ "$1" != "-d" ]; then\n'
        '  args=("$@")\n'
        '  cp -- "${args[-2]}" "$STUB_CAPTURE/$(basename -- "${args[-1]}")"\n'
        "fi\n"
    ),
    "dpkg-query": (
        '[ -n "${STUB_INSTALLED:-}" ] || exit 1\n'
        'case "$*" in\n'
        "  *Status-Abbrev*) printf '%s' \"${STUB_DPKG_STATUS:-ii }\" ;;\n"
        "  *Version*) printf '%s-1.noble' \"$STUB_INSTALLED\" ;;\n"
        "esac\n"
    ),
    "apt-cache": (
        '[ -n "${STUB_NO_CANDIDATE:-}" ] && exit 0\n'
        "printf ' percona-backup-mongodb | 2.17.10-1.noble | http://repo Packages\\n'\n"
        "printf ' percona-backup-mongodb | 2.17.0-1.noble | http://repo Packages\\n'\n"
    ),
    "rpm": (
        '[ -n "${STUB_INSTALLED:-}" ] || exit 1\n'
        'case "$*" in *--qf*) printf "%s" "$STUB_INSTALLED" ;; esac\n'
    ),
    "dnf": 'case "$*" in *list*) [ -z "${STUB_NO_CANDIDATE:-}" ] ;; esac\n',
    "mongosh": (
        'printf "%s" "$OM_QUERY_URI" > "$STUB_CAPTURE/mongosh-uri"\n'
        'printf "%s" "$HOME" > "$STUB_CAPTURE/mongosh-home"\n'
        "query=${!#}\n"
        'cp --preserve=mode -- "$query" "$STUB_CAPTURE/${query##*/}"\n'
        'printf "Connecting to: %s\\n" "$OM_QUERY_URI"\n'
        'printf "MongoServerError: bad auth %s\\n" "$OM_QUERY_URI" >&2\n'
        'if [ -n "${STUB_MONGOSH_WRITES:-}" ]; then\n'
        '  printf "%s\\n" "$STUB_MONGOSH_WRITES" > "$OM_QUERY_OUT"\n'
        "fi\n"
        'exit "${STUB_MONGOSH_RC:-0}"\n'
    ),
    "pbm": (
        'if [ "$*" = "config --force-resync" ]; then\n'
        '  printf "%s\\n" "${STUB_RESYNC_OUTPUT-}"\n'
        '  exit "${STUB_RESYNC_RC:-0}"\n'
        "fi\n"
        'cat > "$STUB_CAPTURE/pbm-stdin"\n'
        'printf "%s\\n" "${STUB_PBM_OUTPUT-}"\n'
        'printf "Error: %s\\n" "$(<"$STUB_CAPTURE/pbm-stdin")" >&2\n'
        'exit "${STUB_PBM_RC:-0}"\n'
    ),
    "apt-get": "",
    "dpkg": "",
    "dnf-noop": "",
    "percona-release": "",
    "curl": "",
    "sleep": "",
    "stat": 'printf "%s\\n" "${STUB_FS_TYPE:-tmpfs}"\n',
    "mktemp": 'mkdir -m 700 -- "$STUB_WORK"\nprintf "%s\\n" "$STUB_WORK"\n',
}


@dataclass(frozen=True, slots=True)
class StepRun:
    """Carry what one real run of a step script left behind.

    :param returncode: The script's exit status.
    :param stdout: The script's stdout.
    :param stderr: The script's stderr.
    :param argv: Every stubbed command's argv, one line each.
    :param environments: Each stubbed command's environment, by command name.
    :param capture: Where the ``install``, ``systemd-creds`` and ``mongosh`` stubs put
        what they received.
    :param script: The script's path, which the script removes.
    """

    returncode: int
    stdout: str
    stderr: str
    argv: str
    environments: dict[str, str]
    capture: Path
    script: Path


def run_step(
    tmp_path: Path,
    body: str,
    *,
    secret: SecretStr | None = None,
    env: Mapping[str, str] | None = None,
    omit: Collection[str] = (),
    **stub_env: str,
) -> StepRun:
    """Run one step's rendered script against the stubs, with ``/etc`` moved.

    :param tmp_path: The test's temporary directory.
    :param body: The step body.
    :param secret: The secret the runner hands the script, if any.
    :param env: More variables, built by a helper; ``PATH`` replaces the default.
    :param omit: Stubs to leave out.
    :param stub_env: ``STUB_*`` variables steering the stubs.
    :return: What the run left behind.
    """
    root, stubs, capture, logs = (tmp_path / n for n in ("root", "bin", "cap", "log"))
    for directory in (root / "etc", stubs, capture, logs):
        directory.mkdir(parents=True, exist_ok=True)
    for name, stub in _STUBS.items():
        if name in omit:
            continue
        path = stubs / name
        path.write_text(
            "#!/bin/bash\n"
            'printf "%s\\n" "${0##*/} $*" >> "$STUB_LOGS/argv"\n'
            'env > "$STUB_LOGS/env.${0##*/}.$$"\n' + stub,
            encoding="utf-8",
        )
        path.chmod(0o755)
    script = tmp_path / "step.sh"
    rendered = render_script(["bash", "-c", body], timeout_s=_TIMEOUT_S, secret=secret)
    script.write_text(rendered.replace("/etc/", f"{root}/etc/"), encoding="utf-8")
    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "STUB_LOGS": str(logs),
        "STUB_CAPTURE": str(capture),
        "STUB_SYSTEMD": "255",
        "STUB_WORK": str(tmp_path / "work"),
        **(env or {}),
        **stub_env,
    }
    result = subprocess.run(
        ["bash", str(script)], env=env, capture_output=True, text=True, check=False
    )
    argv_log = logs / "argv"
    return StepRun(
        returncode=result.returncode,
        stdout=result.stdout,
        stderr=result.stderr,
        argv=argv_log.read_text(encoding="utf-8") if argv_log.exists() else "",
        environments={
            path.name: path.read_text(encoding="utf-8") for path in logs.glob("env.*")
        },
        capture=capture,
        script=script,
    )


def secret_forms() -> list[str]:
    """Return every spelling of a secret a leak could take.

    :return: The password as sent, percent-encoded, the whole connection string, the
        configuration's storage keys and the whole configuration.
    """
    return [_PASSWORD, _ENCODED, _URI, KEY_ID, SECRET_KEY, CONFIG_DOCUMENT]


def step_secret(body: str) -> SecretStr | None:
    """Return the secret the runner hands a body, when the body reads one.

    :param body: The step body.
    :return: The configuration for the configure step, the connection string for
        the install step, else ``None``.
    """
    if CREDENTIAL_VAR not in body:
        return None
    if body == apply_body():
        return SecretStr(CONFIG_DOCUMENT)
    return connection_uri(SecretStr(_PASSWORD), _PORT)


def install_body(os_: OperatingSystem = OperatingSystem.UBUNTU) -> str:
    """Render the install step's body for the test release.

    :param os_: The member's OS.
    :return: The body.
    """
    return build_install_script(nonce=_NONCE, os_=os_, pbm_version=_RELEASE)


def apply_body() -> str:
    """Render the configure step's body.

    :return: The body.
    """
    return build_config_apply_script(nonce=_NONCE)


def store_connection(
    tmp_path: Path, form: ConnectionFileForm, text: str | None = None
) -> None:
    """Store the connection string where the install puts it in one form.

    :param tmp_path: The test's temporary directory.
    :param form: The form; the stubbed ``systemd-creds`` stores it unencrypted.
    :param text: The file's text, when not the string as the install writes it.
    """
    path = tmp_path / "root" / CONNECTION_FILE_PATHS[form].lstrip("/")
    path.parent.mkdir(parents=True)
    path.write_text(text or f"mongodb-uri: '{_URI}'\n", encoding="utf-8")


def without_mongosh(tmp_path: Path) -> dict[str, str]:
    """Return a ``PATH`` holding the stubs and the host tools a step needs, no more.

    :param tmp_path: The test's temporary directory.
    :return: The ``PATH`` variable, for a run that leaves the ``mongosh`` stub out.
    """
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in _HOST_TOOLS:
        found = shutil.which(name)
        assert found is not None, name
        (tools / name).symlink_to(found)
    return {"PATH": f"{tmp_path / 'bin'}:{tools}"}


def every_body() -> list[str]:
    """Render every step's body, on every OS.

    :return: The bodies.
    """
    return [
        *(install_body(os_) for os_ in OperatingSystem),
        *(build_uninstall_script(nonce=_NONCE, os_=os_) for os_ in OperatingSystem),
        build_agents_script(nonce=_NONCE),
        apply_body(),
    ]


class TestConnectionUri:
    """Assert the agent's connection string has the one shape PBM needs."""

    def test_the_password_is_encoded_whole(self) -> None:
        """Percent-encode every reserved character of the password."""
        uri = connection_uri(SecretStr(_PASSWORD), _PORT).get_secret_value()

        assert uri == _URI
        assert urlsplit(uri).password == _ENCODED

    def test_no_database_and_no_direct_connection(self) -> None:
        """Name no database, which would narrow a restore, and no direct connection."""
        parts = urlsplit(connection_uri(SecretStr(_PASSWORD), _PORT).get_secret_value())

        assert parts.path == "/"
        assert parts.query == "authSource=admin"
        assert parts.hostname == "localhost"
        assert parts.port == _PORT

    def test_the_string_stays_masked(self) -> None:
        """Return the string as a secret, so it never prints."""
        uri = connection_uri(SecretStr(_PASSWORD), _PORT)

        assert _ENCODED not in str(uri)
        assert _ENCODED not in repr(uri)


class TestEveryStep:
    """Assert the rules every step's script keeps."""

    @pytest.mark.parametrize("body", every_body())
    def test_the_body_carries_no_secret(self, body: str) -> None:
        """Build every body without the password: only the runner's variable reads it."""
        assert not any(form in body for form in secret_forms())

    @pytest.mark.parametrize("body", every_body())
    def test_strict_mode_traps_and_self_delete(self, body: str) -> None:
        """Run under strict mode, clean the private directory on every exit, self-delete."""
        script = render_script(["bash", "-c", body], timeout_s=_TIMEOUT_S)
        lines = script.splitlines()

        assert lines[:2] == ["#!/bin/bash", "set -euo pipefail"]
        assert 'rm -f -- "$0"' in lines
        assert "umask 077" in lines
        assert "tmpfs=/run" in lines
        assert "trap 'rm -rf -- \"$work\"' EXIT" in lines
        assert "trap 'exit 1' HUP INT TERM" in lines
        assert "set -x" not in script

    @pytest.mark.parametrize(
        ("step_kind", "body"),
        [
            (BackupStepKind.PBM_INSTALL_MEMBER, install_body()),
            (
                BackupStepKind.PBM_UNINSTALL_MEMBER,
                build_uninstall_script(nonce=_NONCE, os_=OperatingSystem.UBUNTU),
            ),
            (BackupStepKind.PBM_AGENTS, build_agents_script(nonce=_NONCE)),
            (BackupStepKind.PBM_CONFIG_APPLY, apply_body()),
        ],
        ids=["install", "uninstall", "agents", "apply"],
    )
    def test_temporary_files_live_on_the_run_tmpfs_and_go(
        self, tmp_path: Path, step_kind: BackupStepKind, body: str
    ) -> None:
        """Make the private directory under ``/run`` and remove it when the step ends."""
        run = run_step(tmp_path, body, secret=step_secret(body))

        assert "mktemp -d -p /run" in run.argv.splitlines()
        assert read_outcome(step_kind, _NONCE, run.stdout) is not None
        assert not (tmp_path / "work").exists()

    @pytest.mark.parametrize("body", every_body())
    def test_a_member_without_a_run_tmpfs_fails_closed(
        self, tmp_path: Path, body: str
    ) -> None:
        """Report the missing tmpfs and stop before writing or running anything."""
        run = run_step(
            tmp_path, body, secret=step_secret(body), STUB_FS_TYPE="ext2/ext3"
        )

        assert run.returncode != 0
        assert f"{REPORT_PREFIX}:{_NONCE}:no_tmpfs" in run.stdout.splitlines()
        assert [line.split()[0] for line in run.argv.splitlines()] == [
            "timeout",
            "stat",
        ]
        assert not (tmp_path / "work").exists()
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.result.detail == (
            "the member has no tmpfs at /run for the step's temporary files"
        )

    @pytest.mark.parametrize("body", every_body())
    def test_the_script_parses(self, body: str) -> None:
        """Parse every rendered script under ``bash -n``."""
        script = render_script(["bash", "-c", body], timeout_s=_TIMEOUT_S)

        subprocess.run(["bash", "-n"], input=script, text=True, check=True)

    @pytest.mark.skipif(
        shutil.which("shellcheck") is None, reason="shellcheck is not installed"
    )
    @pytest.mark.parametrize("body", every_body())
    def test_the_script_passes_shellcheck(self, body: str) -> None:
        """Pass ``shellcheck`` with no finding, the secret's assignment included."""
        script = render_script(
            ["bash", "-c", body],
            timeout_s=_TIMEOUT_S,
            secret=step_secret(body),
        )

        subprocess.run(
            ["shellcheck", "-s", "bash", "-"], input=script, text=True, check=True
        )


class TestInstallScript:
    """Assert what the install step's body says, before it runs."""

    @pytest.mark.parametrize("os_", list(OperatingSystem))
    def test_the_secret_variable_only_feeds_a_printf_builtin(
        self, os_: OperatingSystem
    ) -> None:
        """Expand the connection string only as an argument of the ``printf`` builtin."""
        lines = [
            line for line in install_body(os_).splitlines() if CREDENTIAL_VAR in line
        ]

        assert len(lines) == len(ConnectionFileForm)
        assert all(
            line.startswith(f'printf "mongodb-uri: \'%s\'\\n" "${CREDENTIAL_VAR}"')
            for line in lines
        )

    def test_the_release_is_pinned(self) -> None:
        """Install exactly the requested release."""
        assert f"want={_RELEASE}\n" in install_body()

    def test_the_repository_is_enabled_not_set_up(self) -> None:
        """Enable PBM's repository without turning off the host's other ones."""
        body = install_body()

        assert "percona-release enable pbm release" in body
        assert "percona-release setup" not in body


class TestInstallRun:
    """Run the install step for real against stubbed system commands."""

    @pytest.mark.parametrize(("form", "release"), _FORM_RELEASES)
    @pytest.mark.parametrize("os_", list(OperatingSystem))
    def test_the_systemd_release_picks_the_form(
        self,
        tmp_path: Path,
        os_: OperatingSystem,
        form: ConnectionFileForm,
        release: int,
    ) -> None:
        """Store the string in the form the release supports and report it."""
        run = run_step(
            tmp_path,
            install_body(os_),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD=str(release),
        )

        assert run.returncode == 0
        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        result, summary, _ = outcome
        assert result.kind is StepResultKind.OK
        assert summary == PbmInstallResult(form=form, path=CONNECTION_FILE_PATHS[form])
        stored = run.capture / Path(CONNECTION_FILE_PATHS[form]).name
        assert stored.read_text(encoding="utf-8") == f"mongodb-uri: '{_URI}'\n"

    @pytest.mark.parametrize(("form", "release"), _FORM_RELEASES)
    def test_the_drop_in_points_the_agent_at_the_string(
        self, tmp_path: Path, form: ConnectionFileForm, release: int
    ) -> None:
        """Unset the package's URI, load the credential, and start the agent with it.

        The admin's storage key file is loaded only if it exists.
        """
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD=str(release),
        )

        path = f"{tmp_path}/root{CONNECTION_FILE_PATHS[form]}"
        lines = (
            (run.capture / DROP_IN_PATH.name).read_text(encoding="utf-8").split("\n")
        )
        assert lines[:3] == [
            "[Service]",
            "UnsetEnvironment=PBM_MONGODB_URI",
            f"EnvironmentFile=-{tmp_path}/root/etc/pbm-agent/storage.env",
        ]
        assert lines[-3:] == [
            "ExecStart=",
            "ExecStart=/usr/bin/pbm-agent -f "
            + (
                path
                if form is ConnectionFileForm.GROUP_FILE
                else "/run/credentials/pbm-agent.service/pbm_connection.yaml"
            ),
            "",
        ]
        credential = {
            ConnectionFileForm.ENCRYPTED: [
                f"LoadCredentialEncrypted=pbm_connection.yaml:{path}",
                "PrivateMounts=yes",
            ],
            ConnectionFileForm.LOAD_CREDENTIAL: [
                f"LoadCredential=pbm_connection.yaml:{path}"
            ],
            ConnectionFileForm.GROUP_FILE: [],
        }
        assert lines[3:-3] == credential[form]
        assert not (tmp_path / "root" / "etc" / "pbm-agent" / "storage.env").exists()

    @pytest.mark.parametrize(("form", "release"), _FORM_RELEASES)
    def test_no_process_sees_the_secret(
        self, tmp_path: Path, form: ConnectionFileForm, release: int
    ) -> None:
        """Keep the string out of every command's argv and environment."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD=str(release),
        )

        assert run.returncode == 0, form
        assert "systemctl restart pbm-agent.service" in run.argv
        texts = [run.argv, run.stdout, *run.environments.values()]
        assert not any(leak in text for text in texts for leak in secret_forms())
        assert not run.script.exists()

    @pytest.mark.parametrize("release", [255, 250, 247])
    @pytest.mark.parametrize(
        "probe",
        [{"STUB_PROBE_RC": "1"}, {"STUB_PROBE_OUTPUT": ""}],
        ids=["probe-fails", "credential-missing"],
    )
    def test_a_host_that_cannot_load_credentials_is_blocked(
        self, tmp_path: Path, release: int, probe: dict[str, str]
    ) -> None:
        """Stop before any change after three failed tries, never using a weaker form."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            env=probe,
            STUB_SYSTEMD=str(release),
        )

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_credentials"]
        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert outcome.result.detail == (
            "systemd on the member cannot load a unit's credentials"
        )
        calls = run.argv.splitlines()
        probes = [call for call in calls if call.startswith("systemd-run ")]
        assert probes == [calls[-1]] * _PROBE_TRIES
        assert calls.count("sleep 5") == _PROBE_TRIES - 1
        assert not any(call.startswith(("percona-release", "rm ")) for call in calls)
        assert list(run.capture.iterdir()) == [run.capture / "probes"]

    def test_a_probe_that_loads_on_a_later_try_proceeds(self, tmp_path: Path) -> None:
        """Retry a failed probe and keep the encrypted form once a try reads it back."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_PROBE_FAILS="2",
        )

        assert run.returncode == 0
        probes = [c for c in run.argv.splitlines() if c.startswith("systemd-run ")]
        assert len(probes) == _PROBE_TRIES
        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        form = ConnectionFileForm.ENCRYPTED
        assert outcome.summary == PbmInstallResult(
            form=form, path=CONNECTION_FILE_PATHS[form]
        )

    @pytest.mark.parametrize(
        ("release", "probed"), [(255, True), (247, True), (246, False), (239, False)]
    )
    def test_the_credential_probe_runs_from_systemd_247(
        self, tmp_path: Path, release: int, *, probed: bool
    ) -> None:
        """Probe credentials only where systemd has them."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD=str(release),
        )

        assert run.returncode == 0
        assert ("systemd-run " in run.argv) is probed

    def test_the_credential_probe_is_fixed_and_bounded(self, tmp_path: Path) -> None:
        """Load only the fixed probe value, under a timeout, in a collected unit."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
        )

        probe = (
            "systemd-run --quiet --wait --pipe --collect -p RuntimeMaxSec=30 "
            "-p SetCredential=om-probe:ok "
            '/bin/sh -c cat "$CREDENTIALS_DIRECTORY/om-probe"'
        )
        calls = run.argv.splitlines()
        assert f"timeout 30 {probe}" in calls
        assert probe in calls
        probe_env = next(
            text for name, text in run.environments.items() if "systemd-run" in name
        )
        assert not any(leak in probe_env for leak in secret_forms())
        assert CREDENTIAL_VAR not in probe_env

    def test_the_group_file_is_readable_by_the_agent_group_only(
        self, tmp_path: Path
    ) -> None:
        """Give the plain file to root, readable by the unit's group, and no one else."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD="245",
            STUB_UNIT_GROUP="pbmgroup",
        )

        path = Path(
            f"{tmp_path}/root{CONNECTION_FILE_PATHS[ConnectionFileForm.GROUP_FILE]}"
        )
        calls = run.argv.splitlines()
        assert f"install -d -m 0750 -o root -g pbmgroup {path.parent}" in calls
        assert any(
            call.startswith("install -m 0640 -o root -g pbmgroup ")
            and call.endswith(f"/connection {path}")
            for call in calls
        )

    def test_a_newer_installed_release_is_not_downgraded(self, tmp_path: Path) -> None:
        """Refuse to replace a newer PBM, touching neither package nor agent."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_INSTALLED="2.18.0",
        )

        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert outcome.reason is HostStepReason.DOWNGRADE
        assert f"{REPORT_PREFIX}:{_NONCE}:downgrade:2.18.0" in run.stdout.splitlines()
        assert " install percona-backup-mongodb" not in run.argv
        assert "systemctl restart" not in run.argv

    @pytest.mark.parametrize("status", ["ii ", "hi "], ids=["installed", "held"])
    def test_the_installed_release_is_kept(self, tmp_path: Path, status: str) -> None:
        """Leave the package alone when the release is already installed."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_INSTALLED=_RELEASE,
            STUB_DPKG_STATUS=status,
        )

        assert run.returncode == 0
        assert " install percona-backup-mongodb" not in run.argv

    def test_a_package_left_as_configuration_files_is_installed(
        self, tmp_path: Path
    ) -> None:
        """Install over a package dpkg keeps only the configuration files of."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_INSTALLED=_RELEASE,
            STUB_DPKG_STATUS="rc ",
        )

        assert run.returncode == 0
        assert " install percona-backup-mongodb" in run.argv

    def test_the_exact_ubuntu_candidate_is_installed(self, tmp_path: Path) -> None:
        """Pick the candidate of the release itself, not one sharing its prefix."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
        )

        assert "install percona-backup-mongodb=2.17.0-1.noble" in run.argv

    @pytest.mark.parametrize("os_", list(OperatingSystem))
    def test_a_missing_release_is_reported(
        self, tmp_path: Path, os_: OperatingSystem
    ) -> None:
        """Report a release the repository lacks, installing nothing."""
        run = run_step(
            tmp_path,
            install_body(os_),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_NO_CANDIDATE="1",
        )

        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert "no package" in (outcome.result.detail or "")
        assert "systemctl restart" not in run.argv

    def test_an_agent_that_does_not_start_is_reported(self, tmp_path: Path) -> None:
        """Report an agent that never becomes active."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_ACTIVE_RC="3",
        )

        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert "active" in (outcome.result.detail or "")


class TestAgentEnvironmentFiles:
    """Keep the package environment files in step with the host probe's."""

    def test_the_probe_reads_the_files_the_packages_install(self) -> None:
        """Name the same files as the probe, which keeps its own list."""
        assert {str(path) for path in _AGENT_ENVIRONMENT_FILES.values()} == set(
            probe.PBM_PACKAGE_ENV_FILES
        )


class TestUninstallRun:
    """Run the uninstall step for real against stubbed system commands."""

    @pytest.mark.parametrize(
        ("os_", "removal"),
        [
            (OperatingSystem.UBUNTU, "-qq -y purge percona-backup-mongodb"),
            (OperatingSystem.ROCKY, "dnf remove -y percona-backup-mongodb"),
        ],
    )
    def test_everything_the_install_wrote_is_removed(
        self, tmp_path: Path, os_: OperatingSystem, removal: str
    ) -> None:
        """Stop the agent, remove the drop-in, every connection file and the package."""
        written = [str(DROP_IN_PATH), *CONNECTION_FILE_PATHS.values()]
        for path in written:
            target = tmp_path / "root" / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("x", encoding="utf-8")

        run = run_step(
            tmp_path, build_uninstall_script(nonce=_NONCE, os_=os_), STUB_INSTALLED="1"
        )

        assert run.returncode == 0
        assert f"{REPORT_PREFIX}:{_NONCE}:uninstalled" in run.stdout.splitlines()
        assert "systemctl disable --now pbm-agent.service" in run.argv
        assert removal in run.argv
        assert not any((tmp_path / "root" / p.lstrip("/")).exists() for p in written)
        assert not (tmp_path / "root" / str(DROP_IN_PATH.parent).lstrip("/")).exists()

    @pytest.mark.parametrize("os_", list(OperatingSystem))
    def test_an_admin_storage_key_file_stays(
        self, tmp_path: Path, os_: OperatingSystem
    ) -> None:
        """Leave the admin's storage key file and its directory as they were."""
        directory = tmp_path / "root" / "etc" / "pbm-agent"
        directory.mkdir(parents=True)
        connection = directory / "pbm_connection.yaml"
        connection.write_text("x", encoding="utf-8")
        keys = directory / "storage.env"
        keys.write_text("AWS_SECRET_ACCESS_KEY=k\n", encoding="utf-8")
        keys.chmod(_PRIVATE_FILE)

        run = run_step(
            tmp_path, build_uninstall_script(nonce=_NONCE, os_=os_), STUB_INSTALLED="1"
        )

        assert run.returncode == 0
        assert not connection.exists()
        assert keys.read_text(encoding="utf-8") == "AWS_SECRET_ACCESS_KEY=k\n"
        assert stat.S_IMODE(keys.stat().st_mode) == _PRIVATE_FILE

    @pytest.mark.parametrize(
        ("os_", "environment_file"),
        [
            (OperatingSystem.UBUNTU, "/etc/default/pbm-agent"),
            (OperatingSystem.ROCKY, "/etc/sysconfig/pbm-agent"),
        ],
    )
    def test_the_agent_environment_file_goes_with_the_package(
        self, tmp_path: Path, os_: OperatingSystem, environment_file: str
    ) -> None:
        """Remove the environment file the package leaves, with the package gone too."""
        target = tmp_path / "root" / environment_file.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('PBM_MONGODB_URI=""\n', encoding="utf-8")

        run = run_step(tmp_path, build_uninstall_script(nonce=_NONCE, os_=os_))

        assert run.returncode == 0
        assert not target.exists()

    def test_a_package_left_as_configuration_files_is_purged(
        self, tmp_path: Path
    ) -> None:
        """Purge a package an earlier removal left in dpkg's configuration-files state."""
        run = run_step(
            tmp_path,
            build_uninstall_script(nonce=_NONCE, os_=OperatingSystem.UBUNTU),
            STUB_INSTALLED="1",
            STUB_DPKG_STATUS="rc ",
        )

        assert run.returncode == 0
        assert "-qq -y purge percona-backup-mongodb" in run.argv

    def test_an_absent_install_is_success(self, tmp_path: Path) -> None:
        """Converge on a member with nothing to remove."""
        run = run_step(
            tmp_path,
            build_uninstall_script(nonce=_NONCE, os_=OperatingSystem.UBUNTU),
        )

        assert run.returncode == 0
        outcome = read_outcome(BackupStepKind.PBM_UNINSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert "purge" not in run.argv
        assert "remove" not in run.argv


class TestAgentsRun:
    """Run the agents step for real against a stubbed ``mongosh``."""

    @pytest.mark.parametrize("form", list(ConnectionFileForm))
    def test_mongosh_reads_with_the_agent_string(
        self, tmp_path: Path, form: ConnectionFileForm
    ) -> None:
        """Hand ``mongosh`` the stored string and print the line its query wrote."""
        store_connection(tmp_path, form)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            STUB_MONGOSH_WRITES=AGENTS_UNCONFIGURED,
        )

        assert run.returncode == 0
        assert (run.capture / "mongosh-uri").read_text(encoding="utf-8") == _URI
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert isinstance(outcome.summary, PbmAgentsResult)
        assert [agent.node for agent in outcome.summary.agents] == [
            "localhost:27018",
            "localhost:27017",
            "localhost:27019",
        ]

    def test_only_mongosh_sees_the_string_and_never_on_a_command_line(
        self, tmp_path: Path
    ) -> None:
        """Pass the string to ``mongosh`` alone, through its environment, never argv."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            STUB_MONGOSH_WRITES=AGENTS_UNCONFIGURED,
        )

        assert "mongosh " in run.argv
        assert not any(leak in run.argv for leak in secret_forms())
        assert not any(leak in run.stderr for leak in secret_forms())
        holding = {name for name, text in run.environments.items() if _URI in text}
        assert len(holding) == 1
        assert holding.pop().startswith("env.mongosh.")

    def test_the_query_file_is_private_and_holds_no_secret(
        self, tmp_path: Path
    ) -> None:
        """Write the query ``0600`` in the private directory, with no secret in it."""
        store_connection(tmp_path, ConnectionFileForm.GROUP_FILE)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            STUB_MONGOSH_WRITES=AGENTS_UNCONFIGURED,
        )

        query = run.capture / "agents.js"
        assert stat.S_IMODE(query.stat().st_mode) == _PRIVATE_FILE
        text = query.read_text(encoding="utf-8")
        assert not any(leak in text for leak in secret_forms())
        assert 'setReadPref("secondaryPreferred")' in text
        work = tmp_path / "work"
        assert f"mongosh --nodb --quiet --norc --file {work}/agents.js" in (
            run.argv.splitlines()
        )
        home = (run.capture / "mongosh-home").read_text(encoding="utf-8")
        assert home == str(work)
        assert not work.exists()

    def test_what_mongosh_prints_is_discarded(self, tmp_path: Path) -> None:
        """Print only the reports and the query's line, never ``mongosh``'s output."""
        store_connection(tmp_path, ConnectionFileForm.LOAD_CREDENTIAL)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            STUB_MONGOSH_WRITES=AGENTS_UNCONFIGURED,
        )

        assert run.stdout.splitlines() == [
            f"{REPORT_PREFIX}:{_NONCE}:agents_begin",
            AGENTS_UNCONFIGURED,
            f"{REPORT_PREFIX}:{_NONCE}:agents_end",
        ]
        assert not any(leak in run.stderr for leak in secret_forms())

    @pytest.mark.parametrize(
        "stub_env",
        [{"STUB_MONGOSH_RC": "1", "STUB_MONGOSH_WRITES": AGENTS_UNCONFIGURED}, {}],
        ids=["mongosh-failed", "nothing-written"],
    )
    def test_a_read_that_did_not_finish_is_reported(
        self, tmp_path: Path, stub_env: dict[str, str]
    ) -> None:
        """Report a failed or empty read without anything ``mongosh`` printed."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(tmp_path, build_agents_script(nonce=_NONCE), env=stub_env)

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:agents_unread"]
        assert not any(leak in run.stderr for leak in secret_forms())
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED

    def test_a_member_without_the_string_is_reported(self, tmp_path: Path) -> None:
        """Report a member PMM stored no connection string on, running no ``mongosh``."""
        run = run_step(tmp_path, build_agents_script(nonce=_NONCE))

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_connection"]
        assert "mongosh " not in run.argv

    @pytest.mark.parametrize(
        ("text", "stub_env"),
        [
            (None, {"STUB_DECRYPT_FAILS": "1"}),
            ("mongodb://elsewhere\n", {}),
            ("mongodb-uri: ''\n", {}),
        ],
        ids=["undecryptable", "not-pmm-form", "empty"],
    )
    def test_a_string_that_cannot_be_read_is_reported(
        self, tmp_path: Path, text: str | None, stub_env: dict[str, str]
    ) -> None:
        """Report a stored string it cannot decrypt or parse, running no ``mongosh``."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED, text)

        run = run_step(tmp_path, build_agents_script(nonce=_NONCE), env=stub_env)

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_connection"]
        assert "mongosh " not in run.argv

    def test_a_member_without_mongosh_is_blocked(self, tmp_path: Path) -> None:
        """Report a member with no ``mongosh`` before reading the string."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            env=without_mongosh(tmp_path),
            omit={"mongosh"},
        )

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_mongosh"]
        assert "systemd-creds" not in run.argv
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED


class TestConfigApplyScript:
    """Assert what the configure step's body says, before it runs."""

    def test_the_document_only_feeds_a_printf_builtin(self) -> None:
        """Expand the document only to match the mask and as the ``printf`` argument."""
        lines = [line for line in apply_body().splitlines() if CREDENTIAL_VAR in line]

        assert lines == [
            f"case ${CREDENTIAL_VAR} in *'\"***\"'*) report masked_value; exit 1;; esac",
            (
                f"if ! printf '%s' \"${CREDENTIAL_VAR}\" | PBM_MONGODB_URI=$uri "
                'pbm config --file - >"$work/apply.out" 2>&1; then'
            ),
        ]

    def test_each_pbm_alone_gets_the_string(self) -> None:
        """Set the connection string for each ``pbm`` process alone, never exported."""
        body = apply_body()

        assert body.count("PBM_MONGODB_URI=") == body.count(
            "PBM_MONGODB_URI=$uri pbm config "
        )
        assert body.count("PBM_MONGODB_URI=") == len(("--file", "--force-resync"))
        assert "export" not in body

    @pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
    @pytest.mark.parametrize(
        ("uri", "connected"),
        [
            (
                _URI,
                f"{_URI}&directConnection=false&readPreference=primary",
            ),
            (
                "mongodb://localhost:27018/",
                (
                    "mongodb://localhost:27018/?directConnection=false"
                    "&readPreference=primary"
                ),
            ),
        ],
        ids=["stored", "no-options"],
    )
    def test_the_resync_count_reads_the_primary(
        self, tmp_path: Path, uri: str, connected: str
    ) -> None:
        """Connect the resync query to the replica set's primary, not the member alone.

        ``node`` runs the query against a stand-in ``Mongo`` that records its string.
        """
        query = tmp_path / "resync.js"
        query.write_text(_RESYNC_QUERY, encoding="utf-8")
        stand_in = (
            "globalThis.Mongo = function (uri) {"
            ' require("fs").writeFileSync(process.env.OM_TEST_SEEN, uri);'
            " this.getDB = () => ({getCollection: () => ({countDocuments: () => 0})});"
            "};"
            f" require({json.dumps(str(query))});"
        )
        seen = tmp_path / "seen"

        subprocess.run(
            ["node", "-e", stand_in],
            env={
                "PATH": os.environ["PATH"],
                "OM_QUERY_URI": uri,
                "OM_QUERY_SINCE": "0",
                "OM_QUERY_OUT": str(tmp_path / "count"),
                "OM_TEST_SEEN": str(seen),
            },
            check=True,
        )

        assert seen.read_text(encoding="utf-8") == connected
        assert (tmp_path / "count").read_text(encoding="utf-8") == "0\n"


def _pbm_commands(run: StepRun) -> list[str]:
    """Return the ``pbm`` commands a run ran, in order.

    :param run: The run.
    :return: Each ``pbm`` command's argv line.
    """
    return [line for line in run.argv.splitlines() if line.startswith("pbm ")]


class TestConfigApplyRun:
    """Run the configure step for real against a stubbed ``pbm`` and ``mongosh``.

    The stubbed ``mongosh`` writes what ``STUB_MONGOSH_WRITES`` holds as the count
    of resyncs sent since the step started.
    """

    @pytest.mark.parametrize("form", list(ConnectionFileForm))
    def test_pbm_takes_the_document_on_its_stdin(
        self, tmp_path: Path, form: ConnectionFileForm
    ) -> None:
        """Pipe the document whole into ``pbm config --file -`` and report it applied."""
        store_connection(tmp_path, form)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="1",
        )

        assert run.returncode == 0
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:applied"]
        stdin = (run.capture / "pbm-stdin").read_text(encoding="utf-8")
        assert stdin == CONFIG_DOCUMENT
        assert _pbm_commands(run) == ["pbm config --file -"]
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert outcome.reason is None

    @pytest.mark.parametrize(
        ("sent", "commands"),
        [
            ("0", ["pbm config --file -", "pbm config --force-resync"]),
            ("1", ["pbm config --file -"]),
            ("2", ["pbm config --file -"]),
        ],
        ids=["storage-unchanged", "storage-changed", "two-sent"],
    )
    def test_a_resync_is_forced_only_when_pbm_sent_none(
        self, tmp_path: Path, sent: str, commands: list[str]
    ) -> None:
        """Force a resync after a document that left the storage as it was, only then."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES=sent,
        )

        assert run.returncode == 0
        assert _pbm_commands(run) == commands
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:applied"]

    def test_the_resync_count_runs_after_pbm_from_the_step_start(
        self, tmp_path: Path
    ) -> None:
        """Count after ``pbm`` ran, from the step's start time in seconds."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
        before = int(time.time())

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="1",
        )

        mongosh_env = next(
            text for name, text in run.environments.items() if "mongosh" in name
        )
        since = dict(
            line.split("=", 1) for line in mongosh_env.splitlines() if "=" in line
        )["OM_QUERY_SINCE"]
        assert before <= int(since) <= int(time.time())
        argv = run.argv.splitlines()
        assert argv.index("pbm config --file -") < next(
            index for index, line in enumerate(argv) if line.startswith("mongosh ")
        )

    def test_no_process_sees_the_document_and_only_pbm_and_mongosh_the_string(
        self, tmp_path: Path
    ) -> None:
        """Keep the document off every argv and environment, the string off all but three."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="0",
        )

        assert "pbm config --force-resync" in run.argv
        texts = [run.argv, run.stdout, *run.environments.values()]
        document_forms = (KEY_ID, SECRET_KEY, CONFIG_DOCUMENT)
        assert not any(leak in text for text in texts for leak in document_forms)
        assert not any(leak in run.argv for leak in secret_forms())
        assert not any(leak in run.stderr for leak in secret_forms())
        holding = sorted(
            name.split(".")[1]
            for name, text in run.environments.items()
            if _URI in text
        )
        assert holding == ["mongosh", "pbm", "pbm"]
        assert not run.script.exists()

    def test_the_resync_query_file_is_private_and_holds_no_secret(
        self, tmp_path: Path
    ) -> None:
        """Write the query ``0600`` in the private directory, with no secret in it."""
        store_connection(tmp_path, ConnectionFileForm.GROUP_FILE)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="1",
        )

        query = run.capture / "resync.js"
        assert stat.S_IMODE(query.stat().st_mode) == _PRIVATE_FILE
        text = query.read_text(encoding="utf-8")
        assert not any(leak in text for leak in secret_forms())
        work = tmp_path / "work"
        assert f"mongosh --nodb --quiet --norc --file {work}/resync.js" in (
            run.argv.splitlines()
        )
        assert (run.capture / "mongosh-home").read_text(encoding="utf-8") == str(work)
        assert not work.exists()

    @pytest.mark.parametrize("returncode", ["0", "1"])
    def test_what_pbm_and_mongosh_print_is_discarded(
        self, tmp_path: Path, returncode: str
    ) -> None:
        """Print only the report, never what ``pbm`` printed, which may quote a key."""
        store_connection(tmp_path, ConnectionFileForm.LOAD_CREDENTIAL)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_PBM_OUTPUT=f"secret-access-key: {SECRET_KEY}",
            STUB_MONGOSH_WRITES="0",
            STUB_RESYNC_RC=returncode,
            STUB_RESYNC_OUTPUT=f"Error: check read access: {SECRET_KEY}",
        )

        assert "pbm config --force-resync" in run.argv
        assert len(run.stdout.splitlines()) == 1
        assert not any(leak in run.stdout for leak in secret_forms())
        assert not any(leak in run.stderr for leak in secret_forms())
        assert not (tmp_path / "work").exists()

    @pytest.mark.parametrize(
        ("printed", "report", "reason", "detail"),
        [
            (
                (
                    "Error: another operation in progress, Snapshot backup/6789abcd "
                    "[rs0/node01:27017]"
                ),
                "pbm_busy",
                HostStepReason.PBM_BUSY,
                (
                    "PBM was running another operation and refused the configuration "
                    "or the storage resync after it"
                ),
            ),
            (
                (
                    "Error: parse config: yaml: unmarshal errors: field secret-key "
                    f"{SECRET_KEY} not found"
                ),
                "config_refused",
                HostStepReason.CONFIG_REFUSED,
                "PBM refused the configuration",
            ),
            (
                "",
                "config_refused",
                HostStepReason.CONFIG_REFUSED,
                "PBM refused the configuration",
            ),
        ],
        ids=["busy", "parse-error", "silent"],
    )
    def test_a_refusal_is_reported_by_its_reason(
        self,
        tmp_path: Path,
        printed: str,
        report: str,
        reason: HostStepReason,
        detail: str,
    ) -> None:
        """Tell a lock held by another PBM operation from any other refusal."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_PBM_RC="1",
            STUB_PBM_OUTPUT=printed,
        )

        assert run.returncode == 1
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:{report}"]
        assert "mongosh " not in run.argv
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason
        assert outcome.result.detail == detail

    @pytest.mark.parametrize(
        ("printed", "report", "reason"),
        [
            (
                (
                    "Error: another operation in progress, Snapshot backup/6789abcd "
                    "[rs0/node01:27017]"
                ),
                "pbm_busy",
                HostStepReason.PBM_BUSY,
            ),
            (
                "Error: resync: send command: connection refused",
                "resync_refused",
                HostStepReason.RESYNC_REFUSED,
            ),
        ],
        ids=["busy", "refused"],
    )
    def test_a_refused_resync_is_reported_by_its_reason(
        self, tmp_path: Path, printed: str, report: str, reason: HostStepReason
    ) -> None:
        """Fail a step whose configuration PBM took when PBM refused the resync."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="0",
            STUB_RESYNC_RC="1",
            STUB_RESYNC_OUTPUT=printed,
        )

        assert run.returncode == 1
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:{report}"]
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason

    @pytest.mark.parametrize(
        "stub_env",
        [
            {"STUB_MONGOSH_RC": "1", "STUB_MONGOSH_WRITES": "0"},
            {},
            {"STUB_MONGOSH_WRITES": "MongoServerError"},
        ],
        ids=["mongosh-failed", "nothing-written", "not-a-count"],
    )
    def test_an_unread_resync_count_forces_no_resync(
        self, tmp_path: Path, stub_env: dict[str, str]
    ) -> None:
        """Fail the step, and run no second ``pbm``, when the count did not read."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path, apply_body(), secret=SecretStr(CONFIG_DOCUMENT), env=stub_env
        )

        assert run.returncode == 1
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:resync_unknown"]
        assert _pbm_commands(run) == ["pbm config --file -"]
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is HostStepReason.RESYNC_UNKNOWN

    def test_a_member_without_mongosh_is_blocked_before_pbm(
        self, tmp_path: Path
    ) -> None:
        """Report a member with no ``mongosh`` before ``pbm`` changes anything."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            env=without_mongosh(tmp_path),
            omit={"mongosh"},
        )

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_mongosh"]
        assert "pbm " not in run.argv
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED

    def test_a_masked_document_never_reaches_pbm(self, tmp_path: Path) -> None:
        """Refuse a document holding ``"***"`` before ``pbm`` runs."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
        masked = CONFIG_DOCUMENT.replace(SECRET_KEY, "***")

        run = run_step(tmp_path, apply_body(), secret=SecretStr(masked))

        assert run.returncode != 0
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:masked_value"]
        assert "pbm " not in run.argv
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.reason is HostStepReason.MASKED_VALUE
        assert outcome.result.detail == (
            "the configuration held a masked value and was not applied"
        )

    def test_a_member_without_the_string_is_reported(self, tmp_path: Path) -> None:
        """Report a member PMM stored no connection string on, running no ``pbm``."""
        run = run_step(tmp_path, apply_body(), secret=SecretStr(CONFIG_DOCUMENT))

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_connection"]
        assert "pbm " not in run.argv

    def test_the_leak_checks_see_what_pbm_prints_on_stderr(
        self, tmp_path: Path
    ) -> None:
        """Show the stderr the leak checks read holds what an unredirected ``pbm`` prints.

        The stubbed ``pbm`` echoes its stdin to stderr, so the checks above that find
        no secret there would fail on a body that let its output through.
        """
        body = f"printf '%s' \"${CREDENTIAL_VAR}\" | pbm config --file -\n"

        run = run_step(tmp_path, body, secret=SecretStr(CONFIG_DOCUMENT))

        assert SECRET_KEY in run.stderr
