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

"""Assert PackagesInstallStrategy plans the same steps and builds OS-correct actions."""

import base64
import json
import os
import re
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from uuid import UUID

import pytest
import yaml

from app.extensions.apps.om_bootstrap.dispatch import build_step_script
from app.extensions.apps.om_bootstrap.strategies import packages
from app.extensions.apps.om_bootstrap.strategies.packages import (
    _mongosh_eval_command,
    _RecordEntry,
    _with_loopback,
    CONFIG_PATH,
    KEY_FILE_PATH,
    OWNERSHIP_MARKER_PATH,
    PackagesInstallStrategy,
    PERCONA_RELEASE_RPM_URL,
    PID_FILE_PATH,
    RUN_RECORD_PATH,
)
from app.extensions.apps.om_bootstrap.strategy import (
    BootstrapSpec,
    CREATE_ADMIN_USER_STEP,
    HostBootstrapState,
    InstallMethod,
    InstallStrategy,
    MemberConfig,
    OperatingSystem,
    StepAction,
    StepRecord,
    StepStatus,
)
from app.extensions.apps.shared.om.task_failure import describe_task_failure
from app.tasks.execution.executors.nomad.steps import NomadStep
from app.tasks.models import TaskLogType
from tests.app.extensions.apps.om_bootstrap.factories import BootstrapSpecFactory
from tests.conftest import require_gnu


def _rs_initiate_config(action: StepAction) -> dict:
    """Extract the ``rs.initiate({...})`` config object from a built shell command."""
    raw = action.command[-1]
    match = re.search(r"rs\.initiate\((\{.*\})\)", raw)
    assert match is not None, raw
    return json.loads(match.group(1))


SUPPORTED_OSES = [OperatingSystem.UBUNTU, OperatingSystem.ROCKY]

RUN_ID = UUID("11111111-1111-4111-8111-111111111111")
OTHER_RUN_ID = UUID("22222222-2222-4222-8222-222222222222")

#: How rollback asks apt to remove a package, without apt's own autoremove.
APT_REMOVE = "apt-get remove -y --purge -o APT::Get::AutomaticRemove=false"


def _spec(
    os_: OperatingSystem,
    run_id: UUID | None = RUN_ID,
    member_configs: dict[str, MemberConfig] | None = None,
) -> BootstrapSpec:
    return BootstrapSpecFactory.build(
        os=os_,
        run_id=run_id,
        bind_ip="0.0.0.0",
        member_configs=member_configs or {},
    )


#: Derived from the strategy itself, so the parametrized build tests below cover
#: exactly what the strategy plans; the plan tests pin the lists' contents.
STEP_NAMES = PackagesInstallStrategy().plan_steps(_spec(OperatingSystem.UBUNTU))
RUN_STEP_NAMES = PackagesInstallStrategy().plan_run_steps(_spec(OperatingSystem.UBUNTU))
ROLLBACK_STEP_NAMES = PackagesInstallStrategy().plan_rollback_steps(
    _spec(OperatingSystem.UBUNTU)
)
FINALIZE_STEP_NAMES = PackagesInstallStrategy().plan_finalize_steps(
    _spec(OperatingSystem.UBUNTU)
)

#: Every per-host step's own required ``params``, so a single parametrized test
#: can build every step without hand-listing which ones need what.
_STEP_PARAMS: dict[str, dict[str, str]] = {
    "distribute_keyfile": {"key_file_content": "test-keyfile-content"},
}

_SH = shutil.which("sh") or "/bin/sh"
#: Seconds a test waits for a step's shell to start; only a failing run gets near it.
_STEP_START_TIMEOUT = 10

#: What ``apt-get -s install percona-server-mongodb`` prints: new packages, an upgraded
#: one with its old version in brackets, and another architecture's package.
_APT_DRY_RUN = """\
NOTE: This is only a simulation!
Reading package lists...
Inst libpopt0 (1.19+dfsg-1ubuntu0.1 Ubuntu:24.04/noble-updates [amd64])
Inst logrotate (3.21.0-2build1 Ubuntu:24.04/noble [amd64])
Inst libsasl2-2 [2.1.28+dfsg1-5ubuntu3.1] (2.1.28+dfsg1-5ubuntu3.2 Ubuntu:24.04 [amd64])
Inst libc6:i386 (2.39-0ubuntu8 Ubuntu:24.04/noble [i386])
Inst percona-server-mongodb (7.0.48-25.noble percona:1.0/stable [amd64])
Conf libpopt0 (1.19+dfsg-1ubuntu0.1 Ubuntu:24.04/noble-updates [amd64])
Conf percona-server-mongodb (7.0.48-25.noble percona:1.0/stable [amd64])
"""

#: What ``dnf install --assumeno percona-server-mongodb`` prints on stdout: a name too
#: long for its column on a line of its own, epochs, an obsoleted package and an upgrade.
_DNF_DRY_RUN = """\
Last metadata expiration check: 0:05:41 ago on Sat Dec 12 19:40:46 2026.
Dependencies resolved.
================================================================================
 Package                        Arch    Version          Repository        Size
================================================================================
Installing:
 percona-server-mongodb         x86_64  7.0.48-25.el9    psmdb-70-release 8.2 k
Installing dependencies:
 percona-server-mongodb-mongos  x86_64  7.0.48-25.el9    psmdb-70-release  25 M
 NetworkManager-config-connectivity-redhat
                                noarch  1:1.54.4-3.el9   appstream         15 k
 perl-Time-HiRes                x86_64  4:1.9764-462.el9 appstream         57 k
     replacing  perl-Time-HiRes-compat.x86_64 1.9-1.el9
Upgrading:
 openssl                        x86_64  1:3.0.7-28.el9   baseos           1.2 M
Installing weak dependencies:
 zstd                           x86_64  1.5.1-2.el9      baseos           546 k

Transaction Summary
================================================================================
Install  5 Packages
Upgrade  1 Package
"""

#: What a plan of :data:`_DNF_DRY_RUN` adds, by the names ``rpm -qa`` gives them.
_DNF_PLANNED = [
    "percona-server-mongodb-7.0.48-25.el9.x86_64",
    "percona-server-mongodb-mongos-7.0.48-25.el9.x86_64",
    "NetworkManager-config-connectivity-redhat-1.54.4-3.el9.noarch",
    "perl-Time-HiRes-1.9764-462.el9.x86_64",
    "zstd-1.5.1-2.el9.x86_64",
]

#: What ``dnf install --assumeno`` prints for ``percona-release``'s .rpm on stdout.
_DNF_RELEASE_DRY_RUN = """\
percona-release-latest.noarch.rpm               216 kB/s |  29 kB     00:00
Dependencies resolved.
================================================================================
 Package               Arch        Version        Repository              Size
================================================================================
Installing:
 percona-release       noarch      1.0-34         @commandline            29 k

Transaction Summary
================================================================================
Install  1 Package
"""

_REFUSED = "MongoNetworkError: connect ECONNREFUSED 127.0.0.1:27017"
#: Which ping the stand-in mongod first answers in the readiness-wait tests.
_ANSWERS_ON = 3


def _body(command: list[str]) -> str:
    """Return the shell body of an ``["sh", "-c", body]`` action."""
    assert command[:2] == ["sh", "-c"]
    return command[2]


def _run_step(
    action: StepAction, tmp_path: Path, bin_dir: Path
) -> subprocess.CompletedProcess[str]:
    """Run a step the way a host does: as its dispatch script, under ``set -eu``.

    The script re-executes itself through ``timeout`` and ``sh``, so both are added
    to ``bin_dir``.

    :param action: The step's action.
    :param tmp_path: The test's scratch directory, where the script is written.
    :param bin_dir: The directory of tools the step can run, and all of ``PATH``.
        A ``df`` linked from the host has to be GNU's, for ``--output=avail``;
        a stand-in script written there runs anywhere.
    :return: The finished script.
    """
    for tool in ("sh", "timeout"):
        if not (bin_dir / tool).exists():
            real = shutil.which(tool)
            assert real is not None
            (bin_dir / tool).symlink_to(real)
    real_df = bin_dir / "df"
    if real_df.is_symlink():
        require_gnu(str(real_df))
    script = tmp_path / "step.sh"
    script.write_text(build_step_script(action))
    return subprocess.run(
        [_SH, str(script)],
        capture_output=True,
        text=True,
        env={"PATH": str(bin_dir)},
        check=False,
    )


def _scratch_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the run's record, marker, repository and service output paths at scratch ones.

    The service output directory, ``service`` under ``tmp_path``, is there already.

    :param tmp_path: The test's scratch directory.
    :param monkeypatch: Patches the module's fixed paths.
    :return: The scratch repository directory, for every OS.
    """
    sources = tmp_path / "sources"
    sources.mkdir()
    (tmp_path / "service").mkdir()
    monkeypatch.setattr(
        packages,
        "SERVICE_OUTPUT_DIRS",
        dict.fromkeys(SUPPORTED_OSES, str(tmp_path / "service")),
    )
    monkeypatch.setattr(packages, "RUN_RECORD_PATH", str(tmp_path / "record"))
    monkeypatch.setattr(
        packages, "OWNERSHIP_MARKER_PATH", str(tmp_path / "mongod.om-bootstrap")
    )
    monkeypatch.setattr(
        packages,
        "PERCONA_REPOSITORY_DIRS",
        dict.fromkeys(SUPPORTED_OSES, str(sources)),
    )
    return sources


@pytest.fixture
def scratch_record(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point :data:`RUN_RECORD_PATH`, where every mongosh call keeps its home, at a scratch one.

    :param tmp_path: The test's scratch directory, where ``record`` stands in.
    :param monkeypatch: Patches the module's record path.
    :return: The scratch record, not created yet.
    """
    record = tmp_path / "record"
    monkeypatch.setattr(packages, "RUN_RECORD_PATH", str(record))
    return record


def _claim_host(
    tmp_path: Path,
    os_: OperatingSystem,
    data_path: Path,
    getent: str = "exit 2",
    *,
    listing_exit: int = 0,
    percona_release: str | None = None,
) -> Path:
    """Run ``configure_repository`` on a scratch host :func:`_scratch_host` set up.

    The host has no ``percona-release`` unless ``percona_release`` gives it one, and no
    ``mongod`` account unless ``getent`` prints one. A ``log`` under ``tmp_path`` that
    is a link is left as it is.

    :param tmp_path: The test's scratch directory.
    :param os_: The host's OS.
    :param data_path: The run's data path; the log goes in ``log`` under ``tmp_path``.
    :param getent: The body of the fake ``getent``.
    :param listing_exit: What the package listing, ``dpkg-query``'s or ``rpm``'s, exits
        with after printing; any value but 0 makes the step's failure, not its success,
        the expected outcome.
    :param percona_release: The dpkg status of the host's own ``percona-release``, such
        as ``hi`` for a held one; on Rocky any value makes ``rpm -qa`` list it.
    :return: The record the step left.
    """
    if not (tmp_path / "log").is_symlink():
        (tmp_path / "log").mkdir(exist_ok=True)
    spec = _spec(os_).model_copy(
        update={
            "data_path": str(data_path),
            "log_path": str(tmp_path / "log" / "mongod.log"),
        }
    )
    action = PackagesInstallStrategy().build_step(
        "configure_repository", "node00", spec
    )
    bin_dir = _recording_bin(
        tmp_path,
        ["curl", "dpkg", "dnf", "percona-release"],
        real=("mkdir", "dirname", "grep", "cp", "mktemp", "stat"),
    )
    dpkg_release, rpm_release = (
        ("", "")
        if percona_release is None
        else (
            f"{percona_release}  percona-release percona-release\\n",
            "percona-release-1.0-34.noarch\\n",
        )
    )
    for tool, script in {
        "dpkg-query": "printf 'ii  curl curl\\nrc  gone gone\\nii  libc6 libc6:i386\\n"
        f"ii  logrotate logrotate\\nhi  held held\\n{dpkg_release}'"
        f"\nexit {listing_exit}",
        "rpm": (
            "printf 'curl-7.76.1-26.el9.x86_64\\ngpg-pubkey-350d275d-6279464b\\n"
            f"{rpm_release}'\nexit {listing_exit}"
        ),
        "getent": getent,
    }.items():
        (bin_dir / tool).write_text(f"#!/bin/sh\n{script}\n")
        (bin_dir / tool).chmod(0o755)

    result = _run_step(action, tmp_path, bin_dir)

    assert (result.returncode == 0) == (listing_exit == 0), result.stderr
    return tmp_path / "record"


class TestPackagesInstallStrategyIsAnInstallStrategy:
    """Pin the structural-protocol contract, not just the concrete class."""

    def test_satisfies_the_protocol(self) -> None:
        """Accept this class wherever a caller programs against InstallStrategy."""
        assert isinstance(PackagesInstallStrategy(), InstallStrategy)


class TestPlanSteps:
    """Assert the step list is fixed and OS-independent for phase 1."""

    @pytest.mark.parametrize("os_", SUPPORTED_OSES)
    def test_returns_the_fixed_step_names_regardless_of_os(
        self, os_: OperatingSystem
    ) -> None:
        """Give Ubuntu and Rocky the same step names; only build_step branches on OS."""
        assert PackagesInstallStrategy().plan_steps(_spec(os_)) == [
            "pre_check",
            "configure_repository",
            "install_package",
            "distribute_keyfile",
            "configure_mongod",
            "start_service",
            "verify",
        ]


class TestBuildStep:
    """Assert build_step produces the right command per step and per OS."""

    @pytest.mark.parametrize("os_", SUPPORTED_OSES)
    @pytest.mark.parametrize("step_name", STEP_NAMES)
    def test_every_planned_step_builds_a_runnable_action(
        self, step_name: str, os_: OperatingSystem
    ) -> None:
        """Build a non-empty command with a real timeout for every planned name."""
        action = PackagesInstallStrategy().build_step(
            step_name, "node00", _spec(os_), params=_STEP_PARAMS.get(step_name)
        )

        assert action.command
        assert all(action.command)
        assert action.timeout_s > 0

    def test_unknown_step_name_raises(self) -> None:
        """Reject a name outside plan_steps' list: a programming error, not a no-op."""
        with pytest.raises(ValueError, match="not a PackagesInstallStrategy step"):
            PackagesInstallStrategy().build_step(
                "rs_initiate", "node00", _spec(OperatingSystem.UBUNTU)
            )

    def test_configure_repository_uses_apt_on_ubuntu(self) -> None:
        """Install percona-release's .deb via dpkg on Ubuntu."""
        action = PackagesInstallStrategy().build_step(
            "configure_repository", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "percona-release_latest.generic_all.deb" in command
        assert "dpkg -i" in command
        assert "psmdb-80" in command

    @pytest.mark.parametrize("setup_exit", [0, 1])
    def test_configure_repository_removes_the_downloaded_deb(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, setup_exit: int
    ) -> None:
        """Remove percona-release's .deb when the step exits, failed or not.

        No rollback step looks for it.
        """
        _scratch_host(tmp_path, monkeypatch)
        (tmp_path / "record").mkdir()
        (tmp_path / "record" / "planned").write_text("")
        (tmp_path / "mongod.om-bootstrap").write_text(f"{RUN_ID}\n")
        action = PackagesInstallStrategy().build_step(
            "configure_repository", "node00", _spec(OperatingSystem.UBUNTU)
        )
        bin_dir = _recording_bin(tmp_path, ["curl", "dpkg"], real=("mktemp",))
        setup = bin_dir / "percona-release"
        setup.write_text(f"#!/bin/sh\nexit {setup_exit}\n")
        setup.chmod(0o755)
        scratch = tmp_path / "tmp"
        scratch.mkdir()

        result = subprocess.run(
            [_SH, "-euc", _body(action.command)],
            env={"PATH": str(bin_dir), "TMPDIR": str(scratch)},
            check=False,
        )

        assert result.returncode == setup_exit
        assert (tmp_path / "record" / "planned").read_text() == "percona-release\n"
        curl, dpkg = (tmp_path / "calls.log").read_text().splitlines()
        deb = dpkg.removeprefix("dpkg -i ")
        assert Path(deb).parent == scratch
        assert curl.startswith(f"curl -fsSL -o {deb} https://")
        assert list(scratch.iterdir()) == []

    def test_configure_repository_removes_the_deb_when_killed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Remove percona-release's .deb when the step is killed, as on its timeout.

        ``timeout`` signals the step's whole process group, and sh runs no EXIT trap
        when a signal kills it.
        """
        _scratch_host(tmp_path, monkeypatch)
        (tmp_path / "record").mkdir()
        (tmp_path / "record" / "planned").write_text("")
        (tmp_path / "mongod.om-bootstrap").write_text(f"{RUN_ID}\n")
        action = PackagesInstallStrategy().build_step(
            "configure_repository", "node00", _spec(OperatingSystem.UBUNTU)
        )
        bin_dir = _recording_bin(tmp_path, ["dpkg"], real=("mktemp", "sleep"))
        curl = bin_dir / "curl"
        started = tmp_path / "curl-started"
        curl.write_text(f"#!/bin/sh\n: > {shlex.quote(str(started))}\nexec sleep 30\n")
        curl.chmod(0o755)
        scratch = tmp_path / "tmp"
        scratch.mkdir()
        step = subprocess.Popen(
            [_SH, "-euc", _body(action.command)],
            env={"PATH": str(bin_dir), "TMPDIR": str(scratch)},
            start_new_session=True,
        )
        try:
            # mktemp creates the file before the shell has its name, so wait for curl.
            deadline = time.monotonic() + _STEP_START_TIMEOUT
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert started.exists()
            assert any(scratch.iterdir())

            os.killpg(step.pid, signal.SIGTERM)

            assert step.wait(timeout=10) == 128 + signal.SIGTERM
        finally:
            if step.poll() is None:
                os.killpg(step.pid, signal.SIGKILL)
                step.wait()
        assert list(scratch.iterdir()) == []

    def test_configure_repository_uses_dnf_on_rocky(self) -> None:
        """Install percona-release's .rpm via dnf on Rocky."""
        action = PackagesInstallStrategy().build_step(
            "configure_repository", "node00", _spec(OperatingSystem.ROCKY)
        )

        command = " ".join(action.command)
        assert PERCONA_RELEASE_RPM_URL in command
        assert "dnf install" in command
        assert "psmdb-80" in command

    def test_configure_repository_quotes_the_channel(self) -> None:
        """Pass the channel to the shell quoted, whatever the version string held."""
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={"mongodb_version": "8.0;touch /tmp/x"}
        )

        action = PackagesInstallStrategy().build_step(
            "configure_repository", "node00", spec
        )

        assert "percona-release setup -y 'psmdb-80;touch /tmp/x'" in _body(
            action.command
        )

    def test_configure_repository_accepts_a_full_patch_version(self) -> None:
        """Select the channel by major.minor only, not the full patch version.

        Exactly like the request field's own "only the major version selects
        the install source" comment (TriggerHostBootstrapRequest.mongodb_version)
        promises: a full patch version like "7.0.14" must not leak into the
        channel name. Confirmed against a live host: this used to produce the
        nonexistent channel "psmdb-7014" and configure_repository failed with
        "Specified repository does not exist".
        """
        spec = BootstrapSpec(
            install_method=InstallMethod.PACKAGES,
            os=OperatingSystem.ROCKY,
            mongodb_version="7.0.14",
            replica_set_name="rs-test",
            run_id=RUN_ID,
            data_path="/var/lib/mongo",
            log_path="/var/log/mongodb/mongod.log",
            port=27017,
            bind_ip="0.0.0.0",
            hosts=["node00"],
        )
        action = PackagesInstallStrategy().build_step(
            "configure_repository", "node00", spec
        )

        command = " ".join(action.command)
        assert "psmdb-70" in command
        assert "psmdb-7014" not in command

    def test_install_package_uses_apt_get_on_ubuntu(self) -> None:
        """Install the package through apt-get, not dnf, on Ubuntu."""
        action = PackagesInstallStrategy().build_step(
            "install_package", "node00", _spec(OperatingSystem.UBUNTU)
        )

        assert (
            "apt-get install -y -o Dir::Cache::Archives=/var/cache/om-bootstrap"
            " percona-server-mongodb"
        ) in " ".join(action.command)

    @pytest.mark.parametrize("os_", SUPPORTED_OSES)
    def test_configure_repository_claims_the_host_before_changing_it(
        self, os_: OperatingSystem
    ) -> None:
        """Record the host, then claim it, before percona-release runs."""
        action = PackagesInstallStrategy().build_step(
            "configure_repository", "node00", _spec(os_)
        )

        body = _body(action.command)
        claim = f"printf '%s\\n' {RUN_ID} > {OWNERSHIP_MARKER_PATH}"
        assert body.index(f"> {RUN_RECORD_PATH}/created") < body.index(claim)
        assert body.index(claim) < body.index("percona-release setup")

    def test_configure_repository_requires_a_run_id(self) -> None:
        """Refuse to write an ownership marker no run's rollback could match."""
        with pytest.raises(
            ValueError, match=re.escape("configure_repository requires spec.run_id")
        ):
            PackagesInstallStrategy().build_step(
                "configure_repository", "node00", _spec(OperatingSystem.UBUNTU, None)
            )

    @pytest.mark.parametrize(
        ("os_", "packages_before", "config_files", "planned"),
        [
            (
                OperatingSystem.UBUNTU,
                ["curl", "libc6:i386", "logrotate", "held"],
                ["gone"],
                ["percona-release"],
            ),
            (
                OperatingSystem.ROCKY,
                ["curl-7.76.1-26.el9.x86_64", "gpg-pubkey-350d275d-6279464b"],
                None,
                [],
            ),
        ],
        ids=["ubuntu", "rocky"],
    )
    def test_configure_repository_records_what_the_host_has(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        os_: OperatingSystem,
        packages_before: list[str],
        config_files: list[str] | None,
        planned: list[str],
    ) -> None:
        """Record what the run will add, where it will add it, the packages the host has and the repository files it may change.

        On Ubuntu ``percona-release`` is planned by name, and the packages dpkg keeps only
        the configuration files of are recorded apart; on Rocky the fake dry run plans
        nothing.
        """
        sources = _scratch_host(tmp_path, monkeypatch)
        (sources / "percona-pmm3-client-release.list").write_text("deb pmm3\n")
        (sources / "ubuntu.list").write_text("deb ubuntu\n")

        record = _claim_host(tmp_path, os_, tmp_path / "data" / "db")

        assert (record / "created").read_text().splitlines() == [
            "package percona-release",
            f"directory {tmp_path / 'data'}",
            f"file {tmp_path / 'log' / 'mongod.log'}",
            "user mongod",
            "group mongod",
        ]
        parent, log_directory = tmp_path.stat(), (tmp_path / "log").stat()
        assert (record / "parents").read_text().splitlines() == [
            f"{parent.st_dev}:{parent.st_ino} {tmp_path / 'data'}",
            (
                f"{log_directory.st_dev}:{log_directory.st_ino}"
                f" {tmp_path / 'log' / 'mongod.log'}"
            ),
        ]
        assert (record / "packages").read_text().splitlines() == packages_before
        remnants = record / "config-files"
        assert (
            remnants.read_text().splitlines() if remnants.exists() else None
        ) == config_files
        assert (record / "planned").read_text().splitlines() == planned
        saved = list((record / "repositories").iterdir())
        assert [path.name for path in saved] == ["percona-pmm3-client-release.list"]
        assert saved[0].read_text() == "deb pmm3\n"
        assert (record / "mongod-group").read_text() == ""
        assert (tmp_path / "mongod.om-bootstrap").read_text() == f"{RUN_ID}\n"

    @pytest.mark.parametrize("os_", SUPPORTED_OSES)
    def test_configure_repository_records_a_missing_service_output_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, os_: OperatingSystem
    ) -> None:
        """Record the service's output directory when the host lacks it, whatever the log path."""
        _scratch_host(tmp_path, monkeypatch)
        (tmp_path / "service").rmdir()

        record = _claim_host(tmp_path, os_, tmp_path / "data")

        assert f"directory {tmp_path / 'service'}" in (
            (record / "created").read_text().splitlines()
        )

    def test_configure_repository_records_the_host_s_own_mongod_group(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Keep the ``mongod`` group the host had, which deleting the user deletes."""
        _scratch_host(tmp_path, monkeypatch)

        record = _claim_host(
            tmp_path,
            OperatingSystem.ROCKY,
            tmp_path / "data",
            getent="[ \"$1\" = group ] || exit 2\nprintf 'mongod:x:990:alice\\n'",
        )

        created = (record / "created").read_text().splitlines()
        assert "user mongod" in created
        assert "group mongod" not in created
        assert (record / "mongod-group").read_text() == "mongod:x:990:alice\n"

    def test_configure_repository_records_where_the_data_directory_resolves(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Record the volume a data path the host already had links to."""
        _scratch_host(tmp_path, monkeypatch)
        volume = tmp_path / "volume"
        volume.mkdir()
        (tmp_path / "data").symlink_to(volume)

        record = _claim_host(tmp_path, OperatingSystem.UBUNTU, tmp_path / "data")

        identity = volume.stat()
        assert (record / "data-directory").read_text() == (
            f"{volume.resolve()}\n{identity.st_dev}:{identity.st_ino}\n"
        )

    @pytest.mark.parametrize("below", ["", "db"], ids=["the-path", "below-it"])
    def test_configure_repository_counts_a_dangling_link_as_there(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, below: str
    ) -> None:
        """Leave a link to a volume not mounted yet, and what is below it, out of the record."""
        _scratch_host(tmp_path, monkeypatch)
        link = tmp_path / "data"
        link.symlink_to(tmp_path / "volume")
        data = link / below if below else link

        record = _claim_host(tmp_path, OperatingSystem.UBUNTU, data)

        created = (record / "created").read_text().splitlines()
        assert "user mongod" in created
        assert not [line for line in created if line.startswith("directory ")]
        assert not (record / "data-directory").exists()
        assert link.is_symlink()

    @pytest.mark.parametrize("os_", SUPPORTED_OSES)
    def test_configure_repository_fails_on_a_package_listing_that_fails(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, os_: OperatingSystem
    ) -> None:
        """Leave an earlier run's record and marker, and change nothing, when the package listing fails."""
        _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        (record / "repositories").mkdir(parents=True)
        (record / "created").write_text("directory /srv/earlier\n")
        marker = tmp_path / "mongod.om-bootstrap"
        marker.write_text(f"{OTHER_RUN_ID}\n")

        _claim_host(tmp_path, os_, tmp_path / "data", listing_exit=2)

        assert (record / "created").read_text() == "directory /srv/earlier\n"
        assert marker.read_text() == f"{OTHER_RUN_ID}\n"
        assert not (tmp_path / "calls.log").exists()

    @pytest.mark.parametrize(
        ("os_", "status", "recorded"),
        [
            (OperatingSystem.UBUNTU, "ii", False),
            (OperatingSystem.UBUNTU, "hi", False),
            (OperatingSystem.UBUNTU, "rc", True),
            (OperatingSystem.ROCKY, "ii", False),
        ],
        ids=["installed", "held", "config-files-only", "rocky"],
    )
    def test_configure_repository_keeps_the_host_s_own_percona_release(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        os_: OperatingSystem,
        status: str,
        *,
        recorded: bool,
    ) -> None:
        """Leave a ``percona-release`` the host has installed, held or not, out of the record."""
        _scratch_host(tmp_path, monkeypatch)

        record = _claim_host(tmp_path, os_, tmp_path / "data", percona_release=status)

        created = (record / "created").read_text().splitlines()
        assert ("package percona-release" in created) is recorded

    def test_configure_repository_records_no_log_file_below_a_dangling_link(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Leave the log out of the record when its directory links to a volume not mounted yet."""
        _scratch_host(tmp_path, monkeypatch)
        (tmp_path / "log").symlink_to(tmp_path / "log-volume")

        record = _claim_host(tmp_path, OperatingSystem.UBUNTU, tmp_path / "data")

        created = (record / "created").read_text().splitlines()
        assert f"directory {tmp_path / 'data'}" in created
        assert not [line for line in created if "log" in line]

    def test_configure_repository_replaces_another_run_s_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Record the host afresh when the marker names an earlier run."""
        _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        (record / "repositories").mkdir(parents=True)
        (record / "created").write_text(f"directory {tmp_path / 'stale'}\n")
        (record / "repositories" / "percona-stale.list").write_text("deb stale\n")
        (tmp_path / "mongod.om-bootstrap").write_text(f"{OTHER_RUN_ID}\n")
        (tmp_path / "data").mkdir()

        _claim_host(tmp_path, OperatingSystem.ROCKY, tmp_path / "data")

        assert (record / "created").read_text().splitlines() == [
            "package percona-release",
            f"file {tmp_path / 'log' / 'mongod.log'}",
            "user mongod",
            "group mongod",
        ]
        assert list((record / "repositories").iterdir()) == []
        assert (tmp_path / "mongod.om-bootstrap").read_text() == f"{RUN_ID}\n"

    def test_a_retried_configure_repository_keeps_the_first_record(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Keep the record of the host as it was before the run's first attempt."""
        sources = _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        (record / "repositories").mkdir(parents=True)
        (record / "created").write_text("package percona-release\n")
        (record / "planned").write_text("")
        (tmp_path / "mongod.om-bootstrap").write_text(f"{RUN_ID}\n")
        (sources / "percona-psmdb-80-release.list").write_text("deb psmdb\n")
        action = PackagesInstallStrategy().build_step(
            "configure_repository", "node00", _spec(OperatingSystem.ROCKY)
        )
        bin_dir = _recording_bin(tmp_path, ["dnf", "percona-release"])

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == 0, result.stderr
        assert (record / "created").read_text() == "package percona-release\n"
        assert list((record / "repositories").iterdir()) == []
        assert (tmp_path / "mongod.om-bootstrap").read_text() == f"{RUN_ID}\n"

    @pytest.mark.parametrize("apt_exit", [0, 100])
    def test_install_package_deletes_its_downloads_once_installed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        apt_exit: int,
    ) -> None:
        """Delete the .debs apt downloaded once the install succeeds, not before.

        After a failure the retry reuses them, and ``purge_package`` deletes them.
        """
        downloads = tmp_path / "debs"
        _scratch_host(tmp_path, monkeypatch)
        (tmp_path / "record").mkdir()
        monkeypatch.setattr(packages, "APT_DOWNLOAD_PATH", str(downloads))
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={"data_path": str(tmp_path / "data")}
        )
        action = PackagesInstallStrategy().build_step("install_package", "node00", spec)
        bin_dir = _recording_bin(tmp_path, ["apt-get"], real=("mkdir",))
        apt = bin_dir / "apt-get"
        apt.write_text(
            '#!/bin/sh\n[ "$1" != -s ] || exit 0\n'
            f": > {shlex.quote(str(downloads / 'mongod.deb'))}\nexit {apt_exit}\n"
        )

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == apt_exit, result.stderr
        assert downloads.exists() is (apt_exit != 0)

    @pytest.mark.parametrize(
        ("os_", "step_name", "dry_run", "earlier", "planned", "calls"),
        [
            (
                OperatingSystem.UBUNTU,
                "install_package",
                _APT_DRY_RUN,
                ["earlier"],
                ["libpopt0", "logrotate", "libc6:i386", "percona-server-mongodb"],
                [
                    "apt-get -s install percona-server-mongodb",
                    (
                        "apt-get install -y -o Dir::Cache::Archives={debs}"
                        " percona-server-mongodb"
                    ),
                ],
            ),
            (
                OperatingSystem.ROCKY,
                "install_package",
                _DNF_DRY_RUN,
                ["earlier"],
                _DNF_PLANNED,
                [
                    "dnf install --assumeno --color=never -d 2 percona-server-mongodb",
                    "dnf install -y percona-server-mongodb",
                ],
            ),
            (
                OperatingSystem.ROCKY,
                "install_package",
                _DNF_DRY_RUN,
                ["openssl-3.0.7-27.el9.x86_64"],
                [*_DNF_PLANNED[:4], "openssl-3.0.7-28.el9.x86_64", _DNF_PLANNED[4]],
                [
                    "dnf install --assumeno --color=never -d 2 percona-server-mongodb",
                    "dnf install -y percona-server-mongodb",
                ],
            ),
            (
                OperatingSystem.ROCKY,
                "configure_repository",
                _DNF_RELEASE_DRY_RUN,
                ["earlier"],
                ["percona-release-1.0-34.noarch"],
                [
                    f"dnf install --assumeno --color=never -d 2 {PERCONA_RELEASE_RPM_URL}",
                    f"dnf install -y {PERCONA_RELEASE_RPM_URL}",
                ],
            ),
        ],
        ids=["ubuntu", "rocky", "rocky-upgrade", "rocky-percona-release"],
    )
    def test_records_what_the_install_plans_before_it_starts(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        os_: OperatingSystem,
        step_name: str,
        dry_run: str,
        earlier: list[str],
        planned: list[str],
        calls: list[str],
    ) -> None:
        """Add the packages the dry run would install to the plan, on disk before the install starts.

        On Rocky an upgrade goes there only of a package the plan names already, as one
        an earlier attempt installed. The install then fails, as on a host where it was
        killed, and the plan stays. An attempt adds to what an earlier one planned.
        """
        _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        record.mkdir()
        (record / "planned").write_text("".join(f"{line}\n" for line in earlier))
        (tmp_path / "mongod.om-bootstrap").write_text(f"{RUN_ID}\n")
        monkeypatch.setattr(packages, "APT_DOWNLOAD_PATH", str(tmp_path / "debs"))
        tool = calls[0].split()[0]
        on_install = tmp_path / "planned-on-install"
        bin_dir = _recording_bin(tmp_path, [], real=("mkdir", "grep"))
        (bin_dir / tool).write_text(
            f'#!/bin/sh\necho "{tool} $*" >> {shlex.quote(str(tmp_path / "calls.log"))}\n'
            f'case " $* " in *" -s "*) printf %s {shlex.quote(dry_run)}; exit 0 ;;\n'
            f'  *" --assumeno "*) printf %s {shlex.quote(dry_run)};'
            ' echo "Operation aborted." >&2; exit 1 ;;\nesac\n'
            f"cat {shlex.quote(str(record / 'planned'))} > {shlex.quote(str(on_install))}\n"
            "exit 1\n"
        )
        (bin_dir / tool).chmod(0o755)
        spec = _spec(os_).model_copy(update={"data_path": str(tmp_path / "data")})
        action = PackagesInstallStrategy().build_step(step_name, "node00", spec)

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == 1, result.stderr
        assert on_install.read_text().splitlines() == [*earlier, *planned]
        assert (record / "planned").read_text().splitlines() == [*earlier, *planned]
        assert (tmp_path / "calls.log").read_text().splitlines() == [
            call.format(debs=tmp_path / "debs") for call in calls
        ]

    @pytest.mark.parametrize(
        ("in_data", "earlier", "installs"),
        [
            ([], False, True),
            (["WiredTiger"], False, False),
            (["\n"], False, False),
            (["WiredTiger"], True, True),
        ],
        ids=["empty", "written-to", "newline-name", "retry"],
    )
    def test_starts_the_install_only_on_an_empty_data_directory(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        in_data: list[str],
        *,
        earlier: bool,
        installs: bool,
    ) -> None:
        """Fail a first attempt, before writing ``install-started``, once the data directory has something in it."""
        _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        record.mkdir()
        (record / "planned").write_text("")
        if earlier:
            (record / "install-started").write_text("")
        data = tmp_path / "data"
        data.mkdir()
        for name in in_data:
            (data / name).write_text("")
        monkeypatch.setattr(packages, "APT_DOWNLOAD_PATH", str(tmp_path / "debs"))
        bin_dir = _recording_bin(tmp_path, ["apt-get"], real=("mkdir", "ls"))
        spec = _spec(OperatingSystem.UBUNTU).model_copy(update={"data_path": str(data)})
        action = PackagesInstallStrategy().build_step("install_package", "node00", spec)

        result = _run_step(action, tmp_path, bin_dir)

        assert (result.returncode == 0) is installs, result.stderr
        assert (record / "install-started").exists() is installs
        assert (tmp_path / "calls.log").exists() is installs
        assert (
            f"install_package: {data} is not empty" in result.stderr
        ) is not installs

    def test_starts_the_install_on_a_link_to_an_empty_data_directory(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Start a first attempt when the data path links to an empty directory, such as one on another volume."""
        _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        record.mkdir()
        (record / "planned").write_text("")
        volume = tmp_path / "volume"
        volume.mkdir()
        data = tmp_path / "data"
        data.symlink_to(volume)
        monkeypatch.setattr(packages, "APT_DOWNLOAD_PATH", str(tmp_path / "debs"))
        bin_dir = _recording_bin(tmp_path, ["apt-get"], real=("mkdir", "ls"))
        spec = _spec(OperatingSystem.UBUNTU).model_copy(update={"data_path": str(data)})
        action = PackagesInstallStrategy().build_step("install_package", "node00", spec)

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == 0, result.stderr
        assert (record / "install-started").exists()
        assert (tmp_path / "calls.log").exists()

    def test_does_not_start_the_install_when_the_data_directory_cannot_be_listed(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Fail a first attempt, before writing ``install-started``, when ``ls`` fails on the data directory."""
        _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        record.mkdir()
        (record / "planned").write_text("")
        data = tmp_path / "data"
        data.mkdir()
        monkeypatch.setattr(packages, "APT_DOWNLOAD_PATH", str(tmp_path / "debs"))
        bin_dir = _recording_bin(tmp_path, ["apt-get"], real=("mkdir",))
        (bin_dir / "ls").write_text(
            "#!/bin/sh\necho 'ls: cannot open directory' >&2\nexit 2\n"
        )
        (bin_dir / "ls").chmod(0o755)
        spec = _spec(OperatingSystem.UBUNTU).model_copy(update={"data_path": str(data)})
        action = PackagesInstallStrategy().build_step("install_package", "node00", spec)

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == 1, result.stderr
        assert f"install_package: {data} could not be listed" in result.stderr
        assert not (record / "install-started").exists()
        assert not (tmp_path / "calls.log").exists()

    @pytest.mark.parametrize(
        "make",
        [
            lambda path: path.write_text(""),
            lambda path: path.symlink_to(path.with_name("gone")),
        ],
        ids=["file", "dangling-link"],
    )
    def test_does_not_start_the_install_when_the_data_path_is_not_a_directory(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        make: Callable[[Path], int | None],
    ) -> None:
        """Fail a first attempt, before writing ``install-started``, on anything but a directory at the data path."""
        _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        record.mkdir()
        (record / "planned").write_text("")
        data = tmp_path / "data"
        make(data)
        monkeypatch.setattr(packages, "APT_DOWNLOAD_PATH", str(tmp_path / "debs"))
        bin_dir = _recording_bin(tmp_path, ["apt-get"], real=("mkdir", "ls"))
        spec = _spec(OperatingSystem.UBUNTU).model_copy(update={"data_path": str(data)})
        action = PackagesInstallStrategy().build_step("install_package", "node00", spec)

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == 1, result.stderr
        assert f"install_package: {data} is not a directory" in result.stderr
        assert not (record / "install-started").exists()
        assert not (tmp_path / "calls.log").exists()

    @pytest.mark.parametrize(
        "host",
        ["color=1 quiet=", "color= quiet=1"],
        ids=["color-always", "debuglevel-0"],
    )
    def test_plans_the_install_whatever_the_host_s_dnf_conf_sets(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, host: str
    ) -> None:
        """Plan the same packages when the host's ``dnf.conf`` colors dnf's output or quiets it.

        The fake dnf acts as dnf does on such a host: with ``color=always`` it wraps each
        package name in escape sequences, and with ``debuglevel=0`` it prints no table,
        unless the command line sets color or verbosity itself.
        """
        _scratch_host(tmp_path, monkeypatch)
        record = tmp_path / "record"
        record.mkdir()
        (record / "planned").write_text("")
        colored = re.sub(
            r"(?m)^ (?!Package )([^ \n]+)( *)",
            lambda row: f" \x1b[1m\x1b[32m{row[1]}{row[2]}\x1b(B\x1b[m ",
            _DNF_DRY_RUN,
        )
        bin_dir = _recording_bin(tmp_path, [], real=("grep",))
        (bin_dir / "dnf").write_text(
            '#!/bin/sh\ncase " $* " in *" --assumeno "*) ;; *) exit 0 ;; esac\n'
            f"{host}\n"
            'case " $* " in *" --color=never "*) color= ;; esac\n'
            'case " $* " in *" -d 2 "*) quiet= ;; esac\n'
            f'if [ -n "$quiet" ]; then :; elif [ -n "$color" ];'
            f" then printf %s {shlex.quote(colored)};"
            f" else printf %s {shlex.quote(_DNF_DRY_RUN)}; fi\n"
            'echo "Operation aborted." >&2; exit 1\n'
        )
        (bin_dir / "dnf").chmod(0o755)
        action = PackagesInstallStrategy().build_step(
            "install_package", "node00", _spec(OperatingSystem.ROCKY)
        )

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == 0, result.stderr
        assert (record / "planned").read_text().splitlines() == _DNF_PLANNED

    @pytest.mark.parametrize(
        ("os_", "tool"),
        [(OperatingSystem.UBUNTU, "apt-get"), (OperatingSystem.ROCKY, "dnf")],
        ids=["ubuntu", "rocky"],
    )
    def test_install_package_fails_on_a_dry_run_that_fails(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        os_: OperatingSystem,
        tool: str,
    ) -> None:
        """Install nothing, and say why, when the dry run cannot plan the install."""
        _scratch_host(tmp_path, monkeypatch)
        (tmp_path / "record").mkdir()
        bin_dir = _recording_bin(tmp_path, [], real=("grep",))
        (bin_dir / tool).write_text(
            f'#!/bin/sh\necho "{tool} $*" >> {shlex.quote(str(tmp_path / "calls.log"))}\n'
            'echo "Unable to locate package percona-server-mongodb" >&2; exit 100\n'
        )
        (bin_dir / tool).chmod(0o755)
        action = PackagesInstallStrategy().build_step(
            "install_package", "node00", _spec(os_)
        )

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode != 0
        assert "Unable to locate package percona-server-mongodb" in result.stderr
        assert len((tmp_path / "calls.log").read_text().splitlines()) == 1
        assert not (tmp_path / "record" / "planned").exists()

    def test_install_package_uses_dnf_on_rocky(self) -> None:
        """Install the package through dnf, not apt-get, on Rocky."""
        action = PackagesInstallStrategy().build_step(
            "install_package", "node00", _spec(OperatingSystem.ROCKY)
        )

        assert "dnf install -y percona-server-mongodb" in " ".join(action.command)

    def test_configure_mongod_names_the_spec_replica_set(self) -> None:
        """Write this host's actual replica set name into mongod.conf."""
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", _spec(OperatingSystem.UBUNTU)
        )

        assert 'replSetName: "rs-test"' in " ".join(action.command)

    def test_configure_mongod_creates_the_data_directory(self) -> None:
        """Create the data directory, without which mongod exits on first start."""
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "install -d -m 750 -o mongod -g mongod /var/lib/mongo" in command

    def test_configure_mongod_creates_the_log_directory(self) -> None:
        """Create the log directory, or mongod's control process exits on first start.

        ``Can't initialize rotatable log file :: caused by :: Failed to open
        <path>`` — confirmed against a real run where the package's own
        default log directory (/var/log/mongo) existed but the wizard's
        default log path (/var/log/mongodb/mongod.log) named a different one
        that nothing had created.
        """
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "install -d -m 750 -o mongod -g mongod /var/log/mongodb" in command

    def _install_d_guard(self, spec: BootstrapSpec) -> str:
        """Return just the two ``[ -d ... ] || install -d ...`` clauses, unquoted.

        Stops before the ``cat > ... <<'MONGOD_CONF'`` heredoc: that part needs
        no real host to exercise, and a shell function override for
        ``install`` (see the callers below) must not accidentally shadow
        anything the heredoc's own content might contain.
        """
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", spec
        )
        return action.command[-1].split(" && cat > ", 1)[0]

    def test_skips_install_d_when_the_directory_already_exists(
        self, tmp_path: Path
    ) -> None:
        """Skip ``install -d`` on a directory that already exists.

        Reapplying ``-m``/``-o``/``-g`` unconditionally would repoint an
        existing directory's mode and ownership on every run — for a
        ``log_path`` like ``/var/log/mongod.log``, that directory is
        ``/var/log`` itself, a shared directory this must never touch once
        it's already there.
        """
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={
                "data_path": str(tmp_path / "data"),
                "log_path": str(tmp_path / "data" / "mongod.log"),
            }
        )
        (tmp_path / "data").mkdir()
        guard = self._install_d_guard(spec)
        marker = tmp_path / "install-was-called"
        script = f"install() {{ : > {shlex.quote(str(marker))}; }}\n{guard}"

        result = subprocess.run(
            ["sh", "-c", script], capture_output=True, text=True, check=False
        )

        assert result.returncode == 0, result.stderr
        assert not marker.exists()

    def test_runs_install_d_when_the_directory_is_missing(self, tmp_path: Path) -> None:
        """Create a genuinely missing directory, the other half of the guard."""
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={
                "data_path": str(tmp_path / "does-not-exist"),
                "log_path": str(tmp_path / "log-missing" / "mongod.log"),
            }
        )
        guard = self._install_d_guard(spec)
        marker = tmp_path / "install-was-called"
        script = f"install() {{ : > {shlex.quote(str(marker))}; }}\n{guard}"

        result = subprocess.run(
            ["sh", "-c", script], capture_output=True, text=True, check=False
        )

        assert result.returncode == 0, result.stderr
        assert marker.exists()

    def test_configure_mongod_forks(self) -> None:
        """Make mongod fork, since mongod.service is Type=forking.

        Without fork: true it never satisfies systemd's readiness check and
        gets killed once TimeoutStartSec elapses.
        """
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "fork: true" in command
        assert f'pidFilePath: "{PID_FILE_PATH}"' in command

    def test_configure_mongod_sets_a_logpath(self) -> None:
        """Set a logpath, without which mongod refuses to start with fork: true.

        ``BadValue: --fork has to be used with --logpath or --syslog`` —
        confirmed against a real run.
        """
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert 'path: "/var/log/mongodb/mongod.log"' in command

    def test_configure_mongod_leaves_authorization_off(self) -> None:
        """Leave authorization off until the first user already exists.

        MongoDB's localhost exception is unreliable once a replica set already
        has more than one member — confirmed against a real run where every
        createUser attempt failed identically once the first one did.
        enable_auth (a finalize step) turns authorization on afterward, once
        create_pmm_monitoring_user has actually succeeded.
        """
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "replSetName" in command
        assert "authorization" not in command
        assert "keyFile" not in command

    def test_start_service_restarts_rather_than_enable_now(self) -> None:
        """Force a restart, since install_package may have started mongod already.

        ``enable --now`` is a no-op against a unit that is already active, so it
        would leave that process running on the package's default config, which
        carries no ``replication`` block, and never pick up
        ``configure_mongod``'s rewrite of ``mongod.conf``. Only an explicit
        ``restart`` guarantees the config just written actually takes effect.
        """
        action = PackagesInstallStrategy().build_step(
            "start_service", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "systemctl restart mongod" in command
        assert "--now" not in command

    def test_start_service_still_enables_mongod_at_boot(self) -> None:
        """Keep mongod enabled at boot, restart alone would not persist that."""
        action = PackagesInstallStrategy().build_step(
            "start_service", "node00", _spec(OperatingSystem.UBUNTU)
        )

        assert "systemctl enable mongod" in " ".join(action.command)

    def test_distribute_keyfile_requires_params(self) -> None:
        """Reject a missing keyFile as a programming error, not a blank file."""
        with pytest.raises(ValueError, match="key_file_content"):
            PackagesInstallStrategy().build_step(
                "distribute_keyfile", "node00", _spec(OperatingSystem.UBUNTU)
            )

    def test_distribute_keyfile_writes_the_given_content(self) -> None:
        """Carry exactly the content the caller supplied, base64-encoded."""
        content = "super-secret-keyfile-bytes"
        action = PackagesInstallStrategy().build_step(
            "distribute_keyfile",
            "node00",
            _spec(OperatingSystem.UBUNTU),
            params={"key_file_content": content},
        )

        body = _body(action.command)
        encoded = shlex.split(body)[2]
        assert base64.b64decode(encoded).decode() == content
        assert content not in body
        assert "install -m 400 -o mongod -g mongod /dev/stdin" in body

    def test_distribute_keyfile_content_cannot_break_out_of_the_command(
        self,
    ) -> None:
        """Decode content holding a heredoc delimiter or a command verbatim."""
        content = "abc\nMONGOD_KEYFILE\n$(touch /tmp/pwned)'\"\n"
        action = PackagesInstallStrategy().build_step(
            "distribute_keyfile",
            "node00",
            _spec(OperatingSystem.UBUNTU),
            params={"key_file_content": content},
        )
        decoder = _body(action.command).split(" | install ")[0]

        result = subprocess.run([_SH, "-c", decoder], capture_output=True, check=True)

        assert result.stdout.decode() == content

    @pytest.mark.usefixtures("scratch_record")
    def test_verify_suppresses_the_atlas_cli_probe(self, tmp_path: Path) -> None:
        """Suppress the Atlas CLI probe in ``verify``, as every mongosh call must."""
        action = PackagesInstallStrategy().build_step(
            "verify", "node00", _spec(OperatingSystem.UBUNTU)
        )
        switch = tmp_path / "probe-switch"

        result = _run_with_stand_ins(
            action.command[-1],
            tmp_path,
            mongosh=(
                'printf %s "${MONGOSH_DISABLE_ATLAS_LOCAL_DEV_CLUSTER_CHECK:-}" '
                f"> {shlex.quote(str(switch))}\necho 1"
            ),
        )

        assert result.returncode == 0, result.stderr
        assert switch.read_text() == "1"

    def test_pre_check_looks_for_mongod_outside_sudo_s_path(self) -> None:
        """Look where a tarball mongod lands, which ``sudo``'s PATH leaves out."""
        action = PackagesInstallStrategy().build_step(
            "pre_check", "node00", _spec(OperatingSystem.UBUNTU)
        )

        body = _body(action.command)
        assert "command -v mongod" in body
        assert " /usr/local/bin/mongod " in body
        # Unquoted, so the host expands the glob.
        assert " /opt/*/bin/mongod;" in body
        assert "mongod is already installed at $m" in body

    @pytest.mark.parametrize(
        ("os_", "needs_curl"),
        [(OperatingSystem.UBUNTU, True), (OperatingSystem.ROCKY, False)],
    )
    def test_pre_check_needs_curl_only_where_the_repository_step_uses_it(
        self, os_: OperatingSystem, *, needs_curl: bool
    ) -> None:
        """Require curl exactly where configure_repository downloads with it."""
        strategy = PackagesInstallStrategy()
        pre_check = strategy.build_step("pre_check", "node00", _spec(os_))
        repository = strategy.build_step("configure_repository", "node00", _spec(os_))

        assert ('echo "pre_check: curl not found"' in _body(pre_check.command)) is (
            needs_curl
        )
        assert ("curl " in _body(repository.command)) is needs_curl

    def test_pre_check_checks_the_spec_port_is_free(self) -> None:
        """Check the port the new mongod will use, with ``ss`` and a fallback."""
        spec = _spec(OperatingSystem.UBUNTU).model_copy(update={"port": 27018})
        action = PackagesInstallStrategy().build_step("pre_check", "node00", spec)

        body = _body(action.command)
        assert "port=27018\n" in body
        assert 'ss -Hltnp "sport = :$port"' in body
        assert "/proc/net/tcp /proc/net/tcp6" in body
        assert "pre_check: port $port is already in use ($held)" in body

    @pytest.mark.parametrize("step_name", ["start_service", "verify"])
    def test_a_step_starting_mongod_prints_why_it_did_not_come_up(
        self, step_name: str
    ) -> None:
        """Print the journal and mongod's log errors, keeping the exit code."""
        action = PackagesInstallStrategy().build_step(
            step_name, "node00", _spec(OperatingSystem.UBUNTU)
        )

        body = _body(action.command)
        assert "journalctl -u mongod --no-pager -o cat -n 5 >&2" in body
        assert "/var/log/mongodb/mongod.log" in body
        assert 'om_mongod_why; exit "$rc"' in body


_UBUNTU_20_04 = 'ID=ubuntu\nVERSION_ID="20.04"\nPRETTY_NAME="Ubuntu 20.04.6 LTS"\n'
_UBUNTU_22_04 = 'ID=ubuntu\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04.5 LTS"\n'
_ROCKY_9_4 = 'ID="rocky"\nVERSION_ID="9.4"\nPRETTY_NAME="Rocky Linux 9.4 (Blue Onyx)"\n'
_ROCKY_10_0 = (
    'ID="rocky"\nVERSION_ID="10.0"\nPRETTY_NAME="Rocky Linux 10.0 (Red Quartz)"\n'
)
_DEBIAN_12 = (
    'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\n'
)


class TestOsReleaseCheck:
    """Assert pre_check refuses a node release not supported for the MongoDB version."""

    @staticmethod
    def _run(
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        os_: OperatingSystem,
        mongodb_version: str,
        os_release: str | None,
    ) -> subprocess.CompletedProcess[str]:
        path = tmp_path / "os-release"
        if os_release is not None:
            path.write_text(os_release)
        monkeypatch.setattr(packages, "OS_RELEASE_PATH", str(path))
        spec = _spec(os_).model_copy(update={"mongodb_version": mongodb_version})
        return subprocess.run(
            [_SH, "-euc", packages._os_release_check(spec)],
            capture_output=True,
            text=True,
            check=False,
        )

    @pytest.mark.parametrize(
        ("os_", "mongodb_version", "os_release"),
        [
            (OperatingSystem.UBUNTU, "7.0", _UBUNTU_22_04),
            (OperatingSystem.UBUNTU, "8.0.4", _UBUNTU_22_04),
            (OperatingSystem.ROCKY, "7.0", _ROCKY_9_4),
            (OperatingSystem.ROCKY, "8.0", _ROCKY_10_0),
        ],
    )
    def test_passes_a_supported_release(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        os_: OperatingSystem,
        mongodb_version: str,
        os_release: str,
    ) -> None:
        """Pass a release the version is supported on, Rocky Linux by major version."""
        result = self._run(tmp_path, monkeypatch, os_, mongodb_version, os_release)

        assert result.returncode == 0, result.stderr

    @pytest.mark.parametrize(
        ("os_", "mongodb_version", "os_release", "message"),
        [
            (
                OperatingSystem.UBUNTU,
                "7.0",
                _UBUNTU_20_04,
                (
                    "pre_check: MongoDB 7.0 is supported on Ubuntu 22.04, 24.04; "
                    "this node runs Ubuntu 20.04.6 LTS"
                ),
            ),
            (
                OperatingSystem.ROCKY,
                "7.0.14",
                _ROCKY_10_0,
                (
                    "pre_check: MongoDB 7.0 is supported on Rocky Linux 8, 9; "
                    "this node runs Rocky Linux 10.0 (Red Quartz)"
                ),
            ),
            (
                OperatingSystem.UBUNTU,
                "8.0",
                _DEBIAN_12,
                (
                    "pre_check: MongoDB 8.0 is supported on Ubuntu 22.04, 24.04; "
                    "this node runs Debian GNU/Linux 12 (bookworm)"
                ),
            ),
            (
                OperatingSystem.UBUNTU,
                "9.0",
                _UBUNTU_22_04,
                (
                    "pre_check: MongoDB 9.0 is not supported on Ubuntu; "
                    "this node runs Ubuntu 22.04.5 LTS"
                ),
            ),
        ],
    )
    def test_refuses_an_unsupported_release_naming_both(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        os_: OperatingSystem,
        mongodb_version: str,
        os_release: str,
        message: str,
    ) -> None:
        """Name the supported releases and the node's own, and fail before any change."""
        result = self._run(tmp_path, monkeypatch, os_, mongodb_version, os_release)

        assert result.returncode == 1
        assert result.stderr.strip() == message

    def test_names_the_release_by_id_without_a_pretty_name(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Fall back to ID and VERSION_ID when PRETTY_NAME is absent."""
        result = self._run(
            tmp_path,
            monkeypatch,
            OperatingSystem.ROCKY,
            "7.0",
            "ID=rocky\nVERSION_ID=10.0\n",
        )

        assert result.returncode == 1
        assert result.stderr.strip().endswith("this node runs rocky 10.0")

    def test_refuses_a_node_without_os_release(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Refuse rather than guess when the release cannot be read."""
        result = self._run(tmp_path, monkeypatch, OperatingSystem.ROCKY, "8.0", None)

        assert result.returncode == 1
        assert "is missing, so the OS release is unknown" in result.stderr

    def test_pre_check_runs_it_first(self) -> None:
        """Check the release before anything else the pre-check looks at."""
        action = PackagesInstallStrategy().build_step(
            "pre_check", "node00", _spec(OperatingSystem.ROCKY)
        )

        body = _body(action.command)
        assert body.startswith(f"if [ ! -r {packages.OS_RELEASE_PATH} ]; then")
        assert "'rocky 8'|'rocky 9'|'rocky 10') ;;" in body


class TestMemberNamesCheck:
    """Assert pre_check refuses a node that cannot resolve every member's name."""

    @staticmethod
    def _run(
        tmp_path: Path,
        hosts: list[str],
        resolvable: set[str],
        ipv6_only: frozenset[str] = frozenset(),
    ) -> subprocess.CompletedProcess[str]:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        getent = bin_dir / "getent"
        known = "|".join(sorted(resolvable)) or "''"
        ipv6 = "|".join(sorted(ipv6_only)) or "''"
        getent.write_text(
            f'#!/bin/sh\ncase "$2" in {known}) echo "10.0.0.1 $2";;'
            f' {ipv6}) [ "$1" != ahostsv4 ];; *) exit 2;; esac\n'
        )
        getent.chmod(0o755)
        return subprocess.run(
            [_SH, "-euc", packages._member_names_check("node00", hosts)],
            capture_output=True,
            text=True,
            env={"PATH": f"{bin_dir}:{os.environ['PATH']}"},
            check=False,
        )

    def test_passes_when_every_name_resolves(self, tmp_path: Path) -> None:
        """Pass silently once every member's name resolves here."""
        hosts = ["node00", "node01", "node02"]

        result = self._run(tmp_path, hosts, set(hosts))

        assert result.returncode == 0, result.stderr
        assert result.stdout == ""

    def test_names_every_name_that_does_not_resolve(self, tmp_path: Path) -> None:
        """Name this node and each unresolved member, not only the first."""
        result = self._run(tmp_path, ["node00", "node01", "node02"], {"node00"})

        assert result.returncode == 1
        assert result.stderr.strip() == (
            "pre_check: node00 cannot resolve node01 node02, the names replica set "
            "members use for each other; add them to DNS or /etc/hosts"
        )

    def test_counts_a_name_with_only_an_ipv6_address_as_unresolved(
        self, tmp_path: Path
    ) -> None:
        """Refuse a member name with no IPv4 address, which ``mongod`` cannot use."""
        result = self._run(
            tmp_path, ["node00", "node01"], {"node00"}, ipv6_only=frozenset({"node01"})
        )

        assert result.returncode == 1
        assert "pre_check: node00 cannot resolve node01," in result.stderr

    def test_counts_a_name_too_slow_to_resolve_as_unresolved(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Cut a slow lookup short, so the step can still say which name failed."""
        monkeypatch.setattr(packages, "NAME_RESOLUTION_TIMEOUT_S", 1)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        getent = bin_dir / "getent"
        getent.write_text('#!/bin/sh\n[ "$2" = node00 ] && exit 0\nexec sleep 30\n')
        getent.chmod(0o755)

        result = subprocess.run(
            [_SH, "-euc", packages._member_names_check("node00", ["node00", "node01"])],
            capture_output=True,
            text=True,
            env={"PATH": f"{bin_dir}:{os.environ['PATH']}"},
            check=False,
            timeout=10,
        )

        assert result.returncode == 1
        assert "pre_check: node00 cannot resolve node01," in result.stderr

    def test_pre_check_checks_the_spec_hosts(self) -> None:
        """Check every host of the run, from the host the step runs on."""
        spec = _spec(OperatingSystem.ROCKY).model_copy(
            update={"hosts": ["node00", "node01", "node02"]}
        )

        action = PackagesInstallStrategy().build_step("pre_check", "node01", spec)

        body = _body(action.command)
        assert "for name in node00 node01 node02; do" in body
        assert "'pre_check: node01 cannot resolve'" in body


class TestPlanRunSteps:
    """Assert the run-level step list is fixed and OS-independent."""

    def test_returns_the_fixed_run_step_names(self) -> None:
        """Plan rs_initiate, then create_pmm_monitoring_user."""
        spec = _spec(OperatingSystem.UBUNTU)
        assert PackagesInstallStrategy().plan_run_steps(spec) == [
            "rs_initiate",
            "create_pmm_monitoring_user",
        ]

    def test_plans_the_admin_user_before_the_monitoring_user(self) -> None:
        """Create the customer's administrator while authorization is still off."""
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={"create_admin_user": True}
        )
        assert PackagesInstallStrategy().plan_run_steps(spec) == [
            "rs_initiate",
            "create_admin_user",
            "create_pmm_monitoring_user",
        ]


class TestBuildRunStep:
    """Assert build_run_step builds each run step and rejects unknown names."""

    def test_unknown_run_step_name_raises(self) -> None:
        """Reject a per-host step name as a run step, like the reverse."""
        with pytest.raises(ValueError, match="not a PackagesInstallStrategy run step"):
            PackagesInstallStrategy().build_run_step(
                "pre_check", ["node00"], _spec(OperatingSystem.UBUNTU)
            )

    def test_rs_initiate_names_every_host_as_a_member(self) -> None:
        """Name every host in the run as an rs.initiate() member, not just the seed."""
        action = PackagesInstallStrategy().build_run_step(
            "rs_initiate", ["node00", "node01", "node02"], _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "node00:27017" in command
        assert "node01:27017" in command
        assert "node02:27017" in command
        assert "rs-test" in command

    def test_rs_initiate_defaults_a_host_with_no_member_config(self) -> None:
        """Give a host missing from spec.member_configs MongoDB's own defaults."""
        action = PackagesInstallStrategy().build_run_step(
            "rs_initiate", ["node00"], _spec(OperatingSystem.UBUNTU)
        )

        config = _rs_initiate_config(action)
        member = config["members"][0]
        assert member["priority"] == 1
        assert member["votes"] == 1
        assert member["hidden"] is False
        assert "secondaryDelaySecs" not in member

    def test_rs_initiate_applies_a_host_s_member_config(self) -> None:
        """Apply a named host's own priority/votes/hidden/delay from member_configs."""
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={
                "member_configs": {
                    "node01": MemberConfig(
                        priority=0, votes=False, hidden=True, delay_secs=300
                    )
                }
            }
        )

        action = PackagesInstallStrategy().build_run_step(
            "rs_initiate", ["node00", "node01"], spec
        )

        config = _rs_initiate_config(action)
        seed, delayed = config["members"]
        assert seed["priority"] == 1
        assert seed["votes"] == 1
        assert "secondaryDelaySecs" not in seed
        assert delayed["priority"] == 0
        assert delayed["votes"] == 0
        assert delayed["hidden"] is True
        assert delayed["secondaryDelaySecs"] == 300  # noqa: PLR2004

    def test_rs_initiate_tolerates_already_being_initiated(self) -> None:
        """Keep a retried dispatch after a first, invisible success from failing the run.

        A bare ``rs.initiate`` fails a retry with ``AlreadyInitiated``, which
        (retries exhausted) triggers rollback — tearing down a replica set
        that had, in fact, already initiated successfully.
        """
        action = PackagesInstallStrategy().build_run_step(
            "rs_initiate", ["node00"], _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "try {" in command
        assert "AlreadyInitialized" in command

    @pytest.mark.parametrize(
        "step_name", ["create_admin_user", "create_pmm_monitoring_user"]
    )
    def test_user_steps_require_params(self, step_name: str) -> None:
        """Reject a missing username/password as a programming error, naming the step."""
        with pytest.raises(ValueError, match=f"{step_name} requires"):
            PackagesInstallStrategy().build_run_step(
                step_name, ["node00"], _spec(OperatingSystem.UBUNTU)
            )

    def test_create_pmm_monitoring_user_embeds_the_given_credentials(self) -> None:
        """Create exactly the user the caller generated."""
        action = PackagesInstallStrategy().build_run_step(
            "create_pmm_monitoring_user",
            ["node00"],
            _spec(OperatingSystem.UBUNTU),
            params={"username": "pmm_monitor", "password": "generated-secret"},
        )

        command = " ".join(action.command)
        assert "pmm_monitor" in command
        assert "generated-secret" in command
        assert "clusterMonitor" in command

    def test_create_pmm_monitoring_user_keeps_the_password_out_of_argv(self) -> None:
        """Read the JS from a private temp file, never through --eval."""
        action = PackagesInstallStrategy().build_run_step(
            "create_pmm_monitoring_user",
            ["node00"],
            _spec(OperatingSystem.UBUNTU),
            params={"username": "pmm_monitor", "password": "generated-secret"},
        )
        script = build_step_script(action)

        assert "--eval" not in script
        assert '--file "$js"' in script
        assert "umask 077" in script
        assert "sh -c" not in script
        heredoc = script.split("<<'OM_BOOTSTRAP_JS'\n")[1].split("\nOM_BOOTSTRAP_JS\n")[
            0
        ]
        assert "generated-secret" in heredoc

    def test_create_pmm_monitoring_user_connects_to_the_replica_set(self) -> None:
        """Route the write to the primary, not to the member the step runs on.

        The regression this pins. createUser is a write, so it needs the
        primary, and this step runs on hosts[0] - the seed. rs.initiate only
        proposes the config; the election that follows is open to every member,
        so a run whose seed loses it rolls back a healthy replica set.

        Naming every member with replicaSet= makes the driver find the primary
        wherever it is.
        """
        action = PackagesInstallStrategy().build_run_step(
            "create_pmm_monitoring_user",
            ["node00", "node01", "node02"],
            _spec(OperatingSystem.UBUNTU),
            params={"username": "pmm_monitor", "password": "generated-secret"},
        )
        script = build_step_script(action)

        assert "--port 27017 --file" not in script
        for host in ("node00:27017", "node01:27017", "node02:27017"):
            assert host in script
        assert "replicaSet=rs-test" in script

    def test_create_pmm_monitoring_user_waits_for_an_election(self) -> None:
        """Wait for a primary to exist rather than requiring one already elected.

        The same defect has a timing half: rs.initiate returns as soon as the
        config is accepted, and the first election lands some seconds later. A
        dispatch that arrives in that window has no primary to write to at all,
        whichever member it reaches.
        """
        action = PackagesInstallStrategy().build_run_step(
            "create_pmm_monitoring_user",
            ["node00", "node01", "node02"],
            _spec(OperatingSystem.UBUNTU),
            params={"username": "pmm_monitor", "password": "generated-secret"},
        )

        assert (
            f"serverSelectionTimeoutMS={packages.PRIMARY_SELECTION_TIMEOUT_MS}"
            in build_step_script(action)
        )
        # The driver may spend that whole budget waiting, so the step's own
        # deadline has to outlast it or the wait is decorative.
        assert action.timeout_s * 1000 > packages.PRIMARY_SELECTION_TIMEOUT_MS

    def test_rs_initiate_still_runs_against_the_local_member(self) -> None:
        """Keep rs.initiate on the seed itself - it is what creates the set.

        Only create_pmm_monitoring_user needs the primary. rs.initiate has no
        primary to find yet, and must run on the member being initiated, so the
        replica-set URI must not spread to it.
        """
        action = PackagesInstallStrategy().build_run_step(
            "rs_initiate", ["node00", "node01", "node02"], _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "--port 27017" in command
        assert "replicaSet=" not in command

    def test_create_pmm_monitoring_user_still_hides_the_password(self) -> None:
        """Keep the secret out of argv now that the target is a URI.

        The URI names no credentials, but it is on the same command line the
        password must stay off, so this is worth pinning next to the change.
        """
        action = PackagesInstallStrategy().build_run_step(
            "create_pmm_monitoring_user",
            ["node00", "node01", "node02"],
            _spec(OperatingSystem.UBUNTU),
            params={"username": "pmm_monitor", "password": "generated-secret"},
        )
        script = build_step_script(action)

        mongosh_line = next(line for line in script.splitlines() if "mongosh" in line)
        assert "generated-secret" not in mongosh_line
        assert "--eval" not in script

    def test_create_pmm_monitoring_user_disables_the_atlas_cli_check(self) -> None:
        """Disable mongosh's Atlas CLI probe, which closes the localhost exception.

        Confirmed against a real run where every attempt to create the first
        user failed "not authorized" even though create_pmm_monitoring_user's
        own command was correct — the probe, not our command, burned it.
        """
        action = PackagesInstallStrategy().build_run_step(
            "create_pmm_monitoring_user",
            ["node00"],
            _spec(OperatingSystem.UBUNTU),
            params={"username": "pmm_monitor", "password": "generated-secret"},
        )

        command = " ".join(action.command)
        assert "MONGOSH_DISABLE_ATLAS_LOCAL_DEV_CLUSTER_CHECK=1" in command

    def test_create_pmm_monitoring_user_tolerates_already_existing(self) -> None:
        """Keep a retried dispatch after a first, invisible success from failing the run.

        A bare ``createUser`` fails a retry with ``UserAlreadyExists``
        (51003), which (retries exhausted) rolls the whole run back over a
        user that was actually created successfully.
        """
        action = PackagesInstallStrategy().build_run_step(
            "create_pmm_monitoring_user",
            ["node00"],
            _spec(OperatingSystem.UBUNTU),
            params={"username": "pmm_monitor", "password": "generated-secret"},
        )

        command = " ".join(action.command)
        assert "getUser(" in command
        assert "if (!db" in command

    def test_create_admin_user_differs_from_the_monitoring_user_only_in_roles(
        self,
    ) -> None:
        """Build the administrator through the monitoring user's path, granting root."""
        strategy = PackagesInstallStrategy()
        hosts = ["node00", "node01", "node02"]
        spec = _spec(OperatingSystem.UBUNTU)
        params = {"username": "dba", "password": "chosen-secret"}

        admin = build_step_script(
            strategy.build_run_step("create_admin_user", hosts, spec, params)
        )
        monitoring = build_step_script(
            strategy.build_run_step("create_pmm_monitoring_user", hosts, spec, params)
        )

        assert '{"role": "root", "db": "admin"}' in admin
        assert admin == monitoring.replace(
            json.dumps(packages.PMM_MONITORING_USER_ROLES),
            json.dumps(packages.ADMIN_USER_ROLES),
        )


class TestPlanFinalizeSteps:
    """Assert the finalize step list is fixed and OS-independent."""

    def test_returns_the_fixed_finalize_step_names(self) -> None:
        """enable_auth, the only finalize step phase 1 needs."""
        spec = _spec(OperatingSystem.UBUNTU)
        assert (
            PackagesInstallStrategy().plan_finalize_steps(spec) == FINALIZE_STEP_NAMES
        )


class TestBuildFinalizeStep:
    """Assert build_finalize_step rejects unknown names and enables auth correctly."""

    def test_unknown_finalize_step_name_raises(self) -> None:
        """Reject a per-host forward step name as a finalize step."""
        with pytest.raises(
            ValueError, match="not a PackagesInstallStrategy finalize step"
        ):
            PackagesInstallStrategy().build_finalize_step(
                "configure_mongod", "node00", _spec(OperatingSystem.UBUNTU)
            )

    def test_enable_auth_turns_authorization_on(self) -> None:
        """Add the one block configure_mongod deliberately left out."""
        action = PackagesInstallStrategy().build_finalize_step(
            "enable_auth", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert "authorization: enabled" in command
        assert f"keyFile: {KEY_FILE_PATH}" in command

    def test_enable_auth_restarts_mongod(self) -> None:
        """Restart mongod, since security.authorization only takes effect at startup."""
        action = PackagesInstallStrategy().build_finalize_step(
            "enable_auth", "node00", _spec(OperatingSystem.UBUNTU)
        )

        assert "systemctl restart mongod" in " ".join(action.command)

    def test_enable_auth_keeps_the_replica_set_name(self) -> None:
        """Keep every setting configure_mongod wrote when rewriting the config."""
        action = PackagesInstallStrategy().build_finalize_step(
            "enable_auth", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert 'replSetName: "rs-test"' in command
        assert "fork: true" in command
        assert 'path: "/var/log/mongodb/mongod.log"' in command

    def test_enable_auth_probes_readiness_after_restarting(self) -> None:
        """Follow the restart with an unauthenticated readiness probe.

        ``ping`` is one of the commands MongoDB answers without credentials
        even with ``security.authorization: enabled`` — the same one
        ``verify`` uses after the first, auth-less start.
        """
        action = PackagesInstallStrategy().build_finalize_step(
            "enable_auth", "node00", _spec(OperatingSystem.UBUNTU)
        )

        command = " ".join(action.command)
        assert (
            _mongosh_eval_command(
                "db.adminCommand('ping').ok",
                27017,
                timeout_s=packages.MONGOD_PING_TIMEOUT_S,
            )
            in command
        )

    def test_enable_auth_does_not_restart_when_the_config_write_fails(
        self, tmp_path: Path
    ) -> None:
        """Skip the restart when the config write fails, leaving no auth-less mongod.

        Joining the heredoc, the restart, and the probe with a bare newline
        instead of ``&&`` would let ``systemctl restart`` run regardless of
        whether ``cat`` actually wrote the new config — confirmed here by
        forcing the write itself to fail (read-only target file) and asserting
        neither the ``systemctl`` nor the ``mongosh`` stand-in is ever invoked.
        """
        action = PackagesInstallStrategy().build_finalize_step(
            "enable_auth", "node00", _spec(OperatingSystem.UBUNTU)
        )

        fake_config_path = tmp_path / "mongod.conf"
        marker = tmp_path / "restart-was-called"
        # Make the write fail (read-only target) instead of actually
        # restarting anything, and stand in for `systemctl`/`mongosh` so a
        # bug that *does* reach them fails loudly rather than by chance.
        fake_config_path.touch()
        fake_config_path.chmod(0o444)
        called = f": > {shlex.quote(str(marker))}"

        result = _run_with_stand_ins(
            action.command[-1], tmp_path, mongosh=called, systemctl=called
        )

        assert result.returncode != 0
        assert not marker.exists()


def _run_with_stand_ins(
    script: str, tmp_path: Path, *, mongosh: str, systemctl: str = "exit 0"
) -> subprocess.CompletedProcess[str]:
    """Run a step's script with ``systemctl`` and ``mongosh`` stood in for.

    The stand-ins are executables rather than shell functions because the readiness
    wait runs mongosh through coreutils ``timeout``, which cannot see functions.
    ``PATH`` holds only them and the real tools the scripts use, so no real mongosh
    or systemd is ever reached, and a script still running after 30 seconds fails
    the test rather than hanging it. ``HOME`` is ``home`` in ``tmp_path``, standing
    in for root's own, and ``TMPDIR`` is ``tmp_path``.

    :param script: The step's ``sh -c`` body. :data:`CONFIG_PATH` in it is replaced
        with ``mongod.conf`` in ``tmp_path``.
    :param tmp_path: The test's scratch directory.
    :param mongosh: The ``mongosh`` stand-in's shell body.
    :param systemctl: The ``systemctl`` stand-in's shell body.
    :return: The finished process.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("cat", "date", "mkdir", "mktemp", "rm", "sleep", "timeout"):
        real = shutil.which(tool)
        assert real is not None
        (bin_dir / tool).symlink_to(real)
    for name, body in (("mongosh", mongosh), ("systemctl", systemctl)):
        stand_in = bin_dir / name
        stand_in.write_text(f"#!/bin/sh\n{body}\n")
        stand_in.chmod(0o755)
    rigged = script.replace(CONFIG_PATH, str(tmp_path / "mongod.conf"))
    return subprocess.run(
        [_SH, "-c", rigged],
        capture_output=True,
        text=True,
        env={
            "PATH": str(bin_dir),
            "HOME": str(tmp_path / "home"),
            "TMPDIR": str(tmp_path),
        },
        check=False,
        timeout=30,
    )


def _run_against_slow_mongod(
    script: str, tmp_path: Path, *, answers_on: int | None
) -> subprocess.CompletedProcess[str]:
    """Run a step's script against a stand-in mongod that refuses pings at first.

    :param script: The step's ``sh -c`` body.
    :param tmp_path: Where the stand-ins, the config file and the ping count live.
    :param answers_on: Which ping mongod first answers, or ``None`` for never.
    :return: The finished process.
    """
    pings = shlex.quote(str(tmp_path / "pings"))
    answer = (
        f'[ "$n" -ge {answers_on} ] && echo 1 && exit 0\n'
        if answers_on is not None
        else ""
    )
    mongosh = (
        f"n=$(( $(cat {pings} 2>/dev/null || echo 0) + 1 ))\n"
        f"echo $n > {pings}\n"
        f"{answer}echo '{_REFUSED}' >&2\nexit 1"
    )
    return _run_with_stand_ins(script, tmp_path, mongosh=mongosh)


#: The steps that wait for mongod to answer.
_WAITING_STEPS = ["verify", "enable_auth"]

#: Every step a phase can plan, the optional administrator's included.
_ALL_STEP_NAMES = [
    *STEP_NAMES,
    *RUN_STEP_NAMES,
    CREATE_ADMIN_USER_STEP,
    *FINALIZE_STEP_NAMES,
    *ROLLBACK_STEP_NAMES,
]


def _build_any_step(step_name: str) -> StepAction:
    """Build one of :data:`_ALL_STEP_NAMES` for ``node00`` on Ubuntu, in its own phase."""
    strategy = PackagesInstallStrategy()
    spec = _spec(OperatingSystem.UBUNTU)
    if step_name in (*RUN_STEP_NAMES, CREATE_ADMIN_USER_STEP):
        return strategy.build_run_step(
            step_name,
            ["node00", "node01", "node02"],
            spec,
            params={"username": "dba", "password": "chosen-secret"},
        )
    if step_name in FINALIZE_STEP_NAMES:
        return strategy.build_finalize_step(step_name, "node00", spec)
    if step_name in ROLLBACK_STEP_NAMES:
        return strategy.build_rollback_step(step_name, "node00", spec)
    return strategy.build_step(step_name, "node00", spec, _STEP_PARAMS.get(step_name))


@pytest.mark.usefixtures("scratch_record")
class TestReadinessWait:
    """Assert the steps waiting for mongod ping until it answers, within bounds."""

    def test_verify_waits_for_mongod_to_answer(self, tmp_path: Path) -> None:
        """Pass once mongod answers, not only when it already does.

        On PSMDB 8.0 ``start_service`` returns before mongod listens.
        """
        action = PackagesInstallStrategy().build_step(
            "verify", "node00", _spec(OperatingSystem.UBUNTU)
        )

        result = _run_against_slow_mongod(
            action.command[-1], tmp_path, answers_on=_ANSWERS_ON
        )

        assert result.returncode == 0, result.stderr
        assert int((tmp_path / "pings").read_text()) >= _ANSWERS_ON

    def test_enable_auth_succeeds_once_mongod_answers(self, tmp_path: Path) -> None:
        """Keep pinging while mongod is still starting.

        PSMDB 8.0's unit returns from ``systemctl restart`` before mongod listens.
        """
        action = PackagesInstallStrategy().build_finalize_step(
            "enable_auth", "node00", _spec(OperatingSystem.UBUNTU)
        )

        result = _run_against_slow_mongod(
            action.command[-1], tmp_path, answers_on=_ANSWERS_ON
        )

        assert result.returncode == 0, result.stderr
        assert int((tmp_path / "pings").read_text()) >= _ANSWERS_ON
        assert "authorization: enabled" in (tmp_path / "mongod.conf").read_text()

    @pytest.mark.parametrize("step_name", _WAITING_STEPS)
    def test_fails_with_mongoshs_error_when_mongod_never_answers(
        self, step_name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Give up after the wait, saying what the last ping was told."""
        monkeypatch.setattr(packages, "MONGOD_READY_WAIT_S", 2)
        action = _build_any_step(step_name)

        result = _run_against_slow_mongod(action.command[-1], tmp_path, answers_on=None)

        assert result.returncode != 0
        assert _REFUSED in result.stderr

    @pytest.mark.parametrize("step_name", _WAITING_STEPS)
    def test_cuts_a_stalled_ping_short_and_says_so(
        self, step_name: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Bound every ping, so a mongod that never replies cannot hold the step.

        mongosh killed by ``timeout`` prints nothing, so the final ping has to say
        what happened itself. The stand-in sleeps far longer than
        :func:`_run_with_stand_ins` lets a script run, so an unbounded ping fails
        the test.
        """
        monkeypatch.setattr(packages, "MONGOD_READY_WAIT_S", 2)
        monkeypatch.setattr(packages, "MONGOD_PING_TIMEOUT_S", 1)
        action = _build_any_step(step_name)

        result = _run_with_stand_ins(
            action.command[-1], tmp_path, mongosh="exec sleep 120"
        )

        assert result.returncode != 0
        assert "ping to mongod on port 27017 timed out after 1s" in result.stderr

    @pytest.mark.parametrize("step_name", _WAITING_STEPS)
    def test_step_outlasts_the_longest_wait(
        self, step_name: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Keep the step's timeout above the wait, however long the wait is set to.

        The loop's last ping can start just before the deadline and one more
        follows it, so a step killed any sooner loses the final ping's error.
        """
        monkeypatch.setattr(packages, "MONGOD_READY_WAIT_S", 600)
        monkeypatch.setattr(packages, "MONGOD_PING_TIMEOUT_S", 100)

        action = _build_any_step(step_name)

        assert action.timeout_s > 600 + 2 * 100


#: Every step whose script runs mongosh, read off the scripts themselves.
_MONGOSH_STEPS = [
    step_name
    for step_name in _ALL_STEP_NAMES
    if re.search(r"\bmongosh --", build_step_script(_build_any_step(step_name)))
]

#: Where mongosh keeps its files under ``$HOME``.
_MONGOSH_STATE_DIR = Path(".mongodb", "mongosh")

#: The file the stand-in below writes, as mongosh writes its log on every call.
_MONGOSH_STATE = _MONGOSH_STATE_DIR / "stand-in_log"

#: A ``mongosh`` stand-in copying the ``config`` it finds under ``$HOME`` to
#: ``config-at-start`` in ``$TMPDIR``, writing :data:`_MONGOSH_STATE` next to it, then
#: answering a ping; with no ``HOME``, or no ``config`` there, it fails.
_MONGOSH_WRITING_ITS_HOME = (
    'cat "${HOME:?}/.mongodb/mongosh/config" > "$TMPDIR/config-at-start"'
    ' && : > "$HOME/.mongodb/mongosh/stand-in_log"\n'
    "echo 1"
)


class TestMongoshHome:
    """Assert mongosh keeps its state in the run record, which ``remove_data`` deletes, with telemetry off."""

    def test_finds_every_step_that_runs_mongosh(self) -> None:
        """Find the steps that run mongosh, so the test below covers each of them."""
        assert _MONGOSH_STEPS == [
            "verify",
            "rs_initiate",
            "create_pmm_monitoring_user",
            CREATE_ADMIN_USER_STEP,
            "enable_auth",
        ]

    @pytest.mark.parametrize("step_name", _MONGOSH_STEPS)
    def test_keeps_mongoshs_state_out_of_roots_home(
        self, step_name: str, tmp_path: Path, scratch_record: Path
    ) -> None:
        """Write mongosh's files under the run record instead."""
        action = _build_any_step(step_name)

        result = _run_with_stand_ins(
            action.command[-1], tmp_path, mongosh=_MONGOSH_WRITING_ITS_HOME
        )

        assert result.returncode == 0, result.stderr
        home = scratch_record / _RecordEntry.MONGOSH_HOME
        assert (home / _MONGOSH_STATE).is_file()
        assert not (tmp_path / "home").exists()
        assert {
            stat.S_IMODE(path.stat().st_mode)
            for path in (home, home / ".mongodb", home / _MONGOSH_STATE_DIR)
        } == {0o700}

    @pytest.mark.parametrize("step_name", _MONGOSH_STEPS)
    def test_starts_mongosh_with_telemetry_off(
        self, step_name: str, tmp_path: Path, scratch_record: Path
    ) -> None:
        """Turn telemetry off before mongosh starts, over a ``config`` that turned it on."""
        config = (
            scratch_record / _RecordEntry.MONGOSH_HOME / _MONGOSH_STATE_DIR / "config"
        )
        config.parent.mkdir(parents=True)
        config.write_text('{"enableTelemetry":true}')
        action = _build_any_step(step_name)

        result = _run_with_stand_ins(
            action.command[-1], tmp_path, mongosh=_MONGOSH_WRITING_ITS_HOME
        )

        assert result.returncode == 0, result.stderr
        seen = json.loads((tmp_path / "config-at-start").read_text())
        assert seen == {"enableTelemetry": False}


class TestPlanRollbackSteps:
    """Assert the rollback step list is fixed and OS-independent."""

    def test_returns_the_fixed_rollback_step_names(self) -> None:
        """Reverse the forward steps that actually change host state."""
        spec = _spec(OperatingSystem.UBUNTU)
        assert PackagesInstallStrategy().plan_rollback_steps(spec) == [
            "stop_service",
            "remove_config",
            "remove_keyfile",
            "purge_package",
            "restore_repository",
            "remove_data",
        ]


class TestRetryPolicy:
    """Assert which steps a retry could help."""

    def test_pre_check_is_not_retried(self) -> None:
        """Spend no retry on a check that fails the same way twice."""
        assert PackagesInstallStrategy().is_retryable("pre_check") is False

    @pytest.mark.parametrize("step_name", ["configure_repository", "install_package"])
    def test_a_step_that_changes_the_host_is_retried(self, step_name: str) -> None:
        """Keep the retry for steps a transient failure can break.

        :param step_name: A step that downloads or installs.
        """
        assert PackagesInstallStrategy().is_retryable(step_name) is True


class TestHasAnythingToRollBack:
    """Assert rollback is skipped only where configure_repository cannot have run."""

    @staticmethod
    def _state(
        pre_check: StepRecord, configure_repository: StepRecord
    ) -> HostBootstrapState:
        return HostBootstrapState(
            host="node00",
            steps=[
                pre_check,
                configure_repository,
                StepRecord(name="install_package"),
            ],
        )

    @pytest.mark.parametrize(
        "pre_check",
        [
            StepRecord(name="pre_check", status=StepStatus.FAILED, attempt_count=1),
            StepRecord(name="pre_check", status=StepStatus.RUNNING),
            StepRecord(name="pre_check"),
        ],
    )
    def test_a_host_stopped_at_pre_check_has_nothing_to_undo(
        self, pre_check: StepRecord
    ) -> None:
        """Skip rollback where pre_check has not succeeded.

        The stepper dispatches a host's steps in order, so configure_repository
        cannot have been sent to this host.

        :param pre_check: The step before it, not succeeded.
        """
        state = self._state(pre_check, StepRecord(name="configure_repository"))

        assert PackagesInstallStrategy().has_anything_to_roll_back(state) is False

    @pytest.mark.parametrize(
        "configure_repository",
        [
            # Accepted by the Tasks API but never saved as dispatched: its record
            # proves nothing, so the marker-guarded rollback still runs.
            StepRecord(name="configure_repository"),
            StepRecord(
                name="configure_repository",
                status=StepStatus.FAILED,
                attempt_count=2,
            ),
            StepRecord(name="configure_repository", status=StepStatus.RUNNING),
            StepRecord(name="configure_repository", status=StepStatus.SUCCEEDED),
        ],
    )
    def test_a_host_past_pre_check_is_rolled_back(
        self, configure_repository: StepRecord
    ) -> None:
        """Roll back once configure_repository could have been sent, whatever it records.

        :param configure_repository: The step, in any state.
        """
        state = self._state(
            StepRecord(name="pre_check", status=StepStatus.SUCCEEDED),
            configure_repository,
        )

        assert PackagesInstallStrategy().has_anything_to_roll_back(state) is True


class TestBuildRollbackStep:
    """Assert build_rollback_step produces the right teardown command per OS."""

    @pytest.mark.parametrize("os_", SUPPORTED_OSES)
    @pytest.mark.parametrize("step_name", ROLLBACK_STEP_NAMES)
    def test_every_rollback_step_is_scoped_to_its_run(
        self, step_name: str, os_: OperatingSystem
    ) -> None:
        """Skip every rollback step unless the marker holds this run's id."""
        action = PackagesInstallStrategy().build_rollback_step(
            step_name, "node00", _spec(os_)
        )

        assert _body(action.command).startswith(
            f'[ "$(cat {OWNERSHIP_MARKER_PATH} 2>/dev/null)" = {RUN_ID} ] || exit 0\n'
        )

    @pytest.mark.parametrize("step_name", ROLLBACK_STEP_NAMES)
    def test_every_rollback_step_requires_a_run_id(self, step_name: str) -> None:
        """Refuse to build a rollback step that no marker could scope."""
        with pytest.raises(ValueError, match=f"{step_name} requires spec.run_id"):
            PackagesInstallStrategy().build_rollback_step(
                step_name, "node00", _spec(OperatingSystem.UBUNTU, None)
            )

    def test_remove_data_removes_the_marker_last(self) -> None:
        """Remove the marker after everything else, so a retried rollback still runs."""
        action = PackagesInstallStrategy().build_rollback_step(
            "remove_data", "node00", _spec(OperatingSystem.UBUNTU)
        )

        lines = _body(action.command).strip().splitlines()
        assert lines[-2] == f"rm -rf {RUN_RECORD_PATH}"
        assert lines[-1] == f"rm -f {OWNERSHIP_MARKER_PATH}"

    def test_unknown_rollback_step_name_raises(self) -> None:
        """Reject a forward step name as a rollback step; no silent no-op."""
        with pytest.raises(
            ValueError, match="not a PackagesInstallStrategy rollback step"
        ):
            PackagesInstallStrategy().build_rollback_step(
                "install_package", "node00", _spec(OperatingSystem.UBUNTU)
            )

    def test_purge_package_without_a_record_uses_apt_get_on_ubuntu(self) -> None:
        """Purge the package through apt-get, not dnf, when Ubuntu's record lists no packages."""
        action = PackagesInstallStrategy().build_rollback_step(
            "purge_package", "node00", _spec(OperatingSystem.UBUNTU)
        )

        assert f"{APT_REMOVE} percona-server-mongodb" in " ".join(action.command)

    def test_purge_package_without_a_record_uses_dnf_on_rocky(self) -> None:
        """Purge the package through dnf, not apt-get, when Rocky's record lists no packages."""
        action = PackagesInstallStrategy().build_rollback_step(
            "purge_package", "node00", _spec(OperatingSystem.ROCKY)
        )

        assert (
            "dnf remove -y --setopt=clean_requirements_on_remove=True "
            "percona-server-mongodb"
        ) in " ".join(action.command)

    @pytest.mark.parametrize(
        ("os_", "remove", "repository_dir"),
        [
            (
                OperatingSystem.UBUNTU,
                f"{APT_REMOVE} percona-release",
                "/etc/apt/sources.list.d",
            ),
            (
                OperatingSystem.ROCKY,
                "dnf remove -y percona-release",
                "/etc/yum.repos.d",
            ),
        ],
    )
    def test_restore_repository_uses_the_os_s_tools(
        self, os_: OperatingSystem, remove: str, repository_dir: str
    ) -> None:
        """Remove percona-release and put back the OS's own repository directory."""
        action = PackagesInstallStrategy().build_rollback_step(
            "restore_repository", "node00", _spec(os_)
        )

        body = _body(action.command)
        assert remove in body
        assert f"rm -f {repository_dir}/percona*" in body


def _recording_bin(
    tmp_path: Path,
    fakes: list[str],
    outputs: dict[str, str] | None = None,
    real: tuple[str, ...] = (),
) -> Path:
    """Build a ``PATH`` directory with ``cat``/``rm``/``awk`` and fakes that log their argv.

    Each fake appends its name and arguments to ``calls.log`` in ``tmp_path``.

    :param tmp_path: The test's scratch directory.
    :param fakes: The commands to fake.
    :param outputs: What a fake prints, keyed by the exact call as ``calls.log``
        records it; every other call prints nothing.
    :param real: More real tools to put on the ``PATH``.
    :return: The directory.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("cat", "rm", "awk", *real):
        found = shutil.which(tool)
        assert found is not None
        (bin_dir / tool).symlink_to(found)
    log = tmp_path / "calls.log"
    for fake in fakes:
        path = bin_dir / fake
        replies = "".join(
            f'[ "{fake} $*" = {shlex.quote(call)} ] && printf "%s" {shlex.quote(out)}\n'
            for call, out in (outputs or {}).items()
            if call.split(" ", 1)[0] == fake
        )
        path.write_text(
            f'#!/bin/sh\necho "{fake} $*" >> {shlex.quote(str(log))}\n{replies}exit 0\n'
        )
        path.chmod(0o755)
    return bin_dir


def _fake_bin(
    tmp_path: Path, *, with_mongod: bool, ss_output: str = "", with_curl: bool = True
) -> Path:
    """Build a ``PATH`` directory with the real tools pre_check needs and fake ones.

    ``ss`` is always a fake, so the port check answers about the test's listeners
    rather than whatever the machine running the tests happens to have on 27017.

    :param tmp_path: The test's scratch directory.
    :param with_mongod: Whether a ``mongod`` is on this ``PATH``.
    :param ss_output: What the fake ``ss`` prints: nothing for a free port.
    :param with_curl: Whether a ``curl`` is on this ``PATH``.
    :return: The directory.
    """
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for tool in ("df", "tail", "ls", "dirname", "sed", "head", "tr"):
        real = shutil.which(tool)
        assert real is not None
        (bin_dir / tool).symlink_to(real)
    fakes = ["apt-get", "getent"]
    if with_mongod:
        fakes.append("mongod")
    if with_curl:
        fakes.append("curl")
    for fake in fakes:
        path = bin_dir / fake
        path.write_text("#!/bin/sh\nexit 0\n")
        path.chmod(0o755)
    ss = bin_dir / "ss"
    ss.write_text(f"#!/bin/sh\nprintf '%s' {shlex.quote(ss_output)}\n")
    ss.chmod(0o755)
    return bin_dir


class TestPreCheckCommand:
    """Run pre_check's dispatch script for real against scratch paths."""

    @pytest.fixture
    def paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[Path, Path]:
        """Point the fixed paths, the keyFile's included, at scratch paths, with a 1-byte minimum."""
        config = tmp_path / "mongod.conf"
        data = tmp_path / "data"
        os_release = tmp_path / "os-release"
        os_release.write_text(_UBUNTU_22_04)
        monkeypatch.setattr(packages, "OS_RELEASE_PATH", str(os_release))
        monkeypatch.setattr(packages, "CONFIG_PATH", str(config))
        monkeypatch.setattr(packages, "KEY_FILE_PATH", str(tmp_path / "mongod.key"))
        monkeypatch.setattr(packages, "MIN_DATA_DISK_BYTES", 1)
        monkeypatch.setattr(
            packages,
            "EXTRA_MONGOD_DIRS",
            (str(tmp_path / "usr-local-bin"), str(tmp_path / "opt" / "*" / "bin")),
        )
        return config, data

    def _run(
        self,
        tmp_path: Path,
        *,
        with_mongod: bool = False,
        ss_output: str = "",
        with_curl: bool = True,
    ) -> subprocess.CompletedProcess[str]:
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={"data_path": str(tmp_path / "data")}
        )
        action = PackagesInstallStrategy().build_step("pre_check", "node00", spec)
        bin_dir = _fake_bin(
            tmp_path, with_mongod=with_mongod, ss_output=ss_output, with_curl=with_curl
        )
        return _run_step(action, tmp_path, bin_dir)

    def test_passes_on_a_clean_host(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Pass on a host with no MongoDB anywhere and enough disk."""
        result = self._run(tmp_path)

        assert result.returncode == 0, result.stderr

    def test_fails_on_ubuntu_without_curl(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Fail before any change when configure_repository could not download."""
        result = self._run(tmp_path, with_curl=False)

        assert result.returncode == 1
        assert result.stderr.strip() == "pre_check: curl not found"

    def test_passes_with_an_empty_data_directory(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Pass with an empty data directory, measuring its free space."""
        paths[1].mkdir()

        result = self._run(tmp_path)

        assert result.returncode == 0, result.stderr

    def test_passes_with_a_link_to_an_empty_data_directory(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Pass with a data path linking to an empty directory, such as one on another volume."""
        volume = tmp_path / "volume"
        volume.mkdir()
        paths[1].symlink_to(volume)

        result = self._run(tmp_path)

        assert result.returncode == 0, result.stderr

    def test_fails_when_mongod_is_on_path(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Fail when a mongod is installed: the host runs a MongoDB of its own."""
        result = self._run(tmp_path, with_mongod=True)

        assert result.returncode != 0
        assert "mongod is already installed" in result.stderr

    @pytest.mark.parametrize(
        "where", [("usr-local-bin",), ("opt", "mongodb-linux-x86_64-8.0.4", "bin")]
    )
    def test_fails_when_mongod_is_outside_sudo_s_path(
        self, tmp_path: Path, paths: tuple[Path, Path], where: tuple[str, ...]
    ) -> None:
        """Fail on a tarball mongod ``command -v`` cannot see, naming where it is.

        :param where: The directory under ``tmp_path`` the mongod is in.
        """
        directory = tmp_path.joinpath(*where)
        directory.mkdir(parents=True)
        mongod = directory / "mongod"
        mongod.write_text("#!/bin/sh\nexit 0\n")
        mongod.chmod(0o755)

        result = self._run(tmp_path)

        assert result.returncode != 0
        assert result.stderr == f"pre_check: mongod is already installed at {mongod}\n"

    def test_fails_when_ss_reports_a_listener_naming_its_process(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Fail when the port is taken, naming the process ``ss`` says holds it."""
        result = self._run(
            tmp_path,
            ss_output="LISTEN 0 4096 0.0.0.0:27017 0.0.0.0:* "
            'users:(("mongod",pid=812,fd=11))\n',
        )

        assert result.returncode != 0
        assert result.stderr == (
            "pre_check: port 27017 is already in use (pid 812, mongod)\n"
        )

    def test_fails_when_ss_reports_a_listener_it_cannot_attribute(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Fail all the same when ``ss`` shows no process, as it does for non-root."""
        result = self._run(
            tmp_path, ss_output="LISTEN 0 4096 0.0.0.0:27017 0.0.0.0:*\n"
        )

        assert result.returncode != 0
        assert "port 27017 is already in use (held by an unknown process)" in (
            result.stderr
        )

    @pytest.mark.skipif(
        not Path("/proc/net/tcp").exists(), reason="needs Linux's /proc/net/tcp"
    )
    @pytest.mark.parametrize(
        ("command_readable", "holder"),
        [(True, "(pid {pid}, "), (False, "(pid {pid})\n")],
        ids=["named", "command-gone"],
    )
    def test_falls_back_to_proc_without_ss(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path],
        holder: str,
        *,
        command_readable: bool,
    ) -> None:
        """Find a real listener through ``/proc/net/tcp`` on a host with no ``ss``.

        The holder can exit between its socket being found and its command being
        read, and the port is still worth naming then.

        :param holder: How the message names the holder.
        :param command_readable: Whether ``/proc/<pid>/comm`` can be read.
        """
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            port = listener.getsockname()[1]
            spec = _spec(OperatingSystem.UBUNTU).model_copy(
                update={"data_path": str(tmp_path / "data"), "port": port}
            )
            action = PackagesInstallStrategy().build_step("pre_check", "node00", spec)
            bin_dir = _fake_bin(tmp_path, with_mongod=False)
            (bin_dir / "ss").unlink()
            for tool in ("awk", "find", "cat"):
                real = shutil.which(tool)
                assert real is not None
                (bin_dir / tool).symlink_to(real)
            if not command_readable:
                (bin_dir / "cat").unlink()
                (bin_dir / "cat").write_text("#!/bin/sh\nexit 1\n")
                (bin_dir / "cat").chmod(0o755)

            result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode != 0
        assert (
            f"port {port} is already in use {holder.format(pid=os.getpid())}"
            in result.stderr
        )

    @pytest.mark.parametrize("name", ["mongod.conf", "mongod.key"])
    @pytest.mark.parametrize(
        "make",
        [
            lambda path: path.write_text("net: {}\n"),
            lambda path: path.symlink_to(path.with_name("gone")),
        ],
        ids=["file", "dangling-link"],
    )
    def test_fails_when_the_config_or_key_file_exists(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path],
        name: str,
        make: Callable[[Path], int | None],
    ) -> None:
        """Fail when a mongod.conf or keyFile from someone else's install is present, even as a dangling link."""
        present = paths[0].with_name(name)
        make(present)

        result = self._run(tmp_path)

        assert result.returncode != 0
        assert f"{present} already exists" in result.stderr

    @pytest.mark.parametrize(
        ("data_path", "log_path", "refused"),
        [
            (RUN_RECORD_PATH, None, RUN_RECORD_PATH),
            (f"{RUN_RECORD_PATH}/data", None, f"{RUN_RECORD_PATH}/data"),
            (None, f"{RUN_RECORD_PATH}/mongod.log", f"{RUN_RECORD_PATH}/mongod.log"),
            (None, OWNERSHIP_MARKER_PATH, OWNERSHIP_MARKER_PATH),
        ],
        ids=[
            "data-path-is-the-record",
            "data-path-below-it",
            "log-in-it",
            "log-is-the-marker",
        ],
    )
    @pytest.mark.usefixtures("paths")
    def test_fails_on_a_path_where_the_install_keeps_its_record(
        self,
        tmp_path: Path,
        data_path: str | None,
        log_path: str | None,
        refused: str,
    ) -> None:
        """Fail before the claim when the data or log path is the run's record or marker, or lies below either."""
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={
                "data_path": data_path or str(tmp_path / "data"),
                "log_path": log_path or str(tmp_path / "log" / "mongod.log"),
            }
        )
        action = PackagesInstallStrategy().build_step("pre_check", "node00", spec)

        result = _run_step(action, tmp_path, _fake_bin(tmp_path, with_mongod=False))

        assert result.returncode == 1
        assert f"pre_check: {refused} is " in result.stderr

    @pytest.mark.usefixtures("paths")
    def test_passes_a_path_beside_where_the_install_keeps_its_record(
        self, tmp_path: Path
    ) -> None:
        """Pass a data path whose name only starts with the run record's."""
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={"data_path": f"{RUN_RECORD_PATH}-data"}
        )
        action = PackagesInstallStrategy().build_step("pre_check", "node00", spec)

        result = _run_step(action, tmp_path, _fake_bin(tmp_path, with_mongod=False))

        assert result.returncode == 0, result.stderr

    def test_fails_when_the_data_directory_is_not_empty(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Fail on existing data files, exactly what rollback must never delete."""
        paths[1].mkdir()
        (paths[1] / "WiredTiger").write_text("")

        result = self._run(tmp_path)

        assert result.returncode != 0
        assert "is not empty" in result.stderr

    def test_fails_when_the_data_directory_cannot_be_listed(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Fail when ``ls`` fails on the data directory, rather than taking it as empty."""
        paths[1].mkdir()
        bin_dir = _fake_bin(tmp_path, with_mongod=False)
        (bin_dir / "ls").unlink()
        (bin_dir / "ls").write_text(
            "#!/bin/sh\necho 'ls: cannot open directory' >&2\nexit 2\n"
        )
        (bin_dir / "ls").chmod(0o755)
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={"data_path": str(paths[1])}
        )
        action = PackagesInstallStrategy().build_step("pre_check", "node00", spec)

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == 1
        assert f"pre_check: {paths[1]} could not be listed" in result.stderr

    @pytest.mark.parametrize(
        "make",
        [
            lambda path: path.write_text(""),
            lambda path: path.symlink_to(path.with_name("gone")),
        ],
        ids=["file", "dangling-link"],
    )
    def test_fails_when_the_data_path_is_not_a_directory(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path],
        make: Callable[[Path], int | None],
    ) -> None:
        """Fail on anything but a directory at the data path, which ``configure_mongod`` could not create."""
        make(paths[1])

        result = self._run(tmp_path)

        assert result.returncode == 1, result.stderr
        assert f"pre_check: {paths[1]} is not a directory" in result.stderr

    def test_fails_without_enough_disk_space(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Fail with less free space than the minimum, naming why."""
        monkeypatch.setattr(packages, "MIN_DATA_DISK_BYTES", 2**62)

        result = self._run(tmp_path)

        assert result.returncode != 0
        assert re.search(
            r"pre_check: the data directory \S+ needs at least 4294967296 GiB free, "
            r"but \S+ has \d+\.\d GiB$",
            result.stderr.strip(),
        ), result.stderr

    def test_fails_when_free_space_cannot_be_measured(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Fail closed when ``df`` prints nothing, instead of passing the check."""
        action = PackagesInstallStrategy().build_step(
            "pre_check", "node00", _spec(OperatingSystem.UBUNTU)
        )
        bin_dir = _fake_bin(tmp_path, with_mongod=False)
        (bin_dir / "df").unlink()
        (bin_dir / "df").write_text("#!/bin/sh\nexit 1\n")
        (bin_dir / "df").chmod(0o755)

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode != 0
        assert "could not measure free space" in result.stderr

    def test_measures_the_nearest_existing_ancestor_of_a_missing_data_path(
        self, tmp_path: Path, paths: tuple[Path, Path]
    ) -> None:
        """Measure the mount a missing data path will live on, not ``/``.

        ``/mnt/mongo/data`` can be absent while ``/mnt/mongo`` is a distinct,
        already-mounted volume; falling straight back to ``/`` would report the
        wrong filesystem's free space.
        """
        mount_point = tmp_path / "mnt-mongo"
        mount_point.mkdir()
        spec = _spec(OperatingSystem.UBUNTU).model_copy(
            update={"data_path": str(mount_point / "data")}
        )
        action = PackagesInstallStrategy().build_step("pre_check", "node00", spec)
        bin_dir = _fake_bin(tmp_path, with_mongod=False)
        log = tmp_path / "df.log"
        (bin_dir / "df").unlink()
        (bin_dir / "df").write_text(
            f'#!/bin/sh\necho "$3" >> {shlex.quote(str(log))}\necho 999999999999\n'
        )
        (bin_dir / "df").chmod(0o755)

        result = _run_step(action, tmp_path, bin_dir)

        assert result.returncode == 0, result.stderr
        assert log.read_text().splitlines() == [str(mount_point)]


#: One error entry of mongod's JSON log, as the port-taken failure writes it.
_LISTENER_ERROR = (
    '{"t":{"$date":"2026-10-07T10:00:00.000+00:00"},"s":"E",  "c":"NETWORK",  '
    '"id":23024,   "ctx":"initandlisten","msg":"Error setting up listener",'
    '"attr":{"error":{"code":9001,"codeName":"SocketException",'
    '"errmsg":"Address already in use"}}}'
)

#: What a failed start leaves in mongod's log around :data:`_LISTENER_ERROR`:
#: long informational entries on either side of it.
_LISTENER_FAILURE_LOG = [
    (
        '{"t":{"$date":"2026-10-07T10:00:00.000+00:00"},"s":"I",  "c":"CONTROL",  '
        '"id":4615611, "ctx":"initandlisten","msg":"MongoDB starting","attr":{'
        '"pid":812,"port":27017,"dbPath":"/var/lib/mongo","architecture":"64-bit",'
        '"host":"node00"}}'
    ),
    (
        '{"t":{"$date":"2026-10-07T10:00:00.000+00:00"},"s":"I",  "c":"CONTROL",  '
        '"id":21951,   "ctx":"initandlisten","msg":"Options set by command line",'
        '"attr":{"options":{"config":"/etc/mongod.conf","net":{"bindIp":'
        '"127.0.0.1,10.0.0.5","port":27017},"processManagement":{"fork":true,'
        '"pidFilePath":"/var/run/mongod.pid"},"replication":{"replSetName":"rs0"},'
        '"storage":{"dbPath":"/var/lib/mongo"},"systemLog":{"destination":"file",'
        '"logAppend":true,"path":"/var/log/mongo/mongod.log"}}}}'
    ),
    _LISTENER_ERROR,
    (
        '{"t":{"$date":"2026-10-07T10:00:00.000+00:00"},"s":"I",  "c":"REPL",     '
        '"id":4784900, "ctx":"initandlisten","msg":"Stepping down the '
        'ReplicationCoordinator for shutdown","attr":{"waitTimeMillis":15000}}'
    ),
    (
        '{"t":{"$date":"2026-10-07T10:00:00.000+00:00"},"s":"I",  "c":"CONTROL",  '
        '"id":20565,   "ctx":"initandlisten","msg":"Now exiting"}'
    ),
    (
        '{"t":{"$date":"2026-10-07T10:00:00.000+00:00"},"s":"I",  "c":"CONTROL",  '
        '"id":23138,   "ctx":"initandlisten","msg":"Shutting down",'
        '"attr":{"exitCode":48}}'
    ),
]

#: The unit's journal after a restart that failed, oldest first, as
#: ``journalctl -o cat`` prints it.
_JOURNAL = [
    "Started mongod.service - MongoDB Database Server.",
    "Stopping mongod.service - MongoDB Database Server...",
    "mongod.service: Deactivated successfully.",
    "Stopped mongod.service - MongoDB Database Server.",
    "Starting mongod.service - MongoDB Database Server...",
    "mongod.service: Control process exited, code=exited, status=48/n/a",
    "mongod.service: Failed with result 'exit-code'.",
    "Failed to start mongod.service - MongoDB Database Server.",
]

#: A ``journalctl`` printing :data:`_JOURNAL`, honouring ``-n`` and ``-o cat``:
#: without ``-o cat`` every line carries its timestamp, host and unit.
_FAKE_JOURNALCTL = (
    "n=10; prefix='Oct 07 10:00:00 node00 systemd[1]: '\n"
    "while [ $# -gt 0 ]; do\n"
    '  case "$1" in -n) n=$2; shift;; -o) [ "$2" = cat ] && prefix=; shift;; esac\n'
    "  shift\n"
    "done\n"
    f"printf '%s\\n' {' '.join(shlex.quote(line) for line in _JOURNAL)}"
    ' | tail -n "$n" | awk -v p="$prefix" \'{ print p $0 }\'\n'
)


@pytest.mark.usefixtures("scratch_record")
class TestMongodDiagnostics:
    """Run start_service and verify for real, with a mongod that will not come up."""

    @pytest.fixture(autouse=True)
    def _short_wait(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Keep verify's wait for a mongod that never answers to a second."""
        monkeypatch.setattr(packages, "MONGOD_READY_WAIT_S", 1)

    def _run(
        self,
        tmp_path: Path,
        step_name: str,
        *,
        fails: bool,
        log_lines: list[str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run one step with ``systemctl``/``mongosh``/``journalctl`` faked.

        :param tmp_path: The test's scratch directory.
        :param step_name: ``start_service`` or ``verify``.
        :param fails: Whether ``systemctl restart`` and ``mongosh`` fail.
        :param log_lines: mongod's log, or ``None`` for no log file at all.
        :return: The finished process.
        """
        log = tmp_path / "mongod.log"
        if log_lines is not None:
            log.write_text("".join(f"{line}\n" for line in log_lines))
        spec = _spec(OperatingSystem.UBUNTU).model_copy(update={"log_path": str(log)})
        action = PackagesInstallStrategy().build_step(step_name, "node00", spec)
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        for tool in ("tail", "awk", "date", "mkdir", "sleep", "timeout"):
            real = shutil.which(tool)
            assert real is not None
            (bin_dir / tool).symlink_to(real)
        failing = (
            '[ "$1" = enable ] && exit 0\n'
            'echo "Job for mongod.service failed." >&2\nexit 1\n'
        )
        fakes = {
            "systemctl": failing if fails else "exit 0\n",
            "mongosh": "exit 1\n" if fails else "exit 0\n",
            "journalctl": _FAKE_JOURNALCTL,
        }
        for name, script in fakes.items():
            path = bin_dir / name
            path.write_text(f"#!/bin/sh\n{script}")
            path.chmod(0o755)
        return _run_step(action, tmp_path, bin_dir)

    @pytest.mark.parametrize("step_name", ["start_service", "verify"])
    def test_ends_stderr_with_mongod_s_own_error(
        self, tmp_path: Path, step_name: str
    ) -> None:
        """End with the log's error entry, down to its message and error."""
        result = self._run(
            tmp_path, step_name, fails=True, log_lines=_LISTENER_FAILURE_LOG
        )

        assert result.returncode == 1
        assert result.stderr.endswith(
            "mongod.service: Control process exited, code=exited, status=48/n/a\n"
            "mongod.service: Failed with result 'exit-code'.\n"
            "Failed to start mongod.service - MongoDB Database Server.\n"
            "Error setting up listener: Address already in use\n"
        )

    @pytest.mark.parametrize("step_name", ["start_service", "verify"])
    def test_fits_the_journal_and_the_error_in_the_step_s_detail(
        self, tmp_path: Path, step_name: str
    ) -> None:
        """Keep both the unit's exit status and mongod's error within the cap."""
        result = self._run(
            tmp_path, step_name, fails=True, log_lines=_LISTENER_FAILURE_LOG
        )

        detail = describe_task_failure(
            None,
            {NomadStep.RUN_SCRIPT: {TaskLogType.STDERR: result.stderr}},
            default_step=NomadStep.RUN_SCRIPT,
        )

        assert "code=exited, status=48/n/a" in detail
        assert detail.endswith("Error setting up listener: Address already in use")

    def test_prints_only_the_last_error_entries_each_cut_short(
        self, tmp_path: Path
    ) -> None:
        """Print the last three error entries, none longer than 200 characters."""
        errors = [
            f'{{"s":"E","msg":"error {n}","attr":{{"error":"{"x" * 300}"}}}}'
            for n in range(5)
        ]

        result = self._run(tmp_path, "start_service", fails=True, log_lines=errors)

        printed = result.stderr.splitlines()[-3:]
        assert [line[:9] for line in printed] == ["error 2: ", "error 3: ", "error 4: "]
        assert {len(line) for line in printed} == {200}

    @pytest.mark.parametrize(
        ("log_lines", "ending"),
        [
            (["plain text line"], "plain text line"),
            (
                [
                    '{"s":"I","msg":"Build Info"}',
                    '{"s":"I","msg":"Waiting for connections","attr":{"port":27017}}',
                ],
                "Build Info\nWaiting for connections",
            ),
        ],
        ids=["text", "json"],
    )
    def test_prints_the_log_s_end_when_it_has_no_error_entry(
        self, tmp_path: Path, log_lines: list[str], ending: str
    ) -> None:
        """Print the last lines of a log without error entries, rather than nothing.

        :param log_lines: mongod's log.
        :param ending: How stderr ends.
        """
        result = self._run(tmp_path, "start_service", fails=True, log_lines=log_lines)

        assert result.returncode == 1
        assert result.stderr.rstrip().endswith(ending)

    def test_survives_a_missing_log(self, tmp_path: Path) -> None:
        """Fail with the command's own code even when there is no log to read."""
        result = self._run(tmp_path, "start_service", fails=True)

        assert result.returncode == 1
        assert result.stderr.endswith(
            "Failed to start mongod.service - MongoDB Database Server.\n"
        )

    @pytest.mark.parametrize("step_name", ["start_service", "verify"])
    def test_says_nothing_when_mongod_comes_up(
        self, tmp_path: Path, step_name: str
    ) -> None:
        """Print no diagnostics for a step that succeeded."""
        result = self._run(
            tmp_path, step_name, fails=False, log_lines=[_LISTENER_ERROR]
        )

        assert result.returncode == 0
        assert result.stderr == ""


class TestRollbackCommands:
    """Run rollback steps' dispatch scripts for real against scratch paths."""

    @pytest.fixture
    def paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> tuple[Path, Path, Path]:
        """Point the fixed paths, the keyFile's and the mount table's included, at scratch copies holding a config file and data."""
        config = tmp_path / "mongod.conf"
        data = tmp_path / "data"
        marker = tmp_path / "mongod.om-bootstrap"
        _scratch_host(tmp_path, monkeypatch)
        (tmp_path / "mountinfo").write_text("")
        monkeypatch.setattr(packages, "MOUNTINFO_PATH", str(tmp_path / "mountinfo"))
        monkeypatch.setattr(packages, "CONFIG_PATH", str(config))
        monkeypatch.setattr(packages, "KEY_FILE_PATH", str(tmp_path / "mongod.key"))
        monkeypatch.setattr(packages, "APT_DOWNLOAD_PATH", str(tmp_path / "debs"))
        config.write_text("net: {}\n")
        data.mkdir()
        (data / "WiredTiger").write_text("")
        (tmp_path / "log").mkdir()
        (tmp_path / "log" / "mongod.log").write_text("")
        return config, data, marker

    @staticmethod
    def _record(
        tmp_path: Path,
        *created: str,
        packages_before: str = "",
        config_files: str = "",
        planned: str = "",
        mongod_group: str = "",
        data_directory: Path | None = None,
        started: bool = True,
    ) -> Path:
        """Write the record ``configure_repository`` and ``install_package`` leave, as these lines say.

        :param tmp_path: The test's scratch directory; the record goes in ``record``.
        :param created: The lines of ``created``, one each; ``parents`` gets, as the
            claim writes it, the device and inode of the directory each ``directory``
            or ``file`` line's path is in, when that directory is there.
        :param packages_before: The body of ``packages``, written even when empty.
        :param config_files: The body of ``config-files``, written even when empty.
        :param planned: The body of ``planned``, written even when empty.
        :param mongod_group: The body of ``mongod-group``, written even when empty.
        :param data_directory: The data directory the claim saw, recorded by its
            resolved path, device and inode; ``None`` leaves ``data-directory`` out,
            as for a data path the host did not have.
        :param started: Whether ``install-started`` is there, as ``install_package``
            leaves it.
        :return: The record directory.
        """
        record = tmp_path / "record"
        (record / "repositories").mkdir(parents=True)
        (record / "created").write_text("".join(f"{line}\n" for line in created))
        paths = [
            Path(line.split(" ", 1)[1])
            for line in created
            if line.startswith(("directory ", "file "))
        ]
        (record / "parents").write_text(
            "".join(
                f"{parent.st_dev}:{parent.st_ino} {path}\n"
                for path in paths
                if path.parent.exists()
                for parent in [path.parent.stat()]
            )
        )
        (record / "packages").write_text(packages_before)
        (record / "config-files").write_text(config_files)
        (record / "planned").write_text(planned)
        (record / "mongod-group").write_text(mongod_group)
        if started:
            (record / "install-started").write_text("")
        if data_directory is not None:
            identity = data_directory.stat()
            (record / "data-directory").write_text(
                f"{data_directory.resolve()}\n{identity.st_dev}:{identity.st_ino}\n"
            )
        return record

    @staticmethod
    def _bin(tmp_path: Path, outputs: dict[str, str] | None = None) -> Path:
        return _recording_bin(
            tmp_path,
            [
                "systemctl",
                "apt-get",
                "dpkg",
                "dnf",
                "rpm",
                "userdel",
                "groupadd",
                "gpasswd",
                "groupdel",
                "getent",
            ],
            outputs,
            real=("grep", "find", "cp", "cut", "stat", "sed", "dirname", "realpath"),
        )

    @staticmethod
    def _script(tmp_path: Path, fake: str, body: str) -> None:
        """Make the fake ``fake`` :meth:`_bin` built log its call, then run ``body``."""
        log = shlex.quote(str(tmp_path / "calls.log"))
        (tmp_path / "bin" / fake).write_text(
            f'#!/bin/sh\necho "{fake} $*" >> {log}\n{body}\n'
        )

    def _fail(self, tmp_path: Path, fake: str, code: int) -> None:
        """Make the fake ``fake`` :meth:`_bin` built log its call and exit ``code``."""
        self._script(tmp_path, fake, f"exit {code}")

    @staticmethod
    def _packages(
        tmp_path: Path,
        os_: OperatingSystem,
        *installed: str,
        requires: Sequence[tuple[str, str]] = (),
        provides: Mapping[str, str] | None = None,
        listing_exit: int = 0,
        purge_exit: int = 0,
    ) -> None:
        """Make the OS's package tools list ``installed`` and find no package by name.

        The listing, ``dpkg-query``'s or ``rpm -qa``'s, prints a line per entry and
        exits ``listing_exit``. Each ``(dependent, requirement)`` pair in ``requires`` is
        reported by a dry run given a package that satisfies the requirement but not
        the dependent: dpkg's names the requirement, a package, and ``rpm -e --test``
        prints it, a capability or rich dependency, when given a package ``provides``
        maps one of its capabilities to. ``rpm -q --whatprovides`` answers from
        ``provides`` alone. ``dpkg -s`` and ``rpm -q`` exit 1 and are not logged, and
        ``dpkg --purge`` and ``rpm -e`` are logged and exit ``purge_exit``.

        :param tmp_path: The test's scratch directory, where :meth:`_bin` built ``bin``.
        :param os_: The host's OS.
        :param installed: The listing's lines.
        :param requires: The ``(dependent, requirement)`` pairs the dry runs check.
        :param provides: The package providing each capability, on Rocky.
        :param listing_exit: What the listing exits with.
        :param purge_exit: What the purge exits with.
        """
        log = shlex.quote(str(tmp_path / "calls.log"))
        lines = " ".join(shlex.quote(line) for line in installed)
        listing = f"printf '%s\\n' {lines}\nexit {listing_exit}"
        tool = "dpkg" if os_ is OperatingSystem.UBUNTU else "rpm"
        answers = (
            f'case "$1" in -s|-q) exit 1 ;; esac\necho "{tool} $*" >> {log}\n'
            f"exit {purge_exit}"
        )
        if os_ is OperatingSystem.UBUNTU:
            report = "".join(
                f'  case " $* " in *" {dependency} "*) case " $* " in *" {dependent} "*) ;;'
                f' *) echo "dpkg: dependency problems prevent removal of {dependency}:"'
                " ;; esac ;; esac\n"
                for dependent, dependency in requires
            )
            scripts = {
                "dpkg-query": listing,
                "dpkg": (
                    'case "$1" in --print-architecture) echo amd64; exit 0 ;; esac\n'
                    'case " $* " in *" --no-act "*)\n'
                    f"{report}  exit 1 ;;\nesac\n{answers}"
                ),
            }
        else:
            providers = provides or {}
            report = "".join(
                f'  case " $* " in *" {provider} "*) case " $* " in *" {dependent} "*) ;;'
                f" *) printf '\\t%s is needed by (installed) %s\\n'"
                f" {shlex.quote(requirement)} {dependent} ;; esac ;; esac\n"
                for dependent, requirement in requires
                for capability, provider in providers.items()
                if re.search(rf"(^|[ (]){re.escape(capability)}($|[ )])", requirement)
            )
            whatprovides = "".join(
                f"    {shlex.quote(capability)}) echo {provider}; exit 0 ;;\n"
                for capability, provider in providers.items()
            )
            scripts = {
                "rpm": (
                    f'if [ "$1" = -qa ]; then\n{listing}\nfi\n'
                    'if [ "$1 $2" = "-e --test" ]; then\n'
                    f"{report}  exit 1\nfi\n"
                    'if [ "$1 $2" = "-q --whatprovides" ]; then\n'
                    '  for cap; do :; done\n  case "$cap" in\n'
                    f"{whatprovides}  esac\n"
                    '  echo "no package provides $cap"; exit 1\n'
                    f"fi\n{answers}"
                )
            }
        for name, script in scripts.items():
            path = tmp_path / "bin" / name
            path.write_text(f"#!/bin/sh\n{script}\n")
            path.chmod(0o755)

    def _run(
        self,
        tmp_path: Path,
        step_name: str,
        os_: OperatingSystem = OperatingSystem.UBUNTU,
        *,
        succeeds: bool = True,
        data: Path | None = None,
        log: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        spec = _spec(os_).model_copy(
            update={
                "data_path": str(data or tmp_path / "data"),
                "log_path": str(log or tmp_path / "log" / "mongod.log"),
            }
        )
        action = PackagesInstallStrategy().build_rollback_step(
            step_name, "node00", spec
        )
        bin_dir = tmp_path / "bin"
        if not bin_dir.exists():
            self._bin(tmp_path)
        result = _run_step(action, tmp_path, bin_dir)
        assert (result.returncode == 0) is succeeds, result.stderr
        return result

    def _run_all(self, tmp_path: Path) -> list[str]:
        """Run every rollback step in order and return the faked commands' calls."""
        for step_name in ROLLBACK_STEP_NAMES:
            self._run(tmp_path, step_name)
        log = tmp_path / "calls.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_leaves_a_host_without_the_marker_untouched(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Leave a MongoDB this strategy never installed intact."""
        config, data, _marker = paths
        record = self._record(tmp_path, f"directory {data}")
        downloads = tmp_path / "debs"
        downloads.mkdir()

        calls = self._run_all(tmp_path)

        assert calls == []
        assert config.exists()
        assert downloads.exists()
        assert (data / "WiredTiger").exists()
        assert record.exists()

    def test_leaves_another_runs_install_untouched(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Make every step a no-op when the marker holds a different run's id.

        The host an earlier run bootstrapped keeps its marker; a later run
        that fails ``pre_check`` there and rolls back must not destroy it.
        """
        config, data, marker = paths
        marker.write_text(f"{OTHER_RUN_ID}\n")

        downloads = tmp_path / "debs"
        downloads.mkdir()

        calls = self._run_all(tmp_path)

        assert calls == []
        assert config.exists()
        assert downloads.exists()
        assert (data / "WiredTiger").exists()
        assert marker.read_text() == f"{OTHER_RUN_ID}\n"

    def test_removes_what_the_run_added_and_restores_the_repositories(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Remove what the record shows the run added, then the record and marker.

        ``percona-release setup`` renamed the host's own Percona repository to
        ``.bak`` and added the PSMDB one; rollback puts the host's back as it was.
        """
        config, data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        key = tmp_path / "mongod.key"
        key.write_text("key\n")
        log_dir = tmp_path / "log"
        record = self._record(
            tmp_path,
            "package percona-release",
            f"directory {data}",
            f"directory {log_dir}",
            "user mongod",
            "group mongod",
        )
        (record / "repositories" / "percona-pmm3-client-release.list").write_text(
            "deb pmm3\n"
        )
        sources = tmp_path / "sources"
        (sources / "percona-pmm3-client-release.list.bak").write_text("deb pmm3\n")
        (sources / "percona-psmdb-80-release.list").write_text("deb psmdb\n")

        calls = self._run_all(tmp_path)

        assert calls == [
            "systemctl disable --now mongod",
            "dpkg -s percona-server-mongodb",
            f"{APT_REMOVE} percona-server-mongodb",
            "apt-get -s autoremove",
            "getent passwd mongod",
            "userdel mongod",
            "getent group mongod",
            "groupdel mongod",
            "dpkg -s percona-release",
            f"{APT_REMOVE} percona-release",
        ]
        assert not config.exists()
        assert not key.exists()
        assert not data.exists()
        assert not log_dir.exists()
        assert [path.name for path in sources.iterdir()] == [
            "percona-pmm3-client-release.list"
        ]
        assert (sources / "percona-pmm3-client-release.list").read_text() == (
            "deb pmm3\n"
        )
        assert not record.exists()
        assert not marker.exists()

    @pytest.mark.parametrize(
        "entries",
        [[_RecordEntry.INSTALL_STARTED], []],
        ids=["started", "not-started"],
    )
    def test_leaves_no_mongosh_state_after_verify(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        entries: list[_RecordEntry],
    ) -> None:
        """Remove mongosh's state with the record, whether or not ``install-started`` is in it."""
        _config, data, marker = paths
        record = _claim_host(tmp_path, OperatingSystem.UBUNTU, data)
        for entry in entries:
            (record / entry).touch()
        shutil.rmtree(tmp_path / "bin")
        verify = PackagesInstallStrategy().build_step(
            "verify", "node00", _spec(OperatingSystem.UBUNTU)
        )
        verified = _run_with_stand_ins(
            verify.command[-1], tmp_path, mongosh=_MONGOSH_WRITING_ITS_HOME
        )
        assert verified.returncode == 0, verified.stderr
        assert (record / _RecordEntry.MONGOSH_HOME / _MONGOSH_STATE).is_file()
        shutil.rmtree(tmp_path / "bin")
        self._bin(tmp_path)
        self._packages(tmp_path, OperatingSystem.UBUNTU)

        self._run_all(tmp_path)

        assert not record.exists()
        assert not marker.exists()
        assert not (tmp_path / "home").exists()

    def test_rolls_back_against_the_record_configure_repository_wrote(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Remove what the run added by the record its own steps left, not one written here.

        The install is killed after its dry run, and ``jq``, installed by other means
        meanwhile, stays.
        """
        _config, data, marker = paths
        log = tmp_path / "log" / "mongod.log"
        sources = tmp_path / "sources"
        shutil.rmtree(data)
        log.unlink()
        (sources / "percona-pmm3-client-release.list").write_text("deb pmm3\n")
        record = _claim_host(tmp_path, OperatingSystem.UBUNTU, data)
        shutil.rmtree(tmp_path / "bin")
        bin_dir = _recording_bin(tmp_path, [], real=("mkdir",))
        (bin_dir / "apt-get").write_text(
            '#!/bin/sh\n[ "$1" = -s ] || exit 1\n'
            "echo 'Inst percona-mongodb-mongosh (2.5.10.noble percona [amd64])'\n"
            "echo 'Inst percona-server-mongodb (7.0.48-25.noble percona [amd64])'\n"
        )
        (bin_dir / "apt-get").chmod(0o755)
        install = PackagesInstallStrategy().build_step(
            "install_package",
            "node00",
            _spec(OperatingSystem.UBUNTU).model_copy(update={"data_path": str(data)}),
        )
        assert _run_step(install, tmp_path, bin_dir).returncode == 1
        shutil.rmtree(bin_dir)
        (tmp_path / "calls.log").unlink(missing_ok=True)
        (data / "journal").mkdir(parents=True)
        log.write_text("")
        key = tmp_path / "mongod.key"
        key.write_text("key\n")
        (sources / "percona-pmm3-client-release.list").rename(
            sources / "percona-pmm3-client-release.list.bak"
        )
        (sources / "percona-psmdb-80-release.list").write_text("deb psmdb\n")
        self._bin(tmp_path)
        self._packages(
            tmp_path,
            OperatingSystem.UBUNTU,
            "ii  curl curl",
            "rc  gone gone",
            "ii  libc6 libc6:i386",
            "ii  logrotate logrotate",
            "hi  held held",
            "ii  percona-release percona-release",
            "ii  percona-server-mongodb percona-server-mongodb",
            "ii  percona-mongodb-mongosh percona-mongodb-mongosh",
            "ii  jq jq",
        )

        calls = self._run_all(tmp_path)

        assert calls == [
            "systemctl disable --now mongod",
            (
                "dpkg --purge --force-remove-reinstreq percona-release"
                " percona-server-mongodb percona-mongodb-mongosh"
            ),
            "dpkg --configure -a --force-confdef --force-confold",
            "getent passwd mongod",
            "userdel mongod",
            "getent group mongod",
            "groupdel mongod",
        ]
        assert not data.exists()
        assert not key.exists()
        assert not log.exists()
        assert log.parent.exists()
        assert [path.name for path in sources.iterdir()] == [
            "percona-pmm3-client-release.list"
        ]
        assert not record.exists()
        assert not marker.exists()

    def test_keeps_what_the_host_already_had(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Empty a data directory the run did not create, and keep the host's log.

        A data directory ``pre_check`` found empty may be a mount point, which
        cannot be removed.
        """
        _config, data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        (data / "journal").mkdir()
        (data / "journal" / "WiredTigerLog.1").write_text("")
        log = tmp_path / "log" / "mongod.log"
        other = tmp_path / "other"
        other.mkdir()
        self._record(tmp_path, f"directory {other}", data_directory=data)

        self._run(tmp_path, "remove_data")

        assert list(data.iterdir()) == []
        assert log.exists()
        assert other.exists()

    @pytest.mark.parametrize("started", [True, False], ids=["started", "not-started"])
    def test_removes_nothing_below_the_run_s_paths_before_the_install_started(
        self, tmp_path: Path, paths: tuple[Path, Path, Path], *, started: bool
    ) -> None:
        """Leave the data, log and service output paths alone when ``install_package`` never started."""
        _config, data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        log = tmp_path / "log" / "mongod.log"
        (tmp_path / "service" / "mongod.stdout").write_text("")
        record = self._record(
            tmp_path,
            f"directory {tmp_path / 'service'}",
            f"file {log}",
            data_directory=data,
            started=started,
        )

        self._run(tmp_path, "remove_data")

        assert bool(list(data.iterdir())) is not started
        assert log.exists() is not started
        assert (tmp_path / "service").exists() is not started
        assert not record.exists()
        assert not marker.exists()

    def test_empties_a_data_directory_reached_through_a_link(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Empty the volume a data path links to, and keep the link."""
        _config, data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        shutil.rmtree(data)
        volume = tmp_path / "volume"
        (volume / "journal").mkdir(parents=True)
        (volume / "WiredTiger").write_text("")
        data.symlink_to(volume)
        self._record(tmp_path, data_directory=volume)

        result = self._run(tmp_path, "remove_data")

        assert data.is_symlink()
        assert list(volume.iterdir()) == []
        assert "remove_data: kept" not in result.stderr

    def test_keeps_a_data_directory_that_resolves_elsewhere_now(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Empty nothing when the data path's link points somewhere the claim did not see."""
        _config, data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        volume = tmp_path / "volume"
        volume.mkdir()
        self._record(tmp_path, data_directory=volume)
        shutil.rmtree(data)
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "keep").write_text("")
        data.symlink_to(elsewhere)

        self._run(tmp_path, "remove_data")

        assert [path.name for path in elsewhere.iterdir()] == ["keep"]

    def test_keeps_another_directory_made_at_the_same_path(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Empty nothing when another directory, such as a swapped-in volume, is now at the data path."""
        _config, data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path, data_directory=data)
        data.rename(tmp_path / "claimed")
        data.mkdir()
        (data / "keep").write_text("")

        result = self._run(tmp_path, "remove_data")

        assert [path.name for path in data.iterdir()] == ["keep"]
        assert f"kept what is in {data}, which is not the directory" in result.stderr

    def test_keeps_a_data_directory_the_record_does_not_name(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Empty nothing when the record holds no data directory, as one made before it did."""
        _config, data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path)

        self._run(tmp_path, "remove_data")

        assert [path.name for path in data.iterdir()] == ["WiredTiger"]

    def test_removes_a_log_file_the_run_created(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Remove the log file alone when the run created it in an existing directory."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        log = tmp_path / "log" / "mongod.log"
        (tmp_path / "log" / "other.log").write_text("")
        self._record(tmp_path, f"file {log}")

        self._run(tmp_path, "remove_data")

        assert [path.name for path in (tmp_path / "log").iterdir()] == ["other.log"]

    def test_keeps_a_directory_now_at_the_log_path(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Keep, and name, a directory found where the run created its log file."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        log = tmp_path / "log" / "mongod.log"
        log.unlink()
        log.mkdir()
        (log / "keep").write_text("")
        self._record(tmp_path, f"file {log}")

        result = self._run(tmp_path, "remove_data")

        assert (log / "keep").exists()
        assert f"remove_data: kept {log}, which is now a directory" in result.stderr

    @pytest.mark.parametrize("os_", SUPPORTED_OSES)
    def test_removes_a_service_output_directory_the_run_created(
        self, tmp_path: Path, paths: tuple[Path, Path, Path], os_: OperatingSystem
    ) -> None:
        """Remove the directory the service wrote mongod's output to when the run created it."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        (tmp_path / "service" / "mongod.stdout").write_text("")
        self._record(tmp_path, f"directory {tmp_path / 'service'}")

        self._run(tmp_path, "remove_data", os_)

        assert not (tmp_path / "service").exists()

    def test_keeps_a_service_output_directory_the_host_had(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Keep the service's output directory when the record does not list it."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        (tmp_path / "service" / "mongod.stdout").write_text("")
        self._record(tmp_path)

        self._run(tmp_path, "remove_data", OperatingSystem.ROCKY)

        assert [path.name for path in (tmp_path / "service").iterdir()] == [
            "mongod.stdout"
        ]

    @pytest.mark.parametrize(
        ("mount_point", "kept"),
        [("service", True), ("service/shared", True), ("service-old", False)],
        ids=["on-it", "below-it", "beside-it"],
    )
    def test_keeps_a_directory_a_file_system_is_mounted_on_or_below(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        mount_point: str,
        *,
        kept: bool,
    ) -> None:
        """Keep a directory the run created, and say so, once a file system is mounted on it or below it, but not beside it."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        service = tmp_path / "service"
        (service / "shared").mkdir()
        (service / "shared" / "keep").write_text("")
        self._record(tmp_path, f"directory {service}")
        (tmp_path / "mountinfo").write_text(
            f"36 25 0:32 / {tmp_path / mount_point} rw shared:1 - tmpfs tmpfs rw\n"
        )

        result = self._run(tmp_path, "remove_data")

        assert (service / "shared" / "keep").exists() is kept
        assert (
            f"kept {service}, as a file system is mounted on it or below it"
            in result.stderr
        ) is kept

    def test_reads_a_mount_point_the_mount_table_escapes(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Keep a directory whose resolved path has a space, which the mount table writes as an octal escape."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        volume = tmp_path / "a volume"
        (volume / "service" / "shared").mkdir(parents=True)
        (tmp_path / "link").symlink_to(volume)
        service = tmp_path / "link" / "service"
        monkeypatch.setattr(
            packages, "SERVICE_OUTPUT_DIRS", dict.fromkeys(SUPPORTED_OSES, str(service))
        )
        self._record(tmp_path, f"directory {service}")
        escaped = str(volume / "service" / "shared").replace(" ", "\\040")
        (tmp_path / "mountinfo").write_text(
            f"36 25 0:32 / {escaped} rw shared:1 - tmpfs tmpfs rw\n"
        )

        result = self._run(tmp_path, "remove_data")

        assert (volume / "service" / "shared").exists()
        assert f"kept {service}, as a file system is mounted on it or below it" in (
            result.stderr
        )

    def test_keeps_a_log_file_a_file_system_is_mounted_on(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Keep the log file the run created, and say so, once a file system is mounted on it."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        log = tmp_path / "log" / "mongod.log"
        self._record(tmp_path, f"file {log}")
        (tmp_path / "mountinfo").write_text(
            f"36 25 0:32 /mongod.log {log} rw shared:1 - ext4 /dev/sdb rw\n"
        )

        result = self._run(tmp_path, "remove_data")

        assert log.exists()
        assert f"kept {log}, as a file system is mounted on it or below it" in (
            result.stderr
        )

    def test_keeps_what_the_run_created_when_the_mount_table_cannot_be_read(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Keep a directory the run created, and say why, when the mount table cannot be read."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        service = tmp_path / "service"
        (service / "mongod.stdout").write_text("")
        self._record(tmp_path, f"directory {service}")
        monkeypatch.setattr(packages, "MOUNTINFO_PATH", str(tmp_path / "missing"))

        result = self._run(tmp_path, "remove_data")

        assert (service / "mongod.stdout").exists()
        assert (
            f"kept {service}, as a file system is mounted on it or below it,"
            " or the mount table could not be read" in result.stderr
        )

    @pytest.mark.parametrize(
        ("mount_points", "kept"),
        [(["data"], []), (["data", "data/shared"], ["WiredTiger", "shared"])],
        ids=["on-it", "below-it"],
    )
    def test_keeps_what_is_in_a_data_directory_a_file_system_is_mounted_below(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        mount_points: list[str],
        kept: list[str],
    ) -> None:
        """Empty a data directory the host had as a mount point, but not once a file system is mounted below it."""
        _config, data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        (data / "shared").mkdir()
        self._record(tmp_path, data_directory=data)
        (tmp_path / "mountinfo").write_text(
            "".join(
                f"{36 + index} 25 0:32 / {tmp_path / mount_point} rw - ext4 /dev/sdb rw\n"
                for index, mount_point in enumerate(mount_points)
            )
        )

        result = self._run(tmp_path, "remove_data")

        assert sorted(path.name for path in data.iterdir()) == kept
        assert (
            f"kept what is in {data}, as a file system is mounted below it"
            in result.stderr
        ) is bool(kept)

    @pytest.mark.parametrize(
        ("leads_to", "kept"),
        [("claimed", False), ("replacement", True)],
        ids=["same-directory", "moved"],
    )
    def test_keeps_a_directory_made_where_a_link_led_before_it_was_moved(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        leads_to: str,
        *,
        kept: bool,
    ) -> None:
        """Remove a directory the run made below a link, unless the link now leads to another directory."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        for target in ("claimed", "replacement"):
            (tmp_path / target / "db").mkdir(parents=True)
            (tmp_path / target / "db" / "keep").write_text("")
        link = tmp_path / "volume"
        link.symlink_to(tmp_path / "claimed")
        self._record(tmp_path, f"directory {link / 'db'}")
        link.unlink()
        link.symlink_to(tmp_path / leads_to)

        result = self._run(tmp_path, "remove_data", data=link / "db")

        assert (tmp_path / leads_to / "db").exists() is kept
        assert (
            f"kept {link / 'db'}, as the directory it is in is not the one"
            in result.stderr
        ) is kept

    def test_keeps_a_log_file_made_where_a_link_led_before_it_was_moved(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Keep the log file the run made in a directory a link led to, once the link leads elsewhere."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        shutil.rmtree(tmp_path / "log")
        claimed, replacement = tmp_path / "claimed-log", tmp_path / "replacement-log"
        claimed.mkdir()
        replacement.mkdir()
        (replacement / "mongod.log").write_text("")
        (tmp_path / "log").symlink_to(claimed)
        self._record(tmp_path, f"file {tmp_path / 'log' / 'mongod.log'}")
        (tmp_path / "log").unlink()
        (tmp_path / "log").symlink_to(replacement)

        result = self._run(tmp_path, "remove_data")

        assert (replacement / "mongod.log").exists()
        assert "as the directory it is in is not the one" in result.stderr

    @pytest.mark.parametrize(
        ("created", "entry"),
        [("file", "log/mongod.log"), ("directory", "log")],
        ids=["log-file", "log-directory"],
    )
    def test_removes_nothing_elsewhere_when_a_link_moves_after_the_check(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        created: str,
        entry: str,
    ) -> None:
        """Remove the run's own path, not its namesake, when a link on it moves just before the removal."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        shutil.rmtree(tmp_path / "log")
        claimed, elsewhere = tmp_path / "claimed", tmp_path / "elsewhere"
        for target in (claimed, elsewhere):
            (target / "log").mkdir(parents=True)
            (target / "log" / "mongod.log").write_text("")
        link = tmp_path / "volume"
        link.symlink_to(claimed)
        self._record(tmp_path, f"{created} {link / entry}")
        bin_dir = self._bin(tmp_path)
        real_awk = (bin_dir / "awk").resolve()
        ln = shutil.which("ln")
        (bin_dir / "awk").unlink()
        # The mount check, the only awk call, is the last one before the removal.
        (bin_dir / "awk").write_text(
            f'#!/bin/sh\n{real_awk} "$@"\ncode=$?\n{ln} -sfn {elsewhere} {link}\n'
            "exit $code\n"
        )
        (bin_dir / "awk").chmod(0o755)

        self._run(tmp_path, "remove_data", log=link / "log" / "mongod.log")

        assert link.resolve() == elsewhere
        assert (elsewhere / "log" / "mongod.log").exists()
        assert not (claimed / entry).exists()

    @pytest.mark.parametrize(
        ("os_", "created", "removal"),
        [
            (
                OperatingSystem.UBUNTU,
                ["package percona-release"],
                ["dpkg -s percona-release", f"{APT_REMOVE} percona-release"],
            ),
            (
                OperatingSystem.ROCKY,
                ["package percona-release"],
                ["rpm -q percona-release", "dnf remove -y percona-release"],
            ),
            (OperatingSystem.UBUNTU, [], []),
            (OperatingSystem.ROCKY, [], []),
        ],
        ids=["ubuntu-run", "rocky-run", "ubuntu-host", "rocky-host"],
    )
    def test_restores_the_repositories(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        os_: OperatingSystem,
        created: list[str],
        removal: list[str],
    ) -> None:
        """Remove ``percona-release`` only when the run installed it, then put the files back.

        A host installed through ``percona-release``, a pmm-client node for one,
        keeps it.
        """
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        record = self._record(tmp_path, *created)
        (record / "repositories" / "percona-pmm3-client-release.repo").write_text(
            "pmm3\n"
        )
        sources = tmp_path / "sources"
        (sources / "percona-pmm3-client-release.repo.bak").write_text("pmm3\n")
        (sources / "percona-psmdb-80-release.repo").write_text("psmdb\n")

        self._run(tmp_path, "restore_repository", os_)

        calls = tmp_path / "calls.log"
        assert (calls.read_text().splitlines() if calls.exists() else []) == removal
        assert [path.name for path in sources.iterdir()] == [
            "percona-pmm3-client-release.repo"
        ]
        assert (sources / "percona-pmm3-client-release.repo").read_text() == "pmm3\n"

    def test_restores_a_linked_repository_file_as_a_link(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Put back each repository file that was a link as the same link, one that leads nowhere too."""
        _config, data, marker = paths
        sources = tmp_path / "sources"
        shared = tmp_path / "shared.list"
        shared.write_text("deb pmm3\n")
        (sources / "percona-pmm3-client-release.list").symlink_to(shared)
        (sources / "percona-tools-release.list").symlink_to(tmp_path / "gone.list")
        _claim_host(tmp_path, OperatingSystem.UBUNTU, data / "db")
        shutil.rmtree(tmp_path / "bin")
        for link in sources.iterdir():
            link.rename(sources / f"{link.name}.bak")
        (sources / "percona-psmdb-80-release.list").write_text("deb psmdb\n")

        self._run(tmp_path, "restore_repository")

        assert sorted(path.name for path in sources.iterdir()) == [
            "percona-pmm3-client-release.list",
            "percona-tools-release.list",
        ]
        assert (sources / "percona-pmm3-client-release.list").readlink() == shared
        assert (sources / "percona-tools-release.list").readlink() == (
            tmp_path / "gone.list"
        )
        assert marker.exists()

    def test_fails_when_percona_release_cannot_be_removed(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Fail the step before it changes any repository file."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path, "package percona-release")
        sources = tmp_path / "sources"
        (sources / "percona-psmdb-80-release.list").write_text("deb psmdb\n")
        self._bin(tmp_path)
        self._fail(tmp_path, "apt-get", 100)

        self._run(tmp_path, "restore_repository", succeeds=False)

        assert [path.name for path in sources.iterdir()] == [
            "percona-psmdb-80-release.list"
        ]

    def test_fails_when_percona_server_mongodb_cannot_be_removed(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Fail the step at the removal, before the run's account goes."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path, "user mongod", "group mongod")
        self._bin(tmp_path)
        self._fail(tmp_path, "apt-get", 100)

        self._run(tmp_path, "purge_package", succeeds=False)

        assert (tmp_path / "calls.log").read_text().splitlines() == [
            "dpkg -s percona-server-mongodb",
            f"{APT_REMOVE} percona-server-mongodb",
        ]

    def test_skips_a_percona_server_mongodb_that_is_not_installed(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Remove no metapackage a failed install never put on the host."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path)
        self._bin(tmp_path)
        self._fail(tmp_path, "dpkg", 1)

        self._run(tmp_path, "purge_package")

        assert (tmp_path / "calls.log").read_text().splitlines() == [
            "dpkg -s percona-server-mongodb",
            "apt-get -s autoremove",
        ]

    @pytest.mark.parametrize(
        ("group_exit", "gpasswd_exit", "restored"),
        [
            (2, 0, ["groupadd -g 990 mongod", "gpasswd -M alice,bob mongod"]),
            (0, 0, []),
            (
                2,
                3,
                [
                    "groupadd -g 990 mongod",
                    "gpasswd -M alice,bob mongod",
                    "groupdel mongod",
                ],
            ),
        ],
        ids=["gone", "still-there", "members-not-set"],
    )
    def test_puts_back_the_host_s_mongod_group(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        group_exit: int,
        gpasswd_exit: int,
        restored: list[str],
    ) -> None:
        """Create the host's ``mongod`` group again only when deleting the run's user took it.

        A group whose members cannot be set is deleted again and the step fails,
        so its retry creates it afresh.
        """
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path, "user mongod", mongod_group="mongod:x:990:alice,bob\n")
        self._bin(tmp_path)
        self._script(tmp_path, "getent", f'[ "$1" = passwd ] || exit {group_exit}')
        self._fail(tmp_path, "gpasswd", gpasswd_exit)

        self._run(tmp_path, "purge_package", succeeds=not gpasswd_exit)

        assert (tmp_path / "calls.log").read_text().splitlines() == [
            "dpkg -s percona-server-mongodb",
            f"{APT_REMOVE} percona-server-mongodb",
            "apt-get -s autoremove",
            "getent passwd mongod",
            "userdel mongod",
            "getent group mongod",
            *restored,
        ]

    @pytest.mark.parametrize(
        ("fake", "body", "last_call"),
        [
            ("apt-get", '[ "$1" != -s ] || exit 100', "apt-get -s autoremove"),
            ("userdel", "exit 8", "userdel mongod"),
            ("groupdel", "exit 10", "groupdel mongod"),
        ],
        ids=["autoremove-plan", "userdel", "groupdel"],
    )
    def test_fails_when_a_later_removal_fails(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        fake: str,
        body: str,
        last_call: str,
    ) -> None:
        """Fail the step when apt cannot plan the autoremove, or ``userdel`` or ``groupdel`` fails."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path, "user mongod", "group mongod")
        self._bin(tmp_path)
        self._script(tmp_path, fake, body)

        self._run(tmp_path, "purge_package", succeeds=False)

        assert (tmp_path / "calls.log").read_text().splitlines()[-1] == last_call

    def test_keeps_a_mongod_group_that_is_another_account_s_primary_group(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Succeed when ``groupdel`` refuses the run's group as another account's primary group."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path, "user mongod", "group mongod")
        self._bin(tmp_path)
        self._fail(tmp_path, "groupdel", 8)

        self._run(tmp_path, "purge_package")

        assert (tmp_path / "calls.log").read_text().splitlines()[
            -1
        ] == "groupdel mongod"

    def test_skips_a_mongod_user_a_retry_finds_gone(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Delete no ``mongod`` user that an earlier attempt already deleted."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path, "user mongod")
        self._bin(tmp_path)
        self._fail(tmp_path, "getent", 2)

        self._run(tmp_path, "purge_package")

        calls = (tmp_path / "calls.log").read_text().splitlines()
        assert "getent passwd mongod" in calls
        assert "userdel mongod" not in calls

    def test_keeps_the_repositories_without_a_record(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Change no repository file when there is no record to restore from."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        sources = tmp_path / "sources"
        (sources / "percona-psmdb-80-release.list").write_text("deb psmdb\n")

        self._run(tmp_path, "restore_repository")

        assert [path.name for path in sources.iterdir()] == [
            "percona-psmdb-80-release.list"
        ]

    def test_deletes_what_a_failed_install_downloaded(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Delete the .debs a failed install left, its dependencies' included."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        downloads = tmp_path / "debs"
        (downloads / "partial").mkdir(parents=True)
        (downloads / "percona-server-mongodb-server_8.0.4-2.noble_amd64.deb").touch()
        (downloads / "libcurl4t64_8.5.0-2ubuntu10_amd64.deb").touch()

        self._run(tmp_path, "purge_package")

        assert not downloads.exists()

    @pytest.mark.parametrize(
        ("os_", "packages_before", "planned", "installed", "calls"),
        [
            (
                OperatingSystem.UBUNTU,
                "curl\nlibc6\nlibc6:i386\nheld\nzlib1g\n",
                (
                    "zlib1g:i386\nlibpopt0\nlogrotate\npercona-mongodb-mongosh\n"
                    "percona-server-mongodb\n"
                ),
                [
                    "ii  curl curl",
                    "ii  libc6 libc6:i386",
                    "ii  zlib1g zlib1g:amd64",
                    "ii  zlib1g zlib1g:i386",
                    "hi  held held",
                    "rc  gone gone",
                    "iU  libpopt0 libpopt0:amd64",
                    "iU  logrotate logrotate",
                    "iHR percona-mongodb-mongosh percona-mongodb-mongosh",
                    "ii  jq jq",
                ],
                [
                    (
                        "dpkg --purge --force-remove-reinstreq zlib1g:i386"
                        " libpopt0:amd64 logrotate percona-mongodb-mongosh"
                    ),
                    "dpkg --configure -a --force-confdef --force-confold",
                ],
            ),
            (
                OperatingSystem.ROCKY,
                "curl-7.76.1-26.el9.x86_64\ngpg-pubkey-350d275d-6279464b\n",
                (
                    "logrotate-3.18.0-8.el9.x86_64\n"
                    "percona-mongodb-mongosh-2.5.10-1.el9.x86_64\n"
                    "percona-server-mongodb-7.0.48-25.el9.x86_64\n"
                ),
                [
                    "curl-7.76.1-26.el9.x86_64",
                    "gpg-pubkey-350d275d-6279464b",
                    "logrotate-3.18.0-8.el9.x86_64",
                    "percona-mongodb-mongosh-2.5.10-1.el9.x86_64",
                    "gpg-pubkey-8507efa5-5b02c2fb",
                    "jq-1.6-17.el9.x86_64",
                ],
                [
                    (
                        "rpm -e logrotate-3.18.0-8.el9.x86_64"
                        " percona-mongodb-mongosh-2.5.10-1.el9.x86_64"
                        " gpg-pubkey-8507efa5-5b02c2fb"
                    )
                ],
            ),
        ],
        ids=["ubuntu", "rocky"],
    )
    def test_purges_the_packages_the_host_did_not_have(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        os_: OperatingSystem,
        packages_before: str,
        planned: str,
        installed: list[str],
        calls: list[str],
    ) -> None:
        """Purge every installed package the run planned and the record does not list, and only those.

        The install was stopped before ``percona-server-mongodb`` landed: on Ubuntu
        dpkg left its dependencies unpacked, one needing a reinstall, which apt does
        not see, and on Rocky rpm had installed some of them and imported a key, which
        no plan lists. ``jq``, installed by other means while the run was under way,
        stays. On Ubuntu a package the host had stays when dpkg now qualifies its name,
        while another architecture's copy of it goes, and dpkg then configures what the
        install left unpacked.
        """
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(tmp_path, packages_before=packages_before, planned=planned)
        self._bin(tmp_path)
        self._packages(tmp_path, os_, *installed)

        self._run(tmp_path, "purge_package", os_)

        assert (tmp_path / "calls.log").read_text().splitlines() == calls

    @pytest.mark.parametrize(
        ("os_", "installed", "listing_exit", "purge_exit", "expected"),
        [
            (OperatingSystem.UBUNTU, "ii  logrotate logrotate", 2, 0, []),
            (
                OperatingSystem.UBUNTU,
                "ii  logrotate logrotate",
                0,
                1,
                ["dpkg --purge --force-remove-reinstreq logrotate"],
            ),
            (OperatingSystem.ROCKY, "logrotate-3.18.0-8.el9.x86_64", 1, 0, []),
            (
                OperatingSystem.ROCKY,
                "logrotate-3.18.0-8.el9.x86_64",
                0,
                1,
                ["rpm -e logrotate-3.18.0-8.el9.x86_64"],
            ),
        ],
        ids=["ubuntu-listing", "ubuntu-purge", "rocky-listing", "rocky-purge"],
    )
    def test_fails_when_the_packages_cannot_be_listed_or_purged(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        os_: OperatingSystem,
        installed: str,
        listing_exit: int,
        purge_exit: int,
        expected: list[str],
    ) -> None:
        """Fail the step before the run's account goes, so the record stays for a retry.

        dpkg and rpm refuse to remove a package that one the record lists depends on.
        """
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(
            tmp_path,
            "user mongod",
            packages_before="curl\n",
            planned=f"{installed.rsplit(maxsplit=1)[-1]}\n",
        )
        self._bin(tmp_path)
        self._packages(
            tmp_path, os_, installed, listing_exit=listing_exit, purge_exit=purge_exit
        )

        self._run(tmp_path, "purge_package", os_, succeeds=False)

        calls = tmp_path / "calls.log"
        assert (calls.read_text().splitlines() if calls.exists() else []) == expected

    @pytest.mark.parametrize(
        (
            "os_",
            "packages_before",
            "installed",
            "calls",
            "requires",
            "provides",
            "kept",
        ),
        [
            (
                OperatingSystem.UBUNTU,
                "curl\nvim\n",
                [
                    "ii  curl curl",
                    "ii  vim vim",
                    "ii  libgpm2 libgpm2:amd64",
                    "ii  vim-common vim-common",
                    "ii  zip zip",
                ],
                [
                    "dpkg --purge --force-remove-reinstreq zip",
                    "dpkg --configure -a --force-confdef --force-confold",
                ],
                [("vim", "vim-common"), ("vim-common", "libgpm2:amd64")],
                {},
                ["vim-common", "libgpm2:amd64"],
            ),
            (
                OperatingSystem.ROCKY,
                "curl-7.76.1-26.el9.x86_64\nvim-enhanced-8.2.2637-21.el9.x86_64\n",
                [
                    "curl-7.76.1-26.el9.x86_64",
                    "vim-enhanced-8.2.2637-21.el9.x86_64",
                    "vim-common-8.2.2637-21.el9.x86_64",
                    "vim-filesystem-8.2.2637-21.el9.noarch",
                    "zip-3.0-35.el9.x86_64",
                ],
                ["rpm -e zip-3.0-35.el9.x86_64"],
                [
                    (
                        "vim-enhanced-8.2.2637-21.el9.x86_64",
                        "libvimcommon.so.1()(64bit)",
                    ),
                    (
                        "vim-common-8.2.2637-21.el9.x86_64",
                        "(vim-legacy-filesystem or vim-filesystem)",
                    ),
                ],
                {
                    "libvimcommon.so.1()(64bit)": "vim-common-8.2.2637-21.el9.x86_64",
                    "vim-filesystem": "vim-filesystem-8.2.2637-21.el9.noarch",
                },
                [
                    "vim-common-8.2.2637-21.el9.x86_64",
                    "vim-filesystem-8.2.2637-21.el9.noarch",
                ],
            ),
        ],
        ids=["ubuntu", "rocky"],
    )
    def test_keeps_what_a_package_the_host_had_depends_on(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        os_: OperatingSystem,
        packages_before: str,
        installed: list[str],
        calls: list[str],
        requires: list[tuple[str, str]],
        provides: dict[str, str],
        kept: list[str],
    ) -> None:
        """Keep and name each added package a recorded one needs, and purge the rest.

        The recorded package needs one of them only through the other, which on Ubuntu
        sorts first. Rocky names one need by soname and the other by a rich dependency
        whose second operand alone has a provider.
        """
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(
            tmp_path,
            packages_before=packages_before,
            planned="".join(f"{line.split()[-1]}\n" for line in installed),
        )
        self._bin(tmp_path)
        self._packages(tmp_path, os_, *installed, requires=requires, provides=provides)

        result = self._run(tmp_path, "purge_package", os_)

        assert (tmp_path / "calls.log").read_text().splitlines() == calls
        assert result.stderr.splitlines() == [
            f"purge_package: kept {package}, which a package the host had still needs"
            for package in kept
        ]

    @pytest.mark.parametrize(
        ("os_", "installed", "calls"),
        [
            (
                OperatingSystem.UBUNTU,
                ["ii  curl curl", "rc  gone gone"],
                ["dpkg --configure -a --force-confdef --force-confold"],
            ),
            (OperatingSystem.ROCKY, ["curl-7.76.1-26.el9.x86_64"], []),
        ],
        ids=["ubuntu", "rocky"],
    )
    def test_purges_nothing_on_a_host_with_only_what_the_record_lists(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        os_: OperatingSystem,
        installed: list[str],
        calls: list[str],
    ) -> None:
        """Succeed without a purge, as a retry after an earlier attempt purged everything does."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(
            tmp_path, "user mongod", packages_before=f"{installed[0].split()[-1]}\n"
        )
        self._bin(tmp_path)
        self._packages(tmp_path, os_, *installed)

        self._run(tmp_path, "purge_package", os_)

        assert (tmp_path / "calls.log").read_text().splitlines() == [
            *calls,
            "getent passwd mongod",
            "userdel mongod",
        ]

    @pytest.mark.parametrize(
        ("os_", "installed"),
        [
            (OperatingSystem.UBUNTU, ["ii  curl curl", "ii  dpkg dpkg"]),
            (
                OperatingSystem.ROCKY,
                ["curl-7.76.1-26.el9.x86_64", "rpm-4.16.1.3-29.el9.x86_64"],
            ),
        ],
        ids=["ubuntu", "rocky"],
    )
    def test_fails_on_a_record_that_does_not_list_the_package_tool(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        os_: OperatingSystem,
        installed: list[str],
    ) -> None:
        """Purge nothing when the record cannot be this host's, since every package would look added."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(
            tmp_path, "user mongod", packages_before=f"{installed[0].split()[-1]}\n"
        )
        self._bin(tmp_path)
        self._packages(tmp_path, os_, *installed)

        result = self._run(tmp_path, "purge_package", os_, succeeds=False)

        assert not (tmp_path / "calls.log").exists()
        assert "does not describe this host" in result.stderr

    def test_purges_what_an_earlier_purge_left_as_configuration_files(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Purge a planned package dpkg keeps only the configuration files of, unless the host had it so.

        A purge stopped between removing a package and deleting its configuration
        files leaves it so, for the retry to finish.
        """
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(
            tmp_path,
            packages_before="curl\n",
            config_files="gone\n",
            planned="gone\nlogrotate\nzip\n",
        )
        self._bin(tmp_path)
        self._packages(
            tmp_path,
            OperatingSystem.UBUNTU,
            "ii  curl curl",
            "rc  gone gone",
            "rc  logrotate logrotate",
            "pc  zip zip:amd64",
            "rc  jq jq",
        )

        self._run(tmp_path, "purge_package")

        assert (tmp_path / "calls.log").read_text().splitlines() == [
            "dpkg --purge --force-remove-reinstreq logrotate zip:amd64",
            "dpkg --configure -a --force-confdef --force-confold",
        ]

    def test_purges_a_version_installed_beside_the_host_s_own(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Purge the kernel version the run installed next to the host's, and keep a package it upgraded.

        Each shares a name and architecture with a package the host had, so only the
        full version tells them apart.
        """
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(
            tmp_path,
            packages_before=(
                "kernel-core-5.14.0-427.13.1.el9_4.x86_64\nopenssl-3.0.7-27.el9.x86_64\n"
            ),
            planned="kernel-core-5.14.0-570.12.1.el9_6.x86_64\n",
        )
        self._bin(tmp_path)
        self._packages(
            tmp_path,
            OperatingSystem.ROCKY,
            "kernel-core-5.14.0-427.13.1.el9_4.x86_64",
            "kernel-core-5.14.0-570.12.1.el9_6.x86_64",
            "openssl-3.0.7-28.el9.x86_64",
        )

        self._run(tmp_path, "purge_package", OperatingSystem.ROCKY)

        assert (tmp_path / "calls.log").read_text().splitlines() == [
            "rpm -e kernel-core-5.14.0-570.12.1.el9_6.x86_64"
        ]

    def test_purges_after_rpm_itself_was_upgraded(
        self, tmp_path: Path, paths: tuple[Path, Path, Path]
    ) -> None:
        """Purge what the run planned when ``rpm`` has another version than the record lists."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        self._record(
            tmp_path,
            packages_before="curl-7.76.1-26.el9.x86_64\nrpm-4.16.1.3-29.el9.x86_64\n",
            planned="logrotate-3.18.0-8.el9.x86_64\n",
        )
        self._bin(tmp_path)
        self._packages(
            tmp_path,
            OperatingSystem.ROCKY,
            "curl-7.76.1-26.el9.x86_64",
            "rpm-4.16.1.3-30.el9.x86_64",
            "logrotate-3.18.0-8.el9.x86_64",
        )

        self._run(tmp_path, "purge_package", OperatingSystem.ROCKY)

        assert (tmp_path / "calls.log").read_text().splitlines() == [
            "rpm -e logrotate-3.18.0-8.el9.x86_64"
        ]

    @pytest.mark.parametrize(
        ("os_", "installed"),
        [
            (OperatingSystem.UBUNTU, ["ii  dpkg dpkg", "ii  logrotate logrotate"]),
            (
                OperatingSystem.ROCKY,
                ["rpm-4.16.1.3-29.el9.x86_64", "logrotate-3.18.0-8.el9.x86_64"],
            ),
        ],
        ids=["ubuntu", "rocky"],
    )
    def test_fails_on_a_record_it_cannot_read(
        self,
        tmp_path: Path,
        paths: tuple[Path, Path, Path],
        os_: OperatingSystem,
        installed: list[str],
    ) -> None:
        """Purge nothing, and fail, when the record of the host's packages cannot be read."""
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        record = self._record(tmp_path, planned=f"{installed[1].split()[-1]}\n")
        (record / "packages").unlink()
        (record / "packages" / "unreadable").mkdir(parents=True)
        self._bin(tmp_path)
        self._packages(tmp_path, os_, *installed)

        self._run(tmp_path, "purge_package", os_, succeeds=False)

        assert not (tmp_path / "calls.log").exists()

    @pytest.mark.parametrize("verb", ["Remv", "Purg"])
    def test_purges_only_the_psmdb_packages_without_a_record(
        self, tmp_path: Path, paths: tuple[Path, Path, Path], verb: str
    ) -> None:
        """Purge mongod and the rest of the metapackage's packages, nothing else.

        Without a record, an unused package outside the PSMDB family may predate
        the run, so it stays. apt says ``Purg`` rather than ``Remv`` on a host that
        sets ``APT::Get::Purge``.
        """
        _config, _data, marker = paths
        marker.write_text(f"{RUN_ID}\n")
        autoremove = "".join(
            f"{verb} {line}\n"
            for line in [
                "percona-server-mongodb-mongos [8.0.4-2.noble]",
                "percona-server-mongodb-server [8.0.4-2.noble]",
                "percona-telemetry-agent [1.0.17-1.noble]",
                "logrotate [3.21.0-2build1]",
                "percona-backup-mongodb [2.9.0-1.noble]",
                "percona-mongodb-mongosh [2.10.0.noble]",
                "percona-server-mongodb-tools [8.0.4-2.noble]",
                "libc6:i386 [2.39-0ubuntu8]",
            ]
        )
        self._bin(tmp_path, {"apt-get -s autoremove": autoremove})

        self._run(tmp_path, "purge_package")

        assert (tmp_path / "calls.log").read_text().splitlines() == [
            "dpkg -s percona-server-mongodb",
            f"{APT_REMOVE} percona-server-mongodb",
            "apt-get -s autoremove",
            (
                f"{APT_REMOVE} percona-server-mongodb-mongos"
                " percona-server-mongodb-server percona-telemetry-agent"
                " percona-mongodb-mongosh percona-server-mongodb-tools"
            ),
        ]


class TestPerMemberBindIP:
    """Assert mongod.conf's bindIp comes from the member when it names one.

    The safe default for a replica-set member is its *own* address, and a
    three-member set has three different ones. A single run-level ``bind_ip``
    can only be ``0.0.0.0`` or wrong for two of the three, which is why
    ``MemberConfig`` carries one at all.
    """

    @staticmethod
    def _config_for(host: str, spec: BootstrapSpec, step: str) -> str:
        action = PackagesInstallStrategy().build_step(step, host, spec)
        return "\n".join(action.command)

    def test_member_bind_ip_wins_over_the_run_level_one(self) -> None:
        """Use the member's own address where it names one."""
        spec = _spec(
            OperatingSystem.UBUNTU,
            member_configs={"node00": MemberConfig(bind_ip="10.0.0.1")},
        )

        assert 'bindIp: "127.0.0.1,10.0.0.1"' in self._config_for(
            "node00", spec, "configure_mongod"
        )

    def test_a_host_the_run_does_not_name_keeps_the_run_level_one(self) -> None:
        """Leave every other host on the run's value."""
        spec = _spec(
            OperatingSystem.UBUNTU,
            member_configs={"node00": MemberConfig(bind_ip="10.0.0.1")},
        )

        assert 'bindIp: "0.0.0.0"' in self._config_for(
            "node01", spec, "configure_mongod"
        )

    def test_a_member_config_without_a_bind_ip_keeps_the_run_level_one(self) -> None:
        """Treat a member that sets only election settings as naming no address."""
        spec = _spec(
            OperatingSystem.UBUNTU,
            member_configs={"node00": MemberConfig(priority=0, votes=False)},
        )

        assert 'bindIp: "0.0.0.0"' in self._config_for(
            "node00", spec, "configure_mongod"
        )

    def test_enable_auth_rewrites_the_same_bind_ip(self) -> None:
        """Keep the finalize step's rewrite on the member's address too.

        ``enable_auth`` rewrites the whole of mongod.conf, so if it read the
        run-level value it would silently undo the per-member one several steps
        after it was applied.
        """
        spec = _spec(
            OperatingSystem.UBUNTU,
            member_configs={"node00": MemberConfig(bind_ip="10.0.0.1")},
        )
        action = PackagesInstallStrategy().build_finalize_step(
            "enable_auth", "node00", spec
        )

        assert 'bindIp: "127.0.0.1,10.0.0.1"' in "\n".join(action.command)


class TestMongodConfigQuoting:
    """Assert every string in mongod.conf is a quoted YAML scalar.

    The validators bound these values to no
    whitespace and no control characters, which closes newline injection, but YAML
    still types a bare scalar by its content: ``#...`` is a comment, ``null`` is
    null, ``[a,b]`` a sequence, ``*x`` an alias. An operator naming an address or a
    path containing any of those would get a config mongod misreads or refuses.
    """

    @staticmethod
    def _config(**overrides: str) -> str:
        spec = _spec(OperatingSystem.UBUNTU)
        for key, value in overrides.items():
            setattr(spec, key, value)
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", spec
        )
        return "\n".join(action.command)

    def test_the_default_config_quotes_every_string(self) -> None:
        """Quote the ordinary values too, not only suspicious ones."""
        config = self._config()

        assert 'bindIp: "0.0.0.0"' in config
        assert 'dbPath: "/var/lib/mongo"' in config
        assert 'replSetName: "rs-test"' in config
        assert 'path: "/var/log/mongodb/mongod.log"' in config

    def test_a_hash_is_not_read_as_a_comment(self) -> None:
        """Keep a value containing ``#`` whole instead of truncating the line."""
        config = self._config(bind_ip="10.0.0.1#2")

        assert 'bindIp: "127.0.0.1,10.0.0.1#2"' in config

    def test_a_yaml_keyword_stays_a_string(self) -> None:
        """Emit ``null`` as a string rather than YAML's null."""
        config = self._config(replica_set_name="null")

        assert 'replSetName: "null"' in config

    def test_a_bracketed_value_is_not_read_as_a_sequence(self) -> None:
        """Emit ``[::1],...`` as a string, which is also how an IPv6 literal arrives."""
        config = self._config(bind_ip="[::1],127.0.0.1")

        assert 'bindIp: "[::1],127.0.0.1"' in config

    def test_an_asterisk_is_not_read_as_an_alias(self) -> None:
        """Emit ``*``, mongod's own bind-all value, as a string."""
        config = self._config(bind_ip="*")

        assert 'bindIp: "*"' in config

    def test_a_per_member_address_is_quoted_too(self) -> None:
        """Quote the member's own address on the same path as the run's."""
        spec = _spec(
            OperatingSystem.UBUNTU,
            member_configs={"node00": MemberConfig(bind_ip="10.0.0.1")},
        )
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", spec
        )

        assert 'bindIp: "127.0.0.1,10.0.0.1"' in "\n".join(action.command)

    def test_the_config_is_still_valid_yaml(self) -> None:
        """Parse it, so the quoting cannot be asserted into nonsense."""
        spec = _spec(OperatingSystem.UBUNTU)
        spec.bind_ip = "127.0.0.1,10.0.0.1#2"
        action = PackagesInstallStrategy().build_step(
            "configure_mongod", "node00", spec
        )
        config = "\n".join(action.command)
        # The heredoc delimiter appears twice: once in `<<'MONGOD_CONF' && ...` and
        # once closing the body, so the config starts after that preamble's newline.
        body = config.split("MONGOD_CONF")[1].split("\n", 1)[1]
        parsed = yaml.safe_load(body)

        # Compared against the spec, not literals: the point is that what went in
        # comes back out as the same string, whatever YAML would make of it bare.
        assert parsed["net"]["bindIp"] == spec.bind_ip
        assert parsed["net"]["port"] == spec.port
        assert parsed["storage"]["dbPath"] == spec.data_path
        assert parsed["replication"]["replSetName"] == spec.replica_set_name


class TestBindIpReachesLoopback:
    """Assert bindIp always reaches 127.0.0.1, where ``mongosh --port`` connects."""

    @pytest.mark.parametrize(
        ("bind_ip", "expected"),
        [
            ("pmm-client-node00", "127.0.0.1,pmm-client-node00"),
            ("10.0.0.1,10.0.0.2", "127.0.0.1,10.0.0.1,10.0.0.2"),
            ("127.0.0.1", "127.0.0.1"),
            ("LOCALHOST,10.0.0.1", "LOCALHOST,10.0.0.1"),
            ("0.0.0.0", "0.0.0.0"),
            ("*", "*"),
        ],
    )
    def test_loopback_is_added_only_where_missing(
        self, bind_ip: str, expected: str
    ) -> None:
        """Leave the wildcards alone: beside 127.0.0.1, mongod breaks on either."""
        assert _with_loopback(bind_ip) == expected
