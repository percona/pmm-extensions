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

"""Render the bash that sets up one Percona package repository on a host, per OS.

The shared form of the repository setup in ``om_bootstrap``'s packages install
strategy. ``om_bootstrap`` still holds its own copy and will move onto this module.
Unlike that copy, this adds one repository with ``percona-release enable`` rather
than ``percona-release setup``, which turns off every other Percona repository: a
host PMM adds a repository to already runs MongoDB, often from a Percona repository
that must stay on.

``percona-release`` itself is installed only when the host lacks it, from Percona's
own repository over HTTPS. On Ubuntu its package is downloaded into the step's own
temporary directory, which the step removes when it exits.
"""

import re
from enum import StrEnum

__all__ = [
    "PACKAGE_COMMAND_TIMEOUT_S",
    "PERCONA_RELEASE_DEB_URL",
    "PERCONA_RELEASE_RPM_URL",
    "OperatingSystem",
    "PerconaRepository",
    "enable_repository_script",
]

#: Percona's package that installs the ``percona-release`` tool on Debian and Ubuntu.
PERCONA_RELEASE_DEB_URL = (
    "https://repo.percona.com/apt/percona-release_latest.generic_all.deb"
)
#: Percona's package that installs the ``percona-release`` tool on RHEL and Rocky.
PERCONA_RELEASE_RPM_URL = (
    "https://repo.percona.com/yum/percona-release-latest.noarch.rpm"
)
#: How long one package-manager or repository command may run, in seconds.
PACKAGE_COMMAND_TIMEOUT_S = 600
#: How long apt waits for another process's dpkg lock, in seconds.
APT_LOCK_TIMEOUT_S = 120

#: A bash variable name, so a caller-named directory is expanded, never pasted.
_SHELL_VARIABLE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class OperatingSystem(StrEnum):
    """Name a host operating system family Operations installs packages onto.

    The values match the ones ``om_bootstrap`` and pmm-managed already send for a
    host's OS.
    """

    UBUNTU = "ubuntu"
    ROCKY = "rocky"


class PerconaRepository(StrEnum):
    """Name a Percona repository ``percona-release`` can enable.

    A value is the repository name ``percona-release enable`` takes, enabled on its
    ``release`` channel.
    """

    PBM = "pbm"


def enable_repository_script(
    os_: OperatingSystem, repository: PerconaRepository, *, work_dir_var: str
) -> str:
    """Return bash that installs ``percona-release`` when absent and enables a repository.

    The fragment runs under the step's ``set -euo pipefail`` as root and leaves the
    package index current, so a package install can follow it. Each command that
    reaches the network or a package manager runs under ``timeout``.

    :param os_: The host's operating system family.
    :param repository: The repository to enable, on its ``release`` channel.
    :param work_dir_var: The name of the bash variable holding the step's own
        temporary directory, where a downloaded package is kept until the step exits.
    :return: The bash fragment, ending with a newline.
    :raises ValueError: When ``work_dir_var`` is not a bash variable name, or
        ``os_`` is not a supported :class:`OperatingSystem`.
    """
    if not _SHELL_VARIABLE.fullmatch(work_dir_var):
        raise ValueError("work_dir_var must name a bash variable")
    timed = f"timeout {PACKAGE_COMMAND_TIMEOUT_S}"
    enable = f"{timed} percona-release enable {repository.value} release\n"
    if os_ is OperatingSystem.UBUNTU:
        package = f'"${{{work_dir_var}}}/percona-release.deb"'
        return (
            "export DEBIAN_FRONTEND=noninteractive\n"
            "if ! command -v percona-release >/dev/null 2>&1; then\n"
            f"  curl -fsS --proto '=https' --tlsv1.2 --retry 3 "
            f"--max-time {PACKAGE_COMMAND_TIMEOUT_S} -o {package} "
            f"{PERCONA_RELEASE_DEB_URL}\n"
            f"  {timed} dpkg -i {package}\n"
            "fi\n"
            f"{enable}"
            f"{timed} apt-get -o DPkg::Lock::Timeout={APT_LOCK_TIMEOUT_S} "
            "-qq update\n"
        )
    if os_ is OperatingSystem.ROCKY:
        return (
            "if ! command -v percona-release >/dev/null 2>&1; then\n"
            f"  {timed} dnf install -y {PERCONA_RELEASE_RPM_URL}\n"
            "fi\n"
            f"{enable}"
        )
    raise ValueError(f"unsupported OperatingSystem: {os_!r}")
