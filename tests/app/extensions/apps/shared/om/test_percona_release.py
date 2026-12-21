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

"""Test the bash that sets up a Percona package repository per operating system."""

import shutil
import subprocess

import pytest

from app.extensions.apps.shared.om.percona_release import (
    enable_repository_script,
    OperatingSystem,
    PERCONA_RELEASE_DEB_URL,
    PERCONA_RELEASE_RPM_URL,
    PerconaRepository,
)


def _wrapped(fragment: str) -> str:
    """Wrap a fragment the way a step script runs it, for syntax checks.

    :param fragment: The fragment under test.
    :return: A whole bash script defining the step's temp directory first.
    """
    return (
        f'#!/bin/bash\nset -euo pipefail\nwork=$(mktemp -d)\n{fragment}rm -rf "$work"\n'
    )


@pytest.mark.parametrize("os_", list(OperatingSystem))
def test_the_fragment_enables_the_repository_without_switching_others_off(
    os_: OperatingSystem,
) -> None:
    """Enable the PBM repository with ``enable``, never ``setup``."""
    fragment = enable_repository_script(os_, PerconaRepository.PBM, work_dir_var="work")

    assert "percona-release enable pbm release" in fragment
    assert "percona-release setup" not in fragment
    assert "command -v percona-release" in fragment


def test_ubuntu_downloads_into_the_step_directory_and_refreshes_the_index() -> None:
    """Fetch the package over HTTPS into the step's own directory, then update apt."""
    fragment = enable_repository_script(
        OperatingSystem.UBUNTU, PerconaRepository.PBM, work_dir_var="work"
    )

    assert PERCONA_RELEASE_DEB_URL in fragment
    assert "--proto '=https'" in fragment
    assert '-o "${work}/percona-release.deb"' in fragment
    assert 'dpkg -i "${work}/percona-release.deb"' in fragment
    assert fragment.rstrip().endswith("update")


def test_rocky_installs_the_release_package_with_dnf() -> None:
    """Install the release package with ``dnf`` and leave nothing to download."""
    fragment = enable_repository_script(
        OperatingSystem.ROCKY, PerconaRepository.PBM, work_dir_var="work"
    )

    assert f"dnf install -y {PERCONA_RELEASE_RPM_URL}" in fragment
    assert "curl" not in fragment


@pytest.mark.parametrize("name", ["", "1x", "work dir", "$work", "w;rm"])
def test_a_directory_that_is_not_a_variable_name_is_refused(name: str) -> None:
    """Refuse anything but a bash variable name, so nothing is pasted unquoted."""
    with pytest.raises(ValueError, match="bash variable"):
        enable_repository_script(
            OperatingSystem.UBUNTU, PerconaRepository.PBM, work_dir_var=name
        )


@pytest.mark.parametrize("os_", list(OperatingSystem))
def test_the_fragment_parses(os_: OperatingSystem) -> None:
    """Parse the fragment, inside a step script, under ``bash -n``."""
    script = _wrapped(
        enable_repository_script(os_, PerconaRepository.PBM, work_dir_var="work")
    )

    subprocess.run(["bash", "-n"], input=script, text=True, check=True)


@pytest.mark.skipif(
    shutil.which("shellcheck") is None, reason="shellcheck is not installed"
)
@pytest.mark.parametrize("os_", list(OperatingSystem))
def test_the_fragment_passes_shellcheck(os_: OperatingSystem) -> None:
    """Pass ``shellcheck`` with no finding, inside a step script."""
    script = _wrapped(
        enable_repository_script(os_, PerconaRepository.PBM, work_dir_var="work")
    )

    subprocess.run(
        ["shellcheck", "-s", "bash", "-"], input=script, text=True, check=True
    )
