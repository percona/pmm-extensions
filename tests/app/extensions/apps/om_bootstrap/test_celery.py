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

"""Assert the sweep task removes expired step scripts and names its owning app."""

from pathlib import Path

from app.extensions.apps.om_bootstrap.celery import sweep_step_scripts


def test_removes_an_expired_script(expired_step_script: Path) -> None:
    """Remove a script whose download token has expired, with no dispatch or read."""
    sweep_step_scripts()

    assert not expired_step_script.exists()


def test_sweep_carries_its_owner() -> None:
    """Tag the task with its app key, so the drain counts it."""
    assert getattr(sweep_step_scripts, "owner_app_key", None) == "om_bootstrap"
