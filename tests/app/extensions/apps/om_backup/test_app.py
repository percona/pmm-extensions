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

"""Test that the om_backup app registers with its routes, scratch and sweep wired."""

import os
import stat
import time
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest
from fastapi.routing import APIRoute

from app.core.celery.models import IntervalSchedule, Period
from app.extensions.apps.framework.base import AppPeriodicTask, BaseApp
from app.extensions.apps.om_backup import app
from app.extensions.apps.om_backup.api_routes import router
from app.extensions.apps.om_backup.celery import sweep_om_backup_scripts
from app.extensions.apps.om_backup.dispatch import ARTIFACT_TYPE, SCRATCH
from app.extensions.apps.shared.om import exec_artifact
from app.extensions.apps.shared.om.exec_artifact import (
    SWEEP_EVERY_MINUTES,
    SWEEP_SLACK_S,
)
from app.extensions.config import App, extensions_settings

#: The mode of a directory only its owner may read.
_OWNER_ONLY = 0o700


def test_app_is_a_registered_base_app() -> None:
    """Export a headless ``BaseApp`` named ``om_backup``."""
    assert isinstance(app, BaseApp)
    assert app.name == "om_backup"
    assert app.sidebar is False
    assert app.custom_ui is False


def test_the_host_step_routes_are_wired() -> None:
    """Mount the dispatch and the read on the app's router."""
    assert app.api_router is router
    paths = {route.path for route in router.routes if isinstance(route, APIRoute)}

    assert "/host-steps" in paths
    assert "/host-steps/{submission_id}" in paths


def test_the_scratch_directory_is_served_privately() -> None:
    """Serve step scripts from the app's own directory, readable by its owner only."""
    directory = app.artifact_base_dirs[ARTIFACT_TYPE]()

    assert directory == SCRATCH.directory()
    assert stat.S_IMODE(directory.stat().st_mode) == _OWNER_ONLY


def test_the_app_schedules_its_scratch_sweep() -> None:
    """Seed the sweep against the task the app's ``celery.py`` registers."""
    assert isinstance(app.periodic_task_schedules, list)
    (spec,) = app.periodic_task_schedules
    assert isinstance(spec, AppPeriodicTask)

    assert spec.name == "extensions__sweep_om_backup_scripts"
    assert spec.schedule() == IntervalSchedule(
        every=SWEEP_EVERY_MINUTES, period=Period.MINUTES
    )
    module = App(module_name="om_backup").celery_module_path
    assert f"{module}.{spec.task}" == sweep_om_backup_scripts.name


@pytest.mark.usefixtures("worker_loop")
def test_the_sweep_task_removes_only_expired_scripts(tmp_path: Path) -> None:
    """Remove a script whose download URL has expired and keep a current one."""
    expired_at = (
        time.time() - extensions_settings.ARTIFACT_DOWNLOAD_TTL - SWEEP_SLACK_S - 1
    )
    with patch.object(exec_artifact, "gettempdir", return_value=str(tmp_path)):
        expired, current = (
            SCRATCH.directory() / SCRATCH.filename(str(uuid4())) for _ in range(2)
        )
        for script in (expired, current):
            script.write_text("#!/bin/bash\n", encoding="utf-8")
        os.utime(expired, (expired_at, expired_at))

        sweep_om_backup_scripts()

    assert not expired.exists()
    assert current.is_file()


def test_what_the_steps_print_is_restricted() -> None:
    """Submit every step as a run whose output only an admin may read, as its result."""
    assert SCRATCH.restricted_output is True
