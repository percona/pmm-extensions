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

"""Test that the om_dbops app registers with its routes and sweep wired."""

import os
import time
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest

from app.core.celery.models import IntervalSchedule, Period
from app.extensions.apps.framework.base import AppPeriodicTask, BaseApp
from app.extensions.apps.om_dbops import app
from app.extensions.apps.om_dbops.celery import sweep_om_dbops_scripts
from app.extensions.apps.om_dbops.dispatch import SERVICE_USER_SCRATCH
from app.extensions.apps.shared.om import exec_artifact
from app.extensions.apps.shared.om.exec_artifact import (
    SWEEP_EVERY_MINUTES,
    SWEEP_SLACK_S,
)
from app.extensions.config import App, extensions_settings


def test_app_is_a_registered_base_app() -> None:
    """Export a headless ``BaseApp`` named ``om_dbops``."""
    assert isinstance(app, BaseApp)
    assert app.name == "om_dbops"
    assert app.sidebar is False
    assert app.custom_ui is False


def test_the_trigger_and_get_routes_are_wired() -> None:
    """Mount every trigger and the read route on the app's router."""
    paths = {route.path for route in app.api_router.routes}
    assert "/runs" in paths
    assert "/runs/{run_id}" in paths
    assert "/service-user-runs" in paths
    assert "/service-user-drop-runs" in paths


def test_the_app_schedules_its_scratch_sweep() -> None:
    """Seed the sweep against the task the app's ``celery.py`` registers."""
    assert isinstance(app.periodic_task_schedules, list)
    (spec,) = app.periodic_task_schedules
    assert isinstance(spec, AppPeriodicTask)

    assert spec.name == "extensions__sweep_om_dbops_scripts"
    assert spec.schedule() == IntervalSchedule(
        every=SWEEP_EVERY_MINUTES, period=Period.MINUTES
    )
    module = App(module_name="om_dbops").celery_module_path
    assert f"{module}.{spec.task}" == sweep_om_dbops_scripts.name


@pytest.mark.usefixtures("worker_loop")
def test_the_sweep_task_removes_only_expired_scripts(tmp_path: Path) -> None:
    """Remove a script whose download URL has expired and keep a current one."""
    expired_at = (
        time.time() - extensions_settings.ARTIFACT_DOWNLOAD_TTL - SWEEP_SLACK_S - 1
    )
    with patch.object(exec_artifact, "gettempdir", return_value=str(tmp_path)):
        expired, current = (
            SERVICE_USER_SCRATCH.directory()
            / SERVICE_USER_SCRATCH.filename(str(uuid4()))
            for _ in range(2)
        )
        for script in (expired, current):
            script.write_text("#!/bin/bash\n", encoding="utf-8")
        os.utime(expired, (expired_at, expired_at))

        sweep_om_dbops_scripts()

    assert not expired.exists()
    assert current.is_file()
