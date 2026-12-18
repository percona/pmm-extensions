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

"""Assert the app puts the step-script sweep on the beat schedule."""

from app.extensions.apps.om_bootstrap.app import STEP_SCRIPT_SWEEP_INTERVAL
from app.extensions.apps.om_bootstrap.celery import sweep_step_scripts
from app.extensions.db.seed import get_system_periodic_tasks


def test_seeds_the_step_script_sweep_under_this_app() -> None:
    """Seed the sweep for its Celery task, owned by this app so app state gates it."""
    sweeps = [
        (schedule.schedule, task)
        for schedule in get_system_periodic_tasks()
        for task in schedule.tasks
        if task.task_name == sweep_step_scripts.name
    ]

    assert len(sweeps) == 1
    interval, task = sweeps[0]
    assert interval == STEP_SCRIPT_SWEEP_INTERVAL
    assert task.owner_app_key == "om_bootstrap"
