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

"""Register Operations backup as a ``BaseApp``.

Owns the Percona Backup for MongoDB host steps on a managed replica set's members:
installing PBM and its agent, removing them, reading each agent's heartbeat from
``admin.pbmAgents`` with the agent's own connection string, and applying PBM's
configuration through that string. Each step is a root script the shared
exec-artifact runner serves from this app's scratch directory.

``sidebar=False`` and ``custom_ui=False``: there is nothing to navigate to. The
consumer is PMM's ``om`` service, driving this app's API. ``artifact_base_dirs``
points Nomad's artifact download at the scratch directory each step's script is
served from, and ``periodic_task_schedules`` sweeps that directory of expired scripts.
"""

from app.extensions.apps.framework.base import AppPeriodicTask, BaseApp
from app.extensions.apps.om_backup.api_routes import router as api_router
from app.extensions.apps.om_backup.dispatch import ARTIFACT_TYPE, SCRATCH
from app.extensions.apps.om_backup.schema import om_backup_schema
from app.extensions.apps.shared.om.exec_artifact import sweep_schedule

app = BaseApp(
    name="om_backup",
    display_name="Operations backup",
    uri_path="/om_backup",
    css_class="om_backup",
    sidebar=False,
    api_router=api_router,
    schema=om_backup_schema,
    custom_ui=False,
    artifact_base_dirs={ARTIFACT_TYPE: SCRATCH.directory},
    periodic_task_schedules=[
        AppPeriodicTask(
            name="extensions__sweep_om_backup_scripts",
            task="sweep_om_backup_scripts",
            schedule=sweep_schedule,
        ),
    ],
)
