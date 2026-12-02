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

"""Register Operations DB-ops as a ``BaseApp``.

Owns one credentialed MongoDB admin step: creating the automation user on an
already-running replica set, run against the primary PMM resolves. Deliberately
small and disposable -- it exists while the step is delivered as a script carrying
the operator's credential, and is retired when the step moves to a credentialed
pmm-agent action.

``sidebar=False`` and ``custom_ui=False``: there is nothing to navigate to. The
consumer is PMM's ``om`` service, driving this app's API, the same shape
``om_bootstrap`` and ``om_inventory`` use. ``artifact_base_dirs`` points Nomad's
artifact download at :func:`~app.extensions.apps.om_dbops.dispatch.step_scripts_dir`,
where each run's generated script is served from.
"""

from app.extensions.apps.framework.base import BaseApp
from app.extensions.apps.om_dbops.api_routes import router as api_router
from app.extensions.apps.om_dbops.dispatch import ARTIFACT_TYPE, step_scripts_dir
from app.extensions.apps.om_dbops.schema import om_dbops_schema

app = BaseApp(
    name="om_dbops",
    display_name="Operations DB-ops",
    uri_path="/om_dbops",
    css_class="om_dbops",
    sidebar=False,
    api_router=api_router,
    schema=om_dbops_schema,
    custom_ui=False,
    artifact_base_dirs={ARTIFACT_TYPE: step_scripts_dir},
)
