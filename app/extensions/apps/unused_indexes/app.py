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

"""Wire the Unused Indexes plugin as a declarative ``TaskExecutionApp``.

The registry discovers the exported ``app`` and mounts its derived router, which
serves the schema, list, detail, create, update, execute, and delete surfaces.
Set ``group`` / ``nav_order`` to place the app in the sidebar, or
``service_type`` plus ``list_filter=ListFilterConfig(...)`` to expose list filters.
"""

from app.extensions.apps.framework.apps import AppCapabilities, TaskExecutionApp
from app.extensions.apps.unused_indexes.models import OWNER, UnusedIndexesForm
from app.extensions.apps.unused_indexes.spec import build_unused_indexes_spec
from app.extensions.apps.unused_indexes.views import unused_indexes_views

app = TaskExecutionApp(
    name="unused_indexes",
    display_name="Unused Indexes",
    item_display_name="Unused Indexes task",
    item_display_name_plural="Unused Indexes tasks",
    uri_path="/unused_indexes",
    description="Report the indexes of a MySQL instance that were never used.",
    owner=OWNER,
    create_model=UnusedIndexesForm,
    views=unused_indexes_views,
    task_spec_builder=build_unused_indexes_spec,
    capabilities=AppCapabilities(update=True, delete=True),
)
