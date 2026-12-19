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

"""Wire the Duplicate Keys plugin as a declarative ``TaskExecutionApp``.

The registry discovers the exported ``app`` and mounts its derived router, which
serves the schema, list, detail, create, update, execute, and delete surfaces.
Set ``group`` / ``nav_order`` to place the app in the sidebar, or
``service_type`` plus ``list_filter=ListFilterConfig(...)`` to expose list filters.
"""

from app.extensions.apps.duplicate_keys.models import DuplicateKeysForm, OWNER
from app.extensions.apps.duplicate_keys.spec import build_duplicate_keys_spec
from app.extensions.apps.duplicate_keys.views import duplicate_keys_views
from app.extensions.apps.framework.apps import AppCapabilities, TaskExecutionApp

app = TaskExecutionApp(
    name="duplicate_keys",
    display_name="Duplicate Keys",
    item_display_name="duplicate key check",
    item_display_name_plural="duplicate key checks",
    uri_path="/duplicate_keys",
    description="Find duplicate and redundant indexes and foreign keys on a MySQL server.",
    owner=OWNER,
    create_model=DuplicateKeysForm,
    views=duplicate_keys_views,
    task_spec_builder=build_duplicate_keys_spec,
    capabilities=AppCapabilities(update=True, delete=True),
)
