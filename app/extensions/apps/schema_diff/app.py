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

"""Register the read-only MySQL Schema Diff task."""

from app.extensions.apps.framework.apps import AppCapabilities, TaskExecutionApp
from app.extensions.apps.nav_icons import NavIcon
from app.extensions.apps.schema_diff.models import OWNER, SchemaDiffForm
from app.extensions.apps.schema_diff.spec import build_schema_diff_spec
from app.extensions.apps.schema_diff.views import schema_diff_views

app = TaskExecutionApp(
    name="schema_diff",
    display_name="Schema Diff",
    item_display_name="comparison",
    item_display_name_plural="comparisons",
    uri_path="/schema_diff",
    description="Compare MySQL table definitions and review risk-rated SQL for the target. No changes are applied.",
    owner=OWNER,
    create_model=SchemaDiffForm,
    views=schema_diff_views,
    task_spec_builder=build_schema_diff_spec,
    capabilities=AppCapabilities(update=True, delete=True),
    nav_icon=NavIcon.TABLE_CHART,
)
