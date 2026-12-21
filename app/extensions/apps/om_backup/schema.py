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

"""Define the ``AppSchema`` for Operations backup.

The app ships no UI of its own; its consumer is PMM's ``om`` service, so this is
the minimum the registry needs.
"""

from app.extensions.apps.framework.schema import (
    AppSchema,
    Column,
    DetailView,
    ListView,
)

om_backup_schema = AppSchema(
    name="om_backup",
    display_name="Operations backup",
    item_display_name="backup host step",
    description=(
        "Runs the Percona Backup for MongoDB host steps PMM dispatches to a managed "
        "replica set's members, and reports each step's typed outcome."
    ),
    forms=[],
    list_view=ListView(
        columns=[Column(key="run_id", label="Run", sortable=False)],
        default_sort="run_id",
    ),
    detail_view=DetailView(sections=[]),
)
