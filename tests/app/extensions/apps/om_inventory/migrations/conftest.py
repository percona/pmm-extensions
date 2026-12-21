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

"""Share the om_inventory migration tests' table naming."""

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings


def om_table(table: str) -> str:
    """Name a table as raw SQL has to, with the schema OM's tables resolve to.

    :param table: The table.
    :return: Its name, schema-qualified where OM has a schema of its own.
    """
    schema = om_schema(extensions_settings.DATABASE)
    return f"{schema}.{table}" if schema else table
