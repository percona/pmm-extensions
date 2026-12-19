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

"""Define the model-first create form for the Duplicate Keys app."""

from typing import Annotated

from pydantic import field_validator

from app.core.utils.fields import dsn_safe
from app.extensions.apps.framework.form_dsl import (
    ArgFormat,
    ServiceRef,
    TaskFormModel,
    Ui,
)
from app.inventory.models import ServiceTypeEnum

OWNER = "DUPLICATE_KEYS"


def normalize_name_list(value: str) -> str:
    """Normalize a comma-separated list of names typed in the form.

    Strip blanks around each name, drop empty entries, and reject a name that
    holds ``=``, which Percona Toolkit reads as a delimiter.

    :param value: The comma-separated names as typed.
    :return: The names joined by ``,`` with no blanks; ``""`` when none.
    :raises ValueError: When a name contains ``=``.
    """
    names = [part.strip() for part in (value or "").split(",") if part.strip()]
    return ",".join(dsn_safe(name) for name in names)


class DuplicateKeysForm(TaskFormModel):
    """Declare the create/update body and ``GET /schema`` source for Duplicate Keys.

    The task runs ``pt-duplicate-key-checker`` against the selected MySQL
    service. The tool only reads table definitions: it prints ``ALTER TABLE ...
    DROP`` suggestions and never runs them, so no field here changes data.

    :param service_id: The Inventory id of the target MySQL service.
    :param databases: Comma-separated databases to check; empty checks every
        database except the system ones.
    :param tables: Comma-separated tables to check; empty checks every table.
    """

    service_id: Annotated[
        int,
        ServiceRef(service_types=(ServiceTypeEnum.MYSQL,), check_connectivity=True),
        Ui(label="MySQL Service", section="Task"),
    ]
    databases: Annotated[
        str,
        ArgFormat("--databases=${value}"),
        Ui(
            label="Databases",
            section="Task",
            description=(
                "Databases to check, separated by commas. Empty checks every "
                "database except mysql, sys, information_schema and "
                "performance_schema."
            ),
        ),
    ] = ""
    tables: Annotated[
        str,
        ArgFormat("--tables=${value}"),
        Ui(
            label="Tables",
            section="Task",
            description=(
                "Tables to check, separated by commas, as table or "
                "database.table. Empty checks every table."
            ),
        ),
    ] = ""

    @field_validator("databases", "tables")
    @classmethod
    def _names(cls, value: str) -> str:
        """Normalize a comma-separated list of database or table names."""
        return normalize_name_list(value)
