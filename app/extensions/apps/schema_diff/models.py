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

"""Define the model-first create form for the Schema Diff app."""

from typing import Annotated, Literal

from pydantic import Field, field_validator

from app.core.utils.fields import dsn_safe, StrippedNonEmptyStr
from app.extensions.apps.framework.form_dsl import (
    Choices,
    SchemaRef,
    ServiceRef,
    TaskFormModel,
    Ui,
)
from app.inventory.models import ServiceTypeEnum

OWNER = "SCHEMA_DIFF"
ClientFile = Annotated[StrippedNonEmptyStr, Field(pattern=r"^/[^,=\x00\r\n]+$")]


class SchemaDiffForm(TaskFormModel):
    """Compare two live MySQL schemas using credentials on the execution host.

    :param service_id: The reference MySQL service.
    :param source_schema: The reference database ID or name.
    :param source_file: The reference login's client file on the executor.
    :param target_service_id: The MySQL service to compare with the reference.
    :param target_schema: The target database ID or name.
    :param target_file: The target login's client file on the executor.
    :param tables: Comma-separated table names to include.
    :param ignore_tables: Comma-separated table names to exclude.
    :param show_same: Whether to include identical tables.
    :param ddl_diff: Whether to display changes in table definitions.
    :param report_format: The output format for the comparison.
    """

    service_id: Annotated[
        int,
        ServiceRef(service_types=(ServiceTypeEnum.MYSQL,), check_connectivity=True),
        Ui(label="Source Service", section="Source"),
    ]
    source_schema: Annotated[
        int | StrippedNonEmptyStr,
        SchemaRef(allow_custom=True),
        Ui(label="Source Database", section="Source", depends_on="service_id"),
    ]
    source_file: Annotated[
        ClientFile,
        Ui(
            label="Source Credentials File",
            section="Source",
            description="Absolute path to a MySQL client file on the execution host.",
        ),
    ]
    target_service_id: Annotated[
        int,
        ServiceRef(service_types=(ServiceTypeEnum.MYSQL,)),
        Ui(label="Target Service", section="Target"),
    ]
    target_schema: Annotated[
        int | StrippedNonEmptyStr,
        SchemaRef(allow_custom=True),
        Ui(label="Target Database", section="Target", depends_on="target_service_id"),
    ]
    target_file: Annotated[
        ClientFile,
        Ui(
            label="Target Credentials File",
            section="Target",
            description="Absolute path on the execution host. Use a read-only login.",
        ),
    ]
    tables: Annotated[
        str,
        Ui(
            label="Include Tables",
            section="Report",
            description="Comma-separated names. Leave blank for all tables.",
        ),
    ] = ""
    ignore_tables: Annotated[
        str,
        Ui(
            label="Exclude Tables",
            section="Report",
            description="Comma-separated names to skip.",
        ),
    ] = ""
    show_same: Annotated[bool, Ui(label="Show Identical Tables", section="Report")] = (
        False
    )
    ddl_diff: Annotated[bool, Ui(label="Show DDL Differences", section="Report")] = True
    report_format: Annotated[
        Literal["text", "markdown", "json"],
        Choices((("text", "Text"), ("markdown", "Markdown"), ("json", "JSON"))),
        Ui(label="Report Format", section="Report"),
    ] = "text"

    @field_validator("source_schema", "target_schema")
    @classmethod
    def _database(cls, value: int | str) -> int | str:
        return dsn_safe(value) if isinstance(value, str) else value

    @field_validator("tables", "ignore_tables")
    @classmethod
    def _table_list(cls, value: str) -> str:
        if not value.strip():
            return ""
        names = [name.strip() for name in value.split(",")]
        if not all(names) or "\x00" in value:
            raise ValueError("Provide a comma-separated list of table names.")
        return ",".join(names)
