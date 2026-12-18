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

"""Define the model-first create form for the Unused Indexes app."""

from typing import Annotated, Literal

from pydantic import Field

from app.core.utils.fields import EmptyStrToNone, NonEmptyStr
from app.extensions.apps.framework.form_dsl import (
    Choices,
    ServiceRef,
    TaskFormModel,
    Ui,
)
from app.inventory.models import ServiceTypeEnum

OWNER = "UNUSED_INDEXES"


class UnusedIndexesForm(TaskFormModel):
    """Declare the create/update body and ``GET /schema`` source for Unused Indexes.

    The task reads ``sys.schema_unused_indexes`` of one MySQL service and prints
    the indexes that were never used, with the statements that make them
    invisible or drop them. It changes nothing on the service.

    :param service_id: The Inventory id of the MySQL service to check.
    :param config_file: Path of a MySQL credentials file on the host. It is a path,
        never a password.
    :param schemas: Schemas to report, separated by commas. Empty means all.
    :param tables: Tables to report, separated by commas. Empty means all.
    :param ignore_schemas: Schemas to leave out, separated by commas.
    :param action: The statement to write for each unused index.
    :param min_uptime_days: Warn when the service started fewer days ago than this.
    :param quiet_summary: Print the statements only, without the table.
    """

    service_id: Annotated[
        int,
        ServiceRef(service_types=(ServiceTypeEnum.MYSQL,)),
        Ui(label="Database Host", section="Task"),
    ]
    config_file: Annotated[
        NonEmptyStr,
        Ui(
            label="Credentials File",
            section="Task",
            description="Path of a MySQL credentials file on the host. Never a password.",
        ),
    ] = "~/.my.cnf"
    schemas: Annotated[
        NonEmptyStr | EmptyStrToNone,
        Ui(
            section="Task",
            description="Schemas to report, separated by commas. Empty means all.",
        ),
    ] = None
    tables: Annotated[
        NonEmptyStr | EmptyStrToNone,
        Ui(
            section="Task",
            description="Tables to report, separated by commas. Empty means all.",
        ),
    ] = None
    ignore_schemas: Annotated[
        NonEmptyStr | EmptyStrToNone,
        Ui(
            section="Task",
            description="Schemas to leave out, separated by commas. System schemas are always left out.",
        ),
    ] = None
    action: Annotated[
        Literal["invisible", "drop", "both"],
        Choices(
            options=(
                ("invisible", "Make invisible"),
                ("drop", "Drop"),
                ("both", "Both"),
            )
        ),
        Ui(
            label="Statement",
            section="Task",
            description="Make the index invisible first, and drop it later if all queries still work.",
            default="invisible",
        ),
    ] = "invisible"
    min_uptime_days: Annotated[
        float,
        Field(ge=0),
        Ui(
            label="Minimum Uptime (days)",
            section="Task",
            description="Warn when the service is newer than this, because its index statistics are incomplete.",
        ),
    ] = 7.0
    quiet_summary: Annotated[
        bool,
        Ui(section="Task", description="Print the statements only, without the table."),
    ] = False
