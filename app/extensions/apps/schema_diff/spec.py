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

"""Build the run-python spec for the Schema Diff app."""

import json

from app.core.exceptions import HTTPUnprocessableEntityException
from app.core.utils.fields import dsn_safe
from app.core.utils.path import payload_uri
from app.extensions.apps.framework.form_dsl import AppFormModel
from app.extensions.apps.framework.spec import ResolvedEntities, RunPythonSpec
from app.extensions.apps.schema_diff.models import SchemaDiffForm
from app.extensions.inventory import CreatedEntity, CreatedSchema, CreatedService
from app.inventory.constants import DEFAULT_MYSQL_PORT


def _dsn(
    service: CreatedEntity | None,
    schema: CreatedEntity | None,
    database: int | str,
    path: str,
) -> str:
    if (
        not isinstance(service, CreatedService)
        or service.node is None
        or not service.node.address
    ):
        raise HTTPUnprocessableEntityException(
            detail="The selected service needs a host address."
        )
    if isinstance(database, int):
        if not isinstance(schema, CreatedSchema) or schema.service_id != service.id:
            raise HTTPUnprocessableEntityException(
                detail="Choose a database belonging to the selected service."
            )
        database = schema.name
    try:
        host = dsn_safe(service.node.address)
        name = dsn_safe(database)
    except ValueError as error:
        raise HTTPUnprocessableEntityException(detail=str(error)) from error
    return f"h={host},P={service.port or DEFAULT_MYSQL_PORT},D={name},F={path}"


def build_schema_diff_spec(
    form: AppFormModel, resolved: ResolvedEntities
) -> RunPythonSpec:
    """Build a read-only comparison with the reference first.

    :param form: The validated comparison settings.
    :param resolved: Inventory services and database references for both sides.
    :return: A Python task with explicit endpoints and client file paths.
    :raises TypeError: If the form belongs to another app.
    :raises HTTPUnprocessableEntityException: If an endpoint is missing, a
        database belongs to another service or a DSN component is invalid.
    """
    if not isinstance(form, SchemaDiffForm):
        raise TypeError("Expected a Schema Diff form.")
    refs = resolved.entities
    args: list[str] = [f"--format={form.report_format}"]
    if form.tables:
        args.append(f"--tables={form.tables}")
    if form.ignore_tables:
        args.append(f"--ignore-tables={form.ignore_tables}")
    if form.show_same:
        args.append("--show-same")
    if form.ddl_diff:
        args.append("--ddl-diff")
    args.append(
        _dsn(
            resolved.service,
            refs["source_schema"],
            form.source_schema,
            form.source_file,
        )
    )
    args.append(
        _dsn(
            refs["target_service_id"],
            refs["target_schema"],
            form.target_schema,
            form.target_file,
        )
    )
    return RunPythonSpec(
        config=json.dumps(args),
        requirements="",
        payload=payload_uri(__file__, "payload"),
    )
