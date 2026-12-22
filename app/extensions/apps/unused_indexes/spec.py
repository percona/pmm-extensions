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

"""Build the run-python spec for the Unused Indexes app."""

import yaml

from app.core.utils.path import payload_uri
from app.extensions.apps.framework.form_dsl import AppFormModel
from app.extensions.apps.framework.spec import ResolvedEntities, RunPythonSpec
from app.extensions.apps.unused_indexes.models import UnusedIndexesForm
from app.inventory.constants import DEFAULT_MYSQL_PORT

_REQUIREMENTS = "PyMySQL[rsa,ed25519]\nPyYAML"


def build_unused_indexes_spec(
    form: AppFormModel, resolved: ResolvedEntities
) -> RunPythonSpec:
    """Build the run-python spec from the validated form.

    The payload reads one YAML config: the address and port of the selected MySQL
    service, the credentials file path and the report options. The password never
    travels in the config.

    :param form: The validated create form.
    :param resolved: The entities resolved from the form's reference fields.
    :return: The run-python spec consumed by ``assemble_envelope``.
    :raises TypeError: When the form is not an ``UnusedIndexesForm``.
    :raises ValueError: When no service or service node resolved.
    """
    if not isinstance(form, UnusedIndexesForm):
        raise TypeError("build_unused_indexes_spec requires an UnusedIndexesForm")
    service = resolved.service
    if service is None:
        raise ValueError(
            "build_unused_indexes_spec requires a resolved service; service_id is required"
        )
    if service.node is None:
        raise ValueError("build_unused_indexes_spec requires a resolved service node")
    config = {
        "host": service.node.address,
        "port": service.port or DEFAULT_MYSQL_PORT,
        "config_file": form.config_file,
        "schemas": form.schemas,
        "tables": form.tables,
        "ignore_schemas": form.ignore_schemas,
        "action": form.action,
        "min_uptime_days": form.min_uptime_days,
        "quiet_summary": form.quiet_summary,
    }
    return RunPythonSpec(
        config=yaml.dump(config),
        requirements=_REQUIREMENTS,
        payload=payload_uri(__file__, "payload"),
    )
