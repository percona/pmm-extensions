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

"""Build the ``pt-duplicate-key-checker`` run-command spec for Duplicate Keys.

The command is the tool's fixed, read-only options, then the connection to the
selected service, then the form's ``ArgFormat`` fields. The tool reads its MySQL
login from ``~/.my.cnf`` of the user that runs the task on the host; no
credential is ever part of the command.
"""

import shlex

from app.extensions.apps.duplicate_keys.models import DuplicateKeysForm
from app.extensions.apps.framework.spec import (
    build_command_args,
    ResolvedEntities,
    RunCommandSpec,
)
from app.extensions.inventory import CreatedService

COMMAND = "pt-duplicate-key-checker"

#: Options sent on every run. They pin the behaviour the brief promises even
#: if a later Percona Toolkit changes a default: check indexes and foreign keys,
#: treat InnoDB primary-key suffixes as duplicates, print the DROP suggestions
#: and the summary, and never call out to the internet.
FIXED_ARGS: tuple[str, ...] = (
    "--no-version-check",
    "--key-types=fk",
    "--clustered",
    "--sql",
    "--summary",
)

#: Databases skipped when the form names none.
SYSTEM_DATABASES = "mysql,sys,information_schema,performance_schema"


def build_connection_args(service: CreatedService) -> list[str]:
    """Return ``--host`` / ``--port`` for the selected service.

    A service on ``localhost`` with no port is reached through the socket the
    option file names, as the tool does by default.

    :param service: The resolved inventory service.
    :return: The connection options, possibly empty.
    """
    args = []
    if service.node.address and service.node.address != "localhost":
        args.append(f"--host={service.node.address}")
    if service.port is not None:
        args.append(f"--port={service.port}")
    return args


def build_duplicate_keys_args(
    form: DuplicateKeysForm, service: CreatedService
) -> list[str]:
    """Assemble every argument of one run, in order.

    :param form: The validated create form.
    :param service: The resolved inventory service.
    :return: The ordered argument list.
    """
    args = [*FIXED_ARGS, *build_connection_args(service)]
    if not form.databases:
        args.append(f"--ignore-databases={SYSTEM_DATABASES}")
    return args + build_command_args(form)


def build_duplicate_keys_spec(
    form: DuplicateKeysForm, resolved: ResolvedEntities
) -> RunCommandSpec:
    """Build the run-command spec from the validated form and resolved entities.

    :param form: The validated create form.
    :param resolved: The entities resolved from the form's reference fields; its
        ``service`` is the ``ServiceRef`` selection (always present: the field is
        required).
    :return: The run-command spec consumed by ``assemble_envelope``.
    """
    service = resolved.service
    return RunCommandSpec(
        command=COMMAND,
        args=shlex.join(build_duplicate_keys_args(form, service)),
        extra_meta={
            "_service_host": service.node.address,
            "_service_port": service.port,
        },
    )
