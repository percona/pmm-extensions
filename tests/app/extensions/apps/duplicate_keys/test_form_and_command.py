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

"""Test the Duplicate Keys form rules and the exact command it builds."""

import shlex

import pydantic
import pytest

from app.core.exceptions import HTTPBadRequestException
from app.extensions.apps.duplicate_keys.models import DuplicateKeysForm
from app.extensions.apps.duplicate_keys.spec import (
    build_connection_args,
    build_duplicate_keys_spec,
)
from app.extensions.apps.framework.form_dsl import AppFormModel
from app.extensions.apps.framework.spec import ResolvedEntities
from app.extensions.inventory import CreatedService
from app.inventory.models import ServiceTypeEnum
from tests.app.factories import CreatedNodeFactory, CreatedServiceFactory

_HOST = "mysql-host"


def _resolved(address: str = "10.0.0.5", port: int | None = 3306) -> ResolvedEntities:
    """Return resolved entities for one MySQL service at ``address:port``."""
    service = CreatedServiceFactory.build(
        node=CreatedNodeFactory.build(address=address),
        type=ServiceTypeEnum.MYSQL,
        name="db1",
        port=port,
    )
    return ResolvedEntities(
        service=service, entities={"service_id": service}, executor_host=_HOST
    )


def _form(**fields: object) -> DuplicateKeysForm:
    """Build a form for one service with ``fields`` on top."""
    return DuplicateKeysForm(task_name="t", hostname=_HOST, service_id=1, **fields)


def test_defaults_are_empty() -> None:
    """Assert an empty form checks everything, with no narrowing option."""
    form = _form()
    assert form.databases == ""
    assert form.tables == ""


def test_name_lists_are_normalized() -> None:
    """Assert blanks and empty entries are dropped from the name lists."""
    form = _form(databases=" sales , ,orders ", tables="sales.t1, t2,")
    assert form.databases == "sales,orders"
    assert form.tables == "sales.t1,t2"


@pytest.mark.parametrize("field", ["databases", "tables"])
def test_equals_sign_is_rejected(field: str) -> None:
    """Assert a name with ``=`` is refused, and a clean name is accepted."""
    with pytest.raises(pydantic.ValidationError, match="DSN delimiters"):
        _form(**{field: "a=b"})
    _form(**{field: "ab"})


def test_command_for_empty_form() -> None:
    """Assert the exact command line when the form narrows nothing."""
    spec = build_duplicate_keys_spec(_form(), _resolved())
    assert spec.command == "pt-duplicate-key-checker"
    assert spec.args == (
        "--no-version-check --key-types=fk --clustered --sql --summary "
        "--host=10.0.0.5 --port=3306 "
        "--ignore-databases=mysql,sys,information_schema,performance_schema"
    )


def test_command_for_filled_form() -> None:
    """Assert the exact command line when databases and tables are named."""
    form = _form(databases="sales, orders", tables="sales.t1")
    spec = build_duplicate_keys_spec(form, _resolved())
    assert spec.args == (
        "--no-version-check --key-types=fk --clustered --sql --summary "
        "--host=10.0.0.5 --port=3306 --databases=sales,orders --tables=sales.t1"
    )


def test_local_service_without_port_uses_the_socket() -> None:
    """Assert a portless localhost service gets no --host and no --port."""
    spec = build_duplicate_keys_spec(_form(databases="x"), _resolved("localhost", None))
    assert "--host" not in spec.args
    assert "--port" not in spec.args


@pytest.mark.parametrize(
    ("service", "message"),
    [
        (None, "MySQL service selection is required"),
        (
            CreatedServiceFactory.build(node=None, type=ServiceTypeEnum.MYSQL),
            "service has no node",
        ),
    ],
)
def test_missing_service_or_node_is_rejected(
    service: CreatedService | None, message: str
) -> None:
    """Reject incomplete inventory data rather than target an unintended host."""
    resolved = ResolvedEntities(service=service, entities={})
    with pytest.raises(HTTPBadRequestException, match=message):
        build_duplicate_keys_spec(_form(), resolved)


def test_connection_args_reject_service_without_node() -> None:
    """Reject missing node data when building connection arguments directly."""
    service = CreatedServiceFactory.build(node=None, type=ServiceTypeEnum.MYSQL)
    with pytest.raises(HTTPBadRequestException, match="service has no node"):
        build_connection_args(service)


def test_spec_rejects_another_form_type() -> None:
    """Reject a form that does not belong to Duplicate Keys."""
    with pytest.raises(TypeError, match="DuplicateKeysForm"):
        build_duplicate_keys_spec(AppFormModel(), _resolved())


def test_a_name_cannot_break_out_of_its_argument() -> None:
    """Assert a hostile name stays one quoted argument."""
    spec = build_duplicate_keys_spec(_form(databases="a; rm -rf /"), _resolved())
    assert shlex.split(spec.args)[-1] == "--databases=a; rm -rf /"


def test_no_credential_in_the_command() -> None:
    """Assert the command carries no user, password or option file."""
    args = build_duplicate_keys_spec(_form(), _resolved()).args
    for option in ("--password", "--user", "--defaults-file", "--ask-pass"):
        assert option not in args
