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

"""Run the derived-router contract suite against the Unused Indexes app.

The shared :class:`DerivedRouterContractTests` exercises the whole derived HTTP
surface (schema, list, detail, create, update, execute, delete, auth) against the
real definition, reading the contract from the app's knobs. The fixtures it
requests come from the plugins-tests root conftest.
"""

import pytest
from pydantic import ValidationError

from app.extensions.apps.framework.form_dsl import AppFormModel
from app.extensions.apps.framework.spec import ResolvedEntities
from app.extensions.apps.unused_indexes.app import app as unused_indexes_app
from app.extensions.apps.unused_indexes.models import UnusedIndexesForm
from app.extensions.apps.unused_indexes.spec import build_unused_indexes_spec
from tests.app.extensions.apps.framework.contract_suite import (
    DerivedRouterContractTests,
)
from tests.app.factories import CreatedServiceFactory


class TestUnusedIndexesContract(DerivedRouterContractTests):
    """Assert the Unused Indexes app's derived HTTP surface, knob by knob."""

    app_def = unused_indexes_app


def _action_is_rejected(value: str) -> bool:
    """Tell whether the form rejects ``value`` as the ``action``."""
    try:
        UnusedIndexesForm.model_validate({"action": value})
    except ValidationError as error:
        return any(item["loc"][:1] == ("action",) for item in error.errors())
    return False


def test_action_accepts_the_three_statements() -> None:
    """Accept each of the three statements as ``action``."""
    assert not any(
        _action_is_rejected(value) for value in ("invisible", "drop", "both")
    )


def test_action_rejects_any_other_value() -> None:
    """Reject an ``action`` that is not one of the three statements."""
    assert _action_is_rejected("typo")


def test_spec_rejects_a_different_form() -> None:
    """Reject a form that does not belong to this app."""
    with pytest.raises(TypeError, match="UnusedIndexesForm"):
        build_unused_indexes_spec(AppFormModel(), ResolvedEntities(None, {}))


def test_spec_rejects_service_without_node() -> None:
    """Reject a service whose host cannot be resolved."""
    form = UnusedIndexesForm(task_name="test", hostname="executor", service_id=1)
    service = CreatedServiceFactory.build(node=None)
    with pytest.raises(ValueError, match="resolved service node"):
        build_unused_indexes_spec(form, ResolvedEntities(service, {}))
