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

"""Test the DB-ops run lifecycle: trigger, idempotency, reconcile-on-read.

Scoped to this app's own logic, not PMM Extensions' cross-cutting admin-role gate,
which resolves its credential outside FastAPI's dependency-override seam and is a
framework-level concern with its own test surface. ``@require_minimum_role(
UserRole.ADMIN)`` on the mutating route is asserted by inspection instead
(:class:`TestAdminGateIsRegistered`). The dispatch and the observe are the Tasks
boundary, mocked here and exercised for real in ``test_dispatch`` and
``test_executor``; a real ``test_client.post`` still drives the body model.
"""

from contextlib import nullcontext
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

from fastapi import status

from app.api.deps import minimum_role_for
from app.core.auth.models import UserRole
from app.core.auth.providers.casdoor.models import CasdoorUser
from app.extensions.apps.om_dbops.api_routes import (
    trigger_create_user,
    trigger_drop_user,
)
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind
from tests.app.extensions.apps.om_dbops.conftest import api_client, BASE

FAKE_TASK_HISTORY_ID = 7

_DISPATCH = "app.extensions.apps.om_dbops.api_routes.dispatch_create_user"
_OBSERVE = "app.extensions.apps.om_dbops.api_routes.observe_create_user"


def _fake_tasks_api() -> MagicMock:
    """Build a stand-in Tasks API client whose ``.auth()`` is a real context manager.

    The production code's ``with tasks_api.auth(...):`` needs that return value to
    support the context-manager protocol, which a default ``MagicMock`` return value
    does not do meaningfully.

    :return: The stand-in client.
    """
    client = MagicMock()
    client.auth.return_value = nullcontext()
    return client


def _trigger_body(key: str = "op-1-createuser") -> dict[str, object]:
    """Build a valid trigger body, with the credentials every trigger carries.

    :param key: The idempotency key to send.
    :return: The request body.
    """
    return {
        "idempotency_key": key,
        "replica_set_name": "rs-test",
        "target_host": "node00",
        "port": 27017,
        "admin_username": "opadmin",
        "admin_password": "admin-secret",
        "automation_username": "pmm_automation",
        "automation_password": "automation-secret",
        "roles": [{"role": "userAdminAnyDatabase", "db": "admin"}],
    }


def _drop_body(key: str = "op-1-dropuser") -> dict[str, object]:
    """Build a valid dropUser trigger body, carrying only the automation credential.

    :param key: The idempotency key to send.
    :return: The request body.
    """
    return {
        "idempotency_key": key,
        "replica_set_name": "rs-test",
        "target_host": "node00",
        "port": 27017,
        "automation_username": "pmm_automation",
        "automation_password": "automation-secret",
    }


def minimum_role_for_endpoint(endpoint: object) -> UserRole:
    """Read the role ``@require_minimum_role`` registered for ``endpoint``.

    :param endpoint: The decorated route function.
    :return: Its registered minimum role.
    """

    class _FakeRoute:
        endpoint: object = None

    route = _FakeRoute()
    route.endpoint = endpoint
    return minimum_role_for(route)


class TestAdminGateIsRegistered:
    """Assert the mutating routes actually registered the ADMIN minimum."""

    def test_trigger_requires_admin(self) -> None:
        """Require admin to dispatch a createUser, since it provisions a DB user."""
        assert minimum_role_for_endpoint(trigger_create_user) == UserRole.ADMIN

    def test_drop_requires_admin(self) -> None:
        """Require admin to dispatch a dropUser, since it removes a DB user."""
        assert minimum_role_for_endpoint(trigger_drop_user) == UserRole.ADMIN


class TestTriggerCreateUser:
    """Assert POST /runs dispatches once, idempotently on the key."""

    def test_creates_and_dispatches_a_running_run(
        self, regular_user: CasdoorUser, session: object
    ) -> None:
        """Create a run, dispatch its step once, and report it running."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)) as dispatch:
            response = client.post(f"{BASE}/runs", json=_trigger_body())
        assert response.status_code == status.HTTP_201_CREATED
        body = response.json()
        assert body["status"] == "running"
        assert body["result_kind"] is None
        assert body["target_host"] == "node00"
        dispatch.assert_awaited_once()

    def test_credentials_are_not_in_the_response(
        self, regular_user: CasdoorUser, session: object
    ) -> None:
        """Keep both passwords out of the run the trigger returns."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)):
            response = client.post(f"{BASE}/runs", json=_trigger_body())
        serialized = response.text
        assert "admin-secret" not in serialized
        assert "automation-secret" not in serialized

    def test_is_idempotent_on_the_key(
        self, regular_user: CasdoorUser, session: object
    ) -> None:
        """Return the existing run and dispatch once for a repeated key."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)) as dispatch:
            first = client.post(f"{BASE}/runs", json=_trigger_body())
            second = client.post(f"{BASE}/runs", json=_trigger_body())
        assert first.json()["id"] == second.json()["id"]
        dispatch.assert_awaited_once()


class TestTriggerDropUser:
    """Assert POST /drop-runs dispatches a dropUser once, idempotently on the key."""

    def test_creates_and_dispatches_a_running_run(
        self, regular_user: CasdoorUser, session: object
    ) -> None:
        """Create a drop run, dispatch its step once, and report it running."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)) as dispatch:
            response = client.post(f"{BASE}/drop-runs", json=_drop_body())
        assert response.status_code == status.HTTP_201_CREATED
        body = response.json()
        assert body["status"] == "running"
        assert body["target_host"] == "node00"
        dispatch.assert_awaited_once()

    def test_the_automation_password_is_not_in_the_response(
        self, regular_user: CasdoorUser, session: object
    ) -> None:
        """Keep the automation password out of the run the drop trigger returns."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)):
            response = client.post(f"{BASE}/drop-runs", json=_drop_body())
        assert "automation-secret" not in response.text


class TestGetDbopsRun:
    """Assert GET /runs/{id} reconciles a dispatched run to a typed result."""

    def _create_run(self, client: object) -> str:
        """Trigger a run through the client and return its id.

        :param client: The test client.
        :return: The created run's id.
        """
        with patch(_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)):
            response = client.post(f"{BASE}/runs", json=_trigger_body(str(uuid4())))
        return response.json()["id"]

    def test_reconciles_a_terminal_run(
        self, regular_user: CasdoorUser, session: object
    ) -> None:
        """Copy a terminal outcome onto the run and mark it done."""
        client = api_client(regular_user, session, _fake_tasks_api())
        run_id = self._create_run(client)
        result = StepResult(kind=StepResultKind.OK, detail="created")
        with patch(_OBSERVE, AsyncMock(return_value=result)):
            response = client.get(f"{BASE}/runs/{run_id}")
        body = response.json()
        assert body["status"] == "done"
        assert body["result_kind"] == "ok"
        assert body["result_detail"] == "created"

    def test_leaves_a_still_running_run_running(
        self, regular_user: CasdoorUser, session: object
    ) -> None:
        """Keep a run running when its job has not reached a terminal state."""
        client = api_client(regular_user, session, _fake_tasks_api())
        run_id = self._create_run(client)
        with patch(_OBSERVE, AsyncMock(return_value=None)):
            response = client.get(f"{BASE}/runs/{run_id}")
        body = response.json()
        assert body["status"] == "running"
        assert body["result_kind"] is None

    def test_a_done_run_is_not_re_observed(
        self, regular_user: CasdoorUser, session: object
    ) -> None:
        """Skip observing a run already reconciled to done."""
        client = api_client(regular_user, session, _fake_tasks_api())
        run_id = self._create_run(client)
        result = StepResult(kind=StepResultKind.BLOCKED, detail="unauthorized")
        with patch(_OBSERVE, AsyncMock(return_value=result)):
            client.get(f"{BASE}/runs/{run_id}")
        with patch(_OBSERVE, AsyncMock(return_value=None)) as observe:
            response = client.get(f"{BASE}/runs/{run_id}")
        observe.assert_not_awaited()
        assert response.json()["result_kind"] == "blocked"
