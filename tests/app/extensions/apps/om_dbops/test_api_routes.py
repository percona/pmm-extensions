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

import os
import time
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import UUID, uuid4

import pytest
from fastapi import status
from fastapi.testclient import TestClient
from sqlmodel.ext.asyncio.session import AsyncSession

from app.api.deps import minimum_role_for
from app.core.auth.models import UserRole
from app.core.auth.providers.casdoor.models import CasdoorUser
from app.core.exceptions import HTTPServiceUnavailableException
from app.extensions.apps.om_dbops.api_routes import (
    trigger_create_user,
    trigger_drop_service_user,
    trigger_drop_user,
    trigger_service_user,
)
from app.extensions.apps.om_dbops.crud import DbopsRunManager
from app.extensions.apps.om_dbops.dispatch import SERVICE_USER_SCRATCH
from app.extensions.apps.om_dbops.executor import NO_OUTCOME_DETAIL
from app.extensions.apps.om_dbops.models import ServiceUserReason
from app.extensions.apps.shared.om import exec_artifact
from app.extensions.apps.shared.om.exec_artifact import SWEEP_SLACK_S
from app.extensions.apps.shared.om.secret_route import MIN_PASSWORD_LENGTH
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind
from app.extensions.config import extensions_settings
from tests.app.extensions.apps.conftest import history_page
from tests.app.extensions.apps.om_dbops.conftest import api_client, BASE

FAKE_TASK_HISTORY_ID = 7

_DISPATCH = "app.extensions.apps.om_dbops.api_routes.dispatch_create_user"
_SERVICE_DISPATCH = "app.extensions.apps.om_dbops.api_routes.dispatch_service_user"
_OBSERVE = "app.extensions.apps.om_dbops.api_routes.observe_create_user"
_OBSERVE_SERVICE = "app.extensions.apps.om_dbops.api_routes.observe_service_user"
_SHARED_POST = "app.extensions.apps.shared.om.exec_artifact.post_task_execution"
_SHARED_URL = "app.extensions.apps.shared.om.exec_artifact.build_artifact_download_url"
_SERVICE_PWD = "service-secret-password"


# scaffolding-dup-ok: om_bootstrap and om_dbops move onto the shared fixtures later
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


def _service_body(key: str = "op-1-pbm-user") -> dict[str, object]:
    """Build a valid service-user trigger body for PBM's user.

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
        "username": "om_pbm",
        "password": _SERVICE_PWD,
        "roles": [
            {"role": "pbmAnyAction", "db": "admin"},
            {"role": "clusterMonitor", "db": "admin"},
        ],
        "custom_roles": ["pbm_any_action"],
    }


def _service_drop_body(key: str = "op-1-pbm-user-drop") -> dict[str, object]:
    """Build a valid service-user drop body for PBM's user.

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
        "username": "om_pbm",
        "custom_roles": ["pbm_any_action"],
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

    def test_service_user_requires_admin(self) -> None:
        """Require admin to create a service user, since it grants database roles."""
        assert minimum_role_for_endpoint(trigger_service_user) == UserRole.ADMIN

    def test_service_user_drop_requires_admin(self) -> None:
        """Require admin to drop a service user and its custom roles."""
        assert minimum_role_for_endpoint(trigger_drop_service_user) == UserRole.ADMIN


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


class TestTriggerServiceUser:
    """Assert POST /service-user-runs dispatches once and never echoes a secret."""

    def test_creates_and_dispatches_a_running_run(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Create a run and dispatch the service-user script, not ``createUser``'s."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with (
            patch(_DISPATCH, AsyncMock()) as create_user,
            patch(
                _SERVICE_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)
            ) as dispatch,
        ):
            response = client.post(f"{BASE}/service-user-runs", json=_service_body())
        assert response.status_code == status.HTTP_201_CREATED
        assert response.json()["status"] == "running"
        create_user.assert_not_awaited()
        dispatch.assert_awaited_once()
        assert dispatch.await_args is not None
        script = dispatch.await_args.kwargs["script"]
        assert "pbmAnyAction" in script
        assert "admin.createUser(" in script

    def test_is_idempotent_on_the_key(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Return the existing run and dispatch once for a repeated key."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(
            _SERVICE_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)
        ) as dispatch:
            first = client.post(f"{BASE}/service-user-runs", json=_service_body())
            second = client.post(f"{BASE}/service-user-runs", json=_service_body())
        assert first.json()["id"] == second.json()["id"]
        dispatch.assert_awaited_once()

    def test_credentials_are_not_in_the_response(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Keep both passwords out of the run the trigger returns."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_SERVICE_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)):
            response = client.post(f"{BASE}/service-user-runs", json=_service_body())
        assert _SERVICE_PWD not in response.text
        assert "automation-secret" not in response.text

    @pytest.mark.parametrize(
        "change",
        [
            {"username": "pmm_automation"},
            {"custom_roles": ["anyAction"]},
            {"custom_roles": [{"role": "root", "privileges": []}]},
            {"roles": []},
            {"username": "om\npbm"},
        ],
        ids=[
            "automation-user",
            "unknown-template",
            "free-form-role",
            "no-roles",
            "bad-name",
        ],
    )
    def test_a_refused_body_echoes_no_secret(
        self,
        regular_user: CasdoorUser,
        session: AsyncSession,
        change: dict[str, object],
    ) -> None:
        """Refuse a bad body with a 422 that carries neither password."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_SERVICE_DISPATCH, AsyncMock()) as dispatch:
            response = client.post(
                f"{BASE}/service-user-runs", json={**_service_body(), **change}
            )
        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert _SERVICE_PWD not in response.text
        assert "automation-secret" not in response.text
        assert all("input" not in error for error in response.json()["detail"])
        dispatch.assert_not_awaited()

    def test_a_password_shorter_than_the_minimum_is_refused(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Refuse a password one character short, without echoing it."""
        short = "p" * (MIN_PASSWORD_LENGTH - 1)
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_SERVICE_DISPATCH, AsyncMock()) as dispatch:
            response = client.post(
                f"{BASE}/service-user-runs", json={**_service_body(), "password": short}
            )
        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert [error["loc"][-1] for error in response.json()["detail"]] == ["password"]
        assert short not in response.text
        dispatch.assert_not_awaited()


class TestTriggerDropServiceUser:
    """Assert POST /service-user-drop-runs dispatches the drop script once."""

    def test_creates_and_dispatches_a_running_run(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Create a drop run and dispatch the script dropping the user and roles."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(
            _SERVICE_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)
        ) as dispatch:
            response = client.post(
                f"{BASE}/service-user-drop-runs", json=_service_drop_body()
            )
        assert response.status_code == status.HTTP_201_CREATED
        assert "automation-secret" not in response.text
        dispatch.assert_awaited_once()
        assert dispatch.await_args is not None
        assert "admin.dropRole(" in dispatch.await_args.kwargs["script"]

    def test_is_idempotent_on_the_key(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Return the existing drop run and dispatch once for a repeated key."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(
            _SERVICE_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)
        ) as dispatch:
            first = client.post(
                f"{BASE}/service-user-drop-runs", json=_service_drop_body()
            )
            second = client.post(
                f"{BASE}/service-user-drop-runs", json=_service_drop_body()
            )
        assert first.json()["id"] == second.json()["id"]
        dispatch.assert_awaited_once()

    def test_the_automation_user_cannot_be_dropped(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Refuse a drop naming the automation user it authenticates as."""
        client = api_client(regular_user, session, _fake_tasks_api())
        body = {**_service_drop_body(), "username": "pmm_automation"}
        with patch(_SERVICE_DISPATCH, AsyncMock()) as dispatch:
            response = client.post(f"{BASE}/service-user-drop-runs", json=body)
        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert "automation-secret" not in response.text
        assert all("input" not in error for error in response.json()["detail"])
        dispatch.assert_not_awaited()


#: Each service-user trigger with a body for it.
_SERVICE_TRIGGERS = pytest.mark.parametrize(
    ("path", "body"),
    [
        ("/service-user-runs", _service_body(str(uuid4()))),
        ("/service-user-drop-runs", _service_drop_body(str(uuid4()))),
    ],
    ids=["create", "drop"],
)


class TestServiceUserResult:
    """Assert a service-user run reads through its own observer and keeps its reason."""

    @_SERVICE_TRIGGERS
    def test_a_service_user_run_stores_its_reason(
        self,
        regular_user: CasdoorUser,
        session: AsyncSession,
        path: str,
        body: dict[str, object],
    ) -> None:
        """Store the fixed detail and reason, and answer them on every later read."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_SERVICE_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)):
            run_id = client.post(f"{BASE}{path}", json=body).json()["id"]
        result = StepResult(kind=StepResultKind.FAILED, detail=NO_OUTCOME_DETAIL)
        observed = (result, ServiceUserReason.NO_OUTCOME)
        with (
            patch(_OBSERVE_SERVICE, AsyncMock(return_value=observed)),
            patch(_OBSERVE, AsyncMock()) as create_user,
        ):
            client.get(f"{BASE}/runs/{run_id}")
        create_user.assert_not_awaited()

        with patch(_OBSERVE_SERVICE, AsyncMock()) as observe:
            body_read = client.get(f"{BASE}/runs/{run_id}").json()

        observe.assert_not_awaited()
        assert body_read["result_kind"] == "failed"
        assert body_read["result_detail"] == NO_OUTCOME_DETAIL
        assert body_read["result_reason"] == "no_outcome"

    @pytest.mark.asyncio
    @_SERVICE_TRIGGERS
    async def test_a_service_user_run_is_marked_in_its_first_write(
        self,
        regular_user: CasdoorUser,
        session: AsyncSession,
        path: str,
        body: dict[str, object],
    ) -> None:
        """Store the run as a service-user run even when its dispatch then fails."""
        client = api_client(regular_user, session, _fake_tasks_api())
        refused = AsyncMock(side_effect=HTTPServiceUnavailableException(detail="busy"))
        with patch(_SERVICE_DISPATCH, refused):
            response = client.post(f"{BASE}{path}", json=body)

        assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
        key = str(body["idempotency_key"])
        run = await DbopsRunManager.find_by_idempotency_key(session, key)
        assert run is not None
        assert run.submission_id is None
        assert run.service_user is True

    def test_a_create_user_run_reads_without_a_reason(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Read a ``createUser`` run through its own observer, with no reason."""
        client = api_client(regular_user, session, _fake_tasks_api())
        with patch(_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)):
            run_id = client.post(f"{BASE}/runs", json=_trigger_body()).json()["id"]
        result = StepResult(kind=StepResultKind.FAILED, detail="node text")
        with (
            patch(_OBSERVE, AsyncMock(return_value=result)),
            patch(_OBSERVE_SERVICE, AsyncMock()) as service_user,
        ):
            body_read = client.get(f"{BASE}/runs/{run_id}").json()

        service_user.assert_not_awaited()
        assert body_read["result_detail"] == "node text"
        assert body_read["result_reason"] is None


class TestServiceUserScriptCleanup:
    """Assert a service-user run's script is removed once the run reads done."""

    def _dispatch(self, client: TestClient, path: str, body: dict[str, object]) -> UUID:
        """Trigger a run whose script is written for real, and return its id.

        :param client: The test client.
        :param path: The trigger route.
        :param body: The request body.
        :return: The created run's id.
        """
        with (
            patch(_SHARED_URL, return_value="https://extensions.test/a"),
            patch(_SHARED_POST, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)),
        ):
            response = client.post(f"{BASE}{path}", json=body)
        return UUID(response.json()["id"])

    @_SERVICE_TRIGGERS
    def test_the_script_stays_while_running_and_goes_when_done(
        self,
        regular_user: CasdoorUser,
        session: AsyncSession,
        path: str,
        body: dict[str, object],
    ) -> None:
        """Keep the script for the executor, then remove it on the terminal read."""
        tasks_api = _fake_tasks_api()
        tasks_api.get = AsyncMock(return_value=history_page())
        client = api_client(regular_user, session, tasks_api)
        run_id = self._dispatch(client, path, body)
        script = SERVICE_USER_SCRATCH.directory() / SERVICE_USER_SCRATCH.filename(
            str(run_id)
        )
        try:
            with patch(_OBSERVE_SERVICE, AsyncMock(return_value=None)):
                client.get(f"{BASE}/runs/{run_id}")
            assert script.exists()
            result = StepResult(kind=StepResultKind.OK, detail="created")
            with patch(_OBSERVE_SERVICE, AsyncMock(return_value=(result, None))):
                response = client.get(f"{BASE}/runs/{run_id}")
            assert response.json()["status"] == "done"
            assert not script.exists()
        finally:
            SERVICE_USER_SCRATCH.cleanup(str(run_id))


class TestServiceUserScriptSweep:
    """Assert every run read sweeps expired service-user scripts, and never fails on it."""

    def _running_run(self, client: TestClient) -> str:
        """Trigger a service-user run without writing its script, and return its id.

        :param client: The test client.
        :return: The created run's id.
        """
        with patch(_SERVICE_DISPATCH, AsyncMock(return_value=FAKE_TASK_HISTORY_ID)):
            response = client.post(
                f"{BASE}/service-user-runs", json=_service_body(str(uuid4()))
            )
        return response.json()["id"]

    @pytest.mark.asyncio
    async def test_a_read_removes_an_expired_script(
        self, regular_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Remove another run's script once its download URL has expired."""
        client = api_client(regular_user, session, _fake_tasks_api())
        run_id = self._running_run(client)
        stale = str(uuid4())
        await SERVICE_USER_SCRATCH.write(stale, "#!/bin/bash\n")
        path = SERVICE_USER_SCRATCH.directory() / SERVICE_USER_SCRATCH.filename(stale)
        old = (
            time.time() - extensions_settings.ARTIFACT_DOWNLOAD_TTL - SWEEP_SLACK_S - 1
        )
        os.utime(path, (old, old))
        try:
            with patch(_OBSERVE_SERVICE, AsyncMock(return_value=None)):
                response = client.get(f"{BASE}/runs/{run_id}")
            assert response.status_code == status.HTTP_200_OK
            assert not path.exists()
        finally:
            SERVICE_USER_SCRATCH.cleanup(stale)

    def test_a_failed_sweep_does_not_fail_the_read(
        self, regular_user: CasdoorUser, session: AsyncSession, tmp_path: Path
    ) -> None:
        """Answer the read when the scratch directory cannot be swept."""
        client = api_client(regular_user, session, _fake_tasks_api())
        run_id = self._running_run(client)
        (tmp_path / SERVICE_USER_SCRATCH.dir_name).write_text("x", encoding="utf-8")
        with (
            patch.object(exec_artifact, "gettempdir", return_value=str(tmp_path)),
            patch(_OBSERVE_SERVICE, AsyncMock(return_value=None)),
        ):
            response = client.get(f"{BASE}/runs/{run_id}")
        assert response.status_code == status.HTTP_200_OK
        assert response.json()["status"] == "running"
