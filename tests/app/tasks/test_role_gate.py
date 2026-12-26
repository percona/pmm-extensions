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

"""Define tests for the unsafe-method role gate on the Tasks sub-app."""

from collections.abc import AsyncIterator, Callable, Iterator
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from fastapi import status
from fastapi.testclient import TestClient
from pydantic import SecretStr
from pytest_mock import MockerFixture
from sqlmodel.ext.asyncio.session import AsyncSession

from app.api import deps as api_deps
from app.core.auth.models import UserRole
from app.core.celery.deps import get_session as get_celery_beat_session
from app.core.config import settings
from app.core.settings_override.constants import TASKS_SETTINGS
from app.tasks.crud import TaskHistoryManager, TaskManager
from app.tasks.deps import get_request_executor, get_session
from app.tasks.execution.models import BaseExecutor
from app.tasks.execution_request_secrets import (
    MD5_CHECKSUM_META_KEY,
    RESTRICTED_OUTPUT_META_KEY,
    SNIPPET_SOURCE_META_KEY,
)
from app.tasks.main import tasks_app
from app.tasks.models import (
    TaskExecutionRequest,
    TaskHistory,
    TaskHistoryResponse,
    TaskHistoryStatusEnum,
    TaskWrite,
)
from tests.app.factories import TaskFactory
from tests.app.tasks.conftest import stored_execution_request

BEARER_HEADERS = {"Authorization": "Bearer valid_token"}
SCRIPT_URL = "https://extensions.example.com/artifacts/download/a-token"
RUN_IDENTIFIERS = {"allocation_id": "a-1", "evaluation_id": "e-1", "job_id": "j-1"}
SERVICE_TOKEN = "supersecret"


@pytest.fixture
def bearer_client(
    session: AsyncSession,
    celery_beat_session: AsyncSession,
    mock_executor: AsyncMock,
    casdoor_mock,
) -> Iterator[TestClient]:
    """Yield a Tasks TestClient that authenticates every request by Bearer token.

    No authentication dependency is overridden: the gate resolves the user
    imperatively, so an override could not reach it, and leaving the chain real
    is what makes the gate the thing under test.

    The celery-beat session is overridden so a periodic route answers from the
    in-memory beat tables. Without it that route raises on a missing table, and
    an assertion that the gate let the request through cannot tell a route's own
    answer from a failure on the way to it.
    """
    tasks_app.dependency_overrides[get_session] = lambda: session
    tasks_app.dependency_overrides[get_celery_beat_session] = lambda: (
        celery_beat_session
    )
    tasks_app.dependency_overrides[get_request_executor] = lambda: mock_executor
    yield TestClient(tasks_app, raise_server_exceptions=False)
    tasks_app.dependency_overrides = {}


@pytest.fixture
def admin_bearer_client(
    bearer_client: TestClient, casdoor_mock, casdoor_user_data
) -> TestClient:
    """Return the Bearer client whose credential resolves to an admin."""
    casdoor_mock.get_user.return_value = {**casdoor_user_data, "is_admin": True}
    return bearer_client


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("POST", "/"),
        ("PUT", "/periodic/1"),
        ("POST", "/connectivity-check/"),
    ],
    ids=["tasks", "periodic", "connectivity"],
)
def test_mutations_are_refused_for_a_non_admin(
    bearer_client: TestClient, method: str, path: str
) -> None:
    """Refuse a non-admin's mutation on each router the gate now covers."""
    response = bearer_client.request(method, path, json={}, headers=BEARER_HEADERS)

    assert response.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.parametrize(
    ("method", "path", "expected_status"),
    [
        ("POST", "/", status.HTTP_422_UNPROCESSABLE_CONTENT),
        ("PUT", "/periodic/1", status.HTTP_404_NOT_FOUND),
        ("POST", "/connectivity-check/", status.HTTP_422_UNPROCESSABLE_CONTENT),
    ],
    ids=["tasks", "periodic", "connectivity"],
)
def test_mutations_pass_the_gate_for_an_admin(
    admin_bearer_client: TestClient, method: str, path: str, expected_status: int
) -> None:
    """Admit an admin's mutation on each router, leaving the route to answer.

    The answer each route gives the empty body is the assertion. "Not 403" also
    passes when the request never reached the handler, which is how a route that
    raises on the way in reads as an admitted mutation.
    """
    response = admin_bearer_client.request(
        method, path, json={}, headers=BEARER_HEADERS
    )

    assert response.status_code == expected_status


def test_reads_are_unaffected_for_a_non_admin(bearer_client: TestClient) -> None:
    """Serve a non-admin's list request unchanged — the gate is method-scoped."""
    response = bearer_client.get("/", headers=BEARER_HEADERS)

    assert response.status_code == status.HTTP_200_OK


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("PATCH", f"/admin/settings/{TASKS_SETTINGS}", {"overrides": {}}),
        ("DELETE", "/no-such-task", None),
    ],
    ids=["settings", "task-deletion"],
)
def test_the_service_principal_is_refused_a_write_it_is_not_admitted_on(
    bearer_client: TestClient,
    mocker: MockerFixture,
    method: str,
    path: str,
    body: dict[str, object] | None,
) -> None:
    """Refuse the principal a write no background work makes.

    403 rather than 404 on the deletion shows the gate refused before the route
    looked the task up.
    """
    mocker.patch.object(settings, "EXTENSIONS_INTERNAL_TOKEN", SecretStr(SERVICE_TOKEN))

    response = bearer_client.request(
        method, path, json=body, headers={"Authorization": f"Bearer {SERVICE_TOKEN}"}
    )

    assert response.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.asyncio
async def test_the_service_principal_can_still_dispatch_an_execution(
    bearer_client: TestClient, session: AsyncSession, mocker: MockerFixture
) -> None:
    """Dispatch a task as the principal, which scheduled execution depends on.

    The concrete 200 and the dispatched row are the assertion — "not 403" would
    also pass on a 401 or a 500, which is exactly the silent breakage this gate
    risks for the scheduled writer.
    """
    mocker.patch.object(settings, "EXTENSIONS_INTERNAL_TOKEN", SecretStr(SERVICE_TOKEN))
    task = await TaskManager.create(
        session,
        TaskWrite.model_validate(
            TaskFactory.build(name="principal-task", anonymize_mask=0)
        ),
    )

    async def fake_dispatch_queue_item(queue_item, passed_session):
        queue_item.status = TaskHistoryStatusEnum.RUNNING
        return await TaskHistoryManager.save(
            passed_session, queue_item, flag_modified_fields=["execution_request"]
        )

    fake_executor = MagicMock(spec=BaseExecutor)
    fake_executor.get_hosts.return_value = {"node1": "10.0.0.1"}
    mocker.patch("app.tasks.routes.get_executor_for_task", return_value=fake_executor)
    mocker.patch(
        "app.tasks.routes.dispatch_queue_item", side_effect=fake_dispatch_queue_item
    )

    response = bearer_client.post(
        f"/execute/{task.name}",
        json={"meta_target": "node1"},
        headers={"Authorization": f"Bearer {SERVICE_TOKEN}"},
    )

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["status"] == TaskHistoryStatusEnum.RUNNING.value


def test_the_log_stream_reconciliation_is_refused_for_a_non_admin(
    bearer_client: TestClient, created_task_with_history
) -> None:
    """Refuse the task-history reconciliation for a non-admin.

    It is a genuine write — it persists ``status``, ``started_at`` and
    ``finished_at`` — so it stays gated rather than joining the exemption
    allowlist. The PMM Extensions log stream that triggers it is open to any authenticated
    user, which is why that caller sends the internal token instead.
    """
    response = bearer_client.post(
        f"/history/{created_task_with_history.id}/sync/", headers=BEARER_HEADERS
    )

    assert response.status_code == status.HTTP_403_FORBIDDEN


def test_the_log_stream_reconciliation_is_accepted_for_the_service_principal(
    bearer_client: TestClient,
    created_task_with_history,
    mock_executor: AsyncMock,
    mocker: MockerFixture,
) -> None:
    """Accept the same reconciliation when it carries the internal token.

    This is the identity the PMM Extensions log stream sends, so a non-admin's stream still
    reaches its finish frame.
    """
    mocker.patch.object(settings, "EXTENSIONS_INTERNAL_TOKEN", SecretStr(SERVICE_TOKEN))
    mock_executor.sync_task_history.return_value = created_task_with_history

    response = bearer_client.post(
        f"/history/{created_task_with_history.id}/sync/",
        headers={"Authorization": f"Bearer {SERVICE_TOKEN}"},
    )

    assert response.status_code == status.HTTP_200_OK


def test_the_batch_read_stays_reachable_for_a_non_admin(
    bearer_client: TestClient,
) -> None:
    """Serve the exempted batch-read POST to a non-admin, with its projection.

    Every ``TaskExecutionApp`` list page resolves task statuses through this
    route using the end user's own bearer, and a failed chunk degrades to
    ``None`` rather than erroring — so losing the exemption blanks out every
    status instead of raising. Asserting the body rather than the status is what
    catches that: an empty response would also be 200.
    """
    response = bearer_client.post(
        "/history/latest", json={"names": ["absent-task"]}, headers=BEARER_HEADERS
    )

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"absent-task": None}


def test_a_gated_mutation_resolves_the_credential_once(
    admin_bearer_client: TestClient, casdoor_mock
) -> None:
    """Resolve one credential once across the gate and the route's own dependency.

    The status pins that the request reached the handler, so both consumers ran.
    """
    casdoor_mock.introspect_token.reset_mock()
    casdoor_mock.get_user.reset_mock()

    response = admin_bearer_client.put("/no-such-task", json={}, headers=BEARER_HEADERS)

    assert response.status_code == status.HTTP_404_NOT_FOUND
    assert casdoor_mock.introspect_token.await_count == 1
    assert casdoor_mock.get_user.await_count == 1


def test_the_waived_batch_read_still_resolves_once(
    bearer_client: TestClient, casdoor_mock, mocker: MockerFixture
) -> None:
    """Keep the waived batch read at the one resolution its own dependency makes.

    Its ``UserRole.NONE`` minimum is answered before the gate looks at the
    credential, so the route's ``IsAuthenticatedDep`` is the only thing resolving
    it — and stays so for a non-admin.

    A gate that did reach the credential would be served the route's resolution
    from the cache, leaving the provider counts at one either way; the spy on the
    name the gate looks up at call time is what sees the waiver, since the route
    holds the original captured at import.
    """
    casdoor_mock.introspect_token.reset_mock()
    casdoor_mock.get_user.reset_mock()
    gate = mocker.spy(api_deps, "get_current_user")

    response = bearer_client.post(
        "/history/latest", json={"names": ["absent-task"]}, headers=BEARER_HEADERS
    )

    assert response.status_code == status.HTTP_200_OK
    assert gate.await_count == 0
    assert casdoor_mock.introspect_token.await_count == 1
    assert casdoor_mock.get_user.await_count == 1


def test_the_health_probe_resolves_no_credential(
    bearer_client: TestClient, casdoor_mock
) -> None:
    """Keep the liveness probe unauthenticated, resolving nothing at all."""
    casdoor_mock.introspect_token.reset_mock()

    response = bearer_client.get("/health")

    assert response.status_code == status.HTTP_200_OK
    casdoor_mock.introspect_token.assert_not_awaited()


@pytest_asyncio.fixture
async def restricted_history(
    session: AsyncSession, created_task_with_history: TaskHistory
) -> TaskHistory:
    """Return a finished history whose run was submitted as restricted."""
    created_task_with_history.status = TaskHistoryStatusEnum.SUCCESS
    created_task_with_history.execution_request.meta = {
        **(created_task_with_history.execution_request.meta or {}),
        RESTRICTED_OUTPUT_META_KEY: True,
    }
    event = {"DisplayMessage": f"event naming {SCRIPT_URL}"}
    created_task_with_history.execution_request.tracking = {
        **RUN_IDENTIFIERS,
        "task_states": {"run-script": {"Events": [event]}},
        "task_logs": {"run-script": {"stdout": "a-line"}},
        "added_later": "a-value",
    }
    created_task_with_history.execution_request.added_later = "a-value"
    return await TaskHistoryManager.save(
        session,
        created_task_with_history,
        flag_modified_fields=["execution_request"],
    )


#: Every route that answers with what a run printed, wrote or did.
OUTPUT_ROUTES = ["events", "logs/", "files/", "file/?path=out.txt"]


@pytest.fixture
def executor_with_output(mock_executor: AsyncMock) -> AsyncMock:
    """Return the mock executor holding one output file."""

    async def content() -> AsyncIterator[bytes]:
        yield b"content"

    mock_executor.list_files.return_value = {}
    mock_executor.stream_file = MagicMock(side_effect=lambda *_, **__: content())
    return mock_executor


@pytest.mark.parametrize("route", OUTPUT_ROUTES)
@pytest.mark.parametrize("role", [UserRole.VIEWER, UserRole.EDITOR])
def test_restricted_output_is_refused_below_an_admin(
    bearer_client: TestClient,
    executor_with_output: AsyncMock,
    restricted_history: TaskHistory,
    resolve_casdoor_as_role: Callable[[UserRole], None],
    role: UserRole,
    route: str,
) -> None:
    """Refuse the output of a restricted run to every role below an admin."""
    resolve_casdoor_as_role(role)

    response = bearer_client.get(
        f"/history/{restricted_history.id}/{route}", headers=BEARER_HEADERS
    )

    assert response.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.parametrize("route", OUTPUT_ROUTES)
def test_restricted_output_is_served_to_an_admin(
    bearer_client: TestClient,
    executor_with_output: AsyncMock,
    restricted_history: TaskHistory,
    resolve_casdoor_as_role: Callable[[UserRole], None],
    route: str,
) -> None:
    """Answer an admin as for any other run."""
    resolve_casdoor_as_role(UserRole.ADMIN)

    response = bearer_client.get(
        f"/history/{restricted_history.id}/{route}", headers=BEARER_HEADERS
    )

    assert response.status_code == status.HTTP_200_OK


@pytest.mark.parametrize("route", OUTPUT_ROUTES)
def test_restricted_output_is_served_to_the_service_principal(
    bearer_client: TestClient,
    executor_with_output: AsyncMock,
    restricted_history: TaskHistory,
    mocker: MockerFixture,
    route: str,
) -> None:
    """Answer the principal, which reads a step's outcome from its log."""
    mocker.patch.object(settings, "EXTENSIONS_INTERNAL_TOKEN", SecretStr(SERVICE_TOKEN))

    response = bearer_client.get(
        f"/history/{restricted_history.id}/{route}",
        headers={"Authorization": f"Bearer {SERVICE_TOKEN}"},
    )

    assert response.status_code == status.HTTP_200_OK


@pytest.mark.asyncio
@pytest.mark.parametrize("route", OUTPUT_ROUTES)
async def test_other_output_is_served_to_a_viewer(
    bearer_client: TestClient,
    executor_with_output: AsyncMock,
    session: AsyncSession,
    created_task_with_history: TaskHistory,
    resolve_casdoor_as_role: Callable[[UserRole], None],
    route: str,
) -> None:
    """Leave the output of a run without the mark readable by any role."""
    created_task_with_history.status = TaskHistoryStatusEnum.SUCCESS
    history = await TaskHistoryManager.save(session, created_task_with_history)
    resolve_casdoor_as_role(UserRole.VIEWER)

    response = bearer_client.get(
        f"/history/{history.id}/{route}", headers=BEARER_HEADERS
    )

    assert response.status_code == status.HTTP_200_OK


def test_a_restricted_run_itself_stays_readable(
    bearer_client: TestClient,
    restricted_history: TaskHistory,
    resolve_casdoor_as_role: Callable[[UserRole], None],
) -> None:
    """Serve a viewer the run's status, which is not its output."""
    resolve_casdoor_as_role(UserRole.VIEWER)

    response = bearer_client.get(
        f"/history/{restricted_history.id}", headers=BEARER_HEADERS
    )

    assert response.status_code == status.HTTP_200_OK
    assert response.json()["status"] == TaskHistoryStatusEnum.SUCCESS.value


#: Each route that answers with a run, the role that reads it there and the run's status.
RUN_ROUTES = [
    ("GET", "/history/{id}", UserRole.VIEWER, TaskHistoryStatusEnum.FAILED),
    ("GET", "/history/", UserRole.VIEWER, TaskHistoryStatusEnum.FAILED),
    ("GET", "/history-task/history/", UserRole.VIEWER, TaskHistoryStatusEnum.FAILED),
    ("POST", "/history/{id}/sync/", UserRole.ADMIN, TaskHistoryStatusEnum.FAILED),
    ("POST", "/history/{id}/stop/", UserRole.ADMIN, TaskHistoryStatusEnum.RUNNING),
]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "reference",
    [{}, {SNIPPET_SOURCE_META_KEY: SCRIPT_URL, MD5_CHECKSUM_META_KEY: "0" * 32}],
    ids=["no-script", "script"],
)
@pytest.mark.parametrize(
    ("method", "path", "role", "run_status"),
    RUN_ROUTES,
    ids=["detail", "list", "task-list", "sync", "stop"],
)
async def test_a_restricted_run_publishes_what_identifies_it(
    bearer_client: TestClient,
    mock_executor: AsyncMock,
    session: AsyncSession,
    restricted_history: TaskHistory,
    resolve_casdoor_as_role: Callable[[UserRole], None],
    method: str,
    path: str,
    role: UserRole,
    run_status: TaskHistoryStatusEnum,
    reference: dict[str, str],
) -> None:
    """Publish the run's identifiers alone, and leave the stored run as it is."""
    resolve_casdoor_as_role(role)
    await session.refresh(restricted_history, ["execution_request"])
    published = dict(restricted_history.execution_request.meta)
    restricted_history.status = run_status
    restricted_history.execution_request.meta = {**published, **reference}
    history = await TaskHistoryManager.save(
        session, restricted_history, flag_modified_fields=["execution_request"]
    )
    history_id = history.id
    stored = await stored_execution_request(session, history_id)
    assert stored["added_later"] == "a-value"
    mock_executor.stop_task.side_effect = lambda _session, stopped: stopped

    response = bearer_client.request(
        method, path.format(id=history_id), headers=BEARER_HEADERS
    )

    assert response.status_code == status.HTTP_200_OK
    assert SCRIPT_URL not in response.text
    body = response.json()
    (served,) = body.get("items", [body])
    assert served["id"] == history_id
    request = served["execution_request"]
    assert request.keys() == TaskExecutionRequest.model_fields.keys()
    assert request["tracking"] == RUN_IDENTIFIERS
    assert request["meta"] == published
    again = TaskHistoryResponse.model_validate(served).execution_request
    assert again.model_dump(mode="json") == request
    assert await stored_execution_request(session, history_id) == stored
