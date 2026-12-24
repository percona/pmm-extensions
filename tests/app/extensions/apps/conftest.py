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

"""Define fixtures for plugins tests.

The framework contract-suite fixtures (``contract_client``,
``unauthenticated_contract_client``, ``mock_task_api``, ``mock_inventory_api``)
live here, at the plugins-tests root, so any plugin test module that subclasses
:class:`~tests.app.extensions.apps.framework.contract_suite.DerivedRouterContractTests`
inherits them by supplying only its definition — not only tests under
``framework/``. Each reads the definition under test from ``request.cls.app_def``
and mounts it through the per-process cache, installing its dependency overrides
per test and clearing them on teardown so nothing leaks to the next test.

:func:`api_client` mounts one app's API router as production does, and
:func:`fake_tasks_api` stands in for the Tasks API client its routes authenticate.
"""

import asyncio
from collections.abc import Iterator
from contextlib import nullcontext
from typing import get_args
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import APIRouter, FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.testclient import TestClient
from pydantic import BaseModel
from pytest_mock import MockerFixture
from sqlmodel.ext.asyncio.session import AsyncSession

from app.celery import celery
from app.core.auth.exceptions import HTTPUnauthorizedException
from app.core.auth.models import BaseUser
from app.core.auth.providers.casdoor.models import CasdoorUser
from app.core.exceptions import HTTPConflictException
from app.core.requests import RemoteAPI
from app.extensions.apps.framework.apps import TaskExecutionApp
from app.extensions.deps import (
    check_for_conflicted_running_tasks,
    get_current_user,
    get_session,
    get_tasks_client,
    IsApiAuthenticated,
)
from app.extensions.main import extensions_app, request_validation_exception_handler
from app.tasks.models import TaskBackendEnum, TaskWrite
from tests.app.extensions.apps.framework.contract_suite import (
    borrow_shared_mount,
    shared_contract_client,
)
from tests.app.extensions.apps.framework.kit import (
    MockInventoryAPI,
    MockTaskAPI,
    SEEDED_TASK_NAME,
)
from tests.app.factories import CasdoorUserFactory, GeneratedTaskFactory


def literal_members(model: type[BaseModel], field: str) -> tuple[str, ...]:
    """Return the string ``Literal`` members a model field accepts.

    Reaches through the optional wrapper (``Literal[...] | EmptyStrToNone``) so a
    test can parametrize over the vocabulary a form declares instead of restating
    it and drifting from the model.

    :param model: The model owning the field.
    :param field: The field name whose annotation carries the ``Literal``.
    :return: The declared members, in declaration order.
    """
    return tuple(
        arg
        for member in get_args(model.model_fields[field].annotation)
        for arg in get_args(member)
        if isinstance(arg, str)
    )


def api_client(
    router: APIRouter,
    uri_path: str,
    user: BaseUser,
    session: AsyncSession | None = None,
    tasks_client: RemoteAPI | MagicMock | None = None,
) -> TestClient:
    """Mount one app's API router behind the production auth guard and 422 handler.

    :param router: The app's API router.
    :param uri_path: The app's URI prefix, under ``/api/apps``.
    :param user: The authenticated user.
    :param session: The database session the routes should use; left to the real
        dependency when ``None``.
    :param tasks_client: The Tasks API client the routes should use; left to the
        real dependency when ``None``.
    :return: The client.
    """
    apps_router = APIRouter(prefix="/apps")
    apps_router.include_router(router, prefix=uri_path)
    api_router = APIRouter(prefix="/api", dependencies=[IsApiAuthenticated])
    api_router.include_router(apps_router)
    fastapi_app = FastAPI(
        exception_handlers={
            RequestValidationError: request_validation_exception_handler
        }
    )
    fastapi_app.include_router(api_router)
    fastapi_app.dependency_overrides[get_current_user] = lambda: user
    if session is not None:
        fastapi_app.dependency_overrides[get_session] = lambda: session
    if tasks_client is not None:
        fastapi_app.dependency_overrides[get_tasks_client] = lambda: tasks_client
    return TestClient(fastapi_app, raise_server_exceptions=False)


def fake_tasks_api() -> MagicMock:
    """Build a stand-in Tasks API client whose ``.auth()`` is a real context manager.

    :return: The client.
    """
    client = MagicMock(spec=RemoteAPI)
    client.auth.return_value = nullcontext()
    return client


@pytest.fixture(autouse=True)
def provider_users(mocker: MockerFixture) -> AsyncMock:
    """Stub the active provider's user listing so no app test reaches the provider.

    Every task app renders its actor fields through the username map, so an
    unstubbed request would call the real provider SDK. Serve no users by
    default, which leaves each actor on its stored identifier; a test asserting
    resolution sets ``return_value``, and one asserting a failed lookup sets
    ``side_effect``, on the returned mock.

    :param mocker: The pytest-mock fixture that owns the patch's teardown.
    :return: The mock standing in for ``User.get_users``.
    """
    return mocker.patch(
        "app.extensions.deps.User.get_users", new=AsyncMock(return_value=[])
    )


@pytest.fixture
def known_actors(provider_users: AsyncMock) -> tuple[CasdoorUser, CasdoorUser]:
    """Stub the provider's user listing with a task's creator and last updater.

    :param provider_users: The autouse user-listing stub, configured here.
    :return: The creator and the last updater, in that order.
    """
    creator, updater = CasdoorUserFactory.batch(2)
    provider_users.return_value = [creator, updater]
    return creator, updater


@pytest.fixture
def generated_task() -> TaskWrite:
    """Return a fake generated task while creating alters."""
    mock_data = {
        "task": "run-command",
        "meta": {
            "command": "pt-online-schema-change",
            "args": "--alter=ADD COLUMN new_column INT --execute",
            "target": "localhost",
            "_schema_name": "public",
            "_table_name": "example_table",
        },
    }
    return GeneratedTaskFactory.build(data=mock_data, backend=TaskBackendEnum.PROXY)


@pytest.fixture
def _mock_check_for_conflicted_running_tasks() -> Iterator[None]:
    """Mock check_for_conflicted_running_tasks."""
    previous = extensions_app.dependency_overrides.copy()
    extensions_app.dependency_overrides[check_for_conflicted_running_tasks] = lambda: (
        None
    )
    yield
    extensions_app.dependency_overrides = previous


@pytest.fixture
def _mock_check_for_conflicted_running_tasks_raises() -> Iterator[None]:
    """Mock check_for_conflicted_running_tasks to raise HTTPConflictException."""

    def raise_conflict() -> None:
        raise HTTPConflictException("Task is already running or pending.")

    previous = extensions_app.dependency_overrides.copy()
    extensions_app.dependency_overrides[check_for_conflicted_running_tasks] = (
        raise_conflict
    )
    yield
    extensions_app.dependency_overrides = previous


def _raise_unauthorized() -> None:
    raise HTTPUnauthorizedException


def _bound_app_def(request: pytest.FixtureRequest) -> TaskExecutionApp:
    """Return the ``app_def`` bound on the requesting test class.

    The contract-suite fixtures are class-scoped: a
    :class:`~tests.app.extensions.apps.framework.contract_suite.DerivedRouterContractTests`
    subclass binds the definition under test to ``app_def``. From a
    function-style test ``request.cls`` is ``None``, so surface the misuse
    as a clear error instead of an opaque ``AttributeError``.

    :param request: The active fixture request.
    :return: The :class:`TaskExecutionApp` definition bound on the test class.
    :raises RuntimeError: If used outside a ``DerivedRouterContractTests`` subclass.
    """
    cls = request.cls
    if cls is None or not hasattr(cls, "app_def"):
        raise RuntimeError(
            "contract-suite fixtures require a class-based test subclassing "
            "DerivedRouterContractTests with `app_def` set; they cannot be "
            "used from a function-style test."
        )
    return cls.app_def


@pytest.fixture
def mock_task_api(request: pytest.FixtureRequest) -> MockTaskAPI:
    """Return a Tasks-API mock seeded with one task owned by the bound definition.

    The seeded task carries the definition's ``list_filter.extra_params`` as
    ``data`` fields (and no ``parent``), so it satisfies the app's own derived
    list filter — a ``roots_only`` / ``extra_params`` app still lists it.
    """
    app_def = _bound_app_def(request)
    api = MockTaskAPI()
    api.seed_task(
        SEEDED_TASK_NAME,
        owner=app_def.owner,
        data_extra=app_def.list_filter.extra_params or None,
    )
    return api


@pytest.fixture
def mock_inventory_api() -> MockInventoryAPI:
    """Return an Inventory-API mock seeded at the mock-id constants."""
    return MockInventoryAPI()


@pytest.fixture
def contract_client(
    request: pytest.FixtureRequest,
    regular_user: CasdoorUser,
    mock_task_api: MockTaskAPI,
    mock_inventory_api: MockInventoryAPI,
) -> Iterator[TestClient]:
    """Return an authenticated contract client for the bound definition.

    The mounted app is shared across every test bound to the same definition, so
    a test may not also request :func:`unauthenticated_contract_client` — the two
    would collide on one ``dependency_overrides`` mapping. Requesting both raises
    at setup rather than silently deciding what each client authenticates as.
    """
    yield from shared_contract_client(
        _bound_app_def(request),
        user=regular_user,
        tasks_api=mock_task_api,
        inventory_api=mock_inventory_api,
    )


@pytest.fixture
def unauthenticated_contract_client(
    request: pytest.FixtureRequest,
) -> Iterator[TestClient]:
    """Return a contract client whose auth dep raises, to exercise the 401 path.

    Shares the mounted app with :func:`contract_client`, so the two are mutually
    exclusive within one test; requesting both raises at setup.
    """
    app = borrow_shared_mount(_bound_app_def(request))
    app.dependency_overrides[get_current_user] = _raise_unauthorized
    try:
        yield TestClient(app, raise_server_exceptions=False)
    finally:
        app.dependency_overrides.clear()


def history_page(*history_ids: int) -> dict[str, list[dict[str, int]] | int]:
    """Build the Tasks API's page of task histories holding ``history_ids``.

    :param history_ids: The ids of the histories on the page.
    :return: The page, as ``GET /{task}/history/`` answers it.
    """
    return {
        "items": [{"id": history_id} for history_id in history_ids],
        "total": len(history_ids),
        "offset": 0,
        "limit": 50,
    }


def history_lookup_api(*history_ids: int) -> AsyncMock:
    """Build a Tasks API client whose ``GET`` answers a page of ``history_ids``.

    :param history_ids: The ids of the histories the lookup finds.
    :return: The stand-in client.
    """
    client = AsyncMock()
    client.get.return_value = history_page(*history_ids)
    return client


@pytest.fixture
def worker_loop(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Give the Celery app a fresh event loop, as a worker child has.

    :param monkeypatch: Swaps the loop in for the test only.
    :return: Nothing; the loop is closed once the test ends.
    """
    loop = asyncio.new_event_loop()
    monkeypatch.setattr(celery, "loop", loop)
    yield
    loop.close()
