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

"""Test the cluster-level MongoDB PITR setting (SEP-1570)."""

import pathlib
import subprocess
import time
from datetime import timedelta
from typing import Any
from unittest.mock import AsyncMock

import aiohttp
import pytest
import yaml
from fastapi import status
from pydantic import ValidationError
from sqlmodel import col

from app.core.exceptions import (
    HTTPBadGatewayException,
    HTTPConflictException,
    HTTPNotFoundException,
)
from app.core.utils.date_time import utc_now
from app.extensions.apps.backup_mongo.forms import (
    BackupCreate,
    BackupTaskWrite,
    BackupType,
)
from app.extensions.apps.backup_mongo.models import (
    MongoPitrSetting,
    PitrCompression,
    PitrScopeKind,
)
from app.extensions.apps.backup_mongo.pitr import (
    _claim_revision,
    apply_task_name,
    build_pitr_apply_task,
    get_service_pitr_scope,
    MongoPitrSettingManager,
    PITR_APPLY_TASK_TYPE,
    PitrApplyStatus,
    PitrSettingWrite,
    REVISION_META_KEY,
    save_service_pitr_setting,
    scope_for_service,
)
from app.extensions.apps.backup_mongo.schema import backup_mongo_schema
from app.extensions.deps import task_path
from tests.app.extensions.apps.backup_mongo.pbm_payload_exec import run_payload
from tests.app.extensions.unknown_body_field import edit_page_body

_BASE = "/api/apps/backup_mongo/pitr"
_CLUSTER = "prod-rs0"
_APPLY_RUN_ID = 77


def _service(
    service_id: int,
    name: str,
    *,
    cluster: str | None = None,
    service_type: str = "mongodb",
) -> dict[str, Any]:
    """Build a raw inventory service payload."""
    return {
        "id": service_id,
        "name": name,
        "type": service_type,
        "cluster": cluster,
        "node": {"name": f"{name}-node", "address": f"10.0.0.{service_id}"},
    }


_RS0_A = _service(1, "rs0-a", cluster=_CLUSTER)
_RS0_B = _service(2, "rs0-b", cluster=_CLUSTER)
_LONE = _service(3, "lone")
_SERVICES = [_RS0_A, _RS0_B, _LONE]


def _inventory_get(services: list[dict[str, Any]] = _SERVICES) -> AsyncMock:
    """Return an inventory ``get`` mock serving the service list and details."""
    by_path = {f"/services/{service['id']}": service for service in services}

    async def _get(path: str, params: dict | None = None, **_: Any) -> Any:
        if path == "/services/":
            assert params is not None
            assert params["service_type"] == "mongodb"
            return {
                "items": services,
                "total": len(services),
                "offset": 0,
                "limit": 100,
            }
        if path in by_path:
            return by_path[path]
        raise HTTPNotFoundException(f"not found: {path}")

    return AsyncMock(side_effect=_get)


def _tasks_get(
    history: dict[int, dict[str, Any]] | None = None,
    *,
    existing_tasks: tuple[str, ...] = (),
    runs: dict[str, list[dict[str, Any]]] | None = None,
    history_error: Exception | None = None,
) -> AsyncMock:
    """Return a tasks ``get`` mock serving apply-task and history lookups.

    :param runs: The newest-first ``/{task}/history/`` items per task path.
    :param history_error: What a ``/history/{id}`` read raises instead.
    """
    history = history or {}
    runs = {} if runs is None else runs

    async def _get(path: str, **_: Any) -> Any:
        if path in runs:
            return {"items": runs[path]}
        if path.startswith("/history/") and history_error is not None:
            raise history_error
        if path.startswith("/history/"):
            history_id = int(path.removeprefix("/history/"))
            if history_id not in history:
                raise HTTPNotFoundException(f"not found: {path}")
            return {"id": history_id, **history[history_id]}
        if path in {task_path(name) for name in existing_tasks}:
            return {"name": path.removeprefix("/")}
        raise HTTPNotFoundException(f"not found: {path}")

    return AsyncMock(side_effect=_get)


_SAVE_BODY = {
    "hostname": "rs0-a-node",
    "enabled": True,
    "oplog_span_min": 10,
    "compression": "s2",
}


class TestScope:
    """Cover scope resolution and the apply task's identity."""

    def test_cluster_value_is_the_scope(self) -> None:
        """Key on the inventory ``cluster`` value when one is set."""
        assert scope_for_service(_RS0_A) == (PitrScopeKind.CLUSTER, _CLUSTER)
        assert scope_for_service(_RS0_B) == scope_for_service(_RS0_A)

    @pytest.mark.parametrize("cluster", [None, "", "   "])
    def test_service_without_cluster_is_its_own_scope(
        self, cluster: str | None
    ) -> None:
        """Key on the service id when the service has no ``cluster`` value."""
        service = _service(7, "solo", cluster=cluster)
        assert scope_for_service(service) == (PitrScopeKind.SERVICE, "7")

    def test_cluster_and_service_scopes_never_collide(self) -> None:
        """A cluster labelled like a service id is still a different scope."""
        assert apply_task_name(PitrScopeKind.CLUSTER, "7") != apply_task_name(
            PitrScopeKind.SERVICE, "7"
        )

    def test_apply_task_name_is_path_safe(self) -> None:
        """Hash an arbitrary cluster label into a single plain path segment."""
        name = apply_task_name(PitrScopeKind.CLUSTER, "a/b ?c#")
        assert task_path(name) == f"/{name}"
        assert name.startswith("mongodb-pitr-cluster-")

    def test_apply_task_sets_only_pitr(self) -> None:
        """Carry only the ``pitr`` section (and credentials path) in the config."""
        setting = MongoPitrSetting(
            id=None,
            scope_kind=PitrScopeKind.CLUSTER,
            scope_value=_CLUSTER,
            enabled=True,
            oplog_span_min=15,
            compression=PitrCompression.ZSTD,
            service_id=1,
            hostname="rs0-a-node",
            credentials_path="/creds/uri",
            revision=3,
        )

        task = build_pitr_apply_task(setting, "rs0-a")

        assert task.data["meta"]["target"] == "rs0-a-node"
        # The leading underscore keeps the tag out of the executor's dispatch meta.
        assert REVISION_META_KEY.startswith("_")
        assert task.data["meta"][REVISION_META_KEY] == 3  # noqa: PLR2004
        assert task.data["backup_type"] == PITR_APPLY_TASK_TYPE
        assert task.data["payload"].endswith("/pbm_pitr_payload")
        assert yaml.safe_load(task.data["meta"]["config"]) == {
            "pitr": {"enabled": True, "oplogSpanMin": 15, "compression": "zstd"},
            "credentials_path": "/creds/uri",
        }


class TestPitrRoutes:
    """Cover the PITR read and save routes."""

    def test_lists_one_scope_per_cluster(
        self, test_client, mock_task_api_dep, mock_inventory_api_dep
    ) -> None:
        """Group services sharing a ``cluster`` and name every member."""
        mock_inventory_api_dep.get = _inventory_get()
        mock_task_api_dep.get = _tasks_get()

        response = test_client.get(f"{_BASE}/scopes")

        assert response.status_code == status.HTTP_200_OK
        items = response.json()["items"]
        assert [(item["scope_kind"], item["label"]) for item in items] == [
            ("service", "lone"),
            ("cluster", _CLUSTER),
        ]
        assert [s["name"] for s in items[1]["services"]] == ["rs0-a", "rs0-b"]
        assert all(item["setting"] is None for item in items)

    def test_save_applies_and_is_shared_by_the_cluster(
        self, test_client, mock_task_api_dep, mock_inventory_api_dep
    ) -> None:
        """Save from ``rs0-a``, dispatch the apply, and show it from ``rs0-b``."""
        mock_inventory_api_dep.get = _inventory_get()
        mock_task_api_dep.get = _tasks_get({_APPLY_RUN_ID: {"status": "pending"}})
        mock_task_api_dep.post = AsyncMock(
            side_effect=[{"name": "x"}, {"id": _APPLY_RUN_ID}]
        )
        mock_task_api_dep.put = AsyncMock()

        response = test_client.put(f"{_BASE}/services/1", json=_SAVE_BODY)

        assert response.status_code == status.HTTP_200_OK, response.text
        body = response.json()
        assert body["scope_kind"] == "cluster"
        assert body["scope_value"] == _CLUSTER
        assert body["setting"]["enabled"] is True
        assert body["setting"]["apply_status"] == "applying"
        assert body["setting"]["apply_task_history_id"] == _APPLY_RUN_ID
        name = apply_task_name(PitrScopeKind.CLUSTER, _CLUSTER)
        create_call, execute_call = mock_task_api_dep.post.call_args_list
        assert create_call.args == ("/",)
        assert create_call.kwargs["json"]["name"] == name
        assert execute_call.args == (f"/execute/{name}",)
        mock_task_api_dep.put.assert_not_called()

        shared = test_client.get(f"{_BASE}/services/2")

        assert shared.status_code == status.HTTP_200_OK
        assert shared.json()["setting"]["enabled"] is True
        assert shared.json()["setting"]["service_id"] == 1

    def test_resave_updates_the_existing_apply_task(
        self, test_client, mock_task_api_dep, mock_inventory_api_dep
    ) -> None:
        """PUT the per-scope apply task when it already exists, then run it."""
        name = apply_task_name(PitrScopeKind.SERVICE, "3")
        mock_inventory_api_dep.get = _inventory_get()
        mock_task_api_dep.get = _tasks_get(
            {5: {"status": "success"}}, existing_tasks=(name,)
        )
        mock_task_api_dep.post = AsyncMock(return_value={"id": 5})
        mock_task_api_dep.put = AsyncMock()

        response = test_client.put(
            f"{_BASE}/services/3", json={**_SAVE_BODY, "enabled": False}
        )

        assert response.status_code == status.HTTP_200_OK, response.text
        assert response.json()["setting"]["apply_status"] == "applied"
        assert mock_task_api_dep.put.call_args.args == (f"/{name}",)
        assert mock_task_api_dep.post.call_args.args == (f"/execute/{name}",)

    @pytest.mark.parametrize("run_status", ["failed", "lost", "unlaunchable"])
    def test_failed_apply_run_is_not_shown_as_applied(
        self,
        test_client,
        mock_task_api_dep,
        mock_inventory_api_dep,
        run_status: str,
    ) -> None:
        """Report a PBM rejection (a failed apply run) as ``failed``."""
        mock_inventory_api_dep.get = _inventory_get()
        mock_task_api_dep.get = _tasks_get({9: {"status": run_status}})
        mock_task_api_dep.post = AsyncMock(side_effect=[{}, {"id": 9}])

        response = test_client.put(f"{_BASE}/services/1", json=_SAVE_BODY)

        setting = response.json()["setting"]
        assert setting["apply_status"] == "failed"
        assert run_status in setting["apply_detail"]

    def test_undispatchable_apply_keeps_the_setting_as_failed(
        self, test_client, mock_task_api_dep, mock_inventory_api_dep
    ) -> None:
        """Store the setting but report ``failed`` when the apply cannot start."""
        mock_inventory_api_dep.get = _inventory_get()
        mock_task_api_dep.get = _tasks_get()
        mock_task_api_dep.post = AsyncMock(
            side_effect=HTTPBadGatewayException("tasks service down")
        )

        response = test_client.put(f"{_BASE}/services/1", json=_SAVE_BODY)

        assert response.status_code == status.HTTP_200_OK, response.text
        setting = response.json()["setting"]
        assert setting["enabled"] is True
        assert setting["apply_status"] == "failed"
        assert "could not be started" in setting["apply_detail"]
        assert setting["apply_task_history_id"] is None

    def test_unreadable_apply_run_is_unknown(
        self, test_client, mock_task_api_dep, mock_inventory_api_dep
    ) -> None:
        """Report ``unknown`` rather than applied when the run cannot be read."""
        mock_inventory_api_dep.get = _inventory_get()
        mock_task_api_dep.post = AsyncMock(side_effect=[{}, {"id": 11}])

        async def _get(path: str, **_: Any) -> Any:
            if path.startswith("/history/"):
                raise HTTPBadGatewayException("history unavailable")
            raise HTTPNotFoundException(path)

        mock_task_api_dep.get = AsyncMock(side_effect=_get)

        response = test_client.put(f"{_BASE}/services/1", json=_SAVE_BODY)

        assert response.json()["setting"]["apply_status"] == "unknown"

    def test_rejects_a_non_mongodb_service(
        self, test_client, mock_task_api_dep, mock_inventory_api_dep
    ) -> None:
        """Refuse a service that is not MongoDB with 422 and dispatch nothing."""
        mock_inventory_api_dep.get = _inventory_get(
            [_service(4, "mysql-1", service_type="mysql")]
        )
        mock_task_api_dep.post = AsyncMock()

        response = test_client.put(f"{_BASE}/services/4", json=_SAVE_BODY)

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        mock_task_api_dep.post.assert_not_called()

    @pytest.mark.parametrize(
        "override",
        [
            {"oplog_span_min": 0},
            {"compression": "brotli"},
            {"hostname": ""},
            {"unknown": 1},
        ],
    )
    def test_rejects_an_invalid_setting(
        self,
        test_client,
        mock_task_api_dep,
        mock_inventory_api_dep,
        override: dict[str, Any],
    ) -> None:
        """Validate the setting before storing or applying anything."""
        mock_inventory_api_dep.get = _inventory_get()
        mock_task_api_dep.post = AsyncMock()

        response = test_client.put(
            f"{_BASE}/services/1", json={**_SAVE_BODY, **override}
        )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        mock_task_api_dep.post.assert_not_called()


class TestConcurrentSaves:
    """Saves of one scope never run two applies at once or cross their results."""

    @staticmethod
    def _apis(
        history: dict[int, dict[str, Any]], run_ids: list[int]
    ) -> tuple[AsyncMock, AsyncMock]:
        inventory_api = AsyncMock()
        inventory_api.get = _inventory_get()
        tasks_api = AsyncMock()
        tasks_api.get = _tasks_get(history)
        tasks_api.post = AsyncMock(
            side_effect=[item for run_id in run_ids for item in ({}, {"id": run_id})]
        )
        return inventory_api, tasks_api

    @pytest.mark.asyncio
    async def test_refuses_a_save_while_the_previous_apply_runs(self, session) -> None:
        """Answer 409 and dispatch nothing while the last apply is still running."""
        inventory_api, tasks_api = self._apis({5: {"status": "running"}}, [5])
        body = PitrSettingWrite.model_validate(_SAVE_BODY)
        await save_service_pitr_setting(1, body, session, inventory_api, tasks_api)
        tasks_api.post.reset_mock()

        with pytest.raises(HTTPConflictException):
            await save_service_pitr_setting(
                1,
                PitrSettingWrite.model_validate({**_SAVE_BODY, "enabled": False}),
                session,
                inventory_api,
                tasks_api,
            )

        tasks_api.post.assert_not_called()
        stored = await MongoPitrSettingManager.first(session, scope_value=_CLUSTER)
        assert stored is not None
        assert stored.enabled is True

    @pytest.mark.asyncio
    async def test_saves_again_once_the_apply_finished(self, session) -> None:
        """Bump the revision and record the new run after a finished apply."""
        inventory_api, tasks_api = self._apis(
            {5: {"status": "success"}, 6: {"status": "success"}}, [5, 6]
        )
        body = PitrSettingWrite.model_validate(_SAVE_BODY)
        await save_service_pitr_setting(1, body, session, inventory_api, tasks_api)

        scope = await save_service_pitr_setting(
            2,
            PitrSettingWrite.model_validate({**_SAVE_BODY, "enabled": False}),
            session,
            inventory_api,
            tasks_api,
        )

        assert scope.setting is not None
        assert scope.setting.enabled is False
        assert scope.setting.apply_task_history_id == 6  # noqa: PLR2004
        stored = await MongoPitrSettingManager.first(session, scope_value=_CLUSTER)
        assert stored is not None
        assert stored.revision == 2  # noqa: PLR2004

    @pytest.mark.asyncio
    async def test_refuses_a_save_that_lost_the_revision_race(self, session) -> None:
        """Answer 409 when another save bumped the revision after this one read it."""
        inventory_api, tasks_api = self._apis({5: {"status": "success"}}, [5])
        await save_service_pitr_setting(
            1,
            PitrSettingWrite.model_validate(_SAVE_BODY),
            session,
            inventory_api,
            tasks_api,
        )
        stored = await MongoPitrSettingManager.first(session, scope_value=_CLUSTER)
        assert stored is not None
        stale = stored.revision
        await MongoPitrSettingManager.update_where(
            session,
            {"revision": stale + 1},
            col(MongoPitrSetting.id) == stored.id,
        )
        # Detach it, so this read keeps the revision it saw (another save's view).
        session.expunge(stored)
        stored.revision = stale

        with pytest.raises(HTTPConflictException):
            await _claim_revision(session, stored, {"enabled": False})

    @pytest.mark.asyncio
    async def test_a_stale_apply_never_overwrites_a_newer_save(self, session) -> None:
        """Drop a slower save's run id once a newer save claimed the revision."""
        inventory_api, tasks_api = self._apis({5: {"status": "success"}}, [5])

        async def _newer_save_lands_during_dispatch(path: str, **_: Any) -> Any:
            if path.startswith("/execute/"):
                stored = await MongoPitrSettingManager.first(
                    session, scope_value=_CLUSTER
                )
                assert stored is not None
                await MongoPitrSettingManager.update_where(
                    session,
                    {"revision": stored.revision + 1, "enabled": False},
                    col(MongoPitrSetting.id) == stored.id,
                )
                return {"id": 5}
            return {}

        tasks_api.post = AsyncMock(side_effect=_newer_save_lands_during_dispatch)

        await save_service_pitr_setting(
            1,
            PitrSettingWrite.model_validate(_SAVE_BODY),
            session,
            inventory_api,
            tasks_api,
        )

        stored = await MongoPitrSettingManager.first(session, scope_value=_CLUSTER)
        assert stored is not None
        assert stored.enabled is False
        assert stored.apply_task_history_id is None


class TestUnconfirmedApplies:
    """A save never starts an apply while an earlier one may still be running."""

    @staticmethod
    def _apis(**tasks_get: Any) -> tuple[AsyncMock, AsyncMock]:
        inventory_api = AsyncMock()
        inventory_api.get = _inventory_get()
        tasks_api = AsyncMock()
        tasks_api.get = _tasks_get(**tasks_get)
        return inventory_api, tasks_api

    @staticmethod
    async def _save(
        session: Any,
        inventory_api: AsyncMock,
        tasks_api: AsyncMock,
        service_id: int = 1,
        **body: Any,
    ) -> Any:
        return await save_service_pitr_setting(
            service_id,
            PitrSettingWrite.model_validate({**_SAVE_BODY, **body}),
            session,
            inventory_api,
            tasks_api,
        )

    @pytest.mark.asyncio
    async def test_an_unreadable_run_blocks_the_next_save(self, session) -> None:
        """Answer 409 while the previous run's state cannot be read."""
        inventory_api, tasks_api = self._apis(
            history_error=HTTPBadGatewayException("tasks unavailable")
        )
        tasks_api.post = AsyncMock(side_effect=[{}, {"id": 5}])
        await self._save(session, inventory_api, tasks_api)
        tasks_api.post.reset_mock()

        with pytest.raises(HTTPConflictException, match="Could not confirm"):
            await self._save(session, inventory_api, tasks_api, enabled=False)

        tasks_api.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_pruned_run_does_not_block_the_next_save(self, session) -> None:
        """Admit a save once the previous run is gone from the task history."""
        inventory_api, tasks_api = self._apis()
        tasks_api.post = AsyncMock(side_effect=[{}, {"id": 5}, {}, {"id": 6}])
        await self._save(session, inventory_api, tasks_api)

        scope = await self._save(session, inventory_api, tasks_api, enabled=False)

        assert scope.setting is not None
        assert scope.setting.apply_task_history_id == 6  # noqa: PLR2004

    @pytest.mark.asyncio
    async def test_a_refused_run_is_failed_and_releases_the_scope(
        self, session
    ) -> None:
        """Report a 4xx from ``/execute`` as failed and admit the next save."""
        inventory_api, tasks_api = self._apis(history={6: {"status": "running"}})
        tasks_api.post = AsyncMock(
            side_effect=[{}, HTTPConflictException("duplicate run"), {}, {"id": 6}]
        )

        first = await self._save(session, inventory_api, tasks_api)
        second = await self._save(session, inventory_api, tasks_api, enabled=False)

        assert first.setting is not None
        assert first.setting.apply_status == PitrApplyStatus.FAILED
        assert "could not be started" in (first.setting.apply_detail or "")
        assert second.setting is not None
        assert second.setting.apply_status == PitrApplyStatus.APPLYING

    @pytest.mark.parametrize(
        "error",
        [OSError("connection reset"), aiohttp.ClientPayloadError("cut off")],
        ids=["oserror", "client-error"],
    )
    @pytest.mark.asyncio
    async def test_a_lost_execute_answer_keeps_the_scope_starting(
        self, session, error: Exception
    ) -> None:
        """Hold the scope, never reporting failure, when ``/execute`` may have run."""
        inventory_api, tasks_api = self._apis()
        tasks_api.post = AsyncMock(side_effect=[{}, error])

        scope = await self._save(session, inventory_api, tasks_api)

        assert scope.setting is not None
        assert scope.setting.apply_status == PitrApplyStatus.APPLYING
        assert scope.setting.apply_task_history_id is None
        tasks_api.post.reset_mock()
        with pytest.raises(HTTPConflictException, match="still running"):
            await self._save(session, inventory_api, tasks_api, enabled=False)
        tasks_api.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_a_lost_execute_answer_finds_the_run_in_the_history(
        self, session
    ) -> None:
        """Report the run ``/execute`` accepted once it shows in the task history."""
        name = apply_task_name(PitrScopeKind.CLUSTER, _CLUSTER)
        runs: dict[str, list[dict[str, Any]]] = {}
        inventory_api, tasks_api = self._apis(runs=runs)
        tasks_api.post = AsyncMock(side_effect=[{}, OSError("connection reset")])
        await self._save(session, inventory_api, tasks_api)
        runs[task_path(name, "/history/")] = [
            {"id": 9, "status": "success", "created_at": utc_now().isoformat()}
        ]

        scope = await get_service_pitr_scope(1, session, inventory_api, tasks_api)

        assert scope.setting is not None
        assert scope.setting.apply_status == PitrApplyStatus.APPLIED

    @pytest.mark.asyncio
    async def test_an_older_run_is_never_taken_for_the_lost_one(self, session) -> None:
        """Ignore a run created before the save: it belongs to an earlier save."""
        name = apply_task_name(PitrScopeKind.CLUSTER, _CLUSTER)
        older = {
            "id": 4,
            "status": "success",
            "created_at": (utc_now() - timedelta(hours=1)).isoformat(),
        }
        inventory_api, tasks_api = self._apis(
            runs={task_path(name, "/history/"): [older]}
        )
        tasks_api.post = AsyncMock(side_effect=[{}, OSError("connection reset")])

        scope = await self._save(session, inventory_api, tasks_api)

        assert scope.setting is not None
        assert scope.setting.apply_status == PitrApplyStatus.APPLYING

    @pytest.mark.asyncio
    async def test_a_lost_execute_answer_finds_its_tagged_run(self, session) -> None:
        """Recover the run tagged with the save's revision."""
        name = apply_task_name(PitrScopeKind.CLUSTER, _CLUSTER)
        runs: dict[str, list[dict[str, Any]]] = {}
        inventory_api, tasks_api = self._apis(runs=runs)
        tasks_api.post = AsyncMock(side_effect=[{}, OSError("connection reset")])
        await self._save(session, inventory_api, tasks_api)
        runs[task_path(name, "/history/")] = [
            {
                "id": 9,
                "status": "success",
                "created_at": utc_now().isoformat(),
                "execution_request": {"meta": {REVISION_META_KEY: 1}},
            }
        ]

        scope = await get_service_pitr_scope(1, session, inventory_api, tasks_api)

        assert scope.setting is not None
        assert scope.setting.apply_status == PitrApplyStatus.APPLIED

    @pytest.mark.asyncio
    async def test_a_failed_run_of_the_same_second_is_not_taken_for_the_lost_one(
        self, session
    ) -> None:
        """Match by revision: a same-second run of an earlier save is not the retry's."""
        name = apply_task_name(PitrScopeKind.CLUSTER, _CLUSTER)
        runs: dict[str, list[dict[str, Any]]] = {}
        inventory_api, tasks_api = self._apis(
            history={5: {"status": "failed"}}, runs=runs
        )
        tasks_api.post = AsyncMock(
            side_effect=[{}, {"id": 5}, {}, OSError("connection reset")]
        )
        first = await self._save(session, inventory_api, tasks_api)
        assert first.setting is not None
        assert first.setting.apply_status == PitrApplyStatus.FAILED

        retry = await self._save(session, inventory_api, tasks_api, enabled=False)

        assert retry.setting is not None
        retry_task = tasks_api.post.call_args_list[2].kwargs["json"]
        assert retry_task["data"]["meta"][REVISION_META_KEY] == 2  # noqa: PLR2004
        # The newest run is still the first save's failed one, recorded in the
        # very second the retry was saved.
        runs[task_path(name, "/history/")] = [
            {
                "id": 5,
                "status": "failed",
                "created_at": retry.setting.saved_at.isoformat(),
                "execution_request": {"meta": {REVISION_META_KEY: 1}},
            }
        ]

        scope = await get_service_pitr_scope(1, session, inventory_api, tasks_api)

        assert scope.setting is not None
        assert scope.setting.apply_status == PitrApplyStatus.APPLYING
        tasks_api.post.reset_mock()
        with pytest.raises(HTTPConflictException, match="still running"):
            await self._save(session, inventory_api, tasks_api)
        tasks_api.post.assert_not_called()

    @pytest.mark.asyncio
    async def test_refuses_a_save_for_a_scope_the_service_left(self, session) -> None:
        """Answer 409, storing nothing, when the edited scope is no longer the service's."""
        inventory_api, tasks_api = self._apis()
        tasks_api.post = AsyncMock()

        with pytest.raises(HTTPConflictException, match="different cluster"):
            await self._save(
                session,
                inventory_api,
                tasks_api,
                scope_kind="cluster",
                scope_value="old-cluster",
            )

        tasks_api.post.assert_not_called()
        assert (
            await MongoPitrSettingManager.first(session, scope_value=_CLUSTER) is None
        )

    @pytest.mark.asyncio
    async def test_saves_when_the_edited_scope_still_matches(self, session) -> None:
        """Accept the expected scope when it is still the service's."""
        inventory_api, tasks_api = self._apis(history={5: {"status": "running"}})
        tasks_api.post = AsyncMock(side_effect=[{}, {"id": 5}])

        scope = await self._save(
            session,
            inventory_api,
            tasks_api,
            scope_kind="cluster",
            scope_value=_CLUSTER,
            compression="zstd",
        )

        assert scope.setting is not None
        assert scope.setting.compression == "zstd"
        stored = await MongoPitrSettingManager.first(session, scope_value=_CLUSTER)
        assert stored is not None
        assert stored.compression is PitrCompression.ZSTD


class TestTaskPitrFieldsRemoved:
    """Cover the removal of the per-task PITR fields."""

    def test_schema_lists_no_pitr_field_or_section(self) -> None:
        """Publish no ``pitr_*`` field and no PITR section in ``GET /schema``."""
        schema = backup_mongo_schema.model_dump(mode="json")
        names = {
            field["name"] for section in schema["forms"] for field in section["fields"]
        }
        assert "storage_type" in names
        assert not any(name.startswith("pitr_") for name in names)
        assert all("PITR" not in section["title"] for section in schema["forms"])

    @pytest.mark.parametrize(
        "field", ["pitr_enabled", "pitr_oplog_span_min", "pitr_compression"]
    )
    def test_write_body_rejects_pitr_fields_pointing_to_the_setting(
        self, field: str
    ) -> None:
        """Refuse a body still sending a ``pitr_*`` field, naming the new home."""
        with pytest.raises(ValidationError) as excinfo:
            BackupTaskWrite.model_validate(
                {
                    "task_name": "t",
                    "hostname": "h",
                    "service_id": 1,
                    "storage_type": "filesystem",
                    "storage_filesystem_path": "/b",
                    field: True if field == "pitr_enabled" else None,
                }
            )

        message = str(excinfo.value)
        assert field in message
        assert "cluster-level setting" in message
        assert "/pitr/services/" in message

    def test_create_route_rejects_pitr_fields_with_422(
        self, test_client, mock_task_api_dep, mock_inventory_api_dep
    ) -> None:
        """Return 422 from create when a body sends ``pitr_enabled``.

        The update route validates the same :class:`BackupTaskWrite` body.
        """
        mock_task_api_dep.post = AsyncMock()

        response = test_client.post(
            "/api/apps/backup_mongo/",
            json={
                "task_name": "t",
                "hostname": "h",
                "service_id": 1,
                "storage_type": "filesystem",
                "storage_filesystem_path": "/b",
                "pitr_enabled": True,
            },
        )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert "cluster-level setting" in response.text
        mock_task_api_dep.post.assert_not_called()

    def test_legacy_stamp_with_pitr_values_still_edits(self) -> None:
        """Edit a legacy group whose stored ``_form`` still carries ``pitr_*``.

        The edit page submits only the fields the published form declares, so the
        legacy values never reach the PUT body and its 422.
        """
        stamped = BackupCreate(
            task_name="legacy",
            hostname="h",
            service_id=1,
            backup_type=BackupType.PBM_CONFIG,
            storage_type="filesystem",
            storage_filesystem_path="/b",
        ).model_dump(mode="json")
        stamped |= {
            "pitr_enabled": True,
            "pitr_oplog_span_min": 10,
            "pitr_compression": "gzip",
        }

        body = BackupTaskWrite.model_validate(
            edit_page_body(stamped, backup_mongo_schema.model_dump(mode="json"))
        )

        assert body.task_name == "legacy"

    def test_legacy_stamp_still_validates_as_create_form(self) -> None:
        """Ignore legacy ``pitr_*`` keys when a stored stamp is re-read."""
        form = BackupCreate.model_validate(
            {
                "task_name": "legacy",
                "hostname": "h",
                "service_id": 1,
                "backup_type": "pbm_config",
                "storage_type": "filesystem",
                "storage_filesystem_path": "/b",
                "pitr_enabled": True,
            }
        )

        assert not hasattr(form, "pitr_enabled")


_PITR_PAYLOAD = (
    pathlib.Path(__file__).parents[5]
    / "app/extensions/apps/backup_mongo/pbm_pitr_payload"
)
_PBM_REJECT_CODE = 3


class TestPitrPayload:
    """Exec ``pbm_pitr_payload`` with ``subprocess.run`` stubbed."""

    @staticmethod
    def _run(
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        config: Any,
        *,
        returncode: int = 0,
        readback: Any = None,
        captured: list[list[str]] | None = None,
    ) -> list[list[str]]:
        """Exec the payload and return every ``pbm config --set`` command.

        :param readback: What the verification ``pbm config`` read prints: a mapping
            (dumped as YAML) or raw stdout text, sent unchanged. By default the
            ``pitr`` section the payload was asked to apply.
        :param captured: Out-list each ``pbm`` command is appended to as it runs, so
            a caller still sees them when the payload exits.
        """
        monkeypatch.setenv("HOME", str(tmp_path))
        (tmp_path / ".mongodb_uri").write_text("mongodb://localhost:27017/")
        if config is None:
            monkeypatch.delenv("NOMAD_META_CONFIG", raising=False)
        else:
            monkeypatch.setenv(
                "NOMAD_META_CONFIG",
                config if isinstance(config, str) else yaml.safe_dump(config),
            )
        if readback is None and isinstance(config, dict):
            readback = {"pitr": config.get("pitr")}
        if captured is None:
            captured = []
        stdout = readback if isinstance(readback, str) else yaml.safe_dump(readback)
        monkeypatch.setattr(time, "sleep", lambda _seconds: None)

        def _fake_run(cmd: list[str], *_: Any, **__: Any) -> Any:
            if list(cmd) == ["pbm", "config"]:
                return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")
            captured.append(list(cmd))
            return subprocess.CompletedProcess(
                cmd, returncode, stdout="", stderr="rejected"
            )

        monkeypatch.setattr(subprocess, "run", _fake_run)
        run_payload(_PITR_PAYLOAD)
        return captured

    def test_sets_only_the_pitr_keys(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ) -> None:
        """Run one ``pbm config --set`` per ``pitr.*`` key and nothing else."""
        cmds = self._run(
            monkeypatch,
            tmp_path,
            {"pitr": {"enabled": True, "oplogSpanMin": 10, "compression": "s2"}},
        )

        assert cmds == [
            [
                "pbm",
                "config",
                "--set",
                "pitr.enabled=true",
                "--set",
                "pitr.oplogSpanMin=10",
                "--set",
                "pitr.compression=s2",
            ]
        ]

    def test_disabling_omits_unset_keys(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ) -> None:
        """Leave PBM's span and compression alone when the setting has none."""
        cmds = self._run(monkeypatch, tmp_path, {"pitr": {"enabled": False}})

        assert cmds == [["pbm", "config", "--set", "pitr.enabled=false"]]

    def test_propagates_a_pbm_rejection(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture,
    ) -> None:
        """Fail the run with PBM's exit code so the setting shows ``failed``."""
        with pytest.raises(SystemExit) as exc:
            self._run(
                monkeypatch,
                tmp_path,
                {"pitr": {"enabled": True}},
                returncode=_PBM_REJECT_CODE,
            )

        assert exc.value.code == _PBM_REJECT_CODE
        assert "PBM rejected the PITR setting" in capsys.readouterr().err

    def test_fails_when_a_backup_overwrote_the_setting(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture,
    ) -> None:
        """Fail, so the save shows ``failed``, when the readback differs."""
        with pytest.raises(SystemExit) as exc:
            self._run(
                monkeypatch,
                tmp_path,
                {"pitr": {"enabled": False, "compression": "s2"}},
                readback={"pitr": {"enabled": True, "compression": "s2"}},
            )

        assert exc.value.code == 1
        assert "overwritten right after it was applied" in capsys.readouterr().err

    @pytest.mark.parametrize(
        "readback",
        ["", "storage: [unclosed", {"storage": {"type": "s3"}}, {"pitr": None}],
        ids=["empty", "bad-yaml", "no-pitr", "null-pitr"],
    )
    def test_fails_when_the_readback_is_unusable(
        self,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: pathlib.Path,
        capsys: pytest.CaptureFixture[str],
        readback: Any,
    ) -> None:
        """Never report success without confirming the cluster holds the setting."""
        with pytest.raises(SystemExit) as exc:
            self._run(
                monkeypatch, tmp_path, {"pitr": {"enabled": True}}, readback=readback
            )

        assert exc.value.code == 1
        assert "could not be re-read to confirm it" in capsys.readouterr().err

    def test_a_missing_enabled_flag_reads_as_off(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path
    ) -> None:
        """Confirm a disable when PBM's readback carries no ``enabled`` key."""
        cmds = self._run(
            monkeypatch,
            tmp_path,
            {"pitr": {"enabled": False}},
            readback={"pitr": {"compression": "s2"}},
        )

        assert cmds == [["pbm", "config", "--set", "pitr.enabled=false"]]

    @pytest.mark.parametrize(
        "config",
        [
            None,
            "storage: [unclosed",
            {"storage": {"type": "s3"}},
            {"pitr": {"enabled": "yes"}},
            {"pitr": {"enabled": True, "oplogSpanMin": 0}},
            {"pitr": {"enabled": True, "compression": "x; rm -rf /"}},
        ],
        ids=["absent", "bad-yaml", "no-pitr", "bad-enabled", "bad-span", "bad-codec"],
    )
    def test_refuses_an_invalid_setting_without_running_pbm(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: pathlib.Path, config: Any
    ) -> None:
        """Exit 1 before running ``pbm`` when the config is missing or invalid."""
        captured: list[list[str]] = []
        with pytest.raises(SystemExit) as exc:
            self._run(monkeypatch, tmp_path, config, captured=captured)

        assert exc.value.code == 1
        assert captured == []
