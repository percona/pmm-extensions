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

"""Test the PBM host-step routes: dispatch, observe, and what never leaves them.

The shared dispatch and the Tasks API are the boundary, mocked here; a real
``TestClient`` drives the body model and the production 422 handler. The admin gate
on the dispatch is asserted by inspection, as PMM Extensions' role gate resolves its
credential outside the dependency-override seam.
"""

import json
import os
import re
import time
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import status
from fastapi.routing import APIRoute
from pydantic import SecretStr
from sqlalchemy.exc import DBAPIError, OperationalError
from sqlmodel.ext.asyncio.session import AsyncSession

from app.api.deps import (
    admits_service_principal,
    minimum_role_for,
    SERVICE_PRINCIPAL_ID,
)
from app.core.auth.models import UserRole
from app.core.auth.providers.casdoor.models import CasdoorUser
from app.core.db.utils import AdvisoryLockTimeoutError
from app.core.exceptions import HTTPBadRequestException, HTTPNotFoundException
from app.extensions.apps.om_backup.api_routes import (
    dispatch_backup_host_step,
    router,
)
from app.extensions.apps.om_backup.app import app as om_backup_app
from app.extensions.apps.om_backup.crud import BackupHostStepManager
from app.extensions.apps.om_backup.dispatch import SCRATCH, STEP_TIMEOUTS_S
from app.extensions.apps.om_backup.models import (
    BackupHostStep,
    BackupStepKind,
    HostStepReason,
)
from app.extensions.apps.om_backup.scripts import connection_uri, REPORT_PREFIX
from app.extensions.apps.shared.om import exec_artifact
from app.extensions.apps.shared.om.dispatch import HostStepDispatch, HostStepRequest
from app.extensions.apps.shared.om.exec_artifact import (
    ExecArtifactRunner,
    STDOUT_STREAM,
    SWEEP_SLACK_S,
    TargetUnavailableError,
)
from app.extensions.apps.shared.om.executor_adapter import ExecutorTarget
from app.extensions.apps.shared.om.host_step import (
    HostStepRefusalReason,
    HostStepStatus,
    REFUSED_DISPATCH_DETAIL,
)
from app.extensions.apps.shared.om.secret_route import MIN_PASSWORD_LENGTH
from app.extensions.apps.shared.om.step_contract import (
    AgentElevation,
    StepResultKind,
)
from app.extensions.config import extensions_settings
from app.tasks.task_status import TaskHistoryStatusEnum
from tests.app.extensions.apps.conftest import api_client, fake_tasks_api
from tests.app.extensions.apps.om_backup.conftest import (
    AGENTS_ONE_STOPPED,
    BACKUP_NAME,
    BASE,
    CHECK_ID,
    CHECK_TOKEN,
    CONFIG_DOCUMENT,
    CONFIG_VERSION,
    configure_body,
    fs_check_body,
    FS_CHECK_STEPS,
    install_body,
    KEY_ID,
    KEY_REF,
    PASSWORD,
    plain_body,
    restore_body,
    SECRET_KEY,
    storage_key_body,
    STORAGE_PATH,
    USER_STEPS,
)
from tests.app.factories import CasdoorUserFactory

_DISPATCH = "app.extensions.apps.om_backup.api_routes.dispatch_host_step"
_RUNNER = "app.extensions.apps.om_backup.api_routes.ExecArtifactRunner"
_SUBMISSION = "41"
#: The Tasks API's refusal of a dispatch to a host its executor has not connected,
#: as it reads.
_UNAVAILABLE = (
    "Failed to dispatch task: Target 'node01'is not available in NomadExecutor "
    "for task 'exec-artifact'"
)
#: A client of this app's routes, for a user, a session and a Tasks API client.
_client = partial(api_client, router, om_backup_app.uri_path)


def accepted(submission_id: str = _SUBMISSION) -> AsyncMock:
    """Stand in for the shared dispatch, accepting the step.

    :param submission_id: The submission it returns.
    :return: The mock.
    """
    return AsyncMock(
        return_value=HostStepDispatch(submission_id=submission_id, refusal=None)
    )


def secret_spellings() -> list[str]:
    """Return every spelling of the install password a leak could take.

    :return: The password and the connection string built from it.
    """
    uri = connection_uri(SecretStr(PASSWORD), 27017).get_secret_value()
    return [PASSWORD, uri]


class TestRoleGate:
    """Assert who may dispatch and who may read."""

    def test_the_dispatch_requires_an_admin(self) -> None:
        """Register the admin minimum on the root-step dispatch."""
        route = next(
            r
            for r in router.routes
            if isinstance(r, APIRoute) and r.endpoint is dispatch_backup_host_step
        )

        assert minimum_role_for(route) is UserRole.ADMIN
        assert admits_service_principal(route)

    @pytest.mark.parametrize(
        "user",
        [
            CasdoorUserFactory.build(role=UserRole.ADMIN),
            CasdoorUserFactory.build(id=SERVICE_PRINCIPAL_ID, role=UserRole.VIEWER),
        ],
        ids=["admin", "service-principal"],
    )
    def test_an_admin_or_the_service_principal_may_read(
        self, user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Answer the read for an admin and for PMM Extensions' service principal."""
        response = _client(user, session, fake_tasks_api()).get(
            f"{BASE}/host-steps/{_SUBMISSION}"
        )

        assert response.status_code == status.HTTP_404_NOT_FOUND

    @pytest.mark.parametrize("role", [UserRole.VIEWER, UserRole.EDITOR])
    def test_anyone_else_may_not_read(
        self, role: UserRole, session: AsyncSession
    ) -> None:
        """Refuse the read to a user below admin, though the role gate skips reads."""
        user = CasdoorUserFactory.build(role=role)

        response = _client(user, session, fake_tasks_api()).get(
            f"{BASE}/host-steps/{_SUBMISSION}"
        )

        assert response.status_code == status.HTTP_403_FORBIDDEN


class TestDispatch:
    """Assert POST /host-steps records, gates and submits one step."""

    def test_an_install_is_submitted_with_the_secret_off_the_record(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Hand the string to the runner alone: never the argv, params or response."""
        runner = MagicMock()
        with patch(_DISPATCH, accepted()) as dispatched, patch(_RUNNER, runner):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=install_body()
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        assert response.json() == {"submission_id": _SUBMISSION, "refusal": None}
        assert dispatched.await_args is not None
        host_request = dispatched.await_args.args[2]
        assert host_request.argv[:2] == ["bash", "-c"]
        assert host_request.secret_id is None
        assert host_request.params == {
            "step_kind": "pbm_install_member",
            "os": "ubuntu",
            "pbm_version": "2.18.0",
            "mongod_port": 27017,
        }
        recorded = repr(host_request) + repr(dispatched.await_args.kwargs)
        assert not any(leak in recorded for leak in secret_spellings())
        assert not any(leak in response.text for leak in secret_spellings())
        secret = runner.call_args.kwargs["secret"]
        assert secret.get_secret_value() == secret_spellings()[1]
        assert (
            runner.call_args.kwargs["timeout_s"]
            == STEP_TIMEOUTS_S[BackupStepKind.PBM_INSTALL_MEMBER]
        )

    def test_an_apply_is_submitted_with_the_document_off_the_record(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Hand the document to the runner alone: the request carries its version."""
        runner = MagicMock()
        with patch(_DISPATCH, accepted()) as dispatched, patch(_RUNNER, runner):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=configure_body()
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        assert response.json() == {"submission_id": _SUBMISSION, "refusal": None}
        assert dispatched.await_args is not None
        host_request = dispatched.await_args.args[2]
        assert host_request.secret_id is None
        assert host_request.params == {
            "step_kind": "pbm_config_apply",
            "os": "ubuntu",
            "config_version": CONFIG_VERSION,
        }
        recorded = repr(host_request) + repr(dispatched.await_args.kwargs)
        leaks = (KEY_ID, SECRET_KEY, CONFIG_DOCUMENT)
        assert not any(leak in recorded for leak in leaks)
        assert not any(leak in response.text for leak in leaks)
        secret = runner.call_args.kwargs["secret"]
        assert secret.get_secret_value() == CONFIG_DOCUMENT
        assert (
            runner.call_args.kwargs["timeout_s"]
            == STEP_TIMEOUTS_S[BackupStepKind.PBM_CONFIG_APPLY]
        )

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_check_step_is_submitted_with_no_secret(
        self, admin_user: CasdoorUser, session: AsyncSession, step_kind: BackupStepKind
    ) -> None:
        """Submit a check step with its fields as parameters and nothing for the runner."""
        runner = MagicMock()
        with patch(_DISPATCH, accepted()) as dispatched, patch(_RUNNER, runner):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=fs_check_body(step_kind)
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        assert dispatched.await_args is not None
        host_request = dispatched.await_args.args[2]
        assert host_request.secret_id is None
        assert host_request.params == {
            "step_kind": step_kind.value,
            "os": "ubuntu",
            "storage_path": STORAGE_PATH,
            "check_id": CHECK_ID,
            "token": CHECK_TOKEN,
            "member_no": int(step_kind is BackupStepKind.PBM_FS_CHECK_READ),
            "peers": "",
        }
        assert runner.call_args.kwargs["secret"] is None
        assert runner.call_args.kwargs["timeout_s"] == STEP_TIMEOUTS_S[step_kind]

    @pytest.mark.parametrize(
        "change",
        [
            {"secret": CONFIG_DOCUMENT.replace(SECRET_KEY, "***")},
            {"secret": f"storage: {{s3: {{secret-access-key: {SECRET_KEY}}}}}"},
            {"secret": CONFIG_DOCUMENT.replace('"pitr"', '"profiles"')},
            {"kind": "pbm.install"},
            {"params": {"os": "ubuntu", "config_version": "v1:unknown"}},
            {
                "params": {
                    "os": "ubuntu",
                    "config_version": CONFIG_VERSION,
                    "storage_keys_on_members": True,
                }
            },
        ],
        ids=[
            "masked",
            "not-json",
            "unknown-section",
            "wrong-kind",
            "bad-version",
            "keys-on-members",
        ],
    )
    def test_a_refused_apply_echoes_no_document(
        self, admin_user: CasdoorUser, session: AsyncSession, change: dict[str, Any]
    ) -> None:
        """Refuse a bad configure body with a 422 carrying none of the document."""
        with patch(_DISPATCH, accepted()) as dispatched:
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=configure_body(**change)
            )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert not any(leak in response.text for leak in (KEY_ID, SECRET_KEY))
        assert response.json()["detail"], "the refusal names its errors"
        assert all("input" not in error for error in response.json()["detail"])
        dispatched.assert_not_awaited()

    @pytest.mark.parametrize(
        "step_kind", [BackupStepKind.PBM_UNINSTALL_MEMBER, BackupStepKind.PBM_AGENTS]
    )
    def test_a_plain_step_hands_the_runner_no_secret(
        self, admin_user: CasdoorUser, session: AsyncSession, step_kind: BackupStepKind
    ) -> None:
        """Submit an uninstall or agents step with no secret at all."""
        runner = MagicMock()
        with patch(_DISPATCH, accepted()), patch(_RUNNER, runner):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=plain_body(step_kind)
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        assert runner.call_args.kwargs["secret"] is None

    @pytest.mark.asyncio
    async def test_the_submission_is_recorded_once_per_key(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Keep one row per key, its nonce reused by a repeated dispatch."""
        body = install_body()
        client = _client(admin_user, session, fake_tasks_api())
        with patch(_DISPATCH, accepted()) as dispatched:
            client.post(f"{BASE}/host-steps", json=body)
            client.post(f"{BASE}/host-steps", json=body)

        step = await BackupHostStepManager.get_by_submission_id(session, _SUBMISSION)
        assert step.idempotency_key == body["idempotency_key"]
        scripts = [call.args[2].argv[2] for call in dispatched.await_args_list]
        assert scripts[0] == scripts[1]
        assert f"{REPORT_PREFIX}:{step.nonce}:" in scripts[0]

    def test_a_key_naming_another_step_conflicts(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Refuse a key already used for a different step."""
        client = _client(admin_user, session, fake_tasks_api())
        body = install_body()
        with patch(_DISPATCH, accepted()) as dispatched:
            client.post(f"{BASE}/host-steps", json=body)
            response = client.post(
                f"{BASE}/host-steps",
                json=plain_body(
                    BackupStepKind.PBM_AGENTS,
                    idempotency_key=body["idempotency_key"],
                    run_id=body["run_id"],
                ),
            )

        assert response.status_code == status.HTTP_409_CONFLICT
        assert dispatched.await_count == 1

    def test_a_host_that_cannot_elevate_is_refused(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Refuse a root step on a host whose agent cannot become root."""
        response = _client(admin_user, session, fake_tasks_api()).post(
            f"{BASE}/host-steps", json=install_body(measured=AgentElevation.NONE.value)
        )

        assert response.status_code == status.HTTP_202_ACCEPTED
        body = response.json()
        assert body["submission_id"] is None
        assert body["refusal"]["kind"] == StepResultKind.BLOCKED.value
        assert body["refusal"]["reason"] == HostStepRefusalReason.PRIVILEGE.value

    @pytest.mark.parametrize(
        "failure",
        [
            AdvisoryLockTimeoutError("busy"),
            OperationalError("SELECT 1", {}, Exception("gone")),
            ConnectionRefusedError("refused"),
        ],
        ids=["held", "database-error", "no-connection"],
    )
    def test_a_submission_that_cannot_be_locked_is_unavailable(
        self, admin_user: CasdoorUser, session: AsyncSession, failure: Exception
    ) -> None:
        """Answer 503, not the refused dispatch's 409, and post no job."""
        tasks_api = fake_tasks_api()

        async def submit_through(
            _session: AsyncSession,
            runner: ExecArtifactRunner,
            request: HostStepRequest,
            *,
            target: ExecutorTarget,
            **_recorded: Any,
        ) -> HostStepDispatch:
            """Submit the recorded step through the route's own runner."""
            submission_id = await runner.submit(str(uuid4()), target, request.argv)
            return HostStepDispatch(submission_id=submission_id, refusal=None)

        with (
            patch(_DISPATCH, submit_through),
            patch.object(
                exec_artifact, "pg_advisory_xact_lock", side_effect=failure
            ) as lock,
        ):
            response = _client(admin_user, session, tasks_api).post(
                f"{BASE}/host-steps", json=plain_body(BackupStepKind.PBM_AGENTS)
            )

        assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
        lock.assert_called_once()
        tasks_api.post.assert_not_called()

    @pytest.mark.parametrize(
        "body",
        [install_body(), plain_body(BackupStepKind.PBM_AGENTS)],
        ids=["install", "agents"],
    )
    def test_an_unavailable_target_is_a_typed_refusal(
        self, admin_user: CasdoorUser, session: AsyncSession, body: dict[str, Any]
    ) -> None:
        """Answer a dispatch refused for an unconnected target as a blocked refusal."""
        refused = AsyncMock(side_effect=TargetUnavailableError(_UNAVAILABLE))
        with patch(_DISPATCH, refused):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=body
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        assert response.json() == {
            "submission_id": None,
            "refusal": {
                "kind": StepResultKind.BLOCKED.value,
                "reason": HostStepRefusalReason.TARGET_UNAVAILABLE.value,
                "detail": "the executor has no connected target for the member's host",
            },
        }

    def test_any_other_tasks_refusal_passes_through(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Pass on any other bad request from the Tasks API as it came."""
        refused = AsyncMock(side_effect=HTTPBadRequestException("bad meta"))
        with patch(_DISPATCH, refused):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=install_body()
            )

        assert response.status_code == status.HTTP_400_BAD_REQUEST
        assert response.json()["detail"] == "bad meta"

    @pytest.mark.parametrize(
        ("error", "code"),
        [
            (
                HTTPBadRequestException(f"bad meta {KEY_ID} {SECRET_KEY}"),
                status.HTTP_400_BAD_REQUEST,
            ),
            (
                HTTPBadRequestException([{"input": f"{KEY_ID} {SECRET_KEY}"}]),
                status.HTTP_400_BAD_REQUEST,
            ),
            (
                DBAPIError("INSERT", {"argv": SECRET_KEY}, Exception(KEY_ID)),
                status.HTTP_409_CONFLICT,
            ),
        ],
        ids=["text", "nested", "database"],
    )
    def test_no_error_of_a_dispatch_carries_a_storage_key(
        self,
        admin_user: CasdoorUser,
        session: AsyncSession,
        error: Exception,
        code: int,
    ) -> None:
        """Take both halves out of whatever the dispatch raises."""
        with patch(_DISPATCH, AsyncMock(side_effect=error)):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=storage_key_body()
            )

        assert response.status_code == code
        seen = response.text + repr(error) + repr(vars(error))
        assert not any(half in seen for half in (KEY_ID, SECRET_KEY))

    def test_a_storage_key_is_submitted_off_the_record(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Hand the key to the runner alone: never the argv, params or response."""
        runner = MagicMock()
        with patch(_DISPATCH, accepted()) as dispatched, patch(_RUNNER, runner):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=storage_key_body()
            )

        assert response.status_code == status.HTTP_202_ACCEPTED
        assert dispatched.await_args is not None
        recorded = repr(dispatched.await_args) + response.text
        assert KEY_REF in recorded
        assert not any(half in recorded for half in (KEY_ID, SECRET_KEY))
        secret = runner.call_args.kwargs["secret"]
        assert secret.get_secret_value() == f"{KEY_ID} {SECRET_KEY}"

    @pytest.mark.parametrize(
        "secret",
        [
            json.dumps({"access_key_id": KEY_ID, "secret_access_key": "canary\nx"}),
            json.dumps({"access_key_id": KEY_ID}),
            json.dumps([KEY_ID, SECRET_KEY]),
            SECRET_KEY,
        ],
        ids=["another-line", "one-half", "list", "not-json"],
    )
    def test_a_refused_storage_key_is_not_echoed(
        self, admin_user: CasdoorUser, session: AsyncSession, secret: str
    ) -> None:
        """Answer the same 422 for every key that is not one, with nothing of it."""
        with patch(_DISPATCH, accepted()) as dispatched:
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=storage_key_body(secret=secret)
            )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        (error,) = response.json()["detail"]
        assert error["loc"][-1] == "secret"
        assert error["msg"] == (
            "Value error, a credentials file would not take the storage key"
        )
        assert "canary" not in response.text.lower()
        dispatched.assert_not_awaited()

    def test_a_repeat_keeps_the_time_the_step_was_recorded(
        self,
        admin_user: CasdoorUser,
        session: AsyncSession,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Tell the member the first dispatch's time in UTC, read back for a repeat."""
        monkeypatch.setenv("TZ", "America/New_York")
        time.tzset()
        body = storage_key_body()
        client = _client(admin_user, session, fake_tasks_api())
        before = int(time.time() * 1000)
        try:
            with patch(_DISPATCH, accepted()) as dispatched:
                client.post(f"{BASE}/host-steps", json=body)
                session.expire_all()
                client.post(f"{BASE}/host-steps", json=body)
        finally:
            monkeypatch.undo()
            time.tzset()

        first, second = (call.args[2].argv[2] for call in dispatched.await_args_list)
        told = re.search(r" recorded_at=([0-9]+) ", first)
        assert told is not None
        assert before <= int(told[1]) <= time.time() * 1000
        assert first == second

    def test_a_refused_record_conflicts(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Answer 409 when the record function refuses the dispatch."""
        refused = AsyncMock(side_effect=DBAPIError("SELECT", {}, Exception("stale")))
        with patch(_DISPATCH, refused):
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=install_body()
            )

        assert response.status_code == status.HTTP_409_CONFLICT
        assert response.json()["detail"] == REFUSED_DISPATCH_DETAIL

    def test_a_secret_shorter_than_the_minimum_is_refused(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Refuse a password one character short, without echoing it."""
        short = "p" * (MIN_PASSWORD_LENGTH - 1)
        with patch(_DISPATCH, accepted()) as dispatched:
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=install_body(secret=short)
            )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert [error["loc"][-1] for error in response.json()["detail"]] == ["secret"]
        assert short not in response.text
        dispatched.assert_not_awaited()

    @pytest.mark.parametrize("step_kind", USER_STEPS)
    @pytest.mark.parametrize("password", ["", "Zq7~" * 257, "Zq7~\t"])
    def test_a_refused_users_password_is_not_described(
        self,
        admin_user: CasdoorUser,
        session: AsyncSession,
        password: str,
        step_kind: BackupStepKind,
    ) -> None:
        """Answer the same 422 for every such password, with no word on its length."""
        body = restore_body(step_kind, secret=password)
        with patch(_DISPATCH, accepted()) as dispatched:
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=body
            )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        (error,) = response.json()["detail"]
        assert error["loc"][-1] == "secret"
        assert error["msg"] == "Value error, MongoDB would not take the password"
        assert error.keys() <= {"type", "loc", "msg", "ctx", "url"}
        assert "Zq7~" not in response.text
        dispatched.assert_not_awaited()

    @pytest.mark.parametrize(
        "change",
        [
            {"params": {"os": "ubuntu", "pbm_version": "2.8.0", "mongod_port": 27017}},
            {"params": {"os": "ubuntu", "pbm_version": "2.18.0", "mongod_port": 0}},
            {"target": "node01; id"},
            {"kind": "pbm.uninstall"},
            {"secret": 12345},
            {"step_kind": "pbm_agents", "params": {"os": "ubuntu"}},
        ],
        ids=[
            "old-release",
            "bad-port",
            "bad-target",
            "wrong-kind",
            "secret-not-a-string",
            "secret-on-agents",
        ],
    )
    def test_a_refused_body_echoes_no_secret(
        self, admin_user: CasdoorUser, session: AsyncSession, change: dict[str, Any]
    ) -> None:
        """Refuse a bad body with a 422 carrying no submitted value, the password included."""
        with patch(_DISPATCH, accepted()) as dispatched:
            response = _client(admin_user, session, fake_tasks_api()).post(
                f"{BASE}/host-steps", json=install_body(**change)
            )

        assert response.status_code == status.HTTP_422_UNPROCESSABLE_CONTENT
        assert PASSWORD not in response.text
        assert all("input" not in error for error in response.json()["detail"])
        dispatched.assert_not_awaited()


def observing(status_value: str, failure_reason: str | None = None) -> MagicMock:
    """Build a Tasks API stand-in whose history read answers with a status.

    :param status_value: The history status.
    :param failure_reason: The failure reason, if any.
    :return: The client.
    """
    client = fake_tasks_api()
    client.get = AsyncMock(
        return_value={"status": status_value, "failure_reason": failure_reason}
    )
    return client


class TestObserve:
    """Assert GET /host-steps/{id} reads the step's reported outcome."""

    @staticmethod
    async def recorded(
        session: AsyncSession, step_kind: BackupStepKind
    ) -> BackupHostStep:
        """Record a dispatched step with an accepted submission.

        :param session: The database session.
        :param step_kind: The step.
        :return: The row.
        """
        return await BackupHostStepManager.save(
            session,
            BackupHostStep(
                idempotency_key=f"key-{uuid4()}",
                run_id=uuid4(),
                step_kind=step_kind,
                nonce="beef",
                submission_id=_SUBMISSION,
            ),
        )

    @staticmethod
    def observe(
        admin_user: CasdoorUser,
        session: AsyncSession,
        tasks_api: MagicMock,
        stdout: str = "",
    ) -> tuple[dict[str, Any], AsyncMock]:
        """Read the step through the route with its logs and cleanup stood in.

        :param admin_user: The caller.
        :param session: The database session.
        :param tasks_api: The Tasks API stand-in.
        :param stdout: The script's stdout the logs carry.
        :return: The response body and the cleanup mock.
        """
        step, stream = STDOUT_STREAM
        logs = AsyncMock(return_value={step: {stream: stdout}})
        cleanup = AsyncMock()
        with (
            patch(f"{_RUNNER}.read_logs", logs),
            patch(f"{_RUNNER}.cleanup_submission", cleanup),
        ):
            response = _client(admin_user, session, tasks_api).get(
                f"{BASE}/host-steps/{_SUBMISSION}"
            )
        assert response.status_code == status.HTTP_200_OK
        return response.json(), cleanup

    @pytest.mark.asyncio
    async def test_a_running_step_reads_in_flight(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Report a running step as in flight, leaving its script in place."""
        await self.recorded(session, BackupStepKind.PBM_INSTALL_MEMBER)

        body, cleanup = self.observe(
            admin_user, session, observing(TaskHistoryStatusEnum.RUNNING.value)
        )

        assert body["status"] == HostStepStatus.IN_FLIGHT.value
        assert body["result"] is None
        assert body["reason"] is None
        cleanup.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_finished_install_reports_its_form(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Report where the install stored the string, and remove the script."""
        await self.recorded(session, BackupStepKind.PBM_INSTALL_MEMBER)

        body, cleanup = self.observe(
            admin_user,
            session,
            observing(TaskHistoryStatusEnum.SUCCESS.value),
            f"{REPORT_PREFIX}:beef:installed:load_credential\n",
        )

        assert body["status"] == HostStepStatus.OK.value
        assert body["reason"] is None
        assert body["result"] == {
            "form": "load_credential",
            "path": "/etc/credstore/pbm_connection.yaml",
        }
        assert body["task_history_id"] == int(_SUBMISSION)
        cleanup.assert_awaited_once_with(_SUBMISSION)

    @pytest.mark.asyncio
    async def test_a_refused_downgrade_reads_blocked(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Report a refused downgrade as blocked, with its reason and no host text."""
        await self.recorded(session, BackupStepKind.PBM_INSTALL_MEMBER)

        body, _ = self.observe(
            admin_user,
            session,
            observing(TaskHistoryStatusEnum.FAILED.value, "run-script exited 123"),
            f"{REPORT_PREFIX}:beef:downgrade:2.18.0\n",
        )

        assert body["status"] == HostStepStatus.BLOCKED.value
        assert body["reason"] == HostStepReason.DOWNGRADE.value
        assert body["detail"] == "a newer PBM is installed; refusing to downgrade it"

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("printed", "status_value", "reason"),
        [
            ("applied", HostStepStatus.OK.value, None),
            ("pbm_busy", HostStepStatus.FAILED.value, HostStepReason.PBM_BUSY.value),
            (
                "masked_value",
                HostStepStatus.FAILED.value,
                HostStepReason.MASKED_VALUE.value,
            ),
        ],
        ids=["applied", "busy", "masked"],
    )
    async def test_a_finished_apply_reads_by_its_report(
        self,
        admin_user: CasdoorUser,
        session: AsyncSession,
        printed: str,
        status_value: str,
        reason: str | None,
    ) -> None:
        """Report an apply as its script reported it, with no result payload."""
        await self.recorded(session, BackupStepKind.PBM_CONFIG_APPLY)

        body, cleanup = self.observe(
            admin_user,
            session,
            observing(TaskHistoryStatusEnum.SUCCESS.value),
            f"Error: {SECRET_KEY}\n{REPORT_PREFIX}:beef:{printed}\n",
        )

        assert body["status"] == status_value
        assert body["reason"] == reason
        assert body["result"] is None
        assert SECRET_KEY not in str(body)
        cleanup.assert_awaited_once_with(_SUBMISSION)

    @pytest.mark.asyncio
    async def test_a_step_that_reported_nothing_failed(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Report a script that crashed before reporting as failed, with fixed text."""
        await self.recorded(session, BackupStepKind.PBM_UNINSTALL_MEMBER)

        body, cleanup = self.observe(
            admin_user,
            session,
            observing(TaskHistoryStatusEnum.FAILED.value, "run-script exited 123"),
            "E: dpkg was interrupted\n",
        )

        assert body["status"] == HostStepStatus.FAILED.value
        assert body["detail"] == "the step reported no outcome"
        assert body["reason"] == HostStepReason.NO_OUTCOME.value
        cleanup.assert_awaited_once_with(_SUBMISSION)

    @pytest.mark.asyncio
    async def test_a_succeeded_task_without_a_report_failed(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Report a task that succeeded with no report as failed, never ok."""
        await self.recorded(session, BackupStepKind.PBM_AGENTS)

        body, _ = self.observe(
            admin_user, session, observing(TaskHistoryStatusEnum.SUCCESS.value)
        )

        assert body["status"] == HostStepStatus.FAILED.value
        assert body["detail"] == "the step reported no outcome"
        assert body["reason"] == HostStepReason.NO_OUTCOME.value

    @pytest.mark.asyncio
    async def test_a_finished_agents_step_reports_each_heartbeat(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Answer each agent's heartbeat age and checks, in the shape pmm-managed reads."""
        await self.recorded(session, BackupStepKind.PBM_AGENTS)
        stdout = "\n".join(
            [
                f"{REPORT_PREFIX}:beef:agents_begin",
                AGENTS_ONE_STOPPED,
                f"{REPORT_PREFIX}:beef:agents_end",
            ]
        )

        body, _ = self.observe(
            admin_user, session, observing(TaskHistoryStatusEnum.SUCCESS.value), stdout
        )

        assert body["status"] == HostStepStatus.OK.value
        assert body["detail"] is None
        agent = {
            "replica_set": "rs3",
            "version": "2.17.0",
            "pbms_ok": True,
            "nodes_ok": True,
            "storage_ok": False,
        }
        assert body["result"] == {
            "configured": False,
            "agents": [
                {"node": "localhost:27018", "heartbeat_age_s": 80, **agent},
                {"node": "localhost:27017", "heartbeat_age_s": 0, **agent},
                {"node": "localhost:27019", "heartbeat_age_s": 0, **agent},
            ],
        }

    @pytest.mark.asyncio
    async def test_a_finished_backup_start_names_the_backup(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Answer the backup's name tagged with the step, without the storage's path."""
        await self.recorded(session, BackupStepKind.PBM_BACKUP_START)
        stdout = "\n".join(
            [
                f"{REPORT_PREFIX}:beef:pbm_stdout_begin",
                f'{{"name":"{BACKUP_NAME}","storagePath":"s3://bucket/prefix"}}',
                f"{REPORT_PREFIX}:beef:pbm_stdout_end",
                f"{REPORT_PREFIX}:beef:pbm_exit:0",
            ]
        )

        body, _ = self.observe(
            admin_user, session, observing(TaskHistoryStatusEnum.SUCCESS.value), stdout
        )

        assert body["status"] == HostStepStatus.OK.value
        assert body["result"] == {"kind": "pbm_backup_start", "name": BACKUP_NAME}
        assert body["command_started_at"] is None

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("after", "status_value", "reason", "ended_at"),
        [
            (
                [
                    "command_ended:1798128160",
                    "pbm_stdout_begin",
                    f'{{"name":"{BACKUP_NAME}"}}',
                    "pbm_stdout_end",
                    "pbm_exit:0",
                ],
                HostStepStatus.OK,
                None,
                1798128160,
            ),
            (
                ["command_ended:1798128160", "pbm_exit:1"],
                HostStepStatus.FAILED,
                HostStepReason.START_UNCONFIRMED,
                1798128160,
            ),
            ([], HostStepStatus.FAILED, HostStepReason.NO_OUTCOME, None),
        ],
        ids=["ok", "unconfirmed", "no-outcome"],
    )
    async def test_a_start_says_when_it_ran(
        self,
        admin_user: CasdoorUser,
        session: AsyncSession,
        after: list[str],
        status_value: HostStepStatus,
        reason: HostStepReason | None,
        ended_at: int | None,
    ) -> None:
        """Answer the member's clock around the start, however the step ended."""
        started_at = 1798128156
        await self.recorded(session, BackupStepKind.PBM_BACKUP_START)
        stdout = "\n".join(
            line if line.startswith("{") else f"{REPORT_PREFIX}:beef:{line}"
            for line in [f"command_started:{started_at}", *after]
        )

        body, _ = self.observe(
            admin_user, session, observing(TaskHistoryStatusEnum.FAILED.value), stdout
        )

        assert body["status"] == status_value.value
        assert body["reason"] == reason
        assert body["command_started_at"] == started_at
        assert body["command_ended_at"] == ended_at

    @pytest.mark.asyncio
    async def test_a_vanished_history_reads_gone(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Report a vanished history as gone and remove the script."""
        await self.recorded(session, BackupStepKind.PBM_AGENTS)
        tasks_api = fake_tasks_api()
        tasks_api.get = AsyncMock(side_effect=HTTPNotFoundException(detail="x"))

        body, cleanup = self.observe(admin_user, session, tasks_api)

        assert body["status"] == HostStepStatus.GONE.value
        assert body["reason"] is None
        cleanup.assert_awaited_once_with(_SUBMISSION)

    def test_an_unknown_submission_is_not_found(
        self, admin_user: CasdoorUser, session: AsyncSession
    ) -> None:
        """Answer 404 for a submission this app never dispatched."""
        response = _client(admin_user, session, fake_tasks_api()).get(
            f"{BASE}/host-steps/999"
        )

        assert response.status_code == status.HTTP_404_NOT_FOUND


class TestObserveSweep:
    """Assert every observe sweeps expired scripts, and never fails because of it."""

    @pytest.mark.asyncio
    async def test_an_observe_removes_an_expired_script(
        self, admin_user: CasdoorUser, session: AsyncSession, tmp_path: Path
    ) -> None:
        """Remove another dispatch's script once its download URL has expired."""
        await TestObserve.recorded(session, BackupStepKind.PBM_AGENTS)
        with patch.object(exec_artifact, "gettempdir", return_value=str(tmp_path)):
            token = str(uuid4())
            await SCRATCH.write(token, "#!/bin/bash\n")
            path = SCRATCH.directory() / SCRATCH.filename(token)
            old = (
                time.time()
                - extensions_settings.ARTIFACT_DOWNLOAD_TTL
                - SWEEP_SLACK_S
                - 1
            )
            os.utime(path, (old, old))

            body, _ = TestObserve.observe(
                admin_user, session, observing(TaskHistoryStatusEnum.RUNNING.value)
            )

        assert body["status"] == HostStepStatus.IN_FLIGHT.value
        assert not path.exists()

    @pytest.mark.asyncio
    async def test_a_failed_sweep_does_not_fail_the_observe(
        self, admin_user: CasdoorUser, session: AsyncSession, tmp_path: Path
    ) -> None:
        """Answer the observe when the scratch directory cannot be swept."""
        await TestObserve.recorded(session, BackupStepKind.PBM_AGENTS)
        (tmp_path / SCRATCH.dir_name).write_text("x", encoding="utf-8")
        with patch.object(exec_artifact, "gettempdir", return_value=str(tmp_path)):
            body, _ = TestObserve.observe(
                admin_user, session, observing(TaskHistoryStatusEnum.RUNNING.value)
            )

        assert body["status"] == HostStepStatus.IN_FLIGHT.value
