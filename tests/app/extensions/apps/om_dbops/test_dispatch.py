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

"""Test serving and dispatching a run's step script.

The Tasks boundary (the artifact URL and the exec-artifact post) is mocked; the
real work under test is writing the script privately and removing it when the
dispatch cannot run.
"""

import os
import time
from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest

from app.core.exceptions import HTTPServiceUnavailableException
from app.extensions.apps.om_dbops.dispatch import (
    ARTIFACT_TYPE,
    cleanup_run_script,
    cleanup_service_user_script,
    dispatch_create_user,
    dispatch_service_user,
    INTERPRETER,
    run_script_filename,
    SERVICE_USER_SCRATCH,
    step_scripts_dir,
)
from app.extensions.apps.shared.om.exec_artifact import SWEEP_SLACK_S
from app.extensions.config import extensions_settings
from tests.app.extensions.apps.conftest import history_lookup_api

_POST = "app.extensions.apps.om_dbops.dispatch.post_task_execution"
_URL = "app.extensions.apps.om_dbops.dispatch.build_artifact_download_url"
_SHARED_POST = "app.extensions.apps.shared.om.exec_artifact.post_task_execution"
_SHARED_URL = "app.extensions.apps.shared.om.exec_artifact.build_artifact_download_url"
_HISTORY_ID = 7
_PRIVATE_MODE = 0o600


@pytest.mark.asyncio
async def test_writes_a_private_script_and_returns_the_history_id() -> None:
    """Write the script ``0600`` and return the dispatched job's history id."""
    run_id = uuid4()
    path = step_scripts_dir() / run_script_filename(run_id)
    try:
        with (
            patch(_URL, return_value="http://tasks/artifact"),
            patch(_POST, AsyncMock(return_value=7)),
        ):
            history_id = await dispatch_create_user(
                AsyncMock(),
                None,
                run_id=run_id,
                target_host="node00",
                script="#!/bin/sh\n",
            )
        assert history_id == _HISTORY_ID
        assert path.exists()
        assert path.stat().st_mode & 0o777 == _PRIVATE_MODE
    finally:
        cleanup_run_script(run_id)


@pytest.mark.asyncio
async def test_removes_the_script_when_the_dispatch_fails() -> None:
    """Remove the credential-bearing script when the post raises."""
    run_id = uuid4()
    path = step_scripts_dir() / run_script_filename(run_id)
    with (
        patch(_URL, return_value="http://tasks/artifact"),
        patch(_POST, AsyncMock(side_effect=RuntimeError("tasks down"))),
        pytest.raises(RuntimeError),
    ):
        await dispatch_create_user(
            AsyncMock(), None, run_id=run_id, target_host="node00", script="#!/bin/sh\n"
        )
    assert not path.exists()


@pytest.mark.asyncio
async def test_removes_the_script_when_no_history_id_is_returned() -> None:
    """Remove the script and raise when the Tasks API returns no history id."""
    run_id = uuid4()
    path = step_scripts_dir() / run_script_filename(run_id)
    with (
        patch(_URL, return_value="http://tasks/artifact"),
        patch(_POST, AsyncMock(return_value=None)),
        pytest.raises(RuntimeError),
    ):
        await dispatch_create_user(
            AsyncMock(), None, run_id=run_id, target_host="node00", script="#!/bin/sh\n"
        )
    assert not path.exists()


class TestServiceUserDispatch:
    """Assert a service-user run's script is served privately, once, and removed after."""

    def test_the_scratch_is_this_apps_directory_and_artifact_type(self) -> None:
        """Serve from the directory the app registers, under its artifact type."""
        assert SERVICE_USER_SCRATCH.directory() == step_scripts_dir()
        assert SERVICE_USER_SCRATCH.artifact_type == ARTIFACT_TYPE
        assert SERVICE_USER_SCRATCH.interpreter == INTERPRETER

    @pytest.mark.asyncio
    async def test_writes_a_private_script_and_returns_the_history_id(self) -> None:
        """Write the script ``0600`` under the run's name and dispatch it."""
        run_id = uuid4()
        path = step_scripts_dir() / SERVICE_USER_SCRATCH.filename(str(run_id))
        try:
            with (
                patch(
                    _SHARED_URL,
                    return_value="https://extensions.test/artifacts/download/t",
                ),
                patch(_SHARED_POST, AsyncMock(return_value=_HISTORY_ID)) as post,
            ):
                history_id = await dispatch_service_user(
                    history_lookup_api(),
                    None,
                    run_id=run_id,
                    target_host="node00",
                    script="#!/bin/sh\n",
                )
            assert history_id == _HISTORY_ID
            assert path.stat().st_mode & 0o777 == _PRIVATE_MODE
            assert post.await_args is not None
            meta = post.await_args.args[2]
            assert meta.target == "node00"
            assert meta.interpreter == INTERPRETER
        finally:
            cleanup_service_user_script(run_id)
        assert not path.exists()

    @pytest.mark.asyncio
    async def test_a_failed_dispatch_keeps_the_script_for_a_queued_job(self) -> None:
        """Keep the script when the post raises, as the job may already be queued."""
        run_id = uuid4()
        path = step_scripts_dir() / SERVICE_USER_SCRATCH.filename(str(run_id))
        try:
            with (
                patch(
                    _SHARED_URL,
                    return_value="https://extensions.test/artifacts/download/t",
                ),
                patch(
                    _SHARED_POST,
                    AsyncMock(side_effect=HTTPServiceUnavailableException("busy")),
                ),
                pytest.raises(HTTPServiceUnavailableException),
            ):
                await dispatch_service_user(
                    history_lookup_api(),
                    None,
                    run_id=run_id,
                    target_host="node00",
                    script="#!/bin/sh\n",
                )
            assert path.read_text(encoding="utf-8") == "#!/bin/sh\n"
        finally:
            cleanup_service_user_script(run_id)

    @pytest.mark.asyncio
    async def test_a_repeated_dispatch_adopts_the_queued_job(self) -> None:
        """Return the job an earlier attempt queued and post nothing again."""
        post = AsyncMock(return_value=_HISTORY_ID + 1)
        with patch(_SHARED_POST, post):
            history_id = await dispatch_service_user(
                history_lookup_api(_HISTORY_ID),
                None,
                run_id=uuid4(),
                target_host="node00",
                script="#!/bin/sh\n",
            )

        assert history_id == _HISTORY_ID
        post.assert_not_awaited()

    def test_cleanup_leaves_a_create_user_script_alone(self) -> None:
        """Remove only the service-user name, never a ``createUser`` run's script."""
        run_id = uuid4()
        create_user_script = step_scripts_dir() / run_script_filename(run_id)
        create_user_script.write_text("#!/bin/sh\n")
        try:
            cleanup_service_user_script(run_id)
            assert create_user_script.exists()
        finally:
            cleanup_run_script(run_id)


@pytest.mark.asyncio
async def test_a_service_user_dispatch_sweeps_expired_scripts_only() -> None:
    """Remove another run's expired service-user script, never a ``createUser`` one."""
    expired_run, create_user_run, run_id = uuid4(), uuid4(), uuid4()
    await SERVICE_USER_SCRATCH.write(str(expired_run), "#!/bin/bash\n")
    expired = step_scripts_dir() / SERVICE_USER_SCRATCH.filename(str(expired_run))
    create_user_script = step_scripts_dir() / run_script_filename(create_user_run)
    create_user_script.write_text("#!/bin/sh\n", encoding="utf-8")
    old = time.time() - extensions_settings.ARTIFACT_DOWNLOAD_TTL - SWEEP_SLACK_S - 1
    for path in (expired, create_user_script):
        os.utime(path, (old, old))
    try:
        with (
            patch(_SHARED_URL, return_value="https://extensions.test/a"),
            patch(_SHARED_POST, AsyncMock(return_value=_HISTORY_ID)),
        ):
            await dispatch_service_user(
                history_lookup_api(),
                None,
                run_id=run_id,
                target_host="node00",
                script="x",
            )
        assert not expired.exists()
        assert create_user_script.exists()
    finally:
        for run in (expired_run, run_id):
            cleanup_service_user_script(run)
        cleanup_run_script(create_user_run)
