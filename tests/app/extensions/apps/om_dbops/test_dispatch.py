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

"""Test serving and dispatching a run's ``createUser`` script.

The Tasks boundary (the artifact URL and the exec-artifact post) is mocked; the
real work under test is writing the script privately and removing it when the
dispatch cannot run.
"""

from unittest.mock import AsyncMock, patch
from uuid import uuid4

import pytest

from app.extensions.apps.om_dbops.dispatch import (
    cleanup_run_script,
    dispatch_create_user,
    run_script_filename,
    step_scripts_dir,
)

_POST = "app.extensions.apps.om_dbops.dispatch.post_task_execution"
_URL = "app.extensions.apps.om_dbops.dispatch.build_artifact_download_url"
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
