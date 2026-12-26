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

"""Test the shared exec-artifact runner: script rendering, scratch files, the adapter.

The Tasks API and the artifact-URL signer are the boundary and are stand-ins, except
where the real Tasks app answers a dispatch to an unconnected target, so the refusal
the runner types is the one that route words. The scratch directory is a real one
under the test's temp directory, so file modes are read from disk, and the dispatch
receipt lives in the real in-memory session.
"""

import asyncio
import dataclasses
import hashlib
import logging
import os
import re
import shutil
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest
from fastapi import status
from pydantic import SecretStr
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlmodel.ext.asyncio.session import AsyncSession
from starlette.testclient import TestClient

from app.api.deps import get_current_user, require_minimum_role_for_unsafe_methods
from app.core.auth.providers.casdoor.models import CasdoorUser
from app.core.db.utils import advisory_lock_key, pg_advisory_xact_lock
from app.core.exceptions import (
    HTTPBadGatewayException,
    HTTPBadRequestException,
    HTTPGoneException,
    HTTPNotFoundException,
    HTTPServiceUnavailableException,
)
from app.core.requests import RemoteAPI
from app.extensions.apps.shared.models import OmDispatchReceipt, OmRun
from app.extensions.apps.shared.om import exec_artifact
from app.extensions.apps.shared.om.exec_artifact import (
    CREDENTIAL_VAR,
    ExecArtifactRunner,
    render_script,
    ROOT_INTERPRETER,
    ScriptScratch,
    step_stdout,
    SUBMIT_LOCK_NAMESPACE,
    SWEEP_SLACK_S,
    TargetUnavailableError,
    TIMEOUT_GUARD_VAR,
)
from app.extensions.apps.shared.om.executor_adapter import (
    ExecutorAdapter,
    ExecutorTarget,
)
from app.extensions.apps.shared.om.step_contract import StepResultKind
from app.extensions.config import extensions_settings
from app.extensions.snippets.models.snippet import SnippetExecutionMeta
from app.tasks.crud import TaskManager
from app.tasks.db.seed import NOMAD_EXEC_ARTIFACT
from app.tasks.deps import get_session
from app.tasks.execution.executors.nomad.steps import NomadStep
from app.tasks.execution.models import BaseExecutor
from app.tasks.execution_request_secrets import RESTRICTED_OUTPUT_META_KEY
from app.tasks.main import tasks_app
from app.tasks.models import (
    TaskLog,
    TaskLogType,
    TaskWrite,
)
from app.tasks.task_status import TaskHistoryStatusEnum
from tests.app.extensions.apps.conftest import history_lookup_api, history_page
from tests.app.factories import TaskFactory

_ARTIFACT_TYPE = "test_step"
_HISTORY_ID = 41
_SUBMISSION = "5"
_PRIVATE_FILE = 0o600
_PRIVATE_DIR = 0o700
_TIMEOUT_S = 90
#: The most a race between two submits may take before the test gives up on it.
_RACE_TIMEOUT_S = 60
#: How long the first submit of a race is held, for the second to reach the lock.
_OVERLAP_S = 0.5
_TARGET = ExecutorTarget(identifier="node00")
_URL = "https://extensions.test/artifacts/download/t"
_DIGEST = hashlib.md5(b"script", usedforsecurity=False).hexdigest()
#: The Tasks API's refusal of a dispatch to a target its executor does not have, as
#: it reads, without a space before ``is``.
_UNAVAILABLE = (
    "Failed to dispatch task: Target 'node00'is not available in NomadExecutor "
    "for task 'exec-artifact'"
)


@pytest.fixture
def tasks_client(
    regular_user: CasdoorUser, session: AsyncSession
) -> Iterator[TestClient]:
    """Yield a client of the real Tasks app, authenticated, on the test session.

    :param regular_user: The user the Tasks app sees.
    :param session: The session the Tasks app reads its tasks through.
    :return: The client.
    """
    # scaffolding-dup-ok: tests/app/tasks/conftest.py test_client is out of reach here.
    tasks_app.dependency_overrides[require_minimum_role_for_unsafe_methods] = lambda: (
        None
    )
    tasks_app.dependency_overrides[get_current_user] = lambda: regular_user
    tasks_app.dependency_overrides[get_session] = lambda: session
    yield TestClient(tasks_app)
    tasks_app.dependency_overrides = {}


@pytest.fixture
def scratch(tmp_path: Path) -> Iterator[ScriptScratch]:
    """Provide a scratch whose directory lives under the test's temp directory.

    :param tmp_path: The test's temp directory, standing in for the system one.
    :return: The scratch under test.
    """
    with patch.object(exec_artifact, "gettempdir", return_value=str(tmp_path)):
        yield ScriptScratch(artifact_type=_ARTIFACT_TYPE, dir_name="steps")


async def _receipt(
    session: AsyncSession, *, submission_id: str | None = None
) -> OmDispatchReceipt:
    """Store a run and one dispatch receipt on it, as the record function would.

    :param session: The in-memory session.
    :param submission_id: The submission already recorded, or ``None``.
    :return: The committed receipt.
    """
    run = OmRun(id=uuid4(), kind="pbm.install", catalogue_version=1, epoch=1)
    session.add(run)
    await session.commit()
    receipt = OmDispatchReceipt(
        id=None,
        idempotency_key=f"op/{uuid4()}",
        run_id=run.id,
        epoch=1,
        executor_token=str(uuid4()),
        descriptor_fingerprint="fp",
        node_id="node-1",
        submission_id=submission_id,
    )
    session.add(receipt)
    await session.commit()
    return receipt


async def _expired_script(scratch: ScriptScratch) -> Path:
    """Write a script last modified just past the sweep's cutoff.

    :param scratch: The scratch to write it into.
    :return: The script's path.
    """
    token = str(uuid4())
    await scratch.write(token, "#!/bin/bash\n")
    path = scratch.directory() / scratch.filename(token)
    expired = (
        time.time() - extensions_settings.ARTIFACT_DOWNLOAD_TTL - SWEEP_SLACK_S - 1
    )
    os.utime(path, (expired, expired))
    return path


def _post(result: object) -> AsyncMock:
    """Build the Tasks dispatch stand-in.

    :param result: The history id to return, or an exception to raise.
    :return: The stand-in.
    """
    if isinstance(result, Exception):
        return AsyncMock(side_effect=result)
    return AsyncMock(return_value=result)


class _QueueingTasks:
    """Stand in for a Tasks API that queues each job, then may lose the answer.

    :param lose_answers: How many dispatches answer 503 after queueing their job.
    """

    def __init__(self, lose_answers: int) -> None:
        self.jobs: dict[int, str] = {}
        self._lose_answers = lose_answers
        self.client = AsyncMock()
        self.client.get.side_effect = self._history

    async def execute(
        self,
        tasks_api: RemoteAPI,
        execution_task_name: str,
        meta: SnippetExecutionMeta,
    ) -> int:
        """Queue a job for ``meta``'s script, answering 503 while answers are lost.

        :param tasks_api: The client the dispatch went through.
        :param execution_task_name: The task dispatched.
        :param meta: The dispatch's execution meta.
        :return: The queued job's history id.
        :raises HTTPServiceUnavailableException: While answers are lost.
        """
        history_id = _HISTORY_ID + len(self.jobs)
        self.jobs[history_id] = meta.snippet_filename
        if self._lose_answers:
            self._lose_answers -= 1
            raise HTTPServiceUnavailableException(detail="busy")
        return history_id

    async def _history(
        self, path: str, *, params: dict[str, str]
    ) -> dict[str, list[dict[str, int]] | int]:
        """Answer the history lookup by script filename.

        :param path: The history path.
        :param params: The query, naming the script.
        :return: The page of the jobs queued with that script.
        """
        return history_page(
            *(
                history_id
                for history_id, filename in self.jobs.items()
                if filename == params["snippet_filename"]
            )
        )


class TestRenderScript:
    """Render a step's argv as the script ``exec-artifact`` runs."""

    def test_a_bash_c_body_becomes_the_script_itself(self) -> None:
        """Write the body as the script's own text, not as a nested ``bash -c``."""
        script = render_script(["bash", "-c", "echo hi"], timeout_s=_TIMEOUT_S)

        assert script.endswith('rm -f -- "$0"\necho hi\n')
        assert "bash -c" not in script

    def test_any_other_argv_is_quoted_into_one_line(self) -> None:
        """Join a plain argv with shell quoting."""
        script = render_script(["systemctl", "stop", "a b"], timeout_s=_TIMEOUT_S)

        assert script.endswith("systemctl stop 'a b'\n")

    def test_the_script_is_strict_timed_and_self_deleting(self) -> None:
        """Run strict, re-execute under ``timeout``, and delete itself before the body."""
        script = render_script(["bash", "-c", "true"], timeout_s=_TIMEOUT_S)
        lines = script.splitlines()

        assert lines[:2] == ["#!/bin/bash", "set -euo pipefail"]
        assert f"timeout --kill-after=10 {_TIMEOUT_S} bash" in script
        assert TIMEOUT_GUARD_VAR in script
        assert lines.index('rm -f -- "$0"') < lines.index("true")
        assert "set -x" not in script

    def test_a_secret_is_an_unexported_variable_set_after_the_self_delete(
        self, tmp_path: Path
    ) -> None:
        """Assign the secret, quoted, after the self-delete and read it in the body."""
        secret = "it's $(not) `run`"
        script = render_script(
            ["bash", "-c", f'printf %s "${{{CREDENTIAL_VAR}}}" > "$OUT"\nenv > "$ENV"'],
            timeout_s=_TIMEOUT_S,
            secret=SecretStr(secret),
        )
        lines = script.splitlines()
        assignment = next(
            i for i, line in enumerate(lines) if line.startswith(CREDENTIAL_VAR)
        )
        path = tmp_path / "step.sh"
        path.write_text(script, encoding="utf-8")
        out, env = tmp_path / "out", tmp_path / "env"

        subprocess.run(
            ["bash", str(path)],
            env={**os.environ, "OUT": str(out), "ENV": str(env)},
            check=True,
        )

        assert lines.index('rm -f -- "$0"') < assignment
        assert "export" not in lines[assignment]
        assert out.read_text(encoding="utf-8") == secret
        assert secret not in env.read_text(encoding="utf-8")
        assert not path.exists()

    def test_each_render_is_salted(self) -> None:
        """Add a random salt comment, so two renders of one step differ only there."""
        salt = re.compile(r"^# salt [0-9a-f]{64}$", re.MULTILINE)
        first, second = (
            render_script(
                ["bash", "-c", "true"],
                timeout_s=_TIMEOUT_S,
                secret=SecretStr("s3cret-value"),
            )
            for _ in range(2)
        )

        assert first != second
        assert len(salt.findall(first)) == 1
        assert salt.sub("", first) == salt.sub("", second)

    def test_a_script_without_a_secret_assigns_none(self) -> None:
        """Leave the secret variable out when the step reads none."""
        script = render_script(["bash", "-c", "true"], timeout_s=_TIMEOUT_S)

        assert CREDENTIAL_VAR not in script

    @pytest.mark.parametrize(
        ("argv", "timeout_s"), [([], _TIMEOUT_S), (["true"], 0), (["true"], -1)]
    )
    def test_an_empty_argv_or_a_non_positive_timeout_is_refused(
        self, argv: list[str], timeout_s: int
    ) -> None:
        """Refuse a step with nothing to run or no time to run it in."""
        with pytest.raises(ValueError, match="a step"):
            render_script(argv, timeout_s=timeout_s)

    def test_the_rendered_script_parses(self) -> None:
        """Parse the rendered script under ``bash -n``."""
        script = render_script(["bash", "-c", "echo hi"], timeout_s=_TIMEOUT_S)

        subprocess.run(["bash", "-n"], input=script, text=True, check=True)

    @pytest.mark.skipif(
        shutil.which("shellcheck") is None, reason="shellcheck is not installed"
    )
    def test_the_rendered_script_passes_shellcheck(self) -> None:
        """Pass ``shellcheck`` with no finding."""
        script = render_script(["bash", "-c", "echo hi"], timeout_s=_TIMEOUT_S)

        subprocess.run(
            ["shellcheck", "-s", "bash", "-"], input=script, text=True, check=True
        )


class TestScriptScratch:
    """Write, serve and remove one app's step scripts privately."""

    def test_the_directory_is_private_and_re_tightened(
        self, scratch: ScriptScratch
    ) -> None:
        """Create the directory ``0700`` and tighten one left looser."""
        scratch.directory().chmod(0o755)

        assert scratch.directory().stat().st_mode & 0o777 == _PRIVATE_DIR

    @pytest.mark.asyncio
    async def test_a_script_is_written_private_with_its_digest(
        self, scratch: ScriptScratch
    ) -> None:
        """Write the script ``0600`` and return the MD5 the executor checks."""
        token = str(uuid4())

        digest = await scratch.write(token, "#!/bin/bash\n")

        path = scratch.directory() / scratch.filename(token)
        assert path.stat().st_mode & 0o777 == _PRIVATE_FILE
        assert (
            digest == hashlib.md5(b"#!/bin/bash\n", usedforsecurity=False).hexdigest()
        )

    @pytest.mark.parametrize("token", ["../etc/passwd", "a/b", "", "x" * 65, "a b"])
    def test_a_token_that_could_leave_the_directory_is_refused(
        self, scratch: ScriptScratch, token: str
    ) -> None:
        """Refuse a token that is not a plain identifier."""
        with pytest.raises(ValueError, match="plain identifier"):
            scratch.filename(token)

    @pytest.mark.asyncio
    async def test_cleanup_removes_the_script_and_tolerates_its_absence(
        self, scratch: ScriptScratch
    ) -> None:
        """Remove a written script, and do nothing for one already gone."""
        token = str(uuid4())
        await scratch.write(token, "#!/bin/bash\n")

        scratch.cleanup(token)
        scratch.cleanup(token)

        assert not (scratch.directory() / scratch.filename(token)).exists()

    @pytest.mark.asyncio
    async def test_a_sweep_removes_expired_scripts_only(
        self, scratch: ScriptScratch
    ) -> None:
        """Remove a script past the URL's lifetime, keep a fresh one and other files."""
        expired = await _expired_script(scratch)
        fresh_token = str(uuid4())
        await scratch.write(fresh_token, "#!/bin/bash\n")
        other = scratch.directory() / f"{uuid4()}.sh"
        other.write_text("#!/bin/sh\n", encoding="utf-8")
        os.utime(other, (0, 0))
        staging = expired.with_name(f"{expired.name}.0123456789abcdef.tmp")
        staging.write_text("#!/bin/bash\n", encoding="utf-8")
        os.utime(staging, (0, 0))

        await scratch.sweep()

        assert not expired.exists()
        assert not staging.exists()
        assert (scratch.directory() / scratch.filename(fresh_token)).exists()
        assert other.exists()

    @pytest.mark.asyncio
    async def test_a_sweep_before_any_script_does_nothing(
        self, scratch: ScriptScratch, tmp_path: Path
    ) -> None:
        """Sweep a directory not made yet without making it."""
        await scratch.sweep()

        assert not (tmp_path / scratch.dir_name).exists()

    @pytest.mark.asyncio
    async def test_a_failed_sweep_is_logged_not_raised(
        self,
        scratch: ScriptScratch,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """Log a sweep that cannot read its directory and return normally."""
        (tmp_path / scratch.dir_name).write_text("not a directory", encoding="utf-8")

        with caplog.at_level(logging.WARNING, logger=exec_artifact.__name__):
            await scratch.sweep()

        assert "Could not sweep expired step scripts" in caplog.text

    @pytest.mark.asyncio
    async def test_post_dispatches_under_the_interpreter_and_artifact_type(
        self, scratch: ScriptScratch
    ) -> None:
        """Sign the URL for the app's artifact type and run as root by default."""
        token = str(uuid4())
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ) as sign,
            patch.object(
                exec_artifact, "post_task_execution", _post(_HISTORY_ID)
            ) as post,
        ):
            history_id = await scratch._post(
                AsyncMock(), None, "node00", token, _DIGEST
            )

        assert history_id == _HISTORY_ID
        assert sign.call_args.kwargs["artifact_type"] == _ARTIFACT_TYPE
        assert post.await_args is not None
        meta = post.await_args.args[2]
        assert meta.interpreter == ROOT_INTERPRETER
        assert meta.target == "node00"
        assert meta.snippet_filename == scratch.filename(token)
        assert meta.restricted_output is None

    @pytest.mark.asyncio
    async def test_post_marks_a_run_whose_output_is_restricted(
        self, scratch: ScriptScratch
    ) -> None:
        """Submit the mark for an app that asks for it, in the key the Tasks API reads."""
        restricted = dataclasses.replace(scratch, restricted_output=True)
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(
                exec_artifact, "post_task_execution", _post(_HISTORY_ID)
            ) as post,
        ):
            await restricted._post(AsyncMock(), None, "node00", str(uuid4()), _DIGEST)

        assert post.await_args is not None
        dumped = post.await_args.args[2].model_dump(by_alias=True, exclude_none=True)
        assert dumped[RESTRICTED_OUTPUT_META_KEY] is True

    @pytest.mark.asyncio
    async def test_post_without_a_history_id_raises(
        self, scratch: ScriptScratch
    ) -> None:
        """Raise when the Tasks API accepts the dispatch but names no history."""
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(exec_artifact, "post_task_execution", _post(None)),
            pytest.raises(RuntimeError),
        ):
            await scratch._post(AsyncMock(), None, "node00", str(uuid4()), _DIGEST)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "detail", [_UNAVAILABLE, _UNAVAILABLE.replace("'is", "' is")]
    )
    async def test_a_refusal_for_an_unavailable_target_is_typed(
        self, scratch: ScriptScratch, detail: str
    ) -> None:
        """Raise the typed refusal, still the same bad request, for that sentence."""
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(
                exec_artifact,
                "post_task_execution",
                _post(HTTPBadRequestException(detail)),
            ),
            pytest.raises(TargetUnavailableError) as raised,
        ):
            await scratch._post(AsyncMock(), None, "node00", str(uuid4()), _DIGEST)

        assert raised.value.status_code == status.HTTP_400_BAD_REQUEST
        assert raised.value.detail == detail

    @pytest.mark.asyncio
    async def test_the_tasks_apps_own_refusal_is_typed(
        self, scratch: ScriptScratch, tasks_client: TestClient, session: AsyncSession
    ) -> None:
        """Type the refusal the Tasks app answers a dispatch to an unconnected host with."""
        await TaskManager.create(
            session,
            TaskWrite.model_validate(
                TaskFactory.build(
                    name=exec_artifact.EXEC_ARTIFACT_TASK, data=NOMAD_EXEC_ARTIFACT
                )
            ),
        )
        executor = MagicMock(spec=BaseExecutor)
        executor.get_hosts = AsyncMock(return_value={"node01": "10.0.0.1"})
        meta = SnippetExecutionMeta(
            target="node00",
            interpreter=scratch.interpreter,
            snippet_source=_URL,
            snippet_filename=scratch.filename(str(uuid4())),
            md5_checksum=_DIGEST,
        )
        with patch("app.tasks.routes.get_executor_for_task", return_value=executor):
            response = tasks_client.post(
                f"/execute/{exec_artifact.EXEC_ARTIFACT_TASK}",
                json={"meta": meta.model_dump(by_alias=True, exclude_none=True)},
            )
        assert response.status_code == status.HTTP_400_BAD_REQUEST
        refused = HTTPBadRequestException(response.json()["detail"])

        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(exec_artifact, "post_task_execution", _post(refused)),
            pytest.raises(TargetUnavailableError),
        ):
            await scratch._post(AsyncMock(), None, "node00", str(uuid4()), _DIGEST)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "detail",
        [
            _UNAVAILABLE.replace("'node00'", "'node01'"),
            _UNAVAILABLE.replace("'exec-artifact'", "'run-python'"),
            f"{_UNAVAILABLE}.",
            (
                "Pre-execution connectivity check failed for 'exec-artifact' on "
                "target 'node00': unreachable"
            ),
            "Execution target is required in execution data meta.",
            {"detail": _UNAVAILABLE},
        ],
        ids=[
            "other-target",
            "other-task",
            "longer",
            "connectivity",
            "no-target",
            "not-text",
        ],
    )
    async def test_any_other_bad_request_passes_through(
        self, scratch: ScriptScratch, detail: object
    ) -> None:
        """Propagate every other bad request as the Tasks API's own, untyped."""
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(
                exec_artifact,
                "post_task_execution",
                _post(HTTPBadRequestException(detail)),
            ),
            pytest.raises(HTTPBadRequestException) as raised,
        ):
            await scratch._post(AsyncMock(), None, "node00", str(uuid4()), _DIGEST)

        assert type(raised.value) is HTTPBadRequestException
        assert raised.value.detail == detail

    @pytest.mark.asyncio
    async def test_a_rewrite_replaces_the_script_whole(
        self, scratch: ScriptScratch
    ) -> None:
        """Leave a reader of the old script its whole text, and no staging file."""
        token = str(uuid4())
        await scratch.write(token, "#!/bin/bash\necho old\n")
        path = scratch.directory() / scratch.filename(token)

        with path.open(encoding="utf-8") as reader:
            await scratch.write(token, "#!/bin/bash\necho new\n")
            assert reader.read() == "#!/bin/bash\necho old\n"

        assert path.read_text(encoding="utf-8") == "#!/bin/bash\necho new\n"
        assert path.stat().st_mode & 0o777 == _PRIVATE_FILE
        assert [entry.name for entry in scratch.directory().iterdir()] == [path.name]

    @pytest.mark.asyncio
    async def test_a_failed_write_keeps_the_old_script(
        self, scratch: ScriptScratch
    ) -> None:
        """Leave the old script as it was and remove the staging file."""
        token = str(uuid4())
        await scratch.write(token, "#!/bin/bash\necho old\n")
        path = scratch.directory() / scratch.filename(token)

        with (
            patch.object(Path, "replace", side_effect=OSError("full")),
            pytest.raises(OSError, match="full"),
        ):
            await scratch.write(token, "#!/bin/bash\necho new\n")

        assert path.read_text(encoding="utf-8") == "#!/bin/bash\necho old\n"
        assert [entry.name for entry in scratch.directory().iterdir()] == [path.name]

    @pytest.mark.asyncio
    async def test_find_job_returns_the_earliest_job_of_the_script(
        self, scratch: ScriptScratch
    ) -> None:
        """Look the script up by its filename and adopt its earliest job."""
        token = str(uuid4())
        tasks_api = history_lookup_api(_HISTORY_ID + 5, _HISTORY_ID)

        assert await scratch.find_job(tasks_api, token) == _HISTORY_ID
        assert tasks_api.get.await_args is not None
        assert tasks_api.get.await_args.args == ("/exec-artifact/history/",)
        assert tasks_api.get.await_args.kwargs == {
            "params": {"snippet_filename": scratch.filename(token)}
        }

    @pytest.mark.asyncio
    async def test_find_job_without_a_job_returns_none(
        self, scratch: ScriptScratch
    ) -> None:
        """Report no job when the script was never dispatched."""
        assert await scratch.find_job(history_lookup_api(), str(uuid4())) is None

    @pytest.mark.parametrize(
        "page",
        [{"total": 0}, {"items": [{"id": "4"}]}, {"items": [{"id": True}]}],
        ids=["no-items", "string-id", "boolean-id"],
    )
    @pytest.mark.asyncio
    async def test_find_job_refuses_a_malformed_page(
        self, scratch: ScriptScratch, page: dict[str, object]
    ) -> None:
        """Answer a page out of contract with a bad gateway, adopting nothing."""
        tasks_api = AsyncMock()
        tasks_api.get.return_value = page

        with pytest.raises(HTTPBadGatewayException):
            await scratch.find_job(tasks_api, str(uuid4()))


class TestSubmit:
    """Submit a step once per executor token and record its history id."""

    def test_the_runner_satisfies_the_executor_protocol(
        self, scratch: ScriptScratch
    ) -> None:
        """Conform to :class:`ExecutorAdapter` and name the app's workload."""
        runner = ExecArtifactRunner(MagicMock(), AsyncMock(), None, scratch)

        assert isinstance(runner, ExecutorAdapter)
        assert runner.workload_identity() == f"{_ARTIFACT_TYPE}/exec-artifact"

    @pytest.mark.asyncio
    async def test_a_new_token_writes_dispatches_and_records(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Write the script, dispatch it and record the history id on the receipt."""
        receipt = await _receipt(session)
        runner = ExecArtifactRunner(session, history_lookup_api(), None, scratch)
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(exec_artifact, "post_task_execution", _post(_HISTORY_ID)),
        ):
            submission_id = await runner.submit(
                receipt.executor_token, _TARGET, ["bash", "-c", "true"]
            )

        await session.refresh(receipt)
        assert submission_id == str(_HISTORY_ID)
        assert receipt.submission_id == str(_HISTORY_ID)
        assert receipt.submitted_at is not None
        path = scratch.directory() / scratch.filename(receipt.executor_token)
        assert path.read_text(encoding="utf-8").endswith("true\n")

    @pytest.mark.asyncio
    async def test_the_secret_reaches_the_script_file_only(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Write the runner's secret into the script, not into what is posted."""
        receipt = await _receipt(session)
        runner = ExecArtifactRunner(
            session,
            history_lookup_api(),
            None,
            scratch,
            secret=SecretStr("s3cret-value"),
        )
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ) as url,
            patch.object(
                exec_artifact, "post_task_execution", _post(_HISTORY_ID)
            ) as post,
        ):
            await runner.submit(
                receipt.executor_token,
                _TARGET,
                ["bash", "-c", f'echo "${CREDENTIAL_VAR}"'],
            )

        path = scratch.directory() / scratch.filename(receipt.executor_token)
        assert f"{CREDENTIAL_VAR}=s3cret-value" in path.read_text(encoding="utf-8")
        assert "s3cret-value" not in repr(post.await_args)
        assert "s3cret-value" not in repr(url.call_args)

    @pytest.mark.asyncio
    async def test_a_submit_sweeps_expired_scripts(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Sweep another dispatch's expired script on every submit."""
        expired = await _expired_script(scratch)
        receipt = await _receipt(session, submission_id="9")
        runner = ExecArtifactRunner(session, AsyncMock(), None, scratch)

        await runner.submit(receipt.executor_token, _TARGET, ["true"])

        assert not expired.exists()

    @pytest.mark.asyncio
    async def test_a_recorded_token_dispatches_nothing(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Return the recorded submission and write no script."""
        receipt = await _receipt(session, submission_id="9")
        runner = ExecArtifactRunner(session, AsyncMock(), None, scratch)
        with patch.object(exec_artifact, "post_task_execution", _post(1)) as post:
            submission_id = await runner.submit(
                receipt.executor_token, _TARGET, ["true"]
            )

        assert submission_id == "9"
        post.assert_not_awaited()
        assert not list(scratch.directory().iterdir())

    @pytest.mark.asyncio
    async def test_a_failed_dispatch_keeps_the_script(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Keep the script whole when the post fails, for a job already queued."""
        receipt = await _receipt(session)
        runner = ExecArtifactRunner(session, history_lookup_api(), None, scratch)
        post = _post(HTTPServiceUnavailableException(detail="busy"))
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(exec_artifact, "post_task_execution", post),
            pytest.raises(HTTPServiceUnavailableException),
        ):
            await runner.submit(receipt.executor_token, _TARGET, ["true"])

        path = scratch.directory() / scratch.filename(receipt.executor_token)
        assert post.await_args is not None
        digest = hashlib.md5(path.read_bytes(), usedforsecurity=False).hexdigest()
        assert digest == post.await_args.args[2].md5_checksum

    @pytest.mark.asyncio
    async def test_a_dispatch_to_an_unavailable_target_removes_the_script(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Remove the script of a dispatch refused before any job was queued."""
        receipt = await _receipt(session)
        runner = ExecArtifactRunner(session, history_lookup_api(), None, scratch)
        post = _post(HTTPBadRequestException(_UNAVAILABLE))
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(exec_artifact, "post_task_execution", post),
            pytest.raises(TargetUnavailableError),
        ):
            await runner.submit(receipt.executor_token, _TARGET, ["true"])

        post.assert_awaited_once()
        assert not list(scratch.directory().iterdir())

    @pytest.mark.asyncio
    async def test_another_refused_dispatch_keeps_the_script(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Keep the script when the refusal does not say the target is unavailable."""
        receipt = await _receipt(session)
        runner = ExecArtifactRunner(session, history_lookup_api(), None, scratch)
        refused = HTTPBadRequestException(_UNAVAILABLE.replace("'node00'", "'node01'"))
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(exec_artifact, "post_task_execution", _post(refused)),
            pytest.raises(HTTPBadRequestException),
        ):
            await runner.submit(receipt.executor_token, _TARGET, ["true"])

        path = scratch.directory() / scratch.filename(receipt.executor_token)
        assert path.is_file()

    @pytest.mark.asyncio
    async def test_the_script_is_whole_before_its_url_is_posted(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Have the script on disk, matching its digest, when the post goes out."""
        receipt = await _receipt(session)
        runner = ExecArtifactRunner(session, history_lookup_api(), None, scratch)
        path = scratch.directory() / scratch.filename(receipt.executor_token)
        seen: list[tuple[str, str, list[str]]] = []

        async def post(
            tasks_api: RemoteAPI, execution_task_name: str, meta: SnippetExecutionMeta
        ) -> int:
            data = path.read_bytes()
            seen.append(
                (
                    hashlib.md5(data, usedforsecurity=False).hexdigest(),
                    meta.md5_checksum,
                    sorted(entry.name for entry in scratch.directory().iterdir()),
                )
            )
            return _HISTORY_ID

        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(exec_artifact, "post_task_execution", post),
        ):
            await runner.submit(
                receipt.executor_token, _TARGET, ["bash", "-c", "echo done"]
            )

        assert len(seen) == 1
        on_disk, posted, entries = seen[0]
        assert on_disk == posted
        assert entries == [path.name]

    @pytest.mark.asyncio
    async def test_a_job_queued_behind_a_lost_answer_runs_once(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Adopt on retry the job a 503 hid, so one dispatch makes exactly one job."""
        receipt = await _receipt(session)
        tasks = _QueueingTasks(lose_answers=1)
        with (
            patch.object(
                exec_artifact, "build_artifact_download_url", return_value=_URL
            ),
            patch.object(exec_artifact, "post_task_execution", tasks.execute),
        ):
            with pytest.raises(HTTPServiceUnavailableException):
                await ExecArtifactRunner(session, tasks.client, None, scratch).submit(
                    receipt.executor_token, _TARGET, ["true"]
                )
            submission_id = await ExecArtifactRunner(
                session, tasks.client, None, scratch
            ).submit(receipt.executor_token, _TARGET, ["true"])

        await session.refresh(receipt)
        assert list(tasks.jobs) == [_HISTORY_ID]
        assert submission_id == str(_HISTORY_ID)
        assert receipt.submission_id == str(_HISTORY_ID)

    @pytest.mark.asyncio
    async def test_a_submission_recorded_meanwhile_is_read_again(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Return the submission stored now, not the one the session loaded before."""
        receipt = await _receipt(session)
        await session.connection()
        async with AsyncSession(session.bind, expire_on_commit=False) as other:
            stored = await other.get_one(OmDispatchReceipt, receipt.id)
            stored.submission_id = _SUBMISSION
            await other.commit()
        assert receipt.submission_id is None

        with patch.object(exec_artifact, "post_task_execution", _post(1)) as post:
            submission_id = await ExecArtifactRunner(
                session, history_lookup_api(), None, scratch
            ).submit(receipt.executor_token, _TARGET, ["true"])

        assert submission_id == _SUBMISSION
        post.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_an_adopted_job_posts_and_writes_nothing(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Adopt the job already dispatched, posting nothing and leaving its script."""
        receipt = await _receipt(session)
        path = scratch.directory() / scratch.filename(receipt.executor_token)
        await scratch.write(receipt.executor_token, "#!/bin/bash\necho first\n")
        runner = ExecArtifactRunner(
            session,
            history_lookup_api(_HISTORY_ID),
            None,
            scratch,
            secret=SecretStr("s3cret-value"),
        )
        with patch.object(exec_artifact, "post_task_execution", _post(1)) as post:
            submission_id = await runner.submit(
                receipt.executor_token, _TARGET, ["true"]
            )

        assert submission_id == str(_HISTORY_ID)
        post.assert_not_awaited()
        assert path.read_text(encoding="utf-8") == "#!/bin/bash\necho first\n"

    @pytest.mark.asyncio
    async def test_cleanup_submission_removes_the_receipts_script(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Find the submission's script through its receipt and remove it."""
        receipt = await _receipt(session, submission_id=_SUBMISSION)
        await scratch.write(receipt.executor_token, "#!/bin/bash\n")
        runner = ExecArtifactRunner(session, AsyncMock(), None, scratch)

        await runner.cleanup_submission(_SUBMISSION)

        assert not list(scratch.directory().iterdir())

    @pytest.mark.asyncio
    async def test_cleanup_submission_without_a_receipt_removes_nothing(
        self, scratch: ScriptScratch, session: AsyncSession
    ) -> None:
        """Leave the scratch alone for a submission no receipt recorded."""
        receipt = await _receipt(session, submission_id=_SUBMISSION)
        await scratch.write(receipt.executor_token, "#!/bin/bash\n")
        runner = ExecArtifactRunner(session, AsyncMock(), None, scratch)

        await runner.cleanup_submission("999")

        assert (scratch.directory() / scratch.filename(receipt.executor_token)).exists()


@pytest.mark.asyncio
async def test_a_lock_that_cannot_be_taken_is_unavailable(
    scratch: ScriptScratch, caplog: pytest.LogCaptureFixture
) -> None:
    """Answer 503, log the failure and ask nothing of the Tasks API."""
    tasks_api = history_lookup_api()
    engine = create_async_engine("postgresql+asyncpg://user@127.0.0.1:1/none")
    async with AsyncSession(engine) as session:
        with pytest.raises(HTTPServiceUnavailableException):
            await ExecArtifactRunner(session, tasks_api, None, scratch).submit(
                str(uuid4()), _TARGET, ["true"]
            )
    await engine.dispose()

    assert "The submission lock could not be taken" in caplog.text
    tasks_api.get.assert_not_awaited()


@pytest.mark.postgres
@pytest.mark.xdist_group("shared_postgres_db")
class TestOverlappingSubmits:
    """Submit one token from two sessions at once, on real PostgreSQL."""

    @pytest.mark.asyncio
    async def test_two_calls_dispatch_one_job(
        self,
        scratch: ScriptScratch,
        postgres_session_maker: async_sessionmaker[AsyncSession],
    ) -> None:
        """Return the first call's submission from the second, which posts nothing."""
        tasks = _QueueingTasks(lose_answers=0)
        posting, answer = asyncio.Event(), asyncio.Event()

        async def slow_execute(*args: Any) -> int:
            """Queue the job only once the test lets the Tasks API answer."""
            posting.set()
            await answer.wait()
            return await tasks.execute(*args)

        async with (
            postgres_session_maker() as first,
            postgres_session_maker() as second,
        ):
            token = (await _receipt(first)).executor_token
            with (
                patch.object(
                    exec_artifact, "build_artifact_download_url", return_value=_URL
                ),
                patch.object(exec_artifact, "post_task_execution", slow_execute),
            ):
                submits = [
                    asyncio.create_task(
                        ExecArtifactRunner(session, tasks.client, None, scratch).submit(
                            token, _TARGET, ["true"]
                        )
                    )
                    for session in (first, second)
                ]
                await asyncio.wait_for(posting.wait(), _RACE_TIMEOUT_S)
                await asyncio.sleep(_OVERLAP_S)
                answer.set()
                submissions = await asyncio.wait_for(
                    asyncio.gather(*submits), _RACE_TIMEOUT_S
                )

        assert list(tasks.jobs) == [_HISTORY_ID]
        assert submissions == [str(_HISTORY_ID)] * 2

    @pytest.mark.asyncio
    async def test_a_wait_past_the_bound_is_unavailable(
        self,
        scratch: ScriptScratch,
        postgres_session_maker: async_sessionmaker[AsyncSession],
    ) -> None:
        """Answer 503 and dispatch nothing while the lock stays held, then submit."""
        async with (
            postgres_session_maker() as holder,
            postgres_session_maker() as session,
        ):
            token = (await _receipt(session)).executor_token
            runner = ExecArtifactRunner(session, history_lookup_api(), None, scratch)
            with (
                patch.object(
                    exec_artifact, "build_artifact_download_url", return_value=_URL
                ),
                patch.object(
                    exec_artifact, "post_task_execution", _post(_HISTORY_ID)
                ) as post,
                patch.object(
                    exec_artifact, "_SUBMIT_MAX_WAIT", timedelta(milliseconds=100)
                ),
            ):
                async with pg_advisory_xact_lock(
                    holder,
                    SUBMIT_LOCK_NAMESPACE,
                    advisory_lock_key(token),
                    max_wait=timedelta(seconds=5),
                ):
                    with pytest.raises(HTTPServiceUnavailableException):
                        await runner.submit(token, _TARGET, ["true"])
                    post.assert_not_awaited()
                assert await runner.submit(token, _TARGET, ["true"]) == str(_HISTORY_ID)

    @pytest.mark.asyncio
    async def test_a_lock_lost_before_the_dispatch_dispatches_nothing(
        self,
        scratch: ScriptScratch,
        postgres_session_maker: async_sessionmaker[AsyncSession],
    ) -> None:
        """Answer 503 when the lock's connection ends during the job lookup."""
        tasks_api = history_lookup_api()
        lookup = tasks_api.get.return_value

        async with (
            postgres_session_maker() as session,
            postgres_session_maker() as admin,
        ):
            token = (await _receipt(session)).executor_token

            async def end_the_lock(*_args: Any, **_kwargs: Any) -> Any:
                """End every backend holding an advisory lock, then answer."""
                ended = await admin.exec(
                    text(
                        "SELECT pg_terminate_backend(pid) FROM pg_locks "
                        "WHERE locktype = 'advisory' AND classid = :namespace"
                    ),
                    params={"namespace": SUBMIT_LOCK_NAMESPACE},
                )
                assert ended.all() == [(True,)]
                return lookup

            tasks_api.get = AsyncMock(side_effect=end_the_lock)
            with (
                patch.object(
                    exec_artifact, "build_artifact_download_url", return_value=_URL
                ),
                patch.object(
                    exec_artifact, "post_task_execution", _post(_HISTORY_ID)
                ) as post,
                pytest.raises(HTTPServiceUnavailableException),
            ):
                await ExecArtifactRunner(session, tasks_api, None, scratch).submit(
                    token, _TARGET, ["true"]
                )

        tasks_api.get.assert_awaited_once()
        post.assert_not_awaited()

    @pytest.mark.asyncio
    async def test_a_job_queued_by_a_cancelled_call_is_adopted_by_the_next(
        self,
        scratch: ScriptScratch,
        postgres_session_maker: async_sessionmaker[AsyncSession],
    ) -> None:
        """Adopt the job of a call cancelled before it recorded the submission."""
        tasks = _QueueingTasks(lose_answers=0)
        queued = asyncio.Event()

        async def hang_after_queueing(*args: Any) -> int:
            """Queue the job and never answer."""
            await tasks.execute(*args)
            queued.set()
            return await asyncio.get_running_loop().create_future()

        async with (
            postgres_session_maker() as first,
            postgres_session_maker() as second,
        ):
            token = (await _receipt(first)).executor_token
            with (
                patch.object(
                    exec_artifact, "build_artifact_download_url", return_value=_URL
                ),
                patch.object(exec_artifact, "post_task_execution", hang_after_queueing),
            ):
                dying = asyncio.create_task(
                    ExecArtifactRunner(first, tasks.client, None, scratch).submit(
                        token, _TARGET, ["true"]
                    )
                )
                await asyncio.wait_for(queued.wait(), _RACE_TIMEOUT_S)
                dying.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await dying
                submission_id = await asyncio.wait_for(
                    ExecArtifactRunner(second, tasks.client, None, scratch).submit(
                        token, _TARGET, ["true"]
                    ),
                    _RACE_TIMEOUT_S,
                )

        assert list(tasks.jobs) == [_HISTORY_ID]
        assert submission_id == str(_HISTORY_ID)


def _tasks_api(payload: dict[str, object] | Exception) -> AsyncMock:
    """Build a Tasks API stand-in answering one history read.

    :param payload: The history to return, or the error to raise.
    :return: The stand-in.
    """
    tasks_api = AsyncMock()
    if isinstance(payload, Exception):
        tasks_api.get.side_effect = payload
    else:
        tasks_api.get.return_value = payload
    return tasks_api


class TestObserve:
    """Map a submission's Tasks history to a typed observation."""

    @pytest.mark.asyncio
    async def test_in_flight_reads_with_no_result(self, scratch: ScriptScratch) -> None:
        """Report no result while the history is still running."""
        tasks_api = _tasks_api({"status": TaskHistoryStatusEnum.RUNNING.value})

        observation = await ExecArtifactRunner(
            MagicMock(), tasks_api, None, scratch
        ).observe(_SUBMISSION)

        assert observation.result is None
        assert observation.task_history_id == int(_SUBMISSION)

    @pytest.mark.asyncio
    async def test_an_observe_sweeps_expired_scripts(
        self, scratch: ScriptScratch
    ) -> None:
        """Sweep an expired script on every observe, in flight included."""
        expired = await _expired_script(scratch)
        tasks_api = _tasks_api({"status": TaskHistoryStatusEnum.RUNNING.value})

        await ExecArtifactRunner(MagicMock(), tasks_api, None, scratch).observe(
            _SUBMISSION
        )

        assert not expired.exists()

    @pytest.mark.asyncio
    async def test_success_reads_ok(self, scratch: ScriptScratch) -> None:
        """Report OK with a completion time for a successful history."""
        tasks_api = _tasks_api({"status": TaskHistoryStatusEnum.SUCCESS.value})

        observation = await ExecArtifactRunner(
            MagicMock(), tasks_api, None, scratch
        ).observe(_SUBMISSION)

        assert observation.result is not None
        assert observation.result.kind is StepResultKind.OK
        assert observation.completed_at is not None

    @pytest.mark.asyncio
    async def test_failure_reads_failed_with_the_reason(
        self, scratch: ScriptScratch
    ) -> None:
        """Report FAILED with the Tasks service's reason."""
        tasks_api = _tasks_api(
            {
                "status": TaskHistoryStatusEnum.FAILED.value,
                "failure_reason": "Step 'run-script' failed",
            }
        )

        observation = await ExecArtifactRunner(
            MagicMock(), tasks_api, None, scratch
        ).observe(_SUBMISSION)

        assert observation.result is not None
        assert observation.result.kind is StepResultKind.FAILED
        assert observation.result.detail == "Step 'run-script' failed"

    @pytest.mark.asyncio
    @pytest.mark.parametrize("error", [HTTPNotFoundException, HTTPGoneException])
    async def test_a_vanished_history_reads_gone(
        self,
        scratch: ScriptScratch,
        error: type[HTTPNotFoundException | HTTPGoneException],
    ) -> None:
        """Report a vanished history as gone with an unknown result."""
        tasks_api = _tasks_api(error(detail="gone"))

        observation = await ExecArtifactRunner(
            MagicMock(), tasks_api, None, scratch
        ).observe(_SUBMISSION)

        assert observation.gone is True
        assert observation.result is not None
        assert observation.result.kind is StepResultKind.UNKNOWN

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "payload",
        [
            {"status": None},
            {"status": TaskHistoryStatusEnum.FAILED.value, "failure_reason": 3},
        ],
    )
    async def test_a_malformed_history_is_a_bad_gateway(
        self, scratch: ScriptScratch, payload: dict[str, object]
    ) -> None:
        """Refuse an answer that is not a task history."""
        runner = ExecArtifactRunner(MagicMock(), _tasks_api(payload), None, scratch)

        with pytest.raises(HTTPBadGatewayException):
            await runner.observe(_SUBMISSION)


async def _entries(entries: list[str]) -> AsyncIterator[str]:
    """Yield fixed log entries, as the Tasks API's log stream would.

    :param entries: The serialized entries.
    :return: Each entry.
    """
    for entry in entries:
        yield entry


@pytest.mark.asyncio
async def test_read_logs_keeps_the_scripts_stdout_whole(scratch: ScriptScratch) -> None:
    """Keep a long stdout whole, so a parsed document is never cut."""
    long_output = "x" * 50_000
    entry = TaskLog(
        step=NomadStep.RUN_SCRIPT, type=TaskLogType.STDOUT, msg=long_output
    ).model_dump_json()
    tasks_api = MagicMock()
    tasks_api.stream = lambda _path: _entries([entry])

    logs = await ExecArtifactRunner(MagicMock(), tasks_api, None, scratch).read_logs(
        _SUBMISSION
    )

    assert step_stdout(logs) == long_output


def test_step_stdout_of_a_silent_step_is_empty() -> None:
    """Read an empty stdout when the step printed nothing."""
    assert step_stdout({}) == ""


class TestCancel:
    """Stop a submission and report terminal evidence."""

    @pytest.mark.asyncio
    async def test_a_vanished_history_is_terminal(self, scratch: ScriptScratch) -> None:
        """Report terminal when the history is gone."""
        tasks_api = AsyncMock()
        tasks_api.post.side_effect = HTTPNotFoundException(detail="gone")

        evidence = await ExecArtifactRunner(
            MagicMock(), tasks_api, None, scratch
        ).cancel(_SUBMISSION)

        assert evidence.terminal is True

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("status", "terminal"),
        [
            (TaskHistoryStatusEnum.RUNNING.value, False),
            (TaskHistoryStatusEnum.STOPPED.value, True),
            (None, False),
        ],
    )
    async def test_a_stop_reports_whether_the_history_ended(
        self, scratch: ScriptScratch, status: str | None, *, terminal: bool
    ) -> None:
        """Report terminal only once the history has a terminal status."""
        tasks_api = _tasks_api({"status": status})

        evidence = await ExecArtifactRunner(
            MagicMock(), tasks_api, None, scratch
        ).cancel(_SUBMISSION)

        assert evidence.terminal is terminal
