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

"""Assert step scripts render correctly and dispatch reaches the Tasks API right."""

import hashlib
import logging
import os
import re
import shutil
import stat
import subprocess
import time
from pathlib import Path
from unittest.mock import AsyncMock, patch

import aiohttp
import pytest

from app.extensions.apps.om_bootstrap import dispatch
from app.extensions.apps.om_bootstrap.strategy import StepAction
from app.extensions.config import extensions_settings
from tests.app.extensions.apps.om_bootstrap.conftest import TIMED_OUT_EXIT

#: Owner read/write only — a step script can carry a secret.
PRIVATE_FILE_MODE = 0o600
#: Owner-only access to the scratch directory holding those scripts.
PRIVATE_DIR_MODE = 0o700
#: The comment line that makes every render unique, in hex.
NONCE_LINE = re.compile(rf"# [0-9a-f]{{{2 * dispatch.SCRIPT_NONCE_BYTES}}}")
#: The shells a node runs a script's first pass with: ``bash`` is what
#: ``exec-artifact``'s root interpreter names, ``sh`` what the second pass uses.
FIRST_PASS_SHELLS = [shell for shell in ("sh", "bash") if shutil.which(shell)]
#: The first dispatch of a step.
FIRST_ATTEMPT = 1


def _preamble(timeout_s: int) -> str:
    """Return the fixed head every step script starts with, minus its nonce line."""
    return (
        "#!/bin/sh\n"
        "set -eu\n"
        'if [ -z "${OM_BOOTSTRAP_STEP_TIMED:-}" ]; then\n'
        "  export OM_BOOTSTRAP_STEP_TIMED=1\n"
        f'  exec timeout --kill-after=10 {timeout_s} sh "$0"\n'
        "fi\n"
        'rm -f -- "$0"\n'
    )


def _without_nonce(script: str) -> str:
    """Return ``script`` with its second line, the nonce, removed.

    :param script: A rendered step script.
    :return: The script without its nonce line.
    """
    shebang, nonce, rest = script.split("\n", 2)
    assert NONCE_LINE.fullmatch(nonce), nonce
    return f"{shebang}\n{rest}"


class TestBuildStepScript:
    """Assert both action shapes strategies produce render into one valid script."""

    def test_renders_a_shell_wrapped_command_as_the_script_body(self) -> None:
        """Write an ["sh", "-c", body] action's body as the script, not a nested sh -c.

        A nested ``sh -c`` would carry the body — and any secret in it — in
        its argv, visible in ``ps``.
        """
        script = dispatch.build_step_script(
            StepAction(command=["sh", "-c", "echo hi && echo bye"], timeout_s=30)
        )

        assert _without_nonce(script) == _preamble(30) + "echo hi && echo bye\n"

    def test_renders_a_plain_argv_command(self) -> None:
        """Render a plain argv action (no shell wrapper) as one quoted line."""
        script = dispatch.build_step_script(
            StepAction(command=["systemctl", "enable", "--now", "mongod"])
        )

        assert _without_nonce(script) == _preamble(120) + (
            "systemctl enable --now mongod\n"
        )

    def test_two_renders_of_one_action_differ_and_so_do_their_digests(self) -> None:
        """Give every render its own nonce, so a digest says nothing about the body."""
        action = StepAction(command=["sh", "-c", "echo same body"])

        first = dispatch.build_step_script(action)
        second = dispatch.build_step_script(action)

        assert first != second
        assert (
            hashlib.md5(first.encode(), usedforsecurity=False).digest()
            != hashlib.md5(second.encode(), usedforsecurity=False).digest()
        )
        assert _without_nonce(first) == _without_nonce(second)

    @pytest.mark.skipif(shutil.which("timeout") is None, reason="needs coreutils")
    def test_enforces_the_action_timeout(self, tmp_path: Path) -> None:
        """Kill a step that overruns timeout_s, exiting 124 instead of hanging."""
        script = tmp_path / "step.sh"
        script.write_text(
            dispatch.build_step_script(
                StepAction(command=["sh", "-c", "sleep 5"], timeout_s=1)
            )
        )

        result = subprocess.run(
            ["sh", str(script)], capture_output=True, timeout=30, check=False
        )

        assert result.returncode == TIMED_OUT_EXIT

    def test_runs_the_body_once_under_the_timeout(self, tmp_path: Path) -> None:
        """Run the body once on the re-executed pass instead of wrapping again."""
        script = tmp_path / "step.sh"
        script.write_text(
            dispatch.build_step_script(StepAction(command=["echo", "ran"]))
        )

        result = subprocess.run(
            ["sh", str(script)], capture_output=True, text=True, timeout=30, check=True
        )

        assert result.stdout == "ran\n"

    def test_quotes_arguments_containing_spaces(self) -> None:
        """Keep an argument with a space as one argument, not two."""
        script = dispatch.build_step_script(StepAction(command=["echo", "two words"]))

        assert "echo 'two words'" in script


@pytest.mark.skipif(shutil.which("timeout") is None, reason="needs coreutils")
class TestStepScriptDeletesItself:
    """Run rendered scripts by path, as exec-artifact does, and look at what is left."""

    @pytest.mark.parametrize("shell", FIRST_PASS_SHELLS)
    @pytest.mark.parametrize(
        ("body", "timeout_s", "exit_code"),
        [("true", 30, 0), ("exit 3", 30, 3), ("sleep 5", 1, TIMED_OUT_EXIT)],
        ids=["passes", "fails", "times-out"],
    )
    def test_leaves_no_script_behind(
        self, tmp_path: Path, shell: str, body: str, timeout_s: int, exit_code: int
    ) -> None:
        """Remove the script whether its step passes, fails or is killed by its timeout."""
        script = tmp_path / "script"
        script.write_text(
            dispatch.build_step_script(
                StepAction(command=["sh", "-c", body], timeout_s=timeout_s)
            )
        )

        result = subprocess.run(
            [shell, str(script)], capture_output=True, timeout=30, check=False
        )

        assert result.returncode == exit_code
        assert not script.exists()

    @pytest.mark.parametrize("shell", FIRST_PASS_SHELLS)
    def test_deletes_itself_on_the_second_pass_only(
        self, tmp_path: Path, shell: str
    ) -> None:
        """Keep the file for the re-execution, then run the body with it gone.

        The body running at all shows the first pass left the file for
        ``timeout`` to re-execute; its output shows the file was gone by then.
        """
        script = tmp_path / "script"
        script.write_text(
            dispatch.build_step_script(
                StepAction(command=["sh", "-c", '[ -e "$0" ] || echo gone'])
            )
        )

        result = subprocess.run(
            [shell, str(script)], capture_output=True, text=True, timeout=30, check=True
        )

        assert result.stdout == "gone\n"


class TestStepScriptFilename:
    """Assert each attempt of a step has its own, derivable filename."""

    def test_one_attempt_always_gets_the_same_name(self) -> None:
        """Derive the name, so reconciliation finds an attempt's script again."""
        first = dispatch.step_script_filename(
            "run-1", "node00", "pre_check", attempt=FIRST_ATTEMPT
        )
        second = dispatch.step_script_filename(
            "run-1", "node00", "pre_check", attempt=FIRST_ATTEMPT
        )

        assert first == second

    def test_each_attempt_gets_its_own_name(self) -> None:
        """Write a retry to a new file instead of rewriting the earlier attempt's."""
        assert dispatch.step_script_filename(
            "run-1", "node00", "pre_check", attempt=FIRST_ATTEMPT
        ) != dispatch.step_script_filename(
            "run-1", "node00", "pre_check", attempt=FIRST_ATTEMPT + 1
        )

    def test_different_steps_produce_different_filenames(self) -> None:
        """Give two steps for the same host distinct filenames."""
        assert dispatch.step_script_filename(
            "run-1", "node00", "pre_check", attempt=FIRST_ATTEMPT
        ) != dispatch.step_script_filename(
            "run-1", "node00", "install_package", attempt=FIRST_ATTEMPT
        )


class TestWriteAndCleanupStepScript:
    """Assert the scratch-file lifecycle: written, readable, then removable."""

    @pytest.mark.asyncio
    async def test_write_then_cleanup_round_trip(self) -> None:
        """Keep a written script in the scratch dir until cleanup removes it."""
        action = StepAction(command=["true"])
        run_id, host, step_name = "run-test", "node00", "verify"

        path, digest = await dispatch.write_step_script(
            run_id, host, step_name, action, attempt=FIRST_ATTEMPT
        )
        try:
            content = path.read_text()
            assert _without_nonce(content) == _without_nonce(
                dispatch.build_step_script(action)
            )
            assert (
                digest
                == hashlib.md5(content.encode(), usedforsecurity=False).hexdigest()
            )
            assert path.parent == dispatch.step_scripts_dir()
        finally:
            dispatch.cleanup_step_script(run_id, host, step_name, attempt=FIRST_ATTEMPT)

        assert not path.exists()

    @pytest.mark.asyncio
    async def test_script_is_private_to_its_owner(self) -> None:
        """Keep a script, which can carry a secret, 0600 in a 0700 directory."""
        run_id, host, step_name = "run-perms", "node00", "verify"

        path, _digest = await dispatch.write_step_script(
            run_id, host, step_name, StepAction(command=["true"]), attempt=FIRST_ATTEMPT
        )
        try:
            assert stat.S_IMODE(path.stat().st_mode) == PRIVATE_FILE_MODE
            assert stat.S_IMODE(path.parent.stat().st_mode) == PRIVATE_DIR_MODE
        finally:
            dispatch.cleanup_step_script(run_id, host, step_name, attempt=FIRST_ATTEMPT)

    @pytest.mark.asyncio
    async def test_rewrite_tightens_a_pre_existing_script(self) -> None:
        """Tighten a looser file already under the script's name to 0600."""
        run_id, host, step_name = "run-retry-perms", "node00", "verify"
        path = dispatch.step_scripts_dir() / dispatch.step_script_filename(
            run_id, host, step_name, attempt=FIRST_ATTEMPT
        )
        path.write_text("stale")
        path.chmod(0o644)

        try:
            await dispatch.write_step_script(
                run_id,
                host,
                step_name,
                StepAction(command=["true"]),
                attempt=FIRST_ATTEMPT,
            )
            assert stat.S_IMODE(path.stat().st_mode) == PRIVATE_FILE_MODE
        finally:
            dispatch.cleanup_step_script(run_id, host, step_name, attempt=FIRST_ATTEMPT)

    def test_scripts_dir_is_tightened_when_it_already_exists(self) -> None:
        """Tighten a directory left with looser permissions back to 0700."""
        directory = dispatch.step_scripts_dir()
        directory.chmod(0o755)

        assert (
            stat.S_IMODE(dispatch.step_scripts_dir().stat().st_mode) == PRIVATE_DIR_MODE
        )

    def test_cleanup_of_a_never_written_script_does_not_raise(self) -> None:
        """Clean up best-effort: an already-gone (or never-written) file is fine."""
        dispatch.cleanup_step_script(
            "no-such-run", "node00", "verify", attempt=FIRST_ATTEMPT
        )

    @pytest.mark.asyncio
    async def test_cleanup_run_scripts_removes_only_that_runs_scripts(self) -> None:
        """Sweep every script of a finished run, every attempt, and no other run's."""
        action = StepAction(command=["true"])
        swept = [
            await dispatch.write_step_script(
                "run-sweep", host, step, action, attempt=attempt
            )
            for host, step, attempt in (
                ("node00", "pre_check", FIRST_ATTEMPT),
                ("node00", "pre_check", FIRST_ATTEMPT + 1),
                ("node01", "verify", FIRST_ATTEMPT),
            )
        ]
        kept, _digest = await dispatch.write_step_script(
            "run-other", "node00", "pre_check", action, attempt=FIRST_ATTEMPT
        )

        try:
            dispatch.cleanup_run_scripts("run-sweep")

            assert not any(path.exists() for path, _digest in swept)
            assert kept.exists()
        finally:
            dispatch.cleanup_step_script(
                "run-other", "node00", "pre_check", attempt=FIRST_ATTEMPT
            )


class TestSweepExpiredStepScripts:
    """Assert the sweep removes scripts past the download TTL and nothing younger."""

    @pytest.mark.asyncio
    async def test_removes_only_scripts_older_than_the_download_ttl(
        self, expired_step_script: Path
    ) -> None:
        """Remove a script no token can download any more, and keep a fresh one."""
        fresh, _digest = await dispatch.write_step_script(
            "run-fresh",
            "node00",
            "verify",
            StepAction(command=["true"]),
            attempt=FIRST_ATTEMPT,
        )

        try:
            dispatch.sweep_expired_step_scripts()

            assert not expired_step_script.exists()
            assert fresh.exists()
        finally:
            dispatch.cleanup_step_script(
                "run-fresh", "node00", "verify", attempt=FIRST_ATTEMPT
            )

    def test_reads_the_configured_download_ttl(self) -> None:
        """Expire a script by the TTL in force, not by a fixed age."""
        configured_ttl = extensions_settings.ARTIFACT_DOWNLOAD_TTL // 2
        path = dispatch.step_scripts_dir() / "run-ttl_node00_verify_1.sh"
        path.write_text("#!/bin/sh\n")
        written_at = time.time() - configured_ttl - 60
        os.utime(path, (written_at, written_at))

        try:
            with patch.object(
                extensions_settings, "ARTIFACT_DOWNLOAD_TTL", configured_ttl
            ):
                dispatch.sweep_expired_step_scripts()

            assert not path.exists()
        finally:
            path.unlink(missing_ok=True)

    def test_logs_instead_of_raising_when_the_directory_cannot_be_read(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Log a failed sweep, so it never fails the dispatch or read that ran it."""
        with (
            patch.object(Path, "glob", side_effect=PermissionError("denied")),
            caplog.at_level(logging.WARNING, logger=dispatch.__name__),
        ):
            dispatch.sweep_expired_step_scripts()

        assert "Could not sweep expired step scripts" in caplog.text


FAKE_TASK_HISTORY_ID = 7


class TestDispatchStep:
    """Assert dispatch_step writes the script and posts the right Tasks API meta."""

    async def _dispatch(
        self,
        action: StepAction,
        *,
        task_id: int | None = FAKE_TASK_HISTORY_ID,
        post_error: Exception | None = None,
        attempt: int = FIRST_ATTEMPT,
    ) -> tuple[int, AsyncMock]:
        tasks_api = AsyncMock()
        with (
            patch(
                "app.extensions.apps.om_bootstrap.dispatch.build_artifact_download_url",
                return_value="https://extensions.example/artifacts/download/tok",
            ),
            patch(
                "app.extensions.apps.om_bootstrap.dispatch.post_task_execution",
                AsyncMock(return_value=task_id, side_effect=post_error),
            ) as post,
        ):
            result = await dispatch.dispatch_step(
                tasks_api,
                None,
                "run-1",
                "node00",
                "install_package",
                action,
                attempt=attempt,
            )
        return result, post

    @pytest.mark.asyncio
    async def test_returns_the_task_history_id(self) -> None:
        """Return the id the Tasks API hands back to the caller."""
        result, _post = await self._dispatch(StepAction(command=["true"]))

        assert result == FAKE_TASK_HISTORY_ID

    @pytest.mark.asyncio
    async def test_posts_with_the_root_interpreter(self) -> None:
        """Ask for root in the dispatch, not the Nomad agent's own user."""
        _result, post = await self._dispatch(StepAction(command=["true"]))

        _tasks_api, task_name, meta = post.call_args.args
        assert task_name == dispatch.EXEC_ARTIFACT_TASK
        assert meta.interpreter == dispatch.ROOT_INTERPRETER
        assert meta.target == "node00"

    @pytest.mark.asyncio
    async def test_names_the_script_after_its_attempt(self) -> None:
        """Serve each attempt its own file, named for the attempt being dispatched."""
        retry = FIRST_ATTEMPT + 1

        _result, post = await self._dispatch(
            StepAction(command=["true"]), attempt=retry
        )

        _tasks_api, _task_name, meta = post.call_args.args
        assert meta.snippet_filename == dispatch.step_script_filename(
            "run-1", "node00", "install_package", attempt=retry
        )

    @pytest.mark.asyncio
    async def test_sweeps_expired_scripts_before_writing(
        self, expired_step_script: Path
    ) -> None:
        """Remove any script past the download TTL whenever a step is dispatched."""
        await self._dispatch(StepAction(command=["true"]))

        assert not expired_step_script.exists()

    @pytest.mark.asyncio
    async def test_raises_when_the_tasks_api_returns_no_id(self) -> None:
        """Raise on an accepted-but-id-less dispatch, a Tasks API contract violation."""
        with pytest.raises(RuntimeError, match="did not return a task history id"):
            await self._dispatch(StepAction(command=["true"]), task_id=None)

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "post_error",
        [aiohttp.ClientConnectionError("refused"), RuntimeError(), TimeoutError()],
    )
    async def test_removes_the_script_when_the_dispatch_fails(
        self, post_error: Exception
    ) -> None:
        """Remove the script of a failed dispatch, which no executor will download."""
        path = dispatch.step_scripts_dir() / dispatch.step_script_filename(
            "run-1", "node00", "install_package", attempt=FIRST_ATTEMPT
        )

        with pytest.raises(type(post_error)):
            await self._dispatch(StepAction(command=["true"]), post_error=post_error)

        assert not path.exists()

    @pytest.mark.asyncio
    async def test_removes_the_script_when_no_history_id_comes_back(self) -> None:
        """Remove the script when the Tasks API returns no history id either."""
        path = dispatch.step_scripts_dir() / dispatch.step_script_filename(
            "run-1", "node00", "install_package", attempt=FIRST_ATTEMPT
        )

        with pytest.raises(RuntimeError):
            await self._dispatch(StepAction(command=["true"]), task_id=None)

        assert not path.exists()
