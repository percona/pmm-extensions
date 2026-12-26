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

"""Run Operations host steps as scripts through the pre-seeded ``exec-artifact`` task.

The shared form of the script runner in ``om_bootstrap``'s ``dispatch`` and
``executor`` modules. ``om_bootstrap``, and ``om_dbops`` for its file serving, still
hold their own copies and will move onto this module; until then a fix here belongs
in them too.

``exec-artifact`` downloads its script as a Nomad artifact, so the script has to
exist as a file at a signed URL before dispatch. :class:`ScriptScratch` names one
app's scratch directory and the artifact type that app registers it under: the
directory is ``0700``, each script ``0600`` and named by its dispatch's executor
token, because a script can carry a per-dispatch secret. A script is written whole
and renamed into place before its URL is posted, so a download never reads part of
one. It is removed when the app observes its job terminal, and every submit and
observe sweeps away the scripts whose download URL has expired
(:meth:`ScriptScratch.sweep`). An app's own Celery task also sweeps on
:func:`sweep_schedule`, which reaches the scripts where the worker shares the API's
temporary directory, as in the side-car, so a step nobody observes again leaves
nothing behind there. A failed dispatch keeps its script, as the Tasks API may have
queued the job before the failure reached this side, and a repeated dispatch adopts
a job the Tasks API has recorded for that script rather than starting a second
(:meth:`ScriptScratch.dispatch`). A dispatch the Tasks API refuses because the
executor has no such target connected removes its script, which no job will
download, and raises :class:`TargetUnavailableError`, so a caller can tell it from
any other refusal.

:class:`ExecArtifactRunner` is the executor adapter over one scratch directory.
Submit renders the argv as a script (:func:`render_script`), dispatches it and
records the Tasks history id on the dispatch receipt, deduping on the executor
token. An argv of ``["bash", "-c", body]`` becomes the script's own body, so a step
can submit a whole script rather than one command, and nothing the body holds
reaches a process's argv. A step that needs a secret reads it from the unexported
shell variable :data:`CREDENTIAL_VAR`, which the runner writes into the script file
only, so the secret is in no argv, step parameter or descriptor the dispatch records.
The job's exit code says little: ``exec-artifact`` runs
the script through GNU ``xargs``, which turns every status from 1 to 125 into 123,
so a step with more to say prints it on stdout, which
:meth:`ExecArtifactRunner.read_logs` returns whole.

The caller authenticates the Tasks API around these calls; this module submits under
no credential of its own.
"""

import asyncio
import hashlib
import logging
import os
import re
import secrets
import shlex
import time
from collections.abc import Awaitable, Callable, Sequence
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from tempfile import gettempdir
from typing import Any, Final

from fastapi import Request
from pydantic import SecretStr
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.celery.models import IntervalSchedule, Period
from app.core.db.utils import (
    advisory_lock_key,
    AdvisoryLockHandle,
    AdvisoryLockLostError,
    AdvisoryLockTimeoutError,
    pg_advisory_xact_lock,
)
from app.core.exceptions import (
    HTTPBadGatewayException,
    HTTPBadRequestException,
    HTTPGoneException,
    HTTPNotFoundException,
    HTTPServiceUnavailableException,
)
from app.core.requests import as_json_object, RemoteAPI
from app.core.utils.date_time import utc_now
from app.extensions.apps.framework.script_helpers import (
    build_artifact_download_url,
    post_task_execution,
)
from app.extensions.apps.shared.models import OmDispatchReceipt
from app.extensions.apps.shared.om.executor_adapter import (
    CancelEvidence,
    ExecutorObservation,
    ExecutorTarget,
)
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind
from app.extensions.apps.shared.om.task_failure import read_step_logs
from app.extensions.config import extensions_settings
from app.extensions.deps import task_path
from app.extensions.snippets.models.snippet import SnippetExecutionMeta
from app.tasks.execution.executors.nomad.steps import NomadStep
from app.tasks.models import TaskLogType
from app.tasks.task_status import TaskHistoryStatusEnum

__all__ = [
    "CREDENTIAL_VAR",
    "DEFAULT_TIMEOUT_S",
    "EXEC_ARTIFACT_TASK",
    "ROOT_INTERPRETER",
    "STDOUT_STREAM",
    "SUBMIT_LOCK_NAMESPACE",
    "SWEEP_EVERY_MINUTES",
    "SWEEP_SLACK_S",
    "TIMEOUT_GUARD_VAR",
    "ExecArtifactRunner",
    "ScriptScratch",
    "TargetUnavailableError",
    "render_script",
    "step_stdout",
    "sweep_schedule",
]

#: The advisory-lock space of step submissions, keyed on the executor token.
SUBMIT_LOCK_NAMESPACE: Final = 0x4F4D5355
#: How long a submission waits for another one of the same token. Short enough to answer
#: before pmm-managed gives up on its request, after 10 seconds.
_SUBMIT_MAX_WAIT = timedelta(seconds=5)
#: The detail of a submission refused because its lock could not be taken or was lost.
_LOCK_UNAVAILABLE = "the step's submission could not be locked; retry it"
#: The pre-seeded system task that downloads a script artifact and runs it.
EXEC_ARTIFACT_TASK = "exec-artifact"
#: ``exec-artifact``'s job template takes its sudo branch only for an interpreter
#: that starts with ``"sudo "``.
ROOT_INTERPRETER = "sudo bash"
#: How long a step may run, in seconds, when its caller names no limit.
DEFAULT_TIMEOUT_S = 300
#: Grace between ``timeout``'s SIGTERM and its SIGKILL, in seconds.
TIMEOUT_KILL_AFTER_S = 10
#: Set by a script's first pass before it re-executes itself under ``timeout``.
TIMEOUT_GUARD_VAR = "OM_STEP_TIMED"
#: The ``(step, stream)`` a script's own stdout arrives on.
STDOUT_STREAM = (NomadStep.RUN_SCRIPT, TaskLogType.STDOUT)
#: The unexported shell variable a script body reads its step's secret from.
CREDENTIAL_VAR = "OM_STEP_CREDENTIAL"
#: Seconds past the download URL's lifetime before a script is swept as expired.
SWEEP_SLACK_S = 60
#: Minutes between the periodic sweeps an app schedules.
SWEEP_EVERY_MINUTES = 15

logger = logging.getLogger(__name__)

#: An executor token as the shared dispatch mints it (a UUID), so a script's
#: filename cannot leave its scratch directory.
_TOKEN = re.compile(r"^[A-Za-z0-9-]{1,64}$")
#: A script's filename as :meth:`ScriptScratch.filename` makes it, or the staging
#: file :func:`_write_private` writes it through.
_SCRIPT_NAME = re.compile(r"^token_[A-Za-z0-9-]{1,64}\.sh(?:\.[0-9a-f]{16}\.tmp)?$")

#: ``TaskHistory`` status values that mean "still in flight"; every other value is
#: terminal.
_IN_FLIGHT_STATUS_VALUES = frozenset(
    status.value for status in TaskHistoryStatusEnum.active_statuses()
)


class TargetUnavailableError(HTTPBadRequestException):
    """Report a dispatch the Tasks API refused because its target is not connected.

    Still the Tasks API's own bad request, so a caller that does not handle it passes
    on the same answer.
    """


def _names_unavailable_target(detail: Any, target: str) -> bool:
    """Return whether a refused dispatch's detail says ``target`` is not connected.

    The Tasks API carries no error code for this refusal, so its exact sentence for
    ``exec-artifact`` on this target is matched, with or without the space it drops
    before ``is``.

    :param detail: The detail of the Tasks API's bad request.
    :param target: The host the dispatch named.
    :return: ``True`` only for that sentence.
    """
    pattern = (
        f"Failed to dispatch task: Target {re.escape(repr(target))} ?is not available "
        rf"in \w+ for task {re.escape(repr(EXEC_ARTIFACT_TASK))}"
    )
    return isinstance(detail, str) and re.fullmatch(pattern, detail) is not None


def sweep_schedule() -> IntervalSchedule:
    """Return how often an app's periodic task sweeps its scratch directory.

    :return: Every :data:`SWEEP_EVERY_MINUTES` minutes.
    """
    return IntervalSchedule(every=SWEEP_EVERY_MINUTES, period=Period.MINUTES)


def render_script(
    argv: Sequence[str], *, timeout_s: int, secret: SecretStr | None = None
) -> str:
    """Render a step's argv as the self-deleting bash script ``exec-artifact`` runs.

    ``["bash", "-c", body]`` puts ``body`` in the script itself, so nothing it holds
    is on a command line; any other argv is ``shlex.join``-ed into one line. The
    script runs under ``set -euo pipefail``, re-executes itself once under coreutils
    ``timeout`` (``$0`` is its path, since ``exec-artifact`` runs it by path), and
    deletes itself on the timed pass before the body runs. A ``secret`` is assigned
    to :data:`CREDENTIAL_VAR`, unexported, just before the body. Each render carries
    a fresh random salt in a comment, so no two renders of a step are the same bytes.

    :param argv: The step's command line, or ``["bash", "-c", body]``.
    :param timeout_s: How long the step may run, in seconds, before it is killed.
    :param secret: The step's secret, or ``None`` when it reads none.
    :return: The script's full text, including the shebang.
    :raises ValueError: When ``argv`` is empty or ``timeout_s`` is not positive.
    """
    if not argv:
        raise ValueError("a step needs a command")
    if timeout_s <= 0:
        raise ValueError("a step's timeout must be positive")
    match list(argv):
        case ["bash", "-c", str() as body]:
            pass
        case _:
            body = shlex.join(argv)
    if not body.endswith("\n"):
        body += "\n"
    if secret is not None:
        body = f"{CREDENTIAL_VAR}={shlex.quote(secret.get_secret_value())}\n{body}"
    return (
        "#!/bin/bash\n"
        "set -euo pipefail\n"
        f"# salt {secrets.token_hex(32)}\n"
        f'if [ -z "${{{TIMEOUT_GUARD_VAR}:-}}" ]; then\n'
        f"  export {TIMEOUT_GUARD_VAR}=1\n"
        f"  exec timeout --kill-after={TIMEOUT_KILL_AFTER_S} {timeout_s} "
        'bash "$0"\n'
        "fi\n"
        'rm -f -- "$0"\n'
        f"{body}"
    )


def step_stdout(logs: dict[str, dict[str, str]]) -> str:
    """Return a finished step's own stdout from its logs.

    :param logs: The logs :meth:`ExecArtifactRunner.read_logs` returned.
    :return: The script's stdout, or an empty string when it printed nothing.
    """
    step, stream = STDOUT_STREAM
    return (logs.get(step) or {}).get(stream, "")


def _write_private(path: Path, data: bytes) -> None:
    """Replace ``path`` with ``data`` whole, readable and writable by its owner only.

    The data goes to a new ``0600`` staging file beside ``path``, is flushed to disk
    and renamed over ``path``, so a reader sees the old file or the new one, never a
    part of either. A failed write removes the staging file and leaves ``path`` as
    it was.

    :param path: The file to write.
    :param data: Its full content.
    :raises OSError: When the staging file cannot be written or renamed.
    """
    staging = path.with_name(f"{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(staging, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        staging.replace(path)
    finally:
        if fd != -1:
            os.close(fd)
        staging.unlink(missing_ok=True)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def _remove_expired(directory: Path, cutoff: float) -> None:
    """Remove every step script in ``directory`` last written before ``cutoff``.

    Only names :meth:`ScriptScratch.filename` makes are removed, so any other file
    an app keeps in the same directory is left alone.

    :param directory: The scratch directory.
    :param cutoff: The POSIX time before which a script has expired.
    :raises OSError: When the directory cannot be listed or a script removed.
    """
    with os.scandir(directory) as entries:
        for entry in entries:
            if (
                _SCRIPT_NAME.fullmatch(entry.name)
                and entry.is_file(follow_symlinks=False)
                and entry.stat(follow_symlinks=False).st_mtime < cutoff
            ):
                Path(entry.path).unlink(missing_ok=True)


@dataclass(frozen=True, slots=True)
class ScriptScratch:
    """Name one app's step-script scratch directory and the artifact type serving it.

    :param artifact_type: The ``artifact_base_dirs`` key the app registers
        :meth:`directory` under, and the type the download URL is signed for.
    :param dir_name: The directory's name under the system temp directory.
    :param interpreter: The interpreter ``exec-artifact`` runs the script with;
        :data:`ROOT_INTERPRETER` runs it as root.
    :param restricted_output: Whether only an admin or the service principal may read
        what the scripts print.
    """

    artifact_type: str
    dir_name: str
    interpreter: str = ROOT_INTERPRETER
    restricted_output: bool = False

    def directory(self) -> Path:
        """Return the scratch directory, created ``0700`` if needed.

        A fixed path, so the app can register this method once as the thunk every
        download resolves. The mode is re-applied on every call, tightening a
        directory an older build left looser.

        :return: The scratch directory.
        """
        directory = self._path()
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
        return directory

    def filename(self, executor_token: str) -> str:
        """Name the script of one dispatch, keyed by its executor token.

        :param executor_token: The dispatch's executor token.
        :return: The script's filename within :meth:`directory`.
        :raises ValueError: When the token is not one the shared dispatch mints.
        """
        if not _TOKEN.fullmatch(executor_token):
            raise ValueError("an executor token must be a plain identifier")
        return f"token_{executor_token}.sh"

    async def write(self, executor_token: str, script: str) -> str:
        """Write a dispatch's script privately and whole, off the event loop.

        :param executor_token: The dispatch's executor token, naming the file.
        :param script: The script's full text.
        :return: The script's MD5 digest, which the executor checks the download
            against.
        :raises ValueError: When the token is not one the shared dispatch mints.
        :raises OSError: When the directory or the file cannot be written.
        """
        data = script.encode("utf-8")
        path = self.directory() / self.filename(executor_token)
        await asyncio.to_thread(_write_private, path, data)
        return hashlib.md5(data, usedforsecurity=False).hexdigest()

    def cleanup(self, executor_token: str) -> None:
        """Remove a dispatch's script; a script already gone is not an error.

        :param executor_token: The dispatch whose script to remove.
        :raises ValueError: When the token is not one the shared dispatch mints.
        """
        (self.directory() / self.filename(executor_token)).unlink(missing_ok=True)

    async def sweep(self) -> None:
        """Remove every script whose download URL has expired, off the event loop.

        A script last written more than ``ARTIFACT_DOWNLOAD_TTL`` plus
        :data:`SWEEP_SLACK_S` seconds ago can no longer be downloaded, so it is
        removed whether or not its job was ever observed. A failure is logged, never
        raised, so a sweep never fails the request it runs in.
        """
        directory = self._path()
        cutoff = time.time() - extensions_settings.ARTIFACT_DOWNLOAD_TTL - SWEEP_SLACK_S
        try:
            await asyncio.to_thread(_remove_expired, directory, cutoff)
        except FileNotFoundError:
            return
        except OSError:
            logger.warning(
                "Could not sweep expired step scripts from %s", directory, exc_info=True
            )

    async def find_job(self, tasks_api: RemoteAPI, executor_token: str) -> int | None:
        """Return the Tasks history id of a job already dispatched with this script.

        The Tasks API records a job's history once the executor has accepted it, so a
        dispatch whose answer was lost after that point leaves a history to find here.

        :param tasks_api: The Tasks API client, authenticated by the caller.
        :param executor_token: The dispatch's executor token, naming the script.
        :return: The earliest such history id, or ``None`` when there is none.
        :raises HTTPBadGatewayException: When the answer is not a page of histories
            with integer ids.
        :raises HTTPException: Propagated from the Tasks API when it refuses the read.
        """
        payload = as_json_object(
            await tasks_api.get(
                task_path(EXEC_ARTIFACT_TASK, "/history/"),
                params={"snippet_filename": self.filename(executor_token)},
            )
        )
        items = payload.get("items")
        if not isinstance(items, list):
            raise HTTPBadGatewayException(detail="The task history page has no items")
        ids = [item.get("id") if isinstance(item, dict) else None for item in items]
        if not all(type(history_id) is int for history_id in ids):
            raise HTTPBadGatewayException(
                detail="A task history on the page has no integer id"
            )
        return min(ids, default=None)

    async def dispatch(
        self,
        tasks_api: RemoteAPI,
        request: Request | None,
        target: str,
        executor_token: str,
        script: Callable[[], str],
        *,
        confirm: Callable[[], Awaitable[None]] | None = None,
    ) -> int:
        """Dispatch a script on ``target``, adopting a job already dispatched with it.

        A job the Tasks API has recorded for this script (:meth:`find_job`) is
        adopted. Otherwise the script is written whole (:meth:`write`) before its URL
        is posted. A failed post leaves the script for :meth:`sweep`: the Tasks API
        may have queued the job before the failure reached this side, and that job
        still downloads it. A post refused because the target is not connected queued
        no job, so its script is removed.

        :param tasks_api: The Tasks API client, authenticated by the caller.
        :param request: The current request, whose host builds the artifact URL, or
            ``None`` for the configured base URL.
        :param target: The host the script runs on, as the executor names it.
        :param executor_token: The dispatch's executor token, naming the script.
        :param script: Render the script's full text, called only when no job exists.
        :param confirm: Awaited just before the post, which an exception it raises
            prevents, or ``None``.
        :return: The job's Tasks history id.
        :raises HTTPBadGatewayException: When the history lookup answers out of
            contract.
        :raises TargetUnavailableError: When the Tasks API refuses the dispatch
            because the executor has no such target connected.
        :raises HTTPException: Propagated from the Tasks API when it refuses the
            lookup or the dispatch otherwise, or from the URL signer when no base URL
            is configured.
        :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
            history id.
        :raises ValueError: When the token is not one the shared dispatch mints.
        :raises OSError: When the script cannot be written.
        """
        existing = await self.find_job(tasks_api, executor_token)
        if existing is not None:
            return existing
        digest = await self.write(executor_token, script())
        if confirm is not None:
            await confirm()
        return await self._post(tasks_api, request, target, executor_token, digest)

    async def _post(
        self,
        tasks_api: RemoteAPI,
        request: Request | None,
        target: str,
        executor_token: str,
        digest: str,
    ) -> int:
        """Ask the Tasks API to run an already-written script on ``target``.

        :param tasks_api: The Tasks API client, authenticated by the caller.
        :param request: The current request, whose host builds the artifact URL, or
            ``None`` for the configured base URL.
        :param target: The host the script runs on, as the executor names it.
        :param executor_token: The dispatch's executor token, naming the script.
        :param digest: The script's MD5 digest.
        :return: The dispatched job's Tasks history id.
        :raises TargetUnavailableError: When the Tasks API refuses the dispatch
            because the executor has no such target connected; the script is
            removed first.
        :raises HTTPException: Propagated from the Tasks API when it rejects the
            dispatch otherwise, or from the URL signer when no base URL is configured.
        :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
            history id.
        """
        filename = self.filename(executor_token)
        meta = SnippetExecutionMeta(
            target=target,
            interpreter=self.interpreter,
            snippet_source=build_artifact_download_url(
                request,
                artifact_type=self.artifact_type,
                filename=filename,
                md5_digest=digest,
            ),
            snippet_filename=filename,
            md5_checksum=digest,
            restricted_output=self.restricted_output or None,
        )
        try:
            task_id = await post_task_execution(tasks_api, EXEC_ARTIFACT_TASK, meta)
        except HTTPBadRequestException as exc:
            if _names_unavailable_target(exc.detail, target):
                self.cleanup(executor_token)
                raise TargetUnavailableError(exc.detail) from exc
            raise
        if task_id is None:
            raise RuntimeError("Tasks API did not return a task history id")
        return task_id

    def _path(self) -> Path:
        """Return the scratch directory's path, without creating it.

        :return: The path under the system temp directory.
        """
        return Path(gettempdir()) / self.dir_name


class ExecArtifactRunner:
    """Submit, observe and cancel one app's host steps over ``exec-artifact``.

    Construct one per request.

    :param session: The session the dispatch receipt is read and written through.
    :param tasks_api: The Tasks API client, authenticated by the caller.
    :param request: The current request, whose host builds the artifact URL, or
        ``None`` for a request-less caller.
    :param scratch: The app's scratch directory and artifact type.
    :param timeout_s: How long a submitted step may run before it is killed.
    :param secret: The secret a submitted script reads from :data:`CREDENTIAL_VAR`, or
        ``None`` when the step reads none.
    """

    def __init__(
        self,
        session: AsyncSession,
        tasks_api: RemoteAPI,
        request: Request | None,
        scratch: ScriptScratch,
        *,
        timeout_s: int = DEFAULT_TIMEOUT_S,
        secret: SecretStr | None = None,
    ) -> None:
        self._session = session
        self._tasks_api = tasks_api
        self._request = request
        self._scratch = scratch
        self._timeout_s = timeout_s
        self._secret = secret

    async def submit(
        self, executor_token: str, target: ExecutorTarget, argv: list[str]
    ) -> str:
        """Run the argv through ``exec-artifact`` and record its Tasks history id.

        Idempotent on ``executor_token``: a repeat returns the submission already on
        the receipt and dispatches nothing, and one whose earlier dispatch failed
        after the Tasks API had queued the job adopts that job
        (:meth:`ScriptScratch.dispatch`). Overlapping calls for one token take turns
        under an advisory lock on PostgreSQL, so each reads what the one before it
        recorded or queued, and only one dispatches. The lock is taken on a connection
        outside the session's pool, so a waiting call holds none of the pool's when
        its session has no open transaction, and it ends with that connection, so a
        caller that dies leaves nothing to clear. A call checks that it still holds the
        lock just before it dispatches. Expired scripts are swept first
        (:meth:`ScriptScratch.sweep`).

        :param executor_token: The token the record function stored on the receipt.
        :param target: The executor-side target.
        :param argv: The command line, or ``["bash", "-c", body]`` for a whole script.
        :return: The submission id, the Tasks history id as a string.
        :raises HTTPBadGatewayException: When the history lookup answers out of
            contract.
        :raises HTTPServiceUnavailableException: When another call for the token still
            submits after :data:`_SUBMIT_MAX_WAIT`, or when the lock cannot be taken or
            was lost before the dispatch; this call dispatched nothing.
        :raises TargetUnavailableError: When the Tasks API refuses the dispatch
            because the executor has no such target connected.
        :raises HTTPException: Propagated from the Tasks API when it refuses the
            lookup or the dispatch otherwise.
        :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
            history id.
        :raises sqlalchemy.exc.NoResultFound: When no receipt carries the token.
        """
        await self._scratch.sweep()
        async with AsyncExitStack() as stack:
            try:
                lock = await stack.enter_async_context(
                    pg_advisory_xact_lock(
                        self._session,
                        SUBMIT_LOCK_NAMESPACE,
                        advisory_lock_key(executor_token),
                        max_wait=_SUBMIT_MAX_WAIT,
                    )
                )
            except AdvisoryLockTimeoutError as exc:
                raise HTTPServiceUnavailableException(
                    detail="another request still submits this step"
                ) from exc
            # The driver's own errors reach here unwrapped when it cannot connect.
            except Exception as exc:
                logger.exception("The submission lock could not be taken")
                raise HTTPServiceUnavailableException(detail=_LOCK_UNAVAILABLE) from exc
            try:
                return await self._submit_once(lock, executor_token, target, argv)
            except AdvisoryLockLostError as exc:
                raise HTTPServiceUnavailableException(detail=_LOCK_UNAVAILABLE) from exc

    async def _submit_once(
        self,
        lock: AdvisoryLockHandle,
        executor_token: str,
        target: ExecutorTarget,
        argv: list[str],
    ) -> str:
        """Submit a token's step unless its receipt or a queued job already has it.

        :param lock: The token's submission lock, checked just before the dispatch.
        :param executor_token: The token the record function stored on the receipt.
        :param target: The executor-side target.
        :param argv: The command line, or ``["bash", "-c", body]`` for a whole script.
        :return: The submission id, the Tasks history id as a string.
        :raises AdvisoryLockLostError: When the lock was lost before the dispatch.
        """
        receipt = await self._receipt(executor_token)
        if receipt.submission_id is not None:
            return receipt.submission_id
        task_history_id = await self._scratch.dispatch(
            self._tasks_api,
            self._request,
            target.identifier,
            executor_token,
            lambda: render_script(argv, timeout_s=self._timeout_s, secret=self._secret),
            confirm=lock.verify,
        )
        submission_id = str(task_history_id)
        receipt.submission_id = submission_id
        receipt.task_history_id = submission_id
        receipt.submitted_at = utc_now()
        self._session.add(receipt)
        await self._session.commit()
        return submission_id

    async def observe(self, submission_id: str) -> ExecutorObservation:
        """Read a submission's Tasks history and map its status to a typed result.

        In flight reads with no result, a success reads OK, any other terminal status
        reads FAILED with the Tasks service's bounded reason, and a vanished history
        reads ``gone`` with an unknown result. Expired scripts are swept first
        (:meth:`ScriptScratch.sweep`).

        :param submission_id: The submission, the Tasks history id.
        :return: The submission's transport facts and typed result.
        :raises HTTPBadGatewayException: When the answer has no string ``status``, or
            a ``failure_reason`` that is neither a string nor ``None``.
        """
        task_history_id = int(submission_id)
        await self._scratch.sweep()
        try:
            payload = as_json_object(
                await self._tasks_api.get(f"/history/{submission_id}")
            )
        except HTTPNotFoundException, HTTPGoneException:
            return ExecutorObservation(
                submission_id=submission_id,
                task_history_id=task_history_id,
                completed_at=utc_now(),
                gone=True,
                result=StepResult.redacted(
                    StepResultKind.UNKNOWN,
                    f"task history {task_history_id} no longer exists",
                ),
            )
        status = payload.get("status")
        if not isinstance(status, str):
            raise HTTPBadGatewayException(
                detail=f"Task history {task_history_id} has no status"
            )
        if status in _IN_FLIGHT_STATUS_VALUES:
            return ExecutorObservation(
                submission_id=submission_id, task_history_id=task_history_id
            )
        if status == TaskHistoryStatusEnum.SUCCESS.value:
            result = StepResult(kind=StepResultKind.OK)
        else:
            failure_reason = payload.get("failure_reason")
            if failure_reason is not None and not isinstance(failure_reason, str):
                raise HTTPBadGatewayException(
                    detail=f"Task history {task_history_id} has a non-string "
                    "failure_reason"
                )
            result = StepResult.redacted(
                StepResultKind.FAILED, failure_reason or f"ended {status}"
            )
        return ExecutorObservation(
            submission_id=submission_id,
            task_history_id=task_history_id,
            completed_at=utc_now(),
            result=result,
        )

    async def read_logs(self, submission_id: str) -> dict[str, dict[str, str]]:
        """Read a finished submission's logs, keeping the script's own stdout whole.

        :param submission_id: The submission, the Tasks history id.
        :return: The logs by step and stream; :func:`step_stdout` picks the stdout.
        """
        return await read_step_logs(
            self._tasks_api, int(submission_id), keep_whole=frozenset({STDOUT_STREAM})
        )

    async def cancel(self, submission_id: str) -> CancelEvidence:
        """Ask the Tasks API to stop a submission and report terminal evidence.

        A stop of a vanished or terminal history reports terminal; a still-running one
        reports not yet terminal, since the stop is asynchronous.

        :param submission_id: The submission, the Tasks history id.
        :return: Whether the history is terminal, with a bounded account.
        """
        try:
            await self._tasks_api.post(f"/history/{submission_id}/stop/")
            payload = await self._tasks_api.get(f"/history/{submission_id}")
        except HTTPNotFoundException, HTTPGoneException:
            return CancelEvidence(
                terminal=True, detail=f"task history {submission_id} no longer exists"
            )
        status = as_json_object(payload).get("status")
        if not isinstance(status, str):
            return CancelEvidence(
                terminal=False,
                detail=f"stop requested for task history {submission_id}",
            )
        return CancelEvidence(
            terminal=status not in _IN_FLIGHT_STATUS_VALUES,
            detail=f"stop requested; task history {submission_id} is {status}",
        )

    async def cleanup_submission(self, submission_id: str) -> None:
        """Remove the script of an observed-terminal submission from this scratch.

        The receipt that recorded the submission names its script. A submission with
        no receipt, or whose script is not in this runner's scratch directory, leaves
        nothing to remove.

        :param submission_id: The submission, the Tasks history id.
        """
        receipt = (
            await self._session.exec(
                select(OmDispatchReceipt).where(
                    OmDispatchReceipt.submission_id == submission_id
                )
            )
        ).first()
        if receipt is not None:
            self._scratch.cleanup(receipt.executor_token)

    def workload_identity(self) -> str:
        """Return the identity jobs submitted through this runner run as.

        :return: The app's artifact type and the ``exec-artifact`` task.
        """
        return f"{self._scratch.artifact_type}/{EXEC_ARTIFACT_TASK}"

    async def _receipt(self, executor_token: str) -> OmDispatchReceipt:
        """Return the dispatch receipt as stored now, over one the session has loaded.

        :param executor_token: The token the receipt is keyed on.
        :return: The receipt row.
        :raises sqlalchemy.exc.NoResultFound: When no receipt carries the token.
        """
        return (
            await self._session.exec(
                select(OmDispatchReceipt)
                .where(OmDispatchReceipt.executor_token == executor_token)
                .execution_options(populate_existing=True)
            )
        ).one()
