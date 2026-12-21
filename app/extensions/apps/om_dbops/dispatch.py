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

"""Serve one run's step script to ``exec-artifact`` and dispatch it.

The ``exec-artifact`` system task downloads its script as a Nomad artifact rather
than a dispatch payload, so the script has to exist as a real file at a real URL
before dispatch. This module writes it into a ``0700`` scratch directory, each
file ``0600``, and removes it once the dispatch is terminal: the script carries
the credentials its step authenticates with and sets, so it must not outlive the
run that needs it.

Unlike ``om_bootstrap``, which provisions MongoDB and needs root for every step,
these steps are plain client calls to a running mongod, so they run under the
unprivileged :data:`INTERPRETER` rather than ``sudo``. The ``createUser`` and
``dropUser`` file serving here parallels ``om_bootstrap``'s; the service-user runs
serve theirs through the shared
:class:`~app.extensions.apps.shared.om.exec_artifact.ScriptScratch`, in the same
directory and under the same artifact type. A service-user script is removed once
its run is observed terminal (:func:`cleanup_service_user_script`), and every
service-user dispatch first sweeps away the scripts whose download URL has expired.
A repeated service-user dispatch adopts the job an earlier attempt left queued
rather than starting a second.
Dispatch is fire-and-forget: it returns once the Tasks API accepts the job, and the
run's outcome is read later through :mod:`~app.extensions.apps.om_dbops.executor`.
"""

import asyncio
import hashlib
import os
from pathlib import Path
from tempfile import gettempdir
from uuid import UUID

from fastapi import Request

from app.core.requests import RemoteAPI
from app.extensions.apps.framework.script_helpers import (
    build_artifact_download_url,
    post_task_execution,
)
from app.extensions.apps.shared.om.exec_artifact import ScriptScratch
from app.extensions.snippets.models.snippet import SnippetExecutionMeta

__all__ = [
    "ARTIFACT_TYPE",
    "EXEC_ARTIFACT_TASK",
    "INTERPRETER",
    "SERVICE_USER_SCRATCH",
    "STEP_SCRIPTS_DIR_NAME",
    "cleanup_run_script",
    "cleanup_service_user_script",
    "dispatch_create_user",
    "dispatch_service_user",
    "run_script_filename",
    "step_scripts_dir",
]

#: The pre-seeded system task that downloads a script artifact and runs it.
EXEC_ARTIFACT_TASK = "exec-artifact"
#: The interpreter ``exec-artifact`` invokes the script with. Plain ``bash``, not
#: ``sudo bash``: the ``createUser`` step is an unprivileged client call to a
#: running mongod, so it needs no elevation.
INTERPRETER = "bash"
#: The ``artifact_base_dirs`` discriminator ``om_dbops`` registers
#: :func:`step_scripts_dir` under -- see ``app.py``.
ARTIFACT_TYPE = "om_dbops_step"
#: The scratch directory's name under the system temp directory.
STEP_SCRIPTS_DIR_NAME = "extensions-om-dbops-steps"
#: The scratch the service-user runs serve their scripts from: the directory and
#: artifact type :func:`step_scripts_dir` serves, each script named by its run.
SERVICE_USER_SCRATCH = ScriptScratch(
    artifact_type=ARTIFACT_TYPE,
    dir_name=STEP_SCRIPTS_DIR_NAME,
    interpreter=INTERPRETER,
)


def step_scripts_dir() -> Path:
    """Return the scratch directory run scripts are written to, creating it if needed.

    A fixed path under the system temp directory, declared once at import time as
    the thunk ``artifact_base_dirs`` resolves on every download, so it must be the
    same directory every call. Re-applied ``0700`` on every call tightens a
    directory an older build may have left with looser permissions, since the
    scripts in it carry per-dispatch credentials.

    :return: The scratch directory, created if it did not already exist.
    """
    directory = Path(gettempdir()) / STEP_SCRIPTS_DIR_NAME
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    return directory


def run_script_filename(run_id: UUID) -> str:
    """Name the script file for one run.

    One run is one ``createUser`` attempt, so the name is the run id: a re-sent
    trigger for the same run overwrites its script rather than accumulating one
    file per request.

    :param run_id: The run the script belongs to.
    :return: The script's filename within :func:`step_scripts_dir`.
    """
    return f"{run_id}.sh"


def _write_private(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path``, readable and writable by this process's user only.

    ``os.open`` with mode ``0600`` rather than :meth:`Path.write_text`, so the file
    is never briefly world-readable under the process umask, and ``fchmod`` tightens
    a file an earlier attempt of the same run may have left behind.

    :param path: The file to write.
    :param data: Its full content.
    """
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1
            handle.write(data)
    finally:
        if fd != -1:
            os.close(fd)


async def _write_run_script(run_id: UUID, script: str) -> tuple[str, str]:
    """Write a run's script into the scratch directory, off the event loop.

    :param run_id: The run the script belongs to.
    :param script: The script's full text.
    :return: The written file's name and its MD5 digest, which
        :class:`~app.extensions.snippets.models.snippet.SnippetExecutionMeta` needs
        to verify the download on the executor side.
    """
    filename = run_script_filename(run_id)
    data = script.encode("utf-8")
    path = step_scripts_dir() / filename
    await asyncio.to_thread(_write_private, path, data)
    digest = hashlib.md5(data, usedforsecurity=False).hexdigest()
    return filename, digest


def cleanup_run_script(run_id: UUID) -> None:
    """Remove a run's script once its dispatch is terminal, best-effort.

    A script that fails to delete is a few stray bytes in a ``0700`` scratch
    directory, not a run that should fail because its cleanup did.

    :param run_id: The run whose script to remove.
    """
    (step_scripts_dir() / run_script_filename(run_id)).unlink(missing_ok=True)


async def dispatch_create_user(
    tasks_api: RemoteAPI,
    request: Request | None,
    *,
    run_id: UUID,
    target_host: str,
    script: str,
) -> int:
    """Serve a run's ``createUser`` script and dispatch it to ``target_host``.

    Writes the script, asks the Tasks API to run it through ``exec-artifact`` on the
    target member, and returns the backing Tasks history id. Does not wait for the
    run to finish. Any failure after the script is written removes it before
    re-raising, so no executor downloads a credential-bearing script that will never
    run.

    :param tasks_api: The Tasks API client, authenticated by the caller.
    :param request: The current request, whose host builds the artifact download
        URL, or ``None`` to fall back to the configured base URL.
    :param run_id: The run being dispatched.
    :param target_host: The member the script runs on, as the executor names it.
    :param script: The script's full text, from
        :func:`~app.extensions.apps.om_dbops.create_user.build_create_user_script`.
    :return: The dispatched job's Tasks history id.
    :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
        history id.
    """
    filename, digest = await _write_run_script(run_id, script)
    try:
        snippet_source = build_artifact_download_url(
            request, artifact_type=ARTIFACT_TYPE, filename=filename, md5_digest=digest
        )
        meta = SnippetExecutionMeta(
            target=target_host,
            interpreter=INTERPRETER,
            snippet_source=snippet_source,
            snippet_filename=filename,
            md5_checksum=digest,
        )
        task_id = await post_task_execution(tasks_api, EXEC_ARTIFACT_TASK, meta)
    except Exception:
        cleanup_run_script(run_id)
        raise
    if task_id is None:
        cleanup_run_script(run_id)
        raise RuntimeError("Tasks API did not return a task history id")
    return task_id


async def dispatch_service_user(
    tasks_api: RemoteAPI,
    request: Request | None,
    *,
    run_id: UUID,
    target_host: str,
    script: str,
) -> int:
    """Serve a service-user run's script and dispatch it to ``target_host``.

    Sweeps :data:`SERVICE_USER_SCRATCH` of expired scripts, then runs the script,
    named by the run, through ``exec-artifact`` on the target member once
    (:meth:`~app.extensions.apps.shared.om.exec_artifact.ScriptScratch.dispatch`): a
    job an earlier attempt for the run left queued is adopted, a dispatch refused
    because the member is not connected removes the script, and any other failed
    dispatch leaves it for the sweep, since that job may still download it.

    :param tasks_api: The Tasks API client, authenticated by the caller.
    :param request: The current request, whose host builds the artifact download
        URL, or ``None`` to fall back to the configured base URL.
    :param run_id: The run being dispatched.
    :param target_host: The member the script runs on, as the executor names it.
    :param script: The script's full text.
    :return: The job's Tasks history id.
    :raises HTTPBadGatewayException: When the history lookup answers out of
        contract.
    :raises HTTPException: Propagated from the Tasks API when it refuses the lookup
        or the dispatch.
    :raises RuntimeError: When the Tasks API accepts the dispatch but returns no
        history id.
    """
    await SERVICE_USER_SCRATCH.sweep()
    return await SERVICE_USER_SCRATCH.dispatch(
        tasks_api, request, target_host, str(run_id), lambda: script
    )


def cleanup_service_user_script(run_id: UUID) -> None:
    """Remove a service-user run's script; a run that has none is left as it is.

    Only the name :func:`dispatch_service_user` writes is removed, so a ``createUser``
    or ``dropUser`` run's script, named by :func:`run_script_filename`, is untouched.

    :param run_id: The run whose script to remove.
    """
    SERVICE_USER_SCRATCH.cleanup(str(run_id))
