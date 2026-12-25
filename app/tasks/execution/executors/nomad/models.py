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

"""Provide task execution management for Nomad jobs."""

import asyncio
import codecs
import io
import json
import logging
import tarfile
import threading
import time
from base64 import b64decode
from binascii import b2a_base64
from collections import defaultdict
from collections.abc import AsyncGenerator, Awaitable, Callable, Collection
from contextlib import aclosing, asynccontextmanager
from datetime import datetime, timedelta, UTC
from enum import StrEnum
from functools import cached_property, partial
from itertools import product
from pathlib import Path
from types import TracebackType
from typing import Any, cast, ClassVar, NamedTuple, Self, TypeVar

import requests
from aiohttp import (
    ClientError,
    ClientResponseError,
    ClientTimeout,
    ContentTypeError,
)
from fastapi import status
from nomad import Nomad
from nomad.api.exceptions import BaseNomadException, URLNotFoundNomadException
from pydantic import PrivateAttr
from sqlalchemy_celery_beat.models import Period
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.celery.models import IntervalSchedule
from app.core.requests import BaseRemoteAPI, StoredCredentialHeaderMixin
from app.core.settings_override.registry import (
    hot_field,
    InheritedMarkers,
    not_overridable_field,
    ReloadClassification,
    REMOTE_API_TLS_MARKERS,
)
from app.core.utils import (
    make_datetime_utc,
    slugify,
    sort_dict,
    utc_now,
)
from app.core.utils.fields import (
    AuthCredentialSecretStr,
    AuthSchemeStr,
    PRESERVE_CREDENTIALS_CONTEXT,
    strip_credential_url_userinfo,
)
from app.core.utils.pydantic import field_with_metadata
from app.tasks.anonymizer import anonymize_text
from app.tasks.anonymizer.entities import PIIEntity
from app.tasks.crud import TaskHistoryLogStateManager, TaskHistoryManager
from app.tasks.execution.exceptions import TaskNotStartedInExecutorError
from app.tasks.execution.executors.nomad.constants import ALLOCATION_LOST_AFTER
from app.tasks.execution.executors.nomad.exceptions import (
    AllocationNotFoundError,
    JobNotFoundError,
    NomadRequestError,
)
from app.tasks.execution.executors.nomad.log_follow import (
    LogCatchUpError,
    LogFileStarts,
    LogFollowRegistry,
    LogSink,
    SharedLogFollow,
    SUBSCRIBER_BACKLOG,
)
from app.tasks.execution.executors.nomad.steps import (
    ALREADY_STARTED_EXIT_CODE,
    CLAIM_FAILED_EXIT_CODE,
    LAUNCH_CHECK_EXIT_CODE,
    LOG_CAPTURE_HOLD_DEFAULT_SECONDS,
    NomadStep,
)
from app.tasks.execution.models import BaseExecutor, TerminalRunHook
from app.tasks.execution.utils import gzip_compress, minify_file_content
from app.tasks.logs.line_split import split_complete_lines, WithheldLineBuffer
from app.tasks.logs.log_reader import decompress_legacy_logs
from app.tasks.logs.log_writer import (
    backfill_legacy_logs,
    TaskHistoryLogWriter,
)
from app.tasks.models import (
    ExecutionEvent,
    ExecutorHostState,
    FileMetadata,
    LogCaptureStatusEnum,
    Task,
    TaskHistory,
    TaskHistoryStatusEnum,
    TaskLog,
    TaskLogType,
)

logger = logging.getLogger(__name__)

_ONE_MEBIBYTE = 1024 * 1024
#: Fixed mode for directory members in streamed allocation archives. Allocation
#: modes are not preserved.
_ARCHIVE_DIRECTORY_MODE = 0o755
NOMAD_DEAD_JOB_STATUS = "dead"
NOMAD_DEAD_TASK_STATE = "dead"
NOMAD_RUNNING_TASK_STATE = "running"
_CAPTURE_HOLD_RELEASE_SIGNAL = "SIGTERM"
# The hold is a poststop step, so it stays ``pending`` for a sub-second after
# Nomad kills the payload, and a signal delivered then is dropped. These bound
# that start window and are deliberately not operator-settable: a budget that
# could reach zero would silently forfeit the release, leaving the allocation
# held until its own deadline.
_CAPTURE_HOLD_RELEASE_MAX_ATTEMPTS = 5
_CAPTURE_HOLD_RELEASE_INTERVAL_SECONDS = 0.5
#: The Nomad task driver every PMM Extensions payload runs under. Named once because the
#: dispatch filter and the reporting in ``get_host_states`` must agree on it: if they
#: drift, a host is reported healthy and jobs still refuse to place on it.
RAW_EXEC_DRIVER = "raw_exec"
#: Nomad's own word for a client it currently has contact with.
NODE_STATUS_READY = "ready"
# Internal states returned by :meth:`NomadExecutor._consume_nomad_log_stream` (not Nomad task states).
_NOMAD_LOG_STREAM_SOCK_TIMEOUT = "nomad-log-stream-sock-timeout"
_NOMAD_LOG_STREAM_CLIENT_ERROR = "nomad-log-stream-client-error"
_NOMAD_LOG_STREAM_MISPLACED = "nomad-log-stream-misplaced"
_NOMAD_FRAME_DECODER = json.JSONDecoder()
#: The decoder error for a string the end of the buffer cut off, wherever it began.
_UNTERMINATED_STRING_ERROR = "Unterminated string starting at"
#: The decoder error for a ``\uXXXX`` escape that is incomplete or malformed.
_UNICODE_ESCAPE_ERROR = "Invalid \\uXXXX escape"
#: The most characters of a ``\uXXXX`` escape that can follow the error's
#: position: the ``u`` and its four hex digits.
_UNICODE_ESCAPE_TAIL = 5
#: Raw bytes one catch-up request reads before closing its response, which
#: bounds what a catch-up holds in memory at once.
_CATCH_UP_CHUNK_BYTES = _ONE_MEBIBYTE
#: Seconds a catch-up read waits for a pooled connection, as the short-call
#: session's own default does.
_CATCH_UP_CONNECT_TIMEOUT = 5
#: Times in a row Nomad may delete a rotated file under one read before the
#: read stops trying to place itself.
_LOG_SHIFT_MAX_CHANGES = 3

_ANONYMIZED_STEPS: frozenset[NomadStep] = NomadStep.anonymized()

_T = TypeVar("_T")


class StepLogDelta(NamedTuple):
    """Carry one fetched log delta and the advanced cursor metadata.

    :param text: The anonymized text fetched this cycle.
    :param nomad_offset: The advanced raw-byte Nomad cursor for the next fetch.
    :param producer_offset: The advanced post-anonymization byte cursor.
    :param withheld_bytes: Raw-byte count withheld this cycle.
    :param fetch_failed: Whether the underlying Nomad stream fetch failed.
    """

    text: str
    nomad_offset: int
    producer_offset: int
    withheld_bytes: int
    fetch_failed: bool


def _should_anonymize(step: str, anonymize_entities: set[PIIEntity] | None) -> bool:
    """Return whether ``step`` output should be anonymized for the given entities.

    :param step: The Nomad task name within the allocation.
    :param anonymize_entities: The requested PII entities, or ``None``.
    :return: ``True`` when the step is anonymized and entities were requested.
    """
    return step in _ANONYMIZED_STEPS and bool(anonymize_entities)


def _is_truncated_frame(error: json.JSONDecodeError, text: str) -> bool:
    """Return whether a decode failure is only the buffer ending mid-frame.

    A frame cut short fails at the very end of the text, inside a string that
    runs to the end of it, or on a ``uXXXX`` unicode escape the end of the text
    cuts off, which the decoder reports at the escape rather than at the end.
    Any other failure means the bytes can never become a valid frame, however
    many more arrive. A malformed escape near the end is carried over too, and
    fails as one once the next chunk extends the text past it.

    :param error: The error raised while decoding a frame off ``text``.
    :param text: The decoded buffer the frame was read from.
    :return: ``True`` when more bytes could still complete the frame.
    """
    return (
        error.pos == len(text)
        or error.msg == _UNTERMINATED_STRING_ERROR
        or (
            error.msg == _UNICODE_ESCAPE_ERROR
            and len(text) - error.pos <= _UNICODE_ESCAPE_TAIL
        )
    )


def _split_nomad_frames(buffer: bytes) -> tuple[list[dict[str, Any]], bytes]:
    """Split the complete JSON frames off the front of a log-follow buffer.

    Nomad writes one JSON object per frame, but a proxy between it and this
    client may forward several frames in one HTTP chunk, a heartbeat glued to
    the next data frame included, or one frame across several chunks. Frames are
    therefore read off the accumulated bytes one by one until only an
    incomplete frame, or nothing, is left.

    A chunk can also end inside a multi-byte character; those trailing bytes
    are carried over undecoded until the next chunk completes them. A frame
    that no further bytes could make valid raises instead of being carried
    over, so malformed input is surfaced rather than buffered forever.

    :param buffer: The bytes received and not yet parsed, oldest first.
    :return: The complete frames in arrival order, and the unparsed tail to
        prepend to the next chunk.
    :raises UnicodeDecodeError: If the bytes are not UTF-8 at all, as opposed
        to merely ending mid-character.
    :raises json.JSONDecodeError: If a frame is malformed, as opposed to merely
        cut off by the end of the buffer.
    """
    try:
        text = buffer.decode()
        undecoded = b""
    except UnicodeDecodeError as error:
        if error.reason != "unexpected end of data":
            raise
        text = buffer[: error.start].decode()
        undecoded = buffer[error.start :]
    frames: list[dict[str, Any]] = []
    index = 0
    while True:
        while index < len(text) and text[index].isspace():
            index += 1
        if index == len(text):
            break
        try:
            frame, index = _NOMAD_FRAME_DECODER.raw_decode(text, index)
        except json.JSONDecodeError as error:
            if _is_truncated_frame(error, text):
                break
            raise
        frames.append(frame)
    return frames, text[index:].encode() + undecoded


def _decode_and_anonymize(raw: bytes, anonymize_entities: set[PIIEntity] | None) -> str:
    """Decode raw log bytes as UTF-8 and redact PII when entities are requested.

    :param raw: The raw (pre-anonymization) log bytes.
    :param anonymize_entities: PII entities to redact, or ``None`` to skip
        anonymization.
    :return: The decoded text, anonymized when entities were requested.
    """
    text = raw.decode("utf-8", errors="replace")
    if anonymize_entities and text:
        text = anonymize_text(text, anonymize_entities)
    return text


def _warn_forced_flush(
    alloc_id: str, step: str, log_type: TaskLogType, ceiling: int, consequence: str
) -> None:
    """Warn that anonymization flushed an un-terminated line at the ceiling.

    :param alloc_id: The Nomad allocation identifier.
    :param step: The Nomad task name within the allocation.
    :param log_type: The log stream type (stdout or stderr).
    :param ceiling: The configured withheld-bytes ceiling that was exceeded.
    :param consequence: What advancing past the flushed tail unblocks.
    """
    logger.warning(
        "Forced anonymization flush of un-terminated log line "
        "alloc_id=%s step=%s log_type=%s withheld_ceiling=%s; "
        "accepting a redaction-boundary leak so %s",
        alloc_id,
        step,
        log_type,
        ceiling,
        consequence,
    )


def _warn_unplaced_log_read(
    alloc_id: str, step: str, log_type: TaskLogType, offset: int, files: LogFileStarts
) -> None:
    """Warn, once per follow, that its reads after a rotation go untranslated.

    A follow that started inside a file meets this on every catch-up and
    reconnect once its log has rotated, whether or not Nomad deleted
    anything, so later occurrences are logged at debug level.

    :param alloc_id: The Nomad allocation identifier.
    :param step: The Nomad task name within the allocation.
    :param log_type: The log stream type (stdout or stderr).
    :param offset: The cumulative raw offset the read starts at.
    :param files: The file starts the follow's producer recorded.
    """
    level = logging.DEBUG if files.unplaced_reported else logging.WARNING
    files.unplaced_reported = True
    logger.log(
        level,
        "Nomad log read cannot be placed at offset=%s alloc_id=%s step=%s "
        "log_type=%s; the follow never saw where Nomad's oldest retained file "
        "starts, so the offset is used as it is",
        offset,
        alloc_id,
        step,
        log_type,
    )


class LiveRelease(NamedTuple):
    """Carry what one live log frame released for the viewer.

    :param text: The decoded text, anonymized when the step is, or ``None``
        when the frame completed no line yet.
    :param offset: The raw offset the text ends at, rolled back over any
        withheld remainder.
    :param forced: Whether the withheld-bytes ceiling forced an unfinished
        line out with the text.
    """

    text: str | None
    offset: int
    forced: bool


class _LogFrame(NamedTuple):
    """Carry one data frame of a ``follow=false`` log read.

    :param file: The file the data came from, or ``None`` when Nomad named none.
    :param data: The frame's raw bytes.
    """

    file: str | None
    data: bytes


def _nomad_event_body_text(ev: dict) -> str:
    raw = ev.get("DisplayMessage") or ev.get("Message") or ev.get("Description") or ""
    if isinstance(raw, str):
        return raw.strip()
    return str(raw).strip() if raw else ""


def _nomad_event_exit_code(ev: dict) -> Any:
    exit_code = ev.get("ExitCode")
    details = ev.get("Details")
    if exit_code is None and isinstance(details, dict):
        return details.get("exit_code", details.get("ExitCode"))
    return exit_code


_STALE_SKIP_TASK_NAME = NomadStep.CHECK_STALENESS
_STALE_SKIP_EXIT_CODE = 75
_LAUNCH_CHECK_TASK_NAME = NomadStep.CHECK_LAUNCHABLE

# Statuses a RUNNING row may reach on the allocation status alone, when the
# allocation carries no task states to corroborate it. SUCCESS is excluded: an
# allocation that started no task produced no output and no exit code, so
# reporting a successful run off ``complete`` would both mislead operators and
# release any chained task waiting on this one. A dead job cannot leave the row
# RUNNING either, so anything outside this set resolves to LOST there.
_DEAD_END_ALLOC_STATUSES = frozenset(
    {
        TaskHistoryStatusEnum.FAILED,
        TaskHistoryStatusEnum.LOST,
        TaskHistoryStatusEnum.STOPPED,
    }
)


def _alloc_task_states(alloc: dict[str, Any]) -> dict[str, Any]:
    """Return an allocation's Nomad task states as a mapping.

    An allocation that has not started any task carries no ``TaskStates`` at
    all, the shape a reschedule chain produces once the client running the
    original allocation goes away, so the read degrades to an empty mapping
    instead of raising. Anything present but not a mapping is upstream shape
    drift rather than a task that never started, so it is logged before
    degrading the same way: raising here aborts the very sync, stop and log
    paths this guard exists to keep alive.

    :param alloc: The allocation details from Nomad.
    :return: The allocation's task states, empty when absent or malformed.
    """
    task_states = alloc.get("TaskStates")
    if task_states is not None and not isinstance(task_states, dict):
        logger.warning(
            "Allocation %s reports non-mapping task states: %r",
            alloc.get("ID"),
            task_states,
        )
        return {}
    return task_states or {}


def _is_job_over(job: dict[str, Any], alloc: dict[str, Any]) -> bool:
    """Return whether nothing will advance a run's job any more.

    A stopped job whose allocation ended is over even while Nomad does not call it
    ``dead``: the timer evaluation of an outage keeps it ``pending`` for days.

    :param job: The Nomad job dict backing the allocation.
    :param alloc: The allocation details from Nomad.
    :return: ``True`` when the job is dead, or stopped with its allocation ended.
    """
    return job["Status"] == NOMAD_DEAD_JOB_STATUS or (
        bool(job.get("Stop")) and alloc.get("ClientStatus") in _ENDED_ALLOC_STATUSES
    )


def _unknown_since(alloc: dict[str, Any]) -> datetime | None:
    """Return when Nomad last lost contact with an allocation's host.

    The newest ``unknown`` entry of ``AllocStates`` says so. ``ModifyTime`` stands in
    when there is none, as it moves whenever anything about the allocation changes.

    :param alloc: The allocation details from Nomad.
    :return: The time in UTC, or ``None`` when the allocation does not say.
    """
    for state in reversed(alloc.get("AllocStates") or []):
        if state.get("Value") == NomadAllocStatusEnum.UNKNOWN:
            try:
                return make_datetime_utc(datetime.fromisoformat(state["Time"]))
            except KeyError, TypeError, ValueError:
                logger.warning("Unreadable allocation state time: %r", state)
                break
    modify_time = alloc.get("ModifyTime")
    return NomadExecutor.timestamp_to_datetime(modify_time) if modify_time else None


def _evaluations_by_id(evaluations: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Key a job's evaluations by id, dropping any Nomad returned without one.

    :param evaluations: The job's evaluations as Nomad returned them.
    :return: The evaluations keyed by their ``ID``.
    """
    return {
        evaluation["ID"]: evaluation
        for evaluation in evaluations
        if evaluation.get("ID")
    }


def _alloc_step_state(alloc: dict[str, Any], step: str) -> dict[str, Any]:
    """Return one step's Nomad task state, or an empty dict when unavailable.

    A rescheduled allocation may no longer carry a given step, and a malformed
    state is treated the same way :func:`_alloc_task_states` treats a malformed
    container.

    :param alloc: The allocation details from Nomad.
    :param step: The Nomad task (step) name to look up.
    :return: The step's task state, empty when absent or malformed.
    """
    state = _alloc_task_states(alloc).get(step)
    if state is not None and not isinstance(state, dict):
        logger.warning(
            "Allocation %s reports a non-mapping task state for step %r: %r",
            alloc.get("ID"),
            step,
            state,
        )
        return {}
    return state or {}


def _alloc_step_sort_key(alloc: dict[str, Any], step: str) -> tuple[Any, Any, str]:
    """Return the ordering key for one step within an allocation's task states.

    :param alloc: The allocation details from Nomad.
    :param step: The Nomad task (step) name to key.
    :return: The step's start time, finish time and name, with ``"9"`` standing
        in for an absent timestamp so an unstarted step sorts last.
    """
    state = _alloc_step_state(alloc, step)
    return state.get("StartedAt") or "9", state.get("FinishedAt") or "9", step


def _capture_hold_step_state(alloc: dict[str, Any]) -> str | None:
    """Return the log-capture-hold step's Nomad state, or ``None`` when unreadable.

    Answers "may the hold be signalled", not "does the allocation have one":
    ``None`` covers both a step that is absent and one whose state is missing or
    malformed, and neither is safe to signal. Use a membership test against the
    task states to decide *presence*.

    :param alloc: The allocation details from Nomad.
    :return: The hold step's ``State``, or ``None`` when it cannot be read.
    """
    if NomadStep.LOG_CAPTURE_HOLD not in _alloc_task_states(alloc):
        return None
    return _alloc_step_state(alloc, NomadStep.LOG_CAPTURE_HOLD).get("State")


def _detect_capture_hold_ready(alloc: dict[str, Any]) -> bool:
    """Return ``True`` when every producing step is done and a hold is present.

    This is the signal that the full producer set has stopped writing, which is
    what makes "drained to EOF" knowable and the hold safe to release. It is
    deliberately *not* the same question as whether the task history is
    terminal: an allocation can be terminal by job status while a main task
    still sits at ``pending``, and releasing there would signal the hold before
    the producers finished, re-opening the race the hold exists to close.

    :param alloc: The allocation details from Nomad.
    :return: ``True`` when a hold step is present and every non-hold step
        reports ``dead``; ``False`` otherwise.
    """
    task_states = _alloc_task_states(alloc)
    if NomadStep.LOG_CAPTURE_HOLD not in task_states:
        return False
    producing_steps = [step for step in task_states if NomadStep.is_persistable(step)]
    return bool(producing_steps) and all(
        _alloc_step_state(alloc, step).get("State") == NOMAD_DEAD_TASK_STATE
        for step in producing_steps
    )


def _status_from_step_states(alloc: dict[str, Any]) -> TaskHistoryStatusEnum:
    """Return the task status implied by the non-hold steps' own outcomes.

    Derived per-step rather than from ``ClientStatus`` because the allocation is
    still ``running`` while the hold holds it — the client status cannot yet
    report the payload's outcome. The hold's own exit is excluded so a failed
    hold cannot re-label a task whose work succeeded.

    :param alloc: The allocation details from Nomad.
    :return: ``FAILED`` when any non-hold step reports a failure; ``SUCCESS``
        otherwise.
    """
    task_states = _alloc_task_states(alloc)
    failed = any(
        _alloc_step_state(alloc, step).get("Failed")
        for step in task_states
        if NomadStep.is_persistable(step)
    )
    return TaskHistoryStatusEnum.FAILED if failed else TaskHistoryStatusEnum.SUCCESS


def _detect_step_sentinel(
    task_states: dict[str, Any] | None, *, task_name: str, exit_code: int
) -> bool:
    """Return whether one prestart task terminated with its sentinel exit code.

    Walk the Nomad ``TaskStates`` dict produced by an allocation sync and look
    for a ``Terminated`` event on ``task_name`` whose exit code matches. Shape
    drift across Nomad API responses is tolerated — missing keys or unexpected
    types simply short circuit to ``False``.

    Each caller reads only its own step's state, so which sentinel fired is
    decided per step rather than by the order Nomad happened to run them in.

    :param task_states: The ``TaskStates`` object from a Nomad allocation.
    :param task_name: The Nomad task whose termination carries the sentinel.
    :param exit_code: The sentinel exit code that step aborts with.
    :return: ``True`` when that step terminated with that code.
    """
    if not isinstance(task_states, dict):
        return False
    state = task_states.get(task_name)
    if not isinstance(state, dict):
        return False
    events = state.get("Events")
    if not isinstance(events, list):
        return False
    for event in events:
        if not isinstance(event, dict):
            continue
        if event.get("Type") != "Terminated":
            continue
        event_exit_code = _nomad_event_exit_code(event)
        try:
            if int(event_exit_code) == exit_code:
                return True
        except TypeError, ValueError:
            continue
    return False


def _detect_stale_skip(task_states: dict[str, Any] | None) -> bool:
    """Return ``True`` when the ``check-staleness`` prestart task exited 75.

    :param task_states: The ``TaskStates`` object from a Nomad allocation.
    :return: ``True`` when the allocation aborted because of the staleness
        preamble; ``False`` otherwise.
    """
    return _detect_step_sentinel(
        task_states,
        task_name=_STALE_SKIP_TASK_NAME,
        exit_code=_STALE_SKIP_EXIT_CODE,
    )


def _detect_unlaunchable(task_states: dict[str, Any] | None) -> bool:
    """Return ``True`` when the ``check-launchable`` prestart task aborted.

    An allocation from a job registered before that step existed carries no
    such task state and resolves ``False``, so in-flight runs are unaffected.

    :param task_states: The ``TaskStates`` object from a Nomad allocation.
    :return: ``True`` when the node could not resolve the launch command chain;
        ``False`` otherwise.
    """
    return _detect_step_sentinel(
        task_states,
        task_name=_LAUNCH_CHECK_TASK_NAME,
        exit_code=LAUNCH_CHECK_EXIT_CODE,
    )


def _detect_start_check_exit(alloc: dict[str, Any], exit_code: int) -> bool:
    """Return whether the check that only one allocation starts the run aborted it.

    :param alloc: The allocation details from Nomad.
    :param exit_code: The sentinel exit code to look for.
    :return: ``True`` when a step that checks aborted with that code. ``prepare-env``
        checks too, and whichever is first makes Nomad kill the other.
    """
    return any(
        _detect_step_sentinel(
            _alloc_task_states(alloc), task_name=step, exit_code=exit_code
        )
        for step in (NomadStep.CHECK_STALENESS, NomadStep.PREPARE_ENV)
    )


def _has_ended_by_itself(step_state: dict[str, Any]) -> bool:
    """Return whether a step ended before Nomad came to stop it.

    A step that Nomad kills is not marked failed, so its state alone looks like that
    of a step that ended well.

    :param step_state: The step's entry in the allocation's ``TaskStates``.
    :return: ``True`` when Nomad recorded its end and never set out to kill it.
    """
    recorded = step_state.get("Events")
    if not isinstance(recorded, list):
        return False
    events = [event.get("Type") for event in recorded if isinstance(event, dict)]
    return "Terminated" in events and "Killing" not in events


def _lost_if_replaced[StatusT: TaskHistoryStatusEnum | None](
    status: StatusT, alloc: dict[str, Any]
) -> StatusT | TaskHistoryStatusEnum:
    """Return a run's status, with no unproven success of a replaced allocation.

    Nomad stops an allocation either with its job, whose run is then ``STOPPED`` and
    not a success, or to replace it. A replaced run of a job that runs share is ``LOST``
    even when the replacement succeeds.

    :param status: The status the run has otherwise.
    :param alloc: The allocation details from Nomad.
    :return: ``LOST`` for the success of a replaced allocation with a producing step
        that did not end by itself; ``status`` otherwise.
    """
    if (
        status is TaskHistoryStatusEnum.SUCCESS
        and alloc.get("DesiredStatus") == "stop"
        and not all(
            _has_ended_by_itself(_alloc_step_state(alloc, step))
            for step in _alloc_task_states(alloc)
            if NomadStep.is_persistable(step)
        )
    ):
        return TaskHistoryStatusEnum.LOST
    return status


def _sentinel_status(
    *, stale_skip: bool, unlaunchable: bool, already_started: bool
) -> TaskHistoryStatusEnum | None:
    """Return the terminal status a prestart sentinel abort implies, if any.

    Staleness wins where both fired: a run that should not have been dispatched
    at all outranks anything learned about the node it landed on. Stating the
    precedence once keeps the two branches of
    :meth:`NomadExecutor._apply_terminal_status` from drifting apart.

    :param stale_skip: Whether the staleness preamble aborted the run.
    :param unlaunchable: Whether the launch check aborted the run.
    :param already_started: Whether another allocation had started the run.
    :return: The status to stamp, or ``None`` when no sentinel fired.
    """
    if stale_skip:
        return TaskHistoryStatusEnum.STALE
    if already_started:
        return TaskHistoryStatusEnum.LOST
    if unlaunchable:
        return TaskHistoryStatusEnum.UNLAUNCHABLE
    return None


def _append_exit_code_suffix(
    parts: list[str], description: str, exit_code: Any
) -> None:
    desc_lower = description.lower()
    try:
        code_int = int(exit_code)
    except TypeError, ValueError:
        if str(exit_code).lower() not in desc_lower:
            parts.append(f"(exit code {exit_code})")
        return
    if f"exit code {code_int}" not in desc_lower:
        parts.append(f"(exit code {exit_code})")


def failed_step_reason(alloc: dict[str, Any]) -> str | None:
    """Return prose naming the first producing step that failed, if any.

    Reads the failing step off the allocation's task states: those carry a
    per-step ``Failed`` flag and the ``Terminated`` events holding exit codes,
    while :func:`_status_from_step_states` answers only failed-vs-success and
    names no step. Steps are walked in execution order rather than the order
    Nomad serialized them in, so a payload failure is reported ahead of a
    cleanup step that failed after it.

    The exit code is read off the step's *last* ``Terminated`` event. A step
    Nomad restarted carries one per attempt, oldest first, so the last is the
    termination the allocation ended on rather than the first attempt's.

    A malformed allocation, task-state container or step state is skipped
    rather than raised on, so shape drift costs a reason rather than the whole
    sync.

    :param alloc: The allocation details from Nomad.
    :return: The reason, or ``None`` when no producing step reports a failure.
    """
    task_states = _alloc_task_states(alloc)
    for step in sorted(task_states, key=lambda name: _alloc_step_sort_key(alloc, name)):
        if not NomadStep.is_persistable(step):
            continue
        state = task_states.get(step)
        if not isinstance(state, dict) or not state.get("Failed"):
            continue
        description = f"Step {step!r} failed"
        parts = [description]
        events = state.get("Events")
        if isinstance(events, list):
            for event in reversed(events):
                if not isinstance(event, dict):
                    continue
                if event.get("Type") != "Terminated":
                    continue
                exit_code = _nomad_event_exit_code(event)
                if exit_code is not None:
                    _append_exit_code_suffix(parts, description, exit_code)
                    break
        return f"{' '.join(parts)}."
    return None


def _terminal_status_reason(
    status: TaskHistoryStatusEnum, alloc: dict[str, Any]
) -> str | None:
    """Return the stored reason for a status the Nomad sync just resolved.

    ``FAILED`` reports the failing producing step and its exit code, and stores
    ``None`` when the allocation names none — the shape a client-status-derived
    failure has. Restating the status as "Failed." there would spend the
    column's ``None`` on a value that adds nothing to the status, where ``None``
    is what the column documents as "the reason is unknown". Every other status
    takes its prose from the enum, and a status carrying none stores ``None``.

    The enum's fragments are verb phrases written for the mid-sentence slot in
    :meth:`~app.tasks.models.TaskHistory.alert_for_status`, so they are rendered
    as standalone sentences here rather than given a subject: "The run
    execution tracking lost" is not a sentence.

    :param status: The terminal status the sync resolved.
    :param alloc: The allocation details from Nomad.
    :return: The reason to store, or ``None`` when the status carries none.
    """
    if status == TaskHistoryStatusEnum.FAILED:
        reason = failed_step_reason(alloc)
        if reason and _detect_start_check_exit(alloc, CLAIM_FAILED_EXIT_CODE):
            return f"{reason.removesuffix('.')}: {_CLAIM_FAILED_REASON}"
        return reason
    if status == TaskHistoryStatusEnum.LOST and _detect_start_check_exit(
        alloc, ALREADY_STARTED_EXIT_CODE
    ):
        return _ALREADY_STARTED_REASON
    summary = status.operator_summary()
    return f"{summary[:1].upper()}{summary[1:]}." if summary else None


def _sortable_nomad_tracking_event(
    task_name: str,
    list_index: int,
    ev: dict,
) -> tuple[datetime, str, int, ExecutionEvent] | None:
    if not isinstance(ev, dict):
        return None
    ts_raw = ev.get("Time")
    try:
        ts_ns = int(ts_raw)
    except TypeError, ValueError:
        return None

    event_type = ev.get("Type")
    if not isinstance(event_type, str):
        event_type = str(event_type) if event_type is not None else "Unknown"

    description = _nomad_event_body_text(ev)
    parts = []
    parts.append(description or event_type)

    exit_code = _nomad_event_exit_code(ev)
    if exit_code is not None:
        _append_exit_code_suffix(parts, description, exit_code)

    dt = NomadExecutor.timestamp_to_datetime(ts_ns)
    return (
        dt,
        task_name,
        list_index,
        ExecutionEvent(
            timestamp=make_datetime_utc(dt),
            event_type=event_type,
            description=" ".join(parts).strip(),
            step=task_name,
        ),
    )


def nomad_task_states_to_execution_events(
    task_states: dict[str, Any] | None,
) -> list[ExecutionEvent]:
    """Map Nomad allocation ``TaskStates`` (from tracking) to execution events.

    Parses each task's ``Events`` array defensively for Nomad API shape drift.

    :param task_states: The ``task_states`` object from execution tracking.
    :type task_states: dict[str, Any] | None
    :return: Events sorted by timestamp ascending (oldest first).
    :rtype: list[ExecutionEvent]
    """
    if not isinstance(task_states, dict):
        return []

    collected = []

    for task_name, state in task_states.items():
        if not isinstance(task_name, str) or not isinstance(state, dict):
            continue
        raw_events = state.get("Events")
        if not isinstance(raw_events, list):
            continue
        for idx, ev in enumerate(raw_events):
            row = _sortable_nomad_tracking_event(task_name, idx, ev)
            if row is not None:
                collected.append(row)

    collected.sort(key=lambda item: (item[0], item[1], item[2]))
    return [item[3] for item in collected]


class NomadAllocStatusEnum(StrEnum):
    """Reproduce Nomad's possible allocation statuses.

    :cvar PENDING: Enum value for pending allocations.
    :vartype PENDING: str
    :cvar RUNNING: Enum value for running allocations.
    :vartype RUNNING: str
    :cvar COMPLETE: Enum value for completed allocations.
    :vartype COMPLETE: str
    :cvar FAILED: Enum value for failed allocations.
    :vartype FAILED: str
    :cvar LOST: Enum value for lost allocations.
    :vartype LOST: str
    :cvar UNKNOWN: Enum value for allocations with unknown status.
    :vartype UNKNOWN: str
    """

    PENDING = "pending"
    RUNNING = "running"
    COMPLETE = "complete"
    FAILED = "failed"
    LOST = "lost"
    UNKNOWN = "unknown"


class NomadEvalStatusEnum(StrEnum):
    """Reproduce Nomad's possible evaluation statuses.

    :cvar BLOCKED: Enum value for evaluations waiting for cluster capacity.
    :cvar PENDING: Enum value for evaluations waiting for a scheduler.
    """

    BLOCKED = "blocked"
    PENDING = "pending"
    COMPLETE = "complete"
    FAILED = "failed"
    CANCELED = "canceled"


_ALREADY_STARTED_REASON = (
    "The run had already started on the host and was not started again, so its outcome "
    "is unknown."
)
_CLAIM_FAILED_REASON = (
    "the host could not record that the run started, so nothing was run."
)
_ABSENT_HOST_REASON = (
    "The host did not reconnect in time, so the outcome of the run is unknown."
)


# Allocation statuses Nomad may answer with a replacement allocation.
_REPLACED_ALLOC_STATUSES = frozenset(
    {NomadAllocStatusEnum.FAILED, NomadAllocStatusEnum.LOST}
)

# What Nomad names as the cause of the evaluation that ends ``LostAfter``.
_DISCONNECT_TIMER_TRIGGER = "max-disconnect-timeout"

# Allocation statuses after which the host runs nothing more of the allocation.
_ENDED_ALLOC_STATUSES = _REPLACED_ALLOC_STATUSES | {NomadAllocStatusEnum.COMPLETE}

# The longest wait for a host that stopped answering, whatever the configured bound.
# The day in between leaves the sync time to withdraw the job before Nomad gives the
# allocation up and queues another one.
_MAX_ABSENT_HOST_WAIT = ALLOCATION_LOST_AFTER - timedelta(days=1)


# Evaluation statuses under which Nomad may still place the job's work. A
# client without capacity completes the dispatch evaluation and parks the work
# in a ``blocked`` one, so a job with no allocation is queued, not dead, while
# any of its evaluations is in this set.
_LIVE_EVAL_STATUSES = frozenset(
    {NomadEvalStatusEnum.PENDING, NomadEvalStatusEnum.BLOCKED}
)


class NomadExecutor(StoredCredentialHeaderMixin, BaseExecutor, BaseRemoteAPI):
    """Represent a Nomad task executor.

    :param wait_interval: The interval in seconds between status checks.
        Defaults to 5 seconds.
    :param endpoint: The base URL for the external API endpoint.
    :param verify_ssl: Whether to verify SSL certificates. Defaults to True.
    :param ssl_cafile: Path to the SSL certificate authority file. Defaults to None.
    :param ssl_keyfile: Path to the SSL key file. Defaults to None.
    :param ssl_certfile: Path to the SSL certificate file. Defaults to None.
    :param logger_name: Name to use for the logger. Defaults to ``__name__``.
    :param secure: Whether to use a secure connection. Defaults to False.
    :param timeout: The timeout in seconds for requests to the Nomad API.
        Defaults to 10 seconds.
    :param minify_payload: Whether to minify payloads before dispatching Parameterized
        Jobs. Defaults to True.
    :param log_socket_read_timeout: Socket read timeout in seconds for log streaming.
        Defaults to 10.
    :param log_stream_max_connections: Most Nomad connections live log follows
        may hold at once. Viewers of one running task share one follow per
        logged step and log type within a Tasks process; a viewer catching up
        after it joins or falls behind reads through short calls, not this
        pool. The follows all go to the one Nomad host, so they draw on a
        pool of their own instead of the short calls' per-host cap. Nomad's
        ``limits.http_max_conns_per_client`` counts them together with every
        other connection from this address, so leave room under it for the
        short-call pool and the python-nomad client. A rebind applies the new
        value to follows opened after it; open follows keep the retired
        executor's pool until they end. Defaults to ``64``.
    :param cert_expiry_warn_days: Number of days before ``not_valid_after`` when
        Nomad TLS cert expiry alerts should fire. Used by the periodic
        ``check_nomad_cert_expiry`` task. Defaults to 7.
    :param check_cert_expiry_interval: Beat schedule for ``check_nomad_cert_expiry``
        (e.g. once per day). Set to ``None`` to skip registering the periodic task
        in ``app.tasks.db.seed`` (Celery beat will not run the check).
    :param finishing_sync_interval_seconds: Tick, in seconds, of the periodic
        ``sync_finishing_tasks`` probe that syncs a run as soon as its producing
        steps end instead of waiting for the regular sweep, and the deadline of
        each tick's Nomad listing. A finished run's status lands within about two
        ticks plus one ``terminal_log_drain_interval``, since a hold-ready drain
        ends on its first quiet re-fetch, so keep it well under the
        latency a run's status is expected to meet. Read when ``app.tasks.db.seed``
        builds the schedule, so it is not overridable at runtime. Set to ``None``
        to skip registering the probe, leaving finished runs to the sweep.
        Defaults to ``1``.
    :param api_key: Credential sent as ``Authorization: <auth_scheme> <api_key>``
        on both the synchronous and the asynchronous request path. It takes
        precedence over any userinfo embedded in ``endpoint``, which is stripped
        for as long as a key is configured. An empty value counts as unset,
        leaving whatever ``endpoint`` carries. A control character is rejected
        here rather than at send time. Defaults to ``None``.
    :param auth_scheme: Scheme the ``Authorization`` header announces ahead of
        ``api_key``. Defaults to ``"Bearer"``.
    :param terminal_log_drain_max_attempts: Number of bounded re-fetch attempts
        after terminal detection to drain any stdout/stderr tail Nomad's
        ``logmon`` flushes shortly after the task finishes. Each attempt waits
        ``terminal_log_drain_interval`` seconds, then re-reads from the persisted
        offsets. Each finishing task adds up to
        ``terminal_log_drain_max_attempts * terminal_log_drain_interval`` seconds
        to its terminal sync, run inline within the Celery beat cycle, so lower
        this for large fleets where many tasks finish in the same beat and the
        added latency would otherwise approach the beat cadence. Set to ``0`` to
        disable the drain (behaviour identical to the pre-drain terminal sync).
        Defaults to 5.
    :param terminal_log_drain_interval: Seconds to wait before each post-terminal
        drain re-fetch, giving ``logmon`` time to flush the tail. Defaults to 0.5.
    :param log_anonymization_max_withheld_bytes: Maximum raw byte length that
        task-log anonymization may withhold while awaiting a line terminator.
        When the trailing partial exceeds this ceiling it is flushed anyway,
        accepting a single redaction-boundary leak so an un-terminated line
        cannot stall log persistence, stall the live viewer, or drive
        quadratic Nomad re-fetching. Setting the ceiling very low effectively
        disables line-boundary anonymization, letting a PII token that straddles
        two fetched chunks escape redaction, so the value must stay positive.
        Defaults to 1 MiB, generous enough that ordinary line-oriented output
        never trips it.
    :param log_capture_hold_seconds: How long the ``log-capture-hold`` step
        keeps a finished allocation alive so Nomad cannot garbage-collect logs
        PMM Extensions has not read yet. Injected as dispatch meta and enforced on the
        execution host, so it bounds allocation residency even when the tasks
        service never returns; PMM Extensions releases the hold early on the normal path.
        Must outlast at least two sync cadences, or a sub-cadence step's output
        is collected before any sync samples it. Defaults to 90 seconds.
    :cvar INHERITED_MARKERS: Overlay marking the inherited ``BaseRemoteAPI`` TLS
        fields (``verify_ssl`` and the ``ssl_*`` paths) HOT and ``advanced``
        without redeclaring them; set to the shared :data:`REMOTE_API_TLS_MARKERS`.
    """

    # Overlay, not redeclaration: redeclaring would drop the inherited frozen
    # ``FieldInfo`` and force ``frozen=True`` repeated. ``endpoint`` left unmarked.
    # Reuses the shared TLS overlay so every remote-api model marks these the same.
    INHERITED_MARKERS: ClassVar[InheritedMarkers] = REMOTE_API_TLS_MARKERS
    secure: bool = hot_field(default=False, advanced=True)
    timeout: int = hot_field(10, advanced=True)
    minify_payload: bool = hot_field(default=True, advanced=True)
    log_socket_read_timeout: int = hot_field(10, advanced=True)
    log_stream_max_connections: int = hot_field(
        BaseRemoteAPI.STREAM_CONNECTION_LIMIT, ge=1, advanced=True
    )
    cert_expiry_warn_days: int = hot_field(7, ge=1, advanced=True)
    terminal_log_drain_max_attempts: int = hot_field(5, ge=0, advanced=True)
    terminal_log_drain_interval: float = hot_field(0.5, gt=0, advanced=True)
    log_anonymization_max_withheld_bytes: int = hot_field(
        _ONE_MEBIBYTE, gt=0, advanced=True
    )
    log_capture_hold_seconds: int = hot_field(
        LOG_CAPTURE_HOLD_DEFAULT_SECONDS, ge=1, advanced=True
    )
    check_cert_expiry_interval: IntervalSchedule | None = field_with_metadata(
        metadata={"reload": ReloadClassification.HOT, "advanced": True},
        default_factory=lambda: IntervalSchedule(every=1, period=Period.DAYS),
    )
    finishing_sync_interval_seconds: int | None = not_overridable_field(
        1, ge=1, advanced=True
    )
    api_key: AuthCredentialSecretStr | None = None
    auth_scheme: AuthSchemeStr = hot_field("Bearer", advanced=True)

    _sync_session: requests.Session | None = None
    _backend_lock: threading.Lock = PrivateAttr(default_factory=threading.Lock)
    _log_follows: LogFollowRegistry = PrivateAttr(default_factory=LogFollowRegistry)

    @property
    def stream_connection_limit(self) -> int:
        """Return the configured cap on concurrently open live log follows.

        :return: :attr:`log_stream_max_connections`.
        """
        return self.log_stream_max_connections

    @asynccontextmanager
    async def _private_executor(self) -> AsyncGenerator[Self]:
        """Yield a private executor, entered for one call and closed after it.

        Every ported call goes through :meth:`nomad_json`, and the inherited
        ``_request`` reaches straight for ``self._session``. Only the executor
        :class:`~app.tasks.execution.nomad_lifecycle.NomadLifecycle` owns is ever
        entered, so that assumption holds for routes taking the ``TaskExecutor``
        dependency and for nothing else. :func:`~app.tasks.deps.get_executor` -
        and so ``get_executor_for_task``, which the dispatch path and every
        Celery task use - hands back an *un-entered* executor, whose session is
        ``None``. Those callers were fine while these calls went through the
        synchronous ``self.backend``; once they became aiohttp calls the same
        line raised ``AttributeError: 'NoneType' object has no attribute
        'request'``.

        Celery is why this cannot be fixed by sending those callers to the
        entered executor instead: a worker has no ``app.state``, so there is no
        ``NomadLifecycle`` there to ask.

        So an un-entered executor gets a **private** one, built the way
        :meth:`~app.tasks.execution.nomad_lifecycle.NomadLifecycle._desired`
        builds its own and for the same reason: nothing shared may be entered
        here. ``get_executor`` with no ``NOMAD`` override returns the YAML
        settings object itself, one instance process-wide, and an override
        snapshot is a ``model_copy`` of it - which carries pydantic private
        attributes across, session included. Entering either would publish a
        session to holders that never opened it, and closing it afterwards would
        shut one they were still serving from. Re-validating the dump yields an
        instance this call alone owns, so its close can only ever retire its own
        clients: the aiohttp session, the ``requests.Session`` and the cached
        :attr:`backend` that :meth:`__aexit__` drops with them.

        The cost is one session per call on that path. That is the price of not
        mutating an object other readers hold: there is no borrow count to
        strand at a non-zero depth when a snapshot is copied mid-call or a
        cancellation arrives, and no shared ``backend`` to discard underneath
        the synchronous calls that still use it.

        :yield: A freshly-built executor, entered for this call alone.
        """
        private = NomadExecutor.model_validate(
            self.model_dump(mode="json", context=PRESERVE_CREDENTIALS_CONTEXT)
        )
        async with private as entered:
            yield cast("Self", entered)

    def _compute_base_url(self) -> str:
        """Compute the base URL, dropping userinfo once an API key is configured.

        ``__aenter__`` builds the aiohttp session from this value, so this is
        where the asynchronous path takes the strip that
        :func:`~app.core.utils.fields.strip_credential_url_userinfo` explains.

        Overriding the hook rather than the ``base_url`` computed field keeps
        the base class's JSON redaction in force, and ``base_url`` still appears
        in ``model_dump`` as the inherited computed field.

        :return: The base URL of the Nomad endpoint.
        """
        url = super()._compute_base_url()
        if self._credential_value is None:
            return url
        return strip_credential_url_userinfo(url)

    @cached_property
    def backend(self) -> Nomad:
        """Get the Nomad backend client.

        Built under a lock: the live log path's allocation lookups reach for it
        from worker threads, so two can arrive together, and each build opens a
        ``requests.Session`` that only the last one would close. The client is
        cached before the lock is released, because ``cached_property`` alone
        stores it only after this method returns, which leaves a window for a
        second build on interpreters whose ``cached_property`` takes no lock.

        :return: An instance of the Nomad client configured with the executor's
            settings.
        """
        with self._backend_lock:
            if (built := self.__dict__.get("backend")) is not None:
                return built
            cert = ()
            if self.ssl_certfile:
                if self.ssl_keyfile:
                    cert = (self.ssl_certfile, self.ssl_keyfile)
                else:
                    cert = (self.ssl_certfile,)
            address = str(self.endpoint).rstrip("/")
            session = requests.Session()
            if self._credential_value is not None:
                address = strip_credential_url_userinfo(address)
                session.headers.update(self.headers)
            self._sync_session = session
            client = Nomad(
                address=address,
                secure=self.secure,
                timeout=self.timeout,
                verify=(self.secure and self.verify_ssl and self.ssl_cafile)
                or self.verify_ssl,
                cert=cert,
                session=session,
            )
            self.__dict__["backend"] = client
            return client

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        """Exit the asynchronous context manager, releasing both HTTP clients.

        The inherited exit closes the aiohttp sessions; this one also closes the
        ``requests.Session`` handed to python-nomad, which the executor owns
        rather than the library. Retirement runs through
        :meth:`~app.core.requests.remote_api.BaseRemoteAPI.close_when_idle`, so
        the close lands once the last consumer hold has drained.

        Dropping the cached :attr:`backend` alongside it keeps a re-entered
        executor symmetric with the inherited half, which rebuilds its session
        on the next ``__aenter__``: without the drop, the cache would hand the
        next caller a client whose session is closed.

        :param exc_type: The exception type, if any.
        :param exc_val: The exception value, if any.
        :param exc_tb: The traceback, if any.
        """
        await super().__aexit__(exc_type, exc_val, exc_tb)
        with self._backend_lock:
            self.__dict__.pop("backend", None)
            if self._sync_session is not None:
                self._sync_session.close()
                self._sync_session = None

    @staticmethod
    def timestamp_to_datetime(timestamp: int) -> datetime:
        """Convert a Nomad timestamp to a datetime object.

        :param timestamp: The Nomad timestamp in nanoseconds.
        :type timestamp: int
        :return: The corresponding datetime object in UTC.
        :rtype: datetime
        """
        return datetime.fromtimestamp(timestamp / 10**9, UTC)

    @staticmethod
    def get_task_history_status_from_alloc_status(
        client_status: NomadAllocStatusEnum | None,
        default: TaskHistoryStatusEnum | None = None,
        *,
        stopped: bool = False,
    ) -> TaskHistoryStatusEnum | None:
        """Get the task history status based on the allocation status.

        :param client_status: The Nomad allocation status, or ``None`` when the
            allocation does not report one.
        :param default: The default status to return if no match is found. Defaults to
            None.
        :param stopped: Whether the Nomad job was stopped.
        :return: The corresponding task history status.
        """
        match client_status:
            case NomadAllocStatusEnum.COMPLETE if not stopped:
                return TaskHistoryStatusEnum.SUCCESS
            case NomadAllocStatusEnum.COMPLETE if stopped:
                return TaskHistoryStatusEnum.STOPPED
            case NomadAllocStatusEnum.FAILED:
                return TaskHistoryStatusEnum.FAILED
            case NomadAllocStatusEnum.LOST | NomadAllocStatusEnum.UNKNOWN:
                return TaskHistoryStatusEnum.LOST
            case _:
                return default

    @staticmethod
    def prepare_task(queue_item: TaskHistory, task: Task | None = None) -> Task:
        """Prepare a Task instance for execution.

        Modify the task data based on the execution request's metadata, such as setting
        target and datacenter information, and applying any necessary template
        substitutions.

        :param queue_item: The task history record containing the task to prepare.
        :type queue_item: TaskHistory
        :param task: The task to be executed. If None, the queue_item's task will be
            used.
        :type task: Task | None
        :return: The prepared ``Task`` instance ready for execution.
        :rtype: Task
        """
        task = queue_item.task if task is None else task
        # TODO: determine scenarios for execution, such as looking up an existing job  # noqa: TD002, TD003
        task.data["ID"] += f"-{slugify(queue_item.execution_request.target)}"
        if queue_item.execution_request.meta:
            # TODO: target is currently pushed in to meta  # noqa: TD002, TD003
            queue_item.execution_request.meta["target"] = (
                queue_item.execution_request.target
            )
            # TODO: allow templates in more fields, currently only for constraints  # noqa: TD002, TD003
            for meta_var, meta_val in queue_item.execution_request.meta.items():
                for i, constraint in enumerate(task.data["Constraints"]):
                    meta = "${NOMAD_META_" + meta_var + "}"
                    task.data["Constraints"][i] = json.loads(
                        json.dumps(constraint).replace(meta, str(meta_val)),
                    )
        return task

    def get_events(self, queue_item: TaskHistory) -> list[ExecutionEvent]:
        """Return task events from stored Nomad ``task_states`` tracking data."""
        tracking = queue_item.execution_request.tracking
        if not isinstance(tracking, dict):
            return []
        return nomad_task_states_to_execution_events(tracking.get("task_states"))

    async def nomad_json(self, method: str, path: str, **kwargs: Any) -> Any:
        """Issue one Nomad API call on the aiohttp session and decode its JSON body.

        The dispatch path's Nomad calls run through here rather than through
        :attr:`backend`, whose python-nomad client is synchronous and sits on a
        ``requests.Session``: every round-trip it makes blocks the event loop for
        its full duration, so concurrent dispatches serialise behind each other
        however their callers are written, and a burst of them holds database
        connections open across the wait.

        Offloading to a worker thread would have kept python-nomad but moved the
        problem: :attr:`backend` is a ``cached_property`` whose read is only
        incidentally race-free (3.11 still locked it, 3.12 does not), and
        :meth:`__aexit__` closes the session out from under anything not inside
        :meth:`~app.core.requests.remote_api.BaseRemoteAPI.hold`. Staying on the
        loop removes both hazards instead of guarding them, and the inherited
        ``_request`` already enters ``hold()`` for the duration of the call.

        Every failure becomes a :class:`NomadRequestError`, which is a
        ``BaseNomadException``. That is not tidiness: ``app.tasks.main``
        registers an exception handler on ``BaseNomadException`` that answers a
        route with 502 and "make sure the agent is online", and ``app.tasks
        .celery`` raises the periodic-dispatch failure alert on it. Letting an
        ``aiohttp.ClientError`` escape would turn the first into a bare 500 and
        silence the second. The answering status rides along on the error so a
        caller can still act on it; :meth:`get_job` treats only a 404 as "gone".

        The timeout is the executor's own ``timeout`` field rather than the
        session's default. The session is built for log streaming, so it allows
        300s total and a 120s socket read; python-nomad received ``self.timeout``
        (10s by default, and hot-reloadable). Inheriting the session's budget
        would silently ignore a tunable operators set, and would let a hung Nomad
        hold this dispatch - and its database connection - thirty times longer
        than configured, which is most of what this path was changed to avoid.

        :param method: The HTTP method for the call.
        :param path: The Nomad API path, beginning with ``/v1/``.
        :param kwargs: Passed through to the underlying request (``json``,
            ``params``); a caller may override ``timeout``.
        :return: The decoded JSON body.
        :raises NomadRequestError: If Nomad answers 4xx or 5xx, or if the request
            never got an answer at all.
        """
        kwargs.setdefault("timeout", ClientTimeout(total=self.timeout))
        if self.session is None or self.session.closed:
            async with self._private_executor() as private:
                if self._suppress_request_log.get():
                    with private.suppress_request_log():
                        return await private.nomad_json(method, path, **kwargs)
                return await private.nomad_json(method, path, **kwargs)
        try:
            async with self._request(method, path, **kwargs) as response:
                response.raise_for_status()
                return await response.json()
        except ContentTypeError as exc:
            # Before ClientResponseError, its base: this one is raised by json()
            # on a body Nomad did not label as JSON, so the status was fine and
            # reporting it as the failure would be wrong.
            raise NomadRequestError(
                f"Nomad answered {method} {path} with a body that is not JSON",
                status_code=exc.status,
            ) from exc
        except ClientResponseError as exc:
            raise NomadRequestError(
                f"Nomad answered {exc.status} to {method} {path}",
                status_code=exc.status,
            ) from exc
        except (ClientError, TimeoutError, ValueError) as exc:
            # No status: the request never got an answer, or the answer was
            # labelled JSON and did not parse - json() raises JSONDecodeError,
            # a ValueError, which no branch above catches. Subclasses first, so a
            # ClientResponseError does not land here and lose its status.
            raise NomadRequestError(f"{method} {path} failed: {exc!r}") from exc

    async def register_job(self, task: Task) -> dict[str, Any]:
        """Register a new job with the Nomad backend.

        Sends the job specification to Nomad for registration. Raises an error if the
        job status cannot be determined.

        :param task: The task to register as a job.
        :type task: Task
        :return: The status response from Nomad after registering the job.
        :rtype: dict[str, Any]
        :raises ValueError: If the job status cannot be determined.
        :raises NomadRequestError: If Nomad refuses the registration.
        """
        job_status = await self.nomad_json(
            "POST",
            f"/v1/job/{task.data['ID']}",
            json={"Job": task.data},
        )
        if not job_status:
            logger.error("Unable to determine status for task %s", task.id)
            raise ValueError("The job status could not be determined")
        return job_status

    async def dispatch_job(
        self, queue_item: TaskHistory, task: Task | None = None
    ) -> dict[str, Any]:
        """Dispatch a parameterized job for execution.

        :param queue_item: The task history containing information about the execution.
        :type queue_item: TaskHistory
        :param task: The task to be executed. If None, the queue_item's task will be
            used.
        :type task: Task | None
        :return: The status response from Nomad after dispatching the job.
        :rtype: dict[str, Any]
        :raises NomadRequestError: If Nomad refuses the dispatch.
        """
        task = queue_item.task if task is None else task
        logger.debug("Dispatching job for task history %s", queue_item.id)
        payload = queue_item.execution_request.payload_content
        if payload is not None:
            if self.minify_payload:
                payload = minify_file_content(payload)
            payload = b2a_base64(gzip_compress(payload)).decode("utf-8")

        filtered_meta = (
            {
                key: value
                for key, value in queue_item.execution_request.meta.items()
                if not key.startswith("_")
            }
            if queue_item.execution_request.meta
            else {}
        )
        parameterized_job = task.data.get("ParameterizedJob") or {}
        declared_meta = set(parameterized_job.get("MetaOptional") or []) | set(
            parameterized_job.get("MetaRequired") or []
        )
        if "staleness_threshold_seconds" in declared_meta:
            from app.tasks import (  # noqa: PLC0415 - tasks.config imports NomadExecutor from this module (cycle)
                config as tasks_config,
            )

            filtered_meta["staleness_threshold_seconds"] = str(
                tasks_config.tasks_settings.STALENESS_THRESHOLD_SECONDS
            )
        if "scheduled_at" in declared_meta:
            eta = queue_item.execution_request.eta
            filtered_meta["scheduled_at"] = str(
                int(eta.timestamp())
                if eta is not None
                else int(queue_item.created_at.timestamp())
            )
        if "log_capture_hold_seconds" in declared_meta:
            filtered_meta["log_capture_hold_seconds"] = str(
                self.log_capture_hold_seconds
            )

        custom_prefix = queue_item.execution_request.meta.get("_job_id_prefix", "")
        if custom_prefix:
            custom_prefix = f"-{slugify(custom_prefix)}"

        with self.suppress_request_log():
            job_status = await self.nomad_json(
                "POST",
                f"/v1/job/{task.data['ID']}/dispatch",
                json={
                    "Payload": payload,
                    "Meta": filtered_meta,
                    "IdPrefixTemplate": (
                        f"{slugify(queue_item.task.name)}-{queue_item.task.id}"
                        f"{custom_prefix}"
                    ),
                },
            )
        if not job_status:
            logger.error("Unable to dispatch task %s", task.id)
            raise ValueError("The job status could not be determined")
        return job_status

    async def get_job(self, job_id: str) -> dict[str, Any]:
        """Retrieve a job's details from the Nomad backend.

        Fetches the job information based on the task's ID. Raises an error if the job
        cannot be retrieved.

        Only a 404 becomes :class:`JobNotFoundError`; every other status stays a
        :class:`NomadRequestError`. python-nomad drew the same line by
        raising ``URLNotFoundNomadException`` apart from ``BaseNomadException``,
        and it matters to the callers: "this job is gone" is a terminal answer a
        sync path acts on, while a 500 or a 503 from Nomad is a transport failure
        the caller should not read as absence.

        :param job_id: The ID of the job to be retrieved.
        :type job_id: str
        :return: The job details retrieved from Nomad.
        :rtype: dict[str, Any]
        :raises JobNotFoundError: If the job could not be determined.
        :raises NomadRequestError: For any other error status, or a request that
            got no answer.
        """
        try:
            return await self.nomad_json("GET", f"/v1/job/{job_id}")
        except NomadRequestError as exc:
            if exc.status_code != status.HTTP_404_NOT_FOUND:
                raise
            raise JobNotFoundError(
                f"Nomad answered {exc.status_code} for job {job_id}",
                executor_name="nomad",
                resource_type="job",
                resource_id=job_id,
            ) from None

    async def get_job_for_task_history(self, queue_item: TaskHistory) -> dict[str, Any]:
        """Retrieve the job associated with a task history record.

        This method checks the task history's tracking information for a job ID and
        retrieves the job details from the Nomad backend. Raises an error if the job ID
        is missing or if the job cannot be found.

        :param queue_item: The task history record for which to fetch the job.
        :type queue_item: TaskHistory
        :return: The job details retrieved from Nomad.
        :rtype: dict[str, Any]
        :raises JobNotFoundError: If the job ID is missing or the job cannot be
            found.
        """
        if job_id := queue_item.execution_request.tracking.get("job_id"):
            return await self.get_job(job_id)
        raise JobNotFoundError(
            f"Missing job_id in task history tracking ({queue_item.id})",
            executor_name="nomad",
            resource_type="job",
        )

    async def _get_nodes(self, filter_: str | None = None) -> list[dict[str, Any]]:
        """List Nomad's registered clients, optionally narrowed by a filter.

        :param filter_: A Nomad filter expression, or ``None`` for every node.
        :return: One stub per node, as Nomad returned them.
        :raises NomadRequestError: If Nomad refuses the listing.
        """
        params = {"filter": filter_} if filter_ is not None else None
        return await self.nomad_json("GET", "/v1/nodes", params=params)

    async def get_hosts(self) -> dict[str, str]:
        """Get healthy node names from Nomad backend.

        :return: A dictionary with node names as key and the respective addresses
            as values.
        :rtype: dict[str, str]
        """
        filter_expression = (
            f"Status == {NODE_STATUS_READY} "
            f"and {RAW_EXEC_DRIVER} in Drivers "
            f"and Drivers.{RAW_EXEC_DRIVER}.Healthy == true"
        )
        return {
            node["Name"]: node["Address"]
            for node in await self._get_nodes(filter_=filter_expression)
        }

    async def get_host_states(self) -> list[ExecutorHostState]:
        """Describe every node Nomad knows about, including the unusable ones.

        The same three conditions :meth:`get_hosts` filters on, reported separately
        instead of collapsed: ``Status == ready``, ``raw_exec`` present in
        ``Drivers``, and its ``Healthy`` flag. A caller asking "why can I not run
        anything on this machine" gets an answer here, where ``get_hosts`` can only
        omit the row.

        ``resources=True`` is not requested: the stub list carries ``Status`` and
        ``Drivers`` already, and the per-node detail fetch would be one request per
        node against a Nomad that may have hundreds.

        :return: One entry per registered Nomad client.
        """
        states = []
        for node in await self._get_nodes():
            driver = (node.get("Drivers") or {}).get(RAW_EXEC_DRIVER) or {}
            # An absent or non-boolean driver entry is not a healthy one: Nomad
            # omits drivers it has not detected, and "not detected" is exactly the
            # never-onboarded case worth telling apart. An identity check, not a
            # truthiness one, so a malformed upstream value cannot read as healthy.
            healthy = driver.get("Healthy") is True
            reachable = node.get("Status") == NODE_STATUS_READY
            if not reachable:
                # The driver fields are a stale pre-disconnect snapshot once the
                # node itself is unreachable, so explain the outage from the node
                # stub's own status text instead of a driver detail that predates it.
                detail = node.get("StatusDescription") or None
            elif healthy:
                detail = None
            else:
                # Only when it is a problem. Nomad sets HealthDescription to
                # the literal "Healthy" on a working driver, and a field that
                # explains failures must not be full of the word "Healthy" - a
                # reader scanning for the broken ones would find nothing to scan by.
                detail = driver.get("HealthDescription") or None
            states.append(
                ExecutorHostState(
                    name=node.get("Name", ""),
                    address=node.get("Address", ""),
                    reachable=reachable,
                    driver_healthy=healthy,
                    status=node.get("Status"),
                    detail=detail,
                )
            )
        return states

    def get_allocation_for_task_history(
        self, queue_item: TaskHistory
    ) -> dict[str, Any]:
        """Retrieve the allocation for a task history record.

        This method fetches the allocation details based on the job ID and evaluation ID
        associated with the task history. If an allocation ID is present in the tracking
        information, it retrieves the allocation directly using that ID.

        :param queue_item: The task history record for which to fetch the allocation.
        :type queue_item: TaskHistory
        :return: The allocation details from Nomad.
        :rtype: dict[str, Any]
        :raises AllocationNotFoundError: If allocation cannot be found directly
            through an allocation_id and no allocations are found with the job_id and
            evaluation_id attached to the queue_item.
        """
        if alloc_id := queue_item.execution_request.tracking.get("allocation_id"):
            logger.debug("Fetching allocation %r attached to TaskHistory", alloc_id)
            try:
                return self.backend.allocation.get_allocation(alloc_id)
            except URLNotFoundNomadException:
                logger.debug("Allocation %r not found", alloc_id)
        job_id = queue_item.execution_request.tracking.get("job_id")
        eval_id = queue_item.execution_request.tracking.get("evaluation_id")
        logger.debug(
            "Fetching last allocation for Job ID %s and Eval ID %s", job_id, eval_id
        )
        return self.get_last_allocation(job_id, eval_id)

    def get_last_allocation(
        self, job_id: str | None = None, eval_id: str | None = None
    ) -> dict[str, Any]:
        """Retrieve the last allocation for a job evaluation.

        This method fetches and returns details of the most recent allocation that
        matches the specified job ID and/or evaluation ID filters. Sorts task states for
        consistency.

        :param job_id: The ID of the job.
        :type job_id: str | None
        :param eval_id: The evaluation ID associated with the job.
        :type eval_id: str | None
        :return: The allocation details from Nomad, or None if no allocations are found.
        :rtype: dict[str, Any] | None
        :raises ValueError: If neither job_id nor eval_id is provided.
        :raises AllocationNotFoundError: If no allocations are found with the
            specified filters.
        """
        allocation_filters = []
        if job_id:
            allocation_filters.append(f'JobID == "{job_id}"')
        if eval_id:
            allocation_filters.append(f'EvalID == "{eval_id}"')
        if not allocation_filters:
            raise ValueError("Either job_id or eval_id must be provided")
        allocation_filter = " and ".join(allocation_filters)
        allocations = self.backend.allocations.get_allocations(
            filter_=allocation_filter,
            reverse=True,
        )
        if not allocations:
            raise AllocationNotFoundError(
                f"No allocations found with filter {allocation_filter!r}",
                executor_name="nomad",
                resource_type="allocation",
                resource_id=allocation_filter,
                job_id=job_id,
                evaluation_id=eval_id,
            )
        logger.debug("Allocations: %r", [alloc["JobID"] for alloc in allocations])
        alloc = allocations[0]
        if task_states := _alloc_task_states(alloc):
            alloc["TaskStates"] = sort_dict(
                task_states,
                lambda item: _alloc_step_sort_key(alloc, item[0]),
            )
        return alloc

    async def capture_hold_ready_job_ids(
        self, job_ids: Collection[str]
    ) -> frozenset[str]:
        """Return which of ``job_ids`` have a capture-hold-ready newest allocation.

        One list call covers every given job, so detecting finished runs costs a
        single request whatever the number of RUNNING histories. The listing is
        filtered to those jobs on the Nomad side, so its size follows the runs PMM
        Extensions is waiting on rather than the whole cluster. The hold keeps its
        allocation ``running`` while it waits to be released, unless a producing
        step failed: Nomad then reports the allocation ``failed`` even though the
        hold still runs. Listing both statuses covers every run still waiting on
        its hold; one whose hold has already exited, as a ``failed`` allocation
        retained until Nomad collects it can be, is left to the regular sync.

        Readiness is judged on each job's newest allocation, the one a sync
        resolves. A rescheduled job keeps its failed predecessor, which still
        looks hold-ready, beside a ``pending`` or ``running`` replacement, so
        those statuses are listed too and the newer replacement decides.

        The call goes through the executor's own HTTP client, which must be open.
        It carries no deadline of its own: the caller bounds it, and cancelling
        it stops the request however slowly Nomad is answering.

        :param job_ids: The ``JobID`` values to check. Nothing is requested when
            it is empty.
        :return: The ``JobID`` of every given job whose newest listed allocation
            satisfies :func:`_detect_capture_hold_ready` and whose hold step is
            still running.
        :raises aiohttp.ClientError: If Nomad cannot be reached or answers with an
            error status.
        :raises ValueError: If Nomad answers with a body that is not JSON.
        """
        if not job_ids:
            return frozenset()
        statuses = " or ".join(
            f'ClientStatus == "{alloc_status}"'
            for alloc_status in (
                NomadAllocStatusEnum.PENDING,
                NomadAllocStatusEnum.RUNNING,
                NomadAllocStatusEnum.FAILED,
            )
        )
        jobs = " or ".join(f"JobID == {json.dumps(job_id)}" for job_id in job_ids)
        async with self._request(
            "GET",
            "/v1/allocations",
            params={"filter": f"({statuses}) and ({jobs})", "task_states": "true"},
        ) as response:
            response.raise_for_status()
            allocations = await response.json()
        newest: dict[str, dict[str, Any]] = {}
        for alloc in allocations:
            current = newest.get(alloc["JobID"])
            if current is None or alloc["CreateIndex"] > current["CreateIndex"]:
                newest[alloc["JobID"]] = alloc
        return frozenset(
            job_id
            for job_id, alloc in newest.items()
            if _detect_capture_hold_ready(alloc)
            and _capture_hold_step_state(alloc) == NOMAD_RUNNING_TASK_STATE
        )

    async def dispatch_task(
        self,
        session: AsyncSession,
        queue_item: TaskHistory,
        task: Task | None = None,
    ) -> TaskHistory:
        """Dispatch a task on the Nomad backend and update task history.

        This method starts the task on the Nomad backend, handling job creation and
        dispatching, and updates the task's execution history with tracking information.

        :param session: The SQLAlchemy asynchronous session to use for database
            operations.
        :type session: AsyncSession
        :param queue_item: The task history record for tracking this execution.
        :type queue_item: TaskHistory
        :param task: The task to be executed. If None, the queue_item's task will be
            used.
        :type task: Task | None
        :return: The updated task history with execution details.
        :rtype: TaskHistory
        :raises ValueError: If the job or job status cannot be determined.
        :raises NotImplementedError: If the job type or certain Nomad features are not
            yet supported.
        """
        task = self.prepare_task(queue_item, task)

        job_status = {}
        job = None
        if await self.task_needs_job_register(task):
            job_status = await self.register_job(task)
            logger.debug("Job status: %r", job_status)
            job = await self.get_job(task.data["ID"])
            logger.debug("Job: %s", job)
        if task.data.get("ParameterizedJob"):
            job_status = await self.dispatch_job(queue_item, task)
            job = await self.get_job(job_status["DispatchedJobID"])
        if job is None:
            raise ValueError("The job could not be determined")

        submit_timestamp = job.get("SubmitTime")
        if submit_timestamp:
            queue_item.started_at = self.timestamp_to_datetime(submit_timestamp)
        else:
            queue_item.started_at = utc_now()
        queue_item.execution_request.tracking.update(
            evaluation_id=job_status["EvalID"], job_id=job["ID"]
        )
        queue_item.status = TaskHistoryStatusEnum.RUNNING
        return await TaskHistoryManager.save(
            session,
            queue_item,
            flag_modified_fields=["execution_request"],
        )

    async def _stop_task(self, queue_item: TaskHistory) -> None:
        """Stop a task execution in Nomad.

        This method calls the Nomad API to stop the job associated with the given
        task history. It updates the task history with the status of the operation.

        Deregistering does not end a log-capture hold that is already holding the
        allocation: the job goes ``dead`` while the allocation stays ``running``
        for the rest of the hold's deadline. Nothing is being captured on this
        path — the stop route persists no logs — so the hold is released
        explicitly. Signalling straight after the deregister would almost always
        find the poststop step still ``pending``, which is why
        :meth:`_release_capture_hold` polls for it to start. A hold that never
        starts within that budget still expires on its own deadline.

        :param queue_item: The task history record for tracking this execution.
        :raises ValueError: When the task history carries no Nomad job id.
        """
        job_id = queue_item.execution_request.tracking.get("job_id")
        if not job_id:
            raise ValueError("The job ID could not be determined")
        self.backend.job.deregister_job(job_id)
        try:
            alloc = self.get_allocation_for_task_history(queue_item)
        except AllocationNotFoundError, BaseNomadException:
            logger.debug(
                "No allocation to release a log-capture hold on for task history %s",
                queue_item.id,
            )
            return
        await self._release_capture_hold(alloc)

    def _fetch_step_log_delta(
        self,
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        nomad_start_offset: int,
        producer_start_offset: int,
        anonymize_entities: set[PIIEntity] | None,
        *,
        flush_partial: bool = False,
    ) -> StepLogDelta:
        """Fetch the delta bytes and advanced offsets for a single step/log_type.

        The Nomad offset tracks the raw (pre-anonymization) byte position in
        the Nomad log file and is used as the ``offset=`` kwarg for the next
        ``stream_logs.stream`` call; the producer offset tracks the byte
        position in the post-anonymization stream that the writer actually
        persists. Keeping them separate prevents the dedup window in
        :meth:`TaskHistoryLogWriter.append` from mixing raw and anonymized
        byte counts on retry.

        Anonymization runs on complete lines only: a PII token split across two
        Nomad frames (or across two sync cycles) is never seen whole by
        Presidio and would escape redaction. The trailing partial line is
        therefore withheld from anonymization -- the returned Nomad offset is
        rolled back by its raw byte length so it is simply re-fetched next cycle
        and joined with the new bytes. That re-fetch is idempotent because the
        withheld bytes were never emitted, so ``producer_offset`` never advanced
        past them; the writer's dedup covers a different case -- a retry after a
        concurrent state update. When the withheld remainder would exceed
        ``log_anonymization_max_withheld_bytes``, the buffer is flushed instead
        (empty remainder, no rollback) so the cursor advances and the next cycle
        does not re-fetch the same tail. ``flush_partial`` disables the
        withholding so a terminal drain can emit a newline-less final line
        instead of losing it forever.

        :param alloc_id: The Nomad allocation identifier.
        :param step: The Nomad task name within the allocation.
        :param log_type: The log stream type (stdout or stderr).
        :param nomad_start_offset: The byte offset to start reading from in
            Nomad-space.
        :param producer_start_offset: The producer-space byte offset
            corresponding to ``nomad_start_offset``.
        :param anonymize_entities: PII entities to anonymize for ``run-script``
            and ``step1`` content. When ``None``, no anonymization is performed.
        :param flush_partial: When ``True``, emit the trailing partial line
            instead of withholding it (terminal flush).
        :return: A :class:`StepLogDelta` carrying the anonymized bytes fetched
            this cycle, the advanced Nomad-space offset for the next fetch, the
            advanced producer-space offset the writer should persist, the raw
            byte length of the partial line withheld this cycle (``0`` when
            nothing was withheld, including after a forced ceiling flush), and
            whether the fetch itself failed.

        A failed fetch is reported rather than raised. Letting it propagate
        would abort the whole sync cycle for every step in the allocation, not
        just the failing stream — trading a silent per-stream loss for a loud
        whole-cycle one. The caller records the stream's capture as incomplete
        instead, so the failure is surfaced without being mistaken for a valid
        empty log.
        """
        try:
            raw_log_data = self.backend.client.stream_logs.stream(
                alloc_id,
                task=step,
                type_=log_type,
                offset=nomad_start_offset,
            )
        except BaseNomadException:
            logger.exception(
                "Error while fetching %s logs for allocation %s (step %s)",
                log_type,
                alloc_id,
                step,
            )
            return StepLogDelta(
                "",
                nomad_start_offset,
                producer_start_offset,
                0,
                fetch_failed=True,
            )
        pieces = []
        nomad_offset = nomad_start_offset
        for raw_log_data_item in (
            "{" + item for item in raw_log_data.split("{") if item
        ):
            log_data = json.loads(raw_log_data_item)
            if raw_msg := log_data.get("Data"):
                nomad_offset = log_data.get("Offset", nomad_offset)
                pieces.append(b64decode(raw_msg))
        raw_buf = b"".join(pieces)
        anonymizing = _should_anonymize(step, anonymize_entities)
        withheld = 0
        if anonymizing and not flush_partial:
            split = split_complete_lines(
                raw_buf, max_withheld=self.log_anonymization_max_withheld_bytes
            )
            complete, remainder = split.complete, split.remainder
            if split.forced:
                _warn_forced_flush(
                    alloc_id,
                    step,
                    log_type,
                    self.log_anonymization_max_withheld_bytes,
                    "the Nomad cursor can advance",
                )
            # A forced flush empties the remainder, so this is the no-rollback
            # path the docstring describes.
            withheld = len(remainder)
            nomad_offset -= withheld
        else:
            complete = raw_buf
        delta = _decode_and_anonymize(
            complete, anonymize_entities if anonymizing else None
        )
        producer_offset = producer_start_offset + len(delta.encode("utf-8"))
        return StepLogDelta(
            delta,
            nomad_offset,
            producer_offset,
            withheld,
            fetch_failed=False,
        )

    def get_logs_for_allocation(
        self,
        alloc: dict[str, Any],
        initial_logs: dict[str, dict[str, Any]] | None = None,
        anonymize_entities: set[PIIEntity] | None = None,
        *,
        flush_partial: bool = False,
    ) -> dict[str, dict[str, Any]]:
        """Return the delta logs for an allocation since the previous offsets.

        For every persistable ``(step, log_type)`` with a started task state,
        fetch the Nomad log stream starting at the offset provided in
        ``initial_logs`` (or ``0`` when absent). The returned dict holds ONLY
        the bytes fetched this cycle alongside the advanced
        ``f"{log_type}_last_offset"`` (Nomad-space, used as the next fetch
        cursor) and ``f"{log_type}_producer_offset"`` (post-anonymization byte
        count, used by the writer) for each stream; it is not an accumulator
        over cycles.

        The log-capture hold is skipped: it emits nothing, so its streams never
        advance. Including it would add a pair of candidates the terminal drain
        can never mark advanced, spending that drain's whole attempt budget on
        every terminal sync, and would leave the live viewer waiting on a stream
        that only ends when the hold does.

        :param alloc: The allocation details from Nomad.
        :param initial_logs: Per-step starting offsets in the shape
            ``{step: {f"{log_type}_last_offset": int,
            f"{log_type}_producer_offset": int}}``. Content fields are ignored.
        :param anonymize_entities: PII entities to anonymize in run-script /
            step1 output. When ``None``, no anonymization is performed.
        :param flush_partial: When ``True``, emit each stream's trailing partial
            line instead of withholding it (terminal flush).
        :return: A dict containing this cycle's delta log content and the new
            last offsets, shaped
            ``{step: {log_type: delta_text, f"{log_type}_last_offset": int,
            f"{log_type}_producer_offset": int,
            f"{log_type}_withheld": int,
            f"{log_type}_fetch_failed": bool}}``. ``_withheld`` is the raw byte
            length of the partial line withheld this cycle (``0`` when none);
            ``_fetch_failed`` reports a stream whose fetch raised, so the caller
            can record it as an incomplete capture rather than read the absent
            bytes as a valid empty log.
        """
        alloc_id = alloc["ID"]
        task_logs = defaultdict(dict)
        log_type_values = {log_type.value for log_type in TaskLogType}
        for step, payload in (initial_logs or {}).items():
            for key, value in payload.items():
                if isinstance(key, TaskLogType):
                    continue
                if isinstance(key, str) and key in log_type_values:
                    continue
                task_logs[step][key] = value
        task_states = _alloc_task_states(alloc)
        for step, log_type in product(task_states, TaskLogType):
            if not NomadStep.is_persistable(step):
                continue
            if _alloc_step_state(alloc, step).get("StartedAt") is None:
                continue
            last_offset_key = f"{log_type}_last_offset"
            producer_offset_key = f"{log_type}_producer_offset"
            withheld_key = f"{log_type}_withheld"
            fetch_failed_key = f"{log_type}_fetch_failed"
            nomad_start_offset = task_logs[step].get(last_offset_key) or 0
            producer_start_offset = task_logs[step].get(producer_offset_key) or 0
            step_delta = self._fetch_step_log_delta(
                alloc_id,
                step,
                log_type,
                nomad_start_offset,
                producer_start_offset,
                anonymize_entities,
                flush_partial=flush_partial,
            )
            task_logs[step][last_offset_key] = step_delta.nomad_offset
            task_logs[step][producer_offset_key] = step_delta.producer_offset
            task_logs[step][withheld_key] = step_delta.withheld_bytes
            task_logs[step][fetch_failed_key] = step_delta.fetch_failed
            task_logs[step][log_type] = step_delta.text
        return task_logs

    async def _resolve_running_allocation(
        self, queue_item: TaskHistory
    ) -> tuple[dict[str, Any], str] | None:
        """Resolve the current allocation for a running task history.

        Walks any ``FollowupEvalID`` chain to land on the latest allocation. When
        the tracked lookup finds none, the job's evaluations decide. An
        allocation placed by the run's own evaluation chain — the tracked eval or
        a ``BlockedEval`` it spawned once capacity freed — is adopted as the
        run's. Otherwise, while any evaluation is still live (see
        ``_LIVE_EVAL_STATUSES``) the work is queued and the row stays RUNNING
        until ``PENDING_ALLOCATION_TIMEOUT_SECONDS`` elapses from ``started_at``,
        after which the row goes LOST. With every evaluation terminal the row
        goes FAILED. On both paths :meth:`_withdraw_dispatched_job` runs first.
        A job Nomad no longer has goes LOST with nothing to withdraw.

        Every terminal outcome mutates ``queue_item`` and returns ``None`` so the
        caller knows to bail out without further work.

        :param queue_item: The running task history record.
        :return: ``(alloc, job_id)`` when an allocation is found, or ``None``
            when the caller should return early.
        :raises BaseNomadException: If Nomad fails a request other than the
            not-found lookups this method resolves.
        """
        try:
            return self._follow_reschedules(
                queue_item, self.get_allocation_for_task_history(queue_item), {}
            )
        except AllocationNotFoundError:
            logger.debug("Allocation not found for task history %s", queue_item.id)
        try:
            job = await self.get_job_for_task_history(queue_item)
        except JobNotFoundError:
            logger.warning(
                "Lost job and allocation from task history %s", queue_item.id
            )
            queue_item.status = TaskHistoryStatusEnum.LOST
            queue_item.set_failure_reason(
                _terminal_status_reason(TaskHistoryStatusEnum.LOST, {})
            )
            return None
        evaluations = self.backend.job.get_evaluations(job["ID"])
        if (
            resolved := self._find_chain_allocation(queue_item, job["ID"], evaluations)
        ) is not None:
            return resolved
        if any(
            evaluation.get("Status") in _LIVE_EVAL_STATUSES
            for evaluation in evaluations
        ):
            if self._should_escalate_pending_allocation(queue_item):
                logger.warning(
                    "Job %s of task history %s has produced no allocation past the "
                    "pending-allocation timeout; marking LOST",
                    job["ID"],
                    queue_item.id,
                )
                self._withdraw_dispatched_job(
                    job, queue_item, TaskHistoryStatusEnum.LOST
                )
                queue_item.finished_at = utc_now()
                queue_item.status = TaskHistoryStatusEnum.LOST
                queue_item.set_failure_reason(
                    _terminal_status_reason(TaskHistoryStatusEnum.LOST, {})
                )
            return None
        logger.warning(
            "No allocations or pending evaluations found for task history %s",
            queue_item.id,
        )
        self._withdraw_dispatched_job(job, queue_item, TaskHistoryStatusEnum.FAILED)
        queue_item.status = TaskHistoryStatusEnum.FAILED
        queue_item.set_failure_reason(
            "The executor job produced no allocation and has no pending evaluation."
        )
        queue_item.started_at = None
        return None

    def _follow_reschedules(
        self,
        queue_item: TaskHistory,
        alloc: dict[str, Any],
        evaluations_by_id: dict[str, dict[str, Any]],
    ) -> tuple[dict[str, Any], str]:
        """Walk an allocation's ``FollowupEvalID`` chain to its latest successor.

        A follow-up evaluation that found no capacity places its replacement
        through the ``BlockedEval`` it spawned, so each hop is looked up along
        that evaluation's placement chain as ``evaluations_by_id`` records it.

        Only a ``failed`` or ``lost`` allocation has a successor. The timer after
        which Nomad would give up an ``unknown`` allocation is a follow-up evaluation
        too, and its id can stay on the allocation whatever becomes of it. It is
        never followed: the run it leads to is a second one, not a reschedule.

        :param queue_item: The running task history record; its tracked task
            states are reset on every hop, since they belonged to the
            superseded allocation.
        :param alloc: The allocation to start from.
        :param evaluations_by_id: The job's evaluations keyed by id. Empty when
            the caller has not read them, in which case each hop is looked up by
            its follow-up evaluation alone.
        :return: ``(alloc, job_id)`` for the latest allocation in the chain.
        :raises AllocationNotFoundError: If a successor has not been placed yet.
        :raises BaseNomadException: If Nomad fails the allocation lookup.
        """
        job_id = alloc["JobID"]
        while (followup_eval_id := alloc.get("FollowupEvalID")) and (
            alloc.get("ClientStatus") in _REPLACED_ALLOC_STATUSES
            and not self._is_disconnect_timer(followup_eval_id, evaluations_by_id)
        ):
            alloc = self._last_chain_allocation(
                job_id, followup_eval_id, evaluations_by_id
            )
            queue_item.execution_request.tracking["task_states"] = {}
        return alloc, job_id

    def _is_disconnect_timer(
        self, eval_id: str, evaluations_by_id: dict[str, dict[str, Any]]
    ) -> bool:
        """Return whether an evaluation is the timer of a disconnected allocation.

        :param eval_id: The evaluation to classify.
        :param evaluations_by_id: The evaluations the caller has read; one that is
            missing is read from Nomad.
        :return: ``True`` for the timer; ``False`` for any other evaluation, and for
            one Nomad no longer has.
        :raises BaseNomadException: If Nomad fails the lookup other than by not
            finding the evaluation.
        """
        evaluation = evaluations_by_id.get(eval_id)
        if evaluation is None:
            try:
                evaluation = self.backend.evaluation.get_evaluation(eval_id)
            except URLNotFoundNomadException:
                return False
        return evaluation.get("TriggeredBy") == _DISCONNECT_TIMER_TRIGGER

    def _last_chain_allocation(
        self,
        job_id: str,
        eval_id: str,
        evaluations_by_id: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        """Return the allocation placed along an evaluation's placement chain.

        Nomad places work queued for capacity under the ``blocked`` evaluation's
        id, not the evaluation that queued it, so ``eval_id``'s ``BlockedEval``
        links are followed (stopping at a missing link or a cycle) and looked up
        deepest first. ``eval_id`` itself is looked up last, so its own
        placement is still found when it never blocked.

        :param job_id: The Nomad job id.
        :param eval_id: The evaluation the chain starts from.
        :param evaluations_by_id: The job's evaluations keyed by id.
        :return: The first allocation found.
        :raises AllocationNotFoundError: If no evaluation in the chain has
            placed an allocation.
        :raises BaseNomadException: If Nomad fails the allocation lookup.
        """
        chain = [eval_id]
        while (
            blocked_eval_id := evaluations_by_id.get(chain[-1], {}).get("BlockedEval")
        ) and blocked_eval_id not in chain:
            chain.append(blocked_eval_id)
        for blocked_eval_id in reversed(chain[1:]):
            try:
                return self.get_last_allocation(job_id, blocked_eval_id)
            except AllocationNotFoundError:
                logger.debug("No allocation placed by evaluation %s", blocked_eval_id)
        return self.get_last_allocation(job_id, eval_id)

    def _find_chain_allocation(
        self,
        queue_item: TaskHistory,
        job_id: str,
        evaluations: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], str] | None:
        """Find an allocation placed by the run's own evaluation chain.

        Looks the tracked evaluation up along its placement chain, then follows
        any reschedules from what it finds. The tracked evaluation is looked up
        again here, after ``evaluations`` was read: Nomad's scheduler submits an
        evaluation's placements before it marks the evaluation complete, so this
        re-read also sees a placement that landed after the first lookup.

        Matching on the chain rather than on the job alone keeps a job reused
        across runs from adopting another run's allocation.

        :param queue_item: The running task history record.
        :param job_id: The Nomad job id.
        :param evaluations: The job's evaluations as Nomad returned them.
        :return: ``(alloc, job_id)`` for the allocation found, or ``None`` when
            no evaluation in the chain has placed one or a reschedule's
            successor is not yet placed.
        :raises BaseNomadException: If Nomad fails the allocation lookup.
        """
        tracked_eval_id = (queue_item.execution_request.tracking or {}).get(
            "evaluation_id"
        )
        if not tracked_eval_id:
            return None
        evaluations_by_id = _evaluations_by_id(evaluations)
        try:
            return self._follow_reschedules(
                queue_item,
                self._last_chain_allocation(job_id, tracked_eval_id, evaluations_by_id),
                evaluations_by_id,
            )
        except AllocationNotFoundError:
            logger.debug(
                "No allocation placed by the evaluation chain of task history %s",
                queue_item.id,
            )
            return None

    def _withdraw_dispatched_job(
        self,
        job: dict[str, Any],
        queue_item: TaskHistory,
        outcome: TaskHistoryStatusEnum,
    ) -> None:
        """Withdraw a run's own job when its row ends while Nomad may still run it.

        Only a job Nomad dispatched for this run alone is withdrawn. A
        non-parameterized task registers one job per task and target, which
        every such run shares, so withdrawing it would stop the other runs'
        work too; it stays registered. Leaving it registered means Nomad may
        still place and run that work after the row is already terminal, with
        nothing tracking it.

        :param job: The Nomad job dict backing the run.
        :param queue_item: The task history record being terminalized.
        :param outcome: The terminal status the row is about to take.
        """
        if not job.get("Dispatched"):
            logger.info(
                "Job %s of task history %s is shared across runs; leaving it "
                "registered while marking %s",
                job["ID"],
                queue_item.id,
                outcome.name,
            )
            return
        self._withdraw_job(job["ID"], queue_item, outcome)

    def _withdraw_job(
        self,
        job_id: str,
        queue_item: TaskHistory,
        outcome: TaskHistoryStatusEnum,
    ) -> None:
        """Ask Nomad to deregister the job of a run whose row ends before it does.

        The call is best-effort. Withdrawing stops Nomad from still placing work
        the row is about to report terminal. A Nomad error is logged and
        swallowed: holding the row RUNNING instead would block every re-dispatch
        of the same task, target and payload with a 409.

        :param job_id: The Nomad job to deregister.
        :param queue_item: The task history record being terminalized.
        :param outcome: The terminal status the row is about to take.
        """
        try:
            self.backend.job.deregister_job(job_id)
        except BaseNomadException:
            logger.warning(
                "Could not deregister job %s for task history %s; marking %s anyway",
                job_id,
                queue_item.id,
                outcome.name,
                exc_info=True,
            )

    def _stamp_finished_at(
        self, queue_item: TaskHistory, alloc: dict[str, Any]
    ) -> None:
        """Set ``finished_at`` from the allocation's last modification time.

        :param queue_item: The task history record reaching a terminal status.
        :param alloc: The allocation details from Nomad.
        """
        last_modified_timestamp = alloc.get("ModifyTime")
        queue_item.finished_at = (
            self.timestamp_to_datetime(last_modified_timestamp)
            if last_modified_timestamp
            else utc_now()
        )

    async def _sync_task_history(
        self,
        queue_item: TaskHistory,
        writer_session: AsyncSession | None = None,
        on_terminal: TerminalRunHook | None = None,
    ) -> TaskHistory:
        """Synchronize the task history with the current state of the task in Nomad.

        Retrieve the latest allocation, update the status and the execution
        tracking metadata, and persist the delta logs fetched from Nomad into
        ``taskhistory_log`` via :class:`TaskHistoryLogWriter`. Legacy
        ``tracking["task_logs"]`` blobs are migrated into the chunk store on
        the first post-deployment sync via :func:`backfill_legacy_logs`, so
        pre-existing records keep a continuous log stream.

        An allocation that started no task carries no ``TaskStates``, leaving its
        client status as the only signal. One of ``_DEAD_END_ALLOC_STATUSES``
        moves the row out of RUNNING on that signal alone, because a row left
        RUNNING blocks every later dispatch of the same task, target and payload
        with a 409. While the job lives, a pending or running allocation is simply
        still starting and is left alone until
        ``PENDING_ALLOCATION_TIMEOUT_SECONDS`` elapses from ``started_at``, after
        which the row escalates to LOST and :meth:`_withdraw_dispatched_job` runs.
        :meth:`_settle_absent_host` decides on a run whose host stopped answering.
        Once the job is over nothing will advance it, so any other status
        resolves to LOST: an allocation that started no task produced no exit
        code to have earned SUCCESS.

        The tracking metadata is brought up to date before the logs are
        persisted, because ``on_terminal`` runs inside that step and a file
        read resolves the allocation from the tracking metadata: after a
        reschedule it must name the allocation that produced the terminal
        status, not the one before it.

        :param queue_item: The task history record for tracking this execution.
        :param writer_session: The dedicated session to use for log chunk
            persistence. When ``None``, log persistence is skipped.
        :param on_terminal: The caller's hook for a run this sync resolves to a
            terminal status, awaited before the log-capture hold is released.
            Not called when ``writer_session`` is ``None``.
        :return: The updated task history with execution details.
        """
        if queue_item.status != TaskHistoryStatusEnum.RUNNING:
            return queue_item

        previous_allocation_id = queue_item.execution_request.tracking.get(
            "allocation_id"
        )

        resolved = await self._resolve_running_allocation(queue_item)
        if resolved is None:
            return queue_item
        alloc, job_id = resolved

        task_states = _alloc_task_states(alloc)
        stale_skip = _detect_stale_skip(task_states)
        unlaunchable = _detect_unlaunchable(task_states)
        capture_hold_ready = _detect_capture_hold_ready(alloc)

        try:
            job = await self.get_job(job_id)
        except JobNotFoundError:
            queue_item.status = TaskHistoryStatusEnum.LOST
            queue_item.set_failure_reason(
                _terminal_status_reason(TaskHistoryStatusEnum.LOST, alloc)
            )
        else:
            if not self._settle_absent_host(
                queue_item, alloc, job, capture_hold_ready=capture_hold_ready
            ):
                self._apply_terminal_status(
                    queue_item,
                    alloc,
                    job,
                    stale_skip=stale_skip,
                    unlaunchable=unlaunchable,
                    capture_hold_ready=capture_hold_ready,
                )

        queue_item.execution_request.tracking.update(
            allocation_id=alloc["ID"],
            job_id=job_id,
            evaluation_id=alloc["EvalID"],
            task_states=task_states,
        )
        if writer_session is not None:
            await self._persist_nomad_task_logs(
                writer_session=writer_session,
                queue_item=queue_item,
                alloc=alloc,
                previous_allocation_id=previous_allocation_id,
                capture_hold_ready=capture_hold_ready,
                on_terminal=on_terminal,
            )

        queue_item.execution_request.tracking.pop("task_logs", None)
        return queue_item

    def _settle_absent_host(
        self,
        queue_item: TaskHistory,
        alloc: dict[str, Any],
        job: dict[str, Any],
        *,
        capture_hold_ready: bool,
    ) -> bool:
        """Decide on a run whose host stopped answering Nomad.

        An ``unknown`` allocation carries on when its host returns, so nothing is
        concluded from it before that, not even from steps that ended, whose logs
        cannot be read. The wait is bounded by ``PENDING_ALLOCATION_TIMEOUT_SECONDS``,
        and by ``_MAX_ABSENT_HOST_WAIT`` for a longer setting. It ages from the moment
        Nomad noticed, so a short outage late in a long run does not end it;
        ``started_at`` stands in when Nomad does not say.

        Nomad has given a ``lost`` allocation up and places another one when the host
        returns, whatever its steps report, so there is nothing to wait for. An
        allocation gets there when its host had not reported it running yet, or when
        its job was registered without a disconnect strategy.

        In both cases the dispatched job is withdrawn, so that nothing starts later
        and the host ends the script if it does return. The row then goes LOST, unless
        every producing step had ended and so left its outcome.

        A job that runs share is never withdrawn. Its ``lost`` allocation is left to
        :meth:`_apply_terminal_status`, since the replacement does run; an ``unknown``
        one still ends the row at the bound, but the host may carry on with it.

        :param queue_item: The running task history record to stamp.
        :param alloc: The current Nomad allocation dict.
        :param job: The Nomad job dict backing the allocation.
        :param capture_hold_ready: Whether every producing step had stopped behind a
            live hold step, which leaves the outcome known.
        :return: ``True`` when the row is settled for this sync, whether left RUNNING
            or marked LOST; ``False`` to resolve its status from the allocation.
        """
        client_status = alloc.get("ClientStatus")
        if _is_job_over(job, alloc) or client_status not in {
            NomadAllocStatusEnum.UNKNOWN,
            NomadAllocStatusEnum.LOST,
        }:
            return False
        is_unknown = client_status == NomadAllocStatusEnum.UNKNOWN
        if not is_unknown and not job.get("Dispatched"):
            return False
        if is_unknown and not self._is_past_allocation_timeout(
            _unknown_since(alloc) or queue_item.started_at,
            at_most=_MAX_ABSENT_HOST_WAIT,
        ):
            return True
        logger.warning(
            "The host of allocation %s of task history %s is gone and Nomad calls it "
            "%r; ending the run",
            alloc["ID"],
            queue_item.id,
            client_status,
        )
        self._withdraw_dispatched_job(job, queue_item, TaskHistoryStatusEnum.LOST)
        if capture_hold_ready:
            return False
        if is_unknown:
            queue_item.finished_at = utc_now()
        else:
            self._stamp_finished_at(queue_item, alloc)
        queue_item.status = TaskHistoryStatusEnum.LOST
        queue_item.set_failure_reason(_ABSENT_HOST_REASON)
        return True

    def _apply_terminal_status(
        self,
        queue_item: TaskHistory,
        alloc: dict[str, Any],
        job: dict[str, Any],
        *,
        stale_skip: bool,
        unlaunchable: bool,
        capture_hold_ready: bool,
    ) -> None:
        """Resolve and stamp the task history's status from the allocation.

        Two detection paths, tried in order. The first keys on per-step task
        states and fires while a hold still holds the allocation, so a held task
        reaches its final status without waiting out the hold window. The second
        is the pre-hold behaviour, retained unchanged both for allocations from
        jobs registered before the hold step existed and as the fallback for any
        case where Nomad skips a step rather than marking it ``dead``.

        A prestart sentinel abort overrides the derived status on either path:
        both aborts leave a *failed* prestart step behind and a failed
        allocation, either of which would otherwise be reported as an ordinary
        payload failure. Where both fired, staleness wins — see
        :func:`_sentinel_status`. Each sentinel is read off its own step's task
        state, so the resolved status does not depend on the order Nomad ran the
        two prestart tasks in.

        An operator stop overrides a success but never a failure, matching
        :meth:`get_task_history_status_from_alloc_status`, where ``stopped``
        guards only the ``COMPLETE`` arm: a payload that already failed is
        reported ``FAILED`` even when a stop lands in the same window, so the
        failure is not relabelled as an operator action.

        A dead-end LOST gets here only for a job that runs share or that is over:
        :meth:`_settle_absent_host` withdraws a live dispatched job and stamps the row
        first.

        When the allocation still has no task states and a non-terminal client
        status, :meth:`_should_escalate_pending_allocation` may escalate the
        row to LOST once ``PENDING_ALLOCATION_TIMEOUT_SECONDS`` has elapsed
        since ``started_at``. :meth:`_withdraw_dispatched_job` runs first. The
        finish time is ``utc_now()`` rather than the allocation's
        ``ModifyTime``, which may predate the timeout on a never-placed
        allocation and would under-report ``duration``.

        :param queue_item: The running task history record to stamp.
        :param alloc: The current Nomad allocation dict.
        :param job: The Nomad job dict backing the allocation.
        :param stale_skip: Whether the staleness preamble aborted the run.
        :param unlaunchable: Whether the launch check aborted the run because
            the node could not resolve the command chain.
        :param capture_hold_ready: Whether every producing step has stopped
            behind a live hold step.
        """
        task_states = _alloc_task_states(alloc)
        sentinel = _sentinel_status(
            stale_skip=stale_skip,
            unlaunchable=unlaunchable,
            already_started=_detect_start_check_exit(alloc, ALREADY_STARTED_EXIT_CODE),
        )
        if capture_hold_ready:
            self._stamp_finished_at(queue_item, alloc)
            if sentinel is not None:
                queue_item.status = sentinel
                queue_item.set_failure_reason(_terminal_status_reason(sentinel, alloc))
                return
            status = _status_from_step_states(alloc)
            if job.get("Stop", False) and status is not TaskHistoryStatusEnum.FAILED:
                status = TaskHistoryStatusEnum.STOPPED
            status = _lost_if_replaced(status, alloc)
            queue_item.status = status
            queue_item.set_failure_reason(_terminal_status_reason(status, alloc))
            return

        if _is_job_over(job, alloc):
            self._stamp_finished_at(queue_item, alloc)
            if sentinel is not None:
                queue_item.status = sentinel
                queue_item.set_failure_reason(_terminal_status_reason(sentinel, alloc))
                return
            status = self.get_task_history_status_from_alloc_status(
                alloc.get("ClientStatus"),
                queue_item.status,
                stopped=job.get("Stop", False),
            )
            status = _lost_if_replaced(status, alloc)
            queue_item.status = (
                status
                if task_states or status in _DEAD_END_ALLOC_STATUSES
                else TaskHistoryStatusEnum.LOST
            )
            queue_item.set_failure_reason(
                _terminal_status_reason(queue_item.status, alloc)
            )
            return

        if task_states:
            return
        dead_end_status = self.get_task_history_status_from_alloc_status(
            alloc.get("ClientStatus"),
            stopped=job.get("Stop", False),
        )
        if dead_end_status in _DEAD_END_ALLOC_STATUSES:
            logger.warning(
                "Allocation %s of task history %s reports %r with no task "
                "states; marking %s",
                alloc["ID"],
                queue_item.id,
                alloc.get("ClientStatus"),
                dead_end_status,
            )
            self._stamp_finished_at(queue_item, alloc)
            queue_item.status = dead_end_status
            queue_item.set_failure_reason(
                _terminal_status_reason(dead_end_status, alloc)
            )
        elif self._should_escalate_pending_allocation(queue_item):
            logger.warning(
                "Allocation %s of task history %s has remained without task "
                "states past the pending-allocation timeout; marking LOST",
                alloc["ID"],
                queue_item.id,
            )
            self._withdraw_dispatched_job(job, queue_item, TaskHistoryStatusEnum.LOST)
            queue_item.finished_at = utc_now()
            queue_item.status = TaskHistoryStatusEnum.LOST
            queue_item.set_failure_reason(
                _terminal_status_reason(TaskHistoryStatusEnum.LOST, alloc)
            )

    def _should_escalate_pending_allocation(self, queue_item: TaskHistory) -> bool:
        """Return whether a run with no started task has outlived the age bound.

        Ages from ``queue_item.started_at`` so the bound does not reset across a
        FollowupEvalID reschedule chain. A missing ``started_at`` never
        escalates: the row has not entered RUNNING in a measurable way.

        :param queue_item: The RUNNING task history row under sync.
        :return: ``True`` when the configured bound has elapsed.
        """
        return self._is_past_allocation_timeout(queue_item.started_at)

    @staticmethod
    def _is_past_allocation_timeout(
        since: datetime | None, *, at_most: timedelta | None = None
    ) -> bool:
        """Return whether ``PENDING_ALLOCATION_TIMEOUT_SECONDS`` elapsed since a time.

        :param since: The time to age from, or ``None`` when it is not known.
        :param at_most: A bound that applies when the configured one is longer.
        :return: ``True`` when the bound has elapsed; ``False`` for ``None``.
        """
        if since is None:
            return False
        from app.tasks import (  # noqa: PLC0415 - tasks.config imports NomadExecutor from this module (cycle)
            config as tasks_config,
        )

        bound = tasks_config.tasks_settings.PENDING_ALLOCATION_TIMEOUT_SECONDS
        if at_most is not None:
            bound = min(bound, at_most.total_seconds())
        elapsed = utc_now() - make_datetime_utc(since)
        return elapsed.total_seconds() >= bound

    async def _persist_nomad_task_logs(
        self,
        *,
        writer_session: AsyncSession,
        queue_item: TaskHistory,
        alloc: dict[str, Any],
        previous_allocation_id: str | None,
        capture_hold_ready: bool = False,
        on_terminal: TerminalRunHook | None = None,
    ) -> None:
        """Persist this sync cycle's delta logs into the chunk store.

        Resets the fetch frontier (both cursors zeroed, ``producer_epoch``
        stamped to the new allocation's ``CreateIndex``) for every stream when
        Nomad reschedules to a new allocation so the fetcher reads the new
        allocation from the start; the epoch is threaded into every write so a
        sync that overlapped the switch cannot append superseded bytes.

        :param writer_session: The dedicated session used for log chunk
            persistence, supplied by the caller.
        :param queue_item: The running task history record.
        :param alloc: The current Nomad allocation dict.
        :param previous_allocation_id: The ``allocation_id`` stored in
            ``tracking`` at the start of this sync cycle, or ``None`` when the
            record has not yet landed on an allocation.
        :param capture_hold_ready: Whether the allocation's producing steps have
            all stopped behind a live hold step. Gates both the ``COMPLETE``
            verdict and the release signal: while it is ``False`` some producer
            may still be writing, so no stream can be called drained and the
            hold must not be cut short.
        :param on_terminal: The caller's hook for a run that has reached a
            terminal status. It is awaited after the logs are stored and before
            the hold is released, so a read it makes comes before the release
            that lets a client short of disk space collect the allocation. That
            is best effort, not a guarantee that the files are there: the hold
            also ends by itself at its deadline, and an allocation registered
            before the hold existed has none. The hold is released whether the
            hook returns or raises.
        """
        alloc_id = alloc["ID"]
        alloc_epoch = alloc["CreateIndex"]
        legacy_logs = decompress_legacy_logs(queue_item)
        if legacy_logs:
            await backfill_legacy_logs(writer_session, queue_item.id, legacy_logs)

        if previous_allocation_id is not None and previous_allocation_id != alloc_id:
            await TaskHistoryLogWriter.drain_and_reset_producer_frontier(
                writer_session, queue_item.id, new_producer_epoch=alloc_epoch
            )

        initial_offsets = await self._build_initial_log_offsets(
            writer_session, queue_item.id, alloc_epoch
        )
        task_logs = self.get_logs_for_allocation(
            alloc,
            initial_offsets,
            queue_item.anonymized_entities,
        )

        force_flush = queue_item.status != TaskHistoryStatusEnum.RUNNING
        await self._write_nomad_deltas(
            writer_session,
            queue_item.id,
            alloc_epoch,
            task_logs,
            force_flush=force_flush,
        )
        if force_flush:
            drain_failures = await self._drain_terminal_logs(
                writer_session,
                queue_item,
                alloc,
                alloc_epoch,
                capture_hold_ready=capture_hold_ready,
            )
            await self._force_flush_remaining_streams(writer_session, queue_item.id)
            await self._record_capture_outcomes(
                writer_session,
                queue_item,
                alloc,
                task_logs,
                alloc_epoch,
                drain_failures=drain_failures,
                capture_hold_ready=capture_hold_ready,
            )
            try:
                if on_terminal is not None:
                    await on_terminal(queue_item)
            finally:
                if capture_hold_ready:
                    await self._release_capture_hold(alloc)

    async def _record_capture_outcomes(
        self,
        writer_session: AsyncSession,
        queue_item: TaskHistory,
        alloc: dict[str, Any],
        task_logs: dict[str, dict[str, Any]],
        alloc_epoch: int,
        *,
        drain_failures: set[tuple[str, TaskLogType]],
        capture_hold_ready: bool,
    ) -> None:
        """Record a capture verdict for every stream this allocation produced.

        Writes a row per started ``(step, stream)`` pair even when the stream
        emitted nothing, which is what lets a reader tell a silent step from a
        lost one — the ordinary write path creates no row for an empty stream.
        The hold step is skipped: it produces no task output and its own stream
        only ends when the hold does.

        A stream earns ``COMPLETE`` only when its own fetch succeeded *and* the
        producer set is known to be finished. Where a hold is present but not
        yet releasable, some step may still be writing, so "this stream is at
        EOF" is not yet knowable and every verdict is capped at ``INCOMPLETE``.
        An allocation with no hold at all — one registered before the hold step
        existed — has nothing to wait on, so a clean fetch earns ``COMPLETE``
        there on its own.

        :param writer_session: The dedicated session used for log persistence.
        :param queue_item: The task history record reaching a terminal status.
        :param alloc: The current Nomad allocation dict.
        :param task_logs: This cycle's per-step log payloads, carrying the
            per-stream ``_fetch_failed`` flags from the pre-drain fetch.
        :param alloc_epoch: The allocation ``CreateIndex`` the verdicts describe,
            so a verdict from a superseded allocation cannot overwrite a newer.
        :param drain_failures: The ``(step, stream)`` pairs whose re-fetch failed
            during the terminal drain. A first fetch that succeeded says nothing
            about the tail — the drain exists because ``logmon`` flushes
            asynchronously — so a failure there means bytes may be missing.
        :param capture_hold_ready: Whether the producing steps have all stopped
            behind a live hold step.
        """
        # Presence is a membership test, not a readable state: a hold whose
        # state is missing or malformed is still a hold, and treating it as
        # absent would grant COMPLETE while a producer may still be writing.
        hold_present = NomadStep.LOG_CAPTURE_HOLD in _alloc_task_states(alloc)
        capture_known_final = capture_hold_ready or not hold_present
        for step in _alloc_task_states(alloc):
            if not NomadStep.is_persistable(step):
                continue
            if _alloc_step_state(alloc, step).get("StartedAt") is None:
                continue
            for stream in TaskLogType:
                fetch_failed = (
                    bool(task_logs.get(step, {}).get(f"{stream}_fetch_failed"))
                    or (step, stream) in drain_failures
                )
                capture_status = (
                    LogCaptureStatusEnum.COMPLETE
                    if capture_known_final and not fetch_failed
                    else LogCaptureStatusEnum.INCOMPLETE
                )
                await TaskHistoryLogWriter.record_capture_status(
                    writer_session,
                    queue_item.id,
                    source=step,
                    stream=stream,
                    capture_status=capture_status,
                    producer_epoch=alloc_epoch,
                )

    async def _release_capture_hold(self, alloc: dict[str, Any]) -> None:
        """Signal the log-capture-hold step so Nomad may collect the allocation.

        Re-reads the allocation first, because ``alloc`` is stale by the time a
        release is due and the hold only reaches ``running`` shortly after the
        last producing step dies. This is the only chance to release: the caller
        has already stamped a terminal status, and the sync sweep only revisits
        ``RUNNING`` histories. So the re-read polls on
        :data:`_CAPTURE_HOLD_RELEASE_MAX_ATTEMPTS` and
        :data:`_CAPTURE_HOLD_RELEASE_INTERVAL_SECONDS` to wait out the hold's poststop
        start window, which both callers can land inside. The budget is only
        ever spent there: a hold already running is signalled on the first read,
        and one past signalling is abandoned on it. A hold still not running
        when the attempts run out keeps the allocation until its own deadline,
        which is the bound the design accepts.

        A failed release is not a failed capture. The bytes are already
        persisted by the time this runs, and the step self-expires at its
        deadline, so the failure is logged and the verdicts stand.

        :param alloc: The Nomad allocation dict read at the start of the sync.
        """
        alloc_id = alloc["ID"]
        hold_state = None
        for attempt in range(_CAPTURE_HOLD_RELEASE_MAX_ATTEMPTS):
            if attempt:
                await asyncio.sleep(_CAPTURE_HOLD_RELEASE_INTERVAL_SECONDS)
            try:
                current = self.backend.allocation.get_allocation(alloc_id)
            except BaseNomadException:
                logger.warning(
                    "Could not re-read allocation %s to release the log-capture "
                    "hold; it will expire at its own deadline",
                    alloc_id,
                    exc_info=True,
                )
                return
            hold_state = _capture_hold_step_state(current)
            if hold_state == NOMAD_RUNNING_TASK_STATE:
                break
            if hold_state is None or hold_state == NOMAD_DEAD_TASK_STATE:
                # Absent, unreadable, or already over — waiting cannot make any
                # of those signallable.
                break

        if hold_state != NOMAD_RUNNING_TASK_STATE:
            logger.debug(
                "Log-capture hold on allocation %s is %r rather than running; "
                "leaving it to expire at its own deadline",
                alloc_id,
                hold_state,
            )
            return
        try:
            self.backend.client.allocation.signal_allocation(
                alloc_id,
                _CAPTURE_HOLD_RELEASE_SIGNAL,
                task=NomadStep.LOG_CAPTURE_HOLD,
            )
        except BaseNomadException, ValueError:
            # ``signal_allocation`` decodes the response body, so a non-JSON or
            # empty body surfaces as a ValueError rather than a Nomad error.
            logger.warning(
                "Could not release the log-capture hold on allocation %s; it will "
                "expire at its own deadline",
                alloc_id,
                exc_info=True,
            )

    async def _drain_terminal_logs(
        self,
        writer_session: AsyncSession,
        queue_item: TaskHistory,
        alloc: dict[str, Any],
        alloc_epoch: int,
        *,
        capture_hold_ready: bool = False,
    ) -> set[tuple[str, TaskLogType]]:
        """Fetch Nomad logs after terminal detection until every stream is quiet.

        Nomad's ``logmon`` flushes stdout/stderr to the readable log file
        asynchronously, so the single terminal fetch in
        :meth:`_persist_nomad_task_logs` can miss a tail ``logmon`` had not yet
        written, most visibly the burst of output right before process exit.
        This bounded loop gives ``logmon`` a short interval to catch up, then
        re-reads from the persisted ``TaskHistoryLogState`` cursors, repeating
        until every started ``(step, stream)`` has advanced at least once and
        then gone quiet, or ``terminal_log_drain_max_attempts`` is reached. The
        writer's producer-offset dedup keeps every re-fetch idempotent, so an
        overlapping read cannot double-write.

        Advancement is tracked per stream, not per task: the loop early-exits
        only once every candidate stream has itself advanced-then-quieted. A
        stream that has not yet produced anything keeps the loop polling to the
        attempt cap, so a stream whose first post-terminal flush lands after a
        sibling stream already drained is not dropped, and a task that writes to
        only one stream polls the full window (correctness over latency; the
        window is ``hot``-tunable).

        When ``capture_hold_ready`` is set, every producing step is already dead
        behind a live hold, so no stream can start writing later and the
        allocation's logs stay readable. The first re-fetch, a full interval
        after the pre-drain fetch, that returns no new bytes on any stream then
        means every stream is read to EOF, and the drain ends there instead of
        waiting out the budget for streams that will never advance. The quiet
        re-fetch must be one in which every stream's read succeeded, since a
        failed read returns no bytes either. A re-fetch that still returns bytes
        keeps it polling, so a tail ``logmon`` flushes late is still read.

        Anonymization withholds each stream's trailing partial line until a
        newline completes it, so a stream holding a partial looks quiet. The
        early-exit is suppressed while any stream is still withholding, and a
        final ``flush_partial`` pass after the loop emits any line that never
        received a newline (a process exiting without one) so it is persisted
        rather than dropped.

        :param writer_session: The dedicated log writer session.
        :param queue_item: The terminal task history record being drained.
        :param alloc: The current Nomad allocation dict.
        :param alloc_epoch: The allocation's ``CreateIndex``, threaded into each
            write so a superseded allocation's bytes are discarded.
        :param capture_hold_ready: Whether the allocation's producing steps have
            all stopped behind a live hold step, which lets one quiet re-fetch
            end the drain.
        :return: The ``(step, stream)`` pairs whose re-fetch failed at any point
            during the drain, so the caller can record their capture as
            incomplete rather than trust the pre-drain fetch alone.
        """
        advanced: set[tuple[str, TaskLogType]] = set()
        candidates: set[tuple[str, TaskLogType]] = set()
        fetch_failures: set[tuple[str, TaskLogType]] = set()
        for _ in range(self.terminal_log_drain_max_attempts):
            await asyncio.sleep(self.terminal_log_drain_interval)
            initial_offsets = await self._build_initial_log_offsets(
                writer_session, queue_item.id, alloc_epoch
            )
            task_logs = self.get_logs_for_allocation(
                alloc, initial_offsets, queue_item.anonymized_entities
            )
            candidates.update(
                (step, log_type) for step in task_logs for log_type in TaskLogType
            )
            failed_now = {
                (step, log_type)
                for step in task_logs
                for log_type in TaskLogType
                if task_logs[step].get(f"{log_type}_fetch_failed")
            }
            fetch_failures.update(failed_now)
            produced = {
                (step, log_type)
                for step in task_logs
                for log_type in TaskLogType
                if task_logs[step].get(log_type)
            }
            withholding = {
                (step, log_type)
                for step in task_logs
                for log_type in TaskLogType
                if task_logs[step].get(f"{log_type}_withheld")
            }
            if produced:
                advanced |= produced
                await self._write_nomad_deltas(
                    writer_session,
                    queue_item.id,
                    alloc_epoch,
                    task_logs,
                    force_flush=True,
                )
            elif not withholding and (
                advanced == candidates or (capture_hold_ready and not failed_now)
            ):
                break

        # Terminal flush: emit any trailing line that never received a newline.
        # Runs on both loop-exit branches so a withheld remainder is never lost.
        # Gated on whether withholding was even possible, not on the drain's
        # polling budget -- ``_should_anonymize`` requires truthy entities, so
        # this is an exact substitution that keeps AC3's no-loss guarantee
        # independent of ``terminal_log_drain_max_attempts``.
        if not queue_item.anonymized_entities:
            return fetch_failures
        final_offsets = await self._build_initial_log_offsets(
            writer_session, queue_item.id, alloc_epoch
        )
        final_logs = self.get_logs_for_allocation(
            alloc,
            final_offsets,
            queue_item.anonymized_entities,
            flush_partial=True,
        )
        fetch_failures.update(
            (step, log_type)
            for step in final_logs
            for log_type in TaskLogType
            if final_logs[step].get(f"{log_type}_fetch_failed")
        )
        await self._write_nomad_deltas(
            writer_session,
            queue_item.id,
            alloc_epoch,
            final_logs,
            force_flush=True,
        )
        return fetch_failures

    @staticmethod
    async def _build_initial_log_offsets(
        writer_session: AsyncSession,
        task_history_id: int,
        current_epoch: int,
    ) -> dict[str, dict[str, Any]]:
        """Return the per-stream ``initial_logs`` dict for the current cycle.

        Seeds each stream's next-fetch cursor from its durable
        ``TaskHistoryLogState`` row, but only when the row belongs to the
        current allocation — its ``producer_epoch`` matches ``current_epoch``
        or is the ``0`` legacy/unknown sentinel that trusts the migration
        backfill. A row stamped to a known *different* allocation holds a cursor
        in that allocation's byte space, so it is skipped and the stream
        restarts from ``0`` rather than reusing a superseded cursor.

        :param writer_session: The dedicated log writer session.
        :param task_history_id: The task history identifier.
        :param current_epoch: The running allocation's ``CreateIndex``.
        :return: A dict shaped
            ``{source: {f"{stream.value}_last_offset": int,
            f"{stream.value}_producer_offset": int}}``.
        """
        state_rows = await TaskHistoryLogStateManager.list_for_task(
            writer_session, task_history_id
        )
        initial_offsets = defaultdict(dict)
        for row in state_rows:
            if row.producer_epoch not in (0, current_epoch):
                continue
            initial_offsets[row.source][f"{row.stream.value}_last_offset"] = (
                row.producer_fetch_offset
            )
            initial_offsets[row.source][f"{row.stream.value}_producer_offset"] = (
                row.producer_offset
            )
        return initial_offsets

    @staticmethod
    async def _write_nomad_deltas(
        writer_session: AsyncSession,
        task_history_id: int,
        alloc_epoch: int,
        task_logs: dict[str, dict[str, Any]],
        *,
        force_flush: bool,
    ) -> None:
        """Append this cycle's delta bytes to the chunk store.

        :param writer_session: The dedicated log writer session.
        :type writer_session: AsyncSession
        :param task_history_id: The task history identifier.
        :type task_history_id: int
        :param alloc_epoch: The current Nomad allocation's ``CreateIndex``,
            stamped onto the state row so a write from a superseded allocation
            is discarded by the writer's epoch guard.
        :param task_logs: The per-step/per-stream delta dict returned by
            :meth:`get_logs_for_allocation`.
        :type task_logs: dict[str, dict[str, Any]]
        :param force_flush: Whether the caller is draining staging on a
            terminal sync.
        :type force_flush: bool
        """
        for step, payload in task_logs.items():
            for log_type in TaskLogType:
                delta_text = payload.get(log_type) or ""
                if not delta_text and not force_flush:
                    continue
                producer_fetch_offset = payload.get(f"{log_type.value}_last_offset", 0)
                producer_offset = payload.get(f"{log_type.value}_producer_offset", 0)
                await TaskHistoryLogWriter.append(
                    writer_session,
                    task_history_id,
                    source=step,
                    stream=log_type,
                    new_bytes=delta_text.encode("utf-8"),
                    producer_offset_after=producer_offset,
                    producer_fetch_offset_after=producer_fetch_offset,
                    producer_epoch=alloc_epoch,
                    force_flush=force_flush,
                )

    @staticmethod
    async def _force_flush_remaining_streams(
        writer_session: AsyncSession, task_history_id: int
    ) -> None:
        """Drain every known stream's staging buffer on a terminal sync.

        :param writer_session: The dedicated log writer session.
        :type writer_session: AsyncSession
        :param task_history_id: The task history identifier.
        :type task_history_id: int
        """
        for row in await TaskHistoryLogStateManager.list_for_task(
            writer_session, task_history_id
        ):
            await TaskHistoryLogWriter.append(
                writer_session,
                task_history_id,
                source=row.source,
                stream=row.stream,
                new_bytes=b"",
                force_flush=True,
            )

    async def task_needs_job_register(self, task: Task) -> bool:
        """Determine whether a job needs to be registered for the task.

        Checks the task's configuration to decide if a job should be registered. If the
        task is a parameterized job, it checks if the job exists and if it has been
        updated since the last submission. For other job types, it currently assumes
        that a new job needs to be created.

        :param task: The task to evaluate.
        :type task: Task
        :return: `True` if a new job needs to be created, otherwise ``False``.
        :rtype: bool
        :raises BaseNomadException: If there is an issue communicating with the Nomad
            backend.
        """
        if task.data.get("ParameterizedJob"):
            try:
                job = await self.get_job(task.data["ID"])
            except JobNotFoundError:
                return True
            return (submit_time := job.get("SubmitTime")) is None or make_datetime_utc(
                task.updated_at or task.created_at
            ) > self.timestamp_to_datetime(submit_time)
        return True

    def _stream_log_timing(
        self,
        stream_start: float | None,
        params: dict[str, Any],
        start_offset: int,
    ) -> tuple[float, Any]:
        """Compute elapsed time and offset for Nomad log stream log messages.

        :param stream_start: Monotonic time when the HTTP body read started, or
            ``None`` if the stream had not reached that phase yet.
        :type stream_start: float | None
        :param params: Query parameters for the log request (may include updated
            ``offset`` from framed chunks).
        :type params: dict[str, Any]
        :param start_offset: Initial offset passed into the stream request.
        :type start_offset: int
        :return: Elapsed seconds since ``stream_start`` (0 if unknown) and the
            offset value to include in logs.
        :rtype: tuple[float, Any]
        """
        elapsed = time.monotonic() - stream_start if stream_start is not None else 0
        offset = params.get("offset", start_offset)
        return elapsed, offset

    def _log_stream_timeout(
        self,
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        stream_start: float | None,
        params: dict[str, Any],
        start_offset: int,
    ) -> None:
        """Log a socket read timeout while streaming Nomad task logs.

        :param alloc_id: Nomad allocation ID.
        :type alloc_id: str
        :param step: Task step name.
        :type step: str
        :param log_type: Log stream type (stdout/stderr).
        :type log_type: TaskLogType
        :param stream_start: Monotonic time when body read started, or ``None``.
        :type stream_start: float | None
        :param params: Request query parameters.
        :type params: dict[str, Any]
        :param start_offset: Initial stream offset.
        :type start_offset: int
        """
        elapsed, offset = self._stream_log_timing(stream_start, params, start_offset)
        logger.warning(
            "Nomad log stream sock_read timeout alloc_id=%s step=%s log_type=%s "
            "offset=%s elapsed=%.2fs timeout=%ss. "
            "Consider increasing TASKS__NOMAD__LOG_SOCKET_READ_TIMEOUT (current: %s)",
            alloc_id,
            step,
            log_type,
            offset,
            elapsed,
            self.log_socket_read_timeout,
            self.log_socket_read_timeout,
        )

    def _log_stream_cancelled(
        self,
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        stream_start: float | None,
        params: dict[str, Any],
        start_offset: int,
    ) -> None:
        """Log that a Nomad log stream was cancelled.

        :param alloc_id: Nomad allocation ID.
        :type alloc_id: str
        :param step: Task step name.
        :type step: str
        :param log_type: Log stream type (stdout/stderr).
        :type log_type: TaskLogType
        :param stream_start: Monotonic time when body read started, or ``None``.
        :type stream_start: float | None
        :param params: Request query parameters.
        :type params: dict[str, Any]
        :param start_offset: Initial stream offset.
        :type start_offset: int
        """
        elapsed, offset = self._stream_log_timing(stream_start, params, start_offset)
        logger.info(
            "Nomad log stream cancelled alloc_id=%s step=%s log_type=%s "
            "offset=%s elapsed=%.2fs",
            alloc_id,
            step,
            log_type,
            offset,
            elapsed,
        )

    def _log_stream_client_error(
        self,
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        stream_start: float | None,
        params: dict[str, Any],
        start_offset: int,
    ) -> None:
        """Log an aiohttp :exc:`~aiohttp.ClientError` while streaming Nomad logs.

        :param alloc_id: Nomad allocation ID.
        :type alloc_id: str
        :param step: Task step name.
        :type step: str
        :param log_type: Log stream type (stdout/stderr).
        :type log_type: TaskLogType
        :param stream_start: Monotonic time when body read started, or ``None``.
        :type stream_start: float | None
        :param params: Request query parameters.
        :type params: dict[str, Any]
        :param start_offset: Initial stream offset.
        :type start_offset: int
        """
        elapsed, offset = self._stream_log_timing(stream_start, params, start_offset)
        logger.error(
            "Error fetching Nomad logs (ClientError) alloc_id=%s step=%s "
            "log_type=%s offset=%s elapsed=%.2fs",
            alloc_id,
            step,
            log_type,
            offset,
            elapsed,
        )

    async def _push_logs_to_queue(
        self,
        alloc: dict[str, Any],
        step: str,
        log_type: TaskLogType,
        queue: LogSink,
        start_offset: int = 0,
        anonymize_entities: set[PIIEntity] | None = None,
        *,
        on_forced_flush: Callable[[], None] | None = None,
        on_remainder: Callable[[], None] | None = None,
        files: LogFileStarts | None = None,
    ) -> None:
        """Push logs to the asynchronous queue for processing.

        Anonymization runs on complete lines only, so the trailing partial line
        of each frame is withheld in ``pending`` and carried across reconnects
        until a newline completes it (see :meth:`_decode_live_frame`). When the
        stream ends with a withheld remainder still pending -- a process
        exiting without a trailing newline -- it is redacted and pushed to the
        queue before the ``msg=None`` sentinel, so it is delivered rather than
        dropped.

        :param alloc: The allocation details containing the task states.
        :param step: The task step name.
        :param log_type: The type of log to stream ('stdout' or 'stderr').
        :param queue: The sink to push log lines into.
        :param start_offset: The offset to start reading logs from. Defaults to ``0``.
        :param anonymize_entities: PII entities to anonymize in run-script /
            step1 output. When ``None``, no anonymization is performed.
        :param on_forced_flush: Called right before a line the withheld-bytes
            ceiling forced out is pushed, or ``None`` when nothing listens.
        :param on_remainder: Called right before the remainder the stream ended
            on is pushed, or ``None`` when nothing listens.
        :param files: Records where each rotated file starts as the stream
            reads it, which places a reconnect once Nomad has deleted an older
            file; or ``None`` to reconnect at the cumulative offset as it is.
        """
        timeout = ClientTimeout(sock_read=self.log_socket_read_timeout)
        params = {
            "task": step,
            "type": log_type,
            "follow": "true",
            "offset": start_offset,
        }
        state = "running"
        pending = WithheldLineBuffer()
        while state == "running":
            alloc_id = alloc["ID"]
            stream_start = None
            try:
                state, alloc, stream_start = await self._consume_placed_stream(
                    alloc=alloc,
                    step=step,
                    log_type=log_type,
                    queue=queue,
                    params=params,
                    client_timeout=timeout,
                    anonymize_entities=anonymize_entities,
                    pending=pending,
                    on_forced_flush=on_forced_flush,
                    files=files,
                    reconnecting=params["offset"] != start_offset,
                )
            except asyncio.CancelledError:
                self._log_stream_cancelled(
                    alloc_id,
                    step,
                    log_type,
                    stream_start,
                    params,
                    start_offset,
                )
                raise

            if state == _NOMAD_LOG_STREAM_SOCK_TIMEOUT:
                self._log_stream_timeout(
                    alloc_id,
                    step,
                    log_type,
                    stream_start,
                    params,
                    start_offset,
                )
                break
            if state == _NOMAD_LOG_STREAM_CLIENT_ERROR:
                self._log_stream_client_error(
                    alloc_id,
                    step,
                    log_type,
                    stream_start,
                    params,
                    start_offset,
                )
                break
        if pending:
            decoded_msg = await asyncio.to_thread(
                _decode_and_anonymize, pending.drain(), anonymize_entities or None
            )
            if on_remainder is not None:
                on_remainder()
            await queue.put(
                TaskLog(
                    step=step,
                    type=log_type,
                    msg=decoded_msg,
                    offset=params["offset"],
                )
            )
        await queue.put(TaskLog(step=step, type=log_type, msg=None))

    async def _consume_placed_stream(
        self,
        *,
        alloc: dict[str, Any],
        step: str,
        log_type: TaskLogType,
        queue: LogSink,
        params: dict[str, Any],
        client_timeout: ClientTimeout,
        anonymize_entities: set[PIIEntity] | None,
        pending: WithheldLineBuffer,
        on_forced_flush: Callable[[], None] | None,
        files: LogFileStarts | None,
        reconnecting: bool,
    ) -> tuple[str, dict[str, Any], float | None]:
        """Run one connection of a follow, placed past any deleted rotated file.

        A first connection, or one to a log that has not rotated, requests the
        cumulative offset as it is. A reconnect after a rotation is shifted
        past what Nomad deleted, and a reconnect a deletion misplaced is made
        again with the newer shift, up to :data:`_LOG_SHIFT_MAX_CHANGES` times.
        A reconnect requested as it is, or one whose shift cannot be placed,
        may land inside a file the follow never saw begin, so its first data
        frame is not taken as where that file starts.

        :param alloc: Nomad allocation dictionary.
        :param step: Task step name.
        :param log_type: ``stdout`` or ``stderr``.
        :param queue: Sink to push log lines into.
        :param params: Mutable request query parameters, ``offset`` cumulative.
        :param client_timeout: aiohttp client timeout.
        :param anonymize_entities: Optional PII entities to redact.
        :param pending: Caller-owned withheld-line buffer.
        :param on_forced_flush: Called right before a forced release is pushed.
        :param files: Records where each rotated file starts, or ``None``.
        :param reconnecting: Whether the follow has taken data on an earlier
            connection; one that returned with nothing, such as a step that
            had not started yet, does not make the next a reconnect.
        :return: What :meth:`_consume_nomad_log_stream` returns; a failed shift
            probe, or a reconnect misplaced every time, is a client error.
        """
        stream = partial(
            self._consume_nomad_log_stream,
            step=step,
            log_type=log_type,
            queue=queue,
            params=params,
            client_timeout=client_timeout,
            anonymize_entities=anonymize_entities,
            pending=pending,
            on_forced_flush=on_forced_flush,
            files=files,
        )
        if not reconnecting or files is None or not files.rotated:
            return await stream(
                alloc=alloc,
                request_offset=None,
                confirm=None,
                placed=not reconnecting,
            )
        stream_start = None
        for _ in range(_LOG_SHIFT_MAX_CHANGES):
            try:
                request_offset, confirm = await self._place_reconnect(
                    alloc["ID"], step, log_type, files, params, pending
                )
            except TimeoutError, ClientError:
                return (_NOMAD_LOG_STREAM_CLIENT_ERROR, alloc, stream_start)
            state, alloc, stream_start = await stream(
                alloc=alloc,
                request_offset=request_offset,
                confirm=confirm,
                placed=request_offset is not None,
            )
            if state != _NOMAD_LOG_STREAM_MISPLACED:
                return (state, alloc, stream_start)
        logger.warning(
            "Nomad log stream gave up reconnecting at offset=%s alloc_id=%s "
            "step=%s log_type=%s; Nomad deleted rotated files %s times while it "
            "reconnected",
            params["offset"],
            alloc["ID"],
            step,
            log_type,
            _LOG_SHIFT_MAX_CHANGES,
        )
        return (_NOMAD_LOG_STREAM_CLIENT_ERROR, alloc, stream_start)

    async def _place_reconnect(
        self,
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        files: LogFileStarts,
        params: dict[str, Any],
        pending: WithheldLineBuffer,
    ) -> tuple[int | None, Callable[[], Awaitable[bool]] | None]:
        """Shift a reconnect past the rotated files Nomad has deleted.

        The returned confirmation probes the shift again once the reconnect's
        first data frame has arrived, which proves Nomad placed it with the
        same shift. Once proven, a shift past the follow's own position means
        the files up to it were deleted while it was disconnected: the partial
        line withheld before that gap is dropped and counting resumes there.

        :param alloc_id: The Nomad allocation identifier.
        :param step: The task step name.
        :param log_type: The type of log followed.
        :param files: The file starts the follow recorded.
        :param params: The follow's request parameters, ``offset`` cumulative.
        :param pending: The follow's withheld-line buffer.
        :return: The offset to request and the confirmation to await, or
            ``None`` for both when the shift cannot be placed.
        :raises TimeoutError: When the probe times out.
        :raises ClientError: When the probe fails.
        """
        shift = await self._resolve_log_shift(alloc_id, step, log_type, files)
        if shift is None:
            _warn_unplaced_log_read(alloc_id, step, log_type, params["offset"], files)
            return None, None

        async def confirm() -> bool:
            if await self._resolve_log_shift(alloc_id, step, log_type, files) != shift:
                return False
            if shift > params["offset"]:
                logger.warning(
                    "Nomad log stream lost range=%s-%s alloc_id=%s step=%s "
                    "log_type=%s; Nomad deleted the rotated file holding it",
                    params["offset"] - len(pending),
                    shift,
                    alloc_id,
                    step,
                    log_type,
                )
                pending.drain()
                params["offset"] = shift
            return True

        return max(params["offset"], shift) - shift, confirm

    async def _decode_live_frame(
        self,
        pending: WithheldLineBuffer,
        raw: bytes,
        step: str,
        offset: int,
        anonymize_entities: set[PIIEntity] | None,
        *,
        alloc_id: str,
        log_type: TaskLogType,
    ) -> LiveRelease:
        """Decode a live log frame, anonymizing per complete line.

        For anonymized steps the trailing partial line is kept in ``pending``
        and withheld until a later frame supplies its newline, so a PII token
        split across frames is anonymized whole rather than per fragment.
        When the withheld remainder would exceed
        ``log_anonymization_max_withheld_bytes``, the whole buffer is flushed
        instead and ``pending`` is cleared so the live viewer keeps advancing.
        Non-anonymized steps decode and emit each frame unchanged.

        Anonymization runs in a worker thread, so a slow analysis (the first
        one loads the language model) holds back only this stream rather than
        every stream the event loop is serving.

        :param pending: The withheld-remainder buffer, mutated in place.
        :param raw: This frame's decoded ``Data`` bytes.
        :param step: The Nomad task name within the allocation.
        :param offset: The cumulative raw offset at the end of this frame's data.
        :param anonymize_entities: PII entities to redact, or ``None``.
        :param alloc_id: The Nomad allocation identifier (for forced-flush
            diagnostics).
        :param log_type: The log stream type (stdout or stderr).
        :return: The text to emit with its resume offset, rolled back over any
            withheld remainder so a reconnecting client re-fetches it. The text
            is ``None`` when the whole buffer is still a partial line and
            nothing should be emitted yet. After a forced ceiling flush
            ``pending`` is empty, so the resume offset is not rolled back.
        :raises UnicodeDecodeError: When a non-anonymized frame is not UTF-8.
        """
        if not _should_anonymize(step, anonymize_entities):
            return LiveRelease(raw.decode("utf-8"), offset, forced=False)
        release = pending.append(
            raw, max_withheld=self.log_anonymization_max_withheld_bytes
        )
        if not release.complete:
            return LiveRelease(None, offset, forced=False)
        if release.forced:
            _warn_forced_flush(
                alloc_id,
                step,
                log_type,
                self.log_anonymization_max_withheld_bytes,
                "the live viewer can advance",
            )
        decoded_msg = await asyncio.to_thread(
            _decode_and_anonymize, release.complete, anonymize_entities
        )
        return LiveRelease(decoded_msg, offset - len(pending), release.forced)

    async def _push_live_frame(
        self,
        queue: LogSink,
        pending: WithheldLineBuffer,
        raw: bytes,
        step: str,
        offset: int,
        anonymize_entities: set[PIIEntity] | None,
        *,
        alloc_id: str,
        log_type: TaskLogType,
        on_forced_flush: Callable[[], None] | None,
    ) -> None:
        """Push what one live frame released, if it released anything.

        :param queue: The sink to push the released text into.
        :param pending: The withheld-remainder buffer, mutated in place.
        :param raw: This frame's decoded ``Data`` bytes.
        :param step: The Nomad task name within the allocation.
        :param offset: The cumulative raw offset at the end of this frame.
        :param anonymize_entities: PII entities to redact, or ``None``.
        :param alloc_id: The Nomad allocation identifier.
        :param log_type: The log stream type (stdout or stderr).
        :param on_forced_flush: Called right before a forced release is pushed.
        :raises UnicodeDecodeError: When a non-anonymized frame is not UTF-8.
        """
        release = await self._decode_live_frame(
            pending,
            raw,
            step,
            offset,
            anonymize_entities,
            alloc_id=alloc_id,
            log_type=log_type,
        )
        if release.text is None:
            return
        if release.forced and on_forced_flush is not None:
            on_forced_flush()
        await queue.put(
            TaskLog(step=step, type=log_type, msg=release.text, offset=release.offset)
        )

    async def _consume_nomad_log_stream(
        self,
        alloc: dict[str, Any],
        step: str,
        log_type: TaskLogType,
        queue: LogSink,
        params: dict[str, Any],
        client_timeout: ClientTimeout,
        anonymize_entities: set[PIIEntity] | None,
        pending: WithheldLineBuffer,
        on_forced_flush: Callable[[], None] | None = None,
        *,
        files: LogFileStarts | None = None,
        request_offset: int | None = None,
        confirm: Callable[[], Awaitable[bool]] | None = None,
        placed: bool = True,
    ) -> tuple[str, dict[str, Any], float | None]:
        """Perform a single Nomad log streaming HTTP request and consume chunks.

        Opens ``/v1/client/fs/logs/{alloc_id}``, handles 404 while the task has not
        started, streams framed JSON log lines into ``queue``, and returns when the
        stream ends or the allocation task state should be rechecked. A due
        recheck waits until every frame of the chunk is queued and no partial
        frame is buffered, so output arriving with the heartbeat is not lost.

        On socket read timeout or :exc:`~aiohttp.ClientError`, returns internal state
        constants ``_NOMAD_LOG_STREAM_SOCK_TIMEOUT`` or ``_NOMAD_LOG_STREAM_CLIENT_ERROR``
        so the caller can log and stop without misclassifying cancellations.

        :param alloc: Nomad allocation dictionary (must include ``ID``, ``JobID``,
            ``EvalID``, and ``TaskStates``).
        :param step: Task step name for the ``task`` query parameter.
        :param log_type: ``stdout`` or ``stderr``.
        :param queue: Sink to push :class:`~app.tasks.models.TaskLog` records into.
        :param params: Mutable request query parameters. ``offset`` advances by
            the length of each frame's data, which keeps it in Nomad's cumulative
            request-offset space; a frame's own ``Offset`` is not where its data
            ends once Nomad merges reads into one frame or splits one at its
            frame size, and it restarts in each rotated file.
        :param client_timeout: aiohttp client timeout (e.g. socket read timeout).
        :param anonymize_entities: Optional PII entities to redact for specific steps.
        :param pending: Caller-owned buffer holding the trailing partial line
            withheld from anonymization; mutated in place and carried across
            reconnects so a token split at a frame boundary is redacted whole.
        :param on_forced_flush: Called right before a forced release is pushed.
        :param files: Records the file each data frame came from at the
            cumulative offset its data starts, or ``None``.
        :param request_offset: The offset to request in Nomad's current
            numbering, or ``None`` to request ``params["offset"]``.
        :param confirm: Awaited before the first data frame is recorded or
            pushed; ``False`` drops the connection with nothing taken from it
            and returns ``_NOMAD_LOG_STREAM_MISPLACED``.
        :param placed: Whether the request is known to land where the follow
            counts it, so a new file its first data frame comes from begins
            there; a later frame's new file always begins where it is counted.
        :return: Nomad task ``State`` string, ``running`` to continue the outer
            loop, or a ``_NOMAD_LOG_STREAM_*`` sentinel; the allocation dict (possibly
            refreshed); and monotonic time when response body reads began, or
            ``None`` if that phase was not reached.
        """
        alloc_id = alloc["ID"]
        stream_start = None
        request_params = params
        if request_offset is not None:
            request_params = params | {"offset": request_offset}
        logger.debug("Requesting logs for %s with params %s", alloc_id, request_params)
        try:
            async with self._request(
                "GET",
                f"/v1/client/fs/logs/{alloc_id}",
                long_lived=True,
                params=request_params,
                timeout=client_timeout,
            ) as response:
                logger.debug("Log response status: %s", response.status)
                # The 404 clears once Nomad serves this step's logs, so retrying
                # is only useful while the allocation still lists the step.
                step_state = _alloc_step_state(alloc, step)
                if (
                    response.status == status.HTTP_404_NOT_FOUND
                    and step_state
                    and step_state.get("StartedAt") is None
                ):
                    logger.debug(
                        "Task %s of alloc %s has not started yet. Retrying in %s seconds...",
                        step,
                        alloc_id,
                        self.wait_interval,
                    )
                    await asyncio.sleep(self.wait_interval)
                    return ("running", alloc, stream_start)
                response.raise_for_status()
                stream_start = time.monotonic()
                logger.info(
                    "Nomad log stream started alloc_id=%s step=%s log_type=%s "
                    "sock_read_timeout=%ss offset=%s",
                    alloc_id,
                    step,
                    log_type,
                    self.log_socket_read_timeout,
                    params["offset"],
                )
                empty_data_count = 0
                raw_data = b""
                first_chunk_seen = False
                async for chunk, _ in response.content.iter_chunks():
                    frames, raw_data = _split_nomad_frames(raw_data + chunk)
                    for data in frames:
                        if data.get("Data"):
                            if not await self._take_live_frame(
                                data,
                                queue,
                                params,
                                pending,
                                step,
                                anonymize_entities,
                                alloc_id=alloc_id,
                                log_type=log_type,
                                on_forced_flush=on_forced_flush,
                                files=files,
                                confirm=confirm,
                                first_since=None if first_chunk_seen else stream_start,
                                boundary=placed or first_chunk_seen,
                            ):
                                return (
                                    _NOMAD_LOG_STREAM_MISPLACED,
                                    alloc,
                                    stream_start,
                                )
                            first_chunk_seen = True
                            empty_data_count = 0
                        else:
                            empty_data_count += 1
                    if empty_data_count > self.log_socket_read_timeout and not raw_data:
                        logger.debug(
                            "No data received for %s seconds, rechecking job status...",
                            self.log_socket_read_timeout,
                        )
                        alloc = await self.run_in_thread_held(
                            self.get_last_allocation,
                            alloc["JobID"],
                            alloc["EvalID"],
                        )
                        return (
                            # An empty state ends the caller's loop, so a step
                            # the refreshed allocation dropped stops the stream.
                            _alloc_step_state(alloc, step).get("State", ""),
                            alloc,
                            stream_start,
                        )
                return ("running", alloc, stream_start)
        except TimeoutError:
            return (_NOMAD_LOG_STREAM_SOCK_TIMEOUT, alloc, stream_start)
        except ClientError:
            return (_NOMAD_LOG_STREAM_CLIENT_ERROR, alloc, stream_start)

    async def _take_live_frame(
        self,
        data: dict[str, Any],
        queue: LogSink,
        params: dict[str, Any],
        pending: WithheldLineBuffer,
        step: str,
        anonymize_entities: set[PIIEntity] | None,
        *,
        alloc_id: str,
        log_type: TaskLogType,
        on_forced_flush: Callable[[], None] | None,
        files: LogFileStarts | None,
        confirm: Callable[[], Awaitable[bool]] | None,
        first_since: float | None,
        boundary: bool,
    ) -> bool:
        """Count, record and push one data frame of a live follow.

        :param data: The frame, which carries ``Data``.
        :param queue: The sink to push the released text into.
        :param params: The follow's request parameters; ``offset`` advances by
            the frame's data length.
        :param pending: The withheld-remainder buffer, mutated in place.
        :param step: The Nomad task name within the allocation.
        :param anonymize_entities: PII entities to redact, or ``None``.
        :param alloc_id: The Nomad allocation identifier.
        :param log_type: The log stream type (stdout or stderr).
        :param on_forced_flush: Called right before a forced release is pushed.
        :param files: Records the file the frame came from, or ``None``.
        :param confirm: Awaited before the connection's first frame is taken.
        :param first_since: When the response body began, for the connection's
            first frame; ``None`` for every later one.
        :param boundary: Whether a new file the frame comes from is known to
            begin where the follow counts the frame.
        :return: Whether the frame was taken; ``False`` when ``confirm``
            refused the connection's first frame.
        :raises UnicodeDecodeError: When a non-anonymized frame is not UTF-8.
        :raises TimeoutError: When ``confirm``'s shift probe times out.
        :raises ClientError: When ``confirm``'s shift probe fails.
        """
        if first_since is not None and confirm is not None and not await confirm():
            return False
        msg = data["Data"]
        raw = b64decode(msg)
        if files is not None and (file := data.get("File")):
            files.record(file, params["offset"], boundary=boundary)
        params["offset"] = offset = params["offset"] + len(raw)
        logger.debug(
            "Nomad log frame alloc_id=%s step=%s log_type=%s "
            "offset=%s b64_chars=%s monotonic=%.3f",
            alloc_id,
            step,
            log_type,
            offset,
            len(msg),
            time.monotonic(),
        )
        if first_since is not None:
            logger.debug(
                "First log chunk received alloc_id=%s step=%s "
                "log_type=%s offset=%s elapsed=%.2fs",
                alloc_id,
                step,
                log_type,
                offset,
                time.monotonic() - first_since,
            )
        await self._push_live_frame(
            queue,
            pending,
            raw,
            step,
            offset,
            anonymize_entities,
            alloc_id=alloc_id,
            log_type=log_type,
            on_forced_flush=on_forced_flush,
        )
        return True

    async def _produce_shared_follow(
        self,
        alloc: dict[str, Any],
        step: str,
        log_type: TaskLogType,
        anonymize_entities: set[PIIEntity] | None,
        sink: SharedLogFollow,
        start_offset: int,
    ) -> None:
        """Run one shared follow's upstream request into its sink.

        The follow outlives the request that started it, so it holds this
        executor itself: a retired executor stays open until it ends.

        :param alloc: The allocation whose step is followed.
        :param step: The task step name.
        :param log_type: The type of log to follow.
        :param anonymize_entities: PII entities to anonymize, or ``None``.
        :param sink: The shared follow fanning the releases out.
        :param start_offset: The raw offset the follow starts from.
        :raises json.JSONDecodeError: When Nomad sends a malformed frame.
        :raises UnicodeDecodeError: When the frame stream, or a non-anonymized
            step's output, is not UTF-8.
        :raises BaseNomadException: When rechecking the allocation fails.
        """
        async with self.hold():
            await self._push_logs_to_queue(
                alloc,
                step,
                log_type,
                sink,
                start_offset,
                anonymize_entities,
                on_forced_flush=sink.mark_mid_line,
                on_remainder=sink.mark_mid_line,
                files=sink.files,
            )

    async def _read_log_frames(
        self, alloc_id: str, step: str, log_type: TaskLogType, start: int, end: int
    ) -> list[_LogFrame]:
        """Read the frames of one bounded catch-up request from ``start``.

        The request is a ``follow=false`` short call, read at network speed and
        closed before the caller does anything with the bytes, so a slow viewer
        never holds a connection. It stops at ``end`` or once
        :data:`_CATCH_UP_CHUNK_BYTES` have arrived.

        :param alloc_id: The Nomad allocation identifier.
        :param step: The task step name.
        :param log_type: The type of log to read.
        :param start: The request offset to read from.
        :param end: The request offset to stop at.
        :return: The frames in order, clipped at ``end``; empty when Nomad had
            nothing past ``start``.
        :raises TimeoutError: When no pooled connection or no data arrives in
            time.
        :raises ClientError: When the request fails.
        :raises RuntimeError: When this executor's session is already closed.
        :raises json.JSONDecodeError: When Nomad sends a malformed frame.
        :raises UnicodeDecodeError: When the frame stream is not UTF-8.
        """
        params = {"task": step, "type": log_type, "follow": "false", "offset": start}
        timeout = ClientTimeout(
            connect=_CATCH_UP_CONNECT_TIMEOUT, sock_read=self.log_socket_read_timeout
        )
        frames: list[_LogFrame] = []
        position = start
        async with self._request(
            "GET",
            f"/v1/client/fs/logs/{alloc_id}",
            params=params,
            timeout=timeout,
        ) as response:
            response.raise_for_status()
            raw_data = b""
            async for chunk, _ in response.content.iter_chunks():
                parsed, raw_data = _split_nomad_frames(raw_data + chunk)
                for frame in parsed:
                    if msg := frame.get("Data"):
                        data = b64decode(msg)[: end - position]
                        frames.append(_LogFrame(frame.get("File"), data))
                        position += len(data)
                        if position >= end or position - start >= _CATCH_UP_CHUNK_BYTES:
                            return frames
        return frames

    async def _resolve_log_shift(
        self, alloc_id: str, step: str, log_type: TaskLogType, files: LogFileStarts
    ) -> int | None:
        """Return how far Nomad's request offsets have moved from the follow's.

        Nomad's request offset 0 is the start of the oldest file it still
        holds, so that file's cumulative start is the size of everything it
        has deleted.

        :param alloc_id: The Nomad allocation identifier.
        :param step: The task step name.
        :param log_type: The type of log to probe.
        :param files: The file starts the follow's producer recorded.
        :return: The shift, or ``None`` when Nomad holds nothing or the follow
            never saw where its oldest retained file starts.
        :raises TimeoutError: When the probe times out.
        :raises ClientError: When the probe fails.
        """
        frames = await self._read_log_frames(alloc_id, step, log_type, 0, 1)
        if not frames or frames[0].file is None:
            return None
        return files.start_of(frames[0].file)

    async def _read_placed_frames(
        self,
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        files: LogFileStarts | None,
        position: int,
        end: int,
        shift: int | None,
    ) -> tuple[list[_LogFrame], int | None] | None:
        """Read one catch-up request, translated by ``shift`` and proven placed.

        A probe once the request's response has closed brackets it with the
        one before: Nomad only ever deletes its oldest file, so equal shifts
        mean nothing was deleted in between, and Nomad resolved the request
        with that shift. A response the second probe contradicts is dropped
        unread and requested again with the newer shift. The probe waits for
        the response to close so that a catch-up never holds one pooled
        connection while it waits for another.

        :param alloc_id: The Nomad allocation identifier.
        :param step: The task step name.
        :param log_type: The type of log to read.
        :param files: The file starts the follow's producer recorded, or
            ``None`` for a read that is not translated.
        :param position: The cumulative raw offset to read from.
        :param end: The cumulative raw offset to read up to.
        :param shift: The shift the previous probe found, or ``None`` to read
            the cumulative offsets as they are.
        :return: The frames and the shift they were placed with, as
            ``(frames, None)`` when the read was not translated; or ``None``
            itself once Nomad deleted files under the read
            :data:`_LOG_SHIFT_MAX_CHANGES` times in a row.
        :raises TimeoutError: When a request times out.
        :raises ClientError: When a request fails.
        """
        changes = 0
        while (
            files is not None and shift is not None and changes < _LOG_SHIFT_MAX_CHANGES
        ):
            if shift >= end:
                return [], shift
            frames = await self._read_log_frames(
                alloc_id, step, log_type, max(position, shift) - shift, end - shift
            )
            confirmed = await self._resolve_log_shift(alloc_id, step, log_type, files)
            if confirmed == shift:
                return frames, shift
            shift = confirmed
            changes += 1
        if shift is None:
            if changes and files is not None:
                _warn_unplaced_log_read(alloc_id, step, log_type, position, files)
            frames = await self._read_log_frames(
                alloc_id, step, log_type, position, end
            )
            return frames, None
        logger.warning(
            "Nomad log catch-up gave up at offset=%s alloc_id=%s step=%s "
            "log_type=%s; Nomad deleted rotated files %s times while it read, so "
            "the viewer rejoins the live follow there",
            position,
            alloc_id,
            step,
            log_type,
            _LOG_SHIFT_MAX_CHANGES,
        )
        return None

    async def _read_log_range(
        self,
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        anonymize_entities: set[PIIEntity] | None,
        start: int,
        end: int,
        *,
        flush: bool = False,
        files: LogFileStarts | None = None,
    ) -> AsyncGenerator[TaskLog]:
        """Read the raw range ``[start, end)`` of a step's log for one viewer.

        A viewer behind its shared follow reads what it missed here, through as
        many short ``follow=false`` requests as the range takes. An anonymized
        step is decoded and anonymized with a withheld-line buffer of its own;
        any other step is decoded strictly, carrying a character the request
        boundaries split over to the next request. Positions are counted in
        bytes from ``start``, so they stay in the cumulative space across
        rotated files.

        Only whole lines and whole characters are read: what is still withheld
        at ``end`` is released only with ``flush``, which the shared follow
        passes once the stream has ended there. Any other ``end`` it hands over
        is a line boundary, so nothing is withheld there. A read that gives up
        before ``end`` (see :meth:`_read_placed_frames`) never releases what it
        withheld, since the rest of that line was not read.

        Once Nomad deletes an older rotated file, every request offset shifts
        down by that file's size while ``start`` and ``end`` were counted
        before it. With ``files`` the read is translated: each request is
        shifted by the cumulative start of the oldest file Nomad still holds,
        and proven placed by a probe on either side of it (see
        :meth:`_read_placed_frames`). Text that was only in a deleted file is
        lost: the read warns, drops any partial line or character withheld
        before the gap, and resumes at the oldest retained file.

        A follow that started inside a file never learns where that file
        starts, so once Nomad deletes it, or an older one, the shift cannot be
        placed and the read uses its cumulative offsets as they are. That read
        can land too far into the retained files, so the viewer can miss text
        or receive some twice. A read Nomad has nothing more for stops there
        rather than failing, so the viewer rejoins the live follow instead of
        losing it.

        :param alloc_id: The Nomad allocation identifier.
        :param step: The task step name.
        :param log_type: The type of log to read.
        :param anonymize_entities: PII entities to anonymize, or ``None``.
        :param start: The cumulative raw offset to read from.
        :param end: The cumulative raw offset to read up to.
        :param flush: Whether the stream ended at ``end``, so the partial line
            withheld there is anonymized whole and released.
        :param files: The file starts the shared follow's producer recorded,
            or ``None`` to read the cumulative offsets as they are.
        :return: The range's whole log lines, each carrying the raw offset it
            ends at.
        :raises LogCatchUpError: When a request fails or times out.
        :raises RuntimeError: When this executor's session is already closed.
        :raises json.JSONDecodeError: When Nomad sends a malformed frame.
        :raises UnicodeDecodeError: When the frame stream, or a non-anonymized
            step's output, is not UTF-8.
        """
        pending = WithheldLineBuffer()
        decoder = codecs.getincrementaldecoder("utf-8")()
        position = start
        shift = await self._catch_up_call(
            self._initial_log_shift(alloc_id, step, log_type, files, start),
            alloc_id,
            step,
            log_type,
            start,
            end,
        )
        while position < end:
            placed = await self._catch_up_call(
                self._read_placed_frames(
                    alloc_id, step, log_type, files, position, end, shift
                ),
                alloc_id,
                step,
                log_type,
                start,
                end,
            )
            if placed is None:
                return
            frames, shift = placed
            if shift is not None and shift > position:
                logger.warning(
                    "Nomad log catch-up lost range=%s-%s alloc_id=%s step=%s "
                    "log_type=%s; Nomad deleted the rotated file holding it",
                    position - len(pending) - len(decoder.getstate()[0]),
                    min(shift, end),
                    alloc_id,
                    step,
                    log_type,
                )
                pending.drain()
                decoder.reset()
                position = shift
            if not frames:
                if position < end:
                    logger.warning(
                        "Nomad log catch-up reached the log's end at offset=%s "
                        "before %s alloc_id=%s step=%s log_type=%s; the viewer "
                        "rejoins the live follow there and may be missing text it "
                        "had not yet been sent",
                        position,
                        end,
                        alloc_id,
                        step,
                        log_type,
                    )
                break
            async for log in self._decode_catch_up_frames(
                frames,
                position,
                pending,
                decoder,
                step,
                log_type,
                anonymize_entities,
                alloc_id=alloc_id,
            ):
                yield log
            position += sum(len(frame.data) for frame in frames)
        if flush and pending:
            text = await asyncio.to_thread(
                _decode_and_anonymize, pending.drain(), anonymize_entities
            )
            yield TaskLog(step=step, type=log_type, msg=text, offset=position)

    async def _catch_up_call(
        self,
        request: Awaitable[_T],
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        start: int,
        end: int,
    ) -> _T:
        """Await one request of a catch-up, failing the catch-up if it fails.

        :param request: The request to await.
        :param alloc_id: The Nomad allocation identifier.
        :param step: The task step name.
        :param log_type: The type of log read.
        :param start: The cumulative raw offset the range starts at.
        :param end: The cumulative raw offset the range ends at.
        :return: What the request returns.
        :raises LogCatchUpError: When the request fails or times out.
        """
        try:
            return await request
        except (TimeoutError, ClientError) as error:
            self._log_catch_up_failure(alloc_id, step, log_type, start, end, error)
            raise LogCatchUpError(str(error)) from error

    async def _initial_log_shift(
        self,
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        files: LogFileStarts | None,
        start: int,
    ) -> int | None:
        """Return the shift a catch-up starts with, probing only after a rotation.

        :param alloc_id: The Nomad allocation identifier.
        :param step: The task step name.
        :param log_type: The type of log read.
        :param files: The file starts the follow's producer recorded, or ``None``.
        :param start: The cumulative raw offset the range starts at.
        :return: The shift, or ``None`` when the read is not translated.
        :raises TimeoutError: When the probe times out.
        :raises ClientError: When the probe fails.
        """
        if files is None or not files.rotated:
            return None
        shift = await self._resolve_log_shift(alloc_id, step, log_type, files)
        if shift is None:
            _warn_unplaced_log_read(alloc_id, step, log_type, start, files)
        return shift

    async def _decode_catch_up_frames(
        self,
        frames: list[_LogFrame],
        position: int,
        pending: WithheldLineBuffer,
        decoder: codecs.IncrementalDecoder,
        step: str,
        log_type: TaskLogType,
        anonymize_entities: set[PIIEntity] | None,
        *,
        alloc_id: str,
    ) -> AsyncGenerator[TaskLog]:
        """Decode one request's frames into the log lines they complete.

        :param frames: The frames, in order.
        :param position: The cumulative raw offset the first frame starts at.
        :param pending: The read's withheld-line buffer, mutated in place.
        :param decoder: The read's strict UTF-8 decoder, carried across requests.
        :param step: The task step name.
        :param log_type: The type of log read.
        :param anonymize_entities: PII entities to anonymize, or ``None``.
        :param alloc_id: The Nomad allocation identifier.
        :return: The completed log lines, each carrying the raw offset it ends at.
        :raises UnicodeDecodeError: When a non-anonymized step's output is not
            UTF-8.
        """
        anonymized = _should_anonymize(step, anonymize_entities)
        for frame in frames:
            position += len(frame.data)
            if anonymized:
                release = await self._decode_live_frame(
                    pending,
                    frame.data,
                    step,
                    position,
                    anonymize_entities,
                    alloc_id=alloc_id,
                    log_type=log_type,
                )
                text, offset = release.text, release.offset
            else:
                text = decoder.decode(frame.data)
                offset = position - len(decoder.getstate()[0])
            if text:
                yield TaskLog(step=step, type=log_type, msg=text, offset=offset)

    @staticmethod
    def _log_catch_up_failure(
        alloc_id: str,
        step: str,
        log_type: TaskLogType,
        start: int,
        end: int,
        reason: object,
    ) -> None:
        """Log a catch-up read that could not deliver its whole range.

        :param alloc_id: The Nomad allocation identifier.
        :param step: The task step name.
        :param log_type: The type of log read.
        :param start: The cumulative raw offset the range starts at.
        :param end: The cumulative raw offset the range ends at.
        :param reason: What ended the read.
        """
        logger.error(
            "Error catching up Nomad logs alloc_id=%s step=%s log_type=%s "
            "range=%s-%s reason=%s",
            alloc_id,
            step,
            log_type,
            start,
            end,
            reason,
        )

    async def _forward_shared_logs(
        self,
        alloc: dict[str, Any],
        step: str,
        log_type: TaskLogType,
        anonymize_entities: set[PIIEntity],
        start_offset: int,
        queue: asyncio.Queue[TaskLog],
    ) -> None:
        """Forward one step and log type of the shared follow into ``queue``.

        The follow is keyed by the entities that change its text, so a step
        that is not anonymized is shared whatever entities each viewer resolved.

        :param alloc: The allocation whose step is followed.
        :param step: The task step name.
        :param log_type: The type of log to follow.
        :param anonymize_entities: The viewer's resolved PII entities.
        :param start_offset: The raw offset this viewer starts from.
        :param queue: The viewer's merged queue, which receives the
            ``msg=None`` marker once this stream ends.
        :raises RuntimeError: When a catch-up finds this executor's session
            already closed.
        :raises json.JSONDecodeError: When a catch-up read gets a malformed
            frame.
        :raises UnicodeDecodeError: When a catch-up read's frame stream, or a
            non-anonymized step's output, is not UTF-8.
        """
        anonymized = _should_anonymize(step, anonymize_entities)
        key = (
            alloc["ID"],
            step,
            log_type,
            frozenset(anonymize_entities) if anonymized else frozenset(),
        )
        logs = self._log_follows.subscribe(
            key,
            start_offset,
            partial(
                self._produce_shared_follow, alloc, step, log_type, anonymize_entities
            ),
            partial(
                self._read_log_range, alloc["ID"], step, log_type, anonymize_entities
            ),
            anonymized=anonymized,
        )
        async with aclosing(logs) as stream:
            async for log in stream:
                await queue.put(log)
        await queue.put(TaskLog(step=step, type=log_type, msg=None))

    async def preflight_stream_logs(self, queue_item: TaskHistory) -> None:
        """Resolve allocation for live log streaming before HTTP response headers are sent.

        A miss is re-read along the tracked evaluation's placement chain once
        the job's evaluations have been read: Nomad can place the allocation
        and complete its evaluation between the two reads, and work that waited
        for capacity is placed under the ``blocked`` evaluation the tracked one
        spawned. Only a miss on that chain while some evaluation of the job is
        still live is reported as not started, since the job is shared by every
        run of its task and target; a miss with no live evaluation means
        nothing is coming.

        :param queue_item: The running task history whose logs are about to stream.
        :raises TaskNotStartedInExecutorError: When Nomad is still placing the
            allocation or holding it for capacity, or has placed it but reports
            no task state yet.
        :raises JobNotFoundError: When the job itself is gone.
        :raises AllocationNotFoundError: When the job has no allocation and no live
            evaluation that would produce one.
        :raises KeyError: When the history's tracking carries no job or
            evaluation id.
        :raises BaseNomadException: When a Nomad read fails for another reason,
            including the job vanishing between its lookup and its evaluations.
        """
        job_id, eval_id = self.job_eval_ids_for_stream_logs(queue_item)
        try:
            # The allocation and evaluation reads still go through the blocking
            # python-nomad client, so each runs in a worker thread: this is awaited
            # on the event loop by every live-log viewer.
            alloc = await asyncio.to_thread(self.get_last_allocation, job_id, eval_id)
        except AllocationNotFoundError:
            await self.get_job(job_id)
            evaluations = await asyncio.to_thread(
                self.backend.job.get_evaluations, job_id
            )
            try:
                alloc = await asyncio.to_thread(
                    self._last_chain_allocation,
                    job_id,
                    eval_id,
                    _evaluations_by_id(evaluations),
                )
            except AllocationNotFoundError:
                if any(
                    evaluation.get("Status") in _LIVE_EVAL_STATUSES
                    for evaluation in evaluations
                ):
                    raise TaskNotStartedInExecutorError(
                        f"Nomad has not placed an allocation for job {job_id} yet"
                    ) from None
                raise
        if not _alloc_task_states(alloc) and alloc.get("ClientStatus") in {
            NomadAllocStatusEnum.PENDING,
            NomadAllocStatusEnum.RUNNING,
        }:
            raise TaskNotStartedInExecutorError(
                f"Allocation {alloc['ID']} has not started a task yet"
            )

    def job_eval_ids_for_stream_logs(self, queue_item: TaskHistory) -> tuple[str, str]:
        """Return job_id and evaluation_id from task history tracking for log streaming.

        :param queue_item: The task history record whose tracking carries the ids.
        :return: The job and evaluation identifiers, in that order.
        """
        tracking = queue_item.execution_request.tracking or {}
        return (tracking["job_id"], tracking["evaluation_id"])

    def _stream_allocation(self, job_id: str, eval_id: str) -> dict[str, Any]:
        """Return the allocation a run's live log streams from.

        Work that waited for capacity is placed under the ``blocked`` evaluation
        the tracked one spawned, and the history keeps the tracked id until a
        sync adopts the new one, so a miss is retried along the placement chain.

        :param job_id: The Nomad job id.
        :param eval_id: The evaluation id the history tracks.
        :return: The allocation the evaluation chain placed.
        :raises AllocationNotFoundError: If no evaluation in the chain has placed
            an allocation.
        :raises BaseNomadException: If Nomad fails a read.
        """
        try:
            return self.get_last_allocation(job_id, eval_id)
        except AllocationNotFoundError:
            evaluations = self.backend.job.get_evaluations(job_id)
        return self._last_chain_allocation(
            job_id, eval_id, _evaluations_by_id(evaluations)
        )

    async def stream_logs(
        self,
        queue_item: TaskHistory,
        start_offsets: dict[str, dict[str, int]] | None = None,
    ) -> AsyncGenerator[TaskLog | None]:
        """Stream logs from a task history record.

        Retrieves the allocation details and concurrently streams stdout and stderr logs
        for each task step. Yields ``TaskLog`` instances as log lines are received.

        The log-capture hold is not a step a viewer sees: it emits nothing, and
        its streams stay open for as long as it holds the allocation, so
        following them would keep the viewer waiting past the payload's own end.

        :param queue_item: The task history record for tracking the logs.
        :param start_offsets: A dictionary containing the starting offsets for each
            step and log type. If None, defaults to starting from the beginning.
        :return: An async generator yielding ``TaskLog`` instances containing
            log messages.
        """
        job_id, eval_id = self.job_eval_ids_for_stream_logs(queue_item)
        alloc = await self.run_in_thread_held(self._stream_allocation, job_id, eval_id)
        active_streams = set()
        queue: asyncio.Queue[TaskLog] = asyncio.Queue(maxsize=SUBSCRIBER_BACKLOG)
        push_logs_tasks = []
        task_states = _alloc_task_states(alloc)
        if task_states:
            start_offsets = defaultdict(dict, start_offsets or {})
            anonymize_entities = set(queue_item.anonymized_entities)
            for step, log_type in product(task_states, TaskLogType):
                if not NomadStep.is_persistable(step):
                    continue
                stream = (step, log_type)
                logger.debug("Adding %s to active_streams", stream)
                active_streams.add(stream)
                push_logs_tasks.append(
                    asyncio.create_task(
                        self._forward_shared_logs(
                            alloc,
                            step,
                            log_type,
                            anonymize_entities,
                            start_offsets[step].get(log_type, 0),
                            queue,
                        )
                    )
                )
            try:
                while active_streams:
                    logger.debug("Waiting for log line for streams %s", active_streams)
                    log_line = await queue.get()
                    logger.debug("Received log line %s", log_line)
                    if log_line.msg is None:
                        stream = (log_line.step, log_line.type)
                        logger.info(
                            "Log stream %s is over, removing it from active_streams",
                            stream,
                        )
                        active_streams.remove(stream)
                        continue
                    yield log_line
                    queue.task_done()
            finally:
                for task in push_logs_tasks:
                    task.cancel()
                await asyncio.gather(*push_logs_tasks, return_exceptions=True)
        else:
            yield None

    async def stream_file(
        self,
        queue_item: TaskHistory,
        path: str,
        chunk_size: int = _ONE_MEBIBYTE,
        *,
        anonymize: bool = True,
    ) -> AsyncGenerator[bytes]:
        """Stream a file from the allocation's filesystem in chunks.

        Directories are archived on the fly and streamed as a tar.gz archive.

        :param queue_item: The task history record for tracking the logs.
        :param path: The path to the file to be streamed.
        :param chunk_size: The size of each chunk to read from the file. Defaults to
            1 MiB.
        :param anonymize: Whether to redact the task's configured entities from the
            streamed content. Defaults to ``True``, as every read served to a user
            must be redacted; internal reads of content PMM Extensions itself produced may opt
            out to get the bytes back verbatim.
        :return: An async generator yielding chunks of the file as bytes.
        """
        alloc = self.get_allocation_for_task_history(queue_item)
        alloc_id = alloc["ID"]
        params = {"path": path}
        async with self._request(
            "GET", f"/v1/client/fs/stat/{alloc_id}", params=params
        ) as response:
            response.raise_for_status()
            stat = await response.json()
        logger.debug("File stat: %r", stat)

        if self._is_directory(stat):
            logger.info("Requested path %s is a directory, streaming as tar.gz", path)
            async for chunk in self._stream_directory_as_tar_gz(
                queue_item, alloc_id, path, anonymize=anonymize
            ):
                yield chunk
            return

        file_size = stat.get("Size", 0)
        if file_size == 0:
            logger.warning("File %s is empty or does not exist", path)
            yield b""
            return
        logger.info("Starting to stream file %s of size %s", path, file_size)
        endpoint = f"/v1/client/fs/readat/{alloc_id}"
        params["limit"] = chunk_size
        for offset in range(0, file_size, chunk_size):
            params["offset"] = offset
            async with self._request("GET", endpoint, params=params) as response:
                response.raise_for_status()
                content = await response.read()
                if anonymize and queue_item.anonymized_entities:
                    try:
                        text = content.decode()
                        redacted = await asyncio.to_thread(
                            anonymize_text, text, queue_item.anonymized_entities
                        )
                        yield redacted.encode()
                        continue
                    except UnicodeDecodeError:
                        logger.debug(
                            "Could not decode file content, sending raw bytes",
                            exc_info=True,
                        )
                yield content

    @staticmethod
    def _is_directory(stat: dict[str, Any]) -> bool:
        """Check whether the given file stat describes a directory."""
        return bool(
            stat.get("IsDir")
            or stat.get("Directory")
            or stat.get("Type") in {"directory", "dir"}
        )

    async def _iter_directory_entries(
        self, alloc_id: str, path: str, relative_prefix: str
    ) -> AsyncGenerator[tuple[str, str, bool, int]]:
        """Yield directory entries recursively with absolute and relative paths."""
        async with self._request(
            "GET", f"/v1/client/fs/ls/{alloc_id}", params={"path": path}
        ) as response:
            response.raise_for_status()
            entries = await response.json()

        for entry in entries:
            name = entry["Name"]
            if name.startswith("."):
                continue
            is_dir = bool(
                entry.get("IsDir")
                or entry.get("Directory")
                or entry.get("Type") in {"directory", "dir"}
            )
            size = entry.get("Size", 0)
            abs_path = "/".join([path.rstrip("/"), name]).replace("//", "/")
            rel_path = f"{relative_prefix}/{name}".lstrip("/")
            rel_path = (
                f"{rel_path}/" if is_dir and not rel_path.endswith("/") else rel_path
            )
            yield abs_path, rel_path, is_dir, size
            if is_dir:
                async for sub_entry in self._iter_directory_entries(
                    alloc_id, abs_path, rel_path.rstrip("/")
                ):
                    yield sub_entry

    async def _read_file_bytes(
        self,
        queue_item: TaskHistory,
        alloc_id: str,
        path: str,
        file_size: int,
        chunk_size: int = _ONE_MEBIBYTE,
        *,
        anonymize: bool = True,
    ) -> bytes:
        """Read a remote file fully, applying anonymization when needed."""
        if file_size == 0:
            return b""
        endpoint = f"/v1/client/fs/readat/{alloc_id}"
        params = {"path": path, "limit": chunk_size}
        content = bytearray()
        for offset in range(0, file_size, chunk_size):
            params["offset"] = offset
            async with self._request("GET", endpoint, params=params) as response:
                response.raise_for_status()
                chunk = await response.read()
                if anonymize and queue_item.anonymized_entities:
                    try:
                        text = chunk.decode()
                        redacted = await asyncio.to_thread(
                            anonymize_text, text, queue_item.anonymized_entities
                        )
                        chunk = redacted.encode()
                    except UnicodeDecodeError:
                        logger.debug(
                            "Could not decode file content for anonymization, sending raw bytes",
                            exc_info=True,
                        )
                content.extend(chunk)
        if len(content) != file_size:
            logger.warning(
                "Read %s bytes for %s but expected %s; using actual length",
                len(content),
                path,
                file_size,
            )
        return bytes(content)

    async def _stream_directory_as_tar_gz(
        self,
        queue_item: TaskHistory,
        alloc_id: str,
        path: str,
        *,
        anonymize: bool = True,
    ) -> AsyncGenerator[bytes]:
        """Archive a directory on the fly and stream it as a tar.gz archive."""
        queue = asyncio.Queue()
        root_name = Path(path.rstrip("/")).name or "archive"

        class QueueWriter:
            def __init__(self, target_queue: asyncio.Queue[bytes | None]) -> None:
                self.queue = target_queue

            def write(self, data: bytes) -> int:  # pragma: no cover - trivial
                self.queue.put_nowait(data)
                return len(data)

        async def produce() -> None:
            try:
                writer = QueueWriter(queue)
                with tarfile.open(mode="w|gz", fileobj=writer) as tar:
                    root_info = tarfile.TarInfo(name=f"{root_name}/")
                    root_info.type = tarfile.DIRTYPE
                    root_info.mode = _ARCHIVE_DIRECTORY_MODE
                    root_info.mtime = int(utc_now().timestamp())
                    tar.addfile(root_info)
                    async for (
                        abs_path,
                        rel_path,
                        is_dir,
                        size,
                    ) in self._iter_directory_entries(alloc_id, path, root_name):
                        try:
                            tarinfo = tarfile.TarInfo(name=rel_path)
                            tarinfo.mtime = int(utc_now().timestamp())
                            if is_dir:
                                tarinfo.type = tarfile.DIRTYPE
                                tarinfo.mode = _ARCHIVE_DIRECTORY_MODE
                                tar.addfile(tarinfo)
                                continue
                            file_bytes = await self._read_file_bytes(
                                queue_item,
                                alloc_id,
                                abs_path,
                                size,
                                anonymize=anonymize,
                            )
                            tarinfo.size = len(file_bytes)
                            tar.addfile(tarinfo, fileobj=io.BytesIO(file_bytes))
                        except Exception:
                            logger.exception(
                                "Failed to add %s to tarball, skipping entry", rel_path
                            )
                            continue
            finally:
                await queue.put(None)

        producer = asyncio.create_task(produce())
        try:
            while True:
                chunk = await queue.get()
                if chunk is None:
                    break
                yield chunk
        finally:
            await producer

    async def list_files(
        self, queue_item: TaskHistory, path: str
    ) -> dict[str, FileMetadata]:
        """List files in a directory on the allocation's filesystem.

        :param queue_item: The task history record for tracking the logs.
        :type queue_item: TaskHistory
        :param path: The path to the directory to list files from.
        :type path: str
        :return: A dictionary with filenames as keys and their metadata as values.
            The metadata includes the file size and whether it is a directory.
        :rtype: dict[str, FileMetadata]
        """
        alloc = self.get_allocation_for_task_history(queue_item)
        alloc_id = alloc["ID"]
        async with self._request(
            "GET", f"/v1/client/fs/ls/{alloc_id}", params={"path": path}
        ) as response:
            if response.status == status.HTTP_404_NOT_FOUND:
                alloc_status = alloc.get("ClientStatus", "")
                if alloc_status in (
                    NomadAllocStatusEnum.FAILED,
                    NomadAllocStatusEnum.LOST,
                ):
                    logger.debug(
                        "Allocation %r has no filesystem (prestart failure); returning empty files",
                        alloc_id,
                    )
                    return {}
            response.raise_for_status()
            files = await response.json()
        return {
            filename: FileMetadata(
                size=file.get("Size", 0),
                is_dir=bool(
                    file.get("IsDir")
                    or file.get("Directory")
                    or file.get("Type") in {"directory", "dir"}
                ),
            )
            for file in files
            if not (filename := file["Name"]).startswith(".")
        }
