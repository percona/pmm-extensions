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

"""Submit shared Operations host steps through the pre-seeded ``exec-artifact`` task.

Bridge the one executor boundary OM dispatch submits through
(:class:`~app.extensions.apps.shared.om.executor_adapter.ExecutorAdapter`) to
om_bootstrap's root-script runner (:mod:`~app.extensions.apps.om_bootstrap.dispatch`).

Submit writes the argv as a root script named by the dispatch's executor token,
runs it through ``exec-artifact`` and records the Tasks history id onto the
dispatch receipt the record function already committed; it dedupes on the token,
so a repeat re-reads the receipt and starts no second job rather than minting a
new submission. The submission id is that Tasks history id. Observe reads the
Tasks history and maps its status to a typed, redacted result carrying no status
of its own, leaving a vanished task ``gone`` with an unknown result. Cancel asks
the Tasks API to stop the job and reports terminal evidence.

The caller authenticates the Tasks API with Extensions' internal token around
these calls, as om_bootstrap's own dispatch routes do; this module submits under
no credential of its own. An uninstall step carries no secret, so the per-job
secret sink is unused and refuses.
"""

from fastapi import Request
from sqlmodel import select
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.exceptions import (
    HTTPBadGatewayException,
    HTTPGoneException,
    HTTPNotFoundException,
)
from app.core.requests import as_json_object, RemoteAPI
from app.core.utils.date_time import utc_now
from app.extensions.apps.om_bootstrap.dispatch import (
    cleanup_token_script,
    post_step_script,
    token_script_filename,
    write_argv_script,
)
from app.extensions.apps.shared.models import OmDispatchReceipt
from app.extensions.apps.shared.om.executor_adapter import (
    CancelEvidence,
    ExecutorObservation,
    ExecutorTarget,
)
from app.extensions.apps.shared.om.secret_delivery import SecretSink
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind
from app.tasks.task_status import TaskHistoryStatusEnum

__all__ = ["WORKLOAD_IDENTITY", "ExecArtifactAdapter"]

#: The workload identity jobs submitted through this adapter run as: the
#: ``exec-artifact`` task's root interpreter on the target node.
WORKLOAD_IDENTITY = "om-bootstrap/exec-artifact"

#: ``TaskHistory`` status values that mean "still in flight"; every other value
#: is terminal. Derived from the enum, the single source of truth, the same way
#: :mod:`~app.extensions.apps.om_bootstrap.reconcile` derives it.
_IN_FLIGHT_STATUS_VALUES = frozenset(
    status.value for status in TaskHistoryStatusEnum.active_statuses()
)


class ExecArtifactAdapter:
    """Submit, observe and cancel one operation's host steps over ``exec-artifact``.

    Hold the session the dispatch receipt is read and written through, the Tasks
    API client the job is run and polled through, and the request whose host the
    executor fetches the step script from. Construct one per request.

    :param session: The session the dispatch receipt is read and updated through.
    :param tasks_api: The Tasks API client, authenticated by the caller.
    :param request: The current request, whose host builds the artifact download
        URL, or ``None`` for a request-less caller.
    :param step_timeout_s: How long a submitted step may run before it is killed,
        or ``None`` for the default.
    """

    def __init__(
        self,
        session: AsyncSession,
        tasks_api: RemoteAPI,
        request: Request | None,
        *,
        step_timeout_s: int | None = None,
    ) -> None:
        self._session = session
        self._tasks_api = tasks_api
        self._request = request
        self._step_timeout_s = step_timeout_s

    async def submit(
        self, executor_token: str, target: ExecutorTarget, argv: list[str]
    ) -> str:
        """Run the argv through ``exec-artifact`` and record its Tasks history id.

        Idempotent on ``executor_token``: a repeat returns the submission already
        recorded on the receipt and dispatches nothing. Otherwise the argv is
        written as a root script named by the token, dispatched, and its Tasks
        history id recorded onto the receipt as the submission id; a dispatch
        that fails removes the script before re-raising, so no executor downloads
        a script that will never run.

        :param executor_token: The token the record function stored on the
            receipt, which the executor dedupes on.
        :param target: The executor-side target, translated from the PMM node id.
        :param argv: The command line to run on the host.
        :return: The submission id, the Tasks history id as a string, the same on
            every repeat of a token.
        :raises HTTPException: Propagated from the Tasks API when it rejects the
            dispatch.
        :raises RuntimeError: When the Tasks API accepts the dispatch but returns
            no history id.
        """
        receipt = await self._receipt(executor_token)
        if receipt.submission_id is not None:
            return receipt.submission_id
        _path, digest = await write_argv_script(
            executor_token, argv, timeout_s=self._step_timeout_s
        )
        try:
            task_history_id = await post_step_script(
                self._tasks_api,
                self._request,
                target.identifier,
                token_script_filename(executor_token),
                digest,
            )
        except Exception:
            cleanup_token_script(executor_token)
            raise
        submission_id = str(task_history_id)
        receipt.submission_id = submission_id
        receipt.task_history_id = submission_id
        receipt.submitted_at = utc_now()
        self._session.add(receipt)
        await self._session.commit()
        return submission_id

    async def observe(self, submission_id: str) -> ExecutorObservation:
        """Read a submission's Tasks history and map it to a typed result.

        A still-running history reads with no result; a success reads
        :attr:`~...step_contract.StepResultKind.OK`; any other terminal status
        reads :attr:`~...step_contract.StepResultKind.FAILED` with the Tasks
        service's bounded, redacted reason; a vanished history reads ``gone``
        with :attr:`~...step_contract.StepResultKind.UNKNOWN`.

        :param submission_id: The submission to observe, the Tasks history id.
        :return: The submission's transport facts and typed result.
        :raises HTTPBadGatewayException: When the Tasks API answers with something
            that is not a ``TaskHistory``: without a string ``status``, or failed
            with a ``failure_reason`` that is neither a string nor ``None``.
        """
        task_history_id = int(submission_id)
        try:
            payload = await self._tasks_api.get(f"/history/{submission_id}")
        except (HTTPNotFoundException, HTTPGoneException):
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
        status = as_json_object(payload).get("status")
        if not isinstance(status, str):
            raise HTTPBadGatewayException(
                detail=f"Task history {task_history_id} has no status"
            )
        if status in _IN_FLIGHT_STATUS_VALUES:
            return ExecutorObservation(
                submission_id=submission_id, task_history_id=task_history_id
            )
        if status == TaskHistoryStatusEnum.SUCCESS.value:
            return ExecutorObservation(
                submission_id=submission_id,
                task_history_id=task_history_id,
                completed_at=utc_now(),
                result=StepResult(kind=StepResultKind.OK),
            )
        failure_reason = as_json_object(payload).get("failure_reason")
        if failure_reason is not None and not isinstance(failure_reason, str):
            raise HTTPBadGatewayException(
                detail=f"Task history {task_history_id} has a non-string failure_reason"
            )
        return ExecutorObservation(
            submission_id=submission_id,
            task_history_id=task_history_id,
            completed_at=utc_now(),
            result=StepResult.redacted(
                StepResultKind.FAILED, failure_reason or f"ended {status}"
            ),
        )

    async def cancel(self, submission_id: str) -> CancelEvidence:
        """Ask the Tasks API to stop a submission and report terminal evidence.

        Idempotent: a stop of a vanished or already-terminal history reports
        terminal. A stop of a still-running one reports not-yet-terminal, since
        the stop is asynchronous and the history may not have reached a terminal
        status by the time this reads it back.

        :param submission_id: The submission to cancel, the Tasks history id.
        :return: Whether the history is terminal, with a bounded account.
        """
        try:
            await self._tasks_api.post(f"/history/{submission_id}/stop/")
            payload = await self._tasks_api.get(f"/history/{submission_id}")
        except (HTTPNotFoundException, HTTPGoneException):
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

    async def secret_sink(self, submission_id: str) -> SecretSink:
        """Refuse a per-job secret sink: ``exec-artifact`` delivers no secret channel.

        :param submission_id: The submission whose sink is requested.
        :raises NotImplementedError: Always; a step dispatched through this
            adapter carries no secret, so dispatch never reaches here.
        """
        raise NotImplementedError(
            "the exec-artifact adapter delivers no per-job secret channel"
        )

    def workload_identity(self) -> str:
        """Return the identity jobs submitted through this adapter run as.

        :return: :data:`WORKLOAD_IDENTITY`.
        """
        return WORKLOAD_IDENTITY

    async def _receipt(self, executor_token: str) -> OmDispatchReceipt:
        """Return the dispatch receipt the record function stored for a token.

        :param executor_token: The token the receipt is keyed on.
        :return: The receipt row.
        :raises sqlalchemy.exc.NoResultFound: When no receipt carries the token.
        """
        return (
            await self._session.exec(
                select(OmDispatchReceipt).where(
                    OmDispatchReceipt.executor_token == executor_token
                )
            )
        ).one()
