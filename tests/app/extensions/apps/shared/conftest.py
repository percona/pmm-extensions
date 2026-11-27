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

"""Share an in-memory executor adapter the OM dispatch tests submit through."""

import pytest

from app.extensions.apps.shared.om.executor_adapter import (
    CancelEvidence,
    ExecutorObservation,
    ExecutorTarget,
)
from app.extensions.apps.shared.om.secret_delivery import SecretSink
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind


class FakeExecutorAdapter:
    """Implement the executor adapter in memory, recording each submitted token.

    Dedupe submits on their token so a repeat returns the first submission and
    records no second argv, the way a real executor dedupes on the stored token.
    The recorded submissions are exposed for assertions.
    """

    def __init__(self) -> None:
        self.submitted: dict[str, list[str]] = {}
        self._by_token: dict[str, str] = {}
        self._next = 0

    async def submit(
        self, executor_token: str, target: ExecutorTarget, argv: list[str]
    ) -> str:
        """Return the submission for a seen token, else create and record one.

        :param executor_token: The token the executor dedupes on.
        :param target: The executor-side target.
        :param argv: The command line.
        :return: The submission id, the same one on every repeat of a token.
        """
        if executor_token not in self._by_token:
            self._next += 1
            submission_id = f"sub-{self._next}-{target.identifier}"
            self._by_token[executor_token] = submission_id
            self.submitted[submission_id] = argv
        return self._by_token[executor_token]

    async def observe(self, submission_id: str) -> ExecutorObservation:
        """Observe a submission, reporting a vanished one as gone and unknown.

        :param submission_id: The submission to observe.
        :return: The submission's facts, or a gone observation when unknown.
        """
        if submission_id not in self.submitted:
            return ExecutorObservation(
                gone=True, result=StepResult(kind=StepResultKind.UNKNOWN)
            )
        return ExecutorObservation(
            submission_id=submission_id, result=StepResult(kind=StepResultKind.OK)
        )

    async def cancel(self, submission_id: str) -> CancelEvidence:
        """Cancel a submission idempotently, reporting terminal evidence.

        :param submission_id: The submission to cancel.
        :return: Terminal evidence for the submission.
        """
        return CancelEvidence(terminal=True, detail="stopped")

    async def secret_sink(self, submission_id: str) -> SecretSink:
        """Raise, since these tests dispatch no secret-bearing step.

        :param submission_id: The submission whose sink is requested.
        """
        raise NotImplementedError

    def workload_identity(self) -> str:
        """Return the identity jobs submitted through this adapter run as.

        :return: The adapter's workload identity.
        """
        return "om-agent"


@pytest.fixture
def fake_executor_adapter() -> FakeExecutorAdapter:
    """Return a fresh in-memory executor adapter for an OM dispatch test.

    :return: An empty :class:`FakeExecutorAdapter`.
    """
    return FakeExecutorAdapter()
