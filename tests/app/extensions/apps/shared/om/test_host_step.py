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

"""Test what a host-step route answers: a refusal's shape and each result's status."""

import pytest

from app.extensions.apps.shared.om.host_step import (
    HOST_STEP_STATUS_BY_RESULT_KIND,
    HostStepRefusal,
    HostStepRefusalReason,
    HostStepResponse,
    HostStepStatus,
)
from app.extensions.apps.shared.om.step_contract import StepResultKind


@pytest.mark.parametrize(
    ("kind", "expected"),
    [
        (StepResultKind.OK, HostStepStatus.OK),
        (StepResultKind.FAILED, HostStepStatus.FAILED),
        (StepResultKind.BLOCKED, HostStepStatus.BLOCKED),
        (StepResultKind.TIMED_OUT, HostStepStatus.FAILED),
        (StepResultKind.UNKNOWN, HostStepStatus.GONE),
    ],
)
def test_each_result_kind_reads_as_one_status(
    kind: StepResultKind, expected: HostStepStatus
) -> None:
    """Map every result kind, a timeout to failed and an unknown to gone."""
    assert HOST_STEP_STATUS_BY_RESULT_KIND[kind] is expected


def test_every_result_kind_has_a_status() -> None:
    """Leave no result kind an observe could not answer for."""
    assert set(HOST_STEP_STATUS_BY_RESULT_KIND) == set(StepResultKind)


@pytest.mark.parametrize("reason", list(HostStepRefusalReason))
def test_a_refusal_answers_its_kind_reason_and_detail(
    reason: HostStepRefusalReason,
) -> None:
    """Serialise a refused dispatch with no submission and a typed reason."""
    response = HostStepResponse(
        submission_id=None,
        refusal=HostStepRefusal(
            kind=StepResultKind.BLOCKED, reason=reason, detail="refused"
        ),
    )

    assert response.model_dump(mode="json") == {
        "submission_id": None,
        "refusal": {"kind": "blocked", "detail": "refused", "reason": reason.value},
    }
