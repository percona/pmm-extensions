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

"""Name what a host-step route answers, for every app that dispatches host steps.

A dispatch answers :class:`HostStepResponse`: a submission, or a
:class:`HostStepRefusal` saying why the step never ran. An observe reports a
:class:`HostStepStatus`, read off the step's typed result through
:data:`HOST_STEP_STATUS_BY_RESULT_KIND`. A dispatch the record function refuses is
answered with a conflict carrying :data:`REFUSED_DISPATCH_DETAIL`. ``om_bootstrap``
still holds its own copies and will move onto this module.
"""

from collections.abc import Mapping
from enum import StrEnum

from pydantic import BaseModel

from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind

__all__ = [
    "HOST_STEP_STATUS_BY_RESULT_KIND",
    "REFUSED_DISPATCH_DETAIL",
    "HostStepRefusal",
    "HostStepRefusalReason",
    "HostStepResponse",
    "HostStepStatus",
]

#: The detail of the conflict a refused dispatch is answered with.
REFUSED_DISPATCH_DETAIL = (
    "the dispatch was refused: a stale leader epoch, a drifted descriptor, or a "
    "cancelled key"
)


class HostStepRefusalReason(StrEnum):
    """Name why a host step was refused before it ran.

    :cvar PRIVILEGE: The host's measured elevation does not grant the step's
        privilege, so nothing was submitted.
    :cvar TARGET_UNAVAILABLE: The executor has no connected target for the host, so
        the Tasks API refused the dispatch.
    """

    PRIVILEGE = "privilege"
    TARGET_UNAVAILABLE = "target_unavailable"


class HostStepRefusal(StepResult):
    """Carry a refused host step's terminal result and why it was refused.

    :param kind: The typed outcome; a refused step never ran.
    :param detail: A bounded account of the refusal, or ``None``.
    :param reason: Why the step never ran.
    """

    reason: HostStepRefusalReason


class HostStepResponse(BaseModel):
    """Report one host step's dispatch outcome, with exactly one field set.

    :param submission_id: The accepted submission to observe for the step's result,
        or ``None`` when the step was refused.
    :param refusal: The terminal result and its reason when the step was refused
        before it ran, or ``None`` when it was submitted.
    """

    submission_id: str | None
    refusal: HostStepRefusal | None


class HostStepStatus(StrEnum):
    """Name one host step's observed status, derived from its typed result.

    :cvar OK: The step's effect is proven present.
    :cvar FAILED: The step ran and did not achieve its effect.
    :cvar BLOCKED: A precondition refused the step before it changed anything.
    :cvar IN_FLIGHT: The step is still running; it has no result yet.
    :cvar GONE: The step's task history vanished, so its outcome is unknown.
    """

    OK = "ok"
    FAILED = "failed"
    BLOCKED = "blocked"
    IN_FLIGHT = "in_flight"
    GONE = "gone"


#: How each typed result reads as a status; ``UNKNOWN`` only comes with a vanished
#: history, and a timed-out step failed.
HOST_STEP_STATUS_BY_RESULT_KIND: Mapping[StepResultKind, HostStepStatus] = {
    StepResultKind.OK: HostStepStatus.OK,
    StepResultKind.FAILED: HostStepStatus.FAILED,
    StepResultKind.BLOCKED: HostStepStatus.BLOCKED,
    StepResultKind.TIMED_OUT: HostStepStatus.FAILED,
    StepResultKind.UNKNOWN: HostStepStatus.GONE,
}
