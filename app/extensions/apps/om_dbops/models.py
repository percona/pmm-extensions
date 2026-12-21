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

"""Define Operations DB-ops' persistence model: one credentialed step per run.

A run is one user-management step dispatched against the single member pmm-managed
resolved as the primary; it is immutable once created except for the transport
facts and typed result reconciliation writes back. pmm-managed drives one run per
attempt and re-resolves the primary itself, so this table holds no retry history
and no per-member fan-out.

It holds **no credential**: the passwords a run carries ride the dispatched
script and are never persisted. Only the dispatch ``nonce`` is kept,
so a later read can recognise the one outcome line that script prints.

Alembic loads this module through ``spec_from_file_location`` without running the
package ``__init__``, so it imports no module through the
``app.extensions.apps.om_dbops`` package path, and :data:`OM_SCHEMA` is spelled
literally rather than imported from the OM schema helper, the trade
``om_bootstrap``'s own ``models.py`` makes. ``StepResultKind`` is imported from the
shared OM package, whose ``__init__`` runs no framework code, so it is safe.
"""

from enum import StrEnum
from typing import Annotated
from uuid import UUID

from pydantic import BaseModel, Field, model_validator, SecretStr, StringConstraints
from sqlalchemy import Column, false, Text
from sqlalchemy import Enum as EnumField
from sqlmodel import Field as SQLField

from app.core.db.models import BaseUUIDSQLModel, DateTimeWithTimezone
from app.core.utils.date_time import utc_now
from app.core.utils.fields import NonEmptyStr, UTCDatetime
from app.extensions.apps.shared.om.secret_route import StepPassword
from app.extensions.apps.shared.om.step_contract import StepResultKind

__all__ = [
    "OM_SCHEMA",
    "CustomRoleTemplate",
    "DbopsRun",
    "DbopsRunBase",
    "DbopsRunResponse",
    "DbopsRunStatus",
    "DbopsRunWrite",
    "DropUserWrite",
    "RoleSpec",
    "ServiceUserBase",
    "ServiceUserDropWrite",
    "ServiceUserReason",
    "ServiceUserWrite",
]

#: A replica-set member name as the executor knows it, excluding anything that
#: could act as a path separator or shell metacharacter in the dispatch target or
#: the script filename.
_HostName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
]
#: A MongoDB username or role name: non-empty and free of control characters, so it
#: embeds safely as a JSON literal in the step's script.
_SafeName = Annotated[str, StringConstraints(min_length=1, pattern=r"^[^\x00-\x1f]+$")]

#: The symbolic schema this table declares, the same ``om`` schema ``om_inventory``
#: and ``om_bootstrap`` share, translated per bind. Spelled literally, never
#: imported: Alembic loads this module without the package ``__init__``.
OM_SCHEMA = "om_schema"


class DbopsRunStatus(StrEnum):
    """Name the lifecycle state of one DB-ops run.

    :cvar RUNNING: The step's dispatch is in flight, or not yet observed to a
        terminal transport state.
    :cvar DONE: The dispatch reached a terminal transport state and the run's typed
        result is set.
    """

    RUNNING = "running"
    DONE = "done"


class ServiceUserReason(StrEnum):
    """Name why a service-user run ended without its effect.

    PMM maps each value to its own text, so no text from the member reaches it.

    :cvar NO_OUTCOME: The script stopped before it reported an outcome.
    """

    NOT_PRIMARY = "not_primary"
    UNAUTHORIZED = "unauthorized"
    NO_OUTCOME = "no_outcome"


class DbopsRun(BaseUUIDSQLModel, table=True):
    """Record one user-management step dispatched against a resolved primary member.

    :param idempotency_key: pmm-managed's step-attempt key for this dispatch; the
        natural identity a re-sent trigger dedupes on, so a repeat returns this run
        rather than dispatching a second time.
    :param replica_set_name: The replica set the run's step runs on.
    :param target_host: The member the dispatch runs on, named as the executor
        knows it; pmm-managed resolves the current primary and passes it here.
    :param port: The port the member's mongod listens on.
    :param nonce: The per-dispatch nonce stamped on the script's one outcome line,
        kept so a read can recognise that line. Not a secret.
    :param status: The run's lifecycle state.
    :param submission_id: The executor's submission id, the backing Tasks history
        id, written once the dispatch is accepted; ``None`` before then.
    :param result_kind: The typed outcome pmm-managed copies onto its step, set once
        the run is :attr:`DbopsRunStatus.DONE`; ``None`` while running.
    :param result_detail: A bounded, redacted account of the outcome, or ``None``.
        A service-user run's is fixed text.
    :param service_user: Whether the run manages a service user, whose result keeps
        no text from the member.
    :param result_reason: Why a done service-user run ended without its effect, or
        ``None``.
    :param started_at: When the run was created.
    :param finished_at: When it reached :attr:`DbopsRunStatus.DONE`; ``None`` while
        running.
    """

    __tablename__ = "dbops_run"
    __table_args__ = {"schema": OM_SCHEMA}

    idempotency_key: str = SQLField(sa_type=Text, unique=True, index=True)
    replica_set_name: str = SQLField(sa_type=Text)
    target_host: str = SQLField(sa_type=Text)
    port: int = SQLField(default=27017)
    nonce: str = SQLField(sa_type=Text)
    status: DbopsRunStatus = SQLField(
        default=DbopsRunStatus.RUNNING,
        sa_column=Column(
            EnumField(DbopsRunStatus, native_enum=False, create_constraint=True),
            nullable=False,
            index=True,
        ),
    )
    submission_id: str | None = SQLField(default=None, sa_type=Text)
    result_kind: StepResultKind | None = SQLField(
        default=None,
        sa_column=Column(
            EnumField(StepResultKind, native_enum=False, create_constraint=True),
            nullable=True,
        ),
    )
    result_detail: str | None = SQLField(default=None, sa_type=Text)
    service_user: bool = SQLField(
        default=False, sa_column_kwargs={"server_default": false()}
    )
    result_reason: ServiceUserReason | None = SQLField(
        default=None,
        sa_column=Column(
            EnumField(ServiceUserReason, native_enum=False, create_constraint=True),
            nullable=True,
        ),
    )
    started_at: UTCDatetime = SQLField(
        sa_type=DateTimeWithTimezone, default_factory=utc_now, index=True
    )
    finished_at: UTCDatetime | None = SQLField(
        default=None, sa_type=DateTimeWithTimezone
    )


class RoleSpec(BaseModel):
    """Name one role to grant the automation user.

    :param role: The role's name.
    :param db: The database the role is defined on.
    """

    role: _SafeName
    db: _SafeName


class DbopsRunBase(BaseModel):
    """Carry the inputs every DB-ops run shares against a resolved primary member.

    pmm-managed resolves the current primary and sends it as ``target_host``, and
    re-sends the body against a freshly resolved primary when a prior run reported
    the target was no longer primary. The automation credential rides the dispatched
    script transiently and is never persisted.

    :param idempotency_key: pmm-managed's step-attempt key; a re-sent body with the
        same key returns the existing run rather than dispatching again.
    :param replica_set_name: The replica set the automation user belongs to.
    :param target_host: The member to run against, as the executor names it.
    :param port: The port the member's mongod listens on.
    :param automation_username: The automation user the run acts on.
    :param automation_password: The automation user's password.
    """

    idempotency_key: NonEmptyStr
    replica_set_name: Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")]
    target_host: _HostName
    port: int = Field(default=27017, gt=0, le=65535)
    automation_username: _SafeName
    automation_password: SecretStr


class DbopsRunWrite(DbopsRunBase):
    """Request one ``createUser`` run against a resolved primary member.

    Carries the administrator credential transiently alongside the base inputs: it
    reaches the dispatched script to authenticate the connection and is never
    persisted. The automation password it inherits is the password the created user
    is given.

    :param admin_username: The operator administrator the connection authenticates
        as.
    :param admin_password: The administrator's password, used only to authenticate.
    :param roles: The roles to grant the automation user; at least one.
    """

    admin_username: _SafeName
    admin_password: SecretStr
    roles: Annotated[list[RoleSpec], Field(min_length=1)]


class DropUserWrite(DbopsRunBase):
    """Request one ``dropUser`` run against a resolved primary member.

    Needs no administrator credential: the automation user it inherits holds
    ``userAdminAnyDatabase``, so it authenticates as that user and drops itself. The
    inherited automation password is the credential the connection authenticates
    with, not a password to set.
    """


class CustomRoleTemplate(StrEnum):
    """Name a custom role defined from a fixed template on ``admin``.

    The template's privileges are fixed on the server, so no free-form privilege
    crosses the API; a request names a template, never a privilege.

    :cvar PBM_ANY_ACTION: The ``pbmAnyAction`` role, any action on any resource, which
        PBM's documentation has its user hold.
    """

    PBM_ANY_ACTION = "pbm_any_action"


class ServiceUserBase(DbopsRunBase):
    """Carry the inputs every service-user run shares.

    The run authenticates as the automation user it inherits and acts on a different
    user, so the automation user can never be the one it changes or drops.

    :param username: The service user the run acts on; never the automation user.
    :param custom_roles: The custom roles the run creates or drops, by template.
    """

    username: _SafeName
    custom_roles: list[CustomRoleTemplate] = Field(default_factory=list)

    @model_validator(mode="after")
    def _check_not_the_automation_user(self) -> ServiceUserBase:
        """Refuse a run that would act on the automation user itself.

        :return: The validated request.
        :raises ValueError: When ``username`` names the automation user.
        """
        if self.username == self.automation_username:
            raise ValueError("username must not be the automation user")
        return self


class ServiceUserWrite(ServiceUserBase):
    """Request one run that creates or updates a service user and its custom roles.

    Each named custom role is created, or updated to exactly its template, before the
    user is created or updated with ``password`` and ``roles``. The password reaches
    the dispatched script and is never persisted.

    :param password: The password to set on the service user.
    :param roles: The roles to grant the service user; at least one.
    """

    password: StepPassword
    roles: Annotated[list[RoleSpec], Field(min_length=1)]


class ServiceUserDropWrite(ServiceUserBase):
    """Request one run that drops a service user and its custom roles if present.

    A user or role already absent is not an error, so a repeat converges.
    """


class DbopsRunResponse(BaseModel):
    """Describe one DB-ops run's state and typed result.

    :param id: The run's id.
    :param status: The run's lifecycle state.
    :param result_kind: The typed outcome once the run is
        :attr:`DbopsRunStatus.DONE`; ``None`` while running.
    :param result_detail: A bounded account of the outcome, or ``None``. A
        service-user run's is fixed text.
    :param result_reason: Why a done service-user run ended without its effect, or
        ``None``.
    :param replica_set_name: The replica set the run's step runs on.
    :param target_host: The member the run ran against.
    :param started_at: When the run was created.
    :param finished_at: When it reached :attr:`DbopsRunStatus.DONE`, if it has.
    """

    id: UUID
    status: DbopsRunStatus
    result_kind: StepResultKind | None
    result_detail: str | None
    result_reason: ServiceUserReason | None = None
    replica_set_name: str
    target_host: str
    started_at: UTCDatetime
    finished_at: UTCDatetime | None
