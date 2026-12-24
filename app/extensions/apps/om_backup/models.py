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

"""Define Operations backup's host-step models and the one table it keeps.

A host step is one PBM step pmm-managed dispatches to one member through the shared
executor adapter. :class:`BackupHostStep` keeps what reading a step back needs and
the shared dispatch receipt does not hold: which step it is, and the per-dispatch
nonce its script stamps on its output. It holds no credential: the password an
install step carries, and the configuration a configure step applies, reach the
step's script and are never persisted.

Alembic loads this module through ``spec_from_file_location`` without running the
package ``__init__``, so it imports no module through the
``app.extensions.apps.om_backup`` package path, and :data:`OM_SCHEMA` is spelled
literally. The shared OM modules it imports run no framework code.
"""

import json
from collections.abc import Iterator, Mapping
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    model_validator,
    NonNegativeInt,
    SecretStr,
    StringConstraints,
)
from sqlalchemy import Column, Text
from sqlalchemy import Enum as EnumField
from sqlmodel import Field as SQLField

from app.core.db.models import BaseUUIDSQLModel
from app.core.utils.fields import NonEmptyStr
from app.extensions.apps.shared.om.executor_adapter import ExecutorHostName
from app.extensions.apps.shared.om.host_step import HostStepStatus
from app.extensions.apps.shared.om.pbm import is_supported_release, pbm_version
from app.extensions.apps.shared.om.percona_release import OperatingSystem
from app.extensions.apps.shared.om.secret_route import StepPassword
from app.extensions.apps.shared.om.step_contract import AgentElevation

__all__ = [
    "CONFIG_SECTIONS",
    "CONNECTION_FILE_PATHS",
    "MAX_MEMBER_NO",
    "MIN_INSTALL_RELEASE",
    "OM_SCHEMA",
    "PBM_MASK",
    "STEPS_BY_KIND",
    "BackupHostStep",
    "BackupStepKind",
    "ConfigDocument",
    "ConnectionFileForm",
    "HostStepBase",
    "HostStepObservation",
    "HostStepReason",
    "HostStepWrite",
    "PbmAgentDocument",
    "PbmAgentHeartbeat",
    "PbmAgentsDocument",
    "PbmAgentsResult",
    "PbmAgentsStepWrite",
    "PbmCheckDocument",
    "PbmConfigApplyParams",
    "PbmConfigApplyStepWrite",
    "PbmFsCheckParams",
    "PbmFsCheckResult",
    "PbmFsCheckStepWrite",
    "PbmInstallParams",
    "PbmInstallResult",
    "PbmInstallStepWrite",
    "PbmOperationKind",
    "PbmStepParams",
    "PbmUninstallStepWrite",
]

#: The symbolic schema this table declares, the ``om`` schema every OM app shares,
#: translated per bind. Spelled literally, never imported: Alembic loads this module
#: without the package ``__init__``.
OM_SCHEMA = "om_schema"

#: The oldest PBM release the install accepts: the agents step reads
#: ``admin.pbmAgents`` in the shape recorded from it, and no older release has one.
MIN_INSTALL_RELEASE = (2, 17, 0)
#: The longest text an agents step may report for one field of an agent.
_MAX_AGENT_TEXT = 512
#: What ``pbm config`` prints in place of each stored key. A document holding it as a
#: value would store it as the key.
PBM_MASK = "***"
#: The top-level sections of PBM's configuration a configure step may set.
CONFIG_SECTIONS = frozenset({"storage", "pitr", "backup"})
#: The shortest and longest configuration document a configure step accepts.
_MIN_CONFIG_LENGTH = 2
_MAX_CONFIG_LENGTH = 16384


class PbmOperationKind(StrEnum):
    """Name the pmm-managed operation kinds that dispatch PBM host steps.

    The value is the kind's name in pmm-managed, pinned on the shared run the first
    time a step of the run is dispatched.
    """

    INSTALL = "pbm.install"
    UNINSTALL = "pbm.uninstall"
    CONFIGURE = "pbm.configure"


class BackupStepKind(StrEnum):
    """Name one PBM host step, run as root on one member.

    Persisted on :class:`BackupHostStep` by member name.

    :cvar PBM_INSTALL_MEMBER: Install PBM, store the agent's connection string and
        start the agent.
    :cvar PBM_UNINSTALL_MEMBER: Stop the agent and remove what the install laid down.
    :cvar PBM_AGENTS: Read every agent's last heartbeat from ``admin.pbmAgents`` with
        the agent's own connection string.
    :cvar PBM_CONFIG_APPLY: Replace PBM's configuration with the step's document,
        through ``pbm config`` and the agent's own connection string.
    :cvar PBM_FS_CHECK_WRITE: As pbm-agent's user, create the member's own directory
        and the shared-directory check's marker in a filesystem storage's directory.
    :cvar PBM_FS_CHECK_READ: As pbm-agent's user, create the member's own directory,
        find the marker another member wrote, and create and remove a file in that
        member's directory.
    :cvar PBM_FS_CHECK_CLEANUP: As pbm-agent's user, create and remove a file in the
        directory of each member named, then remove what the check created.
    """

    PBM_INSTALL_MEMBER = "pbm_install_member"
    PBM_UNINSTALL_MEMBER = "pbm_uninstall_member"
    PBM_AGENTS = "pbm_agents"
    PBM_CONFIG_APPLY = "pbm_config_apply"
    PBM_FS_CHECK_WRITE = "pbm_fs_check_write"
    PBM_FS_CHECK_READ = "pbm_fs_check_read"
    PBM_FS_CHECK_CLEANUP = "pbm_fs_check_cleanup"


#: The steps each operation kind may dispatch; any other pairing is refused.
STEPS_BY_KIND: Mapping[PbmOperationKind, frozenset[BackupStepKind]] = {
    PbmOperationKind.INSTALL: frozenset(
        {BackupStepKind.PBM_INSTALL_MEMBER, BackupStepKind.PBM_AGENTS}
    ),
    PbmOperationKind.UNINSTALL: frozenset({BackupStepKind.PBM_UNINSTALL_MEMBER}),
    PbmOperationKind.CONFIGURE: frozenset(
        {
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            BackupStepKind.PBM_FS_CHECK_READ,
            BackupStepKind.PBM_FS_CHECK_CLEANUP,
            BackupStepKind.PBM_CONFIG_APPLY,
        }
    ),
}


class ConnectionFileForm(StrEnum):
    """Name how an install step stored the agent's connection string.

    The member's systemd release decides the form.

    :cvar ENCRYPTED: A credential encrypted with ``systemd-creds`` and loaded with
        ``LoadCredentialEncrypted=``, on systemd 250 and later.
    :cvar LOAD_CREDENTIAL: A file only root reads, loaded with ``LoadCredential=``,
        on systemd 247 to 249.
    :cvar GROUP_FILE: A file root owns and the agent's group reads, passed to the
        agent with ``-f``, below systemd 247.
    """

    ENCRYPTED = "encrypted"
    LOAD_CREDENTIAL = "load_credential"
    GROUP_FILE = "group_file"


#: Where each form keeps the connection string on the member host.
CONNECTION_FILE_PATHS: Mapping[ConnectionFileForm, str] = {
    ConnectionFileForm.ENCRYPTED: "/etc/credstore.encrypted/pbm_connection.yaml",
    ConnectionFileForm.LOAD_CREDENTIAL: "/etc/credstore/pbm_connection.yaml",
    ConnectionFileForm.GROUP_FILE: "/etc/pbm-agent/pbm_connection.yaml",
}


def _installable_release(version: str) -> str:
    """Accept a PBM release this app can install and parse.

    :param version: The release, such as ``2.17.0``.
    :return: The release, unchanged.
    :raises ValueError: When the parser does not support the release, or it is older
        than :data:`MIN_INSTALL_RELEASE`.
    """
    parsed = pbm_version(version)
    if not is_supported_release(version) or parsed is None:
        raise ValueError(f"PBM {version} is not a supported release")
    if parsed < MIN_INSTALL_RELEASE:
        oldest = ".".join(str(part) for part in MIN_INSTALL_RELEASE)
        raise ValueError(
            f"PBM {version} is older than {oldest}, the oldest release it installs"
        )
    return version


#: A PBM release as ``MAJOR.MINOR.PATCH``, one this app can install.
_PbmRelease = Annotated[
    str,
    StringConstraints(pattern=r"^\d{1,3}\.\d{1,3}\.\d{1,3}$"),
    AfterValidator(_installable_release),
]


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Build one JSON object, refusing a key it repeats.

    :param pairs: The object's members, in document order.
    :return: The object.
    :raises ValueError: When a key appears twice, which would leave every value but
        the last unchecked.
    """
    document = dict(pairs)
    if len(document) != len(pairs):
        raise ValueError("a key repeats")
    return document


def _parsed_object(text: str) -> dict[str, Any] | None:
    """Parse a configuration document as one JSON object with unique keys.

    :param text: The document.
    :return: The object, or ``None`` when the text is not one: not JSON, nested
        deeper than the parser recurses, another JSON value, or a repeated key.
    """
    try:
        parsed = json.loads(text, object_pairs_hook=_unique_keys)
    except ValueError, RecursionError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _string_leaves(document: Mapping[str, Any]) -> Iterator[str]:
    """Yield every string value a JSON object holds, at any depth.

    :param document: The object.
    :return: Each string value, in no set order; keys are not yielded.
    """
    pending: list[Any] = [document]
    while pending:
        value = pending.pop()
        if isinstance(value, dict):
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
        elif isinstance(value, str):
            yield value


def _applicable_config(document: SecretStr) -> SecretStr:
    """Accept a PBM configuration document a configure step may apply.

    PBM replaces its whole configuration with the document, so one without a storage
    would drop the stored one. The checks name no value of the document, so a refusal
    carries none.

    :param document: The document, JSON text.
    :return: The document, unchanged.
    :raises ValueError: When it is not one JSON object with unique keys, sets a
        section outside :data:`CONFIG_SECTIONS`, has no ``storage`` section naming a
        ``type``, or holds :data:`PBM_MASK` as a value at any depth.
    """
    parsed = _parsed_object(document.get_secret_value())
    if parsed is None:
        raise ValueError("the configuration is not one JSON object with unique keys")
    if not parsed.keys() <= CONFIG_SECTIONS:
        sections = ", ".join(sorted(CONFIG_SECTIONS))
        raise ValueError(f"the configuration may set only {sections}")
    storage = parsed.get("storage")
    storage_type = storage.get("type") if isinstance(storage, dict) else None
    if not isinstance(storage_type, str) or not storage_type:
        raise ValueError("the configuration sets no storage with its type")
    if PBM_MASK in _string_leaves(parsed):
        raise ValueError("the configuration holds a masked value")
    return document


#: The PBM configuration a configure step applies, the JSON document ``pbm config
#: --file`` reads: masked wherever it is printed, and refused when it sets no storage
#: or holds a value ``pbm config`` printed masked.
ConfigDocument = Annotated[
    SecretStr,
    Field(min_length=_MIN_CONFIG_LENGTH, max_length=_MAX_CONFIG_LENGTH),
    AfterValidator(_applicable_config),
]


class PbmStepParams(BaseModel):
    """Carry the member facts every PBM host step needs.

    :param os: The member host's OS, which decides its package manager.
    """

    os: OperatingSystem


class PbmInstallParams(PbmStepParams):
    """Carry what an install step needs beyond the member's OS.

    :param pbm_version: The PBM release to install, such as ``2.17.0``: 2.17.0 or
        later.
    :param mongod_port: The port the member's mongod listens on; the agent connects
        to it on ``localhost``.
    """

    pbm_version: _PbmRelease
    mongod_port: int = Field(gt=0, le=65535)


class PbmConfigApplyParams(PbmStepParams):
    """Carry what a configure step needs beyond the member's OS.

    :param config_version: The version of the configuration the step applies, as
        pmm-managed computed it from the document's non-secret content and the ids of
        the keys it references: ``v1:`` and a SHA-256 in lower-case hex. A repeated
        dispatch must carry the same.
    """

    config_version: Annotated[str, StringConstraints(pattern=r"^v1:[0-9a-f]{64}$")]


#: A shared-directory check's id or token: 128 random bits in lower-case hex.
_CheckHex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
MAX_MEMBER_NO = 49


def _different_numbers(numbers: list[int]) -> list[int]:
    """Accept a list that names each member once.

    :param numbers: The members' numbers.
    :return: The numbers, unchanged.
    :raises ValueError: When a number repeats.
    """
    if len(set(numbers)) != len(numbers):
        raise ValueError("a member's number repeats")
    return numbers


class PbmFsCheckParams(PbmStepParams):
    """Carry what a shared-directory check step needs beyond the member's OS.

    :param storage_path: The directory the backup settings name for the filesystem
        storage, not the subdirectory under it that PBM's configuration names:
        absolute, without NUL, CR or LF, and without a ``.`` or ``..`` part, which a
        path joined as text does not resolve as the kernel does.
    :param check_id: The check attempt's id, fresh for every attempt, which names
        its files.
    :param token: The check attempt's random content of the marker; not a secret.
    :param member_no: The member's number in the attempt, its own: ``0`` for the member
        that writes the marker, 1 to 49 for every other one.
    :param peers: For the clean-up on the member that wrote the marker, the numbers of
        the members whose read passed: the step proves it can write in the directory
        each of them created. Empty for every other step, and for a clean-up that only
        removes.
    """

    storage_path: Annotated[
        str,
        StringConstraints(
            max_length=4095,
            pattern=r"^(?:/(?:[^/\x00\r\n]*[^/.\x00\r\n][^/\x00\r\n]*|\.{3,})?)+$",
        ),
    ]
    check_id: _CheckHex
    token: _CheckHex
    member_no: int = Field(ge=0, le=MAX_MEMBER_NO)
    peers: Annotated[
        list[Annotated[int, Field(ge=1, le=MAX_MEMBER_NO)]],
        AfterValidator(_different_numbers),
    ] = []


class HostStepBase(BaseModel):
    """Carry what every PBM host step dispatch shares.

    :param run_id: The pmm-managed operation the step belongs to, which is also the
        shared run's id.
    :param kind: The operation's kind; pins the shared run's kind the first time the
        run is created.
    :param catalogue_version: The step-catalogue version pinned on the run.
    :param idempotency_key: The dispatch's identity; a repeat under it re-submits the
        same job rather than starting a second.
    :param epoch: The leader epoch the caller holds.
    :param node_id: The PMM node the step targets.
    :param target: The executor-side host name the step runs on.
    :param measured: The host's measured elevation, gated fail-closed against the
        step's ``root`` privilege before anything is submitted.
    :param step_kind: Which step to run; the operation's kind admits only its own.
    """

    run_id: UUID
    kind: PbmOperationKind
    catalogue_version: int
    idempotency_key: NonEmptyStr
    epoch: int
    node_id: NonEmptyStr
    target: ExecutorHostName
    measured: AgentElevation
    step_kind: BackupStepKind

    @model_validator(mode="after")
    def _check_step_belongs_to_kind(self) -> HostStepBase:
        """Refuse a step the operation's kind does not run.

        :return: The validated request.
        :raises ValueError: When ``step_kind`` is not one of ``kind``'s steps.
        """
        if self.step_kind not in STEPS_BY_KIND[self.kind]:
            raise ValueError(f"{self.kind} does not run {self.step_kind}")
        return self


class PbmInstallStepWrite(HostStepBase):
    """Request one ``pbm_install_member`` step.

    :param step_kind: ``pbm_install_member``.
    :param params: The member's OS, the release to install and mongod's port.
    :param secret: The PBM user's password, which the step writes into the agent's
        connection string. Never echoed, logged or stored.
    """

    step_kind: Literal[BackupStepKind.PBM_INSTALL_MEMBER]
    params: PbmInstallParams
    secret: StepPassword


class PbmUninstallStepWrite(HostStepBase):
    """Request one ``pbm_uninstall_member`` step; it carries no secret.

    :param step_kind: ``pbm_uninstall_member``.
    :param params: The member's OS.
    :param secret: Always ``None``: the step reads no secret.
    """

    step_kind: Literal[BackupStepKind.PBM_UNINSTALL_MEMBER]
    params: PbmStepParams
    secret: None = None


class PbmAgentsStepWrite(HostStepBase):
    """Request one ``pbm_agents`` step; it carries no secret.

    The step reads the connection string the agent itself uses.

    :param step_kind: ``pbm_agents``.
    :param params: The member's OS.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.PBM_AGENTS]
    params: PbmStepParams
    secret: None = None


class PbmConfigApplyStepWrite(HostStepBase):
    """Request one ``pbm_config_apply`` step.

    :param step_kind: ``pbm_config_apply``.
    :param params: The member's OS and the configuration's version.
    :param secret: The whole configuration PBM is to hold, as JSON: a ``storage``
        section naming its ``type``, optionally ``pitr`` and ``backup``, with any
        storage keys PMM holds filled in. Never echoed, logged or stored, and refused
        when it holds a value ``pbm config`` prints masked.
    """

    step_kind: Literal[BackupStepKind.PBM_CONFIG_APPLY]
    params: PbmConfigApplyParams
    secret: ConfigDocument


class PbmFsCheckStepWrite(HostStepBase):
    """Request one step of the shared-directory check; it carries no secret.

    :param step_kind: ``pbm_fs_check_write``, ``pbm_fs_check_read`` or
        ``pbm_fs_check_cleanup``.
    :param params: The member's OS, the storage's directory, the attempt's id and token
        and the members' numbers.
    :param secret: Always ``None``: the step reads no secret.
    """

    step_kind: Literal[
        BackupStepKind.PBM_FS_CHECK_WRITE,
        BackupStepKind.PBM_FS_CHECK_READ,
        BackupStepKind.PBM_FS_CHECK_CLEANUP,
    ]
    params: PbmFsCheckParams
    secret: None = None

    @model_validator(mode="after")
    def _check_member_fits_step(self) -> PbmFsCheckStepWrite:
        """Refuse a member's number, or peers, the step does not take.

        :return: The validated request.
        :raises ValueError: When a write is not member ``0``'s, a read is, or another
            step than member ``0``'s clean-up names peers.
        """
        writer = self.params.member_no == 0
        if self.step_kind is not BackupStepKind.PBM_FS_CHECK_CLEANUP and writer is not (
            self.step_kind is BackupStepKind.PBM_FS_CHECK_WRITE
        ):
            raise ValueError("member_no 0 writes the marker, and every other one reads")
        if self.params.peers and not (
            writer and self.step_kind is BackupStepKind.PBM_FS_CHECK_CLEANUP
        ):
            raise ValueError("only member 0's clean-up takes peers")
        return self


#: One PBM host step request, told apart by ``step_kind``.
HostStepWrite = Annotated[
    PbmInstallStepWrite
    | PbmUninstallStepWrite
    | PbmAgentsStepWrite
    | PbmConfigApplyStepWrite
    | PbmFsCheckStepWrite,
    Field(discriminator="step_kind"),
]


class PbmAgentHeartbeat(BaseModel):
    """Report one pbm-agent as it last recorded itself, without PBM's error text.

    :param node: The member the agent runs beside, ``host:port`` as PBM names it.
    :param replica_set: The member's replica set.
    :param version: The agent's PBM release, such as ``2.17.0``.
    :param heartbeat_age_s: Seconds from the agent's last heartbeat to the cluster
        time read with it; ``0`` when the heartbeat is the newer of the two.
    :param pbms_ok: PBM's own check of the agent's connection to the cluster.
    :param nodes_ok: PBM's own check of the agent's connection to its member.
    :param storage_ok: PBM's own check of the agent's access to the configured
        storage; ``false`` while PBM has no storage configuration.
    """

    node: str
    replica_set: str
    version: str
    heartbeat_age_s: NonNegativeInt
    pbms_ok: bool
    nodes_ok: bool
    storage_ok: bool


class PbmAgentsResult(BaseModel):
    """Summarise what a ``pbm_agents`` step read.

    :param configured: Whether PBM has a storage configuration.
    :param agents: Every agent PBM lists, in the order read.
    """

    configured: bool
    agents: list[PbmAgentHeartbeat]


def _timestamp_seconds(value: Any) -> Any:
    """Unwrap a BSON timestamp in canonical Extended JSON into its seconds.

    :param value: The field's JSON value.
    :return: The ``t`` of ``{"$timestamp": {"t": <seconds>, "i": <increment>}}``.
    :raises ValueError: When ``value`` is not a timestamp in that form.
    """
    match value:
        case {"$timestamp": {"t": int() as seconds, "i": int()}}:
            return seconds
        case _:
            raise ValueError("not a BSON timestamp")


#: A BSON timestamp's seconds, read from its canonical Extended JSON form.
_TimestampSeconds = Annotated[NonNegativeInt, BeforeValidator(_timestamp_seconds)]
#: One text field of an agent, bounded.
_AgentText = Annotated[str, StringConstraints(min_length=1, max_length=_MAX_AGENT_TEXT)]


class PbmCheckDocument(BaseModel):
    """Read one check a pbm-agent records about itself, by its flag alone.

    :param ok: Whether the check passed.
    """

    model_config = ConfigDict(strict=True, extra="forbid")

    ok: bool


class PbmAgentDocument(BaseModel):
    """Read one ``admin.pbmAgents`` document as the agents step's query projects it.

    :param n: The member the agent runs beside, ``host:port``.
    :param rs: The member's replica set.
    :param v: The agent's PBM release.
    :param hb: The agent's last heartbeat, in cluster-time seconds.
    :param pbms: PBM's check of the agent's connection to the cluster.
    :param nodes: PBM's check of the agent's connection to its member.
    :param stors: PBM's check of the agent's access to the storage.
    """

    model_config = ConfigDict(strict=True, extra="forbid")

    n: _AgentText
    rs: _AgentText
    v: _AgentText
    hb: _TimestampSeconds
    pbms: PbmCheckDocument
    nodes: PbmCheckDocument
    stors: PbmCheckDocument


class PbmAgentsDocument(BaseModel):
    """Read the one line the agents step's query writes.

    :param configured: Whether ``admin.pbmConfig`` holds a document.
    :param cluster_time: The cluster time read after the agents, in seconds.
    :param agents: Every ``admin.pbmAgents`` document, projected.
    """

    model_config = ConfigDict(strict=True, extra="forbid")

    configured: bool
    cluster_time: _TimestampSeconds
    agents: list[PbmAgentDocument]


class PbmInstallResult(BaseModel):
    """Report where a ``pbm_install_member`` step stored the connection string.

    :param form: How the step stored it.
    :param path: The file on the member host.
    """

    form: ConnectionFileForm
    path: str


class PbmFsCheckResult(BaseModel):
    """Name the members whose directory a check's clean-up could not write in.

    :param members: The members' numbers in the attempt, as the request gave them.
    """

    members: list[int]


class HostStepReason(StrEnum):
    """Name why a host step ended without its effect.

    PMM maps each value to its own text, so no text from the member reaches it. Every
    value but ``no_outcome`` and ``invalid_result`` is also the report the step's
    script ended with.

    :cvar AGENT_NOT_RUNNING: pbm-agent is not running as its unit sets: the unit is
        not active, its main process is not ``/usr/bin/pbm-agent`` or could not be
        read, or that process runs with other user or group ids or another umask than
        the unit sets, or as root without the capabilities that pass file modes.
        Restarting pbm-agent may fix it.
    :cvar AGENT_CONTEXT_UNSUPPORTED: The shared-directory check cannot reproduce
        pbm-agent's context: the unit's properties, umask, user or groups could not be
        read or resolved; the unit sets a dynamic user, its own user namespace, a root
        directory or image, ambient capabilities, or, for root, fewer capabilities or
        secure bits; the storage path leads through a link that cannot be read or
        through more than 40 links; or pbm-agent's service sees another directory, or
        none, at the storage path.
    :cvar STORAGE_DIR_MISSING: pbm-agent's user does not find the storage directory.
    :cvar STORAGE_DIR_NOT_WRITABLE: pbm-agent's user cannot create and remove a file
        in the storage directory.
    :cvar STORAGE_MARKER_EXISTS: Something already holds a name the check creates.
    :cvar STORAGE_NOT_SHARED: What another member created never appeared.
    :cvar STORAGE_NOT_READABLE: The marker appeared and pbm-agent's user cannot read
        it.
    :cvar STORAGE_OWNER_MISMATCH: pbm-agent's user cannot write in a directory another
        member's pbm-agent created with the mode PBM gives its own.
    :cvar STORAGE_CHECK_TIMED_OUT: The check did not end within its limit, as when the
        storage directory does not answer.
    :cvar STORAGE_CHECK_FAILED: The check did not run as pbm-agent's user, or the
        unit's main process changed during the step.
    :cvar NO_OUTCOME: The script stopped before it reported an outcome.
    :cvar INVALID_RESULT: The script's result did not validate.
    """

    VERSION_UNAVAILABLE = "version_unavailable"
    DOWNGRADE = "downgrade"
    AGENT_INACTIVE = "agent_inactive"
    NO_CONNECTION = "no_connection"
    NO_TMPFS = "no_tmpfs"
    NO_MONGOSH = "no_mongosh"
    AGENTS_UNREAD = "agents_unread"
    NO_CREDENTIALS = "no_credentials"
    PBM_BUSY = "pbm_busy"
    CONFIG_REFUSED = "config_refused"
    MASKED_VALUE = "masked_value"
    RESYNC_UNKNOWN = "resync_unknown"
    RESYNC_REFUSED = "resync_refused"
    AGENT_NOT_RUNNING = "agent_not_running"
    AGENT_CONTEXT_UNSUPPORTED = "agent_context_unsupported"
    STORAGE_DIR_MISSING = "storage_dir_missing"
    STORAGE_DIR_NOT_WRITABLE = "storage_dir_not_writable"
    STORAGE_MARKER_EXISTS = "storage_marker_exists"
    STORAGE_NOT_SHARED = "storage_not_shared"
    STORAGE_NOT_READABLE = "storage_not_readable"
    STORAGE_OWNER_MISMATCH = "storage_owner_mismatch"
    STORAGE_CHECK_TIMED_OUT = "storage_check_timed_out"
    STORAGE_CHECK_FAILED = "storage_check_failed"
    NO_OUTCOME = "no_outcome"
    INVALID_RESULT = "invalid_result"


class HostStepObservation(BaseModel):
    """Report one submitted host step's current status.

    :param status: The step's observed status.
    :param detail: A fixed account of a terminal status that is not ``ok``, or
        ``None``. Never text from the member.
    :param reason: Why a ``failed`` or ``blocked`` step ended without its effect;
        otherwise ``None``.
    :param task_history_id: The Tasks history id backing the step, or ``None``.
    :param result: For a finished ``pbm_agents`` step, the agents it read; for a
        finished ``pbm_install_member`` step, where it stored the connection string;
        for a clean-up that ended with ``storage_owner_mismatch``, the members it
        names; otherwise ``None``.
    """

    status: HostStepStatus
    detail: str | None
    reason: HostStepReason | None = None
    task_history_id: int | None
    result: PbmAgentsResult | PbmInstallResult | PbmFsCheckResult | None = None


class BackupHostStep(BaseUUIDSQLModel, table=True):
    """Record one dispatched PBM host step, so its outcome can be read back.

    :param idempotency_key: The dispatch's identity; a repeat finds this row and
        keeps its nonce.
    :param run_id: The pmm-managed operation the step belongs to.
    :param step_kind: Which step was dispatched, which decides how its output reads.
    :param nonce: The per-dispatch nonce the script stamps on the lines it reports
        on. Not a secret.
    :param submission_id: The accepted submission, the backing Tasks history id;
        ``None`` until the dispatch is accepted.
    """

    __tablename__ = "backup_host_step"
    __table_args__ = {"schema": OM_SCHEMA}

    idempotency_key: str = SQLField(sa_type=Text, unique=True, index=True)
    run_id: UUID
    step_kind: BackupStepKind = SQLField(
        sa_column=Column(
            EnumField(BackupStepKind, native_enum=False, create_constraint=True),
            nullable=False,
        ),
    )
    nonce: str = SQLField(sa_type=Text)
    submission_id: str | None = SQLField(
        default=None, sa_type=Text, unique=True, index=True
    )
