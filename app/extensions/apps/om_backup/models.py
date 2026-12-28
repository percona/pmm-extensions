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
import re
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
    field_validator,
    JsonValue,
    model_validator,
    NonNegativeInt,
    PositiveInt,
    SecretStr,
    StringConstraints,
    ValidationError,
    ValidationInfo,
)
from sqlalchemy import Column, Text
from sqlalchemy import Enum as EnumField
from sqlmodel import Field as SQLField

from app.core.db.models import BaseUUIDSQLModel
from app.core.utils.fields import NonEmptyStr
from app.extensions.apps.shared.om.executor_adapter import ExecutorHostName
from app.extensions.apps.shared.om.host_step import HostStepStatus
from app.extensions.apps.shared.om.pbm import (
    is_supported_release,
    pbm_version,
    PbmBackupErrorCode,
    PbmBackupStatus,
    PbmRestoreErrorCode,
)
from app.extensions.apps.shared.om.percona_release import OperatingSystem
from app.extensions.apps.shared.om.secret_route import StepPassword
from app.extensions.apps.shared.om.step_contract import AgentElevation

__all__ = [
    "CONFIG_SECTIONS",
    "CONNECTION_FILE_PATHS",
    "MAX_MEMBER_NO",
    "MAX_PBM_TEXT",
    "MAX_SETTLED_COMMANDS",
    "MIN_INSTALL_RELEASE",
    "OM_SCHEMA",
    "PBM_MASK",
    "STEPS_BY_KIND",
    "BackupHostStep",
    "BackupManifestParams",
    "BackupManifestResult",
    "BackupManifestStepWrite",
    "BackupStepKind",
    "BackupStepResult",
    "CleanPbmRecordsParams",
    "CleanPbmRecordsResult",
    "CleanPbmRecordsStepWrite",
    "ClusterClient",
    "ClusterDatabase",
    "ClusterInventoryResult",
    "ClusterInventoryStepWrite",
    "ClusterMember",
    "ClusterMemberState",
    "ConfigDocument",
    "ConnectionFileForm",
    "HostStepBase",
    "HostStepObservation",
    "HostStepReason",
    "HostStepWrite",
    "LiveChangesDocument",
    "LiveInventoryDocument",
    "LiveManifestDocument",
    "LiveNamespaceDocument",
    "ManifestIndex",
    "ManifestIndexField",
    "ManifestNamespace",
    "ManifestOptions",
    "ManifestTimeseries",
    "ManifestWarning",
    "NamespaceState",
    "NamespacesSource",
    "PbmAgentAction",
    "PbmAgentDocument",
    "PbmAgentHeartbeat",
    "PbmAgentRestartParams",
    "PbmAgentRestartResult",
    "PbmAgentRestartStepWrite",
    "PbmAgentsDocument",
    "PbmAgentsResult",
    "PbmAgentsStepWrite",
    "PbmBackupNamespace",
    "PbmBackupParams",
    "PbmBackupStartResult",
    "PbmBackupStartStepWrite",
    "PbmCheckDocument",
    "PbmConfigApplyParams",
    "PbmConfigApplyStepWrite",
    "PbmDeleteBackupResult",
    "PbmDeleteBackupStepWrite",
    "PbmDescribeBackupParams",
    "PbmDescribeBackupResult",
    "PbmDescribeBackupStepWrite",
    "PbmFsCheckParams",
    "PbmFsCheckResult",
    "PbmFsCheckStepWrite",
    "PbmInstallParams",
    "PbmInstallResult",
    "PbmInstallStepWrite",
    "PbmOperationKind",
    "PbmReplsetBackup",
    "PbmRestoreStartParams",
    "PbmRestoreStartResult",
    "PbmRestoreStartStepWrite",
    "PbmRestoreWithdrawParams",
    "PbmRestoreWithdrawResult",
    "PbmRestoreWithdrawStepWrite",
    "PbmRunningOperation",
    "PbmSnapshot",
    "PbmStatusAgent",
    "PbmStatusResult",
    "PbmStatusStepWrite",
    "PbmStepParams",
    "PbmStorageKeyParams",
    "PbmStorageKeyResult",
    "PbmStorageKeyStepWrite",
    "PbmUninstallStepWrite",
    "PreviousStorageKey",
    "RestoreCommand",
    "RestoreLock",
    "RestoreRecord",
    "RestoreStateParams",
    "RestoreStateResult",
    "RestoreStateStepWrite",
    "RoleGrant",
    "RolesMode",
    "StorageKey",
    "StorageKeyAction",
    "StorageKeyDocument",
    "StorageKeyOutcome",
    "UserLoginParams",
    "UserLoginResult",
    "UserLoginStepWrite",
    "UsersUpsertParams",
    "UsersUpsertResult",
    "UsersUpsertStepWrite",
    "WriteBlockAction",
    "WriteBlockLogin",
    "WriteBlockParams",
    "WriteBlockResult",
    "WriteBlockStepWrite",
]

#: The symbolic schema this table declares, the ``om`` schema every OM app shares,
#: translated per bind. Spelled literally, never imported: Alembic loads this module
#: without the package ``__init__``.
OM_SCHEMA = "om_schema"

#: The oldest PBM release the install accepts, as PMM restores with no older one. Only
#: the install is held to it: a member that runs an older one is still backed up.
MIN_INSTALL_RELEASE = (2, 18, 0)
#: The longest text a step may report for one field PBM names.
MAX_PBM_TEXT = 512
#: The latest time a BSON timestamp's seconds hold.
MAX_TIMESTAMP = 2**32 - 1
#: The most restore commands a step can be told to pass over. Their ids reach the step's
#: query in one environment variable, which Linux limits to 128 KiB.
MAX_SETTLED_COMMANDS = 4000
#: What ``pbm config`` prints in place of each stored key. A document holding it as a
#: value would store it as the key.
PBM_MASK = "***"
#: The top-level sections of PBM's configuration a configure step may set.
CONFIG_SECTIONS = frozenset({"storage", "pitr", "backup"})
#: The only keys a configuration may set when the members keep the storage keys. None of
#: them is one PBM masks as a secret.
_SECRET_FREE_PATHS = frozenset(
    tuple(path.split("."))
    for path in (
        "storage.type",
        "storage.s3.region",
        "storage.s3.bucket",
        "storage.s3.prefix",
        "storage.s3.endpointUrl",
        "storage.s3.forcePathStyle",
        "storage.filesystem.path",
        "pitr.enabled",
        "backup.oplogSpanMin",
    )
)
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
    BACKUP_RUN = "backup.run"
    BACKUP_DELETE = "backup.delete"
    RESTORE_CHECK = "restore.check"
    RESTORE_RUN = "restore.run"
    CLUSTER_ALLOW_WRITES = "cluster.allow_writes"
    RELEASE = "release"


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
    :cvar PBM_STATUS: Read ``pbm status`` and whether PBM's newest storage resync
        initialized the storage.
    :cvar PBM_BACKUP_START: Start a logical backup without waiting for its end. The one
        step a repeat under another dispatch key does not converge: it starts another
        backup.
    :cvar PBM_DESCRIBE_BACKUP: Read where one backup stands.
    :cvar PBM_DELETE_BACKUP: Delete one backup and its files.
    :cvar BACKUP_MANIFEST: Read a finished backup's namespaces and the indexes and
        options the member has for them.
    :cvar CLUSTER_INVENTORY: Read what the replica set's primary has now, and who is
        connected to it, without changing anything.
    :cvar PBM_RESTORE_START: Send PBM one logical restore, without waiting for it. As a
        backup's start, a repeat under another dispatch key does not converge: it sends
        another restore.
    :cvar RESTORE_STATE: Read PBM's restore commands, records and locks, and the state of
        the replica set they are about.
    :cvar PBM_RESTORE_WITHDRAW: Delete a restore command that no agent took yet.
    :cvar PBM_AGENT_RESTART: Read since when the member's pbm-agent runs, or kill it and
        start another.
    :cvar WRITE_BLOCK: Read, or switch on or off, whether the cluster refuses the writes
        of users who may not bypass that.
    :cvar USERS_UPSERT: Create one user, or set the password and roles of an existing one,
        as PBM's user.
    :cvar USER_LOGIN: Try whether one user can log in with a password, without changing
        anything.
    :cvar PBM_STORAGE_KEY: Store the storage key that PMM holds on the member, for
        pbm-agent alone, or remove it, restart the agent and prove which key it uses.
    :cvar CLEAN_PBM_RECORDS: Count the documents of PBM's collections that hold a storage
        or encryption key, and remove those keys.
    """

    PBM_INSTALL_MEMBER = "pbm_install_member"
    PBM_UNINSTALL_MEMBER = "pbm_uninstall_member"
    PBM_AGENTS = "pbm_agents"
    PBM_CONFIG_APPLY = "pbm_config_apply"
    PBM_FS_CHECK_WRITE = "pbm_fs_check_write"
    PBM_FS_CHECK_READ = "pbm_fs_check_read"
    PBM_FS_CHECK_CLEANUP = "pbm_fs_check_cleanup"
    PBM_STATUS = "pbm_status"
    PBM_BACKUP_START = "pbm_backup_start"
    PBM_DESCRIBE_BACKUP = "pbm_describe_backup"
    PBM_DELETE_BACKUP = "pbm_delete_backup"
    BACKUP_MANIFEST = "backup_manifest"
    CLUSTER_INVENTORY = "cluster_inventory"
    PBM_RESTORE_START = "pbm_restore_start"
    RESTORE_STATE = "restore_state"
    PBM_RESTORE_WITHDRAW = "pbm_restore_withdraw"
    PBM_AGENT_RESTART = "pbm_agent_restart"
    WRITE_BLOCK = "write_block"
    USERS_UPSERT = "users_upsert"
    USER_LOGIN = "user_login"
    PBM_STORAGE_KEY = "pbm_storage_key"
    CLEAN_PBM_RECORDS = "clean_pbm_records"


#: The steps each operation kind may dispatch; any other pairing is refused. A restore's
#: check may run ``write_block`` only to read, and a release stores no storage key.
STEPS_BY_KIND: Mapping[PbmOperationKind, frozenset[BackupStepKind]] = {
    PbmOperationKind.INSTALL: frozenset(
        {
            BackupStepKind.PBM_INSTALL_MEMBER,
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_STORAGE_KEY,
        }
    ),
    PbmOperationKind.UNINSTALL: frozenset(
        {BackupStepKind.PBM_UNINSTALL_MEMBER, BackupStepKind.CLEAN_PBM_RECORDS}
    ),
    PbmOperationKind.CONFIGURE: frozenset(
        {
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            BackupStepKind.PBM_FS_CHECK_READ,
            BackupStepKind.PBM_FS_CHECK_CLEANUP,
            BackupStepKind.PBM_CONFIG_APPLY,
            BackupStepKind.PBM_STORAGE_KEY,
        }
    ),
    PbmOperationKind.BACKUP_RUN: frozenset(
        {
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_STATUS,
            BackupStepKind.PBM_BACKUP_START,
            BackupStepKind.PBM_DESCRIBE_BACKUP,
            BackupStepKind.BACKUP_MANIFEST,
        }
    ),
    PbmOperationKind.BACKUP_DELETE: frozenset(
        {BackupStepKind.PBM_DELETE_BACKUP, BackupStepKind.PBM_STATUS}
    ),
    PbmOperationKind.RESTORE_CHECK: frozenset(
        {
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_STATUS,
            BackupStepKind.PBM_DESCRIBE_BACKUP,
            BackupStepKind.CLUSTER_INVENTORY,
            BackupStepKind.WRITE_BLOCK,
        }
    ),
    PbmOperationKind.RESTORE_RUN: frozenset(
        {
            BackupStepKind.PBM_AGENTS,
            BackupStepKind.PBM_STATUS,
            BackupStepKind.PBM_DESCRIBE_BACKUP,
            BackupStepKind.CLUSTER_INVENTORY,
            BackupStepKind.PBM_RESTORE_START,
            BackupStepKind.RESTORE_STATE,
            BackupStepKind.PBM_RESTORE_WITHDRAW,
            BackupStepKind.PBM_AGENT_RESTART,
            BackupStepKind.WRITE_BLOCK,
            BackupStepKind.USERS_UPSERT,
            BackupStepKind.USER_LOGIN,
        }
    ),
    PbmOperationKind.CLUSTER_ALLOW_WRITES: frozenset({BackupStepKind.WRITE_BLOCK}),
    PbmOperationKind.RELEASE: frozenset({BackupStepKind.PBM_STORAGE_KEY}),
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

    :param version: The release, such as ``2.18.0``.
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


def _config_paths(document: Mapping[str, Any]) -> Iterator[tuple[str, ...]]:
    """Yield the path of every value a JSON object holds, down to its innermost objects.

    :param document: The object.
    :return: Each path as its keys; an empty object and a list count as one value, a
        list's path ending in ``[]``.
    """
    pending: list[tuple[tuple[str, ...], Any]] = [((), document)]
    while pending:
        path, value = pending.pop()
        if isinstance(value, dict) and value:
            pending.extend(((*path, key), nested) for key, nested in value.items())
        else:
            yield (*path, "[]") if isinstance(value, list) else path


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

    :param pbm_version: The PBM release to install, such as ``2.18.0``: 2.18.0 or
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
    :param storage_keys_on_members: Whether PMM stores the storage keys it holds on
        the members, so that a configuration is refused when it sets anything but the
        storage's type, place and region, ``pitr.enabled`` and
        ``backup.oplogSpanMin``. ``false`` when absent, which takes keys in the
        configuration.
    """

    config_version: Annotated[str, StringConstraints(pattern=r"^v1:[0-9a-f]{64}$")]
    storage_keys_on_members: bool = False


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


#: A PBM backup's name: its start time in UTC, such as ``2026-12-09T13:47:28Z``.
_BackupName = Annotated[
    str,
    StringConstraints(
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
    ),
]
#: A time as the seconds of a BSON timestamp.
_BackupTimestamp = Annotated[PositiveInt, Field(le=MAX_TIMESTAMP)]


class PbmBackupParams(PbmStepParams):
    """Carry what a step on one backup needs beyond the member's OS.

    :param name: The backup's name, such as ``2026-12-09T13:47:28Z``.
    """

    name: _BackupName


class PbmDescribeBackupParams(PbmBackupParams):
    """Carry what a describe step needs beyond the backup's name.

    :param with_namespaces: Whether to read the backup's namespaces from its files too,
        which takes longer. A backup whose files cannot be read is still described.
    """

    with_namespaces: bool = False


class BackupManifestParams(PbmBackupParams):
    """Carry what a manifest step needs beyond the backup's name.

    :param start_ts: When the backup started, as a Unix timestamp. A namespace created
        since then may be missing from the backup.
    :param last_write_ts: The last write the backup holds, as a Unix timestamp. Drops
        and renames are counted from ``start_ts`` to it.
    """

    start_ts: _BackupTimestamp
    last_write_ts: _BackupTimestamp


#: A PBM restore's name: its start time in UTC, with up to nine digits of a fraction.
_RestoreName = Annotated[
    str,
    StringConstraints(
        pattern=r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
        r"(?:\.[0-9]{1,9})?Z$"
    ),
]
#: The id of a PBM command, which its record and its lock carry too.
_CommandId = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{24}$")]
#: A host's time in whole seconds, up to the year 2100, so one in milliseconds is refused.
_HostTime = Annotated[int, Field(gt=0, le=4102444800)]
#: The restore commands without a record that a step passes over.
_SettledCommands = Annotated[list[_CommandId], Field(max_length=MAX_SETTLED_COMMANDS)]
#: The name of a MongoDB user, role or database, without control characters.
_SafeName = Annotated[
    str,
    StringConstraints(
        min_length=1, max_length=MAX_PBM_TEXT, pattern=r"^[^\x00-\x1f\x7f]+$"
    ),
]
#: The longest password a user can be given, and what no password may hold: MongoDB
#: refuses a control character in one.
_MAX_USER_PASSWORD = 1024
_CONTROL_CHARACTER = re.compile(r"[\x00-\x1f\x7f-\x9f]")
#: The user PBM's agents log in as, which no step may change.
_PBM_USERNAME = "om_pbm"


def _changeable_user(username: str) -> str:
    """Accept the name of a user that a step may create or change.

    :param username: The user's name.
    :return: The name, unchanged.
    :raises ValueError: When it is the user the step itself logs in as.
    """
    if username == _PBM_USERNAME:
        raise ValueError(f"{_PBM_USERNAME} is the user the step logs in as")
    return username


def _storable_password(password: SecretStr) -> SecretStr:
    """Accept a password MongoDB stores, however short.

    :param password: The password.
    :return: The password, unchanged.
    :raises ValueError: When it is empty, longer than :data:`_MAX_USER_PASSWORD` or holds a
        control character. The text is the same for each, so it tells nothing of it.
    """
    value = password.get_secret_value()
    if not 0 < len(value) <= _MAX_USER_PASSWORD or _CONTROL_CHARACTER.search(value):
        raise ValueError("MongoDB would not take the password")
    return password


#: The password of a user that PMM did not choose, so of any length MongoDB takes.
_UserPassword = Annotated[SecretStr, AfterValidator(_storable_password)]


#: What a storage key may hold: printable ASCII but for a space, ``"`` and ``\\``, and no
#: ``'`` first, so that a line of an AWS credentials file gives back the same text.
_STORAGE_KEY = re.compile(r"(?!')[!#-\[\]-~]+")
_MAX_ACCESS_KEY_ID = 128
_MAX_SECRET_ACCESS_KEY = 1024


def _credentials_file_value(limit: int) -> AfterValidator:
    """Return the check of one half of a storage key.

    :param limit: The most characters it may have.
    :return: A validator whose refusal is the same for every value, so it tells nothing
        of the value.
    """

    def check(value: SecretStr) -> SecretStr:
        text = value.get_secret_value()
        if len(text) > limit or not _STORAGE_KEY.fullmatch(text):
            raise ValueError("a credentials file would not take the storage key")
        return value

    return AfterValidator(check)


class StorageKey(BaseModel):
    """Carry the key PBM reaches an S3-compatible storage with.

    :param access_key_id: The key's id: at most 128 printable ASCII characters, without
        spaces, ``"`` and backslashes, and not starting with ``'``.
    :param secret_access_key: The key's secret, at most 1024 of the same characters.
    """

    model_config = ConfigDict(extra="forbid")

    access_key_id: Annotated[SecretStr, _credentials_file_value(_MAX_ACCESS_KEY_ID)]
    secret_access_key: Annotated[
        SecretStr, _credentials_file_value(_MAX_SECRET_ACCESS_KEY)
    ]


def _storable_key(document: SecretStr) -> SecretStr:
    """Accept the JSON object that holds the two halves of a storage key.

    :param document: The object, as :class:`StorageKey` names its members.
    :return: The document, unchanged.
    :raises ValueError: When it is not such an object, or a credentials file would not
        take one of the halves. The text is the same for each, so it tells nothing of it.
    """
    try:
        StorageKey.model_validate(_parsed_object(document.get_secret_value()))
    except ValidationError:
        raise ValueError("a credentials file would not take the storage key") from None
    return document


#: A storage key as one secret: ``{"access_key_id": "...", "secret_access_key": "..."}``.
StorageKeyDocument = Annotated[SecretStr, AfterValidator(_storable_key)]


class StorageKeyAction(StrEnum):
    """Name what a ``pbm_storage_key`` step does.

    :cvar PUT: Store a key and have pbm-agent use it.
    :cvar REMOVE: Have pbm-agent use no key of PMM's, and remove every one.
    :cvar TIDY: Keep the key that works, and remove what a change left beside it.
    """

    PUT = "put"
    REMOVE = "remove"
    TIDY = "tidy"


class PbmStorageKeyParams(PbmStepParams):
    """Carry what a ``pbm_storage_key`` step needs beyond the member's OS.

    :param action: What to do.
    :param key_ref: The id PMM gave the key to store; with ``put`` alone.
    :param storage_id: What PMM tells storages apart by, 64 lower-case hex digits.
        ``remove`` without ``check`` needs none.
    :param expected_ref: The id of the key PMM last proved on the member, or ``None``. No
        other key is ever put back.
    :param operation_id: The operation that asks.
    :param check: Whether PBM's configuration already names this storage, without keys of
        its own, so that PBM's check of the storage tells whether the key works.
    :param settled_commands: The settled restore commands, as for ``pbm_agent_restart``.
        Any other one without a record refuses the restart of pbm-agent.
    """

    action: StorageKeyAction
    key_ref: UUID | None = None
    storage_id: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | None = (
        None
    )
    expected_ref: UUID | None = None
    operation_id: UUID
    check: bool = False
    settled_commands: _SettledCommands = []

    @model_validator(mode="after")
    def _check_action_has_its_fields(self) -> PbmStorageKeyParams:
        """Refuse an action without a field it needs, or with a key it does not store.

        :return: The validated parameters.
        :raises ValueError: When ``key_ref`` is missing for ``put`` or given for another
            action, or ``storage_id`` is missing where it is needed.
        """
        if (self.key_ref is None) is (self.action is StorageKeyAction.PUT):
            raise ValueError("key_ref comes with put, and with put alone")
        if self.storage_id is None and (
            self.check or self.action is not StorageKeyAction.REMOVE
        ):
            raise ValueError("only remove without check needs no storage_id")
        return self


class PbmRestoreStartParams(PbmBackupParams):
    """Carry what a restore's start needs beyond the backup's name.

    :param settled_commands: The ids of the restore commands that are settled: once seen
        with a record, also when PBM deleted that record since, or not to be taken by any
        agent any more. Any other command without a record refuses the start.
    :param send_before: The Unix time, by the clock of the host the step runs on, from
        which on it sends nothing.
    """

    settled_commands: _SettledCommands = []
    send_before: _HostTime


class RestoreStateParams(PbmStepParams):
    """Carry what a reading of PBM's restores needs beyond the member's OS.

    :param name: The restore whose record is to be in the result however old it is, or
        ``None``.
    """

    name: _RestoreName | None = None


class PbmRestoreWithdrawParams(PbmStepParams):
    """Carry what withdrawing a restore needs beyond the member's OS.

    :param name: The restore's name, such as ``2026-12-26T10:31:07.178024080Z``.
    """

    name: _RestoreName


class PbmAgentAction(StrEnum):
    """Name what a ``pbm_agent_restart`` step does.

    :cvar READ: Read since when pbm-agent runs, and nothing else.
    :cvar RESTART: Kill pbm-agent, a frozen one too, and start another.
    """

    READ = "read"
    RESTART = "restart"


class PbmAgentRestartParams(PbmStepParams):
    """Carry what a ``pbm_agent_restart`` step needs beyond the member's OS.

    :param action: What to do.
    :param settled_commands: For a restart, the settled restore commands, as for a
        restore's start. Any other one without a record refuses the restart.
    """

    action: PbmAgentAction
    settled_commands: _SettledCommands = []


class WriteBlockAction(StrEnum):
    """Name what a ``write_block`` step does.

    :cvar READ: Read whether writes are blocked, and nothing else.
    :cvar ON: Block the writes of every user who may not bypass that.
    :cvar OFF: Allow all writes again.
    """

    READ = "read"
    ON = "on"
    OFF = "off"


class WriteBlockLogin(BaseModel):
    """Name the user a step logs in as in place of PBM's.

    :param username: The user, in ``admin``.
    :param mongod_port: The port the member's mongod listens on.
    """

    username: _SafeName
    mongod_port: int = Field(gt=0, le=65535)


class WriteBlockParams(PbmStepParams):
    """Carry what a ``write_block`` step needs beyond the member's OS.

    :param action: What to do.
    :param login: The user to log in as, or ``None`` for PBM's, whose connection string
        the member holds.
    """

    action: WriteBlockAction
    login: WriteBlockLogin | None = None


class PbmRecordsAction(StrEnum):
    """Name what a ``clean_pbm_records`` step does.

    :cvar READ: Count the documents that hold a key, and change nothing.
    :cvar CLEAN: Remove the keys, and read again whether any is left.
    """

    READ = "read"
    CLEAN = "clean"


class CleanPbmRecordsParams(PbmStepParams):
    """Carry what a ``clean_pbm_records`` step needs beyond the member's OS.

    :param action: What to do.
    :param login: The user to log in as. PBM's own connection string may be what is
        broken when PBM is uninstalled.
    """

    action: PbmRecordsAction
    login: WriteBlockLogin


class RoleGrant(BaseModel):
    """Name one role to give a user.

    :param role: The role's name.
    :param db: The database the role is defined on.
    """

    role: _SafeName
    db: _SafeName


class RolesMode(StrEnum):
    """Name what a ``users_upsert`` step does with the roles of an existing user.

    :cvar REPLACE: Give it the given roles in place of its own.
    :cvar ADD: Give it the given roles it lacks, and take none away.
    """

    REPLACE = "replace"
    ADD = "add"


class UsersUpsertParams(PbmStepParams):
    """Carry what a ``users_upsert`` step needs beyond the member's OS.

    :param username: The user to create or change, in ``admin``; not PBM's own.
    :param roles: The roles the user is to have, all of them with ``replace``.
    :param roles_mode: What becomes of the other roles of an existing user: ``replace``
        takes them away and ``add`` keeps them.
    """

    username: Annotated[_SafeName, AfterValidator(_changeable_user)]
    roles: Annotated[list[RoleGrant], Field(min_length=1, max_length=50)]
    roles_mode: RolesMode = RolesMode.REPLACE


class UserLoginParams(PbmStepParams):
    """Carry what a ``user_login`` step needs beyond the member's OS.

    :param username: The user to log in as, in ``admin``.
    """

    username: _SafeName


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
        storage keys PMM holds filled in unless ``storage_keys_on_members`` is set.
        Never echoed, logged or stored, and refused when it holds a value ``pbm
        config`` prints masked.
    """

    step_kind: Literal[BackupStepKind.PBM_CONFIG_APPLY]
    params: PbmConfigApplyParams
    secret: ConfigDocument

    @field_validator("secret")
    @classmethod
    def _keep_keys_off_the_configuration(
        cls, document: SecretStr, info: ValidationInfo
    ) -> SecretStr:
        """Refuse what may be a secret in the document when the members hold the keys.

        :param document: The validated document.
        :param info: The fields validated before it, ``params`` among them.
        :return: The document, unchanged.
        :raises ValueError: When it then sets a key outside
            :data:`_SECRET_FREE_PATHS`.
        """
        params = info.data.get("params")
        if (
            params is not None
            and params.storage_keys_on_members
            and not _SECRET_FREE_PATHS.issuperset(
                _config_paths(_parsed_object(document.get_secret_value()) or {})
            )
        ):
            raise ValueError("the configuration sets a key that may hold a secret")
        return document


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


class PbmStatusStepWrite(HostStepBase):
    """Request one ``pbm_status`` step; it carries no secret.

    :param step_kind: ``pbm_status``.
    :param params: The member's OS.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.PBM_STATUS]
    params: PbmStepParams
    secret: None = None


class PbmBackupStartStepWrite(HostStepBase):
    """Request one ``pbm_backup_start`` step; it carries no secret.

    A repeat under the same ``idempotency_key`` returns the first submission. One under
    another key starts another backup.

    :param step_kind: ``pbm_backup_start``.
    :param params: The member's OS.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.PBM_BACKUP_START]
    params: PbmStepParams
    secret: None = None


class PbmDescribeBackupStepWrite(HostStepBase):
    """Request one ``pbm_describe_backup`` step; it carries no secret.

    :param step_kind: ``pbm_describe_backup``.
    :param params: The member's OS, the backup's name and whether to list its
        namespaces.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.PBM_DESCRIBE_BACKUP]
    params: PbmDescribeBackupParams
    secret: None = None


class PbmDeleteBackupStepWrite(HostStepBase):
    """Request one ``pbm_delete_backup`` step; it carries no secret.

    :param step_kind: ``pbm_delete_backup``.
    :param params: The member's OS and the backup's name.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.PBM_DELETE_BACKUP]
    params: PbmBackupParams
    secret: None = None


class BackupManifestStepWrite(HostStepBase):
    """Request one ``backup_manifest`` step; it carries no secret.

    :param step_kind: ``backup_manifest``.
    :param params: The member's OS, the backup's name and its first and last time.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.BACKUP_MANIFEST]
    params: BackupManifestParams
    secret: None = None


class ClusterInventoryStepWrite(HostStepBase):
    """Request one ``cluster_inventory`` step; it carries no secret.

    :param step_kind: ``cluster_inventory``.
    :param params: The member's OS.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.CLUSTER_INVENTORY]
    params: PbmStepParams
    secret: None = None


class PbmRestoreStartStepWrite(HostStepBase):
    """Request one ``pbm_restore_start`` step; it carries no secret.

    A repeat under the same ``idempotency_key`` returns the first submission. One under
    another key sends another restore.

    :param step_kind: ``pbm_restore_start``.
    :param params: The member's OS, the backup to restore and the settled commands. The
        member must be the primary.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.PBM_RESTORE_START]
    params: PbmRestoreStartParams
    secret: None = None


class RestoreStateStepWrite(HostStepBase):
    """Request one ``restore_state`` step; it carries no secret.

    :param step_kind: ``restore_state``.
    :param params: The member's OS and the restore to report in any case.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.RESTORE_STATE]
    params: RestoreStateParams
    secret: None = None


class PbmRestoreWithdrawStepWrite(HostStepBase):
    """Request one ``pbm_restore_withdraw`` step; it carries no secret.

    :param step_kind: ``pbm_restore_withdraw``.
    :param params: The member's OS and the restore's name.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.PBM_RESTORE_WITHDRAW]
    params: PbmRestoreWithdrawParams
    secret: None = None


class PbmAgentRestartStepWrite(HostStepBase):
    """Request one ``pbm_agent_restart`` step; it carries no secret.

    :param step_kind: ``pbm_agent_restart``.
    :param params: The member's OS, what to do and the settled commands.
    :param secret: Always ``None``: the step reads no secret from the request.
    """

    step_kind: Literal[BackupStepKind.PBM_AGENT_RESTART]
    params: PbmAgentRestartParams
    secret: None = None


class WriteBlockStepWrite(HostStepBase):
    """Request one ``write_block`` step.

    :param step_kind: ``write_block``.
    :param params: The member's OS, what to do and the user to log in as. With the kind
        ``restore.check`` the action must be ``read``.
    :param secret: The password of the user ``params.login`` names, or ``None`` without
        one. Never echoed, logged or stored.
    """

    step_kind: Literal[BackupStepKind.WRITE_BLOCK]
    params: WriteBlockParams
    secret: StepPassword | None = None

    @model_validator(mode="after")
    def _check_login_has_its_password(self) -> WriteBlockStepWrite:
        """Refuse a login without its password, or a password without its login.

        :return: The validated request.
        :raises ValueError: When only one of the two is given.
        """
        if (self.params.login is None) is not (self.secret is None):
            raise ValueError("a login and its password come together")
        return self

    @model_validator(mode="after")
    def _check_a_check_only_reads(self) -> WriteBlockStepWrite:
        """Refuse to switch the block within a restore's check.

        :return: The validated request.
        :raises ValueError: When a check asks for more than a reading.
        """
        if (
            self.kind is PbmOperationKind.RESTORE_CHECK
            and self.params.action is not WriteBlockAction.READ
        ):
            raise ValueError(f"{self.kind} only reads the write block")
        return self


class UsersUpsertStepWrite(HostStepBase):
    """Request one ``users_upsert`` step.

    :param step_kind: ``users_upsert``.
    :param params: The member's OS, the user and its roles. The member must be the
        primary.
    :param secret: The password the user is to have, 1 to 1024 characters without control
        characters. Never echoed, logged or stored.
    """

    step_kind: Literal[BackupStepKind.USERS_UPSERT]
    params: UsersUpsertParams
    secret: _UserPassword


class UserLoginStepWrite(HostStepBase):
    """Request one ``user_login`` step.

    :param step_kind: ``user_login``.
    :param params: The member's OS and the user. Any member that holds data can tell, but
        a secondary may not know a change of the user yet.
    :param secret: The password to try, as for ``users_upsert``. Never echoed, logged or
        stored.
    """

    step_kind: Literal[BackupStepKind.USER_LOGIN]
    params: UserLoginParams
    secret: _UserPassword


class PbmStorageKeyStepWrite(HostStepBase):
    """Request one ``pbm_storage_key`` step.

    :param step_kind: ``pbm_storage_key``.
    :param params: The member's OS, what to do and which keys and storage it is about.
        With the kind ``release`` the action must not be ``put``.
    :param secret: With ``put`` alone, the key as a JSON object in one string, with
        ``access_key_id`` and ``secret_access_key``, each as an AWS credentials file takes
        it. Never echoed, logged or stored.
    """

    step_kind: Literal[BackupStepKind.PBM_STORAGE_KEY]
    params: PbmStorageKeyParams
    secret: StorageKeyDocument | None = None

    @model_validator(mode="after")
    def _check_put_has_its_key(self) -> PbmStorageKeyStepWrite:
        """Refuse to store no key, to take one that is not stored, or to store at a release.

        :return: The validated request.
        :raises ValueError: When the key does not come with ``put`` alone, or a release
            stores one.
        """
        put = self.params.action is StorageKeyAction.PUT
        if put is (self.secret is None):
            raise ValueError("the storage key comes with put, and with put alone")
        if put and self.kind is PbmOperationKind.RELEASE:
            raise ValueError(f"{self.kind} stores no storage key")
        return self


class CleanPbmRecordsStepWrite(HostStepBase):
    """Request one ``clean_pbm_records`` step.

    :param step_kind: ``clean_pbm_records``.
    :param params: The member's OS, what to do and the user to log in as. Any member that
        holds data will do, as the step works on the primary.
    :param secret: That user's password, as for ``users_upsert``. Never echoed, logged or
        stored.
    """

    step_kind: Literal[BackupStepKind.CLEAN_PBM_RECORDS]
    params: CleanPbmRecordsParams
    secret: _UserPassword


#: One PBM host step request, told apart by ``step_kind``.
HostStepWrite = Annotated[
    PbmInstallStepWrite
    | PbmUninstallStepWrite
    | PbmAgentsStepWrite
    | PbmConfigApplyStepWrite
    | PbmFsCheckStepWrite
    | PbmStatusStepWrite
    | PbmBackupStartStepWrite
    | PbmDescribeBackupStepWrite
    | PbmDeleteBackupStepWrite
    | BackupManifestStepWrite
    | ClusterInventoryStepWrite
    | PbmRestoreStartStepWrite
    | RestoreStateStepWrite
    | PbmRestoreWithdrawStepWrite
    | PbmAgentRestartStepWrite
    | WriteBlockStepWrite
    | UsersUpsertStepWrite
    | UserLoginStepWrite
    | PbmStorageKeyStepWrite
    | CleanPbmRecordsStepWrite,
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

    model_config = ConfigDict(extra="forbid")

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
#: One text field PBM names, bounded.
_PbmText = Annotated[str, StringConstraints(min_length=1, max_length=MAX_PBM_TEXT)]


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

    n: _PbmText
    rs: _PbmText
    v: _PbmText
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

    model_config = ConfigDict(extra="forbid")

    form: ConnectionFileForm
    path: str


class PbmFsCheckResult(BaseModel):
    """Name the members whose directory a check's clean-up could not write in.

    :param members: The members' numbers in the attempt, as the request gave them.
    """

    members: list[int]


#: PBM's own word for a backup's status, such as ``dumpDone``; ``unknown`` in place of a
#: word that is not letters alone.
_PbmStatusWord = Annotated[str, StringConstraints(pattern=r"^[A-Za-z]{1,20}$")]
#: A namespace as ``<database>.<collection>``, at most the 63 bytes of a database's name
#: and the 255 of a namespace, with room to spare.
_Namespace = Annotated[str, StringConstraints(min_length=1, max_length=MAX_PBM_TEXT)]
#: A user or role as ``<database>.<name>``. A database's name holds no dot, a user's may.
_AccountName = Annotated[str, StringConstraints(min_length=1, max_length=MAX_PBM_TEXT)]


class PbmStatusAgent(BaseModel):
    """Report one member's pbm-agent as ``pbm status`` lists it, without its error text.

    :param node: The member, ``host:port``.
    :param version: The agent's PBM release as PBM spells it, such as ``v2.17.0``, or
        ``None`` when the member has no agent.
    :param role: The member's role as PBM abbreviates it, such as ``P``, ``S`` or ``A``,
        or ``None``. PBM runs no agent beside an arbiter, ``A``, so its ``ok`` is
        ``false``.
    :param ok: PBM's own check of the agent.
    :param storage_error: Whether PBM's check of the agent failed on the storage.
    """

    model_config = ConfigDict(extra="forbid")

    node: _PbmText
    version: _PbmText | None
    role: _PbmText | None
    ok: bool
    storage_error: bool


class PbmRunningOperation(BaseModel):
    """Report the operation PBM is running.

    PBM goes on naming an operation whose agent was killed; ``stalled`` marks one that
    gives no sign of life. A backup's snapshot has an error code of that name too.

    :param type: The operation, such as ``backup``, ``restore`` or ``resync``, or
        ``None`` when PBM names none.
    :param name: The backup it takes or restores, or ``None`` when it names none.
    :param stalled: Whether the operation gave no sign of life for more than 30 seconds of
        the cluster's time, while nothing else runs but point-in-time recovery. An agent
        that was only frozen may still go on with it. ``False`` also when that could not
        be read.
    """

    model_config = ConfigDict(extra="forbid")

    type: _PbmText | None
    name: _PbmText | None
    stalled: bool = False


class PbmSnapshot(BaseModel):
    """Report one backup as ``pbm status`` lists it.

    :param name: The backup's name.
    :param type: ``logical``, ``physical``, ``incremental`` or ``external``, or
        ``None``.
    :param status: Where the backup stands.
    :param pbm_status: PBM's own word for that, or ``unknown``.
    :param size: The backup's size in bytes, or ``None`` while PBM gives none.
    :param restore_to: The time the backup restores to, as a Unix timestamp, or
        ``None``.
    :param pbm_version: The PBM release that took the backup, or ``None``.
    :param selective: Whether the backup holds only some namespaces, or ``None`` when
        that could not be read.
    :param error_code: Why ``status`` is ``error``, or ``None`` for any other status. Only
        a ``failed`` backup failed: an ``incompatible`` one is done, and
        ``pbm_describe_backup`` reads a ``stalled`` one as still running. PBM before
        2.16.0 also lists a finished backup as ``failed`` when it recorded no size for it
        and cannot read its files, and ``pbm_describe_backup`` reads that one as done.
    """

    model_config = ConfigDict(extra="forbid")

    name: _PbmText
    type: _PbmText | None
    status: PbmBackupStatus
    pbm_status: _PbmStatusWord
    size: NonNegativeInt | None
    restore_to: NonNegativeInt | None
    pbm_version: _PbmText | None
    selective: bool | None
    error_code: PbmBackupErrorCode | None


class PbmStatusResult(BaseModel):
    """Report what a ``pbm_status`` step read.

    :param kind: ``pbm_status``.
    :param configured: Whether PBM names a storage.
    :param storage_not_initialized: Whether PBM's newest storage resync failed to
        initialize the storage, or ``None`` when its log was not read.
    :param agents: Every member's agent.
    :param running: The operation PBM is running, or ``None``.
    :param snapshots: Every backup PBM lists, running, failed and canceled ones
        included. The list is never shortened.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.PBM_STATUS]
    configured: bool
    storage_not_initialized: bool | None
    agents: list[PbmStatusAgent]
    running: PbmRunningOperation | None
    snapshots: list[PbmSnapshot]


class PbmBackupStartResult(BaseModel):
    """Report the backup a ``pbm_backup_start`` step started.

    A step that failed as ``start_unconfirmed`` carries it too when ``pbm`` named the
    backup before it failed: that backup may run.

    :param kind: ``pbm_backup_start``.
    :param name: The backup's name.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.PBM_BACKUP_START]
    name: _BackupName


class PbmReplsetBackup(BaseModel):
    """Report one replica set's part of a backup.

    :param name: The replica set.
    :param status: Where its part stands.
    :param node: The member PBM reads the backup from, ``host:port``, or ``None`` before
        PBM picked one.
    """

    model_config = ConfigDict(extra="forbid")

    name: _PbmText
    status: PbmBackupStatus
    node: _PbmText | None


class PbmBackupNamespace(BaseModel):
    """Name one namespace a backup's files hold.

    :param ns: The namespace, ``<database>.<collection>``.
    """

    model_config = ConfigDict(extra="forbid")

    ns: _Namespace


class PbmDescribeBackupResult(BaseModel):
    """Report where one backup stands, without PBM's error text.

    :param kind: ``pbm_describe_backup``.
    :param name: The backup's name.
    :param status: Where the backup stands.
    :param pbm_status: PBM's own word for that, or ``unknown``.
    :param size: The backup's size in bytes; ``0`` until it is done.
    :param size_uncompressed: Its size before compression in bytes; ``0`` when PBM
        recorded none.
    :param start: When it started, as a Unix timestamp, or ``None``.
    :param finish: When it ended, as a Unix timestamp, or ``None`` while it runs.
    :param last_write: The last write it holds, as a Unix timestamp, or ``None`` until
        PBM knows it.
    :param mongodb_version: The MongoDB release it was taken from, or ``None``.
    :param fcv: The feature compatibility version it was taken at, or ``None``.
    :param pbm_version: The PBM release that took it, or ``None``.
    :param replsets: Each replica set's part.
    :param has_error: Whether PBM recorded an error.
    :param selective: Whether the backup holds only some namespaces, or ``None`` when
        that could not be read.
    :param namespaces: The namespaces the backup's files hold, sorted, those a manifest
        would list; ``None`` when they were not asked for or could not be read.
    :param namespace_count: How many there are, listed or not, or ``None`` as
        ``namespaces``.
    :param truncated: Whether namespaces were left out, or ``None`` as ``namespaces``.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.PBM_DESCRIBE_BACKUP]
    name: _BackupName
    status: PbmBackupStatus
    pbm_status: _PbmStatusWord
    size: NonNegativeInt
    size_uncompressed: NonNegativeInt
    start: NonNegativeInt | None
    finish: NonNegativeInt | None
    last_write: NonNegativeInt | None
    mongodb_version: _PbmText | None
    fcv: _PbmText | None
    pbm_version: _PbmText | None
    replsets: list[PbmReplsetBackup]
    has_error: bool
    selective: bool | None
    namespaces: list[PbmBackupNamespace] | None = None
    namespace_count: NonNegativeInt | None = None
    truncated: bool | None = None


class PbmDeleteBackupResult(BaseModel):
    """Report what PBM showed once a ``pbm_delete_backup`` step's command ended.

    :param kind: ``pbm_delete_backup``.
    :param absent: Whether PBM no longer lists the backup, or never knew it. ``False``
        too when ``pbm`` failed after it may have asked for the delete. The list it prints
        leaves out failed and canceled backups, and PBM may end the command before the
        delete, so only a later ``pbm_status`` proves the backup gone.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.PBM_DELETE_BACKUP]
    absent: bool


class NamespacesSource(StrEnum):
    """Name where a manifest's list of namespaces comes from.

    :cvar ARCHIVE: The backup's own files, read by PBM.
    :cvar LIVE: The member's databases, when PBM could not read the backup's files.
    """

    ARCHIVE = "archive"
    LIVE = "live"


class ManifestWarning(StrEnum):
    """Name what a reader of a manifest should know about it.

    :cvar DDL_DURING_BACKUP: A collection or database was dropped or renamed, or a
        collection's indexes or options were changed, while the backup ran.
    :cvar DDL_UNKNOWN: The member's oplog no longer reaches back to the backup's start,
        or could not be read in time, or the member lagged behind the backup's last
        write, so neither those changes nor missing namespaces are known.
    :cvar NAMESPACES_FROM_LIVE_READ: PBM could not read the backup's files, so the
        namespaces are the member's own and no missing one is known.
    :cvar MANIFEST_TRUNCATED: The manifest was too large, so it holds names and types
        without options and indexes.
    :cvar NAMESPACES_TRUNCATED: The member has too many namespaces to list even their
        names, so the ones left out are only counted: a live list lacks them, a backup's
        list lacks their types and indexes, and they are not looked for among the missing
        ones.
    """

    DDL_DURING_BACKUP = "ddl_during_backup"
    DDL_UNKNOWN = "ddl_unknown"
    NAMESPACES_FROM_LIVE_READ = "namespaces_from_live_read"
    MANIFEST_TRUNCATED = "manifest_truncated"
    NAMESPACES_TRUNCATED = "namespaces_truncated"


class ManifestIndexField(BaseModel):
    """Name one field of an index's key.

    :param field: The field's path.
    :param order: ``1``, ``-1`` or the index type, such as ``hashed`` or ``2dsphere``.
    """

    model_config = ConfigDict(extra="forbid")

    field: str
    order: JsonValue


class ManifestIndex(BaseModel):
    """Describe one index as the member has it.

    :param name: The index's name.
    :param key: The key's fields, in the key's order.
    :param unique: Whether it is unique.
    :param sparse: Whether it is sparse.
    :param hidden: Whether the query planner ignores it.
    :param partial: Whether it is a partial index, whose filter is not carried.
    :param partial_filter_fields: The fields a partial index's filter names, sorted.
    :param expire_after_seconds: The TTL of a TTL index, or ``None``.
    :param collation: The index's collation, or ``None`` for the simple one.
    :param other_options: The names, sorted, of the options that are set and that no
        other field carries whole, MongoDB's own spelling: two indexes that differ only
        in one of these read alike. ``key`` among them means that the order of ``key``'s
        fields is not certain. ``None`` in a manifest that does not record them.
    """

    model_config = ConfigDict(extra="forbid")

    name: str
    key: list[ManifestIndexField]
    unique: bool
    sparse: bool
    hidden: bool
    partial: bool
    partial_filter_fields: list[str]
    expire_after_seconds: int | None
    collation: dict[str, JsonValue] | None
    other_options: list[_PbmText] | None = None


class ManifestTimeseries(BaseModel):
    """Describe a time series collection's buckets.

    :param time_field: The field holding each measurement's time.
    :param meta_field: The field holding its metadata, or ``None``.
    :param granularity: ``seconds``, ``minutes`` or ``hours``, or ``None``.
    :param bucket_max_span_seconds: The most seconds one bucket spans, or ``None``.
    :param bucket_rounding_seconds: What a bucket's start is rounded down to, in seconds,
        or ``None``.
    """

    model_config = ConfigDict(extra="forbid")

    time_field: str
    meta_field: str | None
    granularity: str | None
    bucket_max_span_seconds: int | None
    bucket_rounding_seconds: int | None


class ManifestOptions(BaseModel):
    """Describe the options a collection or view was created with.

    :param timeseries: A time series collection's buckets, or ``None``.
    :param expire_after_seconds: After how many seconds its documents expire, or
        ``None``.
    :param capped: Whether it is capped.
    :param clustered: Whether it is clustered.
    :param has_validator: Whether it validates documents; the rules are not carried.
    :param has_collation: Whether it has a collation of its own.
    :param other_options: The names of the options that are set and that no other field
        carries whole, MongoDB's own spelling, those of a time series as
        ``timeseries.<name>``: two collections that differ only in one of these read
        alike. ``None`` in a manifest that does not record them.
    """

    model_config = ConfigDict(extra="forbid")

    timeseries: ManifestTimeseries | None
    expire_after_seconds: int | None
    capped: bool
    clustered: bool
    has_validator: bool
    has_collation: bool
    other_options: list[_PbmText] | None = None


class ManifestNamespace(BaseModel):
    """Describe one namespace of a backup.

    :param ns: The namespace, ``<database>.<collection>``.
    :param type: ``collection``, ``view`` or ``timeseries``, or ``None`` when the member
        no longer has the namespace.
    :param options: The options the member's collection was created with; ``None`` when
        the member no longer has the namespace or the manifest is truncated.
    :param indexes: The member's indexes on it; empty when the manifest is truncated.
    """

    model_config = ConfigDict(extra="forbid")

    ns: _Namespace
    type: _PbmText | None
    options: ManifestOptions | None
    indexes: list[ManifestIndex]


class BackupManifestResult(BaseModel):
    """Report a finished backup's namespaces, with their indexes and options.

    Neither system collections nor the ``local`` and ``config`` databases nor PBM's own
    collections are listed, apart from each database's ``system.js``.

    :param kind: ``backup_manifest``.
    :param namespaces_source: Where the list of namespaces comes from.
    :param namespaces: The namespaces, sorted by name.
    :param namespace_count: How many namespaces there are, listed or not.
    :param index_count: How many indexes the member has on them, listed or not.
    :param missing_namespaces: The namespaces the member has, that existed when the
        backup started and that the backup's files lack, sorted.
    :param ddl_count: How many drops, renames and changes of indexes and options the
        oplog holds from the backup's start to its last write, or ``None`` when it no
        longer reaches back to the start or was not read in time, or the member was not
        seen past the last write. One command can count more than once.
    :param warnings: What a reader should know about the manifest.
    :param truncated: Whether options and indexes were left out.
    :param users: The users the member had when the step ran, sorted, without PBM's own,
        or ``None`` when they were not recorded or do not all fit.
    :param roles: The roles defined on the member then, sorted, without the one of PBM's
        user, or ``None`` as for ``users``.
    :param structure_changes_after: How many changes of collections, their options and
        their indexes the oplog holds from the backup's last write to this reading, which
        the backup may lack though the manifest shows them. One command can count more
        than once. ``None`` when they were not recorded, the oplog could not tell or
        the member was not seen past the last write.
    :param account_changes_after: How many changes of users and roles it holds since
        then, or ``None`` as for ``structure_changes_after``.
    :param namespaces_created: The namespaces created, or renamed to, while the backup
        ran, that existed at its last write and that its files lack, sorted. A restore
        brings them back too. ``None`` when they were not recorded or do not all fit,
        the backup's files could not be read or hold a selection, the oplog does not
        reach back to a minute before the start, a database was dropped since the last
        write, or as ``ddl_count``.
    :param namespaces_removed: Those of ``namespaces`` that were dropped or renamed away
        by the backup's last write, sorted. A restore does not leave them. ``None`` as
        for ``namespaces_created``.
    :param namespaces_unsettled: The namespaces that a restore may or may not leave,
        sorted, as they changed in the very second of the backup's last write, can be a
        view whose definition was dropped, or were renamed from a collection that the
        backup's files lack. ``None`` as for ``namespaces_created``.
    :param namespaces_at_risk: The namespaces at the backup's last write whose
        collection is older than the changes the backup holds and got its name while
        the backup ran, by one or more renames, sorted. Whether the backup holds all of
        their data is not confirmed. One can also be in ``namespaces`` or
        ``namespaces_created``. ``None`` means not known, never none: the backup holds
        a selection or is not known to hold everything, PBM's record of the backup or a
        part of the oplog since the first of those changes was not read, those changes
        begin more than a minute before the backup's start, or the names do not all fit.
    :param restore_may_stop: The namespaces whose collection is older than those
        changes and was dropped or renamed while the backup ran, and that the backup's
        files hold under no name it had until then, sorted. A restore can stop with an
        error at a change of one, after it removed the cluster's data. ``None``, not
        known, as for ``namespaces_at_risk`` and when the backup's files could not be
        read.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.BACKUP_MANIFEST]
    namespaces_source: NamespacesSource
    namespaces: list[ManifestNamespace]
    namespace_count: NonNegativeInt
    index_count: NonNegativeInt
    missing_namespaces: list[_Namespace]
    ddl_count: NonNegativeInt | None
    warnings: list[ManifestWarning]
    truncated: bool
    users: list[_AccountName] | None = None
    roles: list[_AccountName] | None = None
    structure_changes_after: NonNegativeInt | None = None
    account_changes_after: NonNegativeInt | None = None
    namespaces_created: list[_Namespace] | None = None
    namespaces_removed: list[_Namespace] | None = None
    namespaces_unsettled: list[_Namespace] | None = None
    namespaces_at_risk: list[_Namespace] | None = None
    restore_may_stop: list[_Namespace] | None = None


class NamespaceState(StrEnum):
    """Name what the changes made during a backup left of a namespace.

    :cvar PRESENT: It was created, or renamed to its name.
    :cvar GONE: It was dropped, or renamed away.
    :cvar UNSETTLED: The changes do not tell.
    """

    PRESENT = "present"
    GONE = "gone"
    UNSETTLED = "unsettled"


class LiveChangesDocument(BaseModel):
    """Read what the manifest step's query found of the changes during the backup.

    :param namespaces: What the last change up to the backup's last write left of each
        namespace created, dropped or renamed.
    :param databases: The same of each database dropped, or whose views were, for its
        namespaces that ``namespaces`` does not name.
    :param former_names: For each present namespace whose collection is older than the
        backup, the names it had before, the oldest first.
    """

    model_config = ConfigDict(extra="forbid")

    namespaces: dict[_Namespace, NamespaceState]
    databases: dict[_PbmText, NamespaceState]
    former_names: dict[_Namespace, list[_Namespace]]


class OlderCollectionsDocument(BaseModel):
    """Read what became of collections older than the changes a backup holds.

    :param renamed: The names such collections were renamed to and kept.
    :param left: The names such collections were dropped or renamed from, each with the
        names the collection had before, once for each collection.
    """

    model_config = ConfigDict(extra="forbid")

    renamed: list[_Namespace]
    left: dict[_Namespace, list[list[_Namespace]]]


class LiveNamespaceDocument(BaseModel):
    """Read one of the member's namespaces as the manifest step's query writes it.

    :param ns: The namespace.
    :param type: Its type, as ``listCollections`` names it.
    :param options: Its options, or ``None`` in a truncated document.
    :param indexes: Its indexes; empty in a truncated document.
    :param index_count: How many indexes it has, in a truncated document too.
    :param created: Whether it was created, or renamed to its name, since the backup
        started.
    """

    model_config = ConfigDict(extra="forbid")

    ns: _Namespace
    type: _PbmText
    options: ManifestOptions | None
    indexes: list[ManifestIndex]
    index_count: NonNegativeInt
    created: bool


class LiveManifestDocument(BaseModel):
    """Read the one line the manifest step's query writes.

    :param namespaces: The member's namespaces, or as many of them as fit.
    :param namespace_count: How many namespaces the member has.
    :param index_count: How many indexes the member has on them.
    :param ddl_count: The changes of namespaces, their options and indexes between the
        backup's start and last write, creations aside.
    :param oplog_complete: Whether the oplog reaches back to the backup's start and was
        read whole, by a member that was past the backup's last write before anything was
        read, without which ``created``, ``ddl_count`` and ``changed_during`` say
        nothing.
    :param truncated: Whether options and indexes were left out.
    :param users: The member's users, or ``None`` when they do not all fit or the step
        did not read them.
    :param roles: The roles defined on the member, or ``None`` as for ``users``.
    :param structure_changes_after: The changes of namespaces, their options and indexes
        since the backup's last write, creations included, or ``None`` when the oplog
        does not reach back to it or was not read whole, or the member was not past that
        write.
    :param account_changes_after: The changes of users and roles since then, or ``None``
        as for ``structure_changes_after``.
    :param changed_during: What the changes during the backup left, or ``None`` when the
        names do not all fit, some changes could not be read, or the step did not read
        them.
    :param older_collections: What became of older collections while the backup ran, or
        ``None`` when the names do not all fit, the oplog was not read back to the
        first change the backup holds, or that change is not known.
    :param selective: Whether the backup holds only some namespaces, by PBM's record of
        it, or ``None`` when that is not known.
    """

    model_config = ConfigDict(extra="forbid")

    namespaces: list[LiveNamespaceDocument]
    namespace_count: NonNegativeInt
    index_count: NonNegativeInt
    ddl_count: NonNegativeInt
    oplog_complete: bool
    truncated: bool
    users: list[_AccountName] | None = None
    roles: list[_AccountName] | None = None
    structure_changes_after: NonNegativeInt | None = None
    account_changes_after: NonNegativeInt | None = None
    changed_during: LiveChangesDocument | None = None
    older_collections: OlderCollectionsDocument | None = None
    selective: bool | None = None


class ClusterDatabase(BaseModel):
    """Describe one database of a cluster.

    :param name: Its name.
    :param size: Its size on disk in bytes, or ``None`` when the server gave none.
    """

    model_config = ConfigDict(extra="forbid")

    name: _PbmText
    size: NonNegativeInt | None


class ClusterClient(BaseModel):
    """Count the open connections one application has to the primary as one user.

    :param application: The name the application gave itself, or ``None``. Anyone who can
        connect chooses it, so it proves nothing.
    :param user: The user it is logged in as, or ``None`` when it is not. A driver keeps
        such connections, to watch the server, beside those it logged in.
    :param connections: How many connections it has, idle ones included.
    :param active: How many of them were running an operation. A driver's connection that
        only watches the server may count as active.
    :param name_cut: Whether ``application`` or ``user`` was too long and is cut.
    """

    model_config = ConfigDict(extra="forbid")

    application: _PbmText | None
    user: _AccountName | None
    connections: PositiveInt
    active: NonNegativeInt
    name_cut: bool


class ClusterMemberState(StrEnum):
    """Name a replica set member's state, as MongoDB does.

    :cvar DOWN: The primary cannot reach the member.
    """

    STARTUP = "STARTUP"
    PRIMARY = "PRIMARY"
    SECONDARY = "SECONDARY"
    RECOVERING = "RECOVERING"
    STARTUP2 = "STARTUP2"
    UNKNOWN = "UNKNOWN"
    ARBITER = "ARBITER"
    DOWN = "DOWN"
    ROLLBACK = "ROLLBACK"
    REMOVED = "REMOVED"


class ClusterMember(BaseModel):
    """Report one replica set member as the primary sees it.

    :param host: The member, ``host:port``, as the replica set's configuration names it.
    :param state: Its state.
    :param arbiter: Whether it is configured as an arbiter, known of one that is down too.
    :param healthy: Whether the primary reaches it.
    """

    model_config = ConfigDict(extra="forbid")

    host: _PbmText
    state: ClusterMemberState
    arbiter: bool
    healthy: bool


#: MongoDB's number for whether it blocks users' writes.
_WriteBlockMode = Annotated[int, Field(ge=1, le=3)]


class _ClientsReading(BaseModel):
    """Carry who is connected to a replica set's primary.

    :param clients: Who is connected to the primary, the most connections first, without
        the replica set's own members, PBM, PMM's monitoring and the step itself; ``None``
        when the connections could not be read, so who is connected is not known.
    :param clients_truncated: Whether clients were left out.
    :param client_connections: How many connections those clients have, listed or not, or
        ``None`` as ``clients``.
    :param connections_left_out: How many connections of PBM, PMM's monitoring and the
        step itself are not in ``clients``, or ``None`` as ``clients``. One that is not
        logged in counts by the name it gives itself. Only when the cluster enforces
        authentication do these count as well: those of the ``pbm`` command, and, in
        ``restore_state``, those that load the data and those that have not introduced
        themselves to the server yet.
    """

    model_config = ConfigDict(extra="forbid")

    clients: list[ClusterClient] | None
    clients_truncated: bool
    client_connections: NonNegativeInt | None
    connections_left_out: NonNegativeInt | None


class _ClusterReading(_ClientsReading):
    """Carry what an inventory step read, except the namespaces.

    Every list that does not fit is shortened, never without its ``truncated`` flag. No
    list but ``clients`` is ever ``None``: the step fails when it cannot read another.

    :param member: The primary everything was read from, ``host:port``.
    :param replica_set: Its replica set.
    :param read_started_at: The primary's clock before the read, as a Unix timestamp.
    :param read_ended_at: The primary's clock after the read, when it was still primary.
    :param mongodb_version: The primary's MongoDB release.
    :param fcv: The cluster's feature compatibility version.
    :param fcv_target: The version it is changing to, or ``None`` when no change is in
        progress. A change that failed stays in progress until it is repeated.
    :param databases: Every database but ``admin``, ``config`` and ``local``, one that
        holds only empty collections included, sorted.
    :param database_count: How many databases there are, listed or not.
    :param databases_truncated: Whether databases were left out.
    :param namespace_count: How many namespaces there are, listed or not.
    :param namespaces_truncated: Whether namespaces were left out.
    :param index_count: How many indexes there are on them, listed or not.
    :param truncated: Whether the namespaces' options and indexes were left out.
    :param changed_during_read: How many namespaces appeared or vanished during the read,
        one renamed, or dropped and created again, counted twice. Above zero,
        ``namespaces`` may miss one. A view or a time series has no identity, so one
        created again after it was read is not counted, and is listed as it was read.
    :param users: Every user, sorted, without PBM's own.
    :param users_truncated: Whether users were left out.
    :param roles: Every role defined on the cluster, sorted, without the one of PBM's user.
    :param roles_truncated: Whether roles were left out.
    :param members: The replica set's members.
    :param last_write: The newest write to anything but PBM's and the server's own
        collections, as a Unix timestamp, or ``None`` when the oplog holds none or was
        not read in time.
    """

    member: _PbmText
    replica_set: _PbmText
    read_started_at: PositiveInt
    read_ended_at: PositiveInt
    mongodb_version: _PbmText
    fcv: _PbmText
    fcv_target: _PbmText | None
    databases: list[ClusterDatabase]
    database_count: NonNegativeInt
    databases_truncated: bool
    namespace_count: NonNegativeInt
    namespaces_truncated: bool
    index_count: NonNegativeInt
    truncated: bool
    changed_during_read: NonNegativeInt
    users: list[_AccountName]
    users_truncated: bool
    roles: list[_AccountName]
    roles_truncated: bool
    members: list[ClusterMember]
    last_write: PositiveInt | None


class ClusterInventoryResult(_ClusterReading):
    """Report what a replica set's primary has, and who is connected to it.

    :param kind: ``cluster_inventory``.
    :param namespaces: The namespaces a manifest would list, sorted by name, each with
        its options and indexes unless ``truncated``.
    """

    kind: Literal[BackupStepKind.CLUSTER_INVENTORY]
    namespaces: list[ManifestNamespace]


class LiveInventoryDocument(_ClusterReading):
    """Read the one line the inventory step's query writes.

    :param namespaces: The primary's namespaces, or as many of them as fit.
    """

    namespaces: list[LiveNamespaceDocument]


class PbmRestoreStartResult(BaseModel):
    """Report the restore a start step sent.

    :param kind: ``pbm_restore_start``.
    :param name: The restore's name, or ``None`` when PBM may have sent one and gave no
        name.
    :param backup: The backup it restores.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.PBM_RESTORE_START]
    name: _RestoreName | None
    backup: _BackupName


class RestoreCommand(BaseModel):
    """Describe one restore command sent to PBM's agents.

    :param id: The command's id.
    :param name: The restore's name.
    :param backup: The backup to restore, or ``None`` when the command names none.
    :param sent_at: When it was sent, as a Unix timestamp by the sending host's clock.
    :param has_record: Whether PBM has a record of the restore, which an agent writes when
        it takes the command.
    """

    model_config = ConfigDict(extra="forbid")

    id: _CommandId
    name: _PbmText
    backup: _PbmText | None
    sent_at: NonNegativeInt
    has_record: bool


class RestoreRecord(BaseModel):
    """Describe one restore as PBM recorded it, without PBM's error text.

    :param id: The id of the command that started it, or ``None`` when the record holds
        none. The record's name is the command's too.
    :param name: The restore's name.
    :param backup: The backup it restores, or ``None`` when the record names none.
    :param type: The backup's type, such as ``logical``, or ``None``.
    :param status: PBM's word for where it stands, such as ``dumpDone``. The words
        ``done``, ``partlyDone``, ``canceled`` and ``error`` end a restore; ``unknown``
        stands for a text that is no word.
    :param started_at: When it started, as a Unix timestamp, or ``None``.
    :param changed_at: When its status last changed, or ``None``.
    :param heartbeat_at: The agent's last sign of life, in the seconds of the cluster
        time, or ``None``. A restore whose agent died keeps its status.
    :param data_dropped: Whether it ever got as far as dropping the cluster's data, also
        when it failed later.
    :param error_code: Why it failed, or ``None`` when PBM recorded no error.
    :param error_namespace: The namespace that error is about, or ``None``.
    """

    model_config = ConfigDict(extra="forbid")

    id: _CommandId | None
    name: _PbmText
    backup: _PbmText | None
    type: _PbmText | None
    status: _PbmText
    started_at: NonNegativeInt | None
    changed_at: NonNegativeInt | None
    heartbeat_at: NonNegativeInt | None
    data_dropped: bool
    error_code: PbmRestoreErrorCode | None
    error_namespace: _Namespace | None


class RestoreLock(BaseModel):
    """Describe one lock a PBM operation holds, or left behind when its agent died.

    :param id: The id of the command that started the operation, or ``None`` when the
        lock names none, as one of the point-in-time recovery's slicing does.
    :param type: PBM's word for the operation, such as ``restore`` or ``backup``.
    :param replica_set: The replica set it is for.
    :param node: The member whose agent holds it, ``host:port``.
    :param heartbeat_at: The agent's last sign of life, in the seconds of the cluster time.
    """

    model_config = ConfigDict(extra="forbid")

    id: _CommandId | None
    type: _PbmText
    replica_set: _PbmText | None
    node: _PbmText | None
    heartbeat_at: NonNegativeInt


class RestoreStateResult(_ClientsReading):
    """Report PBM's restores as a replica set's primary knows them.

    :param kind: ``restore_state``.
    :param read_at: The clock of the host the step ran on, before it read anything.
    :param member: The primary everything was read from, ``host:port``.
    :param replica_set: Its replica set.
    :param cluster_time: The cluster time in seconds, read last. A heartbeat's age is the
        time from it to this one.
    :param commands: The restore commands PBM still holds, the newest first.
    :param commands_truncated: Whether older commands were left out.
    :param records: The newest restores PBM recorded and the one asked for, the newest
        first.
    :param locks: Every lock of a PBM operation.
    :param members: The replica set's members.
    :param write_block_mode: Whether users' writes are blocked, as MongoDB counts it: 1 for
        allowed, 2 for blocked, 3 for blocked as a sharded cluster does; ``None`` for a
        release without that mode.
    """

    kind: Literal[BackupStepKind.RESTORE_STATE]
    read_at: PositiveInt
    member: _PbmText
    replica_set: _PbmText
    cluster_time: PositiveInt
    commands: list[RestoreCommand]
    commands_truncated: bool
    records: list[RestoreRecord]
    locks: list[RestoreLock]
    members: list[ClusterMember]
    write_block_mode: _WriteBlockMode | None


class PbmRestoreWithdrawResult(BaseModel):
    """Report that no command of a restore is left for an agent to take.

    :param kind: ``pbm_restore_withdraw``.
    :param deleted: How many commands the step deleted; ``0`` when there was none.
    :param id: The id of the deleted command, or ``None``.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.PBM_RESTORE_WITHDRAW]
    deleted: NonNegativeInt
    id: _CommandId | None


class PbmAgentRestartResult(BaseModel):
    """Report the process pbm-agent's systemd unit runs.

    :param kind: ``pbm_agent_restart``.
    :param running: Whether the unit has a main process.
    :param pid: That process's id, or ``None``.
    :param started_at: When systemd recorded its start, as a Unix timestamp by the host's
        clock, or ``None``.
    :param other_processes: How many other pbm-agent processes of root or the unit's user
        run on the host, such as one started by hand. With one, a restart fails.
    :param foreign_processes: How many processes of that name run as any other user.
    :param read_at: The host's clock when the step read this.
    :param previous_pid: The process a restart killed, or ``None``.
    :param previous_started_at: When that one had started, or ``None``.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.PBM_AGENT_RESTART]
    running: bool
    pid: PositiveInt | None
    started_at: PositiveInt | None
    other_processes: NonNegativeInt
    foreign_processes: NonNegativeInt
    read_at: PositiveInt
    previous_pid: PositiveInt | None
    previous_started_at: PositiveInt | None


class WriteBlockResult(BaseModel):
    """Report whether a cluster blocks users' writes.

    A mode is MongoDB's number: 1 for allowed, 2 for blocked, 3 for blocked as a sharded
    cluster does; ``None`` for a release without that mode.

    :param kind: ``write_block``.
    :param mode_before: The mode the step found.
    :param mode: The mode read after a switch, or the same one.
    :param can_switch: Whether the server has that mode, at its release and feature
        compatibility version, and the step's user may switch it.
    :param auth_enforced: Whether the primary enforces authentication, or ``None`` when
        that could not be read. When it does not, a block holds only clients that did not
        log in: a logged-in user can write past it.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.WRITE_BLOCK]
    mode_before: _WriteBlockMode | None
    mode: _WriteBlockMode | None
    can_switch: bool
    auth_enforced: bool | None = None


class UsersUpsertResult(BaseModel):
    """Report a user that has the password and at least the roles asked for.

    :param kind: ``users_upsert``.
    :param username: The user, in ``admin``.
    :param created: Whether it was missing.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.USERS_UPSERT]
    username: _SafeName
    created: bool


class UserLoginResult(BaseModel):
    """Report whether a member let a user log in.

    :param kind: ``user_login``.
    :param username: The user, in ``admin``.
    :param logged_in: Whether the login worked from the member itself; ``false`` only when
        the member refused it twice, a few seconds apart.
    :param primary: Whether the member was the primary then. A secondary may still know
        the users of before a restore.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.USER_LOGIN]
    username: _SafeName
    logged_in: bool
    primary: bool


class StorageKeyOutcome(StrEnum):
    """Name how a ``pbm_storage_key`` step that had its effect ended.

    :cvar STORED: pbm-agent was restarted and uses the given key.
    :cvar UNCHANGED: It used the given key already.
    :cvar REMOVED: It uses no key of PMM's, and none is on the member.
    :cvar TIDIED: Only the key that works is on the member, if any.
    """

    STORED = "stored"
    UNCHANGED = "unchanged"
    REMOVED = "removed"
    TIDIED = "tidied"


class PreviousStorageKey(StrEnum):
    """Name what became of the key a ``pbm_storage_key`` step was to replace.

    :cvar NONE: The step did not put one back.
    :cvar RESTORED: It is in use again.
    :cvar RESTORED_REFUSED: It is in use again, and the storage refuses it too.
    :cvar NOT_RESTORED: Putting it back failed, so no key is proven, and it is still kept.
    """

    NONE = "none"
    RESTORED = "restored"
    RESTORED_REFUSED = "restored_refused"
    NOT_RESTORED = "not_restored"


class PbmStorageKeyResult(BaseModel):
    """Report which storage key of PMM's a member holds.

    A step that failed reports it too, once it had begun to change something.

    :param kind: ``pbm_storage_key``.
    :param result: How the step ended, or ``None`` for one that failed.
    :param key_ref: The id in the stored key itself, or ``None`` when the member stores
        none, or none that can be read.
    :param previous: What became of the key the step was to replace.
    :param no_key_files: Whether the step looked for every file of a key, of a former one
        and of an unfinished change too, and found none. ``false`` when one is left, when
        nothing is known, or when pbm-agent was not restarted and a process of it runs.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.PBM_STORAGE_KEY]
    result: StorageKeyOutcome | None
    key_ref: UUID | None
    previous: PreviousStorageKey
    no_key_files: bool = False


class PbmCollectionCount(BaseModel):
    """Count the documents of one of PBM's collections that hold a key.

    :param name: The collection, in ``admin``.
    :param found: How many held one when the step began.
    :param changed: How many of them the step changed.
    :param left: How many still hold one, on the primary or as most members have it.
    """

    model_config = ConfigDict(extra="forbid")

    name: Literal["pbmConfig", "pbmBackups", "pbmCmd"]
    found: NonNegativeInt
    changed: NonNegativeInt
    left: NonNegativeInt


class CleanPbmRecordsResult(BaseModel):
    """Report the keys in PBM's own records, as counts alone.

    A step that failed as ``secrets_left`` reports it too.

    :param kind: ``clean_pbm_records``.
    :param collections: The counts of each of the three collections.
    """

    model_config = ConfigDict(extra="forbid")

    kind: Literal[BackupStepKind.CLEAN_PBM_RECORDS]
    collections: Annotated[list[PbmCollectionCount], Field(min_length=3, max_length=3)]


#: What a backup or restore step that finished reports, told apart by ``kind``.
BackupStepResult = Annotated[
    PbmStatusResult
    | PbmBackupStartResult
    | PbmDescribeBackupResult
    | PbmDeleteBackupResult
    | BackupManifestResult
    | ClusterInventoryResult
    | PbmRestoreStartResult
    | RestoreStateResult
    | PbmRestoreWithdrawResult
    | PbmAgentRestartResult
    | WriteBlockResult
    | UsersUpsertResult
    | UserLoginResult
    | PbmStorageKeyResult
    | CleanPbmRecordsResult,
    Field(discriminator="kind"),
]


class HostStepReason(StrEnum):
    """Name why a host step ended without its effect.

    PMM maps each value to its own text, so no text from the member reaches it. Every
    value but ``no_outcome``, ``invalid_result`` and those read from what PBM printed is
    also the report the step's script ended with.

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
    :cvar NOT_CONFIGURED: PBM has no storage configuration.
    :cvar PBM_UNREAD: ``pbm`` gave no answer that could be read; a later try may.
    :cvar BACKUP_REFUSED: PBM did not start the backup, or its start failed at once.
    :cvar START_UNCONFIRMED: PBM may have started the backup or restore and did not
        confirm it; the result names it when PBM did.
    :cvar BACKUP_MISSING: PBM does not know the backup.
    :cvar BACKUP_RUNNING: PBM did not delete the backup, as it still runs.
    :cvar PITR_BASE: PBM did not delete the backup, the last base of its point-in-time
        recovery.
    :cvar DELETE_REFUSED: ``pbm`` failed for any other reason before it asked for the
        delete.
    :cvar MANIFEST_UNREADABLE: ``mongosh`` did not read the member's namespaces and
        indexes.
    :cvar INVENTORY_UNREADABLE: ``mongosh`` did not reach the replica set's primary, or
        did not read what it has.
    :cvar INVENTORY_TIMED_OUT: Reading what the replica set's primary has took too long,
        as on a loaded one. A later try may succeed.
    :cvar NO_PRIMARY: The member knows no primary of its replica set, or the primary
        changed during the read. A later try may succeed.
    :cvar NOT_PRIMARY: The member is not its replica set's primary, so the step did
        nothing.
    :cvar LOGIN_FAILED: The user the step logs in as could not log in to MongoDB.
    :cvar CLUSTER_UNREADABLE: ``mongosh`` did not reach the primary, or did not read what
        the step needs.
    :cvar AGENT_NOT_READY: PBM was sent no restore, as the primary's pbm-agent is missing,
        reports an error or gave no sign of life for 30 seconds.
    :cvar START_NOT_RECORDED: PBM was sent no restore, as the member could not record on
        its disk that one is sent.
    :cvar START_TOO_LATE: PBM was sent no restore, as the member's clock had reached the
        time to send it before.
    :cvar RESTORE_WAITING: The step did nothing, as PBM holds a restore command that has
        no record and that the step was not told to pass over. An agent may still take it,
        or PBM deleted its record. A reading of the restores lists it.
    :cvar RESTORE_REFUSED: PBM refused the restore before it sent anything.
    :cvar RESTORE_STARTED: The restore was not withdrawn, as PBM recorded its start.
    :cvar WITHDRAW_UNSUPPORTED: This release of MongoDB cannot delete PBM's command.
    :cvar WITHDRAW_FAILED: The restore's command was not deleted for certain.
    :cvar PBM_BUSY_ELSEWHERE: pbm-agent was not restarted, as a PBM operation runs.
    :cvar AGENT_NOT_RESTARTED: pbm-agent was not seen replaced by a new process that keeps
        running, or another pbm-agent runs on the host outside its systemd unit.
    :cvar WRITE_BLOCK_UNAVAILABLE: The server cannot block users' writes, the step's
        user may not switch that, or the step is one of a restore's check.
    :cvar WRITE_BLOCK_FAILED: The switch failed, or did not have its effect.
    :cvar USERS_NOT_RESTORED: The user could not be created or changed, or cannot log in
        with its password after that.
    :cvar SYSTEMD_TOO_OLD: The member's systemd is older than 247, or its release could not
        be read, so no unit of its can be given a storage key. Nothing was changed.
    :cvar WRITE_FAILED: A file could not be written or renamed, as on a full disk.
    :cvar STORAGE_KEY_REFUSED: The storage answered pbm-agent with 401 or 403.
    :cvar STORAGE_UNREACHABLE: pbm-agent reported no working storage in time, for any
        other reason.
    :cvar STORAGE_KEY_OVERRIDDEN: pbm-agent does not use what the step set, as when
        another drop-in of its unit wins.
    :cvar STORAGE_KEY_UNPROVEN: pbm-agent does not use the stored key, and there is none
        to put back.
    :cvar STORAGE_KEY_UNDECIDED: The member holds two keys, and it is not known which one
        works. Both stay.
    :cvar STORAGE_KEY_LEFTOVER: The step had its effect, but a file of another key is left.
    :cvar PUT_BACK_FAILED: The change failed, and so did putting the former key back. When
        that is as the agent does not use the former key either,
        ``storage_key_overridden`` says so instead, with ``previous`` as ``not_restored``.
    :cvar STEP_RUNNING: Another step still works on the member's storage key. This one
        changed nothing.
    :cvar SUPERSEDED: A step that was requested later already ran on the member's storage
        key, or removed PBM, so this one changed nothing. It also looks so for a while
        after PMM's clock was set back.
    :cvar SECRETS_LEFT: A document of PBM's collections still holds a storage or
        encryption key, or most members may still have it. A later try goes on with those.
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
    NOT_CONFIGURED = "not_configured"
    PBM_UNREAD = "pbm_unread"
    BACKUP_REFUSED = "backup_refused"
    START_UNCONFIRMED = "start_unconfirmed"
    BACKUP_MISSING = "backup_missing"
    BACKUP_RUNNING = "backup_running"
    PITR_BASE = "pitr_base"
    DELETE_REFUSED = "delete_refused"
    MANIFEST_UNREADABLE = "manifest_unreadable"
    INVENTORY_UNREADABLE = "inventory_unreadable"
    INVENTORY_TIMED_OUT = "inventory_timed_out"
    NO_PRIMARY = "no_primary"
    NOT_PRIMARY = "not_primary"
    LOGIN_FAILED = "login_failed"
    CLUSTER_UNREADABLE = "cluster_unreadable"
    AGENT_NOT_READY = "agent_not_ready"
    START_NOT_RECORDED = "start_not_recorded"
    START_TOO_LATE = "start_too_late"
    RESTORE_WAITING = "restore_waiting"
    RESTORE_REFUSED = "restore_refused"
    RESTORE_STARTED = "restore_started"
    WITHDRAW_UNSUPPORTED = "withdraw_unsupported"
    WITHDRAW_FAILED = "withdraw_failed"
    PBM_BUSY_ELSEWHERE = "pbm_busy_elsewhere"
    AGENT_NOT_RESTARTED = "agent_not_restarted"
    WRITE_BLOCK_UNAVAILABLE = "write_block_unavailable"
    WRITE_BLOCK_FAILED = "write_block_failed"
    USERS_NOT_RESTORED = "users_not_restored"
    SYSTEMD_TOO_OLD = "systemd_too_old"
    WRITE_FAILED = "write_failed"
    STORAGE_KEY_REFUSED = "storage_key_refused"
    STORAGE_UNREACHABLE = "storage_unreachable"
    STORAGE_KEY_OVERRIDDEN = "storage_key_overridden"
    STORAGE_KEY_UNPROVEN = "storage_key_unproven"
    STORAGE_KEY_UNDECIDED = "storage_key_undecided"
    STORAGE_KEY_LEFTOVER = "storage_key_leftover"
    PUT_BACK_FAILED = "put_back_failed"
    STEP_RUNNING = "step_running"
    SUPERSEDED = "superseded"
    SECRETS_LEFT = "secrets_left"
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
        for a finished backup, inventory or restore step, what it read or did, named by
        ``kind``, and for a start that failed as ``start_unconfirmed`` the backup or
        restore ``pbm`` named, if any; for a ``pbm_storage_key`` step that failed after it
        began to change something, which key the member holds; for a ``clean_pbm_records``
        step that failed as ``secrets_left``, its counts; for a check's clean-up that ended
        with ``storage_owner_mismatch``, the members it names; otherwise ``None``.
    :param command_started_at: For a ``pbm_backup_start`` or ``pbm_restore_start`` step
        that ended, the member's clock just before it ran ``pbm``, as a Unix timestamp.
        PBM names a backup or restore by the same clock. ``None`` when the step's log does
        not hold it, which does not prove that the command never ran.
    :param command_ended_at: The member's clock just after that command ended, or
        ``None``, also when the step was stopped while the command ran.
    """

    status: HostStepStatus
    detail: str | None
    reason: HostStepReason | None = None
    task_history_id: int | None
    result: (
        PbmAgentsResult | PbmInstallResult | PbmFsCheckResult | BackupStepResult | None
    ) = None
    command_started_at: NonNegativeInt | None = None
    command_ended_at: NonNegativeInt | None = None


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
