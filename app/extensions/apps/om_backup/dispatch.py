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

"""Turn a PBM host step request into what the shared dispatch submits.

Each step runs as root through the shared exec-artifact runner, served from this
app's own scratch directory (:data:`SCRATCH`). :func:`plan_step` builds the step's
contract, its script body and the non-secret parameters a repeated dispatch key must
match, and hands a step's secret, such as the install step's connection string or the
configure step's document, to the runner on its own, so it reaches the script file
only and never the argv, the parameters or the dispatch record. A configure step's
parameters carry the configuration's version, and a shared-directory check step's the
storage directory, the check's id, its token and the members' numbers, and a step on
one backup the backup's name and times, so a repeated dispatch key carrying another
value is refused. So do a restore's steps their fields, the names of a user and its roles
among them, never the password that comes with a user, and a storage key step the id of
the key, never the key.
"""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, assert_never

from pydantic import SecretStr

from app.extensions.apps.om_backup.models import (
    BackupManifestStepWrite,
    BackupStepKind,
    CleanPbmRecordsStepWrite,
    ClusterInventoryStepWrite,
    HostStepWrite,
    PbmAgentRestartStepWrite,
    PbmAgentsStepWrite,
    PbmBackupStartStepWrite,
    PbmConfigApplyStepWrite,
    PbmDeleteBackupStepWrite,
    PbmDescribeBackupStepWrite,
    PbmFsCheckStepWrite,
    PbmInstallStepWrite,
    PbmOperationKind,
    PbmRestoreStartStepWrite,
    PbmRestoreWithdrawStepWrite,
    PbmStatusStepWrite,
    PbmStorageKeyStepWrite,
    PbmUninstallStepWrite,
    RestoreStateStepWrite,
    StorageKey,
    UserLoginStepWrite,
    UsersUpsertStepWrite,
    WriteBlockStepWrite,
)
from app.extensions.apps.om_backup.scripts import (
    build_agent_restart_script,
    build_agents_script,
    build_backup_start_script,
    build_clean_records_script,
    build_cluster_inventory_script,
    build_config_apply_script,
    build_delete_backup_script,
    build_describe_backup_script,
    build_fs_check_script,
    build_install_script,
    build_manifest_script,
    build_restore_start_script,
    build_restore_state_script,
    build_status_script,
    build_storage_key_script,
    build_uninstall_script,
    build_user_login_script,
    build_users_upsert_script,
    build_withdraw_script,
    build_write_block_script,
    connection_uri,
    STORAGE_KEY_WAITS_S,
)
from app.extensions.apps.shared.om.dispatch import HostStepRequest
from app.extensions.apps.shared.om.exec_artifact import ScriptScratch
from app.extensions.apps.shared.om.step_contract import (
    StepContract,
    StepPrivilege,
    StepTargetKind,
)

__all__ = [
    "ARTIFACT_TYPE",
    "FS_CHECK_PROOF_TIMEOUT_S",
    "SCRATCH",
    "STEP_CONTRACTS",
    "STEP_SCRIPTS_DIR_NAME",
    "STEP_TIMEOUTS_S",
    "StepPlan",
    "plan_step",
]

#: The ``artifact_base_dirs`` key this app registers its scratch directory under.
ARTIFACT_TYPE = "om_backup_step"
#: The scratch directory's name under the system temp directory.
STEP_SCRIPTS_DIR_NAME = "extensions-om-backup-steps"
#: Where every PBM host step's script is served from, run as root. As the steps' results
#: are, what they print is for admins and the service principal.
SCRATCH = ScriptScratch(
    artifact_type=ARTIFACT_TYPE,
    dir_name=STEP_SCRIPTS_DIR_NAME,
    restricted_output=True,
)

#: A request for one step of a backup, its deletion or the check before a restore.
type _BackupStepWrite = (
    PbmStatusStepWrite
    | PbmBackupStartStepWrite
    | PbmDescribeBackupStepWrite
    | PbmDeleteBackupStepWrite
    | BackupManifestStepWrite
    | ClusterInventoryStepWrite
)
#: A request for one step of a restore.
type _RestoreStepWrite = (
    PbmRestoreStartStepWrite
    | RestoreStateStepWrite
    | PbmRestoreWithdrawStepWrite
    | PbmAgentRestartStepWrite
    | WriteBlockStepWrite
    | UsersUpsertStepWrite
    | UserLoginStepWrite
)

#: Each step's declared contract. Every step runs as root on one member, and every one
#: but the starts of a backup and of a restore converges when repeated: a start under
#: another dispatch key starts another one, and one under the same key is answered with
#: the first submission. The configure step, the backup steps and a restore's start run
#: ``pbm``, and the agents, configure, manifest, inventory and restore steps ``mongosh``,
#: each of which reads the connection string from its own environment alone. The shared-directory
#: check's steps need root to read pbm-agent's unit and drop to its ids, and read no
#: secret.
STEP_CONTRACTS: Mapping[BackupStepKind, StepContract] = {
    BackupStepKind.PBM_INSTALL_MEMBER: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_UNINSTALL_MEMBER: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_AGENTS: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_CONFIG_APPLY: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
        pbm_cli_secret_exception=True,
    ),
    BackupStepKind.PBM_FS_CHECK_WRITE: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_FS_CHECK_READ: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_FS_CHECK_CLEANUP: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_STATUS: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
        pbm_cli_secret_exception=True,
    ),
    BackupStepKind.PBM_BACKUP_START: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=False,
        long_running=True,
        pbm_cli_secret_exception=True,
    ),
    BackupStepKind.PBM_DESCRIBE_BACKUP: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
        pbm_cli_secret_exception=True,
    ),
    BackupStepKind.PBM_DELETE_BACKUP: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
        pbm_cli_secret_exception=True,
    ),
    BackupStepKind.BACKUP_MANIFEST: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
        pbm_cli_secret_exception=True,
    ),
    BackupStepKind.CLUSTER_INVENTORY: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_RESTORE_START: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=False,
        long_running=True,
        pbm_cli_secret_exception=True,
    ),
    BackupStepKind.RESTORE_STATE: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_RESTORE_WITHDRAW: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_AGENT_RESTART: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.WRITE_BLOCK: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.USERS_UPSERT: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.USER_LOGIN: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.PBM_STORAGE_KEY: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
    BackupStepKind.CLEAN_PBM_RECORDS: StepContract(
        privilege=StepPrivilege.ROOT,
        target_kind=StepTargetKind.MEMBER,
        idempotent=True,
    ),
}

#: How long each step's script may run before it is killed, in seconds: the
#: install and uninstall run the package manager, the agents step one ``mongosh``
#: query and the configure step one ``pbm config``, one ``mongosh`` query and at
#: most one more ``pbm config``. A check reader looks for the marker for at least 64
#: seconds; the check's writer and clean-up touch one file each. ``pbm`` waits up to 33
#: seconds for a backup it started, and for a delete until the files are gone. The
#: manifest step reads the backup's files, then every collection's indexes, and the
#: inventory step every collection's indexes. A restore's steps run one ``mongosh`` query,
#: which waits up to 30 seconds each for a primary, for the connections and for most
#: members; its start runs one ``pbm restore`` after that, and a restart waits up to 65
#: seconds more for the old agent to end and the new one to stay. A storage key step has 70
#: seconds beside its own waits, as one stopped while it puts a key back leaves none proven.
#: The clean-up of PBM's records writes each document that holds a key, one per backup, then
#: waits up to 30 seconds for most members.
STEP_TIMEOUTS_S: Mapping[BackupStepKind, int] = {
    BackupStepKind.PBM_INSTALL_MEMBER: 900,
    BackupStepKind.PBM_UNINSTALL_MEMBER: 600,
    BackupStepKind.PBM_AGENTS: 120,
    BackupStepKind.PBM_CONFIG_APPLY: 120,
    BackupStepKind.PBM_FS_CHECK_WRITE: 60,
    BackupStepKind.PBM_FS_CHECK_READ: 120,
    BackupStepKind.PBM_FS_CHECK_CLEANUP: 60,
    BackupStepKind.PBM_STATUS: 120,
    BackupStepKind.PBM_BACKUP_START: 120,
    BackupStepKind.PBM_DESCRIBE_BACKUP: 120,
    BackupStepKind.PBM_DELETE_BACKUP: 900,
    BackupStepKind.BACKUP_MANIFEST: 600,
    BackupStepKind.CLUSTER_INVENTORY: 600,
    BackupStepKind.PBM_RESTORE_START: 120,
    BackupStepKind.RESTORE_STATE: 120,
    BackupStepKind.PBM_RESTORE_WITHDRAW: 120,
    BackupStepKind.PBM_AGENT_RESTART: 180,
    BackupStepKind.WRITE_BLOCK: 120,
    BackupStepKind.USERS_UPSERT: 120,
    BackupStepKind.USER_LOGIN: 120,
    BackupStepKind.PBM_STORAGE_KEY: STORAGE_KEY_WAITS_S + 70,
    BackupStepKind.CLEAN_PBM_RECORDS: 300,
}
#: How long a check's clean-up may run when it also proves other members' directories,
#: which it may have to wait for as a read waits for the marker.
FS_CHECK_PROOF_TIMEOUT_S = 120
#: How long a describe step may run when it also reads the backup's namespaces: the most
#: that read takes, and the step without it.
DESCRIBE_NAMESPACES_TIMEOUT_S = 300


@dataclass(frozen=True, slots=True)
class StepPlan:
    """Carry one host step ready for the shared dispatch.

    :param request: The step's contract, argv and non-secret parameters.
    :param timeout_s: How long the step's script may run.
    :param secret: What the step's script reads from the runner: the install step's
        connection string or that of a login the request names, the configure step's
        document, the password of the user step's user, the two halves of a storage key
        with a space between them, or ``None`` for a step that reads no secret from the
        request.
    :param scrubbed: The secrets to take out of an error of the dispatch: both halves of a
        storage key, each on its own.
    """

    request: HostStepRequest
    timeout_s: int
    secret: SecretStr | None
    scrubbed: tuple[SecretStr, ...] = ()


def _backup_script(body: _BackupStepWrite, nonce: str) -> str:
    """Render the script of one step of a backup, its deletion or a restore's check.

    :param body: The validated request.
    :param nonce: The dispatch's nonce, stamped on what the script reports.
    :return: The script's body.
    """
    match body:
        case PbmStatusStepWrite():
            return build_status_script(nonce=nonce)
        case PbmBackupStartStepWrite():
            return build_backup_start_script(nonce=nonce)
        case PbmDescribeBackupStepWrite():
            return build_describe_backup_script(
                nonce=nonce,
                name=body.params.name,
                with_namespaces=body.params.with_namespaces,
            )
        case PbmDeleteBackupStepWrite():
            return build_delete_backup_script(nonce=nonce, name=body.params.name)
        case BackupManifestStepWrite():
            return build_manifest_script(
                nonce=nonce,
                name=body.params.name,
                start_ts=body.params.start_ts,
                last_write_ts=body.params.last_write_ts,
            )
        case ClusterInventoryStepWrite():
            return build_cluster_inventory_script(nonce=nonce)
        case _:
            assert_never(body)


def _user_script(body: UsersUpsertStepWrite | UserLoginStepWrite, nonce: str) -> str:
    """Render the script of a restore's step on one user.

    :param body: The validated request.
    :param nonce: The dispatch's nonce, stamped on what the script reports.
    :return: The script's body.
    """
    if isinstance(body, UserLoginStepWrite):
        return build_user_login_script(nonce=nonce, username=body.params.username)
    return build_users_upsert_script(
        nonce=nonce,
        username=body.params.username,
        roles=body.params.roles,
        roles_mode=body.params.roles_mode,
    )


def _restore_script(body: _RestoreStepWrite, nonce: str) -> str:
    """Render the script of one step of a restore.

    :param body: The validated request.
    :param nonce: The dispatch's nonce, stamped on what the script reports.
    :return: The script's body.
    """
    match body:
        case PbmRestoreStartStepWrite():
            return build_restore_start_script(
                nonce=nonce,
                name=body.params.name,
                settled_commands=body.params.settled_commands,
                send_before=body.params.send_before,
            )
        case RestoreStateStepWrite():
            return build_restore_state_script(nonce=nonce, name=body.params.name)
        case PbmRestoreWithdrawStepWrite():
            return build_withdraw_script(nonce=nonce, name=body.params.name)
        case PbmAgentRestartStepWrite():
            return build_agent_restart_script(
                nonce=nonce,
                action=body.params.action,
                settled_commands=body.params.settled_commands,
            )
        case WriteBlockStepWrite():
            return build_write_block_script(
                nonce=nonce,
                action=body.params.action,
                own_login=body.params.login is not None,
                read_only=body.kind is PbmOperationKind.RESTORE_CHECK,
            )
        case UsersUpsertStepWrite() | UserLoginStepWrite():
            return _user_script(body, nonce)
        case _:
            assert_never(body)


def _restore_secret(body: _RestoreStepWrite) -> SecretStr | None:
    """Return what the script of a restore's step reads from the runner.

    :param body: The validated request.
    :return: The connection string of a write block step's own login, the password of the
        user a step writes or logs in as, or ``None``.
    """
    if (
        isinstance(body, WriteBlockStepWrite)
        and body.params.login is not None
        and body.secret is not None
    ):
        login = body.params.login
        return connection_uri(body.secret, login.mongod_port, login.username)
    return body.secret


def _as_texts(params: Mapping[str, Any]) -> dict[str, str]:
    """Return a step's parameters as the dispatch records them.

    :param params: The parameters, as JSON values.
    :return: Each one, a text as it is and any other value as JSON.
    """
    return {
        name: value if isinstance(value, str) else json.dumps(value)
        for name, value in params.items()
    }


def _plan_storage_key(
    body: PbmStorageKeyStepWrite, nonce: str, recorded_at: int
) -> StepPlan:
    """Build the dispatch of one storage key step.

    :param body: The validated request.
    :param nonce: The dispatch's nonce, stamped on what the script reports.
    :param recorded_at: When the step was recorded, in Unix milliseconds.
    :return: The step's request, timeout and secret. A parameter without a value is left
        out.
    """
    params: dict[str, str | int] = {"step_kind": body.step_kind.value}
    halves: tuple[SecretStr, ...] = ()
    if body.secret is not None:
        key = StorageKey.model_validate_json(body.secret.get_secret_value())
        halves = (key.access_key_id, key.secret_access_key)
    return StepPlan(
        request=HostStepRequest(
            contract=STEP_CONTRACTS[body.step_kind],
            argv=[
                "bash",
                "-c",
                build_storage_key_script(
                    nonce=nonce, recorded_at=recorded_at, params=body.params
                ),
            ],
            params=params
            | _as_texts(body.params.model_dump(mode="json", exclude_defaults=True)),
        ),
        timeout_s=STEP_TIMEOUTS_S[body.step_kind],
        secret=SecretStr(" ".join(half.get_secret_value() for half in halves))
        if halves
        else None,
        scrubbed=halves,
    )


def _timeout_s(body: HostStepWrite) -> int:
    """Return how long the runner lets a step run.

    :param body: The validated request.
    :return: The limit of its kind, in seconds, or the longer one of a shared-directory
        check that proves other members' files or a reading that lists the namespaces.
    """
    if isinstance(body, PbmFsCheckStepWrite) and body.params.peers:
        return FS_CHECK_PROOF_TIMEOUT_S
    if isinstance(body, PbmDescribeBackupStepWrite) and body.params.with_namespaces:
        return DESCRIBE_NAMESPACES_TIMEOUT_S
    return STEP_TIMEOUTS_S[body.step_kind]


def plan_step(body: HostStepWrite, nonce: str, recorded_at: int) -> StepPlan:
    """Build the dispatch of one PBM host step.

    :param body: The validated request.
    :param nonce: The dispatch's nonce, stamped on what the script reports.
    :param recorded_at: When the step was recorded, in Unix milliseconds, the same for
        every repeat of the dispatch. A storage key step and the removal of PBM refuse to
        follow a newer one by it.
    :return: The step's request, timeout and secret.
    """
    if isinstance(body, PbmStorageKeyStepWrite):
        return _plan_storage_key(body, nonce, recorded_at)
    params: dict[str, str | int] = {
        "step_kind": body.step_kind.value,
        "os": body.params.os.value,
    }
    secret: SecretStr | None = None
    scrubbed: tuple[SecretStr, ...] = ()
    timeout_s = _timeout_s(body)
    match body:
        case PbmInstallStepWrite():
            script = build_install_script(
                nonce=nonce, os_=body.params.os, pbm_version=body.params.pbm_version
            )
            params |= {
                "pbm_version": body.params.pbm_version,
                "mongod_port": body.params.mongod_port,
            }
            secret = connection_uri(body.secret, body.params.mongod_port)
        case PbmUninstallStepWrite():
            script = build_uninstall_script(
                nonce=nonce, recorded_at=recorded_at, os_=body.params.os
            )
        case PbmAgentsStepWrite():
            script = build_agents_script(nonce=nonce)
        case PbmConfigApplyStepWrite():
            script = build_config_apply_script(nonce=nonce)
            params |= body.params.model_dump(exclude={"os"}, exclude_defaults=True)
            secret = body.secret
        case PbmFsCheckStepWrite():
            script = build_fs_check_script(
                nonce=nonce,
                step_kind=body.step_kind,
                storage_path=body.params.storage_path,
                check_id=body.params.check_id,
                token=body.params.token,
                member_no=body.params.member_no,
                peers=body.params.peers,
                timeout_s=timeout_s,
            )
            params |= {
                "storage_path": body.params.storage_path,
                "check_id": body.params.check_id,
                "token": body.params.token,
                "member_no": body.params.member_no,
                "peers": ",".join(map(str, body.params.peers)),
            }
        case (
            PbmRestoreStartStepWrite()
            | RestoreStateStepWrite()
            | PbmRestoreWithdrawStepWrite()
            | PbmAgentRestartStepWrite()
            | WriteBlockStepWrite()
            | UsersUpsertStepWrite()
            | UserLoginStepWrite()
        ):
            script = _restore_script(body, nonce)
            secret = _restore_secret(body)
            params |= _as_texts(body.params.model_dump(mode="json"))
        case CleanPbmRecordsStepWrite():
            login = body.params.login
            script = build_clean_records_script(nonce=nonce, action=body.params.action)
            secret = connection_uri(body.secret, login.mongod_port, login.username)
            scrubbed = (body.secret,)
            params |= _as_texts(body.params.model_dump(mode="json"))
        case _:
            script = _backup_script(body, nonce)
            params |= body.params.model_dump(mode="json", exclude_defaults=True)
    return StepPlan(
        request=HostStepRequest(
            contract=STEP_CONTRACTS[body.step_kind],
            argv=["bash", "-c", script],
            params=params,
        ),
        timeout_s=timeout_s,
        secret=secret,
        scrubbed=scrubbed,
    )
