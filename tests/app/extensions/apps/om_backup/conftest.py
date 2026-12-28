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

"""Share the valid request bodies the om_backup test modules build."""

import json
from collections.abc import Mapping
from typing import Any, get_args
from uuid import uuid4

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    PbmFsCheckStepWrite,
    PbmOperationKind,
    STEPS_BY_KIND,
)

#: The app's mount point, which every route in these tests hangs off.
BASE = "/api/apps/om_backup"
#: The PBM user's password every install body carries.
PASSWORD = "s3cr3t-pbm-password"
#: The storage keys the configuration every configure body carries holds, canaries
#: a leak check looks for; the secret key carries a quote the shell must keep.
KEY_ID = "AKIACANARY0000000001"
SECRET_KEY = "canary/se'cret+key0001"
#: The configuration every configure body carries, as pmm-managed renders it for an
#: S3-compatible storage with keys PMM holds.
CONFIG_DOCUMENT = json.dumps(
    {
        "backup": {"oplogSpanMin": 1440},
        "pitr": {"enabled": False},
        "storage": {
            "s3": {
                "bucket": "om-bk3",
                "credentials": {
                    "access-key-id": KEY_ID,
                    "secret-access-key": SECRET_KEY,
                },
                "endpointUrl": "http://psmdb-s3:9000",
                "forcePathStyle": True,
                "prefix": "project-1/cluster-1",
                "region": "us-east-1",
            },
            "type": "s3",
        },
    },
    separators=(",", ":"),
    sort_keys=True,
)
#: The version pmm-managed computed for that configuration.
CONFIG_VERSION = "v1:" + "0123456789abcdef" * 4
#: The filesystem storage directory every shared-directory check body names; its
#: space, quotes and command substitution survive only data, never shell text.
STORAGE_PATH = '/mnt/pbm backups/it\'s "$(touch pwned)"'
#: The check attempt's id and token every check body carries.
CHECK_ID = "0123456789abcdef" * 2
CHECK_TOKEN = "fedcba9876543210" * 2
#: The shared-directory check's steps, as its request model admits them.
FS_CHECK_STEPS: tuple[BackupStepKind, ...] = get_args(
    PbmFsCheckStepWrite.model_fields["step_kind"].annotation
)
#: The backup every body of a step on one backup names, and its first and last time.
BACKUP_NAME = "2026-12-09T13:47:28Z"
START_TS = 1796824048
LAST_WRITE_TS = 1796824052
#: The parameters each backup step takes beyond the member's OS.
BACKUP_PARAMS: Mapping[BackupStepKind, Mapping[str, str | int]] = {
    BackupStepKind.PBM_STATUS: {},
    BackupStepKind.PBM_BACKUP_START: {},
    BackupStepKind.PBM_DESCRIBE_BACKUP: {"name": BACKUP_NAME},
    BackupStepKind.PBM_DELETE_BACKUP: {"name": BACKUP_NAME},
    BackupStepKind.BACKUP_MANIFEST: {
        "name": BACKUP_NAME,
        "start_ts": START_TS,
        "last_write_ts": LAST_WRITE_TS,
    },
}
#: The restore every body of a step on one restore names, as PBM names one, and the id of
#: a waiting command.
RESTORE_NAME = "2026-12-26T10:31:07.178024080Z"
COMMAND_ID = "6b2f907744b342833bed0ab7"
#: A time to send a restore before that no test reaches.
SEND_BEFORE = 4102444800
#: The user every ``users_upsert`` body names, with a password shorter than PMM's own.
USER_NAME = "it's a.user"
USER_PASSWORD = "Zq7~"
#: The parameters each restore step takes beyond the member's OS.
RESTORE_PARAMS: Mapping[BackupStepKind, Mapping[str, Any]] = {
    BackupStepKind.PBM_RESTORE_START: {
        "name": BACKUP_NAME,
        "settled_commands": [COMMAND_ID],
        "send_before": SEND_BEFORE,
    },
    BackupStepKind.RESTORE_STATE: {"name": RESTORE_NAME},
    BackupStepKind.PBM_RESTORE_WITHDRAW: {"name": RESTORE_NAME},
    BackupStepKind.PBM_AGENT_RESTART: {
        "action": "restart",
        "settled_commands": [COMMAND_ID],
    },
    BackupStepKind.WRITE_BLOCK: {"action": "on", "login": None},
    BackupStepKind.USERS_UPSERT: {
        "username": USER_NAME,
        "roles": [{"role": "readWrite", "db": "shop"}],
        "roles_mode": "add",
    },
    BackupStepKind.USER_LOGIN: {"username": USER_NAME},
}
#: The steps whose secret is the password of a user in MongoDB.
USER_STEPS = (BackupStepKind.USERS_UPSERT, BackupStepKind.USER_LOGIN)
#: The user a clean-up of PBM's records logs in as.
RECORDS_LOGIN: Mapping[str, Any] = {"username": "it's me", "mongod_port": 27018}
#: The id of the key every body that stores one carries, and its other parameters.
KEY_REF = "11111111-2222-4333-8444-555555555555"
STORAGE_KEY_PARAMS: Mapping[str, Any] = {
    "action": "put",
    "key_ref": KEY_REF,
    "storage_id": "ab" * 32,
    "expected_ref": "66666666-2222-4333-8444-555555555555",
    "operation_id": "99999999-2222-4333-8444-555555555555",
    "check": True,
    "settled_commands": [COMMAND_ID],
}
#: The key itself, as such a body carries it.
STORAGE_KEY_DOCUMENT = json.dumps(
    {"access_key_id": KEY_ID, "secret_access_key": SECRET_KEY}
)
#: The line the agents step's query wrote on a three-member replica set with no PBM
#: storage configuration, read from a secondary; recorded with PBM 2.17.0.
AGENTS_UNCONFIGURED = (
    '{"configured":false,"cluster_time":{"$timestamp":{"t":1797904255,"i":38}},'
    '"agents":[{"n":"localhost:27018","rs":"rs3","v":"2.17.0","pbms":{"ok":true},'
    '"nodes":{"ok":true},"stors":{"ok":false},'
    '"hb":{"$timestamp":{"t":1797904255,"i":17}}},'
    '{"n":"localhost:27017","rs":"rs3","v":"2.17.0","pbms":{"ok":true},'
    '"nodes":{"ok":true},"stors":{"ok":false},'
    '"hb":{"$timestamp":{"t":1797904255,"i":32}}},'
    '{"n":"localhost:27019","rs":"rs3","v":"2.17.0","pbms":{"ok":true},'
    '"nodes":{"ok":true},"stors":{"ok":false},'
    '"hb":{"$timestamp":{"t":1797904255,"i":33}}}]}'
)
#: The same replica set 80 seconds after the agent beside ``localhost:27018``
#: stopped: its document stays, its heartbeat no longer moves.
AGENTS_ONE_STOPPED = (
    '{"configured":false,"cluster_time":{"$timestamp":{"t":1797904415,"i":4}},'
    '"agents":[{"n":"localhost:27018","rs":"rs3","v":"2.17.0","pbms":{"ok":true},'
    '"nodes":{"ok":true},"stors":{"ok":false},'
    '"hb":{"$timestamp":{"t":1797904335,"i":1}}},'
    '{"n":"localhost:27017","rs":"rs3","v":"2.17.0","pbms":{"ok":true},'
    '"nodes":{"ok":true},"stors":{"ok":false},'
    '"hb":{"$timestamp":{"t":1797904415,"i":2}}},'
    '{"n":"localhost:27019","rs":"rs3","v":"2.17.0","pbms":{"ok":true},'
    '"nodes":{"ok":true},"stors":{"ok":false},'
    '"hb":{"$timestamp":{"t":1797904415,"i":3}}}]}'
)
#: The line the query wrote on a one-member replica set once PBM had a filesystem
#: storage configuration.
AGENTS_CONFIGURED = (
    '{"configured":true,"cluster_time":{"$timestamp":{"t":1797904049,"i":1}},'
    '"agents":[{"n":"localhost:27017","rs":"rs0","v":"2.17.0","pbms":{"ok":true},'
    '"nodes":{"ok":true},"stors":{"ok":true},'
    '"hb":{"$timestamp":{"t":1797904044,"i":1}}}]}'
)


def install_body(**overrides: Any) -> dict[str, Any]:
    """Build a valid ``pbm_install_member`` body, with fields overridden.

    :param overrides: Fields to replace.
    :return: The JSON-shaped body.
    """
    return {
        "run_id": str(uuid4()),
        "kind": PbmOperationKind.INSTALL.value,
        "catalogue_version": 1,
        "idempotency_key": "op/pbm/install/node-1",
        "epoch": 3,
        "node_id": "node-1",
        "target": "node01",
        "measured": "root",
        "step_kind": BackupStepKind.PBM_INSTALL_MEMBER.value,
        "params": {"os": "ubuntu", "pbm_version": "2.18.0", "mongod_port": 27017},
        "secret": PASSWORD,
    } | overrides


def plain_body(step_kind: BackupStepKind, **overrides: Any) -> dict[str, Any]:
    """Build a valid body of a step that carries no secret.

    :param step_kind: The step, ``pbm_uninstall_member`` or ``pbm_agents``.
    :param overrides: Fields to replace.
    :return: The JSON-shaped body.
    """
    kind = next(kind for kind, steps in STEPS_BY_KIND.items() if step_kind in steps)
    body = install_body(
        kind=kind.value, step_kind=step_kind.value, params={"os": "rocky"}
    )
    del body["secret"]
    return body | overrides


def configure_body(**overrides: Any) -> dict[str, Any]:
    """Build a valid ``pbm_config_apply`` body, with fields overridden.

    :param overrides: Fields to replace.
    :return: The JSON-shaped body.
    """
    return (
        install_body(
            kind=PbmOperationKind.CONFIGURE.value,
            idempotency_key="op/pbm/configure/apply",
            step_kind=BackupStepKind.PBM_CONFIG_APPLY.value,
            params={"os": "ubuntu", "config_version": CONFIG_VERSION},
            secret=CONFIG_DOCUMENT,
        )
        | overrides
    )


def fs_check_body(step_kind: BackupStepKind, **overrides: Any) -> dict[str, Any]:
    """Build a valid body of one shared-directory check step, with fields overridden.

    :param step_kind: The check step.
    :param overrides: Fields to replace.
    :return: The JSON-shaped body.
    """
    body = install_body(
        kind=PbmOperationKind.CONFIGURE.value,
        idempotency_key=f"op/pbm/configure/{CHECK_ID}/{step_kind.value}/node-1",
        step_kind=step_kind.value,
        params={
            "os": "ubuntu",
            "storage_path": STORAGE_PATH,
            "check_id": CHECK_ID,
            "token": CHECK_TOKEN,
            "member_no": int(step_kind is BackupStepKind.PBM_FS_CHECK_READ),
        },
    )
    del body["secret"]
    return body | overrides


def backup_body(step_kind: BackupStepKind, **overrides: Any) -> dict[str, Any]:
    """Build a valid body of one backup step, with fields overridden.

    :param step_kind: The step, one of :data:`BACKUP_PARAMS`.
    :param overrides: Fields to replace.
    :return: The JSON-shaped body.
    """
    return plain_body(step_kind, params={"os": "rocky", **BACKUP_PARAMS[step_kind]}) | {
        "kind": (
            PbmOperationKind.BACKUP_DELETE.value
            if step_kind is BackupStepKind.PBM_DELETE_BACKUP
            else PbmOperationKind.BACKUP_RUN.value
        ),
        **overrides,
    }


def restore_body(step_kind: BackupStepKind, **overrides: Any) -> dict[str, Any]:
    """Build a valid body of one restore step, with fields overridden.

    :param step_kind: The step, one of :data:`RESTORE_PARAMS`.
    :param overrides: Fields to replace.
    :return: The JSON-shaped body.
    """
    body = plain_body(step_kind, params={"os": "rocky", **RESTORE_PARAMS[step_kind]})
    if step_kind in USER_STEPS:
        body["secret"] = USER_PASSWORD
    return body | {"kind": PbmOperationKind.RESTORE_RUN.value, **overrides}


def clean_records_body(action: str = "clean", **overrides: Any) -> dict[str, Any]:
    """Build a valid body of the step that cleans PBM's own records.

    :param action: What the step does.
    :param overrides: Fields to replace.
    :return: The JSON-shaped body.
    """
    params = {"os": "rocky", "action": action, "login": RECORDS_LOGIN}
    body = plain_body(BackupStepKind.CLEAN_PBM_RECORDS, params=params)
    return body | {"secret": USER_PASSWORD, **overrides}


def storage_key_body(*, secret: str | None = None, **params: Any) -> dict[str, Any]:
    """Build a valid body of the step that works on a member's storage key.

    :param secret: The key, by default the one ``put`` stores and none for another action.
    :param params: Parameters to replace; without ``put`` there is no ``key_ref``.
    :return: The JSON-shaped body.
    """
    fields = {"os": "rocky", **STORAGE_KEY_PARAMS} | params
    if fields["action"] == "put":
        secret = secret or STORAGE_KEY_DOCUMENT
    elif "key_ref" not in params:
        del fields["key_ref"]
    return plain_body(BackupStepKind.PBM_STORAGE_KEY, params=fields, secret=secret) | {
        "kind": PbmOperationKind.CONFIGURE.value
    }
