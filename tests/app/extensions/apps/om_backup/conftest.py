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

from typing import Any
from uuid import uuid4

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    PbmOperationKind,
    STEPS_BY_KIND,
)

#: The app's mount point, which every route in these tests hangs off.
BASE = "/api/apps/om_backup"
#: The PBM user's password every install body carries.
PASSWORD = "s3cr3t-pbm-password"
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
        "params": {"os": "ubuntu", "pbm_version": "2.17.0", "mongod_port": 27017},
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
