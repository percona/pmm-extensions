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
match, and hands a step's secret, the install step's connection string or the
configure step's document, to the runner on its own, so it reaches the script file
only and never the argv, the parameters or the dispatch record. A configure step's
parameters carry the configuration's version, so a repeated dispatch key carrying
another version is refused.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import assert_never

from pydantic import SecretStr

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
    HostStepWrite,
    PbmAgentsStepWrite,
    PbmConfigApplyStepWrite,
    PbmInstallStepWrite,
    PbmUninstallStepWrite,
)
from app.extensions.apps.om_backup.scripts import (
    build_agents_script,
    build_config_apply_script,
    build_install_script,
    build_uninstall_script,
    connection_uri,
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
#: Where every PBM host step's script is served from, run as root.
SCRATCH = ScriptScratch(artifact_type=ARTIFACT_TYPE, dir_name=STEP_SCRIPTS_DIR_NAME)

#: Each step's declared contract. Every step runs as root on one member and
#: converges when repeated. Only the configure step runs ``pbm``, each of which
#: reads the agent's connection string from its own environment alone.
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
}

#: How long each step's script may run before it is killed, in seconds: the
#: install and uninstall run the package manager, the agents step one ``mongosh``
#: query and the configure step one ``pbm config``, one ``mongosh`` query and at
#: most one more ``pbm config``.
STEP_TIMEOUTS_S: Mapping[BackupStepKind, int] = {
    BackupStepKind.PBM_INSTALL_MEMBER: 900,
    BackupStepKind.PBM_UNINSTALL_MEMBER: 600,
    BackupStepKind.PBM_AGENTS: 120,
    BackupStepKind.PBM_CONFIG_APPLY: 120,
}


@dataclass(frozen=True, slots=True)
class StepPlan:
    """Carry one host step ready for the shared dispatch.

    :param request: The step's contract, argv and non-secret parameters.
    :param timeout_s: How long the step's script may run.
    :param secret: What the step's script reads from the runner: the install step's
        connection string, the configure step's document, or ``None`` for a step
        that reads no secret from the request.
    """

    request: HostStepRequest
    timeout_s: int
    secret: SecretStr | None


def plan_step(body: HostStepWrite, nonce: str) -> StepPlan:
    """Build the dispatch of one PBM host step.

    :param body: The validated request.
    :param nonce: The dispatch's nonce, stamped on what the script reports.
    :return: The step's request, timeout and secret.
    """
    params: dict[str, str | int] = {
        "step_kind": body.step_kind.value,
        "os": body.params.os.value,
    }
    secret: SecretStr | None = None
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
            script = build_uninstall_script(nonce=nonce, os_=body.params.os)
        case PbmAgentsStepWrite():
            script = build_agents_script(nonce=nonce)
        case PbmConfigApplyStepWrite():
            script = build_config_apply_script(nonce=nonce)
            params["config_version"] = body.params.config_version
            secret = body.secret
        case _:
            assert_never(body)
    return StepPlan(
        request=HostStepRequest(
            contract=STEP_CONTRACTS[body.step_kind],
            argv=["bash", "-c", script],
            params=params,
        ),
        timeout_s=STEP_TIMEOUTS_S[body.step_kind],
        secret=secret,
    )
