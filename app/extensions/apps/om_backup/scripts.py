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

"""Render the bash each PBM host step runs as root on one member.

Each builder returns the body of a ``["bash", "-c", body]`` step, which the shared
runner turns into a self-deleting script under ``set -euo pipefail`` and ``timeout``
(:func:`~app.extensions.apps.shared.om.exec_artifact.render_script`). Every body
starts by making a private temporary directory under ``umask 077`` on the ``/run``
tmpfs, so no temporary copy of a secret reaches a disk, removed by a trap on
``EXIT``, with ``HUP``, ``INT`` and ``TERM`` exiting through it. A member whose
``/run`` is not a tmpfs reports :attr:`StepReport.NO_TMPFS` and the step stops
there. A body reports on stdout, on lines carrying the dispatch's nonce
(:class:`StepReport`), and nothing it prints carries a secret.

The install step's secret, the agent's whole connection string, reaches the script
only as the unexported variable the shared runner assigns
(:data:`~app.extensions.apps.shared.om.exec_artifact.CREDENTIAL_VAR`). It leaves the
script only through the stdin of ``systemd-creds`` or a ``printf`` builtin's
redirection into a file, never through a process's argv or environment. The agents
step reads the string back from where the install stored it and hands it to one
``mongosh`` process in an environment variable set for that process alone. It
prints only what a fixed query wrote to a file, never anything ``mongosh`` printed.

The configure step's secret, the whole PBM configuration, reaches the script the
same way and leaves it only through a ``printf`` builtin into the stdin of one
``pbm config --file -``. The agent's connection string reaches that ``pbm``, one
``mongosh`` running a fixed query and, when PBM started no storage resync, one
``pbm config --force-resync``, each in an environment variable set for that process
alone. Nothing ``pbm`` or ``mongosh`` prints is shown, since a refusal may quote a
value: the step reports only whether PBM took the configuration and a resync
started, or which of them PBM refused and why.
"""

import json
import shlex
from enum import StrEnum
from pathlib import PurePosixPath
from urllib.parse import quote

from pydantic import SecretStr

from app.extensions.apps.om_backup.models import (
    CONNECTION_FILE_PATHS,
    ConnectionFileForm,
    HostStepReason,
    PBM_MASK,
    PbmAgentDocument,
    PbmCheckDocument,
)
from app.extensions.apps.shared.om.exec_artifact import CREDENTIAL_VAR
from app.extensions.apps.shared.om.percona_release import (
    APT_LOCK_TIMEOUT_S,
    enable_repository_script,
    OperatingSystem,
    PACKAGE_COMMAND_TIMEOUT_S,
    PerconaRepository,
)

__all__ = [
    "AGENT_UNIT",
    "DROP_IN_PATH",
    "PBM_PACKAGE",
    "PBM_USER",
    "REPORT_PREFIX",
    "STORAGE_KEY_FILE",
    "StepReport",
    "build_agents_script",
    "build_config_apply_script",
    "build_install_script",
    "build_uninstall_script",
    "connection_uri",
]

#: The prefix of every line a step reports on, followed by ``:<nonce>:<report>``.
REPORT_PREFIX = "OM_BACKUP"
#: The PBM package both Percona repositories ship.
PBM_PACKAGE = "percona-backup-mongodb"
#: The systemd unit the PBM package installs.
AGENT_UNIT = "pbm-agent.service"
#: The drop-in that points the agent at the connection string the install stored.
DROP_IN_PATH = PurePosixPath("/etc/systemd/system/pbm-agent.service.d/50-pmm.conf")
#: The MongoDB user every PMM-installed agent connects as.
PBM_USER = "om_pbm"
#: The root-only environment file an admin may keep storage keys in, which the drop-in
#: loads when it exists; neither PMM nor the package writes or removes it.
STORAGE_KEY_FILE = PurePosixPath("/etc/pbm-agent/storage.env")

#: The name the connection string is stored under, as a credential and as a file.
_CREDENTIAL_NAME = "pbm_connection.yaml"
#: The environment file each package installs. The inventory probe, a standalone
#: payload, names the same files in its own ``PBM_PACKAGE_ENV_FILES``, and a test keeps
#: them equal.
_AGENT_ENVIRONMENT_FILES = {
    OperatingSystem.UBUNTU: PurePosixPath("/etc/default/pbm-agent"),
    OperatingSystem.ROCKY: PurePosixPath("/etc/sysconfig/pbm-agent"),
}
#: The agent binary both packages install.
_AGENT_BINARY = "/usr/bin/pbm-agent"
#: The oldest systemd release with each form's setting: 250 for
#: ``LoadCredentialEncrypted=`` with a path, 247 for ``LoadCredential=``.
_ENCRYPTED_SYSTEMD = 250
_LOAD_CREDENTIAL_SYSTEMD = 247
#: Where systemd puts the agent's credential, named by path since ``%d`` needs 251.
_AGENT_CREDENTIAL = f"/run/credentials/{AGENT_UNIT}/{_CREDENTIAL_NAME}"
#: The fixed, non-secret credential a transient unit loads to show credentials work.
_PROBE_CREDENTIAL = "om-probe"
#: How long that unit may take, in seconds, how often it is tried, and the pause
#: between tries.
_PROBE_TIMEOUT_S = 30
_PROBE_ATTEMPTS = 3
_PROBE_RETRY_S = 5
#: How long the install waits for the agent to become active, in seconds, and how
#: long it must then stay active.
_AGENT_START_WAIT_S = 30
_AGENT_SETTLE_S = 5
#: The variables a step's ``mongosh`` reads the connection string, its output file
#: and the configure step's start time from.
_QUERY_URI_VAR = "OM_QUERY_URI"
_QUERY_OUT_VAR = "OM_QUERY_OUT"
_QUERY_SINCE_VAR = "OM_QUERY_SINCE"
#: The ``admin.pbmAgents`` fields the agents step reads, a check by its flag alone,
#: so no error text PBM records is read.
_AGENT_PROJECTION = json.dumps(
    {"_id": 0}
    | {
        f"{name}.ok" if field.annotation is PbmCheckDocument else name: 1
        for name, field in PbmAgentDocument.model_fields.items()
    }
)
#: The query the agents step runs: each agent's :data:`_AGENT_PROJECTION`, whether
#: ``admin.pbmConfig`` holds a document, and the cluster time, read after the
#: agents. Written as canonical Extended JSON, so the heartbeat and the cluster time
#: keep their timestamp form.
_AGENTS_QUERY = (
    f"const conn = new Mongo(process.env.{_QUERY_URI_VAR});\n"
    'conn.setReadPref("secondaryPreferred");\n'
    'const admin = conn.getDB("admin");\n'
    f"const fields = {_AGENT_PROJECTION};\n"
    'const agents = admin.getCollection("pbmAgents").find({}, fields).toArray();\n'
    'const configured = admin.getCollection("pbmConfig")'
    ".countDocuments({}, {limit: 1}) > 0;\n"
    "const hello = admin.runCommand({hello: 1});\n"
    "const clusterTime = hello.$clusterTime ? hello.$clusterTime.clusterTime : null;\n"
    "const result = {configured: configured, cluster_time: clusterTime, "
    "agents: agents};\n"
    f'require("fs").writeFileSync(process.env.{_QUERY_OUT_VAR}, '
    'EJSON.stringify(result, {relaxed: false}) + "\\n");\n'
)
#: The options that make ``mongosh`` discover the replica set from the member's string
#: and read its primary, rather than connect to that one member alone as it does for a
#: string naming a single host.
_PRIMARY_READ_OPTIONS = "directConnection=false&readPreference=primary"
#: The query the configure step runs after ``pbm config --file -``: how many storage
#: resyncs were sent since the step's start time. In every release from 2.6.0 to
#: 2.17.0, ``pbm`` sends a resync by inserting ``{cmd: "resync", ts: <now>}`` into
#: ``admin.pbmCmd`` on the primary before it exits, ``<now>`` in seconds by this host's
#: clock, and only when the configuration changed the storage. The query reads the
#: primary too, so a secondary that has not replicated the command yet cannot hide it.
_RESYNC_QUERY = (
    f"const uri = process.env.{_QUERY_URI_VAR};\n"
    f'const options = "{_PRIMARY_READ_OPTIONS}";\n'
    'const conn = new Mongo(uri + (uri.includes("?") ? "&" : "?") + options);\n'
    'const commands = conn.getDB("admin").getCollection("pbmCmd");\n'
    'const sent = commands.countDocuments({cmd: "resync", '
    f"ts: {{$gte: Number(process.env.{_QUERY_SINCE_VAR})}}}});\n"
    f'require("fs").writeFileSync(process.env.{_QUERY_OUT_VAR}, '
    'String(sent) + "\\n");\n'
)
#: What ``pbm`` prints when another PBM operation holds the lock, in every release
#: this app installs.
_PBM_BUSY_TEXT = "another operation in progress"


class StepReport(StrEnum):
    """Name what a step reports on a ``OM_BACKUP:<nonce>:<report>`` line.

    A report that ends a step without its effect carries the value of the
    :class:`~app.extensions.apps.om_backup.models.HostStepReason` the step's
    observation gives.

    :cvar INSTALLED: The install finished; followed by ``:<form>``, the
        :class:`~app.extensions.apps.om_backup.models.ConnectionFileForm` it used.
    :cvar DOWNGRADE: A newer PBM is installed; followed by ``:<version>``.
    :cvar VERSION_UNAVAILABLE: The repository has no package of the release.
    :cvar AGENT_INACTIVE: The agent did not become and stay active.
    :cvar UNINSTALLED: The uninstall finished.
    :cvar NO_CONNECTION: The member holds no readable connection string PMM stored.
    :cvar NO_TMPFS: The member's ``/run`` is not a tmpfs the step can write to.
    :cvar NO_CREDENTIALS: systemd 247 or later on the member did not load a unit's
        credentials.
    :cvar NO_MONGOSH: The member has no ``mongosh`` to read the agents with.
    :cvar AGENTS_UNREAD: ``mongosh`` did not read the agents.
    :cvar AGENTS_BEGIN: The agents read follow, as one canonical Extended JSON line.
    :cvar AGENTS_END: The agents read ended.
    :cvar APPLIED: PBM took the configuration and a storage resync started.
    :cvar PBM_BUSY: PBM refused the configuration, or the resync after it, while
        another operation ran.
    :cvar CONFIG_REFUSED: PBM refused the configuration for any other reason.
    :cvar MASKED_VALUE: The configuration held a value ``pbm config`` prints masked,
        and was not applied.
    :cvar RESYNC_UNKNOWN: PBM took the configuration, and ``mongosh`` did not read
        whether a resync started.
    :cvar RESYNC_REFUSED: PBM took the configuration and refused the resync after it
        for any other reason than another operation.
    """

    INSTALLED = "installed"
    DOWNGRADE = HostStepReason.DOWNGRADE.value
    VERSION_UNAVAILABLE = HostStepReason.VERSION_UNAVAILABLE.value
    AGENT_INACTIVE = HostStepReason.AGENT_INACTIVE.value
    UNINSTALLED = "uninstalled"
    NO_CONNECTION = HostStepReason.NO_CONNECTION.value
    NO_TMPFS = HostStepReason.NO_TMPFS.value
    NO_CREDENTIALS = HostStepReason.NO_CREDENTIALS.value
    NO_MONGOSH = HostStepReason.NO_MONGOSH.value
    AGENTS_UNREAD = HostStepReason.AGENTS_UNREAD.value
    AGENTS_BEGIN = "agents_begin"
    AGENTS_END = "agents_end"
    APPLIED = "applied"
    PBM_BUSY = HostStepReason.PBM_BUSY.value
    CONFIG_REFUSED = HostStepReason.CONFIG_REFUSED.value
    MASKED_VALUE = HostStepReason.MASKED_VALUE.value
    RESYNC_UNKNOWN = HostStepReason.RESYNC_UNKNOWN.value
    RESYNC_REFUSED = HostStepReason.RESYNC_REFUSED.value


def connection_uri(password: SecretStr, port: int) -> SecretStr:
    """Return the connection string the agent on a member connects with.

    The password is percent-encoded whole, so no character of it ends the userinfo
    or the YAML quoting it is written in. The path names no database, since PBM
    restores only that database when one is named, and there is no
    ``directConnection``.

    :param password: The PBM user's password.
    :param port: The port the member's mongod listens on.
    :return: ``mongodb://om_pbm:<password>@localhost:<port>/?authSource=admin``.
    """
    encoded = quote(password.get_secret_value(), safe="")
    return SecretStr(
        f"mongodb://{PBM_USER}:{encoded}@localhost:{port}/?authSource=admin"
    )


def _preamble(nonce: str) -> str:
    """Return the lines every step body starts with.

    :param nonce: The dispatch's nonce, stamped on every report.
    :return: The ``report`` function, and the private temporary directory on the
        ``/run`` tmpfs with its traps.
    """
    return (
        "umask 077\n"
        f"report() {{ printf '%s\\n' \"{REPORT_PREFIX}:{nonce}:$1\"; }}\n"
        "tmpfs=/run\n"
        'if [ "$(stat -f -c %T "$tmpfs" 2>/dev/null)" != tmpfs ] '
        '|| ! work=$(mktemp -d -p "$tmpfs"); then\n'
        f"  report {StepReport.NO_TMPFS}\n"
        "  exit 1\n"
        "fi\n"
        "trap 'rm -rf -- \"$work\"' EXIT\n"
        "trap 'exit 1' HUP INT TERM\n"
    )


def _installed_version(os_: OperatingSystem) -> str:
    """Return the bash that sets ``installed`` to the installed PBM release.

    A Debian package counts only in dpkg's installed state, held or not: one removed
    with its configuration files kept is not installed.

    :param os_: The member's OS.
    :return: Bash leaving ``installed`` empty when PBM is not installed.
    """
    if os_ is OperatingSystem.UBUNTU:
        return (
            "installed=\n"
            f"case $(dpkg-query -W -f='${{db:Status-Abbrev}}' {PBM_PACKAGE} "
            "2>/dev/null || true) in\n"
            "  ?i*)\n"
            f"    installed=$(dpkg-query -W -f='${{Version}}' {PBM_PACKAGE})\n"
            "    installed=${installed%%-*}\n"
            "    ;;\n"
            "esac\n"
        )
    return (
        "installed=\n"
        f"if rpm -q --quiet {PBM_PACKAGE}; then\n"
        f"  installed=$(rpm -q --qf '%{{VERSION}}' {PBM_PACKAGE})\n"
        "fi\n"
    )


def _install_package(os_: OperatingSystem) -> str:
    """Return the bash that installs PBM at the release in ``want``.

    :param os_: The member's OS.
    :return: Bash that reports :attr:`StepReport.VERSION_UNAVAILABLE` and exits when
        the refreshed repository metadata has no package of the release.
    """
    unavailable = f"  report {StepReport.VERSION_UNAVAILABLE}\n  exit 1\n"
    if os_ is OperatingSystem.UBUNTU:
        return (
            "candidate_version=\n"
            "while read -r _ _ candidate _; do\n"
            '  case $candidate in "$want"-*) candidate_version=$candidate; break ;; '
            "esac\n"
            f"done < <(apt-cache madison {PBM_PACKAGE})\n"
            'if [ -z "$candidate_version" ]; then\n'
            f"{unavailable}"
            "fi\n"
            f"timeout {PACKAGE_COMMAND_TIMEOUT_S} apt-get "
            f"-o DPkg::Lock::Timeout={APT_LOCK_TIMEOUT_S} "
            "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
            f'-qq -y install "{PBM_PACKAGE}=$candidate_version"\n'
        )
    return (
        f"timeout {PACKAGE_COMMAND_TIMEOUT_S} dnf -q makecache\n"
        "if ! dnf -q -C list --showduplicates --available "
        f'"{PBM_PACKAGE}-$want" >/dev/null 2>&1; then\n'
        f"{unavailable}"
        "fi\n"
        f'timeout {PACKAGE_COMMAND_TIMEOUT_S} dnf install -y "{PBM_PACKAGE}-$want"\n'
    )


def _store_connection(form: ConnectionFileForm) -> str:
    """Return the bash that stores the connection string in one form.

    :param form: How to store it.
    :return: Bash writing the string from :data:`CREDENTIAL_VAR` through a builtin,
        into the step's own directory, then installing it in place.
    """
    path = PurePosixPath(CONNECTION_FILE_PATHS[form])
    line = f'printf "mongodb-uri: \'%s\'\\n" "${CREDENTIAL_VAR}"'
    if form is ConnectionFileForm.ENCRYPTED:
        return (
            f"install -d -m 0700 -o root -g root {path.parent}\n"
            f"{line} | systemd-creds encrypt --name={_CREDENTIAL_NAME} - "
            '"$work/connection"\n'
            f'install -m 0600 -o root -g root "$work/connection" {path}\n'
        )
    if form is ConnectionFileForm.LOAD_CREDENTIAL:
        return (
            f"install -d -m 0700 -o root -g root {path.parent}\n"
            f'{line} > "$work/connection"\n'
            f'install -m 0600 -o root -g root "$work/connection" {path}\n'
        )
    return (
        f"group=$(systemctl show -p Group --value {AGENT_UNIT})\n"
        'if [ -z "$group" ]; then\n'
        f"  user=$(systemctl show -p User --value {AGENT_UNIT})\n"
        '  group=$(id -gn "${user:-root}")\n'
        "fi\n"
        f'install -d -m 0750 -o root -g "$group" {path.parent}\n'
        f'{line} > "$work/connection"\n'
        f'install -m 0640 -o root -g "$group" "$work/connection" {path}\n'
    )


def _drop_in(form: ConnectionFileForm) -> str:
    """Return the drop-in pointing the agent at the connection string in one form.

    :param form: How the string is stored.
    :return: The drop-in's text: the package's own URI unset, the admin's storage key
        file loaded if it exists, the credential loaded where the form has one, and
        the agent started with ``-f``.
    """
    path = CONNECTION_FILE_PATHS[form]
    lines = [
        "[Service]",
        "UnsetEnvironment=PBM_MONGODB_URI",
        f"EnvironmentFile=-{STORAGE_KEY_FILE}",
    ]
    if form is ConnectionFileForm.ENCRYPTED:
        lines += [
            f"LoadCredentialEncrypted={_CREDENTIAL_NAME}:{path}",
            "PrivateMounts=yes",
        ]
    elif form is ConnectionFileForm.LOAD_CREDENTIAL:
        lines.append(f"LoadCredential={_CREDENTIAL_NAME}:{path}")
    agent_file = path if form is ConnectionFileForm.GROUP_FILE else _AGENT_CREDENTIAL
    lines += ["ExecStart=", f"ExecStart={_AGENT_BINARY} -f {agent_file}"]
    return "\n".join(lines) + "\n"


def _probe_credentials() -> str:
    """Return the bash that stops the step where systemd 247+ loads no credentials.

    A transient unit given a fixed, non-secret credential reads it back from
    ``$CREDENTIALS_DIRECTORY``. Where systemd cannot mount a unit's credentials, as
    when ``/`` is not a shared mount, the unit starts without them and the probe
    fails. It is tried :data:`_PROBE_ATTEMPTS` times, so a passing failure does not
    stop the step.

    :return: Bash reporting :attr:`StepReport.NO_CREDENTIALS` and stopping when no
        try read the value back; below systemd 247 it runs nothing.
    """
    return (
        f'if [ "$systemd_release" -ge {_LOAD_CREDENTIAL_SYSTEMD} ]; then\n'
        "  credentials=\n"
        f"  for attempt in $(seq 1 {_PROBE_ATTEMPTS}); do\n"
        f"    if probe=$(timeout {_PROBE_TIMEOUT_S} systemd-run --quiet --wait --pipe "
        f"--collect -p RuntimeMaxSec={_PROBE_TIMEOUT_S} "
        f"-p SetCredential={_PROBE_CREDENTIAL}:ok "
        f'/bin/sh -c "cat \\"\\$CREDENTIALS_DIRECTORY/{_PROBE_CREDENTIAL}\\"" '
        '</dev/null) && [ "$probe" = ok ]; then\n'
        "      credentials=yes\n"
        "      break\n"
        "    fi\n"
        f'    if [ "$attempt" -lt {_PROBE_ATTEMPTS} ]; then sleep {_PROBE_RETRY_S}; fi\n'
        "  done\n"
        '  if [ -z "$credentials" ]; then\n'
        f"    report {StepReport.NO_CREDENTIALS}\n"
        "    exit 1\n"
        "  fi\n"
        "fi\n"
    )


def _configure_form(form: ConnectionFileForm) -> str:
    """Return the bash that stores the string and writes the drop-in for one form.

    :param form: How to store the string.
    :return: Bash ending with ``form`` set to the form's name, so the report says
        which form it used.
    """
    others = " ".join(
        str(other_path)
        for other, other_path in CONNECTION_FILE_PATHS.items()
        if other is not form
    )
    return (
        f"{_store_connection(form)}"
        f"rm -f -- {others}\n"
        "cat > \"$work/drop-in\" <<'OM_BACKUP_DROP_IN'\n"
        f"{_drop_in(form)}"
        "OM_BACKUP_DROP_IN\n"
        f"form={form}\n"
    )


def build_install_script(*, nonce: str, os_: OperatingSystem, pbm_version: str) -> str:
    """Render the ``pbm_install_member`` step's body.

    Checks first that systemd 247 or later loads a unit's credentials
    (:func:`_probe_credentials`), stopping before any change where it does not.
    Then enables the PBM repository, installs ``pbm_version`` unless it is installed,
    refusing a downgrade, stores the connection string in the strongest form the
    member's systemd release supports, the group file only below 247, writes the
    drop-in, and restarts the agent, waiting until it is active and stays so.
    Re-running converges: the package is left as it is, and the string and drop-in
    are written again.

    :param nonce: The dispatch's nonce.
    :param os_: The member's OS.
    :param pbm_version: The release to install, validated as ``MAJOR.MINOR.PATCH``.
    :return: The body, reading the connection string from :data:`CREDENTIAL_VAR`.
    """
    return (
        f"{_preamble(nonce)}"
        f"want={shlex.quote(pbm_version)}\n"
        "read -r _ systemd_release _ < <(systemctl --version)\n"
        "systemd_release=${systemd_release%%[!0-9]*}\n"
        'if [ -z "$systemd_release" ]; then\n'
        "  echo 'cannot read the systemd release' >&2\n"
        "  exit 1\n"
        "fi\n"
        f"{_probe_credentials()}"
        f"{enable_repository_script(os_, PerconaRepository.PBM, work_dir_var='work')}"
        f"{_installed_version(os_)}"
        'if [ -n "$installed" ] && [ "$installed" != "$want" ]; then\n'
        '  newest=$(printf \'%s\\n\' "$installed" "$want" | sort -V | tail -n 1)\n'
        '  if [ "$newest" = "$installed" ]; then\n'
        f'    report "{StepReport.DOWNGRADE}:$installed"\n'
        "    exit 1\n"
        "  fi\n"
        "fi\n"
        'if [ "$installed" != "$want" ]; then\n'
        f"{_install_package(os_)}"
        "fi\n"
        f'if [ "$systemd_release" -ge {_ENCRYPTED_SYSTEMD} ]; then\n'
        f"{_configure_form(ConnectionFileForm.ENCRYPTED)}"
        f'elif [ "$systemd_release" -ge {_LOAD_CREDENTIAL_SYSTEMD} ]; then\n'
        f"{_configure_form(ConnectionFileForm.LOAD_CREDENTIAL)}"
        "else\n"
        f"{_configure_form(ConnectionFileForm.GROUP_FILE)}"
        "fi\n"
        f"install -d -m 0755 {DROP_IN_PATH.parent}\n"
        f'install -m 0644 -o root -g root "$work/drop-in" {DROP_IN_PATH}\n'
        "systemctl daemon-reload\n"
        f"systemctl enable {AGENT_UNIT}\n"
        f"systemctl restart {AGENT_UNIT}\n"
        "active=\n"
        f"for _ in $(seq 1 {_AGENT_START_WAIT_S}); do\n"
        f"  if systemctl is-active --quiet {AGENT_UNIT}; then active=yes; break; fi\n"
        "  sleep 1\n"
        "done\n"
        f"sleep {_AGENT_SETTLE_S}\n"
        f'if [ -z "$active" ] || ! systemctl is-active --quiet {AGENT_UNIT}; then\n'
        f"  report {StepReport.AGENT_INACTIVE}\n"
        "  exit 1\n"
        "fi\n"
        f'report "{StepReport.INSTALLED}:$form"\n'
    )


def build_uninstall_script(*, nonce: str, os_: OperatingSystem) -> str:
    """Render the ``pbm_uninstall_member`` step's body.

    Stops and disables the agent, removes the drop-in and every connection file the
    install may have written, removes the package, purging it on Ubuntu so dpkg keeps
    none of its configuration files, and removes the agent's environment file if one
    is left. What is already absent is skipped, so a repeat converges, and a package
    an earlier removal left in dpkg's configuration-files state is purged. The
    repository stays enabled, and an admin's :data:`STORAGE_KEY_FILE` stays in place
    with its directory.

    :param nonce: The dispatch's nonce.
    :param os_: The member's OS.
    :return: The body.
    """
    files = " ".join(str(path) for path in CONNECTION_FILE_PATHS.values())
    group_dir = PurePosixPath(CONNECTION_FILE_PATHS[ConnectionFileForm.GROUP_FILE])
    if os_ is OperatingSystem.UBUNTU:
        remove = (
            f"if dpkg-query -W {PBM_PACKAGE} >/dev/null 2>&1; then\n"
            f"  timeout {PACKAGE_COMMAND_TIMEOUT_S} apt-get "
            f"-o DPkg::Lock::Timeout={APT_LOCK_TIMEOUT_S} -qq -y purge {PBM_PACKAGE}\n"
            "fi\n"
        )
    else:
        remove = (
            f"if rpm -q --quiet {PBM_PACKAGE}; then\n"
            f"  timeout {PACKAGE_COMMAND_TIMEOUT_S} dnf remove -y {PBM_PACKAGE}\n"
            "fi\n"
        )
    return (
        f"{_preamble(nonce)}"
        "export DEBIAN_FRONTEND=noninteractive\n"
        f"if systemctl cat {AGENT_UNIT} >/dev/null 2>&1; then\n"
        f"  systemctl disable --now {AGENT_UNIT}\n"
        "fi\n"
        f"rm -f -- {DROP_IN_PATH} {files}\n"
        f"for dir in {DROP_IN_PATH.parent} {group_dir.parent}; do\n"
        '  if [ -d "$dir" ]; then rmdir --ignore-fail-on-non-empty -- "$dir"; fi\n'
        "done\n"
        "systemctl daemon-reload\n"
        f"{remove}"
        f"rm -f -- {_AGENT_ENVIRONMENT_FILES[os_]}\n"
        f"report {StepReport.UNINSTALLED}\n"
    )


def _read_connection() -> str:
    """Return the bash that sets ``uri`` to the connection string the install stored.

    :return: Bash reading the first form present, decrypting the encrypted one, and
        reporting :attr:`StepReport.NO_CONNECTION` and stopping when no form holds a
        string it can read.
    """
    encrypted = CONNECTION_FILE_PATHS[ConnectionFileForm.ENCRYPTED]
    load_credential = CONNECTION_FILE_PATHS[ConnectionFileForm.LOAD_CREDENTIAL]
    group_file = CONNECTION_FILE_PATHS[ConnectionFileForm.GROUP_FILE]
    return (
        "connection=\n"
        f"if [ -f {encrypted} ]; then\n"
        f"  connection=$(systemd-creds decrypt --name={_CREDENTIAL_NAME} "
        f"{encrypted} -) || connection=\n"
        f"elif [ -f {load_credential} ]; then\n"
        f"  connection=$(<{load_credential})\n"
        f"elif [ -f {group_file} ]; then\n"
        f"  connection=$(<{group_file})\n"
        "fi\n"
        'uri=${connection#"mongodb-uri: \'"}\n'
        'uri=${uri%"\'"}\n'
        'if [ -z "$uri" ] || [ "$uri" = "$connection" ]; then\n'
        f"  report {StepReport.NO_CONNECTION}\n"
        "  exit 1\n"
        "fi\n"
    )


def _require_mongosh() -> str:
    """Return the bash that stops a step on a member without ``mongosh``.

    :return: Bash reporting :attr:`StepReport.NO_MONGOSH` and stopping when no
        ``mongosh`` is on the ``PATH``.
    """
    return (
        "if ! command -v mongosh >/dev/null; then\n"
        f"  report {StepReport.NO_MONGOSH}\n"
        "  exit 1\n"
        "fi\n"
    )


def _run_query(name: str, query: str, unread: StepReport, *, env: str = "") -> str:
    """Return the bash that runs one fixed query in ``mongosh`` with the agent's string.

    The query is written to ``$work/<name>.js`` and writes its result to
    ``$work/<name>.json``. ``mongosh`` alone gets the string, in its environment,
    with ``HOME`` in the step's private directory so nothing it writes outlives the
    step, and everything it prints is discarded.

    :param name: The name of the query's files in the private directory.
    :param query: The query, which reads the string from :data:`_QUERY_URI_VAR` and
        writes to the file :data:`_QUERY_OUT_VAR` names.
    :param unread: The report when ``mongosh`` fails or the query wrote nothing.
    :param env: More ``NAME=value`` assignments, each followed by a space, for the
        ``mongosh`` process alone.
    :return: Bash reporting ``unread`` and stopping when the query wrote nothing.
    """
    return (
        f"cat > \"$work/{name}.js\" <<'OM_BACKUP_QUERY'\n"
        f"{query}"
        "OM_BACKUP_QUERY\n"
        f"if ! HOME=$work {env}{_QUERY_URI_VAR}=$uri {_QUERY_OUT_VAR}=$work/{name}.json "
        f'mongosh --nodb --quiet --norc --file "$work/{name}.js" '
        f'</dev/null >/dev/null 2>&1 || [ ! -s "$work/{name}.json" ]; then\n'
        f"  report {unread}\n"
        "  exit 1\n"
        "fi\n"
    )


def build_agents_script(*, nonce: str) -> str:
    """Render the ``pbm_agents`` step's body.

    Reads the connection string from where the install stored it and runs
    :data:`_AGENTS_QUERY` in one ``mongosh`` (:func:`_run_query`). The body prints
    only the file the query wrote, between its reports.

    :param nonce: The dispatch's nonce.
    :return: The body.
    """
    return (
        f"{_preamble(nonce)}"
        f"{_require_mongosh()}"
        f"{_read_connection()}"
        f"{_run_query('agents', _AGENTS_QUERY, StepReport.AGENTS_UNREAD)}"
        f"report {StepReport.AGENTS_BEGIN}\n"
        'printf \'%s\\n\' "$(<"$work/agents.json")"\n'
        f"report {StepReport.AGENTS_END}\n"
    )


def build_config_apply_script(*, nonce: str) -> str:
    """Render the ``pbm_config_apply`` step's body.

    Reads the agent's connection string from where the install stored it, refuses a
    document holding ``"***"``, then replaces PBM's configuration with the document
    through ``pbm config --file -``, and ends with a storage resync, which writes
    PBM's init file to a storage that has none. PBM sends a resync itself only when
    the document changes the storage, so :data:`_RESYNC_QUERY` counts on the primary
    the resyncs sent since the step started, and only when there is none does the
    step run ``pbm config --force-resync``: a resync is sent once, and a document
    applied again after its storage was fixed still initializes it.

    The document reaches ``pbm`` on its stdin only, the string each ``pbm`` and the
    ``mongosh`` in its own environment only. What ``pbm`` prints goes to a file in
    the step's private directory and is read for one fixed text, never shown.
    Re-running applies the same document again and resyncs again.

    :param nonce: The dispatch's nonce.
    :return: The body, reading the document from :data:`CREDENTIAL_VAR`.
    """
    resync_query = _run_query(
        "resync",
        _RESYNC_QUERY,
        StepReport.RESYNC_UNKNOWN,
        env=f"{_QUERY_SINCE_VAR}=$since ",
    )
    return (
        f"{_preamble(nonce)}"
        f"{_require_mongosh()}"
        f"{_read_connection()}"
        f"case ${CREDENTIAL_VAR} in *'\"{PBM_MASK}\"'*) "
        f"report {StepReport.MASKED_VALUE}; exit 1;; esac\n"
        "refused() {\n"
        f"  if grep -q '{_PBM_BUSY_TEXT}' \"$1\"; then report {StepReport.PBM_BUSY}; "
        'else report "$2"; fi\n'
        "  exit 1\n"
        "}\n"
        "since=$(date +%s)\n"
        f"if ! printf '%s' \"${CREDENTIAL_VAR}\" | PBM_MONGODB_URI=$uri "
        'pbm config --file - >"$work/apply.out" 2>&1; then\n'
        f'  refused "$work/apply.out" {StepReport.CONFIG_REFUSED}\n'
        "fi\n"
        f"{resync_query}"
        'sent=$(<"$work/resync.json")\n'
        "case $sent in\n"
        f"  '' | *[!0-9]*) report {StepReport.RESYNC_UNKNOWN}; exit 1 ;;\n"
        "esac\n"
        'if [ "$sent" -eq 0 ] && ! PBM_MONGODB_URI=$uri pbm config --force-resync '
        '</dev/null >"$work/resync.out" 2>&1; then\n'
        f'  refused "$work/resync.out" {StepReport.RESYNC_REFUSED}\n'
        "fi\n"
        f"report {StepReport.APPLIED}\n"
    )
