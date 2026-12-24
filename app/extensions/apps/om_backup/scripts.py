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

The shared-directory check's steps read no secret. Each takes pbm-agent's user,
groups and umask from its systemd unit, which only an admin controls, and does its
file work in one process in the step's own mount namespace, dropped to those ids
with no new privileges and an environment holding only what the check needs. Root
never enters the agent's view and never takes ids from a process: that unprivileged
process proves, through ``/proc/<pid>``, that the agent runs with the same ids and
umask, as root with the capabilities that pass file modes, and that its service sees
the same directory at the storage path, before the file work and again before
reporting success. The storage directory reaches the script as a base64 literal and
that process through its environment, never as shell text. The process prints one
word from a fixed set, which a clean-up may follow with member numbers, and nothing
else, so a step never reports the directory or anything a command printed.
"""

import base64
import json
import shlex
from collections.abc import Mapping, Sequence
from enum import StrEnum
from pathlib import PurePosixPath
from typing import NamedTuple
from urllib.parse import quote

from pydantic import SecretStr

from app.extensions.apps.om_backup.models import (
    BackupStepKind,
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
    "build_fs_check_script",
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
#: The start of the name of every file the shared-directory check creates.
_FS_CHECK_PREFIX = ".pmm-storage-check."
#: The path ``find`` gives a marker: the prefix and the check's id.
_FS_CHECK_MARKER_PATTERN = (
    r"\./" + _FS_CHECK_PREFIX.replace(".", r"\.") + r"[0-9a-f]{32}"
)
#: Exactly the paths of the files the check creates: the marker, and each probe, the
#: marker's name, ``.`` and 16 random hex digits.
_FS_CHECK_FILE_PATTERN = _FS_CHECK_MARKER_PATTERN + r"(\.[0-9a-f]{16})?"
#: The characters ``mktemp`` adds to the name of a directory the check creates.
_FS_CHECK_DIR_RANDOM = 10
#: Exactly the paths of the directories the check creates, one a member: the marker's
#: name, ``.d``, the member's number, ``.`` and what ``mktemp`` adds.
_FS_CHECK_DIR_PATTERN = (
    _FS_CHECK_MARKER_PATTERN
    + rf"\.d[0-9]{{1,2}}\.[A-Za-z0-9]{{{_FS_CHECK_DIR_RANDOM}}}"
)
#: How old a check's file or directory must be, in minutes by the storage's own clock,
#: before a later check removes it, so those of a check in progress are never removed.
_FS_CHECK_STALE_MIN = 60
#: The most entries one search for the check's files and directories returns, and the
#: limit in seconds of a search and of starting removals after it, so what others left
#: cannot use up the step's time.
_FS_CHECK_SWEEP_MAX = 20
_FS_CHECK_SWEEP_LIMIT_S = 10
#: How often a check looks for what another member created, and the pause between
#: looks in seconds: together past NFS's default 60-second cache of a directory's
#: attributes.
_FS_CHECK_READ_ATTEMPTS = 33
_FS_CHECK_READ_RETRY_S = 2
#: How much sooner than the step's own limit the check's process is stopped, in
#: seconds, so the step still reports, and how long it then has to clean up. The
#: process has a group of its own, so a signal to the step does not reach it: it ends
#: by itself or at this limit, and, unless it succeeded, removes what it made.
_FS_CHECK_REPORT_MARGIN_S = 15
_FS_CHECK_KILL_AFTER_S = 5
#: What ``timeout`` exits with when it stopped the process, with or without a kill.
_TIMEOUT_EXITS = "124 | 137"
#: The variables the check's process reads the directory, the marker's name, the
#: marker's content, which is the check's token, pbm-agent's umask, the unit's main
#: process, the member's number and the numbers of the members to prove from.
_FS_DIR_VAR = "OM_FS_DIR"
_FS_NAME_VAR = "OM_FS_NAME"
_FS_CONTENT_VAR = "OM_FS_CONTENT"
_FS_UMASK_VAR = "OM_FS_UMASK"
_FS_PID_VAR = "OM_FS_PID"
_FS_MEMBER_VAR = "OM_FS_MEMBER"
_FS_PEERS_VAR = "OM_FS_PEERS"
#: The most a check reads of a marker, in bytes: the token and its newline fit.
_FS_MARKER_READ_MAX = 64
#: The most root reads of what the check's process prints, in bytes: every word fits,
#: and so does :attr:`StepReport.STORAGE_OWNER_MISMATCH` with every member's number.
_FS_VERDICT_READ_MAX = 192
#: The most links the check follows on the storage path, as the kernel does.
_FS_LINKS_MAX = 40
#: The only ``PATH`` searched from the clean environment the check's process starts
#: in, for ``setpriv`` and the process's own commands.
_FS_CHECK_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
#: The unit properties the check reads its ids, its refusals and the main process
#: from. Every supported systemd prints each when asked, even empty, so a reply
#: without one of them was not read whole.
_FS_UNIT_PROPERTIES = (
    "ActiveState",
    "SubState",
    "MainPID",
    "User",
    "Group",
    "SupplementaryGroups",
    "UMask",
    "DynamicUser",
    "PrivateUsers",
    "RootDirectory",
    "RootImage",
    "AmbientCapabilities",
    "CapabilityBoundingSet",
    "SecureBits",
)
#: The capabilities that let root pass file modes, by their bit in a capability set.
#: A root agent without any of them reaches less than the check, which runs as full
#: root.
_FS_FILE_CAPABILITIES = {
    "cap_dac_override": 1,
    "cap_dac_read_search": 2,
    "cap_fowner": 3,
}
#: Those capabilities as a mask over a capability set.
_FS_FILE_CAPABILITY_MASK = sum(1 << bit for bit in _FS_FILE_CAPABILITIES.values())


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
    :cvar STORAGE_MARKED: The check's marker is in the storage directory.
    :cvar STORAGE_SHARED: The member found the marker holding the check's token.
    :cvar STORAGE_CLEANED: The member wrote in every directory it was to prove, and
        nothing the step was to remove is left in the storage directory.
    :cvar AGENT_NOT_RUNNING: pbm-agent is not running as its unit sets: the unit is not
        active, or its main process is not ``/usr/bin/pbm-agent``, could not be read,
        runs with other user or group ids or another umask than the unit sets, or runs
        as root without the capabilities that pass file modes.
    :cvar AGENT_CONTEXT_UNSUPPORTED: The check cannot reproduce pbm-agent's context:
        the unit or the accounts it names could not be read, the unit sets what the
        check cannot reproduce, the storage path leads through a link that cannot be
        read or through more than 40 links, or pbm-agent's service sees another
        directory, or none, at that path.
    :cvar STORAGE_DIR_MISSING: pbm-agent's user does not find the storage directory.
    :cvar STORAGE_DIR_NOT_WRITABLE: pbm-agent's user cannot create and remove a file
        in the storage directory.
    :cvar STORAGE_MARKER_EXISTS: Something already holds the name of the marker or of
        the member's directory.
    :cvar STORAGE_NOT_SHARED: What another member created never appeared.
    :cvar STORAGE_NOT_READABLE: The marker appeared and pbm-agent's user cannot read
        it.
    :cvar STORAGE_OWNER_MISMATCH: pbm-agent's user cannot write in a directory another
        member's pbm-agent created; from the clean-up followed by ``:<numbers>``, those
        members' numbers separated by commas.
    :cvar STORAGE_CHECK_TIMED_OUT: The check's process did not end within its limit.
    :cvar STORAGE_CHECK_FAILED: The check did not run as pbm-agent's user, or the
        unit's main process changed during the step.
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
    STORAGE_MARKED = "storage_marked"
    STORAGE_SHARED = "storage_shared"
    STORAGE_CLEANED = "storage_cleaned"
    AGENT_NOT_RUNNING = HostStepReason.AGENT_NOT_RUNNING.value
    AGENT_CONTEXT_UNSUPPORTED = HostStepReason.AGENT_CONTEXT_UNSUPPORTED.value
    STORAGE_DIR_MISSING = HostStepReason.STORAGE_DIR_MISSING.value
    STORAGE_DIR_NOT_WRITABLE = HostStepReason.STORAGE_DIR_NOT_WRITABLE.value
    STORAGE_MARKER_EXISTS = HostStepReason.STORAGE_MARKER_EXISTS.value
    STORAGE_NOT_SHARED = HostStepReason.STORAGE_NOT_SHARED.value
    STORAGE_NOT_READABLE = HostStepReason.STORAGE_NOT_READABLE.value
    STORAGE_OWNER_MISMATCH = HostStepReason.STORAGE_OWNER_MISMATCH.value
    STORAGE_CHECK_TIMED_OUT = HostStepReason.STORAGE_CHECK_TIMED_OUT.value
    STORAGE_CHECK_FAILED = HostStepReason.STORAGE_CHECK_FAILED.value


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


class _FsCheckStep(NamedTuple):
    """Carry one shared-directory check step's own part.

    :param body: The bash its process runs as pbm-agent's user, after
        :data:`_FS_CHECK_HEAD`, printing one word and exiting.
    :param success: The word, and report, of the step's effect.
    :param failures: The other words the step may print, each also its report.
    """

    body: str
    success: StepReport
    failures: tuple[StepReport, ...]


#: The words every check process may print besides its step's own.
_FS_CHECK_REFUSALS = (
    StepReport.AGENT_NOT_RUNNING,
    StepReport.AGENT_CONTEXT_UNSUPPORTED,
)

#: The start of every check process. ``verdict`` prints its one word; ``content``
#: reads at most :data:`_FS_MARKER_READ_MAX` bytes of a file without following a link
#: or waiting on a pipe; ``ours`` is true for a regular file, not a link, holding
#: exactly the token and its newline. ``pin`` enters a directory without following a
#: link; ``put`` creates and removes a file and sets ``at``, the file's time by the
#: storage's clock, and ``owner``, the user id the storage shows for it. ``put_in``
#: does it in a directory it pinned, unless that one lets a group or others write and
#: the member's own does not. ``list`` sets ``found`` to every entry named as a
#: member's directory, passing over one that is gone but still in a stale listing of
#: a network mount; ``only`` sets ``one`` to it, and is true, when it is one plain
#: directory. ``search`` lists at most :data:`_FS_CHECK_SWEEP_MAX` entries; ``remove``
#: empties a directory of a check's files and removes it when nothing else is in it;
#: ``drop`` does it to a member's; ``sweep`` removes what other checks created more
#: than :data:`_FS_CHECK_STALE_MIN` minutes before ``at`` and ``owner`` owns.
#: ``undo`` removes what the process has made, whatever signal follows, and never
#: the directory of an overlapping run of the same step. ``look`` ends
#: the process unless the unit's main process runs ``pbm-agent`` with this process's ids
#: and umask, read in one pass of each status, and, as root, with
#: :data:`_FS_FILE_CAPABILITIES`; it sets ``view``, the storage path under that
#: process's root with every link on it resolved there, or nothing when a ``..``
#: follows a part that is not a directory there. ``enter`` makes the storage directory
#: the working directory, so the file work stays in that one directory, and ``same``
#: ends the process unless ``view`` is that directory and the agent may write it;
#: ``succeed`` sweeps, then looks again before printing the success.
_FS_CHECK_HEAD = (
    "set -euo pipefail\n"
    "trap 'exit 1' HUP INT TERM\n"
    f'umask "${_FS_UMASK_VAR}"\n'
    f"dir=${_FS_DIR_VAR}\n"
    f"agent=/proc/${_FS_PID_VAR}\n"
    f"marker=${_FS_NAME_VAR}\n"
    f"expected=${_FS_CONTENT_VAR}$'\\n'x\n"
    f"member=${_FS_MEMBER_VAR}\n"
    f"random='{'[A-Za-z0-9]' * _FS_CHECK_DIR_RANDOM}'\n"
    "own='' one='' found=() probe='' at='' owner='' made='' armed=''\n"
    "shopt -s nullglob\n"
    "verdict() { printf '%s\\n' \"$1\"; exit 0; }\n"
    "content() {\n"
    '  dd if="$1" iflag=nofollow,nonblock '
    f"bs={_FS_MARKER_READ_MAX} count=1 status=none 2>/dev/null && printf x\n"
    "}\n"
    "ours() {\n"
    "  local c\n"
    '  [ -f "$1" ] && [ ! -L "$1" ] && c=$(content "$1") && [ "$c" = "$expected" ]\n'
    "}\n"
    'taken() { [ -e "$1" ] || [ -L "$1" ]; }\n'
    'present() { [ -d "$1" ] && [ ! -L "$1" ]; }\n'
    "pin() {\n"
    "  local id\n"
    '  present "$1" && id=$(stat -c %F:%d:%i -- "$1" 2>/dev/null) || return 1\n'
    '  cd -P -- "$1" 2>/dev/null || return 1\n'
    '  [ "$(stat -c %F:%d:%i . 2>/dev/null)" = "$id" ]\n'
    "}\n"
    "put() {\n"
    "  probe=$marker.$(od -An -N8 -tx1 /dev/urandom | tr -d ' \\n') || return 1\n"
    '  dd if=/dev/null of="$probe" oflag=nofollow conv=excl,fsync status=none '
    '2>/dev/null || { rm -f -- "$probe" 2>/dev/null; return 1; }\n'
    '  at=$(stat -c %Y:%u -- "$probe" 2>/dev/null) || at=\n'
    "  owner=${at#*:}\n"
    "  at=${at%%:*}\n"
    '  rm -- "$probe" 2>/dev/null\n'
    "}\n"
    "shared_bits() {\n"
    "  local mode\n"
    "  mode=$(stat -c %a . 2>/dev/null) || return 1\n"
    "  printf '%s' \"$((0$mode & 022))\"\n"
    "}\n"
    "put_in() (\n"
    '  usual=$(pin "$own" && shared_bits) || usual=0\n'
    '  pin "$1" && bits=$(shared_bits) && [ "$((bits & ~usual))" -eq 0 ] && put\n'
    ")\n"
    "list() {\n"
    "  local entry\n"
    "  found=()\n"
    '  for entry in "$marker.d$1."$random; do\n'
    '    if taken "$entry"; then found+=("$entry"); fi\n'
    "  done\n"
    "}\n"
    "only() {\n"
    "  one=\n"
    '  list "$1"\n'
    '  [ "${#found[@]}" -eq 1 ] && present "${found[0]}" && one=${found[0]}\n'
    "}\n"
    "search() {\n"
    f"  timeout --foreground {_FS_CHECK_SWEEP_LIMIT_S} find . -mindepth 1 -maxdepth 1 "
    '-regextype posix-extended "$@" -print0 2>/dev/null '
    f"| head -z -n {_FS_CHECK_SWEEP_MAX}\n"
    "}\n"
    "clear() {\n"
    f"  search -type f -regex '{_FS_CHECK_FILE_PATTERN}' "
    "| xargs -0 -r rm -f -- 2>/dev/null\n"
    "}\n"
    'remove() { (pin "$1" && clear) || true; rmdir -- "$1" 2>/dev/null || true; }\n'
    "drop() {\n"
    "  local entry\n"
    '  list "$1"\n'
    f'  for entry in "${{found[@]:0:{_FS_CHECK_SWEEP_MAX}}}"; do remove "$entry"; done\n'
    "}\n"
    "sweep() {\n"
    f"  local entry until=$((SECONDS + {_FS_CHECK_SWEEP_LIMIT_S}))\n"
    "  put || return 0\n"
    "  case $at in '' | *[!0-9]*) return 0 ;; esac\n"
    "  case $owner in '' | *[!0-9]*) return 0 ;; esac\n"
    '  while [ "$SECONDS" -le "$until" ] && IFS= read -r -d \'\' entry; do\n'
    '    if present "$entry"; then remove "$entry"; '
    'else rm -f -- "$entry" 2>/dev/null || true; fi\n'
    f"  done < <(search '(' -type f -regex '{_FS_CHECK_FILE_PATTERN}' "
    f"-o -type d -regex '{_FS_CHECK_DIR_PATTERN}' ')' "
    f'-uid "$owner" ! -name "$marker*" ! -newermt "@$((at - {_FS_CHECK_STALE_MIN * 60}))")\n'
    "}\n"
    "# shellcheck disable=SC2317,SC2329  # undo runs it\n"
    "discard() {\n"
    "  local c\n"
    '  if [ -f "$marker" ] && [ ! -L "$marker" ] && c=$(content "$marker"); then\n'
    "    c=${c%x}\n"
    '    case ${expected%x} in "$c"*) rm -f -- "$marker" 2>/dev/null || true ;; esac\n'
    "  fi\n"
    "}\n"
    "# shellcheck disable=SC2317,SC2329  # the EXIT trap runs it\n"
    "undo() {\n"
    "  trap '' HUP INT TERM\n"
    '  if [ -n "$armed" ]; then discard; fi\n'
    '  if [ -n "$probe" ]; then rm -f -- "$probe" 2>/dev/null || true; fi\n'
    '  if [ -n "$made" ]; then remove "$made"; fi\n'
    "}\n"
    "trap undo EXIT\n"
    "field() {\n"
    "  local rest\n"
    "  case $1 in *$'\\n'\"$2\":*) ;; *) return 1 ;; esac\n"
    "  rest=${1#*$'\\n'\"$2\":}\n"
    "  printf '%s' \"${rest%%$'\\n'*}\"\n"
    "}\n"
    "ids() {\n"
    "  local s uid gid groups mask caps\n"
    "  s=$'\\n'$(<\"$1\")$'\\n' || return 1\n"
    '  uid=$(field "$s" Uid) && gid=$(field "$s" Gid) && '
    'groups=$(field "$s" Groups) \\\n'
    '    && mask=$(field "$s" Umask) && caps=$(field "$s" CapEff) || return 1\n'
    "  groups=$(printf '%s' \"$groups\" | tr -s '[:blank:]' '\\n' | sort -nu "
    "| tr '\\n' ' ') || return 1\n"
    '  printf \'%s|%s|%s|%s|%s\' "$uid" "$gid" "$groups" "$mask" "$caps"\n'
    "}\n"
    "look() {\n"
    "  local rest=$dir inside='' part target theirs mine caps links=0\n"
    '  case $(readlink "$agent/exe" 2>/dev/null || true) in\n'
    f'    "{_AGENT_BINARY}" | "{_AGENT_BINARY} (deleted)") ;;\n'
    f"    *) verdict {StepReport.AGENT_NOT_RUNNING} ;;\n"
    "  esac\n"
    '  theirs=$(ids "$agent/status") || theirs=\n'
    "  mine=$(ids /proc/self/status) || mine=\n"
    '  if [ -z "$theirs" ] || [ "${theirs%|*}" != "${mine%|*}" ]; then\n'
    f"    verdict {StepReport.AGENT_NOT_RUNNING}\n"
    "  fi\n"
    '  if [ "$EUID" -eq 0 ]; then\n'
    "    caps=${theirs##*|}\n"
    "    caps=${caps//[[:space:]]/}\n"
    f"    case $caps in '' | *[!0-9a-f]*) verdict {StepReport.AGENT_NOT_RUNNING} ;; esac\n"
    f"    if (( (16#$caps & {_FS_FILE_CAPABILITY_MASK}) != {_FS_FILE_CAPABILITY_MASK} )); "
    f"then verdict {StepReport.AGENT_NOT_RUNNING}; fi\n"
    "  fi\n"
    "  while :; do\n"
    '    while [ "${rest#/}" != "$rest" ]; do rest=${rest#/}; done\n'
    '    if [ -z "$rest" ]; then break; fi\n'
    "    part=${rest%%/*}\n"
    '    if [ "$part" = "$rest" ]; then rest=; else rest=${rest#*/}; fi\n'
    "    case $part in\n"
    "      .) continue ;;\n"
    "      ..)\n"
    '        if [ ! -d "$agent/root$inside" ]; then view=; return 0; fi\n'
    "        inside=${inside%/*}\n"
    "        continue\n"
    "        ;;\n"
    "    esac\n"
    '    if [ -L "$agent/root$inside/$part" ]; then\n'
    "      links=$((links + 1))\n"
    f'      if [ "$links" -gt {_FS_LINKS_MAX} ]; then '
    f"verdict {StepReport.AGENT_CONTEXT_UNSUPPORTED}; fi\n"
    '      target=$(readlink -- "$agent/root$inside/$part" && printf x) '
    f"|| verdict {StepReport.AGENT_CONTEXT_UNSUPPORTED}\n"
    "      target=${target%x}\n"
    "      target=${target%$'\\n'}\n"
    "      case $target in /*) inside= ;; esac\n"
    "      rest=$target/$rest\n"
    "    else\n"
    "      inside=$inside/$part\n"
    "    fi\n"
    "  done\n"
    "  view=$agent/root$inside\n"
    "}\n"
    "same() {\n"
    "  local here seen\n"
    "  here=$(stat -c %d:%i . 2>/dev/null) || here=\n"
    '  seen=$(stat -c %d:%i -- "$view" 2>/dev/null) || seen=\n'
    '  if [ -z "$here" ] || [ ! -d "$view" ] || [ "$seen" != "$here" ]; then\n'
    f"    verdict {StepReport.AGENT_CONTEXT_UNSUPPORTED}\n"
    "  fi\n"
    f'  if [ ! -w "$view" ]; then verdict {StepReport.STORAGE_DIR_NOT_WRITABLE}; fi\n'
    "}\n"
    "enter() {\n"
    "  look\n"
    '  if [ ! -d "$dir" ]; then\n'
    f'    if [ -d "$view" ]; then verdict {StepReport.AGENT_CONTEXT_UNSUPPORTED}; fi\n'
    '    verdict "$missing"\n'
    "  fi\n"
    f'  cd -P -- "$dir" 2>/dev/null || verdict {StepReport.STORAGE_DIR_NOT_WRITABLE}\n'
    "  same\n"
    "}\n"
    'succeed() { sweep; look; same; trap - EXIT; verdict "$1"; }\n'
)

#: Creates the member's directory, first removing what an earlier run of the same step
#: left, and proves the member can write in it. ``mktemp`` creates it under its final
#: name with its mode, open to its user alone, in one step, and nothing changes a name
#: or a mode later, so another user is kept out of it as out of PBM's own, also under
#: a default ACL.
_FS_MAKE_OWN = (
    'drop "$member"\n'
    'list "$member"\n'
    f'if [ "${{#found[@]}}" -gt 0 ]; then verdict {StepReport.STORAGE_MARKER_EXISTS}; fi\n'
    f'made=$(mktemp -d -- "$marker.d$member.{"X" * _FS_CHECK_DIR_RANDOM}" 2>/dev/null) '
    f"|| verdict {StepReport.STORAGE_DIR_NOT_WRITABLE}\n"
    "own=$made\n"
    f'put_in "$own" || verdict {StepReport.STORAGE_DIR_NOT_WRITABLE}\n'
)

#: Each check step's part, after it sets ``missing``, the word for a directory this
#: process does not find. The writer creates its directory, then the marker: it
#: creates that exclusively and writes the token in the same open, so nothing at its
#: name is ever followed or overwritten; from just before that open until the final
#: look passes, an exit runs ``discard``, which removes a regular file at the marker's
#: name only while it is empty or holds the start of the token and its newline, and a
#: repeat finding its own marker succeeds. A reader proves it can create and remove a
#: file, in the storage directory and in a directory of its own, then looks for the
#: marker and proves the same in the writer's directory; its own stays after a success.
#: The writer's clean-up proves the same in the directory of each member it is given.
#: Each clean-up removes the marker only while it holds the token, and the attempt's
#: directories it may remove.
_FS_CHECK_STEPS: Mapping[BackupStepKind, _FsCheckStep] = {
    BackupStepKind.PBM_FS_CHECK_WRITE: _FsCheckStep(
        body=(
            f"missing={StepReport.STORAGE_DIR_MISSING}\n"
            "enter\n"
            'if only "$member"; then own=$one; fi\n'
            'if ours "$marker" && put_in "$own"; then '
            f"succeed {StepReport.STORAGE_MARKED}; fi\n"
            f'if taken "$marker"; then verdict {StepReport.STORAGE_MARKER_EXISTS}; fi\n'
            f"{_FS_MAKE_OWN}"
            "armed=yes\n"
            f'if printf \'%s\\n\' "${_FS_CONTENT_VAR}" | dd of="$marker" oflag=nofollow '
            "conv=excl,fsync status=none 2>/dev/null; then\n"
            f"  succeed {StepReport.STORAGE_MARKED}\n"
            "fi\n"
            "discard\n"
            f'if taken "$marker"; then verdict {StepReport.STORAGE_MARKER_EXISTS}; fi\n'
            f"verdict {StepReport.STORAGE_DIR_NOT_WRITABLE}\n"
        ),
        success=StepReport.STORAGE_MARKED,
        failures=(
            StepReport.STORAGE_DIR_MISSING,
            StepReport.STORAGE_DIR_NOT_WRITABLE,
            StepReport.STORAGE_MARKER_EXISTS,
        ),
    ),
    BackupStepKind.PBM_FS_CHECK_READ: _FsCheckStep(
        body=(
            f"missing={StepReport.STORAGE_DIR_MISSING}\n"
            "enter\n"
            f"put || verdict {StepReport.STORAGE_DIR_NOT_WRITABLE}\n"
            f"{_FS_MAKE_OWN}"
            "for ((try = 1; ; try++)); do\n"
            f"  seen={StepReport.STORAGE_NOT_SHARED}\n"
            '  if [ -f "$marker" ] && [ ! -L "$marker" ]; then\n'
            '    if c=$(content "$marker"); then\n'
            '      if [ "$c" = "$expected" ] && only 0; then\n'
            '        if put_in "$one"; then '
            f"succeed {StepReport.STORAGE_SHARED}; fi\n"
            '        if put_in "$own"; then '
            f"verdict {StepReport.STORAGE_OWNER_MISMATCH}; fi\n"
            f"        verdict {StepReport.STORAGE_DIR_NOT_WRITABLE}\n"
            "      fi\n"
            "    else\n"
            f"      seen={StepReport.STORAGE_NOT_READABLE}\n"
            "    fi\n"
            "  fi\n"
            f'  if [ "$try" -ge {_FS_CHECK_READ_ATTEMPTS} ]; then verdict "$seen"; fi\n'
            f"  sleep {_FS_CHECK_READ_RETRY_S}\n"
            "done\n"
        ),
        success=StepReport.STORAGE_SHARED,
        failures=(
            StepReport.STORAGE_DIR_MISSING,
            StepReport.STORAGE_DIR_NOT_WRITABLE,
            StepReport.STORAGE_MARKER_EXISTS,
            StepReport.STORAGE_NOT_SHARED,
            StepReport.STORAGE_NOT_READABLE,
            StepReport.STORAGE_OWNER_MISMATCH,
        ),
    ),
    BackupStepKind.PBM_FS_CHECK_CLEANUP: _FsCheckStep(
        body=(
            f"peers=${_FS_PEERS_VAR}\n"
            f"missing={StepReport.STORAGE_CLEANED}\n"
            f'if [ -n "$peers" ]; then missing={StepReport.STORAGE_DIR_MISSING}; fi\n'
            "enter\n"
            'if only "$member"; then own=$one; fi\n'
            "unseen=''\n"
            "barred=''\n"
            "left=''\n"
            "try=1\n"
            "for n in $peers; do\n"
            '  until only "$n"; do\n'
            f'    if [ "$try" -ge {_FS_CHECK_READ_ATTEMPTS} ]; then unseen=yes; break 2; fi\n'
            "    try=$((try + 1))\n"
            f"    sleep {_FS_CHECK_READ_RETRY_S}\n"
            "  done\n"
            '  put_in "$one" || barred=${barred:+$barred,}$n\n'
            "done\n"
            'if [ -n "$barred" ] && ! put_in "$own"; then left=yes; fi\n'
            'if ours "$marker"; then rm -f -- "$marker" 2>/dev/null || true; fi\n'
            'for n in "$member" 0 $peers; do drop "$n"; done\n'
            f'if [ -n "$unseen" ]; then verdict {StepReport.STORAGE_NOT_SHARED}; fi\n'
            'if [ -n "$barred" ] && [ -z "$left" ]; then\n'
            f'  verdict "{StepReport.STORAGE_OWNER_MISMATCH}:$barred"\n'
            "fi\n"
            'for n in "$member" $peers; do\n'
            '  list "$n"\n'
            '  if [ "${#found[@]}" -gt 0 ]; then left=yes; fi\n'
            "done\n"
            'if [ "$member" -eq 0 ] && ours "$marker"; then left=yes; fi\n'
            f'if [ -n "$left" ]; then verdict {StepReport.STORAGE_DIR_NOT_WRITABLE}; fi\n'
            f"succeed {StepReport.STORAGE_CLEANED}\n"
        ),
        success=StepReport.STORAGE_CLEANED,
        failures=(
            StepReport.STORAGE_DIR_MISSING,
            StepReport.STORAGE_DIR_NOT_WRITABLE,
            StepReport.STORAGE_NOT_SHARED,
        ),
    ),
}


def _unit_context() -> str:
    """Return the bash that reads pbm-agent's unit and the ids it runs the agent as.

    :return: Bash that reads the unit's properties in one ``systemctl show`` and sets
        ``pid``, its main process, ``uid``, ``gid`` and ``groups_opt``, the ids and
        supplementary groups systemd gives the agent, resolved through the account
        database as systemd resolves them, and ``mask``, its umask. It reports
        :attr:`StepReport.AGENT_NOT_RUNNING` and stops when the unit is not active
        and running with a main process, and
        :attr:`StepReport.AGENT_CONTEXT_UNSUPPORTED` when ``systemctl`` fails or prints
        no line for one of :data:`_FS_UNIT_PROPERTIES`, a value does not resolve, or
        the unit sets a dynamic user, its own user namespace, a root directory or
        image, ambient capabilities, or, for root, secure bits or a bounding set
        without :data:`_FS_FILE_CAPABILITIES`.
    """
    names = " ".join(_FS_UNIT_PROPERTIES)
    properties = " ".join(f"-p {name}" for name in _FS_UNIT_PROPERTIES)
    root_checks = "".join(
        f'  case " $bounding " in *" {cap} "*) ;; *) unsupported ;; esac\n'
        for cap in _FS_FILE_CAPABILITIES
    )
    return (
        f"not_running() {{ report {StepReport.AGENT_NOT_RUNNING}; exit 1; }}\n"
        f"unsupported() {{ report {StepReport.AGENT_CONTEXT_UNSUPPORTED}; exit 1; }}\n"
        f"unit=$(systemctl show {properties} {AGENT_UNIT} 2>/dev/null) || unsupported\n"
        "state='' sub='' pid='' user='' group='' extra='' mask='' dynamic='' "
        "private='' roots='' ambient='' bounding='' secure='' got=' '\n"
        "while IFS='=' read -r key value; do\n"
        '  got="$got$key "\n'
        "  case $key in\n"
        "    ActiveState) state=$value ;;\n"
        "    SubState) sub=$value ;;\n"
        "    MainPID) pid=$value ;;\n"
        "    User) user=$value ;;\n"
        "    Group) group=$value ;;\n"
        "    SupplementaryGroups) extra=$value ;;\n"
        "    UMask) mask=$value ;;\n"
        "    DynamicUser) dynamic=$value ;;\n"
        "    PrivateUsers) private=$value ;;\n"
        "    RootDirectory | RootImage) roots=$roots$value ;;\n"
        "    AmbientCapabilities) ambient=$value ;;\n"
        "    CapabilityBoundingSet) bounding=$value ;;\n"
        "    SecureBits) secure=$value ;;\n"
        "  esac\n"
        'done <<<"$unit"\n'
        f"for key in {names}; do\n"
        '  case $got in *" $key "*) ;; *) unsupported ;; esac\n'
        "done\n"
        'if [ "$state" != active ] || [ "$sub" != running ]; then not_running; fi\n'
        "case $pid in '' | 0 | *[!0-9]*) not_running ;; esac\n"
        "case $dynamic in '' | no) ;; *) unsupported ;; esac\n"
        "case $private in '' | no) ;; *) unsupported ;; esac\n"
        'if [ -n "${roots//[[:space:]]/}" ] || [ -n "${ambient//[[:space:]]/}" ]; then\n'
        "  unsupported\n"
        "fi\n"
        "case $mask in [0-7][0-7][0-7][0-7]) ;; *) unsupported ;; esac\n"
        'account=$(getent passwd -- "${user:-0}") || unsupported\n'
        'IFS=: read -r name _ uid own_gid _ <<<"$account"\n'
        "case $uid in '' | *[!0-9]*) unsupported ;; esac\n"
        "case $own_gid in '' | *[!0-9]*) unsupported ;; esac\n"
        "gid=$own_gid\n"
        'if [ -n "$group" ]; then\n'
        '  entry=$(getent group -- "$group") || unsupported\n'
        '  IFS=: read -r _ _ gid _ <<<"$entry"\n'
        "fi\n"
        "case $gid in '' | *[!0-9]*) unsupported ;; esac\n"
        "gids=()\n"
        'if [ -n "$user" ] && [ "$gid" -ne 0 ]; then\n'
        '  listed=$(id -G -- "$name") || unsupported\n'
        '  read -r -a member <<<"$listed"\n'
        '  gids=("$gid")\n'
        '  for g in "${member[@]}"; do\n'
        '    if [ "$g" != "$own_gid" ]; then gids+=("$g"); fi\n'
        "  done\n"
        '  if [ "$gid" != "$own_gid" ]; then\n'
        '    entry=$(getent group -- "$own_gid") || unsupported\n'
        '    IFS=: read -r _ _ _ members <<<"$entry"\n'
        '    case ,$members, in *,"$name",*) gids+=("$own_gid") ;; esac\n'
        "  fi\n"
        "fi\n"
        'read -r -a supplementary <<<"$extra"\n'
        'for g in "${supplementary[@]}"; do\n'
        '  entry=$(getent group -- "$g") || unsupported\n'
        '  IFS=: read -r _ _ n _ <<<"$entry"\n'
        '  gids+=("$n")\n'
        "done\n"
        "unique=()\n"
        'for g in "${gids[@]}"; do\n'
        "  case $g in '' | *[!0-9]*) unsupported ;; esac\n"
        '  case " ${unique[*]} " in *" $g "*) ;; *) unique+=("$g") ;; esac\n'
        "done\n"
        'if [ "$uid" -eq 0 ]; then\n'
        "  case $secure in '' | 0) ;; *) unsupported ;; esac\n"
        f"{root_checks}"
        "fi\n"
        "groups_opt=--clear-groups\n"
        'if [ "${#unique[@]}" -gt 0 ]; then\n'
        "  groups_opt=--groups=$(IFS=,; printf '%s' \"${unique[*]}\")\n"
        "fi\n"
    )


def build_fs_check_script(
    *,
    nonce: str,
    step_kind: BackupStepKind,
    storage_path: str,
    check_id: str,
    token: str,
    member_no: int,
    peers: Sequence[int],
    timeout_s: int,
) -> str:
    """Render one shared-directory check step's body.

    Reads pbm-agent's unit (:func:`_unit_context`), then runs the step's part
    (:data:`_FS_CHECK_STEPS`) in one ``bash`` in the step's own mount namespace:
    ``setpriv`` drops to the unit's ids with no new privileges, from an empty
    environment holding :data:`_FS_CHECK_PATH`, the C locale, the directory, the
    marker's name, the token, the unit's umask, its main process and the members'
    numbers, with stdin from ``/dev/null`` and stderr discarded, and ``timeout`` stops
    it :data:`_FS_CHECK_REPORT_MARGIN_S` seconds before the step's own limit. The body
    reads at most :data:`_FS_VERDICT_READ_MAX` bytes of what the process prints and
    reports the one word it printed, with its member numbers, when the process
    succeeded, the word is one of the step's or :data:`_FS_CHECK_REFUSALS` and the
    unit's main process is still the one it read. It reports
    :attr:`StepReport.STORAGE_CHECK_TIMED_OUT` for a process ``timeout`` stopped, and
    :attr:`StepReport.STORAGE_CHECK_FAILED` otherwise.

    :param nonce: The dispatch's nonce.
    :param step_kind: Which check step to render.
    :param storage_path: The storage directory, absolute, without NUL, CR or LF and
        without a ``.`` or ``..`` part.
    :param check_id: The check attempt's id, 32 lower-case hex digits.
    :param token: The check attempt's token, 32 lower-case hex digits.
    :param member_no: The member's number in the attempt, ``0`` for the writer.
    :param peers: The numbers of the members whose directories the writer's clean-up
        proves; empty for every other step.
    :param timeout_s: The step's own limit, in seconds.
    :return: The body.
    :raises KeyError: When ``step_kind`` is not a check step.
    """
    step = _FS_CHECK_STEPS[step_kind]
    encoded = base64.b64encode(storage_path.encode()).decode("ascii")
    failures = " | ".join(
        (*step.failures, *_FS_CHECK_REFUSALS, StepReport.STORAGE_CHECK_TIMED_OUT)
    )
    number = "[1-9][0-9]?"
    barred = (
        f"  {StepReport.STORAGE_OWNER_MISMATCH}:*)\n"
        f"    if [[ ${{verdict#*:}} =~ ^{number}(,{number})*$ ]]; then "
        'report "$verdict"; '
        f"else report {StepReport.STORAGE_CHECK_FAILED}; fi\n"
        "    exit 1\n"
        "    ;;\n"
        if peers
        else ""
    )
    return (
        f"{_preamble(nonce)}"
        "TMPDIR=$work\n"
        f"{_unit_context()}"
        f"dir=$(printf '%s' '{encoded}' | base64 -d)\n"
        "IFS= read -r -d '' check <<'OM_FS_CHECK' || true\n"
        f"{_FS_CHECK_HEAD}{step.body}"
        "OM_FS_CHECK\n"
        f"verdict=$(env -i PATH={_FS_CHECK_PATH} LC_ALL=C "
        f'{_FS_DIR_VAR}="$dir" {_FS_NAME_VAR}={_FS_CHECK_PREFIX}{check_id} '
        f'{_FS_CONTENT_VAR}={token} {_FS_UMASK_VAR}="$mask" {_FS_PID_VAR}="$pid" '
        f"{_FS_MEMBER_VAR}={member_no} {_FS_PEERS_VAR}='{' '.join(map(str, peers))}' "
        'setpriv --no-new-privs --reuid="$uid" --regid="$gid" "$groups_opt" '
        f"-- timeout --kill-after={_FS_CHECK_KILL_AFTER_S} "
        f"{timeout_s - _FS_CHECK_REPORT_MARGIN_S} "
        'bash -c "$check" </dev/null 2>/dev/null '
        f"| head -c {_FS_VERDICT_READ_MAX}) || case $? in\n"
        f"  {_TIMEOUT_EXITS}) verdict={StepReport.STORAGE_CHECK_TIMED_OUT} ;;\n"
        "  *) verdict= ;;\n"
        "esac\n"
        f"now=$(systemctl show -p MainPID --value {AGENT_UNIT} 2>/dev/null) || now=\n"
        'if [ "$now" != "$pid" ]; then verdict=; fi\n'
        "case $verdict in\n"
        f"  {step.success}) report {step.success} ;;\n"
        f'  {failures}) report "$verdict"; exit 1 ;;\n'
        f"{barred}"
        f"  *) report {StepReport.STORAGE_CHECK_FAILED}; exit 1 ;;\n"
        "esac\n"
    )
