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

"""Install Percona Server for MongoDB from Percona's official OS packages.

First (and, for now, only) implementation of
:class:`~app.extensions.apps.om_bootstrap.strategy.InstallStrategy` — Ubuntu and Rocky
Linux only, matching the phase-1 OS scope. ``DockerInstallStrategy`` and
``PodmanInstallStrategy`` are future siblings of this module, implementing the same
protocol.

Every per-host step here is package-manager-specific (``apt`` vs. ``dnf``), which
is exactly what the strategy boundary is for: :meth:`PackagesInstallStrategy.plan_steps`
returns the same step *names* regardless of OS, so the stepper never branches on
OS — only :meth:`PackagesInstallStrategy.build_step` does, once, per step.

Data path, log path, port and bind IP all come from :class:`BootstrapSpec`.
Per-member election settings (priority, votes, hidden, delayed) come from
``spec.member_configs``. TLS is still future scope, same as encryption at rest
(``security.enableEncryption``/``encryptionKeyFile``) — ``_mongod_config``
below writes only ``security.authorization``/``keyFile`` (intra-cluster auth),
never an encryption block, so a run today gets neither.

Rollback never touches a MongoDB this run did not install: ``pre_check`` refuses a host
that already has one (:data:`CONFIG_PATH`, :data:`KEY_FILE_PATH`, a non-empty
``spec.data_path``, or ``mongod`` on ``PATH`` or in :data:`EXTRA_MONGOD_DIRS`),
``configure_repository`` then records the host's state in :data:`RUN_RECORD_PATH` and
writes this run's id to :data:`OWNERSHIP_MARKER_PATH` before changing anything, and
every rollback step is a no-op on a host whose marker does not hold this run's id. The
run's package installs first add to that record what they will install. The rollback
steps that purge packages, remove directories and accounts, and restore repository files
read that record, so what the host already had stays, and so does a package installed by
other means while the run was under way, unless the run planned it too or, on Rocky, it
is a signing key. The marker outlives a successful run, so a later run that fails
``pre_check`` on the same host and rolls back leaves the earlier run's MongoDB intact.
"""

import base64
import json
import posixpath
import shlex
from collections.abc import Mapping
from enum import StrEnum

from app.extensions.apps.om_bootstrap.releases import (
    major_minor,
    ReleaseMatch,
    supported_operating_system,
)
from app.extensions.apps.om_bootstrap.strategy import (
    BootstrapSpec,
    CREATE_ADMIN_USER_STEP,
    HostBootstrapState,
    MemberConfig,
    OperatingSystem,
    StepAction,
    StepStatus,
)

#: The step that only inspects the host, so a retry fails the same way.
PRE_CHECK = "pre_check"
#: The first step that changes what rollback undoes; see ``has_anything_to_roll_back``.
CONFIGURE_REPOSITORY = "configure_repository"
#: The step that installs PSMDB's packages.
INSTALL_PACKAGE = "install_package"

#: Where every step here reads or writes the shared keyFile — planted by the
#: ``distribute_keyfile`` step, ahead of ``configure_mongod``. Fixed, not a
#: :class:`BootstrapSpec` field — keyFile *content* is per-run, but where it
#: lands on disk isn't something the Configure step exposes.
KEY_FILE_PATH = "/etc/mongod.key"

#: Where the packaged mongod's own config file lives on both supported OSes.
#: Fixed for the same reason as :data:`KEY_FILE_PATH`.
CONFIG_PATH = "/etc/mongod.conf"

#: Written by ``configure_repository``, holding the run's id, once ``pre_check``
#: has proven the host had no MongoDB of its own. Every rollback step first checks
#: that it holds its own run's id, so rolling back a host this run never
#: installed on removes nothing; ``remove_data``, the last rollback step,
#: deletes it.
OWNERSHIP_MARKER_PATH = "/etc/mongod.om-bootstrap"

#: Where ``configure_repository`` records the host's state before the run changes
#: it (see :func:`_record_and_claim`), and where mongosh keeps its home during the
#: run (see :func:`_mongosh_command`); ``remove_data`` deletes it before the marker.
RUN_RECORD_PATH = "/var/lib/om-bootstrap"


class _RecordEntry(StrEnum):
    """Name the entries of :data:`RUN_RECORD_PATH`; :func:`_record_and_claim` says what the others hold."""

    CREATED = "created"
    PACKAGES = "packages"
    CONFIG_FILES = "config-files"
    PLANNED = "planned"
    REPOSITORIES = "repositories"
    MONGOD_GROUP = "mongod-group"
    DATA_DIRECTORY = "data-directory"
    PARENTS = "parents"
    #: Written by ``install_package`` once it found the data path empty, before it installs.
    INSTALL_STARTED = "install-started"
    #: The home :func:`_mongosh_command` gives every mongosh call.
    MONGOSH_HOME = "mongosh-home"


#: Prints the current directory's resolved path, then its device and inode, so another
#: volume mounted at the same path since the claim does not match.
_DIRECTORY_IDENTITY = "pwd -P && stat -c '%d:%i' ."

#: Prints, given a path, the device and inode of what it leads to, links followed.
_IDENTITY = "stat -L -c %d:%i --"

#: Keeps ``apt-get remove`` from also removing every package apt reports unused, which
#: a host's own ``APT::Get::AutomaticRemove`` would otherwise ask for.
_APT_REMOVE = "apt-get remove -y --purge -o APT::Get::AutomaticRemove=false"

#: Where ``configure_repository`` installs ``percona-release`` from on Rocky.
PERCONA_RELEASE_RPM_URL = (
    "https://repo.percona.com/yum/percona-release-latest.noarch.rpm"
)

#: Where ``percona-release`` writes its repository files, named ``percona*``.
PERCONA_REPOSITORY_DIRS = {
    OperatingSystem.UBUNTU: "/etc/apt/sources.list.d",
    OperatingSystem.ROCKY: "/etc/yum.repos.d",
}

#: Where the packaged ``mongod.service`` writes mongod's stdout and stderr, as
#: ``STDOUT``/``STDERR`` in ``/etc/default/mongod`` (Ubuntu) and
#: ``/etc/sysconfig/mongod`` (Rocky) set it, whatever ``spec.log_path`` says.
SERVICE_OUTPUT_DIRS = {
    OperatingSystem.UBUNTU: "/var/log/mongodb",
    OperatingSystem.ROCKY: "/var/log/mongo",
}

#: The packages ``percona-server-mongodb`` pulls in, as an awk regex over package
#: names. apt's unused list can hold anything orphaned on the host, so a rollback
#: with no record of the host's packages purges only the PSMDB packages in it.
_PSMDB_PACKAGES_ERE = "^percona-(server-mongodb-|mongodb-mongosh$|telemetry-agent$)"

#: Lists every package dpkg knows by status, name and the name dpkg qualifies by
#: architecture, including one an interrupted install left unpacked, unseen by apt.
_DPKG_PACKAGES = (
    "dpkg-query -W -f '${db:Status-Abbrev} ${Package} ${binary:Package}\\n'"
)

#: Matches, as an awk pattern, a line of :data:`_DPKG_PACKAGES` for a package installed
#: even in part, rather than not installed or reduced to its configuration files.
_DPKG_INSTALLED = "$1 ~ /^.[^nc]/"

#: Matches, as an awk pattern, a line of :data:`_DPKG_PACKAGES` for a package reduced to
#: its configuration files, as a purge stopped part-way leaves one.
_DPKG_CONFIG_FILES = "$1 ~ /^.c/"

#: Names an rpm, as an ``rpm --qf`` format, ``name-version-release.arch`` so parallel
#: versions differ, and an archless key ``name-version-release``.
_RPM_NAME = "%{NAME}-%{VERSION}-%{RELEASE}%|ARCH?{.%{ARCH}}|\\n"

#: Lists every installed rpm, by :data:`_RPM_NAME`.
_RPM_PACKAGES = f"rpm -qa --qf '{_RPM_NAME}'"

#: Prints, as an awk program reading ``planned`` then a dnf plan, each package to install,
#: or to upgrade under a name.arch ``planned`` lists, named as :data:`_RPM_PACKAGES` does.
_DNF_PLAN_AWK = r"""
FILENAME == planned {
  arch = $0; sub(/.*\./, "", arch); key = $0; sub(/\.[^.]*$/, "", key)
  sub(/-[^-]*-[^-]*$/, "", key); ours[key "." arch]; next
}
/^(Installing( dependencies| weak dependencies)?|Upgrading):$/ { on = 1; up = $1 == "Upgrading:"; next }
/^[^ ]/ { on = 0 }
!on || NF == 0 || $1 == "replacing" { next }
NF == 1 { name = $1; next }
name == "" { name = $1; $1 = ""; $0 = $0 }
!up || ((name "." $1) in ours) { v = $2; sub(/^[0-9]+:/, "", v); print name "-" v "." $1 }
{ name = "" }
"""

#: Prints, as an awk program, each capability a requirement ``rpm -e --test`` reports
#: names, every operand of a rich one such as ``(a or b)``, without operators or versions.
_RPM_CAPABILITIES_AWK = r"""
{
  for (i = 1; i <= NF; i++) {
    c = $i; sub(/^\(+/, "", c)
    while (c ~ /\)$/ && gsub(/\)/, ")", c) > gsub(/\(/, "(", c)) sub(/\)$/, "", c)
    if (c !~ /^(and|or|if|else|with|without|unless|[<>=]+)$/ && $(i - 1) !~ /^[<>=]+$/)
      print c
  }
}
"""

#: Where apt downloads the .debs ``install_package`` installs, in place of its
#: shared cache, so that exactly what this install fetched can be deleted.
APT_DOWNLOAD_PATH = "/var/cache/om-bootstrap"

#: Matches the packaged ``mongod.service``'s own ``PIDFile=`` on both supported
#: OSes. PSMDB 7.0's unit is ``Type=forking``, so this has to agree with it
#: exactly — see :meth:`PackagesInstallStrategy._configure_mongod`. 8.0's unit has
#: no ``PIDFile=`` and runs mongod in the foreground, so it is inert there. Fixed
#: for the same reason as :data:`KEY_FILE_PATH`.
PID_FILE_PATH = "/var/run/mongod.pid"

#: Where ``pre_check`` looks for an existing ``mongod`` besides ``PATH``. Steps run
#: under ``sudo``, whose ``secure_path`` (``/sbin:/bin:/usr/sbin:/usr/bin`` on both
#: supported OSes) leaves out where a tarball install usually lands, so
#: ``command -v`` alone passes a host with ``/usr/local/bin/mongod`` and an install
#: would put a second ``mongod`` beside it. Shell glob patterns: ``*`` is expanded
#: on the host, everything else is matched literally.
EXTRA_MONGOD_DIRS = ("/usr/local/bin", "/opt/*/bin")

#: Where ``pre_check`` reads the node's distribution and release from.
OS_RELEASE_PATH = "/etc/os-release"

#: Where ``remove_data`` reads the mount points it must not remove anything from.
MOUNTINFO_PATH = "/proc/self/mountinfo"

#: Exits 0, as an awk program over :data:`MOUNTINFO_PATH`, when a mount point lies below
#: the path ``ENVIRON["d"]`` names, or is it when ``ENVIRON["on"]`` is set.
_MOUNTED_AWK = r"""
{
  m = $5; t = ""
  while (match(m, /\\[0-7][0-7][0-7]/)) {
    c = substr(m, RSTART + 1, 1) * 64 + substr(m, RSTART + 2, 1) * 8 + substr(m, RSTART + 3, 1)
    t = t substr(m, 1, RSTART - 1) sprintf("%c", c); m = substr(m, RSTART + 4)
  }
  t = t m
  if (index(t, ENVIRON["d"] "/") == 1 || (t == ENVIRON["d"] && ENVIRON["on"] != "")) found = 1
}
END { exit !found }
"""

#: The ``tr -d`` argument stripping the quotes ``/etc/os-release`` may put around a value.
_QUOTES = shlex.quote("\"'")

#: How many lines of ``mongod``'s journal :func:`_mongod_diagnostics` prints.
JOURNAL_TAIL_LINES = 5

#: The awk program :func:`_mongod_diagnostics` reads ``mongod``'s JSON log with.
#: Each line becomes ``msg: error``, cut to 200 characters, and the last three
#: with severity ``E`` or ``F`` are printed, or the last three lines when none has.
#: ``error`` is the line's ``errmsg`` string field, else its ``error``, else its
#: ``reason``, which is where mongod says ``Address already in use`` or
#: ``DBPathInUse``; a line without ``msg`` is only cut. POSIX awk, so mawk on
#: Ubuntu and gawk on Rocky run it alike.
_MONGOD_LOG_AWK = r"""
function field(line, key,   at) {
  at = index(line, "\"" key "\":\"")
  if (!at) return ""
  line = substr(line, at + length(key) + 4)
  match(line, /^([^"\\]|\\.)*/)
  return substr(line, 1, RLENGTH)
}
function brief(line,   msg, why) {
  msg = field(line, "msg")
  if (msg == "") return substr(line, 1, 200)
  why = field(line, "errmsg")
  if (why == "") why = field(line, "error")
  if (why == "") why = field(line, "reason")
  if (why != "") msg = msg ": " why
  return substr(msg, 1, 200)
}
{ seen[NR] = brief($0) }
/"s":"[EF]"/ { errors[++n] = seen[NR] }
END {
  if (n) { for (i = (n > 3 ? n - 2 : 1); i <= n; i++) print errors[i] }
  else { for (i = (NR > 3 ? NR - 2 : 1); i <= NR; i++) print seen[i] }
}
"""

#: How long a step waits for a (re)started mongod to answer, in seconds.
#: ``systemctl restart`` returning does not mean it does: PSMDB 8.0's unit sets
#: ``MONGODB_CONFIG_OVERRIDE_NOFORK=1`` and has no ``Type=``, so it is ``simple``
#: and returns as soon as the process starts, about two seconds before mongod
#: listens.
MONGOD_READY_WAIT_S = 60

#: How long one readiness ping may run, in seconds. mongosh's socket timeout
#: defaults to none, so a mongod that accepts the connection but stalls on the
#: command would otherwise hold the ping until the step's own timeout kills it.
MONGOD_PING_TIMEOUT_S = 10

#: How long ``enable_auth`` allows for writing the config and ``systemctl restart
#: mongod``, in seconds, on top of the readiness wait that follows them.
MONGOD_RESTART_ALLOWANCE_S = 60

#: Minimum free space at ``spec.data_path`` ``pre_check`` requires, in bytes.
#: 5 GiB — generous for phase-1's single-member/three-member replica sets, not a
#: sized-for-production figure.
MIN_DATA_DISK_BYTES = 5 * 1024 * 1024 * 1024

#: Bytes in a GiB, the unit ``pre_check`` reports free space in.
GIB = 1024 * 1024 * 1024

#: Roles PMM's ``mongodb_exporter`` needs, granted to the user
#: ``create_pmm_monitoring_user`` creates — ``clusterMonitor`` for replication/
#: server-status metrics, ``read`` on ``local`` for oplog metrics. The same
#: minimum PMM's own client-side setup docs grant a manually-created monitoring
#: user.
PMM_MONITORING_USER_ROLES = [
    {"role": "clusterMonitor", "db": "admin"},
    {"role": "read", "db": "local"},
]

#: Roles granted to the customer's own administrator, which ``create_admin_user``
#: creates when the run asks for one.
ADMIN_USER_ROLES = [{"role": "root", "db": "admin"}]

#: How long ``create_pmm_monitoring_user``'s driver waits for a primary to exist
#: before giving up, in milliseconds.
#:
#: This is a wait for an *election*, not for a network round trip. ``rs.initiate``
#: returns as soon as the config is accepted, and the first election follows it by
#: whatever ``electionTimeoutMillis`` and the members' own timers work out to -
#: measured at 11s on a three-member set on a real deployment, against a 10s
#: default election timeout. 30s leaves room for a member that is slow to answer
#: its first heartbeat without waiting so long that a genuinely broken set holds
#: the step past its own dispatch timeout.
PRIMARY_SELECTION_TIMEOUT_MS = 30_000

#: Where ``mongosh --port`` connects. Every local mongosh call here relies on it,
#: so ``bindIp`` always has to reach it.
LOOPBACK_ADDRESS = "127.0.0.1"

#: ``bindIp`` entries that already reach :data:`LOOPBACK_ADDRESS`. The wildcards
#: must never get it added: beside ``127.0.0.1``, mongod refuses to start with
#: ``0.0.0.0`` (``Address already in use``) and listens on loopback alone with ``*``.
_REACHES_LOOPBACK = frozenset({"0.0.0.0", "*", LOOPBACK_ADDRESS, "localhost"})  # noqa: S104 # nosec B104


def _psmdb_channel(mongodb_version: str) -> str:
    """Turn ``"8.0"`` (or ``"8.0.4"``) into the channel name ``"psmdb-80"``.

    Uses only the first two dot-separated components: PMM's own
    ``TriggerHostBootstrapRequest.mongodb_version`` field docs a full patch
    version as a valid example (``"7.0.8"``) and pmm-managed passes it through
    unchanged (``managed/services/om/inventory.go``), so this has to accept
    one: naively stripping every dot from ``"7.0.14"`` produced the
    nonexistent channel ``"psmdb-7014"`` instead of ``"psmdb-70"`` (confirmed
    against a live ``percona-release enable``: "Specified repository does not
    exist"). PSMDB does not ship parallel repos per patch version, matching
    the request field's own "only the major version selects the install
    source" comment.

    :param mongodb_version: A dotted version, major.minor (``"8.0"``) or
        major.minor.patch (``"8.0.4"``).
    :return: The channel name ``percona-release setup`` expects.
    """
    return f"psmdb-{major_minor(mongodb_version).replace('.', '')}"


def _shell_step(body: str, *, timeout_s: int = 30) -> StepAction:
    """Build a ``StepAction`` running ``body`` through ``sh -c``.

    :param body: The shell script to run on the host.
    :param timeout_s: How long the step may run, in seconds.
    :return: The step action.
    """
    return StepAction(command=["sh", "-c", body], timeout_s=timeout_s)


def _yaml_str(value: str) -> str:
    """Render ``value`` as a quoted YAML scalar.

    YAML types a bare scalar by its content: ``#...`` is a comment, ``null`` is
    null, ``[a,b]`` a sequence, ``*x`` an alias, ``0x10`` an integer. An operator
    naming a path or an address containing any of those would get a config mongod
    misreads or refuses, with nothing saying why. ``json.dumps`` gives a
    double-quoted scalar with the escaping YAML expects, since JSON string syntax is
    a subset of YAML's, and it escapes control characters, so no value can add a
    line to the file.

    :param value: The string to emit.
    :return: ``value`` double-quoted and escaped, so YAML reads it as a string
        whatever its content.
    """
    return json.dumps(value)


def _with_loopback(bind_ip: str) -> str:
    """Add :data:`LOOPBACK_ADDRESS` to a ``bindIp`` value that does not reach it.

    :param bind_ip: A comma-separated ``bindIp`` value.
    :return: ``bind_ip`` with :data:`LOOPBACK_ADDRESS` in front, unless it already
        reaches it.
    """
    if _REACHES_LOOPBACK.intersection(bind_ip.lower().split(",")):
        return bind_ip
    return f"{LOOPBACK_ADDRESS},{bind_ip}"


def _glob_word(pattern: str) -> str:
    """Quote a path pattern for the shell, leaving its ``*`` wildcards live.

    :param pattern: A path that may contain ``*``.
    :return: The pattern as one shell word: every literal part quoted, every ``*``
        left for the shell to expand.
    """
    return "*".join(shlex.quote(part) if part else "" for part in pattern.split("*"))


def _existing_mongod_check() -> str:
    """Build the ``pre_check`` lines refusing a host that already has a ``mongod``.

    ``command -v`` finds one on ``PATH``; :data:`EXTRA_MONGOD_DIRS` covers where a
    tarball install lands outside ``sudo``'s ``secure_path``. The message names
    where it was found, so the operator knows which install to look at. A pattern
    that matches nothing stays a literal word, and the ``-x`` test rejects it.

    :return: The shell lines.
    """
    candidates = " ".join(
        _glob_word(posixpath.join(directory, "mongod"))
        for directory in EXTRA_MONGOD_DIRS
    )
    return "\n".join(
        [
            f'for m in "$(command -v mongod 2>/dev/null || true)" {candidates}; do',
            '  if [ -n "$m" ] && [ -x "$m" ]; then',
            '    echo "pre_check: mongod is already installed at $m" >&2; exit 1',
            "  fi",
            "done",
        ]
    )


def _os_release_check(spec: BootstrapSpec) -> str:
    """Build the ``pre_check`` lines refusing a release not supported for the version.

    PMM checks the release its last scan reported, but the node may have been
    upgraded since, and Percona's repositories still serve builds for releases
    Percona no longer supports, so a later step would not fail.

    :param spec: The host's bootstrap spec; its OS and MongoDB version are read.
    :return: The shell lines.
    """
    supported = supported_operating_system(spec.os)
    version = major_minor(spec.mongodb_version)
    releases = supported.releases_for(version)
    wanted = (
        f"MongoDB {version} is supported on {supported.name} {', '.join(releases)}"
        if releases
        else f"MongoDB {version} is not supported on {supported.name}"
    )
    path = shlex.quote(OS_RELEASE_PATH)
    release = (
        "$version_id"
        if supported.release_match is ReleaseMatch.EXACT
        else "${version_id%%.*}"
    )
    lines = [
        f"if [ ! -r {path} ]; then",
        f'  echo "pre_check: "{path}" is missing, so the OS release is unknown" >&2',
        "  exit 1",
        "fi",
    ]
    for variable, key in (
        ("os_id", "ID"),
        ("version_id", "VERSION_ID"),
        ("os_name", "PRETTY_NAME"),
    ):
        lines.append(
            f"{variable}=$(sed -n 's/^{key}=//p' {path} | head -n 1 | tr -d {_QUOTES})"
        )
    lines.append(f'case "$os_id {release}" in')
    if releases:
        patterns = "|".join(shlex.quote(f"{spec.os.value} {r}") for r in releases)
        lines.append(f"  {patterns}) ;;")
    lines += [
        "  *)",
        (
            f"    echo {shlex.quote(f'pre_check: {wanted}; this node runs ')}"
            '"${os_name:-$os_id $version_id}" >&2'
        ),
        "    exit 1;;",
        "esac",
    ]
    return "\n".join(lines)


#: Turns one line of ``ss -p`` output into ``pid N, NAME`` for the first process
#: it lists, e.g. ``users:(("mongod",pid=812,fd=11))`` into ``pid 812, mongod``.
_SS_HOLDER_SED = r's/.*users:(("\([^"]*\)",pid=\([0-9]*\).*/pid \2, \1/p'


def _port_free_check(port: int) -> str:
    """Build the ``pre_check`` lines refusing a port something already listens on.

    A taken port otherwise surfaces only at ``start_service``, after the package
    is installed, where systemd's account of it is "see journalctl" and the real
    reason, ``Address already in use``, stays in mongod's own log on the node.

    ``ss`` first, with ``-p`` so the message names the process holding the port
    (``pre_check`` runs as root, so every process is visible). A host without
    ``ss``, or whose ``ss`` refuses the arguments, falls back to the kernel's own
    tables, ``/proc/net/tcp`` and ``tcp6``, where the port is the hex after the
    local address's colon and state ``0A`` is ``LISTEN``; the holder is then the
    process with a descriptor on that socket's inode, when ``find`` can see one,
    named by its pid and by its command while that can still be read. Either way
    a listener on any address counts: one that overlaps ``bindIp`` at all still
    fails mongod's start.

    :param port: The port the new ``mongod`` will listen on.
    :return: The shell lines.
    """
    return "\n".join(
        [
            f"port={port}",
            "held=''",
            (
                "if command -v ss >/dev/null 2>&1 &&"
                ' listeners=$(ss -Hltnp "sport = :$port" 2>/dev/null); then'
            ),
            '  if [ -n "$listeners" ]; then',
            (
                f"    held=$(printf '%s\\n' \"$listeners\" | sed -n '{_SS_HOLDER_SED}'"
                " | head -n 1)"
            ),
            '    [ -n "$held" ] || held="held by an unknown process"',
            "  fi",
            "else",
            "  hex=$(printf '%04X' \"$port\")",
            "  for table in /proc/net/tcp /proc/net/tcp6; do",
            '    [ -r "$table" ] || continue',
            (
                '    inode=$(awk -v p=":$hex"'
                ' \'$2 ~ (p "$") && $4 == "0A" { print $10; exit }\' "$table")'
            ),
            '    [ -n "$inode" ] || continue',
            (
                "    fd=$(find /proc/[0-9]*/fd -maxdepth 1"
                ' -lname "socket:\\[$inode\\]" 2>/dev/null | head -n 1)'
            ),
            "    pid=${fd#/proc/}; pid=${pid%%/*}",
            '    if [ -n "$pid" ]; then',
            '      comm=$(cat "/proc/$pid/comm" 2>/dev/null || true)',
            '      held="pid $pid${comm:+, $comm}"',
            "    else",
            '      held="held by an unknown process"',
            "    fi",
            "    break",
            "  done",
            "fi",
            'if [ -n "$held" ]; then',
            '  echo "pre_check: port $port is already in use ($held)" >&2; exit 1',
            "fi",
        ]
    )


#: How long one member name may take to resolve before ``pre_check`` counts it as
#: unresolved, so slow lookups cannot run the step out of time before it says which.
NAME_RESOLUTION_TIMEOUT_S = 5


def _member_names_check(host: str, hosts: list[str]) -> str:
    """Build the ``pre_check`` lines refusing a host that cannot resolve every member.

    ``rs_initiate`` names each member by its host name, so a name one member cannot
    resolve otherwise fails the run only after every host is installed, and rolls
    them all back. A name counts as resolved only to an IPv4 address, since the
    generated ``mongod.conf`` never sets ``net.ipv6``. Every unresolved name is
    reported, not just the first, and each lookup is cut off after
    :data:`NAME_RESOLUTION_TIMEOUT_S`.

    :param host: The host the check runs on, named in the message.
    :param hosts: Every member's name, this host's own included.
    :return: The shell lines.
    """
    prefix = f"pre_check: {host} cannot resolve"
    return "\n".join(
        [
            "unresolved=''",
            f"for name in {shlex.join(hosts)}; do",
            (
                f'  timeout {NAME_RESOLUTION_TIMEOUT_S} getent ahostsv4 "$name"'
                ' >/dev/null || unresolved="$unresolved $name"'
            ),
            "done",
            'if [ -n "$unresolved" ]; then',
            (
                f'  echo {shlex.quote(prefix)}"$unresolved, the names replica set '
                'members use for each other; add them to DNS or /etc/hosts" >&2'
            ),
            "  exit 1",
            "fi",
        ]
    )


def _mongod_diagnostics(spec: BootstrapSpec) -> str:
    """Build a shell function printing why ``mongod`` did not come up, to stderr.

    A failed ``systemctl restart`` says only "see journalctl", and a failed
    ``ping`` only that nothing answered; the reason (``Address already in use``, a
    data directory it cannot lock) stays on the node unless the step prints it.
    Only stderr leaves the node, and only its last
    :data:`~app.extensions.apps.shared.om.task_failure.MAX_ERROR_DETAIL`
    characters reach the step's detail, so the output is kept short and the most
    specific part goes last: the unit's last :data:`JOURNAL_TAIL_LINES` journal
    messages, without their timestamp and host, then the end of mongod's own log
    as :data:`_MONGOD_LOG_AWK` shortens it - its last error and fatal entries,
    each down to its message and error, or its last lines when it has none.

    No part can fail the step: it is already failing, and the exit code that says
    so is the command's, not this function's.

    :param spec: The host's bootstrap spec; its log path is read.
    :return: The shell function definition, called ``om_mongod_why``.
    """
    log = shlex.quote(spec.log_path)
    return "\n".join(
        [
            "om_mongod_why() {",
            '  echo "mongod did not come up; its journal and log say:" >&2',
            "  if command -v journalctl >/dev/null 2>&1; then",
            (
                "    journalctl -u mongod --no-pager -o cat"
                f" -n {JOURNAL_TAIL_LINES} >&2 || true"
            ),
            "  fi",
            f"  if [ -r {log} ]; then",
            f"    tail -n 200 {log} | awk {shlex.quote(_MONGOD_LOG_AWK)} >&2 || true",
            "  fi",
            "}",
        ]
    )


def _run_or_explain(command: str) -> str:
    """Run ``command``, and if it fails, say why mongod is down before exiting.

    The command's own exit code is kept, so a step's failure still means what it
    did; only the diagnostics are added in front of it.

    :param command: One shell command.
    :return: The shell lines, which call ``om_mongod_why`` from
        :func:`_mongod_diagnostics`.
    """
    return "\n".join(
        [
            "rc=0",
            f"{command} || rc=$?",
            'if [ "$rc" -ne 0 ]; then om_mongod_why; exit "$rc"; fi',
        ]
    )


def _mongod_config(spec: BootstrapSpec, host: str, *, with_auth: bool) -> str:
    """Render ``mongod.conf``'s contents, with or without the security block.

    Shared by :meth:`PackagesInstallStrategy._configure_mongod` (``with_auth=False``,
    always — see its own docstring for why) and
    :meth:`PackagesInstallStrategy._enable_auth` (``with_auth=True``, turning it
    on afterward): every other setting is identical between the two, so this is
    the one place that has to stay in sync rather than two configs drifting
    apart under maintenance.

    :param spec: The host's bootstrap spec.
    :param host: The host this config is for, which decides its ``bindIp``: a
        member may name its own, and the run-level value applies to the rest.
    :param with_auth: Whether to include ``security.authorization``/``keyFile``.
    :return: The full config file contents, including a trailing newline on the
        last section.
    """
    security = (
        f"security:\n  authorization: enabled\n  keyFile: {KEY_FILE_PATH}\n"
        if with_auth
        else ""
    )
    member = spec.member_configs.get(host)
    bind_ip = _with_loopback((member.bind_ip if member else None) or spec.bind_ip)
    return (
        f"net:\n  bindIp: {_yaml_str(bind_ip)}\n  port: {spec.port}\n"
        f"storage:\n  dbPath: {_yaml_str(spec.data_path)}\n"
        f"{security}"
        f"replication:\n  replSetName: {_yaml_str(spec.replica_set_name)}\n"
        f"processManagement:\n  fork: true\n  pidFilePath: {_yaml_str(PID_FILE_PATH)}\n"
        f"systemLog:\n  destination: file\n  path: {_yaml_str(spec.log_path)}\n  logAppend: true\n"
    )


#: What mongosh's ``config`` file holds when each mongosh call here starts: telemetry
#: off, as mongosh's own ``disableTelemetry()`` saves it.
_MONGOSH_CONFIG = '{"enableTelemetry":false}'


def _mongosh_command(args: str, *, timeout_s: int | None = None) -> str:
    """Build a shell command running ``mongosh`` with ``args`` the way every call here runs it.

    ``HOME`` is the ``mongosh-home`` entry of :data:`RUN_RECORD_PATH`, which
    ``remove_data`` deletes with the record: mongosh writes its log, ``config`` and
    other files under ``~/.mongodb/mongosh`` on every call, whatever its config file
    says, and in root's own home they would outlive a rollback.

    Before mongosh starts, the command writes :data:`_MONGOSH_CONFIG` to that home's
    ``config``, under ``umask 077``: mongosh reads the file before it can send any
    usage data, and no environment variable or option turns its telemetry off in every
    release Percona's repositories ship. When the file cannot be written, mongosh does
    not run and the command fails.

    ``MONGOSH_DISABLE_ATLAS_LOCAL_DEV_CLUSTER_CHECK=1``: mongosh probes
    ``admin.atlascli`` (Atlas CLI local-deployment detection) as its first command on
    every connection, before anything it was asked to run. Against a member with
    authorization enabled and no credentials, that probe is rejected as unauthorized,
    so every mongosh call sets it and no caller has to reason about whether its member
    has authorization on yet.

    :param args: mongosh's arguments, already shell-quoted.
    :param timeout_s: Kill mongosh after this many seconds, through coreutils
        ``timeout``, which then exits 124 with nothing printed. ``None`` leaves
        mongosh to the step's own timeout.
    :return: The command, braced so it can be negated or chained as one.
    """
    home = posixpath.join(RUN_RECORD_PATH, _RecordEntry.MONGOSH_HOME)
    state = shlex.quote(posixpath.join(home, ".mongodb", "mongosh"))
    bound = "" if timeout_s is None else f"timeout {timeout_s} "
    return (
        f"{{ (umask 077 && mkdir -p {state}"
        f" && printf '%s\\n' {shlex.quote(_MONGOSH_CONFIG)} > {state}/config)"
        f" && HOME={shlex.quote(home)} MONGOSH_DISABLE_ATLAS_LOCAL_DEV_CLUSTER_CHECK=1"
        f" {bound}mongosh {args}; }}"
    )


def _mongosh_eval_command(js: str, port: int, *, timeout_s: int | None = None) -> str:
    """Build one ``mongosh --quiet --eval`` shell fragment, through :func:`_mongosh_command`.

    For JS that carries no secret only: ``--eval``'s argument is visible in
    ``ps`` for as long as mongosh runs. JS that embeds a secret goes through
    :func:`_mongosh_file` instead. ``shlex.quote`` on the whole ``--eval``
    argument, not string interpolation into a shell command, avoids the quoting
    bugs that show up trying to nest a JS string literal inside a shell
    double-quoted one.

    :param js: The JavaScript to evaluate.
    :param port: The port mongod listens on.
    :param timeout_s: Passed to :func:`_mongosh_command`.
    :return: The shell fragment, not yet wrapped in a :class:`StepAction`.
    """
    return _mongosh_command(
        f"--quiet --port {port} --eval {shlex.quote(js)}", timeout_s=timeout_s
    )


def _wait_for_mongod_command(port: int) -> str:
    """Build a shell fragment that pings mongod until it answers, or the wait is up.

    The pings in the loop are silent; one more after it decides the fragment's exit
    code, so a mongod that never answers fails with mongosh's own error rather than
    with the wait just running out. Each ping is killed after
    :data:`MONGOD_PING_TIMEOUT_S`, and a final ping killed that way says so, since
    mongosh prints nothing then. The wait is measured in seconds, not attempts,
    because each mongosh start takes about as long as the sleep between them.

    :param port: The port mongod listens on.
    :return: The fragment, braced so it can be chained with ``&&`` as one command.
    """
    ping = _mongosh_eval_command(
        "db.adminCommand('ping').ok", port, timeout_s=MONGOD_PING_TIMEOUT_S
    )
    timed_out = (
        f"ping to mongod on port {port} timed out after {MONGOD_PING_TIMEOUT_S}s"
    )
    return (
        f"{{ deadline=$(( $(date +%s) + {MONGOD_READY_WAIT_S} )); "
        f'while [ "$(date +%s)" -lt "$deadline" ] && ! {ping} >/dev/null 2>&1; '
        f'do sleep 1; done; {ping} || {{ ping_rc=$?; [ "$ping_rc" -ne 124 ] '
        f"|| echo '{timed_out}' >&2; (exit \"$ping_rc\"); }}; }}"
    )


def _wait_for_mongod_max_s() -> int:
    """Return how long :func:`_wait_for_mongod_command`'s fragment can run, at most.

    The loop's last ping can start just before the deadline and be followed by a
    sleep and the final ping, so the fragment can outlast
    :data:`MONGOD_READY_WAIT_S` by two pings and a second.

    :return: The bound in seconds, for a step's timeout to outlast.
    """
    return MONGOD_READY_WAIT_S + 2 * MONGOD_PING_TIMEOUT_S + 1


def _mongosh_eval(js: str, port: int) -> StepAction:
    """Build a ``StepAction`` running one ``mongosh --quiet --eval`` command.

    Every caller runs before authorization is ever enabled (see
    :meth:`PackagesInstallStrategy._configure_mongod`'s own docstring), so the
    command works unauthenticated on the member it runs on and this never has
    to route around MongoDB's localhost exception. ``enable_auth``
    (:meth:`PackagesInstallStrategy._enable_auth`) is what turns authorization
    on afterward, once ``create_pmm_monitoring_user`` has created the first
    user.

    ``create_pmm_monitoring_user`` deliberately does not use it: its write has
    to reach the elected primary, which the member it runs on need not be, so
    it goes through :func:`_mongosh_file` with a replica-set URI instead.

    :param js: The JavaScript to evaluate.
    :param port: The port mongod listens on.
    :return: The step action.
    """
    return _shell_step(_mongosh_eval_command(js, port), timeout_s=60)


def _replica_set_uri(hosts: list[str], spec: BootstrapSpec) -> str:
    """Build a connection string that resolves to whichever member is primary.

    Every member is listed as a seed and ``replicaSet`` names the set, so the
    driver discovers the topology and sends a write to the primary rather than
    to whichever member it happened to connect to. ``serverSelectionTimeoutMS``
    makes it *wait* for that primary to exist, which is the other half of the
    same problem - see :meth:`PackagesInstallStrategy._create_user`.

    Unauthenticated on purpose, like every other mongosh call here: these steps
    all run before ``enable_auth``.

    :param hosts: Every member of the set.
    :param spec: The run's bootstrap spec; its port and replica set name are read.
    :return: A ``mongodb://`` URI naming every member.
    """
    seeds = ",".join(f"{host}:{spec.port}" for host in hosts)
    return (
        f"mongodb://{seeds}/?replicaSet={spec.replica_set_name}"
        f"&serverSelectionTimeoutMS={PRIMARY_SELECTION_TIMEOUT_MS}"
    )


def _mongosh_file(js: str, port: int, uri: str | None = None) -> StepAction:
    """Build a ``StepAction`` running ``js`` from a private temp file, through :func:`_mongosh_command`.

    For JS that embeds a secret: ``--eval`` would put it in mongosh's argv,
    visible in ``ps``. The JS is written through a quoted heredoc to a
    ``mktemp`` file created under ``umask 077`` and removed on exit, and mongosh
    reads it with ``--file``. The heredoc delimiter cannot appear inside ``js``
    as a line of its own because every caller builds ``js`` from ``json.dumps``
    output, which never contains a raw newline.

    :param js: The JavaScript to run.
    :param port: The port mongod listens on. Ignored when ``uri`` is given,
        which carries its own ports.
    :param uri: Connect through this connection string instead of to the local
        member on ``port``. For a step that must reach the primary rather than
        the host it runs on; :func:`_replica_set_uri` builds one. It names no
        credentials, so it is no more secret than the argv it replaces.
    :return: The step action.
    """
    target = shlex.quote(uri) if uri else f"--port {port}"
    run = _mongosh_command(f'--quiet {target} --file "$js"')
    body = (
        "umask 077\n"
        "js=$(mktemp)\n"
        "trap 'rm -f \"$js\"' EXIT\n"
        "cat > \"$js\" <<'OM_BOOTSTRAP_JS'\n"
        f"{js}\n"
        "OM_BOOTSTRAP_JS\n"
        f"{run}\n"
    )
    return _shell_step(body, timeout_s=60)


def _require_run_id(spec: BootstrapSpec, step_name: str) -> str:
    """Return ``spec.run_id`` as a string, for a step scoped to its run.

    :param spec: The host's bootstrap spec.
    :param step_name: The step being built, for the error message.
    :return: The run id.
    :raises ValueError: If ``spec.run_id`` is ``None``.
    """
    if spec.run_id is None:
        raise ValueError(f"{step_name} requires spec.run_id")
    return str(spec.run_id)


def _marker_holds(run_id: str) -> str:
    """Return a shell test passing when :data:`OWNERSHIP_MARKER_PATH` holds ``run_id``.

    :param run_id: The run to look for.
    :return: The test.
    """
    return (
        f'[ "$(cat {shlex.quote(OWNERSHIP_MARKER_PATH)} 2>/dev/null)"'
        f" = {shlex.quote(run_id)} ]"
    )


def _owned_step(body: str, run_id: str, *, timeout_s: int = 30) -> StepAction:
    """Build a rollback step that does nothing on a host this run never installed.

    :param body: The rollback step's shell body.
    :param run_id: The run the rollback belongs to.
    :param timeout_s: How long the step may run, in seconds.
    :return: A step running ``body`` only when :data:`OWNERSHIP_MARKER_PATH`
        holds ``run_id``.
    """
    return _shell_step(
        f"{_marker_holds(run_id)} || exit 0\n{body}\n", timeout_s=timeout_s
    )


def _record_and_claim(spec: BootstrapSpec, run_id: str) -> str:
    """Build the lines recording the host's state in :data:`RUN_RECORD_PATH`, then claiming it.

    Skipped once :data:`OWNERSHIP_MARKER_PATH` holds ``run_id``, so a retry keeps the
    first attempt's record; the marker is written last. ``created`` lists what the host
    lacks, one ``<kind> <name>`` line each: ``package percona-release``, the highest
    missing ``directory`` on the data and log paths and on the OS's
    :data:`SERVICE_OUTPUT_DIRS` entry, the log ``file`` when its directory is there, and
    the ``user`` and ``group`` named ``mongod``. ``packages`` lists every installed
    package, and ``created`` counts ``percona-release`` missing when that list lacks it:
    on Ubuntu each package dpkg has installed, held ones included, by the name dpkg
    gives it, ``name:arch`` for a ``Multi-Arch: same`` package or another
    architecture's, and ``config-files`` each package dpkg has reduced to its
    configuration files; on Rocky each rpm by ``name-version-release.arch``, and an
    imported key by ``gpg-pubkey-<version>-<release>``. ``planned``, empty here, is
    where the run's package installs add what they will install.
    ``repositories`` holds a copy of each Percona repository file, a link copied as a
    link; ``mongod-group`` holds the host's own ``mongod`` group, as ``getent`` prints
    it; ``data-directory`` holds where a data directory the host already had resolves,
    links followed, then its device and inode; and ``parents`` holds, for each
    ``directory`` and ``file`` line, the device and inode of the directory it would be
    made in, links followed, then its path. A dangling link on a path counts as there,
    so rollback never removes it, and nothing missing below one is recorded, since
    removing it would follow the link. A failed package listing fails the step before
    the record or the marker is touched.

    :param spec: The host's bootstrap spec; its OS, data path and log path are read.
    :param run_id: The run claiming the host.
    :return: The shell lines.
    """
    record = shlex.quote(RUN_RECORD_PATH)
    repositories = _record_entry(_RecordEntry.REPOSITORIES)
    marker = shlex.quote(OWNERSHIP_MARKER_PATH)
    data = shlex.quote(spec.data_path)
    log_path = shlex.quote(spec.log_path)
    log_directory = shlex.quote(posixpath.dirname(spec.log_path))
    directories = " ".join(
        shlex.quote(path)
        for path in dict.fromkeys(
            posixpath.normpath(path)
            for path in (
                spec.data_path,
                posixpath.dirname(spec.log_path),
                _os_path(SERVICE_OUTPUT_DIRS, spec.os),
            )
        )
    )
    packages = _record_entry(_RecordEntry.PACKAGES)
    parents = _record_entry(_RecordEntry.PARENTS)
    if spec.os is OperatingSystem.UBUNTU:
        release = "percona-release"
        listing = _DPKG_PACKAGES
        names = f" | awk '{_DPKG_INSTALLED} {{ print $3 }}'"
        remnants = [
            (
                f"  printf '%s\\n' \"$inventory\" | awk '{_DPKG_CONFIG_FILES} {{ print $3 }}'"
                f" > {_record_entry(_RecordEntry.CONFIG_FILES)}"
            )
        ]
    else:
        release = "percona-release-[^-]*-[^-]*"
        listing = _RPM_PACKAGES
        names = ""
        remnants = []
    return "\n".join(
        [
            f"if ! {_marker_holds(run_id)}; then",
            f"  inventory=$({listing})",
            f"  rm -rf {record}",
            f"  mkdir -p -m 0700 {repositories}",
            f"  printf '%s\\n' \"$inventory\"{names} > {packages}",
            *remnants,
            f"  : > {_record_entry(_RecordEntry.PLANNED)}",
            "  {",
            (
                f"    grep -qx {shlex.quote(release)} {packages}"
                " || echo 'package percona-release'"
            ),
            f"    for p in {directories}; do",
            "      top=''",
            (
                '      while [ ! -e "$p" ] && [ ! -L "$p" ]; do'
                ' top=$p; p=$(dirname "$p"); done'
            ),
            '      if [ -n "$top" ] && [ -e "$p" ]; then',
            "        printf 'directory %s\\n' \"$top\"",
            f'        id=$({_IDENTITY} "$p"); printf \'%s %s\\n\' "$id" "$top" >> {parents}',
            "      fi",
            "    done",
            (
                f"    if [ -d {log_directory} ] && [ ! -e {log_path} ]"
                f" && [ ! -L {log_path} ]; then"
            ),
            f"      printf 'file %s\\n' {log_path}",
            (
                f"      id=$({_IDENTITY} {log_directory});"
                f" printf '%s %s\\n' \"$id\" {log_path} >> {parents}"
            ),
            "    fi",
            "    getent passwd mongod >/dev/null || echo user mongod",
            "    getent group mongod >/dev/null || echo group mongod",
            f"  }} > {_record_entry(_RecordEntry.CREATED)}",
            (
                f"  getent group mongod > {_record_entry(_RecordEntry.MONGOD_GROUP)} || true"
            ),
            (
                f"  if [ -d {data} ]; then (cd -P -- {data} && {_DIRECTORY_IDENTITY})"
                f" > {_record_entry(_RecordEntry.DATA_DIRECTORY)}; fi"
            ),
            f"  for f in {_percona_repository_files(spec.os)}; do",
            f"    {_copy_entry(repositories)}",
            "  done",
            f"  printf '%s\\n' {shlex.quote(run_id)} > {marker}",
            "fi",
        ]
    )


def _unempty_data_refusal(step: str, data_path: str) -> str:
    """Build the line failing ``step`` when ``data_path`` exists as anything but an empty directory ``ls`` can list.

    :param step: The step the message names.
    :param data_path: The data path; a link to a directory counts as that directory.
    :return: The shell line.
    """
    quoted = shlex.quote(data_path)
    # The dot keeps a name made only of newlines from being stripped with the listing's own.
    return (
        f"if [ -e {quoted} ] || [ -L {quoted} ]; then [ -d {quoted} ] || "
        f'{{ echo "{step}: "{quoted}" is not a directory" >&2; exit 1; }}; '
        f"entries=$(ls -A {quoted} && echo .) || "
        f'{{ echo "{step}: "{quoted}" could not be listed" >&2; exit 1; }}; '
        f'if [ "$entries" != . ]; then '
        f'echo "{step}: "{quoted}" is not empty" >&2; exit 1; fi; fi'
    )


def _record_path_refusals(spec: BootstrapSpec) -> list[str]:
    """Build the lines failing ``pre_check`` for a data or log path at or below the run's own record.

    :param spec: The host's bootstrap spec; its data path and log path are read.
    :return: A failing line for each of the data path, the log path and the log's
        directory that is :data:`RUN_RECORD_PATH` or :data:`OWNERSHIP_MARKER_PATH`, or
        lies below either; none when no path does.
    """
    paths = (spec.data_path, spec.log_path, posixpath.dirname(spec.log_path))
    return [
        "echo "
        + shlex.quote(
            f"pre_check: {path} is at or below {kept},"
            " where the install keeps its own record"
        )
        + " >&2; exit 1"
        for path in dict.fromkeys(posixpath.normpath(path) for path in paths)
        for kept in (RUN_RECORD_PATH, OWNERSHIP_MARKER_PATH)
        if path == kept or path.startswith(f"{kept}/")
    ]


def _os_path(paths: Mapping[OperatingSystem, str], os_: OperatingSystem) -> str:
    """Return ``os_``'s entry in a per-OS table such as :data:`SERVICE_OUTPUT_DIRS`.

    :param paths: The table.
    :param os_: The host's OS.
    :return: The path.
    :raises ValueError: If ``os_`` is not a supported :class:`OperatingSystem`.
    """
    try:
        return paths[os_]
    except KeyError:
        raise ValueError(f"unsupported OperatingSystem: {os_!r}") from None


def _percona_repository_files(os_: OperatingSystem) -> str:
    """Return the shell word matching ``percona-release``'s repository files on ``os_``.

    :param os_: The host's OS.
    :return: The word, its ``*`` left for the shell to expand.
    :raises ValueError: If ``os_`` is not a supported :class:`OperatingSystem`.
    """
    return _glob_word(
        posixpath.join(_os_path(PERCONA_REPOSITORY_DIRS, os_), "percona*")
    )


def _copy_entry(destination: str) -> str:
    """Build the line copying the directory entry ``$f`` into ``destination``, as it is.

    A link is copied as a link, even one that leads nowhere, and a missing entry is
    skipped.

    :param destination: The shell-quoted directory to copy into.
    :return: The shell line.
    """
    return f'if [ -e "$f" ] || [ -L "$f" ]; then cp -P -p "$f" {destination}/; fi'


def _record_entry(name: _RecordEntry) -> str:
    """Return the shell-quoted path of the entry ``name`` in :data:`RUN_RECORD_PATH`.

    :param name: The entry.
    :return: The quoted path.
    """
    return shlex.quote(posixpath.join(RUN_RECORD_PATH, name))


def _recorded(entry: str) -> str:
    """Build a shell test passing when :data:`RUN_RECORD_PATH`'s ``created`` lists ``entry``.

    :param entry: A whole ``created`` line, such as ``user mongod``.
    :return: The test, which also fails when there is no record.
    """
    created = _record_entry(_RecordEntry.CREATED)
    return f"grep -qxF {shlex.quote(entry)} {created} 2>/dev/null"


def _record_plan(os_: OperatingSystem, packages: str) -> str:
    """Build the lines adding to :data:`RUN_RECORD_PATH`'s ``planned`` what installing ``packages`` adds.

    A dry run plans the install first, and each package it would install that the host
    does not have goes to ``planned`` before anything is installed: on Ubuntu by the
    name ``apt-get -s`` gives it, on Rocky by the name :data:`_RPM_PACKAGES` gives it,
    from ``dnf --assumeno`` with color off and dnf's default verbosity, whatever the
    host's ``dnf.conf`` sets, so the table it prints can be read. On Rocky an upgrade of
    a package ``planned`` already names, as a retry may find, goes there too, since the
    names differ by version. A dry run that fails fails the step.

    :param os_: The host's OS; any but Ubuntu is planned with dnf.
    :param packages: The shell words naming what the install installs.
    :return: The shell lines.
    """
    planned = _record_entry(_RecordEntry.PLANNED)
    if os_ is OperatingSystem.UBUNTU:
        return "\n".join(
            [
                f"plan=$(apt-get -s install {packages})",
                (
                    "printf '%s\\n' \"$plan\""
                    f" | awk '$1 == \"Inst\" && $3 !~ /^\\[/ {{ print $2 }}' >> {planned}"
                ),
            ]
        )
    return "\n".join(
        [
            # dnf exits 1 on the dry run's own abort too, which alone prints a summary.
            (
                "if ! plan=$(LC_ALL=C dnf install --assumeno --color=never -d 2"
                f" {packages} 2>&1)"
                " && ! printf '%s\\n' \"$plan\" | grep -qx 'Transaction Summary'; then"
            ),
            "  printf '%s\\n' \"$plan\" >&2; exit 1",
            "fi",
            (
                f"new=$(printf '%s\\n' \"$plan\" | awk -v planned={planned}"
                f" {shlex.quote(_DNF_PLAN_AWK)} {planned} -)"
            ),
            f'[ -z "$new" ] || printf \'%s\\n\' "$new" >> {planned}',
        ]
    )


def _guarded_removal() -> str:
    """Build the shell functions ``remove_data`` removes what the run created with.

    ``mounted <path> [on]`` succeeds when :data:`MOUNTINFO_PATH` has a mount point below
    where ``<path>`` resolves, or there too given ``on``, and when it cannot be read.
    ``remove <path>`` removes a path the run created only while the directory it is in
    is the one :data:`RUN_RECORD_PATH`'s ``parents`` names, by device and inode, links
    followed, and nothing is mounted on the path or below it; otherwise it keeps the
    path and says why on stderr. It checks and removes from inside that directory, so a
    link moved on the path after the check does not lead the removal elsewhere.

    :return: The shell lines.
    """
    parents = _record_entry(_RecordEntry.PARENTS)
    return "\n".join(
        [
            "mounted() {",
            '  d=$(realpath -e -- "$1" 2>/dev/null) || return 1',
            # An unreadable mount table counts as a mount, so nothing is removed.
            (
                f"  d=$d on=${{2-}} awk {shlex.quote(_MOUNTED_AWK)}"
                f" {shlex.quote(MOUNTINFO_PATH)} || [ $? -gt 1 ]"
            ),
            "}",
            "remove() (",
            (
                '  if ! cd -P -- "$(dirname -- "$1")" 2>/dev/null'
                f' || ! grep -qxF "$({_IDENTITY} .) $1" {parents}; then'
            ),
            (
                '    echo "remove_data: kept $1, as the directory it is in is not the one'
                ' recorded when the run claimed the host" >&2'
            ),
            '  elif mounted "./${1##*/}" on; then',
            (
                '    echo "remove_data: kept $1, as a file system is mounted on it or below'
                ' it, or the mount table could not be read" >&2'
            ),
            "  else",
            '    rm -rf -- "./${1##*/}"',
            "  fi",
            ")",
        ]
    )


def _remove_created_directory(directory: str, otherwise: str) -> str:
    """Build the lines removing the highest directory on ``directory``'s path the run created.

    The record is asked about ``directory`` and each of its ancestors in turn, never
    read for a path, so nothing off that path can be removed, and the directory goes
    through the ``remove`` function :func:`_guarded_removal` defines.

    :param directory: A directory below ``/`` the run may have created, with its
        parents; for ``/`` itself the lines would not parse.
    :param otherwise: The shell lines to run when the run created none of them.
    :return: The shell lines.
    """
    candidates = []
    path = posixpath.normpath(directory)
    while path not in ("/", "."):
        candidates.append(path)
        path = posixpath.dirname(path)
    lines = []
    for index, candidate in enumerate(reversed(candidates)):
        keyword = "elif" if index else "if"
        lines.append(f"{keyword} {_recorded(f'directory {candidate}')}; then")
        lines.append(f"  remove {shlex.quote(candidate)}")
    return "\n".join([*lines, "else", f"  {otherwise}", "fi"])


class PackagesInstallStrategy:
    """Install Percona Server for MongoDB from Percona's Ubuntu/Rocky packages."""

    def plan_steps(self, spec: BootstrapSpec) -> list[str]:  # noqa: ARG002
        """Return this strategy's fixed per-host step names.

        Fixed rather than spec-dependent for phase 1: packages, Ubuntu or Rocky,
        no TLS. A spec asking for TLS would need this to grow a certificate step —
        not built here, since TLS is out of phase-1 scope.

        :param spec: The host's bootstrap spec.
        :return: Step names, in execution order.
        """
        return [
            PRE_CHECK,
            CONFIGURE_REPOSITORY,
            INSTALL_PACKAGE,
            "distribute_keyfile",
            "configure_mongod",
            "start_service",
            "verify",
        ]

    def build_step(
        self,
        step_name: str,
        host: str,
        spec: BootstrapSpec,
        params: dict[str, str] | None = None,
    ) -> StepAction:
        """Build the action for one of :meth:`plan_steps`' names.

        :param step_name: One of :meth:`plan_steps`' names.
        :param host: The node name being bootstrapped. Used by ``configure_mongod``,
            whose ``bindIp`` may be this member's own address rather than the run's,
            and by ``pre_check``, whose messages name it; every other step builds a
            command to run *on* ``host`` rather than one naming it, so they ignore it.
        :param spec: The host's bootstrap spec.
        :param params: ``{"key_file_content": ...}`` for ``distribute_keyfile``;
            ignored by every other step.
        :return: What the execution layer needs to run this step.
        :raises ValueError: If ``step_name`` is not one of :meth:`plan_steps`'
            names, ``spec.os`` is not a supported :class:`OperatingSystem`,
            ``distribute_keyfile`` is built without ``params["key_file_content"]``,
            or ``configure_repository`` is built without ``spec.run_id``.
        """
        builders = {
            "distribute_keyfile": lambda s: self._distribute_keyfile(s, params),
            PRE_CHECK: lambda s: self._pre_check(s, host),
            CONFIGURE_REPOSITORY: self._configure_repository,
            INSTALL_PACKAGE: self._install_package,
            "configure_mongod": lambda s: self._configure_mongod(s, host),
            "start_service": self._start_service,
            "verify": self._verify,
        }
        try:
            builder = builders[step_name]
        except KeyError:
            raise ValueError(
                f"{step_name!r} is not a PackagesInstallStrategy step; "
                f"expected one of {list(builders)}"
            ) from None
        return builder(spec)

    def _distribute_keyfile(
        self,
        spec: BootstrapSpec,  # noqa: ARG002
        params: dict[str, str] | None,
    ) -> StepAction:
        """Write the replica set's shared keyFile, owned by ``mongod`` and mode 400.

        Runs after ``install_package`` (so the ``mongod`` system user this chowns
        to already exists) and before ``configure_mongod``, which enables
        ``security.keyFile`` pointing at :data:`KEY_FILE_PATH`. The content comes
        from ``params`` rather than being generated here: keyFiles are generated
        once per run and persisted, encrypted, in PMM's Postgres — this strategy
        only ever plants the one copy the stepper hands it, transiently, at
        dispatch time (see
        :class:`~app.extensions.apps.om_bootstrap.strategy.InstallStrategy`'s docstring).

        The content travels base64-encoded through the shell builtin ``printf``,
        so it can never end a heredoc early or inject a command, and never
        appears in any process's argv. ``mongod`` ignores whitespace in a
        keyFile, so a trailing newline in the caller's content is harmless.

        :param spec: The host's bootstrap spec. Unused — the keyFile's content is
            entirely determined by ``params``, not by anything in ``spec``.
        :param params: Must contain ``"key_file_content"``.
        :return: The step action.
        :raises ValueError: If ``params`` is missing ``"key_file_content"``.
        """
        if not params or "key_file_content" not in params:
            raise ValueError("distribute_keyfile requires params['key_file_content']")
        encoded = base64.b64encode(params["key_file_content"].encode()).decode("ascii")
        return _shell_step(
            f"printf '%s' {shlex.quote(encoded)} | base64 -d | "
            f"install -m 400 -o mongod -g mongod /dev/stdin {KEY_FILE_PATH}"
        )

    def _pre_check(self, spec: BootstrapSpec, host: str) -> StepAction:
        """Verify OS, paths, and disk space before touching anything.

        The decided pre-checks — OS, path, disk space — all read-only and fast
        enough to run inline rather than as a background job:

        - **OS release**: the node's distribution and release are supported for
          ``spec.mongodb_version`` - see :func:`_os_release_check`.
        - **OS**: the OS's package manager is present, and on Ubuntu ``curl``,
          which ``configure_repository`` downloads ``percona-release`` with.
        - **Path**: no MongoDB already lives on the host — no ``mongod`` on ``PATH`` or
          in :data:`EXTRA_MONGOD_DIRS`, no :data:`CONFIG_PATH` or :data:`KEY_FILE_PATH`,
          not even a dangling link, which ``configure_mongod`` and
          ``distribute_keyfile`` would overwrite and rollback remove, and
          ``spec.data_path`` absent or an empty directory. This is also what makes
          rollback safe: ``configure_repository`` claims the host for its run with
          :data:`OWNERSHIP_MARKER_PATH` only after this passed, and rollback removes
          nothing unless that marker holds its own run's id. Neither the data path nor
          the log path or its directory may be that marker or :data:`RUN_RECORD_PATH`,
          or lie below either, since the claim writes both before it records what the
          host lacks and rollback deletes them.
        - **Disk space**: at least :data:`MIN_DATA_DISK_BYTES` free on the
          filesystem ``spec.data_path`` will live on — that of its nearest
          existing ancestor, since on a fresh host the path itself does not
          exist yet. Walking up rather than falling straight back to ``/``
          matters once ``data_path`` sits under its own mount:
          ``/mnt/mongo/data`` can be absent while ``/mnt/mongo`` is a distinct,
          already-mounted volume. The loop terminates because ``dirname`` of
          ``/`` is ``/``.
        - **Port**: nothing listens on ``spec.port`` yet - see
          :func:`_port_free_check`.
        - **Member names**: this host resolves every member's name - see
          :func:`_member_names_check`.

        Each failed check names itself on stderr, and a free-space figure ``df``
        could not produce fails the check rather than passing it.

        :param spec: The host's bootstrap spec; its OS, MongoDB version, data
            path, port and hosts are read.
        :param host: The host the check runs on.
        :return: The step action.
        """
        tools = [self._require_package_manager(spec.os)]
        if spec.os is OperatingSystem.UBUNTU:
            tools.append("curl")
        data_path = shlex.quote(spec.data_path)
        body = "\n".join(
            [
                _os_release_check(spec),
                *(
                    f"command -v {tool} >/dev/null 2>&1 || "
                    f'{{ echo "pre_check: {tool} not found" >&2; exit 1; }}'
                    for tool in tools
                ),
                _existing_mongod_check(),
                *(
                    f"if [ -e {path} ] || [ -L {path} ]; then "
                    f'echo "pre_check: {path} already exists" >&2; exit 1; fi'
                    for path in (CONFIG_PATH, KEY_FILE_PATH)
                ),
                *_record_path_refusals(spec),
                _unempty_data_refusal(PRE_CHECK, spec.data_path),
                f"target={data_path}",
                'while [ ! -d "$target" ]; do target="$(dirname "$target")"; done',
                'avail=$(df --output=avail -B1 "$target" | tail -1)',
                (
                    "case \"$avail\" in ''|*[!0-9]*) "
                    'echo "pre_check: could not measure free space at $target" >&2; '
                    "exit 1;; esac"
                ),
                f"tenths=$((avail * 10 / {GIB}))",
                (
                    f'if [ "$avail" -lt {MIN_DATA_DISK_BYTES} ]; then '
                    f'echo "pre_check: the data directory "{data_path}" needs at least '
                    f"{MIN_DATA_DISK_BYTES // GIB} GiB free, but $target has "
                    '$((tenths / 10)).$((tenths % 10)) GiB" >&2; exit 1; fi'
                ),
                _port_free_check(spec.port),
                _member_names_check(host, spec.hosts),
            ]
        )
        return _shell_step(body)

    def _configure_repository(self, spec: BootstrapSpec) -> StepAction:
        """Claim the host for this run, then install ``percona-release`` and enable the PSMDB channel.

        The claim records the host's state first (see :func:`_record_and_claim`),
        so rollback can put back what ``percona-release setup`` changes: it
        disables every other Percona repository on the host before enabling the
        channel. What installing ``percona-release`` adds is then planned: by name on
        Ubuntu, where ``dpkg -i`` installs no other package, and by a dry run on Rocky
        (see :func:`_record_plan`).

        On Ubuntu its .deb is downloaded to a ``mktemp`` file removed when the step
        exits, failed, timed out or not, since no rollback step looks for it.

        :param spec: The host's bootstrap spec; its OS, MongoDB version, run id,
            data path and log path are read.
        :return: The step action.
        :raises ValueError: If ``spec.os`` is not a supported :class:`OperatingSystem`,
            or ``spec.run_id`` is ``None``.
        """
        claim = _record_and_claim(spec, _require_run_id(spec, CONFIGURE_REPOSITORY))
        channel = _psmdb_channel(spec.mongodb_version)
        if spec.os is OperatingSystem.UBUNTU:
            command = (
                f"{claim}\n"
                f"printf '%s\\n' percona-release >> {_record_entry(_RecordEntry.PLANNED)}\n"
                "pkg=\n"
                'trap \'[ -z "$pkg" ] || rm -f "$pkg"\' EXIT\n'
                # sh runs no EXIT trap when a signal kills it, as the step timeout does.
                "trap 'exit 143' HUP INT TERM\n"
                "pkg=$(mktemp)\n"
                'curl -fsSL -o "$pkg" '
                "https://repo.percona.com/apt/percona-release_latest.generic_all.deb && "
                'dpkg -i "$pkg" && '
                f"percona-release setup -y {shlex.quote(channel)}"
            )
        elif spec.os is OperatingSystem.ROCKY:
            command = (
                f"{claim}\n{_record_plan(spec.os, PERCONA_RELEASE_RPM_URL)}\n"
                f"dnf install -y {PERCONA_RELEASE_RPM_URL} && "
                f"percona-release setup -y {shlex.quote(channel)}"
            )
        else:
            raise ValueError(f"unsupported OperatingSystem: {spec.os!r}")
        return _shell_step(command, timeout_s=120)

    def _install_package(self, spec: BootstrapSpec) -> StepAction:
        """Install ``percona-server-mongodb``.

        ``configure_repository`` has already claimed the host, and a dry run plans the
        install before it starts (see :func:`_record_plan`), so a rollback of a
        half-finished install still purges what it installed. The first attempt fails
        before that when anything but an empty directory ``ls`` can list is at the data
        path, and otherwise writes ``install-started`` to :data:`RUN_RECORD_PATH`,
        without which ``remove_data`` removes nothing under the run's paths. On Ubuntu,
        apt downloads into :data:`APT_DOWNLOAD_PATH`, deleted once the install succeeds;
        a failed attempt leaves it for the retry to reuse and for ``purge_package`` to
        delete.

        :param spec: The host's bootstrap spec; its OS and data path are read.
        :return: The step action.
        :raises ValueError: If ``spec.os`` is not a supported :class:`OperatingSystem`.
        """
        pkg_manager = self._require_package_manager(spec.os)
        started = _record_entry(_RecordEntry.INSTALL_STARTED)
        start = "\n".join(
            [
                f"if [ ! -e {started} ]; then",
                f"  {_unempty_data_refusal(INSTALL_PACKAGE, spec.data_path)}",
                f"  : > {started}",
                "fi",
            ]
        )
        if pkg_manager == "apt-get":
            install = (
                # apt's _apt user downloads into partial, whatever the step's umask.
                f"mkdir -p -m 0755 {APT_DOWNLOAD_PATH} {APT_DOWNLOAD_PATH}/partial\n"
                f"apt-get install -y -o Dir::Cache::Archives={APT_DOWNLOAD_PATH} "
                "percona-server-mongodb\n"
                f"rm -rf {APT_DOWNLOAD_PATH}"
            )
        else:
            install = "dnf install -y percona-server-mongodb"
        return _shell_step(
            f"{start}\n{_record_plan(spec.os, 'percona-server-mongodb')}\n{install}",
            timeout_s=300,
        )

    def _configure_mongod(self, spec: BootstrapSpec, host: str) -> StepAction:
        """Write ``mongod.conf`` enabling replication, with authorization left off.

        Deliberately does **not** set ``security.authorization``/``keyFile`` here,
        even though :data:`KEY_FILE_PATH` already exists on disk (planted by
        ``distribute_keyfile``, immediately before this step): MongoDB's localhost
        exception — the unauthenticated window a fresh member normally uses to
        bootstrap its first user — is unreliable once a replica set already has
        more than one member. Confirmed against a real multi-member run, not a
        theoretical concern: 40 consecutive, freshly-connected ``createUser``
        attempts all failed identically once the first one did, because the
        exception closes *permanently* for that mongod's whole lifetime the
        moment any privileged op on it fails once — not just for the one
        connection that failed it. Retrying, waiting for a stable primary, or
        avoiding mongosh's own extra connections none of it helped; the only
        reliable fix is to never need the exception at all. So authorization
        stays off through ``rs_initiate``/``create_pmm_monitoring_user``, and
        :meth:`_enable_auth` — a finalize step, dispatched only once that user
        already exists — turns it on afterward, per host.

        Also creates ``spec.data_path``, owned by ``mongod``, rather than
        assuming the package's own post-install already did — confirmed
        against a real failure that it does not: mongod exits immediately on
        first start with ``NonExistentPath: Data directory /var/lib/mongo not
        found``, and ``start_service`` (``systemctl restart``) reports
        success regardless, since ``Type=forking`` only waits for the initial
        fork, not for mongod's own startup logic to run, and 8.0's unit does not
        wait even for that (see :data:`MONGOD_READY_WAIT_S`). ``verify``, a step
        later, is what actually surfaces the failure — by then the run has
        already reported ``start_service`` as done.

        Creates each directory only when absent (``[ -d ... ] ||``), not
        unconditionally: ``install -d`` reapplies ``-m``/``-o``/``-g`` to a
        directory that already exists too, and a ``log_path`` of
        ``/var/log/mongod.log`` — a plausible operator value, and the mongod
        default on some layouts — has ``/var/log`` as its dirname. An
        unconditional ``install -d`` there hands the host's shared log
        directory to ``mongod:mongod`` at 750, breaking logging for
        everything else on the box.

        Sets ``processManagement.fork``/``pidFilePath`` for the same reason:
        PSMDB 7.0's packaged ``mongod.service`` is ``Type=forking``, so systemd
        waits for mongod itself to daemonize and write :data:`PID_FILE_PATH`.
        Without ``fork: true`` mongod runs in the foreground indefinitely —
        confirmed against a real run where mongod started and stayed healthy,
        but systemd's default 90s ``TimeoutStartSec`` elapsed waiting for a fork
        that was never coming and killed it, so ``verify`` found nothing
        listening on 27017 a step later, again after ``start_service`` had
        already reported success. 8.0's unit sets ``fork`` back to false with
        ``MONGODB_CONFIG_OVERRIDE_NOFORK=1`` and runs mongod in the foreground,
        so both settings are inert there.

        ``systemLog.path`` is required alongside ``fork: true`` — mongod refuses
        to start at all otherwise (``BadValue: --fork has to be used with
        --logpath or --syslog``), confirmed against a real run once the
        fork-without-a-logpath combination above was fixed. The unit's own
        ``STDOUT``/``STDERR`` redirects in ``/etc/default/mongod`` do not stand
        in for this: those capture only the pre-fork parent, which prints
        nothing once mongod backgrounds itself.

        Also creates ``spec.log_path``'s directory, owned by ``mongod``, the
        same way and for the same reason as ``spec.data_path`` above — a gap
        this one had until a real bootstrap run against a bare host (no
        pre-existing ``/var/log/mongo``, unlike the sandbox's own database
        topology images) confirmed it the same way: mongod's control process
        exits immediately (``Can't initialize rotatable log file :: caused by ::
        Failed to open <path>``) if the directory the configured log path names
        does not already exist, and ``start_service`` again reports success
        regardless, for the same reason. The package's own post-install cannot
        be assumed to have created it: its own output goes to
        :data:`SERVICE_OUTPUT_DIRS`, which matches ``spec.log_path``'s directory
        only by coincidence.

        :param spec: The host's bootstrap spec.
        :param host: The host being configured, which decides its ``bindIp``.
        :return: The step action.
        """
        config = _mongod_config(spec, host, with_auth=False)
        quoted_data_path = shlex.quote(spec.data_path)
        quoted_log_dir = shlex.quote(posixpath.dirname(spec.log_path))
        command = (
            f"{{ [ -d {quoted_data_path} ] || "
            f"install -d -m 750 -o mongod -g mongod {quoted_data_path} ; }} && "
            f"{{ [ -d {quoted_log_dir} ] || "
            f"install -d -m 750 -o mongod -g mongod {quoted_log_dir} ; }} && "
            f"cat > {CONFIG_PATH} <<'MONGOD_CONF'\n{config}MONGOD_CONF\n"
        )
        return _shell_step(command)

    def _start_service(self, spec: BootstrapSpec) -> StepAction:
        """Enable the ``mongod`` systemd unit and (re)start it on the config just written.

        Explicitly ``restart``, not ``enable --now``: ``install_package`` may have
        left ``mongod`` already running, and ``enable --now`` only starts a unit
        that is not already active. Against one the package started it is a
        no-op, so the process stays live on whatever config it booted with, which
        is the package's own default and carries no ``replication`` block. It
        therefore never picks up :meth:`_configure_mongod`'s rewrite of
        :data:`CONFIG_PATH` a step earlier, and ``verify`` right after only pings
        the server, so that does not catch it either.

        Whether the package pre-starts the service is not something this step
        needs to distinguish: Ubuntu's ``.deb`` postinst does, Rocky's ``%post``
        does not, and ``restart`` is correct for both, since restarting a unit
        that ``install_package`` never started behaves exactly like starting it.

        A failed restart prints mongod's journal and log errors before exiting
        with ``systemctl``'s own code - see :func:`_mongod_diagnostics`.

        :param spec: The host's bootstrap spec; its log path is read.
        :return: The step action.
        """
        return _shell_step(
            f"{_mongod_diagnostics(spec)}\n"
            "systemctl enable mongod\n"
            f"{_run_or_explain('systemctl restart mongod')}\n",
            timeout_s=60,
        )

    def _verify(self, spec: BootstrapSpec) -> StepAction:
        """Confirm ``mongod`` answers before declaring this host done.

        ``start_service`` can succeed with mongod dying right after (see
        :meth:`_configure_mongod`), so this is often where a mongod that never
        came up is first seen; a failed ``ping`` prints mongod's journal and log
        errors before exiting with mongosh's own code. It waits for mongod
        rather than pinging once: on PSMDB 8.0 ``start_service`` returns before
        mongod listens (see :data:`MONGOD_READY_WAIT_S`).

        :param spec: The host's bootstrap spec; its port and log path are read.
        :return: The step action.
        """
        wait = _wait_for_mongod_command(spec.port)
        return _shell_step(
            f"{_mongod_diagnostics(spec)}\n{_run_or_explain(wait)}\n",
            timeout_s=_wait_for_mongod_max_s() + 30,
        )

    def _require_package_manager(self, os_: OperatingSystem) -> str:
        """Map a supported OS to its package manager, or reject an unsupported one.

        :param os_: The host's OS.
        :return: The package manager's command name.
        :raises ValueError: If ``os_`` is not a supported :class:`OperatingSystem`.
        """
        if os_ is OperatingSystem.UBUNTU:
            return "apt-get"
        if os_ is OperatingSystem.ROCKY:
            return "dnf"
        raise ValueError(f"unsupported OperatingSystem: {os_!r}")

    def plan_run_steps(self, spec: BootstrapSpec) -> list[str]:
        """Return this strategy's run-level step names.

        All of them need every member's mongod already running (every host's
        :meth:`plan_steps` succeeded) — the stepper's job to wait for, not this
        method's.

        :param spec: The run's bootstrap spec; ``create_admin_user`` adds that step.
        :return: Step names, in execution order.
        """
        steps = ["rs_initiate"]
        if spec.create_admin_user:
            steps.append(CREATE_ADMIN_USER_STEP)
        steps.append("create_pmm_monitoring_user")
        return steps

    def build_run_step(
        self,
        step_name: str,
        hosts: list[str],
        spec: BootstrapSpec,
        params: dict[str, str] | None = None,
    ) -> StepAction:
        """Build the action for one of :meth:`plan_run_steps`' names.

        :param step_name: One of :meth:`plan_run_steps`' names.
        :param hosts: Every host in this run — see
            :meth:`~app.extensions.apps.om_bootstrap.strategy.InstallStrategy.build_run_step`'s
            own docstring for why index 0 is where this action actually runs.
        :param spec: The run's bootstrap spec.
        :param params: ``{"username": ..., "password": ...}`` for
            ``create_admin_user`` and ``create_pmm_monitoring_user``; ignored by
            ``rs_initiate``.
        :return: What the execution layer needs to run this step.
        :raises ValueError: If ``step_name`` is not one of :meth:`plan_run_steps`'
            names, or a user-creating step is built without both ``params`` entries.
        """
        if step_name == "rs_initiate":
            return self._rs_initiate(hosts, spec)
        if step_name == CREATE_ADMIN_USER_STEP:
            return self._create_user(step_name, hosts, spec, params, ADMIN_USER_ROLES)
        if step_name == "create_pmm_monitoring_user":
            return self._create_user(
                step_name, hosts, spec, params, PMM_MONITORING_USER_ROLES
            )
        raise ValueError(
            f"{step_name!r} is not a PackagesInstallStrategy run step; "
            f"expected one of {self.plan_run_steps(spec)}"
        )

    def _rs_initiate(self, hosts: list[str], spec: BootstrapSpec) -> StepAction:
        """Initiate the replica set from its seed member (``hosts[0]``).

        Per-member priority/votes/hidden/delay come from ``spec.member_configs``,
        keyed by host — a host missing from it gets :class:`MemberConfig`'s own
        defaults.

        Tolerates ``rs.initiate`` already having succeeded: a dispatch that
        times out at the PMM Extensions/Nomad layer *after* the command actually took
        effect on the host looks, to the stepper's retry policy, exactly like
        one that never ran — it retries. A bare retry fails with
        ``AlreadyInitialized`` and, retries exhausted, triggers rollback
        (including ``rm -rf`` of the data directory), tearing down a replica
        set that had already initiated successfully. Swallowing exactly that
        one ``codeName`` makes the retry a no-op instead.

        :param hosts: Every member, in run order; ``hosts[0]`` is the seed.
        :param spec: The run's bootstrap spec.
        :return: The step action.
        """
        members = []
        for index, host in enumerate(hosts):
            member = spec.member_configs.get(host, MemberConfig())
            entry = {
                "_id": index,
                "host": f"{host}:{spec.port}",
                "priority": member.priority,
                "votes": 1 if member.votes else 0,
                "hidden": member.hidden,
            }
            if member.delay_secs:
                entry["secondaryDelaySecs"] = member.delay_secs
            members.append(entry)
        config = {"_id": spec.replica_set_name, "members": members}
        js = (
            f"try {{ rs.initiate({json.dumps(config)}) }} "
            "catch (e) { if (e.codeName !== 'AlreadyInitialized') throw e }"
        )
        return _mongosh_eval(js, spec.port)

    def _create_user(
        self,
        step_name: str,
        hosts: list[str],
        spec: BootstrapSpec,
        params: dict[str, str] | None,
        roles: list[dict[str, str]],
    ) -> StepAction:
        """Create one MongoDB user in ``admin``: the customer's administrator or PMM's monitoring user.

        Created once for the whole set — MongoDB replicates ``admin.system.users``
        to every other member automatically, so this never needs to run per host.
        ``params`` rather than a generated value here for the same reason
        ``distribute_keyfile`` takes one: PMM's encrypted Postgres is this
        secret's durable home, not this strategy. Run through
        :func:`_mongosh_file`, so the password never appears in any argv.

        Connects through :func:`_replica_set_uri` rather than to the member this
        action runs on, and that is the whole point of the indirection.
        ``createUser`` is a write, so it needs the primary — and the member this
        runs on is ``hosts[0]``, the seed, which is *not* reliably the primary.
        ``rs.initiate`` only proposes the config; the election that follows is
        open to every member, and any of them can win it.

        Confirmed against a real multi-member run, not a theoretical race: a
        different member won the election, every dispatch of this step died
        with ``MongoServerError: not primary``, and retrying could not help
        because each attempt went to the same secondary - so the run exhausted
        its retries and rolled back a set that was otherwise fine. An identical
        run whose seed happened to win succeeded, which is what made this look
        intermittent rather than wrong.

        The URI fixes the ordering too: the driver waits up to
        :data:`PRIMARY_SELECTION_TIMEOUT_MS` for a primary to exist, so this no
        longer depends on an election having finished before it is dispatched.

        Tolerates the user already existing, for the same reason
        :meth:`_rs_initiate` tolerates ``AlreadyInitialized``: a dispatch that
        times out after ``createUser`` already took effect looks, to the
        retry policy, like one that never ran. A bare retry fails with
        ``UserAlreadyExists`` (51003) and, retries exhausted, rolls the whole
        run back over a user that was actually created successfully.

        :param step_name: The step being built, named in the missing-params error.
        :param hosts: Every member of the set, used to build the connection
            string. Not an execution target: index 0 is still where this action
            runs, it just no longer has to be the primary.
        :param spec: The run's bootstrap spec; its port and replica set name are
            read.
        :param params: Must contain ``"username"`` and ``"password"``.
        :param roles: The roles to grant.
        :return: The step action.
        :raises ValueError: If ``params`` is missing ``"username"`` or
            ``"password"``.
        """
        if not params or "username" not in params or "password" not in params:
            raise ValueError(
                f"{step_name} requires params['username'] and params['password']"
            )
        username = json.dumps(params["username"])
        create = (
            f"db.getSiblingDB('admin').createUser({{"
            f"user: {username}, "
            f"pwd: {json.dumps(params['password'])}, "
            f"roles: {json.dumps(roles)}"
            f"}})"
        )
        js = f"if (!db.getSiblingDB('admin').getUser({username})) {{ {create} }}"
        return _mongosh_file(js, spec.port, uri=_replica_set_uri(hosts, spec))

    def plan_finalize_steps(self, spec: BootstrapSpec) -> list[str]:  # noqa: ARG002
        """Return this strategy's fixed per-host finalize step names.

        :param spec: The host's bootstrap spec.
        :return: Step names, in execution order.
        """
        return ["enable_auth"]

    def build_finalize_step(
        self,
        step_name: str,
        host: str,
        spec: BootstrapSpec,
        params: dict[str, str] | None = None,  # noqa: ARG002
    ) -> StepAction:
        """Build the action for one of :meth:`plan_finalize_steps`' names.

        :param step_name: One of :meth:`plan_finalize_steps`' names.
        :param host: The node name being finalized. Used by ``enable_auth``, which
            rewrites mongod.conf and therefore needs this member's ``bindIp``.
        :param spec: The host's bootstrap spec.
        :param params: Unused — ``enable_auth`` needs no secret it doesn't
            already have on disk (:data:`KEY_FILE_PATH`, planted by
            ``distribute_keyfile``).
        :return: What the execution layer needs to run this step.
        :raises ValueError: If ``step_name`` is not one of
            :meth:`plan_finalize_steps`' names.
        """
        if step_name == "enable_auth":
            return self._enable_auth(spec, host)
        raise ValueError(
            f"{step_name!r} is not a PackagesInstallStrategy finalize step; "
            f"expected one of {self.plan_finalize_steps(spec)}"
        )

    def _enable_auth(self, spec: BootstrapSpec, host: str) -> StepAction:
        """Turn MongoDB authorization on, now that the first user exists.

        Rewrites the *same* :data:`CONFIG_PATH` :meth:`_configure_mongod` wrote,
        adding exactly the ``security`` block that method left out — see its own
        docstring for why authorization has to stay off until now. Restarts
        ``mongod`` to pick the new config up: unlike ``processManagement.fork``
        or ``systemLog.path``, ``security.authorization`` cannot be changed on a
        running server, only at startup.

        A plain ``restart`` rather than ``stop`` then ``start``: systemd runs
        them as one unit transaction either way, and a two-step version would
        leave a window (however short) where ``mongod`` isn't running at all if
        something between the two commands failed.

        Joins the write, the restart, and a readiness wait with ``&&``, not a
        bare newline: ``systemctl restart`` reports success before mongod has
        accepted the new config (see :data:`MONGOD_READY_WAIT_S`) — a config
        write that failed (read-only filesystem, full disk) would otherwise
        still restart mongod on the *old*, auth-less config, and the step would
        report SUCCEEDED with authorization still off. The wait pings with the
        same unauthenticated ``ping`` ``verify`` uses: MongoDB answers it
        without credentials even with ``security.authorization: enabled``, so
        this proves mongod actually came back up on the new config rather than
        starting and then exiting. A wait rather than one ping, because on PSMDB
        8.0 the restart returns before mongod listens.

        :param spec: The host's bootstrap spec.
        :param host: The host being configured, which decides its ``bindIp``.
        :return: The step action.
        """
        config = _mongod_config(spec, host, with_auth=True)
        command = (
            f"cat > {CONFIG_PATH} <<'MONGOD_CONF' && systemctl restart mongod "
            f"&& {_wait_for_mongod_command(spec.port)}\n{config}MONGOD_CONF\n"
        )
        return _shell_step(
            command, timeout_s=MONGOD_RESTART_ALLOWANCE_S + _wait_for_mongod_max_s()
        )

    def plan_rollback_steps(self, spec: BootstrapSpec) -> list[str]:  # noqa: ARG002
        """Return this strategy's fixed per-host rollback step names.

        The reverse of :meth:`plan_steps`, undoing what a host's forward steps
        did rather than mirroring their names one-for-one: there is nothing to
        undo for ``pre_check`` (read-only), and ``verify`` writes only mongosh's
        home, which goes with the record. ``purge_package``,
        ``restore_repository`` and ``remove_data`` read :data:`RUN_RECORD_PATH` for
        what the run added or changed, so ``percona-release``, the Percona
        repositories and the directories the host already had stay.

        Every step is a no-op on a host whose :data:`OWNERSHIP_MARKER_PATH`
        does not hold this run's id — see the module docstring.

        :param spec: The host's bootstrap spec.
        :return: Step names, in the order rollback applies them.
        """
        return [
            "stop_service",
            "remove_config",
            "remove_keyfile",
            "purge_package",
            "restore_repository",
            "remove_data",
        ]

    def build_rollback_step(
        self,
        step_name: str,
        host: str,  # noqa: ARG002
        spec: BootstrapSpec,
    ) -> StepAction:
        """Build the action for one of :meth:`plan_rollback_steps`' names.

        :param step_name: One of :meth:`plan_rollback_steps`' names.
        :param host: The node name being rolled back. Unused — same reasoning as
            :meth:`build_step`'s own ``host`` parameter.
        :param spec: The host's bootstrap spec.
        :return: What the execution layer needs to run this step.
        :raises ValueError: If ``step_name`` is not one of
            :meth:`plan_rollback_steps`' names, ``spec.run_id`` is ``None``, or
            ``spec.os`` is not a supported :class:`OperatingSystem`.
        """
        builders = {
            "stop_service": self._rollback_stop_service,
            "remove_config": self._rollback_remove_config,
            "remove_keyfile": self._rollback_remove_keyfile,
            "purge_package": self._rollback_purge_package,
            "restore_repository": self._rollback_restore_repository,
            "remove_data": self._rollback_remove_data,
        }
        try:
            builder = builders[step_name]
        except KeyError:
            raise ValueError(
                f"{step_name!r} is not a PackagesInstallStrategy rollback step; "
                f"expected one of {list(builders)}"
            ) from None
        run_id = _require_run_id(spec, step_name)
        return builder(spec, run_id)

    def is_retryable(self, step_name: str) -> bool:
        """Retry every step but ``pre_check``, which only inspects the host.

        A taken port, a mongod already installed or a small disk is still there a
        few seconds later, so a second ``pre_check`` fails exactly like the first.

        :param step_name: Any step name this strategy plans.
        :return: Whether a failure of it is worth one retry.
        """
        return step_name != PRE_CHECK

    def has_anything_to_roll_back(self, state: HostBootstrapState) -> bool:
        """Report whether ``configure_repository`` can have run on this host.

        It plants :data:`OWNERSHIP_MARKER_PATH` before it changes anything, and
        every rollback step is a no-op on a host whose marker does not hold this
        run's id. ``pre_check``, the only step before it, only reads.

        Only a host where a step before it has not succeeded is proven untouched:
        PMM's stepper dispatches a host's steps in order, each once every step
        before it has succeeded or been skipped. ``configure_repository``'s own
        record proves nothing, since the Tasks API can accept it before its attempt
        is saved; there the marker makes the rollback a no-op if nothing changed.

        :param state: The host's progress so far.
        :return: Whether its rollback steps may have anything to undo.
        """
        for step in state.steps:
            if step.name == CONFIGURE_REPOSITORY:
                return True
            if step.status not in (StepStatus.SUCCEEDED, StepStatus.SKIPPED):
                return False
        return False

    def _rollback_stop_service(self, spec: BootstrapSpec, run_id: str) -> StepAction:  # noqa: ARG002
        """Stop and disable ``mongod``, tolerant of it never having started.

        :param spec: The host's bootstrap spec. Unused.
        :param run_id: The run the rollback belongs to.
        :return: The step action.
        """
        return _owned_step(
            "systemctl disable --now mongod || true", run_id, timeout_s=60
        )

    def _rollback_remove_config(self, spec: BootstrapSpec, run_id: str) -> StepAction:  # noqa: ARG002
        """Remove the config file ``configure_mongod`` wrote.

        :param spec: The host's bootstrap spec. Unused.
        :param run_id: The run the rollback belongs to.
        :return: The step action.
        """
        return _owned_step(f"rm -f {CONFIG_PATH}", run_id)

    def _rollback_remove_keyfile(self, spec: BootstrapSpec, run_id: str) -> StepAction:  # noqa: ARG002
        """Remove the keyFile ``distribute_keyfile`` wrote.

        :param spec: The host's bootstrap spec. Unused.
        :param run_id: The run the rollback belongs to.
        :return: The step action.
        """
        return _owned_step(f"rm -f {KEY_FILE_PATH}", run_id)

    def _rollback_purge_package(self, spec: BootstrapSpec, run_id: str) -> StepAction:
        """Purge the packages the run installed, and the ``mongod`` account the run created.

        Every package the run's installs planned (see :func:`_record_plan`) that is
        installed now and that :data:`RUN_RECORD_PATH` does not list as installed before
        the run is purged, configuration files included, in one call: ``dpkg --purge``
        on Ubuntu, ``rpm -e`` on Rocky. That takes what ``configure_repository`` and
        ``install_package`` installed, whether the install finished, failed or was
        killed part-way, while a package installed by other means as the run went on
        stays, unless the run's own install planned it as well. On Rocky each version of
        a package counts on its own, so one installed beside a version the host had
        goes, and so does every key imported since the claim, since rpm does not record
        which transaction imported a key. dpkg reads its own journal, which apt does not,
        so a package an interrupted install left unpacked goes too, even one dpkg wants
        reinstalled first, and so does one an earlier attempt's purge left with only its
        configuration files, unless the host had it that way. A package that a package
        the record lists still needs, directly, through another kept package or as any
        operand of a rich dependency, is kept and named on stderr, as dpkg's dry run or
        ``rpm -e --test`` reports it pass after pass, so no recorded package goes. When
        the record does not list the package tool itself, by name, so in any version,
        it does not describe the host, and the step fails before purging anything, as
        it does when the record or the plan cannot be read. On Ubuntu, dpkg then
        configures what an interrupted install left unpacked, such as a recorded package
        it upgraded, whose earlier version is not put back, keeping the host's
        configuration files.

        Without a package record, ``percona-server-mongodb`` is removed while it is
        installed: apt also purges the PSMDB packages it then reports unused, and dnf
        every dependency only the install needed itself, with
        ``clean_requirements_on_remove``, set here so the host's ``dnf.conf`` cannot
        turn it off.

        A removal that fails, on a held package manager lock for one, fails the step,
        so the record stays for a retry, and so do an autoremove plan apt cannot make
        and a failed ``userdel`` or ``groupdel``. Then the ``mongod`` user and group go,
        when the record shows the run created them; a group another account has as its
        primary group stays. A ``mongod`` group the host had, which ``userdel`` deletes
        with the user, is created again with its group ID and members, and deleted again
        when its members cannot be set, so a retry starts over.

        On Ubuntu it first deletes :data:`APT_DOWNLOAD_PATH`, the .debs a failed
        install downloaded, its dependencies' included.

        :param spec: The host's bootstrap spec; only its OS is read.
        :param run_id: The run the rollback belongs to.
        :return: The step action.
        """
        pkg_manager = self._require_package_manager(spec.os)
        before = _record_entry(_RecordEntry.PACKAGES)
        planned = _record_entry(_RecordEntry.PLANNED)
        kept_group = _record_entry(_RecordEntry.MONGOD_GROUP)
        if pkg_manager == "apt-get":
            # First, so a purge stuck past its timeout cannot keep it.
            remove = [f"rm -rf {APT_DOWNLOAD_PATH}"]
            native = ["  arch=$(dpkg --print-architecture)"]
            listing = _DPKG_PACKAGES
            remnants = _record_entry(_RecordEntry.CONFIG_FILES)
            # A native package recorded by its plain name matches once dpkg qualifies it.
            compare = (
                f' | awk -v arch="$arch" -v before={before} -v remnants={remnants}'
                " 'FILENAME == before { had[$0]; next }"
                " FILENAME == remnants { rc[$0]; next }"
                ' { plain = $3 == $2 ":" arch } $3 in had || plain && $2 in had { next }'
                f" {_DPKG_INSTALLED} || {_DPKG_CONFIG_FILES}"
                " && !($3 in rc || plain && $2 in rc) { print $3 }'"
                f" {before} {remnants} -"
            )
            ours = (
                f' | awk -v arch="$arch" -v planned={planned}'
                " 'FILENAME == planned { p[$0]; next }"
                ' { n = $0; sub(":" arch "$", "", n) } $0 in p || n in p\''
                f" {planned} -"
            )
            own, own_pattern = "dpkg", "dpkg"
            purge = "dpkg --purge --force-remove-reinstreq"
            refused = (
                f"LC_ALL=C {purge} --no-act $left 2>&1 | sed -n"
                " 's/^dpkg: dependency problems prevent removal of \\(.*\\):$/\\1/p'"
            )
            settle = ["  dpkg --configure -a --force-confdef --force-confold"]
            without_record = [
                (
                    "  if dpkg -s percona-server-mongodb >/dev/null 2>&1; then"
                    f" {_APT_REMOVE} percona-server-mongodb; fi"
                ),
                "  plan=$(apt-get -s autoremove)",
                (
                    "  unused=$(printf '%s\\n' \"$plan\""
                    ' | awk \'$1 == "Remv" || $1 == "Purg" { print $2 }\''
                    f" | awk -v re={shlex.quote(_PSMDB_PACKAGES_ERE)} '$0 ~ re')"
                ),
                f'  [ -z "$unused" ] || {_APT_REMOVE} $unused',
            ]
        else:
            remove: list[str] = []
            native: list[str] = []
            listing = _RPM_PACKAGES
            compare = f" | {{ grep -vxF -f {before} || [ $? -eq 1 ]; }}"
            # rpm records no transaction that imported a key, so every key added counts.
            ours = (
                f" | awk -v planned={planned} 'FILENAME == planned {{ p[$0]; next }}"
                f" $0 in p || /^gpg-pubkey-/' {planned} -"
            )
            own, own_pattern = "rpm", "rpm-[^-]*-[^-]*"
            purge = "rpm -e"
            # rpm names the capability a package outside the set needs, not its provider.
            refused = (
                "LC_ALL=C rpm -e --test $left 2>&1 | sed -n"
                " 's/^\\t\\(.*\\) is needed by (installed) .*/\\1/p'"
                f" | awk {shlex.quote(_RPM_CAPABILITIES_AWK)}"
                " | while IFS= read -r cap; do"
                f" rpm -q --whatprovides --qf '{_RPM_NAME}'"
                ' "$cap" || true; done'
            )
            settle: list[str] = []
            without_record = [
                (
                    "  if rpm -q percona-server-mongodb >/dev/null 2>&1; then"
                    " dnf remove -y --setopt=clean_requirements_on_remove=True"
                    " percona-server-mongodb; fi"
                )
            ]
        remove += [
            f"if [ -s {before} ]; then",
            *native,
            f"  installed=$({listing})",
            f"  added=$(printf '%s\\n' \"$installed\"{compare})",
            (
                f"  if printf '%s\\n' \"$added\" | grep -qx {shlex.quote(own_pattern)}"
                f" && ! grep -qx {shlex.quote(own_pattern)} {before}; then"
            ),
            (
                f'    echo "purge_package: {before} does not list {own},'
                ' so it does not describe this host" >&2; exit 1'
            ),
            "  fi",
            # Each pass keeps what a package outside the set needs, until none does.
            f'  left=$(printf \'%s\\n\' "$added"{ours}); needed=""',
            (
                f'  while [ -n "$left" ] && more=$({refused} | grep -xF "$left"'
                " | awk '!seen[$0]++' || true) && [ -n \"$more\" ]; do"
            ),
            "    needed=$(printf '%s\\n' $needed $more)",
            "    left=$(printf '%s\\n' $left | grep -vxF \"$more\" || true)",
            "  done",
            (
                '  [ -z "$needed" ] || printf \'purge_package: kept %s, which a package'
                " the host had still needs\\n' $needed >&2"
            ),
            f'  [ -z "$left" ] || {purge} $left',
            *settle,
            "else",
            *without_record,
            "fi",
            (
                f"if {_recorded('user mongod')} && getent passwd mongod >/dev/null;"
                " then userdel mongod; fi"
            ),
            f"kept=$(cat {kept_group} 2>/dev/null || true)",
            'if [ -n "$kept" ] && ! getent group mongod >/dev/null; then',
            '  groupadd -g "$(printf \'%s\\n\' "$kept" | cut -d: -f3)" mongod',
            "  members=$(printf '%s\\n' \"$kept\" | cut -d: -f4)",
            (
                '  [ -z "$members" ] || gpasswd -M "$members" mongod'
                " || { groupdel mongod; exit 1; }"
            ),
            "fi",
            # groupdel exits 8 when the group is another account's primary group.
            (
                f"if {_recorded('group mongod')} && getent group mongod >/dev/null;"
                " then groupdel mongod || [ $? -eq 8 ]; fi"
            ),
        ]
        return _owned_step("\n".join(remove), run_id, timeout_s=120)

    def _rollback_restore_repository(
        self, spec: BootstrapSpec, run_id: str
    ) -> StepAction:
        """Put the Percona repository files back as ``configure_repository`` recorded them.

        Removes ``percona-release`` first when the run installed it, it is still there
        and the record lists no packages, so ``purge_package`` could not purge it,
        failing the step when that removal fails, then every Percona repository file,
        enabled or ``.bak``, and copies the recorded ones back, a link as a link. A host
        without a record keeps its repository files as they are. The package manager
        sees the restored repositories at its next index refresh.

        :param spec: The host's bootstrap spec; only its OS is read.
        :param run_id: The run the rollback belongs to.
        :return: The step action.
        """
        if self._require_package_manager(spec.os) == "apt-get":
            installed = "dpkg -s percona-release >/dev/null 2>&1"
            remove = f"{_APT_REMOVE} percona-release"
        else:
            installed = "rpm -q percona-release >/dev/null 2>&1"
            remove = "dnf remove -y percona-release"
        repository_dir = _os_path(PERCONA_REPOSITORY_DIRS, spec.os)
        recorded = _record_entry(_RecordEntry.REPOSITORIES)
        body = "\n".join(
            [
                f"[ -d {recorded} ] || exit 0",
                (
                    f"if [ ! -s {_record_entry(_RecordEntry.PACKAGES)} ]"
                    f" && {_recorded('package percona-release')} && {installed}; then"
                    f" {remove}; fi"
                ),
                f"rm -f {_percona_repository_files(spec.os)}",
                f"for f in {recorded}/*; do",
                f"  {_copy_entry(shlex.quote(repository_dir))}",
                "done",
            ]
        )
        return _owned_step(body, run_id, timeout_s=120)

    def _rollback_remove_data(self, spec: BootstrapSpec, run_id: str) -> StepAction:
        """Remove what the run wrote under its directories, then its record, mongosh's home with it, and marker.

        The highest directory on the data path, the log path or the OS's
        :data:`SERVICE_OUTPUT_DIRS` entry that the run created goes whole, and the log
        file goes when the run created it, each only while the directory it was made in
        is still the one the claim saw and no file system is mounted on it or below it
        (see :func:`_guarded_removal`); a directory now at the log path stays. When the
        run created no directory on the data path, the data directory is emptied, as
        ``install_package`` found it, and kept, which an existing mount point needs, when
        it is still the directory the run claimed, the same resolved path, links
        followed, device and inode, and no file system is mounted below it. Whatever
        stays, the step says so on stderr. None of this happens unless the record holds
        ``install-started``, as the run writes nothing under these paths before
        ``install_package``. The marker goes last, so a retried rollback still runs.

        :param spec: The host's bootstrap spec; its OS, data path and log path are read.
        :param run_id: The run the rollback belongs to.
        :return: The step action.
        """
        data = shlex.quote(spec.data_path)
        log = shlex.quote(spec.log_path)
        resolved = _record_entry(_RecordEntry.DATA_DIRECTORY)
        body = "\n".join(
            [
                _guarded_removal(),
                f"if [ -e {_record_entry(_RecordEntry.INSTALL_STARTED)} ]; then",
                _remove_created_directory(
                    spec.data_path,
                    (
                        f"if [ -s {resolved} ] && cd -P -- {data} 2>/dev/null"
                        f' && [ "$({_DIRECTORY_IDENTITY})" = "$(cat {resolved})" ]; then'
                        f' if mounted .; then echo "remove_data: kept what is in "{data}",'
                        " as a file system is mounted below it, or the mount table"
                        ' could not be read" >&2;'
                        " else find . -mindepth 1 -delete; fi; else"
                        f' echo "remove_data: kept what is in "{data}", which is not'
                        ' the directory recorded when the run claimed the host" >&2;'
                        " fi; cd /"
                    ),
                ),
                _remove_created_directory(
                    posixpath.dirname(spec.log_path),
                    (
                        f"if {_recorded(f'file {spec.log_path}')}; then"
                        f' if [ -d {log} ]; then echo "remove_data: kept "{log}",'
                        f' which is now a directory" >&2; else remove {log}; fi; fi'
                    ),
                ),
                _remove_created_directory(_os_path(SERVICE_OUTPUT_DIRS, spec.os), ":"),
                "fi",
                f"rm -rf {shlex.quote(RUN_RECORD_PATH)}",
                f"rm -f {OWNERSHIP_MARKER_PATH}",
            ]
        )
        return _owned_step(body, run_id, timeout_s=60)
