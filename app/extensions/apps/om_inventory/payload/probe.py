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

"""OM worker probe payload.

Runs on one executor host under the venv the ``run-python`` job template builds,
and collects, for every target named in the task config:

* its server process (pid, uptime, argv, config path) from ``ps``, matched to the
  target by **port** — a host may run several mongods, and each target's facts have
  to be its own;
* the installed version of the binary *that* process runs;
* a handful of **unauthenticated** database commands, when ``probe_database`` is set.
  The payload offers no credentials: ``hello`` answers before any login, and so does
  ``buildInfo`` up to MongoDB 8.0; from 8.1, a server with authentication enabled
  refuses ``buildInfo``. The cluster role is read from the server's config file or
  command line instead, so no credential file lives on the host.

Once per dispatch, for the host itself:

* its OS and kernel from ``/etc/os-release`` and ``uname``;
* whether it can reach Percona's repository;
* every server process running on it, and which of them PMM has no target for;
* the installed binary version, which is the whole install decision on a host that
  runs no database yet.

Prints **one JSON object per line to stdout** (NDJSON). That is the return channel:
the orchestrator streams the task log back and parses it line by line. It is used in
preference to the ``.pmm-extensions-run-result.json`` file because that file is capped at 16 KB
and silently discarded above it, while the task-log chunk store has no total cap.

The config arrives as JSON in ``NOMAD_META_CONFIG``::

    {
      "targets": [
        {"service": "sc-cfg00", "service_id": "abc123", "host": "sc-cfg00",
         "port": 27019},
        ...
      ],
      "probe_database": true,
      "connect_timeout_ms": 5000
    }

Every target is attempted even when an earlier one fails: a per-target error becomes
an ``error`` field on that target's record. The process **exits 0 regardless**, so a
partial collection is still readable. A non-zero exit is reserved for "the payload
could not start at all", which is what the orchestrator reports as a dispatch
failure rather than a probe failure.

Beyond the standard library the only import is ``pymongo``, declared as the task's
pip requirements by the dispatcher. It is imported lazily so that a run with
``probe_database`` false works on a host without it.
"""

import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess  # nosec B404 - the payload's whole job is asking the host
import sys
import time
import urllib.error
import urllib.request
from typing import Any

DEFAULT_CONNECT_TIMEOUT_MS = 5000

#: Non-secret mongod config options tracked in ``config_sha256``, as dotted paths.
#: The hashed projection keeps only these, so a secret-bearing option (a keyFile or
#: TLS/LDAP path or password) is never read, shipped, or hashed. The install's own
#: config file writes net/storage/security/replication/processManagement/systemLog;
#: dbPath, keyFile and the log path are carried as their own member facts instead.
#: A set literal, not ``frozenset(...)``: the minifier aliases a ``frozenset`` call
#: used twice, which collides with ``find_unregistered``'s own default.
CONFIG_ALLOWLIST = {
    "net.bindIp",
    "net.port",
    "net.tls.mode",
    "storage.engine",
    "replication.replSetName",
    "sharding.clusterRole",
    "security.authorization",
    "security.clusterAuthMode",
    "processManagement.fork",
    "processManagement.pidFilePath",
    "systemLog.destination",
    "systemLog.logAppend",
}

#: Where an install puts mongod's data unless told otherwise: om_bootstrap's
#: default ``data_path``, and the install form's. Free space is measured here, as
#: the install's own ``pre_check`` measures it, so the two agree about a host; a
#: parent such as ``/var/lib`` can be on another disk than a data directory
#: mounted on its own.
DEFAULT_DATA_PATH = "/var/lib/mongo"

#: Bound on captured subprocess output. These commands emit a line or two; anything
#: larger means something unexpected ran and is not worth shipping through the log.
MAX_COMMAND_OUTPUT = 8192
#: Bound on how long any one shell probe may take.
COMMAND_TIMEOUT_SEC = 15
#: The unit properties a scan reads. Restricting the read keeps a unit's ExecStart and
#: Environment, which can carry a connection string, out of the captured output and the
#: task log. The server's reader (scan_facts.SYSTEMD_PROPERTIES) keeps a subset of these.
SYSTEMD_SHOW_PROPERTIES = "ActiveState,SubState,UnitFileState,LoadState"
#: The pbm-agent unit properties the host facts read. A richer set than
#: SYSTEMD_SHOW_PROPERTIES: it adds the restart count, the main pid, the drop-ins and the
#: paths of the environment files. ExecStart, Environment and SetCredential are never
#: asked for here -- they can carry the connection string itself.
PBM_UNIT_PROPERTIES = (
    "ActiveState,SubState,UnitFileState,LoadState,NRestarts,MainPID,"
    "DropInPaths,FragmentPath,EnvironmentFiles"
)
#: The unit properties ``systemctl show`` prints on one line per entry, read as lists.
SYSTEMD_LIST_PROPERTIES = ("EnvironmentFiles",)
#: The environment files the PBM packages install, the only ones the host facts open.
#: Any other file the unit loads, such as a file of storage keys, is never read.
PBM_PACKAGE_ENV_FILES = ("/etc/default/pbm-agent", "/etc/sysconfig/pbm-agent")
#: The PBM agent systemd unit and the package that installs it.
PBM_AGENT_UNIT = "pbm-agent"
PBM_PACKAGE = "percona-backup-mongodb"
#: The pbm-agent unit's D-Bus object, and the directory systemd mounts its credentials in:
#: a ``-f`` path there names a credential.
PBM_AGENT_OBJECT = "/org/freedesktop/systemd1/unit/pbm_2dagent_2eservice"
PBM_CREDENTIALS_DIR = "/run/credentials/pbm-agent.service/"
#: The environment variable PBM reads the connection string from.
PBM_URI_ENV = "PBM_MONGODB_URI"
#: The environment file an admin may keep PBM's storage keys in, which PMM's pbm-agent
#: drop-in loads when it exists. Only its status is read, never its contents.
PBM_STORAGE_KEY_FILE = "/etc/pbm-agent/storage.env"
#: The files PMM keeps a storage key it stores on the member in, by the name the host facts
#: report each under. All but the variables, which hold no secret, are only looked for.
PBM_STORAGE_KEY_ITEMS = {
    "credential": (
        "/etc/credstore.encrypted/pbm_storage",
        "/etc/credstore/pbm_storage",
        "/etc/pbm-agent/pbm_storage",
    ),
    "drop_in": ("/etc/systemd/system/pbm-agent.service.d/60-pmm-storage.conf",),
    "variables": ("/etc/systemd/system/pbm-agent.service.d/60-pmm-storage.env",),
    "previous": ("/var/lib/pmm-extensions/om-backup/storage-key-previous",),
}
#: What the name of any of them ends with while it is written.
PBM_STAGING_SUFFIX = ".new"
#: The variable that names the key by its id in PMM, a UUID that says nothing of the key.
PBM_STORAGE_KEY_REF_ENV = b"PMM_STORAGE_KEY_REF"
#: The words reported in place of an id: there is no such variable, or it is no UUID.
PBM_KEY_REF_ABSENT = "absent"
PBM_KEY_REF_INVALID = "invalid"
#: The states the storage key file is reported in: absent when ``/etc/pbm-agent`` is
#: missing, or when it is a directory root owns that no group or other user can write
#: and holds no file; ok when that directory holds a regular file root owns with no group
#: or other permission bit; too_open for anything else.
PBM_KEY_FILE_ABSENT = "absent"
PBM_KEY_FILE_OK = "ok"
PBM_KEY_FILE_TOO_OPEN = "too_open"
#: Bound on captured PBM output. A cluster status with many backups is far larger than the
#: line or two the other probes emit, so it has its own cap (256 KiB) rather than
#: MAX_COMMAND_OUTPUT.
PBM_OUTPUT_CAP = 262144
#: Time budget for one PBM call and for all PBM calls on the host, so the probe stays well
#: inside the task timeout even when a call hangs.
PBM_CALL_TIMEOUT_SEC = 15
PBM_BUDGET_SEC = 60
#: The status sections read one per call, because ``pbm status`` stops at the first section
#: that fails and the ``pitr`` section reads the config.
#: ``running`` is before ``backups``, so the list is never older than the operation.
PBM_STATUS_SECTIONS = ("cluster", "running", "pitr", "backups")
#: The collections in ``admin`` PBM keeps the locks of its operations in.
PBM_LOCK_COLLECTIONS = ("pbmLock", "pbmLockOp")
#: How ``pbm status`` fails while a restore holds its lock and has no record yet.
PBM_UNRECORDED_RESTORE = "get status of running: get restore info: not found"
#: The ``pbm logs`` read of the storage resyncs at info level and above. A resync logs its
#: outcome last, so the newest 100 entries hold the newest resync's outcome once it has one.
PBM_RESYNC_LOG_ARGS = ("logs", "-e", "resync", "-s", "I", "-t", "100", "-o", "json")
#: The ``pbm logs`` messages a scan keeps, each when a message is the text or starts with
#: it and ``:``. Every other message is dropped on the host, since PBM's error text can
#: quote the storage endpoint and bucket; the server's parser
#: (``app.extensions.apps.shared.om.pbm.parse.storage_not_initialized``) reads these.
PBM_LOG_MESSAGES = ("succeed", "resync: init storage")
#: Non-secret ``pbm config`` field paths kept per storage type, dotted under
#: ``storage.<type>``. Everything not listed is dropped, so a field PBM adds later is
#: omitted until it is added here rather than shipped unreviewed.
PBM_CONFIG_KEEP = {
    "s3": (
        "region",
        "endpointUrl",
        "forcePathStyle",
        "bucket",
        "prefix",
        "maxUploadParts",
        "storageClass",
        "insecureSkipTLSVerify",
        "serverSideEncryption.sseAlgorithm",
    ),
    "azure": ("account", "container", "prefix", "endpointUrl"),
    "gcs": ("bucket", "prefix", "chunkSize"),
    "filesystem": ("path",),
    "oci": ("region", "endpointUrl", "bucket", "prefix", "namespace", "compartmentId"),
}
#: Non-secret config field paths kept outside the storage block, dotted from the root.
PBM_CONFIG_KEEP_COMMON = (
    "pitr.enabled",
    "pitr.oplogSpanMin",
    "pitr.compression",
    "pitr.compressionLevel",
    "backup.oplogSpanMin",
    "backup.compression",
    "backup.compressionLevel",
    "restore.batchSize",
    "restore.numInsertionWorkers",
    "restore.numDownloadWorkers",
    "lifecycle.enabled",
    "lifecycle.purgeFailed",
    "lifecycle.dailyRetention",
    "lifecycle.weeklyRetention",
    "lifecycle.monthlyRetention",
)
#: Secret ``pbm config`` field paths per storage type, dotted under ``storage.<type>``.
#: They are reported as ``set``, ``not_set`` or ``not_reported`` and their value is never
#: read: a release before 2.13.0 omits them (``not_reported``), 2.13.0+ masks them with
#: ``***`` (``set``). Matched without regard to case against the config's own keys.
PBM_CONFIG_SECRETS = {
    "s3": (
        "credentials.access-key-id",
        "credentials.secret-access-key",
        "credentials.session-token",
        "serverSideEncryption.sseCustomerKey",
    ),
    "azure": ("credentials.key",),
    "gcs": (
        "credentials.privateKey",
        "credentials.HMACAccessKey",
        "credentials.HMACSecret",
    ),
    "oci": ("privateKey", "privateKeyPassphrase", "sseCustomerKey"),
}
#: The states a secret field is reported in.
PBM_SECRET_SET = "set"
PBM_SECRET_NOT_SET = "not_set"
PBM_SECRET_NOT_REPORTED = "not_reported"
STATUS_OK = "ok"
STATUS_FAILED = "failed"
#: The ``sharding.clusterRole`` values :func:`parse_cluster_role` reports.
CLUSTER_ROLE_CONFIGSVR = "configsvr"
CLUSTER_ROLE_SHARDSVR = "shardsvr"
#: Matches the ``clusterRole`` key and its value in block, flow-mapping and quoted-key form.
_CLUSTER_ROLE_PATTERN = re.compile(
    r"""(?:^|[{,\s])["']?clusterRole["']?\s*:\s*["']?([A-Za-z]+)"""
)


def load_config():
    """Return the task config parsed from ``NOMAD_META_CONFIG``.

    :return: The config mapping.
    """
    raw = os.environ.get("NOMAD_META_CONFIG")
    if not raw:
        print("NOMAD_META_CONFIG is not set", file=sys.stderr)
        sys.exit(1)
    try:
        return json.loads(raw)
    except ValueError as err:
        print(f"NOMAD_META_CONFIG is not valid JSON: {err}", file=sys.stderr)
        sys.exit(1)


def run_command(args):
    """Run ``args`` and return its trimmed stdout, or ``None`` on any failure.

    Every shell probe here is best-effort: a missing binary, a non-zero exit, or a
    timeout yields ``None`` rather than aborting the record. The point is to collect
    what this host can tell us, not to insist it tells us everything.

    :param args: The argv list to execute.
    :return: The command's stdout stripped of surrounding whitespace, or ``None``.
    """
    try:
        completed = subprocess.run(  # nosec B603 - argv is a literal list, never a shell string, and every element is a constant from SERVER_PROGRAMS
            args,
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SEC,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if completed.returncode != 0:
        return None
    return completed.stdout[:MAX_COMMAND_OUTPUT].strip() or None


def collect_os_facts():
    """Return the host's OS and kernel identity.

    :return: A mapping of OS facts; values are ``None`` where unavailable.
    """
    os_release = {}
    try:
        with open("/etc/os-release", encoding="utf-8") as handle:
            for line in handle:
                if "=" not in line:
                    continue
                key, _, value = line.partition("=")
                os_release[key.strip()] = value.strip().strip('"')
    except OSError:
        pass
    return {
        "os_name": os_release.get("PRETTY_NAME") or os_release.get("NAME"),
        "os_id": os_release.get("ID"),
        "os_version_id": os_release.get("VERSION_ID"),
        "kernel": platform.release(),
        "arch": platform.machine(),
        "hostname": platform.node(),
    }


#: The server programs a member may run. A shard, config server or arbiter runs
#: ``mongod``; a router runs ``mongos`` and no mongod at all, so looking only for
#: mongod reports every healthy router as down.
SERVER_PROGRAMS = ("mongod", "mongos")


def process_facts(process):
    """Format one server process as a record's ``process`` sub-document.

    :param process: The process, or ``None`` when none was found for this subject.
    :return: The sub-document. ``running`` is ``False`` and every other value is
        ``None`` when there was no process, which is what tells "this service is not
        running" from "this service is running and we could not read its argv".
    """
    if process is None:
        return {
            "running": False,
            "program": None,
            "pid": None,
            "uptime_sec": None,
            "argv": None,
            "config_path": None,
            "cluster_role": None,
        }
    return {
        "running": True,
        "program": process.get("program"),
        "pid": process.get("pid"),
        "uptime_sec": process.get("uptime_sec"),
        "argv": process.get("argv"),
        "config_path": process.get("config_path"),
        "cluster_role": process.get("cluster_role"),
    }


def match_process(processes, port):
    """Return the server process that serves one target's port.

    By **port**, because that is the only thing a target and a process have in
    common: the name is PMM's and the argv is the process's. Matching by port is
    what stops every service on a host sharing one process's facts: collecting the
    first ``ps`` line once and copying it into every target record would report one
    argv, one config path, one uptime and one installed version for three mongods,
    while their database facts came from their own ports. That would make the
    upgraded-but-not-restarted divergence this payload exists to catch wrong for
    every service on the host but one, and would report a mongos beside a mongod as
    itself a mongod.

    A **single** server process is attributed to the target without matching, because
    a mongod started without an explicit port has no port to match on — every mongod
    on the default 27017 with no ``port:`` in its config file is that case, and
    refusing to attribute the one process running there would report the commonest
    host in any estate as stopped.

    With several running the port has to match, and a target whose port belongs to
    none of them is reported as not running. That is the honest answer: another
    service's argv is not this service's.

    :param processes: Every server process found on the host.
    :param port: The target's port.
    :return: The process serving it, or ``None``.
    """
    if not processes:
        return None
    if len(processes) == 1:
        return processes[0]
    for process in processes:
        if port is not None and process.get("port") == port:
            return process
    return None


def parse_config_path(argv):
    """Read the ``--config`` path out of a server's command line.

    :param argv: The full command line.
    :return: The configuration file path, or ``None``.
    """
    tokens = argv.split()
    for index, token in enumerate(tokens):
        if token in ("-f", "--config") and index + 1 < len(tokens):
            return tokens[index + 1]
        if token.startswith("--config="):
            return token.split("=", 1)[1]
    return None


def read_config_lines(config_path):
    """Yield each line of a server's configuration file, stripped.

    A byte that is not UTF-8, such as a Latin-1 comment, is replaced rather than
    raised on, so it cannot fail the scan of the whole host.

    :param config_path: The configuration file, or ``None``.
    :return: The stripped lines, or none when there is no path or the file cannot be
        read.
    """
    if not config_path:
        return
    try:
        with open(config_path, encoding="utf-8", errors="replace") as handle:
            for raw_line in handle:
                yield raw_line.strip()
    except OSError:
        return


def parse_port(argv, config_path):
    """Determine the port a server process listens on.

    The command line wins when it carries one. Otherwise the configuration file is
    read, because that is where the port usually lives — every node in the sandbox
    is started as ``mongod --config <file>`` with the port set inside it, so an
    argv-only reading would find nothing on any of them.

    :param argv: The full command line.
    :param config_path: The configuration file the process was started with.
    :return: The port as an int, or ``None`` when neither source names one.
    """
    tokens = argv.split()
    for index, token in enumerate(tokens):
        if token == "--port" and index + 1 < len(tokens):  # nosec B105 - a mongod flag, not a password
            if tokens[index + 1].isdigit():
                return int(tokens[index + 1])
        if token.startswith("--port="):
            value = token.split("=", 1)[1]
            if value.isdigit():
                return int(value)

    for line in read_config_lines(config_path):
        # Matches the YAML `port: 27018` and the legacy `port=27018` alike,
        # without taking a YAML parser as a dependency on the host.
        if not line.startswith("port"):
            continue
        remainder = line[len("port") :].lstrip()
        if remainder.startswith((":", "=")):
            value = remainder[1:].strip().split("#")[0].strip()
            if value.isdigit():
                return int(value)
    return None


def parse_cluster_role(argv, config_path):
    """Read the sharding cluster role a mongod runs under, without a login.

    The command line wins when it carries ``--configsvr`` or ``--shardsvr`` as an
    argument of its own; otherwise the configuration file's ``sharding.clusterRole``
    is read, the same credential-free source :func:`parse_port` already reads for the
    port, because a config server ordinarily declares its role inside that file
    rather than on argv. The key is read as a block line (``clusterRole: configsvr``),
    inside a single-line flow mapping (``sharding: {clusterRole: configsvr}``), or
    with a quoted key or value; a multi-line flow mapping is not read. A comment is
    ignored, and the first ``clusterRole`` found decides.

    :param argv: The full command line.
    :param config_path: The configuration file the process was started with.
    :return: :data:`CLUSTER_ROLE_CONFIGSVR`, :data:`CLUSTER_ROLE_SHARDSVR`, or
        ``None`` when neither source names one of them.
    """
    tokens = argv.split()
    if "--configsvr" in tokens:
        return CLUSTER_ROLE_CONFIGSVR
    if "--shardsvr" in tokens:
        return CLUSTER_ROLE_SHARDSVR
    for line in read_config_lines(config_path):
        match = _CLUSTER_ROLE_PATTERN.search(line.split("#", 1)[0])
        if match is None:
            continue
        value = match.group(1)
        if value in (CLUSTER_ROLE_CONFIGSVR, CLUSTER_ROLE_SHARDSVR):
            return value
        return None
    return None


def parse_keyfile_path(config_path):
    """Read the keyFile path a mongod runs under, without a login.

    Reads ``security.keyFile`` from the configuration file, the same credential-free
    source :func:`parse_cluster_role` reads for the cluster role; only the path is
    taken, never the keyFile's secret contents. A quoted value is read without its
    quotes.

    :param config_path: The configuration file the process was started with.
    :return: The keyFile path, or ``None`` when the file names none.
    """
    if not config_path:
        return None
    try:
        with open(config_path, encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line.startswith("keyFile"):
                    continue
                remainder = line[len("keyFile") :].lstrip()
                if remainder.startswith(":"):
                    return remainder[1:].split("#")[0].strip().strip("\"'") or None
    except OSError:
        return None
    return None


def parse_config_options(config_path):
    """Return the allowlisted mongod config options as a flat dotted map.

    Reads the configuration file line by line, tracking block nesting by indentation,
    and keeps only the options named in :data:`CONFIG_ALLOWLIST`; a secret-bearing
    option is never retained, so nothing secret is hashed or shipped. A quoted value
    keeps its text without the quotes, and an inline ``#`` comment is dropped.

    :param config_path: The configuration file the process was started with.
    :return: The allowlisted options, keyed by dotted path.
    """
    if not config_path:
        return {}
    try:
        with open(config_path, encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError:
        return {}
    options = {}
    stack = []
    for raw_line in lines:
        line = raw_line.rstrip("\n")
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        indent = len(line) - len(line.lstrip(" "))
        while stack and stack[-1][0] >= indent:
            stack.pop()
        key, _, remainder = stripped.partition(":")
        key = key.strip().strip("\"'")
        value = remainder.strip()
        if not value:
            stack.append((indent, key))
            continue
        parents = []
        for _, parent_key in stack:
            parents.append(parent_key)
        parents.append(key)
        dotted = ".".join(parents)
        if dotted in CONFIG_ALLOWLIST:
            options[dotted] = value.split(" #")[0].strip().strip("\"'")
    return options


def config_sha256(options):
    """Hash the allowlisted config projection canonically, or ``None`` when empty.

    Matches ``app.extensions.apps.shared.om.classification.config_sha256``: the hex
    SHA-256 of the projection's canonical JSON, so the scan and the payload agree on a
    config's digest. Returns ``None`` when no allowlisted option was read, so an
    unreadable config yields no fact rather than the digest of an empty projection.

    :param options: The allowlisted options from :func:`parse_config_options`.
    :return: The hex digest, or ``None`` when ``options`` is empty.
    """
    if not options:
        return None
    canonical = json.dumps(options, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()



def collect_server_processes():
    """Return every mongod and mongos running on this host.

    The one enumeration everything else is derived from: which processes PMM has no
    service for (:func:`find_unregistered`), and which process belongs to a given
    target (:func:`match_process`). Both need every line, so both read this.

    Each of :data:`SERVER_PROGRAMS` is asked for, not just the first that answers: a
    router runs ``mongos`` and no mongod at all, so looking only for mongod reports
    every healthy router as down, and a host running both has to report both.

    ``ps`` rather than ``/proc`` so the payload behaves the same on any host the
    executor runs on; ``etimes`` gives uptime in seconds directly.

    :return: One mapping per server process, each with its program, pid, uptime,
        port, configuration path, cluster role and command line.
    """
    processes = []
    for program in SERVER_PROGRAMS:
        output = run_command(["ps", "-o", "pid=,etimes=,args=", "-C", program])
        if not output:
            continue
        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split(None, 2)
            if len(parts) < 3:
                continue
            pid, etimes, argv = parts
            config_path = parse_config_path(argv)
            processes.append(
                {
                    "program": program,
                    "pid": int(pid) if pid.isdigit() else None,
                    "uptime_sec": int(etimes) if etimes.isdigit() else None,
                    "port": parse_port(argv, config_path),
                    "config_path": config_path,
                    "cluster_role": parse_cluster_role(argv, config_path),
                    "argv": argv,
                }
            )
    return processes


def matched_process_pids(processes, targets):
    """Return the pid of every process :func:`match_process` already attributed.

    Resolved the same way :func:`probe` resolves it per target, so :func:`main` can
    tell :func:`find_unregistered` which processes are already spoken for — before
    it applies its own, coarser port filter.

    :param processes: Every server process found on the host.
    :param targets: The configured targets, each carrying a ``port``.
    :return: The pids already attributed to a target.
    """
    matched = set()
    for target in targets:
        process = match_process(processes, target.get("port"))
        if process is not None and process.get("pid") is not None:
            matched.add(process["pid"])
    return matched


def find_unregistered(processes, targets, matched_pids=frozenset()):
    """Return the server processes no target accounts for.

    A "target" is a service PMM has registered and asked us to probe, identified by
    its port. Anything else listening is a database PMM does not know about —
    normal rather than exotic, because an arbiter holds no data and therefore no user
    documents, so SCRAM cannot authenticate and ``pmm-admin add mongodb`` fails for
    it. Any estate with arbiters and authentication enabled has them.

    A process whose port could not be determined is reported as unregistered rather
    than dropped: it cannot be matched to a target, and silently discarding a running
    database would be exactly the dishonesty this list exists to prevent. That rule
    on its own double-counts one case, though: a lone mongod with no explicit port has
    no port to match here either, so without ``matched_pids`` it would land in this
    list *and* be the process :func:`match_process` already attributed to a target —
    one running database reported as both a healthy service and a stranger.
    ``matched_pids`` is how :func:`main` excludes it before the port filter runs.

    :param processes: Every server process found on the host.
    :param targets: The configured targets, each carrying a ``port``.
    :param matched_pids: Pids :func:`match_process` already attributed to a target;
        excluded regardless of what the port filter below would otherwise say.
    :return: The processes that matched no target.
    """
    # Explicit loops rather than comprehensions: the Tasks layer minifies this file
    # before dispatch (see build_uri's note above), and ``hoist_literals`` aliases a
    # comprehension's loop variable onto the hoisted "pid" literal this function also
    # reads. From 3.12 a comprehension is inlined into the enclosing function (PEP
    # 709), which turns that name into a function local left unbound once the
    # comprehension ends, so the later read raises ``UnboundLocalError``. Measured on
    # the whole-file minified payload: 3.12.2 and 3.12.3 raise, 3.12.4 onwards do
    # not, and neither do 3.9, 3.11, 3.13 or 3.14. Ubuntu 24.04 ships 3.12.3 as its
    # system python, and this runs on whatever the monitored host has. A generator
    # expression is unaffected — PEP 709 inlines comprehensions only.
    registered_ports = set()
    for target in targets:
        port = target.get("port")
        if port is not None:
            registered_ports.add(port)
    unregistered = []
    for process in processes:
        if process.get("pid") in matched_pids:
            continue
        if process.get("port") is None or process["port"] not in registered_ports:
            unregistered.append(process)
    return unregistered


def collect_binary_version(program=None):
    """Return the installed server binary's version string, or ``None``.

    Read from the binary rather than from the database so it is available even when
    the database is unreachable or ``probe_database`` is off — an upgrade check
    needs the installed version, not the running one.

    Asks the program the member actually runs: a router's ``mongos --version``
    prints ``mongos version v…`` where mongod prints ``db version v…``, so both
    markers are accepted. Falls back to ``mongod`` when no process was found, since
    the binary is usually installed even when nothing is running.

    :param program: The server program the subject actually runs, as
        :func:`match_process` resolved it.
    :return: The version, e.g. ``7.0.39-21``, or ``None``.
    """
    output = run_command([program or "mongod", "--version"])
    if not output:
        return None
    first = output.splitlines()[0].strip()
    # "db version v7.0.14-8" / "mongos version v7.0.39-21" -> the bare version
    for marker in ("db version v", "mongos version v"):
        if marker in first:
            return first.split(marker, 1)[1].strip()
    return first


def binary_version(program, cache):
    """Return one program's installed version, asking each program only once.

    A cache rather than a call per target: the version is a property of the binary,
    not of the service, so a host running six mongods would otherwise fork ``mongod
    --version`` six times for one answer. Keyed by program, because a host running a
    mongos beside a mongod has two binaries and two answers.

    :param program: The program to ask, or ``None`` to take the default binary.
    :param cache: Versions already collected, keyed by program. Updated in place.
    :return: The version string, or ``None``.
    """
    if program not in cache:
        cache[program] = collect_binary_version(program)
    return cache[program]


def build_uri(target, connect_timeout_ms):
    """Return the connection URI for one target.

    No credentials are ever spliced in: the payload never logs in.
    ``directConnection=true`` makes its commands report *this* node rather than
    whichever member the driver would otherwise elect to talk to; per-node facts are
    the point.

    :param target: The target mapping carrying ``host`` and ``port``.
    :param connect_timeout_ms: Connect and server-selection timeout.
    :return: The MongoDB connection URI.
    """
    options = [
        "directConnection=true",
        f"connectTimeoutMS={connect_timeout_ms}",
        f"serverSelectionTimeoutMS={connect_timeout_ms}",
    ]
    # Every value is bound to a name before the f-string rather than subscripted or
    # joined inside it. That is not style: the Tasks layer runs this file through
    # ``python-minifier`` before dispatch, and the minifier normalises inner string
    # quotes to double — turning ``{target['host']}`` into ``{target["host"]}``,
    # which is a quote nested inside a double-quoted f-string. That is PEP 701 syntax
    # and parses only on Python 3.12 and later.
    #
    # The payload runs on whatever Python a monitored host happens to have, which is
    # not ours to choose: this workspace's own pmm-server carries 3.9, where the
    # minified line was a SyntaxError and every probe of that host failed. Keeping
    # expressions out of f-strings is what stops the minifier being able to produce
    # the construct at all.
    host = target["host"]
    port = target["port"]
    query = "&".join(options)
    return f"mongodb://{host}:{port}/?{query}"


def collect_database_facts(target, connect_timeout_ms):
    """Return facts read from the database for one target, or why there are none.

    The payload offers no credentials: after ``ping`` it runs only ``buildInfo`` and
    ``hello``. Every mongod, an arbiter included, answers ``hello`` before any login.
    From MongoDB 8.1, a server with authentication enabled refuses ``buildInfo``; the
    refusal is kept in ``command_errors`` and the running version stays unset.

    Failing to reach the database is a target-level failure: the result carries
    ``error`` (see :func:`describe_database_error`), ``error_type`` (the exception
    class name) and ``error_code`` (the server's error code, ``None`` where there is
    none), and no facts.

    Once connected, each command is run independently so one failure does not lose
    the others.

    :param target: The target mapping carrying ``host`` and ``port``.
    :param connect_timeout_ms: Connect and server-selection timeout.
    :return: A mapping of database facts and per-command errors, or of the
        target-level ``error``, ``error_type`` and ``error_code``.
    """
    from pymongo.errors import PyMongoError

    try:
        facts = query_database(build_uri(target, connect_timeout_ms))
    except PyMongoError as err:
        facts = {
            "error": describe_database_error(err, target, connect_timeout_ms),
            # Structured beside the text, so the orchestrator can tell an unreachable
            # server (``ServerSelectionTimeoutError``, no code) from another failure
            # without parsing the message.
            "error_type": type(err).__name__,
            "error_code": getattr(err, "code", None),
        }
    return summarise_database_facts(facts)


def query_database(uri):
    """Run every fact command against one server.

    :param uri: The server's connection URI, from :func:`build_uri`.
    :return: The command output, and ``command_errors`` for the commands that failed.
    :raises PyMongoError: When the server cannot be queried at all.
    """
    from pymongo import MongoClient
    from pymongo.errors import PyMongoError

    facts: dict[str, Any] = {}
    client = MongoClient(uri)
    try:
        admin = client.admin
        # Ping first: ``MongoClient`` is lazy, so an unreachable server would
        # otherwise surface only as per-command errors and leave the record ``ok``.
        # It also costs one connect timeout instead of one per command.
        admin.command("ping")
        for key, command in (
            ("build_info", "buildInfo"),
            ("hello", "hello"),
        ):
            try:
                facts[key] = json.loads(json.dumps(admin.command(command), default=str))
            except PyMongoError as err:
                facts.setdefault("command_errors", {})[key] = str(err)
    finally:
        client.close()
    return facts


def describe_database_error(err, target, connect_timeout_ms):
    """Say why the database could not be queried, in terms an operator can act on.

    pymongo's own text is written for whoever debugs the driver: a server-selection
    timeout comes with the driver's topology description, which buries the one fact
    that matters - the address that did not answer. Anything not recognised here keeps
    pymongo's text.

    :param err: What the driver raised.
    :param target: The target mapping carrying ``host`` and ``port``.
    :param connect_timeout_ms: Connect and server-selection timeout.
    :return: The description.
    """
    host = target["host"]
    port = target["port"]
    if type(err).__name__ == "ServerSelectionTimeoutError":
        # pymongo appends ", Timeout: ..., Topology Description: ..." to the
        # per-server errors, and " (configured timeouts: ...)" to each of those.
        cause = str(err).split(", Timeout: ", 1)[0]
        cut = cause.find(" (configured timeouts:")
        if cut != -1:
            cause = cause[:cut]
        cause = cause.removeprefix(f"{host}:{port}: ")
        # A filtered port gives either, depending on whether the connect or the
        # server-selection timeout fires first; both are set to the same value.
        if cause in ("", "No servers found yet", "timed out"):
            seconds = connect_timeout_ms / 1000
            return f"no answer from {host}:{port} within {seconds:g}s"
        return f"could not connect to {host}:{port}: {cause}"
    details = getattr(err, "details", None)
    if isinstance(details, dict) and details.get("errmsg"):
        return str(details["errmsg"])
    return str(err)


def determine_vendor(build_info):
    """Return who built this binary, from ``buildInfo``'s own fields.

    ``psmdbVersion`` is a field Percona's fork adds to ``buildInfo`` that upstream
    MongoDB has no code to emit, so its presence is a positive identification, not
    a heuristic — confirmed against a running Percona Server for MongoDB node
    (``psmdbVersion`` present, ``modules: []``) and a running MongoDB Enterprise
    node (no ``psmdbVersion`` key at all, ``modules: ["enterprise"]``). Without
    that field, ``modules`` is the documented signal for Enterprise versus
    Community — but on its own it cannot tell Percona from Community, since
    Percona's ``modules`` is also empty.

    :param build_info: The ``buildInfo`` command's output, or ``{}`` when it
        was not collected.
    :return: ``"Percona"``, ``"MongoDB Enterprise"``, ``"MongoDB Community"``,
        or ``None`` when ``build_info`` is empty.
    """
    if not build_info:
        return None
    if build_info.get("psmdbVersion"):
        return "Percona"
    if "enterprise" in (build_info.get("modules") or []):
        return "MongoDB Enterprise"
    return "MongoDB Community"


#: The keys of the collected facts that say why they are missing, not what they are.
ERROR_KEYS = ("error", "error_type", "error_code", "command_errors")


def summarise_database_facts(facts):
    """Copy the few fields worth having to the top level of the record.

    The raw command output stays under ``raw``; the summary is what becomes
    VictoriaMetrics labels and Postgres columns downstream, and what a human reads
    first in the task log.

    :param facts: The collected command output.
    :return: The facts with a flat summary merged in.
    """
    build_info = facts.get("build_info") or {}
    hello = facts.get("hello") or {}
    summary = {
        "db_version": build_info.get("version"),
        "git_version": build_info.get("gitVersion"),
        "vendor": determine_vendor(build_info),
        "is_writable_primary": hello.get("isWritablePrimary"),
        "is_arbiter": hello.get("arbiterOnly"),
        "msg": hello.get("msg"),
        "set_name": hello.get("setName"),
    }
    for key in ERROR_KEYS:
        if key in facts:
            summary[key] = facts[key]
    summary["raw"] = {
        key: value for key, value in facts.items() if key not in ERROR_KEYS
    }
    return summary


def probe(target, config, host_facts, processes=(), versions=None):
    """Build the complete record for one target.

    ``host_facts`` are the ones that genuinely belong to the machine and are shared;
    the process and the installed version are resolved **per target**, from the
    process serving its port. Sharing those was what made a multi-mongod host report
    the same argv and the same installed version for every service on it.

    :param target: The target mapping carrying ``service``, ``service_id``, ``host``,
        ``port``.
    :param config: The task config.
    :param host_facts: The already-collected host-level facts, shared across targets
        because every target on this dispatch runs on the same executor host.
    :param processes: Every server process found on the host.
    :param versions: Installed versions already read, keyed by program. Updated in
        place so each binary is asked once per dispatch.
    :return: The record to print as one NDJSON line.
    """
    record = {
        "service": target.get("service"),
        # Echoed straight back: this is PMM's service id, and dispatch.py keys its
        # parsed records by it rather than by ``service`` alone, because two
        # same-named services on one host are not two same-id services.
        "service_id": target.get("service_id"),
        "host": target.get("host"),
        "port": target.get("port"),
        "collected_at": int(time.time()),
        "status": STATUS_OK,
    }
    record.update(host_facts)

    process = match_process(processes, target.get("port"))
    record["process"] = process_facts(process)
    # The program this service actually runs, so a mongos reports a mongos version.
    # ``None`` falls back to the default binary in :func:`collect_binary_version`,
    # which is what a stopped service wants: what is *installed* is still the answer
    # to "is this host ready to run the version we expect".
    record["binary_version"] = binary_version(
        process.get("program") if process else None,
        versions if versions is not None else {},
    )

    if not config.get("probe_database", True):
        record["database"] = None
        return record

    config_path = process.get("config_path") if process else None
    options = parse_config_options(config_path)
    config_facts = {
        "config_file": config_path,
        "config_sha256": config_sha256(options),
        "tls_mode": options.get("net.tls.mode"),
        "keyfile_path": parse_keyfile_path(config_path),
    }
    # An uninstall-readiness scan reads the marker (the proof this is PMM's own) and
    # the sizes of everything a teardown would remove, from this member's own paths.
    if config.get("collect_removal"):
        record["marker_run_id"] = read_marker()
        record["removal_sizes"] = removal_sizes(
            {
                "data": options.get("storage.dbPath") or DEFAULT_DATA_PATH,
                "config": config_path,
                "keyfile": config_facts["keyfile_path"],
                "log": options.get("systemLog.path"),
                "marker": OM_MARKER_PATH,
            }
        )
    try:
        record["database"] = collect_database_facts(
            target,
            config.get("connect_timeout_ms") or DEFAULT_CONNECT_TIMEOUT_MS,
        )
        if record["database"].get("error"):
            record["status"] = STATUS_FAILED
            record["error"] = record["database"]["error"]
            record["error_type"] = record["database"].get("error_type")
            record["error_code"] = record["database"].get("error_code")
    except Exception as err:  # noqa: BLE001 - one target must not abort the rest
        error_type = type(err).__name__
        record["status"] = STATUS_FAILED
        record["error"] = f"{error_type}: {err}"
        record["error_type"] = error_type
        record["error_code"] = None
        record["database"] = None

    present = {key: value for key, value in config_facts.items() if value}
    if present:
        database = record.get("database")
        if not isinstance(database, dict):
            database = {}
            record["database"] = database
        database.update(present)
    return record


#: The file every Percona repository client needs before it can install anything.
#: Small (about 3 KB), stable, and *load-bearing* — an unreachable packaging key is a
#: real install blocker rather than a synthetic reachability check, which is what makes
#: it worth fetching rather than pinging the host.
DEFAULT_REPO_URL = "https://repo.percona.com/percona/yum/PERCONA-PACKAGING-KEY"

#: What the packaging key's body starts with. Checked so that a proxy or captive
#: portal answering 200 with its own page is reported as unreachable rather than as a
#: healthy repository — which is the failure a status-code-only check gets wrong, and
#: the one most likely in the networks this exists to describe.
PACKAGING_KEY_MARKER = b"-----BEGIN PGP PUBLIC KEY BLOCK-----"

def redact_userinfo(url):
    """Return ``url`` with any ``user:pass@`` replaced by ``***@``.

    Proxy URLs commonly carry credentials, and this value is stored on the host's
    ``observed`` document and served from ``GET /hosts`` to every API-authenticated
    caller — so reporting it verbatim, which is what this did, publishes a secret to
    a wider audience than the environment variable it came from. The
    ``anonymize_mask`` on the dispatch does not help: it covers task logs, and the
    value's route out is the JSONB column.

    Redacting only the userinfo keeps every diagnostic property the value has. Which
    proxy is in effect — scheme, host, port — is what makes a refused connection
    explainable, and none of it is secret.

    :param url: The proxy URL as configured, or ``None``.
    :return: The URL with credentials removed, or the input unchanged when it carries
        none.
    """
    if not url:
        return url
    scheme, separator, remainder = url.partition("://")
    if not separator:
        scheme, separator, remainder = "", "", url
    if "@" not in remainder:
        return url
    # ``rpartition``: a password may legitimately contain an encoded ``@``, and the
    # host is whatever follows the last one.
    host = remainder.rpartition("@")[2]
    return f"{scheme}{separator}***@{host}"


#: Short on purpose. This runs once per dispatch on the request path of a sweep, and
#: "the repository is slow" is itself the finding — a package manager with a 30-second
#: stall is not usable in practice, so waiting 30 seconds to discover that adds nothing.
DEFAULT_REPO_TIMEOUT = 8


def collect_repo_facts(config):
    """Return whether this host can actually reach Percona's repository.

    An HTTPS GET rather than a ping or a TCP connect, because the failures worth
    catching all live above that layer: DNS that resolves nowhere useful, a TLS
    interception appliance with a certificate the host does not trust, a proxy that
    allows CONNECT but blocks this origin, a transparent cache serving 403. Every one
    of those passes a ping and fails ``yum install``.

    The proxy in effect is reported alongside the result, because without it the
    result cannot be explained: "connection refused" from a host with no proxy and
    from a host behind a broken one are the same string and completely different
    problems. Its credentials are not, though: the value goes through
    :func:`redact_userinfo` first, because it is stored and then served from
    ``GET /hosts``, and ``http://user:pass@proxy:3128`` is an ordinary way to write
    that variable.

    Never raises: a repository check failing must not cost the caller the OS, process
    and version facts collected beside it.

    :param config: The task config, which may carry ``repo_url`` and
        ``repo_timeout``.
    :return: A mapping describing the attempt.
    """
    url = config.get("repo_url") or DEFAULT_REPO_URL
    timeout = config.get("repo_timeout") or DEFAULT_REPO_TIMEOUT
    proxy = (
        os.environ.get("https_proxy")
        or os.environ.get("HTTPS_PROXY")
        or os.environ.get("http_proxy")
        or os.environ.get("HTTP_PROXY")
    )
    facts = {
        "url": url,
        "reachable": False,
        "status_code": None,
        "latency_ms": None,
        "proxy": redact_userinfo(proxy),
        "error": None,
    }

    started = time.time()
    try:
        # urllib honours the proxy environment variables by default, which is the
        # behaviour wanted here: the check should go the same way a package manager
        # would rather than a way only this payload knows about.
        request = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310  # nosec B310 - REPO_URL is a StrHttpUrl, so http/https only
            # Read the body rather than trusting the status line. A proxy or captive
            # portal answering 200 with its own HTML is a failure that a status-only
            # check reports as success, and reading is what a package manager does.
            body = response.read(len(PACKAGING_KEY_MARKER) + 64)
            facts["status_code"] = response.status
            facts["reachable"] = PACKAGING_KEY_MARKER in body
            if not facts["reachable"]:
                facts["error"] = (
                    "the response did not look like the packaging key -- something "
                    "answered, but not the repository"
                )
    except urllib.error.HTTPError as err:
        facts["status_code"] = err.code
        facts["error"] = f"HTTP {err.code}: {err.reason}"
    except Exception as err:  # noqa: BLE001 - a repo check must not fail the sweep
        facts["error"] = f"{type(err).__name__}: {err}"
    facts["latency_ms"] = int((time.time() - started) * 1000)
    return facts


#: Package-manager binaries checked, in the order tried and paired with the name
#: reported. First match wins. ``dnf`` before ``yum`` because RHEL8+ symlinks the
#: latter to the former — checking ``dnf`` first reports the tool the host's own
#: package metadata actually understands.
_PACKAGE_MANAGERS = (
    ("apt-get", "apt"),
    ("dnf", "dnf"),
    ("yum", "yum"),
    ("zypper", "zypper"),
)


def collect_install_readiness():
    """Return facts describing whether this host is ready to receive an install.

    Collected for every host, not only ones already running a database: a machine
    with nothing installed on it yet is exactly the case an install decision is
    about, and it has no service row for either fact to land on.

    :return: A mapping with ``package_manager`` and ``data_dir_free_bytes``; either
        is ``None`` when the fact could not be determined.
    """
    return {
        "package_manager": next(
            (name for binary, name in _PACKAGE_MANAGERS if shutil.which(binary)),
            None,
        ),
        "data_dir_free_bytes": _free_bytes(_nearest_directory(DEFAULT_DATA_PATH)),
    }


def _nearest_directory(path):
    """Return ``path`` if it is a directory, else its nearest ancestor that is.

    The same walk ``pre_check`` makes before measuring: on a bare host the data
    directory does not exist yet, and the filesystem it would be created on is the
    one holding its nearest existing ancestor.

    :param path: The directory to find.
    :return: ``path`` or one of its ancestors; ``/`` at the latest.
    """
    while not os.path.isdir(path):
        parent = os.path.dirname(path)
        if parent == path:
            break
        path = parent
    return path


def _free_bytes(path):
    """Return the free byte count on the filesystem holding ``path``, or ``None``.

    :param path: The path whose filesystem to measure.
    :return: The free byte count, or ``None`` if it could not be read.
    """
    try:
        return shutil.disk_usage(path).free
    except OSError:
        return None


#: Path of the on-host install marker ``om_bootstrap`` writes before the package
#: manager runs (``install_package`` in SEP ``strategies/packages.py``), root-owned and
#: surviving a successful install. It holds the install run id as plaintext. Uninstall
#: reads it back to prove a deployment is PMM's own; an absent or empty marker is
#: reported, not an error.
OM_MARKER_PATH = "/etc/mongod.om-bootstrap"

#: The PSMDB package family a PMM MongoDB install owns: the ``percona-server-mongodb``
#: metapackage and its ``-`` dependencies, plus mongosh and the telemetry agent. PBM is
#: not installed by this flow. The accepted-state ``Install.Packages`` record is the
#: authority; this on-host set is the cross-check for what a teardown would remove.
OWNED_PACKAGE_META = "percona-server-mongodb"
OWNED_PACKAGES = ("percona-mongodb-mongosh", "percona-telemetry-agent")


def read_marker(path=OM_MARKER_PATH):
    """Return the install run id the on-host marker records, or ``None``.

    The marker is the proof a deployment is PMM's own to remove, written as the run id
    in plaintext. Missing or empty, the answer is ``None``: uninstall readiness treats
    an absent marker as its own refusal, so the probe reports the absence rather than
    failing the scan.

    :param path: The marker file path.
    :return: The run id the marker carries, or ``None``.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            run_id = handle.read().strip()
    except OSError:
        return None
    return run_id or None


def collect_owned_packages():
    """Return the installed packages a PMM MongoDB install owns on this host.

    Queries the host package manager for the PSMDB package family -- the
    ``percona-server-mongodb`` metapackage and its dependencies, mongosh and the
    telemetry agent. Best-effort: a host with no supported package manager, or a query
    that fails, yields an empty list rather than aborting the record.

    :return: The sorted names of owned packages installed on the host.
    """
    candidates = set(_query_packages(OWNED_PACKAGE_META + "*"))
    for name in OWNED_PACKAGES:
        candidates.update(_query_packages(name))
    return sorted(name for name in candidates if _owns_package(name))


def collect_capability_report(script):
    """Run the agent capability probe the dispatcher built and return its report.

    The dispatcher builds the POSIX shell script on the server, where the capability
    rules live, and ships it in the config; this host runs it in the same executor
    context the teardown steps will run in, so the measured elevation is the one those
    steps actually get. Best-effort, like every other host probe: a run that fails
    yields ``None`` and the consumer reads elevation as unmeasured.

    :param script: The capability script the config carried, or ``None`` when the scan
        requested no capability probe.
    :return: The script's stdout, or ``None`` when no script ran or the run failed.
    """
    if not script:
        return None
    return run_command(["sh", "-c", script])


def _owns_package(name):
    """Return whether ``name`` is a package a PMM MongoDB install owns.

    :param name: The installed package name to classify.
    :return: Whether an uninstall would own and remove it.
    """
    return (
        name == OWNED_PACKAGE_META
        or name.startswith(OWNED_PACKAGE_META + "-")
        or name in OWNED_PACKAGES
    )


def _query_packages(pattern):
    """Return the installed package names matching ``pattern``, or an empty list.

    :param pattern: The package-name glob the host package manager understands.
    :return: The matching installed package names.
    """
    if shutil.which("dpkg-query"):
        output = run_command(["dpkg-query", "-W", "-f", "${Package}\\n", pattern])
    elif shutil.which("rpm"):
        output = run_command(["rpm", "-qa", pattern])
    else:
        return []
    if not output:
        return []
    return [line.strip() for line in output.splitlines() if line.strip()]


def _path_size(path):
    """Return the total byte size at ``path``, recursing a directory, or ``None``.

    :param path: The filesystem path to measure.
    :return: The byte size, or ``None`` when the path is absent or cannot be read.
    """
    try:
        if os.path.isfile(path):
            return os.path.getsize(path)
        if not os.path.isdir(path):
            return None
    except OSError:
        return None
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                continue
    return total


def removal_sizes(paths):
    """Return a label to byte-size mapping for each removal path that exists.

    Informational only: the sizes a report shows an operator before a destructive
    uninstall. A path that is absent or unreadable is omitted rather than reported as
    zero, so "not there" and "empty" stay distinguishable.

    :param paths: A label to path mapping of the files and directories removal covers.
    :return: A label to byte-size mapping for the paths present on the host.
    """
    sizes = {}
    for label, path in paths.items():
        if not path:
            continue
        size = _path_size(path)
        if size is not None:
            sizes[label] = size
    return sizes


def _systemd_show(unit, properties):
    """Return ``systemctl show`` output for ``unit`` parsed into a ``key: value`` dict.

    ``LoadState`` is always requested: for a unit it cannot find, ``systemctl show``
    exits 0 and prints a default for every property, which only ``LoadState=not-found``
    tells apart from a real unit.

    :param unit: The systemd unit to query.
    :param properties: The comma-separated property list to request with ``-p``.
    :return: The requested properties and ``LoadState`` as a mapping, empty when the
        unit is not found or the query fails. A :data:`SYSTEMD_LIST_PROPERTIES` property
        maps to the list of its lines' values, every other one to its value.
    """
    requested = properties.split(",")
    if "LoadState" not in requested:
        requested.append("LoadState")
    output = run_command(["systemctl", "show", "-p", ",".join(requested), unit])
    if not output:
        return {}
    parsed = {}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep and key in SYSTEMD_LIST_PROPERTIES:
            parsed.setdefault(key, []).append(value)
        elif sep:
            parsed[key] = value
    if parsed.get("LoadState") == "not-found":
        return {}
    return parsed


def _systemd_version():
    """Return the host's systemd major version as an integer, or ``None``.

    :return: The version from the first line of ``systemctl --version``, e.g. ``249``.
    """
    output = run_command(["systemctl", "--version"])
    if not output:
        return None
    for token in output.splitlines()[0].split():
        if token.isdigit():
            return int(token)
    return None


def _pbm_package_version():
    """Return the installed ``percona-backup-mongodb`` package version, or ``None``.

    A Debian package counts as installed only in dpkg's ``installed`` state: one removed
    with its configuration files kept still has a version in dpkg's database.

    :return: The version string the host package manager reports, or ``None`` when the
        package is not installed or no supported package manager is present.
    """
    if shutil.which("dpkg-query"):
        output = run_command(
            ["dpkg-query", "-W", "-f", "${Status}|${Version}", PBM_PACKAGE]
        )
        status, _, version = (output or "").partition("|")
        if status.split()[-1:] != ["installed"]:
            return None
        return version or None
    if shutil.which("rpm"):
        return run_command(["rpm", "-q", "--qf", "%{VERSION}", PBM_PACKAGE])
    return None


def _pbm_cli_version():
    """Return the ``pbm`` CLI version string, or ``None``.

    Reads ``pbm version`` rather than the package so a tarball install still reports one.
    The command needs no connection: PBM skips its connection pre-run for ``version``.

    :return: The ``Version`` field of ``pbm version -o json``, or ``None``.
    """
    output = run_command(["pbm", "version", "-o", "json"])
    if not output:
        return None
    try:
        return json.loads(output).get("Version")
    except ValueError:
        return output.splitlines()[0].strip() or None


def _uri_user(uri):
    """Return the user name from a MongoDB connection string, or ``None``.

    The password is never kept: only the part before the first ``:`` of the userinfo is
    read.

    :param uri: The connection string.
    :return: The user name, or ``None`` when the string carries no userinfo.
    """
    remainder = uri.partition("://")[2] or uri
    userinfo, sep, _ = remainder.rpartition("@")
    if not sep:
        return None
    return userinfo.split(":", 1)[0] or None


def _uri_names_database(uri):
    """Return whether a MongoDB connection string names a database in its path.

    :param uri: The connection string.
    :return: Whether a non-empty path follows the host list, e.g. ``/admin``.
    """
    after_userinfo = uri.partition("://")[2].rpartition("@")[2]
    # Everything from the first ``/`` after the host list up to the query: a database
    # name, or empty when the path is just ``/`` or absent.
    path = after_userinfo.partition("/")[2].split("?", 1)[0]
    return bool(path.strip("/"))


def _read_proc_bytes(pid, name):
    """Return the bytes of a ``/proc/<pid>/<name>`` pseudo-file, or ``None``.

    :param pid: The process id.
    :param name: The pseudo-file under the process directory, e.g. ``cmdline``.
    :return: The file's bytes, ``None`` when it cannot be read; the ``PermissionError``
        is re-raised so the caller can report a privilege failure.
    """
    try:
        with open(f"/proc/{pid}/{name}", "rb") as handle:
            return handle.read(PBM_OUTPUT_CAP)
    except PermissionError:
        raise
    except OSError:
        return None


def _env_file_sets_uri(env_files):
    """Return whether one of the package's environment files the unit loads sets the URI.

    Only a :data:`PBM_PACKAGE_ENV_FILES` path is opened; any other file the unit loads is
    never read.

    :param env_files: The paths from the unit's ``EnvironmentFiles``, each possibly
        suffixed with systemd's ``(ignore_errors=...)`` annotation.
    :return: ``True`` when an uncommented ``PBM_MONGODB_URI=`` line is in any of them,
        ``None`` when none has one but one of them could not be read, else ``False``.
    """
    sets_uri = False
    for raw in env_files:
        path = raw.split(" ", 1)[0]
        if path not in PBM_PACKAGE_ENV_FILES:
            continue
        found = _file_sets_uri(path)
        if found:
            return True
        if found is None:
            sets_uri = None
    return sets_uri


def _file_sets_uri(path):
    """Return whether an environment file has an uncommented ``PBM_MONGODB_URI=`` line.

    A flag only: the line's value is never read. The file is read as bytes, so a value
    that is not UTF-8 cannot hide the line, and a missing file, which the unit skips,
    sets nothing.

    :param path: The environment file's path.
    :return: Whether the file assigns the connection string, or ``None`` when it exists
        but cannot be read.
    """
    prefix = PBM_URI_ENV.encode() + b"="
    try:
        with open(path, "rb") as handle:
            lines = handle.read(PBM_OUTPUT_CAP).splitlines()
    except FileNotFoundError:
        return False
    except OSError:
        return None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith(prefix) or stripped.startswith(b"export " + prefix):
            return True
    return False


def _config_path_from_execstart(execstart):
    """Return the ``-f`` / ``--config`` path in a systemd ``ExecStart`` value, or ``None``.

    Parsed locally and never recorded: ``ExecStart`` can carry the connection string.

    :param execstart: The unit's ``ExecStart`` property value.
    :return: The config file path, or ``None`` when the command names none.
    """
    tokens = execstart.split()
    for index, token in enumerate(tokens):
        for flag in ("-f", "--config"):
            if token == flag and index + 1 < len(tokens):
                return tokens[index + 1]
            if token.startswith(flag + "="):
                return token.split("=", 1)[1]
    return None


def _uri_from_config_file(path, pid):
    """Return the ``mongodb-uri`` in a PBM config file, read through the agent's root.

    Reads only the top-level ``mongodb-uri`` field; no other field is touched.

    :param path: The config file path, as the agent's command line gives it.
    :param pid: The agent's process id, whose mount namespace and cwd resolve the path,
        or ``None`` to read the path as given.
    :return: A ``(uri, reason)`` pair: the connection string and ``None`` on success, or
        ``None`` and a reason (``bad_connection_file``) when the file cannot be parsed.
    """
    read_path = path
    if pid is not None:
        base = f"/proc/{pid}/root"
        read_path = base + (path if path.startswith("/") else f"/proc/{pid}/cwd/{path}")
    try:
        with open(read_path, encoding="utf-8") as handle:
            text = handle.read(PBM_OUTPUT_CAP)
    except PermissionError:
        raise
    except OSError:
        return None, "bad_connection_file"
    try:
        import yaml  # noqa: PLC0415 - optional yaml driver, lazy so a host without it still scans
    except ImportError:
        return None, "bad_connection_file"
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError:
        return None, "bad_connection_file"
    if not isinstance(document, dict):
        return None, "bad_connection_file"
    uri = document.get("mongodb-uri")
    if not isinstance(uri, str) or not uri:
        return None, "no_connection_string"
    return uri, None


def _connection_file_facts(path, pid):
    """Return the owner and octal mode of the connection file, through the agent's root.

    The path's value is reported (sensitive), never the file contents.

    :param path: The connection file path from the agent's command line.
    :param pid: The agent's process id, or ``None`` to stat the path as given.
    :return: An ``(owner, mode)`` pair; each element is ``None`` when it cannot be read.
    """
    stat_path = path
    if pid is not None and path.startswith("/"):
        stat_path = f"/proc/{pid}/root{path}"
    try:
        info = os.stat(stat_path)
    except OSError:
        return None, None
    try:
        import pwd  # noqa: PLC0415 - stdlib, present on the Linux executor hosts only

        owner = pwd.getpwuid(info.st_uid).pw_name
    except (ImportError, KeyError):
        owner = str(info.st_uid)
    return owner, oct(info.st_mode & 0o777)[2:]


def _storage_key_file_state():
    """Return whether the storage key file is absent, safe from all but root, or too open.

    Reads the status of the file's directory and then of the file only, never the file's
    contents, which can hold storage keys. Neither is followed through a symbolic link,
    so a link reads as too open, and a directory others can write is too open even with
    no file in it, as anyone who can write it can place one.

    :return: :data:`PBM_KEY_FILE_ABSENT` when ``/etc/pbm-agent`` is missing, or when it
        is a directory root owns that no group or other user can write and holds no
        file; :data:`PBM_KEY_FILE_OK` when that directory holds a regular file root owns
        with no group or other permission bit; :data:`PBM_KEY_FILE_TOO_OPEN` for anything
        else; ``None`` when a status cannot be read.
    """
    try:
        directory = os.lstat(os.path.dirname(PBM_STORAGE_KEY_FILE))
    except FileNotFoundError:
        return PBM_KEY_FILE_ABSENT
    except OSError:
        return None
    if not (
        stat.S_ISDIR(directory.st_mode)
        and directory.st_uid == 0
        and not directory.st_mode & 0o022
    ):
        return PBM_KEY_FILE_TOO_OPEN
    try:
        info = os.lstat(PBM_STORAGE_KEY_FILE)
    except FileNotFoundError:
        return PBM_KEY_FILE_ABSENT
    except OSError:
        return None
    if stat.S_ISREG(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077:
        return PBM_KEY_FILE_OK
    return PBM_KEY_FILE_TOO_OPEN


def _storage_key_items():
    """Return which of the files of a storage key PMM stores on the member are there.

    A key in more than one form, as after an upgrade of systemd, is a former one too.

    :return: The sorted names of :data:`PBM_STORAGE_KEY_ITEMS` with a file, one half
        written included, with ``previous`` also for a second form of the credential, or
        ``None`` when that cannot be told for every file.
    """
    found = {}
    for item, paths in PBM_STORAGE_KEY_ITEMS.items():
        for path in paths:
            for name in (path, path + PBM_STAGING_SUFFIX):
                try:
                    os.lstat(name)
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except OSError:
                    return None
                found.setdefault(item, set()).add(path)
    if len(found.get("credential", ())) > 1:
        found.setdefault("previous", set())
    return sorted(found)


def _storage_key_ref(entries):
    """Return the id of the storage key among environment entries, and nothing else.

    :param entries: The ``NAME=value`` entries, as bytes.
    :return: The id, a lower-case UUID, :data:`PBM_KEY_REF_ABSENT` when no entry names
        one, or :data:`PBM_KEY_REF_INVALID` for anything that is not one UUID.
    """
    prefix = PBM_STORAGE_KEY_REF_ENV + b"="
    values = [entry[len(prefix):] for entry in entries if entry.startswith(prefix)]
    if not values:
        return PBM_KEY_REF_ABSENT
    uuid = rb"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
    if len(values) == 1 and re.fullmatch(uuid, values[0]):
        return values[0].decode("ascii")
    return PBM_KEY_REF_INVALID


def _storage_key_refs(unit):
    """Return the id of the storage key PMM stored, and of the one the agent runs with.

    Only :data:`PBM_STORAGE_KEY_REF_ENV` is taken from either place.

    :param unit: The pbm-agent unit properties from :func:`_systemd_show`.
    :return: A ``(stored, running)`` pair, each as :func:`_storage_key_ref` returns it, or
        ``None`` when it cannot be read or, for the second, no agent runs.
    """
    stored = running = None
    try:
        with open(PBM_STORAGE_KEY_ITEMS["variables"][0], "rb") as handle:
            stored = _storage_key_ref(handle.read(MAX_COMMAND_OUTPUT).splitlines())
    except FileNotFoundError:
        stored = PBM_KEY_REF_ABSENT
    except OSError:
        stored = None
    main_pid = unit.get("MainPID") or ""
    if main_pid.isdigit() and int(main_pid) > 0:
        try:
            environ = _read_proc_bytes(int(main_pid), "environ")
        except PermissionError:
            environ = None
        if environ:
            running = _storage_key_ref(environ.split(b"\0"))
    return stored, running


def _resolve_pbm_connection(unit):
    """Resolve the connection string the running PBM agent uses, without recording it.

    Follows PBM's own precedence (flag over environment over file) by reading what the
    agent process actually holds, so the scan does not re-implement it. The string stays
    in the returned local; it never enters the facts, a log line or an argument list.

    :param unit: The pbm-agent unit properties from :func:`_systemd_show`.
    :return: A ``(uri, facts)`` pair. ``uri`` is the resolved connection string or
        ``None``; ``facts`` carries ``uri_source``, ``uri_path``, ``uri_owner``,
        ``uri_mode``, ``uri_on_command_line``, ``uri_user``, ``uri_names_database`` and
        ``read_reason`` for the record.
    """
    facts: dict[str, Any] = {
        "uri_source": None,
        "uri_path": None,
        "uri_owner": None,
        "uri_mode": None,
        "uri_on_command_line": False,
        "uri_user": None,
        "uri_names_database": None,
        "read_reason": None,
    }
    main_pid = unit.get("MainPID")
    pid = int(main_pid) if main_pid and main_pid.isdigit() else 0
    running = pid > 0

    def record_uri(uri, source, path=None):
        facts["uri_source"] = source
        facts["uri_user"] = _uri_user(uri)
        facts["uri_names_database"] = _uri_names_database(uri)
        if path is not None:
            facts["uri_path"] = path
        return uri, facts

    try:
        if not running:
            execstart = _systemd_show(PBM_AGENT_UNIT, "ExecStart").get("ExecStart", "")
            path = _config_path_from_execstart(execstart)
            form = _uri_source_form(path) if path else None
            encrypted = form == "credential_encrypted"
            facts["read_reason"] = (
                "encrypted_while_stopped" if encrypted else "agent_not_running"
            )
            if path and not encrypted:
                facts["uri_path"] = path
                uri, reason = _uri_from_config_file(path, None)
                if uri:
                    facts["uri_source"] = form
                    facts["uri_user"] = _uri_user(uri)
                    facts["uri_names_database"] = _uri_names_database(uri)
            return None, facts

        cmdline = _read_proc_bytes(pid, "cmdline")
        if cmdline and b"--mongodb-uri" in cmdline:
            facts["uri_on_command_line"] = True
            facts["read_reason"] = "uri_on_command_line"
            return None, facts

        environ = _read_proc_bytes(pid, "environ")
        if environ:
            for entry in environ.split(b"\0"):
                name, sep, value = entry.partition(b"=")
                if sep and name.decode("utf-8", "replace") == PBM_URI_ENV and value:
                    return record_uri(value.decode("utf-8", "replace"), "env")

        path = _config_path_from_execstart(
            _systemd_show(PBM_AGENT_UNIT, "ExecStart").get("ExecStart", "")
        )
        if not path:
            facts["read_reason"] = "no_connection_string"
            return None, facts
        facts["uri_path"] = path
        facts["uri_owner"], facts["uri_mode"] = _connection_file_facts(path, pid)
        uri, reason = _uri_from_config_file(path, pid)
        if reason:
            facts["read_reason"] = reason
            return None, facts
        return record_uri(uri, _uri_source_form(path))
    except PermissionError:
        return None, {
            "uri_source": None,
            "uri_path": None,
            "uri_owner": None,
            "uri_mode": None,
            "uri_on_command_line": facts["uri_on_command_line"],
            "uri_user": None,
            "uri_names_database": None,
            "read_reason": "no_privilege",
        }


def _uri_source_form(path):
    """Return the form of the agent's connection file, from where its path points.

    A path in the unit's credentials directory is a systemd credential, and the unit's
    ``LoadCredentialEncrypted=`` or ``LoadCredential=`` naming it decides which form.

    :param path: The resolved connection file path.
    :return: ``credential_encrypted``, ``credential`` or ``file``, or ``None`` for a
        credential neither property loads.
    """
    if not path.startswith(PBM_CREDENTIALS_DIR):
        return "file"
    name = path[len(PBM_CREDENTIALS_DIR):]
    if name in _unit_credential_names("LoadCredentialEncrypted"):
        return "credential_encrypted"
    if name in _unit_credential_names("LoadCredential"):
        return "credential"
    return None


def _unit_credential_names(prop):
    """Return the credential names one ``LoadCredential*`` property of pbm-agent loads.

    Read over D-Bus: ``systemctl show`` prints these properties as ``[unprintable]``,
    set or not. Only each credential's name is kept, never its source path.

    :param prop: ``LoadCredential`` or ``LoadCredentialEncrypted``.
    :return: The names, empty when the property loads none or the read fails.
    """
    output = run_command(
        [
            "busctl",
            "--json=short",
            "get-property",
            "org.freedesktop.systemd1",
            PBM_AGENT_OBJECT,
            "org.freedesktop.systemd1.Service",
            prop,
        ]
    )
    try:
        entries = json.loads(output or "{}").get("data") or []
        return {
            entry[0]
            for entry in entries
            if isinstance(entry, list) and entry and isinstance(entry[0], str)
        }
    except (ValueError, AttributeError, TypeError):
        return set()


def collect_pbm_host_facts():
    """Return the host's PBM facts and the agent's connection string.

    Credential-free in the record: the package and CLI versions, the unit state, the
    connection source as a form, path, owner and mode, never the string's value, the
    state of the storage key file, never its contents, and which files of a storage key
    PMM stored are there, with the key's id in PMM. The resolved string is returned
    separately for the cluster read and is kept out of the record, logs and arguments.

    :return: A ``(facts, uri)`` pair. ``facts`` is the ``pbm_host`` record; ``uri`` is the
        resolved connection string, or ``None`` when none was resolved.
    """
    unit = _systemd_show(PBM_AGENT_UNIT, PBM_UNIT_PROPERTIES)
    package_version = _pbm_package_version()
    installed = bool(package_version) or bool(unit)
    env_files = unit.get("EnvironmentFiles") or []
    uri, connection = _resolve_pbm_connection(unit)
    key_ref, running_key_ref = _storage_key_refs(unit)
    facts: dict[str, Any] = {
        "installed": installed,
        "package_version": package_version,
        "cli_version": _pbm_cli_version() if installed else None,
        "systemd_version": _systemd_version(),
        "unit_active": unit.get("ActiveState"),
        "unit_sub_state": unit.get("SubState"),
        "unit_file_state": unit.get("UnitFileState"),
        "unit_restarts": int(unit["NRestarts"])
        if unit.get("NRestarts", "").isdigit()
        else None,
        "unit_dropins": unit.get("DropInPaths") or None,
        "env_file_sets_uri": _env_file_sets_uri(env_files),
        "storage_key_file": _storage_key_file_state(),
        "storage_key_items": _storage_key_items(),
        "storage_key_ref": key_ref,
        "storage_key_ref_running": running_key_ref,
    }
    facts.update(connection)
    return facts, uri


def _redact_pbm(text, uri):
    """Return ``text`` with every form of the connection string replaced by a marker.

    Redacts the exact string, its password, its user-and-password pair and any
    ``mongodb://`` or ``mongodb+srv://`` URI, so a stream or exception message that echoes
    the connection cannot carry it out.

    :param text: The captured stream or exception text.
    :param uri: The connection string the read used, or ``None``.
    :return: The text with each occurrence replaced by ``<redacted>``.
    """
    if not text:
        return text
    if uri:
        text = text.replace(uri, "<redacted>")
        remainder = uri.partition("://")[2]
        userinfo = remainder.rpartition("@")[0]
        if userinfo:
            text = text.replace(userinfo, "<redacted>")
            password = userinfo.partition(":")[2]
            if password:
                text = text.replace(password, "<redacted>")
    return re.sub(r"mongodb(?:\+srv)?://\S+", "<redacted>", text)


def run_pbm(args, uri, deadline):
    """Run a ``pbm`` command with the connection string in its environment only.

    The string is passed through ``PBM_MONGODB_URI`` and never as an argument. Both
    streams and any exception text are redacted and capped before returning, so the
    connection cannot leave on the result.

    :param args: The ``pbm`` arguments after the program name, e.g.
        ``["status", "-o", "json"]``.
    :param uri: The connection string, held only for the length of the call.
    :param deadline: The monotonic time by which all PBM calls on this host must finish;
        a call started past it is reported as a timeout.
    :return: A ``{"stdout", "stderr", "exit", "truncated"}`` mapping. ``exit`` is ``None``
        on a timeout.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return {"stdout": "", "stderr": "timeout", "exit": None, "truncated": False}
    env = {"PBM_MONGODB_URI": uri, "PATH": os.environ.get("PATH", "")}
    try:
        completed = subprocess.run(  # nosec B603 - args are literal; the URI is in env, not argv
            ["pbm", *args],
            capture_output=True,
            text=True,
            timeout=min(PBM_CALL_TIMEOUT_SEC, remaining),
            check=False,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return {"stdout": "", "stderr": "timeout", "exit": None, "truncated": False}
    except OSError as err:
        return {
            "stdout": "",
            "stderr": _redact_pbm(str(err), uri),
            "exit": None,
            "truncated": False,
        }
    stdout = _redact_pbm(completed.stdout, uri)
    stderr = _redact_pbm(completed.stderr, uri)
    truncated = len(stdout) > PBM_OUTPUT_CAP
    if truncated:
        stdout = ""
    return {
        "stdout": stdout,
        "stderr": stderr[:PBM_OUTPUT_CAP],
        "exit": completed.returncode,
        "truncated": truncated,
    }


def _dig(mapping, path):
    """Return the value at a dotted ``path`` in nested mappings, or ``None``.

    The leaf lookup is case-insensitive, so a config key's casing does not hide it.

    :param mapping: The mapping to walk.
    :param path: The dotted path, e.g. ``credentials.access-key-id``.
    :return: The value, or ``None`` when any step is missing.
    """
    current = mapping
    for key in path.split("."):
        if not isinstance(current, dict):
            return None
        if key in current:
            current = current[key]
            continue
        lowered = {existing.lower(): existing for existing in current}
        match = lowered.get(key.lower())
        if match is None:
            return None
        current = current[match]
    return current


def _secret_state(block, path):
    """Return whether a secret config field is set, not set or not reported.

    :param block: The storage-type config block.
    :param path: The dotted secret path, e.g. ``credentials.access-key-id``.
    :return: ``not_reported`` when the parent block is absent (a release before 2.13.0),
        ``not_set`` when the key is absent or empty, ``set`` otherwise.
    """
    parent_path, _, leaf = path.rpartition(".")
    parent = _dig(block, parent_path) if parent_path else block
    if not isinstance(parent, dict):
        return PBM_SECRET_NOT_REPORTED
    lowered = {existing.lower(): existing for existing in parent}
    match = lowered.get(leaf.lower())
    if match is None:
        return PBM_SECRET_NOT_SET
    value = parent[match]
    return PBM_SECRET_NOT_SET if value in (None, "") else PBM_SECRET_SET


def reduce_pbm_config(config):
    """Reduce a raw ``pbm config`` document to the non-secret fields a scan keeps.

    Everything not on the per-storage-type allowlist is dropped; secret fields are
    reported as ``set``, ``not_set`` or ``not_reported`` and never read; user info is
    stripped from every URL kept. The same list is applied again on the server.

    :param config: The parsed ``pbm config -o json`` document.
    :return: The reduced config, or ``None`` when the input is not a mapping.
    """
    if not isinstance(config, dict):
        return None
    reduced: dict[str, Any] = {}
    storage = config.get("storage")
    if isinstance(storage, dict):
        storage_type = storage.get("type")
        kept: dict[str, Any] = {}
        secrets: dict[str, str] = {}
        block = storage.get(storage_type) if isinstance(storage_type, str) else None
        if isinstance(block, dict):
            for field in PBM_CONFIG_KEEP.get(storage_type, ()):
                value = _dig(block, field)
                if value is None:
                    continue
                if isinstance(value, str) and "://" in value:
                    value = redact_userinfo(value)
                kept[field] = value
            for field in PBM_CONFIG_SECRETS.get(storage_type, ()):
                secrets[field] = _secret_state(block, field)
        reduced["storage"] = {"type": storage_type, "fields": kept, "secrets": secrets}
    for field in PBM_CONFIG_KEEP_COMMON:
        value = _dig(config, field)
        if value is not None:
            reduced[field] = value
    return reduced


def _kept_log_message(message):
    """Return the kept text a ``pbm logs`` message is or starts with, or ``None``.

    :param message: An entry's ``msg``.
    :return: The :data:`PBM_LOG_MESSAGES` text the message equals or starts with followed
        by ``:``, or ``None`` for any other message.
    """
    if isinstance(message, str):
        for kept in PBM_LOG_MESSAGES:
            if message == kept or message.startswith(kept + ":"):
                return kept
    return None


def reduce_pbm_log(entries):
    """Reduce ``pbm logs -o json`` entries to the fields a scan keeps.

    Each entry keeps its timestamp, event and operation ID. Its message is cut to the
    :data:`PBM_LOG_MESSAGES` text it is or starts with, and is ``None`` otherwise, so no
    error text PBM logged leaves the host.

    :param entries: The parsed ``pbm logs -o json`` document.
    :return: The reduced entries in PBM's order, or ``None`` when the input is not a list.
    """
    if not isinstance(entries, list):
        return None
    reduced: list[dict[str, Any]] = []
    for entry in entries:
        if isinstance(entry, dict):
            reduced.append(
                {
                    "ts": entry.get("ts"),
                    "e": entry.get("e"),
                    "opid": entry.get("opid"),
                    "msg": _kept_log_message(entry.get("msg")),
                }
            )
    return reduced


def _read_pbm_reduced(args, uri, deadline, reducer):
    """Run one ``pbm`` call through :func:`run_pbm` and reduce its JSON output on the host.

    :param args: The ``pbm`` arguments after the program name, ending in ``-o json``.
    :param uri: The connection string, held only for the length of the call.
    :param deadline: The monotonic time by which all PBM calls on this host must finish.
    :param reducer: The function that keeps only the non-secret part of the document.
    :return: The call's redacted result and the reduced document, the latter ``None``
        when the call failed or its output was not JSON.
    """
    read = run_pbm(args, uri, deadline)
    if read["exit"] == 0 and read["stdout"]:
        try:
            return read, reducer(json.loads(read["stdout"]))
        except ValueError:
            pass
    return read, None


def read_write_block_mode(uri):
    """Return MongoDB's number for whether the cluster blocks users' writes.

    :param uri: The resolved connection string for this cluster's reader.
    :return: ``1`` when writes are allowed, ``2`` or ``3`` when they are blocked, or
        ``None`` when the server has no such mode or did not answer.
    """
    from pymongo import MongoClient, ReadPreference
    from pymongo.errors import PyMongoError

    try:
        client = MongoClient(
            uri,
            serverSelectionTimeoutMS=DEFAULT_CONNECT_TIMEOUT_MS,
            socketTimeoutMS=DEFAULT_CONNECT_TIMEOUT_MS,
        )
        try:
            answer = client.admin.command(
                "serverStatus", read_preference=ReadPreference.PRIMARY_PREFERRED
            )
        finally:
            client.close()
    except (PyMongoError, ValueError):
        return None
    mode = (answer.get("repl") or {}).get("userWriteBlockMode")
    return int(mode) if mode in (1, 2, 3) else None


def read_pbm_locks(uri):
    """Return the locks of PBM's operations and the cluster time they are read at.

    The time is read before the locks, so none looks older than it is, and both come from
    the primary, as a secondary that lags shows old heartbeats.

    :param uri: The resolved connection string for this cluster's reader.
    :return: A mapping of ``cluster_time``, in seconds, and ``locks``, each with ``id``,
        ``type`` and ``heartbeat_at``, or ``None`` when no primary answered in full.
    """
    from pymongo import MongoClient, ReadPreference
    from pymongo.errors import PyMongoError

    primary = ReadPreference.PRIMARY
    locks = []
    try:
        with MongoClient(
            uri,
            directConnection=False,
            serverSelectionTimeoutMS=DEFAULT_CONNECT_TIMEOUT_MS,
            socketTimeoutMS=DEFAULT_CONNECT_TIMEOUT_MS,
        ) as client:
            hello = client.admin.command("hello", read_preference=primary)
            if not hello.get("isWritablePrimary"):
                return None
            cluster_time = hello["$clusterTime"]["clusterTime"].time
            for name in PBM_LOCK_COLLECTIONS:
                held = client.admin.get_collection(name, read_preference=primary)
                for lock in held.find({}, {"_id": 0, "opid": 1, "type": 1, "hb": 1}):
                    locks.append(
                        {
                            "id": lock.get("opid"),
                            "type": lock.get("type"),
                            "heartbeat_at": getattr(lock.get("hb"), "time", None),
                        }
                    )
    except (PyMongoError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return {"cluster_time": cluster_time, "locks": locks}


def _names_operation(section):
    """Return whether the ``running`` section of ``pbm status`` shows an operation.

    :param section: The section's result from :func:`run_pbm`.
    :return: ``True`` when it names one or failed on a restore without a record,
        ``False`` when none runs or it was not read.
    """
    if section["exit"] and PBM_UNRECORDED_RESTORE in section["stdout"] + section["stderr"]:
        return True
    try:
        return bool(json.loads(section["stdout"]).get("running"))
    except (ValueError, TypeError, AttributeError):
        return False


def collect_pbm_cluster(uri):
    """Return the cluster's PBM state, read with the connection string in the environment.

    Reads the resync log, then the status one section per call and the config, within a
    time budget, and reduces the log and the config on the host. The log goes first so
    the status calls cannot spend the budget it needs. The record carries no connection
    string: every stream is redacted before it returns. Whether users' writes are blocked
    is read from MongoDB itself, not through PBM, and so are the locks, only when PBM
    names a running operation.

    :param uri: The resolved connection string for this cluster's reader.
    :return: A ``pbm_cluster`` mapping of the CLI version, each section's result, the
        reduced config, the reduced resync log, ``None`` when it did not read, the write
        block's mode and the locks, ``None`` when they were not read.
    """
    deadline = time.monotonic() + PBM_BUDGET_SEC
    _, resync_log = _read_pbm_reduced(
        list(PBM_RESYNC_LOG_ARGS), uri, deadline, reduce_pbm_log
    )
    # A loop, not a comprehension: the minifier hoists literals and reuses their names as
    # comprehension iteration variables, which collides on some builds (see
    # :func:`find_unregistered`).
    sections = {}
    for section in PBM_STATUS_SECTIONS:
        sections[section] = run_pbm(
            ["status", "-o", "json", "--sections=" + section], uri, deadline
        )
    config_read, reduced = _read_pbm_reduced(
        ["config", "-o", "json"], uri, deadline, reduce_pbm_config
    )
    return {
        "cli_version": _pbm_cli_version(),
        "sections": sections,
        "config": reduced,
        "config_error": None if reduced is not None else config_read["stderr"] or "bad_output",
        "resync_log": resync_log,
        "write_block_mode": read_write_block_mode(uri),
        "locks": read_pbm_locks(uri) if _names_operation(sections["running"]) else None,
    }


def main():
    """Print one JSON object for the host, then one per configured target.

    The host line comes first and is emitted whether or not there are targets. A
    dispatch with no targets is not a misconfiguration: a machine carrying a PMM
    client and no database is exactly what OM wants to describe, and it is the state
    a host is in before anything is installed on it. Refusing to run there — which
    this did, exiting 1 on an empty target list — left the only hosts worth an
    install decision as the only hosts OM could say nothing about.

    The host line also stops host attributes being read off whichever service record
    happened to answer. They belong to the host, they are collected once per
    dispatch, and now they are reported once too.
    """
    config = load_config()
    targets = config.get("targets") or []

    # Collected once: properties of the machine, identical for every target on this
    # dispatch because they all run on the same executor host. The process and the
    # installed version are *not* in here — they belong to one server process, and a
    # host may run several.
    host_facts = {
        "system": collect_os_facts(),
        # Once per dispatch, like the OS facts: it is a property of the host, and
        # asking once per service would multiply the wait by the services on it.
        "repo": collect_repo_facts(config),
        # Whether this host is ready to receive an install, not only whether a
        # database is already running on it.
        "install_readiness": collect_install_readiness(),
    }
    # Enumerated once and shared, because ``ps`` is the same answer for every target
    # on this dispatch. Which line belongs to which target is decided per target.
    processes = collect_server_processes()
    versions = {}

    # ``service: null`` is what marks this the host's own record. The consumer keys
    # service records by name, so a record with no name cannot be mistaken for one.
    host_record: dict[str, Any] = {
        "service": None,
        "collected_at": int(time.time()),
        "status": STATUS_OK,
    }
    host_record.update(host_facts)
    # The host's own process line is the first server process running on it, and the
    # host's installed version is that program's. This is deliberately *not* how a
    # service's are resolved: a service takes the process on its own port, and only
    # the host is entitled to an "anything at all" answer. What matters here is the
    # machine with no registered service, where the installed version is the whole
    # install decision and there is no service row to carry it.
    first = processes[0] if processes else None
    host_record["process"] = process_facts(first)
    host_record["binary_version"] = binary_version(
        first.get("program") if first else None, versions
    )
    # What is running here that PMM did not ask about. Reported on the host rather
    # than as a service of its own: there is no service id to key one on, and
    # inventing an identity for a database PMM does not monitor would commit to a
    # shape before anyone needs it. Dropping them instead would let the estate view
    # claim a host is empty while a mongod is running on it.
    # Resolved before the port filter runs, so a process match_process already gave a
    # target — including the single-process shortcut, which has no port of its own to
    # match on — is not also reported as a stranger here.
    host_record["unregistered_mongods"] = find_unregistered(
        processes, targets, matched_process_pids(processes, targets)
    )

    # A scan request also carries the systemd units it reads; the monitored sweep sends
    # no scan_units, so this is skipped and its record unchanged. Only the properties the
    # server reads are requested, so a unit's ExecStart or Environment never reaches the
    # record or the log.
    scan_units = config.get("scan_units")
    if scan_units:
        systemd_units = {}
        for unit in scan_units:
            output = run_command(["systemctl", "show", "-p", SYSTEMD_SHOW_PROPERTIES, unit])
            if output is not None:
                systemd_units[unit] = output
        host_record["systemd_units"] = systemd_units

    # An uninstall-readiness scan reports what a teardown would own and remove: the
    # owned packages here, the marker and sizes per member below.
    if config.get("collect_removal"):
        host_record["owned_packages"] = collect_owned_packages()

    # The agent capability probe is a host property an import, managed or uninstall scan
    # all read, so it runs whenever the config carried the script, not only on removal.
    if config.get("capability_probe"):
        host_record["capability_report"] = collect_capability_report(
            config.get("capability_probe")
        )

    # PBM host facts on every scan profile that asks for them, credential-free. The
    # resolved connection string stays in this local; only a scan whose config names this
    # host the cluster reader uses it, and it never enters the record.
    if config.get("collect_pbm"):
        host_record["pbm_host"], pbm_uri = collect_pbm_host_facts()
        if config.get("pbm_read") and pbm_uri:
            host_record["pbm_cluster"] = collect_pbm_cluster(pbm_uri)

    print(json.dumps(host_record, default=str), flush=True)

    for target in targets:
        record = probe(target, config, host_facts, processes, versions)
        print(json.dumps(record, default=str), flush=True)


if __name__ == "__main__":
    main()
