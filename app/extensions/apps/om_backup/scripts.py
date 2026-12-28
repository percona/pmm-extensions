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

The backup steps, which read the status, start, describe or delete a backup, read its
manifest or read what the replica set has now, read no secret from the request. Each hands
the agent's connection string to its ``pbm`` commands, and the manifest and inventory steps
to one ``mongosh`` running a fixed query, in an environment variable set for that process
alone, and names a backup only as a positional parameter. The inventory step runs no
``pbm`` and prints only what its query wrote. Between their reports the others print, with
``pbm``'s exit status, the JSON document it answered with, for
:mod:`~app.extensions.apps.om_backup.outcome` to parse: a storage location among it
reaches the task log and goes no further. A document
holding the connection string or its password is withheld whole. Where PMM keeps a storage
key on the member, reading a backup's files runs ``pbm`` in a transient unit that gets the
key as a credential and the string on its standard input, and a document holding either
half of the key is withheld too. Of an error they print
only the fixed words of :data:`~app.extensions.apps.shared.om.pbm.PBM_KNOWN_ERRORS` it
matches, of the storage resync log only fixed texts, and of anything else ``pbm`` printed
nothing. An error a printed document carries, such as an agent's or a backup's, is reduced
the same way. When PBM names a running operation, the status step also hands the string to
one ``mongosh`` running a fixed query, for the ids, types and heartbeats of PBM's locks.

A restore's steps each ask one fixed query in one ``mongosh``, which gets the agent's
connection string and what the step was asked for in its environment. The query writes one
word of a fixed set, on which the step stops with the report of that name, or the step's
result. Only the start runs ``pbm``, once, and prints its answer as a backup step does; only
the restart signals and starts pbm-agent, and tells its processes apart by what systemd and
the kernel recorded of their start. Two steps read a secret from the request, through the
runner's variable: the write block step the connection string of another user in place of
the agent's, and the user step its user's password, which that one ``mongosh`` gets beside
the agent's string. No error a query meets is printed, as the server's may name the user or
quote a document.

The storage key step's secret, the two halves of an access key, reaches the script through
the runner's variable as well. It leaves the shell only through a ``printf`` builtin, into
the stdin of ``systemd-creds`` or into a file that only root reads. Its result carries the
key's id and fixed words, and nothing of the key. The step and the uninstall hold one lock
on the member, and a storage key step older than the last one that ran changes nothing.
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
    MAX_PBM_TEXT,
    PBM_MASK,
    PbmAgentAction,
    PbmAgentDocument,
    PbmCheckDocument,
    PbmRecordsAction,
    PbmStorageKeyParams,
    PreviousStorageKey,
    RoleGrant,
    RolesMode,
    StorageKeyAction,
    StorageKeyOutcome,
    WriteBlockAction,
)
from app.extensions.apps.shared.om.exec_artifact import CREDENTIAL_VAR
from app.extensions.apps.shared.om.pbm import (
    PBM_BUSY_TEXT,
    PBM_HEARTBEAT_MAX_S,
    PBM_KNOWN_ERRORS,
    PBM_RESTORE_ERRORS,
    PBM_UNRECOGNIZED_ERROR,
    PBM_UNRECORDED_RESTORE,
    PbmRestoreErrorCode,
    RESYNC_INIT_FAILED,
    RESYNC_SUCCEEDED,
)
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
    "MANIFEST_MAX",
    "PBM_PACKAGE",
    "PBM_USER",
    "REPORT_PREFIX",
    "STARTS_DIR",
    "STORAGE_CREDENTIAL_PATHS",
    "STORAGE_DROP_IN_PATH",
    "STORAGE_KEY_FILE",
    "STORAGE_KEY_PREVIOUS_DIR",
    "STORAGE_KEY_WAITS_S",
    "STORAGE_VARIABLES_PATH",
    "StepReport",
    "build_agent_restart_script",
    "build_agents_script",
    "build_backup_start_script",
    "build_clean_records_script",
    "build_cluster_inventory_script",
    "build_config_apply_script",
    "build_delete_backup_script",
    "build_describe_backup_script",
    "build_fs_check_script",
    "build_install_script",
    "build_manifest_script",
    "build_restore_start_script",
    "build_restore_state_script",
    "build_status_script",
    "build_storage_key_script",
    "build_uninstall_script",
    "build_user_login_script",
    "build_users_upsert_script",
    "build_withdraw_script",
    "build_write_block_script",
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
#: The name a storage key PMM stores on a member is stored and loaded under.
_STORAGE_CREDENTIAL_NAME = "pbm_storage"
#: Where each form keeps that key, beside the connection string of that form and never in
#: PBM's configuration.
STORAGE_CREDENTIAL_PATHS: Mapping[ConnectionFileForm, PurePosixPath] = {
    form: PurePosixPath(path).with_name(_STORAGE_CREDENTIAL_NAME)
    for form, path in CONNECTION_FILE_PATHS.items()
}
#: The drop-in that loads that key, and the file of the variables that name it, which
#: hold its path and its id and no secret. systemd reads only ``*.conf`` there itself.
STORAGE_DROP_IN_PATH = DROP_IN_PATH.with_name("60-pmm-storage.conf")
STORAGE_VARIABLES_PATH = DROP_IN_PATH.with_name("60-pmm-storage.env")
#: The root-only directory with the key a change replaces, until that change ends. The
#: inventory probe names these files too, and a test keeps them equal.
STORAGE_KEY_PREVIOUS_DIR = PurePosixPath(
    "/var/lib/pmm-extensions/om-backup/storage-key-previous"
)
#: What the name of any of them ends with while it is written.
_STAGING_SUFFIX = ".new"
#: When the newest step that worked on the member's storage key was recorded, in Unix
#: milliseconds. It holds no secret, and nothing removes it, also not the removal of PBM.
_STORAGE_KEY_ORDER = STORAGE_KEY_PREVIOUS_DIR.with_name("storage-key-order")
#: The lock of every step that changes those files, and how long one waits for it.
_STORAGE_KEY_LOCK = PurePosixPath("/run/pmm-om-backup-storage-key.lock")
_LOCK_WAIT_S = 10

#: The root-only directory with a file for each dispatch that sent a restore, and for how
#: many days one is kept. It outlives a reboot and the removal of PBM.
STARTS_DIR = PurePosixPath("/var/lib/pmm-extensions/om-backup/restore-starts")
_STARTS_KEPT_DAYS = 365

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
#: Where systemd puts the storage key for the agent's process alone.
_LOADED_STORAGE_KEY = f"/run/credentials/{AGENT_UNIT}/{_STORAGE_CREDENTIAL_NAME}"
#: The drop-in setting that loads the storage key in each form it is stored in.
_STORAGE_KEY_SETTINGS: Mapping[ConnectionFileForm, str] = {
    ConnectionFileForm.ENCRYPTED: "LoadCredentialEncrypted",
    ConnectionFileForm.LOAD_CREDENTIAL: "LoadCredential",
}
#: The variable with the id of the key the agent was started with, and the others PMM sets
#: for the AWS library: the key's file, and no file of a role or another profile.
_KEY_REF_VAR = "PMM_STORAGE_KEY_REF"
_STORAGE_VARIABLES = {
    "AWS_SHARED_CREDENTIALS_FILE": _LOADED_STORAGE_KEY,
    "AWS_CONFIG_FILE": "/dev/null",
}
#: The variables the AWS library would take a key, a profile or a role from instead.
_UNSET_KEY_VARIABLES = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_ACCESS_KEY",
    "AWS_SECRET_KEY",
    "AWS_SESSION_TOKEN",
)
_UNSET_ROLE_VARIABLES = (
    "AWS_PROFILE",
    "AWS_DEFAULT_PROFILE",
    "AWS_ROLE_ARN",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
)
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
#: 2.18.0, ``pbm`` sends a resync by inserting ``{cmd: "resync", ts: <now>}`` into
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
#: The most a backup step prints of one document, in bytes. A longer one is cut, so it no
#: longer parses and the step fails rather than answering from a part.
_OUTPUT_MAX = 4 * 1024 * 1024
#: The largest manifest that keeps options and indexes, and the most a list of names
#: alone takes, in characters: below :data:`_OUTPUT_MAX`, so a manifest is never cut.
MANIFEST_MAX = 3 * 1024 * 1024
#: How long the server may take to read the oplog for the manifest, in milliseconds: with
#: the waits for the backup's files and for the member, a little over half of the step's
#: time.
_OPLOG_READ_MAX_MS = 120_000
#: From how long before the backup's start the manifest follows what became of a name, in
#: seconds, as that start is by the clock of the agent's host.
_START_MARGIN_S = 60
#: How long the manifest waits for a member that is not past the backup, in seconds.
_LAG_WAIT_S = 30
#: The most of an error's line that is searched for a known error, in bytes.
_ERROR_LINE_MAX = 4096
#: The shortest password a document is searched for: a shorter one matches by chance.
_WITHHELD_PASSWORD_MIN = 8
#: How long ``pbm`` may take to read a backup's files, in seconds, before the manifest
#: or describe step goes on without them.
_ARCHIVE_READ_WAIT_S = 180
#: A JSON string's characters, to its closing quote.
_JSON_STRING = r'([^"\\]|\\.)*'
#: The ``sed`` program that empties every message of a ``pbm logs -o json`` document but
#: the fixed texts :func:`~app.extensions.apps.shared.om.pbm.storage_not_initialized`
#: compares: those two are renamed to a key no other can carry, the rest emptied, and
#: the two named back.
_RESYNC_REDUCTION = (
    f's/"msg":"{RESYNC_SUCCEEDED}"/"kept":"{RESYNC_SUCCEEDED}"/g;'
    f's/"msg":"{RESYNC_INIT_FAILED}(:{_JSON_STRING})?"/"kept":"{RESYNC_INIT_FAILED}"/g;'
    f's/"msg":"{_JSON_STRING}"/"msg":""/g;'
    's/"kept":"/"msg":"/g'
)
#: The variables a query reads the backup's last write, and the name of what it looks for,
#: from.
_QUERY_LAST_VAR = "OM_QUERY_LAST"
_QUERY_NAME_VAR = "OM_QUERY_NAME"
#: The role PMM gives :data:`PBM_USER`, which PBM keeps through a restore as the user.
_PBM_ROLE = "pbmAnyAction"
#: The most one list of databases, users, roles or clients takes, in characters. A manifest
#: has four lists of this size, which fills :data:`_OUTPUT_MAX`: a fifth does not fit.
_NAMES_MAX = 240 * 1024
#: The part of a query that writes what the others read: ``text`` as one line of JSON in
#: ASCII, so nothing in it splits the line, ``whole`` a whole number or ``null``, and
#: ``bounded`` as much of a list as :data:`_NAMES_MAX` takes.
_QUERY_TOOLS = (
    "const text = (value) => EJSON.stringify(value, {relaxed: true}).replace(\n"
    "  /[\\u007f-\\uffff]/g,\n"
    '  (c) => "\\\\u" + c.charCodeAt(0).toString(16).padStart(4, "0"));\n'
    "const whole = (value) => {\n"
    "  const number = Number(value ?? NaN);\n"
    "  return Number.isSafeInteger(number) ? number : null;\n"
    "};\n"
    "const bounded = (items) => {\n"
    "  let used = 0;\n"
    f"  return items.filter((item) => (used += text(item).length + 1) <= {_NAMES_MAX});\n"
    "};\n"
)
#: The part of a query that lists the databases' namespaces a backup holds, from ``conn``,
#: with facts of their options and indexes, for the manifest and the inventory step alike.
#: No literal a user wrote in a validator, a view's pipeline or an index's filter is
#: written: of the options only a time series' and the expiry are, the others as whether
#: they are set, and of a partial filter the fields it names. A collection dropped before
#: its indexes are read is left out and counted in ``skipped``, and ``seen`` keeps the
#: identity of every other. Past :data:`MANIFEST_MAX` the options and indexes are left
#: out, then names, which are still counted. Every option whose value is not written whole
#: is named, so one unknown here is too, but not an index's usual version. A key's fields
#: are written as a list, as a reader may not keep an object's order; ``mongosh`` itself
#: puts number-like fields first, so such a key is named among the options. ``created`` is for
#: the manifest step to set.
_NAMESPACES_QUERY = (
    f"const max = {MANIFEST_MAX};\n"
    'const own = (db, name) => db === "admin" && name.startsWith("pbm");\n'
    f"{_QUERY_TOOLS}"
    "const others = (options, carried, prefix) => Object.entries(options)\n"
    "  .filter(([name, value]) => !(Object.hasOwn(carried, name) && carried[name](value)))\n"
    "  .map(([name]) => prefix + name).sort();\n"
    'const isFlag = (value) => typeof value === "boolean";\n'
    'const isText = (value) => typeof value === "string";\n'
    "const isWhole = (value) => whole(value) !== null;\n"
    "const isAny = () => true;\n"
    "const keepsOrder = (key) => Object.keys(key).length === 1\n"
    "  || !Object.keys(key).some((field) => /^[0-9]+$/.test(field));\n"
    "const optionsOf = (options) => {\n"
    "  const series = options.timeseries;\n"
    "  return {\n"
    "    timeseries: series ? {time_field: series.timeField,\n"
    "      meta_field: series.metaField ?? null,\n"
    "      granularity: series.granularity ?? null,\n"
    "      bucket_max_span_seconds: whole(series.bucketMaxSpanSeconds),\n"
    "      bucket_rounding_seconds: whole(series.bucketRoundingSeconds)} : null,\n"
    "    expire_after_seconds: whole(options.expireAfterSeconds),\n"
    "    capped: !!options.capped, clustered: !!options.clusteredIndex,\n"
    "    has_validator: !!options.validator, has_collation: !!options.collation,\n"
    "    other_options: others(options, {timeseries: isAny, capped: isFlag,\n"
    '      expireAfterSeconds: isWhole}, "").concat(others(series ?? {}, {\n'
    "      timeField: isText, metaField: isText, granularity: isText,\n"
    "      bucketMaxSpanSeconds: isWhole, bucketRoundingSeconds: isWhole},\n"
    '      "timeseries."))};\n'
    "};\n"
    "const fieldsOf = (filter) => Object.entries(filter).flatMap(([key, value]) =>\n"
    '  !key.startsWith("$") ? [key]\n'
    '    : ["$and", "$or", "$nor"].includes(key) ? value.flatMap(fieldsOf) : []);\n'
    "const indexOf = (index) => ({\n"
    "  name: index.name,\n"
    "  key: Object.entries(index.key).map(([field, order]) => ({field, order})),\n"
    "  unique: !!index.unique, sparse: !!index.sparse, hidden: !!index.hidden,\n"
    "  partial: !!index.partialFilterExpression,\n"
    "  partial_filter_fields:\n"
    "    [...new Set(fieldsOf(index.partialFilterExpression ?? {}))].sort(),\n"
    "  expire_after_seconds: whole(index.expireAfterSeconds),\n"
    "  collation: index.collation ?? null,\n"
    "  other_options: others(index, {name: isAny, key: keepsOrder, unique: isFlag,\n"
    "    sparse: isFlag, hidden: isFlag, expireAfterSeconds: isWhole, collation: isAny,\n"
    '    v: (value) => whole(value) === 2}, "")});\n'
    "const strip = (entry) => { entry.options = null; entry.indexes = []; };\n"
    "const databasesOf = () =>\n"
    '  conn.getDB("admin").adminCommand({listDatabases: 1, nameOnly: true})\n'
    "    .databases.map((d) => d.name)\n"
    '    .filter((name) => name !== "local" && name !== "config");\n'
    "const namespacesOf = (name) => conn.getDB(name).getCollectionInfos()\n"
    '  .filter((info) => !own(name, info.name) && (!info.name.startsWith("system.")\n'
    '    || (name !== "admin" && info.name === "system.js")));\n'
    "const identityOf = (name, info) =>\n"
    '  name + "." + info.name + " " + text(info.info?.uuid ?? null);\n'
    "const listed = databasesOf();\n"
    "const seen = new Set();\n"
    "let skipped = 0;\n"
    "const namespaces = [];\n"
    "let namespaceCount = 0;\n"
    "let indexCount = 0;\n"
    "let size = 0;\n"
    "let names = 0;\n"
    "for (const name of listed) {\n"
    "  const db = conn.getDB(name);\n"
    "  for (const info of namespacesOf(name)) {\n"
    "    let indexes = [];\n"
    '    if (info.type !== "view") {\n'
    "      try {\n"
    "        indexes = db.getCollection(info.name).getIndexes();\n"
    "      } catch (error) {\n"
    '        if (error.codeName !== "NamespaceNotFound") throw error;\n'
    "        skipped += 1;\n"
    "        continue;\n"
    "      }\n"
    "    }\n"
    "    seen.add(identityOf(name, info));\n"
    '    const entry = {ns: name + "." + info.name, type: info.type,\n'
    "      options: optionsOf(info.options ?? {}), indexes: indexes.map(indexOf),\n"
    "      index_count: indexes.length, created: false};\n"
    "    namespaceCount += 1;\n"
    "    indexCount += indexes.length;\n"
    "    size += text(entry).length;\n"
    "    if (size > max) strip(entry);\n"
    "    names += text({...entry, options: null, indexes: []}).length + 1;\n"
    "    if (names <= max) namespaces.push(entry);\n"
    "  }\n"
    "}\n"
    "const truncated = size > max;\n"
    "if (truncated) namespaces.forEach(strip);\n"
)
#: The part of a query, after :data:`_NAMESPACES_QUERY`, that reads the names of users and
#: roles without PBM's own. A name that is too long is left out: cut, it could equal another.
_ACCOUNTS_QUERY = (
    "const accountsOf = (collection, own) => {\n"
    '  const found = conn.getDB("admin").getCollection(collection)\n'
    "    .find({_id: {$ne: own}}, {_id: 1}).sort({_id: 1}).toArray()\n"
    "    .map((account) => account._id);\n"
    "  const names = bounded(\n"
    f"    found.filter((name) => name.length <= {MAX_PBM_TEXT}));\n"
    "  return {names: names, truncated: names.length < found.length};\n"
    "};\n"
    f'const users = accountsOf("system.users", "admin.{PBM_USER}");\n'
    f'const roles = accountsOf("system.roles", "admin.{_PBM_ROLE}");\n'
)
#: The commands the oplog keeps that change a collection, its options or its indexes and
#: name it without its database. An index on a collection that holds documents is a start
#: and then a commit or an abort.
_COLLECTION_COMMANDS = (
    "create",
    "drop",
    "collMod",
    "createIndexes",
    "startIndexBuild",
    "commitIndexBuild",
    "abortIndexBuild",
    "dropIndexes",
)
#: The query the manifest step runs, after ``pbm`` read the backup's files: the namespaces
#: (:data:`_NAMESPACES_QUERY`), the users and roles, ``null`` when they do not all fit,
#: then from the oplog, in one pass, the names created or renamed to since the backup's
#: start, or since its first change when that is earlier, how many entries changed a
#: collection, its options or its indexes up to the backup's last write, a creation aside,
#: and how many entries did since then, or changed a user or role. The oplog is read last,
#: so it holds every change the lists show. An entry of the last write's own second counts
#: on both sides, as the order is not known.
#:
#: The same pass keeps what the last change up to the backup's last write left of each name,
#: as a restore replays these entries over the backup's files: there, gone, or, for an entry
#: of the last write's own second, unsettled. A dropped database's names are all gone, and
#: those of one that lost its ``system.views`` are unsettled, as any can be a view. This
#: part begins :data:`_START_MARGIN_S` seconds before the start. A name renamed to is there
#: only if the replay has something to rename, so with it go the names its collection had
#: before, back to that time, and none for one created since. All of it is ``null``
#: when the names do not all fit, when the oplog does not reach back that far, and when
#: something was dropped since the last write in a database that is gone, as the changes of
#: its views were not asked for.
#:
#: From the second the changes in the backup itself begin, by PBM's record of it, the pass
#: also follows the collections older than that: the names they were renamed to, and the
#: names they were dropped or renamed from, each with those they had before. One created
#: in that very second counts as older. This is ``null`` when it does not all fit, when
#: the member lacks the record, when the oplog does not reach back to that second, and when
#: this pass begins after it, as a transaction open since then moves it back. The record
#: also says whether the backup holds only some namespaces, for when its files do not.
#:
#: A view, and a time series' view, is a document of ``system.views``; users and roles are
#: documents too, and only their names are read, to leave out PBM's own. Changes of
#: ``config``, of the server's own collections and of PBM's, which it makes during every
#: backup, do not count. The filter takes every command but a transaction without naming
#: them, which the server reads faster. An oplog not read in :data:`_OPLOG_READ_MAX_MS`,
#: or overwritten under the reader, is reported as incomplete, and the changes since as
#: ``null``.
#:
#: What the lists show counts as the backup's only if the member had applied all of the
#: last write's second before they were read, so a write of a later second is waited for,
#: up to :data:`_LAG_WAIT_S`; an idle primary makes one every 10 seconds. A member without
#: one then is reported as an oplog not read is.
_MANIFEST_QUERY = (
    f"const conn = new Mongo(process.env.{_QUERY_URI_VAR});\n"
    'conn.setReadPref("secondaryPreferred");\n'
    f"const start = Number(process.env.{_QUERY_SINCE_VAR});\n"
    f"const from = start - {_START_MARGIN_S};\n"
    f"const last = Number(process.env.{_QUERY_LAST_VAR});\n"
    "let setName;\n"
    "const isPast = () => {\n"
    '  const hello = conn.getDB("admin").runCommand({hello: 1});\n'
    "  setName = hello.setName;\n"
    "  return hello.lastWrite.opTime.ts.getHighBitsUnsigned() > last;\n"
    "};\n"
    "let caughtUp = isPast();\n"
    f"for (let waited = 0; !caughtUp && waited < {_LAG_WAIT_S}; waited += 1) {{\n"
    "  sleep(1000);\n"
    "  caughtUp = isPast();\n"
    "}\n"
    f"{_NAMESPACES_QUERY}"
    f"{_ACCOUNTS_QUERY}"
    'const oplog = conn.getDB("local").getCollection("oplog.rs");\n'
    "const created = new Set();\n"
    "let ddl = 0;\n"
    "let structureAfter = 0;\n"
    "let accountsAfter = 0;\n"
    "let read = caughtUp;\n"
    f"const named = {json.dumps(_COLLECTION_COMMANDS)};\n"
    'const commands = named.concat("renameCollection", "dropDatabase");\n'
    "const projection = {ts: 1};\n"
    'for (const field of ["op", "ns", "o2._id", "o._id", "o.to",\n'
    '  "o.dropTarget"]\n'
    '  .concat(commands.map((name) => "o." + name))) {\n'
    "  projection[field] = 1;\n"
    '  projection["o.applyOps." + field] = 1;\n'
    "}\n"
    f'const ownAccounts = {{"admin.system.users": "admin.{PBM_USER}",\n'
    f'  "admin.system.roles": "admin.{_PBM_ROLE}"}};\n'
    "const documents = {ns: {$in: Object.keys(ownAccounts)\n"
    '  .concat(listed.map((name) => name + ".system.views"))}};\n'
    "const changes = {ts: {$gte: Timestamp({t: from, i: 0})}, $or: [documents,\n"
    '  {op: "c", "o.applyOps": {$exists: false}},\n'
    '  {op: "c", "o.applyOps": {$elemMatch: {$or: [{op: "c"}, documents]}}}]};\n'
    "const isUsers = (ns) => {\n"
    '  const db = ns.slice(0, ns.indexOf("."));\n'
    "  const name = ns.slice(db.length + 1);\n"
    '  return db !== "config" && !own(db, name) && (!name.startsWith("system.")\n'
    '    || name.startsWith("system.buckets.") || (db !== "admin" && name === "system.js"));\n'
    "};\n"
    "const targetOf = (db, o) => {\n"
    '  if (typeof o.renameCollection === "string") return o.renameCollection;\n'
    '  const name = named.find((field) => typeof o[field] === "string");\n'
    '  return name || o.dropDatabase ? db + "." + (o[name] ?? "") : null;\n'
    "};\n"
    "const states = new Map();\n"
    'const record = conn.getDB("admin").getCollection("pbmBackups")\n'
    f"  .findOne({{name: process.env.{_QUERY_NAME_VAR}}}, {{replsets: 1, nss: 1}});\n"
    "const replicaSet = (record?.replsets ?? []).find(({name}) => name === setName);\n"
    "const firstWrite = replicaSet?.first_write_ts\n"
    "  ? replicaSet.first_write_ts.getHighBitsUnsigned() || null : null;\n"
    "const createdSince = Math.min(start, firstWrite ?? start);\n"
    "const chosen = record ? record.nss ?? [] : null;\n"
    'const selective = Array.isArray(chosen) && chosen.every((ns) => typeof ns === "string")\n'
    '  ? chosen.some((ns) => ns !== "" && ns !== "*.*") : null;\n'
    "const databases = new Map();\n"
    "const formerNames = new Map();\n"
    "let viewsAsked = true;\n"
    "const made = new Set();\n"
    "const renamed = new Map();\n"
    "const left = new Map();\n"
    "const follow = (seconds, ns, act) => {\n"
    '  const name = ns.replace(".system.buckets.", ".");\n'
    "  if (firstWrite !== null && seconds >= firstWrite && seconds <= last\n"
    "    && isUsers(name)) act(name);\n"
    "};\n"
    "const followCreate = (seconds, ns) => follow(seconds, ns, (name) => {\n"
    "  if (seconds > firstWrite) made.add(name);\n"
    "});\n"
    "const followEnd = (seconds, ns) => follow(seconds, ns, (name) => {\n"
    "  const former = renamed.get(name) ?? [];\n"
    "  if (seconds < last) renamed.delete(name);\n"
    "  if (made.delete(name)) return;\n"
    "  const known = left.get(name) ?? [];\n"
    "  if (known.some((names) => names.every((one) => former.includes(one)))) return;\n"
    "  left.set(name, [...known, former]);\n"
    "});\n"
    "const followRename = (seconds, from, to, replaces) => {\n"
    "  const former = [...new Set([...(renamed.get(from) ?? []), from])];\n"
    "  const isNew = made.has(from);\n"
    "  followEnd(seconds, from);\n"
    "  if (replaces) followEnd(seconds, to);\n"
    "  if (isNew) followCreate(seconds, to);\n"
    "  else follow(seconds, to, (name) => renamed.set(name, former));\n"
    "};\n"
    "const settle = (seconds, ns, state, former = []) => {\n"
    '  if (seconds > last || !isUsers(ns) || ns.includes(".system.buckets.")) return;\n'
    '  states.set(ns, seconds === last ? "unsettled" : state);\n'
    '  if (state === "present") formerNames.set(ns, former);\n'
    "};\n"
    "const settleAll = (seconds, db, state) => {\n"
    "  if (seconds > last) return;\n"
    '  databases.set(db, seconds === last ? "unsettled" : state);\n'
    "  for (const ns of states.keys()) {\n"
    '    if (ns.startsWith(db + ".")) settle(seconds, ns, state);\n'
    "  }\n"
    "};\n"
    "const create = (seconds, ns, former) => {\n"
    "  if (seconds >= createdSince) created.add(ns);\n"
    '  settle(seconds, ns, "present", former);\n'
    "};\n"
    "const count = (seconds, ns, isNew) => {\n"
    "  if (ns === null || !isUsers(ns)) return;\n"
    "  if (seconds >= start && seconds <= last && !isNew) ddl += 1;\n"
    "  if (seconds >= last) structureAfter += 1;\n"
    "};\n"
    "try {\n"
    f"  const cursor = oplog.find(changes, projection).maxTimeMS({_OPLOG_READ_MAX_MS});\n"
    "  while (cursor.hasNext()) {\n"
    "    const entry = cursor.next();\n"
    "    const seconds = entry.ts.getHighBitsUnsigned();\n"
    "    for (const {op, ns, o, o2} of entry.o.applyOps ?? [entry]) {\n"
    '      if (op === "c") {\n'
    '        const db = ns.slice(0, ns.indexOf("."));\n'
    "        const drops = o.dropDatabase || o.drop !== undefined;\n"
    '        if (drops && seconds >= last && db !== "config" && !listed.includes(db)) {\n'
    "          viewsAsked = false;\n"
    "        }\n"
    '        if (typeof o.create === "string") {\n'
    '          create(seconds, db + "." + o.create);\n'
    '          followCreate(seconds, db + "." + o.create);\n'
    '        } else if (typeof o.renameCollection === "string") {\n'
    "          const before = formerNames.get(o.renameCollection);\n"
    "          const former = before?.length === 0 ? []\n"
    "            : [...(before ?? []), o.renameCollection];\n"
    '          settle(seconds, o.renameCollection, "gone");\n'
    "          create(seconds, o.to, former);\n"
    "          followRename(seconds, o.renameCollection, o.to, o.dropTarget);\n"
    '        } else if (o.drop === "system.views") settleAll(seconds, db, "unsettled");\n'
    '        else if (typeof o.drop === "string") {\n'
    '          settle(seconds, db + "." + o.drop, "gone");\n'
    '          followEnd(seconds, db + "." + o.drop);\n'
    '        } else if (o.dropDatabase) settleAll(seconds, db, "gone");\n'
    '        count(seconds, targetOf(db, o), typeof o.create === "string");\n'
    "        continue;\n"
    "      }\n"
    "      const id = o2?._id ?? o._id;\n"
    '      if (ns.endsWith(".system.views")) {\n'
    '        if (op === "i") create(seconds, id);\n'
    '        if (op === "d") settle(seconds, id, "gone");\n'
    '        count(seconds, id, op === "i");\n'
    "      } else if (Object.hasOwn(ownAccounts, ns) && id !== ownAccounts[ns]\n"
    "          && seconds >= last) accountsAfter += 1;\n"
    "    }\n"
    "  }\n"
    "} catch (error) {\n"
    '  if (!["MaxTimeMSExpired", "CappedPositionLost"].includes(error.codeName)) throw error;\n'
    "  read = false;\n"
    "}\n"
    "const oldest = oplog.find({}, {ts: 1}).sort({$natural: 1}).limit(1).next()\n"
    "  .ts.getHighBitsUnsigned();\n"
    "const readAfter = read && oldest < last;\n"
    "for (const entry of namespaces) entry.created = created.has(entry.ns);\n"
    "const during = {namespaces: Object.fromEntries(states),\n"
    "  databases: Object.fromEntries(databases),\n"
    "  former_names: Object.fromEntries([...formerNames].filter(([ns, former]) =>\n"
    '    former.length > 0 && states.get(ns) === "present"))};\n'
    "const duringRead = read && viewsAsked && oldest < from\n"
    f"  && text(during).length <= {_NAMES_MAX};\n"
    "const older = {renamed: [...renamed.keys()], left: Object.fromEntries(left)};\n"
    "const olderRead = read && firstWrite !== null && firstWrite >= from\n"
    "  && oldest < firstWrite\n"
    f"  && text(older).length <= {_NAMES_MAX};\n"
    "const result = {namespaces: namespaces, namespace_count: namespaceCount,\n"
    "  changed_during: duringRead ? during : null,\n"
    "  older_collections: olderRead ? older : null, selective: selective,\n"
    "  index_count: indexCount, ddl_count: ddl, oplog_complete: read && oldest < start,\n"
    "  structure_changes_after: readAfter ? structureAfter : null,\n"
    "  account_changes_after: readAfter ? accountsAfter : null,\n"
    "  truncated: truncated, users: users.truncated ? null : users.names,\n"
    "  roles: roles.truncated ? null : roles.names};\n"
    f'require("fs").writeFileSync(process.env.{_QUERY_OUT_VAR}, text(result) + "\\n");\n'
)
#: How the inventory step's connections name themselves, so it can leave them out.
_INVENTORY_APP_NAME = "pmm-cluster-inventory"
#: How the connections of PBM and PMM's monitoring name themselves.
_PBM_APP_NAMES = "^pbm"
_MONITORING_APP_NAMES = "^(mongodb_exporter|QAN-mongodb-|rta-mongodb-)"
#: The same with the names a program that is not PBM may have too: that of the ``pbm``
#: command, and, while PBM restores, that of the driver that loads the data.
_PBM_COMMAND_APP_NAMES = "^(pbm|sdk$)"
_PBM_RESTORE_APP_NAMES = "^(pbm|(sdk|mongorestore)$)"
#: The most characters of an application's name the inventory keeps, as many as MongoDB
#: itself accepts in bytes.
_APP_NAME_MAX = 128
#: The user PMM's monitoring logs in as, in ``admin``. Under another name, as an admin may
#: give an existing cluster's, its connections are listed as any client's.
_MONITORING_USER = "pmm"
#: How long the server may take to list its connections, in milliseconds, before the
#: inventory goes on without them.
_CLIENTS_READ_MAX_MS = 30_000
#: How long the inventory's query may take, in milliseconds: less than the step, which
#: would end it without a reason.
_INVENTORY_READ_MAX_MS = 540_000
#: What the inventory's query writes in place of a document when it took longer.
_TIMED_OUT = "timed_out"
#: How long the server may look for the newest write in the oplog, in milliseconds.
_LAST_WRITE_READ_MAX_MS = 10_000
#: How long the inventory's query waits for a primary, in milliseconds: longer than an
#: election, where ``mongosh`` alone gives a local member two seconds.
_PRIMARY_WAIT_MS = 30_000
#: What the inventory's query writes in place of a document when the member answers and
#: knows no primary.
_NO_PRIMARY = "no_primary"
#: The names of a replica set member's states, by MongoDB's number for each.
_MEMBER_STATES = json.dumps(
    {
        0: "STARTUP",
        1: "PRIMARY",
        2: "SECONDARY",
        3: "RECOVERING",
        5: "STARTUP2",
        6: "UNKNOWN",
        7: "ARBITER",
        8: "DOWN",
        9: "ROLLBACK",
        10: "REMOVED",
    }
)
#: The part of a query that opens a connection with the step's string, or the one it is
#: given, and more options, writes the step's one line and tells whether the same primary
#: still holds office.
_CONNECT_QUERY = (
    f"const uri = process.env.{_QUERY_URI_VAR};\n"
    "const connect = (options, base = uri) => new Mongo(base + (base.includes("
    f'"?") ? "&" : "?") + options\n'
    f'  + "&serverSelectionTimeoutMS={_PRIMARY_WAIT_MS}&appName={_INVENTORY_APP_NAME}");\n'
    "const write = (line) =>\n"
    f'  require("fs").writeFileSync(process.env.{_QUERY_OUT_VAR}, line + "\\n");\n'
    'const helloOf = (from) => from.getDB("admin").runCommand({hello: 1});\n'
    "const isSame = (before, after) =>\n"
    "  after.isWritablePrimary && after.me === before.me\n"
    "  && String(after.electionId) === String(before.electionId);\n"
)
#: The part of a query that reads the replica set's members from ``admin``. An arbiter is
#: known from the configuration, as a member that is down reports no role.
_MEMBERS_QUERY = (
    f"const states = {_MEMBER_STATES};\n"
    "const arbiters = new Set(admin.adminCommand({replSetGetConfig: 1}).config.members\n"
    "  .filter((member) => member.arbiterOnly).map((member) => member.host));\n"
    "const members = admin.adminCommand({replSetGetStatus: 1}).members.map((member) => ({\n"
    '  host: member.name, state: states[member.state] ?? "UNKNOWN",\n'
    "  arbiter: arbiters.has(member.name), healthy: Number(member.health) === 1}));\n"
)
#: The part of a query that reads whether ``admin``'s server lets only clients that logged
#: in read and write: ``null`` when that cannot be read. A key file turns it on even when
#: ``authorization`` is disabled, and X.509 between the members without a key file. No
#: option leaves the query.
_AUTH_QUERY = (
    "const authEnforcedOf = (admin) => {\n"
    "  try {\n"
    "    const {security = {}} = admin.adminCommand({getCmdLineOpts: 1}).parsed;\n"
    '    return !security.transitionToAuth && (security.authorization === "enabled"\n'
    "      || Boolean(security.keyFile || security.clusterAuthMode));\n"
    "  } catch (error) {\n"
    "    return null;\n"
    "  }\n"
    "};\n"
)
#: The part of a query that counts who is connected to ``admin``'s server. Of a client's
#: operation only its application, user and activity leave the server, never its command. A
#: name that is not UTF-8 is read with replacement characters. ``pbmNames`` is what PBM's
#: connections that are not logged in are known by, and ``silent`` the server's test for
#: one that is left out for having said nothing of itself.
_CLIENTS_QUERY = (
    "const cut = (value, length) => {\n"
    "  const points = Array.from(value);\n"
    "  return points.length > length\n"
    '    ? [points.slice(0, length).join(""), true] : [value, false];\n'
    "};\n"
    "const isOurs = (application, user) =>\n"
    f'  user === "admin.{PBM_USER}"\n'
    f'    || ((user === "" || user === "admin.{_MONITORING_USER}")\n'
    f"      && /{_MONITORING_APP_NAMES}/.test(application))\n"
    f'    || (user === "" && (pbmNames.test(application)\n'
    f'      || application === "{_INVENTORY_APP_NAME}"));\n'
    "const sum = (groups) => groups.reduce((all, group) => all + group.connections, 0);\n"
    "let clients = null;\n"
    "let leftOut = null;\n"
    "try {\n"
    "  const groups = admin.aggregate([\n"
    "    {$currentOp: {allUsers: true, idleConnections: true, idleSessions: false}},\n"
    "    {$match: {client: {$exists: true}}},\n"
    "    {$project: {appName: 1, active: 1, silent: silent,\n"
    '      user: {$first: "$effectiveUsers"}}},\n'
    '    {$match: {$nor: [{"user.db": "local", "user.user": "__system"}]}},\n'
    '    {$group: {_id: {application: "$appName", user: "$user", silent: "$silent"},\n'
    '      connections: {$sum: 1}, active: {$sum: {$cond: ["$active", 1, 0]}}}},\n'
    "    {$sort: {connections: -1, _id: 1}}],\n"
    f"    {{enableUtf8Validation: false, maxTimeMS: {_CLIENTS_READ_MAX_MS}}}).toArray()\n"
    "    .map(({_id: {application, user, silent}, connections, active}) => ({\n"
    '      application: application ?? "", silent: silent,\n'
    '      user: user ? user.db + "." + user.user : "",\n'
    "      connections: whole(connections), active: whole(active)}));\n"
    "  const others = groups.filter((group) =>\n"
    "    !group.silent && !isOurs(group.application, group.user));\n"
    "  leftOut = sum(groups) - sum(others);\n"
    "  clients = others.map(({application, user, connections, active}) => {\n"
    f"    const [app, appCut] = cut(application, {_APP_NAME_MAX});\n"
    f"    const [name, nameCut] = cut(user, {MAX_PBM_TEXT});\n"
    "    return {application: app || null, user: name || null,\n"
    "      connections: connections, active: active, name_cut: appCut || nameCut};\n"
    "  });\n"
    "} catch (error) {\n"
    "  clients = null;\n"
    "}\n"
    "const listedClients = clients && bounded(clients);\n"
)
#: The query the inventory step runs (:func:`build_cluster_inventory_script`). The namespaces
#: are listed again at the end, as one renamed during the read can be missed under both its
#: names.
_INVENTORY_QUERY = (
    f"{_CONNECT_QUERY}"
    "const limit = setTimeout(() => {\n"
    f'  write("{_TIMED_OUT}");\n'
    "  process.exit(0);\n"
    f"}}, {_INVENTORY_READ_MAX_MS});\n"
    "let conn = null;\n"
    "try {\n"
    f'  conn = connect("{_PRIMARY_READ_OPTIONS}");\n'
    "} catch (error) {\n"
    '  const hello = helloOf(connect("directConnection=true"));\n'
    "  if (!hello.setName || hello.primary) throw error;\n"
    "}\n"
    "if (conn === null) {\n"
    f'  write("{_NO_PRIMARY}");\n'
    "} else {\n"
    "const before = helloOf(conn);\n"
    f"{_NAMESPACES_QUERY}"
    f"{_ACCOUNTS_QUERY}"
    'const admin = conn.getDB("admin");\n'
    "const databases = admin.adminCommand({listDatabases: 1}).databases\n"
    '  .filter((db) => !["admin", "config", "local"].includes(db.name))\n'
    "  .map((db) => ({name: db.name, size: whole(db.sizeOnDisk)}))\n"
    "  .sort((a, b) => (a.name < b.name ? -1 : 1));\n"
    "const listedDatabases = bounded(databases);\n"
    "const again = new Set();\n"
    "for (const name of databasesOf()) {\n"
    "  for (const info of namespacesOf(name)) again.add(identityOf(name, info));\n"
    "}\n"
    "const changed = skipped + [...seen].filter((one) => !again.has(one)).length\n"
    "  + [...again].filter((one) => !seen.has(one)).length;\n"
    f"{_MEMBERS_QUERY}"
    f"{_AUTH_QUERY}"
    "const pbmNames = authEnforcedOf(admin)\n"
    f"  ? /{_PBM_COMMAND_APP_NAMES}/ : /{_PBM_APP_NAMES}/;\n"
    "const silent = {$literal: false};\n"
    f"{_CLIENTS_QUERY}"
    "const user = {$not: /^(config[.]|local[.]|admin[.](pbm|[$]cmd$))/};\n"
    "const notOwn = /^(?!pbm|system[.])/;\n"
    f"const commands = {json.dumps(_COLLECTION_COMMANDS)}\n"
    '  .map((name) => ({["o." + name]: notOwn}))\n'
    '  .concat([{"o.renameCollection": /^admin[.](?!pbm|system[.])/}]);\n'
    'const ofUser = {$or: [{ns: user}, {ns: "admin.$cmd", $or: commands}]};\n'
    "let newest = null;\n"
    "try {\n"
    '  newest = conn.getDB("local").getCollection("oplog.rs").find({$or: [\n'
    '    {op: {$in: ["i", "u", "d", "c"]}, ...ofUser},\n'
    '    {op: "c", "o.applyOps": {$elemMatch: ofUser}}]}, {ts: 1})\n'
    f"    .sort({{$natural: -1}}).limit(1).maxTimeMS({_LAST_WRITE_READ_MAX_MS})\n"
    "    .toArray()[0] ?? null;\n"
    "} catch (error) {\n"
    '  if (!["MaxTimeMSExpired", "CappedPositionLost"].includes(error.codeName)) throw error;\n'
    "}\n"
    "const parameter = {getParameter: 1, featureCompatibilityVersion: 1};\n"
    "const fcv = admin.adminCommand(parameter).featureCompatibilityVersion;\n"
    "const version = admin.adminCommand({buildInfo: 1}).version;\n"
    "const after = helloOf(conn);\n"
    "const secondsOf = (hello) => Math.floor(hello.localTime.getTime() / 1000);\n"
    f'write(!isSame(before, after) ? "{_NO_PRIMARY}" : text({{\n'
    "  member: after.me, replica_set: after.setName,\n"
    "  read_started_at: secondsOf(before), read_ended_at: secondsOf(after),\n"
    "  mongodb_version: version, fcv: fcv.version, fcv_target: fcv.targetVersion ?? null,\n"
    "  databases: listedDatabases, database_count: databases.length,\n"
    "  databases_truncated: listedDatabases.length < databases.length,\n"
    "  namespaces: namespaces, namespace_count: namespaceCount,\n"
    "  namespaces_truncated: namespaces.length < namespaceCount,\n"
    "  index_count: indexCount, truncated: truncated, changed_during_read: changed,\n"
    "  users: users.names, users_truncated: users.truncated,\n"
    "  roles: roles.names, roles_truncated: roles.truncated,\n"
    "  clients: listedClients,\n"
    "  clients_truncated: clients !== null && listedClients.length < clients.length,\n"
    "  client_connections: clients && sum(clients), connections_left_out: leftOut,\n"
    "  members: members,\n"
    "  last_write: newest && newest.ts.getHighBitsUnsigned()}));\n"
    "}\n"
    "clearTimeout(limit);\n"
)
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
        another operation ran, or one is alive that a restart of the agent would end.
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
    :cvar BACKUP_NAME: The step works on one backup; followed by ``:<name>``.
    :cvar COMMAND_STARTED: The step is about to run ``pbm``; followed by ``:<time>``, the
        member's clock as a Unix timestamp.
    :cvar COMMAND_ENDED: That ``pbm`` ended; followed by ``:<time>``.
    :cvar PBM_STDOUT_BEGIN: The document ``pbm`` printed on stdout follows, or the known
        words of its error.
    :cvar PBM_STDOUT_END: That document ended.
    :cvar PBM_STDERR_BEGIN: The known words of the error ``pbm`` printed on stderr follow.
    :cvar PBM_STDERR_END: Those words ended.
    :cvar PBM_EXIT: ``pbm`` ended; followed by ``:<exit status>``.
    :cvar RESYNC_LOG_BEGIN: The reduced log of PBM's storage resyncs follows.
    :cvar RESYNC_LOG_END: The reduced log ended.
    :cvar LOCKS_BEGIN: The locks of PBM's operations follow, as one line of JSON.
    :cvar LOCKS_END: The locks ended.
    :cvar MANIFEST_BEGIN: The member's namespaces follow, as one line of JSON.
    :cvar MANIFEST_END: The member's namespaces ended.
    :cvar MANIFEST_UNREADABLE: ``mongosh`` did not read the member's namespaces.
    :cvar INVENTORY_BEGIN: What the primary has follows, as one line of JSON.
    :cvar INVENTORY_END: What the primary has ended.
    :cvar INVENTORY_UNREADABLE: ``mongosh`` did not read what the primary has.
    :cvar INVENTORY_TIMED_OUT: Reading what the primary has took too long.
    :cvar NO_PRIMARY: The member answered and no primary did, or the primary changed
        during the read.
    :cvar RESULT_BEGIN: What a restore step read or did follows, as one line of JSON.
    :cvar RESULT_END: That line ended.
    :cvar NOT_PRIMARY: The member is not the primary.
    :cvar LOGIN_FAILED: The step's user could not log in.
    :cvar CLUSTER_UNREADABLE: ``mongosh`` did not read what a restore step needs.
    :cvar AGENT_NOT_READY: The primary's agent is missing, not well or silent.
    :cvar START_NOT_RECORDED: The start could not be recorded on the member.
    :cvar START_TOO_LATE: The time to send the restore had passed.
    :cvar RESTORE_WAITING: A restore command that is not settled has no record.
    :cvar RESTORE_STARTED: PBM has a record of the restore to withdraw.
    :cvar WITHDRAW_UNSUPPORTED: The server deletes nothing from a capped collection.
    :cvar WITHDRAW_FAILED: The delete failed, or the command is still there.
    :cvar PBM_BUSY_ELSEWHERE: A lock of a PBM operation is alive.
    :cvar AGENT_NOT_RESTARTED: The agent's process was not replaced for certain.
    :cvar WRITE_BLOCK_UNAVAILABLE: The write block cannot be switched.
    :cvar WRITE_BLOCK_FAILED: The switch of the write block had no effect.
    :cvar USERS_NOT_RESTORED: The user was not changed, or cannot log in.
    :cvar SYSTEMD_TOO_OLD: systemd is older than 247, or its release cannot be read.
    :cvar WRITE_FAILED: A file of the storage key was not written or put in place.
    :cvar STORAGE_KEY_REFUSED: The storage refused the key the agent used.
    :cvar STORAGE_UNREACHABLE: The agent reported no working storage in time.
    :cvar STORAGE_KEY_OVERRIDDEN: The agent does not use what the step set.
    :cvar STORAGE_KEY_UNPROVEN: The agent does not use the stored key.
    :cvar STORAGE_KEY_UNDECIDED: Which of two stored keys works is not known.
    :cvar STORAGE_KEY_LEFTOVER: A file of another storage key could not be removed.
    :cvar PUT_BACK_FAILED: The former storage key could not be put back.
    :cvar STEP_RUNNING: Another step works on the member's storage key.
    :cvar SUPERSEDED: A step requested later already changed the member's storage key.
    :cvar SECRETS_LEFT: PBM's collections still hold a key, or most members may.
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
    BACKUP_NAME = "backup_name"
    COMMAND_STARTED = "command_started"
    COMMAND_ENDED = "command_ended"
    PBM_STDOUT_BEGIN = "pbm_stdout_begin"
    PBM_STDOUT_END = "pbm_stdout_end"
    PBM_STDERR_BEGIN = "pbm_stderr_begin"
    PBM_STDERR_END = "pbm_stderr_end"
    PBM_EXIT = "pbm_exit"
    RESYNC_LOG_BEGIN = "resync_log_begin"
    RESYNC_LOG_END = "resync_log_end"
    LOCKS_BEGIN = "locks_begin"
    LOCKS_END = "locks_end"
    MANIFEST_BEGIN = "manifest_begin"
    MANIFEST_END = "manifest_end"
    MANIFEST_UNREADABLE = HostStepReason.MANIFEST_UNREADABLE.value
    INVENTORY_BEGIN = "inventory_begin"
    INVENTORY_END = "inventory_end"
    INVENTORY_UNREADABLE = HostStepReason.INVENTORY_UNREADABLE.value
    INVENTORY_TIMED_OUT = HostStepReason.INVENTORY_TIMED_OUT.value
    NO_PRIMARY = HostStepReason.NO_PRIMARY.value
    RESULT_BEGIN = "result_begin"
    RESULT_END = "result_end"
    NOT_PRIMARY = HostStepReason.NOT_PRIMARY.value
    LOGIN_FAILED = HostStepReason.LOGIN_FAILED.value
    CLUSTER_UNREADABLE = HostStepReason.CLUSTER_UNREADABLE.value
    AGENT_NOT_READY = HostStepReason.AGENT_NOT_READY.value
    START_NOT_RECORDED = HostStepReason.START_NOT_RECORDED.value
    START_TOO_LATE = HostStepReason.START_TOO_LATE.value
    RESTORE_WAITING = HostStepReason.RESTORE_WAITING.value
    RESTORE_STARTED = HostStepReason.RESTORE_STARTED.value
    WITHDRAW_UNSUPPORTED = HostStepReason.WITHDRAW_UNSUPPORTED.value
    WITHDRAW_FAILED = HostStepReason.WITHDRAW_FAILED.value
    PBM_BUSY_ELSEWHERE = HostStepReason.PBM_BUSY_ELSEWHERE.value
    AGENT_NOT_RESTARTED = HostStepReason.AGENT_NOT_RESTARTED.value
    WRITE_BLOCK_UNAVAILABLE = HostStepReason.WRITE_BLOCK_UNAVAILABLE.value
    WRITE_BLOCK_FAILED = HostStepReason.WRITE_BLOCK_FAILED.value
    USERS_NOT_RESTORED = HostStepReason.USERS_NOT_RESTORED.value
    SYSTEMD_TOO_OLD = HostStepReason.SYSTEMD_TOO_OLD.value
    WRITE_FAILED = HostStepReason.WRITE_FAILED.value
    STORAGE_KEY_REFUSED = HostStepReason.STORAGE_KEY_REFUSED.value
    STORAGE_UNREACHABLE = HostStepReason.STORAGE_UNREACHABLE.value
    STORAGE_KEY_OVERRIDDEN = HostStepReason.STORAGE_KEY_OVERRIDDEN.value
    STORAGE_KEY_UNPROVEN = HostStepReason.STORAGE_KEY_UNPROVEN.value
    STORAGE_KEY_UNDECIDED = HostStepReason.STORAGE_KEY_UNDECIDED.value
    STORAGE_KEY_LEFTOVER = HostStepReason.STORAGE_KEY_LEFTOVER.value
    PUT_BACK_FAILED = HostStepReason.PUT_BACK_FAILED.value
    STEP_RUNNING = HostStepReason.STEP_RUNNING.value
    SUPERSEDED = HostStepReason.SUPERSEDED.value
    SECRETS_LEFT = HostStepReason.SECRETS_LEFT.value


#: The variables a restore step's ``mongosh`` reads what it was asked for from: a
#: restore's name, the ids of the settled commands, what to do with the write block or the
#: user's other roles, and the user to change with its roles and password.
_QUERY_SETTLED_VAR = "OM_QUERY_SETTLED"
_QUERY_ACTION_VAR = "OM_QUERY_ACTION"
_QUERY_READ_ONLY_VAR = "OM_QUERY_READ_ONLY"
_QUERY_ROLES_VAR = "OM_QUERY_ROLES"
_QUERY_PASSWORD_VAR = "OM_QUERY_PASSWORD"  # noqa: S105
#: MongoDB's code for a login that failed, and for a write a capped collection refuses.
_AUTHENTICATION_FAILED = 18
_ILLEGAL_OPERATION = 20
#: The most restore commands, and the newest records, a reading of the restores lists.
_COMMANDS_MAX = 200
_RECORDS_MAX = 10
#: How long a delete or a change of a user may wait for most of the members, in
#: milliseconds.
_MAJORITY_WAIT_MS = 30_000
#: The oldest feature compatibility version that can block users' writes.
_WRITE_BLOCK_FCV = 6
#: PBM's words for the stages of a restore from the dropping of the data on.
_DROPPED_STAGES = json.dumps(
    [
        "cleanupCluster",
        "running",
        "dumpDone",
        "copyReady",
        "copyDone",
        "partlyDone",
        "done",
    ]
)
#: What a restore step's query writes when nothing stands in the step's way.
_READY = "ready"
#: How a restore step's query ends: with the word or document its ``answer`` returns, or
#: with the word for a login that failed. Any other error ends ``mongosh``.
_ANSWER_TAIL = (
    "try {\n"
    "  write(answer());\n"
    "} catch (error) {\n"
    f"  if (error.code !== {_AUTHENTICATION_FAILED}) throw error;\n"
    f'  write("{StepReport.LOGIN_FAILED}");\n'
    "}\n"
)
#: The part of a query that opens the primary wherever the step runs, or ``null`` when the
#: member answers and knows none. ``mongosh`` lets a returned ``connect`` fail outside ``try``.
_PRIMARY_QUERY = (
    f"{_CONNECT_QUERY}"
    f"{_QUERY_TOOLS}"
    "const openPrimary = () => {\n"
    "  try {\n"
    f'    const conn = connect("{_PRIMARY_READ_OPTIONS}");\n'
    "    return conn;\n"
    "  } catch (error) {\n"
    f"    if (error.code === {_AUTHENTICATION_FAILED}) throw error;\n"
    '    const hello = helloOf(connect("directConnection=true"));\n'
    "    if (!hello.setName || hello.primary) throw error;\n"
    "    return null;\n"
    "  }\n"
    "};\n"
)
#: The part of a query that reads PBM's restore commands and locks. The commands are read
#: before the records, so one an agent takes meanwhile counts as taken. A command waits
#: while it has no record and is not settled.
_RESTORES_QUERY = (
    "const secondsOf = (time) => (time ? time.getHighBitsUnsigned() || null : null);\n"
    "const idOf = (value) =>\n"
    "  (/^[0-9a-f]{24}$/.test(String(value)) ? String(value) : null);\n"
    "const commandsOf = (admin) => {\n"
    '  const sent = admin.getCollection("pbmCmd").find({cmd: "restore"},\n'
    '    {ts: 1, "restore.name": 1, "restore.backupName": 1}).toArray();\n'
    '  const recorded = new Set(admin.getCollection("pbmRestores")\n'
    "    .find({}, {_id: 0, name: 1}).toArray().map((record) => record.name));\n"
    "  return sent.map((command) => ({id: idOf(command._id), name: command.restore.name,\n"
    "    backup: command.restore.backupName || null, sent_at: whole(command.ts),\n"
    "    has_record: recorded.has(command.restore.name)}))\n"
    "    .sort((a, b) => b.sent_at - a.sent_at);\n"
    "};\n"
    "const isWaiting = (command) => !command.has_record\n"
    f'  && !(process.env.{_QUERY_SETTLED_VAR} ?? "").split(",").includes(command.id);\n'
    "const locksOf = (admin) => {\n"
    "  const fields = {_id: 0, type: 1, replset: 1, node: 1, opid: 1, hb: 1};\n"
    '  const held = admin.getCollection("pbmLock").find({}, fields).toArray()\n'
    '    .concat(admin.getCollection("pbmLockOp").find({}, fields).toArray());\n'
    "  return held.map((lock) => ({id: idOf(lock.opid), type: lock.type,\n"
    "    replica_set: lock.replset || null, node: lock.node || null,\n"
    "    heartbeat_at: secondsOf(lock.hb) ?? 0}));\n"
    "};\n"
    "const clusterTimeOf = (from) => secondsOf(helloOf(from).$clusterTime.clusterTime);\n"
)
#: The query the status step runs for the locks of PBM's operations. The time is read before
#: them, so no lock looks older than it is, and only from the primary, as a secondary that
#: lags shows old heartbeats.
_LOCKS_QUERY = (
    f"{_PRIMARY_QUERY}"
    f"{_RESTORES_QUERY}"
    "const answer = () => {\n"
    "  const conn = openPrimary();\n"
    f'  if (conn === null || !helloOf(conn).isWritablePrimary) return "{_NO_PRIMARY}";\n'
    "  const now = clusterTimeOf(conn);\n"
    '  return text({cluster_time: now, locks: locksOf(conn.getDB("admin"))\n'
    "    .map(({id, type, heartbeat_at}) => ({id, type, heartbeat_at}))});\n"
    "};\n"
    f"{_ANSWER_TAIL}"
)
#: How long the status step waits for its locks, in seconds, and what it finds a running
#: operation by in the document ``pbm`` printed.
_LOCKS_READ_MAX_S = 30
_RUNNING_KEY = '"running":{"'
#: How often, and with how many milliseconds between, the mode of the write block is read
#: while the server does not know it.
_WRITE_MODE_READS = 5
_WRITE_MODE_PAUSE_MS = 1_000
#: The part of a query that reads whether the server blocks users' writes. A busy server
#: answers ``0``, not known, which ``known`` never lets pass for a mode or for ``null``, a
#: server without one: it ends ``mongosh``.
_WRITE_MODE_QUERY = (
    "const modeOf = (admin) => {\n"
    "  for (let read = 1; ; read += 1) {\n"
    "    const mode = whole(\n"
    "      admin.adminCommand({serverStatus: 1}).repl?.userWriteBlockMode);\n"
    f"    if (mode !== 0 || read === {_WRITE_MODE_READS}) return mode;\n"
    f"    sleep({_WRITE_MODE_PAUSE_MS});\n"
    "  }\n"
    "};\n"
    "const known = (mode) => {\n"
    '  if (mode === 0) throw new Error("the mode of the write block is not known");\n'
    "  return mode;\n"
    "};\n"
)
#: What :data:`~app.extensions.apps.shared.om.pbm.PBM_RESTORE_ERRORS` finds, in order, and
#: the pattern whose group names the namespace an error is about.
_RESTORE_ERRORS = json.dumps(
    [{"code": error.code, "pattern": error.pattern} for error in PBM_RESTORE_ERRORS]
)
_NAMESPACE_ERROR = json.dumps(
    next(
        error.pattern
        for error in PBM_RESTORE_ERRORS
        if error.code is PbmRestoreErrorCode.NAMESPACE_FAILED
    )
)
#: The query the state step runs (:func:`build_restore_state_script`). Of a record only the
#: named fields are read, as it can hold parts of users' transactions, and its error leaves
#: the server's answer only as a code and the namespace it names.
_RESTORE_STATE_QUERY = (
    f"{_PRIMARY_QUERY}"
    f"{_RESTORES_QUERY}"
    f"{_WRITE_MODE_QUERY}"
    f"const errors = {_RESTORE_ERRORS};\n"
    f"const namespaceError = new RegExp({_NAMESPACE_ERROR});\n"
    f"const dropped = {_DROPPED_STAGES};\n"
    "const recordOf = (record) => {\n"
    "  const parts = [record, ...(record.replsets ?? [])];\n"
    "  const stages = parts.concat(parts.flatMap((part) => part.conditions ?? []));\n"
    "  const error = stages.map((stage) => stage.error).find((found) => found) ?? null;\n"
    '  const known = errors.find(({pattern}) => new RegExp(pattern).test(error ?? ""));\n'
    '  const namespace = (error ?? "").match(namespaceError)?.[1] ?? null;\n'
    "  return {id: idOf(record.opid), name: record.name, backup: record.backup || null,\n"
    "    type: record.type || null,\n"
    '    status: /^[A-Za-z]{1,20}$/.test(record.status) ? record.status : "unknown",\n'
    "    started_at: whole(record.start_ts), changed_at: whole(record.last_transition_ts),\n"
    "    heartbeat_at: secondsOf(record.hb),\n"
    "    data_dropped: stages.some((stage) => dropped.includes(stage.status)),\n"
    f'    error_code: error && (known?.code ?? "{PbmRestoreErrorCode.FAILED}"),\n'
    f"    error_namespace: namespace && namespace.length <= {MAX_PBM_TEXT}\n"
    "      ? namespace : null};\n"
    "};\n"
    "const recordsOf = (admin) => {\n"
    "  const fields = {_id: 0, opid: 1, name: 1, backup: 1, type: 1, status: 1, error: 1,\n"
    "    hb: 1, start_ts: 1, last_transition_ts: 1, conditions: 1,\n"
    '    "replsets.status": 1, "replsets.error": 1, "replsets.conditions": 1};\n'
    '  const found = admin.getCollection("pbmRestores");\n'
    f"  const newest = found.find({{}}, fields).sort({{start_ts: -1}}).limit({_RECORDS_MAX})\n"
    "    .toArray();\n"
    f"  const name = process.env.{_QUERY_NAME_VAR};\n"
    "  const named = !name || newest.some((record) => record.name === name)\n"
    "    ? [] : found.find({name: name}, fields).toArray();\n"
    "  return newest.concat(named).map(recordOf);\n"
    "};\n"
    f"{_AUTH_QUERY}"
    "const answer = () => {\n"
    "  const readAt = Math.floor(Date.now() / 1000);\n"
    "  const conn = openPrimary();\n"
    f'  if (conn === null) return "{_NO_PRIMARY}";\n'
    "  const before = helloOf(conn);\n"
    '  const admin = conn.getDB("admin");\n'
    "  const commands = commandsOf(admin);\n"
    "  const records = recordsOf(admin);\n"
    "  const locks = locksOf(admin);\n"
    f"{_MEMBERS_QUERY}"
    "  const enforced = authEnforcedOf(admin);\n"
    f"  const pbmNames = enforced ? /{_PBM_RESTORE_APP_NAMES}/ : /{_PBM_APP_NAMES}/;\n"
    "  const silent = enforced ? {$not: [\n"
    '    {$or: ["$effectiveUsers", "$appName", "$clientMetadata"]}]} : {$literal: false};\n'
    f"{_CLIENTS_QUERY}"
    "  const mode = known(modeOf(admin));\n"
    "  const after = helloOf(conn);\n"
    f'  if (!isSame(before, after)) return "{_NO_PRIMARY}";\n'
    "  return text({read_at: readAt, member: after.me, replica_set: after.setName,\n"
    "    cluster_time: clusterTimeOf(conn),\n"
    f"    commands: commands.slice(0, {_COMMANDS_MAX}),\n"
    f"    commands_truncated: commands.length > {_COMMANDS_MAX},\n"
    "    records: records, locks: locks, members: members, write_block_mode: mode,\n"
    "    clients: listedClients,\n"
    "    clients_truncated: clients !== null && listedClients.length < clients.length,\n"
    "    client_connections: clients && sum(clients), connections_left_out: leftOut});\n"
    "};\n"
    f"{_ANSWER_TAIL}"
)
#: The query the start step runs before it sends a restore: whether the member is the
#: primary, its own agent is well and alive, and no earlier restore waits.
_RESTORE_READY_QUERY = (
    f"{_CONNECT_QUERY}"
    f"{_QUERY_TOOLS}"
    f"{_RESTORES_QUERY}"
    "const answer = () => {\n"
    '  const conn = connect("directConnection=true");\n'
    "  const hello = helloOf(conn);\n"
    f'  if (!hello.isWritablePrimary) return "{StepReport.NOT_PRIMARY}";\n'
    '  const admin = conn.getDB("admin");\n'
    '  const agent = admin.getCollection("pbmAgents").findOne({n: hello.me},\n'
    '    {hb: 1, "pbms.ok": 1, "nodes.ok": 1, "stors.ok": 1});\n'
    "  const ready = agent && agent.pbms?.ok && agent.nodes?.ok && agent.stors?.ok\n"
    f"    && clusterTimeOf(conn) - secondsOf(agent.hb) <= {PBM_HEARTBEAT_MAX_S};\n"
    f'  if (!ready) return "{StepReport.AGENT_NOT_READY}";\n'
    f'  return commandsOf(admin).some(isWaiting) ? "{StepReport.RESTORE_WAITING}"\n'
    f'    : "{_READY}";\n'
    "};\n"
    f"{_ANSWER_TAIL}"
)


def _restart_ready_query(busy: StepReport) -> str:
    """Return the query a step runs before it kills an agent.

    :param busy: The word for a PBM operation that is alive.
    :return: A query that writes :data:`_READY` unless one is, or a restore waits that the
        new agent could still take.
    """
    return (
        f"{_PRIMARY_QUERY}"
        f"{_RESTORES_QUERY}"
        "const answer = () => {\n"
        "  const conn = openPrimary();\n"
        f'  if (conn === null) return "{_NO_PRIMARY}";\n'
        '  const admin = conn.getDB("admin");\n'
        "  const locks = locksOf(admin);\n"
        "  const now = clusterTimeOf(conn);\n"
        f"  if (locks.some((lock) => now - lock.heartbeat_at <= {PBM_HEARTBEAT_MAX_S})) {{\n"
        f'    return "{busy}";\n'
        "  }\n"
        f'  return commandsOf(admin).some(isWaiting) ? "{StepReport.RESTORE_WAITING}"\n'
        f'    : "{_READY}";\n'
        "};\n"
        f"{_ANSWER_TAIL}"
    )


#: How long a storage key step waits for its agent to report the storage, in seconds.
_STORAGE_WAIT_S = 60
#: How long that query, and the one before a restart, may run with their connections.
_STORAGE_READ_MAX_S = 100
_READY_READ_MAX_S = 90
#: How much newer than the query's start the agent's heartbeat must be, in seconds: any
#: after a restart, and otherwise one after PBM's next check, as it repeats an "ok" for 15.
_NEXT_HEARTBEAT_S = 1
_RECHECKED_HEARTBEAT_S = 25
#: The words a storage key step's query writes for what the agent reports of the storage.
_STORAGE_OK = "ok"
_STORAGE_REFUSED = "refused"
_STORAGE_SILENT = "silent"
#: The query a storage key step runs for that. PBM's error is only searched for the status
#: of a refused key, and a read that fails is tried again until the time ends.
_STORAGE_QUERY = (
    f"{_PRIMARY_QUERY}"
    f"{_RESTORES_QUERY}"
    f"const newer = Number(process.env.{_QUERY_SINCE_VAR});\n"
    "const answer = () => {\n"
    f"  const end = Date.now() + {_STORAGE_WAIT_S * 1000};\n"
    "  let conn = null;\n"
    "  let me = null;\n"
    "  let from = null;\n"
    "  while (Date.now() < end) {\n"
    "    try {\n"
    '      if (me === null) me = helloOf(connect("directConnection=true")).me;\n'
    "      if (conn === null) conn = openPrimary();\n"
    "      if (from === null) from = clusterTimeOf(conn);\n"
    '      const agent = conn.getDB("admin").getCollection("pbmAgents")\n'
    '        .findOne({n: me}, {hb: 1, "stors.ok": 1, "stors.e": 1});\n'
    "      if (agent && secondsOf(agent.hb) >= from + newer) {\n"
    f'        if (agent.stors?.ok) return "{_STORAGE_OK}";\n'
    "        if (/status ?code: 40[13]\\b/i.test(String(agent.stors?.e))) {\n"
    f'          return "{_STORAGE_REFUSED}";\n'
    "        }\n"
    "      }\n"
    "    } catch (error) {\n"
    "      conn = null;\n"
    "    }\n"
    "    sleep(1000);\n"
    "  }\n"
    f'  return "{_STORAGE_SILENT}";\n'
    "};\n"
    f"{_ANSWER_TAIL}"
)
#: The query the withdraw step runs: it deletes the commands of one restore by its exact
#: name and reads back. The delete runs when there is none too, as only it proves that most
#: members know of an earlier one.
_WITHDRAW_QUERY = (
    f"{_PRIMARY_QUERY}"
    f"{_RESTORES_QUERY}"
    f"const name = process.env.{_QUERY_NAME_VAR};\n"
    'const named = {cmd: "restore", "restore.name": name};\n'
    "const answer = () => {\n"
    "  const conn = openPrimary();\n"
    f'  if (conn === null) return "{_NO_PRIMARY}";\n'
    '  const commands = conn.getDB("admin").getCollection("pbmCmd");\n'
    '  const records = conn.getDB("admin").getCollection("pbmRestores");\n'
    f'  if (records.countDocuments({{name: name}}) > 0) return "{StepReport.RESTORE_STARTED}";\n'
    "  const found = commands.find(named, {_id: 1}).toArray();\n"
    "  let deleted = 0;\n"
    "  try {\n"
    "    deleted = whole(commands.deleteMany(named, {writeConcern:\n"
    f'      {{w: "majority", wtimeout: {_MAJORITY_WAIT_MS}}}}}).deletedCount);\n'
    "  } catch (error) {\n"
    f"    return error.code === {_ILLEGAL_OPERATION}\n"
    f'      ? "{StepReport.WITHDRAW_UNSUPPORTED}" : "{StepReport.WITHDRAW_FAILED}";\n'
    "  }\n"
    f'  if (commands.countDocuments(named) > 0) return "{StepReport.WITHDRAW_FAILED}";\n'
    f'  if (records.countDocuments({{name: name}}) > 0) return "{StepReport.RESTORE_STARTED}";\n'
    "  return text({deleted: deleted, id: found.length ? idOf(found[0]._id) : null});\n"
    "};\n"
    f"{_ANSWER_TAIL}"
)
#: PBM's collections that can hold a key, and the fields that are one, in lower case: every
#: field PBM masks as a secret is one of them or lies in ``credentials``.
_KEYED_COLLECTIONS = json.dumps(["pbmConfig", "pbmBackups", "pbmCmd"])
_KEYED_FIELDS = json.dumps(["credentials", "ssecustomerkey", "encryptionkeyid"])
#: MongoDB's code for a change of a document's size in a capped collection, which older
#: releases refuse.
_CAPPED_SIZE_FIXED = 10003
#: The query the step that cleans PBM's records runs. It assigns each write inside its
#: ``try``, as ``mongosh`` lets a returned one fail outside it.
_CLEAN_RECORDS_QUERY = (
    f"{_PRIMARY_QUERY}"
    f"{_RESTORES_QUERY}"
    f"const keyed = new Set({_KEYED_FIELDS});\n"
    'const isMap = (value) => value !== null && typeof value === "object"\n'
    "  && !value._bsontype && !(value instanceof Date);\n"
    "const leavesOf = (value, path) => (isMap(value)\n"
    "  ? Object.keys(value).flatMap((key) => leavesOf(value[key], path.concat(key)))\n"
    "  : [[path, value]]);\n"
    'const isNumber = (value) => typeof value === "number"\n'
    '  || ["Int32", "Long", "Double", "Decimal128"].includes(value._bsontype);\n'
    "const isKey = ([, value]) => value !== null && value !== undefined\n"
    '  && typeof value !== "boolean"\n'
    '  && !(typeof value === "string" && /^x*$/.test(value))\n'
    "  && !(isNumber(value) && Number(String(value)) === 0);\n"
    "const keysIn = (value, path = []) => (isMap(value) ? Object.keys(value) : [])\n"
    "  .flatMap((key) => (keyed.has(key.toLowerCase())\n"
    "    ? leavesOf(value[key], path.concat(key)).filter(isKey)\n"
    "      .map(([leaf, text]) => ({field: path.concat(key), leaf: leaf, text: text}))\n"
    "    : keysIn(value[key], path.concat(key))));\n"
    "const holding = (collection, level) => collection.find({}).readConcern(level)\n"
    "  .toArray().filter((entry) => keysIn(entry).length);\n"
    "const removeFrom = (collection, entry) => {\n"
    "  const keys = keysIn(entry);\n"
    "  const change = (operators) => whole(collection.updateOne({_id: entry._id},\n"
    "    Object.fromEntries(Object.entries(operators).filter(([, fields]) => fields.length)\n"
    "      .map(([operator, fields]) => [operator, Object.fromEntries(fields)])),\n"
    "    {writeConcern: {w: 1}}).modifiedCount);\n"
    "  let changed = 0;\n"
    "  let fixed = false;\n"
    "  try {\n"
    '    changed = change({$unset: keys.map(({field}) => [field.join("."), ""])});\n'
    "  } catch (error) {\n"
    f"    fixed = error.code === {_CAPPED_SIZE_FIXED};\n"
    "  }\n"
    "  if (!fixed) return changed;\n"
    "  try {\n"
    "    // A product with 0 keeps a number's type, and so its size.\n"
    '    changed = change({$set: keys.filter(({text}) => typeof text === "string")\n'
    '        .map(({leaf, text}) => [leaf.join("."), "x".repeat(Buffer.byteLength(text))]),\n'
    "      $mul: keys.filter(({text}) => isNumber(text))\n"
    '        .map(({leaf}) => [leaf.join("."), 0])});\n'
    "  } catch (error) {\n"
    "    changed = 0;\n"
    "  }\n"
    "  return changed;\n"
    "};\n"
    "const answer = () => {\n"
    "  const conn = openPrimary();\n"
    f'  if (conn === null) return "{_NO_PRIMARY}";\n'
    '  const admin = conn.getDB("admin");\n'
    "  const locks = locksOf(admin);\n"
    "  const now = clusterTimeOf(conn);\n"
    f"  if (locks.some((lock) => now - lock.heartbeat_at <= {PBM_HEARTBEAT_MAX_S})) {{\n"
    f'    return "{StepReport.PBM_BUSY}";\n'
    "  }\n"
    f"  const counts = {_KEYED_COLLECTIONS}.map((name) => ({{name: name, found: 0,\n"
    "    changed: 0, left: 0}));\n"
    "  const readAgain = () => counts.filter((count) => {\n"
    '    const [here, most] = ["local", "majority"].map((level) =>\n'
    "      holding(admin.getCollection(count.name), level).map(({_id}) => String(_id)));\n"
    "    count.left = new Set(here.concat(most)).size;\n"
    "    return most.some((id) => !here.includes(id));\n"
    "  }).length > 0;\n"
    "  readAgain();\n"
    "  for (const count of counts) count.found = count.left;\n"
    f'  if (process.env.{_QUERY_ACTION_VAR} === "{PbmRecordsAction.CLEAN}") {{\n'
    "    for (const count of counts) {\n"
    "      const collection = admin.getCollection(count.name);\n"
    '      for (const entry of holding(collection, "local")) {\n'
    "        count.changed += removeFrom(collection, entry);\n"
    "      }\n"
    "    }\n"
    f"    const end = Date.now() + {_MAJORITY_WAIT_MS};\n"
    "    while (readAgain() && Date.now() < end) sleep(1000);\n"
    "  }\n"
    "  return text({collections: counts});\n"
    "};\n"
    f"{_ANSWER_TAIL}"
)
#: The query the write block step runs. The right to switch is read from the login's own
#: privileges, so a refusal is told apart from a failure. With
#: :data:`_QUERY_READ_ONLY_VAR` set it refuses every switch.
_WRITE_BLOCK_QUERY = (
    f"{_PRIMARY_QUERY}"
    f"{_WRITE_MODE_QUERY}"
    f"{_AUTH_QUERY}"
    "const answer = () => {\n"
    "  const conn = openPrimary();\n"
    f'  if (conn === null) return "{_NO_PRIMARY}";\n'
    '  const admin = conn.getDB("admin");\n'
    "  const before = known(modeOf(admin));\n"
    "  const parameter = {getParameter: 1, featureCompatibilityVersion: 1};\n"
    "  const fcv = admin.adminCommand(parameter).featureCompatibilityVersion.version;\n"
    "  const privileges = admin.runCommand({connectionStatus: 1, showPrivileges: true})\n"
    "    .authInfo.authenticatedUserPrivileges;\n"
    "  const may = privileges.some(({resource, actions}) =>\n"
    "    (resource.cluster || resource.anyResource)\n"
    '      && (actions.includes("setUserWriteBlockMode") || actions.includes("anyAction")));\n'
    f"  const canSwitch = before !== null && parseFloat(fcv) >= {_WRITE_BLOCK_FCV} && may;\n"
    f"  const action = process.env.{_QUERY_ACTION_VAR};\n"
    "  let after = before;\n"
    f'  if (action !== "{WriteBlockAction.READ}") {{\n'
    f"    if (process.env.{_QUERY_READ_ONLY_VAR} || !canSwitch) {{\n"
    f'      return "{StepReport.WRITE_BLOCK_UNAVAILABLE}";\n'
    "    }\n"
    f'    const on = action === "{WriteBlockAction.ON}";\n'
    "    if (before > 1 !== on) {\n"
    "      try {\n"
    "        admin.adminCommand({setUserWriteBlockMode: 1, global: on});\n"
    "        after = modeOf(admin);\n"
    "      } catch (error) {\n"
    "        after = null;\n"
    "      }\n"
    "      known(after);\n"
    f'      if (after === null || after > 1 !== on) return "{StepReport.WRITE_BLOCK_FAILED}";\n'
    "    }\n"
    "  }\n"
    "  return text({mode_before: before, mode: after, can_switch: canSwitch,\n"
    "    auth_enforced: authEnforcedOf(admin)});\n"
    "};\n"
    f"{_ANSWER_TAIL}"
)
#: The part of a query that takes the user and the port from a string in the form of
#: :func:`connection_uri` into ``parts``, or ``null``, and opens that port of ``127.0.0.1``,
#: whatever name the string has, by default without a login.
_MEMBER_QUERY = (
    "const parts = uri.match(/^(mongodb:[/][/][^@/?]+@)(?:localhost|127[.]0[.]0[.]1)"
    "(:[0-9]+[/])([?]authSource=admin)$/);\n"
    'const openMember = (login = "mongodb://", source = "") =>\n'
    '  connect("directConnection=true", login + "127.0.0.1" + parts[2] + source);\n'
)
#: The query the user step runs, on the member itself, as the command carries the password
#: (:data:`_MEMBER_QUERY`). It ends with a login of the changed user over a connection of its own. Added roles are granted on their
#: own, as the server then keeps the ones a change of the user would replace.
_USER_QUERY = (
    f"{_CONNECT_QUERY}"
    f"{_QUERY_TOOLS}"
    f"{_MEMBER_QUERY}"
    f"const user = process.env.{_QUERY_NAME_VAR};\n"
    f"const password = process.env.{_QUERY_PASSWORD_VAR};\n"
    f"const roles = JSON.parse(process.env.{_QUERY_ROLES_VAR});\n"
    f'const adds = process.env.{_QUERY_ACTION_VAR} === "{RolesMode.ADD}";\n'
    f'const majority = {{writeConcern: {{w: "majority", wtimeout: {_MAJORITY_WAIT_MS}}}}};\n'
    "const answer = () => {\n"
    f'  if (!parts) return "{StepReport.NO_CONNECTION}";\n'
    "  const conn = openMember(parts[1], parts[3]);\n"
    f'  if (!helloOf(conn).isWritablePrimary) return "{StepReport.NOT_PRIMARY}";\n'
    '  const admin = conn.getDB("admin");\n'
    "  let created = false;\n"
    "  try {\n"
    '    const found = admin.runCommand({usersInfo: {user: user, db: "admin"}}).users;\n'
    "    created = found.length === 0;\n"
    "    if (created) {\n"
    "      admin.runCommand({createUser: user, pwd: password, roles: roles, ...majority});\n"
    "    } else if (adds) {\n"
    "      admin.runCommand({updateUser: user, pwd: password, ...majority});\n"
    "      admin.runCommand({grantRolesToUser: user, roles: roles, ...majority});\n"
    "    } else {\n"
    "      admin.runCommand({updateUser: user, pwd: password, roles: roles, ...majority});\n"
    "    }\n"
    '    openMember().getDB("admin").auth(user, password);\n'
    "  } catch (error) {\n"
    f'    return "{StepReport.USERS_NOT_RESTORED}";\n'
    "  }\n"
    "  return text({username: user, created: created});\n"
    "};\n"
    f"{_ANSWER_TAIL}"
)
#: How long a refused login waits before its second try, in milliseconds.
_LOGIN_PAUSE_MS = 3_000
#: The query that tries a user's login on the member itself (:data:`_MEMBER_QUERY`), a
#: second time :data:`_LOGIN_PAUSE_MS` after a refusal, as the server refuses for passing
#: errors too. Only two refusals by a member that holds data say that it does not work; any
#: other error ends ``mongosh``. It says whether the member was the primary, as a secondary
#: may still know the users of before.
_LOGIN_QUERY = (
    f"{_CONNECT_QUERY}"
    f"{_QUERY_TOOLS}"
    f"{_MEMBER_QUERY}"
    f"const user = process.env.{_QUERY_NAME_VAR};\n"
    "const tryLogin = () => {\n"
    "  const conn = openMember();\n"
    "  const hello = helloOf(conn);\n"
    "  if (!hello.isWritablePrimary && !hello.secondary) {\n"
    '    throw new Error("the member cannot tell");\n'
    "  }\n"
    "  let loggedIn = true;\n"
    "  try {\n"
    f'    conn.getDB("admin").auth(user, process.env.{_QUERY_PASSWORD_VAR});\n'
    "  } catch (error) {\n"
    f"    if (error.code !== {_AUTHENTICATION_FAILED}) throw error;\n"
    "    loggedIn = false;\n"
    "  }\n"
    "  return {username: user, logged_in: loggedIn, primary: Boolean(hello.isWritablePrimary)};\n"
    "};\n"
    "const answer = () => {\n"
    f'  if (!parts) return "{StepReport.NO_CONNECTION}";\n'
    "  let tried = tryLogin();\n"
    "  if (!tried.logged_in) {\n"
    f"    sleep({_LOGIN_PAUSE_MS});\n"
    "    tried = tryLogin();\n"
    "  }\n"
    "  return text(tried);\n"
    "};\n"
    f"{_ANSWER_TAIL}"
)
#: How long a restart waits for a killed agent to be gone, in seconds.
_AGENT_KILL_WAIT_S = 30
#: The most a storage key step waits, in seconds: for the lock, the probe, the question
#: before a restart and, as a key may be put back, twice for a restart and the storage.
STORAGE_KEY_WAITS_S = (
    _LOCK_WAIT_S
    + _PROBE_ATTEMPTS * _PROBE_TIMEOUT_S
    + (_PROBE_ATTEMPTS - 1) * _PROBE_RETRY_S
    + _READY_READ_MAX_S
    + 2
    * (_AGENT_KILL_WAIT_S + _AGENT_START_WAIT_S + _AGENT_SETTLE_S + _STORAGE_READ_MAX_S)
)


def connection_uri(
    password: SecretStr, port: int, username: str = PBM_USER
) -> SecretStr:
    """Return the connection string of a user on a member, by default its agent's.

    The user and password are percent-encoded whole, so no character of it ends the userinfo
    or the YAML quoting it is written in. The path names no database, since PBM
    restores only that database when one is named, and there is no
    ``directConnection``.

    :param password: The user's password.
    :param port: The port the member's mongod listens on.
    :param username: The user, in ``admin``.
    :return: ``mongodb://<username>:<password>@localhost:<port>/?authSource=admin``.
    """
    user = quote(username, safe="")
    encoded = quote(password.get_secret_value(), safe="")
    return SecretStr(f"mongodb://{user}:{encoded}@localhost:{port}/?authSource=admin")


def _preamble(nonce: str, first: str = "") -> str:
    """Return the lines every step body starts with.

    :param nonce: The dispatch's nonce, stamped on every report.
    :param first: Bash that runs before anything that can stop the step.
    :return: The ``report`` function, ``first``, and the private temporary directory on the
        ``/run`` tmpfs with its traps.
    """
    return (
        "umask 077\n"
        f"report() {{ printf '%s\\n' \"{REPORT_PREFIX}:{nonce}:$1\"; }}\n"
        f"{first}"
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


#: Bash that sets ``systemd_release`` to systemd's release as a number, or to nothing when
#: it cannot be read.
_READ_SYSTEMD_RELEASE = (
    "systemd_release=\n"
    "read -r _ systemd_release _ < <(systemctl --version) || true\n"
    "systemd_release=${systemd_release%%[!0-9]*}\n"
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
        f"{_READ_SYSTEMD_RELEASE}"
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


def _storage_key_leftovers() -> str:
    """Return the bash that removes every file a storage key PMM stored may be in.

    :return: Bash removing the key in each form, the drop-in, its variables, the
        replaced key and whatever an interrupted write of them left.
    """
    files = [
        STORAGE_DROP_IN_PATH,
        STORAGE_VARIABLES_PATH,
        *STORAGE_CREDENTIAL_PATHS.values(),
    ]
    names = " ".join(f"{path} {path}{_STAGING_SUFFIX}" for path in files)
    previous = STORAGE_KEY_PREVIOUS_DIR
    return f"rm -f -- {names}\nrm -rf -- {previous} {previous}{_STAGING_SUFFIX}\n"


def build_uninstall_script(
    *, nonce: str, recorded_at: int, os_: OperatingSystem
) -> str:
    """Render the ``pbm_uninstall_member`` step's body.

    Stops and disables the agent, removes the drop-ins, every connection file the
    install may have written and every file a storage key PMM stored may be in, removes
    the package, purging it on Ubuntu so dpkg keeps none of its configuration files, and
    removes the agent's environment file if one is left. What is already absent is
    skipped, so a repeat converges, and a package an earlier removal left in dpkg's
    configuration-files state is purged. The repository stays enabled, and an admin's
    :data:`STORAGE_KEY_FILE` stays in place with its directory. A storage key step that
    still runs refuses the removal, as it could write its key back afterwards, and so
    does one that was recorded later and ran. The removal leaves
    :data:`_STORAGE_KEY_ORDER` behind, so that an older storage key step stores nothing
    after PBM is installed again.

    :param nonce: The dispatch's nonce.
    :param recorded_at: As :func:`_refuse_superseded` takes it.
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
        f"{_hold_storage_key()}"
        'stop() { report "$1"; exit 1; }\n'
        f"{_refuse_superseded(recorded_at)}"
        f"if systemctl cat {AGENT_UNIT} >/dev/null 2>&1; then\n"
        f"  systemctl disable --now {AGENT_UNIT}\n"
        "fi\n"
        f"rm -f -- {DROP_IN_PATH} {files}\n"
        f"{_storage_key_leftovers()}"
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


def _write_query(name: str, query: str) -> str:
    """Return the bash that writes a query to ``$work/<name>.js``.

    :param name: The name of the query's files in the private directory.
    :param query: The query.
    :return: The bash.
    """
    return f"cat > \"$work/{name}.js\" <<'OM_BACKUP_QUERY'\n{query}OM_BACKUP_QUERY\n"


def _query_command(name: str, *, env: str = "") -> str:
    """Return the command that runs a query :func:`_write_query` wrote.

    :param name: The name of the query's files in the private directory.
    :param env: As :func:`_run_query` takes it.
    :return: One simple bash command, without the line's end.
    """
    return (
        f"HOME=$work {env}{_QUERY_URI_VAR}=$uri {_QUERY_OUT_VAR}=$work/{name}.json "
        f'mongosh --nodb --quiet --norc --file "$work/{name}.js" '
        "</dev/null >/dev/null 2>&1"
    )


def _wait_or_kill(limit_s: int) -> str:
    """Return the bash that waits for the command just started in the background.

    The command stays the only process that holds the secret in its environment, which
    ``timeout`` would hold too.

    :param limit_s: After how many seconds to kill the command.
    :return: Bash leaving its exit status in ``rc``.
    """
    return (
        "rc=0 pid=$! alive=yes\n"
        f"for _ in $(seq 1 {limit_s}); do\n"
        '  if ! kill -0 "$pid" 2>/dev/null; then alive=; break; fi\n'
        "  sleep 1\n"
        "done\n"
        'if [ -n "$alive" ]; then kill -KILL "$pid" 2>/dev/null || true; fi\n'
        'wait "$pid" 2>/dev/null || rc=$?\n'
    )


def _run_query(
    name: str,
    query: str,
    unread: StepReport,
    *,
    env: str = "",
    limit_s: int | None = None,
) -> str:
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
    :param limit_s: After how many seconds to kill ``mongosh``, or ``None`` to leave it to
        the step's own limit.
    :return: Bash reporting ``unread`` and stopping when the query wrote nothing.
    """
    command = _query_command(name, env=env)
    if limit_s is not None:
        return (
            f"{_write_query(name, query)}"
            f"{command} &\n"
            f"{_wait_or_kill(limit_s)}"
            f'if [ "$rc" -ne 0 ] || [ ! -s "$work/{name}.json" ]; then\n'
            f"  report {unread}\n"
            "  exit 1\n"
            "fi\n"
        )
    return (
        f"{_write_query(name, query)}"
        f"if ! {command} "
        f'|| [ ! -s "$work/{name}.json" ]; then\n'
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
        f"  if grep -q '{PBM_BUSY_TEXT}' \"$1\"; then report {StepReport.PBM_BUSY}; "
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


def _known_error() -> str:
    """Return the bash function that reduces one of ``pbm``'s errors to fixed words.

    :return: Bash defining ``known_error``, which sets ``known`` to the text of the first
        of :data:`~app.extensions.apps.shared.om.pbm.PBM_KNOWN_ERRORS` its argument
        matches, or to
        :data:`~app.extensions.apps.shared.om.pbm.PBM_UNRECOGNIZED_ERROR`.
    """
    known = "".join(
        f"  re={shlex.quote(error.pattern)}\n"
        f"  if [[ $1 =~ $re ]]; then known={shlex.quote(error.text)}; return; fi\n"
        for error in PBM_KNOWN_ERRORS
    )
    return (
        "known_error() {\n"
        "  local re\n"
        f"{known}"
        f"  known={shlex.quote(PBM_UNRECOGNIZED_ERROR)}\n"
        "}\n"
    )


def _reduce_errors() -> str:
    """Return the bash function that reduces the errors a ``pbm`` document carries.

    :return: Bash defining ``reduce_errors``, which prints the one-line JSON document in
        its argument with the string in every ``error`` key, and each one in every
        ``errors`` list, replaced by its known words (:func:`_known_error`). It fails, and
        what it printed is not to be used, when such a key holds anything else than
        those, ``null`` or an empty object, right after the colon. A key counts with a
        capital first letter and with blanks before its colon too. In a JSON line a quoted
        word before a colon is always a key, as a quote inside a string is escaped.
    """
    return (
        "reduce_errors() {\n"
        "  local LC_ALL=C known key line rest comma re "
        'string=\'"(([^"\\]|\\\\.)*)"\'\n'
        '  while IFS= read -r line || [ -n "$line" ]; do\n'
        "    re='^(\"[Ee]rror\"[[:blank:]]*:)'$string\n"
        "    if [[ $line =~ $re ]]; then\n"
        "      rest=${line:${#BASH_REMATCH[0]}}\n"
        "      known=\n"
        "      key=${BASH_REMATCH[1]}\n"
        '      if [ -n "${BASH_REMATCH[2]}" ]; then known_error "${BASH_REMATCH[2]}"; fi\n'
        '      printf \'%s"%s"%s\' "$key" "$known" "$rest"\n'
        """    elif re='^"[Ee]rrors"[[:blank:]]*:\\['; [[ $line =~ $re ]]; then\n"""
        "      rest=${line:${#BASH_REMATCH[0]}} comma=\n"
        "      printf '%s' \"${BASH_REMATCH[0]}\"\n"
        '      re="^,?$string"\n'
        "      while [[ $rest =~ $re ]]; do\n"
        "        rest=${rest:${#BASH_REMATCH[0]}}\n"
        '        known_error "${BASH_REMATCH[1]}"\n'
        '        printf \'%s"%s"\' "$comma" "$known"\n'
        "        comma=,\n"
        "      done\n"
        '      if [[ $rest != "]"* ]]; then return 1; fi\n'
        "      printf '%s' \"$rest\"\n"
        """    elif re='^"[Ee]rrors?"[[:blank:]]*:'; [[ $line =~ $re ]] """
        """&& re='^"[Ee]rrors?"[[:blank:]]*:(null|[{][}])' && ! [[ $line =~ $re ]]; then\n"""
        "      return 1\n"
        "    else\n"
        "      printf '%s' \"$line\"\n"
        "    fi\n"
        '  done < <(LC_ALL=C sed \'s/"[Ee]rrors\\{0,1\\}"[[:blank:]]*:/\\n&/g\' "$1")\n'
        "  printf '\\n'\n"
        "}\n"
    )


def _backup_head(nonce: str, connection: str | None = None, first: str = "") -> str:
    """Return the lines every backup step's body starts with.

    :param nonce: The dispatch's nonce.
    :param connection: Bash that sets ``uri``, or ``None`` to read the agent's string.
    :param first: As :func:`_preamble` takes it.
    :return: The preamble, bash's own temporary files moved to the private directory,
        ``uri`` read, and the functions that print what ``pbm`` answered. ``section``
        prints a file between two reports, withholding one that holds the connection
        string, one of ``key_halves`` or, from :data:`_WITHHELD_PASSWORD_MIN` characters
        on, the password, as they are or as ``pbm`` writes them in JSON, and one that was
        not searched for all of them to its end, and cutting one at :data:`_OUTPUT_MAX`
        bytes. ``answer`` takes a ``pbm`` command's exit status and the first key of the
        document it prints, and prints both its streams reduced: of stdout, the document
        ending its last line, which is all ``-o json`` promises, when it starts with that
        key, with the errors in it as their known words (:func:`_reduce_errors`), and, when
        the command failed, only the backup that document names or its error's known words
        (:func:`_known_error`); of stderr, the known words of the first line
        that starts with ``Error:``, or, for a failure without one, that its error was not
        recognized.
    """
    unrecognized = shlex.quote(PBM_UNRECOGNIZED_ERROR)
    return (
        f"{_preamble(nonce, first)}"
        "TMPDIR=$work\n"
        f"{_read_connection() if connection is None else connection}"
        "password=${uri#*://}\n"
        "password=${password%%@*}\n"
        "password=${password#*:}\n"
        "key_halves=()\n"
        "withheld() {\n"
        '  local half secrets=("${key_halves[@]}")\n'
        f'  if [ "${{#password}}" -ge {_WITHHELD_PASSWORD_MIN} ]; then '
        'secrets+=("$password"); fi\n'
        "  printf '%s\\n' \"$uri\" || return\n"
        '  for half in "${secrets[@]}"; do\n'
        "    printf '%s\\n' \"$half\" || return\n"
        "    half=${half//&/'\\u0026'}\n"
        "    half=${half//</'\\u003c'}\n"
        "    printf '%s\\n' \"${half//>/'\\u003e'}\" || return\n"
        "  done\n"
        "}\n"
        "section() {\n"
        "  local found=\n"
        '  report "$2"\n'
        '  withheld | LC_ALL=C grep -caF -f - -- "$1" >/dev/null '
        '|| found="${PIPESTATUS[*]}"\n'
        '  if [ "$found" = "0 1" ]; then\n'
        f'    head -c {_OUTPUT_MAX} -- "$1"\n'
        "    printf '\\n'\n"
        "  fi\n"
        '  report "$3"\n'
        "}\n"
        f"{_known_error()}"
        f"{_reduce_errors()}"
        "answer() {\n"
        "  local known line re\n"
        "  LC_ALL=C tail -n 1 -- \"$work/pbm.out\" | LC_ALL=C sed 's/^[^{]*//' "
        '> "$work/answer.out"\n'
        '  : > "$work/answer.err"\n'
        f"  line=$(head -c {_ERROR_LINE_MAX} -- \"$work/answer.out\" | tr -d '\\0')\n"
        '  re=\'^\\{"[Ee]rror":"?(([^"\\\\]|\\\\.)*)\'\n'
        "  if [[ $line =~ $re ]]; then\n"
        '    known_error "${BASH_REMATCH[1]}"\n'
        '    printf \'{"Error":"%s"}\\n\' "$known" > "$work/answer.out"\n'
        '  elif [ "$1" -ne 0 ]; then\n'
        '    : > "$work/answer.out"\n'
        '    re=\'^\\{"name":"([0-9TZ:.-]+)"\'\n'
        "    if [[ $line =~ $re ]]; then\n"
        '      printf \'{"name":"%s"}\\n\' "${BASH_REMATCH[1]}" > "$work/answer.out"\n'
        "    fi\n"
        '  elif [[ $line != "{\\"$2\\":"* ]] '
        '|| ! reduce_errors "$work/answer.out" > "$work/answer.reduced"; then\n'
        '    : > "$work/answer.out"\n'
        "  else\n"
        '    mv -- "$work/answer.reduced" "$work/answer.out"\n'
        "  fi\n"
        '  if [ "$1" -ne 0 ]; then\n'
        "    line=$(LC_ALL=C grep -a -m 1 '^Error:' -- \"$work/pbm.err\" "
        f"| head -c {_ERROR_LINE_MAX} | tr -d '\\0') || line=\n"
        '    if [ -n "$line" ]; then\n'
        "      line=${line#Error:}\n"
        '      known_error "${line#"${line%%[![:space:]]*}"}"\n'
        '      printf \'Error: %s\\n\' "$known" > "$work/answer.err"\n'
        '    elif [ -s "$work/pbm.err" ]; then\n'
        f"      printf '%s\\n' {unrecognized} > \"$work/answer.err\"\n"
        "    fi\n"
        "  fi\n"
        f'  section "$work/answer.out" {StepReport.PBM_STDOUT_BEGIN} '
        f"{StepReport.PBM_STDOUT_END}\n"
        f'  section "$work/answer.err" {StepReport.PBM_STDERR_BEGIN} '
        f"{StepReport.PBM_STDERR_END}\n"
        f'  report "{StepReport.PBM_EXIT}:$1"\n'
        "}\n"
    )


def _report_time(name: StepReport) -> str:
    """Return the bash that reports the member's clock.

    :param name: The report that carries the time.
    :return: Bash that goes on without a time when the clock cannot be read.
    """
    return f'report "{name}:$(date +%s)"\n'


def _pbm_command(command: str) -> str:
    """Return the bash that runs one ``pbm`` command and prints nothing.

    :param command: The command's arguments, as shell text without a value of its own.
    :return: Bash that sets ``rc`` to the exit status when the command fails.
    """
    return (
        f"PBM_MONGODB_URI=$uri pbm {command} -o json "
        '</dev/null >"$work/pbm.out" 2>"$work/pbm.err" || rc=$?\n'
    )


def _run_pbm(command: str, first_key: str, *, timed: bool = False) -> str:
    """Return the bash that runs one ``pbm`` command and prints its answer.

    :param command: The command's arguments, as shell text without a value of its own.
    :param first_key: The first key of the document the command prints.
    :param timed: Whether to report the member's clock right before and after it.
    :return: Bash that leaves the exit status in ``rc``.
    """
    return (
        "rc=0\n"
        f"{_report_time(StepReport.COMMAND_STARTED) if timed else ''}"
        f"{_pbm_command(command)}"
        f"{_report_time(StepReport.COMMAND_ENDED) if timed else ''}"
        f'answer "$rc" {first_key}\n'
    )


def _name_backup(name: str) -> str:
    """Return the bash that names the step's backup, as ``$1`` and in a report.

    :param name: The backup's name, validated as a time.
    :return: The bash.
    """
    return f'set -- {shlex.quote(name)}\nreport "{StepReport.BACKUP_NAME}:$1"\n'


#: How a backup step's body ends: with a failure when ``pbm`` failed.
_BACKUP_TAIL = 'if [ "$rc" -ne 0 ]; then exit 1; fi\n'


def build_status_script(*, nonce: str) -> str:
    """Render the ``pbm_status`` step's body.

    Prints ``pbm status``, then, when that succeeded, PBM's log of its storage resyncs
    with every message but the fixed texts emptied (:data:`_RESYNC_REDUCTION`), and, when
    PBM names a running operation, the locks (:data:`_LOCKS_QUERY`). A log or locks that
    cannot be read print nothing and fail nothing.

    While a restore holds its lock and has no record yet, ``pbm status`` fails with one
    fixed error (:data:`~app.extensions.apps.shared.om.pbm.PBM_UNRECORDED_RESTORE`). For
    that error alone the status is read again without its ``running`` section, and the
    locks with it. The error is looked for on stderr, where PBM 2.9.0 and later print it;
    older releases print errors on stdout, so there the step fails as for any other error.

    :param nonce: The dispatch's nonce.
    :return: The body.
    """
    return (
        f"{_backup_head(nonce)}"
        "rc=0 unrecorded=\n"
        f"{_pbm_command('status')}"
        'if [ "$rc" -ne 0 ] && grep -qxF '
        f'{shlex.quote(f"Error: {PBM_UNRECORDED_RESTORE}")} "$work/pbm.err"; then\n'
        "  rc=0 unrecorded=yes\n"
        f"  {_pbm_command('status -s cluster -s pitr -s backups')}"
        "fi\n"
        'answer "$rc" backups\n'
        f"{_BACKUP_TAIL}"
        "if PBM_MONGODB_URI=$uri pbm logs -e resync -s I -t 100 -o json "
        '</dev/null >"$work/resync.out" 2>/dev/null; then\n'
        f"  sed -E {shlex.quote(_RESYNC_REDUCTION)} "
        '"$work/resync.out" > "$work/resync.json"\n'
        f'  section "$work/resync.json" {StepReport.RESYNC_LOG_BEGIN} '
        f"{StepReport.RESYNC_LOG_END}\n"
        "fi\n"
        'if [ -n "$unrecorded" ] '
        f'|| grep -qF {shlex.quote(_RUNNING_KEY)} "$work/pbm.out"; then\n'
        f"{_write_query('locks', _LOCKS_QUERY)}"
        f"{_query_command('locks')} &\n"
        f"{_wait_or_kill(_LOCKS_READ_MAX_S)}"
        '  if [ "$rc" -eq 0 ] && [ -s "$work/locks.json" ]; then\n'
        f'    section "$work/locks.json" {StepReport.LOCKS_BEGIN} {StepReport.LOCKS_END}\n'
        "  fi\n"
        "fi\n"
    )


def build_backup_start_script(*, nonce: str) -> str:
    """Render the ``pbm_backup_start`` step's body.

    Runs ``pbm backup`` once, for a logical backup and without waiting for its end, and
    prints its answer. PBM names the backup by the member's clock, so the time is
    reported before the command, for a step stopped while it runs, and after it.
    Re-running starts another backup.

    :param nonce: The dispatch's nonce.
    :return: The body.
    """
    return (
        f"{_backup_head(nonce)}"
        f"{_run_pbm('backup --type=logical', 'name', timed=True)}"
        f"{_BACKUP_TAIL}"
    )


def _read_loaded_key() -> str:
    """Return the bash functions that read the storage key pbm-agent's drop-in loads.

    :return: Bash defining ``read_loaded_key``, which sets ``setting`` to the drop-in's
        line that loads the key, empty when it loads none, and ``loaded`` to the key's
        text, empty when it cannot be read; and ``split_key``, which has ``withheld``
        name both halves of ``loaded``, and fails when one is missing.
    """
    readers = {
        ConnectionFileForm.ENCRYPTED: "systemd-creds decrypt "
        f'--name={_STORAGE_CREDENTIAL_NAME} "$path" -',
        ConnectionFileForm.LOAD_CREDENTIAL: 'cat -- "$path"',
    }
    forms = "".join(
        f"    *{setting}={_STORAGE_CREDENTIAL_NAME}:*)\n"
        f"      path={STORAGE_CREDENTIAL_PATHS[form]}\n"
        f"      setting={setting}={_STORAGE_CREDENTIAL_NAME}:$path\n"
        f"      loaded=$({readers[form]} 2>/dev/null) || loaded= ;;\n"
        for form, setting in _STORAGE_KEY_SETTINGS.items()
    )
    return (
        "read_loaded_key() {\n"
        "  local path\n"
        "  setting='' loaded=''\n"
        f"  case $(cat -- {STORAGE_DROP_IN_PATH} 2>/dev/null) in\n"
        f"{forms}"
        "  esac\n"
        "}\n"
        "split_key() {\n"
        "  local name half\n"
        "  for name in aws_access_key_id aws_secret_access_key; do\n"
        '    half=${loaded#*"$name="}\n'
        '    if [ "$half" = "$loaded" ]; then return 1; fi\n'
        "    half=${half%%$'\\n'*}\n"
        '    if [ -z "$half" ]; then return 1; fi\n'
        '    key_halves+=("$half")\n'
        "  done\n"
        "}\n"
    )


def _read_archive(nonce: str) -> str:
    """Return the bash that has ``pbm`` describe ``$1`` with its files' namespaces.

    ``pbm`` opens the storage itself for that. Where PMM keeps a storage key on the
    member, ``pbm`` runs in a transient unit as pbm-agent's user, to which systemd hands
    the key as it does to pbm-agent, so no file is left when the step is killed. The unit
    reads the connection string from its standard input, as systemd shows a unit's
    variables to anyone.

    :param nonce: The dispatch's nonce, which names the unit.
    :return: Bash leaving what ``pbm`` printed in ``$work/pbm.out`` and
        ``$work/pbm.err`` and its exit status in ``rc``, that of a killed command when
        it did not end in :data:`_ARCHIVE_READ_WAIT_S` seconds. It fails and leaves both
        files empty when the key cannot be read, or changed meanwhile, as the output is
        searched for it.
    """
    variables = " ".join((*_UNSET_KEY_VARIABLES, *_UNSET_ROLE_VARIABLES))
    unit_command = (
        "IFS= read -r PBM_MONGODB_URI; export PBM_MONGODB_URI; "
        "export AWS_SHARED_CREDENTIALS_FILE="
        f'"$CREDENTIALS_DIRECTORY/{_STORAGE_CREDENTIAL_NAME}"; '
        'exec pbm describe-backup "$1" --with-collections -o json </dev/null'
    )
    properties = " ".join(
        f"-p {setting}"
        for setting in (
            '"User=${user:-root}"',
            "PrivateMounts=yes",
            "UMask=0077",
            "LimitCORE=0",
            f"RuntimeMaxSec={_ARCHIVE_READ_WAIT_S}",
            '"$setting"',
            "Environment=AWS_CONFIG_FILE=/dev/null",
            shlex.quote(f"UnsetEnvironment={variables}"),
        )
    )
    return (
        f"{_read_loaded_key()}"
        f"unit=pmm-pbm-read-{nonce}\n"
        "read_loaded_key\n"
        "used=$loaded\n"
        'if [ -z "$setting" ]; then\n'
        '  PBM_MONGODB_URI=$uri pbm describe-backup "$1" --with-collections -o json '
        '</dev/null >"$work/pbm.out" 2>"$work/pbm.err" &\n'
        "elif split_key; then\n"
        f"  user=$(systemctl show -p User --value {AGENT_UNIT}) || user=\n"
        '  systemctl stop "$unit" 2>/dev/null || true\n'
        "  # shellcheck disable=SC2016  # the unit's shell expands it\n"
        "  printf '%s\\n' \"$uri\" |\n"
        '    systemd-run --quiet --pipe --wait --collect --unit="$unit" '
        f'{properties} /bin/sh -c {shlex.quote(unit_command)} sh "$1" '
        '>"$work/pbm.out" 2>"$work/pbm.err" &\n'
        "else\n"
        '  : >"$work/pbm.out"\n'
        '  : >"$work/pbm.err"\n'
        "  (exit 1) &\n"
        "fi\n"
        f"{_wait_or_kill(_ARCHIVE_READ_WAIT_S)}"
        'if [ -n "$setting" ]; then\n'
        '  systemctl kill -s KILL "$unit" 2>/dev/null || true\n'
        "fi\n"
        "read_loaded_key\n"
        'if [ "$loaded" != "$used" ]; then\n'
        '  : >"$work/pbm.out"\n'
        '  : >"$work/pbm.err"\n'
        "  rc=1\n"
        "fi\n"
    )


def build_describe_backup_script(
    *, nonce: str, name: str, with_namespaces: bool = False
) -> str:
    """Render the ``pbm_describe_backup`` step's body.

    With ``with_namespaces``, ``pbm`` first reads the backup's namespaces from its files
    too (:func:`_read_archive`). When it cannot, in time or at all, or prints more than a
    step does, it describes the backup without them, as it does otherwise.

    :param nonce: The dispatch's nonce.
    :param name: The backup's name, validated as a time.
    :param with_namespaces: Whether to list the backup's namespaces.
    :return: The body.
    """
    describe = _run_pbm('describe-backup "$1"', "name")
    if with_namespaces:
        describe = (
            f"{_read_archive(nonce)}"
            f'if [ "$rc" -eq 0 ] && [ "$(stat -c %s "$work/pbm.out")" -lt {_OUTPUT_MAX} ]; '
            "then\n"
            'answer "$rc" name\n'
            "else\n"
            f"{describe}"
            "fi\n"
        )
    return f"{_backup_head(nonce)}{_name_backup(name)}{describe}{_BACKUP_TAIL}"


def build_delete_backup_script(*, nonce: str, name: str) -> str:
    """Render the ``pbm_delete_backup`` step's body.

    :param nonce: The dispatch's nonce.
    :param name: The backup's name, validated as a time.
    :return: The body.
    """
    return (
        f"{_backup_head(nonce)}"
        f"{_name_backup(name)}"
        f"{_run_pbm('delete-backup --yes "$1"', 'snapshots')}"
        f"{_BACKUP_TAIL}"
    )


def build_manifest_script(
    *, nonce: str, name: str, start_ts: int, last_write_ts: int
) -> str:
    """Render the ``backup_manifest`` step's body.

    Has ``pbm`` read the backup's namespaces from its files, for at most
    :data:`_ARCHIVE_READ_WAIT_S` seconds, after which it is killed and its exit status
    reported as that of a killed command, then runs :data:`_MANIFEST_QUERY` in one
    ``mongosh`` (:func:`_run_query`) whether or not ``pbm`` could.

    :param nonce: The dispatch's nonce.
    :param name: The backup's name, validated as a time.
    :param start_ts: When the backup started, as a Unix timestamp.
    :param last_write_ts: The last write the backup holds, as a Unix timestamp.
    :return: The body.
    """
    query = _run_query(
        "manifest",
        _MANIFEST_QUERY,
        StepReport.MANIFEST_UNREADABLE,
        env=f"{_QUERY_NAME_VAR}=$1 {_QUERY_SINCE_VAR}={start_ts} "
        f"{_QUERY_LAST_VAR}={last_write_ts} ",
    )
    return (
        f"{_backup_head(nonce)}"
        f"{_require_mongosh()}"
        f"{_name_backup(name)}"
        f"{_read_archive(nonce)}"
        'answer "$rc" name\n'
        f"{query}"
        f'section "$work/manifest.json" {StepReport.MANIFEST_BEGIN} '
        f"{StepReport.MANIFEST_END}\n"
    )


def _stop_on(name: str, stops: Mapping[str, StepReport]) -> str:
    """Return the bash that stops a step whose query wrote a word in place of a document.

    :param name: The query's name, as :func:`_run_query` was given it.
    :param stops: The report for each word.
    :return: The bash.
    """
    return "".join(
        f'if grep -qx {word} "$work/{name}.json"; then\n'
        f"  report {report}\n"
        "  exit 1\n"
        "fi\n"
        for word, report in stops.items()
    )


def build_cluster_inventory_script(*, nonce: str) -> str:
    """Render the ``cluster_inventory`` step's body.

    Runs :data:`_INVENTORY_QUERY` in one ``mongosh`` (:func:`_run_query`), which only
    reads, from the primary wherever the step runs, and prints what it wrote. No ``pbm``
    runs. The databases are read after the namespaces, so one created meanwhile is listed.
    An arbiter is known from the configuration, as a member that is down reports no role.

    A driver watches the server without logging in, so connections of nobody count as
    clients. PBM is known by its user, monitoring by its user and application, and a
    connection of nobody by its application, so another user's client that takes such a
    name is still listed. Those left out are counted. The ``pbm`` command's name is known
    as PBM's only when authentication is enforced (:data:`_AUTH_QUERY`), as a client that
    did not log in may write otherwise.

    :param nonce: The dispatch's nonce.
    :return: The body, reporting :attr:`StepReport.NO_PRIMARY` and stopping when the
        query found no primary, or not the same one to its end, and
        :attr:`StepReport.INVENTORY_TIMED_OUT` when it took too long.
    """
    query = _run_query("inventory", _INVENTORY_QUERY, StepReport.INVENTORY_UNREADABLE)
    stops = _stop_on(
        "inventory",
        {
            _NO_PRIMARY: StepReport.NO_PRIMARY,
            _TIMED_OUT: StepReport.INVENTORY_TIMED_OUT,
        },
    )
    return (
        f"{_backup_head(nonce)}"
        f"{_require_mongosh()}"
        f"{query}"
        f"{stops}"
        f'section "$work/inventory.json" {StepReport.INVENTORY_BEGIN} '
        f"{StepReport.INVENTORY_END}\n"
    )


#: The words a restore step's query can write in place of a document, each its report.
_QUERY_STOPS: Mapping[str, StepReport] = {
    report.value: report
    for report in (
        StepReport.NO_CONNECTION,
        StepReport.NO_PRIMARY,
        StepReport.NOT_PRIMARY,
        StepReport.LOGIN_FAILED,
        StepReport.AGENT_NOT_READY,
        StepReport.RESTORE_WAITING,
        StepReport.RESTORE_STARTED,
        StepReport.WITHDRAW_UNSUPPORTED,
        StepReport.WITHDRAW_FAILED,
        StepReport.PBM_BUSY,
        StepReport.PBM_BUSY_ELSEWHERE,
        StepReport.WRITE_BLOCK_UNAVAILABLE,
        StepReport.WRITE_BLOCK_FAILED,
        StepReport.USERS_NOT_RESTORED,
    )
}


def _ask(query: str, *, env: str = "", limit_s: int | None = None) -> str:
    """Return the bash that runs a restore step's query and stops on its word.

    :param query: The query, one ending with :data:`_ANSWER_TAIL`.
    :param env: As :func:`_run_query` takes it.
    :param limit_s: As :func:`_run_query` takes it.
    :return: Bash that leaves the query's document in ``$work/restore.json``.
    """
    run = _run_query(
        "restore", query, StepReport.CLUSTER_UNREADABLE, env=env, limit_s=limit_s
    )
    return f"{run}{_stop_on('restore', _QUERY_STOPS)}"


def _ask_ready(
    query: str, settled_commands: Sequence[str], *, limit_s: int | None = None
) -> str:
    """Return the bash that goes on only when a query found nothing in the way.

    :param query: The query, one that writes :data:`_READY`.
    :param settled_commands: The ids of the commands without a record to pass over.
    :param limit_s: As :func:`_run_query` takes it.
    :return: The bash.
    """
    settled = shlex.quote(",".join(settled_commands))
    return (
        f"{_ask(query, env=f'{_QUERY_SETTLED_VAR}={settled} ', limit_s=limit_s)}"
        f'if ! grep -qx {_READY} "$work/restore.json"; then\n'
        f"  report {StepReport.CLUSTER_UNREADABLE}\n"
        "  exit 1\n"
        "fi\n"
    )


#: How the body of a restore step that asks one query ends.
_ANSWER_SECTION = (
    f'section "$work/restore.json" {StepReport.RESULT_BEGIN} {StepReport.RESULT_END}\n'
)


def _claim_start(nonce: str, send_before: int) -> str:
    """Return the bash that lets the runs of one dispatch send one restore.

    A run that sends writes the time to the dispatch's file under :data:`STARTS_DIR` and
    keeps the file locked to its end. A run that finds the file written, or locked by
    another run, answers as for a start whose answer was lost, whatever else it would
    find; any other run stops when it is too late to send.

    :param nonce: The dispatch's nonce, which names the file.
    :param send_before: The host's time from which on nothing is sent.
    :return: Bash for the start of the step, which sets ``claim`` and ``directories``, from
        the outermost of the file's own to the one it is in, and defines ``unrecorded`` and
        ``check_time``.
    """
    own = f"{STARTS_DIR.parent.parent} {STARTS_DIR.parent} {STARTS_DIR}"
    return (
        f"directories=({own})\n"
        f"claim={STARTS_DIR}/{nonce}\n"
        f"unrecorded() {{ report {StepReport.START_NOT_RECORDED}; exit 1; }}\n"
        "check_time() {\n"
        "  local now\n"
        f'  if now=$(date +%s) && [ "$now" -lt {send_before} ] 2>/dev/null; then '
        "return; fi\n"
        f"  report {StepReport.START_TOO_LATE}\n"
        "  exit 1\n"
        "}\n"
        "sent_before() {\n"
        "  local sent_at=\n"
        '  read -r sent_at 2>/dev/null <"$claim" || true\n'
        "  case $sent_at in '' | *[!0-9]*) ;; "
        f'*) report "{StepReport.COMMAND_STARTED}:$sent_at" ;; esac\n'
        f"  report {StepReport.PBM_EXIT}:1\n"
        "  exit 1\n"
        "}\n"
        'for directory in "${directories[@]}"; do\n'
        '  [ -d "$directory" ] || install -d -m 0700 -o root -g root "$directory" '
        "2>/dev/null || true\n"
        "done\n"
        'if ! { exec 9>>"$claim"; } 2>/dev/null; then\n'
        '  if [ -e "$claim" ]; then sent_before; fi\n'
        "  unrecorded\n"
        "fi\n"
        'if ! flock -n 9 || [ -s "$claim" ]; then sent_before; fi\n'
        "check_time\n"
    )


#: Bash that records a start, unless it is too late, in the file :func:`_claim_start`
#: locked, on the disk with the directories it is in, or leaves the file empty. It removes
#: the files of starts so old that no dispatch comes back to them.
_RECORD_START = (
    "check_time\n"
    'if ! date +%s >&9 || ! sync -- "$claim" "${directories[@]}" "${directories[0]%/*}" '
    "2>/dev/null; then\n"
    '  { : >"$claim"; } 2>/dev/null || true\n'
    "  unrecorded\n"
    "fi\n"
    'find "${claim%/*}" -mindepth 1 -maxdepth 1 -type f '
    f"-mtime +{_STARTS_KEPT_DAYS} -delete 2>/dev/null || true\n"
)


def build_restore_start_script(
    *, nonce: str, name: str, settled_commands: Sequence[str], send_before: int
) -> str:
    """Render the ``pbm_restore_start`` step's body.

    Stops with nothing sent unless the member is the primary, its own agent is alive and
    no restore command without a record is left but the settled ones
    (:data:`_RESTORE_READY_QUERY`), all before ``send_before``. Then it runs
    ``pbm restore`` once and prints its answer, with the member's clock before and after,
    as PBM names the restore and dates its command by it. Re-running the same script sends
    nothing once a run got that far (:func:`_claim_start`).

    :param nonce: The dispatch's nonce.
    :param name: The backup's name, validated as a time.
    :param settled_commands: The ids of the commands without a record to pass over.
    :param send_before: The host's time from which on nothing is sent.
    :return: The body.
    """
    first = f"{_name_backup(name)}{_claim_start(nonce, send_before)}"
    return (
        f"{_backup_head(nonce, first=first)}"
        f"{_require_mongosh()}"
        f"{_ask_ready(_RESTORE_READY_QUERY, settled_commands)}"
        f"{_RECORD_START}"
        f"{_run_pbm('restore "$1" --yes', 'name', timed=True)}"
        f"{_BACKUP_TAIL}"
    )


def build_restore_state_script(*, nonce: str, name: str | None) -> str:
    """Render the ``restore_state`` step's body, which only reads, from the primary.

    Clients are counted as in :func:`build_cluster_inventory_script`, except that, when
    authentication is enforced, a connection of nobody named ``mongorestore`` counts as
    PBM's, and one of nobody that gave neither a name nor a driver is left out, as it has
    not introduced itself. A ``mongorestore`` that is logged in as another user than
    PBM's is listed.

    :param nonce: The dispatch's nonce.
    :param name: The restore to report however old it is, or ``None``.
    :return: The body.
    """
    env = f"{_QUERY_NAME_VAR}={shlex.quote(name or '')} "
    return (
        f"{_backup_head(nonce)}"
        f"{_require_mongosh()}"
        f"{_ask(_RESTORE_STATE_QUERY, env=env)}"
        f"{_ANSWER_SECTION}"
    )


def build_withdraw_script(*, nonce: str, name: str) -> str:
    """Render the ``pbm_restore_withdraw`` step's body.

    :param nonce: The dispatch's nonce.
    :param name: The restore's name, validated as a time.
    :return: The body.
    """
    env = f"{_QUERY_NAME_VAR}={shlex.quote(name)} "
    return (
        f"{_backup_head(nonce)}"
        f"{_require_mongosh()}"
        f"{_ask(_WITHDRAW_QUERY, env=env)}"
        f"{_ANSWER_SECTION}"
    )


def build_write_block_script(
    *, nonce: str, action: WriteBlockAction, own_login: bool, read_only: bool
) -> str:
    """Render the ``write_block`` step's body.

    :param nonce: The dispatch's nonce.
    :param action: What to do.
    :param own_login: Whether the step logs in with a string of its own, which the body
        reads from :data:`CREDENTIAL_VAR`, rather than with the agent's.
    :param read_only: Whether the body refuses every action but a reading.
    :return: The body.
    """
    connection = f"uri=${CREDENTIAL_VAR}\n" if own_login else None
    env = f"{_QUERY_ACTION_VAR}={action} "
    if read_only:
        env += f"{_QUERY_READ_ONLY_VAR}=1 "
    return (
        f"{_backup_head(nonce, connection)}"
        f"{_require_mongosh()}"
        f"{_ask(_WRITE_BLOCK_QUERY, env=env)}"
        f"{_ANSWER_SECTION}"
    )


def build_clean_records_script(*, nonce: str, action: PbmRecordsAction) -> str:
    """Render the ``clean_pbm_records`` step's body.

    :param nonce: The dispatch's nonce.
    :param action: What to do.
    :return: The body, reading its login's connection string from :data:`CREDENTIAL_VAR`.
        After a clean-up that left a key it reports :attr:`StepReport.SECRETS_LEFT`,
        behind the counts.
    """
    unfinished = (
        'if grep -q \'"left":[1-9]\' "$work/restore.json"; then\n'
        f"  report {StepReport.SECRETS_LEFT}\n"
        "  exit 1\n"
        "fi\n"
    )
    return (
        f"{_backup_head(nonce, f'uri=${CREDENTIAL_VAR}\n')}"
        f"{_require_mongosh()}"
        f"{_ask(_CLEAN_RECORDS_QUERY, env=f'{_QUERY_ACTION_VAR}={action} ')}"
        f"{_ANSWER_SECTION}"
        f"{unfinished if action is PbmRecordsAction.CLEAN else ''}"
    )


def build_users_upsert_script(
    *, nonce: str, username: str, roles: Sequence[RoleGrant], roles_mode: RolesMode
) -> str:
    """Render the ``users_upsert`` step's body.

    The password reaches one ``mongosh``, in its environment, which sends it to the
    member's own mongod alone.

    :param nonce: The dispatch's nonce.
    :param username: The user to create or change.
    :param roles: The roles it is to have.
    :param roles_mode: What becomes of the other roles of an existing user.
    :return: The body, reading the user's password from :data:`CREDENTIAL_VAR`.
    """
    granted = json.dumps([role.model_dump() for role in roles])
    env = (
        f"{_QUERY_NAME_VAR}={shlex.quote(username)} "
        f"{_QUERY_ROLES_VAR}={shlex.quote(granted)} "
        f"{_QUERY_ACTION_VAR}={roles_mode} "
        f"{_QUERY_PASSWORD_VAR}=${CREDENTIAL_VAR} "
    )
    return (
        f"{_backup_head(nonce)}"
        f"{_require_mongosh()}"
        f"{_ask(_USER_QUERY, env=env)}"
        f"{_ANSWER_SECTION}"
    )


def build_user_login_script(*, nonce: str, username: str) -> str:
    """Render the ``user_login`` step's body, which changes nothing.

    The password reaches one ``mongosh``, in its environment, which sends it to the
    member's own mongod alone.

    :param nonce: The dispatch's nonce.
    :param username: The user to log in as.
    :return: The body, reading the user's password from :data:`CREDENTIAL_VAR`.
    """
    env = (
        f"{_QUERY_NAME_VAR}={shlex.quote(username)} "
        f"{_QUERY_PASSWORD_VAR}=${CREDENTIAL_VAR} "
    )
    return (
        f"{_backup_head(nonce)}"
        f"{_require_mongosh()}"
        f"{_ask(_LOGIN_QUERY, env=env)}"
        f"{_ANSWER_SECTION}"
    )


def _agent_process() -> str:
    """Return the bash functions that find pbm-agent's processes.

    :return: Bash defining ``read_agent``, which sets ``pid``, the unit's main process or
        ``0``, ``started`` and ``order``, the wall-clock time and the monotonic
        microseconds systemd recorded at its start, and ``state`` and ``user``, the
        unit's, and fails when ``systemctl`` does; ``ticks``, which prints when a process
        started, by the kernel, and nothing for one that is gone; and ``count_others``,
        which sets ``others`` to the number of other pbm-agent processes that root or the
        unit's user started, ended ones aside, or that anyone did when that user is not
        known, and ``foreign`` to the number of the rest. They read with ``cat``, as a
        ``$(<file)`` that fails ends a script under ``set -e`` even before ``||``, and a
        process can end at any time.
    """
    return (
        "read_agent() {\n"
        "  local shown key value stamp=\n"
        "  pid='' started='' order='' state='' user=''\n"
        "  shown=$(LC_ALL=C TZ=UTC systemctl show -p MainPID -p ActiveState -p SubState "
        "-p User -p ExecMainStartTimestamp -p ExecMainStartTimestampMonotonic "
        f"{AGENT_UNIT} 2>/dev/null) || return 1\n"
        "  while IFS='=' read -r key value; do\n"
        "    case $key in\n"
        "      MainPID) pid=$value ;;\n"
        "      ActiveState) state=$value$state ;;\n"
        "      SubState) state=$state:$value ;;\n"
        "      User) user=$value ;;\n"
        "      ExecMainStartTimestamp) stamp=$value ;;\n"
        "      ExecMainStartTimestampMonotonic) order=$value ;;\n"
        "    esac\n"
        '  done <<<"$shown"\n'
        "  case $pid in '' | *[!0-9]*) return 1 ;; esac\n"
        "  case $order in '' | *[!0-9]*) order=0 ;; esac\n"
        '  if [ "$pid" -ne 0 ] && [ -n "$stamp" ]; then\n'
        '    started=$(LC_ALL=C date -u -d "$stamp" +%s 2>/dev/null) || started=\n'
        "  fi\n"
        "}\n"
        "ticks() {\n"
        "  local line\n"
        '  line=$(cat -- "/proc/$1/stat" 2>/dev/null) || return 0\n'
        '  read -r -a line <<<"${line##*) }"\n'
        "  printf '%s' \"${line[19]}\"\n"
        "}\n"
        "count_others() {\n"
        "  local process comm status owner uid\n"
        "  others=0 foreign=0\n"
        '  owner=$(id -u -- "${user:-0}" 2>/dev/null) || owner=\n'
        "  for process in /proc/[0-9]*; do\n"
        '    comm=$(cat -- "$process/comm" 2>/dev/null) || continue\n'
        '    [ "$comm" = pbm-agent ] || continue\n'
        '    [ "${process#/proc/}" != "$pid" ] || continue\n'
        '    status=$(cat -- "$process/status" 2>/dev/null) || continue\n'
        "    case $status in *State:*Z\\ \\(zombie*) continue ;; esac\n"
        "    read -r uid _ <<<\"${status#*$'\\n'Uid:}\"\n"
        '    case $uid in 0 | "${owner:-$uid}") others=$((others + 1)) ;; '
        "*) foreign=$((foreign + 1)) ;; esac\n"
        "  done\n"
        "}\n"
    )


def _restart_agent() -> str:
    """Return the bash function that replaces the agent ``read_agent`` just found.

    It kills the agent with ``SIGKILL``, which ends a frozen process without letting it go
    on, where a plain restart would wake it first.

    :return: Bash defining ``restart_agent``, to be called where its failure is handled,
        after the functions of :func:`_agent_process`. It fails unless that process is gone
        and the unit keeps another one, started later, for :data:`_AGENT_SETTLE_S` seconds,
        with no pbm-agent beside it, and leaves the killed one in ``previous`` and when it
        had started in ``previous_started``.
    """
    return (
        "restart_agent() {\n"
        "  local i settled previous_order=$order previous_ticks\n"
        "  previous=$pid\n"
        "  # shellcheck disable=SC2034  # only the restart step reports it\n"
        "  previous_started=$started\n"
        '  previous_ticks=$(ticks "$previous")\n'
        '  if [ "$previous" -ne 0 ]; then\n'
        f"    systemctl kill -s SIGKILL {AGENT_UNIT} >/dev/null 2>&1 || true\n"
        f"    for ((i = 0; i < {_AGENT_KILL_WAIT_S}; i++)); do\n"
        '      if [ "$(ticks "$previous")" != "$previous_ticks" ]; then break; fi\n'
        "      sleep 1\n"
        "    done\n"
        '    if [ "$(ticks "$previous")" = "$previous_ticks" ]; then return 1; fi\n'
        "  fi\n"
        f"  systemctl reset-failed {AGENT_UNIT} >/dev/null 2>&1 || true\n"
        f"  systemctl start --no-block {AGENT_UNIT} >/dev/null 2>&1 || true\n"
        f"  for ((i = 0; i < {_AGENT_START_WAIT_S}; i++)); do\n"
        '    if replaced "$previous_order"; then break; fi\n'
        "    sleep 1\n"
        "  done\n"
        '  replaced "$previous_order" || return 1\n'
        "  settled=$pid\n"
        f"  sleep {_AGENT_SETTLE_S}\n"
        '  replaced "$previous_order" && [ "$pid" = "$settled" ] || return 1\n'
        "  count_others\n"
        '  [ "$others" -eq 0 ]\n'
        "}\n"
        "replaced() {\n"
        '  read_agent && [ "$state" = active:running ] && [ "$pid" -ne 0 ] '
        '&& [ -n "$started" ] && [ "$order" -gt "$1" ]\n'
        "}\n"
    )


def build_agent_restart_script(
    *, nonce: str, action: PbmAgentAction, settled_commands: Sequence[str]
) -> str:
    """Render the ``pbm_agent_restart`` step's body.

    A reading asks systemd alone. A restart first asks the primary whether it may
    (:func:`_restart_ready_query`), then replaces the agent (:func:`_restart_agent`).

    :param nonce: The dispatch's nonce.
    :param action: What to do.
    :param settled_commands: The ids of the commands without a record to pass over.
    :return: The body.
    """
    restart = action is PbmAgentAction.RESTART
    ready_query = _restart_ready_query(StepReport.PBM_BUSY_ELSEWHERE)
    head = (
        f"{_backup_head(nonce)}"
        f"{_require_mongosh()}"
        f"{_ask_ready(ready_query, settled_commands)}"
        if restart
        else _preamble(nonce)
    )
    replace = (
        "if ! restart_agent; then\n"
        f"  report {StepReport.AGENT_NOT_RESTARTED}\n"
        "  exit 1\n"
        "fi\n"
        if restart
        else "previous=0 previous_started=\ncount_others\n"
    )
    return (
        f"{head}"
        f"{_agent_process()}"
        f"{_restart_agent() if restart else ''}"
        "read_agent\n"
        f"{replace}"
        "number() { case $1 in '' | 0) printf null ;; *) printf '%s' \"$1\" ;; esac; }\n"
        "running=true\n"
        'if [ "$pid" -eq 0 ]; then running=false; fi\n'
        f"report {StepReport.RESULT_BEGIN}\n"
        'printf \'{"running":%s,"pid":%s,"started_at":%s,"other_processes":%s,'
        '"foreign_processes":%s,"read_at":%s,"previous_pid":%s,'
        '"previous_started_at":%s}\\n\' "$running" '
        '"$(number "$pid")" "$(number "$started")" "$others" "$foreign" "$(date +%s)" '
        '"$(number "$previous")" "$(number "$previous_started")"\n'
        f"report {StepReport.RESULT_END}\n"
    )


#: Goes before a function that only some of the storage key actions run.
_SOME_ACTIONS = "# shellcheck disable=SC2317,SC2329  # not every action runs it\n"
#: How far a kept time may be ahead of the member's clock and still count, in seconds.
_CLOCK_SKEW_MAX_S = 3600
#: The names of the files in :data:`STORAGE_KEY_PREVIOUS_DIR`.
_KEPT_CREDENTIAL = "credential"
_KEPT_DROP_IN = "drop-in"
_KEPT_VARIABLES = "variables"
_KEPT_RECORD = "record"


def _hold_storage_key() -> str:
    """Return the bash that keeps every other step off the member's storage key.

    :return: Bash holding a lock until the script and what it started are gone, however
        they end, and reporting :attr:`StepReport.STEP_RUNNING` and stopping when another
        step keeps it for longer than :data:`_LOCK_WAIT_S` seconds.
    """
    return (
        f"if ! {{ exec {{lock}}>>{_STORAGE_KEY_LOCK}; }} 2>/dev/null "
        f'|| ! flock -w {_LOCK_WAIT_S} "$lock"; then\n'
        f"  report {StepReport.STEP_RUNNING}\n"
        "  exit 1\n"
        "fi\n"
    )


def _refuse_superseded(recorded_at: int) -> str:
    """Return the bash that stops a step older than the last one that ran on the key.

    A step whose operation was given up may still start late. By then a newer one may have
    stored another key, or removed it or PBM, and this step knows nothing of that.

    :param recorded_at: When PMM Extensions recorded the step, in Unix milliseconds. A
        repeat of the same dispatch has the same time.
    :return: Bash, to be run with the lock of :func:`_hold_storage_key` and a function
        ``stop`` that reports ``$1`` and ends the step. It keeps the time in
        :data:`_STORAGE_KEY_ORDER`. A kept time too far ahead of the member's clock, as of
        a server whose clock was wrong, does not count. A server's clock that was set back
        by less makes newer steps look older until it has caught up.
    """
    parents = f"{_STORAGE_KEY_ORDER.parent.parent} {_STORAGE_KEY_ORDER.parent}"
    return (
        f"order_file={_STORAGE_KEY_ORDER} recorded_at={recorded_at} last_recorded=\n"
        'if [ -f "$order_file" ]; then read -r last_recorded <"$order_file" || true; fi\n'
        "case $last_recorded in '' | *[!0-9]*) last_recorded=0 ;; esac\n"
        'if [ "$last_recorded" -gt "$recorded_at" ] && '
        f'[ "$last_recorded" -le "$((($(date +%s) + {_CLOCK_SKEW_MAX_S}) * 1000))" ]; '
        "then\n"
        f"  stop {StepReport.SUPERSEDED}\n"
        "fi\n"
        f"for directory in {parents}; do\n"
        '  [ -d "$directory" ] || install -d -m 0700 -o root -g root "$directory" '
        f"2>/dev/null || stop {StepReport.WRITE_FAILED}\n"
        "done\n"
        f'if ! {{ printf \'%s\\n\' "$recorded_at" >"$order_file{_STAGING_SUFFIX}" '
        f'&& sync -- "$order_file{_STAGING_SUFFIX}" '
        f'&& mv -f -- "$order_file{_STAGING_SUFFIX}" "$order_file" '
        '&& sync -- "${order_file%/*}"; } 2>/dev/null; then\n'
        f'  rm -f -- "$order_file{_STAGING_SUFFIX}" 2>/dev/null || true\n'
        f"  stop {StepReport.WRITE_FAILED}\n"
        "fi\n"
    )


def _storage_key_texts() -> str:
    """Return the bash functions that print what the files around a storage key hold.

    :return: Bash defining ``variables_text``, the variables for the id ``$1``, and
        ``drop_in_text``, the drop-in that loads the key in the form ``$1``.
    """
    variables = " ".join(
        shlex.quote(f"{name}={value}") for name, value in _STORAGE_VARIABLES.items()
    )
    drop_ins = "".join(
        f"    {form}) printf '%s\\n' {_storage_drop_in(form)} ;;\n"
        for form in _STORAGE_KEY_SETTINGS
    )
    return (
        f"variables_text() {{ printf '%s\\n' {variables} \"{_KEY_REF_VAR}=$1\"; }}\n"
        f"{_SOME_ACTIONS}"
        "drop_in_text() {\n"
        "  case $1 in\n"
        f"{drop_ins}"
        "  esac\n"
        "}\n"
    )


def _storage_drop_in(form: ConnectionFileForm) -> str:
    """Return the lines of the drop-in that loads a storage key, as shell words.

    :param form: How the key is stored.
    :return: The lines. The variables come from a file, as any later file wins over an
        ``Environment=``, and the agent does not start without it.
    """
    path = STORAGE_CREDENTIAL_PATHS[form]
    return shlex.join(
        [
            "[Service]",
            f"UnsetEnvironment={' '.join(_UNSET_KEY_VARIABLES)}",
            f"UnsetEnvironment={' '.join(_UNSET_ROLE_VARIABLES)}",
            f"EnvironmentFile={STORAGE_VARIABLES_PATH}",
            f"{_STORAGE_KEY_SETTINGS[form]}={_STORAGE_CREDENTIAL_NAME}:{path}",
        ]
    )


def _stored_storage_key() -> str:
    """Return the bash functions that read and remove a storage key's files.

    :return: Bash defining ``same``, whether the file ``$1`` holds the text ``$2`` and a
        line's end; ``read_stored``, which sets ``stored`` to the form of the key in use,
        that the drop-in names or else that there is, ``stored_text`` to its text with an
        ``x`` after it, so that a missing line's end counts, and ``ref`` to the id in its
        first line, each empty when there is none; ``read_record``, which sets
        ``kept_ref``, ``kept_storage`` and ``kept_operation``; and ``keep_only``, which
        removes the key in every form but ``$1`` and what an interrupted write left.
    """
    settings = "".join(
        f"    *{setting}={_STORAGE_CREDENTIAL_NAME}:*) found={form} ;;\n"
        for form, setting in _STORAGE_KEY_SETTINGS.items()
    )
    unused = STORAGE_CREDENTIAL_PATHS[ConnectionFileForm.GROUP_FILE]
    return (
        f"{_SOME_ACTIONS}"
        'same() { [[ $(cat -- "$1" 2>/dev/null && printf x) == "$2"$\'\\n\'x ]]; }\n'
        "form_of() {\n"
        '  case $(cat -- "$1" 2>/dev/null) in\n'
        f"{settings}"
        "    *) found= ;;\n"
        "  esac\n"
        "}\n"
        "text_of() {\n"
        f'  if [ "$1" = {ConnectionFileForm.ENCRYPTED} ]; then\n'
        f"    systemd-creds decrypt --name={_STORAGE_CREDENTIAL_NAME} "
        '"${paths[$1]}" - 2>/dev/null\n'
        "  else\n"
        '    cat -- "${paths[$1]}" 2>/dev/null\n'
        "  fi\n"
        "}\n"
        "read_stored() {\n"
        "  local other found hex='[0-9a-f]' re\n"
        "  re=\"^# pmm-key-ref ($hex{8}(-$hex{4}){3}-$hex{12})\"$'\\n'\n"
        "  stored_text='' ref=''\n"
        '  form_of "$drop_in"\n'
        "  stored=$found\n"
        '  if [ -z "$stored" ] || [ ! -f "${paths[$stored]}" ]; then\n'
        '    for other in "${!paths[@]}" "$form"; do\n'
        '      if [ -f "${paths[$other]}" ]; then stored=$other; fi\n'
        "    done\n"
        "  fi\n"
        '  if [ -n "$stored" ]; then\n'
        '    stored_text=$(text_of "$stored" && printf x) || stored_text=\n'
        "  fi\n"
        "  if [[ $stored_text =~ $re ]]; then ref=${BASH_REMATCH[1]}; fi\n"
        "}\n"
        "read_record() {\n"
        "  local name value\n"
        "  kept_ref='' kept_storage='' kept_operation=''\n"
        "  while IFS='=' read -r name value; do\n"
        "    case $name in\n"
        "      key_ref) kept_ref=$value ;;\n"
        "      storage_id) kept_storage=$value ;;\n"
        "      operation_id) kept_operation=$value ;;\n"
        "    esac\n"
        f'  done 2>/dev/null <"$kept/{_KEPT_RECORD}" || true\n'
        "}\n"
        "remove_unfinished() {\n"
        '  rm -f -- "${unfinished[@]}" 2>/dev/null '
        f'&& rm -rf -- "$kept{_STAGING_SUFFIX}" 2>/dev/null\n'
        "}\n"
        "keep_only() {\n"
        f"  local other unneeded=({unused})\n"
        '  for other in "${!paths[@]}"; do\n'
        '    if [ "$other" != "$1" ]; then unneeded+=("${paths[$other]}"); fi\n'
        "  done\n"
        '  rm -f -- "${unneeded[@]}" 2>/dev/null && remove_unfinished\n'
        "}\n"
    )


def _storage_key_proofs() -> str:
    """Return the bash functions that prove which storage key pbm-agent uses.

    Both read the process systemd names, and systemd again afterwards, so that only one
    process counts. Nothing of the key leaves the shell: the text that the process loaded
    is compared by bash itself, which starts no other process with it.

    :return: Bash defining ``uses_key``, whether the agent loaded the text ``$1``, which
        ends with an ``x``, and has exactly the variables for the id ``$2``; ``uses_none``,
        whether it has nothing of a key of PMM's; and ``check_storage``, which sets
        ``storage`` to what the agent reports of it, by a heartbeat at least ``$1`` seconds
        newer than the call (:data:`_STORAGE_QUERY`).
    """
    expected = "".join(
        f"      {shlex.quote(f'{name}={value}')}) seen+='{number}' ;;\n"
        for number, (name, value) in enumerate(_STORAGE_VARIABLES.items(), start=1)
    )
    refused = " | ".join(
        f"{name}=*"
        for name in (
            *_STORAGE_VARIABLES,
            _KEY_REF_VAR,
            *_UNSET_KEY_VARIABLES,
            *_UNSET_ROLE_VARIABLES,
        )
    )
    return (
        "read_process() {\n"
        '  read_agent && [ "$state" = active:running ] && [ "$pid" -ne 0 ] || return 1\n'
        "  first=$pid first_order=$order entries=()\n"
        "  mapfile -d '' -t entries 2>/dev/null <\"/proc/$first/environ\" || return 1\n"
        '  [ "${#entries[@]}" -gt 0 ]\n'
        "}\n"
        "same_process() {\n"
        '  read_agent && [ "$state" = active:running ] && [ "$pid" = "$first" ] '
        '&& [ "$order" = "$first_order" ]\n'
        "}\n"
        "uses_key() {\n"
        "  local entry first first_order entries seen='' loaded_text\n"
        "  read_process || return 1\n"
        '  for entry in "${entries[@]}"; do\n'
        "    case $entry in\n"
        f"{expected}"
        f"      \"{_KEY_REF_VAR}=$2\") seen+='0' ;;\n"
        f"      {refused}) return 1 ;;\n"
        "    esac\n"
        "  done\n"
        "  case $seen in 012 | 021 | 102 | 120 | 201 | 210) ;; *) return 1 ;; esac\n"
        '  loaded_text=$(cat -- "/proc/$first/root$loaded" 2>/dev/null && printf x) '
        "|| return 1\n"
        '  [[ $loaded_text == "$1" ]] && same_process\n'
        "}\n"
        f"{_SOME_ACTIONS}"
        "uses_none() {\n"
        "  local entry first first_order entries\n"
        "  read_process || return 1\n"
        '  for entry in "${entries[@]}"; do\n'
        f'    case $entry in {_KEY_REF_VAR}=* | *"$loaded"*) return 1 ;; esac\n'
        "  done\n"
        '  [ -d "/proc/$first/root/run" ] && [ ! -e "/proc/$first/root$loaded" ] '
        "&& same_process\n"
        "}\n"
        f"{_write_query('storage', _STORAGE_QUERY)}"
        "check_storage() {\n"
        "  local rc pid alive\n"
        '  rm -f -- "$work/storage.json"\n'
        f"  {_query_command('storage', env=f'{_QUERY_SINCE_VAR}=$1 ')} &\n"
        f"{_wait_or_kill(_STORAGE_READ_MAX_S)}"
        '  storage=$(cat -- "$work/storage.json" 2>/dev/null) || storage=\n'
        "}\n"
    )


def _storage_key_changes() -> str:
    """Return the bash functions that put a storage key in place, keep one and bring it back.

    Every file is written beside its place, brought to the disk and renamed, the credential
    first and the drop-in last, as the agent does not start with a drop-in whose credential
    is missing. A key is copied on the member as it is stored, never in clear on ``/run``.

    :return: Bash defining ``put_in_place``, which renames the variables and the drop-in;
        ``reload_agent``, which restarts the agent with them; ``keep_stored``, which makes
        :data:`STORAGE_KEY_PREVIOUS_DIR` hold the key PMM last proved, when the member has
        it, and never one that was not; ``may_put_back``, whether that key may come back,
        so only for the same storage; and ``put_back``, which leaves in ``returned`` how
        the storage took it, and sets ``overridden`` when it fails as the new process does
        not use that key.
    """
    suffix = _STAGING_SUFFIX
    return (
        "put_in_place() {\n"
        f'  mv -f -- "$variables{suffix}" "$variables" 2>/dev/null '
        f'&& mv -f -- "$drop_in{suffix}" "$drop_in" 2>/dev/null '
        '&& sync -- "${drop_in%/*}" "${paths[$1]%/*}" 2>/dev/null\n'
        "}\n"
        "reload_agent() { systemctl daemon-reload && read_agent && restart_agent; }\n"
        f"{_SOME_ACTIONS}"
        "write_record() {\n"
        '  printf \'key_ref=%s\\nstorage_id=%s\\noperation_id=%s\\n\' "$1" "$storage_id" '
        '"$operation_id" >"$2" 2>/dev/null && sync -- "$2" 2>/dev/null\n'
        "}\n"
        f"{_SOME_ACTIONS}"
        "keep_stored() {\n"
        '  if [ -e "$kept" ]; then\n'
        "    read_record\n"
        '    if [ "$kept_operation" = "$operation_id" ]; then return 0; fi\n'
        '    if [ -n "$expected_ref" ] && [ "$kept_ref" = "$expected_ref" ] '
        '&& [ "$kept_storage" = "$storage_id" ]; then\n'
        f'      write_record "$kept_ref" "$kept/{_KEPT_RECORD}{suffix}" '
        f'&& mv -f -- "$kept/{_KEPT_RECORD}{suffix}" "$kept/{_KEPT_RECORD}" 2>/dev/null\n'
        "      return\n"
        "    fi\n"
        "  fi\n"
        "  read_stored\n"
        '  if [ -z "$expected_ref" ] || [ "$ref" != "$expected_ref" ]; then\n'
        '    rm -rf -- "$kept" 2>/dev/null\n'
        "    return\n"
        "  fi\n"
        f'  mkdir -m 0700 -- "$kept{suffix}" 2>/dev/null '
        f'&& cp -- "${{paths[$stored]}}" "$kept{suffix}/{_KEPT_CREDENTIAL}" 2>/dev/null '
        f'&& {{ drop_in_text "$stored" >"$kept{suffix}/{_KEPT_DROP_IN}"; }} 2>/dev/null '
        f'&& {{ variables_text "$ref" >"$kept{suffix}/{_KEPT_VARIABLES}"; }} 2>/dev/null '
        f'&& write_record "$ref" "$kept{suffix}/{_KEPT_RECORD}" '
        f'&& sync -- "$kept{suffix}"/* "$kept{suffix}" 2>/dev/null '
        '&& rm -rf -- "$kept" 2>/dev/null '
        f'&& mv -T -- "$kept{suffix}" "$kept" 2>/dev/null '
        '&& sync -- "${kept%/*}" 2>/dev/null || return 1\n'
        "  # shellcheck disable=SC2034  # only a change of the key reads it\n"
        "  made=yes\n"
        "}\n"
        "may_put_back() {\n"
        '  [ -n "$expected_ref" ] && [ -d "$kept" ] || return 1\n'
        "  read_record\n"
        '  [ "$kept_ref" = "$expected_ref" ] && [ "$kept_storage" = "$storage_id" ]\n'
        "}\n"
        "put_back() {\n"
        "  local found path\n"
        f'  form_of "$kept/{_KEPT_DROP_IN}"\n'
        '  [ -n "$found" ] || return 1\n'
        "  path=${paths[$found]}\n"
        "  remove_unfinished "
        '&& install -d -m 0700 -o root -g root "${path%/*}" 2>/dev/null '
        f'&& cp -- "$kept/{_KEPT_CREDENTIAL}" "$path{suffix}" 2>/dev/null '
        f'&& cp -- "$kept/{_KEPT_VARIABLES}" "$variables{suffix}" 2>/dev/null '
        f'&& cp -- "$kept/{_KEPT_DROP_IN}" "$drop_in{suffix}" 2>/dev/null '
        f'&& chmod 0600 -- "$path{suffix}" '
        f'&& chmod 0644 -- "$variables{suffix}" "$drop_in{suffix}" '
        f'&& sync -- "$path{suffix}" "$variables{suffix}" "$drop_in{suffix}" 2>/dev/null '
        f'&& mv -f -- "$path{suffix}" "$path" 2>/dev/null '
        '&& put_in_place "$found" && reload_agent || return 1\n'
        "  read_stored\n"
        '  [ "$stored" = "$found" ] && [ "$ref" = "$expected_ref" ] || return 1\n'
        '  if ! uses_key "$stored_text" "$ref"; then overridden=yes; return 1; fi\n'
        '  keep_only "$stored" || return 1\n'
        f"  returned={PreviousStorageKey.RESTORED}\n"
        '  if [ -n "$check" ]; then\n'
        f"    check_storage {_NEXT_HEARTBEAT_S}\n"
        f'    if [ "$storage" = {_STORAGE_REFUSED} ]; then '
        f"returned={PreviousStorageKey.RESTORED_REFUSED}; fi\n"
        "  fi\n"
        '  rm -rf -- "$kept" 2>/dev/null\n'
        "}\n"
    )


def _storage_key_ends() -> str:
    """Return the bash functions a storage key step ends with.

    :return: Bash defining ``stop``, which reports the failure ``$1``, alone while nothing
        was changed, by this run or an earlier one, and otherwise as ``finish`` does;
        ``agent_gone``, which fails unless no pbm-agent process is left; ``finish``, which
        reports the result ``$2``, empty for a failure, with the id of the key the member
        now stores, what became of the former one, ``$3``, and whether no file of any key
        is left, nor a process that could not be replaced, and then the failure ``$1``, if
        any; ``finish_with_one``, which removes every key but the one in the form ``$1``
        and reports the result ``$2``; ``put_back_failed``, which names the setting that
        keeps the former key from the agent, too, when that is why; ``fail``, which puts
        the former key back, when it may, and reports the failure ``$1``; and
        ``verify_storage``, which fails unless the agent reports a working storage.
    """
    return (
        "stop() {\n"
        f'  if [ -n "$changed" ]; then finish "$1" "" {PreviousStorageKey.NONE}; fi\n'
        '  report "$1"\n'
        "  exit 1\n"
        "}\n"
        "no_key_files() {\n"
        "  local file\n"
        '  for file in "${key_files[@]}"; do\n'
        '    if [ -e "$file" ] || [ -L "$file" ]; then return 1; fi\n'
        "  done\n"
        "}\n"
        "agent_gone() {\n"
        '  read_agent && [ "$pid" -eq 0 ] || return 1\n'
        "  count_others\n"
        '  [ "$others" -eq 0 ]\n'
        "}\n"
        "finish() {\n"
        "  local gone=false\n"
        "  read_stored\n"
        f'  if no_key_files && {{ [ "$1" != {StepReport.AGENT_NOT_RESTARTED} ] '
        "|| agent_gone; }; then gone=true; fi\n"
        f"  report {StepReport.RESULT_BEGIN}\n"
        '  printf \'{"result":%s,"key_ref":%s,"previous":"%s","no_key_files":%s}\\n\' '
        '"$(quoted "$2")" "$(quoted "$ref")" "$3" "$gone"\n'
        f"  report {StepReport.RESULT_END}\n"
        '  if [ -z "$1" ]; then exit 0; fi\n'
        '  report "$1"\n'
        "  exit 1\n"
        "}\n"
        'quoted() { if [ -n "$1" ]; then printf \'"%s"\' "$1"; else printf null; fi; }\n'
        "put_back_failed() {\n"
        f"  local reason={StepReport.PUT_BACK_FAILED}\n"
        f'  if [ -n "$overridden" ]; then reason={StepReport.STORAGE_KEY_OVERRIDDEN}; fi\n'
        f'  finish "$reason" "" {PreviousStorageKey.NOT_RESTORED}\n'
        "}\n"
        "finish_with_one() {\n"
        '  if ! { keep_only "$1" && rm -rf -- "$kept" 2>/dev/null; }; then\n'
        f'    finish {StepReport.STORAGE_KEY_LEFTOVER} "" {PreviousStorageKey.NONE}\n'
        "  fi\n"
        f'  finish "" "$2" {PreviousStorageKey.NONE}\n'
        "}\n"
        f"{_SOME_ACTIONS}"
        "fail() {\n"
        '  if [ -z "$changed" ] || ! may_put_back; then stop "$1"; fi\n'
        "  put_back || put_back_failed\n"
        '  finish "$1" "" "$returned"\n'
        "}\n"
        f"{_SOME_ACTIONS}"
        "verify_storage() {\n"
        f"  check_storage {_NEXT_HEARTBEAT_S}\n"
        "  case $storage in\n"
        f"    {_STORAGE_OK}) ;;\n"
        f"    {_STORAGE_REFUSED}) fail {StepReport.STORAGE_KEY_REFUSED} ;;\n"
        f"    *) fail {StepReport.STORAGE_UNREACHABLE} ;;\n"
        "  esac\n"
        "}\n"
    )


def _put_storage_key(key_ref: str) -> str:
    """Return the bash that stores the step's key and has the agent use it.

    The key is in place already only when the whole text is, stored and loaded, never by
    its id alone, which its first line ties to it. Up to the rename of the credential a
    failure changed nothing, unless an earlier run already had: then the key is stored, or
    the former one is kept.

    :param key_ref: The key's id.
    :return: The bash.
    """
    suffix = _STAGING_SUFFIX
    return (
        f"key_ref={shlex.quote(key_ref)}\n"
        f"key_id=${{{CREDENTIAL_VAR}%% *}} key_secret=${{{CREDENTIAL_VAR}#* }}\n"
        "key_text() {\n"
        "  printf '# pmm-key-ref %s\\n[default]\\naws_access_key_id=%s\\n"
        'aws_secret_access_key=%s\\n\' "$key_ref" "$key_id" "$key_secret"\n'
        "}\n"
        "wanted=$(key_text && printf x)\n"
        "path=${paths[$form]}\n"
        "unchanged() {\n"
        '  [ ! -e "$kept" ] || return 1\n'
        "  read_stored\n"
        '  [ "$stored" = "$form" ] && [[ $stored_text == "$wanted" ]] '
        '&& same "$drop_in" "$(drop_in_text "$form")" '
        '&& same "$variables" "$(variables_text "$key_ref")" '
        '&& uses_key "$wanted" "$key_ref"\n'
        "}\n"
        "write_new() {\n"
        '  install -d -m 0700 -o root -g root "${path%/*}" 2>/dev/null '
        '&& install -d -m 0755 "${drop_in%/*}" 2>/dev/null || return 1\n'
        f'  if [ "$form" = {ConnectionFileForm.ENCRYPTED} ]; then\n'
        "    key_text | systemd-creds encrypt "
        f'--name={_STORAGE_CREDENTIAL_NAME} - "$path{suffix}" 2>/dev/null || return 1\n'
        "  else\n"
        f'    {{ key_text >"$path{suffix}"; }} 2>/dev/null || return 1\n'
        "  fi\n"
        f'  {{ variables_text "$key_ref" >"$variables{suffix}"; }} 2>/dev/null '
        f'&& {{ drop_in_text "$form" >"$drop_in{suffix}"; }} 2>/dev/null '
        f'&& chmod 0600 -- "$path{suffix}" '
        f'&& chmod 0644 -- "$variables{suffix}" "$drop_in{suffix}" '
        f'&& sync -- "$path{suffix}" "$variables{suffix}" "$drop_in{suffix}" 2>/dev/null\n'
        "}\n"
        "give_up() {\n"
        "  remove_unfinished || true\n"
        '  if [ -n "$made" ]; then rm -rf -- "$kept" 2>/dev/null || true; fi\n'
        f"  stop {StepReport.WRITE_FAILED}\n"
        "}\n"
        "read_stored\n"
        'if [ -e "$kept" ] || [[ $stored_text == "$wanted" ]]; then changed=yes; fi\n'
        f"result={StorageKeyOutcome.UNCHANGED}\n"
        "if ! unchanged; then\n"
        f"  result={StorageKeyOutcome.STORED}\n"
        "  require_one_agent\n"
        '  if [ -n "$check" ]; then keep_stored || give_up; fi\n'
        "  write_new || give_up\n"
        f'  mv -f -- "$path{suffix}" "$path" 2>/dev/null || give_up\n'
        "  changed=yes\n"
        f'  put_in_place "$form" || fail {StepReport.WRITE_FAILED}\n'
        f"  reload_agent || fail {StepReport.AGENT_NOT_RESTARTED}\n"
        f'  uses_key "$wanted" "$key_ref" || fail {StepReport.STORAGE_KEY_OVERRIDDEN}\n'
        "fi\n"
        'if [ -n "$check" ]; then verify_storage; fi\n'
        'finish_with_one "$form" "$result"\n'
    )


def _remove_storage_key() -> str:
    """Return the bash that has the agent use no key of PMM's and removes every one.

    Only what PMM sets has to be gone from the process: a person's own variables may name
    another credentials file. Without ``check`` no key is kept or put back, and with it a
    key an interrupted run kept still is.

    Without ``check`` the files of the key also go when the agent does not start again,
    or did not run at all, as no process can then need them. The primary is asked before
    an agent is killed or started, but not before the files of one that is gone are
    removed.

    :return: The bash, which asks before a restart by itself.
    """
    return (
        "remove_settings() {\n"
        '  rm -f -- "$drop_in" "$variables" 2>/dev/null '
        '&& sync -- "${drop_in%/*}" 2>/dev/null\n'
        "}\n"
        "remove_unused() {\n"
        '  [ -z "$check" ] && systemctl daemon-reload && agent_gone '
        '&& keep_only "" && rm -rf -- "$kept" 2>/dev/null\n'
        "}\n"
        "may_start=yes\n"
        'if [ -z "$check" ] && agent_gone; then may_start=; else ask_ready; fi\n'
        'if [ -z "$check" ]; then expected_ref=; fi\n'
        'if [ -e "$kept" ]; then changed=yes; fi\n'
        'if [ -e "$drop_in" ] || [ -e "$variables" ] || ! uses_none; then\n'
        "  require_one_agent\n"
        '  if [ -n "$check" ] && ! keep_stored; then\n'
        "    remove_unfinished || true\n"
        f"    stop {StepReport.WRITE_FAILED}\n"
        "  fi\n"
        "  changed=yes\n"
        '  if [ -d "${drop_in%/*}" ]; then\n'
        f"    remove_settings || fail {StepReport.WRITE_FAILED}\n"
        "  fi\n"
        '  if [ -z "$may_start" ]; then\n'
        f"    remove_unused || fail {StepReport.AGENT_NOT_RESTARTED}\n"
        f"    (ask_ready) >/dev/null || fail {StepReport.AGENT_NOT_RESTARTED}\n"
        "  fi\n"
        "  if ! reload_agent; then\n"
        "    remove_unused || true\n"
        f"    fail {StepReport.AGENT_NOT_RESTARTED}\n"
        "  fi\n"
        f"  uses_none || fail {StepReport.STORAGE_KEY_OVERRIDDEN}\n"
        "fi\n"
        'if [ -n "$check" ]; then verify_storage; fi\n'
        f'finish_with_one "" {StorageKeyOutcome.REMOVED}\n'
    )


def _tidy_storage_key() -> str:
    """Return the bash that leaves only the storage key that works.

    With two keys on the member only the running agent's fresh report of the storage tells
    which one that is. Without such a proof both stay.

    :return: The bash, which asks before a restart by itself, as most often there is none.
    """
    return (
        "proven() {\n"
        '  [ -n "$ref" ] && same "$variables" "$(variables_text "$ref")" '
        '&& uses_key "$stored_text" "$ref"\n'
        "}\n"
        "return_former() {\n"
        "  ask_ready\n"
        "  require_one_agent\n"
        "  put_back || put_back_failed\n"
        f'  if [ "$returned" = {PreviousStorageKey.RESTORED_REFUSED} ]; then\n'
        f'    finish {StepReport.STORAGE_KEY_REFUSED} "" "$returned"\n'
        "  fi\n"
        f'  finish "" {StorageKeyOutcome.TIDIED} "$returned"\n'
        "}\n"
        "read_stored\n"
        'if [ -z "$stored" ] && [ ! -e "$drop_in" ] && [ ! -e "$variables" ] '
        '&& [ ! -e "$kept" ]; then\n'
        f'  finish "" {StorageKeyOutcome.TIDIED} {PreviousStorageKey.NONE}\n'
        "fi\n"
        "if ! proven; then\n"
        "  if may_put_back; then return_former; fi\n"
        f"  stop {StepReport.STORAGE_KEY_UNPROVEN}\n"
        "fi\n"
        'if [ -e "$kept" ]; then\n'
        f'  if [ -z "$check" ]; then stop {StepReport.STORAGE_KEY_UNDECIDED}; fi\n'
        f"  check_storage {_RECHECKED_HEARTBEAT_S}\n"
        f'  if [ "$storage" = {_STORAGE_REFUSED} ] && may_put_back; then '
        "return_former; fi\n"
        f'  if [ "$storage" != {_STORAGE_OK} ] || ! proven; then '
        f"stop {StepReport.STORAGE_KEY_UNDECIDED}; fi\n"
        "fi\n"
        f'finish_with_one "$stored" {StorageKeyOutcome.TIDIED}\n'
    )


def build_storage_key_script(
    *, nonce: str, recorded_at: int, params: PbmStorageKeyParams
) -> str:
    """Render the ``pbm_storage_key`` step's body.

    The key is a systemd credential that only pbm-agent's process gets, in the form of an
    AWS credentials file, and the agent's environment only names it. Below systemd 247 no
    process has a copy of its own, so there the step refuses. Before it restarts the agent
    the step asks the primary whether it may (:func:`_restart_ready_query`), and every
    change ends with a proof of the key the new process uses. When that fails, or the
    storage does not work, the former key comes back.

    Re-running converges from wherever a run was stopped, as a key that is replaced stays
    in :data:`STORAGE_KEY_PREVIOUS_DIR` until the new one is proven. One step at a time
    works on a member, and one that starts after a newer one ran changes nothing.

    :param nonce: The dispatch's nonce.
    :param recorded_at: As :func:`_refuse_superseded` takes it.
    :param params: What to do and which keys and storage it is about.
    :return: The body, for ``put`` reading the key from :data:`CREDENTIAL_VAR`, its two
        halves with a space between them.
    """
    ready = _ask_ready(
        _restart_ready_query(StepReport.PBM_BUSY),
        params.settled_commands,
        limit_s=_READY_READ_MAX_S,
    )
    paths = " ".join(
        f"[{form}]={STORAGE_CREDENTIAL_PATHS[form]}" for form in _STORAGE_KEY_SETTINGS
    )
    files = (
        *STORAGE_CREDENTIAL_PATHS.values(),
        STORAGE_DROP_IN_PATH,
        STORAGE_VARIABLES_PATH,
    )
    unfinished = " ".join(f"{path}{_STAGING_SUFFIX}" for path in files)
    key_files = " ".join(map(str, files))
    connection = f"{_read_connection()}{_require_mongosh()}"
    put = params.key_ref is not None
    remove = params.action is StorageKeyAction.REMOVE
    if params.key_ref is not None:
        change = _put_storage_key(str(params.key_ref))
    else:
        change = _remove_storage_key() if remove else _tidy_storage_key()
    return (
        f"{_preamble(nonce)}"
        "TMPDIR=$work\n"
        f"{_READ_SYSTEMD_RELEASE}"
        f'if [ "${{systemd_release:-0}}" -lt {_LOAD_CREDENTIAL_SYSTEMD} ]; then\n'
        f"  report {StepReport.SYSTEMD_TOO_OLD}\n"
        "  exit 1\n"
        "fi\n"
        f"{_hold_storage_key()}"
        f"form={ConnectionFileForm.LOAD_CREDENTIAL}\n"
        f'if [ "$systemd_release" -ge {_ENCRYPTED_SYSTEMD} ]; then '
        f"form={ConnectionFileForm.ENCRYPTED}; fi\n"
        f"declare -A paths=({paths})\n"
        f"drop_in={STORAGE_DROP_IN_PATH} variables={STORAGE_VARIABLES_PATH}\n"
        f"kept={STORAGE_KEY_PREVIOUS_DIR} loaded={_LOADED_STORAGE_KEY}\n"
        f"unfinished=({unfinished})\n"
        f'key_files=({key_files} "${{unfinished[@]}}" "$kept" "$kept{_STAGING_SUFFIX}")\n'
        f"storage_id='{params.storage_id or ''}' operation_id={params.operation_id}\n"
        f"expected_ref='{params.expected_ref or ''}'\n"
        f"check='{'yes' if params.check else ''}'\n"
        "changed='' made='' overridden=''\n"
        f"{_storage_key_texts()}"
        f"{_stored_storage_key()}"
        f"{_agent_process()}"
        f"{_restart_agent()}"
        f"{_storage_key_proofs()}"
        f"{_storage_key_changes()}"
        f"{_storage_key_ends()}"
        "require_one_agent() {\n"
        "  if read_agent; then\n"
        "    count_others\n"
        '    if [ "$others" -eq 0 ]; then return; fi\n'
        "  fi\n"
        f"  stop {StepReport.AGENT_NOT_RESTARTED}\n"
        "}\n"
        f"{_refuse_superseded(recorded_at)}"
        f"remove_unfinished || stop {StepReport.WRITE_FAILED}\n"
        f"{_probe_credentials() if put else ''}"
        f"{'' if remove else connection}"
        "ask_ready() {\n"
        f"{connection if remove else ''}"
        f"{ready}"
        "}\n"
        f"{'ask_ready\n' if put else ''}"
        f"{change}"
    )
