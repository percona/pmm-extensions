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

"""Test the PBM step scripts: the rules every step keeps, and each step run for real.

The real runs execute the rendered script under ``bash`` with every system command
it calls replaced by a stub on ``PATH`` that records its argv and environment, with
``/etc`` and ``/proc`` moved under a temporary directory and ``mktemp`` handing out a
directory there too. Each stub has the run's ``STUB_*`` variables written into it,
so it still reads them in the clean environment the shared-directory check's process
starts in, and records its open descriptors. Nothing touches the host but the check's
storage directories, which are temporary directories too: its ``setpriv`` stub runs
the check's process as the test's user, whose ids a fake agent's status copies, the
``getent`` and ``id`` stubs answer from account tables the run sets, and the ``dd``
stub can put another entry in the marker's place just before the check reads it, or
fail the marker's write after leaving part of it. Where the host lets a user make a
user namespace, some check runs go as root in one, and one of them also gets a
read-only bind mount in a mount namespace of its own. A run that outlives the step's
timeout fails.
"""

import fcntl
import functools
import json
import os
import re
import shlex
import shutil
import signal
import stat
import subprocess
import time
from collections.abc import Callable, Collection, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote, urlsplit
from uuid import UUID

import pytest
from pydantic import SecretStr

from app.extensions.apps.om_backup.dispatch import STEP_TIMEOUTS_S
from app.extensions.apps.om_backup.models import (
    BackupManifestResult,
    BackupStepKind,
    CleanPbmRecordsResult,
    ClusterInventoryResult,
    CONNECTION_FILE_PATHS,
    ConnectionFileForm,
    HostStepReason,
    LiveInventoryDocument,
    LiveManifestDocument,
    MAX_SETTLED_COMMANDS,
    NamespacesSource,
    PbmAgentAction,
    PbmAgentRestartResult,
    PbmAgentsResult,
    PbmDescribeBackupResult,
    PbmFsCheckResult,
    PbmInstallResult,
    PbmRecordsAction,
    PbmRestoreStartResult,
    PbmRunningOperation,
    PbmStatusResult,
    PbmStorageKeyParams,
    PbmStorageKeyResult,
    PreviousStorageKey,
    RestoreStateResult,
    RoleGrant,
    RolesMode,
    StorageKeyAction,
    StorageKeyOutcome,
    WriteBlockAction,
)
from app.extensions.apps.om_backup.outcome import (
    read_command_times,
    read_outcome,
    StepOutcome,
)
from app.extensions.apps.om_backup.scripts import (
    _AGENT_BINARY,
    _AGENT_ENVIRONMENT_FILES,
    _ARCHIVE_READ_WAIT_S,
    _CLEAN_RECORDS_QUERY,
    _CLOCK_SKEW_MAX_S,
    _FS_CHECK_HEAD,
    _FS_CHECK_PATH,
    _FS_CHECK_PREFIX,
    _FS_CHECK_READ_ATTEMPTS,
    _FS_CHECK_STALE_MIN,
    _FS_CHECK_STEPS,
    _FS_CHECK_SWEEP_LIMIT_S,
    _FS_CHECK_SWEEP_MAX,
    _FS_CONTENT_VAR,
    _FS_DIR_VAR,
    _FS_FILE_CAPABILITIES,
    _FS_LINKS_MAX,
    _FS_MARKER_READ_MAX,
    _FS_MEMBER_VAR,
    _FS_NAME_VAR,
    _FS_PEERS_VAR,
    _FS_PID_VAR,
    _FS_UMASK_VAR,
    _FS_UNIT_PROPERTIES,
    _INVENTORY_QUERY,
    _INVENTORY_READ_MAX_MS,
    _LAG_WAIT_S,
    _LOCK_WAIT_S,
    _LOCKS_QUERY,
    _LOCKS_READ_MAX_S,
    _LOGIN_PAUSE_MS,
    _LOGIN_QUERY,
    _MAJORITY_WAIT_MS,
    _MANIFEST_QUERY,
    _NAMES_MAX,
    _OUTPUT_MAX,
    _restart_ready_query,
    _RESTORE_READY_QUERY,
    _RESTORE_STATE_QUERY,
    _RESYNC_QUERY,
    _STORAGE_KEY_LOCK,
    _STORAGE_KEY_ORDER,
    _STORAGE_QUERY,
    _STORAGE_WAIT_S,
    _UNSET_KEY_VARIABLES,
    _UNSET_ROLE_VARIABLES,
    _USER_QUERY,
    _WITHDRAW_QUERY,
    _WRITE_BLOCK_QUERY,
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
    DROP_IN_PATH,
    MANIFEST_MAX,
    PBM_USER,
    REPORT_PREFIX,
    STARTS_DIR,
    StepReport,
    STORAGE_CREDENTIAL_PATHS,
    STORAGE_DROP_IN_PATH,
    STORAGE_KEY_PREVIOUS_DIR,
    STORAGE_VARIABLES_PATH,
)
from app.extensions.apps.om_inventory.payload import probe
from app.extensions.apps.shared.om.exec_artifact import CREDENTIAL_VAR, render_script
from app.extensions.apps.shared.om.pbm import (
    parse_describe_backup,
    parse_status,
    PBM_KNOWN_ERRORS,
    PBM_UNRECORDED_RESTORE,
    PbmBackupErrorCode,
    PbmKnownError,
    PbmRestoreErrorCode,
)
from app.extensions.apps.shared.om.percona_release import OperatingSystem
from app.extensions.apps.shared.om.step_contract import StepResultKind
from tests.app.extensions.apps.om_backup.conftest import (
    AGENTS_UNCONFIGURED,
    BACKUP_NAME,
    CHECK_ID,
    CHECK_TOKEN,
    COMMAND_ID,
    CONFIG_DOCUMENT,
    FS_CHECK_STEPS,
    KEY_ID,
    LAST_WRITE_TS,
    RESTORE_NAME,
    SECRET_KEY,
    SEND_BEFORE,
    START_TS,
    STORAGE_PATH,
    USER_NAME,
    USER_PASSWORD,
    USER_STEPS,
)

_NONCE = "0a1b2c3d4e5f"
_PASSWORD = "pa:ss@w/rd%25'x"
_ENCODED = quote(_PASSWORD, safe="")
_PORT = 27018
_URI = f"mongodb://{PBM_USER}:{_ENCODED}@localhost:{_PORT}/?authSource=admin"
_RELEASE = "2.17.0"
_TIMEOUT_S = 60
#: Each form and the systemd release that picks it.
_FORM_RELEASES = [
    (ConnectionFileForm.ENCRYPTED, 255),
    (ConnectionFileForm.ENCRYPTED, 250),
    (ConnectionFileForm.LOAD_CREDENTIAL, 249),
    (ConnectionFileForm.LOAD_CREDENTIAL, 247),
    (ConnectionFileForm.GROUP_FILE, 246),
    (ConnectionFileForm.GROUP_FILE, 239),
]
#: How often the install tries the credential probe.
_PROBE_TRIES = 3
#: The mode of a file only its owner reads and writes.
_PRIVATE_FILE = 0o600
#: The commands a step needs from the host when only the stubs stand in for the
#: rest.
_HOST_TOOLS = ("bash", "env", "mkdir", "rm")
#: The programs the check's process runs, and those that start it.
_FS_CHECK_COMMANDS = frozenset(
    [
        "dd",
        "find",
        "head",
        "mktemp",
        "od",
        "readlink",
        "rm",
        "rmdir",
        "sleep",
        "sort",
        "stat",
        "timeout",
        "tr",
        "xargs",
    ]
)
_FS_CHECK_STARTERS = ("bash", "setpriv", "timeout")
#: The stubs that run another program, which they find where their caller would.
_RUNNER_STUBS = frozenset(["find", "setpriv", "systemd-run", "timeout", "xargs"])
#: The account database the ``getent`` and ``id`` stubs answer from: pbm-agent's user
#: is in its own group and, by the group file, in ``adm``.
_PASSWD_DB = "root:x:0:0:root:/root:/bin/bash\npbm:x:998:997::/home/pbm:/sbin/nologin\n"
_GROUP_DB = "root:x:0:\nadm:x:4:syslog,pbm\nbackup:x:34:\nmongod:x:996:\npbm:x:997:\n"
#: The bounding set the stubbed unit has unless a test narrows it.
_ALL_CAPS = (
    "cap_chown cap_dac_override cap_dac_read_search cap_fowner cap_fsetid cap_kill "
    "cap_setgid cap_setuid"
)

#: The stand-ins for every system command a step calls. Each records its argv and
#: environment first; ``STUB_*`` variables steer what it answers.
_STUBS = {
    "timeout": (
        'if [ -n "${STUB_CHECK_LIMIT:-}" ] && [ "$1" = --kill-after=5 ]; then\n'
        "  shift 2\n"
        '  exec /usr/bin/timeout --kill-after=1 "$STUB_CHECK_LIMIT" "$@"\n'
        "fi\n"
        'while [ "${1#-}" != "$1" ]; do shift; done\nshift\nexec "$@"\n'
    ),
    "systemctl": (
        "main_pid() {\n"
        '  if [ -n "${STUB_MAIN_PID_MOVES_AT:-}" ]; then\n'
        '    n=$(( $(cat "$STUB_CAPTURE/main-pid-reads" 2>/dev/null || echo 0) + 1 ))\n'
        '    printf "%s" "$n" > "$STUB_CAPTURE/main-pid-reads"\n'
        '    [ "$n" -lt "$STUB_MAIN_PID_MOVES_AT" ] || STUB_MAIN_PID=$STUB_MAIN_PID_LATER\n'
        "  fi\n"
        '  printf "%s" "${STUB_MAIN_PID-4242}"\n'
        "}\n"
        "put() {\n"
        '  case " ${STUB_UNIT_OMITS-} " in *" $1 "*) ;; *) printf "%s=%s\\n" "$1" "$2" ;; esac\n'
        "}\n"
        'case "$1" in\n'
        '  --version) printf "systemd %s (%s.1)\\n+PAM\\n" "$STUB_SYSTEMD" '
        '"$STUB_SYSTEMD" ;;\n'
        '  daemon-reload) [ -z "${STUB_RELOAD_FAILS:-}" ] || exit 1 ;;\n'
        "  kill)\n"
        '    [ -z "${STUB_KILL_FAILS:-}" ] || exit 1\n'
        '    rm -rf -- "$STUB_PROC/$(cat "$STUB_CAPTURE/agent-pid" 2>/dev/null || echo 4242)"\n'
        '    printf 0 > "$STUB_CAPTURE/agent-pid" ;;\n'
        "  start)\n"
        '    [ -z "${STUB_START_FAILS:-}" ] || exit 1\n'
        '    new=$(( $(cat "$STUB_CAPTURE/last-pid" 2>/dev/null || echo 5150) + 1 ))\n'
        '    mkdir -p -- "$STUB_PROC/$new/root/run"\n'
        '    printf "%s (pbm-agent) S %s 900\\n" "$new" '
        '"$(printf "%018d" 0 | sed "s/./0 /g")" > "$STUB_PROC/$new/stat"\n'
        "    units=${STUB_PROC%/proc}/etc/systemd/system/pbm-agent.service.d\n"
        '    { printf "HOME=/\\n"; cat -- "$units/60-pmm-storage.env" 2>/dev/null\n'
        '      printf "%s" "${STUB_AGENT_VARIABLES-}"; } | tr "\\n" "\\0" '
        '> "$STUB_PROC/$new/environ"\n'
        '    key=$(sed -n "s/^LoadCredential.*=pbm_storage://p" "$units/60-pmm-storage.conf" '
        "2>/dev/null)\n"
        '    if [ -n "${STUB_LOADS_INSTEAD+x}" ]; then\n'
        '      printf "%s" "$STUB_LOADS_INSTEAD" > "$STUB_CAPTURE/loads"\n'
        "      key=$STUB_CAPTURE/loads\n"
        "    fi\n"
        '    if [ -n "$key" ] && [ -z "${STUB_LOADS_NOTHING:-}" ]; then\n'
        '      mkdir -p -- "$STUB_PROC/$new/root/run/credentials/pbm-agent.service"\n'
        '      cp -- "$key" "$STUB_PROC/$new/root/run/credentials/pbm-agent.service/pbm_storage"\n'
        "    fi\n"
        '    printf "%s" "$new" > "$STUB_CAPTURE/last-pid"\n'
        '    printf "%s" "$new" > "$STUB_CAPTURE/agent-pid" ;;\n'
        '  show) case "$*" in\n'
        "    *ExecMainStart*)\n"
        '      now=$(cat "$STUB_CAPTURE/agent-pid" 2>/dev/null || echo "${STUB_MAIN_PID-4242}")\n'
        "      state=active sub=running stamp='Sat 2026-12-26 09:41:11 UTC' order=1000\n"
        '      if [ "$now" = 0 ]; then state=failed sub=failed; fi\n'
        '      if [ "$now" -ge 5151 ]; then\n'
        "        stamp='Sat 2026-12-26 10:04:32 UTC' order=${STUB_NEW_ORDER:-$((now - 3151))}\n"
        "      fi\n"
        '      printf "MainPID=%s\\nActiveState=%s\\nSubState=%s\\n" "$now" "$state" "$sub"\n'
        '      printf "User=%s\\n" "${STUB_USER-pbm}"\n'
        '      printf "ExecMainStartTimestamp=%s\\n" "$stamp"\n'
        '      printf "ExecMainStartTimestampMonotonic=%s\\n" "$order" ;;\n'
        "    *ActiveState*)\n"
        '      [ -z "${STUB_UNIT_FAILS:-}" ] || exit 1\n'
        '      put MainPID "$(main_pid)"\n'
        '      put UMask "${STUB_UMASK-0022}"\n'
        '      put RootDirectory "${STUB_ROOT_DIRECTORY-}"\n'
        '      put RootImage "${STUB_ROOT_IMAGE-}"\n'
        '      put SecureBits "${STUB_SECURE_BITS-0}"\n'
        '      put CapabilityBoundingSet "${STUB_BOUNDING-$STUB_ALL_CAPS}"\n'
        '      put AmbientCapabilities "${STUB_AMBIENT-}"\n'
        '      put User "${STUB_USER-pbm}"\n'
        '      put Group "${STUB_GROUP-}"\n'
        '      put DynamicUser "${STUB_DYNAMIC_USER-no}"\n'
        '      put SupplementaryGroups "${STUB_SUPPLEMENTARY-}"\n'
        '      put PrivateUsers "${STUB_PRIVATE_USERS-no}"\n'
        '      put ActiveState "${STUB_ACTIVE_STATE-active}"\n'
        '      put SubState "${STUB_SUB_STATE-running}"\n'
        '      exit "${STUB_UNIT_RC:-0}" ;;\n'
        '    *MainPID*) printf "%s\\n" "$(main_pid)" ;;\n'
        '    *) printf "%s\\n" "${STUB_UNIT_GROUP-mongod}" ;;\n'
        "  esac ;;\n"
        '  is-active) exit "${STUB_ACTIVE_RC:-0}" ;;\n'
        "esac\n"
    ),
    "getent": (
        'case "$1" in passwd) table=$STUB_PASSWD_DB ;; *) table=$STUB_GROUP_DB ;; esac\n'
        "key=${!#}\n"
        "while IFS= read -r line; do\n"
        '  IFS=: read -r name _ number _ <<<"$line"\n'
        '  if [ "$key" = "$name" ] || [ "$key" = "$number" ]; then\n'
        "    printf '%s\\n' \"$line\"\n"
        "    exit 0\n"
        "  fi\n"
        'done <<<"$table"\n'
        "exit 2\n"
    ),
    "id": (
        "user=${!#} own= uid=\n"
        "while IFS=: read -r name _ number gid _; do\n"
        '  if [ "$name" = "$user" ]; then own=$gid uid=$number; fi\n'
        'done <<<"$STUB_PASSWD_DB"\n'
        '[ -n "$own" ] || exit 1\n'
        'if [ "$1" = -u ]; then printf "%s\\n" "$uid"; exit; fi\n'
        "listed=$own\n"
        "while IFS=: read -r name _ gid members; do\n"
        '  if [ "$gid" = "$own" ]; then own_name=$name; continue; fi\n'
        '  case ,$members, in *,"$user",*) listed="$listed $gid" ;; esac\n'
        'done <<<"$STUB_GROUP_DB"\n'
        'case "$1" in -gn) printf "%s\\n" "$own_name" ;; *) printf "%s\\n" "$listed" ;; esac\n'
    ),
    "systemd-run": (
        'if [[ "$*" = *" --unit=pmm-pbm-read-"* ]]; then\n'
        '  [ -z "${STUB_UNIT_HANGS:-}" ] || exec /usr/bin/sleep 30\n'
        "  for word; do case $word in Load*=pbm_storage:*) key=${word#*:} ;; esac; done\n"
        '  while [ "$1" != /bin/sh ]; do shift; done\n'
        '  export CREDENTIALS_DIRECTORY="$STUB_CAPTURE/unit"\n'
        '  mkdir -p -- "$CREDENTIALS_DIRECTORY"\n'
        '  cp -- "$key" "$CREDENTIALS_DIRECTORY/pbm_storage"\n'
        '  if [ -n "${STUB_KEY_CHANGES:-}" ]; then printf "#" >> "$key"; fi\n'
        '  exec "$@"\n'
        "fi\n"
        'tries=$(( $(cat "$STUB_CAPTURE/probes" 2>/dev/null || echo 0) + 1 ))\n'
        'printf "%s" "$tries" > "$STUB_CAPTURE/probes"\n'
        '[ "$tries" -gt "${STUB_PROBE_FAILS:-0}" ] || exit 1\n'
        'printf "%s\\n" "${STUB_PROBE_OUTPUT-ok}"\nexit "${STUB_PROBE_RC:-0}"\n'
    ),
    "systemd-creds": (
        'case "$1" in\n'
        '  encrypt) cat > "${!#}" ;;\n'
        '  decrypt) [ -z "${STUB_DECRYPT_FAILS:-}" ] && cat -- "$3" ;;\n'
        "esac\n"
    ),
    "date": (
        'if [ "$*" != +%s ] || [ -z "${STUB_CLOCK:-}" ]; then\n'
        '  exec /usr/bin/date "$@"\n'
        "fi\n"
        'read -r -a clock <<<"$STUB_CLOCK"\n'
        'reading=$(cat "$STUB_CAPTURE/clock" 2>/dev/null || echo 0)\n'
        'printf "%s" "$((reading + 1))" > "$STUB_CAPTURE/clock"\n'
        'printf "%s\\n" "${clock[reading]:-${clock[-1]}}"\n'
    ),
    "sync": 'exit "${STUB_SYNC_RC:-0}"\n',
    "mv": (
        'n=$(( $(cat "$STUB_CAPTURE/renames" 2>/dev/null || echo 0) + 1 ))\n'
        'printf "%s" "$n" > "$STUB_CAPTURE/renames"\n'
        'case " ${STUB_RENAMES_FAIL:-} " in *" $n "*) exit 1 ;; esac\n'
        'if [ "$n" = "${STUB_RENAME_HELD:-}" ]; then\n'
        '  : > "$STUB_CAPTURE/held"\n'
        '  while [ ! -e "$STUB_CAPTURE/let-go" ]; do /usr/bin/sleep 0.05; done\n'
        "fi\n"
        'if [ "$n" = "${STUB_RENAME_KILLS:-}" ]; then\n'
        '  /usr/bin/pkill -KILL -f "bash $STUB_SCRIPT"\n'
        "  exit 1\n"
        "fi\n"
        'exec /usr/bin/mv "$@"\n'
    ),
    "install": (
        'if [ "$1" != "-d" ]; then\n'
        '  args=("$@")\n'
        '  cp -- "${args[-2]}" "$STUB_CAPTURE/$(basename -- "${args[-1]}")"\n'
        "  exit\n"
        "fi\n"
        "for path; do\n"
        "  case $path in\n"
        '    */var/lib/* | */etc/credstore* | */pbm-agent.service.d) mkdir -p -- "$path" || exit ;;\n'
        "  esac\n"
        "done\n"
    ),
    "dpkg-query": (
        '[ -n "${STUB_INSTALLED:-}" ] || exit 1\n'
        'case "$*" in\n'
        "  *Status-Abbrev*) printf '%s' \"${STUB_DPKG_STATUS:-ii }\" ;;\n"
        "  *Version*) printf '%s-1.noble' \"$STUB_INSTALLED\" ;;\n"
        "esac\n"
    ),
    "apt-cache": (
        '[ -n "${STUB_NO_CANDIDATE:-}" ] && exit 0\n'
        "printf ' percona-backup-mongodb | 2.17.10-1.noble | http://repo Packages\\n'\n"
        "printf ' percona-backup-mongodb | 2.17.0-1.noble | http://repo Packages\\n'\n"
    ),
    "rpm": (
        '[ -n "${STUB_INSTALLED:-}" ] || exit 1\n'
        'case "$*" in *--qf*) printf "%s" "$STUB_INSTALLED" ;; esac\n'
    ),
    "dnf": 'case "$*" in *list*) [ -z "${STUB_NO_CANDIDATE:-}" ] ;; esac\n',
    "mongosh": (
        'printf "%s" "$OM_QUERY_URI" > "$STUB_CAPTURE/mongosh-uri"\n'
        'printf "%s" "$HOME" > "$STUB_CAPTURE/mongosh-home"\n'
        'printf "%s" "${OM_QUERY_PASSWORD-}" > "$STUB_CAPTURE/mongosh-password"\n'
        "query=${!#}\n"
        'cp --preserve=mode -- "$query" "$STUB_CAPTURE/${query##*/}"\n'
        'printf "Connecting to: %s\\n" "$OM_QUERY_URI"\n'
        'printf "MongoServerError: bad auth %s\\n" "$OM_QUERY_URI" >&2\n'
        'if [ -n "${STUB_MONGOSH_HANGS:-}" ]; then exec /usr/bin/sleep 30; fi\n'
        'if [ -n "${STUB_STORAGE:-}" ] && [ "${query##*/}" = storage.js ]; then\n'
        '  read -r -a answers <<<"$STUB_STORAGE"\n'
        '  asked=$(cat "$STUB_CAPTURE/storage-asked" 2>/dev/null || echo 0)\n'
        '  printf "%s" "$((asked + 1))" > "$STUB_CAPTURE/storage-asked"\n'
        "  STUB_MONGOSH_WRITES=${answers[asked]:-${answers[-1]}}\n"
        '  if [ "$STUB_MONGOSH_WRITES" = killed ]; then\n'
        '    /usr/bin/pkill -KILL -f "bash $STUB_SCRIPT"\n'
        "    exit 1\n"
        "  fi\n"
        "fi\n"
        'if [ -n "${STUB_MONGOSH_WRITES:-}" ]; then\n'
        '  printf "%s\\n" "$STUB_MONGOSH_WRITES" > "$OM_QUERY_OUT"\n'
        "fi\n"
        'exit "${STUB_MONGOSH_RC:-0}"\n'
    ),
    "pbm": (
        "case $1 in\n"
        "  logs)\n"
        '    printf "%s\\n" "${STUB_RESYNC_LOG-}"\n'
        '    exit "${STUB_RESYNC_LOG_RC:-0}" ;;\n'
        "  status | backup | restore | describe-backup | delete-backup)\n"
        '    if [[ -n "${STUB_STATUS_ERROR:-}" && "$*" = "status -o json" ]]; then\n'
        '      printf "Error: %s\\n" "$STUB_STATUS_ERROR" >&2; exit 1\n'
        "    fi\n"
        '    if [[ -n "${STUB_COLLECTIONS:-}" && "$*" = *--with-collections* ]]; then\n'
        '      if [ -n "${STUB_COLLECTIONS_HANGS:-}" ]; then exec /usr/bin/sleep 30; fi\n'
        '      printf "%s" "$STUB_COLLECTIONS"\n'
        '      if [ -n "${STUB_COLLECTIONS_PADDED:-}" ]; then\n'
        f"        printf '%{_OUTPUT_MAX}s' ''\n"
        "      fi\n"
        '      exit "${STUB_COLLECTIONS_RC:-0}"\n'
        "    fi\n"
        '    if [ -n "${STUB_ANSWER_HANGS:-}" ]; then exec /usr/bin/sleep 30; fi\n'
        '    if [ -n "${STUB_ANSWER_KILLS:-}" ]; then kill -KILL 0; fi\n'
        '    if [ -n "${STUB_ANSWER_FILE:-}" ]; then cat -- "$STUB_ANSWER_FILE"; fi\n'
        '    printf "%s\\n" "${STUB_ANSWER-}"\n'
        '    printf "%s\\n" "${STUB_ANSWER_ERROR-}" >&2\n'
        '    exit "${STUB_ANSWER_RC:-0}" ;;\n'
        "esac\n"
        'if [ "$*" = "config --force-resync" ]; then\n'
        '  printf "%s\\n" "${STUB_RESYNC_OUTPUT-}"\n'
        '  exit "${STUB_RESYNC_RC:-0}"\n'
        "fi\n"
        'cat > "$STUB_CAPTURE/pbm-stdin"\n'
        'printf "%s\\n" "${STUB_PBM_OUTPUT-}"\n'
        'printf "Error: %s\\n" "$(<"$STUB_CAPTURE/pbm-stdin")" >&2\n'
        'exit "${STUB_PBM_RC:-0}"\n'
    ),
    "apt-get": "",
    "dpkg": "",
    "dnf-noop": "",
    "percona-release": "",
    "curl": "",
    "sleep": (
        'if [ -n "${STUB_MARKER_ON_SLEEP:-}" ]; then\n'
        '  slept=$(( $(cat "$STUB_CAPTURE/sleeps" 2>/dev/null || echo 0) + 1 ))\n'
        '  printf "%s" "$slept" > "$STUB_CAPTURE/sleeps"\n'
        '  if [ "$slept" = "$STUB_MARKER_ON_SLEEP" ]; then\n'
        '    cp -r -- "$STUB_MARKER_FROM" "$STUB_MARKER_TO"\n'
        "  fi\n"
        "fi\n"
        # A wait that takes no time ends before a stub it waits for on a busy machine.
        "exec /usr/bin/sleep 0.02\n"
    ),
    "stat": (
        'if [ "$1" = -f ]; then printf "%s\\n" "${STUB_FS_TYPE:-tmpfs}"; exit 0; fi\n'
        'if [ -n "${STUB_STORAGE_TIME:-}${STUB_STORAGE_OWNER:-}" ] '
        '&& [ "$2" = %Y:%u ]; then\n'
        '  printf "%s:%s\\n" "${STUB_STORAGE_TIME:-$(date +%s)}" '
        '"${STUB_STORAGE_OWNER:-$EUID}"\n'
        "  exit 0\n"
        "fi\n"
        'if [ -n "${STUB_VIEW_MOVES_AT:-}" ] && [ "$2 $3" = "%d:%i ." ]; then\n'
        '  n=$(( $(cat "$STUB_CAPTURE/looks" 2>/dev/null || echo 0) + 1 ))\n'
        '  printf "%s" "$n" > "$STUB_CAPTURE/looks"\n'
        '  if [ "$n" = "$STUB_VIEW_MOVES_AT" ] && [ -n "${STUB_VIEW_ROOT:-}" ]; then\n'
        '    ln -sfn -- "$STUB_VIEW_ROOT" "$STUB_VIEW_LINK"\n'
        "  fi\n"
        '  if [ "$n" = "$STUB_VIEW_MOVES_AT" ] && [ -n "${STUB_STATUS_FILE:-}" ]; then\n'
        '    printf "%s" "$STUB_STATUS_LATER" > "$STUB_STATUS_FILE"\n'
        "  fi\n"
        "fi\n"
        'for real in /usr/bin/stat /bin/stat; do [ -x "$real" ] && exec "$real" "$@"; done\n'
        "exit 127\n"
    ),
    "sort": (
        '[ -z "${STUB_SORT_FAILS:-}" ] || exit 1\n'
        'for real in /usr/bin/sort /bin/sort; do [ -x "$real" ] && exec "$real" "$@"; done\n'
        "exit 127\n"
    ),
    "dd": (
        "target=${1#if=}\n"
        'if [ -n "${STUB_PROBES_FAIL_FROM:-}" ] && [ "$1" = if=/dev/null ]; then\n'
        '  n=$(( $(cat "$STUB_CAPTURE/probes" 2>/dev/null || echo 0) + 1 ))\n'
        '  printf "%s" "$n" > "$STUB_CAPTURE/probes"\n'
        '  if [ "$n" -ge "$STUB_PROBES_FAIL_FROM" ]; then\n'
        '    if [ -n "${STUB_PROBES_LEFT:-}" ]; then : > "${2#of=}"; fi\n'
        "    exit 1\n"
        "  fi\n"
        "fi\n"
        'if [ -n "${STUB_STORE_HANGS:-}" ] && [ "$1" = "of=$STUB_STORE_HANGS" ]; then\n'
        '  : > "$STUB_STORE_HANGS"\n'
        "  exec /usr/bin/sleep 30\n"
        "fi\n"
        'if [ -n "${STUB_TERM_ON_READ:-}" ] && [ "$target" = "$STUB_TERM_ON_READ" ]; then\n'
        '  kill -TERM "$PPID"\n'
        "fi\n"
        'if [ -n "${STUB_READ_SWAP:-}" ] && [ "$target" = "$STUB_READ_SWAP_NAME" ] \\\n'
        '  && [ ! -e "$STUB_CAPTURE/swapped" ]; then\n'
        '  : > "$STUB_CAPTURE/swapped"\n'
        '  rm -f -- "$target"\n'
        "  case $STUB_READ_SWAP in\n"
        '    link) ln -s -- "$STUB_READ_SWAP_TARGET" "$target" ;;\n'
        '    pipe) mkfifo -- "$target" ;;\n'
        "  esac\n"
        "fi\n"
        'if [ -n "${STUB_WRITE_FAILS:-}" ] && [ "$1" = "of=$STUB_WRITE_NAME" ]; then\n'
        "  case $STUB_WRITE_FAILS in\n"
        '    empty) : > "${1#of=}" ;;\n'
        '    start | killed) head -c 9 > "${1#of=}" ;;\n'
        '    other) printf "someone else\\n" > "${1#of=}" ;;\n'
        '    link) ln -s -- "$STUB_WRITE_TARGET" "${1#of=}" ;;\n'
        "  esac\n"
        '  if [ "$STUB_WRITE_FAILS" = killed ]; then kill -TERM "$PPID"; fi\n'
        "  exit 1\n"
        "fi\n"
        'for real in /usr/bin/dd /bin/dd; do [ -x "$real" ] && exec "$real" "$@"; done\n'
        "exit 127\n"
    ),
    "find": (
        '[ -z "${STUB_NO_FIND:-}" ] || exit 127\n'
        'for real in /usr/bin/find /bin/find; do [ -x "$real" ] && exec "$real" "$@"; done\n'
        "exit 127\n"
    ),
    "xargs": (
        '[ -z "${STUB_NO_FIND:-}" ] || exit 127\n'
        "for real in /usr/bin/xargs /bin/xargs; do\n"
        '  [ -x "$real" ] && exec "$real" "$@"\n'
        "done\n"
        "exit 127\n"
    ),
    "mktemp": (
        'if [ "$2" = -p ]; then\n'
        '  mkdir -m 700 -- "$STUB_WORK"\n'
        '  printf "%s\\n" "$STUB_WORK"\n'
        "  exit 0\n"
        "fi\n"
        "for real in /usr/bin/mktemp /bin/mktemp; do\n"
        '  if [ -x "$real" ]; then made=$("$real" "$@") || exit 1; break; fi\n'
        "done\n"
        'if [ -n "${STUB_NEW_SWAP:-}" ]; then\n'
        '  mv -- "$made" "$STUB_CAPTURE/swapped-new"\n'
        "  case $STUB_NEW_SWAP in\n"
        '    link) ln -s -- "$STUB_NEW_SWAP_TARGET" "$made" ;;\n'
        '    directory) mv -- "$STUB_NEW_SWAP_TARGET" "$made" ;;\n'
        "  esac\n"
        "fi\n"
        'printf "%s\\n" "$made"\n'
    ),
    "setpriv": (
        '[ -z "${STUB_SETPRIV_FAILS:-}" ] || exit 1\n'
        '[ -z "${STUB_SETPRIV_FLOODS:-}" ] || exec yes "$STUB_SETPRIV_FLOODS"\n'
        'if [ -n "${STUB_SETPRIV_SAYS:-}" ]; then\n'
        '  printf "%s\\n" "$STUB_SETPRIV_SAYS"\n'
        '  exit "${STUB_SETPRIV_RC:-0}"\n'
        "fi\n"
        'while [ "$1" != -- ]; do shift; done\nshift\nexec "$@"\n'
    ),
}


@dataclass(frozen=True, slots=True)
class StepRun:
    """Carry what one real run of a step script left behind.

    :param returncode: The script's exit status.
    :param stdout: The script's stdout.
    :param stderr: The script's stderr.
    :param argv: Every stubbed command's argv, one line each.
    :param environments: Each stubbed command's environment, by command name.
    :param descriptors: Each stubbed command's open file descriptors and what each
        leads to, by command name.
    :param capture: Where the ``install``, ``systemd-creds`` and ``mongosh`` stubs put
        what they received.
    :param script: The script's path, which the script removes.
    :param rendered: The script's text.
    """

    returncode: int
    stdout: str
    stderr: str
    argv: str
    environments: dict[str, str]
    descriptors: dict[str, dict[str, str]]
    capture: Path
    script: Path
    rendered: str


def run_step(
    tmp_path: Path,
    body: str,
    *,
    secret: SecretStr | None = None,
    env: Mapping[str, str] | None = None,
    omit: Collection[str] = (),
    wrapper: Sequence[str] = (),
    **stub_env: str,
) -> StepRun:
    """Run one step's rendered script against the stubs, with ``/etc`` moved.

    ``/proc``, ``/var/lib`` and the storage key's lock move too, the ``PATH`` in the check's
    clean environment holds only :data:`_FS_CHECK_COMMANDS` and :data:`_FS_CHECK_STARTERS`,
    and the script reads its standard input from an empty pipe. A check that calls any other
    program fails. Another run in the same directory finds what the earlier one left.

    :param tmp_path: The test's temporary directory.
    :param body: The step body.
    :param secret: The secret the runner hands the script, if any.
    :param env: More variables, built by a helper; ``PATH`` replaces the default.
    :param omit: Stubs to leave out.
    :param wrapper: The command that runs ``bash`` with the script, if any.
    :param stub_env: ``STUB_*`` variables steering the stubs.
    :return: What the run left behind.
    """
    root, stubs, capture, logs = (tmp_path / n for n in ("root", "bin", "cap", "log"))
    for directory in (root / "etc", root / "run", stubs, capture, logs):
        directory.mkdir(parents=True, exist_ok=True)
    script = tmp_path / "step.sh"
    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "HOME": str(tmp_path),
        "TMPDIR": str(tmp_path),
        "STUB_LOGS": str(logs),
        "STUB_CAPTURE": str(capture),
        "STUB_SYSTEMD": "255",
        "STUB_WORK": str(tmp_path / "work"),
        "STUB_PASSWD_DB": _PASSWD_DB,
        "STUB_GROUP_DB": _GROUP_DB,
        "STUB_ALL_CAPS": _ALL_CAPS,
        "STUB_PROC": str(root / "proc"),
        "STUB_SCRIPT": str(script),
        **(env or {}),
        **stub_env,
    }
    steering = "".join(
        f"{name}={shlex.quote(value)}\n"
        for name, value in env.items()
        if name.startswith("STUB_")
    )
    for name, stub in _STUBS.items():
        if name in omit:
            continue
        path = stubs / name
        path.write_text(
            f"#!/bin/bash\n{steering}"
            'printf "%s\\n" "${0##*/} $*" >> "$STUB_LOGS/argv"\n'
            '/usr/bin/env > "$STUB_LOGS/env.${0##*/}.$$"\n'
            'for fd in "/proc/$$/fd/"*; do\n'
            '  printf "%s %s\\n" "${fd##*/}" "$(/usr/bin/readlink "$fd")"\n'
            'done > "$STUB_LOGS/fds.${0##*/}.$$"\n'
            f"{'' if name in _RUNNER_STUBS else 'PATH=/usr/bin:/bin'}\n{stub}",
            encoding="utf-8",
        )
        path.chmod(0o755)
    check_bin = tmp_path / "check-bin"
    check_bin.mkdir(exist_ok=True)
    for name in _FS_CHECK_COMMANDS.union(_FS_CHECK_STARTERS):
        stub, real, link = stubs / name, shutil.which(name), check_bin / name
        if (stub.exists() or real) and not link.is_symlink():
            link.symlink_to(stub if stub.exists() else str(real))
    unlisted = logs / "unlisted"
    rendered = render_script(["bash", "-c", body], timeout_s=_TIMEOUT_S, secret=secret)
    moved = (
        rendered.replace("/etc/", f"{root}/etc/")
        .replace("/proc/", f"{root}/proc/")
        .replace("/var/lib/", f"{root}/var/lib/")
        .replace(str(_STORAGE_KEY_LOCK), f"{root}{_STORAGE_KEY_LOCK}")
        .replace(_FS_CHECK_PATH, str(check_bin))
        .replace(
            "<<'OM_FS_CHECK' || true\nset -euo pipefail\n",
            "<<'OM_FS_CHECK' || true\nset -euo pipefail\ncommand_not_found_handle() "
            f"{{ printf '%s\\n' \"$1\" >>'{unlisted}'; return 127; }}\n",
        )
    )
    script.write_text(moved, encoding="utf-8")
    result = subprocess.run(
        [*wrapper, "bash", str(script)],
        env=env,
        input="",
        capture_output=True,
        text=True,
        check=False,
        timeout=_TIMEOUT_S,
    )
    assert not unlisted.exists(), unlisted.read_text(encoding="utf-8")
    argv_log = logs / "argv"
    return StepRun(
        returncode=result.returncode,
        stdout=result.stdout,
        stderr=result.stderr,
        argv=argv_log.read_text(encoding="utf-8") if argv_log.exists() else "",
        environments={
            path.name: path.read_text(encoding="utf-8") for path in logs.glob("env.*")
        },
        descriptors={
            path.name: dict(
                line.split(" ", 1)
                for line in path.read_text(encoding="utf-8").splitlines()
            )
            for path in logs.glob("fds.*")
        },
        capture=capture,
        script=script,
        rendered=moved,
    )


def secret_forms() -> list[str]:
    """Return every spelling of a secret a leak could take.

    :return: The password as sent, percent-encoded, the whole connection string, the
        configuration's storage keys and the whole configuration.
    """
    return [_PASSWORD, _ENCODED, _URI, KEY_ID, SECRET_KEY, CONFIG_DOCUMENT]


def step_secret(body: str) -> SecretStr | None:
    """Return the secret the runner hands a body, when the body reads one.

    :param body: The step body.
    :return: The configuration for the configure step, the user's password for a user
        step, the key for the step that stores one, the connection string for another step
        that reads one, else ``None``.
    """
    if CREDENTIAL_VAR not in body:
        return None
    if body in {RESTORE_BODIES[step_kind] for step_kind in USER_STEPS}:
        return SecretStr(USER_PASSWORD)
    if body == apply_body():
        return SecretStr(CONFIG_DOCUMENT)
    if body == STORAGE_KEY_BODIES[StorageKeyAction.PUT]:
        return SecretStr(f"{KEY_ID} {SECRET_KEY}")
    return connection_uri(SecretStr(_PASSWORD), _PORT)


def install_body(os_: OperatingSystem = OperatingSystem.UBUNTU) -> str:
    """Render the install step's body for the test release.

    :param os_: The member's OS.
    :return: The body.
    """
    return build_install_script(nonce=_NONCE, os_=os_, pbm_version=_RELEASE)


def apply_body() -> str:
    """Render the configure step's body.

    :return: The body.
    """
    return build_config_apply_script(nonce=_NONCE)


def check_body(
    step_kind: BackupStepKind,
    directory: Path | str,
    check_id: str = CHECK_ID,
    *,
    member_no: int | None = None,
    peers: Sequence[int] = (),
) -> str:
    """Render one shared-directory check step's body for an attempt.

    :param step_kind: The check step.
    :param directory: The storage directory.
    :param check_id: The attempt's id; the test attempt's unless given.
    :param member_no: The member's number; ``1`` for a read and ``0`` for another step
        unless given.
    :param peers: The members whose directories a clean-up proves.
    :return: The body, with the test attempt's token.
    """
    return build_fs_check_script(
        nonce=_NONCE,
        step_kind=step_kind,
        storage_path=str(directory),
        check_id=check_id,
        token=CHECK_TOKEN,
        member_no=(
            int(step_kind is BackupStepKind.PBM_FS_CHECK_READ)
            if member_no is None
            else member_no
        ),
        peers=peers,
        timeout_s=_TIMEOUT_S,
    )


def store_connection(
    tmp_path: Path, form: ConnectionFileForm, text: str | None = None
) -> None:
    """Store the connection string where the install puts it in one form.

    :param tmp_path: The test's temporary directory.
    :param form: The form; the stubbed ``systemd-creds`` stores it unencrypted.
    :param text: The file's text, when not the string as the install writes it.
    """
    path = tmp_path / "root" / CONNECTION_FILE_PATHS[form].lstrip("/")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text or f"mongodb-uri: '{_URI}'\n", encoding="utf-8")


def without_mongosh(tmp_path: Path) -> dict[str, str]:
    """Return a ``PATH`` holding the stubs and the host tools a step needs, no more.

    :param tmp_path: The test's temporary directory.
    :return: The ``PATH`` variable, for a run that leaves the ``mongosh`` stub out.
    """
    tools = tmp_path / "tools"
    tools.mkdir()
    for name in _HOST_TOOLS:
        found = shutil.which(name)
        assert found is not None, name
        (tools / name).symlink_to(found)
    return {"PATH": f"{tmp_path / 'bin'}:{tools}"}


#: The first key of the document each backup step's ``pbm`` prints.
_FIRST_KEYS: Mapping[BackupStepKind, str] = {
    BackupStepKind.PBM_STATUS: "backups",
    BackupStepKind.PBM_BACKUP_START: "name",
    BackupStepKind.PBM_DESCRIBE_BACKUP: "name",
    BackupStepKind.PBM_DELETE_BACKUP: "snapshots",
    BackupStepKind.BACKUP_MANIFEST: "name",
}
#: The ``pbm`` answers recorded from a real cluster, by release.
_PBM_RECORDINGS = Path(__file__).parents[1] / "shared/om/pbm/fixtures"
#: Each backup step's body, for the test backup.
BACKUP_BODIES: Mapping[BackupStepKind, str] = {
    BackupStepKind.PBM_STATUS: build_status_script(nonce=_NONCE),
    BackupStepKind.PBM_BACKUP_START: build_backup_start_script(nonce=_NONCE),
    BackupStepKind.PBM_DESCRIBE_BACKUP: build_describe_backup_script(
        nonce=_NONCE, name=BACKUP_NAME
    ),
    BackupStepKind.PBM_DELETE_BACKUP: build_delete_backup_script(
        nonce=_NONCE, name=BACKUP_NAME
    ),
    BackupStepKind.BACKUP_MANIFEST: build_manifest_script(
        nonce=_NONCE, name=BACKUP_NAME, start_ts=START_TS, last_write_ts=LAST_WRITE_TS
    ),
}


#: Each restore step's body, for the test restore.
RESTORE_BODIES: Mapping[BackupStepKind, str] = {
    BackupStepKind.PBM_RESTORE_START: build_restore_start_script(
        nonce=_NONCE,
        name=BACKUP_NAME,
        settled_commands=[COMMAND_ID],
        send_before=SEND_BEFORE,
    ),
    BackupStepKind.RESTORE_STATE: build_restore_state_script(
        nonce=_NONCE, name=RESTORE_NAME
    ),
    BackupStepKind.PBM_RESTORE_WITHDRAW: build_withdraw_script(
        nonce=_NONCE, name=RESTORE_NAME
    ),
    BackupStepKind.PBM_AGENT_RESTART: build_agent_restart_script(
        nonce=_NONCE, action=PbmAgentAction.RESTART, settled_commands=[COMMAND_ID]
    ),
    BackupStepKind.WRITE_BLOCK: build_write_block_script(
        nonce=_NONCE, action=WriteBlockAction.ON, own_login=False, read_only=False
    ),
    BackupStepKind.USERS_UPSERT: build_users_upsert_script(
        nonce=_NONCE,
        username=USER_NAME,
        roles=[RoleGrant(role="readWrite", db="shop")],
        roles_mode=RolesMode.ADD,
    ),
    BackupStepKind.USER_LOGIN: build_user_login_script(
        nonce=_NONCE, username=USER_NAME
    ),
}
#: The bodies that differ by what they were asked for.
_AGENT_READ_BODY = build_agent_restart_script(
    nonce=_NONCE, action=PbmAgentAction.READ, settled_commands=[]
)
_OWN_LOGIN_BODY = build_write_block_script(
    nonce=_NONCE, action=WriteBlockAction.OFF, own_login=True, read_only=False
)


#: The body of the step that cleans PBM's records, for each action.
CLEAN_RECORDS_BODIES: Mapping[PbmRecordsAction, str] = {
    action: build_clean_records_script(nonce=_NONCE, action=action)
    for action in PbmRecordsAction
}


#: Two keys, the storage, and the time the first step of a test was recorded at.
_REF = UUID("11111111-2222-4333-8444-555555555555")
_OTHER_REF = UUID("66666666-2222-4333-8444-555555555555")
_STORAGE_ID = "ab" * 32
_RECORDED_AT = 1798000000000


def storage_key_body(
    action: StorageKeyAction = StorageKeyAction.PUT,
    *,
    at: int = _RECORDED_AT,
    **params: Any,
) -> str:
    """Render the storage key step's body, by default a checked one after no proven key.

    :param action: What it does.
    :param at: When it was recorded; also what tells its operation from another's.
    :param params: Parameters to replace.
    :return: The body.
    """
    fields = {
        "os": OperatingSystem.UBUNTU,
        "action": action,
        "key_ref": _REF if action is StorageKeyAction.PUT else None,
        "storage_id": _STORAGE_ID,
        "operation_id": UUID(int=at, version=4),
        "check": True,
    }
    return build_storage_key_script(
        nonce=_NONCE, recorded_at=at, params=PbmStorageKeyParams(**fields | params)
    )


def uninstall_body(
    os_: OperatingSystem = OperatingSystem.UBUNTU, *, at: int = _RECORDED_AT
) -> str:
    """Render the uninstall step's body.

    :param os_: The member's OS.
    :param at: When the step was recorded, in Unix milliseconds.
    :return: The body.
    """
    return build_uninstall_script(nonce=_NONCE, recorded_at=at, os_=os_)


#: The storage key step's body for each action.
STORAGE_KEY_BODIES: Mapping[StorageKeyAction, str] = {
    action: storage_key_body(action) for action in StorageKeyAction
}


def every_body() -> list[str]:
    """Render every step's body, on every OS.

    :return: The bodies.
    """
    return [
        *(install_body(os_) for os_ in OperatingSystem),
        *(uninstall_body(os_) for os_ in OperatingSystem),
        build_agents_script(nonce=_NONCE),
        build_cluster_inventory_script(nonce=_NONCE),
        apply_body(),
        *(check_body(step_kind, Path(STORAGE_PATH)) for step_kind in FS_CHECK_STEPS),
        *BACKUP_BODIES.values(),
        *RESTORE_BODIES.values(),
        _AGENT_READ_BODY,
        _OWN_LOGIN_BODY,
        *STORAGE_KEY_BODIES.values(),
        *CLEAN_RECORDS_BODIES.values(),
    ]


class TestConnectionUri:
    """Assert the agent's connection string has the one shape PBM needs."""

    def test_the_password_is_encoded_whole(self) -> None:
        """Percent-encode every reserved character of the password."""
        uri = connection_uri(SecretStr(_PASSWORD), _PORT).get_secret_value()

        assert uri == _URI
        assert urlsplit(uri).password == _ENCODED

    def test_no_database_and_no_direct_connection(self) -> None:
        """Name no database, which would narrow a restore, and no direct connection."""
        parts = urlsplit(connection_uri(SecretStr(_PASSWORD), _PORT).get_secret_value())

        assert parts.path == "/"
        assert parts.query == "authSource=admin"
        assert parts.hostname == "localhost"
        assert parts.port == _PORT

    def test_the_string_stays_masked(self) -> None:
        """Return the string as a secret, so it never prints."""
        uri = connection_uri(SecretStr(_PASSWORD), _PORT)

        assert _ENCODED not in str(uri)
        assert _ENCODED not in repr(uri)


class TestEveryStep:
    """Assert the rules every step's script keeps."""

    @pytest.mark.parametrize("body", every_body())
    def test_the_body_carries_no_secret(self, body: str) -> None:
        """Build every body without the password: only the runner's variable reads it."""
        assert not any(form in body for form in secret_forms())

    @pytest.mark.parametrize("body", every_body())
    def test_strict_mode_traps_and_self_delete(self, body: str) -> None:
        """Run under strict mode, clean the private directory on every exit, self-delete."""
        script = render_script(["bash", "-c", body], timeout_s=_TIMEOUT_S)
        lines = script.splitlines()

        assert lines[:2] == ["#!/bin/bash", "set -euo pipefail"]
        assert 'rm -f -- "$0"' in lines
        assert "umask 077" in lines
        assert "tmpfs=/run" in lines
        assert "trap 'rm -rf -- \"$work\"' EXIT" in lines
        assert "trap 'exit 1' HUP INT TERM" in lines
        assert "set -x" not in script

    @pytest.mark.parametrize(
        ("step_kind", "body"),
        [
            (BackupStepKind.PBM_INSTALL_MEMBER, install_body()),
            (
                BackupStepKind.PBM_UNINSTALL_MEMBER,
                uninstall_body(),
            ),
            (BackupStepKind.PBM_AGENTS, build_agents_script(nonce=_NONCE)),
            (
                BackupStepKind.CLUSTER_INVENTORY,
                build_cluster_inventory_script(nonce=_NONCE),
            ),
            (BackupStepKind.PBM_CONFIG_APPLY, apply_body()),
            *(
                (step_kind, check_body(step_kind, Path(STORAGE_PATH)))
                for step_kind in FS_CHECK_STEPS
            ),
            *BACKUP_BODIES.items(),
            *RESTORE_BODIES.items(),
            *(
                (BackupStepKind.PBM_STORAGE_KEY, body)
                for body in STORAGE_KEY_BODIES.values()
            ),
            *(
                (BackupStepKind.CLEAN_PBM_RECORDS, body)
                for body in CLEAN_RECORDS_BODIES.values()
            ),
        ],
        ids=[
            "install",
            "uninstall",
            "agents",
            "inventory",
            "apply",
            *FS_CHECK_STEPS,
            *BACKUP_BODIES,
            *RESTORE_BODIES,
            *(f"storage-key-{action}" for action in STORAGE_KEY_BODIES),
            *(f"records-{action}" for action in CLEAN_RECORDS_BODIES),
        ],
    )
    def test_temporary_files_live_on_the_run_tmpfs_and_go(
        self, tmp_path: Path, step_kind: BackupStepKind, body: str
    ) -> None:
        """Make the private directory under ``/run`` and remove it when the step ends."""
        run = run_step(
            tmp_path, body, secret=step_secret(body), STUB_MONGOSH_WRITES="{}"
        )

        assert "mktemp -d -p /run" in run.argv.splitlines()
        assert read_outcome(step_kind, _NONCE, run.stdout) is not None
        assert not (tmp_path / "work").exists()

    @pytest.mark.parametrize("body", every_body())
    def test_a_member_without_a_run_tmpfs_fails_closed(
        self, tmp_path: Path, body: str
    ) -> None:
        """Report the missing tmpfs and stop before writing or running anything.

        Only the start of a restore looks before that whether it is a repeat.
        """
        run = run_step(
            tmp_path, body, secret=step_secret(body), STUB_FS_TYPE="ext2/ext3"
        )

        assert run.returncode != 0
        assert f"{REPORT_PREFIX}:{_NONCE}:no_tmpfs" in run.stdout.splitlines()
        starts = str(STARTS_DIR) in body
        first = ["install", "install", "install", "date"] if starts else []
        assert [line.split()[0] for line in run.argv.splitlines()] == [
            "timeout",
            *first,
            "stat",
        ]
        assert not (tmp_path / "work").exists()
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.result.detail == (
            "the member has no tmpfs at /run for the step's temporary files"
        )

    @pytest.mark.parametrize("body", every_body())
    def test_the_script_parses(self, body: str) -> None:
        """Parse every rendered script under ``bash -n``."""
        script = render_script(["bash", "-c", body], timeout_s=_TIMEOUT_S)

        subprocess.run(["bash", "-n"], input=script, text=True, check=True)

    @pytest.mark.skipif(
        shutil.which("shellcheck") is None, reason="shellcheck is not installed"
    )
    @pytest.mark.parametrize("body", every_body())
    def test_the_script_passes_shellcheck(self, body: str) -> None:
        """Pass ``shellcheck`` with no finding, the secret's assignment included."""
        script = render_script(
            ["bash", "-c", body],
            timeout_s=_TIMEOUT_S,
            secret=step_secret(body),
        )

        subprocess.run(
            ["shellcheck", "-s", "bash", "-"], input=script, text=True, check=True
        )


class TestInstallScript:
    """Assert what the install step's body says, before it runs."""

    @pytest.mark.parametrize("os_", list(OperatingSystem))
    def test_the_secret_variable_only_feeds_a_printf_builtin(
        self, os_: OperatingSystem
    ) -> None:
        """Expand the connection string only as an argument of the ``printf`` builtin."""
        lines = [
            line for line in install_body(os_).splitlines() if CREDENTIAL_VAR in line
        ]

        assert len(lines) == len(ConnectionFileForm)
        assert all(
            line.startswith(f'printf "mongodb-uri: \'%s\'\\n" "${CREDENTIAL_VAR}"')
            for line in lines
        )

    def test_the_release_is_pinned(self) -> None:
        """Install exactly the requested release."""
        assert f"want={_RELEASE}\n" in install_body()

    def test_the_repository_is_enabled_not_set_up(self) -> None:
        """Enable PBM's repository without turning off the host's other ones."""
        body = install_body()

        assert "percona-release enable pbm release" in body
        assert "percona-release setup" not in body


class TestInstallRun:
    """Run the install step for real against stubbed system commands."""

    @pytest.mark.parametrize(("form", "release"), _FORM_RELEASES)
    @pytest.mark.parametrize("os_", list(OperatingSystem))
    def test_the_systemd_release_picks_the_form(
        self,
        tmp_path: Path,
        os_: OperatingSystem,
        form: ConnectionFileForm,
        release: int,
    ) -> None:
        """Store the string in the form the release supports and report it."""
        run = run_step(
            tmp_path,
            install_body(os_),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD=str(release),
        )

        assert run.returncode == 0
        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        result, summary, _ = outcome
        assert result.kind is StepResultKind.OK
        assert summary == PbmInstallResult(form=form, path=CONNECTION_FILE_PATHS[form])
        stored = run.capture / Path(CONNECTION_FILE_PATHS[form]).name
        assert stored.read_text(encoding="utf-8") == f"mongodb-uri: '{_URI}'\n"

    @pytest.mark.parametrize(("form", "release"), _FORM_RELEASES)
    def test_the_drop_in_points_the_agent_at_the_string(
        self, tmp_path: Path, form: ConnectionFileForm, release: int
    ) -> None:
        """Unset the package's URI, load the credential, and start the agent with it.

        The admin's storage key file is loaded only if it exists.
        """
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD=str(release),
        )

        path = f"{tmp_path}/root{CONNECTION_FILE_PATHS[form]}"
        lines = (
            (run.capture / DROP_IN_PATH.name).read_text(encoding="utf-8").split("\n")
        )
        assert lines[:3] == [
            "[Service]",
            "UnsetEnvironment=PBM_MONGODB_URI",
            f"EnvironmentFile=-{tmp_path}/root/etc/pbm-agent/storage.env",
        ]
        assert lines[-3:] == [
            "ExecStart=",
            "ExecStart=/usr/bin/pbm-agent -f "
            + (
                path
                if form is ConnectionFileForm.GROUP_FILE
                else "/run/credentials/pbm-agent.service/pbm_connection.yaml"
            ),
            "",
        ]
        credential = {
            ConnectionFileForm.ENCRYPTED: [
                f"LoadCredentialEncrypted=pbm_connection.yaml:{path}",
                "PrivateMounts=yes",
            ],
            ConnectionFileForm.LOAD_CREDENTIAL: [
                f"LoadCredential=pbm_connection.yaml:{path}"
            ],
            ConnectionFileForm.GROUP_FILE: [],
        }
        assert lines[3:-3] == credential[form]
        assert not (tmp_path / "root" / "etc" / "pbm-agent" / "storage.env").exists()

    @pytest.mark.parametrize(("form", "release"), _FORM_RELEASES)
    def test_no_process_sees_the_secret(
        self, tmp_path: Path, form: ConnectionFileForm, release: int
    ) -> None:
        """Keep the string out of every command's argv and environment."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD=str(release),
        )

        assert run.returncode == 0, form
        assert "systemctl restart pbm-agent.service" in run.argv
        texts = [run.argv, run.stdout, *run.environments.values()]
        assert not any(leak in text for text in texts for leak in secret_forms())
        assert not run.script.exists()

    @pytest.mark.parametrize("release", [255, 250, 247])
    @pytest.mark.parametrize(
        "probe",
        [{"STUB_PROBE_RC": "1"}, {"STUB_PROBE_OUTPUT": ""}],
        ids=["probe-fails", "credential-missing"],
    )
    def test_a_host_that_cannot_load_credentials_is_blocked(
        self, tmp_path: Path, release: int, probe: dict[str, str]
    ) -> None:
        """Stop before any change after three failed tries, never using a weaker form."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            env=probe,
            STUB_SYSTEMD=str(release),
        )

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_credentials"]
        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert outcome.result.detail == (
            "systemd on the member cannot load a unit's credentials"
        )
        calls = run.argv.splitlines()
        probes = [call for call in calls if call.startswith("systemd-run ")]
        assert probes == [calls[-1]] * _PROBE_TRIES
        assert calls.count("sleep 5") == _PROBE_TRIES - 1
        assert not any(call.startswith(("percona-release", "rm ")) for call in calls)
        assert list(run.capture.iterdir()) == [run.capture / "probes"]

    def test_a_probe_that_loads_on_a_later_try_proceeds(self, tmp_path: Path) -> None:
        """Retry a failed probe and keep the encrypted form once a try reads it back."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_PROBE_FAILS="2",
        )

        assert run.returncode == 0
        probes = [c for c in run.argv.splitlines() if c.startswith("systemd-run ")]
        assert len(probes) == _PROBE_TRIES
        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        form = ConnectionFileForm.ENCRYPTED
        assert outcome.summary == PbmInstallResult(
            form=form, path=CONNECTION_FILE_PATHS[form]
        )

    @pytest.mark.parametrize(
        ("release", "probed"), [(255, True), (247, True), (246, False), (239, False)]
    )
    def test_the_credential_probe_runs_from_systemd_247(
        self, tmp_path: Path, release: int, *, probed: bool
    ) -> None:
        """Probe credentials only where systemd has them."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD=str(release),
        )

        assert run.returncode == 0
        assert ("systemd-run " in run.argv) is probed

    def test_the_credential_probe_is_fixed_and_bounded(self, tmp_path: Path) -> None:
        """Load only the fixed probe value, under a timeout, in a collected unit."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
        )

        probe = (
            "systemd-run --quiet --wait --pipe --collect -p RuntimeMaxSec=30 "
            "-p SetCredential=om-probe:ok "
            '/bin/sh -c cat "$CREDENTIALS_DIRECTORY/om-probe"'
        )
        calls = run.argv.splitlines()
        assert f"timeout 30 {probe}" in calls
        assert probe in calls
        probe_env = next(
            text for name, text in run.environments.items() if "systemd-run" in name
        )
        assert not any(leak in probe_env for leak in secret_forms())
        assert CREDENTIAL_VAR not in probe_env

    def test_the_group_file_is_readable_by_the_agent_group_only(
        self, tmp_path: Path
    ) -> None:
        """Give the plain file to root, readable by the unit's group, and no one else."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_SYSTEMD="245",
            STUB_UNIT_GROUP="pbmgroup",
        )

        path = Path(
            f"{tmp_path}/root{CONNECTION_FILE_PATHS[ConnectionFileForm.GROUP_FILE]}"
        )
        calls = run.argv.splitlines()
        assert f"install -d -m 0750 -o root -g pbmgroup {path.parent}" in calls
        assert any(
            call.startswith("install -m 0640 -o root -g pbmgroup ")
            and call.endswith(f"/connection {path}")
            for call in calls
        )

    def test_a_newer_installed_release_is_not_downgraded(self, tmp_path: Path) -> None:
        """Refuse to replace a newer PBM, touching neither package nor agent."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_INSTALLED="2.18.0",
        )

        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert outcome.reason is HostStepReason.DOWNGRADE
        assert f"{REPORT_PREFIX}:{_NONCE}:downgrade:2.18.0" in run.stdout.splitlines()
        assert " install percona-backup-mongodb" not in run.argv
        assert "systemctl restart" not in run.argv

    @pytest.mark.parametrize("status", ["ii ", "hi "], ids=["installed", "held"])
    def test_the_installed_release_is_kept(self, tmp_path: Path, status: str) -> None:
        """Leave the package alone when the release is already installed."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_INSTALLED=_RELEASE,
            STUB_DPKG_STATUS=status,
        )

        assert run.returncode == 0
        assert " install percona-backup-mongodb" not in run.argv

    def test_a_package_left_as_configuration_files_is_installed(
        self, tmp_path: Path
    ) -> None:
        """Install over a package dpkg keeps only the configuration files of."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_INSTALLED=_RELEASE,
            STUB_DPKG_STATUS="rc ",
        )

        assert run.returncode == 0
        assert " install percona-backup-mongodb" in run.argv

    def test_the_exact_ubuntu_candidate_is_installed(self, tmp_path: Path) -> None:
        """Pick the candidate of the release itself, not one sharing its prefix."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
        )

        assert "install percona-backup-mongodb=2.17.0-1.noble" in run.argv

    @pytest.mark.parametrize("os_", list(OperatingSystem))
    def test_a_missing_release_is_reported(
        self, tmp_path: Path, os_: OperatingSystem
    ) -> None:
        """Report a release the repository lacks, installing nothing."""
        run = run_step(
            tmp_path,
            install_body(os_),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_NO_CANDIDATE="1",
        )

        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert "no package" in (outcome.result.detail or "")
        assert "systemctl restart" not in run.argv

    def test_an_agent_that_does_not_start_is_reported(self, tmp_path: Path) -> None:
        """Report an agent that never becomes active."""
        run = run_step(
            tmp_path,
            install_body(),
            secret=connection_uri(SecretStr(_PASSWORD), _PORT),
            STUB_ACTIVE_RC="3",
        )

        outcome = read_outcome(BackupStepKind.PBM_INSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert "active" in (outcome.result.detail or "")


class TestAgentEnvironmentFiles:
    """Keep the package environment files in step with the host probe's."""

    def test_the_probe_reads_the_files_the_packages_install(self) -> None:
        """Name the same files as the probe, which keeps its own list."""
        assert {str(path) for path in _AGENT_ENVIRONMENT_FILES.values()} == set(
            probe.PBM_PACKAGE_ENV_FILES
        )


#: Every file but the replaced key that a storage key PMM stored may be in.
_STORAGE_KEY_PATHS = (
    STORAGE_DROP_IN_PATH,
    STORAGE_VARIABLES_PATH,
    *STORAGE_CREDENTIAL_PATHS.values(),
)


class TestUninstallRun:
    """Run the uninstall step for real against stubbed system commands."""

    @pytest.mark.parametrize(
        ("os_", "removal"),
        [
            (OperatingSystem.UBUNTU, "-qq -y purge percona-backup-mongodb"),
            (OperatingSystem.ROCKY, "dnf remove -y percona-backup-mongodb"),
        ],
    )
    def test_everything_the_install_wrote_is_removed(
        self, tmp_path: Path, os_: OperatingSystem, removal: str
    ) -> None:
        """Stop the agent and remove the package and every file PMM wrote for it."""
        written = [
            str(DROP_IN_PATH),
            *CONNECTION_FILE_PATHS.values(),
            *map(str, _STORAGE_KEY_PATHS),
            *(f"{path}.new" for path in _STORAGE_KEY_PATHS),
            f"{STORAGE_KEY_PREVIOUS_DIR}/credential",
            f"{STORAGE_KEY_PREVIOUS_DIR}.new/credential",
        ]
        for path in written:
            target = tmp_path / "root" / path.lstrip("/")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text("x", encoding="utf-8")

        run = run_step(tmp_path, uninstall_body(os_), STUB_INSTALLED="1")

        assert run.returncode == 0
        assert f"{REPORT_PREFIX}:{_NONCE}:uninstalled" in run.stdout.splitlines()
        assert "systemctl disable --now pbm-agent.service" in run.argv
        assert removal in run.argv
        assert not any((tmp_path / "root" / p.lstrip("/")).exists() for p in written)
        assert not (tmp_path / "root" / str(DROP_IN_PATH.parent).lstrip("/")).exists()
        assert not list((tmp_path / "root").rglob("storage-key-previous*"))

    def test_the_record_of_sent_restores_stays(self, tmp_path: Path) -> None:
        """Leave the starts of restores, which share a parent with the replaced key."""
        starts = tmp_path / "root" / str(STARTS_DIR).lstrip("/")
        starts.mkdir(parents=True)
        (starts / "a-start").write_text("x", encoding="utf-8")

        run = run_step(tmp_path, uninstall_body())

        assert run.returncode == 0
        assert (starts / "a-start").exists()

    @pytest.mark.parametrize("os_", list(OperatingSystem))
    def test_an_admin_storage_key_file_stays(
        self, tmp_path: Path, os_: OperatingSystem
    ) -> None:
        """Leave the admin's storage key file and its directory as they were."""
        directory = tmp_path / "root" / "etc" / "pbm-agent"
        directory.mkdir(parents=True)
        connection = directory / "pbm_connection.yaml"
        connection.write_text("x", encoding="utf-8")
        keys = directory / "storage.env"
        keys.write_text("AWS_SECRET_ACCESS_KEY=k\n", encoding="utf-8")
        keys.chmod(_PRIVATE_FILE)

        run = run_step(tmp_path, uninstall_body(os_), STUB_INSTALLED="1")

        assert run.returncode == 0
        assert not connection.exists()
        assert keys.read_text(encoding="utf-8") == "AWS_SECRET_ACCESS_KEY=k\n"
        assert stat.S_IMODE(keys.stat().st_mode) == _PRIVATE_FILE

    @pytest.mark.parametrize(
        ("os_", "environment_file"),
        [
            (OperatingSystem.UBUNTU, "/etc/default/pbm-agent"),
            (OperatingSystem.ROCKY, "/etc/sysconfig/pbm-agent"),
        ],
    )
    def test_the_agent_environment_file_goes_with_the_package(
        self, tmp_path: Path, os_: OperatingSystem, environment_file: str
    ) -> None:
        """Remove the environment file the package leaves, with the package gone too."""
        target = tmp_path / "root" / environment_file.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text('PBM_MONGODB_URI=""\n', encoding="utf-8")

        run = run_step(tmp_path, uninstall_body(os_))

        assert run.returncode == 0
        assert not target.exists()

    def test_a_package_left_as_configuration_files_is_purged(
        self, tmp_path: Path
    ) -> None:
        """Purge a package an earlier removal left in dpkg's configuration-files state."""
        run = run_step(
            tmp_path,
            uninstall_body(),
            STUB_INSTALLED="1",
            STUB_DPKG_STATUS="rc ",
        )

        assert run.returncode == 0
        assert "-qq -y purge percona-backup-mongodb" in run.argv

    def test_an_absent_install_is_success(self, tmp_path: Path) -> None:
        """Converge on a member with nothing to remove."""
        run = run_step(tmp_path, uninstall_body())

        assert run.returncode == 0
        outcome = read_outcome(BackupStepKind.PBM_UNINSTALL_MEMBER, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert "purge" not in run.argv
        assert "remove" not in run.argv


class TestAgentsRun:
    """Run the agents step for real against a stubbed ``mongosh``."""

    @pytest.mark.parametrize("form", list(ConnectionFileForm))
    def test_mongosh_reads_with_the_agent_string(
        self, tmp_path: Path, form: ConnectionFileForm
    ) -> None:
        """Hand ``mongosh`` the stored string and print the line its query wrote."""
        store_connection(tmp_path, form)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            STUB_MONGOSH_WRITES=AGENTS_UNCONFIGURED,
        )

        assert run.returncode == 0
        assert (run.capture / "mongosh-uri").read_text(encoding="utf-8") == _URI
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert isinstance(outcome.summary, PbmAgentsResult)
        assert [agent.node for agent in outcome.summary.agents] == [
            "localhost:27018",
            "localhost:27017",
            "localhost:27019",
        ]

    def test_only_mongosh_sees_the_string_and_never_on_a_command_line(
        self, tmp_path: Path
    ) -> None:
        """Pass the string to ``mongosh`` alone, through its environment, never argv."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            STUB_MONGOSH_WRITES=AGENTS_UNCONFIGURED,
        )

        assert "mongosh " in run.argv
        assert not any(leak in run.argv for leak in secret_forms())
        assert not any(leak in run.stderr for leak in secret_forms())
        holding = {name for name, text in run.environments.items() if _URI in text}
        assert len(holding) == 1
        assert holding.pop().startswith("env.mongosh.")

    def test_the_query_file_is_private_and_holds_no_secret(
        self, tmp_path: Path
    ) -> None:
        """Write the query ``0600`` in the private directory, with no secret in it."""
        store_connection(tmp_path, ConnectionFileForm.GROUP_FILE)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            STUB_MONGOSH_WRITES=AGENTS_UNCONFIGURED,
        )

        query = run.capture / "agents.js"
        assert stat.S_IMODE(query.stat().st_mode) == _PRIVATE_FILE
        text = query.read_text(encoding="utf-8")
        assert not any(leak in text for leak in secret_forms())
        assert 'setReadPref("secondaryPreferred")' in text
        work = tmp_path / "work"
        assert f"mongosh --nodb --quiet --norc --file {work}/agents.js" in (
            run.argv.splitlines()
        )
        home = (run.capture / "mongosh-home").read_text(encoding="utf-8")
        assert home == str(work)
        assert not work.exists()

    def test_what_mongosh_prints_is_discarded(self, tmp_path: Path) -> None:
        """Print only the reports and the query's line, never ``mongosh``'s output."""
        store_connection(tmp_path, ConnectionFileForm.LOAD_CREDENTIAL)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            STUB_MONGOSH_WRITES=AGENTS_UNCONFIGURED,
        )

        assert run.stdout.splitlines() == [
            f"{REPORT_PREFIX}:{_NONCE}:agents_begin",
            AGENTS_UNCONFIGURED,
            f"{REPORT_PREFIX}:{_NONCE}:agents_end",
        ]
        assert not any(leak in run.stderr for leak in secret_forms())

    @pytest.mark.parametrize(
        "stub_env",
        [{"STUB_MONGOSH_RC": "1", "STUB_MONGOSH_WRITES": AGENTS_UNCONFIGURED}, {}],
        ids=["mongosh-failed", "nothing-written"],
    )
    def test_a_read_that_did_not_finish_is_reported(
        self, tmp_path: Path, stub_env: dict[str, str]
    ) -> None:
        """Report a failed or empty read without anything ``mongosh`` printed."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(tmp_path, build_agents_script(nonce=_NONCE), env=stub_env)

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:agents_unread"]
        assert not any(leak in run.stderr for leak in secret_forms())
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED

    def test_a_member_without_the_string_is_reported(self, tmp_path: Path) -> None:
        """Report a member PMM stored no connection string on, running no ``mongosh``."""
        run = run_step(tmp_path, build_agents_script(nonce=_NONCE))

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_connection"]
        assert "mongosh " not in run.argv

    @pytest.mark.parametrize(
        ("text", "stub_env"),
        [
            (None, {"STUB_DECRYPT_FAILS": "1"}),
            ("mongodb://elsewhere\n", {}),
            ("mongodb-uri: ''\n", {}),
        ],
        ids=["undecryptable", "not-pmm-form", "empty"],
    )
    def test_a_string_that_cannot_be_read_is_reported(
        self, tmp_path: Path, text: str | None, stub_env: dict[str, str]
    ) -> None:
        """Report a stored string it cannot decrypt or parse, running no ``mongosh``."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED, text)

        run = run_step(tmp_path, build_agents_script(nonce=_NONCE), env=stub_env)

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_connection"]
        assert "mongosh " not in run.argv

    def test_a_member_without_mongosh_is_blocked(self, tmp_path: Path) -> None:
        """Report a member with no ``mongosh`` before reading the string."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            build_agents_script(nonce=_NONCE),
            env=without_mongosh(tmp_path),
            omit={"mongosh"},
        )

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_mongosh"]
        assert "systemd-creds" not in run.argv
        outcome = read_outcome(BackupStepKind.PBM_AGENTS, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED


class TestConfigApplyScript:
    """Assert what the configure step's body says, before it runs."""

    def test_the_document_only_feeds_a_printf_builtin(self) -> None:
        """Expand the document only to match the mask and as the ``printf`` argument."""
        lines = [line for line in apply_body().splitlines() if CREDENTIAL_VAR in line]

        assert lines == [
            f"case ${CREDENTIAL_VAR} in *'\"***\"'*) report masked_value; exit 1;; esac",
            (
                f"if ! printf '%s' \"${CREDENTIAL_VAR}\" | PBM_MONGODB_URI=$uri "
                'pbm config --file - >"$work/apply.out" 2>&1; then'
            ),
        ]

    def test_each_pbm_alone_gets_the_string(self) -> None:
        """Set the connection string for each ``pbm`` process alone, never exported."""
        body = apply_body()

        assert body.count("PBM_MONGODB_URI=") == body.count(
            "PBM_MONGODB_URI=$uri pbm config "
        )
        assert body.count("PBM_MONGODB_URI=") == len(("--file", "--force-resync"))
        assert "export" not in body

    @pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
    @pytest.mark.parametrize(
        ("uri", "connected"),
        [
            (
                _URI,
                f"{_URI}&directConnection=false&readPreference=primary",
            ),
            (
                "mongodb://localhost:27018/",
                (
                    "mongodb://localhost:27018/?directConnection=false"
                    "&readPreference=primary"
                ),
            ),
        ],
        ids=["stored", "no-options"],
    )
    def test_the_resync_count_reads_the_primary(
        self, tmp_path: Path, uri: str, connected: str
    ) -> None:
        """Connect the resync query to the replica set's primary, not the member alone.

        ``node`` runs the query against a stand-in ``Mongo`` that records its string.
        """
        query = tmp_path / "resync.js"
        query.write_text(_RESYNC_QUERY, encoding="utf-8")
        stand_in = (
            "globalThis.Mongo = function (uri) {"
            ' require("fs").writeFileSync(process.env.OM_TEST_SEEN, uri);'
            " this.getDB = () => ({getCollection: () => ({countDocuments: () => 0})});"
            "};"
            f" require({json.dumps(str(query))});"
        )
        seen = tmp_path / "seen"

        subprocess.run(
            ["node", "-e", stand_in],
            env={
                "PATH": os.environ["PATH"],
                "OM_QUERY_URI": uri,
                "OM_QUERY_SINCE": "0",
                "OM_QUERY_OUT": str(tmp_path / "count"),
                "OM_TEST_SEEN": str(seen),
            },
            check=True,
        )

        assert seen.read_text(encoding="utf-8") == connected
        assert (tmp_path / "count").read_text(encoding="utf-8") == "0\n"


def _pbm_commands(run: StepRun) -> list[str]:
    """Return the ``pbm`` commands a run ran, in order.

    :param run: The run.
    :return: Each ``pbm`` command's argv line.
    """
    return [line for line in run.argv.splitlines() if line.startswith("pbm ")]


class TestConfigApplyRun:
    """Run the configure step for real against a stubbed ``pbm`` and ``mongosh``.

    The stubbed ``mongosh`` writes what ``STUB_MONGOSH_WRITES`` holds as the count
    of resyncs sent since the step started.
    """

    @pytest.mark.parametrize("form", list(ConnectionFileForm))
    def test_pbm_takes_the_document_on_its_stdin(
        self, tmp_path: Path, form: ConnectionFileForm
    ) -> None:
        """Pipe the document whole into ``pbm config --file -`` and report it applied."""
        store_connection(tmp_path, form)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="1",
        )

        assert run.returncode == 0
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:applied"]
        stdin = (run.capture / "pbm-stdin").read_text(encoding="utf-8")
        assert stdin == CONFIG_DOCUMENT
        assert _pbm_commands(run) == ["pbm config --file -"]
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.OK
        assert outcome.reason is None

    @pytest.mark.parametrize(
        ("sent", "commands"),
        [
            ("0", ["pbm config --file -", "pbm config --force-resync"]),
            ("1", ["pbm config --file -"]),
            ("2", ["pbm config --file -"]),
        ],
        ids=["storage-unchanged", "storage-changed", "two-sent"],
    )
    def test_a_resync_is_forced_only_when_pbm_sent_none(
        self, tmp_path: Path, sent: str, commands: list[str]
    ) -> None:
        """Force a resync after a document that left the storage as it was, only then."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES=sent,
        )

        assert run.returncode == 0
        assert _pbm_commands(run) == commands
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:applied"]

    def test_the_resync_count_runs_after_pbm_from_the_step_start(
        self, tmp_path: Path
    ) -> None:
        """Count after ``pbm`` ran, from the step's start time in seconds."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
        before = int(time.time())

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="1",
        )

        mongosh_env = next(
            text for name, text in run.environments.items() if "mongosh" in name
        )
        since = dict(
            line.split("=", 1) for line in mongosh_env.splitlines() if "=" in line
        )["OM_QUERY_SINCE"]
        assert before <= int(since) <= int(time.time())
        argv = run.argv.splitlines()
        assert argv.index("pbm config --file -") < next(
            index for index, line in enumerate(argv) if line.startswith("mongosh ")
        )

    def test_no_process_sees_the_document_and_only_pbm_and_mongosh_the_string(
        self, tmp_path: Path
    ) -> None:
        """Keep the document off every argv and environment, the string off all but three."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="0",
        )

        assert "pbm config --force-resync" in run.argv
        texts = [run.argv, run.stdout, *run.environments.values()]
        document_forms = (KEY_ID, SECRET_KEY, CONFIG_DOCUMENT)
        assert not any(leak in text for text in texts for leak in document_forms)
        assert not any(leak in run.argv for leak in secret_forms())
        assert not any(leak in run.stderr for leak in secret_forms())
        holding = sorted(
            name.split(".")[1]
            for name, text in run.environments.items()
            if _URI in text
        )
        assert holding == ["mongosh", "pbm", "pbm"]
        assert not run.script.exists()

    def test_the_resync_query_file_is_private_and_holds_no_secret(
        self, tmp_path: Path
    ) -> None:
        """Write the query ``0600`` in the private directory, with no secret in it."""
        store_connection(tmp_path, ConnectionFileForm.GROUP_FILE)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="1",
        )

        query = run.capture / "resync.js"
        assert stat.S_IMODE(query.stat().st_mode) == _PRIVATE_FILE
        text = query.read_text(encoding="utf-8")
        assert not any(leak in text for leak in secret_forms())
        work = tmp_path / "work"
        assert f"mongosh --nodb --quiet --norc --file {work}/resync.js" in (
            run.argv.splitlines()
        )
        assert (run.capture / "mongosh-home").read_text(encoding="utf-8") == str(work)
        assert not work.exists()

    @pytest.mark.parametrize("returncode", ["0", "1"])
    def test_what_pbm_and_mongosh_print_is_discarded(
        self, tmp_path: Path, returncode: str
    ) -> None:
        """Print only the report, never what ``pbm`` printed, which may quote a key."""
        store_connection(tmp_path, ConnectionFileForm.LOAD_CREDENTIAL)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_PBM_OUTPUT=f"secret-access-key: {SECRET_KEY}",
            STUB_MONGOSH_WRITES="0",
            STUB_RESYNC_RC=returncode,
            STUB_RESYNC_OUTPUT=f"Error: check read access: {SECRET_KEY}",
        )

        assert "pbm config --force-resync" in run.argv
        assert len(run.stdout.splitlines()) == 1
        assert not any(leak in run.stdout for leak in secret_forms())
        assert not any(leak in run.stderr for leak in secret_forms())
        assert not (tmp_path / "work").exists()

    @pytest.mark.parametrize(
        ("printed", "report", "reason", "detail"),
        [
            (
                (
                    "Error: another operation in progress, Snapshot backup/6789abcd "
                    "[rs0/node01:27017]"
                ),
                "pbm_busy",
                HostStepReason.PBM_BUSY,
                (
                    "PBM was running another operation, which the step's change has to "
                    "wait for"
                ),
            ),
            (
                (
                    "Error: parse config: yaml: unmarshal errors: field secret-key "
                    f"{SECRET_KEY} not found"
                ),
                "config_refused",
                HostStepReason.CONFIG_REFUSED,
                "PBM refused the configuration",
            ),
            (
                "",
                "config_refused",
                HostStepReason.CONFIG_REFUSED,
                "PBM refused the configuration",
            ),
        ],
        ids=["busy", "parse-error", "silent"],
    )
    def test_a_refusal_is_reported_by_its_reason(
        self,
        tmp_path: Path,
        printed: str,
        report: str,
        reason: HostStepReason,
        detail: str,
    ) -> None:
        """Tell a lock held by another PBM operation from any other refusal."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_PBM_RC="1",
            STUB_PBM_OUTPUT=printed,
        )

        assert run.returncode == 1
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:{report}"]
        assert "mongosh " not in run.argv
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason
        assert outcome.result.detail == detail

    @pytest.mark.parametrize(
        ("printed", "report", "reason"),
        [
            (
                (
                    "Error: another operation in progress, Snapshot backup/6789abcd "
                    "[rs0/node01:27017]"
                ),
                "pbm_busy",
                HostStepReason.PBM_BUSY,
            ),
            (
                "Error: resync: send command: connection refused",
                "resync_refused",
                HostStepReason.RESYNC_REFUSED,
            ),
        ],
        ids=["busy", "refused"],
    )
    def test_a_refused_resync_is_reported_by_its_reason(
        self, tmp_path: Path, printed: str, report: str, reason: HostStepReason
    ) -> None:
        """Fail a step whose configuration PBM took when PBM refused the resync."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            STUB_MONGOSH_WRITES="0",
            STUB_RESYNC_RC="1",
            STUB_RESYNC_OUTPUT=printed,
        )

        assert run.returncode == 1
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:{report}"]
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is reason

    @pytest.mark.parametrize(
        "stub_env",
        [
            {"STUB_MONGOSH_RC": "1", "STUB_MONGOSH_WRITES": "0"},
            {},
            {"STUB_MONGOSH_WRITES": "MongoServerError"},
        ],
        ids=["mongosh-failed", "nothing-written", "not-a-count"],
    )
    def test_an_unread_resync_count_forces_no_resync(
        self, tmp_path: Path, stub_env: dict[str, str]
    ) -> None:
        """Fail the step, and run no second ``pbm``, when the count did not read."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path, apply_body(), secret=SecretStr(CONFIG_DOCUMENT), env=stub_env
        )

        assert run.returncode == 1
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:resync_unknown"]
        assert _pbm_commands(run) == ["pbm config --file -"]
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.FAILED
        assert outcome.reason is HostStepReason.RESYNC_UNKNOWN

    def test_a_member_without_mongosh_is_blocked_before_pbm(
        self, tmp_path: Path
    ) -> None:
        """Report a member with no ``mongosh`` before ``pbm`` changes anything."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            apply_body(),
            secret=SecretStr(CONFIG_DOCUMENT),
            env=without_mongosh(tmp_path),
            omit={"mongosh"},
        )

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_mongosh"]
        assert "pbm " not in run.argv
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.result.kind is StepResultKind.BLOCKED

    def test_a_masked_document_never_reaches_pbm(self, tmp_path: Path) -> None:
        """Refuse a document holding ``"***"`` before ``pbm`` runs."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
        masked = CONFIG_DOCUMENT.replace(SECRET_KEY, "***")

        run = run_step(tmp_path, apply_body(), secret=SecretStr(masked))

        assert run.returncode != 0
        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:masked_value"]
        assert "pbm " not in run.argv
        outcome = read_outcome(BackupStepKind.PBM_CONFIG_APPLY, _NONCE, run.stdout)
        assert outcome is not None
        assert outcome.reason is HostStepReason.MASKED_VALUE
        assert outcome.result.detail == (
            "the configuration held a masked value and was not applied"
        )

    def test_a_member_without_the_string_is_reported(self, tmp_path: Path) -> None:
        """Report a member PMM stored no connection string on, running no ``pbm``."""
        run = run_step(tmp_path, apply_body(), secret=SecretStr(CONFIG_DOCUMENT))

        assert run.stdout.splitlines() == [f"{REPORT_PREFIX}:{_NONCE}:no_connection"]
        assert "pbm " not in run.argv

    def test_the_leak_checks_see_what_pbm_prints_on_stderr(
        self, tmp_path: Path
    ) -> None:
        """Show the stderr the leak checks read holds what an unredirected ``pbm`` prints.

        The stubbed ``pbm`` echoes its stdin to stderr, so the checks above that find
        no secret there would fail on a body that let its output through.
        """
        body = f"printf '%s' \"${CREDENTIAL_VAR}\" | pbm config --file -\n"

        run = run_step(tmp_path, body, secret=SecretStr(CONFIG_DOCUMENT))

        assert SECRET_KEY in run.stderr


#: The main process the stubbed ``systemctl`` reports for pbm-agent.
_AGENT_PID = "4242"
#: The mode ``dd`` creates a file with before the umask, the stubbed unit's umask and
#: one narrower.
_CREATE_MODE = 0o666
_UNIT_UMASK = "0022"
_NARROW_UMASK = "0027"
#: The ids the stubbed unit and account database give the agent, as ``setpriv``
#: takes them.
_AGENT_IDS = "--reuid=998 --regid=997 --groups=997,4"
#: The variables the check's process may see, and those ``bash`` adds by itself.
_CHECK_ENVIRONMENT = {
    "PATH",
    "LC_ALL",
    _FS_DIR_VAR,
    _FS_NAME_VAR,
    _FS_CONTENT_VAR,
    _FS_UMASK_VAR,
    _FS_PID_VAR,
    _FS_MEMBER_VAR,
    _FS_PEERS_VAR,
}
_SHELL_ADDED = {"PWD", "SHLVL", "_"}
#: The lines of a process's status a fake agent copies; its umask is the stubbed
#: unit's, which the check's process takes.
_STATUS_KEYS = ("Uid", "Gid", "Groups", "CapEff")
#: The name of the test attempt's marker.
_MARKER = f"{_FS_CHECK_PREFIX}{CHECK_ID}"
#: What stands for the random end of a member directory's name.
_RANDOM = "aZ09aZ09xY"
#: The names of the directories the test attempt's writer and first reader make.
_WRITER_DIR, _READER_DIR = f"{_MARKER}.d0.{_RANDOM}", f"{_MARKER}.d1.{_RANDOM}"
#: The mode of a directory the check makes.
_OWN_MODE = 0o700
#: What a passing write leaves for the readers.
_WRITTEN = [_MARKER, _WRITER_DIR]
#: The limit a check's process gets in a step that may run :data:`_TIMEOUT_S`, as
#: ``timeout`` takes it.
_PROCESS_TIMEOUT = f"timeout --kill-after=5 {_TIMEOUT_S - 15}"
#: Whether the tests run as root, which no file mode keeps out.
_AS_ROOT = os.geteuid() == 0


def status_lines(status: str) -> str:
    """Return what a fake agent shows for a process's status.

    :param status: The process's status.
    :return: Its :data:`_STATUS_KEYS` lines, which the stubbed ``setpriv`` keeps for
        the check's process, and the stubbed unit's umask.
    """
    kept = [
        line for line in status.splitlines() if line.partition(":")[0] in _STATUS_KEYS
    ]
    return "".join(f"{line}\n" for line in [*kept, f"Umask:\t{_UNIT_UMASK}"])


@functools.cache
def own_status() -> str:
    """Return what a fake agent shows unless a test gives another status.

    :return: :func:`status_lines` of this process's status.
    """
    return status_lines(Path("/proc/self/status").read_text(encoding="utf-8"))


def own_groups() -> list[str]:
    """Return this process's supplementary groups.

    :return: The groups, as its status lists them.
    """
    return next(
        line.partition(":")[2].split()
        for line in own_status().splitlines()
        if line.startswith("Groups:")
    )


def spare_id() -> str:
    """Return an id that is none of this process's ids.

    :return: The id.
    """
    ids = own_status().partition("CapEff:")[0]
    return str(1 + max(int(n) for n in ids.split() if n.isdigit()))


@functools.cache
def namespace_status() -> str | None:
    """Return what a fake agent shows to a check run as root in its own user namespace.

    :return: :func:`status_lines` of a status read as ``unshare -Ur`` maps this
        process's user to root, or ``None`` where the host lets no user do that.
    """
    try:
        read = subprocess.run(
            ["unshare", "-Ur", "cat", "/proc/self/status"],
            capture_output=True,
            text=True,
            check=False,
            timeout=_TIMEOUT_S,
        )
    except FileNotFoundError:
        return None
    return status_lines(read.stdout) if read.returncode == 0 else None


@pytest.fixture
def root_status() -> str:
    """Return what a fake agent shows to a check run as root in a user namespace.

    :return: :func:`namespace_status`; the test is skipped where it is ``None``.
    """
    status = namespace_status()
    if status is None:
        pytest.skip("the host lets no user make a user namespace")
    return status


@dataclass(frozen=True, slots=True)
class AgentView:
    """Describe what the fake ``/proc/<pid>`` of the unit's main process shows.

    :param exe: The binary it runs, or ``None`` for a link that does not read.
    :param root: The root directory its service sees the file system from.
    :param status: Its status, or ``None`` for one that does not read.
    :param own: The check's own status, if not the one its process has.
    """

    exe: str | None = _AGENT_BINARY
    root: str = "/"
    status: str | None = field(default_factory=own_status)
    own: str | None = None


def fake_agent(run_dir: Path, view: AgentView | None = None) -> Path:
    """Lay out the fake ``/proc/<pid>`` of the unit's main process.

    :param run_dir: The run's directory.
    :param view: What it shows; the agent running ``pbm-agent`` in the step's view of
        the file system unless given.
    :return: The fake ``/proc/<pid>`` directory, beside a ``/proc/self`` leading to the
        real one unless the view gives the check's own status.
    """
    view = view or AgentView()
    agent = run_dir / "root" / "proc" / _AGENT_PID
    agent.mkdir(parents=True)
    if view.own is None:
        (agent.parent / "self").symlink_to("/proc/self")
    else:
        (agent.parent / "self").mkdir()
        (agent.parent / "self" / "status").write_text(view.own, encoding="utf-8")
    if view.exe is not None:
        (agent / "exe").symlink_to(view.exe)
    (agent / "root").symlink_to(view.root)
    if view.status is not None:
        (agent / "status").write_text(view.status, encoding="utf-8")
    return agent


def separate_root(tmp_path: Path, directory: Path) -> Path:
    """Make a root directory holding its own directory at ``directory``'s path.

    :param tmp_path: The test's temporary directory.
    :param directory: The storage directory as the step sees it.
    :return: The root, under which the path leads to another, empty directory.
    """
    root = tmp_path / "agent root"
    root.joinpath(*directory.parts[1:]).mkdir(parents=True)
    return root


def agent_ids(*, drop: str = "", base: str | None = None, **values: str) -> str:
    """Return a fake agent's status with some lines changed or one left out.

    :param drop: The key of a line to leave out.
    :param base: The status to change; :func:`own_status` unless given.
    :param values: New values by key, such as ``Groups="4 1000"``.
    :return: The lines, as a fake agent's status.
    """
    return "".join(
        f"{key}:\t{values.get(key, value.strip())}\n"
        for key, _, value in (
            line.partition(":") for line in (base or own_status()).splitlines()
        )
        if key != drop
    )


def link_chain(directory: Path, target: Path, count: int) -> Path:
    """Make ``count`` links in ``directory``, each leading to the next, the last to ``target``.

    :param directory: Where the links go.
    :param target: Where the last one leads, by an absolute path.
    :return: The first link.
    """
    for n in range(count, 0, -1):
        (directory / f"hop{n}").symlink_to(target if n == count else f"hop{n + 1}")
    return directory / "hop1"


def run_check(
    tmp_path: Path,
    step_kind: BackupStepKind,
    directory: Path | str,
    *,
    view: AgentView | None = None,
    wrapper: Sequence[str] = (),
    member_no: int | None = None,
    peers: Sequence[int] = (),
    **stub_env: str,
) -> StepRun:
    """Run one check step for real against ``directory``, in its own run directory.

    :param tmp_path: The test's temporary directory; the run takes a directory named
        after the step under it.
    :param step_kind: The check step.
    :param directory: The storage directory.
    :param view: What the unit's main process shows, if not the default.
    :param wrapper: The command that runs ``bash`` with the script, if any.
    :param member_no: The member's number, if not :func:`check_body`'s.
    :param peers: The members whose directories a clean-up proves.
    :param stub_env: ``STUB_*`` variables steering the stubs.
    :return: What the run left behind.
    """
    run_dir = tmp_path / "runs" / f"{step_kind.value}-{time.monotonic_ns()}"
    fake_agent(run_dir, view)
    body = check_body(step_kind, directory, member_no=member_no, peers=peers)
    return run_step(run_dir, body, wrapper=wrapper, **stub_env)


def check_environments(run: StepRun, command: str) -> list[dict[str, str]]:
    """Read the environments a stubbed command ran with in one run.

    :param run: The run.
    :param command: The stubbed command's name.
    :return: One mapping per call, without what ``bash`` adds to a stub by itself.
    """
    calls = [
        text for name, text in run.environments.items() if name.split(".")[1] == command
    ]
    return [
        {
            key: value
            for key, _, value in (line.partition("=") for line in text.splitlines())
            if key not in _SHELL_ADDED
        }
        for text in calls
    ]


def check_outcome(run: StepRun, step_kind: BackupStepKind) -> StepOutcome:
    """Read a check run's outcome, which every run reports.

    :param run: The run.
    :param step_kind: The step that ran.
    :return: The outcome.
    """
    outcome = read_outcome(step_kind, _NONCE, run.stdout)
    assert outcome is not None, run.stdout
    return outcome


def root_part(body: str) -> str:
    """Return the part of a check body root runs, without the check's own process.

    :param body: The body.
    :return: The body with the text between the check's here-document markers cut.
    """
    head, _, rest = body.partition("<<'OM_FS_CHECK'")
    _, _, tail = rest.partition("\nOM_FS_CHECK\n")
    return f"{head}{tail}"


@pytest.fixture
def storage(tmp_path: Path) -> Path:
    """Make the test's storage directory, named as :data:`STORAGE_PATH` is.

    :param tmp_path: The test's temporary directory.
    :return: The directory, empty, its name holding a space, quotes and ``$(...)``.
    """
    directory = tmp_path.joinpath("storage", *PurePosixPath(STORAGE_PATH).parts[1:])
    directory.mkdir(parents=True)
    return directory


#: The words of the shell the check's process uses where a command can stand.
_SHELL_WORDS = frozenset(
    [
        "break",
        "case",
        "cd",
        "continue",
        "do",
        "done",
        "elif",
        "else",
        "esac",
        "exit",
        "fi",
        "for",
        "if",
        "in",
        "local",
        "printf",
        "read",
        "return",
        "set",
        "shopt",
        "then",
        "trap",
        "true",
        "umask",
        "until",
        "while",
    ]
)


def entries(directory: Path) -> list[str]:
    """List a storage directory, each member directory's random end as ``_RANDOM``.

    :param directory: The storage directory.
    :return: The names, sorted.
    """
    return sorted(
        re.sub(r"(\.d[0-9]{1,2}\.)[A-Za-z0-9]{10}$", rf"\g<1>{_RANDOM}", entry.name)
        for entry in directory.iterdir()
    )


def member_dir(directory: Path, number: int) -> Path:
    """Find the one directory a member made in the attempt.

    :param directory: The storage directory.
    :param number: The member's number.
    :return: The directory.
    """
    [found] = directory.glob(f"{_MARKER}.d{number}.*")
    return found


def _aged(path: Path) -> Path:
    """Date ``path`` back past the age a later check removes a check's file at.

    :param path: The file, link or directory.
    :return: ``path``.
    """
    then = time.time() - (_FS_CHECK_STALE_MIN + 5) * 60
    os.utime(path, (then, then), follow_symlinks=False)
    return path


class TestFsCheckScript:
    """Assert what the shared-directory check's scripts say, before they run."""

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_no_file_is_written_through_or_over_an_entry(
        self, step_kind: BackupStepKind
    ) -> None:
        """Write a file only in the open that creates it, with ``O_EXCL``."""
        script = f"{_FS_CHECK_HEAD}{_FS_CHECK_STEPS[step_kind].body}"
        writing = [
            line for line in script.splitlines() if "dd " in line and " of=" in line
        ]

        assert all("conv=excl" in line for line in writing)
        assert writing
        assert script.count(" of=") == len(writing)
        assert script.count('of="$marker"') == (
            step_kind is BackupStepKind.PBM_FS_CHECK_WRITE
        )
        assert all("fsync" in line and "oflag=nofollow" in line for line in writing)

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_the_check_process_makes_no_here_document(
        self, step_kind: BackupStepKind
    ) -> None:
        """Keep ``<<`` out of the check's process, whose environment has no ``TMPDIR``."""
        assert "<<" not in f"{_FS_CHECK_HEAD}{_FS_CHECK_STEPS[step_kind].body}"

    def test_the_check_process_runs_only_the_commands_it_needs(self) -> None:
        """Run no command that names, moves, copies or changes the mode of an entry.

        ``mv`` copies and sets modes by name when a rename fails, for example. Every
        run of a check also fails on such a program (:func:`run_step`); this reads the
        lines no test runs, and the paths, which need no ``PATH``.
        """
        script = "".join(
            [_FS_CHECK_HEAD, *(step.body for step in _FS_CHECK_STEPS.values())]
        )
        code = "\n".join(
            line for line in script.splitlines() if not line.lstrip().startswith("#")
        )
        functions = set(
            re.findall(r"^([a-z_]+)\(\) [({]$|^([a-z_]+)\(\) \{ ", code, re.MULTILINE)
        )
        names = {name for pair in functions for name in pair if name}
        starts = r"^|[;|&!]|\{ |(?<!\()\((?!\()|-r |--foreground [0-9]+ |\) |\b(?:then|do|else|if|while|until)\b"
        called = set(
            re.findall(
                rf"(?:{starts})\s*(?:\w+=[^\s;|&]* +)*([a-z][a-z_]*)\b(?![=+)])",
                code,
                re.MULTILINE,
            )
        )
        paths = set(re.findall(r"(?<![\w$}/.])/[a-z][\w./-]*", code))

        assert called - names - _SHELL_WORDS == _FS_CHECK_COMMANDS
        assert paths == {
            "/dev/null",
            "/dev/urandom",
            "/proc/",
            "/proc/self/status",
            _AGENT_BINARY,
        }

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_the_check_process_makes_one_directory_in_one_call(
        self, step_kind: BackupStepKind
    ) -> None:
        """Create a directory only with ``mktemp -d``, under its final name."""
        script = f"{_FS_CHECK_HEAD}{_FS_CHECK_STEPS[step_kind].body}"

        assert re.findall(r"mktemp .*?\"", script) == (
            []
            if step_kind is BackupStepKind.PBM_FS_CHECK_CLEANUP
            else ['mktemp -d -- "']
        )
        assert script.count('mktemp -d -- "$marker.d$member.XXXXXXXXXX"') == (
            step_kind is not BackupStepKind.PBM_FS_CHECK_CLEANUP
        )

    def test_a_search_stays_in_the_signalled_process_group(self) -> None:
        """Let a signal to the check reach the search it waits for."""
        assert re.findall(r"timeout .*(?= find )", _FS_CHECK_HEAD) == [
            f"timeout --foreground {_FS_CHECK_SWEEP_LIMIT_S}"
        ]

    @pytest.mark.skipif(
        shutil.which("shellcheck") is None, reason="shellcheck is not installed"
    )
    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_the_check_process_passes_shellcheck(
        self, step_kind: BackupStepKind
    ) -> None:
        """Pass ``shellcheck`` with the process a check runs as pbm-agent's user."""
        process = f"#!/bin/bash\n{_FS_CHECK_HEAD}{_FS_CHECK_STEPS[step_kind].body}"

        subprocess.run(
            ["shellcheck", "-s", "bash", "-"], input=process, text=True, check=True
        )

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_root_reads_the_unit_and_never_the_agents_process(
        self, step_kind: BackupStepKind
    ) -> None:
        """Read the agent's unit as root, and nothing under ``/proc`` or its view."""
        body = check_body(step_kind, Path(STORAGE_PATH))
        process = f"{_FS_CHECK_HEAD}{_FS_CHECK_STEPS[step_kind].body}"

        assert "systemctl show -p ActiveState" in root_part(body)
        assert "/proc/" in process
        assert "/proc/" not in root_part(body)
        assert "nsenter" not in body

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_every_here_document_is_made_in_the_private_directory(
        self, step_kind: BackupStepKind
    ) -> None:
        """Point ``TMPDIR`` at the private directory before the first ``<<``."""
        lines = check_body(step_kind, Path(STORAGE_PATH)).splitlines()
        first = next(n for n, line in enumerate(lines) if "<<" in line)

        assert lines.index("TMPDIR=$work") < first
        assert lines.index("TMPDIR=$work") > lines.index(
            "trap 'rm -rf -- \"$work\"' EXIT"
        )


class TestFsCheckUnit:
    """Run the check against stubbed units: the ids it takes and what it refuses."""

    @pytest.mark.parametrize(
        ("unit", "ids"),
        [
            ({}, _AGENT_IDS),
            ({"STUB_USER": "998"}, _AGENT_IDS),
            ({"STUB_BOUNDING": "cap_chown"}, _AGENT_IDS),
            ({"STUB_GROUP": "mongod"}, "--reuid=998 --regid=996 --groups=996,4"),
            (
                {
                    "STUB_GROUP": "mongod",
                    "STUB_GROUP_DB": _GROUP_DB.replace("pbm:x:997:", "pbm:x:997:pbm"),
                },
                "--reuid=998 --regid=996 --groups=996,4,997",
            ),
            (
                {"STUB_SUPPLEMENTARY": "backup 996 adm"},
                "--reuid=998 --regid=997 --groups=997,4,34,996",
            ),
            ({"STUB_GROUP": "root"}, "--reuid=998 --regid=0 --clear-groups"),
            ({"STUB_USER": ""}, "--reuid=0 --regid=0 --clear-groups"),
            (
                {"STUB_USER": "", "STUB_GROUP": "adm"},
                "--reuid=0 --regid=4 --clear-groups",
            ),
            (
                {"STUB_USER": "root", "STUB_SUPPLEMENTARY": "adm"},
                "--reuid=0 --regid=0 --groups=4",
            ),
        ],
        ids=[
            "user",
            "numeric-user",
            "narrowed-user",
            "group",
            "group-and-own-group-member",
            "supplementary-groups",
            "root-group",
            "no-user",
            "no-user-with-group",
            "root-with-supplementary-group",
        ],
    )
    def test_the_ids_are_the_ones_systemd_gives_the_unit(
        self, tmp_path: Path, storage: Path, unit: dict[str, str], ids: str
    ) -> None:
        """Resolve the unit's user, group and groups through the account database."""
        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage, **unit)

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert f"setpriv --no-new-privs {ids} -- {_PROCESS_TIMEOUT} bash" in run.argv

    @pytest.mark.parametrize(
        "unit",
        [
            {"STUB_UNIT_FAILS": "1"},
            {"STUB_UNIT_RC": "1"},
            {"STUB_DYNAMIC_USER": "yes"},
            {"STUB_PRIVATE_USERS": "yes"},
            {"STUB_PRIVATE_USERS": "self"},
            {"STUB_ROOT_DIRECTORY": "/srv/jail"},
            {"STUB_ROOT_IMAGE": "/srv/agent.raw"},
            {"STUB_AMBIENT": "cap_dac_override"},
            {"STUB_USER": "ghost"},
            {"STUB_GROUP": "ghost"},
            {"STUB_SUPPLEMENTARY": "adm ghost"},
            {"STUB_UMASK": ""},
            {"STUB_USER": "", "STUB_BOUNDING": "cap_chown cap_dac_override cap_fowner"},
            {"STUB_USER": "", "STUB_SECURE_BITS": "1"},
            {"STUB_USER": "", "STUB_UNIT_OMITS": "SecureBits"},
        ],
        ids=[
            "systemctl-fails",
            "systemctl-fails-after-printing",
            "dynamic-user",
            "private-users",
            "private-users-self",
            "root-directory",
            "root-image",
            "ambient-capabilities",
            "unknown-user",
            "unknown-group",
            "unknown-supplementary-group",
            "no-umask",
            "narrowed-root",
            "root-with-secure-bits",
            "root-without-secure-bits-line",
        ],
    )
    def test_a_unit_the_check_cannot_reproduce_blocks(
        self, tmp_path: Path, storage: Path, unit: dict[str, str]
    ) -> None:
        """Block on a unit the check cannot run as, starting no check process."""
        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage, **unit)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.AGENT_CONTEXT_UNSUPPORTED
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert "systemctl show -p ActiveState" in run.argv
        assert "setpriv" not in run.argv
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize("name", _FS_UNIT_PROPERTIES)
    def test_a_reply_without_a_property_blocks(
        self, tmp_path: Path, storage: Path, name: str
    ) -> None:
        """Block on a ``systemctl`` reply that has no line for a property it was asked."""
        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage, STUB_UNIT_OMITS=name
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.AGENT_CONTEXT_UNSUPPORTED
        assert f"-p {name} " in run.argv
        assert "setpriv" not in run.argv
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize(
        "unit",
        [
            {"STUB_ACTIVE_STATE": "activating", "STUB_SUB_STATE": "start"},
            {"STUB_ACTIVE_STATE": "deactivating", "STUB_SUB_STATE": "stop-sigterm"},
            {"STUB_ACTIVE_STATE": "inactive", "STUB_SUB_STATE": "dead"},
            {"STUB_MAIN_PID": "0"},
            {"STUB_MAIN_PID": ""},
            {"STUB_MAIN_PID": "12x"},
        ],
        ids=["starting", "stopping", "stopped", "no-pid", "empty-pid", "bad-pid"],
    )
    def test_a_unit_that_is_not_running_blocks(
        self, tmp_path: Path, storage: Path, unit: dict[str, str]
    ) -> None:
        """Block on a unit not active and running with a main process."""
        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage, **unit)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ)
        assert outcome.reason is HostStepReason.AGENT_NOT_RUNNING
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert "show -p ActiveState -p SubState -p MainPID" in run.argv
        assert "setpriv" not in run.argv

    def test_the_unit_umask_shapes_the_marker(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Create the marker under the unit's umask, as PBM creates its files."""
        run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            view=AgentView(status=agent_ids(Umask=_NARROW_UMASK)),
            STUB_UMASK=_NARROW_UMASK,
        )

        mode = stat.S_IMODE((storage / _MARKER).stat().st_mode)
        assert mode == _CREATE_MODE & ~int(_NARROW_UMASK, 8)

    def test_a_main_process_that_changes_fails_the_check(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Fail a check during which the unit's main process became another one."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            STUB_MAIN_PID_MOVES_AT="2",
            STUB_MAIN_PID_LATER="4343",
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_CHECK_FAILED
        assert outcome.result.kind is StepResultKind.FAILED
        assert "setpriv --no-new-privs" in run.argv
        assert (run.capture / "main-pid-reads").read_text(encoding="utf-8") == "2"
        assert (storage / _MARKER).is_file()

    def test_no_word_from_the_check_process_fails_the_step(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Fail a check whose process printed no word it knows."""
        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage, STUB_SETPRIV_FAILS="1"
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_CHECK_FAILED
        assert "setpriv --no-new-privs" in run.argv
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize(
        ("process", "reason"),
        [
            ({"STUB_SETPRIV_SAYS": "storage_marked"}, None),
            (
                {"STUB_SETPRIV_SAYS": "storage_marked", "STUB_SETPRIV_RC": "1"},
                HostStepReason.STORAGE_CHECK_FAILED,
            ),
            (
                {"STUB_SETPRIV_FLOODS": "storage_marked"},
                HostStepReason.STORAGE_CHECK_FAILED,
            ),
        ],
        ids=["one-word", "word-then-error", "endless-output"],
    )
    def test_only_one_word_from_a_process_that_succeeded_counts(
        self,
        tmp_path: Path,
        storage: Path,
        process: dict[str, str],
        reason: HostStepReason | None,
    ) -> None:
        """Take the word only from a process that succeeded, reading a bounded part."""
        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage, **process)

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is reason
        assert "setpriv --no-new-privs" in run.argv


class TestFsCheckProcess:
    """Assert how the check's process starts: ids, environment and descriptors."""

    def test_the_check_runs_with_the_units_ids_in_the_steps_namespace(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Start one ``setpriv`` with the unit's ids, entering no other namespace."""
        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)

        dropping = [
            line for line in run.argv.splitlines() if line.startswith("setpriv")
        ]
        assert dropping == [
            (
                f"setpriv --no-new-privs {_AGENT_IDS} -- {_PROCESS_TIMEOUT} "
                "bash -c set -euo pipefail"
            )
        ]
        assert "nsenter" not in run.argv
        assert check_environments(run, "setpriv") == [
            {
                "PATH": str(run.script.parent / "check-bin"),
                "LC_ALL": "C",
                _FS_DIR_VAR: str(storage),
                _FS_NAME_VAR: _MARKER,
                _FS_CONTENT_VAR: CHECK_TOKEN,
                _FS_UMASK_VAR: _UNIT_UMASK,
                _FS_PID_VAR: _AGENT_PID,
                _FS_MEMBER_VAR: "0",
                _FS_PEERS_VAR: "",
            }
        ]
        naming = [line for line in run.argv.splitlines() if str(storage) in line]
        assert naming
        assert all(line.startswith("stat -c %d:%i -- ") for line in naming)

    def test_the_check_process_starts_from_an_empty_environment(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Keep every variable of the step's own environment from the check's process."""
        run_dir = tmp_path / "run"
        fake_agent(run_dir)
        empty = tmp_path / "bash_env"
        empty.touch()

        run = run_step(
            run_dir,
            check_body(BackupStepKind.PBM_FS_CHECK_WRITE, storage),
            env={"OM_CANARY": "leak", "BASH_ENV": str(empty)},
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        unit_reads = check_environments(run, "systemctl")
        assert unit_reads
        assert all(
            "OM_CANARY" in environment and "BASH_ENV" in environment
            for environment in unit_reads
        )
        dropping = check_environments(run, "setpriv")
        assert len(dropping) == 1
        assert set(dropping[0]) == _CHECK_ENVIRONMENT

    def test_the_check_process_reads_and_prints_nothing_else(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Give the check's process ``/dev/null`` for stdin and stderr."""
        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)

        by_command = {name.split(".")[1]: fds for name, fds in run.descriptors.items()}
        assert by_command["setpriv"]["0"] == os.devnull
        assert by_command["setpriv"]["2"] == os.devnull
        assert by_command["systemctl"]["2"] == os.devnull
        assert by_command["systemctl"]["0"] != os.devnull


class TestFsCheckRun:
    """Run the shared-directory check for real against temporary storage directories."""

    def test_a_shared_directory_passes_and_is_left_empty(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Write, find and prove each other's files in one directory, leaving nothing."""
        write = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        marker = storage / _MARKER
        written = marker.read_text(encoding="utf-8")
        mode = stat.S_IMODE(marker.stat().st_mode)
        after_write = entries(storage)
        read = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)
        after_read = entries(storage)
        cleanup = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage, peers=[1]
        )

        assert check_outcome(write, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert written == f"{CHECK_TOKEN}\n"
        assert mode == _CREATE_MODE & ~int(_UNIT_UMASK, 8)
        assert after_write == _WRITTEN
        assert check_outcome(read, BackupStepKind.PBM_FS_CHECK_READ).reason is None
        assert after_read == [*_WRITTEN, _READER_DIR]
        assert (
            check_outcome(cleanup, BackupStepKind.PBM_FS_CHECK_CLEANUP).reason is None
        )
        assert [run.returncode for run in (write, read, cleanup)] == [0, 0, 0]
        assert list(storage.iterdir()) == []
        assert not list(tmp_path.rglob("pwned"))
        assert not (Path.cwd() / "pwned").exists()

    def test_a_separate_directory_is_not_shared(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report a directory that never shows the marker, after every look."""
        separate = tmp_path / "other member"
        separate.mkdir()
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)

        read = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, separate)

        outcome = check_outcome(read, BackupStepKind.PBM_FS_CHECK_READ)
        assert outcome.reason is HostStepReason.STORAGE_NOT_SHARED
        assert outcome.result.kind is StepResultKind.FAILED
        assert read.returncode == 1
        sleeps = [name for name in read.environments if name.startswith("env.sleep.")]
        assert len(sleeps) == _FS_CHECK_READ_ATTEMPTS - 1
        assert list(separate.iterdir()) == []
        assert (storage / _MARKER).is_file()

    @pytest.mark.parametrize(
        ("step_kind", "reason"),
        [
            (BackupStepKind.PBM_FS_CHECK_WRITE, HostStepReason.STORAGE_DIR_MISSING),
            (BackupStepKind.PBM_FS_CHECK_READ, HostStepReason.STORAGE_DIR_MISSING),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, None),
        ],
        ids=lambda value: getattr(value, "value", None),
    )
    def test_a_missing_directory_is_never_created(
        self, tmp_path: Path, step_kind: BackupStepKind, reason: HostStepReason | None
    ) -> None:
        """Report a missing directory, or nothing left to clean, and never make one."""
        missing = tmp_path / "missing" / "pbm"

        run = run_check(tmp_path, step_kind, missing)

        assert check_outcome(run, step_kind).reason is reason
        assert not missing.parent.exists()

    def test_a_file_at_the_directory_path_is_missing(self, tmp_path: Path) -> None:
        """Report a file where the directory should be, leaving the file as it was."""
        file = tmp_path / "pbm"
        file.write_text("data\n", encoding="utf-8")

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, file)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_DIR_MISSING
        assert file.read_text(encoding="utf-8") == "data\n"

    @pytest.mark.skipif(_AS_ROOT, reason="root writes through any mode")
    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_read_only_directory_is_not_writable(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind
    ) -> None:
        """Report a directory pbm-agent's user cannot create a file in, at every step."""
        storage.chmod(0o555)

        run = run_check(tmp_path, step_kind, storage)

        storage.chmod(0o755)
        assert check_outcome(run, step_kind).reason is (
            HostStepReason.STORAGE_DIR_NOT_WRITABLE
        )
        assert list(storage.iterdir()) == []

    @pytest.mark.skipif(_AS_ROOT, reason="root writes through any mode")
    def test_a_repeat_in_a_directory_turned_read_only_is_not_writable(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report the directory not writable even to a repeat finding its own marker."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        storage.chmod(0o555)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)

        storage.chmod(0o755)
        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_DIR_NOT_WRITABLE
        assert (storage / _MARKER).read_text(encoding="utf-8") == f"{CHECK_TOKEN}\n"

    @pytest.mark.skipif(_AS_ROOT, reason="root writes through any mode")
    def test_a_marker_the_cleanup_cannot_remove_is_reported(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report the marker left behind when the directory turned read-only."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        storage.chmod(0o555)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage)

        storage.chmod(0o755)
        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.reason is HostStepReason.STORAGE_DIR_NOT_WRITABLE
        assert (storage / _MARKER).read_text(encoding="utf-8") == f"{CHECK_TOKEN}\n"

    @pytest.mark.skipif(_AS_ROOT, reason="root reads through any mode")
    def test_a_marker_the_reader_cannot_read_is_not_readable(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report a marker pbm-agent's user sees and cannot read."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        (storage / _MARKER).chmod(0)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ)
        assert outcome.reason is HostStepReason.STORAGE_NOT_READABLE
        assert entries(storage) == _WRITTEN

    @pytest.mark.parametrize(
        "entry",
        [
            "foreign-file",
            "empty-file",
            "start-of-token",
            "link",
            "dangling-link",
            "dir",
            "fifo",
        ],
    )
    def test_an_entry_at_the_marker_name_is_left_alone(
        self, tmp_path: Path, storage: Path, entry: str
    ) -> None:
        """Refuse to write over, or through, anything already at the marker's name."""
        outside = tmp_path / "outside"
        outside.write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")
        marker = storage / _MARKER
        match entry:
            case "foreign-file":
                marker.write_text("someone else\n", encoding="utf-8")
            case "empty-file":
                marker.touch()
            case "start-of-token":
                marker.write_text(CHECK_TOKEN[:9], encoding="utf-8")
            case "link":
                marker.symlink_to(outside)
            case "dangling-link":
                marker.symlink_to(tmp_path / "nowhere")
            case "dir":
                marker.mkdir()
            case "fifo":
                os.mkfifo(marker)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_MARKER_EXISTS
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert outside.read_text(encoding="utf-8") == f"{CHECK_TOKEN}\n"
        assert not (tmp_path / "nowhere").exists()
        assert marker.is_symlink() is entry.endswith("link")
        assert entries(storage) == [_MARKER]

    def test_a_repeated_write_finds_its_own_marker(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report a repeat that finds the marker holding its token as written."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        marker = storage / _MARKER
        first = marker.stat()

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert (marker.stat().st_ino, marker.stat().st_mtime_ns) == (
            first.st_ino,
            first.st_mtime_ns,
        )

    @pytest.mark.parametrize("entry", ["foreign-file", "link"])
    def test_the_cleanup_leaves_what_it_did_not_write(
        self, tmp_path: Path, storage: Path, entry: str
    ) -> None:
        """Remove only a regular file holding the token, never a link or other text."""
        outside = tmp_path / "outside"
        outside.write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")
        marker = storage / _MARKER
        if entry == "link":
            marker.symlink_to(outside)
        else:
            marker.write_text("someone else\n", encoding="utf-8")
        before = marker.lstat()

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage)

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP).reason is None
        assert (marker.lstat().st_ino, marker.lstat().st_mode) == (
            before.st_ino,
            before.st_mode,
        )
        assert outside.read_text(encoding="utf-8") == f"{CHECK_TOKEN}\n"

    @pytest.mark.parametrize("entry", ["other-token", "link", "fifo", "padded"])
    def test_a_reader_trusts_only_a_regular_file_holding_the_token(
        self, tmp_path: Path, storage: Path, entry: str
    ) -> None:
        """Read a link, a pipe, another token or more than the token as no marker."""
        (storage / _WRITER_DIR).mkdir(_OWN_MODE)
        outside = tmp_path / "outside"
        outside.write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")
        marker = storage / _MARKER
        match entry:
            case "link":
                marker.symlink_to(outside)
            case "fifo":
                os.mkfifo(marker)
            case "padded":
                marker.write_text(
                    f"{CHECK_TOKEN}\n" + "\n" * _FS_MARKER_READ_MAX, encoding="utf-8"
                )
            case "other-token":
                marker.write_text(f"{'0' * 32}\n", encoding="utf-8")

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ)
        assert outcome.reason is HostStepReason.STORAGE_NOT_SHARED

    @pytest.mark.parametrize(
        ("swap", "reason"),
        [
            ("", None),
            ("link", HostStepReason.STORAGE_NOT_SHARED),
            ("pipe", HostStepReason.STORAGE_NOT_SHARED),
        ],
        ids=["unchanged", "link", "pipe"],
    )
    def test_a_marker_replaced_before_its_read_is_read_as_no_marker_at_once(
        self, tmp_path: Path, storage: Path, swap: str, reason: HostStepReason | None
    ) -> None:
        """Read a marker that turns into a link or a pipe as no marker, at once.

        The read follows no link and waits on no writer, so the step ends within its
        timeout.
        """
        outside = tmp_path / "outside"
        outside.write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")
        (storage / _MARKER).write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")
        (storage / _WRITER_DIR).mkdir(_OWN_MODE)

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_READ,
            storage,
            STUB_READ_SWAP=swap,
            STUB_READ_SWAP_NAME=_MARKER,
            STUB_READ_SWAP_TARGET=str(outside),
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ).reason is reason
        assert (run.capture / "swapped").exists() is bool(swap)

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_only_old_files_of_the_check_are_swept(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind
    ) -> None:
        """Remove the check's own files past the age limit, and nothing else."""
        if step_kind is BackupStepKind.PBM_FS_CHECK_READ:
            run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        width = len(CHECK_ID)
        swept = [
            f"{_FS_CHECK_PREFIX}{'a' * width}",
            f"{_FS_CHECK_PREFIX}{'b' * width}.{'c' * 16}",
        ]
        kept = [
            f"{_FS_CHECK_PREFIX}{'E' * width}",
            f"{_FS_CHECK_PREFIX}{'f' * (width - 1)}",
            f"{_FS_CHECK_PREFIX}{'a' * width}.json",
            ".pbm.init",
        ]
        fresh = f"{_FS_CHECK_PREFIX}{'d' * width}"
        link = f"{_FS_CHECK_PREFIX}{'1' * width}"
        folder = f"{_FS_CHECK_PREFIX}{'2' * width}"
        member = f"{_FS_CHECK_PREFIX}{'3' * width}.d12.{_RANDOM}"
        in_use = f"{_FS_CHECK_PREFIX}{'4' * width}.d1.{_RANDOM}"
        filled = f"{_FS_CHECK_PREFIX}{'5' * width}.d1.{_RANDOM}"
        numbered = f"{_FS_CHECK_PREFIX}{'6' * width}.d123.{_RANDOM}"
        longer = f"{_FS_CHECK_PREFIX}{'8' * width}.d1.{_RANDOM}0"
        linked = f"{_FS_CHECK_PREFIX}{'7' * width}.d1.{_RANDOM}"
        outside = tmp_path / "outside"
        for name in (*swept, *kept, fresh):
            (storage / name).write_text("x\n", encoding="utf-8")
        (storage / link).symlink_to(tmp_path / "nowhere")
        for name in (folder, member, longer, in_use, filled, numbered):
            (storage / name).mkdir()
        probe = f"{_FS_CHECK_PREFIX}{'3' * width}.{'c' * 16}"
        (storage / member / probe).touch()
        (storage / filled / "someone else").touch()
        outside.mkdir()
        (outside / probe).touch()
        (storage / linked).symlink_to(outside)
        for entry in storage.iterdir():
            if not entry.name.startswith((fresh, in_use, _MARKER)):
                _aged(entry)

        run = run_check(tmp_path, step_kind, storage)

        assert check_outcome(run, step_kind).reason is None
        left = set(entries(storage)) - {*_WRITTEN, _READER_DIR}
        stay = {fresh, link, folder, in_use, filled, numbered, longer, linked}
        assert left == {*kept, *stay}
        assert (outside / probe).exists()

    def test_a_step_never_sweeps_its_own_attempts_names(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Keep what the running attempt created, whatever its age."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        others = f"{_MARKER}.d2.{_RANDOM}"
        (storage / others).mkdir()
        for entry in storage.iterdir():
            _aged(entry)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ).reason is None
        assert entries(storage) == [*_WRITTEN, _READER_DIR, others]

    def test_the_storages_clock_tells_the_age(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Sweep by the time the storage gives a new file, not by this host's clock."""
        fresh = storage / f"{_FS_CHECK_PREFIX}{'d' * len(CHECK_ID)}"
        fresh.touch()
        ahead = int(time.time()) + 2 * _FS_CHECK_STALE_MIN * 60

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            STUB_STORAGE_TIME=str(ahead),
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert not fresh.exists()

    def test_a_sweep_removes_a_limited_number(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Leave the rest of many leftovers to later checks, after the step's proof."""
        extra = 5
        for number in range(_FS_CHECK_SWEEP_MAX + extra):
            leftover = storage / f"{_FS_CHECK_PREFIX}{number:0{len(CHECK_ID)}x}"
            leftover.touch()
            _aged(leftover)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        left = set(entries(storage)) - set(_WRITTEN)
        assert len(left) == extra

    def test_a_sweep_passes_over_other_users_entries(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Remove only what the storage shows as owned like the step's own file."""
        leftover = storage / f"{_FS_CHECK_PREFIX}{'d' * len(CHECK_ID)}"
        leftover.touch()
        _aged(leftover)

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            STUB_STORAGE_OWNER=spare_id(),
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert leftover.exists()

    def test_a_lost_checks_marker_goes_with_a_later_check(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Sweep what a check that never cleaned up left, once it is old."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        for entry in storage.iterdir():
            _aged(entry)
        later = "9" * len(CHECK_ID)
        run_dir = tmp_path / "later"
        fake_agent(run_dir)

        run = run_step(
            run_dir, check_body(BackupStepKind.PBM_FS_CHECK_WRITE, storage, later)
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert entries(storage) == [
            f"{_FS_CHECK_PREFIX}{later}",
            f"{_FS_CHECK_PREFIX}{later}.d0.{_RANDOM}",
        ]

    def test_a_sweep_that_takes_long_stops_and_the_step_passes(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Start no removal once the sweep's time is over."""
        leftover = storage / f"{_FS_CHECK_PREFIX}{'d' * len(CHECK_ID)}"
        leftover.touch()
        _aged(leftover)
        run_dir = tmp_path / "slow"
        fake_agent(run_dir)
        body = check_body(BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        limit = f"until=$((SECONDS + {_FS_CHECK_SWEEP_LIMIT_S}))"
        assert limit in body

        run = run_step(run_dir, body.replace(limit, "until=$((SECONDS - 1))"))

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert leftover.exists()

    def test_a_second_signal_does_not_stop_the_clean_up(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Remove the marker and the directory when a signal comes amid the clean-up."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            STUB_WRITE_FAILS="killed",
            STUB_WRITE_NAME=_MARKER,
            STUB_TERM_ON_READ=_MARKER,
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_CHECK_FAILED
        assert f"dd if={_MARKER} " in run.argv
        assert list(storage.iterdir()) == []

    def test_a_marker_that_appears_on_a_later_look_is_shared(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Find the marker on the look after the second pause, as a slow mount shows it."""
        (storage / _WRITER_DIR).mkdir(_OWN_MODE)
        source = tmp_path / "marker"
        source.write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_READ,
            storage,
            STUB_MARKER_ON_SLEEP="2",
            STUB_MARKER_FROM=str(source),
            STUB_MARKER_TO=str(storage / _MARKER),
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ).reason is None
        assert (run.capture / "sleeps").read_text(encoding="utf-8") == "2"

    @pytest.mark.parametrize(
        ("written", "reason", "left"),
        [
            ("empty", HostStepReason.STORAGE_DIR_NOT_WRITABLE, []),
            ("start", HostStepReason.STORAGE_DIR_NOT_WRITABLE, []),
            ("killed", HostStepReason.STORAGE_CHECK_FAILED, []),
            ("other", HostStepReason.STORAGE_MARKER_EXISTS, [_MARKER]),
            ("link", HostStepReason.STORAGE_MARKER_EXISTS, [_MARKER]),
        ],
        ids=["empty", "start-of-token", "ended-while-writing", "other-text", "link"],
    )
    def test_a_marker_not_written_whole_is_removed_only_while_it_is_ours(
        self,
        tmp_path: Path,
        storage: Path,
        written: str,
        reason: HostStepReason,
        left: list[str],
    ) -> None:
        """Remove what a failed write left only while it is empty or the token's start."""
        outside = tmp_path / "outside"
        outside.write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            STUB_WRITE_FAILS=written,
            STUB_WRITE_NAME=_MARKER,
            STUB_WRITE_TARGET=str(outside),
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is reason
        assert "setpriv --no-new-privs" in run.argv
        assert [p.name for p in storage.iterdir()] == left
        assert outside.read_text(encoding="utf-8") == f"{CHECK_TOKEN}\n"


class TestFsCheckDirectories:
    """Run the check against the directories PBM's agents make for each other."""

    @pytest.mark.parametrize("umask", ["0022", "0002", "0077"])
    def test_a_member_directory_is_open_to_its_user_alone(
        self, tmp_path: Path, storage: Path, umask: str
    ) -> None:
        """Make the directory so that only the user that made it writes in it."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            view=AgentView(status=agent_ids(Umask=umask)),
            STUB_UMASK=umask,
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert stat.S_IMODE(member_dir(storage, 0).stat().st_mode) == _OWN_MODE
        assert entries(storage) == _WRITTEN

    @pytest.mark.parametrize("swap", ["link", "directory"])
    @pytest.mark.parametrize(
        "step_kind",
        [BackupStepKind.PBM_FS_CHECK_WRITE, BackupStepKind.PBM_FS_CHECK_READ],
        ids=["writer", "reader"],
    )
    def test_a_directory_replaced_once_made_keeps_its_mode_and_files(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind, swap: str
    ) -> None:
        """Change nothing of what takes the new directory's name once it is made."""
        if step_kind is BackupStepKind.PBM_FS_CHECK_READ:
            run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        other = tmp_path / "other"
        other.mkdir(0o750)
        (other / "kept").write_text("kept\n", encoding="utf-8")
        before = other.stat()

        run = run_check(
            tmp_path,
            step_kind,
            storage,
            STUB_NEW_SWAP=swap,
            STUB_NEW_SWAP_TARGET=str(other),
        )

        assert (run.capture / "swapped-new").is_dir()
        assert check_outcome(run, step_kind).reason is (
            HostStepReason.STORAGE_DIR_NOT_WRITABLE if swap == "link" else None
        )
        number = int(step_kind is BackupStepKind.PBM_FS_CHECK_READ)
        after = other if swap == "link" else member_dir(storage, number)
        assert (after.stat().st_ino, after.stat().st_mode) == (
            before.st_ino,
            before.st_mode,
        )
        assert [p.name for p in after.iterdir()] == ["kept"]

    @pytest.mark.parametrize("bits", [0o020, 0o002], ids=["group", "others"])
    def test_a_writers_directory_opened_to_others_proves_nothing(
        self, tmp_path: Path, storage: Path, bits: int
    ) -> None:
        """Refuse a writer's directory that a group or others may write."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        member_dir(storage, 0).chmod(_OWN_MODE | bits)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ)
        assert outcome.reason is HostStepReason.STORAGE_OWNER_MISMATCH

    @pytest.mark.parametrize("bits", [0o020, 0o002], ids=["group", "others"])
    def test_a_readers_directory_opened_to_others_proves_nothing(
        self, tmp_path: Path, storage: Path, bits: int
    ) -> None:
        """Refuse a reader's directory that a group or others may write."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        (storage / _READER_DIR).mkdir()
        (storage / _READER_DIR).chmod(_OWN_MODE | bits)

        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage, peers=[1]
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.summary == PbmFsCheckResult(members=[1])

    def test_a_mount_that_shows_every_directory_open_passes(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Accept write bits the member's own directory shows too, as some mounts set."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        (storage / _READER_DIR).mkdir(_OWN_MODE)
        for number in (0, 1):
            member_dir(storage, number).chmod(0o777)

        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage, peers=[1]
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP).reason is None
        assert list(storage.iterdir()) == []

    @pytest.mark.skipif(_AS_ROOT, reason="root writes through any mode")
    def test_a_reader_closed_out_of_the_writers_directory_is_a_mismatch(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report a reader that writes in its own directory and not in the writer's."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        member_dir(storage, 0).chmod(0o555)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ)
        assert outcome.reason is HostStepReason.STORAGE_OWNER_MISMATCH
        assert entries(storage) == _WRITTEN

    @pytest.mark.skipif(_AS_ROOT, reason="root writes through any mode")
    def test_a_writer_closed_out_of_a_readers_directory_names_the_reader(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report every reader whose directory the writer cannot write in."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        for number, mode in ((1, 0o555), (2, 0o755), (12, 0o555)):
            (storage / f"{_MARKER}.d{number}.{_RANDOM}").mkdir(mode)

        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage, peers=[1, 2, 12]
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.reason is HostStepReason.STORAGE_OWNER_MISMATCH
        assert outcome.summary == PbmFsCheckResult(members=[1, 12])
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize("entry", ["nothing", "link", "file"])
    def test_a_peer_directory_that_never_appears_is_not_shared(
        self, tmp_path: Path, storage: Path, entry: str
    ) -> None:
        """Look for a peer's directory as often as for the marker, following no link."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        outside = tmp_path / "outside"
        outside.mkdir()
        if entry == "link":
            (storage / _READER_DIR).symlink_to(outside)
        elif entry == "file":
            (storage / _READER_DIR).touch()

        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage, peers=[1]
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.reason is HostStepReason.STORAGE_NOT_SHARED
        sleeps = [name for name in run.environments if name.startswith("env.sleep.")]
        assert len(sleeps) == _FS_CHECK_READ_ATTEMPTS - 1
        assert not (storage / _MARKER).exists()
        assert outside.exists()

    def test_a_peer_directory_that_appears_on_a_later_look_is_proved(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Find a peer's directory after the second pause, as a slow mount shows it."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        source = tmp_path / "late"
        source.mkdir(_OWN_MODE)

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_CLEANUP,
            storage,
            peers=[1],
            STUB_MARKER_ON_SLEEP="2",
            STUB_MARKER_FROM=str(source),
            STUB_MARKER_TO=str(storage / _READER_DIR),
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP).reason is None
        assert (run.capture / "sleeps").read_text(encoding="utf-8") == "2"
        assert list(storage.iterdir()) == []

    def test_a_storage_that_fills_before_the_writers_directory_is_no_mismatch(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report a reader that can no longer write in its own directory either."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_READ,
            storage,
            STUB_PROBES_FAIL_FROM="3",
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ)
        assert outcome.reason is HostStepReason.STORAGE_DIR_NOT_WRITABLE
        assert (run.capture / "probes").read_text(encoding="utf-8") == "4"

    def test_a_probe_not_stored_whole_is_removed(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Remove the file of a probe that fails after its creation, in the sweep too."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            STUB_PROBES_FAIL_FROM="2",
            STUB_PROBES_LEFT="1",
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert (run.capture / "probes").read_text(encoding="utf-8") == "2"
        assert entries(storage) == _WRITTEN

    def test_a_storage_that_fills_before_the_cleanup_names_no_member(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Name no member when the writer cannot write in its own directory either."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        (storage / _READER_DIR).mkdir(_OWN_MODE)

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_CLEANUP,
            storage,
            peers=[1],
            STUB_PROBES_FAIL_FROM="1",
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.reason is HostStepReason.STORAGE_DIR_NOT_WRITABLE
        assert outcome.summary is None
        assert list(storage.iterdir()) == []

    def test_a_cleanup_with_peers_needs_the_storage_directory(
        self, tmp_path: Path
    ) -> None:
        """Report a directory that vanished before the writer proved its peers."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_CLEANUP,
            tmp_path / "missing",
            peers=[1],
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.reason is HostStepReason.STORAGE_DIR_MISSING

    def test_a_reader_removes_its_own_directory(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Remove a reader's directory and the files a member left in it."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)
        (member_dir(storage, 1) / f"{_MARKER}.{'c' * 16}").touch()

        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage, member_no=1
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP).reason is None
        assert list(storage.iterdir()) == []

    def test_a_directory_holding_another_file_is_left(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Remove no file the check did not name, and say that something is left."""
        kept = storage / _READER_DIR / "someone else"
        kept.parent.mkdir()
        kept.touch()

        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage, member_no=1
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.reason is HostStepReason.STORAGE_DIR_NOT_WRITABLE
        assert kept.exists()

    @pytest.mark.parametrize(
        ("step_kind", "name"),
        [
            (BackupStepKind.PBM_FS_CHECK_WRITE, _WRITER_DIR),
            (BackupStepKind.PBM_FS_CHECK_READ, _READER_DIR),
        ],
        ids=["writer", "reader"],
    )
    def test_an_entry_at_a_member_directorys_name_is_left_alone(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind, name: str
    ) -> None:
        """Refuse a link at the name, and touch nothing where it leads."""
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / f"{_MARKER}.{'c' * 16}").touch()
        (storage / name).symlink_to(outside)

        run = run_check(tmp_path, step_kind, storage)

        outcome = check_outcome(run, step_kind)
        assert outcome.reason is HostStepReason.STORAGE_MARKER_EXISTS
        assert [p.name for p in storage.iterdir()] == [name]
        assert len(list(outside.iterdir())) == 1

    @pytest.mark.parametrize(
        "step_kind",
        [BackupStepKind.PBM_FS_CHECK_WRITE, BackupStepKind.PBM_FS_CHECK_READ],
        ids=["writer", "reader"],
    )
    def test_a_repeat_replaces_the_directory_of_its_first_run(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind
    ) -> None:
        """Leave one directory when a run ended before it could remove its own."""
        number = int(step_kind is BackupStepKind.PBM_FS_CHECK_READ)
        if number:
            run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        first = storage / (_READER_DIR if number else _WRITER_DIR)
        first.mkdir(_OWN_MODE)
        (first / f"{_MARKER}.{'c' * 16}").touch()

        run = run_check(tmp_path, step_kind, storage)

        assert check_outcome(run, step_kind).reason is None
        assert entries(storage) == [*_WRITTEN, *([_READER_DIR] if number else [])]
        assert not first.exists()

    @pytest.mark.skipif(_AS_ROOT, reason="root reads through any mode")
    def test_a_directory_that_cannot_be_listed_is_left_empty(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Remove the step's own directory by its name when no listing shows it."""
        storage.chmod(0o333)

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            STUB_WRITE_FAILS="empty",
            STUB_WRITE_NAME=_MARKER,
        )

        storage.chmod(0o755)
        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_DIR_NOT_WRITABLE
        assert list(storage.iterdir()) == []

    def test_a_run_that_ends_late_leaves_the_directory_of_its_repeat(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Remove only its own directory when a repeat made another meanwhile."""
        repeat = tmp_path / "repeat"
        repeat.mkdir()

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_READ,
            storage,
            STUB_MARKER_ON_SLEEP="2",
            STUB_MARKER_FROM=str(repeat),
            STUB_MARKER_TO=str(storage / _READER_DIR),
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_READ)
        assert outcome.reason is HostStepReason.STORAGE_NOT_SHARED
        assert "mktemp -d" in run.argv
        assert [entry.name for entry in storage.iterdir()] == [_READER_DIR]

    def test_a_repeated_read_leaves_one_directory(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Prove a read again after one that succeeded, as the clean-up does after."""
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        for _ in range(2):
            read = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)
            assert check_outcome(read, BackupStepKind.PBM_FS_CHECK_READ).reason is None
            assert entries(storage) == [*_WRITTEN, _READER_DIR]

        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_CLEANUP, storage, peers=[1]
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP).reason is None
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize(
        "step_kind",
        [BackupStepKind.PBM_FS_CHECK_READ, BackupStepKind.PBM_FS_CHECK_CLEANUP],
        ids=["writers", "readers"],
    )
    def test_two_directories_of_one_member_prove_nothing(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind
    ) -> None:
        """Read two entries at a member's name as none, whichever is the member's."""
        reads = step_kind is BackupStepKind.PBM_FS_CHECK_READ
        run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage)
        if not reads:
            run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_READ, storage)
        (storage / f"{_MARKER}.d{int(not reads)}.{'0' * 10}").mkdir(_OWN_MODE)

        run = run_check(tmp_path, step_kind, storage, peers=[] if reads else [1])

        outcome = check_outcome(run, step_kind)
        assert outcome.reason is HostStepReason.STORAGE_NOT_SHARED

    def test_a_host_without_find_and_xargs_checks_and_sweeps_nothing(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Pass each step without the two programs, leaving old files."""
        leftover = f"{_FS_CHECK_PREFIX}{'d' * len(CHECK_ID)}"
        (storage / leftover).touch()
        _aged(storage / leftover)

        for step_kind in FS_CHECK_STEPS:
            peers = [1] if step_kind is BackupStepKind.PBM_FS_CHECK_CLEANUP else []
            run = run_check(tmp_path, step_kind, storage, peers=peers, STUB_NO_FIND="1")
            assert check_outcome(run, step_kind).reason is None

        assert entries(storage) == [leftover]

    @pytest.mark.parametrize(
        "said", ["1,2", "x", "1;reboot", "9" * 60, "100", "0", "01", "1,,2", "1,", ""]
    )
    def test_root_passes_on_only_numbers(
        self, tmp_path: Path, storage: Path, said: str
    ) -> None:
        """Report members the check's process names only when they are numbers."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_CLEANUP,
            storage,
            peers=[1, 2],
            STUB_SETPRIV_SAYS=f"{StepReport.STORAGE_OWNER_MISMATCH}:{said}",
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.reason is (
            HostStepReason.STORAGE_OWNER_MISMATCH
            if said == "1,2"
            else HostStepReason.STORAGE_CHECK_FAILED
        )
        assert (
            said == "1,2" or f"{StepReport.STORAGE_OWNER_MISMATCH}:" not in run.stdout
        )

    def test_every_member_number_fits_what_root_reads(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Read the longest report, naming every other member, whole."""
        peers = list(range(1, 50))
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_CLEANUP,
            storage,
            peers=peers,
            STUB_SETPRIV_SAYS=(
                f"{StepReport.STORAGE_OWNER_MISMATCH}:{','.join(map(str, peers))}"
            ),
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_CLEANUP)
        assert outcome.summary == PbmFsCheckResult(members=peers)

    def test_a_storage_that_does_not_answer_times_out(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report a check stopped at its limit, which removes what it made."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            STUB_CHECK_LIMIT="2",
            STUB_STORE_HANGS=_MARKER,
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_CHECK_TIMED_OUT
        assert outcome.result.kind is StepResultKind.TIMED_OUT
        assert list(storage.iterdir()) == []


def _without_groups() -> str:
    """Return a fake agent's status without this process's supplementary groups.

    :return: The status; the test is skipped when this process has none to leave out.
    """
    if not own_groups():
        pytest.skip("this process has no supplementary groups to leave out")
    return agent_ids(Groups="")


class TestFsCheckAgentView:
    """Run the check against fake agents: the same directory, or a refusal."""

    @pytest.mark.parametrize(
        ("exe", "reason"),
        [
            ("/usr/lib/systemd/systemd", HostStepReason.AGENT_NOT_RUNNING),
            ("/usr/local/bin/pbm-agent", HostStepReason.AGENT_NOT_RUNNING),
            (None, HostStepReason.AGENT_NOT_RUNNING),
            (f"{_AGENT_BINARY} (deleted)", None),
        ],
        ids=["forked-unit", "other-binary", "unreadable", "replaced-binary"],
    )
    def test_the_main_process_must_run_pbm_agent(
        self, tmp_path: Path, storage: Path, exe: str | None, reason: HostStepReason
    ) -> None:
        """Run only against a main process running the package's ``pbm-agent``."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            view=AgentView(exe=exe),
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is reason
        assert "setpriv --no-new-privs" in run.argv
        assert (storage / _MARKER).exists() is (reason is None)

    @pytest.mark.parametrize(
        ("status", "reason"),
        [
            (own_status, None),
            (lambda: agent_ids(Groups=" ".join(reversed(own_groups()))), None),
            (
                lambda: agent_ids(Groups=" ".join([*own_groups(), spare_id()])),
                HostStepReason.AGENT_NOT_RUNNING,
            ),
            (_without_groups, HostStepReason.AGENT_NOT_RUNNING),
            (
                lambda: agent_ids(Gid="\t".join([spare_id()] * 4)),
                HostStepReason.AGENT_NOT_RUNNING,
            ),
            (
                lambda: agent_ids(Uid="\t".join([spare_id()] * 4)),
                HostStepReason.AGENT_NOT_RUNNING,
            ),
            (
                lambda: agent_ids(
                    Uid="\t".join([str(os.getuid())] * 2 + [spare_id()] * 2)
                ),
                HostStepReason.AGENT_NOT_RUNNING,
            ),
            (
                lambda: agent_ids(Umask=_NARROW_UMASK),
                HostStepReason.AGENT_NOT_RUNNING,
            ),
            (lambda: agent_ids(drop="Uid"), HostStepReason.AGENT_NOT_RUNNING),
            (lambda: agent_ids(drop="Gid"), HostStepReason.AGENT_NOT_RUNNING),
            (lambda: agent_ids(drop="Groups"), HostStepReason.AGENT_NOT_RUNNING),
            (lambda: agent_ids(drop="Umask"), HostStepReason.AGENT_NOT_RUNNING),
            (lambda: agent_ids(drop="CapEff"), HostStepReason.AGENT_NOT_RUNNING),
            (lambda: None, HostStepReason.AGENT_NOT_RUNNING),
        ],
        ids=[
            "same-ids",
            "groups-in-another-order",
            "another-group",
            "no-groups",
            "another-gid",
            "another-uid",
            "another-saved-uid",
            "another-umask",
            "no-uid-line",
            "no-gid-line",
            "no-groups-line",
            "no-umask-line",
            "no-capabilities-line",
            "unreadable",
        ],
    )
    def test_the_main_process_must_run_with_the_checks_ids(
        self,
        tmp_path: Path,
        storage: Path,
        status: Callable[[], str | None],
        reason: HostStepReason | None,
    ) -> None:
        """Run only against a main process with the ids, groups and umask of the check."""
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            view=AgentView(status=status()),
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is reason
        assert "setpriv --no-new-privs" in run.argv
        assert (storage / _MARKER).exists() is (reason is None)

    @pytest.mark.parametrize(
        ("step_kind", "left"),
        [
            (BackupStepKind.PBM_FS_CHECK_WRITE, []),
            (BackupStepKind.PBM_FS_CHECK_READ, _WRITTEN),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, []),
        ],
        ids=lambda value: getattr(value, "value", None),
    )
    def test_ids_that_change_before_success_are_not_running(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind, left: list[str]
    ) -> None:
        """Compare the ids again after the file work, removing a marker just made."""
        if step_kind is not BackupStepKind.PBM_FS_CHECK_WRITE:
            (storage / _MARKER).write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")
            (storage / _WRITER_DIR).mkdir(_OWN_MODE)
        run_dir = tmp_path / "run"
        agent = fake_agent(run_dir)

        run = run_step(
            run_dir,
            check_body(step_kind, storage),
            STUB_VIEW_MOVES_AT="1",
            STUB_STATUS_FILE=str(agent / "status"),
            STUB_STATUS_LATER=agent_ids(Groups=" ".join([*own_groups(), spare_id()])),
        )

        outcome = check_outcome(run, step_kind)
        assert outcome.reason is HostStepReason.AGENT_NOT_RUNNING
        assert (run.capture / "looks").read_text(encoding="utf-8") == "1"
        assert entries(storage) == left

    @pytest.mark.parametrize("key", ["Uid", "Gid", "Groups", "Umask", "CapEff"])
    def test_a_status_line_both_processes_lack_is_not_running(
        self, tmp_path: Path, storage: Path, key: str
    ) -> None:
        """Refuse when neither process's status has a line the check compares."""
        status = agent_ids(drop=key)
        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            view=AgentView(status=status, own=status),
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.AGENT_NOT_RUNNING
        assert list(storage.iterdir()) == []

    def test_groups_that_cannot_be_compared_are_not_running(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Refuse when the groups of the two processes cannot be put in order."""
        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage, STUB_SORT_FAILS="1"
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.AGENT_NOT_RUNNING
        assert "sort -nu" in run.argv
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize(
        ("held", "reason"),
        [
            (lambda caps: caps, None),
            *(
                (
                    lambda caps, bit=bit: caps & ~(1 << bit),
                    HostStepReason.AGENT_NOT_RUNNING,
                )
                for bit in _FS_FILE_CAPABILITIES.values()
            ),
            (lambda _: 0, HostStepReason.AGENT_NOT_RUNNING),
            (lambda caps: caps & ~1, None),
            (None, HostStepReason.AGENT_NOT_RUNNING),
        ],
        ids=["all", *_FS_FILE_CAPABILITIES, "none", "without-cap-chown", "unreadable"],
    )
    def test_a_root_agent_must_hold_the_file_capabilities(
        self,
        tmp_path: Path,
        storage: Path,
        root_status: str,
        held: Callable[[int], int] | None,
        reason: HostStepReason | None,
    ) -> None:
        """Run as root only against a main process holding the file capabilities."""
        full = int(root_status.partition("CapEff:")[2].split()[0], 16)
        capabilities = "not-hex" if held is None else f"{held(full):016x}"

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            view=AgentView(status=agent_ids(base=root_status, CapEff=capabilities)),
            wrapper=["unshare", "-Ur"],
        )

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is reason
        assert (storage / _MARKER).exists() is (reason is None)

    def test_a_main_process_that_is_gone_is_not_running(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Report a main process the check's process finds nothing of."""
        run = run_check(
            tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, storage, STUB_MAIN_PID="4343"
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.AGENT_NOT_RUNNING
        assert "setpriv --no-new-privs" in run.argv
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_service_that_sees_another_directory_is_unsupported(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind
    ) -> None:
        """Refuse when the agent's service sees another directory at the path."""
        (storage / _MARKER).write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")
        root = separate_root(tmp_path, storage)

        run = run_check(tmp_path, step_kind, storage, view=AgentView(root=str(root)))

        outcome = check_outcome(run, step_kind)
        assert outcome.reason is HostStepReason.AGENT_CONTEXT_UNSUPPORTED
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert [p.name for p in storage.iterdir()] == [_MARKER]
        assert list(root.joinpath(*storage.parts[1:]).iterdir()) == []

    @pytest.mark.parametrize("side", ["step", "agent"])
    def test_a_directory_only_one_side_finds_is_unsupported(
        self, tmp_path: Path, side: str
    ) -> None:
        """Refuse when only the step's view, or only the agent's, has the directory."""
        directory = tmp_path / "only" / "pbm"
        root = tmp_path / "agent root"
        if side == "agent":
            root.joinpath(*directory.parts[1:]).mkdir(parents=True)
        else:
            directory.mkdir(parents=True)
            root.mkdir()

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            directory,
            view=AgentView(root=str(root)),
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.AGENT_CONTEXT_UNSUPPORTED
        assert directory.exists() is (side == "step")
        assert not directory.exists() or list(directory.iterdir()) == []

    @pytest.mark.parametrize(
        "links",
        [
            "absolute",
            "relative",
            "chained",
            "on-a-parent",
            "up-and-back",
            "above-the-root",
            "forty",
        ],
    )
    def test_a_link_both_sides_resolve_alike_passes(
        self, tmp_path: Path, storage: Path, links: str
    ) -> None:
        """Follow the links on the storage path as the kernel does, inside the agent's root."""
        hops = tmp_path / "hops"
        hops.mkdir()
        directory = hops / "link"
        match links:
            case "absolute":
                directory.symlink_to(storage)
            case "relative":
                directory = storage.parent / "link"
                directory.symlink_to(storage.name)
            case "chained":
                directory = link_chain(hops, storage, 3)
            case "on-a-parent":
                (hops / "parent").symlink_to(storage.parent)
                directory = hops / "parent" / storage.name
            case "up-and-back":
                directory.symlink_to(os.path.relpath(storage, hops))
            case "above-the-root":
                directory.symlink_to(f"/../..{storage}")
            case "forty":
                directory = link_chain(hops, storage, _FS_LINKS_MAX)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, directory)

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert entries(storage) == _WRITTEN

    def test_an_absolute_link_resolves_at_the_agents_root(
        self, tmp_path: Path, storage: Path
    ) -> None:
        """Refuse an absolute link that leads elsewhere inside the agent's root."""
        root = tmp_path / "agent root"
        hops = tmp_path / "hops"
        hops.mkdir()
        (hops / "shared").symlink_to(storage)
        elsewhere = root.joinpath(*hops.parts[1:], "shared")
        elsewhere.mkdir(parents=True)
        link = root.joinpath(*storage.parts[1:])
        link.parent.mkdir(parents=True)
        link.symlink_to(hops / "shared")

        run = run_check(
            tmp_path,
            BackupStepKind.PBM_FS_CHECK_WRITE,
            storage,
            view=AgentView(root=str(root)),
        )

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.AGENT_CONTEXT_UNSUPPORTED
        assert list(storage.iterdir()) == []
        assert list(elsewhere.iterdir()) == []

    @pytest.mark.parametrize("links", ["self", "pair", "forty-one"])
    def test_links_that_loop_or_nest_too_deep_are_unsupported(
        self, tmp_path: Path, storage: Path, links: str
    ) -> None:
        """Refuse a path that leads through more than forty links."""
        hops = tmp_path / "hops"
        hops.mkdir()
        directory = hops / "a"
        match links:
            case "self":
                directory.symlink_to("a")
            case "pair":
                directory.symlink_to("b")
                (hops / "b").symlink_to("a")
            case "forty-one":
                directory = link_chain(hops, storage, _FS_LINKS_MAX + 1)

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, directory)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.AGENT_CONTEXT_UNSUPPORTED
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize(
        "form",
        ["{d}/.", "{d}/../{name}", "{d}/./../{name}", "{d}//", "./{name}", "/../..{d}"],
    )
    def test_dot_and_empty_parts_of_a_link_resolve_as_the_kernel_does(
        self, tmp_path: Path, storage: Path, form: str
    ) -> None:
        """Skip ``.`` and empty parts of a link's target, and step back on ``..``."""
        link = storage.parent / "link"
        link.symlink_to(form.format(d=storage, name=storage.name))

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, link)

        assert check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE).reason is None
        assert entries(storage) == _WRITTEN

    @pytest.mark.parametrize("part", ["missing", "file"])
    def test_a_step_back_from_what_is_not_a_directory_finds_nothing(
        self, tmp_path: Path, storage: Path, part: str
    ) -> None:
        """Find no directory where a link steps back from a part that is not one."""
        (storage.parent / "file").touch()
        link = tmp_path / "link"
        link.symlink_to(f"{storage.parent}/{part}/../{storage.name}")

        run = run_check(tmp_path, BackupStepKind.PBM_FS_CHECK_WRITE, link)

        outcome = check_outcome(run, BackupStepKind.PBM_FS_CHECK_WRITE)
        assert outcome.reason is HostStepReason.STORAGE_DIR_MISSING
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize("step_kind", FS_CHECK_STEPS)
    def test_a_read_only_mount_in_the_agents_view_is_not_writable(
        self,
        tmp_path: Path,
        storage: Path,
        root_status: str,
        step_kind: BackupStepKind,
    ) -> None:
        """Report a directory the agent's view mounts read-only, writing nothing."""
        root = separate_root(tmp_path, storage)
        remount = [
            "unshare",
            "-Urm",
            "sh",
            "-c",
            (
                'mount --bind "$1" "$2" && mount -o remount,bind,ro "$2" '
                '&& shift 2 && exec "$@"'
            ),
            "sh",
            str(storage),
            str(root.joinpath(*storage.parts[1:])),
        ]
        mounted = subprocess.run(
            [*remount, "true"], capture_output=True, check=False, timeout=_TIMEOUT_S
        )
        if mounted.returncode != 0:
            pytest.skip("the host lets no user remount a directory read-only")

        run = run_check(
            tmp_path,
            step_kind,
            storage,
            view=AgentView(root=str(root), status=root_status),
            wrapper=remount,
        )

        outcome = check_outcome(run, step_kind)
        assert outcome.reason is HostStepReason.STORAGE_DIR_NOT_WRITABLE
        assert list(storage.iterdir()) == []

    @pytest.mark.parametrize(
        ("step_kind", "left"),
        [
            (BackupStepKind.PBM_FS_CHECK_WRITE, []),
            (BackupStepKind.PBM_FS_CHECK_READ, _WRITTEN),
            (BackupStepKind.PBM_FS_CHECK_CLEANUP, []),
        ],
        ids=lambda value: getattr(value, "value", None),
    )
    def test_a_view_that_changes_before_success_is_unsupported(
        self, tmp_path: Path, storage: Path, step_kind: BackupStepKind, left: list[str]
    ) -> None:
        """Look again after the file work, removing a marker the writer just made."""
        if step_kind is not BackupStepKind.PBM_FS_CHECK_WRITE:
            (storage / _MARKER).write_text(f"{CHECK_TOKEN}\n", encoding="utf-8")
            (storage / _WRITER_DIR).mkdir(_OWN_MODE)
        root = separate_root(tmp_path, storage)
        run_dir = tmp_path / "run"
        agent = fake_agent(run_dir)

        run = run_step(
            run_dir,
            check_body(step_kind, storage),
            STUB_VIEW_MOVES_AT="2",
            STUB_VIEW_ROOT=str(root),
            STUB_VIEW_LINK=str(agent / "root"),
        )

        outcome = check_outcome(run, step_kind)
        assert outcome.reason is HostStepReason.AGENT_CONTEXT_UNSUPPORTED
        assert (run.capture / "looks").read_text(encoding="utf-8") == "2"
        assert entries(storage) == left


#: The resync log a cluster whose bucket does not exist prints, each message with text
#: a step must not show, quotes and backslashes included.
_FAILED_RESYNC_LOG = json.dumps(
    [
        {"ts": 5, "e": "resync", "opid": "a", "msg": "started"},
        {
            "ts": 6,
            "e": "resync",
            "opid": "a",
            "msg": 'got "msg":"succeed" from \\"http://bucket.internal\\"',
        },
        {
            "ts": 7,
            "e": "resync",
            "opid": "a",
            "msg": 'resync: init storage: PUT "http://bucket.internal": \\ no bucket',
        },
    ],
    separators=(",", ":"),
)
#: The document ``pbm status`` prints on a cluster with a storage and nothing else.
_STATUS_ANSWER = (
    '{"backups":{"type":"S3","path":"s3://bucket.internal","snapshot":[]},'
    '"cluster":[],"pitr":{"conf":false,"run":false},"running":{}}'
)
#: The status of a cluster that deletes a backup.
_DELETE_RUNS = _STATUS_ANSWER.replace(
    '"running":{}', f'"running":{{"type":"delete","opID":"{COMMAND_ID}"}}'
)
#: The line the manifest's query writes for a member with one collection.
_MANIFEST_LINE = json.dumps(
    {
        "namespaces": [
            {
                "ns": "shop.orders",
                "type": "collection",
                "options": None,
                "indexes": [],
                "index_count": 0,
                "created": False,
            }
        ],
        "namespace_count": 1,
        "index_count": 0,
        "ddl_count": 0,
        "oplog_complete": True,
        "truncated": False,
    }
)


def run_backup_step(tmp_path: Path, step_kind: BackupStepKind, **stub: str) -> StepRun:
    """Run one backup step on a member holding the connection string.

    :param tmp_path: The test's temporary directory.
    :param step_kind: The step.
    :param stub: ``STUB_*`` variables steering the stubs.
    :return: What the run left behind.
    """
    store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
    return run_step(tmp_path, BACKUP_BODIES[step_kind], **stub)


def backup_outcome(run: StepRun, step_kind: BackupStepKind) -> StepOutcome:
    """Read a backup step's outcome from its run.

    :param run: The run.
    :param step_kind: The step.
    :return: The outcome.
    """
    outcome = read_outcome(step_kind, _NONCE, run.stdout)
    assert outcome is not None
    return outcome


class TestBackupStepsRun:
    """Run each backup step for real against a stubbed ``pbm`` and ``mongosh``."""

    @pytest.mark.parametrize(
        ("step_kind", "commands"),
        [
            (
                BackupStepKind.PBM_STATUS,
                [
                    "pbm status -o json",
                    "pbm logs -e resync -s I -t 100 -o json",
                ],
            ),
            (
                BackupStepKind.PBM_BACKUP_START,
                ["pbm backup --type=logical -o json"],
            ),
            (
                BackupStepKind.PBM_DESCRIBE_BACKUP,
                [f"pbm describe-backup {BACKUP_NAME} -o json"],
            ),
            (
                BackupStepKind.PBM_DELETE_BACKUP,
                [f"pbm delete-backup --yes {BACKUP_NAME} -o json"],
            ),
            (
                BackupStepKind.BACKUP_MANIFEST,
                [f"pbm describe-backup {BACKUP_NAME} --with-collections -o json"],
            ),
        ],
    )
    def test_a_step_runs_only_its_own_commands(
        self, tmp_path: Path, step_kind: BackupStepKind, commands: list[str]
    ) -> None:
        """Run each command once, with the string in its environment and nowhere else."""
        run = run_backup_step(
            tmp_path, step_kind, STUB_ANSWER="{}", STUB_MONGOSH_WRITES=_MANIFEST_LINE
        )

        assert run.returncode == 0
        assert _pbm_commands(run) == commands
        holding = {
            name.split(".")[1]
            for name, text in run.environments.items()
            if _ENCODED in text
        }
        assert "pbm" in holding
        assert holding <= {"pbm", "mongosh"}
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())

    @pytest.mark.parametrize(
        ("answer", "stub", "read", "stalled"),
        [
            (_DELETE_RUNS, {}, True, True),
            (_DELETE_RUNS, {"STUB_MONGOSH_RC": "1"}, True, False),
            (_DELETE_RUNS, {"STUB_MONGOSH_WRITES": ""}, True, False),
            (_DELETE_RUNS, {"STUB_MONGOSH_WRITES": _URI}, True, False),
            (_STATUS_ANSWER, {}, False, None),
        ],
        ids=["read", "failed", "nothing-written", "withheld", "idle"],
    )
    def test_a_status_reads_the_locks_of_a_running_operation(
        self,
        tmp_path: Path,
        answer: str,
        stub: dict[str, str],
        *,
        read: bool,
        stalled: bool | None,
    ) -> None:
        """Report a stalled operation, and fail nothing when its locks are not read."""
        lock = {"id": COMMAND_ID, "type": "delete", "heartbeat_at": 900}
        locks = json.dumps({"cluster_time": 1000, "locks": [lock]})

        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_STATUS,
            **{"STUB_ANSWER": answer, "STUB_MONGOSH_WRITES": locks} | stub,
        )

        assert run.returncode == 0
        assert (run.capture / "mongosh-uri").exists() is read
        summary = backup_outcome(run, BackupStepKind.PBM_STATUS).summary
        assert isinstance(summary, PbmStatusResult)
        assert (summary.running and summary.running.stalled) is stalled
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())

    @pytest.mark.parametrize(
        ("heartbeat_at", "stalled"), [(900, True), (995, False), (None, False)]
    )
    def test_a_status_reports_a_restore_without_a_record(
        self, tmp_path: Path, heartbeat_at: int | None, *, stalled: bool
    ) -> None:
        """Read the rest of the status, and the restore from its lock."""
        lock = {"id": COMMAND_ID, "type": "restore", "heartbeat_at": heartbeat_at}
        locks = json.dumps({"cluster_time": 1000, "locks": [lock]})

        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_STATUS,
            STUB_STATUS_ERROR=PBM_UNRECORDED_RESTORE,
            STUB_ANSWER=_STATUS_ANSWER.replace(',"running":{}', ""),
            STUB_MONGOSH_WRITES="" if heartbeat_at is None else locks,
        )

        assert run.returncode == 0
        assert _pbm_commands(run)[:2] == [
            "pbm status -o json",
            "pbm status -s cluster -s pitr -s backups -o json",
        ]
        summary = backup_outcome(run, BackupStepKind.PBM_STATUS).summary
        assert isinstance(summary, PbmStatusResult)
        assert summary.running == PbmRunningOperation(
            type="restore", name=None, stalled=stalled
        )
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())

    @pytest.mark.parametrize(
        "error",
        [
            "get status of running: get restore info: get: no server",
            "get status of running: get backup info: get backup meta: not found",
            f"{PBM_UNRECORDED_RESTORE} {_URI}",
        ],
        ids=["not-read", "backup", "more-text"],
    )
    def test_any_other_failed_status_stays_a_failure(
        self, tmp_path: Path, error: str
    ) -> None:
        """Read nothing again, and fail without PBM's text."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_STATUS,
            STUB_STATUS_ERROR=error,
            STUB_ANSWER=_STATUS_ANSWER,
        )

        assert run.returncode == 1
        assert _pbm_commands(run) == ["pbm status -o json"]
        outcome = backup_outcome(run, BackupStepKind.PBM_STATUS)
        assert outcome.reason == HostStepReason.PBM_UNREAD
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())

    def test_a_restore_without_a_record_does_not_hide_a_later_failure(
        self, tmp_path: Path
    ) -> None:
        """Fail when the rest of the status cannot be read either."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_STATUS,
            STUB_STATUS_ERROR=PBM_UNRECORDED_RESTORE,
            STUB_ANSWER_RC="1",
            STUB_ANSWER_ERROR="Error: connect to mongodb",
        )

        assert run.returncode == 1
        outcome = backup_outcome(run, BackupStepKind.PBM_STATUS)
        assert outcome.reason == HostStepReason.PBM_UNREAD

    def test_a_status_does_not_wait_for_locks_that_do_not_come(
        self, tmp_path: Path
    ) -> None:
        """Kill the query after its time and report the status without the locks."""
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
        body = build_status_script(nonce=_NONCE)
        wait = f"seq 1 {_LOCKS_READ_MAX_S}"
        assert body.count(wait) == 1

        run = run_step(
            tmp_path,
            body.replace(wait, "seq 1 2"),
            STUB_ANSWER=_DELETE_RUNS,
            STUB_MONGOSH_HANGS="1",
        )

        assert run.returncode == 0
        summary = backup_outcome(run, BackupStepKind.PBM_STATUS).summary
        assert isinstance(summary, PbmStatusResult)
        assert summary.running == PbmRunningOperation(
            type="delete", name=None, stalled=False
        )

    @pytest.mark.parametrize("step_kind", list(BACKUP_BODIES))
    def test_bash_keeps_its_own_files_in_the_private_directory(
        self, step_kind: BackupStepKind
    ) -> None:
        """Move bash's temporary files before anything that writes one."""
        lines = BACKUP_BODIES[step_kind].splitlines()
        moved = lines.index("TMPDIR=$work")

        assert not any("<<" in line for line in lines[:moved])
        assert not any("$uri" in line for line in lines[:moved])

    @pytest.mark.parametrize(
        ("stub", "runs", "namespaces"),
        [
            ({}, ["with"], ["shop.orders"]),
            ({"STUB_COLLECTIONS_RC": "1"}, ["with", "without"], None),
            ({"STUB_COLLECTIONS_HANGS": "1"}, ["with", "without"], None),
            ({"STUB_COLLECTIONS_PADDED": "1"}, ["with", "without"], None),
        ],
        ids=["read", "failed", "slow", "too-long"],
    )
    def test_a_describe_reads_the_namespaces_when_it_can(
        self,
        tmp_path: Path,
        stub: dict[str, str],
        runs: list[str],
        namespaces: list[str] | None,
    ) -> None:
        """Describe the backup without its namespaces when its files are not read."""
        commands = {
            "with": f"pbm describe-backup {BACKUP_NAME} --with-collections -o json",
            "without": f"pbm describe-backup {BACKUP_NAME} -o json",
        }
        replset = {"name": "rs0", "status": "done", "node": "node-1:27017"}
        described = {"name": BACKUP_NAME, "status": "done", "type": "logical"}
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
        body = build_describe_backup_script(
            nonce=_NONCE, name=BACKUP_NAME, with_namespaces=True
        )
        wait = f"seq 1 {_ARCHIVE_READ_WAIT_S}"
        assert body.count(wait) == 1

        run = run_step(
            tmp_path,
            body.replace(wait, "seq 1 2"),
            STUB_ANSWER=json.dumps(described | {"replsets": [replset]}),
            STUB_COLLECTIONS=json.dumps(
                described | {"replsets": [replset | {"collections": ["shop.orders"]}]}
            ),
            **stub,
        )

        assert run.returncode == 0
        assert _pbm_commands(run) == [commands[command] for command in runs]
        summary = backup_outcome(run, BackupStepKind.PBM_DESCRIBE_BACKUP).summary
        assert isinstance(summary, PbmDescribeBackupResult)
        assert summary.name == BACKUP_NAME
        listed = summary.namespaces
        assert (listed and [entry.ns for entry in listed]) == namespaces
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())

    def test_a_status_reads_whether_the_storage_was_initialized(
        self, tmp_path: Path
    ) -> None:
        """Report the failed resync from its fixed text, and print nothing else of it."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_STATUS,
            STUB_ANSWER='{"backups":{},"cluster":[]}',
            STUB_RESYNC_LOG=_FAILED_RESYNC_LOG,
        )

        summary = backup_outcome(run, BackupStepKind.PBM_STATUS).summary
        assert isinstance(summary, PbmStatusResult)
        assert summary.storage_not_initialized is True
        assert "resync: init storage" in run.stdout
        assert not any(text in run.stdout for text in ("bucket", "started", "succeed"))

    def test_a_status_survives_an_unread_resync_log(self, tmp_path: Path) -> None:
        """Report the status with the storage's state unknown when the log fails."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_STATUS,
            STUB_ANSWER=_STATUS_ANSWER,
            STUB_RESYNC_LOG=_FAILED_RESYNC_LOG,
            STUB_RESYNC_LOG_RC="1",
        )

        summary = backup_outcome(run, BackupStepKind.PBM_STATUS).summary
        assert isinstance(summary, PbmStatusResult)
        assert summary.configured is True
        assert summary.storage_not_initialized is None

    @pytest.mark.parametrize("secret", [_URI, _ENCODED], ids=["string", "password"])
    def test_a_document_holding_the_string_is_withheld(
        self, tmp_path: Path, secret: str
    ) -> None:
        """Print nothing of a document with the string or its password, and fail closed."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_BACKUP_START,
            STUB_ANSWER=json.dumps({"name": BACKUP_NAME, "storagePath": secret}),
        )

        assert run.returncode == 0
        assert BACKUP_NAME not in run.stdout
        assert not any(form in run.stdout for form in secret_forms())
        outcome = backup_outcome(run, BackupStepKind.PBM_BACKUP_START)
        assert outcome.reason is HostStepReason.START_UNCONFIRMED

    @pytest.mark.parametrize("step_kind", list(BACKUP_BODIES))
    def test_the_string_is_never_printed_into_a_file(
        self, step_kind: BackupStepKind
    ) -> None:
        """Hand the search the string and its password through a pipe alone."""
        printing = [
            line
            for line in BACKUP_BODIES[step_kind].splitlines()
            if "printf" in line and ('"$uri"' in line or '"$password"' in line)
        ]

        assert printing
        assert not any(">" in line for line in printing)

    @pytest.mark.parametrize("step_kind", list(BACKUP_BODIES))
    @pytest.mark.parametrize("exit_code", ["0", "1"])
    @pytest.mark.parametrize("stream", ["STUB_ANSWER_FILE", "STUB_ANSWER_ERROR"])
    def test_nothing_else_pbm_prints_is_shown(
        self, tmp_path: Path, step_kind: BackupStepKind, exit_code: str, stream: str
    ) -> None:
        """Print no line around the document, on either stream, however ``pbm`` ended."""
        text = "GET /pbm HTTP/1.1\nX-Sample: noise-value\n{noise-value}\n"
        noise = tmp_path / "noise"
        noise.write_text(text, encoding="utf-8")
        answer = f'{{"{_FIRST_KEYS[step_kind]}":"a-value","other":[]}}'

        run = run_backup_step(
            tmp_path,
            step_kind,
            STUB_ANSWER=answer,
            STUB_ANSWER_RC=exit_code,
            STUB_MONGOSH_WRITES=_MANIFEST_LINE,
            **{stream: str(noise) if stream == "STUB_ANSWER_FILE" else text},
        )

        assert f"pbm_exit:{exit_code}" in run.stdout
        assert "noise-value" not in run.stdout + run.stderr
        assert (answer in run.stdout) is (exit_code == "0")

    @pytest.mark.parametrize("step_kind", list(BACKUP_BODIES))
    @pytest.mark.parametrize("answer", ['{"other":"noise-value"}', '["noise-value"]'])
    def test_a_document_of_another_shape_is_not_shown(
        self, tmp_path: Path, step_kind: BackupStepKind, answer: str
    ) -> None:
        """Print a document only when it starts with its command's first key."""
        run = run_backup_step(
            tmp_path, step_kind, STUB_ANSWER=answer, STUB_MONGOSH_WRITES=_MANIFEST_LINE
        )

        assert "pbm_exit:0" in run.stdout
        assert "noise-value" not in run.stdout + run.stderr

    @pytest.mark.parametrize(
        ("carried", "kept"),
        [
            ('"error":"put host-name: EOF"', '"error":"unrecognized error"'),
            (
                r'"error":"get backup metadata: \"host-name\", \\","size":1',
                '"error":"get backup metadata: unrecognized error","size":1',
            ),
            (
                r'"errors":["storage: a \"host-name\"","node connection: x, y","z"]',
                (
                    '"errors":["storage: unrecognized error",'
                    '"node connection: unrecognized error","unrecognized error"]'
                ),
            ),
            (
                '"a":[{"error":"host-name"},{"b":{"error":"host-name"}}],"error":""',
                (
                    '"a":[{"error":"unrecognized error"},'
                    '{"b":{"error":"unrecognized error"}}],"error":""'
                ),
            ),
            ('"Error":"host-name"', '"Error":"unrecognized error"'),
            ('"error" \t:"host-name"', '"error" \t:"unrecognized error"'),
            (
                '"Errors" :["host-name","storage: x"]',
                '"Errors" :["unrecognized error","storage: unrecognized error"]',
            ),
            ('"errors":[],"error":null', '"errors":[],"error":null'),
            ('"error":{},"errors":null', '"error":{},"errors":null'),
            (r'"note":"\"error\":\"kept\""', r'"note":"\"error\":\"kept\""'),
        ],
        ids=[
            "text",
            "escaped",
            "list",
            "nested",
            "capital",
            "blanks",
            "capital-list",
            "empty",
            "object",
            "inside-a-string",
        ],
    )
    def test_an_error_in_a_document_keeps_its_fixed_words(
        self, tmp_path: Path, carried: str, kept: str
    ) -> None:
        """Replace every error a document carries, and nothing else of it."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_DESCRIBE_BACKUP,
            STUB_ANSWER=f'{{"name":"{BACKUP_NAME}",{carried},"status":"done"}}',
        )

        assert (
            f'{{"name":"{BACKUP_NAME}",{kept},"status":"done"}}'
            in run.stdout.splitlines()
        )

    @pytest.mark.parametrize(
        "carried",
        [
            '"error":{"message":"host-name"}',
            '"error":["host-name"]',
            '"error":"host-name',
            '"errors":"host-name"',
            '"errors":[{"message":"host-name"}]',
            '"errors":["a",["host-name"]]',
            '"error": "host-name"',
            '"Error" :["host-name"]',
        ],
    )
    def test_a_document_with_an_error_of_another_form_is_not_shown(
        self, tmp_path: Path, carried: str
    ) -> None:
        """Print nothing of a document whose error cannot be reduced."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_DESCRIBE_BACKUP,
            STUB_ANSWER=f'{{"name":"{BACKUP_NAME}",{carried}}}',
        )

        assert "host-name" not in run.stdout + run.stderr
        assert (
            backup_outcome(run, BackupStepKind.PBM_DESCRIBE_BACKUP).reason
            is HostStepReason.PBM_UNREAD
        )

    @pytest.mark.parametrize(
        ("step_kind", "recording"),
        [
            (BackupStepKind.PBM_STATUS, "11-backup-done-status.json"),
            (BackupStepKind.PBM_STATUS, "24-broken-status.json"),
            (BackupStepKind.PBM_DESCRIBE_BACKUP, "09-backup-done-describe.json"),
            (BackupStepKind.PBM_DESCRIBE_BACKUP, "14-cancel-describe.json"),
        ],
    )
    @pytest.mark.parametrize("release", ["2.15.0", "2.17.0"])
    def test_a_recorded_answer_reads_the_same_reduced(
        self,
        tmp_path: Path,
        step_kind: BackupStepKind,
        recording: str,
        release: str,
    ) -> None:
        """Read from a printed document what the recorded one says."""
        recorded = (_PBM_RECORDINGS / release / recording).read_text(encoding="utf-8")
        document = json.loads(recorded)

        run = run_backup_step(tmp_path, step_kind, STUB_ANSWER=recorded.strip())

        summary = backup_outcome(run, step_kind).summary
        if step_kind is BackupStepKind.PBM_STATUS:
            assert isinstance(summary, PbmStatusResult)
            assert [
                (agent.node, agent.ok, agent.storage_error) for agent in summary.agents
            ] == [
                (agent.host, agent.ok, agent.storage_error)
                for agent in parse_status(document).agents
            ]
        else:
            described = parse_describe_backup(document)
            assert described is not None
            assert isinstance(summary, PbmDescribeBackupResult)
            assert (summary.name, summary.has_error) == (
                described.name,
                described.has_error,
            )

    @pytest.mark.parametrize(
        ("line", "failing"),
        [
            ("withheld() {\n", "withheld() {\n  return 1\n"),
            ("grep -caF -f -", "grep --no-such-option -caF -f -"),
        ],
        ids=["writer", "search"],
    )
    def test_a_search_that_did_not_run_to_its_end_withholds(
        self, tmp_path: Path, line: str, failing: str
    ) -> None:
        """Print nothing when the string was not written whole or not searched for."""
        body = BACKUP_BODIES[BackupStepKind.PBM_BACKUP_START]
        assert line in body
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            body.replace(line, failing),
            STUB_ANSWER=json.dumps({"name": BACKUP_NAME}, separators=(",", ":")),
        )

        assert run.returncode == 0
        assert BACKUP_NAME not in run.stdout

    @pytest.mark.parametrize("known", PBM_KNOWN_ERRORS, ids=lambda known: known.text)
    @pytest.mark.parametrize("as_document", [False, True], ids=["stderr", "stdout"])
    def test_a_known_error_keeps_its_fixed_words(
        self, tmp_path: Path, known: PbmKnownError, *, as_document: bool
    ) -> None:
        """Print the words the parser tells errors apart by, from either channel."""
        answer = (
            {"STUB_ANSWER": json.dumps({"Error": known.text}, separators=(",", ":"))}
            if as_document
            else {"STUB_ANSWER_ERROR": f"WARNING: an old server\nError: {known.text}"}
        )

        run = run_backup_step(
            tmp_path, BackupStepKind.PBM_BACKUP_START, STUB_ANSWER_RC="1", **answer
        )

        kept = f'{{"Error":"{known.text}"}}' if as_document else f"Error: {known.text}"
        assert kept in run.stdout.splitlines()
        assert "WARNING" not in run.stdout

    @pytest.mark.parametrize(
        ("answer", "kept", "reason"),
        [
            (
                {
                    "STUB_ANSWER_ERROR": (
                        "Error: another operation in progress, Resync/6b [rs0/host-name]"
                    )
                },
                "Error: another operation in progress",
                HostStepReason.PBM_BUSY,
            ),
            (
                {"STUB_ANSWER_ERROR": "Error: send command: host-name refused"},
                "Error: send command",
                HostStepReason.START_UNCONFIRMED,
            ),
            (
                {"STUB_ANSWER_ERROR": "Error: upload to host-name failed"},
                "Error: unrecognized error",
                HostStepReason.BACKUP_REFUSED,
            ),
            (
                {"STUB_ANSWER_ERROR": "cannot reach host-name"},
                "unrecognized error",
                HostStepReason.START_UNCONFIRMED,
            ),
            (
                {"STUB_ANSWER": '{"Error":"dial \\"host-name\\""}'},
                '{"Error":"unrecognized error"}',
                HostStepReason.BACKUP_REFUSED,
            ),
            (
                {
                    "STUB_ANSWER": (
                        '{"error":"another operation in progress",'
                        '"operation":{"node":"host-name"}}'
                    )
                },
                '{"Error":"another operation in progress"}',
                HostStepReason.PBM_BUSY,
            ),
            (
                {
                    "STUB_ANSWER": f'{{"name":"{BACKUP_NAME}","storage":"host-name"}}',
                    "STUB_ANSWER_ERROR": "Error: read host-name",
                },
                f'{{"name":"{BACKUP_NAME}"}}',
                HostStepReason.START_UNCONFIRMED,
            ),
        ],
        ids=[
            "busy",
            "send",
            "unknown",
            "no-error-line",
            "document",
            "busy-document",
            "named",
        ],
    )
    def test_a_failed_start_prints_fixed_words(
        self, tmp_path: Path, answer: dict[str, str], kept: str, reason: HostStepReason
    ) -> None:
        """Print an error's known words alone, from which the outcome reads the same."""
        run = run_backup_step(
            tmp_path, BackupStepKind.PBM_BACKUP_START, STUB_ANSWER_RC="1", **answer
        )

        assert run.returncode == 1
        assert kept in run.stdout.splitlines()
        assert "host-name" not in run.stdout + run.stderr
        assert backup_outcome(run, BackupStepKind.PBM_BACKUP_START).reason is reason

    @pytest.mark.parametrize("answer_rc", ["0", "1"])
    def test_a_start_reports_the_clock_around_its_command(
        self, tmp_path: Path, answer_rc: str
    ) -> None:
        """Report the time before and after ``pbm backup``, whether or not it failed."""
        before = int(time.time())

        run = run_backup_step(
            tmp_path, BackupStepKind.PBM_BACKUP_START, STUB_ANSWER_RC=answer_rc
        )

        started_at, ended_at = read_command_times(_NONCE, run.stdout)
        assert started_at is not None
        assert ended_at is not None
        assert before <= started_at <= ended_at <= int(time.time())

    def test_a_start_killed_in_its_command_still_says_when_it_began(
        self, tmp_path: Path
    ) -> None:
        """Print the first time before the command, so a killed script leaves it."""
        before = int(time.time())
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(
            tmp_path,
            BACKUP_BODIES[BackupStepKind.PBM_BACKUP_START],
            wrapper=("setsid", "--wait"),
            STUB_ANSWER_KILLS="1",
        )

        assert run.returncode == -signal.SIGKILL
        assert read_outcome(BackupStepKind.PBM_BACKUP_START, _NONCE, run.stdout) is None
        started_at, ended_at = read_command_times(_NONCE, run.stdout)
        assert started_at is not None
        assert before <= started_at <= int(time.time())
        assert ended_at is None

    @pytest.mark.parametrize(
        "step_kind", sorted(BACKUP_BODIES.keys() - {BackupStepKind.PBM_BACKUP_START})
    )
    def test_only_a_start_reports_the_clock(
        self, tmp_path: Path, step_kind: BackupStepKind
    ) -> None:
        """Leave the times out of a step whose command names no backup."""
        run = run_backup_step(tmp_path, step_kind, STUB_MONGOSH_WRITES=_MANIFEST_LINE)

        assert read_command_times(_NONCE, run.stdout) == (None, None)

    @pytest.mark.parametrize(
        ("error", "code"),
        [
            (
                "Backup stuck at `running` stage, last beat ts: 1798128156",
                PbmBackupErrorCode.STALLED,
            ),
            (
                'backup FCV "6.0" is incompatible with the running mongo FCV "7.0"',
                PbmBackupErrorCode.INCOMPATIBLE,
            ),
            (
                "backup version (v2.0.0) is not compatible with PBM v2.17.0",
                PbmBackupErrorCode.INCOMPATIBLE,
            ),
            (
                (
                    "Backup doesn't match current cluster topology - it has different "
                    "replica set names. The extra/unknown replica set names found in the "
                    "backup are: host-name"
                ),
                PbmBackupErrorCode.INCOMPATIBLE,
            ),
            ("upload to host-name: EOF", PbmBackupErrorCode.FAILED),
        ],
        ids=["stalled", "fcv", "release", "topology", "failed"],
    )
    def test_a_listed_backups_error_keeps_its_code(
        self, tmp_path: Path, error: str, code: PbmBackupErrorCode
    ) -> None:
        """Reduce a listed backup's error to words that still tell why it is listed."""
        snapshot = {"name": BACKUP_NAME, "status": "error", "error": error}
        document = {"backups": {"type": "S3", "snapshot": [snapshot]}}

        run = run_backup_step(
            tmp_path,
            BackupStepKind.PBM_STATUS,
            STUB_ANSWER=json.dumps(document, separators=(",", ":")),
        )

        assert error not in run.stdout
        assert "host-name" not in run.stdout
        summary = backup_outcome(run, BackupStepKind.PBM_STATUS).summary
        assert isinstance(summary, PbmStatusResult)
        assert summary.snapshots[0].error_code is code

    def test_an_answer_over_the_cap_is_not_read_in_part(self, tmp_path: Path) -> None:
        """Cut a document at the cap, so its JSON does not parse and the step fails."""
        padded = tmp_path / "padded.json"
        padded.write_text("{" + " " * _OUTPUT_MAX + _STATUS_ANSWER[1:], "utf-8")

        run = run_backup_step(
            tmp_path, BackupStepKind.PBM_STATUS, STUB_ANSWER_FILE=str(padded)
        )

        assert len(run.stdout) < 2 * _OUTPUT_MAX
        assert (
            backup_outcome(run, BackupStepKind.PBM_STATUS).reason
            is HostStepReason.PBM_UNREAD
        )

    def test_a_storage_read_that_hangs_leaves_the_live_list(
        self, tmp_path: Path
    ) -> None:
        """Kill a ``pbm`` that does not end and read the namespaces from the member."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.BACKUP_MANIFEST,
            STUB_ANSWER_HANGS="1",
            STUB_MONGOSH_WRITES=_MANIFEST_LINE,
        )

        assert run.returncode == 0
        assert f"{REPORT_PREFIX}:{_NONCE}:pbm_exit:137" in run.stdout.splitlines()
        summary = backup_outcome(run, BackupStepKind.BACKUP_MANIFEST).summary
        assert isinstance(summary, BackupManifestResult)
        assert summary.namespaces_source is NamespacesSource.LIVE

    def test_a_manifest_the_member_cannot_give_fails(self, tmp_path: Path) -> None:
        """Report the unread namespaces when ``mongosh`` fails, not a manifest."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.BACKUP_MANIFEST,
            STUB_ANSWER="{}",
            STUB_MONGOSH_RC="1",
        )

        assert run.returncode == 1
        assert (
            backup_outcome(run, BackupStepKind.BACKUP_MANIFEST).reason
            is HostStepReason.MANIFEST_UNREADABLE
        )

    def test_the_manifest_query_reads_the_backups_times(self, tmp_path: Path) -> None:
        """Hand the query the backup's start and last write in its environment."""
        run = run_backup_step(
            tmp_path,
            BackupStepKind.BACKUP_MANIFEST,
            STUB_ANSWER="{}",
            STUB_MONGOSH_WRITES=_MANIFEST_LINE,
        )

        (environment,) = (
            text for name, text in run.environments.items() if "mongosh" in name
        )
        assert f"OM_QUERY_SINCE={START_TS}" in environment.splitlines()
        assert f"OM_QUERY_LAST={LAST_WRITE_TS}" in environment.splitlines()
        assert f"OM_QUERY_NAME={BACKUP_NAME}" in environment.splitlines()


#: What an inventory's query writes for a primary with one database and one client.
INVENTORY: dict[str, Any] = {
    "member": "node-1:27017",
    "replica_set": "rs0",
    "read_started_at": 100,
    "read_ended_at": 101,
    "mongodb_version": "7.0.50-26",
    "fcv": "7.0",
    "fcv_target": None,
    "databases": [{"name": "shop", "size": 4096}],
    "database_count": 1,
    "databases_truncated": False,
    "namespaces": [],
    "namespace_count": 0,
    "namespaces_truncated": False,
    "index_count": 0,
    "truncated": False,
    "changed_during_read": 0,
    "users": ["shop.app"],
    "users_truncated": False,
    "roles": [],
    "roles_truncated": False,
    "clients": [
        {
            "application": "orders",
            "user": "shop.app",
            "connections": 2,
            "active": 0,
            "name_cut": False,
        }
    ],
    "clients_truncated": False,
    "client_connections": 2,
    "connections_left_out": 3,
    "members": [
        {
            "host": "node-1:27017",
            "state": "PRIMARY",
            "arbiter": False,
            "healthy": True,
        }
    ],
    "last_write": None,
}


def run_inventory(tmp_path: Path, **stub: str) -> StepRun:
    """Run the inventory step on a member holding the connection string.

    :param tmp_path: The test's temporary directory.
    :param stub: ``STUB_*`` variables steering the stubs.
    :return: What the run left behind.
    """
    store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
    return run_step(tmp_path, build_cluster_inventory_script(nonce=_NONCE), **stub)


class TestClusterInventoryRuns:
    """Run the inventory step for real against a stubbed ``mongosh``."""

    def test_only_mongosh_runs_and_gets_the_string(self, tmp_path: Path) -> None:
        """Read the cluster with one ``mongosh``, the string in its environment alone."""
        run = run_inventory(tmp_path, STUB_MONGOSH_WRITES=json.dumps(INVENTORY))

        assert run.returncode == 0
        assert _pbm_commands(run) == []
        holding = {
            name.split(".")[1]
            for name, text in run.environments.items()
            if _ENCODED in text
        }
        assert holding == {"mongosh"}
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())
        summary = backup_outcome(run, BackupStepKind.CLUSTER_INVENTORY).summary
        assert isinstance(summary, ClusterInventoryResult)
        assert (summary.member, summary.read_started_at) == ("node-1:27017", 100)

    @pytest.mark.parametrize(
        ("stub", "reason"),
        [
            ({"STUB_MONGOSH_WRITES": "no_primary"}, HostStepReason.NO_PRIMARY),
            ({"STUB_MONGOSH_WRITES": "timed_out"}, HostStepReason.INVENTORY_TIMED_OUT),
            ({"STUB_MONGOSH_RC": "1"}, HostStepReason.INVENTORY_UNREADABLE),
            ({}, HostStepReason.INVENTORY_UNREADABLE),
        ],
        ids=["no-primary", "timed-out", "mongosh-failed", "nothing-written"],
    )
    def test_a_cluster_that_is_not_read_fails(
        self, tmp_path: Path, stub: dict[str, str], reason: HostStepReason
    ) -> None:
        """Fail with the reason and no result, never with an empty inventory."""
        run = run_inventory(tmp_path, **stub)

        outcome = backup_outcome(run, BackupStepKind.CLUSTER_INVENTORY)
        assert run.returncode == 1
        assert outcome.reason is reason
        assert outcome.summary is None

    def test_an_inventory_holding_the_password_is_withheld(
        self, tmp_path: Path
    ) -> None:
        """Print nothing of a document in which a name repeats the password."""
        client = INVENTORY["clients"][0] | {"application": _ENCODED}
        line = json.dumps(INVENTORY | {"clients": [client]})

        run = run_inventory(tmp_path, STUB_MONGOSH_WRITES=line)

        assert "node-1" not in run.stdout
        assert not any(form in run.stdout for form in secret_forms())
        outcome = backup_outcome(run, BackupStepKind.CLUSTER_INVENTORY)
        assert outcome.reason is HostStepReason.INVALID_RESULT


#: Stand-ins for what the queries use of ``mongosh``: databases, their collections, users
#: and roles, an oplog, whose reads apply their filter and projection as the server does,
#: and which fails its bounded read with ``world.oplog_error`` when that is set, the
#: operations ``$currentOp`` lists, in a pipeline whose stages follow their arguments, and
#: the answers of a replica set's commands. Each ``hello`` answers with the next of
#: ``world.hellos``, a database listed again has ``world.later``'s collections, and
#: ``world.unreachable`` names the connection option whose connections fail. With
#: ``world.late`` set, every timer has already run out. The member has applied its
#: oplog, or up to the next time of ``world.applied`` at each ``hello``. ``world.pbm`` holds
#: PBM's collections, in which ``{"$t": 5}`` is a timestamp; ``world.mode`` is the write
#: block's; the logins fail with ``world.auth_error``, each with its own when that is a
#: list; and what a query changed or logged in as, and a wait of more than a second, goes
#: to a file beside the world's.
_MONGOSH_FAKE = """{
const fs = require("fs");
const world = JSON.parse(fs.readFileSync(process.env.FAKE_WORLD, "utf8"),
  (_, value) => (value?.$t === undefined ? value
    : {t: value.$t, getHighBitsUnsigned: () => value.$t}));
const committed = JSON.parse(fs.readFileSync(process.env.FAKE_WORLD, "utf8")).pbm;
const done = (what) => fs.appendFileSync(process.env.FAKE_WORLD + ".done",
  JSON.stringify(what) + "\\n");
const failed = (code) => Object.assign(new Error("a-literal"), {code: code});
let timers = 0;
globalThis.setTimeout = (act) => {
  if (world.late) act();
  timers += 1;
};
globalThis.clearTimeout = () => { timers -= 1; };
globalThis.sleep = (ms) => {
  if (ms > 1000) done({slept: ms});
  else if (ms !== 1000) process.exit(9);
};
process.on("exit", (code) => { if (timers) process.exitCode = code || 9; });
globalThis.EJSON = {stringify: (value) => JSON.stringify(value)};
globalThis.Timestamp = ({t}) => ({t: t, getHighBitsUnsigned: () => t});
const at = (value, path) => {
  if (!path.length) return [value];
  if (Array.isArray(value)) return value.flatMap((item) => at(item, path));
  return value !== null && typeof value === "object" && path[0] in value
    ? at(value[path[0]], path.slice(1)) : [];
};
const tests = {
  $exists: (found, wanted) => (found.length > 0) === wanted,
  $gte: (found, bound) => found.some((value) => value.t >= bound.t),
  $in: (found, wanted) => found.some((value) => wanted.includes(value)),
  $elemMatch: (found, query) => found.flat().some((value) => matches(value, query)),
  $ne: (found, other) => !found.includes(other),
  $not: (found, pattern) => !found.some((value) => pattern.test(value)),
};
const matches = (entry, query) => Object.entries(query).every(([key, wanted]) => {
  if (key === "$or") return wanted.some((part) => matches(entry, part));
  if (key === "$nor") return !wanted.some((part) => matches(entry, part));
  const found = at(entry, key.split("."));
  if (wanted === null) return found.every((value) => value === null);
  if (wanted instanceof RegExp) {
    return found.some((value) => typeof value === "string" && wanted.test(value));
  }
  if (wanted === null || typeof wanted !== "object") return found.includes(wanted);
  return Object.entries(wanted).every(([name, value]) => tests[name](found, value));
});
const project = (value, paths) => {
  if (Array.isArray(value)) return value.map((item) => project(item, paths));
  if (value === null || typeof value !== "object") return undefined;
  const kept = {};
  for (const [key, inner] of Object.entries(value)) {
    const below = paths.filter((path) => path[0] === key).map((path) => path.slice(1));
    if (!below.length) continue;
    const part = below.some((path) => !path.length) ? inner : project(inner, below);
    if (part !== undefined) kept[key] = part;
  }
  return kept;
};
const cursor = (entries) => ({
  toArray: () => entries,
  sort: (by) => cursor(by.$natural === -1 ? entries.toReversed()
    : by.start_ts ? entries.toSorted((a, b) => by.start_ts * (a.start_ts - b.start_ts))
    : by._id ? entries.toSorted((a, b) => (a._id < b._id ? -1 : 1)) : entries),
  limit: (n) => cursor(entries.slice(0, n)),
  hasNext: () => entries.length > 0, next: () => entries.shift(),
  maxTimeMS: () => {
    if (world.oplog_error) {
      throw Object.assign(new Error("read"), {codeName: world.oplog_error});
    }
    return cursor(entries);
  }});
const oplog = {find: (query, fields) => cursor(world.oplog
  .map((entry) => ({...entry, ts: Timestamp({t: entry.t})}))
  .filter((entry) => matches(entry, query))
  .map((entry) => project(entry, Object.keys(fields).map((key) => key.split(".")))))};
const stored = (name) => {
  const find = (query, fields) => {
    const all = world.pbm?.[name] ?? [];
    const paths = Object.entries(fields ?? {});
    const kept = paths.filter(([, wanted]) => wanted).map(([key]) => key.split("."));
    if (fields && fields._id !== 0) kept.push(["_id"]);
    return all.filter((entry) => matches(entry, query))
      .map((entry) => (fields ? project(entry, kept) : entry));
  };
  return {
    find: (query, fields) => ({...cursor(find(query, fields)),
      readConcern: (level) => {
        if (!["local", "majority"].includes(level)) process.exit(9);
        const late = level === "majority" && world.late_reads-- > 0;
        return cursor((late ? committed : world.pbm)?.[name] ?? []);
      }}),
    updateOne: ({_id}, change, {writeConcern}) => {
      if (writeConcern.w !== 1) process.exit(9);
      if (world.update_error) throw failed(world.update_error);
      if (world.size_fixed === name && change.$unset) throw failed(10003);
      const entry = world.pbm[name].find((one) => one._id === _id);
      for (const [operator, fields] of Object.entries(change)) {
        for (const [path, value] of Object.entries(fields)) {
          const keys = path.split(".");
          const last = keys.pop();
          const parent = keys.reduce((part, key) => part[key], entry);
          if (operator === "$unset") delete parent[last];
          else parent[last] = operator === "$mul" ? parent[last] * value : value;
        }
      }
      done(entry);
      return {modifiedCount: 1};
    },
    findOne: (query, fields) => find(query, fields)[0] ?? null,
    countDocuments: (query) => find(query).length,
    deleteMany: (query, {writeConcern}) => {
      if (writeConcern.w !== "majority") process.exit(9);
      if (world.delete_error) throw failed(world.delete_error);
      const gone = find(query);
      if (!world.delete_keeps) {
        world.pbm[name] = world.pbm[name].filter((entry) => !gone.includes(entry));
      }
      if (world.taken) world.pbm.pbmRestores.push(world.taken);
      return {deletedCount: gone.length};
    }};
};
const accounts = (names) => ({find: (query, fields) => cursor(names
  .map((name) => ({_id: name, credentials: "a-secret"}))
  .filter((entry) => matches(entry, query))
  .map((entry) => project(entry, Object.keys(fields).map((key) => [key]))))});
const evaluate = (entry, expression) => {
  if (typeof expression === "string") {
    return expression.startsWith("$")
      ? at(entry, expression.slice(1).split("."))[0] : expression;
  }
  if (expression === null || typeof expression !== "object") return expression;
  const [[operator, argument]] = Object.entries(expression);
  if (operator === "$first") return evaluate(entry, argument)?.[0] ?? null;
  if (operator === "$cond") {
    return evaluate(entry, evaluate(entry, argument[0]) ? argument[1] : argument[2]);
  }
  if (operator === "$literal") return argument;
  if (operator === "$not") return !evaluate(entry, argument[0]);
  if (operator === "$or") return argument.some((one) => evaluate(entry, one));
  if (operator.startsWith("$")) throw new Error(operator);
  return shape(entry, expression);
};
const shape = (entry, fields) => Object.fromEntries(Object.entries(fields)
  .map(([name, expression]) => [name, evaluate(entry, expression)])
  .filter(([, value]) => value !== undefined));
const compared = (a, b) => (typeof a === "number" ? a - b
  : JSON.stringify(a) < JSON.stringify(b) ? -1 : 1);
const stages = {
  $currentOp: (_, {allUsers = false, idleConnections = false, idleSessions = true,
    idleCursors = false}) => world.operations.filter((entry) => (
    (allUsers || entry.effectiveUsers?.[0].user === "om_pbm")
    && (idleConnections || entry.type !== "op" || entry.active)
    && (idleSessions || entry.type !== "idleSession")
    && (idleCursors || entry.type !== "idleCursor"))),
  $match: (entries, query) => entries.filter((entry) => matches(entry, query)),
  $project: (entries, fields) => entries.map((entry) => shape(entry,
    Object.fromEntries(Object.entries(fields)
      .map(([name, wanted]) => [name, wanted === 1 ? "$" + name : wanted])))),
  $group: (entries, {_id, ...sums}) => {
    const groups = new Map();
    for (const entry of entries) {
      const id = evaluate(entry, _id);
      const key = JSON.stringify(id);
      const group = groups.get(key) ?? {_id: id};
      for (const [name, {$sum}] of Object.entries(sums)) {
        group[name] = (group[name] ?? 0) + evaluate(entry, $sum);
      }
      groups.set(key, group);
    }
    return [...groups.values()];
  },
  $sort: (entries, by) => entries.toSorted((a, b) => Object.entries(by)
    .map(([name, way]) => (JSON.stringify(a[name]) === JSON.stringify(b[name])
      ? 0 : way * compared(a[name], b[name]))).find((order) => order) ?? 0),
};
const aggregate = (pipeline, {enableUtf8Validation = true, maxTimeMS} = {}) => {
  if (world.name_not_utf8 && enableUtf8Validation) throw new Error("Invalid UTF-8");
  if (world.clients_hang) {
    if (maxTimeMS === undefined) process.exit(9);
    throw Object.assign(new Error("read"), {codeName: "MaxTimeMSExpired"});
  }
  return cursor(pipeline.reduce((entries, stage) => {
    const [[operator, argument]] = Object.entries(stage);
    return stages[operator](entries, argument);
  }, []));
};
const next = (list) => (list.length > 1 ? list.shift() : list[0]);
const listings = {};
const answers = {
  hello: () => {
    const applied = Timestamp({t: next(world.applied ?? [world.oplog.at(-1).t])});
    const {time, ...hello} = next(world.hellos ?? [{time: 0}]);
    return {...hello, localTime: new Date(time * 1000), lastWrite: {opTime: {ts: applied}},
      $clusterTime: {clusterTime: Timestamp({t: world.cluster_time ?? 1000})}};
  },
  listDatabases: () => ({databases: Object.keys(world.databases)
    .map((db) => ({name: db, sizeOnDisk: 4096}))}),
  replSetGetConfig: () => ({config: {members: world.members}}),
  replSetGetStatus: () => ({members: world.members
    .map(({host, state, health}) => ({name: host, state, health}))}),
  getParameter: () => ({featureCompatibilityVersion: world.fcv ?? {version: "7.0"}}),
  buildInfo: () => ({version: "7.0.50-26"}),
  getCmdLineOpts: () => {
    if (world.options_error) throw failed(world.options_error);
    return world.options ?? {parsed: {security: {keyFile: "/a-literal"}}};
  },
  serverStatus: () => ({repl: {userWriteBlockMode:
    world.modes ? next(world.modes) : world.mode}}),
  setUserWriteBlockMode: ({global}) => {
    done({global});
    if (world.switch_error) throw failed(world.switch_error);
    if (!world.switch_ignored) world.mode = global ? 2 : 1;
  },
  connectionStatus: () => ({authInfo: {authenticatedUserPrivileges: world.privileges}}),
  usersInfo: ({usersInfo: {user}}) => ({users: (world.accounts ?? [])
    .filter((name) => name === user).map((name) => ({user: name}))}),
  createUser: (command) => {
    if (world.user_error) throw failed(world.user_error);
    done(command);
  },
  updateUser: (command) => done(command),
  grantRolesToUser: (command) => {
    if (world.grant_error) throw failed(world.grant_error);
    done(command);
  },
};
const answer = (command) => answers[Object.keys(command)[0]](command);
globalThis.Mongo = class {
  constructor(uri) {
    if (world.login_fails) throw failed(18);
    if (world.logs_uris) done(uri);
    if (world.unreachable?.some((option) => uri.includes(option))) {
      throw new Error("Server selection timed out");
    }
  }
  setReadPref() {}
  getDB(name) {
    const collections = world.databases[name] || [];
    return {
      auth: (user, password) => {
        const code = next([].concat(world.auth_error ?? 0));
        if (Array.isArray(world.auth_error)) world.auth_error.shift();
        if (code) throw failed(code);
        done({user, password});
      },
      adminCommand: answer,
      runCommand: answer,
      aggregate: aggregate,
      getCollectionInfos: () => {
        listings[name] = (listings[name] ?? 0) + 1;
        return listings[name] > 1 && world.later?.[name] || collections;
      },
      getCollection: (coll) => (name === "local" ? oplog
        : coll === "system.users" ? accounts(world.users ?? [])
        : coll === "system.roles" ? accounts(world.roles ?? [])
        : world.pbm && name === "admin" && coll.startsWith("pbm") ? stored(coll)
        : {getIndexes: () => {
        const found = collections.find((info) => info.name === coll);
        if (found.gone) {
          throw Object.assign(new Error("gone"), {codeName: "NamespaceNotFound"});
        }
        return found.indexes || [];
      }})};
  }
};
}
"""


def node_binary() -> str:
    """Return the ``node`` that runs the query, which CI must have.

    :return: Its path; without one the test is skipped, or fails when ``$CI`` is set.
    """
    node = shutil.which("node")
    if node is None:
        if os.environ.get("CI"):
            pytest.fail("node is not installed, so the queries are not tested")
        pytest.skip("node is not installed")
    return node


def run_query(
    tmp_path: Path, query: str, world: Mapping[str, Any], **variables: str
) -> str:
    """Run a query in ``node`` against a made-up member.

    :param tmp_path: The test's temporary directory.
    :param query: The query.
    :param world: What the member has.
    :param variables: More variables of the query's environment.
    :return: The line the query wrote.
    """
    script, written = tmp_path / "query.js", tmp_path / "written.json"
    member = tmp_path / "member.json"
    member.write_text(json.dumps(world), encoding="utf-8")
    script.write_text(_MONGOSH_FAKE + query, encoding="utf-8")
    subprocess.run(
        [node_binary(), str(script)],
        env={
            "FAKE_WORLD": str(member),
            "OM_QUERY_URI": "mongodb://member",
            "OM_QUERY_OUT": str(written),
            "OM_QUERY_SINCE": "100",
            "OM_QUERY_LAST": "200",
            **variables,
        },
        check=True,
        capture_output=True,
        timeout=_TIMEOUT_S,
    )
    line = written.read_text(encoding="utf-8")
    assert line.isascii()
    assert line.count("\n") == 1
    return line


def run_manifest_query(tmp_path: Path, world: Mapping[str, Any]) -> dict[str, Any]:
    """Run the manifest's query against a made-up member.

    :param tmp_path: The test's temporary directory.
    :param world: The member's ``databases`` and ``oplog``.
    :return: The document the query wrote.
    """
    member = {"pbm": {}, **world}
    return json.loads(
        run_query(tmp_path, _MANIFEST_QUERY, member, OM_QUERY_NAME=BACKUP_NAME)
    )


def _oplog(t: int, ns: str, **command: Any) -> dict[str, Any]:
    """Return one command's oplog entry.

    :param t: Its time in seconds.
    :param ns: Its database.
    :param command: The command.
    :return: The entry.
    """
    return {"t": t, "op": "c", "ns": f"{ns}.$cmd", "o": command}


def _document(t: int, op: str, ns: str, name: str) -> dict[str, Any]:
    """Return the oplog entry of one document's write.

    :param t: Its time in seconds.
    :param op: ``i``, ``u`` or ``d``.
    :param ns: The document's collection.
    :param name: The document's ``_id``.
    :return: The entry, an update's own document without the ``_id``.
    """
    head = {"t": t, "op": op, "ns": ns}
    if op == "u":
        return head | {"o": {"diff": {"pwd": "a-secret"}}, "o2": {"_id": name}}
    return head | {"o": {"_id": name, "pwd": "a-secret"}}


#: The entry every made-up oplog starts with, older than the backup.
_OLDEST = {"t": 1, "op": "n", "ns": "", "o": {}}
#: An entry newer than the backup's last write.
_NEWEST = _OLDEST | {"t": 1000}


def _rename(t: int, old: str, new: str, *, replaces: bool = False) -> dict[str, Any]:
    """Return the oplog entry of a rename in ``shop``.

    :param t: Its time in seconds.
    :param old: The collection's name before.
    :param new: Its name after.
    :param replaces: Whether it dropped a collection of the new name.
    :return: The entry.
    """
    dropped = {"dropTarget": "a-uuid"} if replaces else {}
    return _oplog(
        t, "shop", renameCollection=f"shop.{old}", to=f"shop.{new}", **dropped
    )


def _recorded_world(
    oplog: list[dict[str, Any]], first_write: int = 110
) -> dict[str, Any]:
    """Return a member with PBM's record of the backup.

    :param oplog: The member's oplog.
    :param first_write: When the backup's changes begin.
    :return: The world.
    """
    replica_set = {"name": "rs0", "first_write_ts": {"$t": first_write}}
    return {
        "databases": {"shop": []},
        "oplog": oplog,
        "hellos": [{"setName": "rs0", "time": 0}],
        "pbm": {"pbmBackups": [{"name": BACKUP_NAME, "replsets": [replica_set]}]},
    }


@pytest.mark.parametrize(
    ("ci", "raised"), [("true", pytest.fail.Exception), ("", pytest.skip.Exception)]
)
def test_a_missing_node_fails_only_in_ci(
    monkeypatch: pytest.MonkeyPatch, ci: str, raised: type[BaseException]
) -> None:
    """Fail the query's tests in CI, and skip them elsewhere, without ``node``."""
    monkeypatch.setenv("CI", ci)
    monkeypatch.setenv("PATH", "")

    with pytest.raises(raised):
        node_binary()


class TestManifestQuery:
    """Run the manifest's query against made-up members."""

    def test_only_namespaces_a_manifest_lists_are_read(self, tmp_path: Path) -> None:
        """Leave out PBM's, system and internal collections, and one dropped meanwhile."""
        world = {
            "databases": {
                "admin": [
                    {"name": name, "type": "collection"}
                    for name in ("pbmBackups", "system.users", "system.js", "mine")
                ],
                "config": [{"name": "settings", "type": "collection"}],
                "local": [{"name": "startup_log", "type": "collection"}],
                "shop": [
                    {"name": "orders", "type": "collection"},
                    {"name": "gone", "type": "collection", "gone": True},
                    {"name": "big", "type": "view"},
                    {"name": "system.js", "type": "collection"},
                    {"name": "system.views", "type": "collection"},
                    {"name": "system.buckets.t", "type": "collection"},
                    {"name": "pbmNotes", "type": "collection"},
                ],
            },
            "oplog": [_OLDEST],
        }

        document = run_manifest_query(tmp_path, world)

        assert [entry["ns"] for entry in document["namespaces"]] == [
            "admin.mine",
            "shop.orders",
            "shop.big",
            "shop.system.js",
            "shop.pbmNotes",
        ]

    def test_an_index_keeps_its_keys_order_and_its_options(
        self, tmp_path: Path
    ) -> None:
        """Write the key as a list and, of a partial filter, the fields it names."""
        index = {
            "v": 2,
            "name": "odd \u2028\u00e9",
            "key": {"b": -1, "a": "hashed"},
            "unique": True,
            "expireAfterSeconds": 5,
            "partialFilterExpression": {
                "qty": {"$gt": "a-literal"},
                "$and": [{"a.b": {"c": "a-literal"}}, {"$or": [{"qty": 1}]}],
            },
            "collation": {"locale": "fr"},
        }
        world = {
            "databases": {
                "shop": [{"name": "orders", "type": "collection", "indexes": [index]}]
            },
            "oplog": [_OLDEST],
        }

        (entry,) = run_manifest_query(tmp_path, world)["namespaces"]

        assert entry["index_count"] == 1
        assert entry["indexes"] == [
            {
                "name": "odd \u2028\u00e9",
                "key": [{"field": "b", "order": -1}, {"field": "a", "order": "hashed"}],
                "unique": True,
                "sparse": False,
                "hidden": False,
                "partial": True,
                "partial_filter_fields": ["a.b", "qty"],
                "expire_after_seconds": 5,
                "collation": {"locale": "fr"},
                "other_options": ["partialFilterExpression"],
            }
        ]

    @pytest.mark.parametrize(
        ("options", "named"),
        [
            ({"v": 2, "unique": True, "sparse": True, "hidden": True}, []),
            ({"v": 1}, ["v"]),
            (
                {"weights": {"a": 7}, "default_language": "fr", "textIndexVersion": 3},
                ["default_language", "textIndexVersion", "weights"],
            ),
            ({"wildcardProjection": {"a": 0}}, ["wildcardProjection"]),
            ({"bits": 26, "min": -1, "max": 1}, ["bits", "max", "min"]),
            ({"expireAfterSeconds": 1.5}, ["expireAfterSeconds"]),
            ({"newInMongoDB": "a-literal"}, ["newInMongoDB"]),
            ({"key": {"b": 1, "1": 1}}, ["key"]),
            ({"key": {"1": 1}}, []),
            ({"key": {"b": 1, "a.1": 1}}, []),
        ],
        ids=[
            "described",
            "old-version",
            "text",
            "wildcard",
            "2d",
            "odd-expiry",
            "unknown",
            "number-like-key",
            "single-key",
            "nested-key",
        ],
    )
    def test_an_indexs_other_options_are_named(
        self, tmp_path: Path, options: dict[str, Any], named: list[str]
    ) -> None:
        """Name every option whose value the manifest does not carry whole."""
        index = {"name": "i", "key": {"b": 1, "a": 1}} | options
        world = {
            "databases": {
                "shop": [{"name": "orders", "type": "collection", "indexes": [index]}]
            },
            "oplog": [_OLDEST],
        }

        document = run_manifest_query(tmp_path, world)

        assert document["namespaces"][0]["indexes"][0]["other_options"] == named
        assert "a-literal" not in json.dumps(document)

    def test_of_the_options_no_literal_is_written(self, tmp_path: Path) -> None:
        """Write a time series' options and the expiry, and only whether others are set."""
        literal = {"$match": {"name": "a-literal"}}
        plain = {
            "timeseries": None,
            "expire_after_seconds": None,
            "capped": False,
            "clustered": False,
            "has_validator": False,
            "has_collation": False,
            "other_options": [],
        }
        options: dict[str, dict[str, Any]] = {
            "none": {},
            "view": {"viewOn": "none", "pipeline": [literal], "collation": {}},
            "strict": {"validator": literal, "capped": True, "size": 4096},
            "clustered": {
                "clusteredIndex": {"key": {"_id": 1}},
                "comment": "a-literal",
            },
            "series": {
                "timeseries": {
                    "timeField": "at",
                    "metaField": "host",
                    "bucketMaxSpanSeconds": 3600,
                    "other": "a-literal",
                },
                "expireAfterSeconds": 60,
            },
        }
        world = {
            "databases": {
                "shop": [
                    {"name": name, "type": "collection", "options": value}
                    for name, value in options.items()
                ]
            },
            "oplog": [_OLDEST],
        }

        document = run_manifest_query(tmp_path, world)

        assert "a-literal" not in json.dumps(document)
        written = [entry["options"] for entry in document["namespaces"]]
        assert written == [
            plain,
            plain
            | {
                "has_collation": True,
                "other_options": ["collation", "pipeline", "viewOn"],
            },
            plain
            | {
                "has_validator": True,
                "capped": True,
                "other_options": ["size", "validator"],
            },
            plain | {"clustered": True, "other_options": ["clusteredIndex", "comment"]},
            plain
            | {
                "timeseries": {
                    "time_field": "at",
                    "meta_field": "host",
                    "granularity": None,
                    "bucket_max_span_seconds": 3600,
                    "bucket_rounding_seconds": None,
                },
                "expire_after_seconds": 60,
                "other_options": ["timeseries.other"],
            },
        ]
        assert LiveManifestDocument.model_validate(document).namespace_count == len(
            options
        )

    def test_a_namespace_created_since_the_start_is_marked(
        self, tmp_path: Path
    ) -> None:
        """Mark one created, renamed to, created in a transaction or as a view."""
        names = ("old", "made", "renamed", "in_txn", "view", "early")
        transaction = [
            {"op": "c", "ns": "shop.$cmd", "o": {"create": "in_txn"}},
            {"op": "i", "ns": "shop.in_txn", "o": {"create": "old"}},
        ]
        world = {
            "databases": {
                "shop": [{"name": name, "type": "collection"} for name in names]
            },
            "oplog": [
                _OLDEST,
                _oplog(99, "shop", create="early"),
                _oplog(100, "shop", create="made"),
                _oplog(900, "shop", renameCollection="shop.x", to="shop.renamed"),
                _oplog(150, "admin", applyOps=transaction),
                {
                    "t": 150,
                    "op": "i",
                    "ns": "shop.system.views",
                    "o": {"_id": "shop.view"},
                },
            ],
        }

        document = run_manifest_query(tmp_path, world)

        assert {
            entry["ns"].removeprefix("shop."): entry["created"]
            for entry in document["namespaces"]
        } == {
            "old": False,
            "made": True,
            "renamed": True,
            "in_txn": True,
            "view": True,
            "early": False,
        }

    @pytest.mark.parametrize(
        ("entries", "namespaces", "databases"),
        [
            ([_oplog(150, "shop", create="x")], {"shop.x": "present"}, {}),
            ([_oplog(150, "shop", drop="x")], {"shop.x": "gone"}, {}),
            (
                [_oplog(150, "shop", create="x"), _oplog(160, "shop", drop="x")],
                {"shop.x": "gone"},
                {},
            ),
            (
                [_oplog(150, "shop", drop="x"), _oplog(160, "shop", create="x")],
                {"shop.x": "present"},
                {},
            ),
            (
                [_oplog(150, "shop", renameCollection="shop.x", to="stock.y")],
                {"shop.x": "gone", "stock.y": "present"},
                {},
            ),
            (
                [_document(150, "i", "shop.system.views", "shop.v")],
                {"shop.v": "present"},
                {},
            ),
            (
                [_document(150, "d", "shop.system.views", "shop.v")],
                {"shop.v": "gone"},
                {},
            ),
            ([_document(150, "u", "shop.system.views", "shop.v")], {}, {}),
            (
                [
                    _oplog(140, "shop", create="x"),
                    _oplog(140, "shopping", create="x"),
                    _oplog(150, "shop", drop="system.views"),
                    _oplog(150, "shop", dropDatabase=1),
                    _oplog(160, "shop", create="y"),
                ],
                {"shop.x": "gone", "shopping.x": "present", "shop.y": "present"},
                {"shop": "gone"},
            ),
            (
                [_oplog(150, "shop", drop="system.views")],
                {},
                {"shop": "unsettled"},
            ),
            ([_oplog(200, "shop", create="x")], {"shop.x": "unsettled"}, {}),
            (
                [_oplog(150, "shop", create="x"), _oplog(200, "shop", dropDatabase=1)],
                {"shop.x": "unsettled"},
                {"shop": "unsettled"},
            ),
            ([_oplog(201, "shop", create="x")], {}, {}),
            ([_oplog(201, "shop", dropDatabase=1)], {}, {}),
            ([_oplog(150, "shop", create="system.buckets.x")], {}, {}),
            ([_oplog(150, "admin", create="pbmLock")], {}, {}),
        ],
        ids=[
            "created",
            "dropped",
            "created-and-dropped",
            "dropped-and-created",
            "renamed",
            "view-created",
            "view-dropped",
            "view-changed",
            "database-dropped",
            "views-dropped",
            "last-second",
            "database-in-the-last-second",
            "after",
            "database-after",
            "buckets",
            "pbms-own",
        ],
    )
    def test_the_last_change_within_the_backup_settles_a_name(
        self,
        tmp_path: Path,
        entries: list[dict[str, Any]],
        namespaces: dict[str, str],
        databases: dict[str, str],
    ) -> None:
        """Keep what the entries leave of each name, and none written afterwards."""
        world = {"databases": {"shop": []}, "oplog": [_OLDEST, *entries, _NEWEST]}

        changed = run_manifest_query(tmp_path, world)["changed_during"]

        assert changed["namespaces"] == namespaces
        assert changed["databases"] == databases

    @pytest.mark.parametrize(
        ("entries", "former_names"),
        [
            (
                [_oplog(150, "shop", renameCollection="shop.a", to="shop.b")],
                {"shop.b": ["shop.a"]},
            ),
            (
                [
                    _oplog(150, "shop", renameCollection="shop.a", to="shop.b"),
                    _oplog(160, "shop", renameCollection="shop.b", to="shop.c"),
                ],
                {"shop.c": ["shop.a", "shop.b"]},
            ),
            (
                [
                    _oplog(140, "shop", create="a"),
                    _oplog(150, "shop", renameCollection="shop.a", to="shop.b"),
                    _oplog(160, "shop", renameCollection="shop.b", to="shop.c"),
                ],
                {},
            ),
            (
                [
                    _oplog(150, "shop", renameCollection="shop.a", to="shop.b"),
                    _oplog(160, "shop", create="a"),
                ],
                {"shop.b": ["shop.a"]},
            ),
            (
                [
                    _oplog(140, "shop", drop="a"),
                    _oplog(145, "shop", create="a"),
                    _oplog(150, "shop", renameCollection="shop.a", to="shop.b"),
                ],
                {},
            ),
            (
                [
                    _oplog(150, "shop", renameCollection="shop.a", to="shop.c"),
                    _oplog(155, "shop", renameCollection="shop.b", to="shop.a"),
                    _oplog(160, "shop", renameCollection="shop.c", to="shop.b"),
                ],
                {"shop.a": ["shop.b"], "shop.b": ["shop.a", "shop.c"]},
            ),
            (
                [
                    _oplog(150, "shop", renameCollection="shop.a", to="shop.b"),
                    _oplog(160, "shop", drop="b"),
                ],
                {},
            ),
            (
                [
                    _oplog(150, "shop", renameCollection="shop.a", to="shop.b"),
                    _oplog(160, "shop", drop="b"),
                    _oplog(170, "shop", create="b"),
                ],
                {},
            ),
            ([_oplog(200, "shop", renameCollection="shop.a", to="shop.b")], {}),
        ],
        ids=[
            "renamed",
            "renamed-twice",
            "created-and-renamed-twice",
            "renamed-and-its-old-name-created",
            "created-again-and-renamed",
            "swapped",
            "renamed-and-dropped",
            "renamed-dropped-and-created",
            "last-second",
        ],
    )
    def test_a_renamed_collection_keeps_its_names_since_the_start(
        self,
        tmp_path: Path,
        entries: list[dict[str, Any]],
        former_names: dict[str, list[str]],
    ) -> None:
        """Name what a present name was before, unless it was created meanwhile."""
        world = {"databases": {"shop": []}, "oplog": [_OLDEST, *entries, _NEWEST]}

        changed = run_manifest_query(tmp_path, world)["changed_during"]

        assert changed["former_names"] == former_names

    @pytest.mark.parametrize(
        ("dropped", "known"),
        [
            (_oplog(199, "sold", dropDatabase=1), True),
            (_oplog(200, "sold", dropDatabase=1), False),
            (_oplog(300, "sold", dropDatabase=1), False),
            (_oplog(300, "sold", drop="system.views"), False),
            (_oplog(300, "shop", dropDatabase=1), True),
            (_oplog(300, "config", drop="x"), True),
        ],
        ids=[
            "before-the-last-write",
            "last-second",
            "after",
            "emptied",
            "there-again",
            "internal",
        ],
    )
    def test_changes_in_a_database_dropped_since_are_not_known(
        self, tmp_path: Path, dropped: dict[str, Any], *, known: bool
    ) -> None:
        """Report nothing when the changes of a dropped database's views were not read."""
        view = _document(150, "i", "sold.system.views", "sold.v")
        entries = [_oplog(140, "shop", create="x"), view, dropped]
        world = {"databases": {"shop": []}, "oplog": [_OLDEST, *entries, _NEWEST]}

        document = run_manifest_query(tmp_path, world)

        assert (document["changed_during"] is not None) is known
        assert document["oplog_complete"] is True

    @pytest.mark.parametrize(("oldest", "known"), [(39, True), (40, False)])
    def test_names_are_followed_from_a_minute_before_the_start(
        self, tmp_path: Path, oldest: int, *, known: bool
    ) -> None:
        """Follow them from there, and count and mark only from the start."""
        entries = [
            _oplog(40, "shop", drop="x"),
            _oplog(99, "shop", renameCollection="shop.a", to="shop.b"),
        ]
        world = {
            "databases": {"shop": [{"name": "b", "type": "collection"}]},
            "oplog": [_OLDEST | {"t": oldest}, *entries, _NEWEST],
        }

        document = run_manifest_query(tmp_path, world)

        changed = {
            "namespaces": {"shop.x": "gone", "shop.a": "gone", "shop.b": "present"},
            "databases": {},
            "former_names": {"shop.b": ["shop.a"]},
        }
        assert document["changed_during"] == (changed if known else None)
        assert document["oplog_complete"] is True
        assert document["ddl_count"] == 0
        assert [entry["created"] for entry in document["namespaces"]] == [False]

    @pytest.mark.parametrize(
        ("entries", "renamed", "left"),
        [
            ([_rename(150, "a", "b")], ["shop.b"], {"shop.a": [[]]}),
            (
                [_rename(150, "new", "a", replaces=True)],
                ["shop.a"],
                {"shop.new": [[]], "shop.a": [[]]},
            ),
            (
                [_rename(150, "a", "old"), _rename(151, "new", "a")],
                ["shop.old", "shop.a"],
                {"shop.a": [[]], "shop.new": [[]]},
            ),
            (
                [_rename(150, "a", "b"), _rename(160, "b", "a")],
                ["shop.a"],
                {"shop.a": [[]], "shop.b": [["shop.a"]]},
            ),
            (
                [_oplog(120, "shop", create="tmp"), _rename(150, "tmp", "a")],
                [],
                {},
            ),
            (
                [
                    _oplog(120, "shop", create="tmp"),
                    _rename(150, "tmp", "a", replaces=True),
                ],
                [],
                {"shop.a": [[]]},
            ),
            ([_rename(150, "tmp", "a")], ["shop.a"], {"shop.tmp": [[]]}),
            ([_oplog(150, "shop", drop="a")], [], {"shop.a": [[]]}),
            (
                [_rename(150, "a", "b"), _oplog(160, "shop", drop="b")],
                [],
                {"shop.a": [[]], "shop.b": [["shop.a"]]},
            ),
            (
                [_oplog(120, "shop", create="a"), _oplog(150, "shop", drop="a")],
                [],
                {},
            ),
            (
                [
                    _oplog(150, "shop", drop="a"),
                    _oplog(150, "shop", dropDatabase=1),
                ],
                [],
                {"shop.a": [[]]},
            ),
            (
                [_oplog(105, "shop", create="a"), _rename(150, "a", "b")],
                ["shop.b"],
                {"shop.a": [[]]},
            ),
            (
                [_oplog(50, "shop", create="a"), _rename(150, "a", "b")],
                ["shop.b"],
                {"shop.a": [[]]},
            ),
            (
                [_oplog(110, "shop", create="a"), _rename(150, "a", "b")],
                ["shop.b"],
                {"shop.a": [[]]},
            ),
            ([_rename(109, "a", "b")], [], {}),
            ([_rename(200, "a", "b")], ["shop.b"], {"shop.a": [[]]}),
            (
                [_rename(150, "a", "b"), _oplog(200, "shop", drop="b")],
                ["shop.b"],
                {"shop.a": [[]], "shop.b": [["shop.a"]]},
            ),
            ([_rename(201, "a", "b"), _oplog(201, "shop", drop="c")], [], {}),
            (
                [_oplog(150, "shop", drop="system.buckets.a")],
                [],
                {"shop.a": [[]]},
            ),
            ([_oplog(150, "admin", drop="pbmLock")], [], {}),
            (
                [
                    _oplog(150, "shop", drop="a"),
                    _rename(155, "b", "a"),
                    _rename(160, "a", "c"),
                ],
                ["shop.c"],
                {"shop.a": [[]], "shop.b": [[]]},
            ),
        ],
        ids=[
            "renamed",
            "swapped",
            "rotated",
            "away-and-back",
            "created-and-renamed",
            "created-and-renamed-over-another",
            "created-before-and-renamed",
            "dropped",
            "renamed-and-dropped",
            "created-and-dropped",
            "database-dropped",
            "created-between-the-start-and-the-first-change",
            "created-within-the-minute-before",
            "created-in-the-first-second",
            "renamed-before-the-first-change",
            "last-second",
            "renamed-and-dropped-in-the-last-second",
            "after",
            "time-series",
            "pbms-own",
            "two-collections-of-one-name",
        ],
    )
    def test_older_collections_are_followed_from_the_first_change(
        self,
        tmp_path: Path,
        entries: list[dict[str, Any]],
        renamed: list[str],
        left: dict[str, list[list[str]]],
    ) -> None:
        """Follow the names of collections that the backup's changes did not create."""
        world = _recorded_world([_OLDEST, *entries, _NEWEST])

        older = run_manifest_query(tmp_path, world)["older_collections"]

        assert (sorted(older["renamed"]), older["left"]) == (sorted(renamed), left)

    @pytest.mark.parametrize(
        ("change", "known"),
        [
            ({}, True),
            ({"oplog": [_OLDEST | {"t": 109}, _NEWEST]}, True),
            ({"oplog": [_OLDEST | {"t": 110}, _NEWEST]}, False),
            ({"oplog_error": "CappedPositionLost"}, False),
            ({"applied": [200]}, False),
            ({"hellos": [{"setName": "rs1", "time": 0}]}, False),
            ({"pbm": {"pbmBackups": []}}, False),
            ({"pbm": {"pbmBackups": [{"name": BACKUP_NAME}]}}, False),
            (
                {
                    "pbm": {
                        "pbmBackups": [
                            {"name": BACKUP_NAME, "replsets": [{"name": "rs0"}]}
                        ]
                    }
                },
                False,
            ),
            (
                {
                    "oplog": [_OLDEST]
                    + [_oplog(150, "shop", drop=f"{n}{'x' * 200}") for n in range(2000)]
                    + [_NEWEST]
                },
                False,
            ),
        ],
        ids=[
            "read",
            "oplog-from-the-second-before",
            "oplog-from-that-second",
            "oplog-lost",
            "behind",
            "another-replica-set",
            "no-record",
            "no-replica-set",
            "no-first-change",
            "too-many-names",
        ],
    )
    def test_older_collections_that_are_not_known_are_not_reported(
        self, tmp_path: Path, change: dict[str, Any], *, known: bool
    ) -> None:
        """Report none of them, not empty ones, when a change could be missing."""
        world = _recorded_world([_OLDEST, _NEWEST]) | change

        document = run_manifest_query(tmp_path, world)

        assert (document["older_collections"] is not None) is known

    @pytest.mark.parametrize(("first_write", "known"), [(39, False), (40, True)])
    def test_changes_that_begin_before_the_read_are_not_known(
        self, tmp_path: Path, first_write: int, *, known: bool
    ) -> None:
        """Report nothing when the backup's changes begin before those that were read."""
        entries = [_OLDEST, _rename(first_write, "a", "b"), _NEWEST]

        document = run_manifest_query(tmp_path, _recorded_world(entries, first_write))

        followed = {"renamed": ["shop.b"], "left": {"shop.a": [[]]}}
        assert document["older_collections"] == (followed if known else None)

    @pytest.mark.parametrize(
        ("first_write", "changed_at", "created"),
        [(90, 95, True), (90, 89, False), (110, 100, True), (110, 99, False)],
        ids=[
            "after-the-first-change",
            "before-both",
            "at-the-start",
            "before-the-start",
        ],
    )
    def test_a_name_is_created_since_the_start_or_the_first_change(
        self, tmp_path: Path, first_write: int, changed_at: int, *, created: bool
    ) -> None:
        """Count from the earlier of the two, as the start is by another clock."""
        entries = [_OLDEST, _rename(changed_at, "a", "b"), _NEWEST]
        world = _recorded_world(entries, first_write) | {
            "databases": {"shop": [{"name": "b", "type": "collection"}]}
        }

        document = run_manifest_query(tmp_path, world)

        assert [entry["created"] for entry in document["namespaces"]] == [created]

    @pytest.mark.parametrize(
        ("records", "selective"),
        [
            ([{"name": BACKUP_NAME}], False),
            ([{"name": BACKUP_NAME, "nss": []}], False),
            ([{"name": BACKUP_NAME, "nss": [""]}], False),
            ([{"name": BACKUP_NAME, "nss": ["*.*"]}], False),
            ([{"name": BACKUP_NAME, "nss": ["shop.*"]}], True),
            ([{"name": BACKUP_NAME, "nss": "shop.*"}], None),
            ([{"name": "another"}], None),
        ],
        ids=["absent", "empty", "blank", "all", "some", "not-a-list", "no-record"],
    )
    def test_pbms_record_says_whether_the_backup_is_selective(
        self, tmp_path: Path, records: list[dict[str, Any]], *, selective: bool | None
    ) -> None:
        """Tell a selection from everything, and neither without the record."""
        world = _recorded_world([_OLDEST, _NEWEST]) | {"pbm": {"pbmBackups": records}}

        assert run_manifest_query(tmp_path, world)["selective"] is selective

    def test_changed_names_that_do_not_fit_are_not_reported(
        self, tmp_path: Path
    ) -> None:
        """Report none of the names when some would have to be left out."""
        created = [_oplog(150, "shop", create=f"{n}{'x' * 200}") for n in range(2000)]
        world = {"databases": {"shop": []}, "oplog": [_OLDEST, *created, _NEWEST]}

        assert run_manifest_query(tmp_path, world)["changed_during"] is None

    @pytest.mark.parametrize(
        ("entry", "counted"),
        [
            (_oplog(100, "shop", drop="x"), 1),
            (_oplog(200, "shop", dropDatabase=1), 1),
            (_oplog(150, "shop", renameCollection="shop.x", to="shop.y"), 1),
            (
                _oplog(
                    150,
                    "admin",
                    applyOps=[{"op": "c", "ns": "shop.$cmd", "o": {"drop": "x"}}],
                ),
                1,
            ),
            (_oplog(150, "shop", createIndexes="x"), 1),
            (_oplog(150, "shop", startIndexBuild="x"), 1),
            (_oplog(150, "shop", commitIndexBuild="x"), 1),
            (_oplog(150, "shop", abortIndexBuild="x"), 1),
            (_oplog(150, "shop", dropIndexes="x"), 1),
            (_oplog(150, "shop", collMod="x"), 1),
            (_oplog(150, "shop", collMod="system.buckets.x"), 1),
            (_document(150, "u", "shop.system.views", "shop.v"), 1),
            (_document(150, "d", "shop.system.views", "shop.v"), 1),
            (_document(150, "i", "shop.system.views", "shop.v"), 0),
            (_document(150, "d", "admin.system.users", "shop.app"), 0),
            (_oplog(150, "admin", createIndexes="pbmLock"), 0),
            (_oplog(150, "admin", renameCollection="admin.pbmA", to="admin.pbmB"), 0),
            (_oplog(150, "admin", createIndexes="system.users"), 0),
            (_oplog(150, "shop", drop="system.views"), 0),
            (_oplog(99, "shop", drop="x"), 0),
            (_oplog(201, "shop", drop="x"), 0),
            (_oplog(150, "shop", create="x"), 0),
            (_oplog(150, "admin", drop="pbmRUsers"), 0),
            (_oplog(150, "config", drop="x"), 0),
        ],
    )
    def test_changes_within_the_backup_count(
        self, tmp_path: Path, entry: dict[str, Any], counted: int
    ) -> None:
        """Count from the start to the last write, creations and PBM's own aside."""
        world = {"databases": {"shop": []}, "oplog": [_OLDEST, entry, _NEWEST]}

        assert run_manifest_query(tmp_path, world)["ddl_count"] == counted

    @pytest.mark.parametrize(
        ("entry", "structure", "accounts"),
        [
            (_oplog(300, "shop", create="x"), 1, 0),
            (_oplog(200, "shop", createIndexes="x"), 1, 0),
            (_oplog(199, "shop", createIndexes="x"), 0, 0),
            (_oplog(300, "shop", startIndexBuild="x"), 1, 0),
            (_oplog(300, "shop", renameCollection="shop.x", to="shop.y"), 1, 0),
            (_oplog(300, "shop", dropDatabase=1), 1, 0),
            (_oplog(300, "shop", create="system.js"), 1, 0),
            (_oplog(300, "shop", create="system.views"), 0, 0),
            (_oplog(300, "shop", dbCheck="shop.x"), 0, 0),
            (_oplog(300, "admin", create="settings"), 1, 0),
            (_oplog(300, "admin", create="system.users"), 0, 0),
            (_oplog(300, "admin", create="system.js"), 0, 0),
            (_oplog(300, "admin", createIndexes="pbmLock"), 0, 0),
            (_oplog(300, "config", createIndexes="transactions"), 0, 0),
            (_document(300, "i", "shop.system.views", "shop.v"), 1, 0),
            (_document(300, "u", "shop.system.views", "shop.v"), 1, 0),
            (_document(300, "i", "shop.orders", "shop.v"), 0, 0),
            (_document(300, "i", "admin.system.users", "shop.app"), 0, 1),
            (_document(300, "u", "admin.system.users", "shop.app"), 0, 1),
            (_document(300, "d", "admin.system.roles", "shop.reader"), 0, 1),
            (_document(200, "d", "admin.system.roles", "shop.reader"), 0, 1),
            (_document(199, "d", "admin.system.roles", "shop.reader"), 0, 0),
            (_document(300, "u", "admin.system.users", "admin.om_pbm"), 0, 0),
            (_document(300, "i", "admin.system.roles", "admin.pbmAnyAction"), 0, 0),
            (_document(300, "i", "admin.system.users", "admin.pbmAnyAction"), 0, 1),
            (_document(300, "i", "shop.system.users", "shop.app"), 0, 0),
        ],
    )
    @pytest.mark.parametrize("in_transaction", [False, True], ids=["alone", "together"])
    def test_changes_after_the_backup_are_counted(
        self,
        tmp_path: Path,
        entry: dict[str, Any],
        structure: int,
        accounts: int,
        *,
        in_transaction: bool,
    ) -> None:
        """Count from the last write's second on, alone and in a transaction."""
        if in_transaction:
            other = _document(0, "i", "shop.orders", "an-order")
            entry = _oplog(entry["t"], "admin", applyOps=[other, entry])
        world = {"databases": {"shop": []}, "oplog": [_OLDEST, entry, _NEWEST]}

        document = run_manifest_query(tmp_path, world)

        assert document["structure_changes_after"] == structure
        assert document["account_changes_after"] == accounts

    @pytest.mark.parametrize(
        ("oldest", "counted"), [(150, 0), (199, 0), (200, None), (300, None)]
    )
    def test_changes_after_the_backup_are_unknown_without_its_last_write(
        self, tmp_path: Path, oldest: int, counted: int | None
    ) -> None:
        """Count them once the oplog reaches back to before the last write."""
        oplog = [_OLDEST | {"t": oldest}, _NEWEST]
        world = {"databases": {"shop": []}, "oplog": oplog}

        document = run_manifest_query(tmp_path, world)

        assert document["structure_changes_after"] == counted
        assert document["account_changes_after"] == counted

    @pytest.mark.parametrize(
        ("applied", "caught_up"),
        [
            ([201], True),
            ([199], False),
            ([200], False),
            ([150, 199, 200, 201], True),
            ([*[200] * _LAG_WAIT_S, 201], True),
            ([*[200] * (_LAG_WAIT_S + 1), 201], False),
        ],
        ids=["in-time", "behind", "idle", "catches-up", "at-the-end", "too-late"],
    )
    def test_a_member_behind_the_backup_is_waited_for_and_then_unknown(
        self, tmp_path: Path, applied: list[int], *, caught_up: bool
    ) -> None:
        """Report no count, never zero, from a member not past the last write's second."""
        world = {
            "databases": {"shop": [{"name": "orders", "type": "collection"}]},
            "oplog": [_OLDEST, _NEWEST],
            "applied": applied,
        }

        document = run_manifest_query(tmp_path, world)

        counted = 0 if caught_up else None
        assert document["structure_changes_after"] == counted
        assert document["account_changes_after"] == counted
        assert document["oplog_complete"] is caught_up
        assert [entry["ns"] for entry in document["namespaces"]] == ["shop.orders"]

    @pytest.mark.parametrize(("oldest", "complete"), [(99, True), (100, False)])
    def test_an_oplog_that_starts_too_late_is_incomplete(
        self, tmp_path: Path, oldest: int, *, complete: bool
    ) -> None:
        """Say whether the oplog reaches back to before the backup's start."""
        oplog = [_OLDEST | {"t": oldest}, _NEWEST]
        world = {"databases": {"shop": []}, "oplog": oplog}

        assert run_manifest_query(tmp_path, world)["oplog_complete"] is complete

    @pytest.mark.parametrize("error", ["MaxTimeMSExpired", "CappedPositionLost"])
    def test_an_oplog_not_read_in_time_is_incomplete(
        self, tmp_path: Path, error: str
    ) -> None:
        """Write the manifest with the oplog unknown when its one read is cut short."""
        world = {
            "databases": {"shop": [{"name": "orders", "type": "collection"}]},
            "oplog": [_OLDEST, _NEWEST],
            "oplog_error": error,
        }

        document = run_manifest_query(tmp_path, world)

        assert document["oplog_complete"] is False
        assert document["structure_changes_after"] is None
        assert document["account_changes_after"] is None
        assert [entry["ns"] for entry in document["namespaces"]] == ["shop.orders"]

    def test_any_other_oplog_error_fails_the_query(self, tmp_path: Path) -> None:
        """Write no manifest when the oplog cannot be read at all."""
        world = {
            "databases": {"shop": []},
            "oplog": [_OLDEST, _NEWEST],
            "oplog_error": "Unauthorized",
        }

        with pytest.raises(subprocess.CalledProcessError):
            run_manifest_query(tmp_path, world)

    def test_a_list_of_names_over_the_cap_is_cut_and_counted(
        self, tmp_path: Path
    ) -> None:
        """Leave names out past the cap, count them all and stay below the output's."""
        name = "n" * 60_000
        count = 2 * MANIFEST_MAX // len(name)
        world = {
            "databases": {
                "shop": [
                    {
                        "name": f"{name}{number}",
                        "type": "collection",
                        "indexes": [{"name": "_id_", "key": {"_id": 1}}],
                    }
                    for number in range(count)
                ]
            },
            "oplog": [_OLDEST],
        }

        document = run_manifest_query(tmp_path, world)

        assert 0 < len(document["namespaces"]) < count
        assert (document["namespace_count"], document["index_count"]) == (count, count)
        assert document["truncated"] is True
        assert (tmp_path / "written.json").stat().st_size < _OUTPUT_MAX

    def test_a_manifest_over_the_cap_keeps_names_and_counts(
        self, tmp_path: Path
    ) -> None:
        """Drop every option and index once they are too large together."""
        field = "x" * 60_000
        count = MANIFEST_MAX // len(field) + 1
        world = {
            "databases": {
                "shop": [
                    {
                        "name": f"c{number}",
                        "type": "collection",
                        "indexes": [{"name": "by_field", "key": {field: 1}}],
                    }
                    for number in range(count)
                ]
            },
            "oplog": [_OLDEST],
        }

        document = run_manifest_query(tmp_path, world)

        assert document["truncated"] is True
        assert len(document["namespaces"]) == count
        assert all(
            (entry["options"], entry["indexes"], entry["index_count"]) == (None, [], 1)
            for entry in document["namespaces"]
        )

    def test_users_and_roles_are_recorded_by_name(self, tmp_path: Path) -> None:
        """Name every user and role but PBM's own, and nothing else of them."""
        world = {
            "databases": {"shop": []},
            "oplog": [_OLDEST],
            "users": ["shop.app.ro", "admin.om_pbm", "admin.pmm", "shop.om_pbm"],
            "roles": ["shop.reader", "admin.pbmAnyAction"],
        }

        document = run_manifest_query(tmp_path, world)

        assert document["users"] == ["admin.pmm", "shop.app.ro", "shop.om_pbm"]
        assert document["roles"] == ["shop.reader"]
        assert "a-secret" not in json.dumps(document)

    @pytest.mark.parametrize(
        "users",
        [["shop." + "u" * 600], [f"shop.{n:0400}" for n in range(_NAMES_MAX // 400)]],
        ids=["name-too-long", "too-many"],
    )
    def test_users_that_do_not_all_fit_are_not_recorded(
        self, tmp_path: Path, users: list[str]
    ) -> None:
        """Record no users rather than a part a reader would take for all of them."""
        world = {"databases": {}, "oplog": [_OLDEST], "users": ["a.b", *users]}

        document = run_manifest_query(tmp_path, world)

        assert document["users"] is None
        assert document["roles"] == []


#: A primary's answer to ``hello``, at a time by its clock.
_PRIMARY: dict[str, Any] = {
    "setName": "rs0",
    "me": "node-1:27017",
    "primary": "node-1:27017",
    "isWritablePrimary": True,
    "electionId": "e1",
    "time": 100,
}


def cluster(**change: Any) -> dict[str, Any]:
    """Return a made-up replica set.

    :param change: What to replace.
    :return: The set, with nothing but a primary unless replaced.
    """
    return {
        "databases": {},
        "oplog": [_OLDEST],
        "operations": [],
        "members": [{"host": "node-1:27017", "state": 1, "health": 1}],
        "hellos": [_PRIMARY, _PRIMARY | {"time": 107}],
    } | change


def connection(app: str | None, user: str | None, **change: Any) -> dict[str, Any]:
    """Return one connection as ``$currentOp`` lists it.

    :param app: The application's name.
    :param user: The user as ``<database>.<name>``, or ``None`` when nobody logged in.
    :param change: Fields to replace.
    :return: The entry, with a command no reader may show.
    """
    entry: dict[str, Any] = {
        "type": "op",
        "client": "10.0.0.1:4000",
        "active": False,
        "command": {"find": "orders", "filter": {"name": "a-literal"}},
        "clientMetadata": {"driver": {"name": "a-literal"}},
    }
    if app is not None:
        entry["appName"] = app
    if user is not None:
        database, _, name = user.partition(".")
        entry["effectiveUsers"] = [{"user": name, "db": database}]
    return entry | change


def silent_connection() -> dict[str, Any]:
    """Return a connection that told the server nothing of itself yet.

    :return: The entry.
    """
    entry = connection(None, None)
    del entry["clientMetadata"]
    return entry


#: A server's security options, with whether it then enforces authentication.
SECURITY_OPTIONS = {
    "none": ({}, False),
    "empty": ({"security": {}}, False),
    "authorization": ({"security": {"authorization": "enabled"}}, True),
    "disabled": ({"security": {"authorization": "disabled"}}, False),
    "key-file": ({"security": {"keyFile": "/a-literal"}}, True),
    "disabled-with-key-file": (
        {"security": {"authorization": "disabled", "keyFile": "/a-literal"}},
        True,
    ),
    "x509": ({"security": {"clusterAuthMode": "x509"}}, True),
    "transition": (
        {"security": {"keyFile": "/a-literal", "transitionToAuth": True}},
        False,
    ),
    "authorization-in-transition": (
        {
            "security": {
                "authorization": "enabled",
                "keyFile": "/a-literal",
                "transitionToAuth": True,
            }
        },
        False,
    ),
    "x509-in-transition": (
        {"security": {"clusterAuthMode": "x509", "transitionToAuth": True}},
        False,
    ),
}
#: A server that enforces no authentication, and those that do not say whether they do.
NOT_KNOWN_TO_ENFORCE = {
    "off": {"options": {"parsed": {}}},
    "refused": {"options_error": 13},
    "no-options": {"options": {}},
}


def run_inventory_query(tmp_path: Path, world: Mapping[str, Any]) -> dict[str, Any]:
    """Run the inventory's query against a made-up replica set.

    :param tmp_path: The test's temporary directory.
    :param world: The replica set.
    :return: The document the query wrote, which the step's reader accepts.
    """
    line = run_query(tmp_path, _INVENTORY_QUERY, world)
    LiveInventoryDocument.model_validate_json(line)
    return json.loads(line)


class TestInventoryQuery:
    """Run the inventory's query against made-up replica sets."""

    def test_it_lists_the_namespaces_a_manifest_lists(self, tmp_path: Path) -> None:
        """Read the same namespaces, with the same facts, as the manifest's query."""
        world = cluster(
            databases={
                "admin": [
                    {"name": "pbmBackups", "type": "collection"},
                    {"name": "mine", "type": "collection"},
                ],
                "shop": [
                    {
                        "name": "orders",
                        "type": "collection",
                        "options": {"capped": True, "validator": {"a": "a-literal"}},
                        "indexes": [{"name": "_id_", "key": {"_id": 1}}],
                    },
                    {"name": "big", "type": "view"},
                    {"name": "system.views", "type": "collection"},
                ],
            }
        )

        document = run_inventory_query(tmp_path, world)

        manifest = run_manifest_query(tmp_path, world)
        assert [entry["ns"] for entry in document["namespaces"]] == [
            "admin.mine",
            "shop.orders",
            "shop.big",
        ]
        assert document["namespaces"] == manifest["namespaces"]
        assert (document["namespace_count"], document["index_count"]) == (3, 1)
        assert "a-literal" not in json.dumps(document)

    def test_every_database_but_the_servers_own_is_listed(self, tmp_path: Path) -> None:
        """List a database without namespaces too, sorted, with its size."""
        world = cluster(
            databases={
                name: [] for name in ("z\n$(id)", "local", "admin", "config", "a")
            }
        )

        document = run_inventory_query(tmp_path, world)

        assert document["databases"] == [
            {"name": "a", "size": 4096},
            {"name": "z\n$(id)", "size": 4096},
        ]
        assert document["database_count"] == len(document["databases"])
        assert document["databases_truncated"] is False

    def test_the_reading_names_its_primary_and_time(self, tmp_path: Path) -> None:
        """Carry the member read, its clock on both ends and its versions."""
        document = run_inventory_query(tmp_path, cluster())

        assert (document["member"], document["replica_set"]) == ("node-1:27017", "rs0")
        assert (document["read_started_at"], document["read_ended_at"]) == (100, 107)
        assert (document["mongodb_version"], document["fcv"]) == ("7.0.50-26", "7.0")
        assert document["fcv_target"] is None

    @pytest.mark.parametrize(
        "world",
        [
            cluster(
                unreachable=["readPreference=primary"],
                hellos=[{"setName": "rs0", "time": 100}],
            ),
            cluster(hellos=[_PRIMARY, _PRIMARY | {"electionId": "e2"}]),
            cluster(hellos=[_PRIMARY, _PRIMARY | {"me": "node-2:27017"}]),
            cluster(hellos=[_PRIMARY, _PRIMARY | {"isWritablePrimary": False}]),
        ],
        ids=["none", "elected-again", "other-member", "stepped-down"],
    )
    def test_no_primary_to_the_end_writes_no_inventory(
        self, tmp_path: Path, world: dict[str, Any]
    ) -> None:
        """Write the one word when no primary is known, or it did not stay."""
        assert run_query(tmp_path, _INVENTORY_QUERY, world) == "no_primary\n"

    @pytest.mark.parametrize(
        "world",
        [
            cluster(unreachable=["readPreference=primary"]),
            cluster(unreachable=["directConnection"]),
        ],
        ids=["primary-unreachable", "member-unreachable"],
    )
    def test_a_cluster_it_cannot_reach_fails_the_query(
        self, tmp_path: Path, world: dict[str, Any]
    ) -> None:
        """Fail when a primary is known and does not answer, or no member does."""
        with pytest.raises(subprocess.CalledProcessError):
            run_query(tmp_path, _INVENTORY_QUERY, world)

    def test_clients_are_counted_by_application_and_user(self, tmp_path: Path) -> None:
        """Count idle and active connections, the most first, and show no command."""
        world = cluster(
            operations=[
                connection(None, None),
                connection("orders", "shop.app", active=True),
                connection("orders", "shop.app"),
                connection("orders", "shop.app"),
                connection("orders", None, active=True),
                connection("orders", None, active=True),
                connection("cron", "shop.app", type="idleSession"),
                {"type": "op", "active": True, "desc": "TTLMonitor"},
            ]
        )

        document = run_inventory_query(tmp_path, world)

        assert [tuple(client.values()) for client in document["clients"]] == [
            ("orders", "shop.app", 3, 1, False),
            ("orders", None, 2, 2, False),
            (None, None, 1, 0, False),
        ]
        assert document["client_connections"] == sum((3, 2, 1))
        assert "a-literal" not in json.dumps(document)
        fields = (
            "{$project: {appName: 1, active: 1, silent: silent,\n"
            '      user: {$first: "$effectiveUsers"}}}'
        )
        assert _INVENTORY_QUERY.count("$project") == _INVENTORY_QUERY.count(fields) == 1

    def test_the_clusters_own_and_pmms_connections_are_no_clients(
        self, tmp_path: Path
    ) -> None:
        """Leave out members, PBM, monitoring and the step, but no impostor of PBM."""
        world = cluster(
            operations=[
                connection("shell", "shop.__system"),
                connection("NetworkInterfaceTL", "local.__system"),
                connection("pbm-agent", "admin.om_pbm"),
                connection("mongodump", "admin.om_pbm"),
                connection("pbm-agent", None),
                connection("pmm-cluster-inventory", None),
                connection("mongodb_exporter", "admin.pmm"),
                connection("QAN-mongodb-profiler-/agent/1", "admin.pmm"),
                connection("rta-mongodb-1", None),
                connection("mongodb_exporter", "shop.pmm"),
                connection("mongosh", "admin.pmm"),
                connection("pbm-agent", "shop.app"),
                connection("pmm-cluster-inventory", "shop.om_pbm"),
                connection("mongorestore", None),
                connection("sdk", None),
                connection("sdk", "admin.om_pbm"),
                connection("sdk", "shop.app"),
                connection("sdk-orders", None),
            ]
        )

        document = run_inventory_query(tmp_path, world)

        listed = [
            ("mongodb_exporter", "shop.pmm"),
            ("mongorestore", None),
            ("mongosh", "admin.pmm"),
            ("pbm-agent", "shop.app"),
            ("pmm-cluster-inventory", "shop.om_pbm"),
            ("sdk", "shop.app"),
            ("sdk-orders", None),
            ("shell", "shop.__system"),
        ]
        assert [
            (client["application"], client["user"]) for client in document["clients"]
        ] == listed
        assert document["client_connections"] == len(listed)
        members = 1
        assert document["connections_left_out"] == (
            len(world["operations"]) - len(listed) - members
        )

    def test_a_client_that_did_not_log_in_is_listed(self, tmp_path: Path) -> None:
        """List a connection that only watches, and those without a name as one."""
        operations = [
            connection("orders", None, active=True),
            connection(None, None),
            silent_connection(),
        ]

        document = run_inventory_query(tmp_path, cluster(operations=operations))

        assert [
            (client["application"], client["user"], client["connections"])
            for client in document["clients"]
        ] == [(None, None, 2), ("orders", None, 1)]
        assert document["connections_left_out"] == 0

    @pytest.mark.parametrize(
        "change", list(NOT_KNOWN_TO_ENFORCE.values()), ids=list(NOT_KNOWN_TO_ENFORCE)
    )
    def test_a_client_that_may_write_without_a_login_is_listed(
        self, tmp_path: Path, change: dict[str, Any]
    ) -> None:
        """List the name of PBM's command unless authentication is enforced."""
        operations = [
            connection("sdk", None),
            connection("sdk", "admin.om_pbm"),
            connection("pbm-agent", None),
        ]
        world = cluster(operations=operations) | change

        document = run_inventory_query(tmp_path, world)

        assert [
            (client["application"], client["user"]) for client in document["clients"]
        ] == [("sdk", None)]
        assert document["connections_left_out"] == len(operations) - 1

    def test_a_client_name_that_is_not_utf8_hides_no_client(
        self, tmp_path: Path
    ) -> None:
        """Read the clients though the driver refuses one's name by default."""
        world = cluster(operations=[connection("a\ufffdb", None)], name_not_utf8=True)

        (client,) = run_inventory_query(tmp_path, world)["clients"]

        assert client["application"] == "a\ufffdb"

    def test_clients_that_cannot_be_read_are_unknown(self, tmp_path: Path) -> None:
        """Write the rest of the inventory, and no empty list of clients."""
        world = cluster(databases={"shop": []}, clients_hang=True)

        document = run_inventory_query(tmp_path, world)

        assert document["database_count"] == 1
        assert document["clients"] is None
        assert document["client_connections"] is None
        assert document["connections_left_out"] is None
        assert document["clients_truncated"] is False

    @pytest.mark.parametrize(
        ("later", "changed"),
        [
            ([{"name": "b", "type": "collection", "info": {"uuid": "1"}}], 2),
            ([], 1),
            ([{"name": "a", "type": "collection", "info": {"uuid": "2"}}], 2),
            ([{"name": "a", "type": "collection", "info": {"uuid": "1"}}], 0),
        ],
        ids=["renamed", "dropped", "dropped-and-created", "unchanged"],
    )
    def test_a_namespace_changed_during_the_read_is_counted(
        self, tmp_path: Path, later: list[dict[str, Any]], changed: int
    ) -> None:
        """Count what a second listing has or lacks, but no collection of PBM's."""
        first = {"name": "a", "type": "collection", "info": {"uuid": "1"}}
        world = cluster(
            databases={"shop": [first], "admin": []},
            later={
                "shop": later,
                "admin": [{"name": "pbmLock", "type": "collection"}],
            },
        )

        assert run_inventory_query(tmp_path, world)["changed_during_read"] == changed

    def test_a_collection_renamed_before_its_indexes_are_read_is_counted(
        self, tmp_path: Path
    ) -> None:
        """Count one the list of namespaces holds under neither name."""
        world = cluster(
            databases={"shop": [{"name": "a", "type": "collection", "gone": True}]},
            later={"shop": [{"name": "b", "type": "collection"}]},
        )

        document = run_inventory_query(tmp_path, world)

        assert document["namespaces"] == []
        assert document["changed_during_read"] == len(("a", "b"))

    @pytest.mark.parametrize(
        ("later", "changed"),
        [([], 1), ([{"name": "a", "type": "timeseries"}], 2)],
        ids=["dropped", "dropped-and-created"],
    )
    def test_a_time_series_dropped_before_its_indexes_are_read_is_counted(
        self, tmp_path: Path, later: list[dict[str, Any]], changed: int
    ) -> None:
        """Count one left out though both listings hold it with no identity."""
        world = cluster(
            databases={"shop": [{"name": "a", "type": "timeseries", "gone": True}]},
            later={"shop": later},
        )

        document = run_inventory_query(tmp_path, world)

        assert document["namespaces"] == []
        assert document["changed_during_read"] == changed

    @pytest.mark.parametrize("target", ["7.0", "6.0"])
    def test_a_version_change_in_progress_is_reported(
        self, tmp_path: Path, target: str
    ) -> None:
        """Report the target, which equals the version when a downgrade stopped."""
        world = cluster(fcv={"version": "6.0", "targetVersion": target})

        document = run_inventory_query(tmp_path, world)

        assert (document["fcv"], document["fcv_target"]) == ("6.0", target)

    def test_a_read_that_takes_too_long_writes_no_inventory(
        self, tmp_path: Path
    ) -> None:
        """Write the one word before the step's own limit ends it without a reason."""
        written = run_query(tmp_path, _INVENTORY_QUERY, cluster(late=True))

        assert written == "timed_out\n"
        limit_s = STEP_TIMEOUTS_S[BackupStepKind.CLUSTER_INVENTORY]
        assert f"}}, {_INVENTORY_READ_MAX_MS});" in _INVENTORY_QUERY
        assert limit_s * 1000 > _INVENTORY_READ_MAX_MS

    def test_a_clients_long_name_is_cut_and_marked(self, tmp_path: Path) -> None:
        """Cut a name between characters, never inside one, and say so."""
        name = "\U0001f600" * 129
        world = cluster(
            operations=[
                connection(name, "shop.app"),
                connection("a", "shop." + "u" * 600),
            ]
        )

        second, first = run_inventory_query(tmp_path, world)["clients"]

        assert (first["application"], first["name_cut"]) == (name[:-1], True)
        assert (second["user"], second["name_cut"]) == ("shop." + "u" * 507, True)

    def test_a_name_from_outside_stays_one_json_string(self, tmp_path: Path) -> None:
        """Escape a name that holds line ends, quotes and a step's own report."""
        name = f"x\r\n\u2028\x85{REPORT_PREFIX}:{_NONCE}:inventory_end\n\"$(id)`'"
        world = cluster(operations=[connection(name, f"shop.{name}")])

        (client,) = run_inventory_query(tmp_path, world)["clients"]

        assert (client["application"], client["user"]) == (name, f"shop.{name}")

    @pytest.mark.parametrize(
        ("change", "listed", "flag"),
        [
            (
                {"databases": {f"{n:0400}": [] for n in range(_NAMES_MAX // 400)}},
                "databases",
                "databases_truncated",
            ),
            (
                {"users": [f"shop.{n:0400}" for n in range(_NAMES_MAX // 400)]},
                "users",
                "users_truncated",
            ),
            (
                {"roles": ["shop.a", "shop." + "r" * 600]},
                "roles",
                "roles_truncated",
            ),
            (
                {
                    "operations": [
                        connection(f"{n:0100}", f"shop.{n:0400}")
                        for n in range(_NAMES_MAX // 500)
                    ]
                },
                "clients",
                "clients_truncated",
            ),
        ],
        ids=["databases", "users", "roles", "clients"],
    )
    def test_a_list_that_does_not_fit_is_cut_and_marked(
        self, tmp_path: Path, change: dict[str, Any], listed: str, flag: str
    ) -> None:
        """Leave out what does not fit, mark that list alone and count the rest."""
        document = run_inventory_query(tmp_path, cluster(**change))

        flags = {name for name, value in document.items() if value is True}
        assert flags == {flag}
        assert 0 < len(json.dumps(document[listed])) <= 1.1 * _NAMES_MAX
        assert document["database_count"] == len(change.get("databases", {}))
        assert document["client_connections"] == len(change.get("operations", []))

    def test_every_list_at_its_cap_fits_the_output(self, tmp_path: Path) -> None:
        """Stay below what the step prints when every list is cut."""
        many = range(_NAMES_MAX // 300)
        indexed = MANIFEST_MAX // 64_000
        field = "x" * 60_000
        indexes = [{"name": "by_field", "key": {field: 1}}]
        databases: dict[str, Any] = {f"{n:0300}": [] for n in many}
        databases["shop"] = [
            {
                "name": f"{n:0400}",
                "type": "collection",
                "indexes": indexes[: n < indexed],
            }
            for n in range(2 * MANIFEST_MAX // 400)
        ]
        world = cluster(
            databases=databases,
            users=[f"shop.{n:0300}" for n in many],
            roles=[f"shop.{n:0300}" for n in many],
            operations=[connection(f"{n:0100}", f"shop.{n:0300}") for n in many],
        )

        document = run_inventory_query(tmp_path, world)

        flags = {name for name, value in document.items() if value is True}
        assert flags == {
            "databases_truncated",
            "namespaces_truncated",
            "truncated",
            "users_truncated",
            "roles_truncated",
            "clients_truncated",
        }
        assert document["namespace_count"] == len(databases["shop"])
        assert (tmp_path / "written.json").stat().st_size < _OUTPUT_MAX

    def test_a_member_that_is_down_is_still_known_as_an_arbiter(
        self, tmp_path: Path
    ) -> None:
        """Name each member's state, and an arbiter from the configuration."""
        world = cluster(
            members=[
                {"host": "node-1:27017", "state": 1, "health": 1},
                {"host": "node-2:27017", "state": 8, "health": 0, "arbiterOnly": True},
                {"host": "node-3:27017", "state": 42, "health": 1},
            ]
        )

        members = run_inventory_query(tmp_path, world)["members"]

        assert [tuple(member.values()) for member in members] == [
            ("node-1:27017", "PRIMARY", False, True),
            ("node-2:27017", "DOWN", True, False),
            ("node-3:27017", "UNKNOWN", False, True),
        ]

    @pytest.mark.parametrize(
        ("entries", "newest"),
        [
            ([], None),
            ([{"t": 50, "op": "i", "ns": "shop.orders", "o": {}}], 50),
            ([_oplog(50, "shop", drop="orders")], 50),
            ([{"t": 50, "op": "u", "ns": "admin.system.users", "o": {}}], 50),
            (
                [_oplog(50, "admin", applyOps=[{"op": "i", "ns": "shop.orders"}])],
                50,
            ),
            ([{"t": 50, "op": "u", "ns": "admin.pbmAgents", "o": {}}], None),
            ([_oplog(50, "admin", drop="pbmRUsers")], None),
            ([_oplog(50, "admin", create="mine")], 50),
            ([_oplog(50, "admin", drop="mine")], 50),
            ([_oplog(50, "admin", createIndexes="mine")], 50),
            ([_oplog(50, "admin", renameCollection="admin.a", to="admin.b")], 50),
            (
                [
                    _oplog(
                        50,
                        "admin",
                        applyOps=[
                            {"op": "c", "ns": "admin.$cmd", "o": {"create": "mine"}}
                        ],
                    )
                ],
                50,
            ),
            ([_oplog(50, "admin", create="system.keys")], None),
            (
                [_oplog(50, "admin", renameCollection="admin.pbmA", to="admin.pbmB")],
                None,
            ),
            ([{"t": 50, "op": "u", "ns": "config.transactions", "o": {}}], None),
            ([_oplog(50, "admin", applyOps=[{"op": "u", "ns": "config.x"}])], None),
        ],
        ids=[
            "none",
            "insert",
            "drop",
            "user",
            "transaction",
            "pbm",
            "pbm-drop",
            "admin-create",
            "admin-drop",
            "admin-index",
            "admin-rename",
            "admin-transaction",
            "server-create",
            "pbm-rename",
            "server",
            "server-batch",
        ],
    )
    def test_the_newest_write_is_not_pbms_or_the_servers(
        self, tmp_path: Path, entries: list[dict[str, Any]], newest: int | None
    ) -> None:
        """Pass over what PBM and the server write by themselves."""
        older = {"t": 40, "op": "i", "ns": "shop.orders", "o": {}}
        oplog = [_OLDEST, *([older] if newest else []), *entries]

        document = run_inventory_query(tmp_path, cluster(oplog=oplog))

        assert document["last_write"] == newest

    def test_a_newest_write_not_found_in_time_is_unknown(self, tmp_path: Path) -> None:
        """Write the inventory without the time when the oplog read is cut short."""
        entry = {"t": 50, "op": "i", "ns": "shop.orders", "o": {}}
        world = cluster(oplog=[entry], oplog_error="MaxTimeMSExpired")

        assert run_inventory_query(tmp_path, world)["last_write"] is None


def start_record(tmp_path: Path) -> Path:
    """Return the file that records that the test's dispatch sent a restore.

    :param tmp_path: The test's temporary directory.
    :return: The file, which may not exist.
    """
    return tmp_path / "root" / STARTS_DIR.relative_to("/") / _NONCE


def run_restore_step(
    tmp_path: Path, body: str, *, secret: SecretStr | None = None, **stub: str
) -> StepRun:
    """Run one restore step on a member whose agent runs and stored its string.

    :param tmp_path: The test's temporary directory.
    :param body: The step's body.
    :param secret: The secret the runner hands the script, if any.
    :param stub: ``STUB_*`` variables steering the stubs.
    :return: What the run left behind.
    """
    store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
    agent = tmp_path / "root/proc/4242"
    agent.mkdir(parents=True, exist_ok=True)
    (agent / "comm").write_text("pbm-agent\n", encoding="utf-8")
    (agent / "stat").write_text(
        f"4242 (pbm-agent) S {'0 ' * 18}500\n", encoding="utf-8"
    )
    return run_step(tmp_path, body, secret=secret, **stub)


def add_process(
    tmp_path: Path, pid: int, comm: str, state: str, *, uids: str = "998 998"
) -> None:
    """Put another process beside the agent's.

    :param tmp_path: The test's temporary directory.
    :param pid: Its id.
    :param comm: Its name.
    :param state: Its state as ``status`` spells it.
    :param uids: The user that started it and the one it acts as.
    """
    process = tmp_path / "root/proc" / str(pid)
    process.mkdir(parents=True)
    (process / "comm").write_text(f"{comm}\n", encoding="utf-8")
    (process / "status").write_text(
        f"Name:\t{comm}\nState:\t{state}\nUid:\t{uids}\n", encoding="utf-8"
    )


def _signals(run: StepRun) -> list[str]:
    """Return how a run changed pbm-agent's unit.

    :param run: The run.
    :return: The ``systemctl`` commands that change it, in order.
    """
    return [
        line
        for line in run.argv.splitlines()
        if line.startswith(("systemctl kill", "systemctl start", "systemctl restart"))
    ]


#: The words on which a restore step stops, each with the queries that write it.
_STOP_WORDS = (
    (BackupStepKind.PBM_RESTORE_START, HostStepReason.NOT_PRIMARY),
    (BackupStepKind.PBM_RESTORE_START, HostStepReason.AGENT_NOT_READY),
    (BackupStepKind.PBM_RESTORE_START, HostStepReason.RESTORE_WAITING),
    (BackupStepKind.PBM_RESTORE_START, HostStepReason.LOGIN_FAILED),
    (BackupStepKind.RESTORE_STATE, HostStepReason.NO_PRIMARY),
    (BackupStepKind.PBM_RESTORE_WITHDRAW, HostStepReason.RESTORE_STARTED),
    (BackupStepKind.PBM_RESTORE_WITHDRAW, HostStepReason.WITHDRAW_UNSUPPORTED),
    (BackupStepKind.PBM_RESTORE_WITHDRAW, HostStepReason.WITHDRAW_FAILED),
    (BackupStepKind.PBM_AGENT_RESTART, HostStepReason.PBM_BUSY_ELSEWHERE),
    (BackupStepKind.PBM_AGENT_RESTART, HostStepReason.RESTORE_WAITING),
    (BackupStepKind.PBM_AGENT_RESTART, HostStepReason.NO_PRIMARY),
    (BackupStepKind.WRITE_BLOCK, HostStepReason.WRITE_BLOCK_UNAVAILABLE),
    (BackupStepKind.WRITE_BLOCK, HostStepReason.WRITE_BLOCK_FAILED),
    (BackupStepKind.USERS_UPSERT, HostStepReason.USERS_NOT_RESTORED),
    (BackupStepKind.USERS_UPSERT, HostStepReason.NO_CONNECTION),
    (BackupStepKind.USER_LOGIN, HostStepReason.NO_CONNECTION),
)


class TestRestoreStepsRun:
    """Run each restore step for real against stubbed host commands."""

    @staticmethod
    def _start(tmp_path: Path, **stub: str) -> StepRun:
        """Run the start step against an agent that takes the restore.

        :param tmp_path: The test's temporary directory.
        :param stub: ``STUB_*`` variables steering the stubs.
        :return: What the run left behind.
        """
        answer = f'{{"name":"{RESTORE_NAME}","snapshot":"{BACKUP_NAME}"}}'
        return run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.PBM_RESTORE_START],
            **{"STUB_MONGOSH_WRITES": "ready", "STUB_ANSWER": answer} | stub,
        )

    @staticmethod
    def _run_again(run: StepRun, *, wait: bool = True) -> subprocess.Popen[str]:
        """Run the script of an earlier run once more.

        :param run: The earlier run.
        :param wait: Whether to return only when it ended.
        :return: The process, whose stdout is to be read.
        """
        directory = run.script.parent
        script = directory / f"again-{len(list(directory.glob('again-*')))}.sh"
        script.write_text(run.rendered, encoding="utf-8")
        process = subprocess.Popen(
            ["bash", str(script)],
            env={"PATH": f"{directory / 'bin'}:/usr/bin:/bin", "HOME": str(directory)},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            text=True,
        )
        if wait:
            process.wait(timeout=_TIMEOUT_S)
        return process

    @staticmethod
    def _sent(tmp_path: Path) -> int:
        """Return how many restores all runs of a test sent.

        :param tmp_path: The test's temporary directory.
        :return: The count.
        """
        argv = (tmp_path / "log/argv").read_text(encoding="utf-8")
        return argv.count("pbm restore ")

    @pytest.mark.parametrize(("step_kind", "reason"), _STOP_WORDS)
    def test_a_word_in_place_of_a_document_stops_the_step(
        self, tmp_path: Path, step_kind: BackupStepKind, reason: HostStepReason
    ) -> None:
        """Report the word's reason, and send, kill and start nothing."""
        body = RESTORE_BODIES[step_kind]

        run = run_restore_step(
            tmp_path, body, secret=step_secret(body), STUB_MONGOSH_WRITES=reason.value
        )

        assert run.returncode == 1
        assert backup_outcome(run, step_kind).reason is reason
        assert _pbm_commands(run) == []
        assert _signals(run) == []

    @pytest.mark.parametrize("step_kind", list(RESTORE_BODIES))
    @pytest.mark.parametrize(
        "stub",
        [{"STUB_MONGOSH_RC": "1"}, {}],
        ids=["mongosh-failed", "nothing-written"],
    )
    def test_a_cluster_that_is_not_read_stops_the_step(
        self, tmp_path: Path, step_kind: BackupStepKind, stub: dict[str, str]
    ) -> None:
        """Do nothing more when the query failed or wrote nothing."""
        body = RESTORE_BODIES[step_kind]

        run = run_restore_step(tmp_path, body, secret=step_secret(body), **stub)

        assert run.returncode == 1
        assert (
            backup_outcome(run, step_kind).reason is HostStepReason.CLUSTER_UNREADABLE
        )
        assert _pbm_commands(run) == []
        assert _signals(run) == []

    def test_a_start_sends_the_restore_once(self, tmp_path: Path) -> None:
        """Run ``pbm restore`` once, with the string in its environment alone."""
        before = int(time.time())

        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.PBM_RESTORE_START],
            STUB_MONGOSH_WRITES="ready",
            STUB_ANSWER=f'{{"name":"{RESTORE_NAME}","snapshot":"{BACKUP_NAME}"}}',
        )

        assert run.returncode == 0
        assert _pbm_commands(run) == [f"pbm restore {BACKUP_NAME} --yes -o json"]
        summary = backup_outcome(run, BackupStepKind.PBM_RESTORE_START).summary
        assert summary == PbmRestoreStartResult(
            kind=BackupStepKind.PBM_RESTORE_START, name=RESTORE_NAME, backup=BACKUP_NAME
        )
        started_at, ended_at = read_command_times(_NONCE, run.stdout)
        assert started_at is not None
        assert ended_at is not None
        assert before <= started_at <= ended_at
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())

    def test_the_same_start_run_again_sends_nothing(self, tmp_path: Path) -> None:
        """Send one restore, and report the time recorded before it was sent."""
        before = int(time.time())
        run = self._start(tmp_path)
        sent_at = int(start_record(tmp_path).read_text(encoding="utf-8"))
        started_at = read_command_times(_NONCE, run.stdout).started_at
        assert started_at is not None
        assert before <= sent_at <= started_at

        again = self._run_again(run)

        assert self._sent(tmp_path) == 1
        stdout = again.communicate()[0]
        assert read_command_times(_NONCE, stdout) == (sent_at, None)
        outcome = read_outcome(BackupStepKind.PBM_RESTORE_START, _NONCE, stdout)
        assert outcome is not None
        assert outcome.reason is HostStepReason.START_UNCONFIRMED
        assert outcome.summary == PbmRestoreStartResult(
            kind=BackupStepKind.PBM_RESTORE_START, name=None, backup=BACKUP_NAME
        )

    def test_two_runs_of_a_start_at_once_send_one_restore(self, tmp_path: Path) -> None:
        """Let one of two runs send, and the other answer that it is not confirmed."""
        run = self._start(tmp_path)
        start_record(tmp_path).unlink()

        both = [self._run_again(run, wait=False) for _ in range(2)]
        outcomes = [
            read_outcome(BackupStepKind.PBM_RESTORE_START, _NONCE, ran.communicate()[0])
            for ran in both
        ]

        assert self._sent(tmp_path) == len(both), "one of the first run, one of these"
        assert sorted(str(outcome and outcome.reason) for outcome in outcomes) == [
            "None",
            "start_unconfirmed",
        ]

    @pytest.mark.parametrize("clock", ["", str(SEND_BEFORE)], ids=["early", "late"])
    @pytest.mark.parametrize("answer", ["not_primary", "restore_waiting", "ready"])
    def test_a_recorded_start_is_not_answered_with_a_refusal(
        self, tmp_path: Path, answer: str, clock: str
    ) -> None:
        """Say that a restore may run and since when, whatever the cluster is like."""
        record = start_record(tmp_path)
        record.parent.mkdir(parents=True)
        record.write_text("1798278071\n", encoding="utf-8")

        run = self._start(tmp_path, STUB_MONGOSH_WRITES=answer, STUB_CLOCK=clock)

        outcome = backup_outcome(run, BackupStepKind.PBM_RESTORE_START)
        assert outcome.reason is HostStepReason.START_UNCONFIRMED
        assert read_command_times(_NONCE, run.stdout) == (1798278071, None)
        assert _pbm_commands(run) == []

    def test_a_start_that_was_refused_can_run_again(self, tmp_path: Path) -> None:
        """Send from a script whose earlier run sent nothing."""
        run = self._start(tmp_path, STUB_MONGOSH_WRITES="restore_waiting")
        assert start_record(tmp_path).read_bytes() == b""
        stub = tmp_path / "bin/mongosh"
        text = stub.read_text(encoding="utf-8")
        stub.write_text(
            text.replace("WRITES=restore_waiting", "WRITES=ready"), encoding="utf-8"
        )

        again = self._run_again(run)

        assert again.returncode == 0
        assert self._sent(tmp_path) == 1

    def test_the_most_settled_commands_reach_the_query(self, tmp_path: Path) -> None:
        """Run with as many settled commands as a step can be given."""
        body = build_restore_start_script(
            nonce=_NONCE,
            name=BACKUP_NAME,
            settled_commands=[f"{no:024x}" for no in range(MAX_SETTLED_COMMANDS)],
            send_before=SEND_BEFORE,
        )

        run_restore_step(tmp_path, body, STUB_MONGOSH_WRITES="ready")

        assert self._sent(tmp_path) == 1

    def test_a_start_that_cannot_be_recorded_sends_nothing(
        self, tmp_path: Path
    ) -> None:
        """Refuse before the send when the member cannot make the record."""
        directory = start_record(tmp_path).parent
        directory.parent.mkdir(parents=True)
        directory.touch()
        body = RESTORE_BODIES[BackupStepKind.PBM_RESTORE_START]
        store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)

        run = run_step(tmp_path, body, STUB_MONGOSH_WRITES="ready")

        outcome = backup_outcome(run, BackupStepKind.PBM_RESTORE_START)
        assert outcome.reason is HostStepReason.START_NOT_RECORDED
        assert _pbm_commands(run) == []

    def test_a_record_that_cannot_be_opened_still_counts(self, tmp_path: Path) -> None:
        """Say that a restore may run when the record is there but cannot be locked."""
        start_record(tmp_path).mkdir(parents=True)

        run = self._start(tmp_path)

        outcome = backup_outcome(run, BackupStepKind.PBM_RESTORE_START)
        assert outcome.reason is HostStepReason.START_UNCONFIRMED
        assert _pbm_commands(run) == []

    def test_a_start_whose_record_may_not_last_sends_nothing(
        self, tmp_path: Path
    ) -> None:
        """Refuse before the send when the record did not reach the disk."""
        run = self._start(tmp_path, STUB_SYNC_RC="1")

        outcome = backup_outcome(run, BackupStepKind.PBM_RESTORE_START)
        assert outcome.reason is HostStepReason.START_NOT_RECORDED
        record = start_record(tmp_path)
        starts, app, shared, state = record.parents[:4]
        synced = f"sync -- {record} {shared} {app} {starts} {state}"
        assert synced in run.argv.splitlines()
        assert record.read_bytes() == b""
        assert self._sent(tmp_path) == 0

    @pytest.mark.parametrize(
        "clock",
        [
            f"{SEND_BEFORE}",
            f"{SEND_BEFORE + 900}",
            f"{SEND_BEFORE - 300} {SEND_BEFORE}",
            f"{SEND_BEFORE - 300} {SEND_BEFORE + 86400}",
            "none",
        ],
        ids=["on-time", "late", "late-while-reading", "clock-jumped", "no-clock"],
    )
    def test_a_start_sends_nothing_once_it_is_too_late(
        self, tmp_path: Path, clock: str
    ) -> None:
        """Compare the host's clock before the readings and again before the send."""
        run = self._start(tmp_path, STUB_CLOCK=clock)

        outcome = backup_outcome(run, BackupStepKind.PBM_RESTORE_START)
        assert outcome.reason is HostStepReason.START_TOO_LATE
        assert outcome.result.kind is StepResultKind.FAILED
        assert start_record(tmp_path).read_bytes() == b""
        assert self._sent(tmp_path) == 0
        assert ("mongosh" in run.argv) is (" " in clock)

    def test_a_clock_set_back_before_the_send_does_not_stop_it(
        self, tmp_path: Path
    ) -> None:
        """Send when both readings are early enough, in whichever order."""
        run = self._start(tmp_path, STUB_CLOCK=f"{SEND_BEFORE - 1} {SEND_BEFORE - 900}")

        assert run.returncode == 0
        assert self._sent(tmp_path) == 1

    def test_a_directory_that_is_there_keeps_its_mode(self, tmp_path: Path) -> None:
        """Make only the missing directories of the record."""
        starts, app, shared = start_record(tmp_path).parents[:3]
        shared.mkdir(parents=True)

        run = self._start(tmp_path)

        made = [line for line in run.argv.splitlines() if line.startswith("install ")]
        assert made == [
            f"install -d -m 0700 -o root -g root {path}" for path in (app, starts)
        ]

    def test_only_old_records_of_other_starts_are_removed(self, tmp_path: Path) -> None:
        """Keep the records of a year, and the run's own of any age."""
        own = start_record(tmp_path)
        own.parent.mkdir(parents=True)
        old, recent = own.with_name("old"), own.with_name("recent")
        for record, days in ((own, 400), (old, 400), (recent, 300)):
            record.touch()
            then = time.time() - days * 24 * 3600
            os.utime(record, (then, then))

        run = self._start(tmp_path)

        assert run.returncode == 0
        assert sorted(own.parent.iterdir()) == sorted([own, recent])

    def test_a_start_whose_answer_is_lost_is_unconfirmed(self, tmp_path: Path) -> None:
        """Say that a restore may run when ``pbm`` failed without its own reason."""
        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.PBM_RESTORE_START],
            STUB_MONGOSH_WRITES="ready",
            STUB_ANSWER_ERROR="Error: send command: host-name refused",
            STUB_ANSWER_RC="1",
        )

        outcome = backup_outcome(run, BackupStepKind.PBM_RESTORE_START)
        assert outcome.reason is HostStepReason.START_UNCONFIRMED
        assert "host-name" not in run.stdout + run.stderr

    def test_a_restart_kills_the_agent_and_starts_another(self, tmp_path: Path) -> None:
        """Kill before the start, never restart, and report both processes."""
        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.PBM_AGENT_RESTART],
            STUB_MONGOSH_WRITES="ready",
        )

        assert run.returncode == 0
        assert _signals(run) == [
            "systemctl kill -s SIGKILL pbm-agent.service",
            "systemctl start --no-block pbm-agent.service",
        ]
        summary = backup_outcome(run, BackupStepKind.PBM_AGENT_RESTART).summary
        assert isinstance(summary, PbmAgentRestartResult)
        assert summary.model_dump(exclude={"read_at"}) == {
            "kind": BackupStepKind.PBM_AGENT_RESTART,
            "running": True,
            "pid": 5151,
            "started_at": 1798279472,
            "other_processes": 0,
            "foreign_processes": 0,
            "previous_pid": 4242,
            "previous_started_at": 1798278071,
        }

    @pytest.mark.parametrize(
        ("stub", "signals"),
        [
            ({"STUB_KILL_FAILS": "1"}, 1),
            ({"STUB_START_FAILS": "1"}, 2),
            ({"STUB_NEW_ORDER": "1000"}, 2),
        ],
        ids=["old-process-stays", "no-new-process", "not-a-later-start"],
    )
    def test_a_restart_counts_only_with_a_new_process(
        self, tmp_path: Path, stub: dict[str, str], signals: int
    ) -> None:
        """Fail unless the old process is gone and one started later runs."""
        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.PBM_AGENT_RESTART],
            STUB_MONGOSH_WRITES="ready",
            **stub,
        )

        outcome = backup_outcome(run, BackupStepKind.PBM_AGENT_RESTART)
        assert run.returncode == 1
        assert outcome.reason is HostStepReason.AGENT_NOT_RESTARTED
        assert outcome.summary is None
        assert len(_signals(run)) == signals

    @pytest.mark.parametrize(
        ("comm", "state", "uids", "user", "restarted"),
        [
            ("pbm-agent", "S (sleeping)", "998 998", "pbm", False),
            ("pbm-agent", "S (sleeping)", "0 0", "pbm", False),
            ("pbm-agent", "S (sleeping)", "1000 1000", "pbm", True),
            ("pbm-agent", "S (sleeping)", "1000 0", "pbm", True),
            ("pbm-agent", "S (sleeping)", "998 998", "root", True),
            ("pbm-agent", "S (sleeping)", "1000 1000", "gone", False),
            ("pbm-agent", "Z (zombie)", "998 998", "pbm", True),
            ("mongod", "S (sleeping)", "998 998", "pbm", True),
        ],
        ids=[
            "units-user",
            "root",
            "another-user",
            "another-user-as-root",
            "unit-of-root",
            "unknown-user",
            "ended",
            "another-program",
        ],
    )
    def test_an_agent_outside_the_unit_undoes_a_restart(
        self,
        tmp_path: Path,
        comm: str,
        state: str,
        uids: str,
        user: str,
        *,
        restarted: bool,
    ) -> None:
        """Fail while root or the unit's user runs another pbm-agent on the host."""
        add_process(tmp_path, 77, comm, state, uids=uids)

        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.PBM_AGENT_RESTART],
            STUB_MONGOSH_WRITES="ready",
            STUB_USER=user,
        )

        assert (run.returncode == 0) is restarted

    def test_an_agent_of_another_user_is_counted_apart(self, tmp_path: Path) -> None:
        """Restart beside one, and report it on its own."""
        add_process(tmp_path, 77, "pbm-agent", "S (sleeping)", uids="1000 1000")

        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.PBM_AGENT_RESTART],
            STUB_MONGOSH_WRITES="ready",
            STUB_USER="pbm",
        )

        summary = backup_outcome(run, BackupStepKind.PBM_AGENT_RESTART).summary
        assert isinstance(summary, PbmAgentRestartResult)
        assert (summary.other_processes, summary.foreign_processes) == (0, 1)

    def test_a_restart_starts_an_agent_that_did_not_run(self, tmp_path: Path) -> None:
        """Kill nothing when the unit has no process, and report none as killed."""
        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.PBM_AGENT_RESTART],
            STUB_MONGOSH_WRITES="ready",
            STUB_MAIN_PID="0",
        )

        assert _signals(run) == ["systemctl start --no-block pbm-agent.service"]
        summary = backup_outcome(run, BackupStepKind.PBM_AGENT_RESTART).summary
        assert isinstance(summary, PbmAgentRestartResult)
        assert (summary.pid, summary.previous_pid) == (5151, None)

    @pytest.mark.parametrize(
        ("main_pid", "running", "started_at"),
        [("4242", True, 1798278071), ("0", False, None)],
    )
    def test_a_reading_of_the_agent_changes_and_asks_nothing(
        self, tmp_path: Path, main_pid: str, started_at: int | None, *, running: bool
    ) -> None:
        """Report the unit's process and the others, without MongoDB or a signal.

        One process ends while the step looks, so nothing of it can be read.
        """
        add_process(tmp_path, 77, "pbm-agent", "T (stopped)")
        (tmp_path / "root/proc/99").mkdir()

        run = run_restore_step(tmp_path, _AGENT_READ_BODY, STUB_MAIN_PID=main_pid)

        summary = backup_outcome(run, BackupStepKind.PBM_AGENT_RESTART).summary
        assert isinstance(summary, PbmAgentRestartResult)
        assert (summary.running, summary.started_at) == (running, started_at)
        assert summary.other_processes == 1
        assert summary.previous_pid is None
        assert _signals(run) == []
        assert "mongosh" not in run.argv

    @pytest.mark.parametrize("failing", [False, True])
    @pytest.mark.parametrize(
        ("step_kind", "done"),
        [
            (BackupStepKind.USERS_UPSERT, {"created": True}),
            (BackupStepKind.USER_LOGIN, {"logged_in": False, "primary": True}),
        ],
    )
    def test_a_users_password_reaches_one_mongosh_alone(
        self,
        tmp_path: Path,
        step_kind: BackupStepKind,
        done: dict[str, bool],
        *,
        failing: bool,
    ) -> None:
        """Keep a short password out of every argv, output and other environment."""
        answer = {"username": USER_NAME} | done

        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[step_kind],
            secret=SecretStr(USER_PASSWORD),
            STUB_MONGOSH_WRITES="no_connection" if failing else json.dumps(answer),
        )

        assert run.returncode == int(failing)
        assert (run.capture / "mongosh-password").read_text("utf-8") == USER_PASSWORD
        assert (run.capture / "mongosh-uri").read_text("utf-8") == _URI
        holding = {
            name.split(".")[1]
            for name, text in run.environments.items()
            if USER_PASSWORD in text
        }
        assert holding == {"mongosh"}
        assert USER_PASSWORD not in run.argv + run.stdout + run.stderr
        assert USER_PASSWORD not in (run.capture / "restore.js").read_text("utf-8")
        outcome = backup_outcome(run, step_kind)
        assert USER_PASSWORD not in str(outcome)
        assert (outcome.reason is None) is not failing

    def test_an_own_login_needs_no_stored_string(self, tmp_path: Path) -> None:
        """Log in with the runner's string on a member that lost the agent's."""
        own = connection_uri(SecretStr(_PASSWORD), _PORT, "pmm automation")
        answer = {"mode_before": 2, "mode": 1, "can_switch": True}

        run = run_step(
            tmp_path,
            _OWN_LOGIN_BODY,
            secret=own,
            STUB_MONGOSH_WRITES=json.dumps(answer),
        )

        assert run.returncode == 0
        assert (run.capture / "mongosh-uri").read_text(
            "utf-8"
        ) == own.get_secret_value()
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())

    def test_a_state_holding_the_password_is_withheld(self, tmp_path: Path) -> None:
        """Print nothing of a state in which a client's name repeats the password."""
        line = json.dumps({"clients": [{"application": _ENCODED}], "member": "node-1"})

        run = run_restore_step(
            tmp_path,
            RESTORE_BODIES[BackupStepKind.RESTORE_STATE],
            STUB_MONGOSH_WRITES=line,
        )

        assert "node-1" not in run.stdout
        assert not any(form in run.stdout for form in secret_forms())
        outcome = backup_outcome(run, BackupStepKind.RESTORE_STATE)
        assert outcome.reason is HostStepReason.INVALID_RESULT


def _command(id_: str, name: str = RESTORE_NAME, sent_at: int = 900) -> dict[str, Any]:
    """Return a restore command as PBM stores it.

    :param id_: Its id.
    :param name: The restore's name.
    :param sent_at: When it was sent.
    :return: The document.
    """
    return {
        "_id": id_,
        "cmd": "restore",
        "ts": sent_at,
        "restore": {"name": name, "backupName": BACKUP_NAME},
    }


def _record(**change: Any) -> dict[str, Any]:
    """Return a running restore's record as PBM stores it.

    :param change: Fields to replace.
    :return: The document.
    """
    return {
        "_id": "a1",
        "opid": COMMAND_ID,
        "name": RESTORE_NAME,
        "backup": BACKUP_NAME,
        "type": "logical",
        "status": "running",
        "start_ts": 901,
        "last_transition_ts": 905,
        "hb": {"$t": 990},
        "conditions": [{"status": "starting"}, {"status": "running"}],
        "replsets": [{"status": "running", "txns": ["a-literal"]}],
    } | change


def _lock(heartbeat_at: int, **change: Any) -> dict[str, Any]:
    """Return a lock as PBM stores it.

    :param heartbeat_at: The seconds of its heartbeat.
    :param change: Fields to replace.
    :return: The document.
    """
    return {
        "_id": "l1",
        "type": "restore",
        "opid": COMMAND_ID,
        "replset": "rs0",
        "node": "node-1:27017",
        "hb": {"$t": heartbeat_at},
    } | change


#: The primary's agent as PBM stores it, well and with a heartbeat of ten seconds ago.
_AGENT: dict[str, Any] = {
    "n": "node-1:27017",
    "hb": {"$t": 990},
    "pbms": {"ok": True},
    "nodes": {"ok": True},
    "stors": {"ok": True},
}
#: Another waiting command's id.
_OTHER_ID = "f" * 24
#: What a user that may switch the write block has.
#: MongoDB's number for a cluster that blocks users' writes.
_WRITES_BLOCKED = 2
_MAY_SWITCH = [{"resource": {"cluster": True}, "actions": ["setUserWriteBlockMode"]}]


def _pbm_world(**collections: list[dict[str, Any]]) -> dict[str, Any]:
    """Return a made-up replica set with PBM's collections.

    :param collections: The collections, by name.
    :return: The replica set.
    """
    return cluster(pbm={"pbmCmd": [], "pbmRestores": [], **collections}, mode=1)


#: A second key, which the tests put in place of the first one.
_OTHER_KEY = ("AKIACANARY0000000002", "canary/other+key0002")
#: The renames of a checked ``put`` that replaces a proven key: the order file, the kept
#: key, the credential, the variables and the drop-in; a put-back goes on with three more.
_KEEPING, _CREDENTIAL, _VARIABLES, _DROP_IN = 2, 3, 4, 5
#: The files that a storage key consists of, in the form of systemd 250 and later.
_KEY_FILES = (
    STORAGE_CREDENTIAL_PATHS[ConnectionFileForm.ENCRYPTED],
    STORAGE_VARIABLES_PATH,
    STORAGE_DROP_IN_PATH,
)


def key_text(ref: UUID, key: tuple[str, str]) -> str:
    """Return a storage key as the member stores it.

    :param ref: Its id.
    :param key: Its two halves.
    :return: The credentials file.
    """
    return (
        f"# pmm-key-ref {ref}\n[default]\naws_access_key_id={key[0]}\n"
        f"aws_secret_access_key={key[1]}\n"
    )


def run_storage_key(
    tmp_path: Path,
    body: str,
    key: tuple[str, str] = (KEY_ID, SECRET_KEY),
    *,
    storage: str = "ok",
    **stub: str,
) -> StepRun:
    """Run one storage key step on a member whose agent runs.

    Another run in the same directory finds the key and the agent the earlier one left.

    :param tmp_path: The test's temporary directory.
    :param body: The step's body.
    :param key: The two halves of the key that ``put`` stores.
    :param storage: What the agent reports of its storage, one word for each question.
    :param stub: More ``STUB_*`` variables steering the stubs.
    :return: What the run left behind.
    """
    for counter in ("cap/renames", "cap/storage-asked", "log/argv"):
        (tmp_path / counter).unlink(missing_ok=True)
    if (tmp_path / "work").exists():
        shutil.rmtree(tmp_path / "work")
    store_connection(tmp_path, ConnectionFileForm.ENCRYPTED)
    agent = tmp_path / "root/proc/4242"
    if not (tmp_path / "cap/agent-pid").exists() and not agent.exists():
        (agent / "root/run").mkdir(parents=True)
        (agent / "comm").write_text("pbm-agent\n", encoding="utf-8")
        (agent / "environ").write_text("HOME=/\0", encoding="utf-8")
        (agent / "stat").write_text(
            f"4242 (pbm-agent) S {'0 ' * 18}500\n", encoding="utf-8"
        )
    return run_step(
        tmp_path,
        body.replace(f"flock -w {_LOCK_WAIT_S}", "flock -w 1"),
        secret=SecretStr(" ".join(key)) if CREDENTIAL_VAR in body else None,
        **{"STUB_MONGOSH_WRITES": "ready", "STUB_STORAGE": storage} | stub,
    )


def key_state(tmp_path: Path) -> dict[str, str]:
    """Return every file on the member that a storage key step may write.

    :param tmp_path: The test's temporary directory.
    :return: Their texts by path, without the connection string and the order file.
    """
    root = tmp_path / "root"
    others = {
        *(path.lstrip("/") for path in CONNECTION_FILE_PATHS.values()),
        str(_STORAGE_KEY_ORDER).lstrip("/"),
    }
    return {
        name: path.read_text(encoding="utf-8")
        for top in ("etc", "var")
        for path in sorted((root / top).rglob("*"))
        if path.is_file() and (name := str(path.relative_to(root))) not in others
    }


def key_result(run: StepRun) -> PbmStorageKeyResult:
    """Read what a storage key step reported of the member's key.

    :param run: The run.
    :return: The result, of a step that succeeded or failed.
    """
    summary = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY).summary
    assert isinstance(summary, PbmStorageKeyResult)
    return summary


def replace_key(tmp_path: Path, *, at: int = _RECORDED_AT + 1, **stub: str) -> StepRun:
    """Run the step that replaces the first key, which PMM proved, by the second.

    :param tmp_path: The test's temporary directory.
    :param at: When the step was recorded.
    :param stub: As :func:`run_storage_key` takes it, ``storage`` too.
    :return: What the run left behind.
    """
    body = storage_key_body(at=at, key_ref=_OTHER_REF, expected_ref=_REF)
    return run_storage_key(tmp_path, body, _OTHER_KEY, **stub)


@pytest.fixture
def proven(tmp_path: Path) -> dict[str, str]:
    """Store the first key on a member.

    :param tmp_path: The test's temporary directory.
    :return: The files the member then has, as :func:`key_state` returns them.
    """
    run = run_storage_key(tmp_path, storage_key_body())
    assert key_result(run).result is StorageKeyOutcome.STORED
    return key_state(tmp_path)


class TestArchiveReadWithStorageKey:
    """Run the reads of a backup's files on a member where PMM keeps a storage key."""

    _LISTED = json.dumps(
        {
            "name": BACKUP_NAME,
            "status": "done",
            "type": "logical",
            "replsets": [
                {
                    "name": "rs0",
                    "status": "done",
                    "node": "node-1:27017",
                    "collections": ["shop.orders"],
                }
            ],
        }
    )
    _WITH = f"pbm describe-backup {BACKUP_NAME} --with-collections -o json"
    _WITHOUT = f"pbm describe-backup {BACKUP_NAME} -o json"

    @staticmethod
    def _store_key(
        tmp_path: Path,
        form: ConnectionFileForm = ConnectionFileForm.ENCRYPTED,
        key: tuple[str, str] = (KEY_ID, SECRET_KEY),
    ) -> Path:
        """Put the connection string, a key and the drop-in that loads it on the member.

        :param tmp_path: The test's temporary directory.
        :param form: The form of both.
        :param key: The key's halves.
        :return: The key's file.
        """
        store_connection(tmp_path, form)
        root = tmp_path / "root"
        setting = {
            ConnectionFileForm.ENCRYPTED: "LoadCredentialEncrypted",
            ConnectionFileForm.LOAD_CREDENTIAL: "LoadCredential",
        }[form]
        path = root / STORAGE_CREDENTIAL_PATHS[form].relative_to("/")
        path.write_text(key_text(_REF, key), encoding="utf-8")
        drop_in = root / STORAGE_DROP_IN_PATH.relative_to("/")
        drop_in.parent.mkdir(parents=True)
        drop_in.write_text(
            f"[Service]\n{setting}=pbm_storage:{path}\n", encoding="utf-8"
        )
        return path

    def _describe(
        self, tmp_path: Path, *, tries: int = _ARCHIVE_READ_WAIT_S, **stub: str
    ) -> StepRun:
        """Run the describe step that reads the namespaces.

        :param tmp_path: The test's temporary directory.
        :param tries: How often to look whether the unit ended, as ``sleep`` is stubbed.
        :param stub: ``STUB_*`` variables steering the stubs.
        :return: What the run left behind.
        """
        body = build_describe_backup_script(
            nonce=_NONCE, name=BACKUP_NAME, with_namespaces=True
        )
        return run_step(
            tmp_path,
            body.replace(f"seq 1 {_ARCHIVE_READ_WAIT_S}", f"seq 1 {tries}"),
            **{"STUB_COLLECTIONS": self._LISTED, "STUB_ANSWER": "{}"} | stub,
        )

    @pytest.mark.parametrize(
        ("form", "setting"),
        [
            (ConnectionFileForm.ENCRYPTED, "LoadCredentialEncrypted"),
            (ConnectionFileForm.LOAD_CREDENTIAL, "LoadCredential"),
        ],
    )
    def test_a_unit_of_the_agents_user_gets_the_key(
        self, tmp_path: Path, form: ConnectionFileForm, setting: str
    ) -> None:
        """Hand ``pbm`` the key as a credential, and the string through a pipe alone."""
        path = self._store_key(tmp_path, form)

        run = self._describe(tmp_path, STUB_UNIT_GROUP="pbm")

        summary = backup_outcome(run, BackupStepKind.PBM_DESCRIBE_BACKUP).summary
        assert isinstance(summary, PbmDescribeBackupResult)
        assert [entry.ns for entry in summary.namespaces or []] == ["shop.orders"]
        assert _pbm_commands(run) == [self._WITH]
        (started,) = (
            line for line in run.argv.splitlines() if line.startswith("systemd-run ")
        )
        for part in (
            f"--unit=pmm-pbm-read-{_NONCE} ",
            "-p User=pbm ",
            f"-p RuntimeMaxSec={_ARCHIVE_READ_WAIT_S} ",
            f"-p {setting}=pbm_storage:{path} ",
            "-p Environment=AWS_CONFIG_FILE=/dev/null ",
        ):
            assert part in started
        environments = {
            name.split(".")[1]: text for name, text in run.environments.items()
        }
        assert _URI not in environments["systemd-run"]
        assert f"PBM_MONGODB_URI={_URI}\n" in environments["pbm"]
        assert (
            f"AWS_SHARED_CREDENTIALS_FILE={tmp_path}/cap/unit/pbm_storage\n"
            in environments["pbm"]
        )
        seen = [run.argv, run.stdout, run.stderr, *run.environments.values()]
        assert not any(half in text for text in seen for half in (KEY_ID, SECRET_KEY))
        assert not any(form in run.argv for form in secret_forms())

    @pytest.mark.parametrize(
        ("shown", "secret"),
        [
            (KEY_ID, "a-secret&<>key"),
            ("a-secret&<>key", "a-secret&<>key"),
            (r"a-secret\u0026\u003c\u003ekey", "a-secret&<>key"),
            ("#k9", "#k9"),
        ],
        ids=["id", "secret", "escaped", "short"],
    )
    def test_a_document_holding_half_the_key_is_withheld(
        self, tmp_path: Path, shown: str, secret: str
    ) -> None:
        """Print nothing of it, however short it is and also escaped for JSON."""
        self._store_key(tmp_path, key=(KEY_ID, secret))
        document = f'{{"name":"{BACKUP_NAME}","other":"{shown}"}}'

        run = self._describe(tmp_path, STUB_COLLECTIONS=document)

        assert _pbm_commands(run) == [self._WITH]
        assert "pbm_exit:0" in run.stdout
        assert shown not in run.stdout + run.stderr
        assert '"other"' not in run.stdout

    @pytest.mark.parametrize(
        "text",
        [
            None,
            f"[default]\naws_access_key_id={KEY_ID}\n",
            f"[default]\naws_access_key_id={KEY_ID}\naws_secret_access_key=\n",
        ],
        ids=["no-file", "one-half", "empty-half"],
    )
    def test_a_key_that_cannot_be_read_starts_no_unit(
        self, tmp_path: Path, text: str | None
    ) -> None:
        """Describe the backup without its namespaces, as the output is not searchable."""
        path = self._store_key(tmp_path)
        path.unlink()
        path.parent.joinpath(path.name if text else "other").write_text(
            text or "", encoding="utf-8"
        )

        run = self._describe(tmp_path)

        assert run.returncode == 0
        assert _pbm_commands(run) == [self._WITHOUT]
        assert "systemd-run" not in run.argv

    def test_a_key_that_changed_meanwhile_shows_nothing(self, tmp_path: Path) -> None:
        """Drop an answer that was not searched for the key ``pbm`` may have used."""
        self._store_key(tmp_path)

        run = self._describe(tmp_path, STUB_KEY_CHANGES="1")

        assert _pbm_commands(run) == [self._WITH, self._WITHOUT]
        assert "shop.orders" not in run.stdout

    @pytest.mark.parametrize(
        ("stub", "exit_code", "listings"),
        [({}, 0, 1), ({"STUB_KEY_CHANGES": "1"}, 1, 0)],
        ids=["same-key", "changed-key"],
    )
    def test_a_manifest_shows_only_what_was_searched(
        self, tmp_path: Path, stub: dict[str, str], exit_code: int, listings: int
    ) -> None:
        """Print an empty answer when the key changed while ``pbm`` ran."""
        self._store_key(tmp_path)

        run = run_backup_step(
            tmp_path,
            BackupStepKind.BACKUP_MANIFEST,
            STUB_COLLECTIONS=self._LISTED,
            **stub,
        )

        assert f"pbm_exit:{exit_code}" in run.stdout
        assert run.stdout.count("shop.orders") == listings

    def test_a_unit_that_hangs_is_killed(self, tmp_path: Path) -> None:
        """Kill the unit as well as the command that waits for it."""
        self._store_key(tmp_path)

        run = self._describe(tmp_path, tries=2, STUB_UNIT_HANGS="1")

        assert _pbm_commands(run) == [self._WITHOUT]
        assert f"systemctl kill -s KILL pmm-pbm-read-{_NONCE}" in run.argv.splitlines()

    def test_a_manifest_reads_the_files_in_the_unit_too(self, tmp_path: Path) -> None:
        """Read them as the describe step does."""
        self._store_key(tmp_path)

        run = run_backup_step(
            tmp_path,
            BackupStepKind.BACKUP_MANIFEST,
            STUB_COLLECTIONS=self._LISTED,
            STUB_MONGOSH_WRITES=_MANIFEST_LINE,
        )

        assert _pbm_commands(run) == [self._WITH]
        assert "shop.orders" in run.stdout
        assert f"--unit=pmm-pbm-read-{_NONCE} " in run.argv


class TestStorageKeyRun:
    """Run the storage key step for real against stubbed system commands."""

    @pytest.mark.parametrize(
        ("release", "form"),
        [
            ("255", ConnectionFileForm.ENCRYPTED),
            ("250", ConnectionFileForm.ENCRYPTED),
            ("249", ConnectionFileForm.LOAD_CREDENTIAL),
            ("247", ConnectionFileForm.LOAD_CREDENTIAL),
        ],
    )
    def test_a_key_is_stored_for_the_agent_alone(
        self, tmp_path: Path, release: str, form: ConnectionFileForm
    ) -> None:
        """Write the key in the form of the release, private, and prove its use."""
        run = run_storage_key(tmp_path, storage_key_body(), STUB_SYSTEMD=release)

        assert run.returncode == 0
        assert key_result(run).model_dump(exclude={"kind"}) == {
            "result": StorageKeyOutcome.STORED,
            "key_ref": _REF,
            "previous": PreviousStorageKey.NONE,
            "no_key_files": False,
        }
        root = tmp_path / "root"
        credential = root / STORAGE_CREDENTIAL_PATHS[form].relative_to("/")
        assert credential.read_text(encoding="utf-8") == key_text(
            _REF, (KEY_ID, SECRET_KEY)
        )
        assert stat.S_IMODE(credential.stat().st_mode) == _PRIVATE_FILE
        assert sorted(key_state(tmp_path)) == sorted(
            str(path.relative_to("/"))
            for path in (
                STORAGE_CREDENTIAL_PATHS[form],
                STORAGE_DROP_IN_PATH,
                STORAGE_VARIABLES_PATH,
            )
        )

    @pytest.mark.parametrize("storage", ["ok", "refused refused"])
    def test_no_half_of_a_key_leaves_the_step(
        self, tmp_path: Path, proven: dict[str, str], storage: str
    ) -> None:
        """Show neither key on a command line, in a variable or in any output."""
        run = replace_key(tmp_path, storage=storage)

        seen = [run.stdout, run.stderr, run.argv, *run.environments.values()]
        assert run.argv
        assert proven
        assert not any(
            half in text for text in seen for half in (KEY_ID, SECRET_KEY, *_OTHER_KEY)
        )

    @pytest.mark.parametrize("release", ["246", "239", "", "unknown"])
    @pytest.mark.parametrize("action", list(StorageKeyAction))
    def test_a_release_without_credentials_is_refused_before_any_change(
        self, tmp_path: Path, action: StorageKeyAction, release: str
    ) -> None:
        """Refuse a systemd below 247, and one whose release cannot be read."""
        run = run_storage_key(tmp_path, storage_key_body(action), STUB_SYSTEMD=release)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert run.returncode == 1
        assert outcome.reason is HostStepReason.SYSTEMD_TOO_OLD
        assert outcome.result.kind is StepResultKind.BLOCKED
        assert key_state(tmp_path) == {}
        assert not (tmp_path / "root" / _STORAGE_KEY_LOCK.relative_to("/")).exists()
        assert not (tmp_path / "root" / _STORAGE_KEY_ORDER.relative_to("/")).exists()

    def test_the_same_key_again_changes_nothing(
        self, tmp_path: Path, proven: dict[str, str]
    ) -> None:
        """Report the key as unchanged, without a restart."""
        run = run_storage_key(tmp_path, storage_key_body())

        assert key_result(run).result is StorageKeyOutcome.UNCHANGED
        assert _signals(run) == []
        assert key_state(tmp_path) == proven

    @pytest.mark.parametrize(
        ("ref", "key"),
        [(_REF, _OTHER_KEY), (_OTHER_REF, (KEY_ID, SECRET_KEY))],
        ids=["same-id", "same-key"],
    )
    @pytest.mark.usefixtures("proven")
    def test_only_the_whole_text_counts_as_the_same_key(
        self, tmp_path: Path, ref: UUID, key: tuple[str, str]
    ) -> None:
        """Store a key that has only the id, or only the halves, of the stored one."""
        body = storage_key_body(at=_RECORDED_AT + 1, key_ref=ref)

        run = run_storage_key(tmp_path, body, key)

        assert key_result(run).result is StorageKeyOutcome.STORED
        assert key_state(tmp_path)[str(_KEY_FILES[0]).lstrip("/")] == key_text(ref, key)

    @pytest.mark.parametrize(
        ("storage", "reason", "previous"),
        [
            (
                "refused ok",
                HostStepReason.STORAGE_KEY_REFUSED,
                PreviousStorageKey.RESTORED,
            ),
            (
                "refused refused",
                HostStepReason.STORAGE_KEY_REFUSED,
                PreviousStorageKey.RESTORED_REFUSED,
            ),
            (
                "silent ok",
                HostStepReason.STORAGE_UNREACHABLE,
                PreviousStorageKey.RESTORED,
            ),
        ],
    )
    def test_a_key_that_does_not_work_makes_way_for_the_former_one(
        self,
        tmp_path: Path,
        proven: dict[str, str],
        storage: str,
        reason: HostStepReason,
        previous: PreviousStorageKey,
    ) -> None:
        """Put the proven key back, and say how the storage takes it."""
        run = replace_key(tmp_path, storage=storage)

        assert run.returncode == 1
        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is reason
        result = key_result(run)
        assert (result.result, result.key_ref) == (None, _REF)
        assert result.previous is previous
        assert key_state(tmp_path) == proven

    @pytest.mark.usefixtures("proven")
    def test_a_key_pmm_never_proved_is_not_put_back(self, tmp_path: Path) -> None:
        """Leave the new key when PMM names no former one."""
        body = storage_key_body(at=_RECORDED_AT + 1, key_ref=_OTHER_REF)

        run = run_storage_key(tmp_path, body, _OTHER_KEY, storage="refused")

        result = key_result(run)
        assert (result.key_ref, result.previous) == (
            _OTHER_REF,
            PreviousStorageKey.NONE,
        )
        assert not list((tmp_path / "root").rglob("storage-key-previous*"))

    @pytest.mark.parametrize("failing", [1, _KEEPING, _CREDENTIAL])
    def test_up_to_the_first_rename_a_failure_changes_nothing(
        self, tmp_path: Path, proven: dict[str, str], failing: int
    ) -> None:
        """Leave the member's key, and nothing half written beside it."""
        run = replace_key(tmp_path, STUB_RENAMES_FAIL=str(failing))

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.WRITE_FAILED
        assert outcome.summary is None
        assert _signals(run) == []
        assert key_state(tmp_path) == proven

    @pytest.mark.parametrize("failing", [_VARIABLES, _DROP_IN])
    def test_a_later_failure_puts_the_former_key_back(
        self, tmp_path: Path, proven: dict[str, str], failing: int
    ) -> None:
        """Bring the whole former key back when a rename after the first one fails."""
        run = replace_key(tmp_path, STUB_RENAMES_FAIL=str(failing))

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.WRITE_FAILED
        assert key_result(run).previous is PreviousStorageKey.RESTORED
        assert key_state(tmp_path) == proven

    @pytest.mark.parametrize(
        ("stub", "reason"),
        [
            *(
                (stub, HostStepReason.PUT_BACK_FAILED)
                for stub in (
                    {"STUB_RENAMES_FAIL": f"{_VARIABLES} {_VARIABLES + 1}"},
                    {"STUB_RENAMES_FAIL": f"{_VARIABLES} {_VARIABLES + 2}"},
                    {"STUB_RENAMES_FAIL": f"{_VARIABLES} {_VARIABLES + 3}"},
                    {"STUB_RELOAD_FAILS": "1"},
                    {"STUB_START_FAILS": "1"},
                )
            ),
            *(
                (stub, HostStepReason.STORAGE_KEY_OVERRIDDEN)
                for stub in (
                    {"STUB_LOADS_NOTHING": "1"},
                    {"STUB_AGENT_VARIABLES": "AWS_SHARED_CREDENTIALS_FILE=/x\n"},
                )
            ),
        ],
        ids=[
            "credential",
            "variables",
            "drop-in",
            "reload",
            "start",
            "no-credential",
            "another-file",
        ],
    )
    def test_a_put_back_that_fails_is_told_and_can_be_repeated(
        self,
        tmp_path: Path,
        proven: dict[str, str],
        stub: dict[str, str],
        reason: HostStepReason,
    ) -> None:
        """Name a lasting setting as the cause, and keep the former key for a repeat."""
        run = replace_key(tmp_path, **stub)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is reason
        assert key_result(run).previous is PreviousStorageKey.NOT_RESTORED
        kept = str(STORAGE_KEY_PREVIOUS_DIR / "credential").lstrip("/")
        assert key_state(tmp_path)[kept] in proven.values()

        again = replace_key(tmp_path, storage="refused ok")

        assert key_result(again).previous is PreviousStorageKey.RESTORED
        assert key_state(tmp_path) == proven

    @pytest.mark.parametrize("check", [True, False])
    @pytest.mark.parametrize(
        "stub",
        [
            {"STUB_AGENT_VARIABLES": f"{name}=x\n"}
            for name in (*_UNSET_KEY_VARIABLES, *_UNSET_ROLE_VARIABLES)
        ]
        + [
            {"STUB_AGENT_VARIABLES": "AWS_SHARED_CREDENTIALS_FILE=/x\n"},
            {"STUB_AGENT_VARIABLES": f"PMM_STORAGE_KEY_REF={_REF}\n"},
            {"STUB_LOADS_NOTHING": "1"},
            {"STUB_LOADS_INSTEAD": key_text(_REF, _OTHER_KEY)},
            {"STUB_LOADS_INSTEAD": key_text(_OTHER_REF, (KEY_ID, SECRET_KEY))},
            {"STUB_LOADS_INSTEAD": key_text(_REF, (KEY_ID, SECRET_KEY))[:-1]},
        ],
        ids=[
            *_UNSET_KEY_VARIABLES,
            *_UNSET_ROLE_VARIABLES,
            "another-file",
            "id-twice",
            "nothing-loaded",
            "another-key",
            "another-id",
            "no-line-end",
        ],
    )
    def test_an_agent_that_does_not_use_exactly_the_key_fails_the_step(
        self, tmp_path: Path, stub: dict[str, str], *, check: bool
    ) -> None:
        """Compare what the new process has, also when the storage is not asked."""
        run = run_storage_key(tmp_path, storage_key_body(check=check), **stub)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.STORAGE_KEY_OVERRIDDEN
        assert key_result(run).previous is PreviousStorageKey.NONE

    @pytest.mark.parametrize(
        "stub",
        [
            *({"STUB_RENAME_KILLS": str(n)} for n in range(1, _DROP_IN + 1)),
            {"STUB_STORAGE": "killed"},
        ],
        ids=["order", "kept", "credential", "variables", "drop-in", "storage"],
    )
    @pytest.mark.usefixtures("proven")
    def test_a_repeat_ends_what_a_killed_run_began(
        self, tmp_path: Path, stub: dict[str, str]
    ) -> None:
        """Store the new key alone from wherever the step was killed."""
        assert replace_key(tmp_path, **stub).returncode != 0

        run = replace_key(tmp_path)

        assert key_result(run).key_ref == _OTHER_REF
        state = key_state(tmp_path)
        assert sorted(state) == sorted(str(path).lstrip("/") for path in _KEY_FILES)
        assert key_text(_OTHER_REF, _OTHER_KEY) in state.values()

    @pytest.mark.usefixtures("proven")
    def test_a_repeat_that_fails_says_what_the_killed_run_left(
        self, tmp_path: Path
    ) -> None:
        """Report the key in place, though this run failed before it changed anything."""
        replace_key(tmp_path, STUB_STORAGE="killed")
        before = key_state(tmp_path)

        run = replace_key(tmp_path, STUB_RENAMES_FAIL="2")

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.WRITE_FAILED
        result = key_result(run)
        assert (result.result, result.key_ref) == (None, _OTHER_REF)
        assert result.previous is PreviousStorageKey.NONE
        assert _signals(run) == []
        assert key_state(tmp_path) == before

    def test_a_stored_key_the_storage_refuses_now_is_named(
        self, tmp_path: Path, proven: dict[str, str]
    ) -> None:
        """Report the key in place when a repeat finds nothing to change."""
        run = run_storage_key(tmp_path, storage_key_body(), storage="refused")

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.STORAGE_KEY_REFUSED
        assert key_result(run).key_ref == _REF
        assert key_state(tmp_path) == proven

    def test_another_operation_puts_back_the_key_a_killed_one_kept(
        self, tmp_path: Path, proven: dict[str, str]
    ) -> None:
        """Keep the proven key, and never the stored one that no step proved."""
        replace_key(tmp_path, STUB_STORAGE="killed")

        run = replace_key(tmp_path, at=_RECORDED_AT + 2, storage="refused ok")

        assert key_result(run).previous is PreviousStorageKey.RESTORED
        assert key_state(tmp_path) == proven

    @pytest.mark.parametrize(
        ("params", "former"),
        [
            ({"expected_ref": _OTHER_REF}, _OTHER_REF),
            ({"expected_ref": _REF, "storage_id": "cd" * 32}, None),
        ],
        ids=["another-key", "another-storage"],
    )
    @pytest.mark.usefixtures("proven")
    def test_another_operation_drops_a_kept_key_of_no_use(
        self, tmp_path: Path, params: dict[str, Any], former: UUID | None
    ) -> None:
        """Keep the stored key instead when it is the proven one, and else none."""
        replace_key(tmp_path, STUB_STORAGE="killed")
        third = UUID("77777777-2222-4333-8444-555555555555")
        body = storage_key_body(at=_RECORDED_AT + 2, key_ref=third, **params)

        run = run_storage_key(tmp_path, body, storage="refused ok")

        assert key_result(run).key_ref == (former or third)
        assert len(key_state(tmp_path)) == len(_KEY_FILES)

    @pytest.mark.skipif(_AS_ROOT, reason="root writes through any mode")
    def test_a_kept_key_that_cannot_be_removed_is_told(
        self, tmp_path: Path, proven: dict[str, str]
    ) -> None:
        """Fail after the new key was proven, and end the change with a repeat."""
        replace_key(tmp_path, STUB_STORAGE="killed")
        kept = tmp_path / "root" / STORAGE_KEY_PREVIOUS_DIR.relative_to("/")
        kept.chmod(0o500)

        run = replace_key(tmp_path)
        kept.chmod(0o700)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.STORAGE_KEY_LEFTOVER
        assert key_result(run).key_ref == _OTHER_REF
        assert key_result(replace_key(tmp_path)).result is StorageKeyOutcome.STORED
        assert sorted(key_state(tmp_path)) == sorted(proven)

    def test_a_kept_key_goes_only_after_a_later_check_of_the_storage(
        self, tmp_path: Path
    ) -> None:
        """Ask ``tidy`` for a state newer than one PBM repeats, and ``put`` for any."""
        put = run_storage_key(tmp_path, storage_key_body())
        replace_key(tmp_path, STUB_STORAGE="killed")
        tidy = storage_key_body(
            StorageKeyAction.TIDY, at=_RECORDED_AT + 2, expected_ref=_REF
        )

        run = run_storage_key(tmp_path, tidy)

        asked = [
            set(re.findall(r"^OM_QUERY_SINCE=(\d+)$", "\n".join(texts), re.MULTILINE))
            for texts in (put.environments.values(), run.environments.values())
        ]
        assert asked == [{"1"}, {"1", "25"}]

    def test_tidy_keeps_a_key_it_cannot_prove(self, tmp_path: Path) -> None:
        """Change nothing where a killed change left no former key."""
        run_storage_key(tmp_path, storage_key_body())
        unkept = storage_key_body(at=_RECORDED_AT + 1, key_ref=_OTHER_REF)
        run_storage_key(tmp_path, unkept, _OTHER_KEY, STUB_RENAME_KILLS="3")
        before = {
            name: text
            for name, text in key_state(tmp_path).items()
            if not name.endswith(".new")
        }

        tidy = storage_key_body(StorageKeyAction.TIDY, at=_RECORDED_AT + 2)
        run = run_storage_key(tmp_path, tidy)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.STORAGE_KEY_UNPROVEN
        assert _signals(run) == []
        assert key_state(tmp_path) == before
        assert key_text(_OTHER_REF, _OTHER_KEY) in before.values()

    @pytest.mark.parametrize("killed", [_VARIABLES, _DROP_IN])
    def test_tidy_puts_the_former_key_back_after_a_kill_between_two_renames(
        self, tmp_path: Path, proven: dict[str, str], killed: int
    ) -> None:
        """Return to the proven key when the files in place belong to two keys."""
        replace_key(tmp_path, STUB_RENAME_KILLS=str(killed))
        tidy = storage_key_body(
            StorageKeyAction.TIDY, at=_RECORDED_AT + 2, expected_ref=_REF
        )

        run = run_storage_key(tmp_path, tidy)

        assert key_result(run).previous is PreviousStorageKey.RESTORED
        assert key_state(tmp_path) == proven

    @pytest.mark.usefixtures("proven")
    def test_tidy_puts_no_key_of_another_storage_back(self, tmp_path: Path) -> None:
        """Keep both keys when the storage is not the one the former key was for."""
        replace_key(tmp_path, STUB_STORAGE="killed")
        before = key_state(tmp_path)
        tidy = storage_key_body(
            StorageKeyAction.TIDY,
            at=_RECORDED_AT + 2,
            expected_ref=_REF,
            storage_id="cd" * 32,
        )

        run = run_storage_key(tmp_path, tidy, storage="refused")

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.STORAGE_KEY_UNDECIDED
        assert _signals(run) == []
        assert key_state(tmp_path) == before

    def test_tidy_puts_the_working_key_back_after_a_killed_change(
        self, tmp_path: Path, proven: dict[str, str]
    ) -> None:
        """Never delete the former key while the new one is refused."""
        replace_key(tmp_path, STUB_STORAGE="killed")
        tidy = storage_key_body(
            StorageKeyAction.TIDY, at=_RECORDED_AT + 2, expected_ref=_REF
        )

        run = run_storage_key(tmp_path, tidy, storage="refused ok")

        result = key_result(run)
        assert result.result is StorageKeyOutcome.TIDIED
        assert result.previous is PreviousStorageKey.RESTORED
        assert key_state(tmp_path) == proven

    @pytest.mark.usefixtures("proven")
    def test_tidy_decides_nothing_without_a_proof(self, tmp_path: Path) -> None:
        """Keep both keys while the agent says nothing of the storage."""
        replace_key(tmp_path, STUB_STORAGE="killed")
        before = key_state(tmp_path)
        tidy = storage_key_body(
            StorageKeyAction.TIDY, at=_RECORDED_AT + 2, expected_ref=_REF
        )

        run = run_storage_key(tmp_path, tidy, storage="silent")

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.STORAGE_KEY_UNDECIDED
        assert key_state(tmp_path) == before

    @pytest.mark.usefixtures("proven")
    def test_tidy_removes_the_former_key_once_the_new_one_works(
        self, tmp_path: Path
    ) -> None:
        """Leave the new key alone, without a restart."""
        replace_key(tmp_path, STUB_STORAGE="killed")
        tidy = storage_key_body(
            StorageKeyAction.TIDY, at=_RECORDED_AT + 2, expected_ref=_REF
        )

        run = run_storage_key(tmp_path, tidy)

        assert key_result(run).key_ref == _OTHER_REF
        assert _signals(run) == []
        assert len(key_state(tmp_path)) == len(_KEY_FILES)

    @pytest.mark.parametrize("action", [StorageKeyAction.REMOVE, StorageKeyAction.TIDY])
    def test_a_member_without_a_key_needs_no_change(
        self, tmp_path: Path, action: StorageKeyAction
    ) -> None:
        """Report success without a restart where there is nothing to remove."""
        run = run_storage_key(tmp_path, storage_key_body(action))

        assert run.returncode == 0
        assert key_result(run).key_ref is None
        assert _signals(run) == []
        assert key_state(tmp_path) == {}

    @pytest.mark.parametrize(
        "variables",
        ["", "AWS_SHARED_CREDENTIALS_FILE=/etc/x\nAWS_CONFIG_FILE=/etc/y\n"],
        ids=["none", "of-a-person"],
    )
    @pytest.mark.usefixtures("proven")
    def test_remove_leaves_no_key_of_pmms(self, tmp_path: Path, variables: str) -> None:
        """Remove every file and restart, whatever credentials file a person names."""
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, check=False, storage_id=None
        )

        run = run_storage_key(tmp_path, body, STUB_AGENT_VARIABLES=variables)

        assert key_result(run).result is StorageKeyOutcome.REMOVED
        assert len(_signals(run)) == len(["kill", "start"])
        assert key_state(tmp_path) == {}

    @pytest.mark.parametrize(
        "stub",
        [
            {
                "STUB_AGENT_VARIABLES": "AWS_SHARED_CREDENTIALS_FILE="
                "/run/credentials/pbm-agent.service/pbm_storage\n"
            },
            {"STUB_LOADS_INSTEAD": "x"},
        ],
        ids=["variable", "credential"],
    )
    @pytest.mark.usefixtures("proven")
    def test_remove_fails_while_the_agent_still_has_a_key_of_pmms(
        self, tmp_path: Path, stub: dict[str, str]
    ) -> None:
        """Fail when another drop-in still hands the agent PMM's credential."""
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, check=False, storage_id=None
        )

        run = run_storage_key(tmp_path, body, **stub)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.STORAGE_KEY_OVERRIDDEN

    @staticmethod
    def _stop_agent(tmp_path: Path) -> None:
        """End the member's agent, as a person or a failure would.

        :param tmp_path: The test's temporary directory.
        """
        current = tmp_path / "cap/agent-pid"
        shutil.rmtree(tmp_path / "root/proc" / current.read_text(encoding="utf-8"))
        current.write_text("0", encoding="utf-8")

    @pytest.mark.parametrize(
        ("running", "stub"),
        [
            (True, {"STUB_START_FAILS": "1"}),
            (False, {"STUB_START_FAILS": "1"}),
            (False, {"STUB_MONGOSH_WRITES": "no_primary"}),
            (False, {"STUB_MONGOSH_WRITES": "restore_waiting"}),
        ],
        ids=["does-not-return", "does-not-start", "no-primary", "restore-waiting"],
    )
    @pytest.mark.usefixtures("proven")
    def test_remove_leaves_no_key_where_no_agent_runs(
        self, tmp_path: Path, stub: dict[str, str], *, running: bool
    ) -> None:
        """Remove every file, and say that the agent is down."""
        if not running:
            self._stop_agent(tmp_path)
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, check=False, storage_id=None
        )

        run = run_storage_key(tmp_path, body, **stub)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.AGENT_NOT_RESTARTED
        assert key_result(run).key_ref is None
        assert key_result(run).no_key_files is True
        assert bool(_signals(run)) is ("STUB_START_FAILS" in stub)
        assert key_state(tmp_path) == {}

    @pytest.mark.parametrize(
        ("left", "directory"),
        [
            *((path, False) for path in STORAGE_CREDENTIAL_PATHS.values()),
            (STORAGE_KEY_PREVIOUS_DIR, True),
            (STORAGE_DROP_IN_PATH, True),
            (STORAGE_VARIABLES_PATH, True),
        ],
        ids=lambda value: value.name if isinstance(value, PurePosixPath) else None,
    )
    @pytest.mark.usefixtures("proven")
    def test_remove_never_calls_a_member_clean_with_a_file_left(
        self, tmp_path: Path, left: PurePosixPath, *, directory: bool
    ) -> None:
        """Say that a file is left even where no key can be read from any."""
        root = tmp_path / "root"
        self._stop_agent(tmp_path)
        for name in key_state(tmp_path):
            (root / name).unlink()
        path = root / left.relative_to("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        if directory:
            path.mkdir()
            path /= "unreadable"
        path.write_text("not a key\n", encoding="utf-8")
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, check=False, storage_id=None
        )

        run = run_storage_key(tmp_path, body, STUB_RELOAD_FAILS="1")

        assert run.returncode == 1
        assert key_result(run).key_ref is None
        assert key_result(run).no_key_files is False
        assert path.exists()

    @pytest.mark.usefixtures("proven")
    def test_remove_never_calls_a_member_clean_with_its_agent_left(
        self, tmp_path: Path
    ) -> None:
        """Say no to a member without files whose agent cannot be killed."""
        for name in key_state(tmp_path):
            (tmp_path / "root" / name).unlink()
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, check=False, storage_id=None
        )

        run = run_storage_key(tmp_path, body, STUB_KILL_FAILS="1")

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.AGENT_NOT_RESTARTED
        assert key_state(tmp_path) == {}
        assert key_result(run).no_key_files is False

    @pytest.mark.usefixtures("proven")
    def test_remove_starts_an_agent_that_did_not_run(self, tmp_path: Path) -> None:
        """Succeed once the new process proves to have no key."""
        self._stop_agent(tmp_path)
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, check=False, storage_id=None
        )

        run = run_storage_key(tmp_path, body)

        assert key_result(run).result is StorageKeyOutcome.REMOVED
        assert key_state(tmp_path) == {}

    @pytest.mark.parametrize("running", [True, False])
    @pytest.mark.usefixtures("proven")
    def test_remove_keeps_the_key_a_unit_may_still_load(
        self, tmp_path: Path, *, running: bool
    ) -> None:
        """Leave the credential while systemd still has the setting that names it."""
        if not running:
            self._stop_agent(tmp_path)
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, check=False, storage_id=None
        )

        run = run_storage_key(tmp_path, body, STUB_RELOAD_FAILS="1")

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.AGENT_NOT_RESTARTED
        assert key_result(run).key_ref == _REF
        assert list(key_state(tmp_path)) == [str(_KEY_FILES[0]).lstrip("/")]

    @pytest.mark.parametrize("check", [True, False])
    def test_remove_changes_nothing_without_a_primary(
        self, tmp_path: Path, proven: dict[str, str], *, check: bool
    ) -> None:
        """Refuse while an agent runs, or while the key may have to come back."""
        if check:
            self._stop_agent(tmp_path)
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, check=check
        )

        run = run_storage_key(tmp_path, body, STUB_MONGOSH_WRITES="no_primary")

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.NO_PRIMARY
        assert outcome.summary is None
        assert key_state(tmp_path) == proven

    def test_a_checked_remove_puts_the_key_back(
        self, tmp_path: Path, proven: dict[str, str]
    ) -> None:
        """Return to the key when the storage does not work without it."""
        body = storage_key_body(
            StorageKeyAction.REMOVE, at=_RECORDED_AT + 1, expected_ref=_REF
        )

        run = run_storage_key(tmp_path, body, storage="silent ok")

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.STORAGE_UNREACHABLE
        assert key_result(run).previous is PreviousStorageKey.RESTORED
        assert key_state(tmp_path) == proven

    @pytest.mark.parametrize(
        "word",
        [
            HostStepReason.PBM_BUSY,
            HostStepReason.RESTORE_WAITING,
            HostStepReason.NO_PRIMARY,
        ],
    )
    def test_a_busy_cluster_keeps_its_agent_and_key(
        self, tmp_path: Path, proven: dict[str, str], word: HostStepReason
    ) -> None:
        """Refuse before any change while the agent must not be restarted."""
        run = replace_key(tmp_path, STUB_MONGOSH_WRITES=word.value)

        assert backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY).reason is word
        assert _signals(run) == []
        assert key_state(tmp_path) == proven

    @pytest.mark.parametrize("uninstall", [False, True])
    def test_a_step_waits_for_another_and_then_gives_up(
        self, tmp_path: Path, proven: dict[str, str], *, uninstall: bool
    ) -> None:
        """Change nothing while another step holds the member's storage key."""
        body = (
            uninstall_body(at=_RECORDED_AT + 1)
            if uninstall
            else storage_key_body(StorageKeyAction.REMOVE, at=_RECORDED_AT + 1)
        )
        lock = tmp_path / "root" / _STORAGE_KEY_LOCK.relative_to("/")

        with lock.open("a", encoding="utf-8") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            run = run_storage_key(tmp_path, body)

        assert backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY).reason is (
            HostStepReason.STEP_RUNNING
        )
        assert "disable" not in run.argv
        assert key_state(tmp_path) == proven

    @pytest.mark.parametrize("newer", list(StorageKeyAction))
    def test_a_step_that_starts_late_changes_nothing(
        self, tmp_path: Path, newer: StorageKeyAction
    ) -> None:
        """Refuse a given up step after a newer one, whatever that one did."""
        first = run_storage_key(tmp_path, storage_key_body(newer, at=_RECORDED_AT + 9))
        assert first.returncode == 0
        before = key_state(tmp_path)

        run = replace_key(tmp_path)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.SUPERSEDED
        assert outcome.summary is None
        assert _signals(run) == []
        assert key_state(tmp_path) == before

    @pytest.mark.parametrize(
        "earlier", [(), (storage_key_body(),)], ids=["no-key", "key"]
    )
    def test_a_step_that_starts_after_a_removal_of_pbm_stores_nothing(
        self, tmp_path: Path, earlier: tuple[str, ...]
    ) -> None:
        """Refuse a given up step once PBM was removed, also after a repeated removal."""
        removal = uninstall_body(at=_RECORDED_AT + 9)
        for body in (*earlier, removal, removal):
            assert run_storage_key(tmp_path, body).returncode == 0

        run = replace_key(tmp_path, at=_RECORDED_AT + 8)

        outcome = backup_outcome(run, BackupStepKind.PBM_STORAGE_KEY)
        assert outcome.reason is HostStepReason.SUPERSEDED
        assert _signals(run) == []
        assert key_state(tmp_path) == {}

    def test_a_removal_of_pbm_that_starts_late_changes_nothing(
        self, tmp_path: Path, proven: dict[str, str]
    ) -> None:
        """Keep the agent and the key that a newer step gave it."""
        run = run_storage_key(tmp_path, uninstall_body(at=_RECORDED_AT - 1))

        outcome = backup_outcome(run, BackupStepKind.PBM_UNINSTALL_MEMBER)
        assert outcome.reason is HostStepReason.SUPERSEDED
        assert "disable" not in run.argv
        assert key_state(tmp_path) == proven

    @pytest.mark.usefixtures("proven")
    def test_a_held_step_and_a_newer_one_never_mix(self, tmp_path: Path) -> None:
        """Hold the lock over the older step's change, so that a newer one follows it."""
        with ThreadPoolExecutor(max_workers=1) as pool:
            older = pool.submit(
                replace_key, tmp_path, STUB_RENAME_HELD=str(_CREDENTIAL)
            )
            held = tmp_path / "cap/held"
            deadline = time.monotonic() + _TIMEOUT_S
            while not held.exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert held.exists()
            lock = tmp_path / "root" / _STORAGE_KEY_LOCK.relative_to("/")
            with (
                lock.open("a", encoding="utf-8") as other,
                pytest.raises(BlockingIOError),
            ):
                fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
            (tmp_path / "cap/let-go").touch()

        assert key_result(older.result()).key_ref == _OTHER_REF
        newer = storage_key_body(at=_RECORDED_AT + 2, expected_ref=_OTHER_REF)
        assert key_result(run_storage_key(tmp_path, newer)).key_ref == _REF

    def test_a_time_far_ahead_of_the_members_clock_does_not_count(
        self, tmp_path: Path
    ) -> None:
        """Go on after a step that a wrong clock recorded in the future."""
        order = tmp_path / "root" / _STORAGE_KEY_ORDER.relative_to("/")
        order.parent.mkdir(parents=True)
        ahead = int(time.time()) + 2 * _CLOCK_SKEW_MAX_S
        order.write_text(f"{ahead * 1000}\n", encoding="utf-8")

        run = run_storage_key(tmp_path, storage_key_body())

        assert key_result(run).result is StorageKeyOutcome.STORED
        assert order.read_text(encoding="utf-8") == f"{_RECORDED_AT}\n"


class TestLocksQuery:
    """Run the status step's query for the locks against made-up replica sets."""

    def test_the_locks_of_both_collections_are_listed(self, tmp_path: Path) -> None:
        """Write the primary's time and each lock's id, type and heartbeat."""
        world = _pbm_world(
            pbmLock=[_lock(400, type="delete")], pbmLockOp=[_lock(995, type="pitr")]
        )

        assert json.loads(run_query(tmp_path, _LOCKS_QUERY, world)) == {
            "cluster_time": 1000,
            "locks": [
                {"id": COMMAND_ID, "type": "delete", "heartbeat_at": 400},
                {"id": COMMAND_ID, "type": "pitr", "heartbeat_at": 995},
            ],
        }

    def test_a_member_that_is_no_primary_answers_with_a_word(
        self, tmp_path: Path
    ) -> None:
        """Read no lock where a heartbeat may be older than on the primary."""
        world = _pbm_world(pbmLock=[_lock(400)]) | {
            "hellos": [_PRIMARY | {"isWritablePrimary": False}]
        }

        assert run_query(tmp_path, _LOCKS_QUERY, world) == "no_primary\n"


class TestRestoreStateQuery:
    """Run the state step's query against made-up replica sets."""

    @staticmethod
    def _state(tmp_path: Path, world: Mapping[str, Any]) -> RestoreStateResult:
        """Run the query and read its line as the step's reader does.

        :param tmp_path: The test's temporary directory.
        :param world: The replica set.
        :return: The state.
        """
        line = run_query(
            tmp_path, _RESTORE_STATE_QUERY, world, OM_QUERY_NAME=RESTORE_NAME
        )
        assert "a-literal" not in line
        return RestoreStateResult.model_validate(
            {"kind": BackupStepKind.RESTORE_STATE, **json.loads(line)}
        )

    def test_a_write_block_mode_not_known_yet_is_read_again(
        self, tmp_path: Path
    ) -> None:
        """Report the mode the server gives a moment later."""
        world = _pbm_world() | {"modes": [0, 0, 2]}

        assert self._state(tmp_path, world).write_block_mode == _WRITES_BLOCKED

    def test_pbms_own_loading_connections_are_no_clients(self, tmp_path: Path) -> None:
        """Count PBM's connections that load the data, also the one that never logs in."""
        operations = [
            connection("mongorestore", None, client="127.0.0.1:4000", active=True),
            connection("mongorestore", "admin.om_pbm", client="127.0.0.1:4001"),
            connection("pbm-agent", None, client="127.0.0.1:4002"),
            connection("sdk", None, client="127.0.0.1:4003", active=True),
        ]

        state = self._state(tmp_path, _pbm_world() | {"operations": operations})

        assert state.clients == []
        assert state.client_connections == 0
        assert state.connections_left_out == len(operations)

    def test_a_client_that_did_not_log_in_is_listed(self, tmp_path: Path) -> None:
        """List a connection that only watches, but none that said nothing of itself."""
        operations = [
            connection("orders", None, active=True),
            connection(None, None),
            silent_connection(),
            connection("sdk", "shop.app"),
        ]

        state = self._state(tmp_path, _pbm_world() | {"operations": operations})

        assert state.clients is not None
        assert {(client.application, client.user) for client in state.clients} == {
            ("orders", None),
            (None, None),
            ("sdk", "shop.app"),
        }
        assert state.client_connections == len(state.clients)
        assert state.connections_left_out == 1

    @pytest.mark.parametrize(
        "change", list(NOT_KNOWN_TO_ENFORCE.values()), ids=list(NOT_KNOWN_TO_ENFORCE)
    )
    def test_a_client_that_may_write_without_a_login_is_listed(
        self, tmp_path: Path, change: dict[str, Any]
    ) -> None:
        """List what may be another's than PBM's unless authentication is enforced."""
        operations = [
            connection("sdk", None),
            connection("mongorestore", None),
            silent_connection(),
            connection("mongorestore", "admin.om_pbm"),
            connection("pbm-agent", None),
        ]

        state = self._state(
            tmp_path, _pbm_world() | {"operations": operations} | change
        )

        assert state.clients is not None
        assert {(client.application, client.user) for client in state.clients} == {
            ("sdk", None),
            ("mongorestore", None),
            (None, None),
        }
        assert state.connections_left_out == len(operations) - len(state.clients)

    def test_a_mongorestore_of_another_user_is_a_client(self, tmp_path: Path) -> None:
        """List one run by hand on PBM's own host, beside PBM's."""
        operations = [
            connection("mongorestore", None, client="127.0.0.1:4000", active=True),
            connection("mongorestore", "admin.om_pbm", client="127.0.0.1:4001"),
            connection("mongorestore", None, client="127.0.0.1:4002", active=True),
            connection("mongorestore", "admin.root", client="127.0.0.1:4003"),
            connection("mongorestore2", None),
        ]

        state = self._state(tmp_path, _pbm_world() | {"operations": operations})

        assert state.clients is not None
        assert [(client.application, client.user) for client in state.clients] == [
            ("mongorestore", "admin.root"),
            ("mongorestore2", None),
        ]
        assert state.connections_left_out == len(operations) - len(state.clients)

    def test_commands_records_and_locks_join_by_id(self, tmp_path: Path) -> None:
        """Report a running restore with every part under the command's id."""
        world = _pbm_world(
            pbmCmd=[_command(COMMAND_ID), {"_id": "x", "cmd": "backup", "ts": 1}],
            pbmRestores=[_record()],
            pbmLock=[_lock(995)],
            pbmLockOp=[_lock(400, opid=None, type="delete")],
        )

        before = int(time.time())

        state = self._state(tmp_path, world)

        assert before <= state.read_at <= time.time()
        assert (state.member, state.replica_set) == ("node-1:27017", "rs0")
        assert (state.cluster_time, state.write_block_mode) == (1000, 1)
        assert [command.model_dump() for command in state.commands] == [
            {
                "id": COMMAND_ID,
                "name": RESTORE_NAME,
                "backup": BACKUP_NAME,
                "sent_at": 900,
                "has_record": True,
            }
        ]
        (record,) = state.records
        assert record.model_dump() == {
            "id": COMMAND_ID,
            "name": RESTORE_NAME,
            "backup": BACKUP_NAME,
            "type": "logical",
            "status": "running",
            "started_at": 901,
            "changed_at": 905,
            "heartbeat_at": 990,
            "data_dropped": True,
            "error_code": None,
            "error_namespace": None,
        }
        assert [(lock.id, lock.type, lock.heartbeat_at) for lock in state.locks] == [
            (COMMAND_ID, "restore", 995),
            (None, "delete", 400),
        ]

    def test_a_command_without_a_record_waits(self, tmp_path: Path) -> None:
        """List the newest command first, told apart by its record."""
        world = _pbm_world(
            pbmCmd=[
                _command(COMMAND_ID),
                _command(_OTHER_ID, "2026-12-26T11:00:00Z", 950),
            ],
            pbmRestores=[_record()],
        )

        state = self._state(tmp_path, world)

        assert [(command.id, command.has_record) for command in state.commands] == [
            (_OTHER_ID, False),
            (COMMAND_ID, True),
        ]

    @pytest.mark.parametrize(
        ("change", "dropped", "code", "namespace"),
        [
            (
                {
                    "status": "error",
                    "error": "check cluster: a-literal",
                    "conditions": [{"status": "starting"}, {"status": "error"}],
                    "replsets": [{"status": "starting"}],
                },
                False,
                PbmRestoreErrorCode.FAILED,
                None,
            ),
            (
                {
                    "status": "error",
                    "error": (
                        "mongorestore: restore mongo dump (successes: 0 / fails: 0): "
                        "shop.capped: error restoring from archive on stdin: a-literal"
                    ),
                },
                True,
                PbmRestoreErrorCode.NAMESPACE_FAILED,
                "shop.capped",
            ),
            (
                {
                    "status": "starting",
                    "conditions": [{"status": "starting"}],
                    "replsets": [
                        {
                            "status": "error",
                            "error": "lost agent, last heartbeat: 5",
                            "conditions": [{"status": "cleanupCluster"}],
                        }
                    ],
                },
                True,
                PbmRestoreErrorCode.AGENT_LOST,
                None,
            ),
        ],
        ids=["before-the-drop", "one-namespace", "in-the-replica-set"],
    )
    def test_an_error_leaves_as_a_code(
        self,
        tmp_path: Path,
        change: dict[str, Any],
        code: PbmRestoreErrorCode,
        namespace: str | None,
        *,
        dropped: bool,
    ) -> None:
        """Report whether data was dropped, the code and the namespace, never the text."""
        state = self._state(tmp_path, _pbm_world(pbmRestores=[_record(**change)]))

        (record,) = state.records
        assert record.data_dropped is dropped
        assert record.error_code is code
        assert record.error_namespace == namespace

    def test_a_status_that_is_no_word_is_unknown(self, tmp_path: Path) -> None:
        """Repeat no text a record holds in place of a status."""
        state = self._state(
            tmp_path, _pbm_world(pbmRestores=[_record(status="a-literal x")])
        )

        assert state.records[0].status == "unknown"

    def test_the_named_restore_is_reported_however_old(self, tmp_path: Path) -> None:
        """Add the asked restore's record to the ten newest."""
        newer = [
            _record(name=f"2026-12-26T11:00:{number:02}Z", start_ts=2000 + number)
            for number in range(12)
        ]

        state = self._state(tmp_path, _pbm_world(pbmRestores=[_record(), *newer]))

        assert [record.name for record in state.records] == [
            *(f"2026-12-26T11:00:{number:02}Z" for number in range(11, 1, -1)),
            RESTORE_NAME,
        ]

    def test_commands_over_the_cap_are_cut_and_marked(self, tmp_path: Path) -> None:
        """Keep the newest commands and say that others were left out."""
        sent = [_command(f"{number:024x}", sent_at=number) for number in range(201)]

        state = self._state(tmp_path, _pbm_world(pbmCmd=sent))

        assert state.commands_truncated is True
        assert [command.sent_at for command in state.commands] == list(
            range(200, 0, -1)
        )

    def test_a_record_without_an_id_is_known_by_its_name(self, tmp_path: Path) -> None:
        """Report a record that holds no command's id, and count its command as taken."""
        world = _pbm_world(
            pbmCmd=[_command(COMMAND_ID)], pbmRestores=[_record() | {"opid": None}]
        )

        state = self._state(tmp_path, world)

        assert [(record.id, record.name) for record in state.records] == [
            (None, RESTORE_NAME)
        ]
        assert [command.has_record for command in state.commands] == [True]

    def test_a_primary_that_changed_gives_no_state(self, tmp_path: Path) -> None:
        """Write the word for no primary when another election came in between."""
        world = _pbm_world() | {"hellos": [_PRIMARY, _PRIMARY | {"electionId": "e2"}]}

        assert run_query(tmp_path, _RESTORE_STATE_QUERY, world) == "no_primary\n"


#: The question before a restart, as the restart step asks it.
_RESTART_READY_QUERY = _restart_ready_query(StepReport.PBM_BUSY_ELSEWHERE)
#: Every restore query, with the variables it needs.
_RESTORE_QUERIES = {
    "state": (_RESTORE_STATE_QUERY, {}),
    "start": (_RESTORE_READY_QUERY, {}),
    "restart": (_RESTART_READY_QUERY, {}),
    "withdraw": (_WITHDRAW_QUERY, {"OM_QUERY_NAME": RESTORE_NAME}),
    "write-block": (_WRITE_BLOCK_QUERY, {"OM_QUERY_ACTION": "read"}),
    "clean-records": (_CLEAN_RECORDS_QUERY, {"OM_QUERY_ACTION": "clean"}),
    "user": (
        _USER_QUERY,
        {
            "OM_QUERY_URI": _URI,
            "OM_QUERY_NAME": USER_NAME,
            "OM_QUERY_PASSWORD": USER_PASSWORD,
            "OM_QUERY_ROLES": "[]",
        },
    ),
}
_LOGIN_VARIABLES = {
    "OM_QUERY_URI": _URI,
    "OM_QUERY_NAME": USER_NAME,
    "OM_QUERY_PASSWORD": USER_PASSWORD,
}


class TestRestoreQueries:
    """Run the other restore queries against made-up replica sets."""

    @staticmethod
    def _done(tmp_path: Path) -> list[Any]:
        """Return what a query changed or logged in as.

        :param tmp_path: The test's temporary directory.
        :return: The entries, in order.
        """
        path = tmp_path / "member.json.done"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text("utf-8").splitlines()]

    @pytest.mark.parametrize("name", list(_RESTORE_QUERIES))
    def test_a_login_that_fails_has_its_own_word(
        self, tmp_path: Path, name: str
    ) -> None:
        """Tell a refused login from a cluster that cannot be read."""
        query, variables = _RESTORE_QUERIES[name]

        line = run_query(
            tmp_path, query, _pbm_world() | {"login_fails": True}, **variables
        )

        assert line == "login_failed\n"

    @pytest.mark.parametrize(
        "name", ["state", "restart", "withdraw", "write-block", "clean-records"]
    )
    def test_a_replica_set_without_a_primary_has_its_own_word(
        self, tmp_path: Path, name: str
    ) -> None:
        """Say so when the member answers and knows no primary."""
        query, variables = _RESTORE_QUERIES[name]
        world = _pbm_world() | {
            "unreachable": ["readPreference"],
            "hellos": [{"setName": "rs0", "time": 1}],
        }

        assert run_query(tmp_path, query, world, **variables) == "no_primary\n"

    @pytest.mark.parametrize("body", every_body())
    def test_no_query_returns_a_call_from_a_try(self, body: str) -> None:
        """Keep the server's errors inside, which only a real ``mongosh`` lets out."""
        returned_call = r"\btry \{(?:(?!\bcatch\b).)*?\breturn \w[\w.]*\("
        assert not re.search(returned_call, body, re.DOTALL)

    @pytest.mark.parametrize("name", ["start", "user"])
    def test_a_secondary_does_nothing(self, tmp_path: Path, name: str) -> None:
        """Refuse on a member that is not the primary."""
        query, variables = _RESTORE_QUERIES[name]
        world = _pbm_world(pbmAgents=[_AGENT]) | {
            "hellos": [_PRIMARY | {"isWritablePrimary": False}]
        }

        assert run_query(tmp_path, query, world, **variables) == "not_primary\n"
        assert self._done(tmp_path) == []

    @pytest.mark.parametrize(
        "agents",
        [
            [],
            [_AGENT | {"n": "node-2:27017"}],
            [_AGENT | {"stors": {"ok": False}}],
            [_AGENT | {"hb": {"$t": 969}}],
        ],
        ids=["none", "another-members", "not-ok", "silent"],
    )
    def test_a_start_needs_the_primarys_own_agent(
        self, tmp_path: Path, agents: list[dict[str, Any]]
    ) -> None:
        """Send nothing while the agent that would take the restore is not well."""
        world = _pbm_world(pbmAgents=agents)

        assert run_query(tmp_path, _RESTORE_READY_QUERY, world) == "agent_not_ready\n"

    @pytest.mark.parametrize(
        "query", [_RESTORE_READY_QUERY, _RESTART_READY_QUERY], ids=["start", "restart"]
    )
    @pytest.mark.parametrize(
        ("commands", "settled", "word"),
        [
            ([], "", "ready"),
            ([_command(COMMAND_ID)], "", "ready"),
            ([_command(_OTHER_ID, "2026-12-26T11:00:00Z")], "", "restore_waiting"),
            (
                [_command(_OTHER_ID, "2026-12-26T11:00:00Z")],
                COMMAND_ID,
                "restore_waiting",
            ),
            (
                [_command(_OTHER_ID, "2026-12-26T11:00:00Z")],
                f"{COMMAND_ID},{_OTHER_ID}",
                "ready",
            ),
        ],
        ids=["none", "taken", "waiting", "another-settled", "settled"],
    )
    def test_a_command_that_waits_stops_a_start_and_a_restart(
        self,
        tmp_path: Path,
        query: str,
        commands: list[dict[str, Any]],
        settled: str,
        word: str,
    ) -> None:
        """Pass over the settled commands and those with a record alone."""
        world = _pbm_world(
            pbmCmd=commands, pbmRestores=[_record(status="done")], pbmAgents=[_AGENT]
        )

        assert (
            run_query(tmp_path, query, world, OM_QUERY_SETTLED=settled) == f"{word}\n"
        )

    @pytest.mark.parametrize("collection", ["pbmLock", "pbmLockOp"])
    @pytest.mark.parametrize(
        ("heartbeat_at", "word"), [(970, "pbm_busy_elsewhere"), (969, "ready")]
    )
    def test_a_live_lock_stops_a_restart(
        self, tmp_path: Path, collection: str, heartbeat_at: int, word: str
    ) -> None:
        """Count a lock as alive for 30 seconds after its heartbeat, of any operation."""
        world = _pbm_world(**{collection: [_lock(heartbeat_at, type="backup")]})

        assert run_query(tmp_path, _RESTART_READY_QUERY, world) == f"{word}\n"

    def test_a_storage_key_step_names_a_live_lock_as_busy(self, tmp_path: Path) -> None:
        """Ask the same question with the word of that step."""
        world = _pbm_world(pbmLock=[_lock(970, type="backup")])
        query = _restart_ready_query(StepReport.PBM_BUSY)

        assert run_query(tmp_path, query, world) == "pbm_busy\n"

    @pytest.mark.parametrize(
        ("agent", "word"),
        [
            ({}, "ok"),
            ({"hb": {"$t": 1000}}, "silent"),
            ({"n": "node-2:27017"}, "silent"),
            (
                {"stors": {"ok": False, "e": "status code: 403, request id: x"}},
                "refused",
            ),
            ({"stors": {"ok": False, "e": "StatusCode: 401, RequestID: x"}}, "refused"),
            ({"stors": {"ok": False, "e": "status code: 404"}}, "silent"),
            ({"stors": {"ok": False, "e": "dial tcp: lookup host"}}, "silent"),
            ({"stors": {"ok": False}}, "silent"),
        ],
        ids=[
            "works",
            "old-heartbeat",
            "another-member",
            "refused",
            "refused-id",
            "no-bucket",
            "unreachable",
            "no-error",
        ],
    )
    def test_the_storage_is_read_from_the_members_new_agent(
        self, tmp_path: Path, agent: dict[str, Any], word: str
    ) -> None:
        """Count only a heartbeat newer than asked, and only a refusal of the key as one."""
        world = _pbm_world(pbmAgents=[_AGENT | {"hb": {"$t": 1001}} | agent])
        quick = _STORAGE_QUERY.replace(f"{_STORAGE_WAIT_S * 1000};", "50;")

        assert quick != _STORAGE_QUERY
        assert run_query(tmp_path, quick, world, OM_QUERY_SINCE="1") == f"{word}\n"

    @pytest.mark.parametrize(
        ("commands", "answer"),
        [
            ([_command(COMMAND_ID)], {"deleted": 1, "id": COMMAND_ID}),
            ([], {"deleted": 0, "id": None}),
            (
                [_command(_OTHER_ID, RESTORE_NAME.replace("80Z", "81Z"))],
                {"deleted": 0, "id": None},
            ),
        ],
        ids=["waiting", "none", "another-name"],
    )
    def test_a_withdraw_deletes_the_named_restore_alone(
        self, tmp_path: Path, commands: list[dict[str, Any]], answer: dict[str, Any]
    ) -> None:
        """Count what was deleted, and leave a command of another name."""
        line = run_query(
            tmp_path,
            _WITHDRAW_QUERY,
            _pbm_world(pbmCmd=commands),
            OM_QUERY_NAME=RESTORE_NAME,
        )

        assert json.loads(line) == answer

    @pytest.mark.parametrize(
        ("change", "word"),
        [
            ({"delete_error": 20}, "withdraw_unsupported"),
            ({"delete_error": 64}, "withdraw_failed"),
            ({"delete_keeps": True}, "withdraw_failed"),
            ({"taken": _record()}, "restore_started"),
        ],
        ids=["capped", "no-majority", "still-there", "taken-meanwhile"],
    )
    def test_a_withdraw_that_is_not_certain_says_why(
        self, tmp_path: Path, change: dict[str, Any], word: str
    ) -> None:
        """Never report a command as withdrawn that may be taken."""
        world = _pbm_world(pbmCmd=[_command(COMMAND_ID)]) | change

        line = run_query(tmp_path, _WITHDRAW_QUERY, world, OM_QUERY_NAME=RESTORE_NAME)

        assert line == f"{word}\n"

    def test_a_restore_that_started_is_not_withdrawn(self, tmp_path: Path) -> None:
        """Refuse by the record before a delete that would fail is tried."""
        world = _pbm_world(pbmCmd=[_command(COMMAND_ID)], pbmRestores=[_record()])

        line = run_query(
            tmp_path,
            _WITHDRAW_QUERY,
            world | {"delete_error": 64},
            OM_QUERY_NAME=RESTORE_NAME,
        )

        assert line == "restore_started\n"

    @pytest.mark.parametrize(
        ("action", "before", "after", "switched"),
        [
            ("read", 2, 2, []),
            ("on", 1, 2, [{"global": True}]),
            ("on", 2, 2, []),
            ("on", 3, 3, []),
            ("off", 2, 1, [{"global": False}]),
            ("off", 1, 1, []),
        ],
    )
    def test_the_write_block_is_switched_only_when_it_differs(
        self,
        tmp_path: Path,
        action: str,
        before: int,
        after: int,
        switched: list[dict[str, bool]],
    ) -> None:
        """Report the mode before and the one read after the switch."""
        world = _pbm_world() | {"mode": before, "privileges": _MAY_SWITCH}

        line = run_query(tmp_path, _WRITE_BLOCK_QUERY, world, OM_QUERY_ACTION=action)

        assert json.loads(line) == {
            "mode_before": before,
            "mode": after,
            "can_switch": True,
            "auth_enforced": True,
        }
        assert self._done(tmp_path) == switched

    @pytest.mark.parametrize(
        ("options", "enforced"),
        list(SECURITY_OPTIONS.values()),
        ids=list(SECURITY_OPTIONS),
    )
    def test_a_write_block_tells_whether_authentication_is_enforced(
        self, tmp_path: Path, options: dict[str, Any], *, enforced: bool
    ) -> None:
        """Answer yes or no, and none of the server's options."""
        world = _pbm_world() | {
            "privileges": _MAY_SWITCH,
            "options": {"parsed": options},
        }

        line = run_query(tmp_path, _WRITE_BLOCK_QUERY, world, OM_QUERY_ACTION="read")

        assert json.loads(line) == {
            "mode_before": 1,
            "mode": 1,
            "can_switch": True,
            "auth_enforced": enforced,
        }

    @pytest.mark.parametrize(
        ("change", "enforced"),
        list(zip(NOT_KNOWN_TO_ENFORCE.values(), [False, None, None], strict=True)),
        ids=list(NOT_KNOWN_TO_ENFORCE),
    )
    @pytest.mark.parametrize(
        ("action", "before", "after"), [("read", 1, 1), ("on", 1, 2), ("off", 2, 1)]
    )
    def test_a_write_block_is_switched_without_authentication_too(
        self,
        tmp_path: Path,
        action: str,
        before: int,
        after: int,
        change: dict[str, Any],
        *,
        enforced: bool | None,
    ) -> None:
        """Read and switch as with it, and say that it is off or not known."""
        world = _pbm_world() | {"mode": before, "privileges": _MAY_SWITCH} | change

        line = run_query(tmp_path, _WRITE_BLOCK_QUERY, world, OM_QUERY_ACTION=action)

        assert json.loads(line) == {
            "mode_before": before,
            "mode": after,
            "can_switch": True,
            "auth_enforced": enforced,
        }
        assert len(self._done(tmp_path)) == (before != after)

    @pytest.mark.parametrize(
        "change",
        [
            {"mode": None},
            {"fcv": {"version": "5.0"}},
            {"privileges": []},
            {
                "privileges": [
                    {"resource": {"db": "", "collection": ""}, "actions": ["anyAction"]}
                ]
            },
        ],
        ids=["no-such-mode", "old-fcv", "no-privilege", "not-on-the-cluster"],
    )
    def test_a_write_block_that_cannot_be_switched_is_read_but_not_tried(
        self, tmp_path: Path, change: dict[str, Any]
    ) -> None:
        """Say so on a reading, and refuse a switch before the command."""
        world = _pbm_world() | {"privileges": _MAY_SWITCH} | change

        read = run_query(tmp_path, _WRITE_BLOCK_QUERY, world, OM_QUERY_ACTION="read")
        on = run_query(tmp_path, _WRITE_BLOCK_QUERY, world, OM_QUERY_ACTION="on")

        assert json.loads(read)["can_switch"] is False
        assert on == "write_block_unavailable\n"
        assert self._done(tmp_path) == []

    @pytest.mark.parametrize(
        ("action", "modes", "answered", "switched"),
        [
            ("read", [0, 0, 2], (2, 2), []),
            ("on", [0, 1, 2], (1, 2), [{"global": True}]),
            ("on", [1, 0, 0, 0, 0, 2], (1, 2), [{"global": True}]),
            ("off", [0, 2, 0, 1], (2, 1), [{"global": False}]),
            ("on", [0, 2], (2, 2), []),
        ],
        ids=["read", "before-on", "after-on", "around-off", "already-on"],
    )
    def test_a_mode_the_server_does_not_know_yet_is_read_again(
        self,
        tmp_path: Path,
        action: str,
        modes: list[int],
        answered: tuple[int, int],
        switched: list[dict[str, bool]],
    ) -> None:
        """Wait for the mode, and send the switch once."""
        world = _pbm_world() | {"modes": modes, "privileges": _MAY_SWITCH}

        line = run_query(tmp_path, _WRITE_BLOCK_QUERY, world, OM_QUERY_ACTION=action)

        assert json.loads(line) == {
            "mode_before": answered[0],
            "mode": answered[1],
            "can_switch": True,
            "auth_enforced": True,
        }
        assert self._done(tmp_path) == switched

    @pytest.mark.parametrize(
        ("action", "modes", "switched"),
        [
            ("read", [0], []),
            ("on", [0], []),
            ("on", [1, 0], [{"global": True}]),
            ("off", [2, 0], [{"global": False}]),
        ],
        ids=["read", "before", "after-on", "after-off"],
    )
    def test_a_mode_that_stays_unknown_ends_the_query(
        self,
        tmp_path: Path,
        action: str,
        modes: list[int],
        switched: list[dict[str, bool]],
    ) -> None:
        """Answer nothing, neither a mode nor its absence, and switch at most once."""
        world = _pbm_world() | {"modes": modes, "privileges": _MAY_SWITCH}

        with pytest.raises(subprocess.CalledProcessError) as ended:
            run_query(tmp_path, _WRITE_BLOCK_QUERY, world, OM_QUERY_ACTION=action)

        assert b"write block is not known" in ended.value.stderr
        assert not (tmp_path / "written.json").exists()
        assert self._done(tmp_path) == switched

    @pytest.mark.parametrize("action", ["on", "off"])
    def test_a_check_is_refused_a_switch_on_the_host(
        self, tmp_path: Path, action: str
    ) -> None:
        """Send no command, though the server and the user would allow it."""
        world = _pbm_world() | {
            "mode": 1 if action == "on" else 2,
            "privileges": _MAY_SWITCH,
        }

        line = run_query(
            tmp_path,
            _WRITE_BLOCK_QUERY,
            world,
            OM_QUERY_ACTION=action,
            OM_QUERY_READ_ONLY="1",
        )

        assert line == "write_block_unavailable\n"
        assert self._done(tmp_path) == []

    @pytest.mark.parametrize("mode", [1, 2])
    def test_a_check_reads_whether_the_block_can_be_switched(
        self, tmp_path: Path, mode: int
    ) -> None:
        """Answer with and without a block, and change neither."""
        world = _pbm_world() | {"mode": mode, "privileges": _MAY_SWITCH}

        line = run_query(
            tmp_path,
            _WRITE_BLOCK_QUERY,
            world,
            OM_QUERY_ACTION="read",
            OM_QUERY_READ_ONLY="1",
        )

        assert json.loads(line) == {
            "mode_before": mode,
            "mode": mode,
            "can_switch": True,
            "auth_enforced": True,
        }
        assert self._done(tmp_path) == []

    @pytest.mark.parametrize("change", [{"switch_error": 13}, {"switch_ignored": True}])
    def test_a_switch_without_its_effect_failed(
        self, tmp_path: Path, change: dict[str, Any]
    ) -> None:
        """Fail on the server's error and on a mode that did not follow."""
        world = _pbm_world() | {"privileges": _MAY_SWITCH} | change

        line = run_query(tmp_path, _WRITE_BLOCK_QUERY, world, OM_QUERY_ACTION="on")

        assert line == "write_block_failed\n"

    @pytest.mark.parametrize("mode", list(RolesMode))
    @pytest.mark.parametrize("accounts", [[], [USER_NAME]], ids=["missing", "there"])
    @pytest.mark.parametrize("host", ["localhost", "127.0.0.1"])
    def test_a_user_is_written_and_then_logs_in(
        self, tmp_path: Path, host: str, accounts: list[str], mode: RolesMode
    ) -> None:
        """Set the password and the roles, then log in, over ``127.0.0.1`` alone."""
        query, variables = _RESTORE_QUERIES["user"]
        roles = [{"role": "readWrite", "db": "shop"}]
        password = {"pwd": USER_PASSWORD}
        expected = {
            (False, "replace"): [{"createUser": USER_NAME, "roles": roles} | password],
            (False, "add"): [{"createUser": USER_NAME, "roles": roles} | password],
            (True, "replace"): [{"updateUser": USER_NAME, "roles": roles} | password],
            (True, "add"): [
                {"updateUser": USER_NAME} | password,
                {"grantRolesToUser": USER_NAME, "roles": roles},
            ],
        }[bool(accounts), mode.value]
        world = _pbm_world() | {"accounts": accounts, "logs_uris": True}

        line = run_query(
            tmp_path,
            query,
            world,
            **variables
            | {
                "OM_QUERY_ROLES": json.dumps(roles),
                "OM_QUERY_ACTION": mode.value,
                "OM_QUERY_URI": _URI.replace("localhost", host),
            },
        )

        assert json.loads(line) == {"username": USER_NAME, "created": not accounts}
        uri, *written, own_uri, login = self._done(tmp_path)
        majority = {"writeConcern": {"w": "majority", "wtimeout": 30_000}}
        assert written == [command | majority for command in expected]
        member = f"127.0.0.1:{_PORT}/"
        assert uri.startswith(
            f"mongodb://{PBM_USER}:{_ENCODED}@{member}?authSource=admin&directConnection=true&"
        )
        assert own_uri.startswith(f"mongodb://{member}?directConnection=true&")
        assert login == {"user": USER_NAME, "password": USER_PASSWORD}

    @pytest.mark.parametrize(
        "uri",
        [
            f"mongodb://{PBM_USER}:x@node-2:{_PORT}/?authSource=admin",
            f"mongodb://{PBM_USER}:x@localhost:{_PORT},node-2:{_PORT}/?authSource=admin",
            f"mongodb://{PBM_USER}:x@localhost:{_PORT}/?authSource=admin&proxyHost=node-2",
            f"mongodb://localhost:{_PORT}/?authSource=admin",
            f"mongodb+srv://{PBM_USER}:x@localhost/?authSource=admin",
        ],
        ids=["another-host", "two-hosts", "more-options", "no-login", "srv"],
    )
    def test_a_user_is_not_written_over_another_string(
        self, tmp_path: Path, uri: str
    ) -> None:
        """Open no connection with a string PMM does not write."""
        query, variables = _RESTORE_QUERIES["user"]
        world = _pbm_world() | {"logs_uris": True}

        line = run_query(tmp_path, query, world, **variables | {"OM_QUERY_URI": uri})

        assert line == "no_connection\n"
        assert self._done(tmp_path) == []

    @pytest.mark.parametrize(
        ("refusals", "logged_in"), [([], True), ([18], True), ([18, 18], False)]
    )
    @pytest.mark.parametrize("primary", [True, False], ids=["primary", "secondary"])
    def test_a_login_is_tried_on_the_member_alone(
        self,
        tmp_path: Path,
        refusals: list[int],
        *,
        logged_in: bool,
        primary: bool,
    ) -> None:
        """Try once more after a refusal, over ``127.0.0.1`` alone, and name the member."""
        world = _pbm_world() | {
            "logs_uris": True,
            "hellos": [_PRIMARY if primary else {"secondary": True}],
            "auth_error": [*refusals, 0],
        }

        line = run_query(tmp_path, _LOGIN_QUERY, world, **_LOGIN_VARIABLES)

        assert json.loads(line) == {
            "username": USER_NAME,
            "logged_in": logged_in,
            "primary": primary,
        }
        done = self._done(tmp_path)
        uris = [entry for entry in done if isinstance(entry, str)]
        assert len(uris) == min(len(refusals) + 1, 2)
        assert {uri.split("&")[0] for uri in uris} == {
            f"mongodb://127.0.0.1:{_PORT}/?directConnection=true"
        }
        assert [entry for entry in done if entry not in uris] == [
            {"slept": _LOGIN_PAUSE_MS}
        ] * bool(refusals) + [
            {"user": USER_NAME, "password": USER_PASSWORD}
        ] * logged_in

    def test_the_second_try_names_the_member_as_it_is_then(
        self, tmp_path: Path
    ) -> None:
        """Say that a member which stepped down in between was no primary."""
        world = _pbm_world() | {
            "hellos": [_PRIMARY, {"secondary": True}],
            "auth_error": 18,
        }

        line = run_query(tmp_path, _LOGIN_QUERY, world, **_LOGIN_VARIABLES)

        assert json.loads(line)["primary"] is False

    @pytest.mark.parametrize(
        "change",
        [
            {"unreachable": ["127.0.0.1"]},
            {"auth_error": 91},
            {"auth_error": [18, 91]},
            {"hellos": [{"arbiterOnly": True}], "auth_error": 18},
        ],
        ids=["unreachable", "shutting-down", "refused-then-shutting-down", "arbiter"],
    )
    def test_a_member_that_cannot_tell_says_nothing_of_a_login(
        self, tmp_path: Path, change: dict[str, Any]
    ) -> None:
        """End without an answer, which the step reports as not read."""
        with pytest.raises(subprocess.CalledProcessError):
            run_query(tmp_path, _LOGIN_QUERY, _pbm_world() | change, **_LOGIN_VARIABLES)

        assert not (tmp_path / "written.json").exists()

    def test_a_login_needs_the_port_of_a_string_pmm_stores(
        self, tmp_path: Path
    ) -> None:
        """Try no login with a string of another form."""
        variables = _LOGIN_VARIABLES | {
            "OM_QUERY_URI": _URI.replace("localhost", "node-2")
        }

        line = run_query(tmp_path, _LOGIN_QUERY, _pbm_world(), **variables)

        assert line == "no_connection\n"
        assert self._done(tmp_path) == []

    def test_a_user_that_cannot_be_given_a_role_is_not_restored(
        self, tmp_path: Path
    ) -> None:
        """Fail when the roles could not be added, though the password was set."""
        query, variables = _RESTORE_QUERIES["user"]
        world = _pbm_world() | {"accounts": [USER_NAME], "grant_error": 31}

        line = run_query(
            tmp_path, query, world, **variables | {"OM_QUERY_ACTION": "add"}
        )

        assert line == "users_not_restored\n"

    @pytest.mark.parametrize("change", [{"user_error": 31}, {"auth_error": 18}])
    def test_a_user_that_cannot_log_in_is_not_restored(
        self, tmp_path: Path, change: dict[str, Any]
    ) -> None:
        """Answer with one word, never with the server's error or the password."""
        query, variables = _RESTORE_QUERIES["user"]

        line = run_query(tmp_path, query, _pbm_world() | change, **variables)

        assert line == "users_not_restored\n"


#: Every field of a storage that PBM 2.18.0 masks as a secret, by the storage's name in a
#: configuration: the ``MaskedString`` fields of its types, by their names in BSON.
_PBM_MASKED_FIELDS: Mapping[str, tuple[str, ...]] = {
    "s3": (
        "credentials.access-key-id",
        "credentials.secret-access-key",
        "credentials.session-token",
        "credentials.vault.secret",
        "credentials.vault.token",
        "serverSideEncryption.sseCustomerKey",
    ),
    "minio": (
        "credentials.access-key-id",
        "credentials.secret-access-key",
        "credentials.session-token",
    ),
    "gcs": ("credentials.clientEmail", "credentials.privateKey"),
    "azure": ("credentials.key",),
    "oss": (
        "credentials.accessKeyId",
        "credentials.accessKeySecret",
        "credentials.securityToken",
        "credentials.roleArn",
        "credentials.sessionName",
        "serverSideEncryption.encryptionKeyId",
    ),
    "oci": (
        "credentials.userPrincipal.tenancy",
        "credentials.userPrincipal.user",
        "credentials.userPrincipal.fingerprint",
        "credentials.userPrincipal.privateKey",
        "credentials.userPrincipal.privateKeyPassphrase",
        "serverSideEncryption.sseCustomerKey",
    ),
}


def _keyed_storage(name: str, fields: Sequence[str]) -> dict[str, Any]:
    """Return a storage as PBM stores it, with a canary in each of some fields.

    :param name: The storage's name.
    :param fields: The fields, with a dot before each nested name.
    :return: The storage's document.
    """
    options: dict[str, Any] = {"bucket": "kept-bucket"}
    for field_path in fields:
        *parents, last = field_path.split(".")
        part = options
        for parent in parents:
            part = part.setdefault(parent, {})
        part[last] = f"canary-ż-{field_path}"
    return {"type": name, name: options}


def _keyed_world(storage: Mapping[str, Any]) -> dict[str, Any]:
    """Return a made-up replica set whose PBM records all carry a storage.

    :param storage: The storage's document.
    :return: The replica set, with one record more that carries none.
    """
    return _pbm_world(
        pbmConfig=[
            {"_id": "main", "storage": storage, "pitr": {"enabled": False}},
            {"_id": "profile", "name": "second", "profile": True, "storage": storage},
        ],
        pbmBackups=[
            {"_id": "b1", "name": BACKUP_NAME, "store": storage},
            {"_id": "b2", "name": "old", "store": {"type": "filesystem"}},
        ],
        pbmCmd=[
            {"_id": "c1", "cmd": "addConfigProfile", "profile": {"storage": storage}}
        ],
    )


def _records_count(found: int, changed: int, left: int) -> dict[str, int]:
    """Return the counts of one collection.

    :param found: The documents that held a key.
    :param changed: The changed ones.
    :param left: Those that still hold one.
    :return: The counts, without the collection's name.
    """
    return {"found": found, "changed": changed, "left": left}


class TestCleanRecordsQuery:
    """Run the query that cleans PBM's records against made-up replica sets."""

    @staticmethod
    def _counts(
        tmp_path: Path,
        world: Mapping[str, Any],
        *,
        action: PbmRecordsAction = PbmRecordsAction.CLEAN,
        query: str = _CLEAN_RECORDS_QUERY,
    ) -> dict[str, dict[str, int]]:
        """Run the query and return its counts.

        :param tmp_path: The test's temporary directory.
        :param world: The replica set.
        :param action: What to do.
        :param query: The query.
        :return: The counts by collection, which the step's reader accepts.
        """
        line = run_query(tmp_path, query, world, OM_QUERY_ACTION=action.value)
        assert "canary" not in line
        result = CleanPbmRecordsResult.model_validate(
            {"kind": BackupStepKind.CLEAN_PBM_RECORDS, **json.loads(line)}
        )
        return {
            count.name: count.model_dump(exclude={"name"})
            for count in result.collections
        }

    @pytest.mark.parametrize("storage", list(_PBM_MASKED_FIELDS))
    def test_no_field_that_pbm_masks_stays(self, tmp_path: Path, storage: str) -> None:
        """Remove every one, wherever a record carries the storage, and keep the rest."""
        fields = _PBM_MASKED_FIELDS[storage]
        world = _keyed_world(_keyed_storage(storage, fields))

        counts = self._counts(tmp_path, world)

        assert counts == {
            "pbmConfig": _records_count(2, 2, 0),
            "pbmBackups": _records_count(1, 1, 0),
            "pbmCmd": _records_count(1, 1, 0),
        }
        changed = TestRestoreQueries._done(tmp_path)
        assert [entry["_id"] for entry in changed] == ["main", "profile", "b1", "c1"]
        assert "canary" not in json.dumps(changed)
        assert all("kept-bucket" in json.dumps(entry) for entry in changed)

    @pytest.mark.parametrize(
        "name", ["sseCustomerKey", "SSECUSTOMERKEY", "Credentials"]
    )
    def test_a_key_is_found_in_any_case_and_depth(
        self, tmp_path: Path, name: str
    ) -> None:
        """Find a field by its name alone, in a list too."""
        world = _pbm_world(
            pbmConfig=[{"_id": "main", "a": {"b": [{"c": 1}, {name: "canary"}]}}]
        )

        counts = self._counts(tmp_path, world)

        assert counts["pbmConfig"] == _records_count(1, 1, 0)
        assert "canary" not in json.dumps(TestRestoreQueries._done(tmp_path))

    @pytest.mark.parametrize(
        "held",
        [
            {},
            None,
            "",
            {"access-key-id": "", "vault": {"token": None}},
            {"key": "xxx", "number": 0},
            {"insecure": True, "verify": False},
        ],
        ids=["empty-block", "null", "empty", "empty-fields", "overwritten", "switch"],
    )
    def test_a_field_without_a_key_is_none(self, tmp_path: Path, held: object) -> None:
        """Count and change nothing where PBM stored an empty field."""
        world = _pbm_world(pbmConfig=[{"_id": "main", "credentials": held}])

        counts = self._counts(tmp_path, world)

        assert counts["pbmConfig"] == _records_count(0, 0, 0)
        assert TestRestoreQueries._done(tmp_path) == []

    def test_a_reading_changes_nothing(self, tmp_path: Path) -> None:
        """Count what a clean-up would find."""
        world = _keyed_world(_keyed_storage("azure", _PBM_MASKED_FIELDS["azure"]))

        counts = self._counts(tmp_path, world, action=PbmRecordsAction.READ)

        assert counts == {
            "pbmConfig": _records_count(2, 0, 2),
            "pbmBackups": _records_count(1, 0, 1),
            "pbmCmd": _records_count(1, 0, 1),
        }
        assert TestRestoreQueries._done(tmp_path) == []

    @pytest.mark.parametrize("action", list(PbmRecordsAction))
    @pytest.mark.parametrize("collection", ["pbmLock", "pbmLockOp"])
    def test_a_live_operation_stops_both(
        self, tmp_path: Path, collection: str, action: PbmRecordsAction
    ) -> None:
        """Touch nothing beside an agent that still works."""
        world = _keyed_world(_keyed_storage("azure", _PBM_MASKED_FIELDS["azure"]))
        world["pbm"][collection] = [_lock(970, type="resync")]

        line = run_query(
            tmp_path, _CLEAN_RECORDS_QUERY, world, OM_QUERY_ACTION=action.value
        )

        assert line == "pbm_busy\n"
        assert TestRestoreQueries._done(tmp_path) == []

    def test_an_old_lock_stops_nothing(self, tmp_path: Path) -> None:
        """Clean up after an agent that was killed at its work."""
        world = _keyed_world(_keyed_storage("azure", _PBM_MASKED_FIELDS["azure"]))
        world["pbm"]["pbmLock"] = [_lock(969)]

        assert self._counts(tmp_path, world)["pbmConfig"] == _records_count(2, 2, 0)

    def test_a_capped_collection_of_a_fixed_size_is_overwritten(
        self, tmp_path: Path
    ) -> None:
        """Keep each text's length in bytes where the server refuses another size."""
        storage = _keyed_storage("oci", _PBM_MASKED_FIELDS["oci"])
        world = _keyed_world(storage) | {"size_fixed": "pbmCmd"}

        counts = self._counts(tmp_path, world)

        assert counts["pbmCmd"] == _records_count(1, 1, 0)
        command = TestRestoreQueries._done(tmp_path)[-1]
        options = command["profile"]["storage"]["oci"]
        key = f"canary-ż-{_PBM_MASKED_FIELDS['oci'][0]}"
        assert options["credentials"]["userPrincipal"]["tenancy"] == "x" * len(
            key.encode()
        )
        assert "canary" not in json.dumps(command)

    @pytest.mark.parametrize(
        ("held", "after"),
        [
            ({"key": "canary", "number": 7}, {"key": "x" * 6, "number": 0}),
            ({"number": 7, "insecure": True}, {"number": 0, "insecure": True}),
        ],
        ids=["text-and-number", "number"],
    )
    def test_a_number_is_overwritten_too(
        self, tmp_path: Path, held: dict[str, object], after: dict[str, object]
    ) -> None:
        """Leave no number of a key, and a switch, which is none, as it is."""
        world = _pbm_world(pbmCmd=[{"_id": "c1", "credentials": held}])

        counts = self._counts(tmp_path, world | {"size_fixed": "pbmCmd"})

        assert counts["pbmCmd"] == _records_count(1, 1, 0)
        assert TestRestoreQueries._done(tmp_path)[-1]["credentials"] == after

    def test_a_key_that_is_neither_text_nor_number_cannot_be_overwritten(
        self, tmp_path: Path
    ) -> None:
        """Say that it is left, rather than count a part of the change as all of it."""
        held = {"key": "canary", "raw": {"_bsontype": "Binary"}}
        world = _pbm_world(pbmCmd=[{"_id": "c1", "credentials": held}])

        counts = self._counts(tmp_path, world | {"size_fixed": "pbmCmd"})

        assert counts["pbmCmd"] == _records_count(1, 1, 1)

    def test_a_refused_write_leaves_the_key(self, tmp_path: Path) -> None:
        """Count what a user without the right to write could not change."""
        world = _keyed_world(_keyed_storage("azure", _PBM_MASKED_FIELDS["azure"]))

        counts = self._counts(tmp_path, world | {"update_error": 13})

        assert counts["pbmConfig"] == _records_count(2, 0, 2)

    @pytest.mark.parametrize(
        ("late_reads", "wait_ms", "left"), [(9, 30_000, 0), (99, 0, 2)]
    )
    def test_a_change_counts_once_most_members_have_it(
        self, tmp_path: Path, late_reads: int, wait_ms: int, left: int
    ) -> None:
        """Read again until they do, and count the rest as left when they do not."""
        world = _keyed_world(_keyed_storage("azure", _PBM_MASKED_FIELDS["azure"]))
        query = _CLEAN_RECORDS_QUERY.replace(
            f"Date.now() + {_MAJORITY_WAIT_MS};", f"Date.now() + {wait_ms};"
        )

        counts = self._counts(tmp_path, world | {"late_reads": late_reads}, query=query)

        assert f"Date.now() + {wait_ms};" in query
        assert counts["pbmConfig"] == _records_count(2, 2, left)


class TestCleanRecordsRun:
    """Run the step that cleans PBM's records for real against stubbed host commands."""

    @pytest.mark.parametrize(
        ("action", "left", "reason"),
        [
            (PbmRecordsAction.CLEAN, 0, None),
            (PbmRecordsAction.CLEAN, 12, HostStepReason.SECRETS_LEFT),
            (PbmRecordsAction.READ, 12, None),
        ],
        ids=["clean", "left", "read"],
    )
    def test_only_a_clean_up_fails_for_a_key_that_is_left(
        self,
        tmp_path: Path,
        action: PbmRecordsAction,
        left: int,
        reason: HostStepReason | None,
    ) -> None:
        """Report the counts either way, on a member that lost the agent's string."""
        counts = [
            {"name": name, **_records_count(12, 0, number)}
            for name, number in (("pbmConfig", 0), ("pbmBackups", left), ("pbmCmd", 0))
        ]

        run = run_step(
            tmp_path,
            CLEAN_RECORDS_BODIES[action],
            secret=connection_uri(SecretStr(_PASSWORD), _PORT, "pmm automation"),
            STUB_MONGOSH_WRITES=json.dumps(
                {"collections": counts}, separators=(",", ":")
            ),
        )

        outcome = backup_outcome(run, BackupStepKind.CLEAN_PBM_RECORDS)
        assert run.returncode == int(reason is not None)
        assert outcome.reason is reason
        assert isinstance(outcome.summary, CleanPbmRecordsResult)
        assert outcome.summary.model_dump()["collections"] == counts
        printed = run.argv + run.stdout + run.stderr
        assert not any(form in printed for form in secret_forms())

    def test_a_live_operation_ends_the_step_without_counts(
        self, tmp_path: Path
    ) -> None:
        """Report the word the query wrote."""
        run = run_step(
            tmp_path,
            CLEAN_RECORDS_BODIES[PbmRecordsAction.CLEAN],
            secret=connection_uri(SecretStr(_PASSWORD), _PORT, "pmm automation"),
            STUB_MONGOSH_WRITES=HostStepReason.PBM_BUSY.value,
        )

        outcome = backup_outcome(run, BackupStepKind.CLEAN_PBM_RECORDS)
        assert run.returncode == 1
        assert (outcome.reason, outcome.summary) == (HostStepReason.PBM_BUSY, None)
