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

"""Render the credentialed DB-ops step scripts and read back their typed outcome.

Four steps share this module: ``createUser`` provisions PMM's automation user on an
already-running replica set, and ``dropUser`` removes it again when the cluster is
released; the service-user steps create or update another user and its custom roles
as the automation user, and drop them again. Each runs once against the member the
dispatch targets and connects
``directConnection`` to that member's local mongod rather than through a replica-set
URI: ``createUser`` carries the new user's password in clear inside the command
(SCRAM protects only the login handshake), so a routed connection would send it
across the network, while a local connection on the primary's own host keeps it off
the wire. The member the dispatch targets is resolved fresh by pmm-managed each
dispatch, so each step checks ``hello().isWritablePrimary`` first and reports
:attr:`DbopsOutcome.NOT_PRIMARY` without acting when it ran against a member an
election has since demoted.

The outcome never rides the exit code: ``exec-artifact`` launches the script
through GNU ``xargs``, which collapses every status from 1 to 125 to 123, so a
distinct exit code could not survive. The script instead always exits 0 and prints
exactly one :data:`OUTCOME_MARKER`-prefixed line carrying a per-dispatch nonce and
the outcome; :func:`parse_outcome` reads it back from the task's output and
:data:`OUTCOME_RESULT_KIND` maps it to a typed step result. A script that crashes
before printing a marker exits non-zero, the task fails, and the step reports
:attr:`~app.extensions.apps.shared.om.step_contract.StepResultKind.FAILED`.

The connection authenticates inside the script body, never on ``mongosh``'s argv,
and the script carries no secret on any process's command line: the JS is written
to a ``0600`` ``mktemp`` file under ``umask 077`` and read with ``--file``. The
script deletes itself as its first action so the credential-bearing body does not
outlive the run on the node, and a per-dispatch nonce keeps its content unique so
its digest cannot be used to brute-force a human-chosen password offline.

The service-user scripts are rendered by the shared runner
(:func:`~app.extensions.apps.shared.om.exec_artifact.render_script`): ``bash`` under
``set -euo pipefail`` and ``timeout``, salted per render, with the JS staged in a
private directory on the ``/dev/shm`` tmpfs. A member without that tmpfs fails the
step before anything is written.
"""

import json
import secrets
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.extensions.apps.om_dbops.models import CustomRoleTemplate
from app.extensions.apps.shared.om.exec_artifact import DEFAULT_TIMEOUT_S, render_script
from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind

__all__ = [
    "CUSTOM_ROLE_DEFINITIONS",
    "OUTCOME_MARKER",
    "OUTCOME_RESULT_KIND",
    "CustomRoleDefinition",
    "DbopsOutcome",
    "build_create_user_script",
    "build_drop_service_user_script",
    "build_drop_user_script",
    "build_service_user_script",
    "new_dispatch_nonce",
    "outcome_result",
    "parse_outcome",
]

#: The prefix of the one line the script prints to carry its outcome. Followed by
#: the per-dispatch nonce and the outcome value, colon-separated, so a line a
#: connection banner or a mongosh notice happens to emit cannot be mistaken for it.
OUTCOME_MARKER = "OM_DBOPS_RESULT"

#: How long the client waits to connect to and select the local mongod before it
#: gives up, so a dispatch to an unreachable or wedged member fails fast rather
#: than hanging until the step's own deadline.
CONNECT_TIMEOUT_MS = 10000


class DbopsOutcome(StrEnum):
    """Name the typed outcome one DB-ops dispatch reports.

    Document the value space the step scripts share: a create reports created,
    updated, not-primary or unauthorized; a drop reports dropped, not-found,
    not-primary or unauthorized. A member's own name tells the rest.

    :cvar NOT_FOUND: What the drop removes was already absent, so a drop converges on
        a retry after a dropped reply.
    :cvar NOT_PRIMARY: The targeted member is not the writable primary, so nothing
        was written; pmm-managed re-resolves the primary and dispatches again.
    :cvar UNAUTHORIZED: The connecting credential lacks the privilege to manage
        users, so the step is blocked until the credential is granted it.
    """

    CREATED = "created"
    UPDATED = "updated"
    DROPPED = "dropped"
    NOT_FOUND = "not_found"
    NOT_PRIMARY = "not_primary"
    UNAUTHORIZED = "unauthorized"


#: Map each outcome to the typed step result pmm-managed copies onto its step. A
#: created, updated or dropped user and an already-absent one are all proven states;
#: a non-primary target is inconclusive and retried, never a block that would fail
#: the operation on an election; an unauthorized credential blocks the step so a
#: Resume under a granted credential still completes it.
OUTCOME_RESULT_KIND: Mapping[DbopsOutcome, StepResultKind] = {
    DbopsOutcome.CREATED: StepResultKind.OK,
    DbopsOutcome.UPDATED: StepResultKind.OK,
    DbopsOutcome.DROPPED: StepResultKind.OK,
    DbopsOutcome.NOT_FOUND: StepResultKind.OK,
    DbopsOutcome.NOT_PRIMARY: StepResultKind.TIMED_OUT,
    DbopsOutcome.UNAUTHORIZED: StepResultKind.BLOCKED,
}


@dataclass(frozen=True, slots=True)
class CustomRoleDefinition:
    """Define one custom role on ``admin``, with no inherited roles.

    :param name: The role's name in MongoDB.
    :param privileges: The role's privilege documents, in MongoDB's own form.
    """

    name: str
    privileges: tuple[Mapping[str, Any], ...]

    def document(self) -> dict[str, Any]:
        """Return the role as the document ``createRole`` takes.

        :return: The role's name, privileges and an empty inherited-roles list.
        """
        return {"role": self.name, "privileges": list(self.privileges), "roles": []}


#: The fixed definition behind each custom role template. A request names a template;
#: only this mapping says what the role may do.
CUSTOM_ROLE_DEFINITIONS: Mapping[CustomRoleTemplate, CustomRoleDefinition] = {
    CustomRoleTemplate.PBM_ANY_ACTION: CustomRoleDefinition(
        name="pbmAnyAction",
        privileges=({"resource": {"anyResource": True}, "actions": ["anyAction"]},),
    ),
}


def new_dispatch_nonce() -> str:
    """Return a fresh per-dispatch nonce for the script and its outcome marker.

    :return: A URL-safe random token.
    """
    return secrets.token_hex(16)


def build_create_user_script(
    *,
    nonce: str,
    port: int,
    admin_username: str,
    admin_password: str,
    automation_username: str,
    automation_password: str,
    roles: Sequence[Mapping[str, str]],
) -> str:
    """Render the ``createUser`` step as a self-deleting POSIX shell script.

    The script connects ``directConnection`` to the local mongod on ``port``,
    authenticates as the administrator inside the JS body, and creates or re-asserts
    the automation user, printing one :data:`OUTCOME_MARKER` line keyed by ``nonce``.
    Both credentials and the roles are embedded through :func:`json.dumps`, so they
    are JS string/array literals with no raw newline that could close the heredoc
    early, and they reach no process's argv.

    :param nonce: The per-dispatch nonce stamped on the outcome marker and, as a
        comment, on the script so its digest is unique.
    :param port: The port the member's mongod listens on.
    :param admin_username: The operator administrator the connection authenticates
        as.
    :param admin_password: The administrator's password, used only to authenticate.
    :param automation_username: The automation user to create or re-assert.
    :param automation_password: The automation user's password to set.
    :param roles: The roles to grant the automation user, each a ``{"role", "db"}``
        mapping.
    :return: The script's full text, including the shebang.
    """
    marker = f"{OUTCOME_MARKER}:{nonce}"
    js = _CREATE_USER_JS.format(
        marker=json.dumps(marker),
        admin_user=json.dumps(admin_username),
        admin_pwd=json.dumps(admin_password),
        auto_user=json.dumps(automation_username),
        auto_pwd=json.dumps(automation_password),
        roles=json.dumps(list(roles)),
        created=DbopsOutcome.CREATED.value,
        updated=DbopsOutcome.UPDATED.value,
        not_primary=DbopsOutcome.NOT_PRIMARY.value,
        unauthorized=DbopsOutcome.UNAUTHORIZED.value,
    )
    return _wrap_script(nonce=nonce, port=port, js=js)


def build_drop_user_script(
    *,
    nonce: str,
    port: int,
    automation_username: str,
    automation_password: str,
) -> str:
    """Render the ``dropUser`` step as a self-deleting POSIX shell script.

    The script connects ``directConnection`` to the local mongod on ``port`` and
    checks ``hello().isWritablePrimary`` before anything else, so an arbiter or a
    demoted member reports :attr:`DbopsOutcome.NOT_PRIMARY` without an authentication
    attempt. On the primary it authenticates as the automation user -- which holds
    ``userAdminAnyDatabase`` -- and drops it, printing one :data:`OUTCOME_MARKER`
    line keyed by ``nonce``. A failed authentication reads as the user already being
    absent, so a retry after a dropped reply converges. The credential is embedded
    through :func:`json.dumps`, so it is a JS string literal that reaches no
    process's argv.

    :param nonce: The per-dispatch nonce stamped on the outcome marker and, as a
        comment, on the script so its digest is unique.
    :param port: The port the member's mongod listens on.
    :param automation_username: The automation user to drop, authenticated as itself.
    :param automation_password: The automation user's password, used to authenticate.
    :return: The script's full text, including the shebang.
    """
    marker = f"{OUTCOME_MARKER}:{nonce}"
    js = _DROP_USER_JS.format(
        marker=json.dumps(marker),
        auto_user=json.dumps(automation_username),
        auto_pwd=json.dumps(automation_password),
        dropped=DbopsOutcome.DROPPED.value,
        not_found=DbopsOutcome.NOT_FOUND.value,
        not_primary=DbopsOutcome.NOT_PRIMARY.value,
        unauthorized=DbopsOutcome.UNAUTHORIZED.value,
    )
    return _wrap_script(nonce=nonce, port=port, js=js)


def build_service_user_script(
    *,
    nonce: str,
    port: int,
    automation_username: str,
    automation_password: str,
    username: str,
    password: str,
    roles: Sequence[Mapping[str, str]],
    custom_roles: Sequence[CustomRoleTemplate],
) -> str:
    """Render the service-user step as a self-deleting bash script.

    On the writable primary the script authenticates as the automation user, creates
    each custom role or updates it to exactly its template, then creates or updates
    ``username`` with ``password`` and ``roles``, printing one :data:`OUTCOME_MARKER`
    line keyed by ``nonce``. Credentials, roles and role definitions are embedded
    through :func:`json.dumps`, so they reach no process's argv.

    :param nonce: The per-dispatch nonce stamped on the outcome marker.
    :param port: The port the member's mongod listens on.
    :param automation_username: The automation user the connection authenticates as.
    :param automation_password: The automation user's password, used to authenticate.
    :param username: The service user to create or update.
    :param password: The password to set on the service user.
    :param roles: The roles to grant the service user, each a ``{"role", "db"}``
        mapping.
    :param custom_roles: The custom roles to create or update first.
    :return: The script's full text, including the shebang.
    """
    js = _SERVICE_USER_JS.format(
        marker=json.dumps(f"{OUTCOME_MARKER}:{nonce}"),
        auto_user=json.dumps(automation_username),
        auto_pwd=json.dumps(automation_password),
        user=json.dumps(username),
        pwd=json.dumps(password),
        roles=json.dumps(list(roles)),
        custom_roles=json.dumps(
            [CUSTOM_ROLE_DEFINITIONS[template].document() for template in custom_roles]
        ),
        created=DbopsOutcome.CREATED.value,
        updated=DbopsOutcome.UPDATED.value,
        not_primary=DbopsOutcome.NOT_PRIMARY.value,
        unauthorized=DbopsOutcome.UNAUTHORIZED.value,
    )
    return _service_user_script(port=port, js=js)


def build_drop_service_user_script(
    *,
    nonce: str,
    port: int,
    automation_username: str,
    automation_password: str,
    username: str,
    custom_roles: Sequence[CustomRoleTemplate],
) -> str:
    """Render the service-user drop step as a self-deleting bash script.

    On the writable primary the script authenticates as the automation user and drops
    ``username`` and then each custom role, each only if present. It reports
    :attr:`DbopsOutcome.DROPPED` when it dropped anything and
    :attr:`DbopsOutcome.NOT_FOUND` when everything was already absent, so a repeat
    converges.

    :param nonce: The per-dispatch nonce stamped on the outcome marker.
    :param port: The port the member's mongod listens on.
    :param automation_username: The automation user the connection authenticates as.
    :param automation_password: The automation user's password, used to authenticate.
    :param username: The service user to drop.
    :param custom_roles: The custom roles to drop.
    :return: The script's full text, including the shebang.
    """
    js = _DROP_SERVICE_USER_JS.format(
        marker=json.dumps(f"{OUTCOME_MARKER}:{nonce}"),
        auto_user=json.dumps(automation_username),
        auto_pwd=json.dumps(automation_password),
        user=json.dumps(username),
        role_names=json.dumps(
            [CUSTOM_ROLE_DEFINITIONS[template].name for template in custom_roles]
        ),
        dropped=DbopsOutcome.DROPPED.value,
        not_found=DbopsOutcome.NOT_FOUND.value,
        not_primary=DbopsOutcome.NOT_PRIMARY.value,
        unauthorized=DbopsOutcome.UNAUTHORIZED.value,
    )
    return _service_user_script(port=port, js=js)


def _local_uri(port: int) -> str:
    """Return the URI of the member's own mongod, connected to directly.

    :param port: The port the member's mongod listens on.
    :return: The URI, with the connect and server-selection timeouts.
    """
    return (
        f"mongodb://127.0.0.1:{port}/?directConnection=true"
        f"&connectTimeoutMS={CONNECT_TIMEOUT_MS}"
        f"&serverSelectionTimeoutMS={CONNECT_TIMEOUT_MS}"
    )


def _wrap_script(*, nonce: str, port: int, js: str) -> str:
    """Wrap a step's JS body in the self-deleting shell script that runs it.

    The wrapper deletes itself first so a credential-bearing body does not outlive
    the run, writes the JS to a ``0600`` ``mktemp`` file under ``umask 077`` read via
    ``--file`` so no secret reaches an argv, and connects ``directConnection`` to the
    local mongod on ``port`` rather than through a replica-set URI. An ``EXIT`` trap
    removes that file, and ``mongosh`` runs without ``exec`` so the trap still fires
    when the run ends.

    :param nonce: The per-dispatch nonce stamped on the script as a comment so its
        digest is unique.
    :param port: The port the member's mongod listens on.
    :param js: The step's JS body, run through ``mongosh --file``.
    :return: The script's full text, including the shebang.
    """
    return (
        "#!/bin/sh\n"
        f"# dispatch nonce {nonce}\n"
        'rm -f -- "$0"\n'
        "set -eu\n"
        "umask 077\n"
        "js=$(mktemp)\n"
        "trap 'rm -f -- \"$js\"' EXIT INT TERM\n"
        "cat > \"$js\" <<'OM_DBOPS_JS'\n"
        f"{js}\n"
        "OM_DBOPS_JS\n"
        f'mongosh --quiet "{_local_uri(port)}" --file "$js"\n'
    )


def _service_user_script(*, port: int, js: str) -> str:
    """Render a service-user step's JS as a shared-runner script that runs it.

    The body writes the JS with the ``printf`` builtin, which stages nothing in
    ``$TMPDIR`` as a here-document can, into a private ``mktemp`` directory on the
    ``/dev/shm`` tmpfs under ``umask 077``, so no staged copy of a credential reaches
    a disk. ``mongosh`` runs with that directory as ``HOME``, so what it keeps there
    goes with it. A trap on ``EXIT`` removes it, with ``HUP``, ``INT`` and ``TERM``
    exiting through it, and ``mongosh`` runs without ``exec`` so the trap outlives
    it. A member whose ``/dev/shm`` is not a tmpfs fails the step, saying so on
    stderr.

    :param port: The port the member's mongod listens on.
    :param js: The step's JS body, run through ``mongosh --file``.
    :return: The script's full text, including the shebang.
    """
    body = (
        "umask 077\n"
        "tmpfs=/dev/shm\n"
        'if [ "$(stat -f -c %T "$tmpfs" 2>/dev/null)" != tmpfs ] '
        '|| ! work=$(mktemp -d -p "$tmpfs"); then\n'
        '  echo "no tmpfs at $tmpfs for the step" >&2\n'
        "  exit 1\n"
        "fi\n"
        "trap 'rm -rf -- \"$work\"' EXIT\n"
        "trap 'exit 1' HUP INT TERM\n"
        f"printf '%s\\n' {shlex.quote(js)} > \"$work/step.js\"\n"
        f'HOME=$work mongosh --quiet "{_local_uri(port)}" --file "$work/step.js"\n'
    )
    return render_script(["bash", "-c", body], timeout_s=DEFAULT_TIMEOUT_S)


#: The JS the script runs through ``mongosh --file``. Refuses a non-primary target
#: before authenticating -- so an arbiter or a secondary, where the administrator
#: user does not exist, reports not-primary rather than failing an auth -- then
#: authenticates and creates-or-updates the automation user, printing exactly one
#: marker line and always quitting 0 so the outcome travels in the output rather than
#: the (``xargs``-flattened) exit code. A duplicate-key race on a concurrent create
#: (code 11000) reads as already present and re-asserts, and an authorization failure
#: (code 13) reads as blocked.
_CREATE_USER_JS = """\
var marker = {marker};
var admin = db.getSiblingDB("admin");
if (!admin.hello().isWritablePrimary) {{
  print(marker + ":{not_primary}");
  quit(0);
}}
admin.auth({admin_user}, {admin_pwd});
try {{
  if (admin.getUser({auto_user}) === null) {{
    admin.createUser({{user: {auto_user}, pwd: {auto_pwd}, roles: {roles}}});
    print(marker + ":{created}");
  }} else {{
    admin.updateUser({auto_user}, {{pwd: {auto_pwd}, roles: {roles}}});
    print(marker + ":{updated}");
  }}
  quit(0);
}} catch (e) {{
  if (e.code === 13) {{
    print(marker + ":{unauthorized}");
    quit(0);
  }}
  if (e.code === 11000) {{
    admin.updateUser({auto_user}, {{pwd: {auto_pwd}, roles: {roles}}});
    print(marker + ":{updated}");
    quit(0);
  }}
  throw e;
}}"""


#: The JS the ``dropUser`` script runs through ``mongosh --file``. Checks the member
#: is the writable primary before authenticating, so an arbiter short-circuits
#: without an auth attempt; authenticates as the automation user and drops it,
#: reading a failed authentication as the user already being absent. An authorization
#: failure (code 13) reads as blocked and a ``UserNotFound`` as already absent; it
#: always quits 0 so the outcome travels in the output, not the exit code.
_DROP_USER_JS = """\
var marker = {marker};
var admin = db.getSiblingDB("admin");
if (!admin.hello().isWritablePrimary) {{
  print(marker + ":{not_primary}");
  quit(0);
}}
try {{
  admin.auth({auto_user}, {auto_pwd});
}} catch (e) {{
  print(marker + ":{not_found}");
  quit(0);
}}
try {{
  admin.dropUser({auto_user});
  print(marker + ":{dropped}");
  quit(0);
}} catch (e) {{
  if (e.code === 13) {{
    print(marker + ":{unauthorized}");
    quit(0);
  }}
  if (e.codeName === "UserNotFound") {{
    print(marker + ":{not_found}");
    quit(0);
  }}
  throw e;
}}"""


#: The JS the service-user script runs through ``mongosh --file``. Refuses a
#: non-primary target before authenticating, authenticates as the automation user,
#: brings each custom role to exactly its definition, then creates or updates the
#: user. A duplicate on a concurrent create (code 11000 or 51003) re-asserts, and an
#: authorization failure (code 13) reads as blocked; it always quits 0 so the outcome
#: travels in the output.
_SERVICE_USER_JS = """\
var marker = {marker};
var admin = db.getSiblingDB("admin");
if (!admin.hello().isWritablePrimary) {{
  print(marker + ":{not_primary}");
  quit(0);
}}
admin.auth({auto_user}, {auto_pwd});
var roles = {roles};
try {{
  {custom_roles}.forEach(function (role) {{
    if (admin.getRole(role.role) === null) {{
      admin.createRole(role);
    }} else {{
      admin.updateRole(role.role, {{privileges: role.privileges, roles: role.roles}});
    }}
  }});
  if (admin.getUser({user}) === null) {{
    admin.createUser({{user: {user}, pwd: {pwd}, roles: roles}});
    print(marker + ":{created}");
  }} else {{
    admin.updateUser({user}, {{pwd: {pwd}, roles: roles}});
    print(marker + ":{updated}");
  }}
  quit(0);
}} catch (e) {{
  if (e.code === 13) {{
    print(marker + ":{unauthorized}");
    quit(0);
  }}
  if (e.code === 11000 || e.code === 51003) {{
    admin.updateUser({user}, {{pwd: {pwd}, roles: roles}});
    print(marker + ":{updated}");
    quit(0);
  }}
  throw e;
}}"""


#: The JS the service-user drop script runs through ``mongosh --file``. Refuses a
#: non-primary target before authenticating, authenticates as the automation user,
#: and drops the user and each custom role that is present, reading an absent one,
#: or one a concurrent drop removed first, as already gone. An authorization failure
#: (code 13) reads as blocked; it always quits 0 so the outcome travels in the output.
_DROP_SERVICE_USER_JS = """\
var marker = {marker};
var admin = db.getSiblingDB("admin");
if (!admin.hello().isWritablePrimary) {{
  print(marker + ":{not_primary}");
  quit(0);
}}
admin.auth({auto_user}, {auto_pwd});
var dropped = false;
function dropIfPresent(drop) {{
  try {{
    drop();
    dropped = true;
  }} catch (e) {{
    if (e.codeName !== "UserNotFound" && e.codeName !== "RoleNotFound") {{
      throw e;
    }}
  }}
}}
try {{
  if (admin.getUser({user}) !== null) {{
    dropIfPresent(function () {{ admin.dropUser({user}); }});
  }}
  {role_names}.forEach(function (name) {{
    if (admin.getRole(name) !== null) {{
      dropIfPresent(function () {{ admin.dropRole(name); }});
    }}
  }});
  print(marker + (dropped ? ":{dropped}" : ":{not_found}"));
  quit(0);
}} catch (e) {{
  if (e.code === 13) {{
    print(marker + ":{unauthorized}");
    quit(0);
  }}
  throw e;
}}"""


def parse_outcome(output: str, nonce: str) -> DbopsOutcome | None:
    """Read the step's typed outcome from the script's output, or ``None``.

    Scan for the one line the script prints for ``nonce`` and return its outcome.
    A later line wins, so a malicious earlier echo cannot pre-empt the real result,
    and an unrecognised or absent marker returns ``None`` for the caller to treat as
    a failure rather than guess.

    :param output: The script's captured output.
    :param nonce: The dispatch nonce the marker must carry.
    :return: The parsed outcome, or ``None`` when no valid marker is present.
    """
    prefix = f"{OUTCOME_MARKER}:{nonce}:"
    found: DbopsOutcome | None = None
    for line in output.splitlines():
        stripped = line.strip()
        if not stripped.startswith(prefix):
            continue
        value = stripped[len(prefix) :]
        try:
            found = DbopsOutcome(value)
        except ValueError:
            continue
    return found


def outcome_result(outcome: DbopsOutcome | None) -> StepResult:
    """Map a parsed outcome to the typed step result, or a failure when absent.

    :param outcome: The parsed outcome, or ``None`` when the script printed no
        recognisable marker.
    :return: The typed, bounded result for the outcome, or a
        :attr:`~app.extensions.apps.shared.om.step_contract.StepResultKind.FAILED`
        result when it is ``None``.
    """
    if outcome is None:
        return StepResult.redacted(
            StepResultKind.FAILED, "createUser reported no recognisable outcome"
        )
    return StepResult.redacted(OUTCOME_RESULT_KIND[outcome], outcome.value)
