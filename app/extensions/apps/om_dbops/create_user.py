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

"""Render the credentialed ``createUser`` step and read back its typed outcome.

The step provisions one automation user on an already-running replica set, run
once against the member the dispatch targets. It connects ``directConnection`` to
that member's local mongod rather than through a replica-set URI: ``createUser``
carries the new user's password in clear inside the command (SCRAM protects only
the login handshake), so a routed connection would send it across the network,
while a local connection on the primary's own host keeps it off the wire. The
member the dispatch targets is resolved fresh by pmm-managed each dispatch, so the
step checks ``hello().isWritablePrimary`` first and reports :attr:`DbopsOutcome.
NOT_PRIMARY` without acting when it ran against a member an election has since
demoted.

The outcome never rides the exit code: ``exec-artifact`` launches the script
through GNU ``xargs``, which collapses every status from 1 to 125 to 123, so a
distinct exit code could not survive. The script instead always exits 0 and prints
exactly one :data:`OUTCOME_MARKER`-prefixed line carrying a per-dispatch nonce and
the outcome; :func:`parse_outcome` reads it back from the task's output and
:data:`OUTCOME_RESULT_KIND` maps it to a typed step result. A script that crashes
before printing a marker exits non-zero, the task fails, and the step reports
:attr:`~app.extensions.apps.shared.om.step_contract.StepResultKind.FAILED`.

The operator's administrator credential authenticates the connection inside the
script body, never on ``mongosh``'s argv, and the script carries no secret on any
process's command line: the JS is written to a ``0600`` ``mktemp`` file under
``umask 077`` and read with ``--file``. The script deletes itself as its first
action so the credential-bearing body does not outlive the run on the node, and a
per-dispatch nonce keeps its content unique so its digest cannot be used to
brute-force a human-chosen administrator password offline.
"""

import json
import secrets
from collections.abc import Mapping, Sequence
from enum import StrEnum

from app.extensions.apps.shared.om.step_contract import StepResult, StepResultKind

__all__ = [
    "OUTCOME_MARKER",
    "OUTCOME_RESULT_KIND",
    "DbopsOutcome",
    "build_create_user_script",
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
    """Name the typed outcome one ``createUser`` dispatch reports.

    :cvar CREATED: The automation user did not exist and was created.
    :cvar UPDATED: The automation user already existed and its password and roles
        were re-asserted, so a retry after a dropped reply converges.
    :cvar NOT_PRIMARY: The targeted member is not the writable primary, so nothing
        was written; pmm-managed re-resolves the primary and dispatches again.
    :cvar UNAUTHORIZED: The administrator credential lacks the privilege to manage
        users, so the step is blocked until the credential is granted it.
    """

    CREATED = "created"
    UPDATED = "updated"
    NOT_PRIMARY = "not_primary"
    UNAUTHORIZED = "unauthorized"


#: Map each outcome to the typed step result pmm-managed copies onto its step. A
#: created or updated user is proven present; a non-primary target is inconclusive
#: and retried, never a block that would fail the operation on an election; an
#: unauthorized administrator credential blocks the step so a Resume under a
#: granted credential still completes it.
OUTCOME_RESULT_KIND: Mapping[DbopsOutcome, StepResultKind] = {
    DbopsOutcome.CREATED: StepResultKind.OK,
    DbopsOutcome.UPDATED: StepResultKind.OK,
    DbopsOutcome.NOT_PRIMARY: StepResultKind.TIMED_OUT,
    DbopsOutcome.UNAUTHORIZED: StepResultKind.BLOCKED,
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

    The JS body goes to a ``0600`` ``mktemp`` file an ``EXIT`` trap removes;
    ``mongosh`` runs without ``exec`` so that trap still fires when the run ends.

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
    uri = (
        f"mongodb://127.0.0.1:{port}/?directConnection=true"
        f"&connectTimeoutMS={CONNECT_TIMEOUT_MS}"
        f"&serverSelectionTimeoutMS={CONNECT_TIMEOUT_MS}"
    )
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
        f'mongosh --quiet "{uri}" --file "$js"\n'
    )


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
