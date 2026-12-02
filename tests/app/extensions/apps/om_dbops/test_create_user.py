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

"""Test the DB-ops step scripts' rendering and outcome parsing."""

import pytest

from app.extensions.apps.om_dbops.create_user import (
    build_create_user_script,
    build_drop_user_script,
    DbopsOutcome,
    new_dispatch_nonce,
    OUTCOME_MARKER,
    outcome_result,
    parse_outcome,
)
from app.extensions.apps.shared.om.step_contract import StepResultKind

_ADMIN_PWD = 'adm:n%p"ss\\word'
_AUTO_PWD = "auto%:pass"
_ROLES = [{"role": "userAdminAnyDatabase", "db": "admin"}]


def _script() -> str:
    """Render a representative script with awkward-charactered credentials.

    :return: The rendered script.
    """
    return build_create_user_script(
        nonce="n0nce",
        port=27017,
        admin_username="opadmin",
        admin_password=_ADMIN_PWD,
        automation_username="pmm_automation",
        automation_password=_AUTO_PWD,
        roles=_ROLES,
    )


def _drop_script() -> str:
    """Render a representative ``dropUser`` script with an awkward-charactered password.

    :return: The rendered script.
    """
    return build_drop_user_script(
        nonce="n0nce",
        port=27017,
        automation_username="pmm_automation",
        automation_password=_AUTO_PWD,
    )


def test_script_deletes_itself_before_doing_anything() -> None:
    """Render the self-delete ahead of ``set -eu`` and every other command."""
    lines = _script().splitlines()
    assert lines[0] == "#!/bin/sh"
    self_delete = lines.index('rm -f -- "$0"')
    # the only lines before the self-delete are the shebang and the nonce comment
    assert all(line.startswith("#") for line in lines[:self_delete])
    assert self_delete < lines.index("set -eu")


def test_credentials_never_reach_the_mongosh_argv() -> None:
    """Keep both passwords out of the ``mongosh`` command line."""
    script = _script()
    mongosh_line = next(
        line for line in script.splitlines() if line.startswith("mongosh ")
    )
    assert _ADMIN_PWD not in mongosh_line
    assert _AUTO_PWD not in mongosh_line
    # the credentials live only in the heredoc body read via --file
    assert "--file" in mongosh_line


def test_script_connects_directly_to_the_local_member() -> None:
    """Connect ``directConnection`` to ``127.0.0.1`` rather than a replica-set URI."""
    script = _script()
    assert "mongodb://127.0.0.1:27017/?directConnection=true" in script
    assert "replicaSet=" not in script


def test_script_checks_primary_before_authenticating() -> None:
    """Check ``isWritablePrimary`` before ``auth`` so an arbiter or secondary needs no credential."""
    script = _script()
    assert script.index("isWritablePrimary") < script.index("admin.auth(")


def test_a_nonce_makes_each_rendered_script_unique() -> None:
    """Stamp the per-dispatch nonce into the script so its digest is unique."""
    one = build_create_user_script(
        nonce=new_dispatch_nonce(),
        port=27017,
        admin_username="a",
        admin_password="b",
        automation_username="c",
        automation_password="d",
        roles=_ROLES,
    )
    two = build_create_user_script(
        nonce=new_dispatch_nonce(),
        port=27017,
        admin_username="a",
        admin_password="b",
        automation_username="c",
        automation_password="d",
        roles=_ROLES,
    )
    assert one != two


def test_drop_script_shares_the_self_deleting_direct_wrapper() -> None:
    """Render the drop script through the same self-deleting directConnection wrapper."""
    script = _drop_script()
    lines = script.splitlines()
    assert lines[0] == "#!/bin/sh"
    assert lines.index('rm -f -- "$0"') < lines.index("set -eu")
    assert "mongodb://127.0.0.1:27017/?directConnection=true" in script
    assert "replicaSet=" not in script
    mongosh_line = next(line for line in lines if line.startswith("mongosh "))
    assert _AUTO_PWD not in mongosh_line
    assert "--file" in mongosh_line


def test_drop_script_checks_primary_before_authenticating() -> None:
    """Check ``isWritablePrimary`` before ``auth`` so an arbiter needs no credential."""
    script = _drop_script()
    primary_check = script.index("isWritablePrimary")
    authenticate = script.index("admin.auth(")
    assert primary_check < authenticate
    assert "admin.dropUser(" in script


@pytest.mark.parametrize(
    ("outcome", "kind"),
    [
        (DbopsOutcome.CREATED, StepResultKind.OK),
        (DbopsOutcome.UPDATED, StepResultKind.OK),
        (DbopsOutcome.DROPPED, StepResultKind.OK),
        (DbopsOutcome.NOT_FOUND, StepResultKind.OK),
        (DbopsOutcome.NOT_PRIMARY, StepResultKind.TIMED_OUT),
        (DbopsOutcome.UNAUTHORIZED, StepResultKind.BLOCKED),
    ],
    ids=["created", "updated", "dropped", "not_found", "not_primary", "unauthorized"],
)
def test_outcome_maps_to_its_step_result_kind(
    outcome: DbopsOutcome, kind: StepResultKind
) -> None:
    """Map each parsed outcome to the typed result pmm-managed consumes."""
    line = f"{OUTCOME_MARKER}:n0nce:{outcome.value}"
    parsed = parse_outcome(f"mongosh banner\n{line}\ntrailing notice", "n0nce")
    assert parsed is outcome
    assert outcome_result(parsed).kind is kind


def test_a_missing_or_bogus_marker_parses_to_none_and_fails() -> None:
    """Return ``None`` for absent or unrecognised markers, mapped to a failure."""
    assert parse_outcome("no marker here", "n0nce") is None
    assert parse_outcome(f"{OUTCOME_MARKER}:n0nce:bogus", "n0nce") is None
    assert outcome_result(None).kind is StepResultKind.FAILED


def test_a_marker_for_another_nonce_is_ignored() -> None:
    """Ignore a marker line carrying a different dispatch nonce."""
    assert parse_outcome(f"{OUTCOME_MARKER}:other:created", "n0nce") is None


def test_the_last_valid_marker_wins() -> None:
    """Take the last valid marker so an earlier echo cannot pre-empt the result."""
    output = f"{OUTCOME_MARKER}:n0nce:not_primary\n{OUTCOME_MARKER}:n0nce:created"
    assert parse_outcome(output, "n0nce") is DbopsOutcome.CREATED
