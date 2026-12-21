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

import json
import os
import shlex
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from app.extensions.apps.om_dbops.create_user import (
    build_create_user_script,
    build_drop_service_user_script,
    build_drop_user_script,
    build_service_user_script,
    CUSTOM_ROLE_DEFINITIONS,
    DbopsOutcome,
    new_dispatch_nonce,
    OUTCOME_MARKER,
    outcome_result,
    parse_outcome,
)
from app.extensions.apps.om_dbops.models import CustomRoleTemplate
from app.extensions.apps.shared.om.step_contract import StepResultKind

_ADMIN_PWD = 'adm:n%p"ss\\word'
_AUTO_PWD = "auto%:pass"
_ROLES = [{"role": "userAdminAnyDatabase", "db": "admin"}]
_SERVICE_PWD = "pbm'pa$$\"word`"
_TMPFS = "/dev/shm"
_SERVICE_ROLES = [
    {"role": "pbmAnyAction", "db": "admin"},
    {"role": "readWrite", "db": "admin"},
]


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


def _service_script(
    custom_roles: tuple[CustomRoleTemplate, ...] = (CustomRoleTemplate.PBM_ANY_ACTION,),
) -> str:
    """Render a representative service-user script with awkward-charactered secrets.

    :param custom_roles: The custom role templates to render.
    :return: The rendered script.
    """
    return build_service_user_script(
        nonce="n0nce",
        port=27017,
        automation_username="pmm_automation",
        automation_password=_AUTO_PWD,
        username="om_pbm",
        password=_SERVICE_PWD,
        roles=_SERVICE_ROLES,
        custom_roles=custom_roles,
    )


def _drop_service_script() -> str:
    """Render a representative service-user drop script.

    :return: The rendered script.
    """
    return build_drop_service_user_script(
        nonce="n0nce",
        port=27017,
        automation_username="pmm_automation",
        automation_password=_AUTO_PWD,
        username="om_pbm",
        custom_roles=(CustomRoleTemplate.PBM_ANY_ACTION,),
    )


def _js(script: str) -> str:
    """Return the JS body a step script writes to its file.

    :param script: The rendered script.
    :return: The ``printf`` argument, unquoted as bash reads it.
    """
    quoted = script.split("printf '%s\\n' ", 1)[1].split(' > "$work/step.js"\n', 1)[0]
    (js,) = shlex.split(quoted)
    return js


def _stubbed_run(
    tmp_path: Path, script_text: str, *, fs_type: str = "tmpfs"
) -> tuple[subprocess.CompletedProcess[str], Path]:
    """Run a service-user script against a stand-in ``mongosh``, ``stat`` and ``mktemp``.

    ``stat`` answers ``fs_type`` for the tmpfs, and ``mktemp`` records its argv and
    hands out a directory under ``tmp_path``, so the run touches nothing on the host.

    :param tmp_path: The test's temporary directory.
    :param script_text: The rendered script.
    :param fs_type: The filesystem type the tmpfs reports.
    :return: The finished run and the directory ``mktemp`` handed out.
    """
    bin_dir, work = tmp_path / "bin", tmp_path / "work"
    bin_dir.mkdir()
    stubs = {
        "mongosh": (
            'touch "$STUB_LOG/mongosh-ran"\ntest -s "$4"\n'
            'printf "%s" "$HOME" > "$STUB_LOG/mongosh-home"\n'
            'cp -- "$4" "$STUB_LOG/mongosh-file"\n'
            f'echo "{OUTCOME_MARKER}:n0nce:created"\n'
        ),
        "stat": 'printf "%s\\n" "$STUB_FS_TYPE"\n',
        "mktemp": (
            'printf "%s\\n" "$*" > "$STUB_LOG/mktemp"\n'
            'mkdir -m 700 -- "$STUB_WORK"\nprintf "%s\\n" "$STUB_WORK"\n'
        ),
    }
    for name, body in stubs.items():
        stub = bin_dir / name
        stub.write_text(f"#!/bin/sh\n{body}", encoding="utf-8")
        stub.chmod(0o700)
    script = tmp_path / "step.sh"
    script.write_text(script_text, encoding="utf-8")
    env = {
        **os.environ,
        "PATH": f"{bin_dir}:{os.environ['PATH']}",
        "STUB_FS_TYPE": fs_type,
        "STUB_LOG": str(tmp_path),
        "STUB_WORK": str(work),
    }
    result = subprocess.run(
        ["bash", str(script)], env=env, capture_output=True, text=True, check=False
    )
    return result, work


class TestServiceUserScripts:
    """Assert the service-user scripts keep secrets off argv and leave nothing behind."""

    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_the_script_deletes_itself_and_keeps_secrets_off_the_argv(
        self, render: Callable[[], str]
    ) -> None:
        """Run strict, delete the script first and pass the JS to ``mongosh`` by file."""
        script = render()
        lines = script.splitlines()
        assert lines[:2] == ["#!/bin/bash", "set -euo pipefail"]
        assert lines.index('rm -f -- "$0"') < lines.index("umask 077")
        mongosh = next(line for line in lines if "mongosh" in line)
        assert mongosh.startswith("HOME=$work mongosh --quiet")
        assert _AUTO_PWD not in mongosh
        assert _SERVICE_PWD not in mongosh
        assert "--file" in mongosh

    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_the_shell_outlives_mongosh_so_its_trap_removes_the_js(
        self, render: Callable[[], str]
    ) -> None:
        """Run ``mongosh`` without ``exec`` and exit through the trap on a signal."""
        lines = render().splitlines()
        assert not any(line.startswith("exec mongosh") for line in lines)
        assert "trap 'rm -rf -- \"$work\"' EXIT" in lines
        assert "trap 'exit 1' HUP INT TERM" in lines

    def test_each_render_is_salted(self) -> None:
        """Render the same request twice into two different scripts."""
        assert _service_script() != _service_script()

    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_the_script_checks_primary_before_authenticating(
        self, render: Callable[[], str]
    ) -> None:
        """Check ``isWritablePrimary`` before authenticating as the automation user."""
        script = render()
        assert script.index("isWritablePrimary") < script.index("admin.auth(")

    def test_each_role_is_brought_to_its_template_before_the_user(self) -> None:
        """Embed the template's exact definition and write roles before the user."""
        js = _js(_service_script())
        definition = CUSTOM_ROLE_DEFINITIONS[CustomRoleTemplate.PBM_ANY_ACTION]
        assert json.dumps([definition.document()]) in js
        assert definition.document() == {
            "role": "pbmAnyAction",
            "privileges": [
                {"resource": {"anyResource": True}, "actions": ["anyAction"]}
            ],
            "roles": [],
        }
        assert js.index("admin.auth(") < js.index("admin.createRole(")
        assert js.index("admin.updateRole(") < js.index("admin.createUser(")

    def test_a_user_without_custom_roles_creates_none(self) -> None:
        """Render an empty role list when the request names no template."""
        js = _js(_service_script(custom_roles=()))
        assert "[].forEach" in js
        assert "pbmAnyAction" not in js.replace(json.dumps(_SERVICE_ROLES), "")

    def test_secrets_are_embedded_as_json_strings(self) -> None:
        """Quote each password through JSON so no character breaks out of the JS."""
        js = _js(_service_script())
        assert json.dumps(_SERVICE_PWD) in js
        assert json.dumps(_AUTO_PWD) in js
        assert json.dumps(_SERVICE_ROLES) in js

    def test_the_drop_script_drops_the_user_and_each_role_if_present(self) -> None:
        """Drop the user and the template's role, each guarded by its presence."""
        js = _js(_drop_service_script())
        assert 'admin.getUser("om_pbm") !== null' in js
        assert json.dumps(["pbmAnyAction"]) in js
        assert "admin.dropRole(name)" in js
        assert DbopsOutcome.NOT_FOUND.value in js

    @pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_the_js_parses(self, render: Callable[[], str], tmp_path: Path) -> None:
        """Parse the JS body with ``node --check``."""
        body = tmp_path / "step.js"
        body.write_text(_js(render()))
        subprocess.run(["node", "--check", str(body)], check=True)

    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_a_run_stages_the_js_on_tmpfs_and_leaves_nothing_behind(
        self, render: Callable[[], str], tmp_path: Path
    ) -> None:
        """Stage the JS under the tmpfs, then remove it and the script."""
        result, work = _stubbed_run(tmp_path, render())

        assert result.returncode == 0
        assert parse_outcome(result.stdout, "n0nce") is DbopsOutcome.CREATED
        mktemp_args = (tmp_path / "mktemp").read_text(encoding="utf-8").split()
        assert mktemp_args == ["-d", "-p", _TMPFS]
        assert not work.exists()
        assert not (tmp_path / "step.sh").exists()

    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_the_js_is_written_by_a_builtin_not_a_here_document(
        self, render: Callable[[], str]
    ) -> None:
        """Write the JS with ``printf``, as a here-document may stage it in ``$TMPDIR``."""
        script = render()

        assert "<<" not in script
        assert json.dumps(_AUTO_PWD) in _js(script)

    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_mongosh_reads_the_js_whole_with_home_in_the_work_directory(
        self, render: Callable[[], str], tmp_path: Path
    ) -> None:
        """Hand ``mongosh`` the JS as rendered, and the tmpfs directory as its home."""
        script = render()

        result, work = _stubbed_run(tmp_path, script)

        assert result.returncode == 0
        written = (tmp_path / "mongosh-file").read_text(encoding="utf-8")
        assert written == _js(script) + "\n"
        assert (tmp_path / "mongosh-home").read_text(encoding="utf-8") == str(work)

    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_a_member_without_the_tmpfs_fails_before_writing(
        self, render: Callable[[], str], tmp_path: Path
    ) -> None:
        """Fail with a reason on stderr, never falling back to a disk-backed dir."""
        result, work = _stubbed_run(tmp_path, render(), fs_type="ext2/ext3")

        assert result.returncode != 0
        assert f"no tmpfs at {_TMPFS}" in result.stderr
        assert parse_outcome(result.stdout, "n0nce") is None
        assert not (tmp_path / "mktemp").exists()
        assert not (tmp_path / "mongosh-ran").exists()
        assert not work.exists()

    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_the_script_parses(self, render: Callable[[], str]) -> None:
        """Parse the script under ``bash -n``."""
        subprocess.run(["bash", "-n"], input=render(), text=True, check=True)

    @pytest.mark.skipif(
        shutil.which("shellcheck") is None, reason="shellcheck is not installed"
    )
    @pytest.mark.parametrize("render", [_service_script, _drop_service_script])
    def test_the_script_passes_shellcheck(self, render: Callable[[], str]) -> None:
        """Pass ``shellcheck`` with no finding."""
        subprocess.run(
            ["shellcheck", "-s", "bash", "-"], input=render(), text=True, check=True
        )


@pytest.mark.parametrize("render", [_script, _drop_script])
def test_the_automation_user_scripts_keep_their_wrapper(
    render: Callable[[], str],
) -> None:
    """Leave the automation-user scripts' wrapper as the import step has it."""
    script = render()
    assert '\nmongosh --quiet "' in script
    assert "exec mongosh" not in script
    assert "trap 'rm -f -- \"$js\"' EXIT INT TERM\n" in script
