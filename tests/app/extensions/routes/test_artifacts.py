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

"""Define tests for the app.extensions.routes.artifacts module."""

import asyncio
import hashlib
import time
from pathlib import Path
from unittest.mock import patch

import aiofiles.os
import pytest
from fastapi import status

from app.core.exceptions import HTTPNotFoundException
from app.core.security import crypto_timestamp_serializer
from app.extensions.apps.dipper.constants import ARTIFACT_TYPE_DIPPER
from app.extensions.apps.framework.base import BaseApp
from app.extensions.apps.om_bootstrap.dispatch import ARTIFACT_TYPE, step_scripts_dir
from app.extensions.artifact_constants import (
    ARTIFACT_DOWNLOAD_SALT,
    STATIC_ARTIFACT_BASE_DIRS,
)
from app.extensions.routes.artifacts import (
    _claim_single_use_artifact,
    _SingleUseFileResponse,
    collect_base_dirs,
    collect_single_use_types,
)
from app.extensions.snippets.constants import ARTIFACT_TYPE_SNIPPET

_SNIPPETS_DIR_TARGET = "app.extensions.snippets.config.snippets_settings.SNIPPETS_DIR"
_OM_BOOTSTRAP_TEMPDIR_TARGET = "app.extensions.apps.om_bootstrap.dispatch.gettempdir"
_STEP_SCRIPT = b"#!/bin/sh\necho step\n"
#: The artifact types allowed to serve one file to many downloads: files a person
#: authored ahead of any run, which carry no secret of the run that fetches them.
_REUSABLE_ARTIFACT_TYPES = frozenset({ARTIFACT_TYPE_SNIPPET, ARTIFACT_TYPE_DIPPER})


def _make_token(payload: dict, salt: str = ARTIFACT_DOWNLOAD_SALT) -> str:
    return crypto_timestamp_serializer.dumps(payload, salt=salt)


def _md5(content: bytes) -> str:
    """Return the MD5 hex digest a download token carries for ``content``.

    :param content: The artifact's bytes.
    :return: Their MD5 hex digest.
    """
    return hashlib.md5(content, usedforsecurity=False).hexdigest()


class TestCollectBaseDirs:
    """Cover the registry flatten that builds the artifact base-dir map."""

    def test_raises_on_duplicate_artifact_type(self, mocker) -> None:
        """Raise ``ValueError`` naming a type two apps both declare."""
        first = BaseApp(
            name="first",
            uri_path="/first",
            artifact_base_dirs={"shared": lambda: Path("/tmp/first")},
        )
        second = BaseApp(
            name="second",
            uri_path="/second",
            artifact_base_dirs={"shared": lambda: Path("/tmp/second")},
        )
        mocker.patch(
            "app.extensions.routes.artifacts.get_app_registry",
            return_value=[first, second],
        )

        with pytest.raises(ValueError, match="shared"):
            collect_base_dirs()

    def test_flattens_distinct_artifact_types(self, mocker) -> None:
        """Merge distinct per-app declarations over the static seed."""
        dipper_dir = Path("/tmp/dipper")
        other_dir = Path("/tmp/other")
        dipper = BaseApp(
            name="dipper",
            uri_path="/dipper",
            artifact_base_dirs={"dipper": lambda: dipper_dir},
        )
        other = BaseApp(
            name="other",
            uri_path="/other",
            artifact_base_dirs={"other": lambda: other_dir},
        )
        mocker.patch(
            "app.extensions.routes.artifacts.get_app_registry",
            return_value=[dipper, other],
        )

        result = collect_base_dirs()

        assert result.keys() == {ARTIFACT_TYPE_SNIPPET, "dipper", "other"}
        assert result["dipper"]() == dipper_dir
        assert result["other"]() == other_dir

    def test_seeds_the_static_snippet_type_without_the_snippets_app(
        self, mocker
    ) -> None:
        """Resolve the snippet type from the static map, with no app declaring it."""
        mocker.patch(
            "app.extensions.routes.artifacts.get_app_registry",
            return_value=[BaseApp(name="atw", uri_path="/atw")],
        )

        assert ARTIFACT_TYPE_SNIPPET in collect_base_dirs()

    def test_raises_when_an_app_redeclares_a_static_type(self, mocker) -> None:
        """Reject an app that re-declares a statically registered type."""
        redeclaring = BaseApp(
            name="snippets",
            uri_path="/snippets",
            artifact_base_dirs={ARTIFACT_TYPE_SNIPPET: lambda: Path("/tmp/other")},
        )
        mocker.patch(
            "app.extensions.routes.artifacts.get_app_registry",
            return_value=[redeclaring],
        )

        with pytest.raises(ValueError, match=ARTIFACT_TYPE_SNIPPET):
            collect_base_dirs()

    def test_does_not_mutate_the_static_map(self, mocker) -> None:
        """Return a fresh dict so an app declaration cannot leak into the constant."""
        declaring = BaseApp(
            name="dipper",
            uri_path="/dipper",
            artifact_base_dirs={"dipper": lambda: Path("/tmp/dipper")},
        )
        mocker.patch(
            "app.extensions.routes.artifacts.get_app_registry", return_value=[declaring]
        )

        collect_base_dirs()

        assert "dipper" not in STATIC_ARTIFACT_BASE_DIRS


class TestCollectSingleUseTypes:
    """Cover the registry flatten that builds the single-use artifact set."""

    def test_flattens_every_apps_single_use_types(self, mocker) -> None:
        """Merge the single-use types every registered app declares."""
        first = BaseApp(
            name="first",
            uri_path="/first",
            artifact_base_dirs={
                "kept": lambda: Path("/tmp/kept"),
                "once": lambda: Path("/tmp/once"),
            },
            single_use_artifact_types=frozenset({"once"}),
        )
        second = BaseApp(
            name="second",
            uri_path="/second",
            artifact_base_dirs={"twice": lambda: Path("/tmp/twice")},
            single_use_artifact_types=frozenset({"twice"}),
        )
        mocker.patch(
            "app.extensions.routes.artifacts.get_app_registry",
            return_value=[first, second],
        )

        assert collect_single_use_types() == {"once", "twice"}

    def test_only_allowlisted_artifact_types_are_reusable(self) -> None:
        """Assert every registered type outside the allowlist is single-use.

        A type whose files an app writes for a run can carry that run's secrets,
        so a new type fails here until it is declared single-use or added to
        ``_REUSABLE_ARTIFACT_TYPES``.
        """
        single_use = collect_single_use_types()
        reusable = collect_base_dirs().keys() - single_use

        assert ARTIFACT_TYPE in single_use
        assert ARTIFACT_TYPE_SNIPPET in reusable
        assert reusable <= _REUSABLE_ARTIFACT_TYPES


class TestClaimSingleUseArtifact:
    """Cover the atomic claim that lets one request serve a single-use artifact."""

    pytestmark = pytest.mark.asyncio

    @pytest.fixture
    def script(self, tmp_path) -> Path:
        """Write a step script into ``tmp_path``.

        :param tmp_path: The test's scratch directory.
        :return: The script's path.
        """
        script = tmp_path / "run_host_step.sh"
        script.write_bytes(_STEP_SCRIPT)
        return script

    async def test_moves_the_file_aside_keeping_its_stem_and_suffix(
        self, script
    ) -> None:
        """Leave nothing at the old name and keep the bytes under the claimed one."""
        claimed = await _claim_single_use_artifact(script, _md5(_STEP_SCRIPT))

        assert not script.exists()
        assert claimed.parent == script.parent
        assert claimed.name.startswith("run_host_step.")
        assert claimed.suffix == ".sh"
        assert claimed.read_bytes() == _STEP_SCRIPT

    async def test_a_request_losing_the_race_answers_404(self, script) -> None:
        """Refuse a claim on a file another request already claimed."""
        await _claim_single_use_artifact(script, _md5(_STEP_SCRIPT))

        with pytest.raises(HTTPNotFoundException):
            await _claim_single_use_artifact(script, _md5(_STEP_SCRIPT))

    async def test_exactly_one_of_racing_requests_claims_the_file(self, script) -> None:
        """Hand the file to one of several concurrent claims and 404 the rest."""
        claims = await asyncio.gather(
            *(_claim_single_use_artifact(script, _md5(_STEP_SCRIPT)) for _ in range(8)),
            return_exceptions=True,
        )

        winners = [claim for claim in claims if isinstance(claim, Path)]
        refused = [c for c in claims if isinstance(c, HTTPNotFoundException)]
        assert len(winners) == 1
        assert len(refused) == len(claims) - 1
        assert winners[0].read_bytes() == _STEP_SCRIPT

    async def test_a_file_already_gone_answers_404(self, tmp_path) -> None:
        """Answer 404 when no file is left under the name to check."""
        with pytest.raises(HTTPNotFoundException):
            await _claim_single_use_artifact(
                tmp_path / "run_host_step.sh", _md5(_STEP_SCRIPT)
            )

    @pytest.mark.parametrize(
        "md5_digest",
        [_md5(b"#!/bin/sh\necho earlier attempt\n"), None],
        ids=["other-content", "no-digest"],
    )
    async def test_a_link_for_other_content_never_moves_the_file(
        self, script, md5_digest, mocker
    ) -> None:
        """Answer 404 without renaming the file, which stays for its own link.

        :param md5_digest: The digest the refused link was signed for.
        """
        rename = mocker.spy(aiofiles.os, "rename")

        with pytest.raises(HTTPNotFoundException):
            await _claim_single_use_artifact(script, md5_digest)

        rename.assert_not_called()
        assert [path.name for path in script.parent.iterdir()] == [script.name]
        assert script.read_bytes() == _STEP_SCRIPT

    @pytest.mark.parametrize(
        ("written_after_rename", "kept"),
        [
            (None, b"#!/bin/sh\necho retry\n"),
            (b"#!/bin/sh\necho second retry\n", b"#!/bin/sh\necho second retry\n"),
        ],
        ids=["name-free", "name-retaken"],
    )
    async def test_a_rewrite_after_the_check_keeps_the_newest_file(
        self, script, mocker, written_after_rename, kept
    ) -> None:
        """Refuse a claim whose file was rewritten after its check, keeping the newest.

        The rewrite lands between the check and the rename, so the claimed file
        no longer holds the content the link was signed for. It goes back under
        its name, unless another write has taken the name since the rename.

        :param written_after_rename: The content written under the name once the
            file was renamed, or ``None`` when nothing was.
        :param kept: The content left under the name.
        """
        rename = aiofiles.os.rename

        async def rewrite_then_rename(source: Path, target: Path) -> None:
            script.write_bytes(b"#!/bin/sh\necho retry\n")
            await rename(source, target)
            if written_after_rename is not None:
                script.write_bytes(written_after_rename)

        mocker.patch.object(aiofiles.os, "rename", rewrite_then_rename)

        with pytest.raises(HTTPNotFoundException):
            await _claim_single_use_artifact(script, _md5(_STEP_SCRIPT))

        assert [path.name for path in script.parent.iterdir()] == [script.name]
        assert script.read_bytes() == kept

    async def test_a_file_removed_once_claimed_answers_404(
        self, script, mocker
    ) -> None:
        """Answer 404 when the claimed file is gone before it is checked again."""
        rename = aiofiles.os.rename

        async def rename_then_remove(source: Path, target: Path) -> None:
            await rename(source, target)
            Path(target).unlink()

        mocker.patch.object(aiofiles.os, "rename", rename_then_remove)

        with pytest.raises(HTTPNotFoundException):
            await _claim_single_use_artifact(script, _md5(_STEP_SCRIPT))

        assert not list(script.parent.iterdir())

    async def test_a_claimed_file_that_cannot_be_read_goes_back(
        self, script, mocker
    ) -> None:
        """Put the file back under its name when its second check cannot read it."""
        mocker.patch(
            "app.extensions.routes.artifacts.digest_file",
            side_effect=[_md5(_STEP_SCRIPT), OSError("cannot read")],
        )

        with pytest.raises(OSError, match="cannot read"):
            await _claim_single_use_artifact(script, _md5(_STEP_SCRIPT))

        assert [path.name for path in script.parent.iterdir()] == [script.name]
        assert script.read_bytes() == _STEP_SCRIPT


class TestSingleUseFileResponse:
    """Cover the response that deletes a claimed single-use file once it is sent."""

    pytestmark = pytest.mark.asyncio

    async def test_a_send_that_raises_still_deletes_the_file(self, tmp_path) -> None:
        """Delete the claimed file when sending the response fails."""
        claimed = tmp_path / "run_host_step.claimed-0.sh"
        claimed.write_bytes(_STEP_SCRIPT)

        async def receive() -> dict[str, str]:
            return {"type": "http.disconnect"}

        async def send(message: dict[str, object]) -> None:
            raise OSError("connection reset")

        scope = {"type": "http", "method": "GET", "headers": []}
        with pytest.raises(OSError, match="connection reset"):
            await _SingleUseFileResponse(claimed)(scope, receive, send)

        assert not claimed.exists()


class TestDownloadArtifact:
    """Tests for the GET /artifacts/download/{token} endpoint."""

    def test_valid_snippet_token_existing_file_returns_200(self, test_client, tmp_path):
        """Return 200 and file content for a valid snippet token pointing to an existing file."""
        script_file = tmp_path / "test_script.sh"
        script_file.write_text("#!/bin/bash\necho hello")

        payload = {
            "type": "snippet",
            "filename": "test_script.sh",
            "md5": "abc123",
        }
        token = _make_token(payload)

        with patch(_SNIPPETS_DIR_TARGET, tmp_path):
            response = test_client.get(f"/artifacts/download/{token}")

        assert response.status_code == status.HTTP_200_OK

    def test_valid_dipper_token_existing_file_returns_200(self, test_client, tmp_path):
        """Return 200 and file content for a valid dipper token pointing to an existing file."""
        script_file = tmp_path / "collect.sh"
        script_file.write_text("#!/bin/bash\necho dipper")

        payload = {
            "type": "dipper",
            "filename": "collect.sh",
            "md5": "def456",
        }
        token = _make_token(payload)

        with patch("app.extensions.apps.dipper.app.DIPPER_PAYLOADS_DIR", tmp_path):
            response = test_client.get(f"/artifacts/download/{token}")

        assert response.status_code == status.HTTP_200_OK

    def test_single_use_artifact_is_served_once(self, test_client, tmp_path):
        """Serve an Operations step script once, then answer 404 and keep no copy."""
        with patch(_OM_BOOTSTRAP_TEMPDIR_TARGET, return_value=str(tmp_path)):
            scripts_dir = step_scripts_dir()
            script = scripts_dir / "run_host_step.sh"
            script.write_bytes(_STEP_SCRIPT)
            token = _make_token(
                {
                    "type": ARTIFACT_TYPE,
                    "filename": script.name,
                    "md5": _md5(_STEP_SCRIPT),
                }
            )

            first = test_client.get(f"/artifacts/download/{token}")
            second = test_client.get(f"/artifacts/download/{token}")

        assert first.status_code == status.HTTP_200_OK
        assert first.content == _STEP_SCRIPT
        assert not list(scripts_dir.iterdir())
        assert second.status_code == status.HTTP_404_NOT_FOUND

    @pytest.mark.parametrize(
        ("range_header", "expected_status"),
        [
            ("bytes=0-3", status.HTTP_206_PARTIAL_CONTENT),
            ("bytes=999999-", status.HTTP_416_RANGE_NOT_SATISFIABLE),
            ("items=0-3", status.HTTP_400_BAD_REQUEST),
        ],
        ids=["satisfiable", "unsatisfiable", "malformed"],
    )
    def test_a_ranged_request_consumes_a_single_use_artifact(
        self, test_client, tmp_path, range_header, expected_status
    ):
        """Keep no copy of a step script after a ranged request, whatever it answers."""
        with patch(_OM_BOOTSTRAP_TEMPDIR_TARGET, return_value=str(tmp_path)):
            scripts_dir = step_scripts_dir()
            script = scripts_dir / "run_host_step.sh"
            script.write_bytes(_STEP_SCRIPT)
            token = _make_token(
                {
                    "type": ARTIFACT_TYPE,
                    "filename": script.name,
                    "md5": _md5(_STEP_SCRIPT),
                }
            )

            ranged = test_client.get(
                f"/artifacts/download/{token}", headers={"Range": range_header}
            )
            again = test_client.get(f"/artifacts/download/{token}")

        assert ranged.status_code == expected_status
        assert not list(scripts_dir.iterdir())
        assert again.status_code == status.HTTP_404_NOT_FOUND

    def test_single_use_artifact_refuses_a_link_for_other_content(
        self, test_client, tmp_path
    ):
        """Answer 404 to a link signed for other content and keep the step script."""
        with patch(_OM_BOOTSTRAP_TEMPDIR_TARGET, return_value=str(tmp_path)):
            script = step_scripts_dir() / "run_host_step.sh"
            script.write_bytes(_STEP_SCRIPT)
            stale = _make_token(
                {
                    "type": ARTIFACT_TYPE,
                    "filename": script.name,
                    "md5": _md5(b"#!/bin/sh\necho earlier attempt\n"),
                }
            )
            current = _make_token(
                {
                    "type": ARTIFACT_TYPE,
                    "filename": script.name,
                    "md5": _md5(_STEP_SCRIPT),
                }
            )

            refused = test_client.get(f"/artifacts/download/{stale}")
            served = test_client.get(f"/artifacts/download/{current}")

        assert refused.status_code == status.HTTP_404_NOT_FOUND
        assert served.status_code == status.HTTP_200_OK
        assert served.content == _STEP_SCRIPT

    def test_head_does_not_consume_a_single_use_artifact(self, test_client, tmp_path):
        """Refuse ``HEAD`` and keep the step script for the ``GET`` that follows."""
        with patch(_OM_BOOTSTRAP_TEMPDIR_TARGET, return_value=str(tmp_path)):
            script = step_scripts_dir() / "run_host_step.sh"
            script.write_bytes(_STEP_SCRIPT)
            token = _make_token(
                {
                    "type": ARTIFACT_TYPE,
                    "filename": script.name,
                    "md5": _md5(_STEP_SCRIPT),
                }
            )

            head = test_client.head(f"/artifacts/download/{token}")
            kept = script.exists()
            get = test_client.get(f"/artifacts/download/{token}")

        assert head.status_code == status.HTTP_405_METHOD_NOT_ALLOWED
        assert kept
        assert get.status_code == status.HTTP_200_OK

    def test_reusable_artifact_survives_its_download(self, test_client, tmp_path):
        """Keep a file whose type no app declares single-use."""
        script_file = tmp_path / "collect.sh"
        script_file.write_text("#!/bin/bash\necho dipper")
        token = _make_token({"type": "dipper", "filename": "collect.sh", "md5": "d"})

        with patch("app.extensions.apps.dipper.app.DIPPER_PAYLOADS_DIR", tmp_path):
            first = test_client.get(f"/artifacts/download/{token}")
            second = test_client.get(f"/artifacts/download/{token}")

        assert first.status_code == status.HTTP_200_OK
        assert second.status_code == status.HTTP_200_OK
        assert script_file.exists()

    def test_expired_token_returns_400(self, test_client, tmp_path):
        """Reject with 400 once the token is older than the configured TTL.

        The signed timestamp is what expires, so the token is minted an hour in
        the past rather than the TTL being set to ``0`` — at ``0`` a
        just-minted token has age ``0``, which is not yet *over* the limit, and
        the request would fall through to the file lookup and 404 instead.
        """
        payload = {
            "type": "snippet",
            "filename": "test_script.sh",
            "md5": "abc123",
        }
        an_hour_ago = time.time() - 3600
        with patch("itsdangerous.timed.time.time", return_value=an_hour_ago):
            token = _make_token(payload)

        with (
            patch(
                "app.extensions.routes.artifacts.extensions_settings.ARTIFACT_DOWNLOAD_TTL",
                60,
            ),
            patch(_SNIPPETS_DIR_TARGET, tmp_path),
        ):
            response = test_client.get(
                f"/artifacts/download/{token}", follow_redirects=False
            )

        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_tampered_token_returns_400(self, test_client):
        """Reject with 400 a token whose signature was tampered with."""
        response = test_client.get(
            "/artifacts/download/this.is.not.a.valid.token", follow_redirects=False
        )
        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_wrong_salt_token_returns_400(self, test_client):
        """Reject with 400 a token signed with the wrong salt."""
        payload = {"type": "snippet", "filename": "test.sh", "md5": "abc"}
        token = _make_token(payload, salt="wrong-salt")
        response = test_client.get(
            f"/artifacts/download/{token}", follow_redirects=False
        )
        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_valid_token_nonexistent_file_returns_404(self, test_client, tmp_path):
        """Return 404 when the token is valid but the file does not exist."""
        payload = {
            "type": "snippet",
            "filename": "nonexistent.sh",
            "md5": "abc123",
        }
        token = _make_token(payload)

        with patch(_SNIPPETS_DIR_TARGET, tmp_path):
            response = test_client.get(
                f"/artifacts/download/{token}", follow_redirects=False
            )

        assert response.status_code == status.HTTP_404_NOT_FOUND

    def test_path_traversal_in_filename_returns_400(self, test_client, tmp_path):
        """Reject with 400 a token whose filename carries a path-traversal sequence."""
        payload = {
            "type": "snippet",
            "filename": "../../etc/passwd",
            "md5": "abc123",
        }
        token = _make_token(payload)

        with patch(_SNIPPETS_DIR_TARGET, tmp_path):
            response = test_client.get(
                f"/artifacts/download/{token}", follow_redirects=False
            )

        assert response.status_code == status.HTTP_400_BAD_REQUEST

    def test_invalid_artifact_type_returns_400(self, test_client):
        """Reject with 400 a token naming an unsupported artifact type."""
        payload = {"type": "backup", "filename": "backup.tar.gz", "md5": "abc"}
        token = _make_token(payload)
        response = test_client.get(
            f"/artifacts/download/{token}", follow_redirects=False
        )
        assert response.status_code == status.HTTP_400_BAD_REQUEST
