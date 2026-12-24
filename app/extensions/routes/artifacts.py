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

"""Define routes for downloading artifacts via signed URLs."""

import asyncio
import os
import secrets
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path

import aiofiles.os
from fastapi import APIRouter
from fastapi.responses import FileResponse
from itsdangerous import BadSignature, SignatureExpired
from starlette.types import Receive, Scope, Send

from app.core.exceptions import HTTPBadRequestException, HTTPNotFoundException
from app.core.security import crypto_timestamp_serializer
from app.extensions.apps.framework.registry import get_app_registry
from app.extensions.artifact_constants import (
    ARTIFACT_DOWNLOAD_SALT,
    STATIC_ARTIFACT_BASE_DIRS,
)
from app.extensions.config import extensions_settings
from app.extensions.snippets.checksums import digest_file

router = APIRouter(include_in_schema=False)


def collect_base_dirs() -> dict[str, Callable[[], Path]]:
    """Collect the static and per-app ``artifact_base_dirs`` into one lookup map.

    Seeded from :data:`~app.extensions.artifact_constants.STATIC_ARTIFACT_BASE_DIRS`
    so a type whose producer is library-owned rather than app-owned resolves
    regardless of which apps an image activates, then overlaid with every
    registered app's own declaration.

    :return: A mapping from artifact-type discriminator to its base-dir thunk.
    :raises ValueError: If an artifact type is declared more than once — by two
        apps, or by an app that re-declares a static type — which would
        ambiguously route one producer's downloads into another's directory.
    """
    base_dirs = dict(STATIC_ARTIFACT_BASE_DIRS)
    for app in get_app_registry():
        for artifact_type, thunk in app.artifact_base_dirs.items():
            if artifact_type in base_dirs:
                raise ValueError(
                    f"Artifact type {artifact_type!r} declared more than once"
                )
            base_dirs[artifact_type] = thunk
    return base_dirs


def collect_single_use_types() -> frozenset[str]:
    """Collect every registered app's ``single_use_artifact_types`` into one set.

    :return: The artifact types whose file the first download claims and deletes.
    """
    return frozenset(
        artifact_type
        for app in get_app_registry()
        for artifact_type in app.single_use_artifact_types
    )


_BASE_DIRS = collect_base_dirs()
_SINGLE_USE_TYPES = collect_single_use_types()


async def _file_md5(path: Path) -> str | None:
    """Return the MD5 hex digest of ``path``, or ``None`` when the file is gone.

    :param path: The file to hash.
    :return: The digest, or ``None`` when ``path`` does not exist.
    """
    try:
        return await digest_file(path, "md5", usedforsecurity=False)
    except FileNotFoundError:
        return None


async def _release_claim(claimed: Path, resolved: Path) -> None:
    """Put a claimed file back under its name, unless a newer file has taken it.

    :param claimed: The claimed file.
    :param resolved: The name the file was claimed from.
    """
    with suppress(FileExistsError, FileNotFoundError):
        await asyncio.to_thread(os.link, claimed, resolved)
    with suppress(FileNotFoundError):
        await aiofiles.os.unlink(claimed)


async def _claim_single_use_artifact(resolved: Path, md5_digest: str | None) -> Path:
    """Rename a single-use artifact to a name only this request knows, and return it.

    A file whose MD5 is not ``md5_digest`` is refused where it lies, so a link
    signed for other content never moves it. The rename is atomic, so of several
    requests racing for one file exactly one claims it. The new name keeps the
    original stem as a prefix and its suffix, so a sweep matching the original
    name's pattern still finds a claimed file whose response never finished. A
    rewrite landing between the check and the rename fails the same check on the
    claimed file, which then goes back under its name unless a newer file has
    taken that name meanwhile. A claimed file the second check cannot read goes
    back the same way before the error propagates.

    :param resolved: The artifact file the token resolved to.
    :param md5_digest: The MD5 digest the token was signed for, or ``None`` when
        it names none, which no file matches.
    :return: The claimed file's path, in the same directory.
    :raises HTTPNotFoundException: If the file is gone, another request claimed it
        first, or it holds content other than ``md5_digest`` describes.
    :raises OSError: If the file cannot be read.
    """
    if md5_digest is None or await _file_md5(resolved) != md5_digest:
        raise HTTPNotFoundException
    claimed = resolved.with_stem(f"{resolved.stem}.claimed-{secrets.token_hex(8)}")
    try:
        await aiofiles.os.rename(resolved, claimed)
    except FileNotFoundError as exc:
        raise HTTPNotFoundException from exc
    try:
        claimed_md5 = await _file_md5(claimed)
    except OSError:
        await _release_claim(claimed, resolved)
        raise
    if claimed_md5 != md5_digest:
        await _release_claim(claimed, resolved)
        raise HTTPNotFoundException
    return claimed


class _SingleUseFileResponse(FileResponse):
    """Send a claimed single-use file, then delete it whatever the response is.

    ``FileResponse`` skips its ``background`` task when it refuses a ``Range``
    with 400 or 416, or when sending raises, so the deletion runs here instead.
    """

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Send the file, then delete it.

        :param scope: The ASGI connection scope.
        :param receive: The ASGI receive callable.
        :param send: The ASGI send callable.
        """
        try:
            await super().__call__(scope, receive, send)
        finally:
            with suppress(FileNotFoundError):
                await aiofiles.os.unlink(self.path)


@router.get("/download/{token}")
async def download_artifact(token: str) -> FileResponse:
    """Serve an artifact file identified by a signed, time-limited token.

    The first request for a file of a type an app declares in
    ``single_use_artifact_types`` claims it, and the file is deleted once that
    response ends, so every other request for it answers 404. Such a file is
    served only to a token signed for its content, and a token signed for other
    content leaves it in place. The route answers ``GET`` only, so a ``HEAD``
    cannot consume the file.

    :param token: A signed token encoding the artifact type, filename, and MD5 digest.
    :return: The artifact file as a streaming response.
    :raises HTTPBadRequestException: If the token is expired, tampered, or references
        an invalid artifact type or a path outside the permitted base directory.
    :raises HTTPNotFoundException: If the resolved file does not exist, another
        request already claimed a single-use file, or a single-use file holds
        content other than the token was signed for.
    """
    try:
        payload = crypto_timestamp_serializer.loads(
            token,
            salt=ARTIFACT_DOWNLOAD_SALT,
            max_age=extensions_settings.ARTIFACT_DOWNLOAD_TTL,
        )
    except (SignatureExpired, BadSignature) as exc:
        raise HTTPBadRequestException(detail="Invalid or expired token") from exc

    artifact_type = payload.get("type")
    if artifact_type not in _BASE_DIRS:
        raise HTTPBadRequestException(detail="Invalid artifact type")

    if not (filename := payload.get("filename")):
        raise HTTPBadRequestException(detail="Invalid artifact filename")

    base_dir = _BASE_DIRS[artifact_type]().resolve()
    resolved = (base_dir / filename).resolve()
    if not resolved.is_relative_to(base_dir):
        raise HTTPBadRequestException(detail="Invalid artifact path")

    if not resolved.is_file():
        raise HTTPNotFoundException

    if artifact_type not in _SINGLE_USE_TYPES:
        return FileResponse(resolved, filename=filename)
    claimed = await _claim_single_use_artifact(resolved, payload.get("md5"))
    return _SingleUseFileResponse(claimed, filename=filename)
