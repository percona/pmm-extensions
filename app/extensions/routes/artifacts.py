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

import secrets
from collections.abc import Callable
from pathlib import Path

from fastapi import APIRouter
from fastapi.responses import FileResponse
from itsdangerous import BadSignature, SignatureExpired
from starlette.background import BackgroundTask

from app.core.exceptions import HTTPBadRequestException, HTTPNotFoundException
from app.core.security import crypto_timestamp_serializer
from app.extensions.apps.framework.registry import get_app_registry
from app.extensions.artifact_constants import (
    ARTIFACT_DOWNLOAD_SALT,
    STATIC_ARTIFACT_BASE_DIRS,
)
from app.extensions.config import extensions_settings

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


def _claim_single_use_artifact(resolved: Path) -> Path:
    """Rename a single-use artifact to a name only this request knows, and return it.

    The rename is atomic, so of several requests racing for one file exactly one
    claims it. The new name keeps the original stem as a prefix and its suffix, so
    a sweep matching the original name's pattern still finds a claimed file whose
    response never finished.

    :param resolved: The artifact file the token resolved to.
    :return: The claimed file's path, in the same directory.
    :raises HTTPNotFoundException: If another request claimed the file first.
    """
    claimed = resolved.with_stem(f"{resolved.stem}.claimed-{secrets.token_hex(8)}")
    try:
        resolved.rename(claimed)
    except FileNotFoundError as exc:
        raise HTTPNotFoundException from exc
    return claimed


@router.get("/download/{token}")
async def download_artifact(token: str) -> FileResponse:
    """Serve an artifact file identified by a signed, time-limited token.

    The first request for a file of a type an app declares in
    ``single_use_artifact_types`` claims it, and the file is deleted once that
    response ends, so every other request for it answers 404. The route answers
    ``GET`` only, so a ``HEAD`` cannot consume the file.

    :param token: A signed token encoding the artifact type, filename, and MD5 digest.
    :type token: str
    :return: The artifact file as a streaming response.
    :rtype: FileResponse
    :raises HTTPBadRequestException: If the token is expired, tampered, or references
        an invalid artifact type or a path outside the permitted base directory.
    :raises HTTPNotFoundException: If the resolved file does not exist, or another
        request already claimed a single-use file.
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
    claimed = _claim_single_use_artifact(resolved)
    return FileResponse(
        claimed,
        filename=filename,
        background=BackgroundTask(claimed.unlink, missing_ok=True),
    )
