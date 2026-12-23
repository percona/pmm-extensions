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

"""Parse Percona Backup for MongoDB CLI output into non-secret structured data.

A host step runs ``pbm ... --out json`` and returns PBM's output verbatim; the parsing
and every branch on the PBM release live here, tested against recorded output of each
supported release rather than a live host. The parser never reads a credential: storage
keys are reported as set or not set, never by value, and a storage location is carried
as data for the server to classify as admin-only; no field is a credential and none is
hashed or logged here.

See :mod:`~app.extensions.apps.shared.om.pbm.parse` for the parser itself.
"""

from app.extensions.apps.shared.om.pbm.parse import (
    is_supported_release,
    MIN_SUPPORTED_RELEASE,
    parse_config,
    parse_status,
    parse_version,
    pbm_version,
    PbmAgent,
    PbmBackup,
    PbmConfig,
    PbmError,
    PbmErrorKind,
    PbmRunningOp,
    PbmStatus,
    PbmStorageLocation,
    PbmVersion,
    read_pbm_json,
    storage_not_initialized,
)

__all__ = [
    "MIN_SUPPORTED_RELEASE",
    "PbmAgent",
    "PbmBackup",
    "PbmConfig",
    "PbmError",
    "PbmErrorKind",
    "PbmRunningOp",
    "PbmStatus",
    "PbmStorageLocation",
    "PbmVersion",
    "is_supported_release",
    "parse_config",
    "parse_status",
    "parse_version",
    "pbm_version",
    "read_pbm_json",
    "storage_not_initialized",
]
