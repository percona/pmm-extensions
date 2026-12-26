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

"""Define constants shared across the PMM Extensions sync package.

A leaf within this package: its only project import is the entity-type enum, so
a collaborator can address an inventory entity generically without reaching back
into the syncer framework that also needs the same map.
"""

from datetime import timedelta
from typing import Final

from app.extensions.models import SyncInventoryEntityTypeEnum

#: Advisory-lock space for per-syncer run ownership. Pair locks live in a space
#: PostgreSQL keeps separate from single-``bigint`` locks, so this cannot collide
#: with ``SETTINGOVERRIDE_MIGRATION_LOCK_KEY``.
SYNC_RUN_LOCK_NAMESPACE: Final = 0x5E795243

#: How long a syncer's run may go without renewing its lease before the next run of
#: that syncer reclaims it as dead.
SYNC_RUN_LEASE: Final = timedelta(minutes=2)

#: How often a running syncer renews its lease: a run is reclaimed only after
#: several renewals in a row were missed.
SYNC_RUN_RENEW_INTERVAL: Final = SYNC_RUN_LEASE / 4

#: Inventory API path segment per entity type, for the routes that address one
#: entity generically rather than through a per-level method.
INVENTORY_PATH_SEGMENTS: Final = {
    SyncInventoryEntityTypeEnum.NODE: "nodes",
    SyncInventoryEntityTypeEnum.SERVICE: "services",
    SyncInventoryEntityTypeEnum.SCHEMA: "schemas",
    SyncInventoryEntityTypeEnum.TABLE: "tables",
}
