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

"""Define the Operations DB-ops Celery entry point.

``@owned_by("om_dbops")`` tags the sweep so the app-drain reconciler counts it toward
this app. The registry includes the module because the package ships ``celery.py``.
"""

from app.celery import celery
from app.extensions.app_drain import owned_by
from app.extensions.apps.om_dbops.dispatch import SERVICE_USER_SCRATCH


@owned_by("om_dbops")
@celery.task
def sweep_om_dbops_scripts() -> None:
    """Remove the service-user scripts whose download URL has expired.

    Reaches a script that no later dispatch or observe of the app would sweep, where
    the worker shares the API's temporary directory; elsewhere it finds nothing.
    """
    celery.loop.run_until_complete(SERVICE_USER_SCRATCH.sweep())
