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

"""Define the Operations Bootstrap Celery entry point.

``@owned_by("om_bootstrap")`` tags the task so the app-drain reconciler counts it
toward this app. The module is included in the worker's ``include`` list because the
app is registered in ``EXTENSIONS.APPS`` and the registry derives the Celery module
path from the package's ``celery.py``.
"""

from app.celery import celery
from app.extensions.app_drain import owned_by
from app.extensions.apps.om_bootstrap.dispatch import sweep_expired_step_scripts


@owned_by("om_bootstrap")
@celery.task
def sweep_step_scripts() -> None:
    """Remove the step scripts whose download token has expired.

    Scheduled by this app's ``periodic_task_schedules`` contribution. The worker
    reads the same scratch directory the API process writes, since both run
    under one user with one temp directory.
    """
    sweep_expired_step_scripts()
