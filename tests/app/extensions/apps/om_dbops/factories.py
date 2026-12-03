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

"""Define the DB-model factories for the Operations DB-ops app's tests."""

from polyfactory import Use
from polyfactory.factories.sqlalchemy_factory import SQLAlchemyFactory

from app.core.utils.date_time import utc_now
from app.extensions.apps.om_dbops.models import DbopsRun, DbopsRunStatus


class DbopsRunFactory(SQLAlchemyFactory[DbopsRun]):
    """Define a factory for DbopsRun instances.

    Pinned to a running, not-yet-reconciled run so a test spells only the fields it
    is about; the result and transport columns are pinned ``None`` because
    polyfactory would otherwise fill the nullable columns at random.
    """

    status = DbopsRunStatus.RUNNING
    replica_set_name = "rs-test"
    target_host = "node00"
    port = 27017
    started_at = Use(utc_now)
    finished_at = None
    submission_id = None
    result_kind = None
    result_detail = None
