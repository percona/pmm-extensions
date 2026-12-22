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

"""Test that the om_dbops app registers with its routes wired."""

from app.extensions.apps.framework.base import BaseApp
from app.extensions.apps.om_dbops import app


def test_app_is_a_registered_base_app() -> None:
    """Export a headless ``BaseApp`` named ``om_dbops``."""
    assert isinstance(app, BaseApp)
    assert app.name == "om_dbops"
    assert app.sidebar is False
    assert app.custom_ui is False


def test_the_trigger_and_get_routes_are_wired() -> None:
    """Mount both the trigger and the read route on the app's router."""
    paths = {route.path for route in app.api_router.routes}
    assert "/runs" in paths
    assert "/runs/{run_id}" in paths
