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

"""Define dependencies for the om_backup plugin."""

from fastapi import Depends

from app.api.deps import SERVICE_PRINCIPAL_ID
from app.core.auth.exceptions import HTTPForbiddenException
from app.core.auth.models import BaseUser
from app.extensions.deps import ApiCurrentUser

__all__ = ["IsAdminOrServicePrincipal", "require_admin_or_service_principal"]


async def require_admin_or_service_principal(user: ApiCurrentUser) -> BaseUser:
    """Admit an admin or ``EXTENSIONS_INTERNAL_TOKEN``'s principal, on any method.

    The role gate passes safe methods untouched, so a read whose answer describes a
    privileged step on a database host carries this instead.

    :param user: The authenticated caller.
    :raises HTTPForbiddenException: When the caller is neither an admin nor the
        service principal.
    :return: The caller.
    """
    if user.id != SERVICE_PRINCIPAL_ID and not user.is_admin:
        raise HTTPForbiddenException
    return user


IsAdminOrServicePrincipal = Depends(require_admin_or_service_principal)
