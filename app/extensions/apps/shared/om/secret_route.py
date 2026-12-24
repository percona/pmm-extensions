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

"""Keep a credential-bearing request body out of the 422 it fails validation with.

A validation error carries the value that failed under ``input``, and for a missing
field or a model-level check that value is the whole body. PMM Extensions' 422
handler serializes the errors as they are, so a body carrying a password would come
back in the response, where a caller logging failed responses would keep it.
:class:`SecretBodyRoute` drops ``input`` from every error before the handler sees
it, keeping the location, the message and the error type.

:data:`StepPassword` is the type of a password such a body carries: masked wherever
it is printed, and never shorter than :data:`MIN_PASSWORD_LENGTH`.
"""

from collections.abc import Callable, Coroutine
from typing import Annotated, Any

from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import Field, SecretStr
from starlette.requests import Request
from starlette.responses import Response

__all__ = ["MIN_PASSWORD_LENGTH", "SecretBodyRoute", "StepPassword"]

#: The fewest characters a password a step request carries may have.
MIN_PASSWORD_LENGTH = 16
#: A password a step request carries, masked and at least :data:`MIN_PASSWORD_LENGTH`
#: characters long.
StepPassword = Annotated[SecretStr, Field(min_length=MIN_PASSWORD_LENGTH)]


class SecretBodyRoute(APIRoute):
    """Build a route whose validation errors never carry the request's own values.

    Set as the ``route_class`` of a router whose bodies carry a credential. A router
    included into another keeps the class it was declared with.
    """

    def get_route_handler(
        self,
    ) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        """Return the route's handler, re-raising validation errors without inputs.

        :return: The handler FastAPI calls for each request.
        """
        handler = super().get_route_handler()

        async def handle(request: Request) -> Response:
            """Run the route, stripping ``input`` from any validation error.

            :param request: The incoming request.
            :return: The route's response.
            :raises RequestValidationError: When the request does not validate, with
                each error's ``input`` removed and no body attached.
            """
            try:
                return await handler(request)
            except RequestValidationError as exc:
                errors = [
                    {key: value for key, value in error.items() if key != "input"}
                    for error in exc.errors()
                ]
                raise RequestValidationError(errors) from None

        return handle
