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

"""Define the API dependencies."""

import logging
import secrets
from collections.abc import Callable, Collection, Iterator, Sequence
from hashlib import sha256
from typing import Annotated, Any, Final, TypeVar
from uuid import UUID

from fastapi import Cookie, Depends, params, Request
from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute
from fastapi.security import OAuth2PasswordBearer
from pydantic import ValidationError

from app.core.auth.exceptions import (
    HTTPForbiddenException,
    HTTPUnauthorizedException,
    InactiveUserException,
)
from app.core.auth.models import BaseUser, UserRole
from app.core.auth.utils import get_user_model
from app.core.config import settings
from app.core.log import set_log_context
from app.core.security import (
    has_unsafe_method,
    is_bearer_authenticated,
    SAFE_HTTP_METHODS,
)
from app.extensions.config import extensions_settings

logger = logging.getLogger(__name__)
#: The provider-selected concrete user class, resolved from configuration at
#: import time. Annotations below name ``BaseUser`` instead, which is the
#: strongest type that is statically knowable here; nothing reads those
#: annotations at runtime.
User = get_user_model()

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/oauth/token")

AuthToken = Annotated[str, Depends(oauth2_scheme)]

RefreshTokenCookie = Annotated[
    str | None, Cookie(alias=extensions_settings.SESSION_REFRESH.COOKIE_NAME)
]

SERVICE_PRINCIPAL_ID = UUID("00000000-0000-4000-8000-000000000000")
SERVICE_PRINCIPAL = User.build_service_principal(
    user_id=SERVICE_PRINCIPAL_ID,
    username="extensions-service",
    first_name="PMM Extensions",
    last_name="Service",
    role=UserRole.VIEWER,
)

PMM_SERVER_PRINCIPAL_ID = UUID("00000000-0000-4000-8000-000000000001")
PMM_SERVER_PRINCIPAL = User.build_service_principal(
    user_id=PMM_SERVER_PRINCIPAL_ID,
    username="pmm-server",
    first_name="PMM",
    last_name="Server",
    role=UserRole.VIEWER,
)

#: The 403 detail for ``EXTENSIONS_INTERNAL_TOKEN`` presented on a route that
#: admits PMM Server's token, which is what a PMM Server sending the internal
#: token looks like, reads included.
PMM_SERVER_ROUTE_REFUSAL_DETAIL: Final = (
    "This route takes PMM Server's token, not EXTENSIONS_INTERNAL_TOKEN: set "
    "PMM_EXTENSIONS_TOKEN on PMM Server to PMM Extensions' EXTENSIONS_PMM_SERVER_TOKEN."
)


def _principal_with_token(principal: BaseUser, secret: str) -> BaseUser:
    """Return a per-request copy of a synthetic principal with ``access_token`` set.

    ``access_token`` is a property-backed private attribute on ``BaseUser``;
    Pydantic v2's ``model_copy(update=...)`` silently drops non-field keys, so
    the value must be assigned via the property setter after the copy.

    :param principal: The singleton to copy.
    :param secret: The unwrapped token the principal authenticated with.
    :return: A fresh copy of the singleton with ``access_token`` populated.
    """
    user = principal.model_copy()
    user.access_token = secret
    return user


async def authenticate_bearer_token(token: str) -> BaseUser:
    """Return the authenticated user from an OAuth2 token.

    A Bearer token matching ``settings.EXTENSIONS_INTERNAL_TOKEN`` resolves to the
    synthetic non-admin :data:`SERVICE_PRINCIPAL`, which PMM Extensions' own
    service-to-service calls (e.g. scheduled inventory sync) authenticate as. One
    matching ``settings.EXTENSIONS_PMM_SERVER_TOKEN`` resolves to
    :data:`PMM_SERVER_PRINCIPAL`, which :func:`get_current_user` admits only on the
    routes registered for it. Both comparisons are constant-time, an empty secret
    matches nothing, and neither contacts the OAuth provider.

    Otherwise the token is validated through ``User.from_bearer``, which accepts
    the credential types the active provider honors on its Bearer surface — for
    Grafana, an access assertion or a short-lived session-exchange assertion. The
    session-cookie surface stays narrower and validates through ``from_jwt``.

    :param token: The OAuth2 token to authenticate the user.
    :return: The authenticated user.
    :raises HTTPUnauthorizedException: If the token is invalid and authentication fails.
    :raises InactiveUserException: If authentication succeeds but the user is not
        active.
    :raises BaseAuthProviderException: If the auth provider errors while
        validating the credential.
    """
    for principal, configured in (
        (SERVICE_PRINCIPAL, settings.EXTENSIONS_INTERNAL_TOKEN),
        (PMM_SERVER_PRINCIPAL, settings.EXTENSIONS_PMM_SERVER_TOKEN),
    ):
        secret = configured.get_secret_value()
        if secret and secrets.compare_digest(token, secret):
            set_log_context(user=principal.username)
            return _principal_with_token(principal, secret)
    try:
        user = await User.from_bearer(token)
    except ValidationError as exc:
        reasons = "; ".join(error["msg"] for error in exc.errors(include_input=False))
        logger.info("Rejected a bearer credential: %s", reasons)
        raise HTTPUnauthorizedException from None
    if not user.is_active:
        raise InactiveUserException
    set_log_context(user=user.username)
    return user


#: Scope key under which a request's resolved users are cached. Kept out of
#: ``scope["state"]``, which a request inherits as a shallow copy of the ASGI
#: lifespan state: a cache under a key anything publishes there would be shared
#: process-wide. Entries key on a digest of the credential rather than the
#: credential itself, so no structure the request carries grows a key that is a
#: secret.
_RESOLVED_USERS_KEY: Final = "app.api.deps.resolved_users"


async def get_current_user(request: Request, token: AuthToken) -> BaseUser:
    """Return the authenticated user, resolving each credential once per request.

    The cache is keyed on a digest of the credential, so a resolution is never
    served to a caller presenting a different one, and holds authentications that
    succeeded only, so a credential that fails to authenticate is re-derived rather
    than remembered. The route checks below run on every call, cached or not. The
    cache lives under a private key in the request scope, which the ASGI server
    builds per request, so it cannot outlive the request that created it.

    A hit re-establishes the log identity the resolution it replaces would have
    set, since that identity is a context variable the last resolution wrote
    rather than something the returned user carries.

    :data:`PMM_SERVER_PRINCIPAL` is refused on every route that does not
    :func:`admits_pmm_server`, reads included, and on a request no route matched.
    :data:`SERVICE_PRINCIPAL` is refused on every route that does, with
    :data:`PMM_SERVER_ROUTE_REFUSAL_DETAIL`. Every authenticated route resolves
    its caller here, so this is the one place that keeps the two tokens apart.

    :param request: The incoming HTTP request, whose scope holds the cache and
        the matched route.
    :param token: The OAuth2 token to authenticate the user.
    :return: The authenticated user, resolved here or on an earlier call.
    :raises HTTPUnauthorizedException: If the token is invalid and authentication fails.
    :raises InactiveUserException: If authentication succeeds but the user is not
        active.
    :raises HTTPForbiddenException: If the token is PMM Server's and the matched
        route does not admit it, or the internal token's and the route does.
    :raises BaseAuthProviderException: If the auth provider errors while
        validating the credential.
    """
    resolved: dict[bytes, BaseUser] = request.scope.setdefault(_RESOLVED_USERS_KEY, {})
    key = sha256(token.encode()).digest()
    if (user := resolved.get(key)) is not None:
        set_log_context(user=user.username)
    else:
        resolved[key] = user = await authenticate_bearer_token(token)
    route = request.scope.get("route")
    if user.id == PMM_SERVER_PRINCIPAL_ID and not admits_pmm_server(route):
        raise HTTPForbiddenException
    if user.id == SERVICE_PRINCIPAL_ID and admits_pmm_server(route):
        raise HTTPForbiddenException(PMM_SERVER_ROUTE_REFUSAL_DETAIL)
    return user


IsAuthenticatedDep = Depends(get_current_user)
CurrentUser = Annotated[BaseUser, IsAuthenticatedDep]


async def get_current_admin(current_user: CurrentUser) -> BaseUser:
    """Return the authenticated admin from an OAuth2 token.

    :param current_user: The current logged-in user.
    :type current_user: CurrentUser
    :return: The authenticated admin user.
    :rtype: User
    :raises HTTPForbiddenException: If the user is not an admin.
    """
    if not current_user.is_admin:
        raise HTTPForbiddenException
    return current_user


IsAdminDep = Depends(get_current_admin)


async def get_current_service_principal(current_user: CurrentUser) -> BaseUser:
    """Return the authenticated caller only when it is the service principal.

    Gates writes whose rows a syncer owns: those writes authenticate with
    ``EXTENSIONS_INTERNAL_TOKEN``, so a human credential is refused on identity rather
    than ranked. Composing this with :func:`get_current_admin` would refuse the
    principal too, which holds ``UserRole.VIEWER``.

    :param current_user: The current logged-in user.
    :return: The service principal.
    :raises HTTPForbiddenException: If the caller is not the service principal.
    """
    if current_user.id != SERVICE_PRINCIPAL_ID:
        raise HTTPForbiddenException
    return current_user


IsServicePrincipalDep = Depends(get_current_service_principal)


async def get_current_pmm_server(current_user: CurrentUser) -> BaseUser:
    """Return the authenticated caller only when it is PMM Server's principal.

    Gates a write pmm-managed makes with no user behind it, so a human credential
    is refused on identity rather than ranked.

    :param current_user: The current logged-in user.
    :return: PMM Server's principal.
    :raises HTTPForbiddenException: If the caller is not PMM Server's principal.
    """
    if current_user.id != PMM_SERVER_PRINCIPAL_ID:
        raise HTTPForbiddenException
    return current_user


IsPmmServerDep = Depends(get_current_pmm_server)

F = TypeVar("F", bound=Callable[..., Any])


async def get_service_principal_exempt_caller(current_user: CurrentUser) -> BaseUser:
    """Return the authenticated caller of a write not reserved to the principal.

    Declared through :data:`ExemptFromServicePrincipalDep` on a route that
    :class:`ServicePrincipalWriteRoute` would otherwise restrict. Its presence
    among the route's dependencies is the exemption, so it can never be applied
    in the wrong order or drift apart from the route it opens.

    :param current_user: The current logged-in user.
    :return: The authenticated caller, whatever its identity.
    """
    return current_user


ExemptFromServicePrincipalDep = Depends(get_service_principal_exempt_caller)


def requires_service_principal(
    methods: Collection[str], dependencies: Collection[params.Depends]
) -> bool:
    """Return whether a route built by :class:`ServicePrincipalWriteRoute` is restricted.

    :param methods: The HTTP methods the route answers.
    :param dependencies: The route's own and inherited dependencies.
    :return: ``True`` when any method is unsafe and the route does not declare
        :data:`ExemptFromServicePrincipalDep`.
    """
    return (
        has_unsafe_method(methods) and ExemptFromServicePrincipalDep not in dependencies
    )


class ServicePrincipalWriteRoute(APIRoute):
    """Build a route admitting only the service principal when any method is unsafe.

    Set as a router's ``route_class`` so a write route added to it is
    syncer-only by default, and one a human may call has to say so by declaring
    :data:`ExemptFromServicePrincipalDep`. The restriction is added as a normal
    route dependency rather than checked in a router-level dependency's body, so
    it keeps advertising the Bearer requirement in the schema, is resolved from
    FastAPI's per-request cache, and runs ahead of every other dependency and the
    path lookups — a refused caller gets 403 before any 404 could tell it which
    identifiers exist.

    ``include_router`` rebuilds a route with the class it was declared with, not
    the including router's, so a router nested into one built on this class has
    to set it as its ``route_class`` too, or its writes skip the default.
    """

    def __init__(
        self,
        path: str,
        endpoint: Callable[..., Any],
        *,
        methods: set[str] | list[str] | None = None,
        dependencies: Sequence[params.Depends] | None = None,
        **kwargs: Any,
    ) -> None:
        """Add the service-principal restriction to a write route not declared exempt.

        :param path: The route path.
        :param endpoint: The route handler.
        :param methods: The HTTP methods the route answers; FastAPI's ``GET``
            default when omitted.
        :param dependencies: The route's own and inherited dependencies.
        :param kwargs: Every other ``APIRoute`` argument, passed through.
        """
        route_dependencies = list(dependencies or ())
        if requires_service_principal(methods or {"GET"}, route_dependencies):
            # include_router rebuilds each route from its predecessor's dependencies,
            # which already carry the restriction behind whatever the inclusion
            # prepends, so move it to the front rather than add it again.
            route_dependencies = [
                IsServicePrincipalDep,
                *(dep for dep in route_dependencies if dep != IsServicePrincipalDep),
            ]
        super().__init__(
            path,
            endpoint,
            methods=methods,
            dependencies=route_dependencies,
            **kwargs,
        )


#: The rank an unsafe route requires when nothing registers a lower one, so a
#: route added without a thought about authorization ships admin-only.
DEFAULT_MINIMUM_ROLE: Final = UserRole.ADMIN

_ROUTE_MINIMUM_ROLES: dict[Callable[..., Any], UserRole] = {}


def require_minimum_role(role: UserRole) -> Callable[[F], F]:
    """Return a decorator registering the minimum role one route requires.

    The registration keys on the object FastAPI stores as
    ``APIRoute.endpoint``, so this belongs above any decorator that returns a
    *new* function: a wrapper between the two leaves the registry keyed on a
    callable no request reaches, and the route falls back to
    :data:`DEFAULT_MINIMUM_ROLE` with nothing raised to say so. Order against
    the route decorator itself is immaterial — that one returns the endpoint
    unchanged. Registering a rank below ``ADMIN`` opens a surface the gate would
    otherwise close, so it belongs on a route whose operation the named rank is
    trusted with — and ``UserRole.NONE`` on one whose method is unsafe but whose
    operation is a read.

    :param role: The lowest rank the route admits.
    :return: A decorator registering the endpoint it receives, unchanged.
    """

    def register(endpoint: F) -> F:
        _ROUTE_MINIMUM_ROLES[endpoint] = role
        return endpoint

    return register


def minimum_role_for(route: object | None) -> UserRole:
    """Return the minimum role a matched route requires.

    The single home of the unregistered-route default, read by the gate and by
    the test that classifies PMM Extensions' unsafe surface, so the two cannot disagree
    about what an unregistered route resolves to. A request no route matched
    carries no ``route`` in its scope and resolves the same way.

    :param route: The matched route from the request scope, if any. Typed
        ``object`` because the scope value is untyped and need not be an
        ``APIRoute``; anything without an ``endpoint`` takes the default.
    :return: The registered minimum, or :data:`DEFAULT_MINIMUM_ROLE`.
    """
    endpoint = getattr(route, "endpoint", None)
    if endpoint is None:
        return DEFAULT_MINIMUM_ROLE
    return _ROUTE_MINIMUM_ROLES.get(endpoint, DEFAULT_MINIMUM_ROLE)


_SERVICE_PRINCIPAL_ENDPOINTS: set[Callable[..., Any]] = set()


def admit_service_principal(endpoint: F) -> F:
    """Admit ``EXTENSIONS_INTERNAL_TOKEN``'s principal past the role gate on a route.

    For an unsafe route called by background work with no user behind it. Like
    :func:`require_minimum_role`, it keys on the function ``APIRoute.endpoint``
    holds, so it belongs above any decorator that returns a new function: below
    one, the principal is refused on that route with nothing raised to say so.

    :param endpoint: The route handler.
    :return: The handler, unchanged.
    """
    _SERVICE_PRINCIPAL_ENDPOINTS.add(endpoint)
    return endpoint


def resolved_callables(dependant: Dependant) -> Iterator[Callable[..., Any]]:
    """Yield every callable the dependency subtree below ``dependant`` resolves.

    :param dependant: The dependency node whose subtree to walk.
    :return: One entry per dependency at any depth below the node.
    """
    for sub in dependant.dependencies:
        if sub.call is not None:
            yield sub.call
        yield from resolved_callables(sub)


def admits_service_principal(route: object | None) -> bool:
    """Return whether the gate admits the service principal on a matched route.

    A route admits it by registering through :func:`admit_service_principal`, or
    by accepting nobody else through :data:`IsServicePrincipalDep`, since
    refusing the only caller such a route takes would leave it unreachable.

    :param route: The matched route from the request scope, if any. Anything
        without an ``endpoint`` or a ``dependant`` admits nothing.
    :return: ``True`` when the principal passes the gate on the route.
    """
    return _admits(route, _SERVICE_PRINCIPAL_ENDPOINTS, get_current_service_principal)


_PMM_SERVER_ENDPOINTS: set[Callable[..., Any]] = set()


def admit_pmm_server(endpoint: F) -> F:
    """Admit ``EXTENSIONS_PMM_SERVER_TOKEN``'s principal on a route, read or write.

    For a route pmm-managed calls with no user behind it. The principal is
    refused on every route not registered here, so registering one hands it to
    whoever holds PMM Server's token, and takes the route from
    ``EXTENSIONS_INTERNAL_TOKEN``. It keys on the function ``APIRoute.endpoint``
    holds, like :func:`admit_service_principal`, and belongs above any decorator
    that returns a new function for the same reason.

    :param endpoint: The route handler.
    :return: The handler, unchanged.
    """
    _PMM_SERVER_ENDPOINTS.add(endpoint)
    return endpoint


def admits_pmm_server(route: object | None) -> bool:
    """Return whether a matched route admits PMM Server's principal.

    A route admits it by registering through :func:`admit_pmm_server`, or by
    accepting nobody else through :data:`IsPmmServerDep`.

    :param route: The matched route from the request scope, if any. Anything
        without an ``endpoint`` or a ``dependant`` admits nothing.
    :return: ``True`` when the principal may use the route.
    """
    return _admits(route, _PMM_SERVER_ENDPOINTS, get_current_pmm_server)


def _admits(
    route: object | None,
    registered: Collection[Callable[..., Any]],
    identity_check: Callable[..., Any],
) -> bool:
    """Return whether a route is registered for a principal or requires it.

    :param route: The matched route from the request scope, if any.
    :param registered: The endpoints registered for the principal.
    :param identity_check: The dependency that accepts nobody but the principal.
    :return: ``True`` when the endpoint is registered, or the route's dependency
        tree resolves ``identity_check``.
    """
    if getattr(route, "endpoint", None) in registered:
        return True
    dependant = getattr(route, "dependant", None)
    return isinstance(dependant, Dependant) and identity_check in resolved_callables(
        dependant
    )


async def require_minimum_role_for_unsafe_methods(request: Request) -> None:
    """Require each mutating HTTP method's route-registered minimum role.

    The authorization sibling of ``require_bearer_for_unsafe_methods``. Safe
    methods pass untouched, keeping whatever authentication they already carry;
    every other method — ``POST``, ``PUT``, ``PATCH`` and ``DELETE``, and
    equally anything no route declares — resolves the caller and admits it only
    from :func:`minimum_role_for` upwards, ranks comparing on ``UserRole``'s
    declared order rather than on equality.

    A ``UserRole.NONE`` minimum is answered before the credential is looked at,
    so the gate imposes no authentication of its own on a route it waives and
    that route's own ``dependencies`` stay the only thing authenticating it.

    The user is resolved in the body rather than through a sub-dependency: a
    sub-dependency resolves eagerly and would force authentication onto the
    unauthenticated ``GET /health`` that every service exposes. The request is
    passed along so the route's own authentication dependency is served from this
    resolution rather than repeating it.

    ``EXTENSIONS_INTERNAL_TOKEN``'s service principal holds ``UserRole.VIEWER``
    and is ranked like anyone else, except on a route that
    :func:`admits_service_principal`: the writes background work makes with the
    token. ``EXTENSIONS_PMM_SERVER_TOKEN``'s principal, also ``VIEWER``, passes on
    a route that :func:`admits_pmm_server`, and :func:`get_current_user` has
    already refused it everywhere else, and the internal token on those routes.
    Admitting either stays scoped to this gate, leaving every ``IsApiAdmin`` /
    ``IsAdminDep`` check refusing it.

    :param request: The incoming HTTP request.
    :raises HTTPUnauthorizedException: When the method is unsafe and the request
        carries no Bearer credential, or the credential does not validate.
    :raises HTTPForbiddenException: When the resolved user ranks below the
        route's minimum, is inactive, is PMM Server's principal on a route that
        does not admit it, or is the internal token's on a route that does.
    :raises BaseAuthProviderException: When the auth provider errors while
        validating the credential.
    """
    if request.method in SAFE_HTTP_METHODS:
        return
    route = request.scope.get("route")
    minimum = minimum_role_for(route)
    if minimum is UserRole.NONE:
        return
    if not is_bearer_authenticated(request):
        raise HTTPUnauthorizedException
    user = await get_current_user(request, await oauth2_scheme(request))
    if (user.id == SERVICE_PRINCIPAL_ID and admits_service_principal(route)) or (
        user.id == PMM_SERVER_PRINCIPAL_ID and admits_pmm_server(route)
    ):
        return
    if user.role < minimum:
        raise HTTPForbiddenException


RequireMinimumRoleForUnsafeMethods = Depends(require_minimum_role_for_unsafe_methods)


def get_current_user_id(current_user: CurrentUser) -> str:
    """Get the current user's ID as a string.

    :param current_user: The current authenticated user.
    :type current_user: CurrentUser
    :return: The user's ID as a string.
    :rtype: str
    """
    return str(current_user.id)


CurrentUserID = Annotated[str, Depends(get_current_user_id)]


async def get_current_admin_username(admin: Annotated[BaseUser, IsAdminDep]) -> str:
    """Get the authenticated admin's username.

    The settings router records it as the actor on each override row it writes.
    It takes the username rather than the id because the id is a UUID a consumer
    would have to resolve back through the auth provider to render.

    :param admin: The current authenticated admin.
    :return: The admin's username.
    """
    return admin.username


AdminUsername = Annotated[str, Depends(get_current_admin_username)]
