"""FastAPI dependencies.

Real `Depends()` rather than imperative checks in handler bodies, so the auth
requirement shows up in the OpenAPI schema. Broker Tools' FastAPI service does
the imperative version today and its /docs consequently claims every endpoint is
public — worth not repeating.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core import security
from app.permissions import cache
from app.permissions.payload import Identity, identity_from_claims, resolve_org

_bearer = HTTPBearer(auto_error=False, description='Supabase access token')


@dataclass(frozen=True)
class Caller:
    """An authenticated person, resolved from their token and the roster, acting
    in one organisation (or none, when they belong to none they may enter)."""

    identity: Identity
    token: str
    # The organisation this request acts in, and what the caller holds there.
    tenant_id: str | None = None
    roles: list[str] = field(default_factory=list)
    attributes: dict = field(default_factory=dict)
    # What the X-AllSet-Org header asked for, so /auth/me resolves the same way.
    requested_org: str | None = None
    # identity.console.use in that organisation: who may administer its users,
    # roles and permissions.
    can_use_console: bool = False

    @property
    def user_id(self) -> str:
        return self.identity.user_id

    @property
    def email(self) -> str:
        return self.identity.email

    @property
    def full_name(self) -> str:
        return self.identity.full_name

    @property
    def is_active(self) -> bool:
        return self.identity.is_active

    @property
    def is_platform_admin(self) -> bool:
        return self.identity.is_platform_admin

    @property
    def is_global_admin(self) -> bool:
        return self.can_use_console


def require_service_key(
    x_allset_service_key: str | None = Header(default=None, alias='X-Allset-Service-Key'),
) -> str | None:
    """Guard for service-to-service endpoints. Fails closed when no key is
    configured. Returns the calling service's name, or None for the shared key."""
    try:
        return security.check_service_key(x_allset_service_key)
    except security.ServiceKeyInvalid as exc:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, str(exc)) from exc


def current_caller(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    x_allset_org: str | None = Header(default=None, alias='X-AllSet-Org',
                                      description='The organisation to act in; default: your default one'),
) -> Caller:
    """Verify the bearer token locally and resolve the caller in an organisation.

    No per-request database or Supabase round trip: the signature is checked
    against cached JWKS, and roles and status come from the cached roster.
    """
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            'missing bearer token',
            headers={'WWW-Authenticate': 'Bearer'},
        )

    try:
        claims = security.verify_access_token(credentials.credentials)
    except security.TokenInvalid as exc:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            str(exc),
            headers={'WWW-Authenticate': 'Bearer'},
        ) from exc

    snapshot = cache.current()
    identity = identity_from_claims(snapshot, claims)

    if not identity.is_active:
        # Covers a deactivated account, a deleted one, and a token minted for a
        # user with no profile row, which the hook reports as inactive.
        raise HTTPException(status.HTTP_403_FORBIDDEN, 'account is not active')

    requested = (x_allset_org or '').strip() or None
    active = resolve_org(snapshot, identity, requested)
    console = snapshot.policy(active.tenant_id).resolve(active.roles).get('identity')
    return Caller(
        identity=identity,
        token=credentials.credentials,
        tenant_id=active.tenant_id,
        roles=active.roles,
        attributes=active.attributes,
        requested_org=requested,
        can_use_console=bool(console and console.has('console', 'use')),
    )


def require_global_admin(caller: Caller = Depends(current_caller)) -> Caller:
    """Guard for /v1/admin/*: the identity.console.use permission in the
    organisation the request acts in, which the seed gives admin (as superuser)
    and tech. Everything the console then reads or changes is that
    organisation's."""
    if not caller.can_use_console:
        raise HTTPException(status.HTTP_403_FORBIDDEN, 'admin console access required')
    return caller
