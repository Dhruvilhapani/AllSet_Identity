"""Who a token belongs to, which organisation they act in, and the payload
/v1/introspect and /v1/auth/me return.

Roles come only from the roster in the snapshot, per organisation. That is what
makes a role change or deactivation take effect in about a minute rather than
when the 7-day token expires. The token's own role claim is never used: it
cannot say which organisation it is for. So a user created since the last
snapshot refresh has no organisation, and no access, until the next one (at
most POLICY_CACHE_TTL_SECONDS; sign-in refreshes at once, see auth.py).

The organisation a request acts in is the one it asks for (consumers forward
the browser's X-AllSet-Org header), if the user is an active member of it or a
platform admin. Without one, it is the user's default organisation, else the
first they belong to. Consumers take the tenant from payload['org']['id'] and
never from the header itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.core import security
from app.permissions.compat import legacy_flags
from app.permissions.snapshot import NO_ACCESS, Organization, Policy, Snapshot

# Why a request has no organisation. An unknown organisation id reads as one
# the user does not belong to, so the answer does not reveal which ids exist.
NOT_A_MEMBER = 'not_a_member'
ORG_SUSPENDED = 'org_suspended'
NO_MEMBERSHIP = 'no_membership'


@dataclass(frozen=True)
class Membership:
    tenant_id: str
    status: str
    roles: list[str]
    attributes: dict[str, dict[str, str]] = field(default_factory=dict)

    @property
    def is_active(self) -> bool:
        return self.status == 'active'


@dataclass(frozen=True)
class Identity:
    user_id: str
    email: str
    is_active: bool
    full_name: str
    phone: str
    is_platform_admin: bool = False
    default_tenant_id: str | None = None
    memberships: dict[str, Membership] = field(default_factory=dict)


@dataclass(frozen=True)
class ActiveOrg:
    """The organisation a request acts in, and what the caller holds there."""

    org: Organization | None
    roles: list[str] = field(default_factory=list)
    attributes: dict[str, dict[str, str]] = field(default_factory=dict)
    via_platform: bool = False
    error: str | None = None

    @property
    def tenant_id(self) -> str | None:
        return self.org.id if self.org is not None else None


def identity_from_claims(snapshot: Snapshot, claims: dict) -> Identity:
    user_id, email, _token_roles, token_active, full_name, phone = security.claims_to_identity(claims)
    entry, deleted = snapshot.roster_entry(user_id, token_issued_at=claims.get('iat'))

    if entry is None:
        # Deleted, or created since the snapshot loaded: no memberships either way.
        return Identity(user_id=user_id, email=email, is_active=token_active and not deleted,
                        full_name=full_name, phone=phone)
    return Identity(
        user_id=user_id,
        email=str(entry.get('email') or email),
        is_active=bool(entry.get('is_active')),
        full_name=entry.get('full_name') or '',
        phone=entry.get('phone') or '',
        is_platform_admin=bool(entry.get('is_platform_admin')),
        default_tenant_id=str(entry['default_tenant_id']) if entry.get('default_tenant_id') else None,
        memberships={
            str(m['tenant_id']): Membership(
                tenant_id=str(m['tenant_id']), status=m.get('status', 'active'),
                roles=list(m.get('roles') or []), attributes=dict(m.get('attributes') or {}),
            )
            for m in entry.get('memberships') or []
        },
    )


def _as_member(snapshot: Snapshot, org: Organization, membership: Membership) -> ActiveOrg:
    roles = snapshot.policy(org.id).known_roles(membership.roles)
    return ActiveOrg(org=org, roles=roles, attributes=membership.attributes)


def resolve_org(snapshot: Snapshot, identity: Identity, requested: str | None = None) -> ActiveOrg:
    """The organisation this request acts in, or why there is none."""
    if requested:
        org = snapshot.organizations.get(requested)
        if org is None:
            return ActiveOrg(org=None, error=NOT_A_MEMBER)
        membership = identity.memberships.get(requested)
        if membership is not None and membership.is_active and org.is_active:
            return _as_member(snapshot, org, membership)
        if identity.is_platform_admin:
            # Platform staff open any organisation as its superuser.
            return ActiveOrg(org=org, roles=snapshot.policy(org.id).superuser_roles(), via_platform=True)
        if membership is not None and membership.is_active:
            return ActiveOrg(org=None, error=ORG_SUSPENDED)
        return ActiveOrg(org=None, error=NOT_A_MEMBER)

    candidates = sorted(
        identity.memberships.values(),
        key=lambda m: (m.tenant_id != identity.default_tenant_id,
                       getattr(snapshot.organizations.get(m.tenant_id), 'slug', '')),
    )
    suspended = False
    for membership in candidates:
        org = snapshot.organizations.get(membership.tenant_id)
        if org is None or not membership.is_active:
            continue
        if not org.is_active:
            suspended = True
            continue
        return _as_member(snapshot, org, membership)
    return ActiveOrg(org=None, error=ORG_SUSPENDED if suspended else NO_MEMBERSHIP)


def member_orgs(snapshot: Snapshot, identity: Identity) -> list[dict]:
    """The organisations the switcher offers: active memberships of active ones."""
    orgs = [
        snapshot.organizations[m.tenant_id] for m in identity.memberships.values()
        if m.is_active and m.tenant_id in snapshot.organizations
        and snapshot.organizations[m.tenant_id].is_active
    ]
    return [{'id': o.id, 'slug': o.slug, 'name': o.name} for o in sorted(orgs, key=lambda o: o.name.lower())]


def build_apps(policy: Policy, roles: list[str], *, is_active: bool,
               attributes: dict[str, dict[str, str]] | None = None) -> dict:
    """Per-service blocks: access, primary_role, permissions, attributes, plus
    the legacy flags for the services that had them."""
    resolved = policy.resolve(roles) if is_active else {}
    apps = {}
    for key in policy.services:
        app = resolved.get(key, NO_ACCESS)
        apps[key] = {
            'access': app.access,
            'primary_role': app.primary_role,
            'permissions': app.permissions,
            'attributes': dict((attributes or {}).get(key, {})) if is_active else {},
            **legacy_flags(key, resolved),
        }
    return apps


def build_payload(snapshot: Snapshot, identity: Identity, requested_org: str | None = None) -> dict:
    """The shape shared by /v1/introspect and /v1/auth/me, so a consumer's
    server-side checks and its UI gating can never drift apart."""
    active = resolve_org(snapshot, identity, requested_org)
    policy = snapshot.policy(active.tenant_id)
    org = active.org
    return {
        'active': bool(identity.is_active),
        'user_id': identity.user_id,
        'email': identity.email,
        'full_name': identity.full_name,
        # As stored on the profile, not normalised. Consultation Agent matches
        # it against its brokers' phones on the last 10 digits.
        'phone': identity.phone,
        'is_platform_admin': identity.is_platform_admin,
        'orgs': member_orgs(snapshot, identity),
        'org': None if org is None else {
            'id': org.id, 'slug': org.slug, 'name': org.name,
            'features': sorted(org.features), 'via_platform': active.via_platform,
        },
        'org_error': active.error,
        'roles': active.roles,
        'role_labels': [policy.roles[r].label for r in active.roles],
        'is_active': bool(identity.is_active),
        'apps': build_apps(policy, active.roles, is_active=identity.is_active, attributes=active.attributes),
    }


def inactive_apps(snapshot: Snapshot) -> dict:
    return build_apps(snapshot.policy(None), [], is_active=False)
