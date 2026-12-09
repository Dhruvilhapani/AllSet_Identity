"""The policy snapshot: everything introspect needs, held in memory.

Built from identity_policy_snapshot() (db/004_permissions.sql, db/006_tenancy.sql).
The service catalogue is shared; roles and grants belong to one organisation
each, so resolution goes through that organisation's Policy. It is pure CPU: a
role set goes in, per-service access, primary role and granted scopes come out,
memoised per role set because there are only a handful.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from app.permissions.catalogue import ALL_SCOPE, APP_RESOURCE, USE_ACTION, load_features

# A user missing from a snapshot that started loading this long after their
# token was issued has been deleted. The margin absorbs clock differences
# between this instance and Supabase, which stamps iat.
DELETED_USER_GRACE_SECONDS = 60


# feature -> the service it switches on or off as a whole.
FEATURE_SERVICES = {key: f['service'] for key, f in load_features().items() if f.get('service')}


class InvalidRoles(ValueError):
    """A role set identity_set_user_roles would refuse."""


class SnapshotOutdated(ValueError):
    """A snapshot from a database without db/006_tenancy.sql."""


@dataclass(frozen=True)
class Role:
    key: str
    label: str
    description: str
    priority: int
    is_superuser: bool
    exclusive_group: str | None


@dataclass(frozen=True)
class Resource:
    key: str
    label: str
    retired: bool
    actions: tuple[str, ...]          # live actions only, in manifest order
    scopes: tuple[str, ...]           # live scopes only, 'all' first


@dataclass(frozen=True)
class Service:
    key: str
    name: str
    is_system: bool
    is_active: bool
    grants_version: int
    resources: dict[str, Resource]    # live resources only
    attributes: dict[str, dict]       # live attributes only: key -> {label, kind, options}


@dataclass(frozen=True)
class ResolvedApp:
    """One service's answer for one role set."""

    access: bool
    primary_role: str | None
    # resource -> action -> scopes as granted, before collapsing to ['all'].
    # Kept because the legacy flags need to know which named scopes a role set
    # was granted even when another role also grants 'all'.
    raw: dict[str, dict[str, frozenset[str]]]

    @property
    def permissions(self) -> dict[str, dict[str, list[str]]]:
        """What consumers read: an absent action is denied; 'all' wins."""
        return {
            resource: {
                action: [ALL_SCOPE] if ALL_SCOPE in scopes else sorted(scopes)
                for action, scopes in sorted(actions.items())
            }
            for resource, actions in sorted(self.raw.items())
            if resource != APP_RESOURCE
        }

    def has(self, resource: str, action: str) -> bool:
        return bool(self.raw.get(resource, {}).get(action))

    def scopes(self, resource: str, action: str) -> frozenset[str]:
        return self.raw.get(resource, {}).get(action, frozenset())


NO_ACCESS = ResolvedApp(access=False, primary_role=None, raw={})


@dataclass(frozen=True)
class Organization:
    id: str
    slug: str
    name: str
    status: str
    features: frozenset[str]

    @property
    def is_active(self) -> bool:
        return self.status == 'active'


@dataclass
class Policy:
    """One organisation's roles and grants over the shared service catalogue."""

    tenant_id: str | None
    services: dict[str, Service]
    roles: dict[str, Role]
    # role -> service -> [(resource, action, scope)], live items only
    grants: dict[str, dict[str, list[tuple[str, str, str]]]]
    # Services the organisation's features switch off for everyone in it.
    disabled_services: frozenset[str] = frozenset()
    _memo: dict = field(default_factory=dict, repr=False)

    def known_roles(self, roles: Iterable[str]) -> list[str]:
        """Roles this organisation has, sorted. Unknown names grant nothing."""
        return sorted({r for r in roles if r in self.roles})

    def superuser_roles(self) -> list[str]:
        return sorted(key for key, role in self.roles.items() if role.is_superuser)

    def validate_roles(self, roles: object) -> list[str]:
        """Normalise a role set, or raise InvalidRoles with the same message
        identity_set_user_roles would give. Lets the API refuse before it
        creates anything; the database enforces the same rules regardless."""
        if not isinstance(roles, (list, tuple, set, frozenset)):
            raise InvalidRoles('roles must be a list')
        keys: list[str] = []
        for role in roles:
            if not isinstance(role, str):
                raise InvalidRoles(f'role must be a string, got {type(role).__name__}')
            key = role.strip().lower()
            if key and key not in keys:
                keys.append(key)
        unknown = sorted(k for k in keys if k not in self.roles)
        if unknown:
            raise InvalidRoles('unknown role: ' + ', '.join(unknown))
        groups: dict[str, list[str]] = {}
        for key in keys:
            group = self.roles[key].exclusive_group
            if group:
                groups.setdefault(group, []).append(key)
        for group, held in sorted(groups.items()):
            if len(held) > 1:
                members = '/'.join(sorted(r.key for r in self.roles.values() if r.exclusive_group == group))
                got = ', '.join(sorted(held))
                raise InvalidRoles(f'a user may hold at most one of {members}, got: {got}')
        return sorted(keys)

    def exclusive_groups(self) -> list[list[str]]:
        groups: dict[str, list[str]] = {}
        for role in self.roles.values():
            if role.exclusive_group:
                groups.setdefault(role.exclusive_group, []).append(role.key)
        return [sorted(members) for _, members in sorted(groups.items())]

    def resolve(self, roles: Iterable[str]) -> dict[str, ResolvedApp]:
        held = frozenset(r for r in roles if r in self.roles)
        cached = self._memo.get(held)
        if cached is not None:
            return cached

        superusers = {r for r in held if self.roles[r].is_superuser}
        result: dict[str, ResolvedApp] = {}
        for svc in self.services.values():
            if not svc.is_active or svc.key in self.disabled_services:
                result[svc.key] = NO_ACCESS
                continue

            raw: dict[str, dict[str, set[str]]] = {}
            users_app: set[str] = set(superusers)
            if superusers:
                for res in svc.resources.values():
                    for action in res.actions:
                        raw.setdefault(res.key, {}).setdefault(action, set()).add(ALL_SCOPE)
            for role in held:
                for resource, action, scope in self.grants.get(role, {}).get(svc.key, ()):
                    raw.setdefault(resource, {}).setdefault(action, set()).add(scope)
                    if resource == APP_RESOURCE and action == USE_ACTION:
                        users_app.add(role)

            primary = min(users_app, key=lambda r: (self.roles[r].priority, r)) if users_app else None
            result[svc.key] = ResolvedApp(
                access=bool(raw.get(APP_RESOURCE, {}).get(USE_ACTION)),
                primary_role=primary,
                raw={res: {a: frozenset(s) for a, s in acts.items()} for res, acts in raw.items()},
            )

        self._memo[held] = result
        return result


@dataclass
class Snapshot:
    services: dict[str, Service]
    organizations: dict[str, Organization]
    policies: dict[str, Policy]            # tenant id -> that organisation's roles and grants
    users: dict[str, dict]
    service_key_hashes: dict[str, str]       # sha256 hex -> service key
    # time.time() when the load STARTED, compared with token iat
    loaded_at: float = 0.0
    # time.monotonic() when it finished, for the cache's TTL
    fetched_at: float = field(default_factory=time.monotonic)
    # The document as loaded, retired items included, for the admin views.
    raw: dict = field(default_factory=dict, repr=False)

    # ── Construction ─────────────────────────────────────────────────────────

    @classmethod
    def from_json(cls, data: dict, *, loaded_at: float = 0.0) -> Snapshot:
        if 'organizations' not in data:
            raise SnapshotOutdated('the policy snapshot has no organisations; apply db/006_tenancy.sql')

        services: dict[str, Service] = {}
        live: set[tuple[str, str, str, str]] = set()   # service, resource, action, scope
        for svc in data.get('services') or []:
            resources = {}
            for res in svc.get('resources') or []:
                if res.get('retired'):
                    continue
                actions = tuple(a['key'] for a in res.get('actions') or [] if not a.get('retired'))
                scopes = tuple(s['key'] for s in res.get('scopes') or [] if not s.get('retired'))
                resources[res['key']] = Resource(
                    key=res['key'], label=res.get('label', res['key']), retired=False,
                    actions=actions, scopes=scopes,
                )
                for action in actions:
                    for scope in scopes:
                        live.add((svc['key'], res['key'], action, scope))
            services[svc['key']] = Service(
                key=svc['key'],
                name=svc.get('name', svc['key']),
                is_system=bool(svc.get('is_system')),
                is_active=bool(svc.get('is_active', True)),
                grants_version=int(svc.get('grants_version') or 0),
                resources=resources,
                attributes={
                    a['key']: {'label': a.get('label', a['key']), 'kind': a.get('kind', 'enum'),
                               'options': list(a.get('options') or [])}
                    for a in svc.get('attributes') or [] if not a.get('retired')
                },
            )

        organizations = {
            str(o['id']): Organization(
                id=str(o['id']), slug=o['slug'], name=o['name'], status=o.get('status', 'active'),
                features=frozenset(o.get('features') or []),
            )
            for o in data['organizations']
        }

        roles: dict[str, dict[str, Role]] = {tenant: {} for tenant in organizations}
        for r in data.get('roles') or []:
            roles.setdefault(str(r['tenant_id']), {})[r['key']] = Role(
                key=r['key'], label=r.get('label', r['key']), description=r.get('description', ''),
                priority=int(r.get('priority', 100)), is_superuser=bool(r.get('is_superuser')),
                exclusive_group=r.get('exclusive_group'),
            )

        grants: dict[str, dict[str, dict[str, list[tuple[str, str, str]]]]] = {}
        for g in data.get('grants') or []:
            if (g['service'], g['resource'], g['action'], g['scope']) not in live:
                continue    # on a retired item, or one this snapshot does not know
            grants.setdefault(str(g['tenant_id']), {}).setdefault(g['role'], {}).setdefault(
                g['service'], []).append((g['resource'], g['action'], g['scope']))

        policies = {}
        for tenant, tenant_roles in roles.items():
            org = organizations.get(tenant)
            features = org.features if org is not None else frozenset()
            policies[tenant] = Policy(
                tenant_id=tenant, services=services, roles=tenant_roles, grants=grants.get(tenant, {}),
                disabled_services=frozenset(
                    service for feature, service in FEATURE_SERVICES.items() if feature not in features
                ),
            )

        users = {str(u['user_id']): u for u in data.get('users') or []}
        keys = {k['key_hash']: k['service'] for k in data.get('service_keys') or []}
        return cls(services=services, organizations=organizations, policies=policies, users=users,
                   service_key_hashes=keys, loaded_at=loaded_at, raw=data)

    # ── Organisations ────────────────────────────────────────────────────────

    def policy(self, tenant_id: str | None) -> Policy:
        """An organisation's roles and grants. An unknown organisation, or none,
        has no roles, so everything resolves to no access."""
        found = self.policies.get(tenant_id) if tenant_id else None
        if found is not None:
            return found
        return Policy(tenant_id=None, services=self.services, roles={}, grants={})

    # ── Roster ───────────────────────────────────────────────────────────────

    def roster_entry(self, user_id: str, *, token_issued_at: float | None) -> tuple[dict | None, bool]:
        """(entry, deleted). `deleted` is true when this snapshot started loading
        well after the token was issued and still has no such user."""
        entry = self.users.get(user_id)
        if entry is not None:
            return entry, False
        deleted = bool(
            self.loaded_at and token_issued_at
            and self.loaded_at > token_issued_at + DELETED_USER_GRACE_SECONDS
        )
        return None, deleted

    # ── Service keys ─────────────────────────────────────────────────────────

    def service_for_key(self, presented: str) -> str | None:
        """The service a database-held key belongs to, or None."""
        return self.service_key_hashes.get(hashlib.sha256(presented.encode()).hexdigest())
