"""What a new organisation starts with (decision 4).

A copy of the seed roles (seed/roles.json) without tech, which is AllSet's own,
and the seed grants (seed/grants.json) of the roles it keeps. The grants are
limited to what the live service catalogue still offers: identity_set_service_grants
refuses an action a service has since retired, such as Broker Tools' lead.sync.
The organisation's admins change both from the console afterwards.
"""

from __future__ import annotations

from app.permissions.catalogue import load_grants, load_roles

# AllSet's own roles, not copied into other organisations.
ALLSET_ONLY_ROLES = frozenset({'tech'})


def organisation_roles() -> list[dict]:
    return [
        {
            'key': role['key'],
            'label': role['label'],
            'description': role.get('description', ''),
            'priority': role.get('priority', 100),
            'exclusive_group': role.get('exclusive_group'),
            'is_superuser': bool(role.get('is_superuser')),
        }
        for role in load_roles() if role['key'] not in ALLSET_ONLY_ROLES
    ]


def _live_grants(by_role: dict, service: dict) -> dict:
    """role -> resource -> action -> [scopes], expanding "*" and keeping only
    live resources, actions and scopes."""
    resources = {r['key']: r for r in service.get('resources') or [] if not r.get('retired')}
    out: dict[str, dict[str, dict[str, list[str]]]] = {}
    for role, by_resource in by_role.items():
        for resource_key, by_action in by_resource.items():
            resource = resources.get(resource_key)
            if resource is None:
                continue
            actions = [a['key'] for a in resource['actions'] if not a.get('retired')]
            scopes = {s['key'] for s in resource['scopes'] if not s.get('retired')}
            for action, granted in by_action.items():
                kept = [scope for scope in granted if scope in scopes]
                for target in actions if action == '*' else [a for a in actions if a == action]:
                    if kept:
                        slot = out.setdefault(role, {}).setdefault(resource_key, {}).setdefault(target, [])
                        slot.extend(scope for scope in kept if scope not in slot)
    return out


def organisation_grants(services: list[dict]) -> dict[str, dict]:
    """service -> role -> resource -> action -> [scopes], for every service in
    the live catalogue (the snapshot's raw services) the kept roles have grants in."""
    seed = load_grants()
    grants = {}
    for service in services:
        by_role = {role: g for role, g in seed.get(service['key'], {}).items()
                   if role not in ALLSET_ONLY_ROLES}
        live = _live_grants(by_role, service)
        if live:
            grants[service['key']] = live
    return grants
