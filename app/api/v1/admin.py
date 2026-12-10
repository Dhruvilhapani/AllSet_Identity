"""Administration: users, roles, services, permissions, keys, audit.

Restricted to holders of identity.console.use (admin, as superuser, and tech)
in the organisation the request acts in (X-AllSet-Org, else the caller's
default). Users, roles, attributes, grants and the audit trail are that
organisation's; a user outside it reads as not found. The service catalogue
and service keys are shared by every organisation.

Who may do what (decision 15): reading, and suspending or reactivating a
member, needs only the console; every other write needs the organisation's
superuser role or a platform admin; the shared catalogue and keys need a
platform admin. A login (password, name, phone, whether it can sign in) is
one per person across every organisation they belong to, so an organisation's
admins change it only for someone who belongs to theirs alone.
These are the operations that need the service-role key, which is the reason
this service exists as a separate deployable: the key can mint a session for any
user, so it must live in exactly one place and never in a browser bundle. The
admin console at /admin is the main client; scripts/manage_users.py is the other.

Writes go through the SQL functions in db/004 (app/policy_db.py), so each change
and its audit row commit together. After every write this instance reloads its
policy snapshot at once; other instances pick it up within
POLICY_CACHE_TTL_SECONDS. Reads that an admin acts on reload first, so the
console never shows a stale matrix.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Response, status
from pydantic import BaseModel, EmailStr, Field

from app import policy_db, profiles, supabase_client
from app.api.deps import Caller, require_global_admin, require_org_manager, require_platform_admin
from app.permissions import cache
from app.permissions.catalogue import APP_RESOURCE
from app.permissions.payload import build_apps
from app.permissions.snapshot import InvalidRoles, Policy, Snapshot

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix='/admin',
    tags=['admin'],
    dependencies=[Depends(require_global_admin)],
)


# ── Request bodies ───────────────────────────────────────────────────────────

class CreateUserRequest(BaseModel):
    email: EmailStr
    # Chosen by the admin, who hands it over; no email is sent. Same floor as
    # SetPasswordRequest.
    password: str = Field(min_length=10, max_length=256)
    full_name: str = Field(default='', max_length=200)
    phone: str = Field(default='', max_length=32)
    roles: list[str] = Field(default_factory=list)


class UpdateProfileRequest(BaseModel):
    full_name: str | None = Field(default=None, max_length=200)
    phone: str | None = Field(default=None, max_length=32)


class UpdateRolesRequest(BaseModel):
    roles: list[str]


class UpdateStatusRequest(BaseModel):
    is_active: bool


class UpdateMembershipRequest(BaseModel):
    status: Literal['active', 'suspended']


class SetPasswordRequest(BaseModel):
    # Same floor as /v1/auth/password/change, so an admin-set password cannot be
    # weaker than one the owner would be allowed to choose themselves.
    new_password: str = Field(min_length=10, max_length=256)


class SetAttributesRequest(BaseModel):
    # An empty string clears an attribute.
    attributes: dict[str, str]


class CreateRoleRequest(BaseModel):
    key: str = Field(pattern=r'^[a-z][a-z0-9_]{1,39}$')
    label: str = Field(min_length=1, max_length=80)
    description: str = Field(default='', max_length=500)
    priority: int = Field(default=100, ge=0, le=10000)
    exclusive_group: str | None = Field(default=None, pattern=r'^[a-z][a-z0-9_]{0,39}$')


class UpdateRoleRequest(BaseModel):
    label: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=500)
    priority: int | None = Field(default=None, ge=0, le=10000)
    # Send "" to take the role out of its group.
    exclusive_group: str | None = Field(default=None, pattern=r'^([a-z][a-z0-9_]{0,39})?$')


class CreateServiceRequest(BaseModel):
    key: str = Field(pattern=r'^[a-z][a-z0-9_]{1,39}$')
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default='', max_length=500)


class UpdateServiceRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=500)
    is_active: bool | None = None


class SetGrantsRequest(BaseModel):
    # role -> resource -> action -> [scopes], for this service only.
    grants: dict[str, dict[str, dict[str, list[str]]]]


class CreateKeyRequest(BaseModel):
    label: str = Field(default='', max_length=120)


class AuditSearchRequest(BaseModel):
    # In the body, not the query string, so an actor's email never lands in a request log.
    target_type: str | None = Field(default=None, description='user, role or service')
    target_key: str | None = None
    actor_email: str | None = None
    before_id: int | None = Field(default=None, description='for the next page: the last id you saw')
    limit: int = Field(default=100, ge=1, le=500)


# ── Helpers ──────────────────────────────────────────────────────────────────

def _fresh() -> Snapshot:
    """A snapshot reloaded now: what an admin is about to act on must not be
    up to 30 s stale."""
    return cache.refresh()


def _validated(policy: Policy, roles: list[str]) -> list[str]:
    try:
        return policy.validate_roles(roles)
    except InvalidRoles as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc


def _membership(snapshot: Snapshot, tenant_id: str, user_id: str) -> dict | None:
    """The user's membership of the organisation, as the roster has it."""
    entry = snapshot.users.get(str(user_id)) or {}
    for membership in entry.get('memberships') or []:
        if str(membership['tenant_id']) == tenant_id:
            return membership
    return None


def _in_other_orgs(snapshot: Snapshot, tenant_id: str, user_id: str) -> bool:
    entry = snapshot.users.get(str(user_id)) or {}
    return any(str(m['tenant_id']) != tenant_id for m in entry.get('memberships') or [])


def _require_own_login(snapshot: Snapshot, caller: Caller, user_id: str) -> None:
    """403 unless the caller may change this person's login: a platform admin
    may always; an organisation's admins only for someone in theirs alone."""
    if not caller.is_platform_admin and _in_other_orgs(snapshot, caller.tenant_id, user_id):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            'this login also belongs to another organisation; only a platform admin can change it',
        )


def _profile_response(snapshot: Snapshot, tenant_id: str, profile: dict) -> dict:
    policy = snapshot.policy(tenant_id)
    membership = _membership(snapshot, tenant_id, profile['user_id']) or {}
    roles = policy.known_roles(membership.get('roles') or [])
    attributes = membership.get('attributes') or {}
    is_active = profile.get('is_active', True)
    return {
        'user_id': profile['user_id'],
        'email': profile['email'],
        'full_name': profile.get('full_name', ''),
        'phone': profile.get('phone', ''),
        'roles': roles,
        'role_labels': [policy.roles[role].label for role in roles],
        'attributes': attributes,
        'is_active': is_active,
        # In this organisation; is_active is the login, in every one.
        'membership_status': membership.get('status', 'active'),
        'in_other_orgs': _in_other_orgs(snapshot, tenant_id, profile['user_id']),
        'created_at': profile.get('created_at'),
        'apps': build_apps(policy, roles, is_active=is_active, attributes=attributes),
    }


def _get_member(snapshot: Snapshot, tenant_id: str, user_id: str) -> dict:
    """The profile of a member of the organisation; anyone else is not found."""
    if _membership(snapshot, tenant_id, user_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'user not found')
    profile = profiles.get_by_user_id(user_id)
    if profile is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'user not found')
    return profile


def _active_superusers(snapshot: Snapshot, tenant_id: str) -> set[str]:
    policy = snapshot.policy(tenant_id)
    found = set()
    for user_id, entry in snapshot.users.items():
        membership = _membership(snapshot, tenant_id, user_id)
        if not (entry.get('is_active') and membership is not None and membership.get('status') == 'active'):
            continue
        if any(r in policy.roles and policy.roles[r].is_superuser for r in membership.get('roles') or []):
            found.add(user_id)
    return found


def _service(snapshot: Snapshot, key: str) -> dict:
    for service in snapshot.raw.get('services') or []:
        if service['key'] == key:
            return service
    raise HTTPException(status.HTTP_404_NOT_FOUND, 'service not found')


def _grants_of(snapshot: Snapshot, tenant_id: str, service_key: str) -> dict:
    """role -> resource -> action -> [scopes] on live items, as the console edits it."""
    grants: dict[str, dict[str, dict[str, list[str]]]] = {}
    for role, by_service in snapshot.policy(tenant_id).grants.items():
        for resource, action, scope in by_service.get(service_key, ()):
            slot = grants.setdefault(role, {}).setdefault(resource, {}).setdefault(action, [])
            slot.append(scope)
    for by_resource in grants.values():
        for by_action in by_resource.values():
            for action, scopes in by_action.items():
                by_action[action] = sorted(scopes)
    return grants


# ── The caller ───────────────────────────────────────────────────────────────

@router.get('/me')
def console_me(caller: Caller = Depends(require_global_admin)) -> dict:
    """What the console may offer this caller in this organisation."""
    return {
        'org_id': caller.tenant_id,
        'can_manage': caller.can_manage,
        'is_platform_admin': caller.is_platform_admin,
    }


# ── Users ────────────────────────────────────────────────────────────────────

def create_login(email: str, password: str, full_name: str, phone: str) -> dict:
    """A login and profile for an email that has no profile yet; the profile.

    If the email already has a Supabase account with no profile here, that
    account gets this password and its sessions are revoked, as set-password
    does, so the admin's password is the one that works. Also how platform
    staff give a new organisation its first admin.
    """
    existing = supabase_client.admin_get_user_by_email(email)
    if existing is not None:
        user_id = existing['id']
        supabase_client.admin_set_password(user_id, password)
        supabase_client.admin_sign_out_everywhere(user_id)
    else:
        user_id = supabase_client.admin_create_user(email, password=password, full_name=full_name)['id']
    return profiles.upsert(user_id=user_id, email=email, full_name=full_name, phone=phone, is_active=True)


@router.get('/users')
def list_users(
    role: str | None = Query(default=None, description='only users holding this role'),
    service: str | None = Query(default=None, description='only users with access to this service'),
    active: bool | None = Query(default=None),
    caller: Caller = Depends(require_global_admin),
) -> dict:
    """The organisation's members."""
    snapshot = _fresh()
    tenant = caller.tenant_id
    users = [_profile_response(snapshot, tenant, profile) for profile in profiles.list_all()
             if _membership(snapshot, tenant, profile['user_id']) is not None]
    if role:
        users = [u for u in users if role in u['roles']]
    if service:
        users = [u for u in users if u['apps'].get(service, {}).get('access')]
    if active is not None:
        users = [u for u in users if u['is_active'] is active]
    return {'users': users}


@router.post('/users', status_code=status.HTTP_201_CREATED)
def create_user(
    payload: CreateUserRequest, caller: Caller = Depends(require_org_manager)
) -> dict:
    """Make someone a member of the organisation, with a login if they have none.

    Nothing is emailed (decided 2026-10-13): the admin hands the password over,
    and the person can change it after signing in. Supabase's mailer was never
    a reliable way in. If the email already has a Supabase account with no
    profile here, that account gets this password and its sessions are revoked,
    as set-password does, so the admin's password is the one that works.

    Someone who already has a login (in another organisation) only gains the
    membership and these roles: their password, name, phone and sessions are
    left alone (decision 13), and the response says password_ignored.
    """
    email = payload.email.strip().lower()
    snapshot = _fresh()
    tenant = caller.tenant_id
    roles = _validated(snapshot.policy(tenant), payload.roles)

    existing_profile = profiles.get_by_email(email)
    if existing_profile is not None:
        user_id = existing_profile['user_id']
        held = _membership(snapshot, tenant, user_id)
        if held is not None and held.get('status') == 'suspended':
            raise HTTPException(status.HTTP_409_CONFLICT,
                                'already a suspended member of this organisation; reactivate them instead')
        if held is not None:
            raise HTTPException(status.HTTP_409_CONFLICT, 'already a member of this organisation')
        policy_db.add_member(tenant, user_id, actor=caller.user_id)
        policy_db.set_user_roles(tenant, user_id, roles, actor=caller.user_id)
        logger.info('existing login %s added to %s by %s', user_id, tenant, caller.user_id)
        return {**_profile_response(_fresh(), tenant, existing_profile),
                'membership_added': True, 'password_ignored': True}

    profile = create_login(email, payload.password, payload.full_name, payload.phone)
    user_id = profile['user_id']
    policy_db.add_member(tenant, user_id, actor=caller.user_id)
    policy_db.set_user_roles(tenant, user_id, roles, actor=caller.user_id)

    return {**_profile_response(_fresh(), tenant, profile),
            'membership_added': True, 'password_ignored': False}


@router.get('/users/{user_id}')
def get_user(user_id: str, caller: Caller = Depends(require_global_admin)) -> dict:
    """One member, with what they can do in every service (effective access)."""
    snapshot = _fresh()
    return _profile_response(snapshot, caller.tenant_id, _get_member(snapshot, caller.tenant_id, user_id))


@router.patch('/users/{user_id}')
def update_profile(
    user_id: str, payload: UpdateProfileRequest, caller: Caller = Depends(require_org_manager)
) -> dict:
    """Change a user's name or phone.

    Consumers see the change within a minute: introspect reads both from the
    roster in its policy snapshot. Phone matters more than it looks, because
    Consultation Agent finds a user's broker profile by it.
    """
    changes = {field: value.strip() for field, value in payload.model_dump(exclude_none=True).items()}
    if not changes:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, 'nothing to update')

    snapshot = _fresh()
    _get_member(snapshot, caller.tenant_id, user_id)
    _require_own_login(snapshot, caller, user_id)
    profile = profiles.update(user_id, changes)
    logger.info('%s updated for %s by %s', ', '.join(sorted(changes)), user_id, caller.user_id)
    return _profile_response(_fresh(), caller.tenant_id, profile)


@router.patch('/users/{user_id}/roles')
def update_roles(
    user_id: str, payload: UpdateRolesRequest, caller: Caller = Depends(require_org_manager)
) -> dict:
    """Replace a user's role set.

    Revokes the user's sessions afterwards, so they must sign in again; the new
    roles reach consumers within a minute either way, because introspect reads
    roles from the roster rather than the token.
    """
    snapshot = _fresh()
    tenant = caller.tenant_id
    policy = snapshot.policy(tenant)
    roles = _validated(policy, payload.roles)
    profile = _get_member(snapshot, tenant, user_id)

    if user_id == caller.user_id and not policy.resolve(roles)['identity'].has('console', 'use'):
        # Changing your own roles must not lock you out of the console.
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            'you cannot remove your own console access; ask another admin to do it',
        )

    policy_db.set_user_roles(tenant, user_id, roles, actor=caller.user_id)
    supabase_client.admin_sign_out_everywhere(user_id)
    logger.info('roles updated for %s by %s', user_id, caller.user_id)
    return _profile_response(_fresh(), tenant, profile)


@router.put('/users/{user_id}/attributes/{service}')
def set_attributes(
    user_id: str, service: str, payload: SetAttributesRequest,
    caller: Caller = Depends(require_org_manager),
) -> dict:
    """Replace a user's attributes in one service, e.g. Broker Tools' desk.

    The console warns when a desk and the presales/sales role disagree; it does
    not stop an admin choosing them separately.
    """
    tenant = caller.tenant_id
    profile = _get_member(_fresh(), tenant, user_id)
    policy_db.set_user_attributes(tenant, user_id, service, payload.attributes, actor=caller.user_id)
    return _profile_response(_fresh(), tenant, profile)


@router.patch('/users/{user_id}/status')
def update_status(
    user_id: str, payload: UpdateStatusRequest, caller: Caller = Depends(require_org_manager)
) -> dict:
    """Activate or deactivate a login, in every organisation it belongs to.

    Deactivation blocks login outright, which is distinct from clearing a user's
    roles — that leaves the account usable but with no app access — and from
    suspending a membership, which shuts one organisation only (below).
    """
    if user_id == caller.user_id and not payload.is_active:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, 'you cannot deactivate yourself')

    snapshot = _fresh()
    _get_member(snapshot, caller.tenant_id, user_id)
    _require_own_login(snapshot, caller, user_id)
    if not payload.is_active:
        if _active_superusers(snapshot, caller.tenant_id) == {user_id}:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                'cannot deactivate the last active admin; give another active user the admin role first',
            )

    profile = profiles.update(user_id, {'is_active': payload.is_active})
    if not payload.is_active:
        supabase_client.admin_sign_out_everywhere(user_id)
    logger.info('status for %s set to active=%s by %s', user_id, payload.is_active, caller.user_id)
    return _profile_response(_fresh(), caller.tenant_id, profile)


@router.patch('/users/{user_id}/membership')
def update_membership(
    user_id: str, payload: UpdateMembershipRequest, caller: Caller = Depends(require_global_admin)
) -> dict:
    """Suspend or reactivate someone in this organisation only.

    Open to tech as well as admins (decision 15). Their login and their other
    organisations are untouched; services stop answering for them here within
    POLICY_CACHE_TTL_SECONDS, as for a role change.
    """
    snapshot = _fresh()
    tenant = caller.tenant_id
    profile = _get_member(snapshot, tenant, user_id)
    if payload.status == 'suspended':
        if user_id == caller.user_id:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, 'you cannot suspend yourself')
        if _active_superusers(snapshot, tenant) == {user_id}:
            raise HTTPException(
                status.HTTP_400_BAD_REQUEST,
                'cannot suspend the last active admin; give another active member the admin role first',
            )
    policy_db.set_member_status(tenant, user_id, payload.status, actor=caller.user_id)
    logger.info('membership of %s in %s set to %s by %s', user_id, tenant, payload.status, caller.user_id)
    return _profile_response(_fresh(), tenant, profile)


@router.post('/users/{user_id}/reset-password', status_code=status.HTTP_202_ACCEPTED)
def admin_reset_password(user_id: str, caller: Caller = Depends(require_org_manager)) -> dict:
    """Send a set-password email on a user's behalf.

    The admin never sees or chooses the password, which makes this the better of
    the two recovery paths where it works. It needs the emailed link to land
    somewhere, and today it does not — see the note on set_password below.
    """
    snapshot = _fresh()
    profile = _get_member(snapshot, caller.tenant_id, user_id)
    _require_own_login(snapshot, caller, user_id)
    supabase_client.send_recovery_email(profile['email'])
    return {'detail': 'password reset email sent'}


@router.post('/users/{user_id}/set-password', status_code=status.HTTP_204_NO_CONTENT)
def set_password(
    user_id: str,
    payload: SetPasswordRequest,
    caller: Caller = Depends(require_org_manager),
) -> None:
    """Set a user's password outright, without their current one.

    The counterpart to /v1/auth/password/change: that endpoint is how people
    change their own password and requires the old one, which is no help to
    somebody who has forgotten it. reset-password above is the path that avoids
    an admin ever knowing the password, but the emailed link has nowhere to land
    yet and Supabase's built-in mailer is rate-limited to a few messages an hour
    and silently stops delivering. So this exists for real lockouts.

    Unlike scripts/set_password.py, which reaches Supabase directly with the
    service-role key, this runs as an authenticated admin. That is the point:
    the reset is attributable, and helping someone back in does not require
    handing out the key that can act as any user in the project.

    Sessions are revoked afterwards — whoever knew the old password may still
    hold a live session, and a reset that leaves them signed in has not actually
    recovered the account. Resetting your own password therefore signs you out
    too, including the session making this request.
    """
    snapshot = _fresh()
    _get_member(snapshot, caller.tenant_id, user_id)
    _require_own_login(snapshot, caller, user_id)
    supabase_client.admin_set_password(user_id, payload.new_password)
    # Raises if revocation fails, rather than reporting a success that left the
    # old sessions alive. See admin_sign_out_everywhere.
    supabase_client.admin_sign_out_everywhere(user_id)
    logger.info('password set for %s by %s', user_id, caller.user_id)


# ── Roles ────────────────────────────────────────────────────────────────────

def _role_response(snapshot: Snapshot, tenant_id: str, key: str) -> dict:
    policy = snapshot.policy(tenant_id)
    role = policy.roles[key]
    members = sum(
        1 for user_id in snapshot.users
        if key in ((_membership(snapshot, tenant_id, user_id) or {}).get('roles') or [])
    )
    apps = build_apps(policy, [key], is_active=True)
    return {
        'key': role.key,
        'label': role.label,
        'description': role.description,
        'priority': role.priority,
        'is_superuser': role.is_superuser,
        'exclusive_group': role.exclusive_group,
        'members': members,
        'apps': [service for service, block in apps.items() if block['access']],
    }


@router.get('/roles')
def list_roles(caller: Caller = Depends(require_global_admin)) -> dict:
    snapshot = _fresh()
    policy = snapshot.policy(caller.tenant_id)
    roles = sorted(policy.roles.values(), key=lambda r: (r.priority, r.key))
    return {
        'roles': [_role_response(snapshot, caller.tenant_id, role.key) for role in roles],
        'exclusive_groups': policy.exclusive_groups(),
    }


@router.post('/roles', status_code=status.HTTP_201_CREATED)
def create_role(payload: CreateRoleRequest, caller: Caller = Depends(require_org_manager)) -> dict:
    """A new role, with no grants until an admin ticks the matrix."""
    tenant = caller.tenant_id
    if payload.key in _fresh().policy(tenant).roles:
        raise HTTPException(status.HTTP_409_CONFLICT, 'a role with that key already exists')
    policy_db.upsert_role(tenant, payload.key, payload.label, payload.description, payload.priority,
                          payload.exclusive_group, actor=caller.user_id)
    return _role_response(_fresh(), tenant, payload.key)


@router.patch('/roles/{key}')
def update_role(key: str, payload: UpdateRoleRequest, caller: Caller = Depends(require_org_manager)) -> dict:
    """Relabel, reprioritise or regroup a role. Its key never changes."""
    tenant = caller.tenant_id
    role = _fresh().policy(tenant).roles.get(key)
    if role is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'role not found')
    group = role.exclusive_group if payload.exclusive_group is None else (payload.exclusive_group or None)
    policy_db.upsert_role(
        tenant,
        key,
        payload.label if payload.label is not None else role.label,
        payload.description if payload.description is not None else role.description,
        payload.priority if payload.priority is not None else role.priority,
        group,
        actor=caller.user_id,
    )
    return _role_response(_fresh(), tenant, key)


@router.delete('/roles/{key}', status_code=status.HTTP_204_NO_CONTENT)
def delete_role(key: str, caller: Caller = Depends(require_org_manager)) -> None:
    """Refused while anyone holds the role, and for the superuser role."""
    policy_db.delete_role(caller.tenant_id, key, actor=caller.user_id)
    cache.refresh_quietly()


# ── Services ─────────────────────────────────────────────────────────────────

@router.get('/services')
def list_services() -> dict:
    snapshot = _fresh()
    return {
        'services': [
            {
                'key': s['key'],
                'name': s['name'],
                'description': s.get('description', ''),
                'is_system': s['is_system'],
                'is_active': s['is_active'],
                'grants_version': s['grants_version'],
                'manifest_pushed_at': s.get('manifest_pushed_at'),
                'resources': sum(1 for r in s['resources'] if not r['retired'] and r['key'] != APP_RESOURCE),
                'retired_resources': sum(1 for r in s['resources'] if r['retired']),
            }
            for s in snapshot.raw.get('services') or []
        ],
    }


@router.post('/services', status_code=status.HTTP_201_CREATED)
def create_service(payload: CreateServiceRequest, caller: Caller = Depends(require_platform_admin)) -> dict:
    """Register a service. It gets the implicit app.use at once; the rest of its
    catalogue arrives with its first manifest push."""
    policy_db.register_service(payload.key, payload.name, payload.description, actor=caller.user_id)
    return _service(_fresh(), payload.key)


@router.get('/services/{key}')
def get_service(key: str, caller: Caller = Depends(require_global_admin)) -> dict:
    """The catalogue, retired items included, and, for a platform admin, the
    service's keys."""
    service = _service(_fresh(), key)
    return {**service, 'keys': policy_db.list_service_keys(key) if caller.is_platform_admin else []}


@router.patch('/services/{key}')
def update_service(
    key: str, payload: UpdateServiceRequest, caller: Caller = Depends(require_platform_admin)
) -> dict:
    policy_db.update_service(key, name=payload.name, description=payload.description,
                             is_active=payload.is_active, actor=caller.user_id)
    return _service(_fresh(), key)


@router.delete('/services/{key}/resources/{resource}', status_code=status.HTTP_204_NO_CONTENT)
def delete_retired_resource(
    key: str, resource: str, caller: Caller = Depends(require_platform_admin)
) -> None:
    """Only a resource the latest manifest no longer lists; its grants go too."""
    policy_db.delete_retired_resource(key, resource, actor=caller.user_id)
    cache.refresh_quietly()


@router.get('/services/{key}/grants')
def get_grants(key: str, response: Response, caller: Caller = Depends(require_global_admin)) -> dict:
    """One service's whole matrix for the organisation. The version goes back in
    If-Match on PUT."""
    snapshot = _fresh()
    policy = snapshot.policy(caller.tenant_id)
    service = _service(snapshot, key)
    response.headers['ETag'] = f'"{service["grants_version"]}"'
    return {
        'service': key,
        'version': service['grants_version'],
        'editable': not service['is_system'],
        'grants': _grants_of(snapshot, caller.tenant_id, key),
        'roles': [
            {'key': r.key, 'label': r.label, 'is_superuser': r.is_superuser}
            for r in sorted(policy.roles.values(), key=lambda r: (r.priority, r.key))
        ],
    }


@router.put('/services/{key}/grants')
def set_grants(
    key: str,
    payload: SetGrantsRequest,
    response: Response,
    if_match: str | None = Header(default=None, alias='If-Match'),
    caller: Caller = Depends(require_org_manager),
) -> dict:
    """Replace one service's matrix. Needs If-Match with the version the admin
    edited, so two admins cannot silently overwrite each other (409)."""
    if not if_match or not if_match.strip('"').isdigit():
        raise HTTPException(
            status.HTTP_428_PRECONDITION_REQUIRED, 'If-Match with the grants version is required'
        )
    version = policy_db.set_service_grants(caller.tenant_id, key, payload.grants,
                                           expected_version=int(if_match.strip('"')), actor=caller.user_id)
    cache.refresh_quietly()
    response.headers['ETag'] = f'"{version}"'
    return {'service': key, 'version': version}


@router.post('/services/{key}/keys', status_code=status.HTTP_201_CREATED)
def create_key(key: str, payload: CreateKeyRequest, caller: Caller = Depends(require_platform_admin)) -> dict:
    """A new key for a service. The plaintext is in this response only; only
    its SHA-256 is stored."""
    plaintext = secrets.token_urlsafe(32)
    key_id = policy_db.create_service_key(
        key, hashlib.sha256(plaintext.encode()).hexdigest(), plaintext[:6], payload.label,
        actor=caller.user_id,
    )
    cache.refresh_quietly()
    return {'id': key_id, 'service': key, 'key': plaintext, 'prefix': plaintext[:6], 'label': payload.label}


@router.delete('/services/{key}/keys/{key_id}', status_code=status.HTTP_204_NO_CONTENT)
def revoke_key(key: str, key_id: str, caller: Caller = Depends(require_platform_admin)) -> None:
    """Stops working at once here, and within POLICY_CACHE_TTL_SECONDS elsewhere."""
    policy_db.revoke_service_key(key, key_id, actor=caller.user_id)
    cache.refresh_quietly()


# ── Audit ────────────────────────────────────────────────────────────────────

@router.post('/audit/search')
def search_audit(payload: AuditSearchRequest, caller: Caller = Depends(require_global_admin)) -> dict:
    entries = policy_db.list_audit(caller.tenant_id, target_type=payload.target_type,
                                   target_key=payload.target_key,
                                   actor_email=payload.actor_email, before_id=payload.before_id,
                                   limit=payload.limit)
    return {'entries': entries}
