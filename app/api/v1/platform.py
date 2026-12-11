"""Platform staff: organisations themselves (multi-tenancy I3).

Platform admins only (user_profiles.is_platform_admin, set from the SQL editor,
never through the API). Here they create an organisation with its first
admin, rename or suspend it, switch its features, and issue the keys the
telephony platform sends for it. Everything inside an organisation (members,
roles, grants, audit) is /v1/admin with X-AllSet-Org naming it: platform
staff open any organisation as its superuser, audited as via_platform.

Writes go through the SQL functions in db/008 (app/policy_db.py), each with
its audit row; this instance reloads its snapshot after each.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr, Field

from app import policy_db, profiles
from app.api.deps import Caller, require_platform_admin
from app.api.v1.admin import create_login
from app.permissions import cache
from app.permissions.catalogue import load_features
from app.permissions.snapshot import Organization, Snapshot
from app.permissions.template import organisation_grants, organisation_roles

logger = logging.getLogger(__name__)

router = APIRouter(prefix='/platform', tags=['platform'], dependencies=[Depends(require_platform_admin)])


class FirstAdmin(BaseModel):
    email: EmailStr
    # Used only when the email has no login yet; same floor as the console's.
    password: str = Field(min_length=10, max_length=256)
    full_name: str = Field(default='', max_length=200)
    phone: str = Field(default='', max_length=32)


class CreateOrganizationRequest(BaseModel):
    slug: str = Field(pattern=r'^[a-z][a-z0-9-]{1,39}$')
    name: str = Field(min_length=1, max_length=120)
    features: list[str] = Field(default_factory=list)
    admin: FirstAdmin


class UpdateOrganizationRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    status: Literal['active', 'suspended'] | None = None


class SetFeaturesRequest(BaseModel):
    # feature -> on/off; features not named keep their setting.
    features: dict[str, bool]


class CreateIngestKeyRequest(BaseModel):
    label: str = Field(default='', max_length=120)


def _fresh() -> Snapshot:
    return cache.refresh()


def _known_features(names) -> None:
    unknown = sorted(set(names) - set(load_features()))
    if unknown:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, f'unknown feature: {", ".join(unknown)}')


def _organisation(snapshot: Snapshot, tenant_id: str) -> Organization:
    org = snapshot.organizations.get(tenant_id)
    if org is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, 'organisation not found')
    return org


def _response(snapshot: Snapshot, org: Organization) -> dict:
    members = sum(
        1 for entry in snapshot.users.values()
        for m in entry.get('memberships') or []
        if str(m['tenant_id']) == org.id and m.get('status') == 'active'
    )
    return {'id': org.id, 'slug': org.slug, 'name': org.name, 'status': org.status,
            'features': sorted(org.features), 'members': members}


# ── Organisations ────────────────────────────────────────────────────────────

@router.get('/organizations')
def list_organizations() -> dict:
    snapshot = _fresh()
    orgs = sorted(snapshot.organizations.values(), key=lambda o: o.name.lower())
    return {
        'organizations': [_response(snapshot, org) for org in orgs],
        'features': [{'key': key, 'label': feature['label'], 'service': feature.get('service')}
                     for key, feature in sorted(load_features().items())],
    }


@router.post('/organizations', status_code=status.HTTP_201_CREATED)
def create_organization(
    payload: CreateOrganizationRequest, caller: Caller = Depends(require_platform_admin)
) -> dict:
    """A new organisation: the template roles and grants (seed, without tech),
    the features asked for, and its first admin holding the superuser role.

    The admin's email may already have a login (in another organisation): it
    then only gains the membership, and the password sent is not used.
    """
    _known_features(payload.features)
    snapshot = _fresh()
    if any(org.slug == payload.slug for org in snapshot.organizations.values()):
        raise HTTPException(status.HTTP_409_CONFLICT, 'an organisation with that slug already exists')

    email = payload.admin.email.strip().lower()
    profile = profiles.get_by_email(email)
    password_ignored = profile is not None
    if profile is None:
        profile = create_login(email, payload.admin.password, payload.admin.full_name, payload.admin.phone)

    tenant_id = policy_db.create_organization(
        payload.slug, payload.name.strip(), organisation_roles(),
        organisation_grants(snapshot.raw.get('services') or []),
        sorted(set(payload.features)), profile['user_id'], actor=caller.user_id,
    )
    logger.info('organisation %s created by %s', payload.slug, caller.user_id)
    snapshot = _fresh()
    return {
        'organization': _response(snapshot, _organisation(snapshot, str(tenant_id))),
        'admin': {'user_id': profile['user_id'], 'email': email, 'password_ignored': password_ignored},
    }


@router.patch('/organizations/{tenant_id}')
def update_organization(
    tenant_id: str, payload: UpdateOrganizationRequest, caller: Caller = Depends(require_platform_admin)
) -> dict:
    """Rename, suspend or reactivate. A suspended organisation's members are
    refused in it (org_suspended); AllSet cannot be suspended."""
    _organisation(_fresh(), tenant_id)
    if payload.name is None and payload.status is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, 'nothing to update')
    policy_db.update_organization(tenant_id, name=payload.name.strip() if payload.name else None,
                                  status=payload.status, actor=caller.user_id)
    snapshot = _fresh()
    return _response(snapshot, _organisation(snapshot, tenant_id))


@router.put('/organizations/{tenant_id}/features')
def set_features(
    tenant_id: str, payload: SetFeaturesRequest, caller: Caller = Depends(require_platform_admin)
) -> dict:
    """Switch features on or off. Services refuse a feature that is off, and a
    feature tied to a service (properties_catalogue, consultation_agent) closes
    that service to the organisation's members altogether."""
    _known_features(payload.features)
    _organisation(_fresh(), tenant_id)
    policy_db.set_organization_features(tenant_id, payload.features, actor=caller.user_id)
    snapshot = _fresh()
    return _response(snapshot, _organisation(snapshot, tenant_id))


# ── Telephony ingest keys ────────────────────────────────────────────────────

@router.get('/organizations/{tenant_id}/ingest-keys')
def list_ingest_keys(tenant_id: str) -> dict:
    _organisation(_fresh(), tenant_id)
    return {'keys': policy_db.list_ingest_keys(tenant_id)}


@router.post('/organizations/{tenant_id}/ingest-keys', status_code=status.HTTP_201_CREATED)
def create_ingest_key(
    tenant_id: str, payload: CreateIngestKeyRequest, caller: Caller = Depends(require_platform_admin)
) -> dict:
    """A key for the telephony platform to send with this organisation's
    calls. The plaintext is in this response only; only its SHA-256 is stored."""
    _organisation(_fresh(), tenant_id)
    plaintext = secrets.token_urlsafe(32)
    key_id = policy_db.create_ingest_key(tenant_id, hashlib.sha256(plaintext.encode()).hexdigest(),
                                         plaintext[:6], payload.label.strip(), actor=caller.user_id)
    return {'id': key_id, 'key': plaintext, 'prefix': plaintext[:6], 'label': payload.label.strip()}


@router.delete('/organizations/{tenant_id}/ingest-keys/{key_id}', status_code=status.HTTP_204_NO_CONTENT)
def revoke_ingest_key(tenant_id: str, key_id: str, caller: Caller = Depends(require_platform_admin)) -> None:
    policy_db.revoke_ingest_key(tenant_id, key_id, actor=caller.user_id)
