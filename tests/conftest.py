"""Shared fixtures.

Environment variables are set before app modules import, because app.core.config
reads os.environ at import time and app.main calls config.validate().
"""

from __future__ import annotations

import base64
import os
import time

import pytest

SUPABASE_URL = 'https://identity.test.supabase.co'
ISSUER = f'{SUPABASE_URL}/auth/v1'
SERVICE_KEY = 'test-service-shared-secret'
JWT_SECRET = 'test-hs256-secret-value'

os.environ.update({
    'SUPABASE_URL': SUPABASE_URL,
    'SUPABASE_ANON_KEY': 'test-anon-key',
    'SUPABASE_SERVICE_ROLE_KEY': 'test-service-role-key',
    'ALLSET_SERVICE_KEY': SERVICE_KEY,
    'SUPABASE_JWT_SECRET': JWT_SECRET,
    'IDENTITY_DEBUG': 'false',
})


def _b64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, 'big')
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()


@pytest.fixture(scope='session')
def rsa_keypair():
    """An RSA key plus the JWKS entry describing its public half.

    Production signs asymmetrically and the gateway verifies against JWKS, so
    that path needs real keys rather than a shared secret.
    """
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = private_key.public_key().public_numbers()

    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()

    kid = 'test-key-1'
    jwk = {
        'kty': 'RSA',
        'kid': kid,
        'use': 'sig',
        'alg': 'RS256',
        'n': _b64url_uint(numbers.n),
        'e': _b64url_uint(numbers.e),
    }
    return {'pem': pem, 'jwk': jwk, 'kid': kid, 'jwks': {'keys': [jwk]}}


ALLSET = 'a1150000-0000-4000-8000-000000000001'   # app.permissions.catalogue.ALLSET_TENANT_ID


def membership(roles=(), *, tenant=ALLSET, status='active', attributes=None):
    """One organisation membership, as identity_policy_snapshot() reports it."""
    return {'tenant_id': tenant, 'status': status, 'roles': list(roles), 'attributes': attributes or {}}


def roster_user(user_id, *, roles=(), is_active=True, email='someone@allset.in', full_name='Some One',
                phone='', attributes=None, memberships=None, is_platform_admin=False,
                default_tenant_id=ALLSET):
    """A roster entry as identity_policy_snapshot() reports it. By default a
    member of AllSet holding `roles`."""
    if memberships is None:
        memberships = [membership(roles, attributes=attributes)]
    return {'user_id': user_id, 'email': email, 'full_name': full_name, 'phone': phone,
            'is_active': is_active, 'is_platform_admin': is_platform_admin,
            'default_tenant_id': default_tenant_id, 'memberships': memberships}


@pytest.fixture
def make_token(rsa_keypair, policy_snapshot):
    """Mint an access token shaped exactly like Supabase's, including the
    app_metadata claim our Custom Access Token Hook writes.

    Roles come only from the roster, so by default the user is also put on the
    test roster as an AllSet member holding `roles`. in_roster=False leaves
    them off, like someone created since the last snapshot refresh; a test can
    still replace the entry afterwards."""
    from jose import jwt

    def _make(
        *,
        roles=None,
        is_active=True,
        user_id='11111111-2222-3333-4444-555555555555',
        email='someone@allset.in',
        full_name='Some One',
        expires_in=1800,
        algorithm='RS256',
        issuer=ISSUER,
        audience='authenticated',
        include_app_metadata=True,
        key=None,
        phone=None,
        in_roster=True,
    ):
        now = int(time.time())
        if in_roster:
            policy_snapshot.users[user_id] = roster_user(
                user_id, roles=roles or [], is_active=is_active, email=email,
                full_name=full_name, phone=phone or '',
            )
        claims = {
            'sub': user_id,
            'email': email,
            'iss': issuer,
            'aud': audience,
            'iat': now,
            'exp': now + expires_in,
            'role': 'authenticated',
        }
        if include_app_metadata:
            claims['app_metadata'] = {
                'roles': roles if roles is not None else [],
                'is_active': is_active,
                'full_name': full_name,
            }
            # None leaves the claim out, as in a token minted before the hook
            # started stamping phone.
            if phone is not None:
                claims['app_metadata']['phone'] = phone

        if algorithm == 'HS256':
            signing_key = key or JWT_SECRET
            headers = None
        else:
            signing_key = key or rsa_keypair['pem']
            headers = {'kid': rsa_keypair['kid']}

        return jwt.encode(claims, signing_key, algorithm=algorithm, headers=headers)

    return _make


@pytest.fixture
def jwks_mock(rsa_keypair):
    """Serve the JWKS document and reset the in-process key cache.

    The cache is module-level and would otherwise leak between tests.
    """
    import respx

    from app.core import security

    security._jwks.clear()
    with respx.mock(assert_all_called=False) as router:
        router.get(f'{SUPABASE_URL}/auth/v1/.well-known/jwks.json').respond(
            json=rsa_keypair['jwks']
        )
        yield router
    security._jwks.clear()


@pytest.fixture
def client():
    from fastapi.testclient import TestClient

    from app.main import app

    return TestClient(app)


@pytest.fixture
def service_headers():
    return {'X-Allset-Service-Key': SERVICE_KEY}


@pytest.fixture(autouse=True)
def policy_snapshot(monkeypatch):
    """Every test answers from the seeded policy (app/permissions/seed/), with
    no network call.

    The roster starts empty and the load time at 0. make_token adds the user it
    mints for; tests about the roster add or replace entries in
    `policy_snapshot.users` (see roster_user). A reload (an admin write, or a
    read an admin acts on) returns this same object.
    """
    from app.permissions import cache
    from app.permissions.catalogue import seed_snapshot
    from app.permissions.snapshot import Snapshot

    snapshot = Snapshot.from_json(seed_snapshot())
    cache.install(snapshot)
    monkeypatch.setattr(cache, '_fetch', lambda: snapshot)
    yield snapshot
    cache.install(None)
