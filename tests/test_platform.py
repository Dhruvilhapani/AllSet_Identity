"""/v1/platform: organisations, for platform staff only (multi-tenancy I3).

The SQL functions (db/008) are mocked at the RPC boundary; what they do inside
the database is proven in tests/db/test_organisations_sql.py.
"""

from __future__ import annotations

import hashlib
import json

import pytest
import respx
from httpx import Response

from app.permissions.snapshot import Organization
from app.permissions.template import organisation_grants, organisation_roles
from tests.conftest import ALLSET, SUPABASE_URL

RPC = f'{SUPABASE_URL}/rest/v1/rpc'
ADMIN_USERS_URL = f'{SUPABASE_URL}/auth/v1/admin/users'
PROFILES_URL = f'{SUPABASE_URL}/rest/v1/user_profiles'
INGEST_KEYS_URL = f'{SUPABASE_URL}/rest/v1/telephony_ingest_keys'

ME = '11111111-2222-3333-4444-555555555555'
ACME = 'ac3e0000-0000-4000-8000-00000000000a'
NEW_ADMIN = '22222222-3333-4444-5555-666666666666'
PASSWORD = 'chosen-by-staff-1'


def auth(token):
    return {'Authorization': f'Bearer {token}'}


@pytest.fixture
def staff(make_token, policy_snapshot):
    """An AllSet admin who is also platform staff."""
    token = make_token(roles=['admin'])
    policy_snapshot.users[ME]['is_platform_admin'] = True
    return auth(token)


def profile(user_id=NEW_ADMIN, email='owner@acme.in'):
    return {'user_id': user_id, 'email': email, 'full_name': 'Acme Owner', 'phone': '', 'roles': [],
            'is_active': True, 'legacy_migrated_at': None, 'created_at': '2026-12-10T00:00:00Z'}


def mock_create_organization(snapshot):
    """identity_create_organization, adding the organisation to the snapshot
    as the reload after a real write would."""
    def handler(request):
        sent = json.loads(request.content)
        snapshot.organizations[ACME] = Organization(ACME, sent['p_slug'], sent['p_name'], 'active',
                                                    frozenset(sent['p_features']))
        return Response(200, json=ACME)
    return respx.post(f'{RPC}/identity_create_organization').mock(side_effect=handler)


def acme(snapshot):
    snapshot.organizations[ACME] = Organization(ACME, 'acme', 'Acme Developers', 'active',
                                                frozenset({'deals'}))


# ── Who may ──────────────────────────────────────────────────────────────────

@pytest.mark.parametrize('role', ['admin', 'tech'])
def test_an_organisations_admins_cannot_reach_the_platform(client, make_token, jwks_mock, role):
    assert client.get('/v1/platform/organizations', headers=auth(make_token(roles=[role]))).status_code == 403


def test_staff_list_every_organisation_with_its_features(client, jwks_mock, staff, policy_snapshot):
    acme(policy_snapshot)
    body = client.get('/v1/platform/organizations', headers=staff).json()
    assert [(o['slug'], o['status']) for o in body['organizations']] == \
        [('acme', 'active'), ('allset', 'active')]
    allset = body['organizations'][1]
    assert allset['members'] == 1 and 'deals' in allset['features']     # ME
    assert {'key': 'consultation_agent', 'label': 'Consultation Agent', 'service': 'consultation_agent'} \
        in body['features']


# ── Creating one ─────────────────────────────────────────────────────────────

@respx.mock
def test_creating_an_organisation_with_a_new_admin(client, jwks_mock, staff, policy_snapshot):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[]))
    respx.get(ADMIN_USERS_URL).mock(return_value=Response(200, json={'users': []}))
    create_user = respx.post(ADMIN_USERS_URL).mock(return_value=Response(200, json={'id': NEW_ADMIN}))
    respx.post(PROFILES_URL).mock(return_value=Response(201, json=[profile()]))
    create = mock_create_organization(policy_snapshot)

    response = client.post('/v1/platform/organizations', headers=staff, json={
        'slug': 'acme', 'name': ' Acme Developers ', 'features': ['deals', 'properties_catalogue', 'deals'],
        'admin': {'email': 'Owner@Acme.in', 'password': PASSWORD, 'full_name': 'Acme Owner'},
    })
    assert response.status_code == 201
    body = response.json()
    assert body['organization'] == {'id': ACME, 'slug': 'acme', 'name': 'Acme Developers', 'status': 'active',
                                    'features': ['deals', 'properties_catalogue'], 'members': 0}
    assert body['admin'] == {'user_id': NEW_ADMIN, 'email': 'owner@acme.in', 'password_ignored': False}
    assert json.loads(create_user.calls.last.request.content)['password'] == PASSWORD

    sent = json.loads(create.calls.last.request.content)
    assert (sent['p_slug'], sent['p_name'], sent['p_admin_user'], sent['p_actor']) == \
        ('acme', 'Acme Developers', NEW_ADMIN, ME)
    assert sent['p_features'] == ['deals', 'properties_catalogue']
    # The template: the seed roles and grants without AllSet's tech.
    assert [r['key'] for r in sent['p_roles']] == [r['key'] for r in organisation_roles()]
    assert 'tech' not in [r['key'] for r in sent['p_roles']]
    assert any(r['is_superuser'] for r in sent['p_roles'])
    assert all('tech' not in by_role for by_role in sent['p_grants'].values())
    assert sent['p_grants']['broker_tools']['sales']['lead']['read'] == ['own_sales']
    assert PASSWORD not in response.text


@respx.mock
def test_an_admin_who_already_has_a_login_only_joins(client, jwks_mock, staff, policy_snapshot):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    auth_calls = respx.route(url__startswith=f'{SUPABASE_URL}/auth/v1/admin').mock(return_value=Response(500))
    mock_create_organization(policy_snapshot)
    response = client.post('/v1/platform/organizations', headers=staff, json={
        'slug': 'acme', 'name': 'Acme', 'admin': {'email': 'owner@acme.in', 'password': PASSWORD},
    })
    assert response.status_code == 201
    assert response.json()['admin']['password_ignored'] is True
    assert not auth_calls.called


@respx.mock
def test_an_unknown_feature_creates_nothing(client, jwks_mock, staff, policy_snapshot):
    writes = respx.route(url__startswith=SUPABASE_URL).mock(return_value=Response(500))
    response = client.post('/v1/platform/organizations', headers=staff, json={
        'slug': 'acme', 'name': 'Acme', 'features': ['teleportation'],
        'admin': {'email': 'owner@acme.in', 'password': PASSWORD},
    })
    assert response.status_code == 400 and 'teleportation' in response.json()['detail']
    assert not writes.called


@respx.mock
def test_a_taken_slug_is_a_409_before_any_login_is_made(client, jwks_mock, staff):
    writes = respx.route(url__startswith=SUPABASE_URL).mock(return_value=Response(500))
    response = client.post('/v1/platform/organizations', headers=staff, json={
        'slug': 'allset', 'name': 'Again', 'admin': {'email': 'owner@acme.in', 'password': PASSWORD},
    })
    assert response.status_code == 409
    assert not writes.called


@pytest.mark.parametrize('slug', ['Acme', 'a', '1acme', 'acme_dev', 'x' * 41])
def test_slugs_are_lowercase_words_with_hyphens(client, jwks_mock, staff, slug):
    response = client.post('/v1/platform/organizations', headers=staff, json={
        'slug': slug, 'name': 'Acme', 'admin': {'email': 'owner@acme.in', 'password': PASSWORD},
    })
    assert response.status_code == 422


def test_the_template_leaves_out_actions_a_service_has_retired():
    service = {'key': 'broker_tools', 'resources': [
        {'key': 'lead', 'retired': False,
         'actions': [{'key': 'read', 'retired': False}, {'key': 'sync', 'retired': True}],
         'scopes': [{'key': 'all', 'retired': False}, {'key': 'own_sales', 'retired': False}]},
        {'key': 'deal', 'retired': True, 'actions': [{'key': 'read', 'retired': False}],
         'scopes': [{'key': 'all', 'retired': False}]},
    ]}
    grants = organisation_grants([service])['broker_tools']
    assert grants['sales']['lead'] == {'read': ['own_sales']}       # no sync: retired
    assert all('deal' not in by_resource for by_resource in grants.values())
    assert 'tech' not in grants


# ── Changing one ─────────────────────────────────────────────────────────────

@respx.mock
def test_suspending_an_organisation(client, jwks_mock, staff, policy_snapshot):
    acme(policy_snapshot)
    route = respx.post(f'{RPC}/identity_update_organization').mock(
        return_value=Response(200, json={'name': 'Acme Developers', 'status': 'suspended'}))
    response = client.patch(f'/v1/platform/organizations/{ACME}', headers=staff, json={'status': 'suspended'})
    assert response.status_code == 200
    assert json.loads(route.calls.last.request.content) == {
        'p_tenant_id': ACME, 'p_name': None, 'p_status': 'suspended', 'p_actor': ME}


def test_an_unknown_organisation_is_a_404(client, jwks_mock, staff):
    unknown = '00000000-0000-4000-8000-000000000000'
    assert client.patch(f'/v1/platform/organizations/{unknown}', headers=staff,
                        json={'name': 'X'}).status_code == 404
    assert client.get(f'/v1/platform/organizations/{unknown}/ingest-keys', headers=staff).status_code == 404


def test_an_empty_update_is_a_400(client, jwks_mock, staff):
    assert client.patch(f'/v1/platform/organizations/{ALLSET}', headers=staff, json={}).status_code == 400


@respx.mock
def test_switching_features(client, jwks_mock, staff, policy_snapshot):
    acme(policy_snapshot)
    route = respx.post(f'{RPC}/identity_set_organization_features').mock(
        return_value=Response(200, json=['deals', 'instagram']))
    response = client.put(f'/v1/platform/organizations/{ACME}/features', headers=staff,
                          json={'features': {'instagram': True, 'morning_briefs': False}})
    assert response.status_code == 200
    sent = json.loads(route.calls.last.request.content)
    assert sent['p_features'] == {'instagram': True, 'morning_briefs': False}
    bad = client.put(f'/v1/platform/organizations/{ACME}/features', headers=staff,
                     json={'features': {'teleportation': True}})
    assert bad.status_code == 400


# ── Telephony ingest keys ────────────────────────────────────────────────────

@respx.mock
def test_an_ingest_key_is_shown_once_and_only_its_hash_is_stored(client, jwks_mock, staff, policy_snapshot):
    acme(policy_snapshot)
    route = respx.post(f'{RPC}/identity_create_ingest_key').mock(
        return_value=Response(200, json='5f0c6f0e-0000-0000-0000-000000000002'))
    body = client.post(f'/v1/platform/organizations/{ACME}/ingest-keys', headers=staff,
                       json={'label': ' exotel '}).json()
    stored = json.loads(route.calls.last.request.content)
    assert len(body['key']) >= 40 and body['label'] == 'exotel'
    assert stored['p_key_hash'] == hashlib.sha256(body['key'].encode()).hexdigest()
    assert stored['p_tenant_id'] == ACME and stored['p_key_prefix'] == body['prefix'] == body['key'][:6]
    assert body['key'] not in json.dumps(stored)


@respx.mock
def test_ingest_keys_are_listed_per_organisation_without_secrets(client, jwks_mock, staff, policy_snapshot):
    acme(policy_snapshot)
    route = respx.get(INGEST_KEYS_URL).mock(return_value=Response(200, json=[
        {'id': 'k1', 'key_prefix': 'abcdef', 'label': 'exotel', 'created_at': '2026-12-10', 'created_by': ME,
         'revoked_at': None}]))
    body = client.get(f'/v1/platform/organizations/{ACME}/ingest-keys', headers=staff).json()
    assert body['keys'][0]['key_prefix'] == 'abcdef'
    assert route.calls.last.request.url.params['tenant_id'] == f'eq.{ACME}'
    assert 'key_hash' not in route.calls.last.request.url.params['select']


@respx.mock
def test_revoking_an_ingest_key(client, jwks_mock, staff):
    route = respx.post(f'{RPC}/identity_revoke_ingest_key').mock(return_value=Response(204))
    response = client.delete(f'/v1/platform/organizations/{ACME}/ingest-keys/k1', headers=staff)
    assert response.status_code == 204
    assert json.loads(route.calls.last.request.content) == \
        {'p_tenant_id': ACME, 'p_key_id': 'k1', 'p_actor': ME}
