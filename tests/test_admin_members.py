"""The console in an organisation (multi-tenancy I2).

- Adding someone who already has a login only makes them a member (decision 13).
- Suspending and reactivating a member is per organisation, and open to tech.
- Everything else that writes needs the organisation's superuser role or a
  platform admin (decision 15).
- A login shared with another organisation is a platform admin's to change.
"""

from __future__ import annotations

import json

import pytest
import respx
from httpx import Response

from tests.conftest import ALLSET, SUPABASE_URL, membership, roster_user
from tests.test_admin import mock_add_member, mock_set_roles

RPC = f'{SUPABASE_URL}/rest/v1/rpc'
ADMIN_USERS_URL = f'{SUPABASE_URL}/auth/v1/admin/users'
PROFILES_URL = f'{SUPABASE_URL}/rest/v1/user_profiles'
STATUS_URL = f'{RPC}/identity_set_member_status'
ACME = 'ac3e0000-0000-4000-8000-00000000000a'

ME = '11111111-2222-3333-4444-555555555555'
OTHER = '99999999-8888-7777-6666-555555555555'
PASSWORD = 'chosen-by-admin-1'


def auth(token):
    return {'Authorization': f'Bearer {token}'}


def profile(user_id=OTHER, email='other@allset.in'):
    return {'user_id': user_id, 'email': email, 'full_name': 'Other Person', 'phone': '9876543210',
            'roles': [], 'is_active': True, 'legacy_migrated_at': None,
            'created_at': '2026-01-01T00:00:00Z'}


def also_in_acme(snapshot, user_id=OTHER):
    snapshot.users[user_id]['memberships'].append(membership(['sales'], tenant=ACME))


@pytest.fixture(autouse=True)
def other_is_a_member(policy_snapshot):
    policy_snapshot.users[OTHER] = roster_user(OTHER, roles=['viewer'], email='other@allset.in')


def mock_member_status(snapshot):
    """identity_set_member_status, recording the status in the roster."""
    def handler(request):
        sent = json.loads(request.content)
        for held in snapshot.users[sent['p_user_id']]['memberships']:
            if held['tenant_id'] == sent['p_tenant_id']:
                held['status'] = sent['p_status']
        return Response(200, json=sent['p_status'])
    return respx.post(STATUS_URL).mock(side_effect=handler)


# ── Adding someone who already has a login ───────────────────────────────────

@respx.mock
def test_an_existing_login_only_gains_the_membership(client, make_token, jwks_mock, policy_snapshot):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    policy_snapshot.users[OTHER] = roster_user(OTHER, memberships=[membership(['sales'], tenant=ACME)])
    auth_calls = respx.route(url__startswith=f'{SUPABASE_URL}/auth/v1/admin').mock(
        return_value=Response(500))
    profile_writes = respx.post(PROFILES_URL).mock(return_value=Response(500))
    add_member = mock_add_member(policy_snapshot)
    set_roles = mock_set_roles(policy_snapshot)

    response = client.post(
        '/v1/admin/users',
        json={'email': 'Other@allset.in', 'password': PASSWORD, 'full_name': 'Ignored',
              'roles': ['presales']},
        headers=auth(make_token(roles=['admin'])),
    )
    assert response.status_code == 201
    body = response.json()
    assert (body['membership_added'], body['password_ignored']) == (True, True)
    assert body['roles'] == ['presales'] and body['in_other_orgs'] is True
    assert body['full_name'] == 'Other Person'
    # Their password, name and sessions are not touched; only this organisation's rows are.
    assert not auth_calls.called and not profile_writes.called
    assert json.loads(add_member.calls.last.request.content)['p_tenant_id'] == ALLSET
    assert json.loads(set_roles.calls.last.request.content)['p_tenant_id'] == ALLSET
    assert PASSWORD not in response.text


@respx.mock
def test_an_existing_member_is_a_409(client, make_token, jwks_mock):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    response = client.post('/v1/admin/users', json={'email': 'other@allset.in', 'password': PASSWORD},
                           headers=auth(make_token(roles=['admin'])))
    assert response.status_code == 409
    assert response.json()['detail'] == 'already a member of this organisation'


@respx.mock
def test_a_suspended_member_is_a_409_pointing_to_reactivate(client, make_token, jwks_mock, policy_snapshot):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    policy_snapshot.users[OTHER]['memberships'][0]['status'] = 'suspended'
    response = client.post('/v1/admin/users', json={'email': 'other@allset.in', 'password': PASSWORD},
                           headers=auth(make_token(roles=['admin'])))
    assert response.status_code == 409
    assert 'reactivate' in response.json()['detail']


@respx.mock
def test_tech_cannot_add_members(client, make_token, jwks_mock):
    create = respx.post(ADMIN_USERS_URL).mock(return_value=Response(200, json={'id': OTHER}))
    response = client.post('/v1/admin/users', json={'email': 'new@allset.in', 'password': PASSWORD},
                           headers=auth(make_token(roles=['tech'])))
    assert response.status_code == 403
    assert not create.called


# ── Suspend and reactivate, in this organisation only ────────────────────────

@pytest.mark.parametrize('role', ['admin', 'tech'])
@respx.mock
def test_admin_and_tech_can_suspend_and_reactivate(client, make_token, jwks_mock, policy_snapshot, role):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    route = mock_member_status(policy_snapshot)
    token = make_token(roles=[role])

    suspended = client.patch(f'/v1/admin/users/{OTHER}/membership', json={'status': 'suspended'},
                             headers=auth(token))
    assert suspended.status_code == 200
    assert suspended.json()['membership_status'] == 'suspended'
    assert suspended.json()['is_active'] is True          # the login itself is untouched
    assert json.loads(route.calls.last.request.content) == {
        'p_tenant_id': ALLSET, 'p_user_id': OTHER, 'p_status': 'suspended', 'p_actor': ME}

    back = client.patch(f'/v1/admin/users/{OTHER}/membership', json={'status': 'active'}, headers=auth(token))
    assert back.json()['membership_status'] == 'active'


def test_a_status_other_than_active_or_suspended_is_a_422(client, make_token, jwks_mock):
    response = client.patch(f'/v1/admin/users/{OTHER}/membership', json={'status': 'deleted'},
                            headers=auth(make_token(roles=['admin'])))
    assert response.status_code == 422


@respx.mock
def test_you_cannot_suspend_yourself(client, make_token, jwks_mock):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile(user_id=ME)]))
    route = respx.post(STATUS_URL).mock(return_value=Response(200, json='suspended'))
    response = client.patch(f'/v1/admin/users/{ME}/membership', json={'status': 'suspended'},
                            headers=auth(make_token(roles=['tech'], user_id=ME)))
    assert response.status_code == 400
    assert not route.called


@respx.mock
def test_the_last_active_admin_cannot_be_suspended(client, make_token, jwks_mock, policy_snapshot):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    policy_snapshot.users[OTHER] = roster_user(OTHER, roles=['admin'])
    response = client.patch(f'/v1/admin/users/{OTHER}/membership', json={'status': 'suspended'},
                            headers=auth(make_token(roles=['tech'])))
    assert response.status_code == 400
    assert 'last active admin' in response.json()['detail']


# ── Only the organisation's admins write ──────────────────────────────────────

@pytest.mark.parametrize(('method', 'path', 'body'), [
    ('patch', f'/v1/admin/users/{OTHER}/roles', {'roles': ['viewer']}),
    ('patch', f'/v1/admin/users/{OTHER}', {'phone': '9876543210'}),
    ('patch', f'/v1/admin/users/{OTHER}/status', {'is_active': False}),
    ('put', f'/v1/admin/users/{OTHER}/attributes/broker_tools', {'attributes': {'desk': 'sales'}}),
    ('post', f'/v1/admin/users/{OTHER}/reset-password', None),
    ('post', '/v1/admin/roles', {'key': 'auditor', 'label': 'Auditor'}),
    ('patch', '/v1/admin/roles/viewer', {'label': 'Viewer'}),
    ('delete', '/v1/admin/roles/viewer', None),
    ('put', '/v1/admin/services/broker_tools/grants', {'grants': {}}),
])
@respx.mock
def test_tech_reads_but_does_not_write(client, make_token, jwks_mock, method, path, body):
    writes = respx.route(url__startswith=f'{SUPABASE_URL}/rest/v1/rpc').mock(return_value=Response(500))
    kwargs = {'headers': {**auth(make_token(roles=['tech'])), 'If-Match': '"1"'}}
    if body is not None:
        kwargs['json'] = body
    response = getattr(client, method)(path, **kwargs)
    assert response.status_code == 403
    assert not writes.called


@pytest.mark.parametrize(('method', 'path', 'body'), [
    ('post', '/v1/admin/services', {'key': 'newapp', 'name': 'New app'}),
    ('patch', '/v1/admin/services/cms', {'name': 'CMS'}),
    ('delete', '/v1/admin/services/cms/resources/old', None),
    ('post', '/v1/admin/services/cms/keys', {'label': 'prod'}),
    ('delete', '/v1/admin/services/cms/keys/k1', None),
])
@respx.mock
def test_the_shared_catalogue_and_keys_are_platform_only(client, make_token, jwks_mock, method, path, body):
    writes = respx.route(url__startswith=f'{SUPABASE_URL}/rest/v1/rpc').mock(return_value=Response(500))
    kwargs = {'headers': auth(make_token(roles=['admin']))}      # this organisation's admin, not platform
    if body is not None:
        kwargs['json'] = body
    assert getattr(client, method)(path, **kwargs).status_code == 403
    assert not writes.called


# ── A login shared with another organisation ──────────────────────────────────

@pytest.mark.parametrize(('method', 'path', 'body'), [
    ('patch', f'/v1/admin/users/{OTHER}', {'phone': '9876543210'}),
    ('patch', f'/v1/admin/users/{OTHER}/status', {'is_active': False}),
    ('post', f'/v1/admin/users/{OTHER}/set-password', {'new_password': PASSWORD}),
    ('post', f'/v1/admin/users/{OTHER}/reset-password', None),
])
@respx.mock
def test_a_shared_login_is_a_platform_admins_to_change(
    client, make_token, jwks_mock, policy_snapshot, method, path, body
):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    also_in_acme(policy_snapshot)
    changes = respx.route(url__startswith=f'{SUPABASE_URL}/auth/v1').mock(return_value=Response(500))
    profile_writes = respx.patch(PROFILES_URL).mock(return_value=Response(500))
    kwargs = {'headers': auth(make_token(roles=['admin']))}
    if body is not None:
        kwargs['json'] = body
    response = getattr(client, method)(path, **kwargs)
    assert response.status_code == 403
    assert 'another organisation' in response.json()['detail']
    assert not changes.called and not profile_writes.called


@respx.mock
def test_a_platform_admin_may_change_a_shared_login(client, make_token, jwks_mock, policy_snapshot):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    also_in_acme(policy_snapshot)
    respx.patch(PROFILES_URL).mock(return_value=Response(200, json=[{**profile(), 'phone': '9000000000'}]))
    token = make_token(roles=['admin'])
    policy_snapshot.users[ME]['is_platform_admin'] = True
    response = client.patch(f'/v1/admin/users/{OTHER}', json={'phone': '9000000000'}, headers=auth(token))
    assert response.status_code == 200
    assert response.json()['phone'] == '9000000000'


@respx.mock
def test_a_login_in_this_organisation_alone_is_its_admins_to_change(client, make_token, jwks_mock):
    respx.get(PROFILES_URL).mock(return_value=Response(200, json=[profile()]))
    respx.patch(PROFILES_URL).mock(return_value=Response(200, json=[{**profile(), 'phone': '9000000000'}]))
    response = client.patch(f'/v1/admin/users/{OTHER}', json={'phone': '9000000000'},
                            headers=auth(make_token(roles=['admin'])))
    assert response.status_code == 200
    assert response.json()['in_other_orgs'] is False


# ── What the console may offer ────────────────────────────────────────────────

@pytest.mark.parametrize(('role', 'platform', 'can_manage'), [
    ('admin', False, True), ('tech', False, False), ('tech', True, True),
])
def test_console_me(client, make_token, jwks_mock, policy_snapshot, role, platform, can_manage):
    token = make_token(roles=[role])
    policy_snapshot.users[ME]['is_platform_admin'] = platform
    body = client.get('/v1/admin/me', headers=auth(token)).json()
    assert body == {'org_id': ALLSET, 'can_manage': can_manage, 'is_platform_admin': platform}
