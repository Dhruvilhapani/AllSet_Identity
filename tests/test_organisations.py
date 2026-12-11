"""Organisations: which one a request acts in, and that nothing crosses between them.

Two organisations share one snapshot here: AllSet (the seed) and Acme, whose
'sales' role has the same key as AllSet's but grants different things, and
which has the Consultation Agent feature switched off. A role, an attribute or
a console right held in one must never show up in the other.
"""

from __future__ import annotations

import pytest

from app.permissions.catalogue import seed_snapshot
from app.permissions.snapshot import Snapshot
from tests.conftest import ALLSET, SERVICE_KEY, membership, roster_user

ACME = 'ac3e0000-0000-4000-8000-00000000000a'
USER = '11111111-2222-3333-4444-555555555555'


def two_orgs() -> dict:
    data = seed_snapshot()
    data['organizations'].append(
        {'id': ACME, 'slug': 'acme', 'name': 'Acme Developers', 'status': 'active',
         'features': ['deals', 'properties_catalogue']},
    )
    # Acme's roles: an admin, and a 'sales' that only reads leads at 'all'.
    data['roles'] += [
        {'tenant_id': ACME, 'key': 'admin', 'label': 'Acme Admin', 'description': '', 'priority': 10,
         'is_superuser': True, 'exclusive_group': None},
        {'tenant_id': ACME, 'key': 'sales', 'label': 'Acme Sales', 'description': '', 'priority': 80,
         'is_superuser': False, 'exclusive_group': None},
    ]
    data['grants'] += [
        {'tenant_id': ACME, 'role': 'sales', 'service': 'broker_tools', 'resource': 'app',
         'action': 'use', 'scope': 'all'},
        {'tenant_id': ACME, 'role': 'sales', 'service': 'broker_tools', 'resource': 'lead',
         'action': 'read', 'scope': 'all'},
        {'tenant_id': ACME, 'role': 'sales', 'service': 'consultation_agent', 'resource': 'app',
         'action': 'use', 'scope': 'all'},
    ]
    return data


@pytest.fixture
def snapshot(policy_snapshot, monkeypatch):
    from app.permissions import cache

    snap = Snapshot.from_json(two_orgs())
    cache.install(snap)
    monkeypatch.setattr(cache, '_fetch', lambda: snap)
    return snap


def introspect(client, token, org=None):
    body = {'token': token} if org is None else {'token': token, 'org': org}
    return client.post('/v1/introspect', json=body, headers={'X-Allset-Service-Key': SERVICE_KEY}).json()


def member_of_both(snapshot, *, allset=('sales',), acme=('sales',), default=ALLSET, **kw):
    snapshot.users[USER] = roster_user(USER, default_tenant_id=default, memberships=[
        membership(allset, tenant=ALLSET, attributes={'broker_tools': {'desk': 'sales'}}),
        membership(acme, tenant=ACME),
    ], **kw)


def token_for(make_token):
    return make_token(roles=['admin'], in_roster=False)   # the token's role claim must not matter


# ── Which organisation ───────────────────────────────────────────────────────

def test_without_an_org_the_default_one_is_used(client, make_token, jwks_mock, snapshot):
    member_of_both(snapshot)
    body = introspect(client, token_for(make_token))
    assert body['org']['id'] == ALLSET and body['org']['via_platform'] is False
    assert body['org_error'] is None
    assert [o['slug'] for o in body['orgs']] == ['acme', 'allset']   # by name: Acme, AllSet
    assert body['apps']['broker_tools']['permissions']['lead']['read'] == ['own_sales']


def test_a_users_default_can_be_another_organisation(client, make_token, jwks_mock, snapshot):
    member_of_both(snapshot, default=ACME)
    assert introspect(client, token_for(make_token))['org']['id'] == ACME


def test_the_same_role_key_resolves_per_organisation(client, make_token, jwks_mock, snapshot):
    member_of_both(snapshot)
    body = introspect(client, token_for(make_token), org=ACME)
    assert body['org']['slug'] == 'acme'
    assert body['roles'] == ['sales'] and body['role_labels'] == ['Acme Sales']
    assert body['apps']['broker_tools']['permissions']['lead'] == {'read': ['all']}
    # Desk is per membership: set in AllSet, not in Acme.
    assert body['apps']['broker_tools']['attributes'] == {}


def test_an_organisation_you_do_not_belong_to_gives_nothing(client, make_token, jwks_mock, snapshot):
    snapshot.users[USER] = roster_user(USER, roles=['admin'])          # AllSet admin only
    body = introspect(client, token_for(make_token), org=ACME)
    assert (body['org'], body['org_error'], body['roles']) == (None, 'not_a_member', [])
    assert not any(app['access'] for app in body['apps'].values())
    assert body['active'] is True


def test_an_unknown_organisation_reads_as_not_a_member(client, make_token, jwks_mock, snapshot):
    snapshot.users[USER] = roster_user(USER, roles=['admin'])
    body = introspect(client, token_for(make_token), org='00000000-0000-4000-8000-000000000000')
    assert (body['org'], body['org_error']) == (None, 'not_a_member')


def test_a_suspended_membership_is_skipped_for_the_default(client, make_token, jwks_mock, snapshot):
    snapshot.users[USER] = roster_user(USER, memberships=[
        membership(['sales'], tenant=ALLSET, status='suspended'),
        membership(['sales'], tenant=ACME),
    ])
    body = introspect(client, token_for(make_token))
    assert body['org']['id'] == ACME
    assert [o['id'] for o in body['orgs']] == [ACME]
    assert introspect(client, token_for(make_token), org=ALLSET)['org_error'] == 'not_a_member'


def test_a_suspended_organisation_locks_its_members_out(client, make_token, jwks_mock, snapshot):
    from dataclasses import replace

    snapshot.organizations[ACME] = replace(snapshot.organizations[ACME], status='suspended')
    snapshot.users[USER] = roster_user(USER, default_tenant_id=ACME,
                                       memberships=[membership(['sales'], tenant=ACME)])
    assert introspect(client, token_for(make_token))['org_error'] == 'org_suspended'
    assert introspect(client, token_for(make_token), org=ACME)['org_error'] == 'org_suspended'


def test_no_membership_at_all(client, make_token, jwks_mock, snapshot):
    snapshot.users[USER] = roster_user(USER, memberships=[])
    body = introspect(client, token_for(make_token))
    assert (body['org'], body['org_error'], body['orgs']) == (None, 'no_membership', [])


# ── Platform staff ───────────────────────────────────────────────────────────

def test_platform_staff_open_any_organisation_as_its_superuser(client, make_token, jwks_mock, snapshot):
    snapshot.users[USER] = roster_user(USER, roles=['viewer'], is_platform_admin=True)   # AllSet viewer
    body = introspect(client, token_for(make_token), org=ACME)
    assert body['org'] == {'id': ACME, 'slug': 'acme', 'name': 'Acme Developers',
                           'features': ['deals', 'properties_catalogue'], 'via_platform': True}
    assert body['roles'] == ['admin'] and body['is_platform_admin'] is True
    assert body['apps']['broker_tools']['permissions']['lead']['read'] == ['all']
    # The switcher still lists only real memberships.
    assert [o['id'] for o in body['orgs']] == [ALLSET]


def test_platform_staff_act_as_themselves_where_they_are_members(client, make_token, jwks_mock, snapshot):
    snapshot.users[USER] = roster_user(USER, roles=['viewer'], is_platform_admin=True)
    body = introspect(client, token_for(make_token), org=ALLSET)
    assert body['roles'] == ['viewer'] and body['org']['via_platform'] is False


def test_platform_staff_can_open_a_suspended_organisation(client, make_token, jwks_mock, snapshot):
    from dataclasses import replace

    snapshot.organizations[ACME] = replace(snapshot.organizations[ACME], status='suspended')
    snapshot.users[USER] = roster_user(USER, roles=['viewer'], is_platform_admin=True)
    assert introspect(client, token_for(make_token), org=ACME)['org']['via_platform'] is True


# ── Features ─────────────────────────────────────────────────────────────────

def test_a_feature_switched_off_closes_its_service_whatever_the_grants(
    client, make_token, jwks_mock, snapshot
):
    member_of_both(snapshot)
    acme = introspect(client, token_for(make_token), org=ACME)
    assert acme['apps']['consultation_agent']['access'] is False     # granted, but the feature is off
    assert acme['apps']['broker_tools']['access'] is True
    allset = introspect(client, token_for(make_token), org=ALLSET)
    assert allset['apps']['consultation_agent']['access'] is True
    assert 'consultation_agent' in allset['org']['features']


# ── /auth/me and the admin console follow the header ─────────────────────────

def test_me_uses_the_org_header(client, make_token, jwks_mock, snapshot):
    member_of_both(snapshot)
    token = token_for(make_token)
    me = client.get('/v1/auth/me', headers={'Authorization': f'Bearer {token}', 'X-AllSet-Org': ACME}).json()
    assert me == introspect(client, token, org=ACME)


def test_console_rights_in_one_organisation_do_not_carry_to_another(client, make_token, jwks_mock, snapshot):
    member_of_both(snapshot, allset=('admin',), acme=('sales',))
    token = token_for(make_token)
    auth = {'Authorization': f'Bearer {token}'}
    assert client.get('/v1/admin/roles', headers=auth).status_code == 200
    assert client.get('/v1/admin/roles', headers={**auth, 'X-AllSet-Org': ACME}).status_code == 403


def test_the_console_shows_only_the_organisations_roles(client, make_token, jwks_mock, snapshot):
    member_of_both(snapshot, allset=('sales',), acme=('admin',))
    auth = {'Authorization': f'Bearer {token_for(make_token)}', 'X-AllSet-Org': ACME}
    roles = client.get('/v1/admin/roles', headers=auth).json()['roles']
    assert [(r['key'], r['label'], r['members']) for r in roles] == [('admin', 'Acme Admin', 1),
                                                                    ('sales', 'Acme Sales', 0)]


def test_a_member_of_another_organisation_is_not_found_in_the_console(
    client, make_token, jwks_mock, snapshot
):
    other = '99999999-8888-7777-6666-555555555555'
    snapshot.users[other] = roster_user(other, roles=['sales'])                 # AllSet only
    member_of_both(snapshot, allset=('sales',), acme=('admin',))
    auth = {'Authorization': f'Bearer {token_for(make_token)}', 'X-AllSet-Org': ACME}
    assert client.get(f'/v1/admin/users/{other}', headers=auth).status_code == 404


# ── A database without organisations ─────────────────────────────────────────

def test_a_snapshot_from_before_organisations_fails_closed():
    from app.permissions.snapshot import SnapshotOutdated

    data = seed_snapshot()
    del data['organizations']
    with pytest.raises(SnapshotOutdated):
        Snapshot.from_json(data)
