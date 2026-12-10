"""db/008_organisations.sql against real Postgres: creating, suspending and
switching organisations, ingest keys, and via_platform in the audit trail.

See tests/db/conftest.py for how to run it.
"""

# SQL statements read better unbroken than wrapped at 110 columns.
# ruff: noqa: E501

from __future__ import annotations

import json

from app.permissions.catalogue import ALLSET_TENANT_ID as ALLSET
from app.permissions.snapshot import Snapshot
from app.permissions.template import organisation_grants, organisation_roles
from tests.db.test_sql_functions import ADMIN, TECH, VIEWER, one, q, raises, snapshot_json

HASH = 'a' * 64


def create(db, slug='acme', admin=VIEWER, actor=TECH, features=('deals',), roles=None, grants=None):
    services = snapshot_json(db)['services']
    return str(one(
        db, 'select identity_create_organization(%s, %s, %s::jsonb, %s::jsonb, %s::text[], %s, %s)',
        slug, 'Acme Developers', json.dumps(organisation_roles() if roles is None else roles),
        json.dumps(organisation_grants(services) if grants is None else grants), list(features), admin, actor,
    ))


def last_audit(db):
    return q(db, 'select action, target_type, target_key, tenant_id::text, via_platform from identity_audit_log order by id desc limit 1')[0]


# ── Creating ─────────────────────────────────────────────────────────────────

def test_a_new_organisation_gets_the_template_its_features_and_its_admin(db):
    acme = create(db)
    assert q(db, 'select slug, name, status from organizations where id = %s', acme) == [('acme', 'Acme Developers', 'active')]
    keys = [r[0] for r in q(db, 'select key from identity_roles where tenant_id = %s order by key', acme)]
    assert keys == sorted(r['key'] for r in organisation_roles()) and 'tech' not in keys
    assert [r[0] for r in q(db, 'select feature from organization_features where tenant_id = %s and enabled', acme)] == ['deals']

    policy = Snapshot.from_json(snapshot_json(db)).policy(acme)
    assert policy.resolve(['sales'])['broker_tools'].has('lead', 'read')
    entry = {u['user_id']: u for u in snapshot_json(db)['users']}[VIEWER]
    assert {m['tenant_id']: m['roles'] for m in entry['memberships']}[acme] == ['admin']
    # AllSet's roles and the admin's AllSet membership are untouched.
    assert {m['tenant_id']: m['roles'] for m in entry['memberships']}[ALLSET] == ['viewer']
    assert one(db, 'select count(*) from identity_roles where tenant_id = %s', ALLSET) > 0


def test_creating_is_audited_in_the_new_organisation(db):
    acme = create(db, actor=ADMIN)
    assert q(db, "select action, after->>'name' from identity_audit_log where action = 'organization.create'") == [
        ('organization.create', 'Acme Developers')]
    assert one(db, "select tenant_id::text from identity_audit_log where action = 'organization.create'") == acme


def test_a_taken_slug_is_refused(db):
    create(db)
    raises(db, 'PT409', 'select identity_create_organization(%s, %s, %s::jsonb, %s::jsonb, %s::text[], %s, null)',
           'acme', 'Again', json.dumps(organisation_roles()), '{}', [], VIEWER)


def test_an_organisation_needs_a_superuser_role(db):
    roles = [r for r in organisation_roles() if not r['is_superuser']]
    raises(db, '22023', 'select identity_create_organization(%s, %s, %s::jsonb, %s::jsonb, %s::text[], %s, null)',
           'acme', 'Acme', json.dumps(roles), '{}', [], VIEWER)


def test_the_first_admin_must_have_a_profile(db):
    raises(db, 'P0002', 'select identity_create_organization(%s, %s, %s::jsonb, %s::jsonb, %s::text[], %s, null)',
           'acme', 'Acme', json.dumps(organisation_roles()), '{}', [], '00000000-0000-0000-0000-0000000000ff')


def test_grants_on_a_retired_action_are_refused(db):
    grants = {'broker_tools': {'sales': {'lead': {'teleport': ['all']}}}}
    raises(db, '22023', 'select identity_create_organization(%s, %s, %s::jsonb, %s::jsonb, %s::text[], %s, null)',
           'acme', 'Acme', json.dumps(organisation_roles()), json.dumps(grants), [], VIEWER)
    assert one(db, "select count(*) from organizations where slug = 'acme'") == 0


# ── Renaming, suspending, features ───────────────────────────────────────────

def test_suspending_locks_members_out_and_is_audited(db):
    acme = create(db)
    assert one(db, "select identity_update_organization(%s, null, 'suspended', %s)", acme, TECH) == {'name': 'Acme Developers', 'status': 'suspended'}
    assert {o['id']: o['status'] for o in snapshot_json(db)['organizations']}[acme] == 'suspended'
    assert last_audit(db)[:4] == ('organization.update', 'organization', 'acme', acme)


def test_allset_cannot_be_suspended(db):
    raises(db, '22023', "select identity_update_organization(%s, null, 'suspended', null)", ALLSET)


def test_renaming_and_an_unknown_organisation(db):
    acme = create(db)
    assert one(db, "select identity_update_organization(%s, ' Acme Homes ', null, null)", acme)['name'] == 'Acme Homes'
    raises(db, 'P0002', "select identity_update_organization('00000000-0000-4000-8000-000000000000', 'X', null, null)")


def test_features_switch_and_unnamed_ones_keep_their_setting(db):
    acme = create(db, features=('deals', 'instagram'))
    after = one(db, "select identity_set_organization_features(%s, '{\"instagram\": false, \"morning_briefs\": true}', %s)", acme, TECH)
    assert after == ['deals', 'morning_briefs']
    assert last_audit(db)[0] == 'organization.features'
    assert {o['id']: sorted(o['features']) for o in snapshot_json(db)['organizations']}[acme] == ['deals', 'morning_briefs']


# ── Ingest keys ──────────────────────────────────────────────────────────────

def test_ingest_keys_belong_to_one_organisation_and_revoke_once(db):
    acme = create(db)
    key_id = str(one(db, "select identity_create_ingest_key(%s, %s, 'abcdef', 'exotel', %s)", acme, HASH, TECH))
    assert q(db, 'select tenant_id::text, key_prefix, label, revoked_at from telephony_ingest_keys') == [(acme, 'abcdef', 'exotel', None)]
    raises(db, 'P0002', 'select identity_revoke_ingest_key(%s, %s, null)', ALLSET, key_id)   # not AllSet's key
    q(db, 'select identity_revoke_ingest_key(%s, %s, %s)', acme, key_id, TECH)
    revoked = one(db, 'select revoked_at from telephony_ingest_keys where id = %s', key_id)
    q(db, 'select identity_revoke_ingest_key(%s, %s, %s)', acme, key_id, TECH)               # again: no change
    assert one(db, 'select revoked_at from telephony_ingest_keys where id = %s', key_id) == revoked
    assert one(db, "select count(*) from identity_audit_log where action = 'ingest_key.revoke'") == 1


def test_only_a_sha256_is_stored(db):
    raises(db, '23514', "select identity_create_ingest_key(%s, 'plaintext-key', 'plaint', '', null)", ALLSET)


def test_the_api_roles_cannot_read_ingest_keys_or_create_organisations(db):
    q(db, 'set local role anon')
    raises(db, '42501', 'select * from telephony_ingest_keys')
    raises(db, '42501', "select identity_update_organization(%s, 'X', null, null)", ALLSET)


# ── Platform staff in the audit trail ────────────────────────────────────────

def test_staff_acting_outside_their_organisations_are_marked_via_platform(db):
    acme = create(db, admin=VIEWER)
    q(db, 'select identity_set_platform_admin(%s, true, null)', TECH)
    q(db, "select identity_set_user_roles(%s, '{admin,sales}', %s, %s)", VIEWER, TECH, acme)   # TECH is no Acme member
    assert last_audit(db)[3:] == (acme, True)
    q(db, "select identity_set_user_roles(%s, '{viewer,editor}', %s, %s)", VIEWER, TECH, ALLSET)   # TECH is AllSet's
    assert last_audit(db)[3:] == (ALLSET, False)


def test_a_member_acting_in_their_own_organisation_is_not_via_platform(db):
    acme = create(db, admin=VIEWER)
    q(db, "select identity_set_user_roles(%s, '{admin,sales}', %s, %s)", VIEWER, VIEWER, acme)
    assert last_audit(db)[3:] == (acme, False)
