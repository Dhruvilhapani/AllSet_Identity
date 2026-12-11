"""db/006_tenancy.sql against real Postgres: organisations, and that roles,
desks and grants of one never reach another.

See tests/db/conftest.py for how to run it.
"""

# SQL statements read better unbroken than wrapped at 110 columns.
# ruff: noqa: E501

from __future__ import annotations

import json

from app.permissions.catalogue import ALLSET_TENANT_ID as ALLSET
from app.permissions.catalogue import load_features
from app.permissions.snapshot import Snapshot
from tests.db.test_sql_functions import ADMIN, PRESALES, SALES, TECH, VIEWER, one, q, raises, snapshot_json

ACME = 'ac3e0000-0000-4000-8000-00000000000a'


def acme(db, *members):
    """A second organisation with its own admin, a desk group and members."""
    q(db, "insert into organizations (id, slug, name) values (%s, 'acme', 'Acme Developers')", ACME)
    q(db, "select identity_upsert_role('admin', 'Acme Admin', '', 10, null, null, %s)", ACME)
    q(db, "update identity_roles set is_superuser = true where tenant_id = %s and key = 'admin'", ACME)
    q(db, "select identity_upsert_role('sales', 'Acme Sales', '', 80, 'desk', null, %s)", ACME)
    q(db, "select identity_upsert_role('presales', 'Acme Pre-sales', '', 70, 'desk', null, %s)", ACME)
    for user in members:
        q(db, 'select identity_add_member(%s, %s, null)', ACME, user)


def snap(db):
    return Snapshot.from_json(snapshot_json(db))


# ── AllSet owns everything that existed before ───────────────────────────────

def test_allset_is_the_first_organisation_with_every_feature(db):
    assert q(db, 'select id::text, slug, name, status from organizations') == [(ALLSET, 'allset', 'AllSet', 'active')]
    assert sorted(r[0] for r in q(db, 'select feature from organization_features where tenant_id = %s and enabled', ALLSET)) \
        == sorted(load_features())


def test_every_existing_user_became_an_allset_member_with_allset_as_default(db):
    assert one(db, 'select count(*) from user_profiles') == 5
    assert one(db, "select count(*) from organization_members where tenant_id = %s and status = 'active'", ALLSET) == 5
    assert one(db, 'select count(*) from user_profiles where default_tenant_id = %s', ALLSET) == 5


def test_existing_roles_assignments_and_desks_are_allsets(db):
    assert one(db, 'select count(*) from identity_roles where tenant_id <> %s', ALLSET) == 0
    assert one(db, 'select count(*) from identity_user_roles where tenant_id <> %s', ALLSET) == 0
    assert one(db, 'select count(*) from identity_user_attributes where tenant_id <> %s', ALLSET) == 0
    entry = {u['user_id']: u for u in snapshot_json(db)['users']}[PRESALES]
    assert entry['memberships'] == [{'tenant_id': ALLSET, 'status': 'active', 'roles': ['presales', 'viewer'],
                                     'attributes': {'broker_tools': {'desk': 'presales'}}}]
    # The pre-006 fields an older Identity revision reads during a deploy.
    assert (entry['roles'], entry['attributes']) == (['presales', 'viewer'], {'broker_tools': {'desk': 'presales'}})


def test_rerunning_006_does_not_enrol_members_of_other_organisations(db):
    from tests.db.conftest import ROOT

    acme(db)
    q(db, "insert into auth.users (id, email) values ('00000000-0000-0000-0000-0000000000aa', 'acme@acme.test')")
    q(db, "insert into user_profiles (user_id, email, full_name) values ('00000000-0000-0000-0000-0000000000aa', 'acme@acme.test', 'Acme One')")
    q(db, "select identity_add_member(%s, '00000000-0000-0000-0000-0000000000aa', null)", ACME)
    with db.cursor() as cur:
        cur.execute((ROOT / 'db' / '006_tenancy.sql').read_text(encoding='utf-8'))
    assert q(db, "select tenant_id::text from organization_members where user_id = '00000000-0000-0000-0000-0000000000aa'") == [(ACME,)]


# ── Roles and grants belong to one organisation ──────────────────────────────

def test_two_organisations_can_have_the_same_role_key(db):
    acme(db)
    assert one(db, "select count(*) from identity_roles where key = 'sales'") == 2
    policies = snap(db).policies
    assert policies[ACME].roles['sales'].label == 'Acme Sales'
    assert policies[ALLSET].roles['sales'].label == 'Sales'


def test_roles_are_assigned_only_to_members(db):
    acme(db)
    raises(db, 'P0002', "select identity_set_user_roles(%s, '{sales}', null, %s)", SALES, ACME,
           contains='not a member of this organisation')
    # Not even by writing the table directly: the membership foreign key holds.
    raises(db, '23503', """insert into identity_user_roles (user_id, role_id)
                           select %s, id from identity_roles where tenant_id = %s and key = 'sales'""", SALES, ACME)


def test_role_names_resolve_in_the_organisation_asked_for(db):
    acme(db, SALES)
    assert one(db, "select identity_set_user_roles(%s, '{sales}', null, %s)", SALES, ACME) == ['sales']
    # AllSet's tech role is not Acme's.
    raises(db, '22023', "select identity_set_user_roles(%s, '{tech}', null, %s)", SALES, ACME, contains='unknown role: tech')
    roles = dict(q(db, 'select tenant_id::text, identity_user_role_keys(user_id, tenant_id) from organization_members where user_id = %s', SALES))
    assert roles == {ALLSET: ['sales'], ACME: ['sales']}


def test_one_desk_per_organisation_not_per_person(db):
    acme(db, SALES)
    # sales in AllSet and presales in Acme: one desk in each.
    assert one(db, "select identity_set_user_roles(%s, '{presales}', null, %s)", SALES, ACME) == ['presales']
    raises(db, '22023', "select identity_set_user_roles(%s, '{presales,sales}', null, %s)", SALES, ACME,
           contains='at most one of presales/sales')


def test_the_last_admin_guard_is_per_organisation(db):
    acme(db, VIEWER)
    q(db, "select identity_set_user_roles(%s, '{admin}', null, %s)", VIEWER, ACME)
    # AllSet's admin (ADMIN) does not count for Acme.
    raises(db, '22023', "select identity_set_user_roles(%s, '{}', null, %s)", VIEWER, ACME, contains='last active admin')


def test_a_suspended_member_does_not_count_as_an_active_admin(db):
    acme(db, VIEWER, TECH)
    q(db, "select identity_set_user_roles(%s, '{admin}', null, %s)", VIEWER, ACME)
    q(db, "select identity_set_user_roles(%s, '{admin}', null, %s)", TECH, ACME)
    q(db, "update organization_members set status = 'suspended' where tenant_id = %s and user_id = %s", ACME, TECH)
    raises(db, '22023', "select identity_set_user_roles(%s, '{}', null, %s)", VIEWER, ACME, contains='last active admin')


def test_the_role_mirror_follows_only_the_default_organisation(db):
    acme(db, SALES)
    q(db, "select identity_set_user_roles(%s, '{presales}', null, %s)", SALES, ACME)
    assert one(db, 'select roles from user_profiles where user_id = %s', SALES) == ['sales']


def test_grants_of_one_organisation_leave_the_others_alone(db):
    acme(db, SALES)
    allset_before = one(db, "select identity_service_grants_json(id, %s) from identity_services where key = 'broker_tools'", ALLSET)
    version = one(db, "select grants_version from identity_services where key = 'broker_tools'")
    grants = {'sales': {'app': {'use': ['all']}, 'lead': {'read': ['all']}}}
    q(db, "select identity_set_service_grants('broker_tools', %s::jsonb, %s, null, false, %s)", json.dumps(grants), version, ACME)

    assert one(db, "select identity_service_grants_json(id, %s) from identity_services where key = 'broker_tools'", ALLSET) == allset_before
    q(db, "select identity_set_user_roles(%s, '{sales}', null, %s)", SALES, ACME)
    policies = snap(db).policies
    assert policies[ACME].resolve(['sales'])['broker_tools'].permissions == {'lead': {'read': ['all']}}
    assert policies[ALLSET].resolve(['sales'])['broker_tools'].permissions['lead']['read'] == ['own_sales']


def test_grants_name_only_the_organisations_own_roles(db):
    acme(db)
    version = one(db, "select grants_version from identity_services where key = 'cms'")
    raises(db, '22023', """select identity_set_service_grants('cms', '{"viewer": {"property": {"read": ["all"]}}}', %s, null, false, %s)""",
           version, ACME, contains='unknown role: viewer')


def test_a_role_cannot_move_organisation(db):
    acme(db)
    raises(db, '22023', "update identity_roles set tenant_id = %s where tenant_id = %s and key = 'viewer'", ACME, ALLSET,
           contains='cannot move')


# ── Desk and other attributes are per membership ─────────────────────────────

def test_desk_is_per_membership_and_the_old_view_shows_only_allset(db):
    acme(db, SALES)
    q(db, """select identity_set_user_attributes(%s, 'broker_tools', '{"desk": "presales"}', null, %s)""", SALES, ACME)
    assert q(db, "select value from identity_user_attribute_values where user_id = %s", SALES) == [('sales',)]
    assert sorted(q(db, """select tenant_id::text, value from identity_member_attribute_values
                            where user_id = %s and attribute_key = 'desk'""", SALES)) == sorted([(ALLSET, 'sales'), (ACME, 'presales')])
    raises(db, 'P0002', """select identity_set_user_attributes(%s, 'broker_tools', '{"desk": "sales"}', null, %s)""", PRESALES, ACME,
           contains='not a member')


def test_leaving_an_organisation_takes_its_roles_and_desk_with_it(db):
    acme(db, SALES)
    q(db, "select identity_set_user_roles(%s, '{sales}', null, %s)", SALES, ACME)
    q(db, """select identity_set_user_attributes(%s, 'broker_tools', '{"desk": "sales"}', null, %s)""", SALES, ACME)
    q(db, 'delete from organization_members where tenant_id = %s and user_id = %s', ACME, SALES)
    assert one(db, 'select count(*) from identity_user_roles where tenant_id = %s', ACME) == 0
    assert one(db, 'select count(*) from identity_user_attributes where tenant_id = %s', ACME) == 0
    assert one(db, "select identity_user_role_keys(%s, %s)", SALES, ALLSET) == ['sales']


# ── Members ──────────────────────────────────────────────────────────────────

def test_adding_a_member_is_idempotent_audited_and_sets_a_missing_default(db):
    acme(db)
    q(db, 'update user_profiles set default_tenant_id = null where user_id = %s', VIEWER)
    assert one(db, 'select identity_add_member(%s, %s, %s)', ACME, VIEWER, ADMIN) is True
    assert one(db, 'select identity_add_member(%s, %s, %s)', ACME, VIEWER, ADMIN) is False
    assert one(db, 'select default_tenant_id::text from user_profiles where user_id = %s', VIEWER) == ACME
    assert q(db, """select action, tenant_id::text from identity_audit_log
                     where target_key = %s order by id desc limit 1""", VIEWER) == [('member.add', ACME)]
    raises(db, 'P0002', "select identity_add_member('00000000-0000-4000-8000-000000000000', %s, null)", VIEWER)


def test_suspending_a_member_is_per_organisation_and_audited(db):
    acme(db, VIEWER)
    assert one(db, "select identity_set_member_status(%s, %s, 'suspended', %s)", ACME, VIEWER, ADMIN) == 'suspended'
    assert q(db, 'select tenant_id::text, status from organization_members where user_id = %s order by status', VIEWER) \
        == [(ALLSET, 'active'), (ACME, 'suspended')]
    assert one(db, 'select is_active from user_profiles where user_id = %s', VIEWER) is True   # the login is untouched
    assert q(db, """select action, before, after, tenant_id::text from identity_audit_log
                     order by id desc limit 1""") == [('member.status', {'status': 'active'}, {'status': 'suspended'}, ACME)]
    # The snapshot carries it, so the API stops answering for them there.
    entry = {u['user_id']: u for u in snapshot_json(db)['users']}[VIEWER]
    assert {m['tenant_id']: m['status'] for m in entry['memberships']} == {ALLSET: 'active', ACME: 'suspended'}


def test_setting_the_same_member_status_again_writes_no_audit_row(db):
    before = one(db, 'select count(*) from identity_audit_log')
    q(db, "select identity_set_member_status(%s, %s, 'active', %s)", ALLSET, VIEWER, ADMIN)
    assert one(db, 'select count(*) from identity_audit_log') == before


def test_member_status_refuses_strangers_and_unknown_statuses(db):
    acme(db)
    raises(db, 'P0002', "select identity_set_member_status(%s, %s, 'suspended', null)", ACME, VIEWER)
    raises(db, '22023', "select identity_set_member_status(%s, %s, 'deleted', null)", ALLSET, VIEWER)
    q(db, 'set local role anon')
    raises(db, '42501', "select identity_set_member_status(%s, %s, 'suspended', null)", ALLSET, VIEWER)


def test_audit_rows_carry_the_organisation(db):
    q(db, "select identity_set_user_roles(%s, '{viewer,editor}', %s, %s)", VIEWER, ADMIN, ALLSET)
    assert one(db, 'select tenant_id::text from identity_audit_log order by id desc limit 1') == ALLSET
    q(db, "select identity_register_service('reports', 'Reports', '', %s)", ADMIN)
    assert one(db, 'select tenant_id from identity_audit_log order by id desc limit 1') is None   # platform-wide


def test_platform_admin_is_set_only_by_its_function_and_audited(db):
    q(db, 'select identity_set_platform_admin(%s, true, %s)', TECH, ADMIN)
    assert one(db, 'select is_platform_admin from user_profiles where user_id = %s', TECH) is True
    assert q(db, """select action, before, after, tenant_id from identity_audit_log
                     order by id desc limit 1""") == [('user.platform_admin', False, True, None)]
    assert {u['user_id']: u for u in snapshot_json(db)['users']}[TECH]['is_platform_admin'] is True
    q(db, 'set local role anon')
    raises(db, '42501', 'select identity_set_platform_admin(%s, true, null)', VIEWER)


# ── For services and jobs ────────────────────────────────────────────────────

def test_app_tenant_id_is_null_until_set_and_fails_closed(db):
    assert one(db, 'select app_tenant_id()') is None
    q(db, "select set_config('app.tenant_id', %s, true)", ACME)
    assert str(one(db, 'select app_tenant_id()')) == ACME
    q(db, "select set_config('app.tenant_id', '', true)")
    assert one(db, 'select app_tenant_id()') is None


def test_active_tenants_lists_organisations_with_a_feature(db):
    acme(db)
    q(db, "insert into organization_features (tenant_id, feature, enabled) values (%s, 'deals', true), (%s, 'morning_briefs', false)", ACME, ACME)
    assert sorted(str(r[0]) for r in q(db, 'select active_tenants()')) == sorted([ALLSET, ACME])
    assert sorted(str(r[0]) for r in q(db, "select active_tenants('deals')")) == sorted([ALLSET, ACME])
    assert [str(r[0]) for r in q(db, "select active_tenants('morning_briefs')")] == [ALLSET]
    q(db, "update organizations set status = 'suspended' where id = %s", ACME)
    assert [str(r[0]) for r in q(db, "select active_tenants('deals')")] == [ALLSET]


def test_the_api_roles_cannot_read_organisations(db):
    q(db, 'set local role anon')
    raises(db, '42501', 'select * from organizations')
    raises(db, '42501', 'select * from organization_members')
    raises(db, '42501', 'select * from identity_member_attribute_values')
    raises(db, '42501', "select identity_add_member(%s, %s, null)", ALLSET, VIEWER)
