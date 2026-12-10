"""db/009_organisation_lookups.sql against real Postgres: a new organisation
gets its own lookups from each service's seeding function, in the same
transaction, and creating one still works where a service's function is not
there yet.

The services' functions live in their own migrations (Broker Tools 0015, the
Consultation Agent's db/013); here each is a stand-in, made inside the test's
rolled-back transaction, that records whom it was called for.

See tests/db/conftest.py for how to run it.
"""

# SQL statements read better unbroken than wrapped at 110 columns.
# ruff: noqa: E501

from __future__ import annotations

import pytest

from tests.db.test_organisations_sql import create
from tests.db.test_sql_functions import q

SEEDERS = ('seed_tenant_lookups', 'seed_tenant_feedback_topics')


def stand_in_seeders(db, fail: str | None = None):
    q(db, 'create table public.seeded (seeder text, tenant_id uuid)')
    for name in SEEDERS:
        body = (
            "raise exception 'seeding failed' using errcode = 'P0001'"
            if name == fail
            else f"insert into public.seeded values ('{name}', p_tenant)"
        )
        q(db, f'create function public.{name}(p_tenant uuid) returns void language plpgsql as $$ begin {body}; end $$')


def test_a_new_organisation_is_seeded_by_every_service_there(db):
    stand_in_seeders(db)
    acme = create(db)
    assert q(db, 'select seeder, tenant_id::text from public.seeded order by 1') == [
        ('seed_tenant_feedback_topics', acme),
        ('seed_tenant_lookups', acme),
    ]


def test_creating_still_works_before_the_services_seeders_exist(db):
    assert q(db, "select count(*) from pg_proc where proname = any(%s)", list(SEEDERS)) == [(0,)]
    acme = create(db)
    assert q(db, 'select slug from organizations where id = %s', acme) == [('acme',)]


def test_an_organisation_whose_lists_fail_is_not_created(db):
    import psycopg2  # only where the database tests run (see conftest)

    stand_in_seeders(db, fail='seed_tenant_feedback_topics')
    q(db, 'savepoint before_error')
    with pytest.raises(psycopg2.Error) as caught:
        create(db)
    q(db, 'rollback to savepoint before_error')
    assert caught.value.pgcode == 'P0001'
    assert q(db, "select count(*) from organizations where slug = 'acme'") == [(0,)]


def test_only_service_role_may_seed_through_identity(db):
    for role, allowed in (('service_role', True), ('anon', False), ('authenticated', False)):
        assert q(db, "select has_function_privilege(%s, 'public.identity_seed_organization_lookups(uuid)', 'execute')", role) == [(allowed,)], role
