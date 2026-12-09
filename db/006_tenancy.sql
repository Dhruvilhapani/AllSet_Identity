-- AllSet Identity — organisations (tenants).
--
-- Every customer becomes an organisation sharing this database. A person has one
-- login and may belong to several organisations; roles, grants and per-service
-- attributes (desk) belong to one organisation each. AllSet is the first
-- organisation and owns everything that existed before this file.
--
-- Apply after 005_seed_permissions.sql, and before deploying the code that reads
-- the new snapshot shape (that code refuses a snapshot without organisations).
--
-- The permission functions from 004 are replaced here with versions that take
-- p_tenant_id as their LAST argument, defaulting to AllSet, so a caller that
-- does not pass it yet (an older Identity revision during a deploy, a re-run of
-- 005) still means AllSet. Once this file is applied, re-run only 005 and 006:
-- re-running 004 would bring back the single-organisation functions.
--
-- Idempotent: safe to re-run.

-- ── Organisations ────────────────────────────────────────────────────────────

create table if not exists public.organizations (
    id         uuid        primary key default gen_random_uuid(),
    slug       text        not null unique check (slug ~ '^[a-z][a-z0-9-]{1,39}$'),
    name       text        not null check (btrim(name) <> ''),
    status     text        not null default 'active' check (status in ('active', 'suspended')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create table if not exists public.organization_members (
    tenant_id  uuid        not null references public.organizations(id) on delete cascade,
    user_id    uuid        not null references public.user_profiles(user_id) on delete cascade,
    -- Per organisation. user_profiles.is_active stays the switch for the login itself.
    status     text        not null default 'active' check (status in ('active', 'suspended')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    primary key (tenant_id, user_id)
);

create index if not exists organization_members_user on public.organization_members (user_id);

-- Which product features an organisation has. The keys are those in
-- app/permissions/seed/features.json; a missing row means off.
create table if not exists public.organization_features (
    tenant_id  uuid        not null references public.organizations(id) on delete cascade,
    feature    text        not null check (feature ~ '^[a-z][a-z0-9_]{1,39}$'),
    enabled    boolean     not null,
    updated_at timestamptz not null default now(),
    updated_by uuid,
    primary key (tenant_id, feature)
);

alter table public.user_profiles
    add column if not exists default_tenant_id uuid references public.organizations(id) on delete set null,
    -- AllSet staff who may open any organisation. Set only by
    -- scripts/manage_users.py, never through the API.
    add column if not exists is_platform_admin boolean not null default false;

drop trigger if exists organizations_set_updated_at on public.organizations;
create trigger organizations_set_updated_at
    before update on public.organizations
    for each row execute function public.identity_set_updated_at();

drop trigger if exists organization_members_set_updated_at on public.organization_members;
create trigger organization_members_set_updated_at
    before update on public.organization_members
    for each row execute function public.identity_set_updated_at();

-- The tenant a service connection acts for, set per transaction with
-- set_config('app.tenant_id', ...). NULL when unset, so a row-level policy
-- comparing against it matches nothing: a connection that forgot to say which
-- organisation it serves sees no rows.
create or replace function public.app_tenant_id()
returns uuid
language sql
stable
parallel safe
set search_path = ''
as $$
    select nullif(current_setting('app.tenant_id', true), '')::uuid;
$$;

-- For jobs that run with no user: the organisations to loop over, optionally
-- only those with a feature switched on.
create or replace function public.active_tenants(p_feature text default null)
returns setof uuid
language sql
stable
security definer
set search_path = ''
as $$
    select o.id
      from public.organizations o
     where o.status = 'active'
       and (p_feature is null or exists (
            select 1 from public.organization_features f
             where f.tenant_id = o.id and f.feature = p_feature and f.enabled))
     order by o.slug;
$$;

-- ── AllSet: the first organisation, owning everything that exists today ──────
--
-- a1150000-0000-4000-8000-000000000001 is AllSet's id in every environment,
-- the same literal as ALLSET_TENANT_ID in app/permissions/catalogue.py.
-- The backfill runs once, when the organisation is created, so a re-run never
-- makes a later member of another organisation an AllSet member.

do $$
declare
    v_allset constant uuid := 'a1150000-0000-4000-8000-000000000001';
begin
    if exists (select 1 from public.organizations o where o.id = v_allset) then
        return;
    end if;

    insert into public.organizations (id, slug, name) values (v_allset, 'allset', 'AllSet');

    insert into public.organization_members (tenant_id, user_id)
    select v_allset, p.user_id from public.user_profiles p;

    update public.user_profiles set default_tenant_id = v_allset where default_tenant_id is null;

    -- Keep in step with app/permissions/seed/features.json (tests/test_seed_sql.py).
    insert into public.organization_features (tenant_id, feature, enabled)
    select v_allset, f, true
      from unnest(array['ask_allset', 'call_transcription', 'consultation_agent', 'deals',
                        'instagram', 'morning_briefs', 'properties_catalogue']) f;
end;
$$;

-- ── Roles, role assignments and attributes belong to one organisation ────────

alter table public.identity_roles add column if not exists tenant_id uuid;
update public.identity_roles set tenant_id = 'a1150000-0000-4000-8000-000000000001' where tenant_id is null;
alter table public.identity_roles alter column tenant_id set not null;
-- The seed in 005 is AllSet's and names no organisation. Every function below
-- passes the organisation explicitly.
alter table public.identity_roles alter column tenant_id set default 'a1150000-0000-4000-8000-000000000001';

alter table public.identity_user_roles add column if not exists tenant_id uuid;
update public.identity_user_roles ur set tenant_id = r.tenant_id
  from public.identity_roles r where r.id = ur.role_id and ur.tenant_id is null;
alter table public.identity_user_roles alter column tenant_id set not null;

alter table public.identity_user_attributes add column if not exists tenant_id uuid;
update public.identity_user_attributes
   set tenant_id = 'a1150000-0000-4000-8000-000000000001' where tenant_id is null;
alter table public.identity_user_attributes alter column tenant_id set not null;

alter table public.identity_audit_log add column if not exists tenant_id uuid;
create index if not exists identity_audit_log_tenant on public.identity_audit_log (tenant_id, id desc);

do $$
begin
    -- Two organisations may each have a 'sales' role.
    alter table public.identity_roles drop constraint if exists identity_roles_key_key;
    if not exists (select 1 from pg_constraint where conname = 'identity_roles_tenant_key') then
        alter table public.identity_roles
            add constraint identity_roles_tenant_key unique (tenant_id, key);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'identity_roles_id_tenant') then
        alter table public.identity_roles
            add constraint identity_roles_id_tenant unique (id, tenant_id);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'identity_roles_tenant_fk') then
        alter table public.identity_roles
            add constraint identity_roles_tenant_fk foreign key (tenant_id)
            references public.organizations(id) on delete cascade;
    end if;

    -- A user holds only roles of organisations they belong to.
    if not exists (select 1 from pg_constraint where conname = 'identity_user_roles_role_tenant_fk') then
        alter table public.identity_user_roles
            add constraint identity_user_roles_role_tenant_fk foreign key (role_id, tenant_id)
            references public.identity_roles(id, tenant_id) on delete restrict;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'identity_user_roles_member_fk') then
        alter table public.identity_user_roles
            add constraint identity_user_roles_member_fk foreign key (tenant_id, user_id)
            references public.organization_members(tenant_id, user_id) on delete cascade;
    end if;

    -- Desk is per membership: presales in one organisation, sales in another.
    if exists (select 1 from pg_constraint where conname = 'identity_user_attributes_pkey'
                and pg_get_constraintdef(oid) not like '%tenant_id%') then
        alter table public.identity_user_attributes drop constraint identity_user_attributes_pkey;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'identity_user_attributes_pkey') then
        alter table public.identity_user_attributes
            add constraint identity_user_attributes_pkey primary key (tenant_id, user_id, attribute_id);
    end if;
    if not exists (select 1 from pg_constraint where conname = 'identity_user_attributes_member_fk') then
        alter table public.identity_user_attributes
            add constraint identity_user_attributes_member_fk foreign key (tenant_id, user_id)
            references public.organization_members(tenant_id, user_id) on delete cascade;
    end if;
end;
$$;

-- One desk role per user per organisation. Same name as 004's index, so a
-- re-run of 004 does not bring the cross-organisation one back.
do $$
begin
    if exists (select 1 from pg_indexes where indexname = 'identity_user_roles_one_per_group'
                and indexdef not like '%tenant_id%') then
        drop index public.identity_user_roles_one_per_group;
    end if;
end;
$$;
create unique index if not exists identity_user_roles_one_per_group
    on public.identity_user_roles (tenant_id, user_id, exclusive_group)
    where exclusive_group is not null;

-- Broker Tools and Consultation Agent read desk from this view, and both serve
-- only AllSet until they become organisation-aware; then they move to
-- identity_member_attribute_values and this view is dropped.
create or replace view public.identity_user_attribute_values as
select ua.user_id, s.key as service_key, a.key as attribute_key, ua.value
  from public.identity_user_attributes ua
  join public.identity_attributes a on a.id = ua.attribute_id
  join public.identity_services s on s.id = a.service_id
 where a.retired_at is null
   and ua.tenant_id = 'a1150000-0000-4000-8000-000000000001';

create or replace view public.identity_member_attribute_values as
select ua.tenant_id, ua.user_id, s.key as service_key, a.key as attribute_key, ua.value
  from public.identity_user_attributes ua
  join public.identity_attributes a on a.id = ua.attribute_id
  join public.identity_services s on s.id = a.service_id
 where a.retired_at is null;

comment on view public.identity_member_attribute_values is
    'Per-organisation, per-service member attributes, e.g. broker_tools.desk. Read-only for services.';

-- ── Triggers ─────────────────────────────────────────────────────────────────

create or replace function public.identity_roles_guard()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
    if new.key <> old.key then
        raise exception using errcode = '22023', message = 'a role key cannot be changed';
    end if;
    if new.tenant_id <> old.tenant_id then
        raise exception using errcode = '22023', message = 'a role cannot move to another organisation';
    end if;
    if new.exclusive_group is distinct from old.exclusive_group then
        update public.identity_user_roles
           set exclusive_group = new.exclusive_group
         where role_id = new.id;
    end if;
    return new;
end;
$$;

-- The organisation comes from the role, like the group: callers name a role,
-- and the foreign keys then check the user is a member of its organisation.
create or replace function public.identity_user_roles_copy_group()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
    select r.exclusive_group, r.tenant_id into new.exclusive_group, new.tenant_id
      from public.identity_roles r
     where r.id = new.role_id;
    return new;
end;
$$;

-- ── Helpers ──────────────────────────────────────────────────────────────────

drop function if exists public.identity_audit(uuid, text, text, text, jsonb, jsonb);
create or replace function public.identity_audit(
    p_actor uuid, p_action text, p_target_type text, p_target_key text,
    p_before jsonb, p_after jsonb, p_tenant_id uuid default null
)
returns void
language sql
set search_path = ''
as $$
    insert into public.identity_audit_log
        (actor_user_id, actor_email, action, target_type, target_key, before, after, tenant_id)
    values (
        p_actor,
        coalesce((select p.email::text from public.user_profiles p where p.user_id = p_actor), ''),
        p_action, p_target_type, coalesce(p_target_key, ''), p_before, p_after, p_tenant_id
    );
$$;

create or replace function public.identity_require_org(p_tenant_id uuid)
returns void
language plpgsql
stable
set search_path = ''
as $$
begin
    if not exists (select 1 from public.organizations o where o.id = p_tenant_id) then
        raise exception using errcode = 'P0002', message = 'organisation not found';
    end if;
end;
$$;

create or replace function public.identity_require_member(p_tenant_id uuid, p_user_id uuid)
returns void
language plpgsql
stable
set search_path = ''
as $$
begin
    if not exists (select 1 from public.user_profiles p where p.user_id = p_user_id) then
        raise exception using errcode = 'P0002', message = 'user not found';
    end if;
    if not exists (select 1 from public.organization_members m
                    where m.tenant_id = p_tenant_id and m.user_id = p_user_id) then
        raise exception using errcode = 'P0002', message = 'user is not a member of this organisation';
    end if;
end;
$$;

drop function if exists public.identity_user_role_keys(uuid);
create or replace function public.identity_user_role_keys(p_user_id uuid, p_tenant_id uuid)
returns jsonb
language sql
stable
set search_path = ''
as $$
    select coalesce(jsonb_agg(r.key order by r.key), '[]'::jsonb)
      from public.identity_user_roles ur
      join public.identity_roles r on r.id = ur.role_id
     where ur.user_id = p_user_id and ur.tenant_id = p_tenant_id;
$$;

create or replace function public.identity_user_attributes_json(p_user_id uuid, p_tenant_id uuid)
returns jsonb
language sql
stable
set search_path = ''
as $$
    select coalesce(jsonb_object_agg(per_service.service_key, per_service.attrs), '{}'::jsonb)
      from (
        select s.key as service_key, jsonb_object_agg(at.key, ua.value) as attrs
          from public.identity_user_attributes ua
          join public.identity_attributes at on at.id = ua.attribute_id
          join public.identity_services s on s.id = at.service_id
         where ua.user_id = p_user_id and ua.tenant_id = p_tenant_id and at.retired_at is null
         group by s.key
      ) per_service;
$$;

drop function if exists public.identity_service_grants_json(uuid);
create or replace function public.identity_service_grants_json(p_service_id uuid, p_tenant_id uuid)
returns jsonb
language sql
stable
set search_path = ''
as $$
    select coalesce(jsonb_object_agg(role_key, resources), '{}'::jsonb)
      from (
        select role_key, jsonb_object_agg(resource_key, actions) as resources
          from (
            select role_key, resource_key, jsonb_object_agg(action_key, scopes) as actions
              from (
                select r.key as role_key, res.key as resource_key, a.key as action_key,
                       jsonb_agg(sc.key order by sc.sort, sc.key) as scopes
                  from public.identity_role_grants g
                  join public.identity_roles r on r.id = g.role_id
                  join public.identity_resources res on res.id = g.resource_id
                  join public.identity_actions a on a.id = g.action_id
                  join public.identity_scopes sc on sc.id = g.scope_id
                 where res.service_id = p_service_id and r.tenant_id = p_tenant_id
                   and res.retired_at is null and a.retired_at is null and sc.retired_at is null
                 group by r.key, res.key, a.key
              ) per_action
             group by role_key, resource_key
          ) per_resource
         group by role_key
      ) per_role;
$$;

-- ── The snapshot every Identity instance caches ──────────────────────────────
--
-- users[].roles and users[].attributes are the default organisation's, for an
-- Identity revision older than this file during a deploy. The cleanup PR
-- removes them together with user_profiles.roles.

create or replace function public.identity_policy_snapshot()
returns jsonb
language sql
stable
set search_path = ''
as $$
    select jsonb_build_object(
        'organizations', coalesce((
            select jsonb_agg(jsonb_build_object(
                'id', o.id, 'slug', o.slug, 'name', o.name, 'status', o.status,
                'features', coalesce((
                    select jsonb_agg(f.feature order by f.feature)
                      from public.organization_features f
                     where f.tenant_id = o.id and f.enabled
                ), '[]'::jsonb)
            ) order by o.slug)
              from public.organizations o
        ), '[]'::jsonb),
        'services', coalesce((
            select jsonb_agg(jsonb_build_object(
                'key', s.key, 'name', s.name, 'description', s.description,
                'is_system', s.is_system, 'is_active', s.is_active,
                'grants_version', s.grants_version,
                'manifest_pushed_at', s.manifest_pushed_at,
                'resources', coalesce((
                    select jsonb_agg(jsonb_build_object(
                        'key', res.key, 'label', res.label, 'description', res.description,
                        'retired', res.retired_at is not null,
                        'actions', coalesce((
                            select jsonb_agg(jsonb_build_object(
                                'key', a.key, 'label', a.label, 'retired', a.retired_at is not null
                            ) order by a.sort, a.key)
                              from public.identity_actions a where a.resource_id = res.id
                        ), '[]'::jsonb),
                        'scopes', coalesce((
                            select jsonb_agg(jsonb_build_object(
                                'key', sc.key, 'label', sc.label, 'is_all', sc.is_all,
                                'retired', sc.retired_at is not null
                            ) order by sc.sort, sc.key)
                              from public.identity_scopes sc where sc.resource_id = res.id
                        ), '[]'::jsonb)
                    ) order by res.sort, res.key)
                      from public.identity_resources res where res.service_id = s.id
                ), '[]'::jsonb),
                'attributes', coalesce((
                    select jsonb_agg(jsonb_build_object(
                        'key', at.key, 'label', at.label, 'kind', at.kind,
                        'options', to_jsonb(at.options), 'retired', at.retired_at is not null
                    ) order by at.sort, at.key)
                      from public.identity_attributes at where at.service_id = s.id
                ), '[]'::jsonb)
            ) order by s.key)
              from public.identity_services s
        ), '[]'::jsonb),
        'roles', coalesce((
            select jsonb_agg(jsonb_build_object(
                'tenant_id', r.tenant_id,
                'key', r.key, 'label', r.label, 'description', r.description,
                'priority', r.priority, 'is_superuser', r.is_superuser,
                'exclusive_group', r.exclusive_group
            ) order by r.tenant_id, r.priority, r.key)
              from public.identity_roles r
        ), '[]'::jsonb),
        'grants', coalesce((
            select jsonb_agg(jsonb_build_object(
                'tenant_id', r.tenant_id,
                'role', r.key, 'service', s.key, 'resource', res.key,
                'action', a.key, 'scope', sc.key
            ))
              from public.identity_role_grants g
              join public.identity_roles r on r.id = g.role_id
              join public.identity_resources res on res.id = g.resource_id
              join public.identity_services s on s.id = res.service_id
              join public.identity_actions a on a.id = g.action_id
              join public.identity_scopes sc on sc.id = g.scope_id
        ), '[]'::jsonb),
        'users', coalesce((
            select jsonb_agg(jsonb_build_object(
                'user_id', p.user_id, 'email', p.email, 'full_name', p.full_name,
                'phone', p.phone, 'is_active', p.is_active,
                'is_platform_admin', p.is_platform_admin,
                'default_tenant_id', p.default_tenant_id,
                'memberships', coalesce((
                    select jsonb_agg(jsonb_build_object(
                        'tenant_id', m.tenant_id, 'status', m.status,
                        'roles', public.identity_user_role_keys(p.user_id, m.tenant_id),
                        'attributes', public.identity_user_attributes_json(p.user_id, m.tenant_id)
                    ) order by m.tenant_id)
                      from public.organization_members m where m.user_id = p.user_id
                ), '[]'::jsonb),
                'roles', public.identity_user_role_keys(p.user_id, p.default_tenant_id),
                'attributes', public.identity_user_attributes_json(p.user_id, p.default_tenant_id)
            ))
              from public.user_profiles p
        ), '[]'::jsonb),
        'service_keys', coalesce((
            select jsonb_agg(jsonb_build_object('service', s.key, 'key_hash', k.key_hash))
              from public.identity_service_keys k
              join public.identity_services s on s.id = k.service_id
             where k.revoked_at is null and s.is_active
        ), '[]'::jsonb)
    );
$$;

-- ── Members ──────────────────────────────────────────────────────────────────

create or replace function public.identity_add_member(
    p_tenant_id uuid, p_user_id uuid, p_actor uuid default null
)
returns boolean
language plpgsql
set search_path = ''
as $$
declare
    v_added boolean;
begin
    perform public.identity_require_org(p_tenant_id);
    if not exists (select 1 from public.user_profiles p where p.user_id = p_user_id) then
        raise exception using errcode = 'P0002', message = 'user not found';
    end if;

    insert into public.organization_members (tenant_id, user_id)
    values (p_tenant_id, p_user_id)
    on conflict do nothing;
    v_added := found;

    -- Their first organisation is where they land when they sign in.
    update public.user_profiles p set default_tenant_id = p_tenant_id
     where p.user_id = p_user_id and p.default_tenant_id is null;

    if v_added then
        perform public.identity_audit(p_actor, 'member.add', 'user', p_user_id::text,
                                      null, jsonb_build_object('status', 'active'), p_tenant_id);
    end if;
    return v_added;
end;
$$;

-- AllSet staff who may open any organisation. No API calls this: run it from
-- the Supabase SQL editor (see README), so an organisation's admins can never
-- grant it.
create or replace function public.identity_set_platform_admin(
    p_user_id uuid, p_value boolean, p_actor uuid default null
)
returns void
language plpgsql
set search_path = ''
as $$
declare
    v_before boolean;
begin
    select p.is_platform_admin into v_before from public.user_profiles p where p.user_id = p_user_id;
    if v_before is null then
        raise exception using errcode = 'P0002', message = 'user not found';
    end if;
    update public.user_profiles p set is_platform_admin = p_value where p.user_id = p_user_id;
    if v_before is distinct from p_value then
        perform public.identity_audit(p_actor, 'user.platform_admin', 'user', p_user_id::text,
                                      to_jsonb(v_before), to_jsonb(p_value), null);
    end if;
end;
$$;

-- ── Users ────────────────────────────────────────────────────────────────────

drop function if exists public.identity_set_user_roles(uuid, text[], uuid);
create or replace function public.identity_set_user_roles(
    p_user_id uuid, p_role_keys text[], p_actor uuid default null,
    p_tenant_id uuid default 'a1150000-0000-4000-8000-000000000001'
)
returns jsonb
language plpgsql
set search_path = ''
as $$
declare
    v_keys     text[];
    v_unknown  text;
    v_clash    text;
    v_before   jsonb;
    v_after    jsonb;
begin
    perform public.identity_require_member(p_tenant_id, p_user_id);

    select coalesce(array_agg(distinct lower(btrim(k))), '{}')
      into v_keys
      from unnest(coalesce(p_role_keys, '{}')) k
     where btrim(k) <> '';

    select string_agg(k, ', ' order by k) into v_unknown
      from unnest(v_keys) k
     where not exists (select 1 from public.identity_roles r where r.tenant_id = p_tenant_id and r.key = k);
    if v_unknown is not null then
        raise exception using errcode = '22023', message = 'unknown role: ' || v_unknown;
    end if;

    select string_agg(format('a user may hold at most one of %s, got: %s', grp.members, held.keys), '; ')
      into v_clash
      from (
        select r.exclusive_group, string_agg(r.key, '/' order by r.key) as members
          from public.identity_roles r
         where r.tenant_id = p_tenant_id and r.exclusive_group is not null
         group by r.exclusive_group
      ) grp
      join (
        select r.exclusive_group, string_agg(r.key, ', ' order by r.key) as keys, count(*) as n
          from public.identity_roles r
         where r.tenant_id = p_tenant_id and r.key = any(v_keys) and r.exclusive_group is not null
         group by r.exclusive_group
      ) held on held.exclusive_group = grp.exclusive_group
     where held.n > 1;
    if v_clash is not null then
        raise exception using errcode = '22023', message = v_clash;
    end if;

    v_before := public.identity_user_role_keys(p_user_id, p_tenant_id);

    -- Never leave an organisation without an active superuser.
    if exists (
        select 1 from public.identity_user_roles ur
          join public.identity_roles r on r.id = ur.role_id
         where ur.tenant_id = p_tenant_id and ur.user_id = p_user_id
           and r.is_superuser and not (r.key = any(v_keys))
    ) and not exists (
        select 1 from public.identity_user_roles ur
          join public.identity_roles r on r.id = ur.role_id
          join public.user_profiles p on p.user_id = ur.user_id
          join public.organization_members m on m.tenant_id = ur.tenant_id and m.user_id = ur.user_id
         where ur.tenant_id = p_tenant_id and r.is_superuser
           and p.is_active and m.status = 'active' and ur.user_id <> p_user_id
    ) then
        raise exception using errcode = '22023',
            message = 'cannot remove the last active admin; give another active user the admin role first';
    end if;

    delete from public.identity_user_roles ur
     using public.identity_roles r
     where ur.tenant_id = p_tenant_id and ur.user_id = p_user_id
       and r.id = ur.role_id and not (r.key = any(v_keys));

    insert into public.identity_user_roles (user_id, role_id)
    select p_user_id, r.id from public.identity_roles r
     where r.tenant_id = p_tenant_id and r.key = any(v_keys)
    on conflict do nothing;

    v_after := public.identity_user_role_keys(p_user_id, p_tenant_id);

    -- The mirror the access-token hook stamps: the default organisation's roles.
    update public.user_profiles p
       set roles = coalesce((select array_agg(x order by x) from jsonb_array_elements_text(v_after) x), '{}')
     where p.user_id = p_user_id and p.default_tenant_id = p_tenant_id;

    if v_before is distinct from v_after then
        perform public.identity_audit(p_actor, 'user.roles', 'user', p_user_id::text,
                                      v_before, v_after, p_tenant_id);
    end if;
    return v_after;
end;
$$;

drop function if exists public.identity_set_user_attributes(uuid, text, jsonb, uuid);
create or replace function public.identity_set_user_attributes(
    p_user_id uuid, p_service text, p_values jsonb, p_actor uuid default null,
    p_tenant_id uuid default 'a1150000-0000-4000-8000-000000000001'
)
returns jsonb
language plpgsql
set search_path = ''
as $$
declare
    v_service_id uuid := public.identity_service_id(p_service);
    v_bad        text;
    v_before     jsonb;
    v_after      jsonb;
begin
    perform public.identity_require_member(p_tenant_id, p_user_id);
    if jsonb_typeof(coalesce(p_values, '{}'::jsonb)) <> 'object' then
        raise exception using errcode = '22023', message = 'attributes must be an object';
    end if;

    select string_agg(e.key, ', ' order by e.key) into v_bad
      from jsonb_each_text(coalesce(p_values, '{}'::jsonb)) e
     where not exists (
        select 1 from public.identity_attributes a
         where a.service_id = v_service_id and a.key = e.key and a.retired_at is null
     );
    if v_bad is not null then
        raise exception using errcode = '22023', message = 'unknown attribute for ' || p_service || ': ' || v_bad;
    end if;

    select string_agg(e.key || '=' || e.value, ', ' order by e.key) into v_bad
      from jsonb_each_text(coalesce(p_values, '{}'::jsonb)) e
      join public.identity_attributes a on a.service_id = v_service_id and a.key = e.key
     where coalesce(e.value, '') <> '' and a.kind = 'enum' and not (e.value = any(a.options));
    if v_bad is not null then
        raise exception using errcode = '22023', message = 'value not allowed: ' || v_bad;
    end if;

    select coalesce(jsonb_object_agg(a.key, ua.value), '{}'::jsonb) into v_before
      from public.identity_user_attributes ua
      join public.identity_attributes a on a.id = ua.attribute_id
     where ua.tenant_id = p_tenant_id and ua.user_id = p_user_id and a.service_id = v_service_id;

    delete from public.identity_user_attributes ua
     using public.identity_attributes a
     where ua.tenant_id = p_tenant_id and ua.user_id = p_user_id
       and a.id = ua.attribute_id and a.service_id = v_service_id;

    -- An empty value clears the attribute.
    insert into public.identity_user_attributes (tenant_id, user_id, attribute_id, value)
    select p_tenant_id, p_user_id, a.id, e.value
      from jsonb_each_text(coalesce(p_values, '{}'::jsonb)) e
      join public.identity_attributes a on a.service_id = v_service_id and a.key = e.key
     where coalesce(e.value, '') <> '';

    select coalesce(jsonb_object_agg(a.key, ua.value), '{}'::jsonb) into v_after
      from public.identity_user_attributes ua
      join public.identity_attributes a on a.id = ua.attribute_id
     where ua.tenant_id = p_tenant_id and ua.user_id = p_user_id and a.service_id = v_service_id;

    if v_before is distinct from v_after then
        perform public.identity_audit(p_actor, 'user.attributes', 'user', p_user_id::text,
                                      jsonb_build_object(p_service, v_before),
                                      jsonb_build_object(p_service, v_after), p_tenant_id);
    end if;
    return v_after;
end;
$$;

-- ── Roles ────────────────────────────────────────────────────────────────────

drop function if exists public.identity_upsert_role(text, text, text, integer, text, uuid);
create or replace function public.identity_upsert_role(
    p_key text, p_label text, p_description text default '',
    p_priority integer default 100, p_exclusive_group text default null,
    p_actor uuid default null,
    p_tenant_id uuid default 'a1150000-0000-4000-8000-000000000001'
)
returns jsonb
language plpgsql
set search_path = ''
as $$
declare
    v_before jsonb;
    v_after  jsonb;
begin
    perform public.identity_require_org(p_tenant_id);
    if coalesce(btrim(p_label), '') = '' then
        raise exception using errcode = '22023', message = 'a role needs a label';
    end if;

    select to_jsonb(r) - 'id' - 'tenant_id' - 'created_at' - 'updated_at' into v_before
      from public.identity_roles r where r.tenant_id = p_tenant_id and r.key = p_key;

    insert into public.identity_roles (tenant_id, key, label, description, priority, exclusive_group)
    values (p_tenant_id, p_key, btrim(p_label), coalesce(p_description, ''), coalesce(p_priority, 100),
            nullif(btrim(coalesce(p_exclusive_group, '')), ''))
    on conflict (tenant_id, key) do update
       set label = excluded.label,
           description = excluded.description,
           priority = excluded.priority,
           exclusive_group = excluded.exclusive_group;

    select to_jsonb(r) - 'id' - 'tenant_id' - 'created_at' - 'updated_at' into v_after
      from public.identity_roles r where r.tenant_id = p_tenant_id and r.key = p_key;

    perform public.identity_audit(p_actor, case when v_before is null then 'role.create' else 'role.update' end,
                                  'role', p_key, v_before, v_after, p_tenant_id);
    return v_after;
end;
$$;

drop function if exists public.identity_delete_role(text, uuid);
create or replace function public.identity_delete_role(
    p_key text, p_actor uuid default null,
    p_tenant_id uuid default 'a1150000-0000-4000-8000-000000000001'
)
returns void
language plpgsql
set search_path = ''
as $$
declare
    v_role public.identity_roles;
    v_held integer;
begin
    select * into v_role from public.identity_roles r where r.tenant_id = p_tenant_id and r.key = p_key;
    if v_role.id is null then
        raise exception using errcode = 'P0002', message = 'role not found: ' || coalesce(p_key, '');
    end if;
    if v_role.is_superuser then
        raise exception using errcode = '22023', message = 'the superuser role cannot be deleted';
    end if;
    select count(*) into v_held from public.identity_user_roles ur where ur.role_id = v_role.id;
    if v_held > 0 then
        raise exception using errcode = '22023',
            message = format('role %s is held by %s user(s); remove it from them first', p_key, v_held);
    end if;

    delete from public.identity_roles r where r.id = v_role.id;
    perform public.identity_audit(p_actor, 'role.delete', 'role', p_key,
                                  to_jsonb(v_role) - 'id' - 'tenant_id' - 'created_at' - 'updated_at', null,
                                  p_tenant_id);
end;
$$;

-- ── Grants ───────────────────────────────────────────────────────────────────

drop function if exists public.identity_set_service_grants(text, jsonb, integer, uuid, boolean);
create or replace function public.identity_set_service_grants(
    p_service text, p_grants jsonb, p_expected_version integer default null,
    p_actor uuid default null, p_allow_system boolean default false,
    p_tenant_id uuid default 'a1150000-0000-4000-8000-000000000001'
)
returns integer
language plpgsql
set search_path = ''
as $$
declare
    v_service public.identity_services;
    v_bad     text;
    v_before  jsonb;
    v_after   jsonb;
begin
    perform public.identity_require_org(p_tenant_id);
    select * into v_service from public.identity_services s where s.key = p_service for update;
    if v_service.id is null then
        raise exception using errcode = 'P0002', message = 'service not found: ' || coalesce(p_service, '');
    end if;
    if v_service.is_system and not p_allow_system then
        raise exception using errcode = '22023', message = 'grants for ' || p_service || ' cannot be edited';
    end if;
    -- One version per service across organisations: a clash with another
    -- organisation's edit is a harmless reload.
    if p_expected_version is not null and p_expected_version <> v_service.grants_version then
        raise exception using errcode = 'PT409',
            message = 'these permissions were changed by someone else; reload and try again';
    end if;
    if jsonb_typeof(coalesce(p_grants, '{}'::jsonb)) <> 'object' then
        raise exception using errcode = '22023', message = 'grants must be an object';
    end if;

    select string_agg(distinct w.role_key, ', ') into v_bad
      from public.identity_expand_grants(p_grants) w
     where not exists (select 1 from public.identity_roles r
                        where r.tenant_id = p_tenant_id and r.key = w.role_key);
    if v_bad is not null then
        raise exception using errcode = '22023', message = 'unknown role: ' || v_bad;
    end if;

    select string_agg(distinct w.role_key, ', ') into v_bad
      from public.identity_expand_grants(p_grants) w
      join public.identity_roles r on r.tenant_id = p_tenant_id and r.key = w.role_key
     where r.is_superuser;
    if v_bad is not null then
        raise exception using errcode = '22023', message = v_bad || ' is a superuser and needs no grants';
    end if;

    select string_agg(distinct w.resource_key || '.' || w.action_key || '@' || w.scope_key, ', ') into v_bad
      from public.identity_expand_grants(p_grants) w
     where not exists (
        select 1
          from public.identity_resources res
          join public.identity_actions a on a.resource_id = res.id and a.key = w.action_key and a.retired_at is null
          join public.identity_scopes sc on sc.resource_id = res.id and sc.key = w.scope_key and sc.retired_at is null
         where res.service_id = v_service.id and res.key = w.resource_key and res.retired_at is null
     );
    if v_bad is not null then
        raise exception using errcode = '22023', message = 'not in the ' || p_service || ' catalogue: ' || v_bad;
    end if;

    v_before := public.identity_service_grants_json(v_service.id, p_tenant_id);

    -- Replace this organisation's grants on live items only.
    delete from public.identity_role_grants g
     using public.identity_roles r, public.identity_resources res,
           public.identity_actions a, public.identity_scopes sc
     where r.id = g.role_id and r.tenant_id = p_tenant_id
       and g.resource_id = res.id and res.service_id = v_service.id and res.retired_at is null
       and a.id = g.action_id and a.retired_at is null
       and sc.id = g.scope_id and sc.retired_at is null;

    insert into public.identity_role_grants (role_id, resource_id, action_id, scope_id)
    select distinct r.id, res.id, a.id, sc.id
      from public.identity_expand_grants(p_grants) w
      join public.identity_roles r on r.tenant_id = p_tenant_id and r.key = w.role_key
      join public.identity_resources res on res.service_id = v_service.id and res.key = w.resource_key
      join public.identity_actions a on a.resource_id = res.id and a.key = w.action_key
      join public.identity_scopes sc on sc.resource_id = res.id and sc.key = w.scope_key;

    v_after := public.identity_service_grants_json(v_service.id, p_tenant_id);

    update public.identity_services s set grants_version = s.grants_version + 1 where s.id = v_service.id;

    if v_before is distinct from v_after then
        perform public.identity_audit(p_actor, 'service.grants', 'service', p_service,
                                      v_before, v_after, p_tenant_id);
    end if;
    return v_service.grants_version + 1;
end;
$$;

-- ── Privileges ───────────────────────────────────────────────────────────────

alter table public.organizations        enable row level security;
alter table public.organization_members  enable row level security;
alter table public.organization_features enable row level security;

revoke all on public.organizations, public.organization_members, public.organization_features,
              public.identity_member_attribute_values
    from anon, authenticated;

do $$
declare
    fn text;
begin
    foreach fn in array array[
        'identity_audit(uuid, text, text, text, jsonb, jsonb, uuid)',
        'identity_require_org(uuid)',
        'identity_require_member(uuid, uuid)',
        'identity_user_role_keys(uuid, uuid)',
        'identity_user_attributes_json(uuid, uuid)',
        'identity_service_grants_json(uuid, uuid)',
        'identity_policy_snapshot()',
        'identity_add_member(uuid, uuid, uuid)',
        'identity_set_platform_admin(uuid, boolean, uuid)',
        'identity_set_user_roles(uuid, text[], uuid, uuid)',
        'identity_set_user_attributes(uuid, text, jsonb, uuid, uuid)',
        'identity_upsert_role(text, text, text, integer, text, uuid, uuid)',
        'identity_delete_role(text, uuid, uuid)',
        'identity_set_service_grants(text, jsonb, integer, uuid, boolean, uuid)',
        'identity_roles_guard()',
        'identity_user_roles_copy_group()',
        'active_tenants(text)'
    ] loop
        execute format('revoke execute on function public.%s from public, anon, authenticated', fn);
        execute format('grant execute on function public.%s to service_role', fn);
    end loop;
end;
$$;
