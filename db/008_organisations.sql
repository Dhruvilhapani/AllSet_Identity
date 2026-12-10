-- Organisations managed by platform staff (multi-tenancy I3).
--
-- Creating one, renaming or suspending it, switching its features, and the
-- keys the telephony platform will send so its call rows land in the right
-- organisation (enforced on sales_calls later, by T1). Every write is audited
-- in the organisation it concerns, and platform staff acting in one they do
-- not belong to are marked via_platform. Safe to re-run. Needs 006 and 007;
-- re-run it after any re-run of 006, which would bring back the older
-- identity_audit.

-- ── Platform staff in the audit trail ────────────────────────────────────────

-- True when the actor is platform staff acting in an organisation they are not
-- an active member of: the entries decision 5 asks to be able to pick out.
-- Set by identity_audit itself, so every write function records it unchanged.
alter table public.identity_audit_log
    add column if not exists via_platform boolean not null default false;

create or replace function public.identity_audit(
    p_actor uuid, p_action text, p_target_type text, p_target_key text,
    p_before jsonb, p_after jsonb, p_tenant_id uuid default null
)
returns void
language sql
set search_path = ''
as $$
    insert into public.identity_audit_log
        (actor_user_id, actor_email, action, target_type, target_key, before, after, tenant_id, via_platform)
    values (
        p_actor,
        coalesce((select p.email::text from public.user_profiles p where p.user_id = p_actor), ''),
        p_action, p_target_type, coalesce(p_target_key, ''), p_before, p_after, p_tenant_id,
        p_tenant_id is not null
          and exists (select 1 from public.user_profiles p where p.user_id = p_actor and p.is_platform_admin)
          and not exists (select 1 from public.organization_members m
                           where m.tenant_id = p_tenant_id and m.user_id = p_actor and m.status = 'active')
    );
$$;

-- ── Creating an organisation ─────────────────────────────────────────────────

-- p_roles:  [{key, label, description, priority, exclusive_group, is_superuser}]
-- p_grants: {service: {role: {resource: {action: [scopes]}}}}, live items only
-- p_admin_user must already have a profile; it becomes a member holding every
-- superuser role, and its first organisation if it had none.
create or replace function public.identity_create_organization(
    p_slug text, p_name text, p_roles jsonb, p_grants jsonb, p_features text[],
    p_admin_user uuid, p_actor uuid default null
)
returns uuid
language plpgsql
set search_path = ''
as $$
declare
    v_id        uuid;
    v_role      jsonb;
    v_service   text;
    v_grants    jsonb;
    v_superuser text[];
begin
    if exists (select 1 from public.organizations o where o.slug = p_slug) then
        raise exception using errcode = 'PT409', message = 'an organisation with that slug already exists';
    end if;
    if not exists (select 1 from public.user_profiles p where p.user_id = p_admin_user) then
        raise exception using errcode = 'P0002', message = 'user not found';
    end if;
    if jsonb_typeof(coalesce(p_roles, '[]'::jsonb)) <> 'array' then
        raise exception using errcode = '22023', message = 'roles must be a list';
    end if;

    insert into public.organizations (slug, name) values (p_slug, btrim(p_name)) returning id into v_id;

    for v_role in select value from jsonb_array_elements(coalesce(p_roles, '[]'::jsonb)) loop
        insert into public.identity_roles
            (tenant_id, key, label, description, priority, exclusive_group, is_superuser)
        values (
            v_id, v_role->>'key', btrim(v_role->>'label'), coalesce(v_role->>'description', ''),
            coalesce((v_role->>'priority')::integer, 100),
            nullif(btrim(coalesce(v_role->>'exclusive_group', '')), ''),
            coalesce((v_role->>'is_superuser')::boolean, false)
        );
    end loop;

    select array_agg(r.key order by r.key) into v_superuser
      from public.identity_roles r where r.tenant_id = v_id and r.is_superuser;
    if v_superuser is null then
        raise exception using errcode = '22023', message = 'an organisation needs a superuser role';
    end if;

    for v_service, v_grants in select key, value from jsonb_each(coalesce(p_grants, '{}'::jsonb)) loop
        perform public.identity_set_service_grants(v_service, v_grants, null, p_actor, true, v_id);
    end loop;

    insert into public.organization_features (tenant_id, feature, enabled, updated_by)
    select v_id, f, true, p_actor from unnest(coalesce(p_features, '{}'::text[])) f
    on conflict do nothing;

    perform public.identity_add_member(v_id, p_admin_user, p_actor);
    perform public.identity_set_user_roles(p_admin_user, v_superuser, p_actor, v_id);

    perform public.identity_audit(p_actor, 'organization.create', 'organization', p_slug, null,
                                  jsonb_build_object('name', btrim(p_name), 'features',
                                                     to_jsonb(coalesce(p_features, '{}'::text[]))),
                                  v_id);
    return v_id;
end;
$$;

-- ── Renaming, suspending ─────────────────────────────────────────────────────

-- A suspended organisation locks its members out of it (introspect answers
-- org_suspended); platform staff can still open it. AllSet cannot be
-- suspended: it is the organisation the platform itself runs in.
create or replace function public.identity_update_organization(
    p_tenant_id uuid, p_name text default null, p_status text default null, p_actor uuid default null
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
    if p_status is not null and p_status not in ('active', 'suspended') then
        raise exception using errcode = '22023', message = 'status must be active or suspended';
    end if;
    if p_status = 'suspended' and p_tenant_id = 'a1150000-0000-4000-8000-000000000001' then
        raise exception using errcode = '22023', message = 'AllSet cannot be suspended';
    end if;
    if p_name is not null and btrim(p_name) = '' then
        raise exception using errcode = '22023', message = 'an organisation needs a name';
    end if;

    select jsonb_build_object('name', o.name, 'status', o.status) into v_before
      from public.organizations o where o.id = p_tenant_id for update;
    update public.organizations o
       set name = coalesce(btrim(p_name), o.name), status = coalesce(p_status, o.status)
     where o.id = p_tenant_id;
    select jsonb_build_object('name', o.name, 'status', o.status) into v_after
      from public.organizations o where o.id = p_tenant_id;

    if v_before is distinct from v_after then
        perform public.identity_audit(p_actor, 'organization.update', 'organization',
                                      (select o.slug from public.organizations o where o.id = p_tenant_id),
                                      v_before, v_after, p_tenant_id);
    end if;
    return v_after;
end;
$$;

-- ── Features ─────────────────────────────────────────────────────────────────

-- p_features: {feature: enabled}. Features not named keep their setting.
create or replace function public.identity_set_organization_features(
    p_tenant_id uuid, p_features jsonb, p_actor uuid default null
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
    if jsonb_typeof(coalesce(p_features, '{}'::jsonb)) <> 'object' then
        raise exception using errcode = '22023', message = 'features must be an object';
    end if;

    select coalesce(jsonb_agg(f.feature order by f.feature), '[]'::jsonb) into v_before
      from public.organization_features f where f.tenant_id = p_tenant_id and f.enabled;

    insert into public.organization_features (tenant_id, feature, enabled, updated_at, updated_by)
    select p_tenant_id, e.key, (e.value)::text::boolean, now(), p_actor
      from jsonb_each(coalesce(p_features, '{}'::jsonb)) e
    on conflict (tenant_id, feature) do update
       set enabled = excluded.enabled, updated_at = excluded.updated_at, updated_by = excluded.updated_by;

    select coalesce(jsonb_agg(f.feature order by f.feature), '[]'::jsonb) into v_after
      from public.organization_features f where f.tenant_id = p_tenant_id and f.enabled;

    if v_before is distinct from v_after then
        perform public.identity_audit(p_actor, 'organization.features', 'organization',
                                      (select o.slug from public.organizations o where o.id = p_tenant_id),
                                      v_before, v_after, p_tenant_id);
    end if;
    return v_after;
end;
$$;

-- ── Telephony ingest keys ────────────────────────────────────────────────────

-- The telephony platform writes call rows with the anon key; from T1 on it
-- also sends one of these, and the row's organisation is the key's. Only the
-- SHA-256 is stored; the plaintext is shown once, when the key is made.
create table if not exists public.telephony_ingest_keys (
    id         uuid        primary key default gen_random_uuid(),
    tenant_id  uuid        not null references public.organizations(id) on delete cascade,
    key_hash   text        not null unique check (key_hash ~ '^[0-9a-f]{64}$'),
    key_prefix text        not null,
    label      text        not null default '',
    created_at timestamptz not null default now(),
    created_by uuid,
    revoked_at timestamptz
);

create index if not exists telephony_ingest_keys_tenant on public.telephony_ingest_keys (tenant_id);

alter table public.telephony_ingest_keys enable row level security;
revoke all on public.telephony_ingest_keys from anon, authenticated;

create or replace function public.identity_create_ingest_key(
    p_tenant_id uuid, p_key_hash text, p_key_prefix text, p_label text default '', p_actor uuid default null
)
returns uuid
language plpgsql
set search_path = ''
as $$
declare
    v_id uuid;
begin
    perform public.identity_require_org(p_tenant_id);
    insert into public.telephony_ingest_keys (tenant_id, key_hash, key_prefix, label, created_by)
    values (p_tenant_id, p_key_hash, p_key_prefix, coalesce(btrim(p_label), ''), p_actor)
    returning id into v_id;
    perform public.identity_audit(p_actor, 'ingest_key.create', 'ingest_key', v_id::text, null,
                                  jsonb_build_object('prefix', p_key_prefix, 'label', coalesce(btrim(p_label), '')),
                                  p_tenant_id);
    return v_id;
end;
$$;

create or replace function public.identity_revoke_ingest_key(
    p_tenant_id uuid, p_key_id uuid, p_actor uuid default null
)
returns void
language plpgsql
set search_path = ''
as $$
begin
    update public.telephony_ingest_keys k set revoked_at = now()
     where k.id = p_key_id and k.tenant_id = p_tenant_id and k.revoked_at is null;
    if not found then
        if not exists (select 1 from public.telephony_ingest_keys k
                        where k.id = p_key_id and k.tenant_id = p_tenant_id) then
            raise exception using errcode = 'P0002', message = 'key not found';
        end if;
        return;   -- already revoked
    end if;
    perform public.identity_audit(p_actor, 'ingest_key.revoke', 'ingest_key', p_key_id::text, null, null,
                                  p_tenant_id);
end;
$$;

-- ── Privileges ───────────────────────────────────────────────────────────────

do $$
declare
    fn text;
begin
    foreach fn in array array[
        'identity_create_organization(text, text, jsonb, jsonb, text[], uuid, uuid)',
        'identity_update_organization(uuid, text, text, uuid)',
        'identity_set_organization_features(uuid, jsonb, uuid)',
        'identity_create_ingest_key(uuid, text, text, text, uuid)',
        'identity_revoke_ingest_key(uuid, uuid, uuid)'
    ] loop
        execute format('revoke execute on function public.%s from public, anon, authenticated', fn);
        execute format('grant execute on function public.%s to service_role', fn);
    end loop;
end;
$$;
