-- Every new organisation gets its own lookups (multi-tenancy step L1).
--
-- Complete isolation (decided 2026-12-10): no row is shared between
-- organisations, the services' lookups included. Each service owns its lists
-- and the function that copies AllSet's into an organisation:
--   * Broker Tools' seed_tenant_lookups (its migration 0015): lead stages,
--     statuses, next actions, sources and reminder types;
--   * the Consultation Agent's seed_tenant_feedback_topics (its db/013): the
--     visit feedback topics.
-- identity_create_organization, as 008 left it, now calls each of them for
-- the organisation it creates, in the same transaction: an organisation is
-- never without its lists. A function that is not there yet is skipped, so
-- this file applies before or after the services' own; each of those seeds
-- every organisation that exists when it is applied, and both are idempotent.
--
-- Safe to re-run. Needs 008. Re-run it after any re-run of 008, which would
-- bring back an identity_create_organization that seeds nothing.

-- ── Seeding an organisation's lists ──────────────────────────────────────────

create or replace function public.identity_seed_organization_lookups(p_tenant_id uuid)
returns void
language plpgsql
set search_path = ''
as $$
begin
    if to_regprocedure('public.seed_tenant_lookups(uuid)') is not null then
        perform public.seed_tenant_lookups(p_tenant_id);
    end if;
    if to_regprocedure('public.seed_tenant_feedback_topics(uuid)') is not null then
        perform public.seed_tenant_feedback_topics(p_tenant_id);
    end if;
end;
$$;

-- ── Creating an organisation ─────────────────────────────────────────────────

-- As 008, and then the new organisation's lists.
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
    perform public.identity_seed_organization_lookups(v_id);

    perform public.identity_audit(p_actor, 'organization.create', 'organization', p_slug, null,
                                  jsonb_build_object('name', btrim(p_name), 'features',
                                                     to_jsonb(coalesce(p_features, '{}'::text[]))),
                                  v_id);
    return v_id;
end;
$$;

-- ── Privileges ───────────────────────────────────────────────────────────────

revoke execute on function public.identity_seed_organization_lookups(uuid) from public, anon, authenticated;
grant execute on function public.identity_seed_organization_lookups(uuid) to service_role;
revoke execute on function public.identity_create_organization(text, text, jsonb, jsonb, text[], uuid, uuid)
    from public, anon, authenticated;
grant execute on function public.identity_create_organization(text, text, jsonb, jsonb, text[], uuid, uuid)
    to service_role;
