-- Suspend or reactivate one member of an organisation (multi-tenancy I2).
--
-- Per organisation: the login itself (user_profiles.is_active) is untouched,
-- so someone suspended here keeps working in their other organisations.
-- Safe to re-run. Needs 006.

create or replace function public.identity_set_member_status(
    p_tenant_id uuid, p_user_id uuid, p_status text, p_actor uuid default null
)
returns text
language plpgsql
set search_path = ''
as $$
declare
    v_before text;
begin
    if p_status is null or p_status not in ('active', 'suspended') then
        raise exception using errcode = '22023', message = 'status must be active or suspended';
    end if;
    perform public.identity_require_org(p_tenant_id);
    perform public.identity_require_member(p_tenant_id, p_user_id);

    select m.status into v_before
      from public.organization_members m
     where m.tenant_id = p_tenant_id and m.user_id = p_user_id
       for update;

    if v_before is distinct from p_status then
        update public.organization_members m set status = p_status
         where m.tenant_id = p_tenant_id and m.user_id = p_user_id;
        perform public.identity_audit(p_actor, 'member.status', 'user', p_user_id::text,
                                      jsonb_build_object('status', v_before),
                                      jsonb_build_object('status', p_status), p_tenant_id);
    end if;
    return p_status;
end;
$$;

revoke execute on function public.identity_set_member_status(uuid, uuid, text, uuid)
    from public, anon, authenticated;
grant execute on function public.identity_set_member_status(uuid, uuid, text, uuid) to service_role;
