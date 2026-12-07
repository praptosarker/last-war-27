-- LAST WAR 27: admin display names for readable activity history.
alter table public.admin_users
  add column if not exists display_name text;

create or replace function public.admin_set_display_name(p_display_name text)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_name text := nullif(trim(coalesce(p_display_name, '')), '');
begin
  if not public.is_lastwar_admin() then
    raise exception 'Admin access required';
  end if;
  if v_name is null or char_length(v_name) < 2 or char_length(v_name) > 80 then
    raise exception 'Display name must be between 2 and 80 characters';
  end if;
  update public.admin_users
    set display_name = v_name
    where user_id = auth.uid();
  if not found then
    raise exception 'Admin account not found';
  end if;
  return v_name;
end;
$$;

revoke all on function public.admin_set_display_name(text) from public;
grant execute on function public.admin_set_display_name(text) to authenticated;

create or replace function public.admin_list_display_names()
returns table(user_id uuid, display_name text)
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_lastwar_admin() then
    raise exception 'Admin access required';
  end if;
  return query
    select a.user_id, a.display_name
    from public.admin_users a
    where a.display_name is not null;
end;
$$;

revoke all on function public.admin_list_display_names() from public;
grant execute on function public.admin_list_display_names() to authenticated;
