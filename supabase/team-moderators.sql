-- LAST WAR 27: secure moderator roles (maximum four moderators).
-- Run after setup.sql, admin-display-names.sql and upgrade-seven-features.sql.

alter table public.admin_users
  add column if not exists display_name text;

alter table public.admin_users
  add column if not exists role text not null default 'admin';

alter table public.admin_users
  drop constraint if exists admin_users_role_check;
alter table public.admin_users
  add constraint admin_users_role_check
  check (role in ('admin','moderator','revoked'));

-- Existing staff remain admins by default. A moderator is staff for registration
-- operations, but is not an administrator for team or announcement management.
create or replace function public.is_lastwar_admin()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.admin_users
    where user_id = auth.uid() and role = 'admin'
  );
$$;

create or replace function public.is_lastwar_staff()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select exists (
    select 1 from public.admin_users
    where user_id = auth.uid() and role in ('admin','moderator')
  );
$$;

revoke all on function public.is_lastwar_admin() from public;
revoke all on function public.is_lastwar_staff() from public;
grant execute on function public.is_lastwar_admin() to authenticated;
grant execute on function public.is_lastwar_staff() to authenticated;

-- Staff can review/update registrations. Only admins can permanently delete.
drop policy if exists "Admins can view registrations" on public.registrations;
create policy "Staff can view registrations"
  on public.registrations for select to authenticated
  using (public.is_lastwar_staff());

drop policy if exists "Admins can update registrations" on public.registrations;
create policy "Staff can update registrations"
  on public.registrations for update to authenticated
  using (public.is_lastwar_staff())
  with check (public.is_lastwar_staff());

drop policy if exists "Admins can delete registrations" on public.registrations;
create policy "Admins can delete registrations"
  on public.registrations for delete to authenticated
  using (public.is_lastwar_admin());

-- Staff can see the activity history; display names are returned by a guarded RPC.
drop policy if exists "Admins can view activity log" on public.admin_activity_log;
drop policy if exists "Staff can view activity log" on public.admin_activity_log;
create policy "Staff can view activity log"
  on public.admin_activity_log for select to authenticated
  using (public.is_lastwar_staff());

create or replace function public.admin_set_display_name(p_display_name text)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_name text := nullif(trim(coalesce(p_display_name, '')), '');
begin
  if not public.is_lastwar_staff() then
    raise exception 'Staff access required';
  end if;
  if v_name is null or char_length(v_name) < 2 or char_length(v_name) > 80 then
    raise exception 'Display name must be between 2 and 80 characters';
  end if;
  update public.admin_users set display_name = v_name where user_id = auth.uid();
  if not found then raise exception 'Staff account not found'; end if;
  return v_name;
end;
$$;
revoke all on function public.admin_set_display_name(text) from public;
grant execute on function public.admin_set_display_name(text) to authenticated;

-- Includes retained names for removed moderators so older activity stays readable.
create or replace function public.admin_list_display_names()
returns table(user_id uuid, display_name text)
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_lastwar_staff() then raise exception 'Staff access required'; end if;
  return query
    select a.user_id, a.display_name
    from public.admin_users a
    where a.display_name is not null;
end;
$$;
revoke all on function public.admin_list_display_names() from public;
grant execute on function public.admin_list_display_names() to authenticated;

-- Admin-only team directory.
create or replace function public.admin_list_team_members()
returns table(user_id uuid, email text, display_name text, role text)
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_lastwar_admin() then raise exception 'Admin access required'; end if;
  return query
    select a.user_id, u.email::text, a.display_name, a.role
    from public.admin_users a
    join auth.users u on u.id = a.user_id
    where a.role in ('admin','moderator')
    order by case when a.role = 'admin' then 0 else 1 end, a.created_at;
end;
$$;
revoke all on function public.admin_list_team_members() from public;
grant execute on function public.admin_list_team_members() to authenticated;

-- Add an existing Supabase Auth account as a moderator by email.
create or replace function public.admin_add_moderator(p_email text, p_display_name text)
returns text
language plpgsql
security definer
set search_path = public
as $$
declare
  v_user_id uuid;
  v_name text := nullif(trim(coalesce(p_display_name,'')), '');
  v_email text := lower(trim(coalesce(p_email,'')));
  v_existing_role text;
  v_count integer;
begin
  if not public.is_lastwar_admin() then raise exception 'Admin access required'; end if;
  if v_email = '' or position('@' in v_email) < 2 then raise exception 'Enter a valid moderator email'; end if;
  if v_name is null or char_length(v_name) < 2 or char_length(v_name) > 80 then
    raise exception 'Moderator name must be between 2 and 80 characters';
  end if;

  select id into v_user_id from auth.users where lower(email) = v_email limit 1;
  if v_user_id is null then
    raise exception 'No Supabase Auth account found for this email. Create the account in Supabase Authentication first.';
  end if;

  select role into v_existing_role from public.admin_users where user_id = v_user_id;
  if v_existing_role = 'admin' then raise exception 'This account is already an administrator'; end if;

  select count(*) into v_count from public.admin_users where role = 'moderator' and user_id <> v_user_id;
  if v_count >= 4 then raise exception 'You can assign a maximum of 4 moderators'; end if;

  insert into public.admin_users(user_id, display_name, role)
  values (v_user_id, v_name, 'moderator')
  on conflict (user_id) do update set display_name = excluded.display_name, role = 'moderator';

  return v_name || ' added as moderator';
end;
$$;
revoke all on function public.admin_add_moderator(text, text) from public;
grant execute on function public.admin_add_moderator(text, text) to authenticated;

-- Revoke moderator access without deleting the account/name, preserving history.
create or replace function public.admin_remove_moderator(p_user_id uuid)
returns text
language plpgsql
security definer
set search_path = public
as $$
begin
  if not public.is_lastwar_admin() then raise exception 'Admin access required'; end if;
  update public.admin_users set role = 'revoked'
  where user_id = p_user_id and role = 'moderator';
  if not found then raise exception 'Moderator account not found'; end if;
  return 'Moderator access removed';
end;
$$;
revoke all on function public.admin_remove_moderator(uuid) from public;
grant execute on function public.admin_remove_moderator(uuid) to authenticated;

-- Entrance check-in is available to moderators and admins.
create or replace function public.admin_check_in(p_qr_token uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare r public.registrations%rowtype;
begin
  if not public.is_lastwar_staff() then raise exception 'Staff access required'; end if;

  select * into r from public.registrations where qr_token = p_qr_token for update;
  if not found then return jsonb_build_object('result','invalid'); end if;
  if r.status <> 'approved' then return jsonb_build_object('result','not_approved'); end if;
  if r.checked_in_at is not null then
    return jsonb_build_object('result','already_used','name',r.full_name,
      'college_id',r.college_id,'checked_in_at',r.checked_in_at);
  end if;

  update public.registrations set checked_in_at = now() where id = r.id;
  insert into public.admin_activity_log(actor_id, action, registration_id, details)
  values (auth.uid(), 'student_checked_in', r.id,
    jsonb_build_object('full_name',r.full_name,'roll_no',r.college_id,
      'gate_pass_number',r.gate_pass_number));
  return jsonb_build_object('result','checked_in','name',r.full_name,
    'college_id',r.college_id,'checked_in_at',now());
end;
$$;
revoke all on function public.admin_check_in(uuid) from public;
grant execute on function public.admin_check_in(uuid) to authenticated;
