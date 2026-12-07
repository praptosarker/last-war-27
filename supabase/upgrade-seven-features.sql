-- LAST WAR 27: seven-feature upgrade (dashboard data, exports, filters,
-- audit history, student tracking, announcements, and security hardening).
-- Run once in the Supabase SQL Editor after the existing migrations.

-- 1) Admin audit trail. Registration details remain in JSON after deletion.
create table if not exists public.admin_activity_log (
  id bigint generated always as identity primary key,
  actor_id uuid references auth.users(id) on delete set null,
  action text not null,
  registration_id uuid references public.registrations(id) on delete set null,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists admin_activity_log_created_at_idx
  on public.admin_activity_log (created_at desc);
alter table public.admin_activity_log enable row level security;
revoke all on public.admin_activity_log from anon, authenticated;
grant select on public.admin_activity_log to authenticated;
drop policy if exists "Admins can view activity log" on public.admin_activity_log;
create policy "Admins can view activity log"
  on public.admin_activity_log for select to authenticated
  using (public.is_lastwar_admin());

-- 2) Announcements: public can read active notices; admins manage all notices.
create table if not exists public.announcements (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(trim(title)) between 3 and 120),
  body text not null check (char_length(trim(body)) between 3 and 2000),
  is_active boolean not null default true,
  created_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists announcements_active_created_idx
  on public.announcements (is_active, created_at desc);
alter table public.announcements enable row level security;
revoke all on public.announcements from anon, authenticated;
grant select on public.announcements to anon, authenticated;
grant insert, update, delete on public.announcements to authenticated;
drop policy if exists "Anyone can read active announcements" on public.announcements;
create policy "Anyone can read active announcements"
  on public.announcements for select to anon, authenticated
  using (is_active = true);
drop policy if exists "Admins can manage announcements" on public.announcements;
create policy "Admins can manage announcements"
  on public.announcements for all to authenticated
  using (public.is_lastwar_admin())
  with check (public.is_lastwar_admin());

-- 3) Efficient normalized roll lookup and race-safe duplicate-roll prevention.
create index if not exists registrations_normalized_roll_idx
  on public.registrations (lower(trim(college_id)));
create or replace function public.prevent_duplicate_registration_roll()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  perform pg_advisory_xact_lock(hashtextextended(lower(trim(new.college_id)), 0));
  if exists (
    select 1 from public.registrations r
    where lower(trim(r.college_id)) = lower(trim(new.college_id))
  ) then
    raise exception 'A registration already exists for this Roll No. If you have already registered, contact the organisers.';
  end if;
  return new;
end;
$$;
drop trigger if exists registrations_prevent_duplicate_roll on public.registrations;
create trigger registrations_prevent_duplicate_roll
before insert on public.registrations
for each row execute function public.prevent_duplicate_registration_roll();

-- 4) Automatically record admin approvals, rejections and deletions.
create or replace function public.log_registration_admin_activity()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if tg_op = 'DELETE' then
    insert into public.admin_activity_log(actor_id, action, registration_id, details)
    values (
      auth.uid(), 'registration_deleted', null,
      jsonb_build_object('registration_id', old.id, 'full_name', old.full_name,
        'roll_no', old.college_id, 'payment_method', old.payment_method,
        'status', old.status, 'gate_pass_number', old.gate_pass_number)
    );
    return old;
  end if;

  if old.status is distinct from new.status then
    insert into public.admin_activity_log(actor_id, action, registration_id, details)
    values (
      auth.uid(),
      case new.status
        when 'approved' then 'registration_approved'
        when 'rejected' then 'registration_rejected'
        else 'registration_status_changed'
      end,
      new.id,
      jsonb_build_object('full_name', new.full_name, 'roll_no', new.college_id,
        'payment_method', new.payment_method, 'old_status', old.status,
        'new_status', new.status, 'gate_pass_number', new.gate_pass_number)
    );
  end if;
  return new;
end;
$$;
drop trigger if exists registrations_admin_activity on public.registrations;
create trigger registrations_admin_activity
after update of status or delete on public.registrations
for each row execute function public.log_registration_admin_activity();

-- 5) Rate-limit student ticket/status lookups to 10 attempts per registration
-- reference in a rolling 15-minute window. The table is inaccessible to clients.
create table if not exists public.student_lookup_limits (
  registration_id uuid primary key,
  attempts integer not null default 0,
  window_started_at timestamptz not null default now()
);
alter table public.student_lookup_limits enable row level security;
revoke all on public.student_lookup_limits from anon, authenticated;

create or replace function public.student_get_ticket(
  p_registration_id uuid,
  p_mobile text
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  r record;
  v_attempts integer;
  v_mobile text;
begin
  v_mobile := regexp_replace(coalesce(p_mobile,''), '[^0-9]', '', 'g');
  if p_registration_id is null or length(v_mobile) < 8 or length(v_mobile) > 20 then
    return jsonb_build_object('result','not_found');
  end if;

  insert into public.student_lookup_limits(registration_id, attempts, window_started_at)
  values (p_registration_id, 1, now())
  on conflict (registration_id) do update
    set attempts = case
          when public.student_lookup_limits.window_started_at < now() - interval '15 minutes' then 1
          else public.student_lookup_limits.attempts + 1
        end,
        window_started_at = case
          when public.student_lookup_limits.window_started_at < now() - interval '15 minutes' then now()
          else public.student_lookup_limits.window_started_at
        end
  returning attempts into v_attempts;

  if v_attempts > 10 then
    return jsonb_build_object('result','too_many_attempts',
      'message','Too many attempts. Please wait 15 minutes and try again.');
  end if;

  select id, full_name, college_id, group_name, t_shirt_size, session,
         status, qr_token, gate_pass_number
    into r
  from public.registrations
  where id = p_registration_id
    and regexp_replace(coalesce(mobile,''), '[^0-9]', '', 'g') = v_mobile
  limit 1;

  if not found then
    return jsonb_build_object('result','not_found');
  end if;

  if r.status = 'pending' then
    return jsonb_build_object('result','pending','full_name',r.full_name,
      'college_id',r.college_id,'group_name',r.group_name,'session',r.session);
  end if;
  if r.status = 'rejected' then
    return jsonb_build_object('result','rejected','full_name',r.full_name,
      'college_id',r.college_id,'group_name',r.group_name,'session',r.session);
  end if;
  if r.status = 'approved' and r.qr_token is not null then
    return jsonb_build_object(
      'result','approved','registration_id',r.id,'full_name',r.full_name,
      'college_id',r.college_id,'group_name',r.group_name,
      't_shirt_size',r.t_shirt_size,'gate_pass_number',r.gate_pass_number,
      'session',r.session,'qr_token',r.qr_token
    );
  end if;
  return jsonb_build_object('result','not_found');
end;
$$;
revoke all on function public.student_get_ticket(uuid, text) from public;
grant execute on function public.student_get_ticket(uuid, text) to anon, authenticated;

-- 6) Keep the check-in RPC admin-only and log every successful entrance scan.
create or replace function public.admin_check_in(p_qr_token uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  r public.registrations%rowtype;
begin
  if not public.is_lastwar_admin() then
    raise exception 'Admin access required';
  end if;

  select * into r
  from public.registrations
  where qr_token = p_qr_token
  for update;

  if not found then
    return jsonb_build_object('result','invalid');
  end if;
  if r.status <> 'approved' then
    return jsonb_build_object('result','not_approved');
  end if;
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

-- Backup note: use Supabase Dashboard > Database > Backups for provider-managed
-- backups (availability/retention depends on the Supabase plan). The admin CSV
-- export is a convenient operational copy, not a substitute for database backups.
