-- LAST WAR 27: database migration for session 2025-26 and student groups.
-- Run once in Supabase SQL Editor. Existing 2024–25 records remain valid.
alter table public.registrations
  alter column session set default '2025-26';

alter table public.registrations
  add column if not exists group_name text not null default 'Science';

alter table public.registrations
  drop constraint if exists registrations_group_name_check;

alter table public.registrations
  add constraint registrations_group_name_check
  check (group_name in ('Science','Humanities','Business Studies'));

alter table public.registrations
  drop constraint if exists registrations_session_check;

alter table public.registrations
  add constraint registrations_session_check
  check (session in ('2024–25','2025-26'));

drop policy if exists "Public can submit pending registration" on public.registrations;
create policy "Public can submit pending registration"
on public.registrations for insert to anon, authenticated
with check (
  status = 'pending' and qr_token is null and checked_in_at is null
  and verified_by is null and verified_at is null
  and fee_amount = 500 and session in ('2024–25','2025-26')
  and group_name in ('Science','Humanities','Business Studies')
);
