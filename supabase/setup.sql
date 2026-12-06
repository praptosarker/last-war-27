-- LAST WAR 27: run this entire file in Supabase SQL Editor.
create extension if not exists pgcrypto;

create table if not exists public.admin_users (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);
alter table public.admin_users enable row level security;

create or replace function public.is_lastwar_admin()
returns boolean language sql stable security definer
set search_path = public
as $$
  select exists (select 1 from public.admin_users where user_id = auth.uid());
$$;

create table if not exists public.registrations (
  id uuid primary key default gen_random_uuid(),
  full_name text not null check (char_length(trim(full_name)) between 2 and 120),
  college_id text not null check (char_length(trim(college_id)) between 1 and 60),
  mobile text not null,
  bkash_sender text not null,
  transaction_id text not null,
  session text not null default '2025-26' check (session in ('2024–25','2025-26')),
  group_name text not null default 'Science' check (group_name in ('Science','Humanities','Business Studies')),
  fee_amount integer not null default 500 check (fee_amount = 500),
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  receipt_path text,
  qr_token uuid unique,
  checked_in_at timestamptz,
  verified_by uuid references auth.users(id),
  verified_at timestamptz,
  created_at timestamptz not null default now()
);

create unique index if not exists registrations_transaction_id_unique
on public.registrations (upper(trim(transaction_id)));

alter table public.registrations enable row level security;

drop policy if exists "Public can submit pending registration" on public.registrations;
create policy "Public can submit pending registration"
on public.registrations for insert to anon, authenticated
with check (
  status = 'pending' and qr_token is null and checked_in_at is null
  and verified_by is null and verified_at is null
  and fee_amount = 500 and session in ('2024–25','2025-26') and group_name in ('Science','Humanities','Business Studies')
);

drop policy if exists "Admins can view registrations" on public.registrations;
create policy "Admins can view registrations"
on public.registrations for select to authenticated
using (public.is_lastwar_admin());

drop policy if exists "Admins can update registrations" on public.registrations;
create policy "Admins can update registrations"
on public.registrations for update to authenticated
using (public.is_lastwar_admin())
with check (public.is_lastwar_admin());

drop policy if exists "Admins can read own admin record" on public.admin_users;
create policy "Admins can read own admin record"
on public.admin_users for select to authenticated
using (user_id = auth.uid());

create or replace function public.assign_ticket_on_approval()
returns trigger language plpgsql security definer
set search_path = public
as $$
begin
  if old.status <> 'approved' and new.status = 'approved' then
    new.qr_token := gen_random_uuid();
    new.verified_by := auth.uid();
    new.verified_at := now();
  end if;
  if new.status = 'rejected' and old.status <> 'rejected' then
    new.qr_token := null;
    new.verified_by := auth.uid();
    new.verified_at := now();
  end if;
  return new;
end;
$$;

drop trigger if exists registrations_ticket_approval on public.registrations;
create trigger registrations_ticket_approval
before update of status on public.registrations
for each row execute function public.assign_ticket_on_approval();

create or replace function public.admin_check_in(p_qr_token uuid)
returns jsonb language plpgsql security definer
set search_path = public
as $$
declare r public.registrations%rowtype;
begin
  if not public.is_lastwar_admin() then
    raise exception 'Admin access required';
  end if;
  select * into r from public.registrations where qr_token = p_qr_token for update;
  if not found then return jsonb_build_object('result','invalid'); end if;
  if r.status <> 'approved' then return jsonb_build_object('result','not_approved'); end if;
  if r.checked_in_at is not null then
    return jsonb_build_object('result','already_used','name',r.full_name,'college_id',r.college_id,'checked_in_at',r.checked_in_at);
  end if;
  update public.registrations set checked_in_at = now() where id = r.id;
  return jsonb_build_object('result','checked_in','name',r.full_name,'college_id',r.college_id);
end;
$$;
grant execute on function public.admin_check_in(uuid) to authenticated;

-- Private receipt bucket, max 5 MB. Files are stored under <registration-uuid>/<filename>.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('payment-receipts','payment-receipts',false,5242880,array['image/jpeg','image/png','image/webp','application/pdf'])
on conflict (id) do update set public=false, file_size_limit=5242880,
allowed_mime_types=array['image/jpeg','image/png','image/webp','application/pdf'];

drop policy if exists "Submit receipt for own registration id" on storage.objects;
create policy "Submit receipt for own registration id"
on storage.objects for insert to anon, authenticated
with check (
  bucket_id = 'payment-receipts'
  and exists (
    select 1 from public.registrations r
    where r.id::text = (storage.foldername(name))[1]
  )
);

drop policy if exists "Admins can view payment receipts" on storage.objects;
create policy "Admins can view payment receipts"
on storage.objects for select to authenticated
using (bucket_id = 'payment-receipts' and public.is_lastwar_admin());

-- No public select, update or delete policy is created for registrations.


-- Explicit API grants; row-level security above remains the access boundary.
grant insert on table public.registrations to anon, authenticated;
grant select, update on table public.registrations to authenticated;
grant select on table public.admin_users to authenticated;
