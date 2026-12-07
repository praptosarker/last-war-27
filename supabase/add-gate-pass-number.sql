-- LAST WAR 27: sequential, permanent gate pass numbers.
-- Run once in the Supabase SQL Editor after the existing setup migrations.

create sequence if not exists public.lastwar_gate_pass_seq
  as bigint
  start with 1
  increment by 1
  no minvalue
  no maxvalue
  no cycle;

alter table public.registrations
  add column if not exists gate_pass_number bigint;

alter table public.registrations
  drop constraint if exists registrations_gate_pass_number_positive;

alter table public.registrations
  add constraint registrations_gate_pass_number_positive
  check (gate_pass_number is null or gate_pass_number > 0);

create unique index if not exists registrations_gate_pass_number_unique
  on public.registrations (gate_pass_number)
  where gate_pass_number is not null;

-- Give already-approved registrations the first numbers in approval order.
with numbered as (
  select id,
         row_number() over (
           order by coalesce(verified_at, created_at), created_at, id
         )::bigint as pass_no
  from public.registrations
  where status = 'approved'
    and gate_pass_number is null
)
update public.registrations r
set gate_pass_number = numbered.pass_no
from numbered
where r.id = numbered.id;

-- Continue after the largest number already issued. If none exist, nextval returns 1.
select setval(
  'public.lastwar_gate_pass_seq',
  coalesce((select max(gate_pass_number) from public.registrations), 1),
  exists (select 1 from public.registrations where gate_pass_number is not null)
);

create or replace function public.assign_ticket_on_approval()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if old.status <> 'approved' and new.status = 'approved' then
    if new.gate_pass_number is null then
      new.gate_pass_number := nextval('public.lastwar_gate_pass_seq');
    end if;
    if new.qr_token is null then
      new.qr_token := gen_random_uuid();
    end if;
    new.verified_by := auth.uid();
    new.verified_at := now();
  end if;

  -- Keep the issued gate pass number and QR token when a ticket is rejected.
  -- Re-approval therefore restores the same pass instead of issuing a new number.
  if new.status = 'rejected' and old.status <> 'rejected' then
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

comment on column public.registrations.gate_pass_number is
  'Permanent sequential gate pass number, assigned on first approval and never reused.';
