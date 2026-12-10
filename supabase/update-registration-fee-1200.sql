-- LAST WAR 27: update public registration fee from Tk 1,500 to Tk 1,200.
-- Preserve historical fee amounts on existing registrations.

alter table public.registrations
  alter column fee_amount set default 1200;

alter table public.registrations
  drop constraint if exists registrations_fee_amount_check;

alter table public.registrations
  add constraint registrations_fee_amount_check
  check (fee_amount in (500, 1200, 1500));

drop policy if exists "Public can submit pending registration" on public.registrations;

create policy "Public can submit pending registration"
on public.registrations
for insert
to anon, authenticated
with check (
  status = 'pending'
  and qr_token is null
  and checked_in_at is null
  and verified_by is null
  and verified_at is null
  and fee_amount = 1200
  and session = '2025-26'
  and group_name in ('Science', 'Humanities', 'Business Studies')
  and t_shirt_size in ('M', 'L', 'XL', 'XXL')
);

grant insert on table public.registrations to anon, authenticated;
