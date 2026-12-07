-- LAST WAR 27: separate bKash, Nagad and Cash payment methods.
-- Safe to run whether the earlier cash-only migration has already been applied.

alter table public.registrations
  add column if not exists payment_method text not null default 'online';

alter table public.registrations
  alter column bkash_sender drop not null,
  alter column transaction_id drop not null;

-- Preserve records created with the earlier combined online option.
update public.registrations
set payment_method = 'bkash'
where payment_method = 'online';

alter table public.registrations
  drop constraint if exists registrations_payment_method_check,
  drop constraint if exists registrations_payment_details_check;

alter table public.registrations
  add constraint registrations_payment_method_check
    check (payment_method in ('bkash', 'nagad', 'cash')),
  add constraint registrations_payment_details_check
    check (
      (payment_method = 'cash' and bkash_sender is null and transaction_id is null)
      or
      (payment_method in ('bkash', 'nagad')
        and bkash_sender ~ '^[0-9]{11}$'
        and transaction_id ~ '^[A-Za-z0-9]{8,12}$')
    );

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
  and fee_amount = 1500
  and session = '2025-26'
  and group_name in ('Science', 'Humanities', 'Business Studies')
  and t_shirt_size in ('M', 'L', 'XL', 'XXL')
  and (
    (payment_method = 'cash' and bkash_sender is null and transaction_id is null)
    or
    (payment_method in ('bkash', 'nagad')
      and bkash_sender ~ '^[0-9]{11}$'
      and transaction_id ~ '^[A-Za-z0-9]{8,12}$')
  )
);

grant insert on table public.registrations to anon, authenticated;
