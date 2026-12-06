-- Add T-shirt size to existing registrations and allow only M, L, XL, XXL.
alter table public.registrations
  add column if not exists t_shirt_size text;

alter table public.registrations
  drop constraint if exists registrations_t_shirt_size_check;

alter table public.registrations
  add constraint registrations_t_shirt_size_check
  check (t_shirt_size is null or t_shirt_size in ('M','L','XL','XXL'));
