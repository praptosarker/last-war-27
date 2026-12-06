-- Add T-shirt size to existing registrations.
alter table public.registrations
  add column if not exists t_shirt_size text;

do $$
begin
  if not exists (
    select 1 from pg_constraint
    where conname = 'registrations_t_shirt_size_check'
      and conrelid = 'public.registrations'::regclass
  ) then
    alter table public.registrations
      add constraint registrations_t_shirt_size_check
      check (t_shirt_size is null or t_shirt_size in ('XS','S','M','L','XL','XXL','XXXL'));
  end if;
end $$;
