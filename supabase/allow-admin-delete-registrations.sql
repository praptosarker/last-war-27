-- Allow only authenticated LAST WAR 27 admins to permanently delete registrations.
-- Run this in the Supabase SQL Editor.
drop policy if exists "Admins can delete registrations" on public.registrations;
create policy "Admins can delete registrations"
on public.registrations
for delete
to authenticated
using (public.is_lastwar_admin());

grant delete on table public.registrations to authenticated;
