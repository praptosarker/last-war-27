-- LAST WAR 27: secure student ticket lookup.
-- Run this once in Supabase SQL Editor after the main setup.sql.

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
begin
  if p_mobile is null or length(trim(p_mobile)) < 8 or length(trim(p_mobile)) > 20 then
    return jsonb_build_object('result','not_found');
  end if;

  select id, full_name, college_id, group_name, t_shirt_size, session, status, qr_token, gate_pass_number
    into r
  from public.registrations
  where id = p_registration_id
    and regexp_replace(coalesce(mobile,''), '[^0-9]', '', 'g')
        = regexp_replace(p_mobile, '[^0-9]', '', 'g')
  limit 1;

  if not found then
    return jsonb_build_object('result','not_found');
  end if;

  if r.status = 'pending' then
    return jsonb_build_object('result','pending');
  end if;

  if r.status = 'rejected' then
    return jsonb_build_object('result','rejected');
  end if;

  if r.status = 'approved' and r.qr_token is not null then
    return jsonb_build_object(
      'result','approved',
      'registration_id',r.id,
      'full_name',r.full_name,
      'college_id',r.college_id,
      'group_name',r.group_name,
      't_shirt_size',r.t_shirt_size,
      'gate_pass_number',r.gate_pass_number,
      'session',r.session,
      'qr_token',r.qr_token
    );
  end if;

  return jsonb_build_object('result','not_found');
end;
$$;

revoke all on function public.student_get_ticket(uuid, text) from public;
grant execute on function public.student_get_ticket(uuid, text) to anon, authenticated;
