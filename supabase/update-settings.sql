-- run ONLY if you already ran schema.sql earlier

-- let users delete their own account (admins must be demoted first)
create or replace function public.delete_my_account() returns void language plpgsql security definer set search_path = public, auth as $$
declare v_role text;
begin
  select role into v_role from public.profiles where id = auth.uid();
  if v_role is null then raise exception 'Not signed in'; end if;
  if v_role = 'admin' then raise exception 'Admins cannot delete their account'; end if;
  delete from auth.users where id = auth.uid();
end $$;
revoke all on function public.delete_my_account() from public, anon;
grant execute on function public.delete_my_account() to authenticated;
