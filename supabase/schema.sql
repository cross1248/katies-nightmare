-- sleep late. chat : run this whole file once in Supabase -> SQL Editor
create table public.profiles(
  id uuid primary key references auth.users(id) on delete cascade,
  username text not null unique check (username ~ '^[a-z0-9_]{3,20}$'),
  display_name text not null check (char_length(display_name) between 1 and 32),
  bio text not null default '' check (char_length(bio) <= 160),
  avatar_url text check (avatar_url is null or avatar_url ~ '^https://'),
  role text not null default 'user' check (role in ('user','mod','admin')),
  banned boolean not null default false,
  ban_reason text,
  muted_until timestamptz,
  created_at timestamptz not null default now()
);
create table public.messages(
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  content text not null default '',
  files jsonb not null default '[]',
  pinned boolean not null default false,
  deleted boolean not null default false,
  created_at timestamptz not null default now()
);
create index on public.messages(created_at desc);
create table public.settings(
  id int primary key default 1 check (id = 1),
  locked boolean not null default false,
  slow_mode_seconds int not null default 0 check (slow_mode_seconds between 0 and 3600)
);
insert into public.settings default values;
create table public.reports(
  id bigint generated always as identity primary key,
  message_id bigint not null references public.messages(id) on delete cascade,
  reporter_id uuid not null references public.profiles(id) on delete cascade,
  reason text not null default '' check (char_length(reason) <= 200),
  status text not null default 'open' check (status in ('open','resolved','dismissed')),
  resolved_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  unique(message_id, reporter_id)
);
create table public.mod_log(
  id bigint generated always as identity primary key,
  mod_id uuid references public.profiles(id) on delete set null,
  action text not null,
  target_user uuid,
  target_message bigint,
  details text,
  created_at timestamptz not null default now()
);
create table public.warnings(
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  mod_id uuid references public.profiles(id) on delete set null,
  reason text not null,
  created_at timestamptz not null default now()
);

-- create a profile automatically when someone signs up
create function public.handle_new_user() returns trigger language plpgsql security definer set search_path = public as $$
declare
  u text := lower(coalesce(new.raw_user_meta_data->>'username',''));
  d text := left(coalesce(nullif(btrim(new.raw_user_meta_data->>'display_name'),''), u), 32);
begin
  insert into public.profiles(id, username, display_name) values (new.id, u, d);
  return new;
end $$;
create trigger on_auth_user_created after insert on auth.users
  for each row execute function public.handle_new_user();

-- helpers
create function public.is_mod() returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select role in ('mod','admin') and not banned from public.profiles where id = auth.uid()), false) $$;
create function public.is_active() returns boolean language sql stable security definer set search_path = public as $$
  select coalesce((select not banned from public.profiles where id = auth.uid()), false) $$;
create function public._log(a text, tu uuid, tm bigint, d text) returns void language sql security definer set search_path = public as $$
  insert into public.mod_log(mod_id, action, target_user, target_message, details) values (auth.uid(), a, tu, tm, d) $$;
create function public._can_moderate(target uuid) returns boolean language plpgsql stable security definer set search_path = public as $$
declare v_me public.profiles; v_t public.profiles;
begin
  select * into v_me from public.profiles where id = auth.uid();
  select * into v_t from public.profiles where id = target;
  if v_me.id is null or v_me.banned or v_me.role not in ('mod','admin') or v_t.id is null or v_t.id = v_me.id then return false; end if;
  if v_t.role = 'user' then return true; end if;
  if v_t.role = 'mod' and v_me.role = 'admin' then return true; end if;
  return false;
end $$;

-- row level security: everything is read-only from the browser; writes go through functions
alter table public.profiles enable row level security;
alter table public.messages enable row level security;
alter table public.settings enable row level security;
alter table public.reports enable row level security;
alter table public.mod_log enable row level security;
alter table public.warnings enable row level security;
create policy "profiles read" on public.profiles for select to authenticated using (true);
create policy "profiles update own" on public.profiles for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy "messages read" on public.messages for select to authenticated using (public.is_active());
create policy "settings read" on public.settings for select to authenticated using (true);
create policy "reports read" on public.reports for select to authenticated using (public.is_mod());
create policy "log read" on public.mod_log for select to authenticated using (public.is_mod());
create policy "warnings read" on public.warnings for select to authenticated using (user_id = auth.uid() or public.is_mod());

revoke all on all tables in schema public from anon, authenticated;
grant select on public.profiles, public.messages, public.settings, public.reports, public.mod_log, public.warnings to authenticated;
grant update (display_name, bio, avatar_url) on public.profiles to authenticated;

-- public function: is a username free?
create function public.username_available(p_username text) returns boolean language sql stable security definer set search_path = public as $$
  select not exists (select 1 from public.profiles where username = lower(p_username)) $$;

-- send a message
create function public.send_message(p_content text, p_files jsonb default '[]') returns bigint language plpgsql security definer set search_path = public as $$
declare
  v_p public.profiles; v_s public.settings; v_last timestamptz; v_files jsonb; v_id bigint;
  v_content text := btrim(coalesce(p_content,''));
  v_wait numeric;
begin
  select * into v_p from public.profiles where id = auth.uid();
  if v_p.id is null then raise exception 'Not signed in'; end if;
  if v_p.banned then raise exception 'You are banned'; end if;
  if v_p.muted_until is not null and v_p.muted_until > now() then
    raise exception 'You are muted until %', to_char(v_p.muted_until at time zone 'utc', 'YYYY-MM-DD HH24:MI "UTC"');
  end if;
  select * into v_s from public.settings where id = 1;
  if v_p.role = 'user' then
    if v_s.locked then raise exception 'Chat is locked by moderators'; end if;
    select max(created_at) into v_last from public.messages where user_id = v_p.id;
    if v_last is not null then
      v_wait := extract(epoch from (v_last + make_interval(secs => greatest(v_s.slow_mode_seconds, 1)) - now()));
      if v_wait > 0 then raise exception 'Slow down: wait % s', ceil(v_wait); end if;
    end if;
  end if;
  if char_length(v_content) > 2000 then raise exception 'Message too long (max 2000)'; end if;
  p_files := coalesce(p_files, '[]'::jsonb);
  if jsonb_typeof(p_files) <> 'array' or jsonb_array_length(p_files) > 10 then raise exception 'Bad attachments'; end if;
  select coalesce(jsonb_agg(jsonb_build_object(
      'name', left(coalesce(f->>'name','file'),120),
      'type', left(coalesce(f->>'type',''),100),
      'size', case when f->>'size' ~ '^\d{1,10}$' then (f->>'size')::bigint else 0 end,
      'url',  f->>'url')), '[]'::jsonb)
    into v_files
    from jsonb_array_elements(p_files) f
    where (f->>'url') like 'https://%/storage/v1/object/public/uploads/' || v_p.id::text || '/%';
  if v_content = '' and jsonb_array_length(v_files) = 0 then raise exception 'Empty message'; end if;
  insert into public.messages(user_id, content, files) values (v_p.id, v_content, v_files) returning id into v_id;
  return v_id;
end $$;

create function public.report_message(p_id bigint, p_reason text) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_active() then raise exception 'Not allowed'; end if;
  insert into public.reports(message_id, reporter_id, reason) values (p_id, auth.uid(), left(coalesce(p_reason,''),200))
    on conflict (message_id, reporter_id) do nothing;
end $$;

create function public.delete_message(p_id bigint, p_reason text default '') returns void language plpgsql security definer set search_path = public as $$
declare m public.messages;
begin
  select * into m from public.messages where id = p_id;
  if m.id is null then raise exception 'Message not found'; end if;
  if m.user_id <> auth.uid() and not public._can_moderate(m.user_id) then raise exception 'Not allowed'; end if;
  if not public.is_active() then raise exception 'Not allowed'; end if;
  update public.messages set deleted = true, content = '', files = '[]', pinned = false where id = p_id;
  if m.user_id <> auth.uid() then
    perform public._log('delete_message', m.user_id, p_id, left('reason: ' || coalesce(p_reason,'') || ' | content: ' || m.content, 600));
  end if;
end $$;

create function public.pin_message(p_id bigint, p_pinned boolean) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_mod() then raise exception 'Moderators only'; end if;
  update public.messages set pinned = p_pinned where id = p_id and not deleted;
  perform public._log(case when p_pinned then 'pin_message' else 'unpin_message' end, null, p_id, null);
end $$;

create function public.mute_user(p_user uuid, p_minutes int, p_reason text default '') returns void language plpgsql security definer set search_path = public as $$
begin
  if not public._can_moderate(p_user) then raise exception 'Not allowed'; end if;
  update public.profiles set muted_until = case when p_minutes <= 0 then null else now() + make_interval(mins => least(p_minutes, 43200)) end where id = p_user;
  perform public._log(case when p_minutes <= 0 then 'unmute' else 'mute' end, p_user, null, 'minutes: ' || p_minutes || ' | ' || coalesce(p_reason,''));
end $$;

create function public.ban_user(p_user uuid, p_banned boolean, p_reason text default '') returns void language plpgsql security definer set search_path = public as $$
begin
  if not public._can_moderate(p_user) then raise exception 'Not allowed'; end if;
  update public.profiles set banned = p_banned, ban_reason = case when p_banned then left(p_reason,200) else null end where id = p_user;
  perform public._log(case when p_banned then 'ban' else 'unban' end, p_user, null, p_reason);
end $$;

create function public.warn_user(p_user uuid, p_reason text) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public._can_moderate(p_user) then raise exception 'Not allowed'; end if;
  insert into public.warnings(user_id, mod_id, reason) values (p_user, auth.uid(), left(p_reason,300));
  perform public._log('warn', p_user, null, p_reason);
end $$;

create function public.purge_user_messages(p_user uuid) returns int language plpgsql security definer set search_path = public as $$
declare n int;
begin
  if not public._can_moderate(p_user) then raise exception 'Not allowed'; end if;
  update public.messages set deleted = true, content = '', files = '[]', pinned = false where user_id = p_user and not deleted;
  get diagnostics n = row_count;
  perform public._log('purge_messages', p_user, null, n || ' messages');
  return n;
end $$;

create function public.set_chat(p_locked boolean, p_slow int) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_mod() then raise exception 'Moderators only'; end if;
  update public.settings set locked = p_locked, slow_mode_seconds = greatest(0, least(coalesce(p_slow,0), 3600)) where id = 1;
  perform public._log('chat_settings', null, null, 'locked=' || p_locked || ' slow=' || p_slow);
end $$;

create function public.clear_chat() returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_mod() then raise exception 'Moderators only'; end if;
  update public.messages set deleted = true, content = '', files = '[]', pinned = false where not deleted;
  perform public._log('clear_chat', null, null, null);
end $$;

create function public.set_role(p_user uuid, p_role text) returns void language plpgsql security definer set search_path = public as $$
declare v_me public.profiles; v_t public.profiles;
begin
  select * into v_me from public.profiles where id = auth.uid();
  select * into v_t from public.profiles where id = p_user;
  if v_me.role <> 'admin' or v_me.banned then raise exception 'Admins only'; end if;
  if v_t.id is null or v_t.id = v_me.id or v_t.role = 'admin' then raise exception 'Not allowed'; end if;
  if p_role not in ('user','mod') then raise exception 'Bad role'; end if;
  update public.profiles set role = p_role where id = p_user;
  perform public._log('set_role', p_user, null, p_role);
end $$;

create function public.resolve_report(p_id bigint, p_status text) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_mod() then raise exception 'Moderators only'; end if;
  if p_status not in ('resolved','dismissed') then raise exception 'Bad status'; end if;
  update public.reports set status = p_status, resolved_by = auth.uid() where id = p_id;
  perform public._log('report_' || p_status, null, null, 'report #' || p_id);
end $$;

-- lock down function access
revoke all on function public.handle_new_user(), public._log(text,uuid,bigint,text), public._can_moderate(uuid) from public, anon, authenticated;
revoke all on function public.is_mod(), public.is_active(), public.username_available(text),
  public.send_message(text,jsonb), public.report_message(bigint,text), public.delete_message(bigint,text),
  public.pin_message(bigint,boolean), public.mute_user(uuid,int,text), public.ban_user(uuid,boolean,text),
  public.warn_user(uuid,text), public.purge_user_messages(uuid), public.set_chat(boolean,int), public.clear_chat(),
  public.set_role(uuid,text), public.resolve_report(bigint,text) from public, anon;
grant execute on function public.is_mod(), public.is_active(),
  public.send_message(text,jsonb), public.report_message(bigint,text), public.delete_message(bigint,text),
  public.pin_message(bigint,boolean), public.mute_user(uuid,int,text), public.ban_user(uuid,boolean,text),
  public.warn_user(uuid,text), public.purge_user_messages(uuid), public.set_chat(boolean,int), public.clear_chat(),
  public.set_role(uuid,text), public.resolve_report(bigint,text) to authenticated;
grant execute on function public.username_available(text) to anon, authenticated;

-- file storage
insert into storage.buckets(id, name, public, file_size_limit) values ('uploads','uploads',true,10485760) on conflict (id) do nothing;
insert into storage.buckets(id, name, public, file_size_limit, allowed_mime_types)
  values ('avatars','avatars',true,2097152, array['image/jpeg','image/png','image/webp','image/gif']) on conflict (id) do nothing;
create policy "upload to own folder" on storage.objects for insert to authenticated
  with check (bucket_id in ('uploads','avatars') and (storage.foldername(name))[1] = auth.uid()::text and public.is_active());
create policy "delete own or mod" on storage.objects for delete to authenticated
  using (bucket_id in ('uploads','avatars') and ((storage.foldername(name))[1] = auth.uid()::text or public.is_mod()));

-- realtime
alter publication supabase_realtime add table public.messages, public.profiles, public.settings, public.warnings;
