-- run ONLY if you already ran schema.sql earlier

-- ===== replies + direct messages =====
alter table public.messages add column if not exists reply_to bigint references public.messages(id) on delete set null;

drop function if exists public.send_message(text, jsonb);
create function public.send_message(p_content text, p_files jsonb default '[]', p_reply_to bigint default null) returns bigint language plpgsql security definer set search_path = public as $$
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
  if p_reply_to is not null and not exists (select 1 from public.messages where id = p_reply_to) then raise exception 'Original message not found'; end if;
  insert into public.messages(user_id, content, files, reply_to) values (v_p.id, v_content, v_files, p_reply_to) returning id into v_id;
  return v_id;
end $$;

create table public.direct_messages(
  id bigint generated always as identity primary key,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  content text not null default '',
  files jsonb not null default '[]',
  reply_to bigint references public.direct_messages(id) on delete set null,
  deleted boolean not null default false,
  read_at timestamptz,
  created_at timestamptz not null default now(),
  check (sender_id <> recipient_id)
);
create index on public.direct_messages(sender_id, id desc);
create index on public.direct_messages(recipient_id, id desc);
create table public.dm_blocks(
  blocker_id uuid not null references public.profiles(id) on delete cascade,
  blocked_id uuid not null references public.profiles(id) on delete cascade,
  primary key (blocker_id, blocked_id)
);
create table public.dm_reports(
  id bigint generated always as identity primary key,
  dm_id bigint references public.direct_messages(id) on delete set null,
  reporter_id uuid not null references public.profiles(id) on delete cascade,
  sender_id uuid not null references public.profiles(id) on delete cascade,
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  content text not null default '',
  reason text not null default '' check (char_length(reason) <= 200),
  status text not null default 'open' check (status in ('open','resolved','dismissed')),
  resolved_by uuid references public.profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  unique (dm_id, reporter_id)
);
alter table public.direct_messages enable row level security;
alter table public.dm_blocks enable row level security;
alter table public.dm_reports enable row level security;
create policy "dm read own" on public.direct_messages for select to authenticated
  using ((sender_id = auth.uid() or recipient_id = auth.uid()) and public.is_active());
create policy "dm blocks read own" on public.dm_blocks for select to authenticated using (blocker_id = auth.uid());
create policy "dm reports read mods" on public.dm_reports for select to authenticated using (public.is_mod());
revoke all on public.direct_messages, public.dm_blocks, public.dm_reports from anon, authenticated;
grant select on public.direct_messages, public.dm_blocks, public.dm_reports to authenticated;

create function public.send_dm(p_to uuid, p_content text, p_files jsonb default '[]', p_reply_to bigint default null) returns bigint language plpgsql security definer set search_path = public as $$
declare
  v_p public.profiles; v_r public.profiles; v_files jsonb; v_id bigint; v_last timestamptz;
  v_content text := btrim(coalesce(p_content,''));
begin
  select * into v_p from public.profiles where id = auth.uid();
  if v_p.id is null then raise exception 'Not signed in'; end if;
  if v_p.banned then raise exception 'You are banned'; end if;
  if v_p.muted_until is not null and v_p.muted_until > now() then raise exception 'You are muted'; end if;
  select * into v_r from public.profiles where id = p_to;
  if v_r.id is null or v_r.banned or v_r.id = v_p.id then raise exception 'You cannot message this user'; end if;
  if exists (select 1 from public.dm_blocks where blocker_id = p_to and blocked_id = v_p.id) then raise exception 'You cannot message this user'; end if;
  if exists (select 1 from public.dm_blocks where blocker_id = v_p.id and blocked_id = p_to) then raise exception 'You blocked this user. Unblock them first'; end if;
  select max(created_at) into v_last from public.direct_messages where sender_id = v_p.id;
  if v_last is not null and v_last > now() - interval '1 second' then raise exception 'Slow down'; end if;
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
  if p_reply_to is not null and not exists (
      select 1 from public.direct_messages where id = p_reply_to
      and ((sender_id = v_p.id and recipient_id = p_to) or (sender_id = p_to and recipient_id = v_p.id))
  ) then raise exception 'Original message not found'; end if;
  insert into public.direct_messages(sender_id, recipient_id, content, files, reply_to)
    values (v_p.id, p_to, v_content, v_files, p_reply_to) returning id into v_id;
  return v_id;
end $$;

create function public.delete_dm(p_id bigint) returns void language plpgsql security definer set search_path = public as $$
begin
  update public.direct_messages set deleted = true, content = '', files = '[]' where id = p_id and sender_id = auth.uid();
  if not found then raise exception 'Not allowed'; end if;
end $$;

create function public.mark_dm_read(p_with uuid) returns void language sql security definer set search_path = public as $$
  update public.direct_messages set read_at = now() where recipient_id = auth.uid() and sender_id = p_with and read_at is null $$;

create function public.set_dm_block(p_user uuid, p_blocked boolean) returns void language plpgsql security definer set search_path = public as $$
begin
  if p_user = auth.uid() then raise exception 'Not allowed'; end if;
  if p_blocked then
    insert into public.dm_blocks(blocker_id, blocked_id) values (auth.uid(), p_user) on conflict do nothing;
  else
    delete from public.dm_blocks where blocker_id = auth.uid() and blocked_id = p_user;
  end if;
end $$;

create function public.report_dm(p_id bigint, p_reason text default '') returns void language plpgsql security definer set search_path = public as $$
declare d public.direct_messages;
begin
  select * into d from public.direct_messages where id = p_id and recipient_id = auth.uid() and not deleted;
  if d.id is null then raise exception 'Message not found'; end if;
  insert into public.dm_reports(dm_id, reporter_id, sender_id, recipient_id, content, reason)
    values (d.id, auth.uid(), d.sender_id, d.recipient_id, left(d.content, 2000), left(coalesce(p_reason,''), 200))
    on conflict (dm_id, reporter_id) do nothing;
end $$;

create function public.resolve_dm_report(p_id bigint, p_status text) returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_mod() then raise exception 'Moderators only'; end if;
  if p_status not in ('resolved','dismissed') then raise exception 'Bad status'; end if;
  update public.dm_reports set status = p_status, resolved_by = auth.uid() where id = p_id;
  perform public._log('dm_report_' || p_status, null, null, 'dm report #' || p_id);
end $$;

revoke all on function public.send_message(text,jsonb,bigint), public.send_dm(uuid,text,jsonb,bigint), public.delete_dm(bigint),
  public.mark_dm_read(uuid), public.set_dm_block(uuid,boolean), public.report_dm(bigint,text), public.resolve_dm_report(bigint,text) from public, anon;
grant execute on function public.send_message(text,jsonb,bigint), public.send_dm(uuid,text,jsonb,bigint), public.delete_dm(bigint),
  public.mark_dm_read(uuid), public.set_dm_block(uuid,boolean), public.report_dm(bigint,text), public.resolve_dm_report(bigint,text) to authenticated;

alter publication supabase_realtime add table public.direct_messages;
