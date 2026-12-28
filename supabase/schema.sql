-- Noor / Phonics English Learning: Supabase schema
-- Run this file in the Supabase SQL Editor as the project owner.
-- Teacher accounts must first be created in Supabase Auth, then inserted into
-- public.teachers by a trusted project administrator (never expose service_role).

create extension if not exists pgcrypto with schema extensions;

create or replace function public.generate_class_code()
returns text
language sql
volatile
set search_path = public, extensions
as $$
  select upper(substr(encode(extensions.gen_random_bytes(6), 'hex'), 1, 8));
$$;

create table if not exists public.teachers (
  id uuid primary key references auth.users(id) on delete cascade,
  class_code text not null unique default public.generate_class_code(),
  doc jsonb not null default '{"lists":[],"quizzes":[],"edits":{},"speech":false}'::jsonb,
  created_at timestamptz not null default now()
);

create table if not exists public.students (
  id uuid primary key default gen_random_uuid(),
  teacher_id uuid not null references public.teachers(id) on delete cascade,
  name text not null check (length(trim(name)) between 1 and 100),
  pin_hash text not null,
  level text not null default 'beginner',
  assigned jsonb not null default '[]'::jsonb,
  avatar text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists students_teacher_name_idx
  on public.students (teacher_id, lower(name));

create table if not exists public.student_sessions (
  token_hash text primary key,
  student_id uuid not null references public.students(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default (now() + interval '30 days')
);

create index if not exists student_sessions_student_idx
  on public.student_sessions (student_id);

create table if not exists public.events (
  id bigint generated always as identity primary key,
  student_id uuid not null references public.students(id) on delete cascade,
  data jsonb not null,
  created_at timestamptz not null default now()
);

create index if not exists events_student_id_id_idx
  on public.events (student_id, id desc);

alter table public.teachers enable row level security;
alter table public.students enable row level security;
alter table public.student_sessions enable row level security;
alter table public.events enable row level security;

drop policy if exists teachers_select_own on public.teachers;
create policy teachers_select_own on public.teachers
  for select to authenticated using (id = (select auth.uid()));

drop policy if exists teachers_update_own on public.teachers;
create policy teachers_update_own on public.teachers
  for update to authenticated using (id = (select auth.uid()))
  with check (id = (select auth.uid()));

drop policy if exists students_teacher_select on public.students;
create policy students_teacher_select on public.students
  for select to authenticated
  using (teacher_id = (select auth.uid()));

drop policy if exists students_teacher_delete on public.students;
create policy students_teacher_delete on public.students
  for delete to authenticated
  using (teacher_id = (select auth.uid()));

drop policy if exists events_teacher_select on public.events;
create policy events_teacher_select on public.events
  for select to authenticated
  using (
    exists (
      select 1 from public.students s
      where s.id = events.student_id and s.teacher_id = (select auth.uid())
    )
  );

-- No direct client access to session tokens or student data.
revoke all on public.student_sessions from anon, authenticated;
revoke all on public.students from anon, authenticated;
revoke all on public.events from anon, authenticated;
grant select, update on public.teachers to authenticated;
grant select, delete on public.students to authenticated;
grant select on public.events to authenticated;

-- Student PIN hashes deliberately match the current browser app's SHA-256
-- digest of the string 'noor:' || PIN. See the security note in README/setup.
create or replace function public.student_login(
  p_code text,
  p_name text,
  p_pin text
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_student public.students%rowtype;
  v_token text;
begin
  if coalesce(length(trim(p_code)), 0) = 0
     or coalesce(length(trim(p_name)), 0) = 0
     or coalesce(length(p_pin), 0) = 0 then
    return null;
  end if;

  select s.* into v_student
  from public.students s
  join public.teachers t on t.id = s.teacher_id
  where upper(t.class_code) = upper(trim(p_code))
    and lower(trim(s.name)) = lower(trim(p_name))
    and s.pin_hash = encode(extensions.digest(convert_to('noor:' || p_pin, 'UTF8'), 'sha256'), 'hex')
  limit 1;

  if not found then
    return null;
  end if;

  v_token := encode(extensions.gen_random_bytes(32), 'hex');

  insert into public.student_sessions(token_hash, student_id, expires_at)
  values (
    encode(extensions.digest(convert_to(v_token, 'UTF8'), 'sha256'), 'hex'),
    v_student.id,
    now() + interval '30 days'
  );

  return jsonb_build_object(
    'token', v_token,
    'student', jsonb_build_object(
      'id', v_student.id,
      'name', v_student.name,
      'level', v_student.level,
      'assigned', v_student.assigned,
      'avatar', v_student.avatar
    )
  );
end;
$$;

create or replace function public.student_doc(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_doc jsonb;
begin
  select t.doc into v_doc
  from public.student_sessions ss
  join public.students s on s.id = ss.student_id
  join public.teachers t on t.id = s.teacher_id
  where ss.token_hash = encode(extensions.digest(convert_to(coalesce(p_token, ''), 'UTF8'), 'sha256'), 'hex')
    and ss.expires_at > now();

  return coalesce(v_doc, '{"lists":[],"quizzes":[],"edits":{},"speech":false}'::jsonb);
end;
$$;

create or replace function public.student_events(p_token text)
returns setof jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_student_id uuid;
begin
  select ss.student_id into v_student_id
  from public.student_sessions ss
  where ss.token_hash = encode(extensions.digest(convert_to(coalesce(p_token, ''), 'UTF8'), 'sha256'), 'hex')
    and ss.expires_at > now();

  if v_student_id is null then
    return;
  end if;

  return query
    select e.data from public.events e
    where e.student_id = v_student_id
    order by e.id desc
    limit 1000;
end;
$$;

create or replace function public.student_log(p_token text, p_event jsonb)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_student_id uuid;
begin
  select ss.student_id into v_student_id
  from public.student_sessions ss
  where ss.token_hash = encode(extensions.digest(convert_to(coalesce(p_token, ''), 'UTF8'), 'sha256'), 'hex')
    and ss.expires_at > now();

  if v_student_id is null then
    raise exception 'Invalid or expired student session';
  end if;

  if p_event is null or pg_column_size(p_event) > 16384 then
    raise exception 'Invalid event payload';
  end if;

  insert into public.events(student_id, data) values (v_student_id, p_event);
end;
$$;

create or replace function public.save_student(
  p_id uuid,
  p_name text,
  p_pin text,
  p_level text,
  p_assigned jsonb,
  p_avatar text
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_teacher_id uuid := auth.uid();
  v_student_id uuid;
begin
  if v_teacher_id is null or not exists (
    select 1 from public.teachers t where t.id = v_teacher_id
  ) then
    raise exception 'Teacher account required';
  end if;

  if coalesce(length(trim(p_name)), 0) not between 1 and 100 then
    raise exception 'Student name must contain 1 to 100 characters';
  end if;

  if p_pin is not null and length(p_pin) not between 4 and 32 then
    raise exception 'Student PIN must contain 4 to 32 characters';
  end if;

  if p_id is null then
    if p_pin is null then
      raise exception 'A PIN is required for a new student';
    end if;

    insert into public.students(teacher_id, name, pin_hash, level, assigned, avatar)
    values (
      v_teacher_id,
      trim(p_name),
      encode(extensions.digest(convert_to('noor:' || p_pin, 'UTF8'), 'sha256'), 'hex'),
      coalesce(nullif(trim(p_level), ''), 'beginner'),
      coalesce(p_assigned, '[]'::jsonb),
      p_avatar
    )
    returning id into v_student_id;
  else
    update public.students
    set name = trim(p_name),
        pin_hash = case when p_pin is null then pin_hash
          else encode(extensions.digest(convert_to('noor:' || p_pin, 'UTF8'), 'sha256'), 'hex') end,
        level = coalesce(nullif(trim(p_level), ''), 'beginner'),
        assigned = coalesce(p_assigned, '[]'::jsonb),
        avatar = p_avatar,
        updated_at = now()
    where id = p_id and teacher_id = v_teacher_id
    returning id into v_student_id;

    if v_student_id is null then
      raise exception 'Student not found for this teacher';
    end if;
  end if;

  return v_student_id;
end;
$$;

revoke all on function public.student_login(text, text, text) from public;
revoke all on function public.student_doc(text) from public;
revoke all on function public.student_events(text) from public;
revoke all on function public.student_log(text, jsonb) from public;
revoke all on function public.save_student(uuid, text, text, text, jsonb, text) from public;

grant execute on function public.student_login(text, text, text) to anon, authenticated;
grant execute on function public.student_doc(text) to anon, authenticated;
grant execute on function public.student_events(text) to anon, authenticated;
grant execute on function public.student_log(text, jsonb) to anon, authenticated;
grant execute on function public.save_student(uuid, text, text, text, jsonb, text) to authenticated;

-- Teacher provisioning (run once per teacher after creating the Auth user):
-- insert into public.teachers (id) values ('AUTH_USER_UUID');
-- The generated class_code is shown by the app after teacher login.
