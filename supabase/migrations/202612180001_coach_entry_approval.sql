-- UST JUDO MANAGER: coach registration approval workflow
alter table public.athletes
  add column if not exists registration_source text not null default 'legacy'
  check (registration_source in ('legacy','direct'));

create table if not exists public.coach_entry_requests (
  id uuid primary key default gen_random_uuid(),
  coach_id uuid not null references auth.users(id) on delete cascade,
  club_id uuid not null references public.clubs(id) on delete restrict,
  athlete_id uuid not null references public.athletes(id) on delete cascade,
  competition_id uuid not null references public.competitions(id) on delete cascade,
  weight_category_id uuid not null references public.weight_categories(id) on delete restrict,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  created_at timestamptz not null default now(),
  reviewed_at timestamptz,
  reviewed_by uuid references auth.users(id),
  unique (competition_id, athlete_id)
);

alter table public.coach_entry_requests enable row level security;
grant select, insert on public.coach_entry_requests to authenticated;
grant update on public.coach_entry_requests to authenticated;

drop policy if exists coach_entry_requests_select on public.coach_entry_requests;
create policy coach_entry_requests_select on public.coach_entry_requests
for select to authenticated using (
  exists (select 1 from public.profiles p where p.id = auth.uid()
    and (p.role = 'admin' or (p.role = 'coach' and p.id = coach_id and p.club_id = coach_entry_requests.club_id)))
);

drop policy if exists coach_entry_requests_insert on public.coach_entry_requests;
create policy coach_entry_requests_insert on public.coach_entry_requests
for insert to authenticated with check (
  status = 'pending' and coach_id = auth.uid()
  and exists (select 1 from public.profiles p where p.id = auth.uid()
    and p.role = 'coach' and p.club_id = coach_entry_requests.club_id)
  and exists (select 1 from public.athletes a where a.id = athlete_id
    and a.club_id = coach_entry_requests.club_id and a.active = true)
);

drop policy if exists coach_entry_requests_admin_update on public.coach_entry_requests;
create policy coach_entry_requests_admin_update on public.coach_entry_requests
for update to authenticated using (
  exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin')
) with check (
  exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'admin')
);

create or replace function public.admin_review_coach_entry_request(
  p_request_id uuid,
  p_action text
) returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  r public.coach_entry_requests%rowtype;
  v_role text;
  v_age_category text;
begin
  select p.role into v_role
  from public.profiles p where p.id = auth.uid();

  if v_role is distinct from 'admin' then
    raise exception 'هذه العملية متاحة للمدير العام فقط.';
  end if;
  if p_action not in ('approve','reject') then
    raise exception 'قرار المراجعة غير صالح.';
  end if;

  select * into r from public.coach_entry_requests
  where id = p_request_id for update;

  if not found then raise exception 'الطلب غير موجود.'; end if;
  if r.status <> 'pending' then raise exception 'تمت مراجعة هذا الطلب مسبقاً.'; end if;

  if p_action = 'approve' then
    select w.age_category into v_age_category
    from public.weight_categories w where w.id = r.weight_category_id;
    if v_age_category is null then raise exception 'فئة الوزن غير موجودة.'; end if;

    insert into public.competition_entries
      (competition_id, athlete_id, weight_category_id, age_category, registration_status)
    values
      (r.competition_id, r.athlete_id, r.weight_category_id, v_age_category, 'registered');

    update public.coach_entry_requests
      set status = 'approved', reviewed_at = now(), reviewed_by = auth.uid()
      where id = r.id;
  else
    update public.coach_entry_requests
      set status = 'rejected', reviewed_at = now(), reviewed_by = auth.uid()
      where id = r.id;
  end if;
end;
$$;

revoke all on function public.admin_review_coach_entry_request(uuid,text) from public;
grant execute on function public.admin_review_coach_entry_request(uuid,text) to authenticated;
