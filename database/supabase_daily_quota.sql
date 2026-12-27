-- Global Threat Radar: one completed investigation per approved user per India calendar day.
-- Run this entire script once in Supabase Dashboard -> SQL Editor.
-- The database stores only email, date and reservation metadata; not searched indicators or report contents.

create schema if not exists private;
revoke all on schema private from public, anon, authenticated, service_role;

create table if not exists private.gtr_daily_usage (
    user_email text not null,
    usage_date date not null,
    status text not null check (status in ('in_progress', 'completed')),
    attempt_id uuid not null,
    started_at timestamptz not null default clock_timestamp(),
    completed_at timestamptz,
    constraint gtr_daily_usage_pk primary key (user_email, usage_date)
);

alter table private.gtr_daily_usage enable row level security;
revoke all on table private.gtr_daily_usage from public, anon, authenticated, service_role;

create or replace function public.gtr_reserve_daily_lookup(
    p_user_email text,
    p_usage_date date
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog
as $function$
declare
    new_attempt uuid := gen_random_uuid();
    changed_rows integer;
    current_status text;
begin
    if p_user_email is null
       or length(trim(p_user_email)) < 3
       or length(trim(p_user_email)) > 254
       or position('@' in p_user_email) < 2 then
        raise exception 'Invalid user email';
    end if;

    if p_usage_date is null then
        raise exception 'Usage date is required';
    end if;

    insert into private.gtr_daily_usage (
        user_email, usage_date, status, attempt_id, started_at, completed_at
    )
    values (
        lower(trim(p_user_email)), p_usage_date, 'in_progress', new_attempt,
        clock_timestamp(), null
    )
    on conflict (user_email, usage_date) do nothing;

    get diagnostics changed_rows = row_count;
    if changed_rows = 1 then
        return jsonb_build_object('status', 'reserved', 'attempt_id', new_attempt::text);
    end if;

    -- Allow a retry if an earlier process died or was abandoned before finishing.
    update private.gtr_daily_usage
       set status = 'in_progress',
           attempt_id = new_attempt,
           started_at = clock_timestamp(),
           completed_at = null
     where user_email = lower(trim(p_user_email))
       and usage_date = p_usage_date
       and status = 'in_progress'
       and started_at < clock_timestamp() - interval '30 minutes';

    get diagnostics changed_rows = row_count;
    if changed_rows = 1 then
        return jsonb_build_object('status', 'reserved', 'attempt_id', new_attempt::text);
    end if;

    select status
      into current_status
      from private.gtr_daily_usage
     where user_email = lower(trim(p_user_email))
       and usage_date = p_usage_date;

    if current_status = 'completed' then
        return jsonb_build_object('status', 'completed');
    end if;

    return jsonb_build_object('status', 'in_progress');
end;
$function$;

create or replace function public.gtr_finish_daily_lookup(
    p_user_email text,
    p_usage_date date,
    p_attempt_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog
as $function$
declare
    changed_rows integer;
begin
    update private.gtr_daily_usage
       set status = 'completed',
           completed_at = clock_timestamp()
     where user_email = lower(trim(p_user_email))
       and usage_date = p_usage_date
       and attempt_id = p_attempt_id
       and status = 'in_progress';

    get diagnostics changed_rows = row_count;
    return changed_rows = 1;
end;
$function$;

create or replace function public.gtr_release_daily_lookup(
    p_user_email text,
    p_usage_date date,
    p_attempt_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog
as $function$
declare
    changed_rows integer;
begin
    delete from private.gtr_daily_usage
     where user_email = lower(trim(p_user_email))
       and usage_date = p_usage_date
       and attempt_id = p_attempt_id
       and status = 'in_progress';

    get diagnostics changed_rows = row_count;
    return changed_rows = 1;
end;
$function$;

-- Only the server-side Supabase secret/service_role can call these RPC functions.
revoke all on function public.gtr_reserve_daily_lookup(text, date) from public, anon, authenticated, service_role;
revoke all on function public.gtr_finish_daily_lookup(text, date, uuid) from public, anon, authenticated, service_role;
revoke all on function public.gtr_release_daily_lookup(text, date, uuid) from public, anon, authenticated, service_role;

grant execute on function public.gtr_reserve_daily_lookup(text, date) to service_role;
grant execute on function public.gtr_finish_daily_lookup(text, date, uuid) to service_role;
grant execute on function public.gtr_release_daily_lookup(text, date, uuid) to service_role;
