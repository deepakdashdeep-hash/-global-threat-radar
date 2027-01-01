-- GTR public-beta protection: cap total lookup attempts at 5 per account per India day.
-- Run this AFTER database/supabase_daily_quota.sql in Supabase SQL Editor.
-- Existing one-complete-report-per-day logic remains in place.
create table if not exists private.gtr_daily_attempts (
    user_email text not null,
    usage_date date not null,
    attempt_count integer not null default 0 check (attempt_count >= 0),
    updated_at timestamptz not null default clock_timestamp(),
    constraint gtr_daily_attempts_pk primary key (user_email, usage_date)
);
alter table private.gtr_daily_attempts enable row level security;
revoke all on table private.gtr_daily_attempts from public, anon, authenticated, service_role;

create table if not exists private.gtr_global_daily_attempts (
    usage_date date primary key,
    attempt_count integer not null default 0 check (attempt_count >= 0),
    updated_at timestamptz not null default clock_timestamp()
);
alter table private.gtr_global_daily_attempts enable row level security;
revoke all on table private.gtr_global_daily_attempts from public, anon, authenticated, service_role;

create or replace function public.gtr_reserve_daily_lookup(
    p_user_email text,
    p_usage_date date
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, private
as $function$
declare
    clean_email text := lower(trim(p_user_email));
    new_attempt uuid := gen_random_uuid();
    current_status text;
    current_started_at timestamptz;
    total_attempts integer;
    global_attempts integer;
begin
    if p_user_email is null
       or length(clean_email) < 3
       or length(clean_email) > 254
       or position('@' in clean_email) < 2 then
        raise exception 'Invalid user email';
    end if;
    if p_usage_date is null then
        raise exception 'Usage date is required';
    end if;

    -- Serialise the public-beta allowance by India calendar date. This conservative cap protects shared provider quotas.
    perform pg_advisory_xact_lock(hashtext('gtr_public_beta'), hashtext(p_usage_date::text));

    select status, started_at
      into current_status, current_started_at
      from private.gtr_daily_usage
     where user_email = clean_email and usage_date = p_usage_date
     for update;

    if current_status = 'completed' then
        return jsonb_build_object('status', 'completed');
    end if;

    if current_status = 'in_progress'
       and current_started_at > clock_timestamp() - interval '30 minutes' then
        return jsonb_build_object('status', 'in_progress');
    end if;

    insert into private.gtr_daily_attempts as existing_user_attempts(user_email, usage_date, attempt_count)
    values (clean_email, p_usage_date, 1)
    on conflict (user_email, usage_date) do update
       set attempt_count = existing_user_attempts.attempt_count + 1,
           updated_at = clock_timestamp()
     where private.gtr_daily_attempts.attempt_count < 5
    returning attempt_count into total_attempts;

    if total_attempts is null then
        return jsonb_build_object('status', 'attempt_limit_reached', 'daily_attempt_cap', 5);
    end if;

    insert into private.gtr_global_daily_attempts as existing_global_attempts(usage_date, attempt_count)
    values (p_usage_date, 1)
    on conflict (usage_date) do update
       set attempt_count = existing_global_attempts.attempt_count + 1,
           updated_at = clock_timestamp()
     where private.gtr_global_daily_attempts.attempt_count < 100
    returning attempt_count into global_attempts;

    if global_attempts is null then
        return jsonb_build_object('status', 'global_limit_reached', 'global_daily_attempt_cap', 100);
    end if;

    if current_status is null then
        insert into private.gtr_daily_usage(
            user_email, usage_date, status, attempt_id, started_at, completed_at
        ) values (
            clean_email, p_usage_date, 'in_progress', new_attempt, clock_timestamp(), null
        );
    else
        -- Expired in-progress reservation: allow a retry while keeping the attempt count.
        update private.gtr_daily_usage
           set status = 'in_progress',
               attempt_id = new_attempt,
               started_at = clock_timestamp(),
               completed_at = null
         where user_email = clean_email and usage_date = p_usage_date;
    end if;

    return jsonb_build_object(
        'status', 'reserved',
        'attempt_id', new_attempt::text,
        'attempt_count', total_attempts,
        'daily_attempt_cap', 5
    );
end;
$function$;

revoke all on function public.gtr_reserve_daily_lookup(text, date) from public, anon, authenticated, service_role;
grant execute on function public.gtr_reserve_daily_lookup(text, date) to service_role;

-- The app calls this before allowing public_registration=true. If this migration
-- has not been applied, PostgREST returns an error and the app fails closed.
create or replace function public.gtr_public_beta_limits_ready()
returns boolean
language sql
security definer
set search_path = pg_catalog
as $function$
    select
        pg_catalog.to_regclass('private.gtr_daily_attempts') is not null
        and pg_catalog.to_regclass('private.gtr_global_daily_attempts') is not null
        and pg_catalog.to_regclass('private.gtr_tool_free_entitlements') is not null
        and exists (
            select 1
            from pg_catalog.pg_proc as p
            join pg_catalog.pg_namespace as n
              on n.oid = p.pronamespace
            where n.nspname = 'public'
              and p.proname = 'gtr_reserve_daily_lookup'
              and pg_catalog.pg_get_functiondef(p.oid)
                  like '%gtr_daily_attempts%'
        )
        and (
            select count(*)
            from pg_catalog.pg_proc as p
            join pg_catalog.pg_namespace as n on n.oid = p.pronamespace
            where n.nspname = 'public'
              and p.proname in (
                  'gtr_reserve_tool_free_check',
                  'gtr_finish_tool_free_check',
                  'gtr_release_tool_free_check'
              )
        ) = 3;
$function$;

revoke all on function public.gtr_public_beta_limits_ready() from public, anon, authenticated, service_role;
grant execute on function public.gtr_public_beta_limits_ready() to service_role;
