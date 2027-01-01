-- GTR lifetime free entitlement: one complete check per tool and verified Google email.
-- Run AFTER database/public_beta_attempt_limit.sql in Supabase SQL Editor.
-- Free tools: link, message, file, advanced_ioc. Personal Data Leak Check has its
-- own one-free-report account table in database/personal_exposure_payments.sql.
-- Failed/incomplete checks release the reservation; only a completed check is used.

create table if not exists private.gtr_tool_free_entitlements (
    user_email text not null,
    tool_key text not null check (tool_key in ('link', 'message', 'file', 'advanced_ioc')),
    status text not null default 'available'
        check (status in ('available', 'reserved', 'used')),
    reservation_id uuid,
    reserved_at timestamptz,
    used_at timestamptz,
    created_at timestamptz not null default clock_timestamp(),
    updated_at timestamptz not null default clock_timestamp(),
    constraint gtr_tool_free_entitlements_pk primary key (user_email, tool_key),
    constraint gtr_tool_free_entitlements_email_check
        check (length(trim(user_email)) between 3 and 254 and position('@' in user_email) > 1),
    constraint gtr_tool_free_entitlements_reservation_check
        check (
            (status = 'reserved' and reservation_id is not null and reserved_at is not null)
            or
            (status in ('available', 'used') and reservation_id is null and reserved_at is null)
        )
);

alter table private.gtr_tool_free_entitlements enable row level security;
revoke all on table private.gtr_tool_free_entitlements from public, anon, authenticated, service_role;

create or replace function public.gtr_reserve_tool_free_check(
    p_user_email text,
    p_tool_key text,
    p_usage_date date
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, private
as $function$
declare
    clean_email text := lower(trim(p_user_email));
    clean_tool text := lower(trim(p_tool_key));
    current_status text;
    current_reserved_at timestamptz;
    new_reservation uuid := gen_random_uuid();
    user_attempts integer;
    global_attempts integer;
begin
    if clean_email is null or length(clean_email) < 3 or length(clean_email) > 254
       or position('@' in clean_email) < 2 then
        raise exception 'Invalid user email';
    end if;
    if clean_tool is null or clean_tool not in ('link', 'message', 'file', 'advanced_ioc') then
        raise exception 'Invalid free tool key';
    end if;
    if p_usage_date is null then
        raise exception 'Usage date is required';
    end if;

    -- Preserve the existing conservative shared public-beta capacity limits.
    perform pg_advisory_xact_lock(hashtext('gtr_public_beta'), hashtext(p_usage_date::text));
    -- Also serialise concurrent attempts for the same account and tool across dates.
    perform pg_advisory_xact_lock(hashtext(clean_email), hashtext(clean_tool));

    select status, reserved_at
      into current_status, current_reserved_at
      from private.gtr_tool_free_entitlements
     where user_email = clean_email and tool_key = clean_tool
     for update;

    if current_status = 'used' then
        return jsonb_build_object('status', 'already_used', 'tool_key', clean_tool);
    end if;

    if current_status = 'reserved'
       and current_reserved_at > clock_timestamp() - interval '30 minutes' then
        return jsonb_build_object('status', 'in_progress', 'tool_key', clean_tool);
    end if;

    -- A timed-out reservation can be retried. Attempt counters are not refunded.
    insert into private.gtr_daily_attempts as existing_user_attempts(
        user_email, usage_date, attempt_count
    )
    values (clean_email, p_usage_date, 1)
    on conflict (user_email, usage_date) do update
       set attempt_count = existing_user_attempts.attempt_count + 1,
           updated_at = clock_timestamp()
     where existing_user_attempts.attempt_count < 5
    returning attempt_count into user_attempts;

    if user_attempts is null then
        return jsonb_build_object('status', 'attempt_limit_reached', 'daily_attempt_cap', 5);
    end if;

    insert into private.gtr_global_daily_attempts as existing_global_attempts(
        usage_date, attempt_count
    )
    values (p_usage_date, 1)
    on conflict (usage_date) do update
       set attempt_count = existing_global_attempts.attempt_count + 1,
           updated_at = clock_timestamp()
     where existing_global_attempts.attempt_count < 100
    returning attempt_count into global_attempts;

    if global_attempts is null then
        return jsonb_build_object('status', 'global_limit_reached', 'global_daily_attempt_cap', 100);
    end if;

    insert into private.gtr_tool_free_entitlements(
        user_email, tool_key, status, reservation_id, reserved_at, used_at
    )
    values (
        clean_email, clean_tool, 'reserved', new_reservation, clock_timestamp(), null
    )
    on conflict (user_email, tool_key) do update
       set status = 'reserved',
           reservation_id = new_reservation,
           reserved_at = clock_timestamp(),
           used_at = null,
           updated_at = clock_timestamp()
     where private.gtr_tool_free_entitlements.status <> 'used';

    return jsonb_build_object(
        'status', 'reserved',
        'tool_key', clean_tool,
        'reservation_id', new_reservation::text,
        'attempt_count', user_attempts,
        'daily_attempt_cap', 5,
        'global_daily_attempt_cap', 100
    );
end;
$function$;

create or replace function public.gtr_finish_tool_free_check(
    p_user_email text,
    p_tool_key text,
    p_reservation_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, private
as $function$
declare
    changed_rows integer;
begin
    update private.gtr_tool_free_entitlements
       set status = 'used',
           reservation_id = null,
           reserved_at = null,
           used_at = clock_timestamp(),
           updated_at = clock_timestamp()
     where user_email = lower(trim(p_user_email))
       and tool_key = lower(trim(p_tool_key))
       and reservation_id = p_reservation_id
       and status = 'reserved';

    get diagnostics changed_rows = row_count;
    return changed_rows = 1;
end;
$function$;

create or replace function public.gtr_release_tool_free_check(
    p_user_email text,
    p_tool_key text,
    p_reservation_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, private
as $function$
declare
    changed_rows integer;
begin
    update private.gtr_tool_free_entitlements
       set status = 'available',
           reservation_id = null,
           reserved_at = null,
           updated_at = clock_timestamp()
     where user_email = lower(trim(p_user_email))
       and tool_key = lower(trim(p_tool_key))
       and reservation_id = p_reservation_id
       and status = 'reserved';

    get diagnostics changed_rows = row_count;
    return changed_rows = 1;
end;
$function$;

-- Do not allow browser/anon/authenticated calls to the free-entitlement RPCs.
revoke all on function public.gtr_reserve_tool_free_check(text, text, date) from public, anon, authenticated, service_role;
revoke all on function public.gtr_finish_tool_free_check(text, text, uuid) from public, anon, authenticated, service_role;
revoke all on function public.gtr_release_tool_free_check(text, text, uuid) from public, anon, authenticated, service_role;
grant execute on function public.gtr_reserve_tool_free_check(text, text, date) to service_role;
grant execute on function public.gtr_finish_tool_free_check(text, text, uuid) to service_role;
grant execute on function public.gtr_release_tool_free_check(text, text, uuid) to service_role;

-- Replace the previous readiness RPC: public registration now requires the
-- daily anti-abuse tables AND the lifetime per-tool entitlement table/RPCs.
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
            select 1 from pg_catalog.pg_proc as p
            join pg_catalog.pg_namespace as n on n.oid = p.pronamespace
            where n.nspname = 'public'
              and p.proname = 'gtr_reserve_daily_lookup'
              and pg_catalog.pg_get_functiondef(p.oid) like '%gtr_daily_attempts%'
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
