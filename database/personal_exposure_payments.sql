-- GTR Personal Data Exposure reports: one free report per verified account,
-- then Razorpay-purchased report credits (₹59 / 1, ₹149 / 3).
-- Run once in Supabase Dashboard -> SQL Editor. No breach results or passwords
-- are stored in these tables.

create table if not exists public.gtr_personal_exposure_accounts (
    user_email text primary key,
    free_status text not null default 'available'
        check (free_status in ('available', 'reserved', 'used')),
    free_reservation_id uuid,
    free_reserved_at timestamptz,
    credits integer not null default 0 check (credits >= 0),
    updated_at timestamptz not null default now(),
    constraint gtr_personal_exposure_email_check
        check (length(trim(user_email)) between 3 and 254 and position('@' in user_email) > 1)
);

create table if not exists public.gtr_personal_exposure_reservations (
    reservation_id uuid primary key default gen_random_uuid(),
    user_email text not null references public.gtr_personal_exposure_accounts(user_email) on delete cascade,
    access_type text not null check (access_type in ('free', 'credit')),
    status text not null default 'reserved' check (status in ('reserved', 'completed', 'released', 'expired')),
    created_at timestamptz not null default now(),
    completed_at timestamptz
);

create index if not exists gtr_exposure_reservations_email_created_idx
    on public.gtr_personal_exposure_reservations(user_email, created_at desc);

create table if not exists public.gtr_exposure_payments (
    payment_link_id text primary key,
    reference_id text not null unique,
    user_email text not null,
    pack_key text not null check (pack_key in ('single', 'triple')),
    credit_quantity integer not null check (
        (pack_key = 'single' and credit_quantity = 1)
        or (pack_key = 'triple' and credit_quantity = 3)
    ),
    amount_paise bigint not null check (
        (pack_key = 'single' and amount_paise = 5900)
        or (pack_key = 'triple' and amount_paise = 14900)
    ),
    status text not null default 'created' check (status in ('created', 'paid', 'cancelled', 'expired')),
    short_url text not null,
    razorpay_payment_id text,
    created_at timestamptz not null default now(),
    paid_at timestamptz,
    constraint gtr_exposure_payment_email_check
        check (length(trim(user_email)) between 3 and 254 and position('@' in user_email) > 1)
);

create index if not exists gtr_exposure_payments_email_created_idx
    on public.gtr_exposure_payments(user_email, created_at desc);

alter table public.gtr_personal_exposure_accounts enable row level security;
alter table public.gtr_personal_exposure_reservations enable row level security;
alter table public.gtr_exposure_payments enable row level security;

revoke all on table public.gtr_personal_exposure_accounts from public, anon, authenticated;
revoke all on table public.gtr_personal_exposure_reservations from public, anon, authenticated;
revoke all on table public.gtr_exposure_payments from public, anon, authenticated;
grant all on table public.gtr_personal_exposure_accounts to service_role;
grant all on table public.gtr_personal_exposure_reservations to service_role;
grant all on table public.gtr_exposure_payments to service_role;


create or replace function public.gtr_get_exposure_access(p_user_email text)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
    clean_email text := lower(trim(p_user_email));
    account_row public.gtr_personal_exposure_accounts%rowtype;
begin
    if clean_email is null or length(clean_email) < 3 or length(clean_email) > 254
       or position('@' in clean_email) < 2 then
        raise exception 'Invalid user email';
    end if;

    insert into public.gtr_personal_exposure_accounts(user_email)
    values (clean_email)
    on conflict (user_email) do nothing;

    select * into account_row
    from public.gtr_personal_exposure_accounts
    where user_email = clean_email
    for update;

    -- Recover a reservation abandoned by a closed browser or interrupted worker.
    if account_row.free_status = 'reserved'
       and account_row.free_reserved_at < clock_timestamp() - interval '30 minutes' then
        update public.gtr_personal_exposure_reservations
           set status = 'expired', completed_at = clock_timestamp()
         where reservation_id = account_row.free_reservation_id
           and status = 'reserved';
        update public.gtr_personal_exposure_accounts
           set free_status = 'available',
               free_reservation_id = null,
               free_reserved_at = null,
               updated_at = clock_timestamp()
         where user_email = clean_email;
        account_row.free_status := 'available';
    end if;

    return jsonb_build_object(
        'free_status', account_row.free_status,
        'free_report_available', account_row.free_status = 'available',
        'free_report_in_progress', account_row.free_status = 'reserved',
        'available_credits', account_row.credits
    );
end;
$function$;


create or replace function public.gtr_reserve_exposure_report(p_user_email text)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
    clean_email text := lower(trim(p_user_email));
    account_row public.gtr_personal_exposure_accounts%rowtype;
    new_reservation uuid := gen_random_uuid();
begin
    if clean_email is null or length(clean_email) < 3 or length(clean_email) > 254
       or position('@' in clean_email) < 2 then
        raise exception 'Invalid user email';
    end if;

    insert into public.gtr_personal_exposure_accounts(user_email)
    values (clean_email)
    on conflict (user_email) do nothing;

    select * into account_row
    from public.gtr_personal_exposure_accounts
    where user_email = clean_email
    for update;

    -- Recover a free-report reservation abandoned by a crashed browser/server.
    if account_row.free_status = 'reserved'
       and account_row.free_reserved_at < clock_timestamp() - interval '30 minutes' then
        update public.gtr_personal_exposure_reservations
           set status = 'expired', completed_at = clock_timestamp()
         where reservation_id = account_row.free_reservation_id
           and status = 'reserved';
        update public.gtr_personal_exposure_accounts
           set free_status = 'available',
               free_reservation_id = null,
               free_reserved_at = null,
               updated_at = clock_timestamp()
         where user_email = clean_email;
        account_row.free_status := 'available';
        account_row.free_reservation_id := null;
    end if;

    if account_row.free_status = 'available' then
        update public.gtr_personal_exposure_accounts
           set free_status = 'reserved',
               free_reservation_id = new_reservation,
               free_reserved_at = clock_timestamp(),
               updated_at = clock_timestamp()
         where user_email = clean_email;
        insert into public.gtr_personal_exposure_reservations(
            reservation_id, user_email, access_type, status
        ) values (new_reservation, clean_email, 'free', 'reserved');
        return jsonb_build_object(
            'status', 'reserved', 'access_type', 'free',
            'reservation_id', new_reservation::text,
            'available_credits', account_row.credits
        );
    end if;

    if account_row.free_status = 'reserved' then
        return jsonb_build_object(
            'status', 'in_progress',
            'available_credits', account_row.credits
        );
    end if;

    if account_row.credits > 0 then
        update public.gtr_personal_exposure_accounts
           set credits = credits - 1,
               updated_at = clock_timestamp()
         where user_email = clean_email
           and credits > 0;
        insert into public.gtr_personal_exposure_reservations(
            reservation_id, user_email, access_type, status
        ) values (new_reservation, clean_email, 'credit', 'reserved');
        return jsonb_build_object(
            'status', 'reserved', 'access_type', 'credit',
            'reservation_id', new_reservation::text,
            'available_credits', account_row.credits - 1
        );
    end if;

    return jsonb_build_object(
        'status', 'payment_required',
        'free_report_available', false,
        'available_credits', 0
    );
end;
$function$;


create or replace function public.gtr_finish_exposure_report(
    p_user_email text,
    p_reservation_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
    clean_email text := lower(trim(p_user_email));
    reservation_row public.gtr_personal_exposure_reservations%rowtype;
    changed_rows integer;
begin
    select * into reservation_row
    from public.gtr_personal_exposure_reservations
    where reservation_id = p_reservation_id
      and user_email = clean_email
    for update;

    if not found or reservation_row.status <> 'reserved' then
        return false;
    end if;

    if reservation_row.access_type = 'free' then
        update public.gtr_personal_exposure_accounts
           set free_status = 'used',
               free_reservation_id = null,
               free_reserved_at = null,
               updated_at = clock_timestamp()
         where user_email = clean_email
           and free_status = 'reserved'
           and free_reservation_id = p_reservation_id;
        get diagnostics changed_rows = row_count;
        if changed_rows <> 1 then
            return false;
        end if;
    end if;

    update public.gtr_personal_exposure_reservations
       set status = 'completed', completed_at = clock_timestamp()
     where reservation_id = p_reservation_id and status = 'reserved';

    get diagnostics changed_rows = row_count;
    return changed_rows = 1;
end;
$function$;


create or replace function public.gtr_release_exposure_report(
    p_user_email text,
    p_reservation_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
    clean_email text := lower(trim(p_user_email));
    reservation_row public.gtr_personal_exposure_reservations%rowtype;
    changed_rows integer;
begin
    select * into reservation_row
    from public.gtr_personal_exposure_reservations
    where reservation_id = p_reservation_id
      and user_email = clean_email
    for update;

    if not found or reservation_row.status <> 'reserved' then
        return false;
    end if;

    if reservation_row.access_type = 'free' then
        update public.gtr_personal_exposure_accounts
           set free_status = 'available',
               free_reservation_id = null,
               free_reserved_at = null,
               updated_at = clock_timestamp()
         where user_email = clean_email
           and free_status = 'reserved'
           and free_reservation_id = p_reservation_id;
        get diagnostics changed_rows = row_count;
        if changed_rows <> 1 then
            return false;
        end if;
    else
        update public.gtr_personal_exposure_accounts
           set credits = credits + 1, updated_at = clock_timestamp()
         where user_email = clean_email;
    end if;

    update public.gtr_personal_exposure_reservations
       set status = 'released', completed_at = clock_timestamp()
     where reservation_id = p_reservation_id and status = 'reserved';

    get diagnostics changed_rows = row_count;
    return changed_rows = 1;
end;
$function$;


create or replace function public.gtr_apply_exposure_payment(
    p_payment_link_id text,
    p_user_email text,
    p_amount_paise bigint
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
declare
    clean_email text := lower(trim(p_user_email));
    payment_row public.gtr_exposure_payments%rowtype;
    available integer;
begin
    select * into payment_row
    from public.gtr_exposure_payments
    where payment_link_id = p_payment_link_id
      and user_email = clean_email
    for update;

    if not found then
        raise exception 'Payment reference not found for this account';
    end if;

    if payment_row.amount_paise <> p_amount_paise then
        raise exception 'Payment amount does not match the GTR pack';
    end if;

    if payment_row.status = 'paid' then
        select credits into available
        from public.gtr_personal_exposure_accounts
        where user_email = clean_email;
        return jsonb_build_object(
            'status', 'already_credited',
            'credits_added', 0,
            'available_credits', coalesce(available, 0)
        );
    end if;

    if payment_row.status <> 'created' then
        raise exception 'Payment link is not in a payable state';
    end if;

    insert into public.gtr_personal_exposure_accounts(user_email)
    values (clean_email)
    on conflict (user_email) do nothing;

    update public.gtr_personal_exposure_accounts
       set credits = credits + payment_row.credit_quantity,
           updated_at = clock_timestamp()
     where user_email = clean_email
     returning credits into available;

    update public.gtr_exposure_payments
       set status = 'paid', paid_at = clock_timestamp()
     where payment_link_id = p_payment_link_id;

    return jsonb_build_object(
        'status', 'credited',
        'credits_added', payment_row.credit_quantity,
        'available_credits', available
    );
end;
$function$;


revoke all on function public.gtr_get_exposure_access(text) from public, anon, authenticated, service_role;
revoke all on function public.gtr_reserve_exposure_report(text) from public, anon, authenticated, service_role;
revoke all on function public.gtr_finish_exposure_report(text, uuid) from public, anon, authenticated, service_role;
revoke all on function public.gtr_release_exposure_report(text, uuid) from public, anon, authenticated, service_role;
revoke all on function public.gtr_apply_exposure_payment(text, text, bigint) from public, anon, authenticated, service_role;

grant execute on function public.gtr_get_exposure_access(text) to service_role;
grant execute on function public.gtr_reserve_exposure_report(text) to service_role;
grant execute on function public.gtr_finish_exposure_report(text, uuid) to service_role;
grant execute on function public.gtr_release_exposure_report(text, uuid) to service_role;
grant execute on function public.gtr_apply_exposure_payment(text, text, bigint) to service_role;

comment on table public.gtr_personal_exposure_accounts is
    'One free personal exposure report per verified GTR account, plus purchased report credits.';
comment on table public.gtr_personal_exposure_reservations is
    'Atomic report reservations; failed provider checks release the reserved entitlement/credit.';
comment on table public.gtr_exposure_payments is
    'Server-only Razorpay Payment Link orders for GTR Personal Data Exposure reports. Never store card data or secrets.';
