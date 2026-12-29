-- GTR international payment enquiries.
-- Run once in the same Supabase project used by GTR (GTR India / Mumbai).
-- This stores enquiries only; it does not store payment details or grant paid access.

create table if not exists public.gtr_international_payment_requests (
    id uuid primary key default gen_random_uuid(),
    user_email text not null,
    country text not null check (char_length(country) between 1 and 100),
    plan_key text not null check (plan_key in ('personal', 'business')),
    note text not null default '' check (char_length(note) <= 400),
    status text not null default 'new'
        check (status in ('new', 'payment_details_sent', 'paid', 'closed')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

create index if not exists gtr_international_payment_requests_created_idx
    on public.gtr_international_payment_requests (created_at desc);

create index if not exists gtr_international_payment_requests_email_plan_status_idx
    on public.gtr_international_payment_requests (user_email, plan_key, status, created_at desc);

alter table public.gtr_international_payment_requests enable row level security;

revoke all on table public.gtr_international_payment_requests
    from public, anon, authenticated;

grant all on table public.gtr_international_payment_requests
    to service_role;

comment on table public.gtr_international_payment_requests is
    'International GTR payment enquiries. Service-role access only. Enquiries do not create payments or grant paid access.';
