-- GTR Razorpay subscriptions: server-only mapping from verified Google email to Razorpay subscription.
-- Run in Supabase SQL Editor after the existing GTR daily quota migrations.
-- No payment card data or payment credentials are stored in this table.

create table if not exists public.gtr_user_subscriptions (
    subscription_id text primary key,
    user_email text not null,
    plan_key text not null check (plan_key in ('personal', 'business')),
    razorpay_plan_id text not null,
    status text not null default 'created',
    short_url text not null,
    current_start bigint,
    current_end bigint,
    paid_count integer not null default 0 check (paid_count >= 0),
    last_verified_at timestamptz,
    created_at timestamptz not null default now()
);

create index if not exists gtr_user_subscriptions_email_created_idx
    on public.gtr_user_subscriptions (user_email, created_at desc);

alter table public.gtr_user_subscriptions enable row level security;
revoke all on table public.gtr_user_subscriptions from public, anon, authenticated;
grant all on table public.gtr_user_subscriptions to service_role;

comment on table public.gtr_user_subscriptions is
    'Server-only mapping of Google account email to a Razorpay subscription. Never store card data or API secrets here.';
