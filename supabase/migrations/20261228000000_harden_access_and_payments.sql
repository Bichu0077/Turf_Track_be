-- Run once in the Supabase SQL editor. It changes no existing booking, turf or
-- payment, and can be re-run safely.
begin;

-- 1. Lock the tables to the API. The browser never queries Supabase directly, but
--    the old policies let any signed-in user edit any profile (including its role)
--    and let anyone read every name and phone number.
do $$
declare p record;
begin
  for p in select policyname, tablename from pg_policies
           where schemaname = 'public' and tablename in ('profiles', 'turfs', 'bookings')
  loop
    execute format('drop policy %I on public.%I', p.policyname, p.tablename);
  end loop;
end $$;

alter table public.profiles enable row level security;
alter table public.turfs enable row level security;
alter table public.bookings enable row level security;
revoke all on public.profiles, public.turfs, public.bookings from anon, authenticated;

-- 2. Allow refunds to be recorded, and turf owners to block out slots.
alter table public.bookings drop constraint if exists bookings_payment_status_check;
alter table public.bookings add constraint bookings_payment_status_check
  check (payment_status in ('pending', 'completed', 'failed', 'refunded'));

alter table public.bookings drop constraint if exists bookings_payment_method_check;
alter table public.bookings add constraint bookings_payment_method_check
  check (payment_method in ('cash', 'online', 'owner'));

alter table public.bookings add column if not exists booking_type text not null default 'customer';
alter table public.bookings add column if not exists notes text;
alter table public.bookings add column if not exists razorpay_refund_id text;
alter table public.bookings drop constraint if exists bookings_booking_type_check;
alter table public.bookings add constraint bookings_booking_type_check
  check (booking_type in ('customer', 'owner', 'maintenance', 'event'));

-- 3. One payment can only ever pay for one booking.
create unique index if not exists bookings_razorpay_order_id_key
  on public.bookings (razorpay_order_id) where razorpay_order_id is not null;
create unique index if not exists bookings_razorpay_payment_id_key
  on public.bookings (razorpay_payment_id) where razorpay_payment_id is not null;

-- 4. Pending sign-ups and password resets. The API runs on several short-lived
--    servers, so these cannot live in one server's memory.
create table if not exists public.pending_verifications (
  id uuid primary key,
  kind text not null check (kind in ('registration', 'password_reset', 'reset_token', 'email_change')),
  subject_hash text not null,
  payload text not null,
  code_hash text,
  attempts integer not null default 0,
  sends integer not null default 1,
  expires_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists idx_pending_verifications_expires_at on public.pending_verifications (expires_at);
create index if not exists idx_pending_verifications_subject on public.pending_verifications (subject_hash, kind);
alter table public.pending_verifications enable row level security;
revoke all on public.pending_verifications from anon, authenticated;
grant all on public.pending_verifications to service_role;

-- Counts a guess in one step, so parallel guesses cannot get past the limit.
create or replace function public.claim_verification_attempt(p_id uuid, p_kind text, p_max integer)
returns setof public.pending_verifications
language sql set search_path = '' as $$
  update public.pending_verifications set attempts = attempts + 1
  where id = p_id and kind = p_kind and attempts < p_max and expires_at > now()
  returning *;
$$;
revoke all on function public.claim_verification_attempt(uuid, text, integer) from public, anon, authenticated;
grant execute on function public.claim_verification_attempt(uuid, text, integer) to service_role;

-- 5. Account activity, which was also only kept in memory.
create table if not exists public.user_activities (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  type text not null,
  message text not null,
  details jsonb not null default '{}',
  created_at timestamptz not null default now()
);
create index if not exists idx_user_activities_user_created on public.user_activities (user_id, created_at desc);
alter table public.user_activities enable row level security;
revoke all on public.user_activities from anon, authenticated;
grant all on public.user_activities to service_role;

-- 6. Fill in emails that sign-up never saved, so owners are identifiable in payouts.
update public.profiles p set email = lower(u.email)
from auth.users u where u.id = p.id and p.email is distinct from lower(u.email);

-- 7. Keep turfs.updated_at current, and pin function search paths.
create or replace trigger update_turfs_updated_at before update on public.turfs
  for each row execute function public.update_updated_at_column();
alter function public.update_updated_at_column() set search_path = '';
alter function public.check_single_superadmin() set search_path = 'public';

commit;
