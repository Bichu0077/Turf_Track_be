-- Schema as it already exists in the live project. Every statement is safe to
-- re-run, so this only creates what is missing in a fresh project.
create extension if not exists btree_gist;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  name text not null default '',
  phone text,
  role text not null default 'user' constraint profiles_role_check check (role in ('user', 'admin', 'superadmin')),
  created_at timestamptz not null default now(),
  profile_pic text,
  email text,
  location text,
  company text
);

create table if not exists public.turfs (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  location text not null,
  description text default '',
  images jsonb not null default '[]',
  price_per_hour numeric not null,
  operating_hours jsonb not null,
  amenities jsonb not null default '[]',
  owner uuid not null references auth.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  location_coordinates jsonb,
  updated_at timestamp default now()
);

create table if not exists public.bookings (
  id uuid primary key default gen_random_uuid(),
  turf_id uuid not null constraint fk_turf references public.turfs(id) on delete cascade,
  turf_name text not null,
  user_id uuid not null constraint fk_user references auth.users(id) on delete cascade,
  user_name text not null,
  user_email text not null,
  user_phone text not null,
  booking_date date not null,
  start_time time not null,
  end_time time not null,
  total_amount numeric not null,
  payment_status text default 'pending' constraint bookings_payment_status_check check (payment_status in ('pending', 'completed', 'failed')),
  booking_status text default 'confirmed' constraint bookings_booking_status_check check (booking_status in ('confirmed', 'cancelled', 'tentative')),
  created_at timestamptz not null default timezone('utc', now()),
  updated_at timestamptz not null default timezone('utc', now()),
  booking_range tsrange generated always as (
    tsrange(booking_date::timestamp + start_time::interval, booking_date::timestamp + end_time::interval, '[)')
  ) stored,
  payment_method varchar constraint bookings_payment_method_check check (payment_method in ('cash', 'online')),
  razorpay_order_id varchar,
  razorpay_payment_id varchar,
  cancelled_at timestamptz,
  cancellation_reason text,
  refund_amount numeric,
  owner_settlement_status text default 'pending',
  settled_at timestamptz,
  platform_fee numeric,
  payout_amount numeric,
  payment_mode varchar default 'full',
  advance_amount numeric,
  remaining_amount numeric,
  constraint no_overlapping_bookings exclude using gist (turf_id with =, booking_range with &&) where (booking_status = 'confirmed')
);

create index if not exists idx_profiles_role on public.profiles (role);
create index if not exists idx_bookings_user_id on public.bookings (user_id);
create index if not exists idx_bookings_turf_date on public.bookings (turf_id, booking_date);

alter table public.profiles enable row level security;
alter table public.turfs enable row level security;
alter table public.bookings enable row level security;

create or replace function public.update_updated_at_column() returns trigger language plpgsql as $$
begin
  new.updated_at = timezone('utc', now());
  return new;
end $$;

create or replace trigger update_bookings_updated_at before update on public.bookings
  for each row execute function public.update_updated_at_column();

create or replace function public.check_single_superadmin() returns trigger language plpgsql as $$
begin
  if new.role = 'superadmin' and exists (
    select 1 from public.profiles where role = 'superadmin' and id <> new.id
  ) then
    raise exception 'Only one super admin account is allowed';
  end if;
  return new;
end $$;

create or replace trigger enforce_single_superadmin before insert or update on public.profiles
  for each row execute function public.check_single_superadmin();
