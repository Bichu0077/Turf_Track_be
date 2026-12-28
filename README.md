# TurfTrack API

Express API for booking sports turfs: accounts, slot booking, online payments with refunds, and payouts to turf owners. Data and sign-in are in Supabase, payments go through Razorpay. The web app is in a separate repository.

## Run it

Needs Node 20 or later.

```bash
npm ci
cp .env.example .env   # then fill it in
npm run dev            # http://localhost:3000
```

Run the files in `supabase/migrations` in order, in the Supabase SQL editor. On a project that already has the tables, only the newest file is needed. They are safe to run again.

## Test it

```bash
npm test
npm run lint
node --test --test-name-pattern="refunds" tests/payments.test.js   # one group
```

The tests call the real API. Behind it is an in-process Postgres with the real migrations applied, a local mail server, and a stand-in for Razorpay that enforces its rules. They never read `.env`, so they cannot reach live services.

## How it works

```
routes/      HTTP: check the request, call a service, map the response
services/    booking, payment, email, sign-in and one-time code logic
middleware/  authentication, rate limits, error forwarding
mappers/     database rows (snake_case) to API responses (camelCase)
utils/       time rules, CSV, search, validation helpers
supabase/    database migrations
```

**Access.** The API uses Supabase's service role, which skips row-level security, so every ownership check is in the route. The migrations block the public keys from reading the tables directly.

**No double bookings.** The API checks for overlaps to give a clear message, but the guarantee is a Postgres exclusion constraint on confirmed bookings.

**Payments.** An online booking is saved only after payment. The browser (`/verify`) and Razorpay (`/webhook`) both report a payment, and `fulfilOrder` handles either in any order, giving one booking per payment. If the slot was taken meanwhile, the customer is refunded automatically.

**Refunds.** Cancelling at least 2 hours before the start refunds in full. If Razorpay refuses, for example because the account balance is too low, the booking is still cancelled and the refund is listed as pending for the super admin to retry.

**Time.** Bookings are in Indian time (`+05:30`), whatever timezone the server uses.

**One-time codes.** Sent by email only; there is no SMS. Codes are hashed and pending details are encrypted. Each code allows 5 attempts, and the database limits how many codes one address can be sent.

## Razorpay webhook

In Razorpay, open Account & Settings > Webhooks and add:

- URL: `https://<your-api>/api/payments/webhook`
- Event: `payment.captured`
- Secret: the same value as `RAZORPAY_WEBHOOK_SECRET`

Without it, a customer who closes the page straight after paying gets no booking.

## Endpoints

Send `Authorization: Bearer <token>` where a role is listed. Errors are `{ "message": "..." }`.

| Endpoint | Access |
|---|---|
| `POST /api/auth/register/start`, `/verify`, `/resend` | Public |
| `POST /api/auth/login` | Public |
| `POST /api/auth/forgot-password`, `/verify`, `/resend`, `POST /api/auth/reset-password` | Public |
| `GET /api/auth/email-available` | Public |
| `GET`, `PUT`, `DELETE /api/auth/me` | Signed in |
| `POST /api/auth/me/email`, `/verify` (change email) | Signed in |
| `POST /api/auth/change-password`, `GET /api/auth/activity` | Signed in |
| `GET /api/turfs/public`, `/:id`, `/:id/availability` | Public |
| `GET /api/turfs/mine`, `POST /api/turfs`, `PUT`, `DELETE /api/turfs/:id` | Turf owner |
| `POST /api/bookings`, `GET /api/bookings/mine`, `POST /api/bookings/:id/cancel` | Signed in |
| `GET /api/bookings` | Turf owner (own turfs) |
| `POST /api/payments/create-booking-with-payment`, `/create-order`, `/:id/pay-later`, `/verify` | Signed in |
| `POST /api/payments/webhook` | Razorpay signature |
| `GET /api/superadmin/overview`, `/bookings`, `/payments`, `/turfs`, `/users`, `/activity-logs` | Super admin |
| `GET /api/superadmin/export/:type`, `/pending-transfers`, `/pending-refunds`, `POST /mark-owner-paid`, `/pending-refunds/:id/retry` | Super admin |

## Known limits

- Request limits (sign-in, bookings) are counted in each server's memory. On a serverless host they are looser than the numbers suggest; a shared store such as Redis would fix that.
- Turf images are stored in the database as base64. Supabase Storage would be faster.
