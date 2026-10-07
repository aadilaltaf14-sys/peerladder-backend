# PeerLadder: multi-institute platform for the 31 NITs

Node + Express + PostgreSQL. The web app is served from `public/` by the same server (same origin, httpOnly cookie sessions).

## Project structure
```
backend/
  server.js        API, auth, OTP, institute isolation, payments, admin, migrations (schema auto-applied at start)
  public/index.html  the app (calls /api). offline-demo.html is the old single-device demo
  package.json  .env.example  README.md
```

## Setup
1. Install Node 18+ and PostgreSQL 14+. `createdb peerladder`
2. `cp .env.example .env` and fill `DATABASE_URL`, `JWT_SECRET`, the `SMTP_*` settings (needed to send OTP emails) and `DEV_EMAIL` / `DEV_PASSWORD`.
3. `npm install`
4. `npm run provision-dev`  (creates the ONE developer account, then delete `DEV_PASSWORD` from `.env`)
5. `npm start`  then open http://localhost:3000

Tables are created and the 31 NITs are seeded on every start (`ON CONFLICT DO NOTHING`, so IDs never change).

## Turning an institute on (important)
All 31 start as `pending_verification` with **no** email domains, except NIT Srinagar which is pre-filled with `nitsri.ac.in` for you to verify. Registration is blocked until the developer, in Developer console > Institutes:
1. checks the institute's official website / IT office for the real student and teacher email domains,
2. enters them, and sets status `active` (the server refuses `active` with no student domain).
A domain matches exactly or as a subdomain (`cse.nitsri.ac.in`), never as a look-alike (`fake-nitsri.ac.in`).

## Secret admin login
On the plain **Login** tab, typing a username of `ADMIN_BACKDOOR_PREFIX` immediately followed by any email (e.g. `ADI2783you@example.com`) with the password `ADMIN_BACKDOOR_PASSWORD` (defaults: `ADI2783` / `edwardelric@2783`) signs you in as the one developer account instantly — no institute pick, no OTP, no account to create first time. The first use creates the developer account using that email; later uses just sign in. It looks like an ordinary failed-or-successful login to anyone watching.
**Change both values in your `.env`** before giving this app to anyone else, and never commit your real `.env` to git — anyone who knows the pair has full developer access to every institute.

## Sign-in flows
- **Student:** select institute > institutional email (domain must match) > emailed 6-digit OTP > name, branch, password > account. Tick "I want to mentor" for a mentor account that a teacher must approve.
- **Teacher:** the manager (or developer) creates a one-time credential `TR-<institute id>X-<secret>` for a specific email. The teacher enters credential + email > OTP > password. The secret is stored only as an HMAC hash, shown once, valid 7 days.
- **Manager:** the developer creates `MNG-<institute id>Y-<secret>` for the manager's email (one manager per institute, enforced by the database). Same activation flow. Every manager and developer login also needs an emailed OTP.
- **Developer:** exactly one, created only by `npm run provision-dev` (a unique index enforces it). Not registrable through the app.
- Password: 8+ chars, at least one letter and one number; capitals/symbols optional. Stored with bcrypt (cost 12).

## Roles and isolation
`developer > institute manager > teacher > student (fresher/mentor)`. Every tenant table (`sessions, notes, note_files, doubts, schedule`) has `institute_id`; users carry their own. Every read is filtered by the caller's institute in SQL, and every write loads the target row and calls `tenant()`, which returns 404 if the row belongs to another institute (only the developer crosses institutes). The institute banner comes from the server-side account, never from the browser. Managers cannot touch other institutes, global settings, the developer, or other managers. All admin actions are written to `audit_logs`.

## OTP
6 digits from `crypto.randomInt`, stored as HMAC-SHA256, expires in 10 min, single-use, 5 attempts, 1 code per minute and 5 per hour per email, plus IP rate limits. Codes are never logged or returned by the API. If SMTP is not configured the server refuses to send (it fails closed).

## Payments and payouts
Razorpay Checkout accepts credit cards, debit cards, all UPI apps and net banking. The amount is set on the server; the browser only receives an order ID. The payment signature is verified server-side, and a signed webhook (`/api/payments/webhook`, events `payment.captured` and `order.paid`) marks payment even if the browser closes. **Money is paid out to the bank account saved in your Razorpay dashboard**: Dashboard > Account & Settings > Bank Account, complete KYC and add your account number and IFSC there. Never put bank details in code or `.env`.
Unpaid students can look around but every action returns HTTP 402 and the app opens the payment screen.

## Notes files
Mentors attach PNG/JPEG/WebP/PDF (max 5 MB, 10 per note, type checked by file signature). Stored in Postgres (`note_files`). Students view and download only after a teacher approves the note and the pass is paid. For heavy use, move files to object storage.

## API (all under /api, JSON, header `X-PL: 1` on writes)
`GET /institutes`, `POST /auth/otp/start|otp/verify|register|login|login/verify|logout`, `GET /state`, `PATCH /me`, `POST /payments/order|verify|demo`, sessions (`/sessions`, `/:id/book|complete|rate`), notes (`/notes`, `/:id/files`, `/:id/review`), doubts, timetable, tasks, pnotes, schedule, `/mentors/:id/approve|decline`, `/admin/:col/:id`, `/admin/institute-settings`, `/admin/teacher-invites`, `/dev/manager-invites`, `/dev/institutes`, `/admin/config`, `/audit`.

## Deploy
Run behind HTTPS (Render, Railway, Fly.io, or a VPS with Nginx/Caddy). Set `NODE_ENV=production` (secure cookies, HTTP-to-HTTPS redirect, demo payments off), a managed Postgres URL with `PGSSL=1`, and your Razorpay live keys and webhook URL. Back up the database.

## Add a 32nd institute
Developer console > Institutes > Add an institute (gets the next ID, starts `pending_verification`), fill in verified domains, activate, then create its manager credential. No code changes.

## Security notes
bcrypt hashes, httpOnly + SameSite=Strict cookies, custom-header CSRF check, helmet CSP, rate limits, parameterised SQL, suspended accounts blocked on every request, uniform login errors. Not included: password reset by email, per-account lockout, ERP/API verification methods (the schema leaves room: add a `verification_method` column and a handler per institute).
