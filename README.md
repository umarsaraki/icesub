# icesub

SMART • FAST • RELIABLE. Ghana digital services and payments on Cloudflare Workers + D1.

## Files
- `index.html` customer app (mobile first)
- `worker.js` backend API, wallets, ledger, Flutterwave, admin API
- `provider.js` all service providers (add them here after you get the docs)
- `wrangler.toml`, `package.json` Cloudflare config

## Deploy
1. `npm install`
2. `npx wrangler login`
3. `npx wrangler d1 create icesub` then paste the `database_id` into `wrangler.toml`
4. Set `APP_URL` in `wrangler.toml` to your live URL
5. Set secrets: `npx wrangler secret put SECRET`, `FLW_SECRET`, `FLW_HASH`, `ADMIN_KEY`
6. `npm run deploy` (tables are created automatically on first request)
7. In the Flutterwave dashboard set the webhook URL to `https://YOUR-URL/api/flw/webhook` and the same secret hash as `FLW_HASH`

## How money is protected
- Two wallets only: Main and Exchange. Amounts are stored in pesewas (integers).
- Every movement writes a ledger row, in one atomic batch with the balance change.
- Wallets are credited only after the backend verifies the payment with Flutterwave (amount and currency checked). Credits happen once, even if the webhook and the return page both fire.
- A purchase is charged first; if the provider says failed it is refunded once; if unknown it stays pending.
- No OTP. Password (min 6 characters, any mix) and a separate 4-digit transaction PIN. Both are hashed (PBKDF2). 5 wrong tries locks the account or PIN until admin unlocks.
- Register with full name, phone, username, email, password, PIN and an optional referral code. Login accepts phone, email or username.
- Fingerprint login uses the phone's own biometric (WebAuthn). icesub stores only a public key, never fingerprint data. It is offered after a login, only on supported phones, needs HTTPS (workers.dev is HTTPS), and can be turned off in Profile > Security. Password login always works.
- Forgot Password creates a support ticket; an admin verifies the customer and resets it with `/api/admin/user`.
- Referral: every account gets a code; a new account can enter one (or open an invite link `/?ref=CODE`). Own code is rejected. Referral rewards are not built yet.

## Transaction and History (two separate sections)
- **Transaction** (bottom navigation) answers "what did I buy and was it delivered?". It lists service purchases only, with category chips, summary counts, search (ID, recipient phone, provider reference), filters (status, dates, amount), Load More paging and a details page with receipt download/share.
- **History** (Home > History) answers "what happened to my wallet money?". It reads the ledger of the Main or Exchange wallet: deposits, purchases, exchange credits, withdrawal holds and releases, refunds and adjustments, each with the balance before and after.
- Every ledger row stores `bal_after`, so history details show the previous and new balance. Rows made before this update show "Not recorded".
- A service purchase and its ledger rows share the same ID, so both sections link to each other. Old databases are upgraded automatically on the first request.
- Providers may return `token` from `run()` (electricity token, exam PIN). It is saved with the transaction and shown only to its owner.

## Before opening exchange
Set rates and fees (admin API below). Exchange stays closed until at least one currency rate exists. Confirm with Flutterwave which currencies, methods, fees and settlement your account supports.

## Admin API
Send header `x-admin-key: YOUR_ADMIN_KEY`.
- `GET /api/admin/overview`
- `POST /api/admin/settings` body `{"rates":{"USD":15.5,"GBP":19.5,"EUR":16.5},"fee_pct":3,"wd_fee_pct":1}`
- `GET /api/admin/withdrawals`, `POST /api/admin/withdrawal` body `{"id":"W...","status":"approved|processing|paid|rejected","note":""}` (rejected returns the money)
- `POST /api/admin/user` body `{"phone":"024...","status":"suspended","password":"new","pin":"1234"}` (also unlocks the account)
- `POST /api/admin/adjust` body `{"phone":"024...","wallet":"main|exchange","amount":-5,"reason":"..."}` (audited ledger entry, never below zero)
- `GET /api/admin/transactions?q=&status=` search every customer's transactions by ID, provider reference, recipient or phone
- `GET /api/admin/ledger?phone=024...` balances and the last 100 wallet movements of one customer
- `GET /api/admin/tickets`, `POST /api/admin/ticket` body `{"id":1,"reply":"..."}`

## Providers
Open `provider.js`, follow the steps in the comments, and flip `enabled` to `true` per service. Disabled services show "Soon" and cannot be bought.

## Not built yet
Admin dashboard screen (the API is ready), push/SMS notifications, edit profile, change password/PIN, CSV export, scheduled reconciliation.
