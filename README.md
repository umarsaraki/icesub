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

## Deploying and keeping variables
- After each deploy open `https://YOUR-WORKER-URL/version`. It shows the live version (2.1), the features in it and whether the database, `SECRET`, `ADMIN_KEY` and `ADMIN_EMAIL` are set (never their values). If the version is old, the new files are not what Cloudflare deployed.
- Cloudflare treats `wrangler.toml` as the source of truth, so plain-text variables typed only in the dashboard are removed on every deploy. Fix: add `keep_vars = true` as a top-level line in `wrangler.toml`, and add `SECRET` and `ADMIN_KEY` in the dashboard with the type **Secret**. Keep `ADMIN_EMAIL` in `[vars]`.
- Never change `SECRET` once customers use the app: saved Flutterwave keys and sign-ins depend on it.
- If `SECRET` or the database is missing, the app now says what is missing instead of failing silently.

## Exchange, login pause, fingerprint confirmation, roles, languages
- Exchange: customers pick a currency Admin has enabled (Admin > Exchange), enter an amount and get a quote. The rate is read from Flutterwave (`/v3/transfers/rates`, GHS per 1 unit of the paying currency); Admin cannot type rates. The quote shows rate, Admin's fee (fixed or percentage, one default plus an optional own fee per currency), total payment, GHS received and a 10-minute expiry; it is locked once created. Paying needs the Transaction PIN (or fingerprint), then opens Flutterwave checkout. The webhook re-verifies the payment (status, currency, amount, reference) and credits the quoted GHS to the Exchange Wallet only. A different amount or currency is never credited: it waits in Admin > Exchange for a decision with a written reason.
- Flutterwave's transfer rate is an estimate that Flutterwave updates a few times a day. Before opening Exchange, confirm with Flutterwave that your merchant account accepts each currency as payment and settles it in GHS.
- Login: after 5 wrong passwords login pauses for 15 minutes (stored in the database; even the right password is refused during the pause). Login Security shows the real last login, its method (password or fingerprint) and device. Failed logins and pauses appear in Security Activity.
- Fingerprint: with Fingerprint Login on, Security & Privacy offers "Confirm purchases with fingerprint". The phone signs a one-time challenge, the server checks the signature and accepts it once for a single transaction. The PIN always works. No fingerprint data is stored.
- Admin roles: Super Admin (ADMIN_KEY), Finance Admin (finance pages only), Read-only Admin (finance pages, view only), Support Admin (support desk only, no financial pages or wallet balances) and Support agents. Create them in Admin > Agents.
- Settings has English, Hausa and Yoruba (menus, Home, Profile and Settings are translated; the Hausa and Yoruba text should be checked by a native speaker) and notification preferences (security alerts are always sent).

## Dashboards, transfers, bank withdrawals, referral and security
- Every feature opens as its own full page with its own recent history and a "View all" page: Fund Wallet, Exchange, each service, Card (Data Card and Airtime Card, closed until a provider is connected), Withdraw, Wallet Management, Referral, Bank Account.
- Home shows 9 service tiles (7 services, Card, Referral).
- Internal transfers: Main to another user's Main Wallet and Exchange to another user's Exchange Wallet, free and instant, found by email, username or phone number. Exchange to My Main Wallet is also free and instant. A transfer needs the Transaction PIN, is done in one database transaction and cannot run twice (idempotency key).
- Bank withdrawals come from the Exchange Wallet only, go to a saved and verified bank account, use the Admin withdrawal fee (fixed or percentage with minimum and maximum, set in Admin > Fees) and are paid manually from Admin > Finance. The fee that applied is saved on each request.
- Referral: Admin > Referral sets the rules (registration, deposit or both, minimum deposit, one/several/first deposit, rewards, wallet, dates, limits). Rewards are paid once, only after verified deposits in the ledger. Referrer and referred customer on the same device are held for Admin review. CSV export included.
- Security & Privacy: change PIN, change password (signs out other phones), registered devices (remove a phone and it is signed out), login security, security activity. Profile Information edits name, username, email and phone (current password needed for username, email and phone).
- Settings (gear icon on Profile): theme (light, dark, system), text size, reduce motion, app information and storage. They are saved on the phone.
- Terms & Privacy text is written by Admin in Admin > Documents.
- Login and registration were not changed.

## Keys, webhook and admin email (Admin panel > Integrations)
- Open `/admin`, sign in as Super Admin with ADMIN_EMAIL and ADMIN_KEY. Integrations tab: paste the Flutterwave secret and public keys, generate the webhook secret hash, copy the webhook URL, add provider keys (they appear to provider code as `env.NAME`), and press Test connection.
- Saved keys are encrypted in D1 with the `SECRET` variable and are never shown again. Do not change `SECRET`, or saved keys become unreadable and must be entered again. A value saved in the panel wins over a Cloudflare variable with the same name.
- `ADMIN_EMAIL` is a plain variable. Add it under `[vars]` in wrangler.toml (`ADMIN_EMAIL = "you@example.com"`). When it is set, Super Admin sign-in needs that email plus ADMIN_KEY; when it is empty only ADMIN_KEY is needed. Repeated wrong attempts lock sign-in for ten minutes.
- Webhook URL is always `https://YOUR-DOMAIN/api/flw/webhook`, built from the domain you are using. After a domain change open `/admin` on the new domain, copy the URL and paste it in Flutterwave (Settings, Webhooks). Redirects also follow the current domain, so `APP_URL` is no longer needed.
- Fund Wallet / Deposit: each customer generates one static GHS virtual account (Flutterwave). The webhook is checked with the secret hash, every payment is re-verified with Flutterwave (status, GHS, reference, amount) and the verified amount is credited to the Main Wallet once. Anything unmatched or unverifiable is held in Admin > Finance > Deposits needing review; crediting needs a written reason and is ledgered and audited.
- Withdrawals are manual: Admin > Finance. Mark as paid needs the bank transfer reference; Reject needs a reason and releases the funds.
- Still open from the full specification: Exchange rates from Flutterwave (they are still set by Admin), fixed fees, Finance/Support/Read-only admin roles, customer bank accounts.

## Profile
- The Profile tab shows the real name, username, account status and the two real wallet balances (Main and Exchange, in GH₵) from `/api/me`. Each wallet has View History, which opens that wallet's history. The eye button hides balances.
- The six menu items each open their own page (Personal Information, Security & Privacy, Bank Account, Wallet Management, Terms & Privacy) except Help & Support, which opens the Support Center. Bank Account and Terms & Privacy are placeholders until their specifications arrive. The settings icon opens Security & Privacy.
- Profile picture: camera button to take, choose or remove a photo. Stored in the `avatars` table, only the owner can read it (`/api/profile/avatar`).
- Log Out asks for confirmation, then `/api/logout` ends the session on the server: every token issued before that moment stops working (`users.sess_min`).
- The notification bell appears on Home only.

## Live chat support (Support tab)
- Customers pick a topic (and optionally a Transaction ID), then chat. Until a human answers, every reply is from **ICEsub Support Bot**; human replies always show as **ICEsub Support Human** (agents' real names are never shown to customers).
- The bot answers from the FAQ table (editable in the dashboard), explains the status of the customer's own transactions, warns against sharing PIN/password/OTP, and never sees other customers' data. It goes silent after the first human reply.
- Agent availability is real: an agent counts as available only if their status is Online AND their dashboard polled in the last 45 seconds. Chats are auto-assigned to the least busy available agent (up to their max chats); otherwise the customer waits in a queue with a real position. When the team is offline the customer can leave a message and is notified when a human replies.
- Files: the support backend lives inside `worker.js`; the support dashboard lives inside `index.html` (between the `<!--ICESUB_ADMIN-->` markers, next to the customer app between `<!--ICESUB_APP-->`). Do not delete those marker comments.
- Dashboard: open `/admin` on your Worker URL. Super Admin signs in with `ADMIN_KEY` and creates agents (Agents tab). Roles: agent (own chats), supervisor (all chats, assign, reopen, read-only wallet balances), super (agents, FAQ, contact info, audit log). Agents can never change wallet balances.
- Messages sync by fast polling (about every 2 seconds while a chat is open), with idempotent message IDs so reconnects never duplicate. Images are checked (JPG/PNG/WebP, 700 KB) and stored in D1; image files are cleared after 90 days.
- Not built yet: WebSocket push (needs Durable Objects), mobile push notifications (needs VAPID keys and a service worker), R2 file storage, shift enforcement (shift is a note).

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
