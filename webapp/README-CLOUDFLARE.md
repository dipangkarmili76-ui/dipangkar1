# DIPANGKAR WebApp — Cloudflare deployment

This is the Cloudflare Workers + D1 deployment path for the existing DIPANGKAR website. The original Firebase/Node backend and Firestore data remain untouched.

## What is included

- Static DIPANGKAR website assets served by the Worker.
- D1-backed owner login, optional customer registration, chat list, chat history and deletion.
- Server-side OpenRouter, xAI Grok and Gemini API adapters. Provider keys are never sent to the browser.
- PBKDF2-SHA-256 password hashes, random opaque sessions stored as SHA-256 digests, Secure/HttpOnly/SameSite cookies, same-origin mutation checks and security headers.
- Bounded JSON request parsing (256 KiB), D1-backed per-IP/per-email authentication throttling, per-user daily chat quota, and automatic cleanup of expired sessions, old usage records and rate-limit counters.
- Chat messages are committed together only after the provider returns a usable answer. A failed provider request refunds its daily quota reservation.

## Important cost and capacity note

Cloudflare's Free plan has quotas and limits; it is not unlimited. AI provider requests can incur separate charges or exhaust provider quotas. Configure provider-side spending limits and use only API plans whose current terms you understand. This repository does not promise million-user capacity or zero-cost AI inference. Use staged load tests before increasing traffic.

## One-time Cloudflare setup

1. Create or sign in to a Cloudflare account and open **Workers & Pages → D1 SQL database**.
2. Create a D1 database named `dipangkar-db` in the location closest to your users. Copy its database ID.
3. Create a Cloudflare API token for the account with permission to edit Workers Scripts and D1. Keep the token private.
4. In GitHub, open **Settings → Secrets and variables → Actions** and add these repository secrets:
   - `CLOUDFLARE_API_TOKEN`: the scoped Cloudflare API token.
   - `CLOUDFLARE_ACCOUNT_ID`: your Cloudflare account ID.
   - `DIPANGKAR_ADMIN_EMAIL`: the owner email for first login.
   - `DIPANGKAR_ADMIN_PASSWORD`: a unique password of at least 16 characters.
5. Add this repository Actions variable:
   - `CLOUDFLARE_D1_DATABASE_ID`: the D1 database ID copied in step 2.
6. Open **Actions → DIPANGKAR Cloudflare Deploy → Run workflow**. The workflow applies D1 migrations and deploys the Worker. It also configures the owner email/password as Worker secrets.

Do not paste secrets in chat, issues, source code, screenshots or commits. Do not use a personal Cloudflare Global API Key; use a scoped API token.

## AI provider configuration

Add any provider keys you want to use as **GitHub repository Actions secrets** under **Settings → Secrets and variables → Actions → New repository secret**:

- `OPENROUTER_API_KEY`
- `GEMINI_API_KEY`
- `XAI_API_KEY` (optional; xAI Grok API is paid, not a free-tier key)

The manual Cloudflare deployment workflow uploads each configured provider key to Worker secrets. If you add or rotate a key later, run the deployment workflow again to sync it. Alternatively, you can set Worker secrets directly in **Cloudflare Dashboard → Workers & Pages → dipangkar-web → Settings → Variables and Secrets**. Never put provider keys in frontend files or commit them.

Optionally set the matching model variables:
- `OPENROUTER_MODEL`
- `GROK_MODEL`
- `GEMINI_MODEL`

The frontend displays whether a provider is configured. Set an exact model ID supported by that provider. Without a provider secret and model ID, AI chat will not work.

## Owner account and customer registration

The configured owner email and password are used to bootstrap the first admin account on its first successful sign-in. The owner password must be at least 16 characters. The owner email is reserved and cannot be registered as a customer account.

Customer registration is deliberately disabled by default. Do not enable `ALLOW_REGISTRATION` until you have decided how email verification, abuse prevention, privacy terms, support and account recovery will work. If you enable it, use a strong password policy and configure Cloudflare WAF/rate-limiting rules as an extra edge protection layer.

## Deployment workflow

The repository includes a manual GitHub Actions deployment workflow. It:
1. Validates the D1 database ID.
2. Applies remote D1 migrations.
3. Deploys the Worker and static assets.
4. Uploads the owner bootstrap credentials to Worker secrets without printing their values.

To deploy later changes, merge the reviewed code into `main` and run the workflow again. The workflow is manual by design so a code merge cannot unexpectedly publish production changes.

## Verification after deployment

Open the Worker URL and check:
- `/api/health` returns HTTP 200 with `{"ok":true,"service":"DIPANGKAR"}`.
- `/api/status` reports D1 configured and shows which providers are configured (never the secret values).
- Owner sign-in succeeds and `/api/auth/me` returns the owner account.
- Create, open, delete chats and send a prompt through a configured provider.
- Sign out and confirm that protected chat routes return HTTP 401.
- Try a second account only after you deliberately enable registration.

The GitHub CI tests exercise the Worker handler with mock D1 and mocked provider responses. They do not substitute for a live Cloudflare deployment, live provider verification, browser/device testing, independent security review or load testing.

## Local checks

From the `webapp` directory, run:

```sh
npm install
npm run check
npm test
python3 migration-test.py
```

The Node suite checks the Worker handler and existing Node/Firebase server smoke test. The Python suite executes the D1 migration in SQLite and verifies schema constraints, cascade behavior, authentication throttling SQL and atomic daily quota reservation.

## Operational limitations

- No email verification, password reset, account recovery, user data export or account deletion UI is included yet.
- There is no billing/subscription system or customer plan enforcement in this website.
- D1 and Firestore are separate databases. Existing Firestore users/chats are not automatically migrated. Keep the Firebase backend and its data until you have a tested export, backup and migration plan.
- The first owner login bootstraps the admin account. Keep the owner password private and do not lose it.
- Do not announce production readiness until live sign-in, provider, backup/restore and security checks have passed.
