# DIPANGKAR WebApp

DIPANGKAR's website UI and API. The original Firebase/Node implementation remains available in \`server.js\`; the zero-budget deployment path uses Cloudflare Workers + D1 and does not require Google Cloud Run or a Google billing upgrade.

## Free-tier deployment path

This is a low-cost starter path, not a promise of unlimited free service. Cloudflare free quotas and AI-provider quotas can change. Requests or database operations can be limited when quotas are exhausted. AI provider calls may separately cost money; use only a provider/model whose current account terms show a free allowance and configure provider-side limits.

### 1. Create D1 database

In Cloudflare dashboard, open **Workers & Pages → D1 SQL database → Create database**. Name it \`dipangkar-db\`. Copy its database ID into \`wrangler.toml\`, replacing \`REPLACE_WITH_D1_DATABASE_ID\`.

### 2. Configure Worker secrets and variables

Use the Worker settings dashboard (Settings → Variables and Secrets) or Wrangler secrets. Never commit or paste secret values into GitHub issues, source code, or chat.

Required secrets:
- \`ADMIN_EMAIL\`: the owner email address.
- \`ADMIN_PASSWORD\`: a unique password (at least 16 characters recommended).

Optional AI secrets:
- \`OPENROUTER_API_KEY\`, \`XAI_API_KEY\`, \`GEMINI_API_KEY\`.

Optional non-secret variables:
- \`APP_ORIGIN\`: exact deployed HTTPS origin.
- \`OPENROUTER_MODEL\`, \`GROK_MODEL\`, \`GEMINI_MODEL\`.
- \`ALLOW_REGISTRATION=false\` until public signup controls are reviewed.
- \`MAX_DAILY_MESSAGES_PER_USER=20\`.

The first login with matching \`ADMIN_EMAIL\` and \`ADMIN_PASSWORD\` creates the owner record. Keep these values private. Do not share an API key or password with anyone.

### 3. Apply database schema

Run from the \`webapp\` directory after installing Wrangler and authenticating to your own Cloudflare account:

\`\`\`sh
npx wrangler d1 migrations apply dipangkar-db --remote
\`\`\`

### 4. Deploy

\`\`\`sh
npx wrangler deploy
\`\`\`

The Cloudflare dashboard can also connect this repository and deploy the Worker. The repository does not contain Cloudflare account credentials or deployment tokens.

## What the Worker supports

- Static website assets served from the same origin.
- Login, logout, owner bootstrap on first login, and optional signup.
- Per-user chats and message history stored in D1.
- Server-side OpenRouter, xAI Grok and Gemini API adapters.
- Password hashing with PBKDF2-SHA-256, random session tokens stored only as SHA-256 digests, HttpOnly/Secure/SameSite cookies, same-origin mutation checks, streamed request-size enforcement, and an atomic per-user daily quota reservation.
- Gemini API authentication uses the `x-goog-api-key` request header rather than placing the key in the URL.

## Important limitations

- This is a migration implementation and must pass CI and live Cloudflare smoke tests before public use.
- There is no independent security audit, production load test, verified provider key, or deployed production URL yet.
- Rate limiting is not yet distributed at the Worker edge; add Cloudflare rate limiting/WAF rules before opening signup.
- No email verification, password reset, account recovery, or user data export/deletion UI yet.
- Do not claim million-user capacity. Downloads are not active users; perform staged load and security testing.
- D1 is a separate database from the existing Firestore database. Existing Firestore records are not automatically migrated.
- The old Firebase database can remain untouched. Do not delete it until data migration and backups are explicitly planned.

## Local validation

\`\`\`sh
node --check worker.js
node --test worker-test.js
\`\`\`

A successful syntax check does not prove that the Worker is deployed or that D1/provider integrations work live.
