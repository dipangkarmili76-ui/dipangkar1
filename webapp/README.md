# DIPANGKAR WebApp

A mobile-friendly, original DIPANGKAR AI workspace. This is an additive web project under `webapp/`; it does not replace or modify the Android app at the repository root.

## Included

- Responsive dark command-center interface with animated orb and reduced-motion support.
- Sign-in, sign-up (configurable), sign-out, and per-account chat history.
- Server-side integrations for OpenRouter, xAI Grok, and Google Gemini.
- Password hashing with Node.js `scrypt`; random opaque sessions stored as SHA-256 digests; HttpOnly + SameSite=Strict session cookies.
- Encrypted local database option using AES-256-GCM, atomic file writes, rate limits, request-size limits, same-origin mutation checks, and browser security headers.
- No API keys or database credentials are included in the repository or browser JavaScript.
- Zero runtime npm dependencies; Node.js built-ins only.

## Run on Android / Termux or a computer

1. Install Node.js 20.9 or newer.
2. Open a terminal in `webapp/` and run:

   ```sh
   cp .env.example .env
   openssl rand -hex 32
   ```

3. Put the generated 64-character value in `DATA_ENCRYPTION_KEY` in `.env`.
4. Add at least one real key to `OPENROUTER_API_KEY`, `XAI_API_KEY`, or `GEMINI_API_KEY`.
5. Set the corresponding model ID in `OPENROUTER_MODEL`, `GROK_MODEL`, or `GEMINI_MODEL`. Use a model ID that your provider account currently allows.
6. Run `npm run check`, then `npm start`.
7. Open `http://127.0.0.1:4173` on the same device.

There is no `npm install` step.

## Production deployment checklist

Use a Node.js host that provides HTTPS and persistent disk (or replace the local JSON store with a managed database before horizontal scaling). Configure all of the following as private environment variables in the host dashboard, not in GitHub source files:

- `NODE_ENV=production`
- `HOST=0.0.0.0`
- `APP_ORIGIN=https://your-real-domain.example`
- `ADMIN_EMAIL=your-owner-email`
- `ADMIN_PASSWORD` (unique, randomly generated, 16+ characters)
- `DATA_ENCRYPTION_KEY` (64 hex characters; back it up separately)
- One or more provider API keys
- `ALLOW_REGISTRATION=false` until your signup policy, quotas, and abuse controls are ready

If TLS terminates at a reverse proxy, set `TRUST_PROXY=true` only when that proxy is yours and overwrites `X-Forwarded-Proto`. Keep persistent storage mounted at `data/`. Back up the database and encryption key separately. Do not run multiple server instances against the same JSON file.

The app uses HTTPS in production (Secure cookies and HSTS). Do not expose a production instance over plain HTTP. Provider requests are made server-to-server; browser code never receives provider keys.

## Database and Firebase

The current implementation includes a small single-instance database stored in `data/store.json`; set `DATA_ENCRYPTION_KEY` to protect the file with AES-256-GCM. It is not Firebase and is not intended for multi-instance or large-scale public SaaS use. For a public multi-user launch, migrate the data layer to Firestore or PostgreSQL with proper per-user access rules, backups, quotas, and monitoring. A Firebase project cannot be provisioned from this repository: it must be created in your Google account, and its service credentials must be added privately to the hosting provider. Never paste a Firebase service-account JSON or private key into GitHub, source code, or chat.

## Security limits — read before publishing

No website can be guaranteed “unhackable”. This starter adds common baseline protections, but it has not had an independent penetration test, production load test, or a live cloud deployment audit. The built-in local JSON database is suitable only for development and a small single-instance test. Before inviting the public, use a managed database, email verification, password reset, stronger account abuse controls, per-user/token spending quotas, backups, centralized logging, dependency/security scanning, and an independent security review.

Users share the provider API keys configured by the owner, so their usage can spend the owner's provider balance. Keep signup closed until quotas and usage policies are implemented.

## Files

- `server.js` — API server, auth/session handling, encryption, AI provider adapters, static hosting, and security headers.
- `public/` — client interface and assets. No secret values belong here.
- `.env.example` — safe configuration template.
- `data/` — created at runtime; database files are excluded from Git.
