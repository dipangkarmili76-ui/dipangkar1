# DIPANGKAR WebApp

A responsive DIPANGKAR AI workspace. The website backend is isolated under the webapp folder; the Android project at the repository root is not modified by this backend change.

## Features

- Responsive dark AI workspace with animated core and reduced-motion support.
- Sign-in, sign-up, sign-out and private per-user conversation history.
- Server-side OpenRouter, xAI Grok and Google Gemini adapters. Provider keys are never sent to browser code.
- Firestore-backed user, session, chat, message and daily-usage records.
- Passwords hashed with Node.js scrypt; session tokens are random and only SHA-256 digests are stored.
- HttpOnly, SameSite=Strict cookies, same-origin mutation checks, rate limits, request size limits and browser security headers.
- Distributed login/signup throttling and a Firestore transaction-based per-user daily message quota.
- No client-side access to Firestore; the server uses Firebase Admin SDK.

## Important status

This is a production-oriented foundation, not a guarantee that 1,000,000 downloads or concurrent users are already supported. There has been no independent penetration test, production load test, Firebase project provisioning, live API-key verification or public deployment. Keep registration closed until setup and testing are complete.

Account login currently uses app-managed scrypt password authentication stored in Firestore. Firebase Authentication is not integrated in this version. Add email verification and password reset before public launch.

The server uses the Firebase Admin SDK and Google Application Default Credentials. On Cloud Run, attach a dedicated runtime service account with the minimum required Firestore permissions. Do not place service-account JSON, AI API keys, or private credentials in GitHub or browser code.

## Requirements

- Node.js 24.12 or newer.
- A Firebase project with Cloud Firestore created.
- A service identity allowed to read and write Firestore.
- At least one AI provider key for chat functionality.

## Firebase setup

1. Open https://console.firebase.google.com/ and create a project named DIPANGKAR, or select your existing project.
2. Open Build → Firestore Database → Create database. Select production mode and choose a location close to your backend. Choose carefully because a Firestore database location cannot be changed later.
3. Open Project settings → General and copy the Project ID into FIREBASE_PROJECT_ID.
4. From this folder, run `firebase deploy --project YOUR_FIREBASE_PROJECT_ID --only firestore:rules,firestore:indexes` after installing and signing into the Firebase CLI. The rules deny all direct browser access; only the authenticated server using Admin SDK can access the data.
5. For local development only, create/download a service-account credential from your Google Cloud project, store it outside this repository, and set GOOGLE_APPLICATION_CREDENTIALS to its local file path. Never commit that JSON file.
6. For Cloud Run, do not download a key. Attach a dedicated runtime service account and grant roles/datastore.user. If using Secret Manager, grant that service account roles/secretmanager.secretAccessor for the required secrets.

## Local run

From this directory, create .env from .env.example. Set FIREBASE_PROJECT_ID, GOOGLE_APPLICATION_CREDENTIALS, ADMIN_EMAIL, and ADMIN_PASSWORD. Add one or more AI provider keys and corresponding model IDs.

~~~sh
cp .env.example .env
npm install
npm run check
npm test
npm start
~~~

Open http://127.0.0.1:4173. The local machine must be able to reach Google APIs. Do not share your .env or credentials.

## Cloud Run deployment (India region example)

Cloud Run is used for the stateless Node.js backend; Firestore stores shared data across instances. Start with a low maximum instance count and raise it only after load testing and budget alerts.

1. In Google Cloud, link billing to the project if Cloud Run or other services require the Blaze/pay-as-you-go plan. Configure a monthly budget and billing alerts before deploying.
2. Enable Cloud Run, Cloud Build, Artifact Registry and Firestore APIs.
3. Create a dedicated runtime service account. Grant roles/datastore.user and roles/secretmanager.secretAccessor only for the required resources.
4. Store the owner password and AI provider keys in Secret Manager.
5. From a trusted terminal with Google Cloud CLI authenticated, run from this webapp folder (replace the placeholders):

~~~sh
gcloud run deploy dipangkar-web \
  --source . \
  --region asia-south1 \
  --service-account YOUR_RUNTIME_SERVICE_ACCOUNT \
  --allow-unauthenticated \
  --max 3 \
  --memory 1Gi \
  --cpu 1 \
  --timeout 120 \
  --set-env-vars NODE_ENV=production,HOST=0.0.0.0,PORT=8080,FIREBASE_PROJECT_ID=YOUR_FIREBASE_PROJECT_ID,APP_ORIGIN=https://YOUR_DOMAIN,ADMIN_EMAIL=YOUR_OWNER_EMAIL,ALLOW_REGISTRATION=false,MAX_DAILY_MESSAGES_PER_USER=20 \
  --set-secrets ADMIN_PASSWORD=YOUR_ADMIN_PASSWORD_SECRET:latest,OPENROUTER_API_KEY=YOUR_OPENROUTER_SECRET:latest,XAI_API_KEY=YOUR_XAI_SECRET:latest,GEMINI_API_KEY=YOUR_GEMINI_SECRET:latest
~~~

If a provider is unused, omit its secret mapping. Connect a custom HTTPS domain after the first successful deployment and set APP_ORIGIN to the exact HTTPS origin. Do not enable signup until email verification, user policies, cost limits and monitoring are ready.

## Firestore data layout

- users/{sha256-email} — account profile and scrypt password hash.
- sessions/{sha256-session-token} — session digest, user ID and expiry.
- users/{userId}/chats/{chatId} — conversation metadata.
- users/{userId}/chats/{chatId}/messages/{messageId} — messages.
- users/{userId}/usage/{yyyy-mm-dd} — daily chat allowance counters.
- _rateLimits/{sha256-key} — shared signup/login rate-limit counters.

Firestore security rules intentionally deny browser access. User authorization is enforced by the server before accessing a user's chat path. Enable Firestore TTL for sessions.expiresAt, _rateLimits.until and usage.expiresAt by deploying the included indexes configuration. Daily usage counters expire after 30 days.

## Capacity and cost

Firestore, Cloud Run, network egress and AI-provider usage are quota/billing based. Firestore's free tier is limited (currently 1 GiB stored data, 50,000 reads/day, 20,000 writes/day, 20,000 deletes/day and 10 GiB outbound transfer/month). Firebase Authentication and Hosting quotas are separate products and do not make AI inference free. Cloud Run has a monthly no-cost request/compute allowance, but production scale may exceed it. Review official pricing and create billing alerts before inviting users.

A target of 1,000,000 downloads is a product goal, not a validated capacity figure. Downloads are not the same as daily active users or concurrent users. Before a public launch at that scale, run staged load tests, measure Firestore reads/writes and connection load, raise Cloud Run quotas as needed, add centralized abuse monitoring, per-account and global spend controls, backups, alerting, and an independent security review.

## API key and security notes

- Add AI keys as Cloud Run Secret Manager secrets, not in this repository.
- Never paste API keys or service-account JSON into chat.
- Provider accounts may bill for every user's calls. The per-user daily limit is only an application-side safeguard; also set provider-side spending limits where available and monitor usage.
- No web service is 100% unhackable. Review the security configuration and test it before public launch.
- Add a Privacy Policy, Terms, data-deletion flow, user support contact and applicable India compliance review before collecting public customer data.

## Files

- server.js — HTTP server, Firestore persistence, auth/session handling and AI adapters.
- public/ — browser interface.
- firestore.rules — deny direct client access.
- firebase.json — Firebase CLI rules configuration.
- .env.example — configuration template without credentials.
- Dockerfile — container build for Node.js 24.
