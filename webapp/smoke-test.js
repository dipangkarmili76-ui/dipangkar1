import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';

const port = 20000 + Math.floor(Math.random() * 20000);
const origin = 'http://127.0.0.1:' + port;

test('DIPANGKAR web server smoke checks', async (t) => {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: new URL('.', import.meta.url),
    env: {
      ...process.env,
      NODE_ENV: 'test',
      HOST: '127.0.0.1',
      PORT: String(port),
      FIREBASE_PROJECT_ID: '',
      ADMIN_EMAIL: '',
      ADMIN_PASSWORD: '',
      ALLOW_REGISTRATION: 'false',
      APP_ORIGIN: ''
    },
    stdio: 'ignore'
  });

  t.after(() => {
    if (!child.killed) child.kill('SIGTERM');
  });

  let ready = false;
  for (let attempt = 0; attempt < 40; attempt += 1) {
    try {
      const response = await fetch(origin + '/api/health');
      if (response.ok) { ready = true; break; }
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  assert.equal(ready, true, 'server should start');

  const home = await fetch(origin + '/');
  assert.equal(home.status, 200);
  assert.match(home.headers.get('content-type') || '', /text\/html/);
  assert.match(await home.text(), /DIPANGKAR/);
  assert.equal(home.headers.get('x-frame-options'), 'DENY');
  assert.match(home.headers.get('content-security-policy') || '', /default-src 'self'/);

  const status = await fetch(origin + '/api/status');
  assert.equal(status.status, 200);
  const statusBody = await status.json();
  assert.equal(statusBody.database, 'firestore');
  assert.equal(statusBody.databaseConfigured, false);

  const protectedRoute = await fetch(origin + '/api/chats');
  assert.equal(protectedRoute.status, 401);

  const login = await fetch(origin + '/api/auth/login', {
    method: 'POST',
    headers: { 'content-type': 'application/json', origin },
    body: JSON.stringify({ email: 'nobody@example.com', password: 'not-a-real-password' })
  });
  assert.equal(login.status, 503, 'auth must fail closed when Firestore is not configured');
});
