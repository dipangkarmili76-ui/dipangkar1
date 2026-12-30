import test from 'node:test';
import assert from 'node:assert/strict';
import worker from './worker.js';

const env = { APP_ORIGIN: 'https://dipangkar.test' };

test('Worker health endpoint returns service status and security headers', async () => {
  const request = new Request('https://dipangkar.test/api/health');
  const response = await worker.fetch(request, env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, service: 'DIPANGKAR' });
  assert.equal(response.headers.get('x-frame-options'), 'DENY');
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
});

test('Worker rejects cross-origin mutations', async () => {
  const request = new Request('https://dipangkar.test/api/auth/login', {
    method: 'POST',
    headers: { origin: 'https://attacker.test', 'content-type': 'application/json' },
    body: JSON.stringify({ email: 'owner@example.test', password: 'not-a-password' })
  });
  const response = await worker.fetch(request, env);
  assert.equal(response.status, 403);
});

test('Worker enforces actual streamed request size when content-length is absent', async () => {
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode('x'.repeat(262145)));
      controller.close();
    }
  });
  const request = new Request('https://dipangkar.test/api/auth/login', {
    method: 'POST',
    headers: { origin: 'https://dipangkar.test', 'content-type': 'application/json' },
    body: stream,
    duplex: 'half'
  });
  const response = await worker.fetch(request, env);
  assert.equal(response.status, 413);
});

test('Worker returns a client error for malformed JSON', async () => {
  const request = new Request('https://dipangkar.test/api/auth/login', {
    method: 'POST',
    headers: { origin: 'https://dipangkar.test', 'content-type': 'application/json' },
    body: '{'
  });
  const response = await worker.fetch(request, env);
  assert.equal(response.status, 400);
});
