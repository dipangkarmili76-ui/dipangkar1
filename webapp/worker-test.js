import test from "node:test";
import assert from "node:assert/strict";
import worker from "./worker.js";

const origin = "https://dipangkar.test";
const envWithoutDb = { APP_ORIGIN: origin };

function request(path, options = {}) {
  return new Request(origin + path, options);
}

function mockDb({ chatExists = true, quotaAvailable = true, authHits = 1, batchFails = false } = {}) {
  const calls = [];
  const batches = [];
  const db = {
    calls,
    batches,
    prepare(sql) {
      let values = [];
      const statement = {
        sql,
        bind(...args) {
          values = args;
          return statement;
        },
        async first() {
          calls.push({ method: "first", sql, values });
          if (sql.includes("FROM sessions s JOIN users")) {
            return { id: "user-1", name: "Test Owner", email: "owner@example.test", role: "admin" };
          }
          if (sql.includes("INSERT INTO auth_limits")) return { hits: authHits };
          if (sql.includes("SELECT id,title,message_count FROM chats")) {
            return chatExists ? { id: "chat-1", title: "New chat", message_count: 0 } : null;
          }
          if (sql.includes("INSERT INTO usage")) return quotaAvailable ? { messages: 1 } : null;
          return null;
        },
        async all() {
          calls.push({ method: "all", sql, values });
          return { results: [] };
        },
        async run() {
          calls.push({ method: "run", sql, values });
          return { success: true };
        }
      };
      return statement;
    },
    async batch(statements) {
      batches.push(statements);
      if (batchFails) throw new Error("private database diagnostic");
      return statements.map(() => ({ success: true }));
    }
  };
  return db;
}

function ownerRequest(path, body) {
  return request(path, {
    method: "POST",
    headers: {
      origin,
      "content-type": "application/json",
      cookie: "dipangkar_session=test-session",
      "cf-connecting-ip": "203.0.113.10"
    },
    body: JSON.stringify(body)
  });
}

function ownerAuthDb() {
  const calls = [];
  const user = {
    id: "owner-id",
    name: "DIPANGKAR Owner",
    email: "owner@example.test",
    role: "admin",
    salt: "old-salt",
    password_hash: "old-password-hash"
  };
  return {
    calls,
    prepare(sql) {
      let values = [];
      const statement = {
        bind(...args) { values = args; return statement; },
        async first() {
          calls.push({ method: "first", sql, values });
          if (sql.includes("INSERT INTO auth_limits")) return { hits: 1 };
          if (sql.includes("SELECT * FROM users WHERE id=?")) return { ...user };
          return null;
        },
        async run() {
          calls.push({ method: "run", sql, values });
          if (sql.includes("UPDATE users SET role='admin'")) {
            user.role = "admin";
            user.salt = values[0];
            user.password_hash = values[1];
          }
          return { success: true };
        },
        async all() { return { results: [] }; }
      };
      return statement;
    }
  };
}

test("health endpoint returns DIPANGKAR status and hardened security headers", async () => {
  const response = await worker.fetch(request("/api/health"), envWithoutDb);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, service: "DIPANGKAR" });
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.match(response.headers.get("content-security-policy") || "", /default-src 'self'/);
  assert.match(response.headers.get("strict-transport-security") || "", /max-age=31536000/);
});

test("status keeps provider configuration completely hidden from the customer", async () => {
  const env = {
    ...envWithoutDb,
    OPENROUTER_API_KEY: "never-return-this",
    GEMINI_API_KEY: "also-secret",
    GROQ_API_KEY: "groq-secret",
    NVIDIA_API_KEY: "nvidia-secret"
  };
  const response = await worker.fetch(request("/api/status"), env);
  const payload = await response.json();
  assert.equal(response.status, 200);
  assert.equal(payload.app, "DIPANGKAR");
  assert.equal("providers" in payload, false);
  for (const secret of ["never-return-this", "also-secret", "groq-secret", "nvidia-secret"]) {
    assert.equal(JSON.stringify(payload).includes(secret), false);
  }
});

test("cross-origin mutation requests are rejected", async () => {
  const response = await worker.fetch(request("/api/auth/login", {
    method: "POST",
    headers: { origin: "https://attacker.test", "content-type": "application/json" },
    body: JSON.stringify({ email: "owner@example.test", password: "not-a-password" })
  }), envWithoutDb);
  assert.equal(response.status, 403);
});

test("mutation requests without an Origin header fail closed", async () => {
  const response = await worker.fetch(request("/api/auth/logout", { method: "POST" }), envWithoutDb);
  assert.equal(response.status, 403);
});

test("actual streamed request size is enforced when Content-Length is absent", async () => {
  const stream = new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode("x".repeat(262145)));
      controller.close();
    }
  });
  const response = await worker.fetch(request("/api/auth/login", {
    method: "POST",
    headers: { origin, "content-type": "application/json" },
    body: stream,
    duplex: "half"
  }), envWithoutDb);
  assert.equal(response.status, 413);
  assert.equal(response.headers.get("x-frame-options"), "DENY");
});

test("malformed and non-object JSON return 400", async () => {
  for (const body of ["{", "[]", "null", '"string"']) {
    const response = await worker.fetch(request("/api/auth/login", {
      method: "POST",
      headers: { origin, "content-type": "application/json" },
      body
    }), envWithoutDb);
    assert.equal(response.status, 400, "body " + body + " should be rejected");
  }
});

test("registration remains closed by default", async () => {
  const response = await worker.fetch(ownerRequest("/api/auth/register", {
    name: "Test User",
    email: "user@example.test",
    password: "a-long-test-password"
  }), envWithoutDb);
  assert.equal(response.status, 403);
  assert.match((await response.json()).error, /disabled/i);
});

test("protected chat endpoints reject unauthenticated users", async () => {
  const response = await worker.fetch(request("/api/chats"), envWithoutDb);
  assert.equal(response.status, 401);
});

test("unexpected server errors are generic and retain security headers", async () => {
  const response = await worker.fetch(request("/api/auth/me", {
    headers: { cookie: "dipangkar_session=test-session" }
  }), envWithoutDb);
  assert.equal(response.status, 500);
  assert.deepEqual(await response.json(), { error: "Internal server error." });
  assert.equal(response.headers.get("x-frame-options"), "DENY");
});

test("failed provider calls do not save orphan messages and refund the reserved quota", async () => {
  const db = mockDb();
  const oldFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({ error: { message: "provider unavailable" } }), { status: 503 });
  try {
    const response = await worker.fetch(ownerRequest("/api/chat", {
      chatId: "chat-1",
      provider: "openrouter",
      model: "test/model",
      message: "hello"
    }), {
      APP_ORIGIN: origin,
      OPENROUTER_API_KEY: "test-key",
      DB: db
    });
    assert.equal(response.status, 502);
    assert.equal(db.batches.length, 0, "failed provider call must not commit chat messages");
    assert.equal(db.calls.some((call) => call.sql.includes("UPDATE usage SET messages=MAX")), true);
  } finally {
    globalThis.fetch = oldFetch;
  }
});

test("successful provider calls save user and assistant messages together", async () => {
  const db = mockDb();
  const oldFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({
    choices: [{ message: { content: "Hello from DIPANGKAR." } }]
  }), { status: 200, headers: { "content-type": "application/json" } });
  try {
    const response = await worker.fetch(ownerRequest("/api/chat", {
      chatId: "chat-1",
      provider: "openrouter",
      model: "test/model",
      message: "hello"
    }), {
      APP_ORIGIN: origin,
      OPENROUTER_API_KEY: "test-key",
      DB: db
    });
    assert.equal(response.status, 200);
    assert.equal((await response.json()).answer, "Hello from DIPANGKAR.");
    assert.equal(db.batches.length, 1);
    assert.equal(db.batches[0].length, 3);
  } finally {
    globalThis.fetch = oldFetch;
  }
});

test("automatic routing falls back from a failed coding provider without exposing provider details", async () => {
  const db = mockDb();
  const oldFetch = globalThis.fetch;
  const calls = [];
  globalThis.fetch = async (url) => {
    calls.push(String(url));
    if (String(url).includes("groq.com")) return new Response("{}", { status: 429 });
    return new Response(JSON.stringify({
      candidates: [{ content: { parts: [{ text: "Gemini fallback answer." }] } }]
    }), { status: 200, headers: { "content-type": "application/json" } });
  };
  try {
    const response = await worker.fetch(ownerRequest("/api/chat", {
      chatId: "chat-1",
      message: "Please debug this Python function."
    }), {
      APP_ORIGIN: origin,
      GROQ_API_KEY: "groq-test-key",
      GEMINI_API_KEY: "gemini-test-key",
      DB: db
    });
    const payload = await response.json();
    assert.equal(response.status, 200);
    assert.equal(payload.answer, "Gemini fallback answer.");
    assert.equal("provider" in payload, false);
    assert.equal("model" in payload, false);
    assert.equal(calls.length, 2);
    assert.match(calls[0], /groq\.com/);
    assert.match(calls[1], /generativelanguage\.googleapis\.com/);
  } finally {
    globalThis.fetch = oldFetch;
  }
});

test("Cloudflare Workers AI uses the current supported default model", async () => {
  const db = mockDb();
  const calls = [];
  const response = await worker.fetch(ownerRequest("/api/chat", {
    chatId: "chat-1",
    message: "Hello DIPANGKAR."
  }), {
    APP_ORIGIN: origin,
    DB: db,
    AI: {
      async run(model, input) {
        calls.push({ model, input });
        return { response: "Hello from Cloudflare Workers AI." };
      }
    }
  });
  const payload = await response.json();
  assert.equal(response.status, 200);
  assert.equal(payload.answer, "Hello from Cloudflare Workers AI.");
  assert.equal(calls.length, 1);
  assert.equal(calls[0].model, "@cf/google/gemma-4-26b-a4b-it");
  assert.equal(calls[0].input.max_completion_tokens, 2048);
  assert.equal(db.batches.length, 1);
});

test("daily quota exhaustion blocks provider calls", async () => {
  const db = mockDb({ quotaAvailable: false });
  const oldFetch = globalThis.fetch;
  let providerCalled = false;
  globalThis.fetch = async () => {
    providerCalled = true;
    return new Response("{}", { status: 200 });
  };
  try {
    const response = await worker.fetch(ownerRequest("/api/chat", {
      chatId: "chat-1",
      provider: "openrouter",
      model: "test/model",
      message: "hello"
    }), {
      APP_ORIGIN: origin,
      OPENROUTER_API_KEY: "test-key",
      DB: db
    });
    assert.equal(response.status, 429);
    assert.equal(providerCalled, false);
  } finally {
    globalThis.fetch = oldFetch;
  }
});


test("owner login rejects a rotated-out password and refreshes the stored hash", async () => {
  const db = ownerAuthDb();
  const env = {
    APP_ORIGIN: origin,
    ADMIN_EMAIL: "owner@example.test",
    ADMIN_PASSWORD: "current-owner-password-123",
    DB: db
  };
  const oldPasswordResponse = await worker.fetch(ownerRequest("/api/auth/login", {
    email: "owner@example.test",
    password: "previous-owner-password"
  }), env);
  assert.equal(oldPasswordResponse.status, 401);
  assert.equal(db.calls.some((call) => call.sql.includes("INSERT INTO sessions")), false);

  const currentPasswordResponse = await worker.fetch(ownerRequest("/api/auth/login", {
    email: "owner@example.test",
    password: "current-owner-password-123"
  }), env);
  assert.equal(currentPasswordResponse.status, 200);
  assert.equal((await currentPasswordResponse.json()).user.role, "admin");
  assert.equal(db.calls.some((call) => call.sql.includes("UPDATE users SET role='admin'")), true);
  assert.equal(db.calls.some((call) => call.sql.includes("INSERT INTO sessions")), true);
});

test("owner email is reserved and cannot be registered as a customer", async () => {
  const response = await worker.fetch(ownerRequest("/api/auth/register", {
    name: "Someone",
    email: "owner@example.test",
    password: "a-long-test-password"
  }), {
    ...envWithoutDb,
    ADMIN_EMAIL: "owner@example.test",
    ALLOW_REGISTRATION: "true"
  });
  assert.equal(response.status, 403);
  assert.match((await response.json()).error, /reserved/i);
});

test("login attempts are throttled before password verification", async () => {
  const db = mockDb({ authHits: 21 });
  const response = await worker.fetch(ownerRequest("/api/auth/login", {
    email: "owner@example.test",
    password: "wrong-password"
  }), { ...envWithoutDb, DB: db });
  assert.equal(response.status, 429);
  assert.equal(db.calls.some((call) => call.sql.includes("SELECT * FROM users")), false);
  assert.equal(response.headers.get("retry-after"), "60");
});

test("users cannot read a chat that does not belong to them", async () => {
  const db = mockDb({ chatExists: false });
  const response = await worker.fetch(request("/api/chats/11111111-1111-4111-8111-111111111111", {
    headers: { cookie: "dipangkar_session=test-session" }
  }), { ...envWithoutDb, DB: db });
  assert.equal(response.status, 404);
});

test("D1 persistence failures return a generic error and refund quota", async () => {
  const db = mockDb({ batchFails: true });
  const oldFetch = globalThis.fetch;
  globalThis.fetch = async () => new Response(JSON.stringify({
    choices: [{ message: { content: "Generated but not saved." } }]
  }), { status: 200, headers: { "content-type": "application/json" } });
  try {
    const response = await worker.fetch(ownerRequest("/api/chat", {
      chatId: "chat-1",
      provider: "openrouter",
      model: "test/model",
      message: "hello"
    }), {
      APP_ORIGIN: origin,
      OPENROUTER_API_KEY: "test-key",
      DB: db
    });
    assert.equal(response.status, 500);
    assert.deepEqual(await response.json(), { error: "The response was generated but could not be saved. Please retry." });
    assert.equal(db.calls.some((call) => call.sql.includes("UPDATE usage SET messages=MAX")), true);
  } finally {
    globalThis.fetch = oldFetch;
  }
});


test("static website assets are served through the Worker with security headers", async () => {
  const assets = {
    async fetch(assetRequest) {
      assert.equal(new URL(assetRequest.url).pathname, "/");
      return new Response("<!doctype html><title>DIPANGKAR</title>", {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" }
      });
    }
  };
  const response = await worker.fetch(request("/"), { ...envWithoutDb, ASSETS: assets });
  assert.equal(response.status, 200);
  assert.match(await response.text(), /DIPANGKAR/);
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("x-frame-options"), "DENY");
  assert.match(response.headers.get("content-security-policy") || "", /frame-ancestors 'none'/);
});
