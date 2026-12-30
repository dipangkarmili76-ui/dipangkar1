const encoder = new TextEncoder();
const MAX_BODY_BYTES = 256 * 1024;
const SESSION_SECONDS = 60 * 60 * 24 * 30;
const RATE_WINDOW_SECONDS = 60;

const securityHeaders = {
  "cache-control": "no-store",
  "content-security-policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
  "cross-origin-resource-policy": "same-origin",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
  "referrer-policy": "strict-origin-when-cross-origin",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY"
};

const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", ...securityHeaders, ...headers }
});

const cookie = (token, maxAge = SESSION_SECONDS) =>
  "dipangkar_session=" + encodeURIComponent(token) + "; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=" + maxAge;

const randomToken = (size = 32) => {
  const bytes = crypto.getRandomValues(new Uint8Array(size));
  return btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
};

const hex = (bytes) => [...new Uint8Array(bytes)].map((value) => value.toString(16).padStart(2, "0")).join("");
const digest = async (value) => hex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));

async function passwordHash(password, salt = randomToken(16)) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: encoder.encode(salt), iterations: 310000, hash: "SHA-256" },
    material,
    256
  );
  return { salt, hash: hex(bits) };
}

function constantTimeHexEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string" || left.length !== right.length) return false;
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left.charCodeAt(index) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

function constantTimeStringEqual(left, right) {
  if (typeof left !== "string" || typeof right !== "string") return false;
  const length = Math.max(left.length, right.length);
  let difference = left.length ^ right.length;
  for (let index = 0; index < length; index += 1) {
    difference |= (left.charCodeAt(index) || 0) ^ (right.charCodeAt(index) || 0);
  }
  return difference === 0;
}

async function verifyPassword(password, user) {
  const derived = await passwordHash(password, user.salt);
  return constantTimeHexEqual(derived.hash, user.password_hash);
}

function parseCookies(header = "") {
  const result = {};
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index <= 0) continue;
    try {
      result[part.slice(0, index).trim()] = decodeURIComponent(part.slice(index + 1).trim());
    } catch {}
  }
  return result;
}

function httpError(message, status) {
  const error = new Error(message);
  error.status = status;
  return error;
}

async function readBody(request) {
  const declaredLength = Number(request.headers.get("content-length") || 0);
  if (declaredLength > MAX_BODY_BYTES) throw httpError("Request too large.", 413);
  if (!request.body) throw httpError("Invalid JSON.", 400);

  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      total += part.value.byteLength;
      if (total > MAX_BODY_BYTES) {
        await reader.cancel();
        throw httpError("Request too large.", 413);
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }

  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let value;
  try {
    value = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    throw httpError("Invalid JSON.", 400);
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw httpError("Invalid JSON.", 400);
  }
  return value;
}

function sameOrigin(request, env) {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try {
    return new URL(origin).origin === new URL(env.APP_ORIGIN || request.url).origin;
  } catch {
    return false;
  }
}

async function userFor(request, env) {
  const token = parseCookies(request.headers.get("cookie") || "").dipangkar_session;
  if (!token) return null;
  const row = await env.DB.prepare(
    "SELECT u.id,u.name,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>unixepoch()"
  ).bind(await digest(token)).first();
  return row || null;
}

async function createSession(userId, env) {
  const token = randomToken();
  await env.DB.prepare(
    "INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,unixepoch()+?,unixepoch())"
  ).bind(await digest(token), userId, SESSION_SECONDS).run();
  return token;
}

const safeUser = (user) => ({
  id: user.id,
  name: user.name,
  email: user.email,
  role: user.role || "user"
});

function providerInfo(env) {
  return [
    { id: "gemini", configured: Boolean(env.GEMINI_API_KEY) },
    { id: "groq", configured: Boolean(env.GROQ_API_KEY) },
    { id: "openrouter", configured: Boolean(env.OPENROUTER_API_KEY) },
    { id: "cloudflare", configured: Boolean(env.AI) },
    { id: "nvidia", configured: Boolean(env.NVIDIA_API_KEY) }
  ];
}

function providerOrder(message) {
  const coding = /\b(code|coding|program|programming|debug|bug|compile|typescript|javascript|python|java|kotlin|rust|golang|sql|html|css|react|android|api|function|class|algorithm|stack trace)\b/i.test(message);
  return coding
    ? ["groq", "gemini", "openrouter", "cloudflare", "nvidia"]
    : ["gemini", "groq", "openrouter", "cloudflare", "nvidia"];
}

function providerModel(provider, env) {
  const models = {
    gemini: env.GEMINI_MODEL || "gemini-2.5-flash",
    groq: env.GROQ_MODEL || "llama-3.3-70b-versatile",
    openrouter: env.OPENROUTER_MODEL || "openrouter/free",
    cloudflare: env.CLOUDFLARE_AI_MODEL || "@cf/google/gemma-4-26b-a4b-it",
    nvidia: env.NVIDIA_MODEL || ""
  };
  return models[provider];
}

function providerConfigured(provider, env) {
  if (provider === "cloudflare") return Boolean(env.AI);
  if (provider === "gemini") return Boolean(env.GEMINI_API_KEY);
  if (provider === "groq") return Boolean(env.GROQ_API_KEY);
  if (provider === "openrouter") return Boolean(env.OPENROUTER_API_KEY);
  if (provider === "nvidia") return Boolean(env.NVIDIA_API_KEY);
  return false;
}

async function allowWindow(env, scope, maximum) {
  const bucket = Math.floor(Date.now() / (RATE_WINDOW_SECONDS * 1000));
  const key = await digest(scope + ":" + bucket);
  const row = await env.DB.prepare(
    "INSERT INTO auth_limits(scope,hits,updated_at) VALUES(?,1,unixepoch()) " +
    "ON CONFLICT(scope) DO UPDATE SET hits=auth_limits.hits+1,updated_at=unixepoch() RETURNING hits"
  ).bind(key).first();
  return Number(row?.hits || 0) <= maximum;
}

async function allowAuthentication(request, env, action, email) {
  const ip = request.headers.get("cf-connecting-ip") || "unknown";
  const ipAllowed = await allowWindow(env, action + ":ip:" + ip, action === "login" ? 20 : 10);
  if (!ipAllowed) return false;
  const emailAllowed = await allowWindow(env, action + ":email:" + email, action === "login" ? 6 : 3);
  return emailAllowed;
}

async function providerCall(provider, model, messages, env) {
  if (provider === "cloudflare") {
    if (!env.AI) throw new Error("Cloudflare AI binding is unavailable.");
    const result = await env.AI.run(model, { messages, max_completion_tokens: 2048 });
    const answer = typeof result === "string" ? result :
      result?.response || result?.output_text || result?.choices?.[0]?.message?.content;
    if (typeof answer !== "string" || !answer.trim()) throw new Error("Cloudflare AI returned an empty response.");
    return answer.slice(0, 60000);
  }

  if (provider === "gemini") {
    const contents = messages.filter((message) => message.role !== "system").map((message) => ({
      role: message.role === "assistant" ? "model" : "user",
      parts: [{ text: message.content }]
    }));
    const system = messages.find((message) => message.role === "system")?.content || "";
    const endpoint = "https://generativelanguage.googleapis.com/v1beta/models/" +
      encodeURIComponent(model) + ":generateContent";
    const response = await fetch(endpoint, {
      method: "POST",
      headers: { "content-type": "application/json", "x-goog-api-key": env.GEMINI_API_KEY },
      body: JSON.stringify({
        systemInstruction: { parts: [{ text: system }] },
        contents,
        generationConfig: { maxOutputTokens: 2048 }
      }),
      signal: AbortSignal.timeout(90000)
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error("Gemini request failed (" + response.status + ").");
    const answer = data?.candidates?.[0]?.content?.parts?.map((part) => part.text || "").join("");
    if (typeof answer !== "string" || !answer.trim()) throw new Error("Gemini returned an empty response.");
    return answer.slice(0, 60000);
  }

  const configs = {
    groq: { key: env.GROQ_API_KEY, endpoint: "https://api.groq.com/openai/v1/chat/completions" },
    openrouter: { key: env.OPENROUTER_API_KEY, endpoint: "https://openrouter.ai/api/v1/chat/completions" },
    nvidia: { key: env.NVIDIA_API_KEY, endpoint: "https://integrate.api.nvidia.com/v1/chat/completions" }
  };
  const config = configs[provider];
  if (!config?.key) throw new Error("Provider is not configured.");
  const response = await fetch(config.endpoint, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      authorization: "Bearer " + config.key,
      ...(provider === "openrouter" ? {
        "HTTP-Referer": env.APP_ORIGIN || "https://localhost",
        "X-Title": "DIPANGKAR"
      } : {})
    },
    body: JSON.stringify({ model, messages, max_tokens: 2048 }),
    signal: AbortSignal.timeout(90000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(provider + " request failed (" + response.status + ").");
  const answer = data?.choices?.[0]?.message?.content;
  if (typeof answer !== "string" || !answer.trim()) throw new Error(provider + " returned an empty response.");
  return answer.slice(0, 60000);
}

async function automaticProviderCall(message, messages, env) {
  const order = providerOrder(message);
  const attempted = [];
  for (const provider of order) {
    if (!providerConfigured(provider, env)) continue;
    const model = providerModel(provider, env);
    if (!model) continue;
    attempted.push(provider);
    try {
      const answer = await providerCall(provider, model, messages, env);
      return { answer, provider, model };
    } catch {
      // A failed provider is skipped; the next configured provider is tried.
    }
  }
  throw new Error("All configured AI providers are unavailable. Configure a valid provider key and model.");
}

async function reserveDailyQuota(env, userId, day, limit) {
  return env.DB.prepare(
    "INSERT INTO usage(user_id,day,messages) VALUES(?,?,1) " +
    "ON CONFLICT(user_id,day) DO UPDATE SET messages=messages+1 WHERE usage.messages < ? RETURNING messages"
  ).bind(userId, day, limit).first();
}

async function refundDailyQuota(env, userId, day) {
  await env.DB.prepare(
    "UPDATE usage SET messages=MAX(messages-1,0) WHERE user_id=? AND day=? AND messages>0"
  ).bind(userId, day).run();
}

async function handleApi(request, env, url) {
  const route = url.pathname;
  const method = request.method;
  if (method !== "GET" && !sameOrigin(request, env)) {
    return json({ error: "Cross-origin request blocked." }, 403);
  }

  if (route === "/api/health" && method === "GET") {
    return json({ ok: true, service: "DIPANGKAR" });
  }

  if (route === "/api/status" && method === "GET") {
    return json({
      app: "DIPANGKAR",
      database: "d1",
      databaseConfigured: Boolean(env.DB),
      registrationOpen: env.ALLOW_REGISTRATION === "true"
    });
  }

  if (route === "/api/auth/me" && method === "GET") {
    const user = await userFor(request, env);
    return json({ user: user ? safeUser(user) : null });
  }

  if (route === "/api/auth/register" && method === "POST") {
    if (env.ALLOW_REGISTRATION !== "true") {
      return json({ error: "Account registration is disabled by the administrator." }, 403);
    }
    const body = await readBody(request);
    const name = String(body.name || "").trim();
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
    if (adminEmail && email === adminEmail) {
      return json({ error: "This email is reserved for the DIPANGKAR owner account." }, 403);
    }
    if (name.length < 2 || name.length > 50 ||
        !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 ||
        password.length < 12 || password.length > 200) {
      return json({ error: "Use a valid email, a name, and a password of 12–200 characters." }, 400);
    }
    if (!(await allowAuthentication(request, env, "register", email))) {
      return json({ error: "Too many account attempts. Please try again in one minute." }, 429, { "retry-after": "60" });
    }

    const id = await digest(email);
    const passwordRecord = await passwordHash(password);
    try {
      await env.DB.prepare(
        "INSERT INTO users(id,name,email,role,salt,password_hash,created_at) VALUES(?,?,?,'user',?,?,unixepoch())"
      ).bind(id, name, email, passwordRecord.salt, passwordRecord.hash).run();
    } catch (error) {
      if (String(error?.message || "").toLowerCase().includes("unique")) {
        return json({ error: "This email may already be registered." }, 409);
      }
      throw error;
    }

    const token = await createSession(id, env);
    return json({ user: { id, name, email, role: "user" } }, 201, { "set-cookie": cookie(token) });
  }

  if (route === "/api/auth/login" && method === "POST") {
    const body = await readBody(request);
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254 || password.length > 200) {
      return json({ error: "Email or password is incorrect." }, 401);
    }
    if (!(await allowAuthentication(request, env, "login", email))) {
      return json({ error: "Too many sign-in attempts. Please try again in one minute." }, 429, { "retry-after": "60" });
    }

    const id = await digest(email);
    let user = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(id).first();
    const adminEmail = String(env.ADMIN_EMAIL || "").trim().toLowerCase();
    const adminPassword = String(env.ADMIN_PASSWORD || "");
    if (email === adminEmail) {
      if (adminPassword.length < 16) {
        return json({ error: "Owner sign-in is not configured correctly. Contact the administrator." }, 503);
      }
      if (!constantTimeStringEqual(password, adminPassword)) {
        return json({ error: "Email or password is incorrect." }, 401);
      }

      // The configured owner secret is authoritative. Refresh the stored hash
      // when the secret rotates, and never fall back to an older database password.
      if (!user || user.role !== "admin" || !(await verifyPassword(adminPassword, user))) {
        const passwordRecord = await passwordHash(adminPassword);
        if (!user) {
          await env.DB.prepare(
            "INSERT OR IGNORE INTO users(id,name,email,role,salt,password_hash,created_at) VALUES(?,?,?,'admin',?,?,unixepoch())"
          ).bind(id, "DIPANGKAR Owner", email, passwordRecord.salt, passwordRecord.hash).run();
        } else {
          await env.DB.prepare("UPDATE users SET role='admin',salt=?,password_hash=? WHERE id=?")
            .bind(passwordRecord.salt, passwordRecord.hash, id).run();
        }
        user = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(id).first();
      }
      if (!user || user.role !== "admin") {
        return json({ error: "Owner sign-in could not be initialized. Contact the administrator." }, 503);
      }
      const token = await createSession(user.id, env);
      return json({ user: safeUser(user) }, 200, { "set-cookie": cookie(token) });
    }

    if (!user || !(await verifyPassword(password, user))) {
      return json({ error: "Email or password is incorrect." }, 401);
    }
    const token = await createSession(user.id, env);
    return json({ user: safeUser(user) }, 200, { "set-cookie": cookie(token) });
  }

  if (route === "/api/auth/logout" && method === "POST") {
    const token = parseCookies(request.headers.get("cookie") || "").dipangkar_session;
    if (token) {
      await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(token)).run();
    }
    return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
  }

  const user = await userFor(request, env);
  if (!user) return json({ error: "Please sign in first." }, 401);

  if (route === "/api/chats" && method === "GET") {
    const result = await env.DB.prepare(
      "SELECT id,title,updated_at AS updatedAt FROM chats WHERE user_id=? ORDER BY updated_at DESC LIMIT 100"
    ).bind(user.id).all();
    return json({ chats: result.results || [] });
  }

  if (route === "/api/chats" && method === "POST") {
    const body = await readBody(request);
    const id = crypto.randomUUID();
    const title = String(body.title || "New chat").trim().slice(0, 70) || "New chat";
    await env.DB.prepare(
      "INSERT INTO chats(id,user_id,title,created_at,updated_at,message_count) VALUES(?,?,?,unixepoch(),unixepoch(),0)"
    ).bind(id, user.id, title).run();
    return json({ chat: { id, title, messages: [] } }, 201);
  }

  const chatMatch = route.match(/^\/api\/chats\/([a-f0-9-]+)$/i);
  if (chatMatch && method === "GET") {
    const chat = await env.DB.prepare("SELECT id,title FROM chats WHERE id=? AND user_id=?")
      .bind(chatMatch[1], user.id).first();
    if (!chat) return json({ error: "Chat not found." }, 404);
    const messages = await env.DB.prepare(
      "SELECT role,content,created_at AS createdAt FROM messages WHERE chat_id=? ORDER BY id ASC LIMIT 200"
    ).bind(chat.id).all();
    return json({ chat: { ...chat, messages: messages.results || [] } });
  }

  if (chatMatch && method === "DELETE") {
    const chat = await env.DB.prepare("SELECT id FROM chats WHERE id=? AND user_id=?")
      .bind(chatMatch[1], user.id).first();
    if (!chat) return json({ error: "Chat not found." }, 404);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM messages WHERE chat_id=?").bind(chat.id),
      env.DB.prepare("DELETE FROM chats WHERE id=? AND user_id=?").bind(chat.id, user.id)
    ]);
    return json({ ok: true });
  }

  if (route === "/api/chat" && method === "POST") {
    const body = await readBody(request);
    const message = String(body.message || "").trim();
    const chatId = String(body.chatId || "");
    if (!message || message.length > 12000) {
      return json({ error: "Enter a message under 12,000 characters." }, 400);
    }

    const chat = await env.DB.prepare(
      "SELECT id,title,message_count FROM chats WHERE id=? AND user_id=?"
    ).bind(chatId, user.id).first();
    if (!chat) return json({ error: "Chat not found." }, 404);

    const configuredQuota = Number(env.MAX_DAILY_MESSAGES_PER_USER || 20);
    const dailyQuota = Number.isFinite(configuredQuota) ?
      Math.max(1, Math.min(500, Math.floor(configuredQuota))) : 20;
    const day = new Date().toISOString().slice(0, 10);
    const reservation = await reserveDailyQuota(env, user.id, day, dailyQuota);
    if (!reservation) {
      return json({ error: "Daily message allowance reached. Try again tomorrow." }, 429);
    }

    let priorMessages;
    try {
      priorMessages = await env.DB.prepare(
        "SELECT role,content FROM messages WHERE chat_id=? ORDER BY id DESC LIMIT 12"
      ).bind(chatId).all();
    } catch {
      await refundDailyQuota(env, user.id, day).catch(() => {});
      return json({ error: "Could not load chat history. Please try again." }, 500);
    }
    const messages = [
      { role: "system", content: "You are DIPANGKAR, a helpful and careful AI assistant. Be accurate, clearly state uncertainty, and answer in the user's language." },
      ...(priorMessages.results || []).reverse(),
      { role: "user", content: message }
    ];

    let generated;
    try {
      generated = await automaticProviderCall(message, messages, env);
    } catch {
      await refundDailyQuota(env, user.id, day).catch(() => {});
      return json({ error: "DIPANGKAR is temporarily unable to answer. Please try again shortly." }, 502);
    }
    const answer = generated.answer;
    const provider = generated.provider;
    const model = generated.model;

    try {
      await env.DB.batch([
        env.DB.prepare("INSERT INTO messages(chat_id,role,content,created_at) VALUES(?,?,?,unixepoch())")
          .bind(chatId, "user", message),
        env.DB.prepare("INSERT INTO messages(chat_id,role,content,provider,model,created_at) VALUES(?,?,?,?,?,unixepoch())")
          .bind(chatId, "assistant", answer, provider, model),
        env.DB.prepare(
          "UPDATE chats SET updated_at=unixepoch(),message_count=message_count+2,title=CASE WHEN message_count=0 AND title='New chat' THEN ? ELSE title END WHERE id=? AND user_id=?"
        ).bind(message.slice(0, 55), chatId, user.id)
      ]);
    } catch {
      await refundDailyQuota(env, user.id, day).catch(() => {});
      return json({ error: "The response was generated but could not be saved. Please retry." }, 500);
    }

    return json({ answer });
  }

  return json({ error: "API route not found." }, 404);
}

function withSecurityHeaders(response) {
  const headers = new Headers(response.headers);
  for (const [key, value] of Object.entries(securityHeaders)) headers.set(key, value);
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      const response = url.pathname.startsWith("/api/")
        ? await handleApi(request, env, url)
        : await env.ASSETS.fetch(request);
      return withSecurityHeaders(response);
    } catch (error) {
      const status = Number(error?.status);
      if (status === 400 || status === 413) {
        return withSecurityHeaders(json({ error: error.message }, status));
      }
      return withSecurityHeaders(json({ error: "Internal server error." }, 500));
    }
  },

  async scheduled(_event, env, context) {
    context.waitUntil(Promise.all([
      env.DB.prepare("DELETE FROM auth_limits WHERE updated_at < unixepoch()-172800").run(),
      env.DB.prepare("DELETE FROM sessions WHERE expires_at <= unixepoch()").run(),
      env.DB.prepare("DELETE FROM usage WHERE day < date('now','-90 days')").run()
    ]));
  }
};
