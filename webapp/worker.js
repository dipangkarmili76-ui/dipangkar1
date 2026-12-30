const encoder = new TextEncoder();
const SESSION_SECONDS = 60 * 60 * 24 * 30;
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff", ...headers } });
const cookie = (token, maxAge = SESSION_SECONDS) => `dipangkar_session=${encodeURIComponent(token)}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
const randomToken = (n = 32) => { const b = crypto.getRandomValues(new Uint8Array(n)); return btoa(String.fromCharCode(...b)).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", ""); };
const hex = (bytes) => [...new Uint8Array(bytes)].map((x) => x.toString(16).padStart(2, "0")).join("");
const digest = async (value) => hex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
async function passwordHash(password, salt = randomToken(16)) {
  const material = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: encoder.encode(salt), iterations: 310000, hash: "SHA-256" }, material, 256);
  return { salt, hash: hex(bits) };
}
async function verifyPassword(password, user) {
  const p = await passwordHash(password, user.salt);
  return p.hash === user.password_hash;
}
function parseCookies(header = "") {
  const result = {};
  for (const part of header.split(";")) { const i = part.indexOf("="); if (i > 0) { try { result[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch {} } }
  return result;
}
async function body(request) {
  const declaredLength = Number(request.headers.get("content-length") || 0);
  if (declaredLength > 262144) {
    const error = new Error("Request too large.");
    error.status = 413;
    throw error;
  }
  if (!request.body) {
    const error = new Error("Invalid JSON.");
    error.status = 400;
    throw error;
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > 262144) {
        await reader.cancel();
        const error = new Error("Request too large.");
        error.status = 413;
        throw error;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
  let value;
  try { value = JSON.parse(new TextDecoder().decode(bytes)); } catch {
    const error = new Error("Invalid JSON.");
    error.status = 400;
    throw error;
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    const error = new Error("Invalid JSON.");
    error.status = 400;
    throw error;
  }
  return value;
}
function sameOrigin(request, env) {
  const origin = request.headers.get("origin");
  if (!origin) return false;
  try { return new URL(origin).origin === new URL(env.APP_ORIGIN || request.url).origin; } catch { return false; }
}
async function userFor(request, env) {
  const token = parseCookies(request.headers.get("cookie") || "").dipangkar_session;
  if (!token) return null;
  const row = await env.DB.prepare("SELECT u.id,u.name,u.email,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>unixepoch()").bind(await digest(token)).first();
  return row || null;
}
async function createSession(userId, env) {
  const token = randomToken();
  await env.DB.prepare("INSERT INTO sessions(token_hash,user_id,expires_at,created_at) VALUES(?,?,unixepoch()+?,unixepoch())").bind(await digest(token), userId, SESSION_SECONDS).run();
  return token;
}
const safeUser = (u) => ({ id: u.id, name: u.name, email: u.email, role: u.role || "user" });
function providerInfo(env) {
  return [
    { id: "openrouter", name: "OpenRouter", configured: !!env.OPENROUTER_API_KEY, model: env.OPENROUTER_MODEL || "" },
    { id: "grok", name: "Grok (xAI)", configured: !!env.XAI_API_KEY, model: env.GROK_MODEL || "" },
    { id: "gemini", name: "Gemini", configured: !!env.GEMINI_API_KEY, model: env.GEMINI_MODEL || "" }
  ];
}
async function providerCall(provider, model, messages, env) {
  let response;
  if (provider === "gemini") {
    const contents = messages.filter((m) => m.role !== "system").map((m) => ({ role: m.role === "assistant" ? "model" : "user", parts: [{ text: m.content }] }));
    const system = messages.find((m) => m.role === "system")?.content || "";
    const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
    response = await fetch(url, { method: "POST", headers: { "content-type": "application/json", "x-goog-api-key": env.GEMINI_API_KEY }, body: JSON.stringify({ systemInstruction: { parts: [{ text: system }] }, contents, generationConfig: { maxOutputTokens: 2048 } }), signal: AbortSignal.timeout(90000) });
  } else {
    const grok = provider === "grok";
    const key = grok ? env.XAI_API_KEY : env.OPENROUTER_API_KEY;
    const endpoint = grok ? "https://api.x.ai/v1/chat/completions" : "https://openrouter.ai/api/v1/chat/completions";
    response = await fetch(endpoint, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${key}`, ...(grok ? {} : { "HTTP-Referer": env.APP_ORIGIN || "https://localhost", "X-Title": "DIPANGKAR" }) }, body: JSON.stringify({ model, messages, max_tokens: 2048 }), signal: AbortSignal.timeout(90000) });
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(String(data?.error?.message || `Provider request failed (${response.status}).`).slice(0, 220));
  const answer = provider === "gemini" ? data?.candidates?.[0]?.content?.parts?.map((p) => p.text || "").join("") : data?.choices?.[0]?.message?.content;
  if (typeof answer !== "string" || !answer.trim()) throw new Error("Provider returned an empty response.");
  return answer.slice(0, 60000);
}
async function handleApi(request, env, url) {
  const route = url.pathname, method = request.method;
  if (method !== "GET" && !sameOrigin(request, env)) return json({ error: "Cross-origin request blocked." }, 403);
  if (route === "/api/health" && method === "GET") return json({ ok: true, service: "DIPANGKAR" });
  if (route === "/api/status" && method === "GET") return json({ app: "DIPANGKAR", providers: providerInfo(env), database: "d1", databaseConfigured: !!env.DB, registrationOpen: env.ALLOW_REGISTRATION === "true" });
  if (route === "/api/auth/me" && method === "GET") { const user = await userFor(request, env); return json({ user: user ? safeUser(user) : null }); }
  if (route === "/api/auth/register" && method === "POST") {
    if (env.ALLOW_REGISTRATION !== "true") return json({ error: "Account registration is disabled by the administrator." }, 403);
    const b = await body(request), name = String(b.name || "").trim(), email = String(b.email || "").trim().toLowerCase(), password = String(b.password || "");
    if (name.length < 2 || name.length > 50 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12 || password.length > 200) return json({ error: "Use a name, valid email, and password of at least 12 characters." }, 400);
    const id = await digest(email), p = await passwordHash(password);
    try { await env.DB.prepare("INSERT INTO users(id,name,email,role,salt,password_hash,created_at) VALUES(?,?,?,'user',?,?,unixepoch())").bind(id,name,email,p.salt,p.hash).run(); }
    catch { return json({ error: "This email is already registered." }, 409); }
    const token = await createSession(id, env);
    return json({ user: { id, name, email, role: "user" } }, 201, { "set-cookie": cookie(token) });
  }
  if (route === "/api/auth/login" && method === "POST") {
    const b = await body(request), email = String(b.email || "").trim().toLowerCase(), password = String(b.password || "");
    if (!email || password.length > 200) return json({ error: "Email or password is incorrect." }, 401);
    const id = await digest(email);
    let user = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(id).first();
    if (!user && email === String(env.ADMIN_EMAIL || "").trim().toLowerCase() && env.ADMIN_PASSWORD && password === env.ADMIN_PASSWORD) {
      const p = await passwordHash(password);
      await env.DB.prepare("INSERT OR IGNORE INTO users(id,name,email,role,salt,password_hash,created_at) VALUES(?,?,?,'admin',?,?,unixepoch())").bind(id,"DIPANGKAR Owner",email,p.salt,p.hash).run();
      user = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(id).first();
    }
    if (!user || !(await verifyPassword(password, user))) return json({ error: "Email or password is incorrect." }, 401);
    const token = await createSession(user.id, env);
    return json({ user: safeUser(user) }, 200, { "set-cookie": cookie(token) });
  }
  if (route === "/api/auth/logout" && method === "POST") {
    const token = parseCookies(request.headers.get("cookie") || "").dipangkar_session;
    if (token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(token)).run();
    return json({ ok: true }, 200, { "set-cookie": cookie("", 0) });
  }
  const user = await userFor(request, env);
  if (!user) return json({ error: "Please sign in first." }, 401);
  if (route === "/api/chats" && method === "GET") {
    const result = await env.DB.prepare("SELECT id,title,updated_at AS updatedAt FROM chats WHERE user_id=? ORDER BY updated_at DESC LIMIT 100").bind(user.id).all();
    return json({ chats: result.results || [] });
  }
  if (route === "/api/chats" && method === "POST") {
    const b = await body(request), id = crypto.randomUUID(), title = String(b.title || "New chat").trim().slice(0,70) || "New chat";
    await env.DB.prepare("INSERT INTO chats(id,user_id,title,created_at,updated_at,message_count) VALUES(?,?,?,unixepoch(),unixepoch(),0)").bind(id,user.id,title).run();
    return json({ chat: { id, title, messages: [] } }, 201);
  }
  const match = route.match(/^\/api\/chats\/([a-f0-9-]+)$/i);
  if (match && method === "GET") {
    const chat = await env.DB.prepare("SELECT id,title FROM chats WHERE id=? AND user_id=?").bind(match[1],user.id).first();
    if (!chat) return json({ error: "Chat not found." }, 404);
    const rows = await env.DB.prepare("SELECT role,content,created_at AS createdAt FROM messages WHERE chat_id=? ORDER BY id ASC LIMIT 200").bind(chat.id).all();
    return json({ chat: { ...chat, messages: rows.results || [] } });
  }
  if (match && method === "DELETE") {
    const chat = await env.DB.prepare("SELECT id FROM chats WHERE id=? AND user_id=?").bind(match[1],user.id).first();
    if (!chat) return json({ error: "Chat not found." }, 404);
    await env.DB.batch([env.DB.prepare("DELETE FROM messages WHERE chat_id=?").bind(chat.id),env.DB.prepare("DELETE FROM chats WHERE id=? AND user_id=?").bind(chat.id,user.id)]);
    return json({ ok: true });
  }
  if (route === "/api/chat" && method === "POST") {
    const b = await body(request), provider = String(b.provider || "openrouter"), message = String(b.message || "").trim(), chatId = String(b.chatId || "");
    if (!["openrouter","grok","gemini"].includes(provider)) return json({ error: "Select a supported AI provider." }, 400);
    const key = provider === "grok" ? env.XAI_API_KEY : provider === "gemini" ? env.GEMINI_API_KEY : env.OPENROUTER_API_KEY;
    if (!key) return json({ error: provider + " API key is not configured on the server." }, 400);
    const model = String(b.model || (provider === "grok" ? env.GROK_MODEL : provider === "gemini" ? env.GEMINI_MODEL : env.OPENROUTER_MODEL) || "").trim().slice(0,160);
    if (!model || !message || message.length > 12000) return json({ error: "Enter a model ID and a message under 12,000 characters." }, 400);
    const chat = await env.DB.prepare("SELECT id,title,message_count FROM chats WHERE id=? AND user_id=?").bind(chatId,user.id).first();
    if (!chat) return json({ error: "Chat not found." }, 404);
    const day = new Date().toISOString().slice(0,10), quota = Math.max(1,Math.min(500,Number(env.MAX_DAILY_MESSAGES_PER_USER || 20)));
    const reservation = await env.DB.prepare("INSERT INTO usage(user_id,day,messages) VALUES(?,?,1) ON CONFLICT(user_id,day) DO UPDATE SET messages=messages+1 WHERE usage.messages < ? RETURNING messages").bind(user.id,day,quota).first();
    if (!reservation) return json({ error: "Daily message allowance reached. Try again tomorrow." }, 429);
    const history = await env.DB.prepare("SELECT role,content FROM messages WHERE chat_id=? ORDER BY id DESC LIMIT 12").bind(chatId).all();
    const messages = [{ role:"system",content:"You are DIPANGKAR, a helpful and careful AI assistant. Be accurate, clearly state uncertainty, and answer in the user's language." },...(history.results || []).reverse(),{ role:"user",content:message }];
    await env.DB.prepare("INSERT INTO messages(chat_id,role,content,created_at) VALUES(?,?,?,unixepoch())").bind(chatId,"user",message).run();
    await env.DB.prepare("UPDATE chats SET updated_at=unixepoch(),message_count=message_count+1,title=CASE WHEN message_count=0 AND title='New chat' THEN ? ELSE title END WHERE id=? AND user_id=?").bind(message.slice(0,55),chatId,user.id).run();
    try {
      const answer = await providerCall(provider,model,messages,env);
      await env.DB.prepare("INSERT INTO messages(chat_id,role,content,provider,model,created_at) VALUES(?,?,?,?,?,unixepoch())").bind(chatId,"assistant",answer,provider,model).run();
      await env.DB.prepare("UPDATE chats SET updated_at=unixepoch(),message_count=message_count+1 WHERE id=?").bind(chatId).run();
      return json({ answer,provider,model });
    } catch (error) { return json({ error: String(error.message || "AI provider request failed.").slice(0,220) },502); }
  }
  return json({ error: "API route not found." },404);
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const security = { "referrer-policy":"strict-origin-when-cross-origin","x-frame-options":"DENY","permissions-policy":"camera=(), microphone=(), geolocation=()","content-security-policy":"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'" };
    try {
      let response;
      if (url.pathname.startsWith("/api/")) response = await handleApi(request,env,url);
      else {
        const asset = await env.ASSETS.fetch(request);
        response = asset;
      }
      const headers = new Headers(response.headers);
      for (const [k,v] of Object.entries(security)) headers.set(k,v);
      return new Response(response.body,{status:response.status,statusText:response.statusText,headers});
    } catch (error) { return json({ error: error instanceof Error ? error.message : "Server error." },Number(error?.status) || 500); }
  }
};
