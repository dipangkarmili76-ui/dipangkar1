import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC = path.join(ROOT, 'public');

function loadEnv(file) {
  return fs.readFile(file, 'utf8').then((raw) => {
    for (const lineRaw of raw.split(/\r?\n/)) {
      const line = lineRaw.trim();
      if (!line || line.startsWith('#')) continue;
      const i = line.indexOf('=');
      if (i < 1) continue;
      const key = line.slice(0, i).trim();
      let value = line.slice(i + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) value = value.slice(1, -1);
      if (!(key in process.env)) process.env[key] = value;
    }
  }).catch(() => {});
}
await loadEnv(path.join(ROOT, '.env'));
const DATA_DIR = process.env.DATA_DIR || path.join(ROOT, 'data');
const STORE_FILE = path.join(DATA_DIR, 'store.json');
const IS_PROD = process.env.NODE_ENV === 'production';
const PORT = Number(process.env.PORT || 4173);
const HOST = process.env.HOST || '127.0.0.1';
const APP_NAME = process.env.APP_NAME || 'DIPANGKAR';
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_BODY = 256 * 1024;
const RATE = new Map();
let writeQueue = Promise.resolve();

function dataKey() {
  const value = String(process.env.DATA_ENCRYPTION_KEY || '').trim();
  if (!value) {
    if (IS_PROD) throw new Error('Production requires DATA_ENCRYPTION_KEY. Generate it with: openssl rand -hex 32');
    return null;
  }
  if (!/^[a-f0-9]{64}$/i.test(value)) throw new Error('DATA_ENCRYPTION_KEY must be 64 hexadecimal characters.');
  return Buffer.from(value, 'hex');
}
function encodeStore(store) {
  const plain = Buffer.from(JSON.stringify(store), 'utf8');
  const key = dataKey();
  if (!key) return plain;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.from(`DIPANGKAR1:${Buffer.concat([iv, tag, ciphertext]).toString('base64')}`);
}
function decodeStore(raw) {
  const input = raw.toString('utf8');
  if (!input.startsWith('DIPANGKAR1:')) return JSON.parse(input);
  const key = dataKey();
  if (!key) throw new Error('Encrypted database found; restore DATA_ENCRYPTION_KEY.');
  const packed = Buffer.from(input.slice('DIPANGKAR1:'.length), 'base64');
  if (packed.length < 29) throw new Error('Encrypted database is incomplete.');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, packed.subarray(0, 12));
  decipher.setAuthTag(packed.subarray(12, 28));
  return JSON.parse(Buffer.concat([decipher.update(packed.subarray(28)), decipher.final()]).toString('utf8'));
}
async function ensureStore() {
  await fs.mkdir(DATA_DIR, { recursive: true, mode: 0o700 });
  try { await fs.access(STORE_FILE); }
  catch { await fs.writeFile(STORE_FILE, encodeStore({ users: [], sessions: [], chats: [] }), { mode: 0o600, flag: 'wx' }); }
}
async function readStore() {
  await ensureStore();
  const parsed = decodeStore(await fs.readFile(STORE_FILE));
  return {
    users: Array.isArray(parsed.users) ? parsed.users : [],
    sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
    chats: Array.isArray(parsed.chats) ? parsed.chats : [],
  };
}
function updateStore(mutator) {
  const job = writeQueue.then(async () => {
    const db = await readStore();
    const result = await mutator(db);
    const tmp = `${STORE_FILE}.${process.pid}.tmp`;
    await fs.writeFile(tmp, encodeStore(db), { mode: 0o600 });
    await fs.rename(tmp, STORE_FILE);
    return result;
  });
  writeQueue = job.catch(() => {});
  return job;
}

function rateLimit(key, maximum, windowMs) {
  const now = Date.now();
  let item = RATE.get(key);
  if (!item || item.until <= now) { item = { count: 0, until: now + windowMs }; RATE.set(key, item); }
  item.count += 1;
  return item.count <= maximum;
}
setInterval(() => { const now = Date.now(); for (const [k, v] of RATE) if (v.until < now) RATE.delete(k); }, 60_000).unref();

function json(res, status, value, headers = {}) {
  const body = JSON.stringify(value);
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', ...headers });
  res.end(body);
}
function cookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    try { out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); } catch {}
  }
  return out;
}
function sessionCookie(token, maxAge = SESSION_MS / 1000) {
  return `dipangkar_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${IS_PROD ? '; Secure' : ''}`;
}
const clearCookie = () => `dipangkar_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${IS_PROD ? '; Secure' : ''}`;
function safeUser(u) { return { id: u.id, name: u.name, email: u.email, role: u.role }; }
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString('hex') };
}
function verifyPassword(password, user) {
  const actual = crypto.scryptSync(password, user.salt, 64);
  const expected = Buffer.from(user.passwordHash, 'hex');
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
async function currentUser(req) {
  const token = cookies(req.headers.cookie || '').dipangkar_session;
  if (!token) return null;
  const digest = crypto.createHash('sha256').update(token).digest('hex');
  const db = await readStore();
  const session = db.sessions.find((s) => s.digest === digest && s.expiresAt > Date.now());
  return session ? db.users.find((u) => u.id === session.userId) || null : null;
}
async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const digest = crypto.createHash('sha256').update(token).digest('hex');
  await updateStore((db) => {
    const now = Date.now();
    db.sessions = db.sessions.filter((s) => s.expiresAt > now);
    db.sessions.push({ digest, userId, expiresAt: now + SESSION_MS });
  });
  return token;
}
function originAllowed(req) {
  const origin = req.headers.origin;
  if (!origin) return !IS_PROD;
  try {
    const u = new URL(origin);
    const expectedOrigin = String(process.env.APP_ORIGIN || '').trim();
    if (expectedOrigin) return u.origin === new URL(expectedOrigin).origin;
    const proto = process.env.TRUST_PROXY === 'true' ? String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() : (req.socket.encrypted ? 'https' : 'http');
    return u.host === req.headers.host && u.protocol === `${proto || 'http'}:`;
  } catch { return false; }
}
async function readBody(req) {
  let size = 0; const chunks = [];
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw Object.assign(new Error('Request too large.'), { status: 413 });
    chunks.push(chunk);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw Object.assign(new Error('Invalid JSON.'), { status: 400 }); }
}
function providerInfo() {
  return [
    { id: 'openrouter', name: 'OpenRouter', configured: Boolean(process.env.OPENROUTER_API_KEY), model: process.env.OPENROUTER_MODEL || '' },
    { id: 'grok', name: 'Grok (xAI)', configured: Boolean(process.env.XAI_API_KEY), model: process.env.GROK_MODEL || '' },
    { id: 'gemini', name: 'Gemini', configured: Boolean(process.env.GEMINI_API_KEY), model: process.env.GEMINI_MODEL || '' },
  ];
}
async function bootstrapAdmin() {
  const email = String(process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = String(process.env.ADMIN_PASSWORD || '');
  if (IS_PROD && (!email || password.length < 16)) throw new Error('Set ADMIN_EMAIL and a unique ADMIN_PASSWORD (at least 16 characters) before production startup.');
  if (!email) return;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12) throw new Error('ADMIN_EMAIL is invalid or ADMIN_PASSWORD is too short (minimum 12 characters).');
  await updateStore((db) => {
    const current = db.users.find((u) => u.email === email);
    if (current) { current.role = 'admin'; return; }
    const p = hashPassword(password);
    db.users.push({ id: crypto.randomUUID(), name: 'DIPANGKAR Owner', email, role: 'admin', salt: p.salt, passwordHash: p.hash, createdAt: new Date().toISOString() });
  });
}
function modelFor(provider, requested) {
  const envModel = provider === 'grok' ? process.env.GROK_MODEL : provider === 'gemini' ? process.env.GEMINI_MODEL : process.env.OPENROUTER_MODEL;
  return String(requested || envModel || '').trim().slice(0, 160);
}
async function callProvider(provider, model, messages) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 90_000);
  try {
    let response;
    if (provider === 'gemini') {
      const key = process.env.GEMINI_API_KEY;
      const contents = messages.filter((m) => m.role !== 'system').map((m) => ({ role: m.role === 'assistant' ? 'model' : 'user', parts: [{ text: m.content }] }));
      const system = messages.find((m) => m.role === 'system')?.content || '';
      const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(key)}`;
      response = await fetch(url, { method: 'POST', signal: controller.signal, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ systemInstruction: { parts: [{ text: system }] }, contents, generationConfig: { maxOutputTokens: 2048 } }) });
    } else {
      const isGrok = provider === 'grok';
      const key = isGrok ? process.env.XAI_API_KEY : process.env.OPENROUTER_API_KEY;
      const endpoint = isGrok ? 'https://api.x.ai/v1/chat/completions' : 'https://openrouter.ai/api/v1/chat/completions';
      response = await fetch(endpoint, { method: 'POST', signal: controller.signal, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}`, ...(isGrok ? {} : { 'HTTP-Referer': process.env.APP_ORIGIN || 'https://localhost', 'X-Title': APP_NAME }) }, body: JSON.stringify({ model, messages, max_tokens: 2048, stream: false }) });
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      const detail = String(data?.error?.message || data?.error || `Provider request failed (${response.status}).`).slice(0, 250);
      throw new Error(detail);
    }
    const answer = provider === 'gemini' ? data?.candidates?.[0]?.content?.parts?.map((p) => p.text || '').join('') : data?.choices?.[0]?.message?.content;
    if (typeof answer !== 'string' || !answer.trim()) throw new Error('Provider returned an empty response. Check the model ID and account access.');
    return answer.slice(0, 60_000);
  } finally { clearTimeout(timer); }
}

async function api(req, res, url) {
  const route = url.pathname;
  if (req.method !== 'GET' && !originAllowed(req)) return json(res, 403, { error: 'Cross-origin request blocked.' });
  const ip = req.socket.remoteAddress || 'unknown';
  if (route === '/api/status' && req.method === 'GET') return json(res, 200, { app: APP_NAME, providers: providerInfo(), registrationOpen: String(process.env.ALLOW_REGISTRATION || (!IS_PROD)).toLowerCase() === 'true' });
  if (route === '/api/health' && req.method === 'GET') return json(res, 200, { ok: true });
  if (route === '/api/auth/register' && req.method === 'POST') {
    const open = String(process.env.ALLOW_REGISTRATION || (!IS_PROD)).toLowerCase() === 'true';
    if (!open) return json(res, 403, { error: 'Account registration is disabled by the administrator.' });
    if (!rateLimit(`reg:${ip}`, 5, 15 * 60_000)) return json(res, 429, { error: 'Too many signup attempts. Try again later.' });
    const b = await readBody(req); const name = String(b.name || '').trim(); const email = String(b.email || '').trim().toLowerCase(); const password = String(b.password || '');
    if (name.length < 2 || name.length > 50 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12 || password.length > 200) return json(res, 400, { error: 'Use a name, valid email, and password of at least 12 characters.' });
    const db = await readStore();
    if (db.users.some((u) => u.email === email)) return json(res, 409, { error: 'This email is already registered.' });
    const p = hashPassword(password); const user = { id: crypto.randomUUID(), name, email, role: (!IS_PROD && !process.env.ADMIN_EMAIL && db.users.length === 0) ? 'admin' : 'user', salt: p.salt, passwordHash: p.hash, createdAt: new Date().toISOString() };
    let duplicateEmail = false;
    await updateStore((store) => { if (store.users.some((u) => u.email === email)) duplicateEmail = true; else store.users.push(user); });
    if (duplicateEmail) return json(res, 409, { error: 'This email is already registered.' });
    const token = await createSession(user.id);
    return json(res, 201, { user: safeUser(user) }, { 'Set-Cookie': sessionCookie(token) });
  }
  if (route === '/api/auth/login' && req.method === 'POST') {
    if (!rateLimit(`login:${ip}`, 10, 15 * 60_000)) return json(res, 429, { error: 'Too many login attempts. Try later.' });
    const b = await readBody(req); const email = String(b.email || '').trim().toLowerCase(); const password = String(b.password || '');
    const db = await readStore(); const user = db.users.find((u) => u.email === email);
    if (!user || password.length > 200 || !verifyPassword(password, user)) return json(res, 401, { error: 'Email or password is incorrect.' });
    const token = await createSession(user.id);
    return json(res, 200, { user: safeUser(user) }, { 'Set-Cookie': sessionCookie(token) });
  }
  if (route === '/api/auth/logout' && req.method === 'POST') {
    const token = cookies(req.headers.cookie || '').dipangkar_session;
    if (token) { const digest = crypto.createHash('sha256').update(token).digest('hex'); await updateStore((db) => { db.sessions = db.sessions.filter((s) => s.digest !== digest); }); }
    return json(res, 200, { ok: true }, { 'Set-Cookie': clearCookie() });
  }
  if (route === '/api/auth/me' && req.method === 'GET') {
    const user = await currentUser(req); return json(res, 200, { user: user ? safeUser(user) : null });
  }
  const user = await currentUser(req);
  if (!user) return json(res, 401, { error: 'Please sign in first.' });
  if (route === '/api/chats' && req.method === 'GET') {
    const db = await readStore(); const chats = db.chats.filter((c) => c.userId === user.id).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).map((c) => ({ id: c.id, title: c.title, updatedAt: c.updatedAt }));
    return json(res, 200, { chats });
  }
  if (route === '/api/chats' && req.method === 'POST') {
    const b = await readBody(req); const now = new Date().toISOString(); const chat = { id: crypto.randomUUID(), userId: user.id, title: String(b.title || 'New chat').trim().slice(0, 70) || 'New chat', createdAt: now, updatedAt: now, messages: [] };
    await updateStore((db) => db.chats.push(chat)); return json(res, 201, { chat: { id: chat.id, title: chat.title, messages: [] } });
  }
  const chatMatch = route.match(/^\/api\/chats\/([a-f0-9-]+)$/i);
  if (chatMatch && req.method === 'GET') {
    const db = await readStore(); const chat = db.chats.find((c) => c.id === chatMatch[1] && c.userId === user.id);
    return chat ? json(res, 200, { chat: { id: chat.id, title: chat.title, messages: chat.messages } }) : json(res, 404, { error: 'Chat not found.' });
  }
  if (chatMatch && req.method === 'DELETE') {
    let deleted = false; await updateStore((db) => { const before = db.chats.length; db.chats = db.chats.filter((c) => !(c.id === chatMatch[1] && c.userId === user.id)); deleted = before !== db.chats.length; });
    return json(res, deleted ? 200 : 404, deleted ? { ok: true } : { error: 'Chat not found.' });
  }
  if (route === '/api/chat' && req.method === 'POST') {
    if (!rateLimit(`chat:${user.id}`, 15, 60_000)) return json(res, 429, { error: 'Message limit reached. Please wait a minute.' });
    const b = await readBody(req); const provider = String(b.provider || 'openrouter'); const message = String(b.message || '').trim(); const chatId = String(b.chatId || '');
    const allowed = ['openrouter', 'grok', 'gemini'];
    if (!allowed.includes(provider)) return json(res, 400, { error: 'Select a supported AI provider.' });
    const key = provider === 'grok' ? process.env.XAI_API_KEY : provider === 'gemini' ? process.env.GEMINI_API_KEY : process.env.OPENROUTER_API_KEY;
    if (!key) return json(res, 400, { error: `${provider} API key is not configured on the server.` });
    const model = modelFor(provider, b.model); if (!model) return json(res, 400, { error: 'Set a model ID in the model field or server .env.' });
    if (!message || message.length > 12_000) return json(res, 400, { error: 'Message must be between 1 and 12,000 characters.' });
    const db = await readStore(); const chat = db.chats.find((c) => c.id === chatId && c.userId === user.id);
    if (!chat) return json(res, 404, { error: 'Chat not found.' });
    const previous = chat.messages.slice(-12).map((m) => ({ role: m.role, content: m.content }));
    const messages = [{ role: 'system', content: 'You are DIPANGKAR, a helpful and careful AI assistant. Be accurate, clearly state uncertainty, and answer in the user\'s language.' }, ...previous, { role: 'user', content: message }];
    await updateStore((store) => { const target = store.chats.find((c) => c.id === chatId && c.userId === user.id); target.messages.push({ role: 'user', content: message, createdAt: new Date().toISOString() }); if (target.messages.length === 1 && target.title === 'New chat') target.title = message.slice(0, 55); target.updatedAt = new Date().toISOString(); });
    try {
      const answer = await callProvider(provider, model, messages);
      await updateStore((store) => { const target = store.chats.find((c) => c.id === chatId && c.userId === user.id); if (target) { target.messages.push({ role: 'assistant', content: answer, createdAt: new Date().toISOString(), provider, model }); target.updatedAt = new Date().toISOString(); } });
      return json(res, 200, { answer, provider, model });
    } catch (error) {
      console.error('[DIPANGKAR provider]', error.message);
      const safe = String(error.message || 'AI provider request failed.').replace(/(?:sk-|xai-|AIza)[A-Za-z0-9_\-]{8,}/g, '[redacted]').slice(0, 240);
      return json(res, 502, { error: safe });
    }
  }
  return json(res, 404, { error: 'API route not found.' });
}

const MIME = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.webmanifest': 'application/manifest+json' };
async function staticFile(req, res, url) {
  let pathname;
  try { pathname = decodeURIComponent(url.pathname); } catch { return json(res, 400, { error: 'Bad path.' }); }
  if (pathname === '/') pathname = '/index.html';
  const target = path.resolve(PUBLIC, `.${pathname}`);
  if (!target.startsWith(PUBLIC + path.sep)) return json(res, 403, { error: 'Forbidden.' });
  try {
    const stat = await fs.stat(target); if (!stat.isFile()) throw new Error('Missing');
    const body = await fs.readFile(target);
    res.writeHead(200, { 'Content-Type': MIME[path.extname(target)] || 'application/octet-stream', 'Cache-Control': path.extname(target) === '.html' ? 'no-cache' : 'public, max-age=3600', 'X-Content-Type-Options': 'nosniff' });
    if (req.method === 'HEAD') res.end(); else res.end(body);
  } catch { json(res, 404, { error: 'Not found.' }); }
}

const server = http.createServer(async (req, res) => {
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'");
  res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
  if (IS_PROD) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  const url = new URL(req.url || '/', 'http://localhost');
  if (url.pathname.startsWith('/api/')) {
    try { await api(req, res, url); }
    catch (error) { if (!res.headersSent) json(res, error.status || 500, { error: error.status ? error.message : 'Server error. Check server logs.' }); else if (!res.writableEnded) res.end(); if (!error.status) console.error('[DIPANGKAR]', error); }
  } else if (req.method === 'GET' || req.method === 'HEAD') await staticFile(req, res, url);
  else json(res, 405, { error: 'Method not allowed.' });
});

if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) throw new Error('PORT must be a valid TCP port.');
if (IS_PROD) dataKey();
await ensureStore();
await bootstrapAdmin();
server.listen(PORT, HOST, () => {
  if (!process.env.DATA_ENCRYPTION_KEY) console.warn('WARNING: local database is not encrypted at rest; configure DATA_ENCRYPTION_KEY.');
  console.log(`\n◈ ${APP_NAME} is running at http://${HOST}:${PORT}`);
  console.log(`Mode: ${IS_PROD ? 'production' : 'development'} | Signup: ${String(process.env.ALLOW_REGISTRATION || (!IS_PROD)).toLowerCase() === 'true' ? 'open' : 'closed'}`);
  console.log(`Providers: ${providerInfo().map((p) => `${p.name}=${p.configured ? 'configured' : 'not set'}`).join(', ')}`);
});
