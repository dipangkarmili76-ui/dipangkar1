import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applicationDefault, getApps, initializeApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';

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

const IS_PROD = process.env.NODE_ENV === 'production';
const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || (IS_PROD ? '0.0.0.0' : '127.0.0.1');
const APP_NAME = process.env.APP_NAME || 'DIPANGKAR';
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_BODY = 256 * 1024;
const RATE = new Map();
let firestore;

function firestoreDb() {
  const projectId = String(process.env.FIREBASE_PROJECT_ID || '').trim();
  if (!projectId) throw Object.assign(new Error('Firebase is not configured. Set FIREBASE_PROJECT_ID.'), { status: 503 });
  if (!firestore) {
    const existing = getApps().find((app) => app.name === 'dipangkar-web');
    const app = existing || initializeApp({ credential: applicationDefault(), projectId }, 'dipangkar-web');
    firestore = getFirestore(app);
  }
  return firestore;
}
function userDocumentId(email) {
  return crypto.createHash('sha256').update(String(email).trim().toLowerCase()).digest('hex');
}
function hashPassword(password, salt = crypto.randomBytes(16).toString('hex')) {
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString('hex') };
}
function verifyPassword(password, user) {
  const actual = crypto.scryptSync(password, user.salt, 64);
  const expected = Buffer.from(user.passwordHash || '', 'hex');
  return actual.length === expected.length && expected.length === 64 && crypto.timingSafeEqual(actual, expected);
}
function safeUser(user) {
  return { id: user.id, name: user.name, email: user.email, role: user.role || 'user' };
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
  return 'dipangkar_session=' + encodeURIComponent(token) + '; Path=/; HttpOnly; SameSite=Strict; Max-Age=' + maxAge + (IS_PROD ? '; Secure' : '');
}
const clearCookie = () => 'dipangkar_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0' + (IS_PROD ? '; Secure' : '');
async function currentUser(req) {
  const token = cookies(req.headers.cookie || '').dipangkar_session;
  if (!token) return null;
  const db = firestoreDb();
  const digest = crypto.createHash('sha256').update(token).digest('hex');
  const sessionRef = db.collection('sessions').doc(digest);
  const sessionSnap = await sessionRef.get();
  if (!sessionSnap.exists) return null;
  const session = sessionSnap.data();
  const expiry = session.expiresAt && typeof session.expiresAt.toMillis === 'function'
    ? session.expiresAt.toMillis()
    : new Date(session.expiresAt || 0).getTime();
  if (!Number.isFinite(expiry) || expiry <= Date.now()) {
    await sessionRef.delete().catch(() => {});
    return null;
  }
  const userSnap = await db.collection('users').doc(session.userId).get();
  return userSnap.exists ? userSnap.data() : null;
}
async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  const digest = crypto.createHash('sha256').update(token).digest('hex');
  await firestoreDb().collection('sessions').doc(digest).set({
    userId,
    expiresAt: new Date(Date.now() + SESSION_MS),
    createdAt: new Date().toISOString()
  });
  return token;
}
async function sharedRateLimit(db, key, maximum, windowMs) {
  const id = crypto.createHash('sha256').update(key).digest('hex');
  const ref = db.collection('_rateLimits').doc(id);
  return db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const now = Date.now();
    const data = snap.exists ? snap.data() : {};
    const until = data.until && typeof data.until.toMillis === 'function' ? data.until.toMillis() : new Date(data.until || 0).getTime();
    if (!snap.exists || !Number.isFinite(until) || until <= now) {
      tx.set(ref, { count: 1, until: new Date(now + windowMs), updatedAt: new Date().toISOString() });
      return true;
    }
    if (Number(data.count || 0) >= maximum) return false;
    tx.update(ref, { count: Number(data.count || 0) + 1, updatedAt: new Date().toISOString() });
    return true;
  });
}
async function consumeDailyChatQuota(db, userId) {
  const configured = Number(process.env.MAX_DAILY_MESSAGES_PER_USER || 20);
  const limit = Number.isFinite(configured) ? Math.max(1, Math.min(500, Math.floor(configured))) : 20;
  const day = new Date().toISOString().slice(0, 10);
  const ref = db.collection('users').doc(userId).collection('usage').doc(day);
  return db.runTransaction(async (tx) => {
    const snap = await tx.get(ref);
    const used = snap.exists ? Number(snap.data().messages || 0) : 0;
    if (used >= limit) return false;
    tx.set(ref, { messages: used + 1, updatedAt: new Date().toISOString(), expiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000) }, { merge: true });
    return true;
  });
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
  if (!email || password.length < (IS_PROD ? 16 : 12) || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    if (IS_PROD) throw new Error('Set a valid ADMIN_EMAIL and a unique ADMIN_PASSWORD of at least 16 characters.');
    return;
  }
  const id = userDocumentId(email);
  const p = hashPassword(password);
  await firestoreDb().collection('users').doc(id).set({
    id,
    name: 'DIPANGKAR Owner',
    email,
    role: 'admin',
    salt: p.salt,
    passwordHash: p.hash,
    createdAt: new Date().toISOString()
  }, { merge: true });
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

  if (route === '/api/status' && req.method === 'GET') {
    return json(res, 200, {
      app: APP_NAME,
      providers: providerInfo(),
      database: 'firestore',
      databaseConfigured: Boolean(process.env.FIREBASE_PROJECT_ID),
      registrationOpen: String(process.env.ALLOW_REGISTRATION || (!IS_PROD)).toLowerCase() === 'true'
    });
  }
  if (route === '/api/health' && req.method === 'GET') return json(res, 200, { ok: true, service: APP_NAME });
  if (route === '/api/auth/register' && req.method === 'POST') {
    if (String(process.env.ALLOW_REGISTRATION || (!IS_PROD)).toLowerCase() !== 'true') {
      return json(res, 403, { error: 'Account registration is disabled by the administrator.' });
    }
    const db = firestoreDb();
    if (!await sharedRateLimit(db, 'register:' + ip, 5, 15 * 60_000)) {
      return json(res, 429, { error: 'Too many signup attempts. Try again later.' });
    }
    const b = await readBody(req);
    const name = String(b.name || '').trim();
    const email = String(b.email || '').trim().toLowerCase();
    const password = String(b.password || '');
    if (name.length < 2 || name.length > 50 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || password.length < 12 || password.length > 200) {
      return json(res, 400, { error: 'Use a name, valid email, and password of at least 12 characters.' });
    }
    if (email === String(process.env.ADMIN_EMAIL || '').trim().toLowerCase()) {
      return json(res, 409, { error: 'This owner email is reserved.' });
    }
    const id = userDocumentId(email);
    const p = hashPassword(password);
    const user = { id, name, email, role: 'user', salt: p.salt, passwordHash: p.hash, createdAt: new Date().toISOString() };
    const userRef = db.collection('users').doc(id);
    const created = await db.runTransaction(async (tx) => {
      const existing = await tx.get(userRef);
      if (existing.exists) return false;
      tx.create(userRef, user);
      return true;
    });
    if (!created) return json(res, 409, { error: 'This email is already registered.' });
    const token = await createSession(user.id);
    return json(res, 201, { user: safeUser(user) }, { 'Set-Cookie': sessionCookie(token) });
  }

  if (route === '/api/auth/login' && req.method === 'POST') {
    const db = firestoreDb();
    if (!await sharedRateLimit(db, 'login:' + ip, 10, 15 * 60_000)) {
      return json(res, 429, { error: 'Too many login attempts. Try later.' });
    }
    const b = await readBody(req);
    const email = String(b.email || '').trim().toLowerCase();
    const password = String(b.password || '');
    if (!email || password.length > 200) return json(res, 401, { error: 'Email or password is incorrect.' });
    const userSnap = await db.collection('users').doc(userDocumentId(email)).get();
    const user = userSnap.exists ? userSnap.data() : null;
    if (!user || !verifyPassword(password, user)) return json(res, 401, { error: 'Email or password is incorrect.' });
    const token = await createSession(user.id);
    return json(res, 200, { user: safeUser(user) }, { 'Set-Cookie': sessionCookie(token) });
  }

  if (route === '/api/auth/logout' && req.method === 'POST') {
    const token = cookies(req.headers.cookie || '').dipangkar_session;
    if (token) {
      const digest = crypto.createHash('sha256').update(token).digest('hex');
      await firestoreDb().collection('sessions').doc(digest).delete().catch(() => {});
    }
    return json(res, 200, { ok: true }, { 'Set-Cookie': clearCookie() });
  }

  if (route === '/api/auth/me' && req.method === 'GET') {
    const user = await currentUser(req);
    return json(res, 200, { user: user ? safeUser(user) : null });
  }

  const user = await currentUser(req);
  if (!user) return json(res, 401, { error: 'Please sign in first.' });
  const db = firestoreDb();
  const chatsRef = db.collection('users').doc(user.id).collection('chats');

  if (route === '/api/chats' && req.method === 'GET') {
    const snap = await chatsRef.orderBy('updatedAt', 'desc').limit(100).get();
    const chats = snap.docs.map((doc) => {
      const chat = doc.data();
      return { id: doc.id, title: chat.title || 'New chat', updatedAt: chat.updatedAt || '' };
    });
    return json(res, 200, { chats });
  }

  if (route === '/api/chats' && req.method === 'POST') {
    const b = await readBody(req);
    const now = new Date().toISOString();
    const ref = chatsRef.doc();
    const chat = { id: ref.id, userId: user.id, title: String(b.title || 'New chat').trim().slice(0, 70) || 'New chat', createdAt: now, updatedAt: now, messageCount: 0 };
    await ref.create(chat);
    return json(res, 201, { chat: { id: chat.id, title: chat.title, messages: [] } });
  }

  const chatMatch = route.match(/^\/api\/chats\/([a-f0-9-]+)$/i);
  if (chatMatch && req.method === 'GET') {
    const ref = chatsRef.doc(chatMatch[1]);
    const chatSnap = await ref.get();
    if (!chatSnap.exists) return json(res, 404, { error: 'Chat not found.' });
    const messageSnap = await ref.collection('messages').orderBy('createdAt', 'asc').limit(200).get();
    const messages = messageSnap.docs.map((doc) => {
      const m = doc.data();
      return { role: m.role, content: m.content, createdAt: m.createdAt };
    });
    const chat = chatSnap.data();
    return json(res, 200, { chat: { id: ref.id, title: chat.title || 'Conversation', messages } });
  }

  if (chatMatch && req.method === 'DELETE') {
    const ref = chatsRef.doc(chatMatch[1]);
    const chatSnap = await ref.get();
    if (!chatSnap.exists) return json(res, 404, { error: 'Chat not found.' });
    while (true) {
      const batchSnap = await ref.collection('messages').limit(400).get();
      if (batchSnap.empty) break;
      const batch = db.batch();
      batchSnap.docs.forEach((doc) => batch.delete(doc.ref));
      await batch.commit();
    }
    await ref.delete();
    return json(res, 200, { ok: true });
  }

  if (route === '/api/chat' && req.method === 'POST') {
    if (!rateLimit('chat:' + user.id, 15, 60_000)) {
      return json(res, 429, { error: 'Message limit reached. Please wait a minute.' });
    }
    const b = await readBody(req);
    const provider = String(b.provider || 'openrouter');
    const message = String(b.message || '').trim();
    const chatId = String(b.chatId || '');
    const allowed = ['openrouter', 'grok', 'gemini'];
    if (!allowed.includes(provider)) return json(res, 400, { error: 'Select a supported AI provider.' });
    const key = provider === 'grok' ? process.env.XAI_API_KEY : provider === 'gemini' ? process.env.GEMINI_API_KEY : process.env.OPENROUTER_API_KEY;
    if (!key) return json(res, 400, { error: provider + ' API key is not configured on the server.' });
    const model = modelFor(provider, b.model);
    if (!model) return json(res, 400, { error: 'Set a model ID in the model field or server environment.' });
    if (!message || message.length > 12_000) return json(res, 400, { error: 'Message must be between 1 and 12,000 characters.' });

    const chatRef = chatsRef.doc(chatId);
    const chatSnap = await chatRef.get();
    if (!chatSnap.exists) return json(res, 404, { error: 'Chat not found.' });
    if (!await consumeDailyChatQuota(db, user.id)) {
      return json(res, 429, { error: 'Daily message allowance reached. Try again tomorrow.' });
    }

    const historySnap = await chatRef.collection('messages').orderBy('createdAt', 'desc').limit(12).get();
    const previous = historySnap.docs.reverse().map((doc) => {
      const m = doc.data();
      return { role: m.role, content: m.content };
    });
    const messages = [
      { role: 'system', content: "You are DIPANGKAR, a helpful and careful AI assistant. Be accurate, clearly state uncertainty, and answer in the user's language." },
      ...previous,
      { role: 'user', content: message }
    ];
    const now = new Date().toISOString();
    await chatRef.collection('messages').add({ role: 'user', content: message, createdAt: now });
    const chatData = chatSnap.data();
    const update = { updatedAt: now, messageCount: Number(chatData.messageCount || 0) + 1 };
    if (Number(chatData.messageCount || 0) === 0 && chatData.title === 'New chat') update.title = message.slice(0, 55);
    await chatRef.update(update);

    try {
      const answer = await callProvider(provider, model, messages);
      const answerTime = new Date().toISOString();
      await chatRef.collection('messages').add({ role: 'assistant', content: answer, createdAt: answerTime, provider, model });
      await chatRef.update({ updatedAt: answerTime, messageCount: Number(chatData.messageCount || 0) + 2 });
      return json(res, 200, { answer, provider, model });
    } catch (error) {
      console.error('[DIPANGKAR provider]', String(error.message || 'Provider request failed.').slice(0, 160));
      const safe = String(error.message || 'AI provider request failed.')
        .replace(/(?:sk-|xai-|AIza)[A-Za-z0-9_\-]{8,}/g, '[redacted]')
        .slice(0, 240);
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
if (IS_PROD && (!process.env.FIREBASE_PROJECT_ID || !process.env.ADMIN_EMAIL || !process.env.ADMIN_PASSWORD)) {
  throw new Error('Production requires FIREBASE_PROJECT_ID, ADMIN_EMAIL, and ADMIN_PASSWORD.');
}
await bootstrapAdmin().catch((error) => {
  if (IS_PROD || process.env.FIREBASE_PROJECT_ID) throw error;
  console.warn('[DIPANGKAR] Firebase admin bootstrap skipped: ' + error.message);
});
server.requestTimeout = 30_000;
server.headersTimeout = 35_000;
server.keepAliveTimeout = 65_000;

server.listen(PORT, HOST, () => {
  console.log(`\n◈ ${APP_NAME} is running on ${HOST}:${PORT}`);
  console.log(`Mode: ${IS_PROD ? 'production' : 'development'} | Database: Firestore | Signup: ${String(process.env.ALLOW_REGISTRATION || (!IS_PROD)).toLowerCase() === 'true' ? 'open' : 'closed'}`);
  console.log(`Providers: ${providerInfo().map((p) => `${p.name}=${p.configured ? 'configured' : 'not set'}`).join(', ')}`);
});
