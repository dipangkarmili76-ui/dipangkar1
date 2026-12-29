const $ = (s) => document.querySelector(s);
const state = { user: null, mode: 'login', chats: [], active: null, busy: false, providers: [] };
function toast(message) { const node = $('#toast'); node.textContent = message; node.classList.add('show'); clearTimeout(toast.timer); toast.timer = setTimeout(() => node.classList.remove('show'), 2800); }
async function api(url, options = {}) {
  const response = await fetch(url, { credentials: 'same-origin', ...options, headers: { ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...(options.headers || {}) } });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}
function textNode(tag, value, className = '') { const el = document.createElement(tag); el.textContent = value; if (className) el.className = className; return el; }
function setMode(mode) {
  state.mode = mode;
  document.querySelectorAll('[data-mode]').forEach((b) => b.classList.toggle('active', b.dataset.mode === mode));
  $('#name-wrap').classList.toggle('hidden', mode !== 'register');
  $('#auth-submit').textContent = mode === 'login' ? 'Sign in' : 'Create account';
  $('#auth-form [name="password"]').autocomplete = mode === 'login' ? 'current-password' : 'new-password';
}
async function showAuth() {
  $('#auth').classList.remove('hidden'); $('#workspace').classList.add('hidden'); $('#logout').classList.add('hidden');
  try { const status = await api('/api/status'); $('#register-tab').classList.toggle('hidden', !status.registrationOpen); } catch {}
}
async function boot() {
  document.querySelectorAll('[data-mode]').forEach((b) => b.addEventListener('click', () => setMode(b.dataset.mode)));
  $('#auth-form').addEventListener('submit', authSubmit);
  $('#logout').addEventListener('click', logout);
  $('#new-chat').addEventListener('click', createChat);
  $('#chat-form').addEventListener('submit', sendMessage);
  $('#provider').addEventListener('change', () => { const p = state.providers.find((item) => item.id === $('#provider').value); $('#model').value = p?.model || ''; });
  try { const result = await api('/api/auth/me'); if (result.user) { state.user = result.user; await showWorkspace(); } else await showAuth(); }
  catch { await showAuth(); }
}
async function authSubmit(event) {
  event.preventDefault(); const form = new FormData(event.currentTarget); const button = $('#auth-submit'); button.disabled = true;
  try {
    const route = state.mode === 'login' ? '/api/auth/login' : '/api/auth/register';
    const result = await api(route, { method: 'POST', body: JSON.stringify({ name: form.get('name'), email: form.get('email'), password: form.get('password') }) });
    state.user = result.user; event.currentTarget.reset(); await showWorkspace();
  } catch (e) { toast(e.message); }
  finally { button.disabled = false; }
}
async function logout() {
  try { await api('/api/auth/logout', { method: 'POST', body: '{}' }); } catch {}
  state.user = null; state.chats = []; state.active = null; await showAuth();
}
async function showWorkspace() {
  $('#auth').classList.add('hidden'); $('#workspace').classList.remove('hidden'); $('#logout').classList.remove('hidden');
  try { const status = await api('/api/status'); state.providers = status.providers || []; document.querySelectorAll('#provider option').forEach((option) => { const p = state.providers.find((x) => x.id === option.value); option.disabled = !p?.configured; }); const ready = state.providers.filter((p) => p.configured); if (ready.length && !ready.some((p) => p.id === $('#provider').value)) $('#provider').value = ready[0].id; const selected = state.providers.find((p) => p.id === $('#provider').value); $('#model').value = selected?.model || ''; }
  catch {}
  await loadChats();
  if (!state.active) await createChat();
}
async function loadChats() {
  const result = await api('/api/chats'); state.chats = result.chats || []; renderChatList();
}
function renderChatList() {
  const list = $('#chat-list'); list.replaceChildren();
  for (const chat of state.chats) {
    const row = document.createElement('div'); row.className = `chat-row${chat.id === state.active ? ' selected' : ''}`;
    const open = textNode('button', chat.title || 'New chat', 'chat-open'); open.type = 'button'; open.addEventListener('click', () => openChat(chat.id));
    const remove = textNode('button', '×', 'chat-delete'); remove.type = 'button'; remove.setAttribute('aria-label', 'Delete chat'); remove.addEventListener('click', () => deleteChat(chat.id));
    row.append(open, remove); list.append(row);
  }
}
async function createChat() {
  try { const result = await api('/api/chats', { method: 'POST', body: JSON.stringify({ title: 'New chat' }) }); state.active = result.chat.id; await loadChats(); renderMessages([]); $('#chat-title').textContent = 'New conversation'; $('#prompt').focus(); }
  catch (e) { toast(e.message); }
}
async function openChat(id) {
  try { const result = await api(`/api/chats/${encodeURIComponent(id)}`); state.active = id; renderChatList(); renderMessages(result.chat.messages || []); $('#chat-title').textContent = result.chat.title || 'Conversation'; }
  catch (e) { toast(e.message); }
}
async function deleteChat(id) {
  try { await api(`/api/chats/${encodeURIComponent(id)}`, { method: 'DELETE' }); if (state.active === id) state.active = null; await loadChats(); if (state.chats.length) await openChat(state.chats[0].id); else await createChat(); }
  catch (e) { toast(e.message); }
}
function renderMessages(messages) {
  const area = $('#messages'); area.replaceChildren();
  if (!messages.length) { const welcome = document.createElement('div'); welcome.className = 'welcome'; welcome.append(textNode('div', '', 'mini-orb'), textNode('h3', 'What shall we explore?'), textNode('p', 'Ask a question, write code, or start with an idea.')); area.append(welcome); return; }
  for (const message of messages) {
    const block = document.createElement('article'); block.className = `message ${message.role === 'assistant' ? 'assistant' : 'user'}`;
    block.append(textNode('div', message.role === 'assistant' ? 'DIPANGKAR' : 'YOU', 'message-label'));
    block.append(textNode('div', message.content || '', 'message-content'));
    area.append(block);
  }
  area.scrollTop = area.scrollHeight;
}
async function sendMessage(event) {
  event.preventDefault(); if (state.busy) return;
  const input = $('#prompt'); const message = input.value.trim(); if (!message) return;
  if (!state.active) await createChat(); if (!state.active) return;
  const provider = $('#provider').value; const model = $('#model').value.trim();
  if (!model && !state.providers.find((p) => p.id === provider)?.model) { toast('Please enter the exact model ID from your AI provider.'); $('#model').focus(); return; }
  state.busy = true; $('#chat-form button').disabled = true; input.value = '';
  const temp = textNode('article', '', 'message user'); temp.append(textNode('div', 'YOU', 'message-label'), textNode('div', message, 'message-content')); $('#messages').append(temp); $('#messages').scrollTop = $('#messages').scrollHeight;
  const waiting = textNode('article', '', 'message assistant waiting'); waiting.append(textNode('div', 'DIPANGKAR', 'message-label'), textNode('div', 'Thinking…', 'message-content')); $('#messages').append(waiting); $('#messages').scrollTop = $('#messages').scrollHeight;
  try {
    const result = await api('/api/chat', { method: 'POST', body: JSON.stringify({ chatId: state.active, provider, model, message }) });
    waiting.classList.remove('waiting'); waiting.lastChild.textContent = result.answer;
    $('#chat-title').textContent = message.slice(0, 46); await loadChats();
  } catch (e) { waiting.remove(); toast(e.message); await openChat(state.active); }
  finally { state.busy = false; $('#chat-form button').disabled = false; input.focus(); }
}
boot().catch((e) => toast(e.message));
