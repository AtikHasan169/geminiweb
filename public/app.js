// geminiweb playground — vanilla JS, no build step.
const $ = (id) => document.getElementById(id);
const TOKEN_KEY = 'gemini_gateway_admin_token';

const state = {
  models: [],
  photos: [], // {name, mime, base64}
  authed: false,
  authRequired: false,
  tab: 'json',
};

function apiKey() {
  return $('apiKeyInput').value.trim() ||
    sessionStorage.getItem(TOKEN_KEY) || '';
}

function authHeaders(extra = {}) {
  const key = apiKey();
  return key ? { Authorization: `Bearer ${key}`, ...extra } : { ...extra };
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    ...opts,
    headers: { ...(opts.headers || {}), ...(opts.noAuth ? {} : authHeaders()) },
  });
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { data = { _raw: text }; }
  if (!res.ok) {
    const err = new Error(
      data?.detail
      || (typeof data?.error === 'string' ? data.error : data?.error?.message)
      || `HTTP ${res.status}`,
    );
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function maskBase64(obj) {
  if (typeof obj === 'string') {
    return obj.length > 80 && /^[A-Za-z0-9+/=]{80,}$/.test(obj.slice(0, 80))
      ? `<base64 ${obj.length} chars>` : obj;
  }
  if (Array.isArray(obj)) return obj.map(maskBase64);
  if (obj && typeof obj === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(obj)) out[k] = maskBase64(v);
    return out;
  }
  return obj;
}

// ---------------------------------------------------------------------------
// Views / login
// ---------------------------------------------------------------------------
function showView(name) {
  document.querySelectorAll('.nav button').forEach((b) =>
    b.classList.toggle('active', b.dataset.view === name));
  document.querySelectorAll('.view').forEach((v) => v.classList.add('hidden'));
  $(`view-${name}`).classList.remove('hidden');
  if (name === 'models') renderModels();
  if (name === 'admin') loadAdmin();
}

document.querySelectorAll('.nav button').forEach((b) =>
  b.addEventListener('click', () => showView(b.dataset.view)));

async function refreshAuth() {
  try {
    const s = await api('/api/auth/status', { noAuth: true });
    state.authRequired = s.authRequired;
    state.authed = s.authenticated;
  } catch {
    state.authed = false;
  }
  $('authBadge').textContent = !state.authRequired ? 'no password set'
    : state.authed ? 'signed in' : 'signed out';
  $('logoutBtn').classList.toggle('hidden', !state.authed);
  $('loginGate').classList.toggle('hidden', state.authed || !state.authRequired);
}

async function refreshHealth() {
  try {
    const h = await api('/api/health', { noAuth: true });
    $('healthBadge').textContent = h.status === 'ok'
      ? `ok · backend ${h.backend}` : 'unhealthy';
  } catch {
    $('healthBadge').textContent = 'unreachable';
  }
}

$('loginBtn').addEventListener('click', async () => {
  const password = $('loginPassword').value;
  $('loginError').classList.add('hidden');
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || 'Login failed.');
    if (data.adminToken) sessionStorage.setItem(TOKEN_KEY, data.adminToken);
    if (!$('apiKeyInput').value) $('apiKeyInput').value = password;
    await refreshAuth();
    await loadModels();
  } catch (err) {
    $('loginError').textContent = err.message;
    $('loginError').classList.remove('hidden');
  }
});

$('logoutBtn').addEventListener('click', async () => {
  try { await fetch('/api/logout', { method: 'POST' }); } catch { /* ignore */ }
  sessionStorage.removeItem(TOKEN_KEY);
  await refreshAuth();
});

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------
async function loadModels() {
  try {
    const data = await api('/api/models', { noAuth: true });
    state.models = data.models || [];
    const sel = $('modelSelect');
    sel.innerHTML = '';
    for (const m of state.models) {
      const opt = document.createElement('option');
      opt.value = m.id;
      opt.textContent = `${m.displayName}${m.isAlias ? ' (alias)' : ''}`;
      sel.appendChild(opt);
    }
    sel.value = data.defaultModel || 'gemini-3.6-flash';
    $('modelsMeta').textContent =
      `${state.models.length} models · live discovered: ${data.liveDiscovered ? 'yes' : 'no (curated catalog)'} · account slot: ${data.accountSlot ?? '—'}`;
    renderModels();
  } catch (err) {
    $('modelSelect').innerHTML = `<option value="">failed to load models: ${err.message}</option>`;
  }
}

function renderModels() {
  const list = $('modelsList');
  if (!state.models.length) { list.innerHTML = '<p class="muted">No models loaded yet.</p>'; return; }
  list.innerHTML = '';
  for (const m of state.models) {
    const div = document.createElement('div');
    div.className = 'model-row';
    const u = m.usage;
    div.innerHTML = `
      <div><strong>${m.displayName}</strong> <code>${m.id}</code>
      <span class="muted">${m.category} · ${m.isAlias ? 'alias' : 'native'} · ${m.supportsVision ? 'vision' : ''}</span></div>
      <div class="muted">${u ? `today: ${u.requestsToday} req · ${u.totalTokensToday} tokens` : 'no usage yet'}</div>`;
    list.appendChild(div);
  }
}

$('refreshModelsBtn').addEventListener('click', loadModels);

// ---------------------------------------------------------------------------
// Photos
// ---------------------------------------------------------------------------
$('photoInput').addEventListener('change', async (e) => {
  for (const file of e.target.files) {
    const buf = await file.arrayBuffer();
    const b64 = btoa(String.fromCharCode(...new Uint8Array(buf)));
    state.photos.push({ name: file.name, mime: file.type || 'image/jpeg', base64: b64 });
  }
  renderPhotos();
  updatePreview();
});

function renderPhotos() {
  const box = $('photoPreview');
  box.innerHTML = '';
  state.photos.forEach((p, i) => {
    const wrap = document.createElement('span');
    wrap.className = 'photo';
    wrap.innerHTML = `<img src="data:${p.mime};base64,${p.base64}" alt=""><span>${p.name}</span><button data-i="${i}">✕</button>`;
    wrap.querySelector('button').addEventListener('click', () => {
      state.photos.splice(i, 1);
      renderPhotos();
      updatePreview();
    });
    box.appendChild(wrap);
  });
}

// ---------------------------------------------------------------------------
// Payload builders (mirror the backend's shapes)
// ---------------------------------------------------------------------------
function currentModel() {
  return $('modelSelect').value || 'gemini-3.6-flash';
}

function buildPayload() {
  const preset = $('presetSelect').value;
  const model = currentModel();
  const prompt = $('promptInput').value;
  const system = $('systemInput').value.trim();
  const thinking = $('thinkingSelect').value;
  const jsonMode = $('jsonToggle').checked;
  const stream = $('streamToggle').checked;
  const temporary = $('tempToggle').checked;
  const images = state.photos.map((p) => `data:${p.mime};base64,${p.base64}`);

  switch (preset) {
    case 'fast-binary':
      return {
        method: 'POST', path: '/api/generate/fast',
        body: { prompt, model, thinking_mode: thinking, json_mode: jsonMode, temporary, images, stream },
      };
    case 'openai': {
      const messages = [];
      if (system) messages.push({ role: 'system', content: system });
      const content = [{ type: 'text', text: prompt }];
      for (const img of images) content.push({ type: 'image_url', image_url: { url: img } });
      messages.push({ role: 'user', content });
      const body = { model, messages, stream };
      if (thinking !== 'auto') body.thinking_mode = thinking;
      if (jsonMode) body.response_format = { type: 'json_object' };
      return { method: 'POST', path: '/v1/chat/completions', body };
    }
    case 'claude': {
      const content = [];
      for (const img of images) {
        const m = img.match(/^data:([^;]+);base64,(.*)$/s);
        content.push({ type: 'image', source: { type: 'base64', media_type: m[1], data: m[2] } });
      }
      content.push({ type: 'text', text: prompt });
      const body = { model, max_tokens: 4096, messages: [{ role: 'user', content }], stream };
      if (system) body.system = system;
      if (thinking === 'off') body.thinking = { type: 'disabled' };
      else if (thinking !== 'auto') {
        const budget = { minimal: 512, low: 2048, medium: 8192, high: 32768 }[thinking] || 8192;
        body.thinking = { type: 'enabled', budget_tokens: budget };
      }
      return { method: 'POST', path: '/v1/messages', body };
    }
    case 'gemini': {
      const parts = [{ text: prompt }];
      for (const img of images) {
        const m = img.match(/^data:([^;]+);base64,(.*)$/s);
        parts.push({ inlineData: { mimeType: m[1], data: m[2] } });
      }
      const body = { contents: [{ role: 'user', parts }] };
      if (system) body.systemInstruction = { parts: [{ text: system }] };
      const gen = {};
      if (jsonMode) gen.responseMimeType = 'application/json';
      if (thinking !== 'auto') gen.thinkingConfig = { thinkingLevel: thinking };
      if (Object.keys(gen).length) body.generationConfig = gen;
      const action = stream ? ':streamGenerateContent' : ':generateContent';
      return { method: 'POST', path: `/v1beta/models/${model}${action}`, body };
    }
    case 'models-gateway':
      return { method: 'GET', path: '/api/models', body: null };
    case 'models-openai':
      return { method: 'GET', path: '/v1/models', body: null };
    case 'health':
      return { method: 'GET', path: '/api/health', body: null };
    case 'multipart':
    default:
      return {
        method: 'POST', path: '/api/generate', multipart: true,
        body: { prompt, model, thinking_mode: thinking, json_mode: jsonMode, temporary, stream },
      };
  }
}

function snippet(kind) {
  const { method, path, body, multipart } = buildPayload();
  const origin = window.location.origin;
  const key = apiKey() || 'YOUR_APP_PASSWORD';
  if (kind === 'curl') {
    if (method === 'GET') return `curl -s ${origin}${path} \\\n  -H "Authorization: Bearer ${key}"`;
    if (multipart) {
      return `curl -s -X POST ${origin}${path} \\\n  -H "Authorization: Bearer ${key}" \\\n  -F "prompt=${$('promptInput').value.replace(/"/g, '\\"')}" \\\n  -F "model=${currentModel()}"${state.photos.length ? ' \\\n  -F "files=@photo.jpg"' : ''}`;
    }
    return `curl -s -X POST ${origin}${path} \\\n  -H "Authorization: Bearer ${key}" \\\n  -H "Content-Type: application/json" \\\n  -d '${JSON.stringify(maskBase64(body))}'`;
  }
  if (kind === 'python') {
    const b = JSON.stringify(maskBase64(body), null, 2);
    return `import requests\n\nr = requests.${method.toLowerCase()}("${origin}${path}",\n    headers={"Authorization": "Bearer ${key}"}${body ? `,\n    json=${b}` : ''})\nprint(r.json())`;
  }
  if (kind === 'node') {
    const b = JSON.stringify(maskBase64(body), null, 2);
    return `const r = await fetch("${origin}${path}", {\n  method: "${method}",\n  headers: { "Authorization": "Bearer ${key}", "Content-Type": "application/json" }${body ? `,\n  body: JSON.stringify(${b})` : ''},\n});\nconsole.log(await r.json());`;
  }
  return JSON.stringify(maskBase64(body), null, 2);
}

function updatePreview() {
  const { method, path } = buildPayload();
  $('payloadPreview').textContent =
    `${method} ${path}\n\n` + (state.tab === 'json' ? snippet('json') : snippet(state.tab));
}

document.querySelectorAll('.tabs button').forEach((b) =>
  b.addEventListener('click', () => {
    state.tab = b.dataset.tab;
    document.querySelectorAll('.tabs button').forEach((x) =>
      x.classList.toggle('active', x === b));
    updatePreview();
  }));

['modelSelect', 'presetSelect', 'systemInput', 'promptInput', 'thinkingSelect', 'jsonToggle', 'streamToggle', 'tempToggle'].forEach((id) =>
  $(id).addEventListener('input', updatePreview));

// ---------------------------------------------------------------------------
// Send
// ---------------------------------------------------------------------------
$('sendBtn').addEventListener('click', async () => {
  const { method, path, body, multipart } = buildPayload();
  const stream = $('streamToggle').checked && (path.startsWith('/api/generate') || path === '/v1/chat/completions' || path === '/v1/messages' || path.includes(':streamGenerateContent'));
  $('sendStatus').textContent = 'sending…';
  $('responseBox').textContent = '';
  $('thoughtsBox').classList.add('hidden');
  const started = Date.now();
  try {
    let res;
    if (multipart) {
      const fd = new FormData();
      for (const [k, v] of Object.entries(body)) fd.append(k, String(v));
      for (const p of state.photos) {
        const blob = await (await fetch(`data:${p.mime};base64,${p.base64}`)).blob();
        fd.append('files', blob, p.name);
      }
      res = await fetch(path, { method, headers: authHeaders(), body: fd });
    } else if (method === 'GET') {
      res = await fetch(path, { headers: authHeaders() });
    } else {
      res = await fetch(path, {
        method,
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(body),
      });
    }
    if (!res.ok) {
      const t = await res.text();
      let msg = t;
      try { msg = JSON.parse(t).detail || JSON.parse(t).error?.message || t; } catch { /* keep raw */ }
      throw new Error(`HTTP ${res.status}: ${msg}`);
    }
    if (stream && res.body) {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';
      let text = '';
      let thoughts = '';
      const render = () => {
        $('responseBox').textContent = text || '(streaming…)';
        if (thoughts) {
          $('thoughtsBox').textContent = `Upstream Reasoning Trace (thoughts)\n${thoughts}`;
          $('thoughtsBox').classList.remove('hidden');
        }
      };
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const blocks = buf.split('\n\n');
        buf = blocks.pop();
        for (const block of blocks) {
          for (const line of block.split('\n')) {
            if (line.startsWith('event:')) continue;
            if (!line.startsWith('data:')) continue;
            const data = line.slice(5).trim();
            if (!data || data === '[DONE]') continue;
            try {
              const obj = JSON.parse(data);
              if (obj.choices?.[0]?.delta) {
                const d = obj.choices[0].delta;
                if (d.content) text += d.content;
                if (d.reasoning_content) thoughts += d.reasoning_content;
              } else if (obj.candidates) {
                text = obj.candidates[0]?.content?.parts?.map((p) => p.text).join('') || text;
              } else if (obj.content) {
                for (const b of obj.content) if (b.type === 'text') text += b.text;
              } else if (obj.delta?.text) {
                text += obj.delta.text;
              }
              render();
            } catch { /* partial chunk */ }
          }
        }
      }
      $('sendStatus').textContent = `done in ${Date.now() - started} ms (streamed)`;
      render();
      return;
    }
    const data = await res.json();
    if (data.thoughts) {
      $('thoughtsBox').textContent = `Upstream Reasoning Trace (thoughts)\n${data.thoughts}`;
      $('thoughtsBox').classList.remove('hidden');
    }
    $('responseBox').textContent = JSON.stringify(data, null, 2);
    $('sendStatus').textContent = `done in ${Date.now() - started} ms`;
  } catch (err) {
    $('responseBox').textContent = `Error: ${err.message}`;
    $('sendStatus').textContent = 'failed';
  }
});

$('clearBtn').addEventListener('click', () => {
  $('promptInput').value = '';
  $('responseBox').textContent = 'No response yet.';
  $('thoughtsBox').classList.add('hidden');
  state.photos = [];
  renderPhotos();
  updatePreview();
});

// ---------------------------------------------------------------------------
// Admin
// ---------------------------------------------------------------------------
$('cookieMode').addEventListener('change', () => {
  const pair = $('cookieMode').value === 'pair';
  $('pairInputs').classList.toggle('hidden', !pair);
  $('cookieHeaderLabel').classList.toggle('hidden', pair);
});

function renderEpassportStatus(s) {
  const mongo = !s.mongo_configured ? 'MongoDB not configured'
    : s.mongo_reachable === false ? 'MongoDB unreachable'
    : 'MongoDB connected';
  const refresh = s.has_refresh_token
    ? `refresh token saved (${s.refresh_token_source})`
    : 'refresh token not saved';
  const phone = s.phone ? `phone ${s.phone} (${s.phone_source})` : 'phone not set';
  const checkKey = s.has_check_key
    ? `check key saved (${s.check_key_source})`
    : 'no check key';
  const session = s.token_state_present ? 'session stored' : 'no stored session';
  const expiry = s.access_expires_at
    ? ` · access token expires ${new Date(s.access_expires_at * 1000).toLocaleString()}`
    : '';
  $('epassportStatus').textContent =
    `${s.configured ? 'Configured' : 'Not configured'} · ${mongo} · ${refresh} · ${phone} · ${checkKey} · ${session}${expiry}`;
  const warning = !s.mongo_configured
    ? 'MongoDB is not configured: set the same MONGODB_URI in Railway in both projects, then save the refresh token, phone and check key here.'
    : s.error || '';
  $('epassportWarning').textContent = warning;
  $('epassportWarning').classList.toggle('hidden', !warning);
  $('epassportEncryption').textContent = s.encryption_on
    ? 'Encryption on: the panel config and session are stored AES-256-GCM encrypted in MongoDB.'
    : 'Encryption off: the panel config and session are stored plain in your MongoDB; set EPASSPORT_STATE_SECRET (same value in both projects) to encrypt them.';
  // Secret inputs are never prefilled; the placeholder says whether a
  // value is already saved. The phone is prefilled with the effective one.
  $('epassportRefreshToken').placeholder = s.has_refresh_token
    ? `Saved (${s.refresh_token_source}) — leave blank to keep`
    : 'Not saved — paste refresh token';
  $('epassportCheckKey').placeholder = s.has_check_key
    ? `Saved (${s.check_key_source}) — leave blank to keep`
    : 'Not saved — optional check key';
  $('epassportPhone').value = s.phone || '';
  $('saveEpassportBtn').disabled = !s.mongo_configured;
  $('resetEpassportBtn').disabled = !s.mongo_configured;
}

async function loadEpassportStatus() {
  const s = await api('/api/admin/epassport');
  renderEpassportStatus(s);
  return s;
}

async function loadAdmin() {
  try {
    const s = await api('/api/admin/cookies');
    $('cookieStatus').textContent = JSON.stringify(s, null, 2);
  } catch (err) {
    $('cookieStatus').textContent = `Error: ${err.message}`;
  }
  try {
    await loadEpassportStatus();
  } catch (err) {
    $('epassportStatus').textContent = `Error: ${err.message}`;
  }
  try {
    const b = await api('/api/backend/status');
    $('backendVersion').textContent = b.version || 'unknown';
    $('backendStatus').textContent = b.ready ? 'running' : `status: ${b.status}`;
  } catch (err) {
    $('backendStatus').textContent = `Error: ${err.message}`;
  }
  try {
    const u = await api('/api/usage');
    $('usageBox').textContent = JSON.stringify(u, null, 2);
  } catch (err) {
    $('usageBox').textContent = `Error: ${err.message}`;
  }
}

$('saveCookieBtn').addEventListener('click', async () => {
  $('cookieMsg').textContent = 'Saving & validating…';
  const mode = $('cookieMode').value;
  const body = {
    mode,
    auth_user: Number($('authUserInput').value || 0),
  };
  if (mode === 'pair') {
    body.secure_1psid = $('psidInput').value.trim();
    body.secure_1psidts = $('psidtsInput').value.trim();
  } else {
    body.cookie_header = $('cookieInput').value.trim();
  }
  try {
    const r = await api('/api/admin/cookies', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    $('cookieMsg').textContent = `Saved. ${r.detail || ''} Available models: ${(r.availableModels || []).join(', ') || '—'}`;
    await loadAdmin();
  } catch (err) {
    $('cookieMsg').textContent = `Failed: ${err.message}`;
  }
});

$('refreshCookieBtn').addEventListener('click', async () => {
  $('cookieMsg').textContent = 'Refreshing…';
  try {
    const r = await api('/api/admin/cookies/refresh', { method: 'POST' });
    $('cookieMsg').textContent = `Refreshed. rotated: ${r.rotated}`;
    await loadAdmin();
  } catch (err) {
    $('cookieMsg').textContent = `Failed: ${err.message}`;
  }
});

$('deleteCookieBtn').addEventListener('click', async () => {
  if (!confirm('Delete the stored Google cookie?')) return;
  try {
    await api('/api/admin/cookies', { method: 'DELETE' });
    $('cookieMsg').textContent = 'Deleted.';
    await loadAdmin();
  } catch (err) {
    $('cookieMsg').textContent = `Failed: ${err.message}`;
  }
});

$('saveEpassportBtn').addEventListener('click', async () => {
  // Phone is always sent; secrets only when typed (blank keeps the saved
  // value on the server).
  const body = { phone: $('epassportPhone').value.trim() };
  const refreshToken = $('epassportRefreshToken').value.trim();
  if (refreshToken) body.refresh_token = refreshToken;
  const checkKey = $('epassportCheckKey').value.trim();
  if (checkKey) body.check_key = checkKey;
  $('epassportMsg').textContent = 'Saving…';
  try {
    await api('/api/admin/epassport', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    $('epassportRefreshToken').value = '';
    $('epassportCheckKey').value = '';
    await loadEpassportStatus();
    $('epassportMsg').textContent = 'Saved.';
  } catch (err) {
    $('epassportMsg').textContent = `Failed: ${err.message}`;
  }
});

$('resetEpassportBtn').addEventListener('click', async () => {
  if (!confirm('Reset the e-Passport panel config and stored session? Env fallback values will apply again.')) return;
  $('epassportMsg').textContent = 'Resetting…';
  try {
    await api('/api/admin/epassport/reset', { method: 'POST' });
    $('epassportRefreshToken').value = '';
    $('epassportCheckKey').value = '';
    await loadEpassportStatus();
    $('epassportMsg').textContent = 'Reset.';
  } catch (err) {
    $('epassportMsg').textContent = `Failed: ${err.message}`;
  }
});

$('resetUsageBtn').addEventListener('click', async () => {
  if (!confirm('Reset all usage counters?')) return;
  try {
    await api('/api/admin/usage/reset', { method: 'POST' });
    await loadAdmin();
  } catch (err) {
    alert(`Failed: ${err.message}`);
  }
});

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
(async () => {
  await refreshAuth();
  await refreshHealth();
  await loadModels();
  updatePreview();
  setInterval(refreshHealth, 30000);
})();
