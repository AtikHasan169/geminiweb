// geminiweb HTTP server — routing for the Gateway API, the OpenAI /
// Claude / Gemini-native protocol endpoints, the NID/BRN identity check,
// the e-Passport NID check, the cookie admin, and the playground SPA.
// Pure node:http; the only runtime dependency is the MongoDB driver
// (e-Passport session state).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  APP_PASSWORD,
  BACKEND_VERSION,
  MAX_SINGLE_FILE_BYTES,
  MAX_TOTAL_BYTES,
  PORT,
} from './src/config.mjs';
import { authenticate, authRequired, clearSessionCookieHeader, issueSessionToken, sessionCookieHeader, verifySessionToken } from './src/auth.mjs';
import { backendStatus, ensureBackend, listBackendModels, stopBackend } from './src/binary.mjs';
import { clearCookie, cookieStatus, importCookie, refreshCookie } from './src/cookies.mjs';
import {
  binaryChat,
  binaryChatStream,
  claudeRequestToBinary,
  claudeResponseFromBinary,
  claudeSseEvents,
  geminiRequestToBinary,
  geminiResponseFromBinary,
  handleGenerate,
  handleGenerateStream,
  openAIRequestToBinary,
  openAIResponseFromBinary,
  parseGenerateInput,
  sseHeaders,
} from './src/generate.mjs';
import { estimateTokens, usage } from './src/usage.mjs';
import { CATALOG, DEFAULT_MODEL_ID, THINKING_MODES, mergeLiveModels, publicModel, selectModel } from './src/models.mjs';
import {
  brnGuess, brnStart, brnValidate, identityConfigured,
  nidGuess, nidStart, nidValidate,
} from './src/identity.mjs';
import { corsHeaders, errorDetail, errorStatus, parseJsonBody, rateLimitHeaders, readBody, relaySse, sendError, sendJson } from './src/http.mjs';
import {
  epassportAdminReset,
  epassportAdminSave,
  epassportAdminStatus,
  epassportNidCheck,
} from './src/epassport.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = process.env.GEMINIWEB_PUBLIC_DIR || path.join(__dirname, 'public');
// React studio build output (ui/ -> dist/ at image build time). When dist/
// is absent (local dev without `npm run build:ui`), the static public/
// interface is served instead so nothing breaks.
const DIST_DIR = process.env.GEMINIWEB_DIST_DIR || path.join(__dirname, 'dist');

function staticDir() {
  return fs.existsSync(path.join(DIST_DIR, 'index.html')) ? DIST_DIR : PUBLIC_DIR;
}

// ---------------------------------------------------------------------------
// Backend readiness (lazy; the playground + /health stay up even if the
// binary is still downloading/starting)
// ---------------------------------------------------------------------------
let backendReady = false;
let backendStartAttempt = null;

function kickBackendStart() {
  if (backendStartAttempt) return backendStartAttempt;
  backendStartAttempt = ensureBackend()
    .then(() => { backendReady = true; return true; })
    .catch((err) => {
      console.error('[backend] failed to start:', err.message);
      backendReady = false;
      backendStartAttempt = null;
      return false;
    });
  return backendStartAttempt;
}

async function requireBackend() {
  if (backendReady) return;
  await kickBackendStart();
  if (!backendReady) {
    throw Object.assign(
      new Error('Backend is not ready yet — the gemini-web2api-go binary is still starting or failed to download. Check the admin page and retry in a few seconds.'),
      { status: 503, code: 'BACKEND_NOT_READY' },
    );
  }
}

// Live model ids from the binary, cached 60 s.
let liveCache = { ids: null, at: 0, binaryIds: null };
async function liveModelIds() {
  const now = Date.now();
  if (liveCache.ids && now - liveCache.at < 60_000) return liveCache;
  try {
    await requireBackend();
    const models = await listBackendModels();
    const ids = models.map((m) => m.id).filter((id) => typeof id === 'string');
    liveCache = { ids, at: now, binaryIds: ids };
    return liveCache;
  } catch {
    liveCache = { ids: [], at: now, binaryIds: [] };
    return liveCache;
  }
}

// ---------------------------------------------------------------------------
// Auth helpers
// ---------------------------------------------------------------------------
function apiOrAdmin(req, url) {
  const a = authenticate(req, url);
  return a.authenticated;
}

function adminOnly(req, url) {
  const a = authenticate(req, url);
  return a.authenticated && a.admin;
}

function unauthorized(res, cors) {
  sendJson(res, 401, { detail: 'Invalid APP_PASSWORD.' }, cors);
}

function rateLimitError(res, cors, err) {
  sendJson(res, 429, {
    detail: err.message,
    code: 'RATE_LIMIT_EXCEEDED',
    scope: err.scope,
    retry_after: err.retryAfter,
  }, { ...cors, ...rateLimitHeaders(err) });
}

function openAIError(res, cors, err) {
  const status = errorStatus(err);
  const type = status >= 500 ? 'api_error' : 'invalid_request_error';
  const code = status === 400 ? 'invalid_request_error'
    : status === 401 ? 'unauthorized'
    : status === 404 ? 'not_found'
    : status === 429 ? 'rate_limit_exceeded'
    : status === 502 ? 'bad_gateway'
    : status === 504 ? 'gateway_timeout' : type;
  sendJson(res, status, { error: { message: errorDetail(err), type, param: null, code } }, cors);
}

function claudeError(res, cors, err) {
  const status = errorStatus(err);
  sendJson(res, status, { type: 'error', error: { type: status >= 500 ? 'api_error' : 'invalid_request_error', message: errorDetail(err) } }, cors);
}

function geminiError(res, cors, err) {
  const status = errorStatus(err);
  sendJson(res, status, { error: { code: status, message: errorDetail(err), status: status === 404 ? 'NOT_FOUND' : 'INTERNAL' } }, cors);
}

// Reserve usage for a protocol call; throws a 429-style error when limited.
function reserveOrThrow(modelId, promptTokens) {
  const limited = usage.checkAndReserve(modelId, promptTokens);
  if (limited) {
    const err = new Error(limited.detail);
    err.status = 429;
    err.code = 'RATE_LIMIT_EXCEEDED';
    err.scope = limited.scope;
    err.retryAfter = limited.retryAfter;
    throw err;
  }
}

function flattenPrompt(messages) {
  return (messages || []).map((m) => {
    const text = typeof m.content === 'string'
      ? m.content
      : (m.content || []).filter((p) => p.type === 'text').map((p) => p.text).join(' ');
    return `${(m.role || 'user').toUpperCase()}: ${text}`;
  }).join('\n\n');
}

async function readSseText(res) {
  const text = await res.text();
  let content = '';
  let reasoning = '';
  for (const block of text.split('\n\n')) {
    for (const line of block.split('\n')) {
      if (!line.startsWith('data:')) continue;
      const data = line.slice(5).trim();
      if (!data || data === '[DONE]') continue;
      try {
        const obj = JSON.parse(data);
        const delta = obj.choices?.[0]?.delta || {};
        if (typeof delta.content === 'string') content += delta.content;
        if (typeof delta.reasoning_content === 'string') reasoning += delta.reasoning_content;
      } catch { /* ignore partial lines */ }
    }
  }
  return { content, reasoning };
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
};

function serveStatic(req, res, cors, pathname) {
  const dir = staticDir();
  let file = pathname === '/' || pathname.startsWith('/admin') ? 'index.html' : pathname.slice(1);
  if (file.includes('..')) { sendError(res, 400, 'Bad path.', cors); return; }
  const full = path.join(dir, file);
  if (!full.startsWith(dir + path.sep) && full !== dir) { sendError(res, 400, 'Bad path.', cors); return; }
  fs.readFile(full, (err, data) => {
    if (err) {
      if (pathname.startsWith('/api/') || pathname.startsWith('/v1') || pathname.startsWith('/claude/') || pathname.startsWith('/gemini/')) {
        sendError(res, 404, 'Not found.', cors);
        return;
      }
      // SPA fallback: unknown UI paths serve index.html.
      fs.readFile(path.join(dir, 'index.html'), (err2, indexData) => {
        if (err2) { sendError(res, 404, 'Not found.', cors); return; }
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...cors });
        res.end(indexData);
      });
      return;
    }
    const ext = path.extname(full);
    res.writeHead(200, { 'Content-Type': MIME[ext] || 'application/octet-stream', ...cors });
    res.end(data);
  });
}

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------
async function route(req, res) {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  const method = req.method;
  const cors = corsHeaders(req);

  if (method === 'OPTIONS') {
    res.writeHead(204, cors);
    res.end();
    return;
  }

  const readJson = async () => parseJsonBody(await readBody(req));

  // -- Health (no auth) -----------------------------------------------------
  if (method === 'GET' && pathname === '/api/health') {
    const backend = await backendStatus();
    sendJson(res, 200, {
      status: 'ok',
      maxUploadBytes: MAX_TOTAL_BYTES,
      maxSingleFileBytes: MAX_SINGLE_FILE_BYTES,
      backend: backend.status,
      backendVersion: BACKEND_VERSION,
    }, cors);
    return;
  }

  // -- Auth status / login / logout ----------------------------------------
  if (method === 'GET' && pathname === '/api/auth/status') {
    const a = authenticate(req, url);
    sendJson(res, 200, { authRequired, authenticated: a.authenticated }, cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/login') {
    const body = await readJson().catch(() => ({}));
    if (!authRequired) {
      sendJson(res, 200, { ok: true }, cors);
      return;
    }
    if (body.password !== APP_PASSWORD) {
      sendJson(res, 401, { detail: 'Invalid APP_PASSWORD.' }, cors);
      return;
    }
    const token = issueSessionToken();
    sendJson(res, 200, { ok: true, adminToken: token }, {
      ...cors,
      'Set-Cookie': sessionCookieHeader(token),
    });
    return;
  }
  if (method === 'POST' && pathname === '/api/logout') {
    sendJson(res, 200, { ok: true }, { ...cors, 'Set-Cookie': clearSessionCookieHeader() });
    return;
  }

  // -- Usage ---------------------------------------------------------------
  if (method === 'GET' && pathname === '/api/usage') {
    sendJson(res, 200, usage.snapshot(), cors);
    return;
  }
  if (method === 'GET' && pathname === '/api/admin/usage') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    sendJson(res, 200, usage.snapshot(), cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/usage/config') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    const body = await readJson().catch(() => ({}));
    sendJson(res, 200, usage.updateConfig(body), cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/usage/reset') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    sendJson(res, 200, usage.reset(), cors);
    return;
  }

  // -- Models --------------------------------------------------------------
  if (method === 'GET' && pathname === '/api/models') {
    const live = await liveModelIds();
    const models = mergeLiveModels(live.ids);
    const snap = usage.snapshot();
    const withUsage = models.map((m) => publicModel(m, snap.models[m.id] || undefined));
    const status = cookieStatus();
    sendJson(res, 200, {
      models: withUsage,
      liveDiscovered: live.ids.length > 0,
      accountSlot: status.authUser,
      defaultModel: withUsage[0]?.id || DEFAULT_MODEL_ID,
      thinkingModes: THINKING_MODES,
      usage: snap,
    }, cors);
    return;
  }
  if (method === 'GET' && pathname === '/v1/models') {
    if (!apiOrAdmin(req, url)) { unauthorized(res, cors); return; }
    const live = await liveModelIds();
    const ids = live.ids.length ? live.ids : CATALOG.map((m) => m.id);
    sendJson(res, 200, {
      object: 'list',
      data: ids.map((id) => ({
        id, object: 'model', created: Math.floor(Date.now() / 1000), owned_by: 'google-gemini-web',
      })),
    }, cors);
    return;
  }
  if (method === 'GET' && pathname === '/claude/v1/models') {
    if (!apiOrAdmin(req, url)) { unauthorized(res, cors); return; }
    const live = await liveModelIds();
    const ids = live.ids.length ? live.ids : CATALOG.map((m) => m.id);
    const now = new Date().toISOString();
    sendJson(res, 200, {
      data: ids.map((id) => ({ id, display_name: id, created_at: now, type: 'model' })),
      has_more: false,
      first_id: ids[0] || null,
      last_id: ids[ids.length - 1] || null,
    }, cors);
    return;
  }

  // -- Cookie admin ---------------------------------------------------------
  if (method === 'GET' && pathname === '/api/admin/cookies') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    sendJson(res, 200, cookieStatus(), cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/cookies') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    try {
      await requireBackend();
      const body = await readJson().catch(() => ({}));
      const result = await importCookie(body);
      sendJson(res, 200, result, cors);
    } catch (err) {
      sendError(res, errorStatus(err), errorDetail(err), { ...cors, ...(err.code ? { code: err.code } : {}) });
    }
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/cookies/refresh') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    try {
      await requireBackend();
      const result = await refreshCookie();
      sendJson(res, 200, result, cors);
    } catch (err) {
      sendError(res, errorStatus(err), errorDetail(err), { ...cors, ...(err.code ? { code: err.code } : {}) });
    }
    return;
  }
  if (method === 'DELETE' && pathname === '/api/admin/cookies') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    const result = await clearCookie().catch(() => cookieStatus());
    sendJson(res, 200, result, cors);
    return;
  }

  // -- e-Passport NID admin (panel config in MongoDB; status never
  //    contains secret values) --------------------------------------------
  if (method === 'GET' && pathname === '/api/admin/epassport') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    const { status, payload } = await epassportAdminStatus();
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/epassport') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    const { status, payload } = await epassportAdminSave(body);
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/epassport/reset') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    const { status, payload } = await epassportAdminReset();
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'GET' && pathname === '/api/backend/status') {
    if (!adminOnly(req, url)) { unauthorized(res, cors); return; }
    const backend = await backendStatus();
    sendJson(res, 200, { ...backend, version: backend.version || BACKEND_VERSION, ready: backendReady }, cors);
    return;
  }

  // -- Gateway generate -----------------------------------------------------
  if (method === 'POST' && (pathname === '/api/generate' || pathname === '/api/generate/fast')) {
    if (!apiOrAdmin(req, url)) { unauthorized(res, cors); return; }
    const fast = pathname.endsWith('/fast');
    try {
      await requireBackend();
      const rawBody = await readBody(req);
      // Raw-binary meta from query / X-* headers.
      req._generateMeta = {
        prompt: url.searchParams.get('prompt') || req.headers['x-prompt'] || undefined,
        model: url.searchParams.get('model') || req.headers['x-model'] || undefined,
        thinkingMode: url.searchParams.get('thinking_mode') || req.headers['x-thinking-mode'] || undefined,
        thinking: url.searchParams.get('thinking') ?? req.headers['x-thinking'],
        jsonMode: url.searchParams.get('json_mode') ?? req.headers['x-json-mode'],
        temporary: url.searchParams.get('temporary') ?? req.headers['x-temporary'],
        stream: url.searchParams.get('stream') ?? req.headers['x-stream'],
      };
      const parsed = await parseGenerateInput(req, req.headers['content-type'] || '', rawBody);
      const live = await liveModelIds();
      if (parsed.stream) {
        const { response } = await handleGenerateStream(parsed, { fast, liveModels: live.ids });
        await relaySse(response, req, res, cors);
        return;
      }
      const result = await handleGenerate(parsed, { fast, liveModels: live.ids });
      sendJson(res, 200, result, cors);
    } catch (err) {
      if (err.status === 429) { rateLimitError(res, cors, err); return; }
      sendError(res, errorStatus(err), errorDetail(err), { ...cors, ...(err.code ? { code: err.code } : {}) });
    }
    return;
  }

  // -- OpenAI protocol ------------------------------------------------------
  if (method === 'POST' && pathname === '/v1/chat/completions') {
    if (!apiOrAdmin(req, url)) { unauthorized(res, cors); return; }
    try {
      await requireBackend();
      const body = await readJson();
      const live = await liveModelIds();
      const { out, model } = openAIRequestToBinary(body, live.ids);
      reserveOrThrow(model.id, estimateTokens(flattenPrompt(out.messages)));
      if (out.stream) {
        const upstream = await binaryChatStream(out);
        await relaySse(upstream, req, res, cors);
        return;
      }
      const openAi = await binaryChat({
        modelId: out.model,
        reasoningEffort: out.reasoning_effort,
        messages: out.messages,
        jsonMode: !!out.response_format,
        jsonSchema: out.response_format?.json_schema?.schema,
      });
      const result = openAIResponseFromBinary(openAi, model);
      usage.recordCompleted(model.id, result.usage.completion_tokens, 0);
      sendJson(res, 200, result, cors);
    } catch (err) {
      if (err.status === 429) {
        sendJson(res, 429, { error: { message: err.message, type: 'rate_limit_error', param: null, code: 'rate_limit_exceeded' } }, { ...cors, ...rateLimitHeaders(err) });
        return;
      }
      openAIError(res, cors, err);
    }
    return;
  }

  // -- Claude protocol ------------------------------------------------------
  if (method === 'POST' && pathname === '/v1/messages/count_tokens') {
    if (!apiOrAdmin(req, url)) { unauthorized(res, cors); return; }
    const body = await readJson().catch(() => ({}));
    const text = flattenPrompt(body.messages || []) + (typeof body.system === 'string' ? body.system : '');
    sendJson(res, 200, { input_tokens: estimateTokens(text) }, cors);
    return;
  }
  if (method === 'POST' && pathname === '/v1/messages') {
    if (!apiOrAdmin(req, url)) { unauthorized(res, cors); return; }
    try {
      await requireBackend();
      const body = await readJson();
      const live = await liveModelIds();
      const { model, binaryModelId, reasoningEffort, messages } = claudeRequestToBinary(body, live.ids);
      reserveOrThrow(model.id, estimateTokens(flattenPrompt(messages)));
      if (body.stream) {
        const upstream = await binaryChatStream({ modelId: binaryModelId, reasoningEffort, messages });
        const { content, reasoning } = await readSseText(upstream);
        const fake = { choices: [{ message: { content, reasoning_content: reasoning } }] };
        res.writeHead(200, { ...sseHeaders(), ...cors });
        res.end(claudeSseEvents(fake, model));
        usage.recordCompleted(model.id, estimateTokens(content) + estimateTokens(reasoning), estimateTokens(reasoning));
        return;
      }
      const openAi = await binaryChat({ modelId: binaryModelId, reasoningEffort, messages });
      const result = claudeResponseFromBinary(openAi, model);
      usage.recordCompleted(model.id, result.usage.output_tokens, 0);
      sendJson(res, 200, result, cors);
    } catch (err) {
      if (err.status === 429) {
        sendJson(res, 429, { type: 'error', error: { type: 'rate_limit_error', message: err.message } }, { ...cors, ...rateLimitHeaders(err) });
        return;
      }
      claudeError(res, cors, err);
    }
    return;
  }

  // -- Gemini-native protocol ----------------------------------------------
  const geminiModelMatch = pathname.match(/^\/(?:gemini\/)?v1beta\/models\/([^/:]+)(?::(generateContent|streamGenerateContent))?$/);
  if (geminiModelMatch && apiOrAdmin(req, url)) {
    const modelId = decodeURIComponent(geminiModelMatch[1]);
    const action = geminiModelMatch[2];
    try {
      if (method === 'GET' && !action) {
        const model = selectModel(modelId);
        if (!CATALOG.some((m) => m.id === model.id) && model.id !== modelId) {
          geminiError(res, cors, Object.assign(new Error(`Model models/${modelId} not found.`), { status: 404 }));
          return;
        }
        sendJson(res, 200, geminiModelObject(model), cors);
        return;
      }
      if (method === 'GET' && pathname.match(/^\/(?:gemini\/)?v1beta\/models$/)) {
        // handled below
      }
      if (method === 'POST' && action) {
        await requireBackend();
        const body = await readJson();
        const live = await liveModelIds();
        const { model, binaryModelId, reasoningEffort, messages, jsonMode, jsonSchema } =
          geminiRequestToBinary(body, modelId, live.ids);
        reserveOrThrow(model.id, estimateTokens(flattenPrompt(messages)));
        if (action === 'streamGenerateContent') {
          const upstream = await binaryChatStream({ modelId: binaryModelId, reasoningEffort, messages, jsonMode, jsonSchema });
          const { content, reasoning } = await readSseText(upstream);
          const fake = { choices: [{ message: { content, reasoning_content: reasoning } }] };
          const payload = geminiResponseFromBinary(fake, model);
          usage.recordCompleted(model.id, estimateTokens(content) + estimateTokens(reasoning), estimateTokens(reasoning));
          res.writeHead(200, { ...sseHeaders(), ...cors });
          res.end(`data: ${JSON.stringify(payload)}\n\n`);
          return;
        }
        const openAi = await binaryChat({ modelId: binaryModelId, reasoningEffort, messages, jsonMode, jsonSchema });
        const result = geminiResponseFromBinary(openAi, model);
        usage.recordCompleted(model.id, result.usageMetadata.candidatesTokenCount, result.usageMetadata.thoughtsTokenCount);
        sendJson(res, 200, result, cors);
        return;
      }
    } catch (err) {
      if (err.status === 429) {
        sendJson(res, 429, { error: { code: 429, message: err.message, status: 'RESOURCE_EXHAUSTED' } }, { ...cors, ...rateLimitHeaders(err) });
        return;
      }
      geminiError(res, cors, err);
    }
    return;
  }
  if (method === 'GET' && (pathname === '/v1beta/models' || pathname === '/gemini/v1beta/models')) {
    if (!apiOrAdmin(req, url)) { unauthorized(res, cors); return; }
    const live = await liveModelIds();
    const ids = live.ids.length ? live.ids : CATALOG.map((m) => m.id);
    sendJson(res, 200, {
      models: ids.map((id) => geminiModelObject(selectModel(id))),
    }, cors);
    return;
  }
  if ((method === 'GET' || method === 'POST') && pathname.match(/^\/(?:gemini\/)?v1beta\//)) {
    if (!apiOrAdmin(req, url)) { unauthorized(res, cors); return; }
    geminiError(res, cors, Object.assign(new Error('Not found.'), { status: 404 }));
    return;
  }

  // -- Identity check (no auth by design) -----------------------------------
  if (pathname === '/api/nid/health' && method === 'GET') {
    sendJson(res, 200, { ok: true }, cors);
    return;
  }
  if (pathname === '/api/brn/health' && method === 'GET') {
    sendJson(res, 200, { ok: true }, cors);
    return;
  }
  if ((pathname === '/api/nid/start' || pathname === '/api/brn/start') && method === 'POST') {
    if (!identityConfigured()) {
      sendJson(res, 500, { ok: false, error: 'identity check not configured (IDENTITY_SESSION_SECRET or APP_PASSWORD)', code: 'not_configured' }, cors);
      return;
    }
    try {
      const result = pathname.startsWith('/api/nid') ? await nidStart() : await brnStart();
      sendJson(res, 200, { ok: true, ...result }, cors);
    } catch (err) {
      sendJson(res, errorStatus(err), { ok: false, error: errorDetail(err), code: err.code || 'upstream_error' }, cors);
    }
    return;
  }
  if ((pathname === '/api/nid/guess' || pathname === '/api/brn/guess') && method === 'POST') {
    try {
      const body = await readJson();
      const result = pathname.startsWith('/api/nid')
        ? await nidGuess(body.session_id)
        : await brnGuess(body.session_id);
      sendJson(res, 200, { ok: true, ...result }, cors);
    } catch (err) {
      sendJson(res, errorStatus(err), { ok: false, error: errorDetail(err), code: err.code || 'bad_session' }, cors);
    }
    return;
  }
  if ((pathname === '/api/nid/validate' || pathname === '/api/brn/validate') && method === 'POST') {
    try {
      const body = await readJson();
      const result = pathname.startsWith('/api/nid')
        ? await nidValidate(body)
        : await brnValidate(body);
      sendJson(res, 200, { ok: true, ...result }, cors);
    } catch (err) {
      sendJson(res, errorStatus(err), { ok: false, error: errorDetail(err), code: err.code || 'bad_request' }, cors);
    }
    return;
  }
  // e-Passport NID check: {nid, dob} or {nid, day, month, year}. Optional
  // x-epassport-key gate (panel check key, else EPASSPORT_CHECK_KEY);
  // panel config + session state in MongoDB.
  if (pathname === '/api/nid/epassport' && method === 'POST') {
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    const { status, payload } = await epassportNidCheck(body, {
      checkKey: req.headers['x-epassport-key'],
    });
    sendJson(res, status, payload, cors);
    return;
  }

  // -- Static / SPA fallback -------------------------------------------------
  if (method === 'GET') {
    serveStatic(req, res, cors, pathname);
    return;
  }

  sendError(res, 404, 'Not found.', cors);
}

function geminiModelObject(model) {
  return {
    name: `models/${model.id}`,
    version: '1.0',
    displayName: model.displayName,
    description: model.description || '',
    inputTokenLimit: 1000000,
    outputTokenLimit: 65536,
    supportedGenerationMethods: ['generateContent', 'streamGenerateContent'],
  };
}

// ---------------------------------------------------------------------------
// Server boot
// ---------------------------------------------------------------------------
const server = http.createServer((req, res) => {
  route(req, res).catch((err) => {
    console.error('[server] unhandled error:', err);
    try {
      if (!res.headersSent) sendError(res, 500, 'Internal error.');
      else res.end();
    } catch { /* ignore */ }
  });
});

server.listen(PORT, () => {
  console.log(`[geminiweb] listening on :${PORT} (backend ${BACKEND_VERSION})`);
  // Start the Go backend in the background; the API stays up regardless.
  kickBackendStart();
});

function shutdown(signal) {
  console.log(`[geminiweb] ${signal} — shutting down`);
  server.close(() => {
    stopBackend();
    process.exit(0);
  });
  setTimeout(() => { stopBackend(); process.exit(0); }, 5000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
