// geminiweb HTTP server — routing for the Gateway API, the OpenAI /
// Claude / Gemini-native protocol endpoints, the NID/BRN identity check,
// the e-Passport NID check, the cookie admin, and the playground SPA.
// Pure node:http; the only runtime dependency is the MongoDB driver
// (e-Passport session state).
//
// Backend behavior is the original geminiweb/magpie one; geminiwebapi
// contributes only the React shell interface.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  BACKEND_VERSION,
  MAX_SINGLE_FILE_BYTES,
  MAX_TOTAL_BYTES,
  PORT,
} from './src/config.mjs';
import {
  adminPasswordMatches,
  adminPasswordSeparate,
  adminPasswordWarning,
  authenticate,
  authRequired,
  clearSessionCookieHeader,
  hasAdminSession,
  issueSessionToken,
  sessionCookieHeader,
  verifyAdminSessionToken,
} from './src/auth.mjs';
import { backendStatus, ensureBackend, listBackendModels, stopBackend } from './src/binary.mjs';
import {
  backendStateStatus,
  backupBackendState,
  scheduleBackendStateBackup,
  setBackendStatePoolCheck,
  startBackendStateWorker,
  stopBackendStateWorker,
} from './src/backend-state.mjs';
import { clearCookie, cookiePoolStatus, cookieStatus, ensureCookieInPool, flushCookieWrites, importCookie, initCookieStore, refreshCookie, syncCookieToBackend } from './src/cookies.mjs';
import {
  checkReserveOrThrow,
  extractClaudePrompt,
  extractGeminiPrompt,
  extractOpenAIPrompt,
  handleGenerate,
  handleGenerateStream,
  newId,
  parseGenerateInput,
  resolveClaudeThinkingMode,
  resolveGeminiThinkingMode,
  runStatelessGenerate,
  totalImageBytes,
} from './src/generate.mjs';
import { estimateTokens, usage } from './src/usage.mjs';
import { THINKING_MODES, buildPublicModels, normalizeThinkingMode, publicModel } from './src/models.mjs';
import {
  brnGuess, brnStart, brnValidate, identityConfigured, mobileNidCheck,
  nidGuess, nidStart, nidValidate,
} from './src/identity.mjs';
import {
  corsHeaders, errorDetail, errorStatus, parseJsonBody, readBody,
  relaySse, sendError, sendJson, sseHeaders, startSse,
} from './src/http.mjs';
import {
  epassportAdminReset,
  epassportAdminSave,
  epassportAdminStatus,
  epassportNidCheck,
  startEpassportTokenWorker,
  stopEpassportTokenWorker,
} from './src/epassport.mjs';
import {
  deviceActivate,
  deviceEvent,
  deviceHeartbeat,
  deviceStatus,
  deviceTouchSeen,
  deviceValidateToken,
  deviceValidateTokenForSocket,
  devicesAdminCreate,
  devicesAdminDelete,
  devicesAdminList,
  devicesAdminPatch,
  devicesAdminRegenerate,
  devicesAdminUnbind,
  setDeviceLiveHooks,
} from './src/devices.mjs';
import { createDeviceSocketHub } from './src/device-socket.mjs';
import { createAiSocketHub } from './src/ai-socket.mjs';

// Live Admin Devices socket: panel presence + instant control, with
// the 60 s HTTP heartbeat as fallback. Auth is the first socket
// message (device token / admin session token), never the URL.
const deviceSocketHub = createDeviceSocketHub({
  validateDeviceToken: (token) => deviceValidateTokenForSocket(token),
  validateAdminToken: (token) => verifyAdminSessionToken(token),
  onPresence: async (deviceId) => {
    const view = await deviceTouchSeen(deviceId);
    if (view) deviceSocketHub.broadcastAdmin({ type: 'device_updated', device: view });
  },
});
setDeviceLiveHooks({
  onChange: (evt) => deviceSocketHub.handleDeviceChange(evt),
  isOnline: (id, lastSeenAt) => deviceSocketHub.isOnline(id, lastSeenAt),
});

// AI generation socket: an addition beside HTTP generate/protocol
// APIs (all unchanged). Auth is the first socket message (API key /
// admin password / admin session, plus an active device token when
// the panel sends one), never the URL.
const aiSocketHub = createAiSocketHub({
  validateDeviceToken: (token) => deviceValidateToken(token),
  requireBackend: () => requireBackend(),
  getLiveModels: () => liveModelIds(),
});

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
// Pool reality for snapshot eligibility (local backend only, no Mongo).
setBackendStatePoolCheck(async () => (
  backendReady ? cookiePoolStatus() : { poolCount: null }
));

function kickBackendStart() {
  if (backendStartAttempt) return backendStartAttempt;
  backendStartAttempt = ensureBackend()
    .then(async () => {
      backendReady = true;
      // Cold-start: re-sync the MongoDB-held Google cookie into the
      // backend pool when the pool does not already hold it.
      try { await syncCookieToBackend(); } catch (err) {
        console.error('[cookies] stored-cookie sync failed:', err.message);
      }
      // First snapshot after a seed/restore, in the background: from
      // here the rotated pool state lives in MongoDB, not the volume.
      scheduleBackendStateBackup('seed-sync');
      return true;
    })
    .catch((err) => {
      console.error('[backend] failed to start:', err.message);
      backendReady = false;
      backendStartAttempt = null;
      return false;
    });
  return backendStartAttempt;
}

async function requireBackend() {
  if (backendReady) {
    // Self-heal after deploy: if boot sync raced or failed, one
    // (throttled, single-flight) sync attempt before generating.
    await ensureCookieInPool();
    return;
  }
  await kickBackendStart();
  if (!backendReady) {
    throw Object.assign(
      new Error('Backend is not ready yet — the gemini-web2api-go binary is still starting or failed to download. Check the admin page and retry in a few seconds.'),
      { status: 503, code: 'BACKEND_NOT_READY' },
    );
  }
}

// Cold-start storage load: cookie + usage state from MongoDB into memory
// (file fallback when MongoDB is not configured/unreachable). Kicked at
// boot; admin routes await it so status reflects the loaded backend.
let storageInitAttempt = null;
function kickStorageInit() {
  if (storageInitAttempt) return storageInitAttempt;
  storageInitAttempt = Promise.all([
    initCookieStore().catch((err) => console.error('[cookies] cold load failed:', err.message)),
    usage.init().catch((err) => console.error('[usage] cold load failed:', err.message)),
  ]).then(() => true);
  return storageInitAttempt;
}

// Live model ids from the binary, cached 60 s (?refresh=1 bypasses).
let liveCache = { ids: null, at: 0 };
async function liveModelIds(forceRefresh = false) {
  const now = Date.now();
  if (!forceRefresh && liveCache.ids && now - liveCache.at < 60_000) return liveCache;
  try {
    await requireBackend();
    const models = await listBackendModels();
    const ids = models.map((m) => m.id).filter((id) => typeof id === 'string');
    liveCache = { ids, at: now };
    return liveCache;
  } catch {
    liveCache = { ids: [], at: now };
    return liveCache;
  }
}

// ---------------------------------------------------------------------------
// Auth helpers (original single 401 body)
// ---------------------------------------------------------------------------
const UNAUTHORIZED_401 = 'Invalid APP_PASSWORD.';

function isAuthenticated(req, url) {
  return authenticate(req, url).authenticated;
}

function isAdminAuthenticated(req, url) {
  // Admin routes need an admin session / ADMIN_PASSWORD. The API key
  // (APP_PASSWORD, held by panel users) is authenticated but not admin
  // once ADMIN_PASSWORD is set separately.
  return authenticate(req, url).admin;
}

function adminUnauthorized(res, cors) {
  sendJson(res, 401, {
    detail: adminPasswordSeparate ? 'Invalid ADMIN_PASSWORD.' : UNAUTHORIZED_401,
  }, cors);
}

function apiUnauthorized(res, cors) {
  sendJson(res, 401, { detail: UNAUTHORIZED_401 }, cors);
}

function validationError(res, cors, loc, msg) {
  const field = loc[loc.length - 1];
  sendJson(res, 400, {
    detail: field && field !== 'body' ? `${field}: ${msg}` : msg,
  }, cors);
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// /api/models payload (geminiwebapi list_api_models), shared by the
// OpenAI / Claude / Gemini model lists.
async function apiModelsPayload(forceRefresh = false) {
  const live = await liveModelIds(forceRefresh);
  const models = buildPublicModels(live.ids);
  const modelIds = models.map((m) => m.id).filter(Boolean);
  const snap = usage.snapshot(modelIds);
  const enriched = models.map((m) => publicModel(m, snap.models[m.id] || undefined));
  const status = cookieStatus();
  return {
    models: enriched,
    liveDiscovered: live.ids.length > 0,
    accountSlot: String(status.authUser || ''),
    defaultModel: enriched[0]?.id || 'gemini-2.5-flash',
    thinkingModes: THINKING_MODES,
    usage: snap,
  };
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
  const file = pathname === '/' || pathname.startsWith('/admin') ? 'index.html' : pathname.slice(1);
  if (file.includes('..')) { sendError(res, 400, 'Bad path.', {}, cors); return; }
  const full = path.join(dir, file);
  if (!full.startsWith(dir + path.sep) && full !== dir) {
    sendError(res, 400, 'Bad path.', {}, cors);
    return;
  }
  fs.readFile(full, (err, data) => {
    if (err) {
      // SPA fallback: unknown UI paths serve index.html (API paths are
      // routed before this and never reach here).
      fs.readFile(path.join(dir, 'index.html'), (err2, indexData) => {
        if (err2) { sendError(res, 404, 'Not Found', {}, cors); return; }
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
  const query = Object.fromEntries(url.searchParams);

  // Device-token guard: when the bookmarklet panel sends x-device-token
  // on a generate route it must be a currently valid device token
  // (invalid/off/expired/replaced -> 403).
  //
  // Identity routes are stricter: only an Admin login session (website)
  // or a valid active panel device token may use them. The API key,
  // either password sent directly, and activation keys alone get 401.
  const deviceToken = req.headers['x-device-token'];
  const identityPath = /^\/api\/(?:nid|brn)(?:\/|$)/.test(pathname);
  const guardedPath = method === 'POST' && (
    pathname === '/api/generate' || pathname === '/api/generate/fast'
    || pathname === '/v1/chat/completions'
    || pathname === '/v1/messages' || pathname === '/v1/messages/count_tokens'
    || /^\/(?:gemini\/)?v1beta\/models\/.+/.test(pathname)
  );
  if (identityPath) {
    if (!hasAdminSession(req)) {
      if (!deviceToken) {
        sendJson(res, 401, {
          ok: false,
          error: 'Identity check requires Admin login or an active panel device.',
          code: 'unauthorized',
          detail: 'Identity check requires Admin login or an active panel device.',
        }, cors);
        return;
      }
      const check = await deviceValidateToken(deviceToken);
      if (!check.ok) {
        const status = check.payload.code === 'store_unavailable' ? 503 : 403;
        sendJson(res, status, check.payload, cors);
        return;
      }
    }
  } else if (guardedPath && deviceToken) {
    const check = await deviceValidateToken(deviceToken);
    if (!check.ok) {
      const status = check.payload.code === 'store_unavailable' ? 503 : 403;
      sendJson(res, status, check.payload, cors);
      return;
    }
  }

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
    const authenticated = isAdminAuthenticated(req, url);
    const statusFields = { authRequired, authenticated, adminPasswordSeparate, adminPasswordWarning };
    if (authenticated && authRequired) {
      // Sliding session: reissue so active use never hits expiry.
      const token = issueSessionToken();
      sendJson(res, 200, { ...statusFields, adminToken: token }, {
        ...cors,
        'Set-Cookie': sessionCookieHeader(token, req),
      });
      return;
    }
    sendJson(res, 200, statusFields, cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/login') {
    let body;
    try {
      body = await readJson();
    } catch {
      validationError(res, cors, ['body'], 'Invalid JSON', 'json_invalid');
      return;
    }
    if (!isPlainObject(body) || typeof body.password !== 'string') {
      validationError(res, cors, ['body', 'password'], 'Field required');
      return;
    }
    if (!authRequired) {
      sendJson(res, 200, { ok: true }, cors);
      return;
    }
    if (!adminPasswordMatches(body.password)) {
      sendJson(res, 401, {
        detail: adminPasswordSeparate ? 'Invalid ADMIN_PASSWORD.' : 'Invalid APP_PASSWORD.',
      }, cors);
      return;
    }
    const token = issueSessionToken();
    sendJson(res, 200, { ok: true, adminToken: token }, {
      ...cors,
      'Set-Cookie': sessionCookieHeader(token, req),
    });
    return;
  }
  if (method === 'POST' && pathname === '/api/logout') {
    sendJson(res, 200, { ok: true }, { ...cors, 'Set-Cookie': clearSessionCookieHeader(req) });
    return;
  }

  // -- Usage ---------------------------------------------------------------
  if (method === 'GET' && pathname === '/api/usage') {
    sendJson(res, 200, usage.snapshot(), cors);
    return;
  }
  if (method === 'GET' && pathname === '/api/admin/usage') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    sendJson(res, 200, usage.snapshot(), cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/usage/config') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      sendError(res, errorStatus(err), errorDetail(err), {}, cors);
      return;
    }
    if (!isPlainObject(body)) {
      sendError(res, 400, 'Expected JSON object for usage configuration.', {}, cors);
      return;
    }
    try {
      sendJson(res, 200, await usage.updateConfig(body), cors);
    } catch (err) {
      sendError(res, errorStatus(err), errorDetail(err), {}, cors);
    }
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/usage/reset') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    try {
      sendJson(res, 200, await usage.reset(), cors);
    } catch (err) {
      sendError(res, errorStatus(err), errorDetail(err), {}, cors);
    }
    return;
  }

  // -- Models --------------------------------------------------------------
  if (method === 'GET' && pathname === '/api/models') {
    const refresh = ['1', 'true', 'yes'].includes(String(query.refresh || '').toLowerCase());
    sendJson(res, 200, await apiModelsPayload(refresh), {
      ...cors,
      'Cache-Control': 'no-store',
    });
    return;
  }
  if (method === 'GET' && pathname === '/v1/models') {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    const payload = await apiModelsPayload();
    const now = Math.floor(Date.now() / 1000);
    sendJson(res, 200, {
      object: 'list',
      data: payload.models.map((m) => ({
        id: m.id, object: 'model', created: now, owned_by: 'google-gemini-web',
      })),
    }, cors);
    return;
  }
  if (method === 'GET' && pathname === '/claude/v1/models') {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    const payload = await apiModelsPayload();
    const createdAt = new Date().toISOString().slice(0, 19) + 'Z';
    sendJson(res, 200, {
      data: payload.models.map((m) => ({
        id: m.id, display_name: m.displayName, created_at: createdAt, type: 'model',
      })),
      has_more: false,
      first_id: payload.models[0]?.id || 'gemini-2.5-flash',
      last_id: payload.models[payload.models.length - 1]?.id || 'gemini-2.5-flash',
    }, cors);
    return;
  }

  // -- Cookie admin ---------------------------------------------------------
  if (method === 'GET' && pathname === '/api/admin/cookies') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    await kickStorageInit();
    // Self-heal + pool reality: if the stored cookie is not in the binary
    // pool (fresh volume/redeploy), sync it now; status reports the pool,
    // not just the stored record.
    // Backend still starting (binary download after deploy): pool state
    // is unknown, not empty — never tell the user to re-paste for this.
    let pool = { poolConfigured: null, poolCount: null, poolCookieId: null, poolSyncPending: true };
    if (backendReady) {
      try { await syncCookieToBackend(); } catch { /* status shows pool reality */ }
      pool = await cookiePoolStatus();
    }
    sendJson(res, 200, cookieStatus({ ...pool, backendState: backendStateStatus() }), cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/cookies') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    let body;
    try {
      body = await readJson();
    } catch {
      validationError(res, cors, ['body'], 'Invalid JSON', 'json_invalid');
      return;
    }
    if (!isPlainObject(body)) {
      validationError(res, cors, ['body'], 'Input should be a valid dictionary', 'dict_type');
      return;
    }
    for (const field of ['mode', 'cookie_header', 'secure_1psid', 'secure_1psidts', 'auth_user']) {
      if (body[field] !== undefined && body[field] !== null && typeof body[field] !== 'string') {
        validationError(res, cors, ['body', field], 'Input should be a valid string', 'string_type');
        return;
      }
    }
    try {
      await requireBackend();
      const result = await importCookie(body);
      liveCache = { ids: null, at: 0 };
      // Paste is the moment a fresh pool exists: snapshot it to MongoDB
      // before answering (best-effort; status reports the outcome), so
      // an immediate redeploy restores it without a volume.
      await backupBackendState({ reason: 'paste', poolNonEmpty: true });
      sendJson(res, 200, { ...result, backendState: backendStateStatus() }, cors);
    } catch (err) {
      const extra = err.code === 'GOOGLE_COOKIES_INVALID' ? { code: err.code } : {};
      sendError(res, errorStatus(err), errorDetail(err), extra, cors);
    }
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/cookies/refresh') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    try {
      await requireBackend();
      const result = await refreshCookie();
      await backupBackendState({ reason: 'cookie-check' });
      sendJson(res, 200, { ...result, backendState: backendStateStatus() }, cors);
    } catch (err) {
      const extra = err.code === 'GOOGLE_COOKIES_INVALID' ? { code: err.code } : {};
      sendError(res, errorStatus(err), errorDetail(err), extra, cors);
    }
    return;
  }
  if (method === 'DELETE' && pathname === '/api/admin/cookies') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    try {
      const result = await clearCookie();
      liveCache = { ids: null, at: 0 };
      // Explicit clear must not resurrect from the snapshot on redeploy.
      await backupBackendState({ reason: 'clear', allowEmptyPool: true });
      sendJson(res, 200, { ...result, backendState: backendStateStatus() }, cors);
    } catch (err) {
      sendError(res, errorStatus(err), errorDetail(err), {}, cors);
    }
    return;
  }

  // -- e-Passport NID admin --------------------------------------------------
  if (method === 'GET' && pathname === '/api/admin/epassport') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const { status, payload } = await epassportAdminStatus();
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/admin/epassport') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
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
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const { status, payload } = await epassportAdminReset();
    sendJson(res, status, payload, cors);
    return;
  }
  // Extra route (not in geminiwebapi): backend diagnostics for the admin UI.
  if (method === 'GET' && pathname === '/api/backend/status') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const backend = await backendStatus();
    sendJson(res, 200, { ...backend, version: backend.version || BACKEND_VERSION, ready: backendReady, backendState: backendStateStatus() }, cors);
    return;
  }

  // -- Activation-key devices (bookmarklet panel) ----------------------------
  // Panel-facing: activate with the key, then x-device-token. Admin-facing:
  // existing admin auth. Keys/tokens are never logged.
  if (method === 'POST' && pathname === '/api/device/activate') {
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()
      || req.socket?.remoteAddress || 'unknown';
    const { status, payload } = await deviceActivate(body, { ip });
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'GET' && pathname === '/api/device/status') {
    // Optional bhata identity + sidebar counts ride the query string (or
    // x-bhata-user-* headers) on this GET; activate/event carry them in
    // the JSON body instead.
    const decode = (value) => {
      if (!value) return undefined;
      try { return decodeURIComponent(String(value)); } catch { return String(value); }
    };
    const bhataUser = {
      id: query.bhataUserId || req.headers['x-bhata-user-id'],
      username: decode(query.bhataUsername || req.headers['x-bhata-username']),
      name: decode(query.bhataUserName || query.bhataFullName
        || req.headers['x-bhata-user-name']),
      role: decode(query.bhataUserRole || req.headers['x-bhata-user-role']),
      mobile: query.bhataUserMobile,
      email: decode(query.bhataEmail),
      area: decode(query.bhataArea),
      union: decode(query.bhataUnion),
      upazila: decode(query.bhataUpazila),
      district: decode(query.bhataDistrict),
    };
    const sidebarCounts = {};
    for (const field of ['draftNew', 'draftTransferred', 'submittedNew',
      'submittedTransferred', 'unlisted']) {
      const raw = query[field] ?? query[`sidebar${field[0].toUpperCase()}${field.slice(1)}`];
      sidebarCounts[field] = raw === undefined || raw === '' ? null : Number(raw);
    }
    const { status, payload } = await deviceStatus(deviceToken, { bhataUser, sidebarCounts });
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/device/heartbeat') {
    let body = {};
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    const { status, payload } = await deviceHeartbeat(deviceToken, body);
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'POST' && pathname === '/api/device/event') {
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    const { status, payload } = await deviceEvent(deviceToken, body);
    sendJson(res, status, payload, cors);
    return;
  }
  if (pathname === '/api/admin/devices' && (method === 'GET' || method === 'POST')) {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    if (method === 'GET') {
      const { status, payload } = await devicesAdminList();
      sendJson(res, status, payload, cors);
      return;
    }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    const { status, payload } = await devicesAdminCreate(body);
    sendJson(res, status, payload, cors);
    return;
  }
  const adminDeviceMatch = pathname.match(/^\/api\/admin\/devices\/([^/]+)(?:\/(regenerate|unbind))?$/);
  if (adminDeviceMatch
    && ((method === 'PATCH' || method === 'DELETE') && !adminDeviceMatch[2]
      || method === 'POST' && adminDeviceMatch[2])) {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const id = decodeURIComponent(adminDeviceMatch[1]);
    if (method === 'DELETE') {
      const { status, payload } = await devicesAdminDelete(id);
      sendJson(res, status, payload, cors);
      return;
    }
    if (method === 'POST') {
      const action = adminDeviceMatch[2] === 'regenerate'
        ? devicesAdminRegenerate : devicesAdminUnbind;
      const { status, payload } = await action(id);
      sendJson(res, status, payload, cors);
      return;
    }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    const { status, payload } = await devicesAdminPatch(id, body);
    sendJson(res, status, payload, cors);
    return;
  }

  // -- Gateway generate -----------------------------------------------------
  if (method === 'POST' && (pathname === '/api/generate' || pathname === '/api/generate/fast')) {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    const fast = pathname.endsWith('/fast');
    // Client disconnect must cancel the backend generation: otherwise
    // the orphan keeps holding a backend slot for minutes, the queue
    // backs up behind it, and every retry also dies as "Failed to fetch".
    const clientCtrl = new AbortController();
    res.on('close', () => { if (!res.writableEnded) clientCtrl.abort(); });
    let sseStarted = false;
    try {
      await requireBackend();
      const rawBody = await readBody(req);
      const parsed = await parseGenerateInput(
        req, req.headers['content-type'] || '', rawBody, { query, headers: req.headers }, fast,
      );
      if (parsed.stream) {
        // Open the stream NOW, before model lookup / backend queue /
        // upstream thinking: the client used to see nothing until the
        // backend sent headers, which felt like late streaming.
        startSse(res, cors);
        sseStarted = true;
      }
      const live = await liveModelIds();
      if (parsed.stream) {
        const stream = await handleGenerateStream(parsed, { fast, liveModels: live.ids, signal: clientCtrl.signal });
        scheduleBackendStateBackup('generate');
        await relaySse(stream.response, req, res, { ...cors, ...stream.headers }, (text, thoughts) => {
          usage.recordCompleted(
            stream.activeModel, stream.promptTokens,
            estimateTokens(text), estimateTokens(thoughts),
          );
        }, { alreadyStarted: true });
        return;
      }
      const { payload, headers } = await handleGenerate(parsed, { fast, liveModels: live.ids, signal: clientCtrl.signal });
      sendJson(res, 200, payload, { ...cors, ...headers });
    } catch (err) {
      if (res.destroyed || res.writableEnded) return;
      if (sseStarted) {
        // Headers already sent: deliver the error as an SSE event.
        res.write(`data: ${JSON.stringify({ error: { message: errorDetail(err), code: err.code || 'GENERATION_ERROR' } })}\n\n`);
        res.write('data: [DONE]\n\n');
        res.end();
        return;
      }
      if (err.status === 429) {
        sendJson(res, 429, {
          detail: err.message,
          code: 'RATE_LIMIT_EXCEEDED',
          scope: err.scope,
          retry_after: err.retryAfter,
        }, { ...cors, ...(err.headers || {}) });
        return;
      }
      sendError(res, errorStatus(err), errorDetail(err), {}, cors);
    }
    return;
  }

  // -- OpenAI protocol ------------------------------------------------------
  if (method === 'POST' && pathname === '/v1/chat/completions') {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    let body;
    try {
      body = await readJson();
    } catch {
      validationError(res, cors, ['body'], 'Invalid JSON', 'json_invalid');
      return;
    }
    if (!isPlainObject(body) || !Array.isArray(body.messages)) {
      validationError(res, cors, ['body', 'messages'], 'Field required');
      return;
    }
    try {
      await requireBackend();
      if (!body.messages.length) {
        sendError(res, 400, "Field 'messages' cannot be empty.", {}, cors);
        return;
      }
      const reqModel = typeof body.model === 'string' && body.model ? body.model : 'gemini-2.5-flash';
      const { prompt, images } = await extractOpenAIPrompt(body);
      if (!prompt) {
        sendError(res, 400, 'Messages contain no text prompt.', {}, cors);
        return;
      }
      if (totalImageBytes(images) > MAX_TOTAL_BYTES) {
        sendError(res, 413, 'Total image payload exceeds 20 MB limit.', {}, cors);
        return;
      }
      const respFmt = isPlainObject(body.response_format) ? body.response_format : {};
      const useJson = ['json_object', 'json_schema'].includes(respFmt.type);
      const jsonSchema = useJson && isPlainObject(respFmt.json_schema)
        ? (respFmt.json_schema.schema ?? null) : null;
      const rawEffort = body.thinking_mode || body.reasoning_effort || null;
      const resolvedMode = normalizeThinkingMode(
        rawEffort, reqModel.toLowerCase().includes('thinking'),
      );
      const promptTokens = estimateTokens(prompt);
      try {
        checkReserveOrThrow(reqModel, promptTokens);
      } catch (err) {
        sendJson(res, 429, {
          error: { message: err.message, type: 'rate_limit_exceeded', code: 'rate_limit_exceeded' },
        }, { ...cors, ...(err.headers || {}) });
        return;
      }
      const live = await liveModelIds();
      const gen = await runStatelessGenerate({
        prompt,
        images,
        requestedModel: reqModel,
        thinkingMode: resolvedMode,
        jsonMode: useJson,
        jsonSchema,
        liveModels: live.ids,
      });
      const completionId = newId('chatcmpl-');
      const created = Math.floor(Date.now() / 1000);
      const reasoningTokens = gen.thoughts ? estimateTokens(gen.thoughts) : 0;
      const rawCompletionTokens = estimateTokens(gen.text);
      const completionTokens = rawCompletionTokens + reasoningTokens;
      const headers = usage.recordCompleted(
        gen.model, promptTokens, rawCompletionTokens, reasoningTokens,
      );
      if (body.stream) {
        const delta = { role: 'assistant', content: gen.text };
        if (gen.thoughts) delta.reasoning_content = gen.thoughts;
        const c1 = {
          id: completionId, object: 'chat.completion.chunk', created, model: gen.model,
          choices: [{ index: 0, delta, finish_reason: null }],
        };
        const c2 = {
          id: completionId, object: 'chat.completion.chunk', created, model: gen.model,
          choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
          usage: {
            prompt_tokens: promptTokens,
            completion_tokens: completionTokens,
            total_tokens: promptTokens + completionTokens,
          },
        };
        res.writeHead(200, { ...sseHeaders(), ...cors, ...headers });
        res.end(`data: ${JSON.stringify(c1)}\n\ndata: ${JSON.stringify(c2)}\n\ndata: [DONE]\n\n`);
        return;
      }
      const message = { role: 'assistant', content: gen.text };
      if (gen.thoughts) message.reasoning_content = gen.thoughts;
      sendJson(res, 200, {
        id: completionId,
        object: 'chat.completion',
        created,
        model: gen.model,
        choices: [{ index: 0, message, finish_reason: 'stop' }],
        usage: {
          prompt_tokens: promptTokens,
          completion_tokens: completionTokens,
          total_tokens: promptTokens + completionTokens,
        },
      }, { ...cors, ...headers });
    } catch (err) {
      const status = errorStatus(err);
      sendJson(res, status, {
        error: {
          message: errorDetail(err),
          type: status === 429 ? 'rate_limit_error' : 'invalid_request_error',
          param: null,
          code: err.code || null,
        },
      }, cors);
    }
    return;
  }

  // -- Claude protocol ------------------------------------------------------
  if (method === 'POST' && pathname === '/v1/messages/count_tokens') {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      sendError(res, 400, 'Invalid JSON body.', {}, cors);
      return;
    }
    const { prompt } = await extractClaudePrompt(isPlainObject(body) ? body : {}, { withImages: false });
    sendJson(res, 200, { input_tokens: estimateTokens(prompt) }, cors);
    return;
  }
  if (method === 'POST' && pathname === '/v1/messages') {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      sendError(res, 400, 'Invalid JSON body.', {}, cors);
      return;
    }
    const claudeError = (status, type, message, headers = {}) => {
      sendJson(res, status, { type: 'error', error: { type, message } }, { ...cors, ...headers });
    };
    if (!isPlainObject(body) || !Array.isArray(body.messages) || !body.messages.length) {
      claudeError(400, 'invalid_request_error', "Field 'messages' must be a non-empty array.");
      return;
    }
    try {
      await requireBackend();
      const { prompt, images } = await extractClaudePrompt(body);
      if (!prompt) {
        claudeError(400, 'invalid_request_error', 'Messages contain no text prompt.');
        return;
      }
      if (totalImageBytes(images) > MAX_TOTAL_BYTES) {
        claudeError(413, 'invalid_request_error', 'Total image payload exceeds 20 MB limit.');
        return;
      }
      const reqModel = String(body.model || 'gemini-2.5-flash').trim() || 'gemini-2.5-flash';
      const resolvedMode = resolveClaudeThinkingMode(body, reqModel);
      const inTok = estimateTokens(prompt);
      try {
        checkReserveOrThrow(reqModel, inTok);
      } catch (err) {
        claudeError(429, 'rate_limit_error', err.message, err.headers || {});
        return;
      }
      const live = await liveModelIds();
      const gen = await runStatelessGenerate({
        prompt,
        images,
        requestedModel: reqModel,
        thinkingMode: resolvedMode,
        liveModels: live.ids,
      });
      const msgId = newId('msg_');
      const rawOutTok = estimateTokens(gen.text);
      const thoughtTok = gen.thoughts ? estimateTokens(gen.thoughts) : 0;
      const outTok = rawOutTok + thoughtTok;
      const headers = usage.recordCompleted(gen.model, inTok, rawOutTok, thoughtTok);
      if (body.stream) {
        const fmt = (evt, data) => `event: ${evt}\ndata: ${JSON.stringify(data)}\n\n`;
        let out = fmt('message_start', {
          type: 'message_start',
          message: {
            id: msgId, type: 'message', role: 'assistant', model: gen.model,
            content: [], stop_reason: null, stop_sequence: null,
            usage: { input_tokens: inTok, output_tokens: 0 },
          },
        });
        let blockIdx = 0;
        if (gen.thoughts) {
          out += fmt('content_block_start', { type: 'content_block_start', index: blockIdx, content_block: { type: 'thinking', thinking: '' } });
          out += fmt('content_block_delta', { type: 'content_block_delta', index: blockIdx, delta: { type: 'thinking_delta', thinking: gen.thoughts } });
          out += fmt('content_block_stop', { type: 'content_block_stop', index: blockIdx });
          blockIdx += 1;
        }
        out += fmt('content_block_start', { type: 'content_block_start', index: blockIdx, content_block: { type: 'text', text: '' } });
        out += fmt('content_block_delta', { type: 'content_block_delta', index: blockIdx, delta: { type: 'text_delta', text: gen.text } });
        out += fmt('content_block_stop', { type: 'content_block_stop', index: blockIdx });
        out += fmt('message_delta', { type: 'message_delta', delta: { stop_reason: 'end_turn', stop_sequence: null }, usage: { output_tokens: outTok } });
        out += fmt('message_stop', { type: 'message_stop' });
        res.writeHead(200, { ...sseHeaders(), ...cors, ...headers });
        res.end(out);
        return;
      }
      const content = [];
      if (gen.thoughts) content.push({ type: 'thinking', thinking: gen.thoughts });
      content.push({ type: 'text', text: gen.text });
      sendJson(res, 200, {
        id: msgId,
        type: 'message',
        role: 'assistant',
        model: gen.model,
        content,
        stop_reason: 'end_turn',
        stop_sequence: null,
        usage: { input_tokens: inTok, output_tokens: outTok },
      }, { ...cors, ...headers });
    } catch (err) {
      claudeError(errorStatus(err), errorStatus(err) >= 500 ? 'api_error' : 'invalid_request_error', errorDetail(err));
    }
    return;
  }

  // -- Gemini-native protocol ----------------------------------------------
  if (method === 'GET' && (pathname === '/v1beta/models' || pathname === '/gemini/v1beta/models')) {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    const payload = await apiModelsPayload();
    sendJson(res, 200, { models: payload.models.map(geminiModelObject) }, cors);
    return;
  }
  const geminiGetMatch = pathname.match(/^\/(?:gemini\/)?v1beta\/models\/(.+)$/);
  if (method === 'GET' && geminiGetMatch) {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    const rawId = decodeURIComponent(geminiGetMatch[1]).trim().replace(/^models\//, '');
    const payload = await apiModelsPayload();
    const match = payload.models.find((m) => m.id === rawId);
    if (!match) {
      sendError(res, 404, `Model models/${rawId} not found.`, {}, cors);
      return;
    }
    sendJson(res, 200, geminiModelObject(match), cors);
    return;
  }
  const geminiPostMatch = pathname.match(/^\/(?:gemini\/)?v1beta\/models\/(.+)$/);
  if (method === 'POST' && geminiPostMatch) {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
    const modelAction = decodeURIComponent(geminiPostMatch[1]);
    if (!modelAction.includes(':')) {
      sendError(res, 400,
        'Invalid Gemini endpoint. Use /v1beta/models/{model}:generateContent or :streamGenerateContent.',
        {}, cors);
      return;
    }
    const colon = modelAction.lastIndexOf(':');
    const reqModel = modelAction.slice(0, colon).trim() || 'gemini-2.5-flash';
    const action = modelAction.slice(colon + 1).trim();
    if (!['generateContent', 'streamGenerateContent'].includes(action)) {
      sendError(res, 404, `Unsupported action :${action}.`, {}, cors);
      return;
    }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      sendError(res, 400, 'Invalid JSON body.', {}, cors);
      return;
    }
    const contents = isPlainObject(body) && Array.isArray(body.contents) ? body.contents : [];
    if (!contents.length) {
      sendError(res, 400, "Field 'contents' must be a non-empty array.", {}, cors);
      return;
    }
    try {
      await requireBackend();
      const { prompt, images } = await extractGeminiPrompt(body);
      if (!prompt) {
        sendError(res, 400, 'Contents contain no text prompt.', {}, cors);
        return;
      }
      if (totalImageBytes(images) > MAX_TOTAL_BYTES) {
        sendError(res, 413, 'Total image payload exceeds 20 MB limit.', {}, cors);
        return;
      }
      const genCfg = isPlainObject(body.generationConfig) ? body.generationConfig : {};
      const respMime = String(genCfg.responseMimeType || genCfg.response_mime_type || '').toLowerCase();
      const useJson = respMime === 'application/json';
      const jsonSchema = genCfg.responseSchema || genCfg.response_schema || null;
      const resolvedMode = resolveGeminiThinkingMode(genCfg, reqModel);
      const inTok = estimateTokens(prompt);
      try {
        checkReserveOrThrow(reqModel, inTok);
      } catch (err) {
        sendJson(res, 429, {
          error: { code: 429, message: err.message, status: 'RESOURCE_EXHAUSTED' },
        }, { ...cors, ...(err.headers || {}) });
        return;
      }
      const live = await liveModelIds();
      const gen = await runStatelessGenerate({
        prompt,
        images,
        requestedModel: reqModel,
        thinkingMode: resolvedMode,
        jsonMode: useJson,
        jsonSchema,
        liveModels: live.ids,
      });
      const thoughtTok = gen.thoughts ? estimateTokens(gen.thoughts) : 0;
      const outTok = estimateTokens(gen.text);
      const headers = usage.recordCompleted(gen.model, inTok, outTok, thoughtTok);
      const parts = [];
      if (gen.thoughts) parts.push({ text: gen.thoughts, thought: true });
      parts.push({ text: gen.text });
      const usageMeta = {
        promptTokenCount: inTok,
        candidatesTokenCount: outTok,
        totalTokenCount: inTok + outTok + thoughtTok,
      };
      if (thoughtTok) usageMeta.thoughtsTokenCount = thoughtTok;
      const payload = {
        candidates: [{
          content: { role: 'model', parts },
          finishReason: 'STOP',
          index: 0,
        }],
        usageMetadata: usageMeta,
        modelVersion: gen.model,
      };
      if (action === 'streamGenerateContent') {
        res.writeHead(200, { ...sseHeaders(), ...cors, ...headers });
        res.end(`data: ${JSON.stringify(payload)}\n\n`);
        return;
      }
      sendJson(res, 200, payload, { ...cors, ...headers });
    } catch (err) {
      const status = errorStatus(err);
      sendJson(res, status, {
        error: {
          code: status,
          message: errorDetail(err),
          status: status === 404 ? 'NOT_FOUND' : status === 429 ? 'RESOURCE_EXHAUSTED' : 'INTERNAL',
        },
      }, cors);
    }
    return;
  }

  // -- Identity check (Admin session or panel device token only) ------------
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
      sendJson(res, 500, {
        ok: false,
        error: 'identity check not configured (IDENTITY_SESSION_SECRET or APP_PASSWORD)',
        code: 'not_configured',
      }, cors);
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
  if ((pathname === '/api/nid/guess' || pathname === '/api/brn/guess' ||
       pathname === '/api/nid/validate' || pathname === '/api/brn/validate') && method === 'POST') {
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    if (!isPlainObject(body)) {
      sendJson(res, 400, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    if (!body.session_id) {
      sendJson(res, 400, { ok: false, error: 'session expired', code: 'bad_session' }, cors);
      return;
    }
    try {
      let result;
      if (pathname === '/api/nid/guess') result = await nidGuess(body.session_id);
      else if (pathname === '/api/brn/guess') result = await brnGuess(body.session_id);
      else if (pathname === '/api/nid/validate') result = await nidValidate(body);
      else result = await brnValidate(body);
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

  // Income Tax mobile-vs-NID check: {nid, dob, mobile}. Same identity
  // guard as above (Admin session or panel device token only, since
  // the path sits under /api/nid/).
  if (pathname === '/api/nid/mobile' && method === 'POST') {
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    if (!isPlainObject(body)) {
      sendJson(res, 400, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    try {
      const result = await mobileNidCheck(body);
      sendJson(res, 200, { ok: true, ...result }, cors);
    } catch (err) {
      sendJson(res, errorStatus(err), { ok: false, error: errorDetail(err), code: err.code || 'upstream_error' }, cors);
    }
    return;
  }

  // -- Fallback: API paths 404/405 like FastAPI, UI paths serve the SPA -----
  const apiPath = pathname.startsWith('/api/') || pathname.startsWith('/v1/') ||
    pathname.startsWith('/v1beta/') || pathname.startsWith('/claude/') ||
    pathname.startsWith('/gemini/');
  if (apiPath) {
    // Known path with the wrong method -> 405, else 404 (FastAPI shapes).
    const knownPaths = new Set([
      '/api/health', '/api/auth/status', '/api/login', '/api/logout',
      '/api/usage', '/api/admin/usage', '/api/admin/usage/config',
      '/api/admin/usage/reset', '/api/models', '/v1/models',
      '/claude/v1/models', '/api/admin/cookies', '/api/admin/cookies/refresh',
      '/api/admin/epassport', '/api/admin/epassport/reset',
      '/api/generate', '/api/generate/fast', '/v1/chat/completions',
      '/v1/messages', '/v1/messages/count_tokens', '/v1beta/models',
      '/gemini/v1beta/models', '/api/nid/health', '/api/brn/health',
      '/api/nid/start', '/api/brn/start', '/api/nid/guess', '/api/brn/guess',
      '/api/nid/validate', '/api/brn/validate', '/api/nid/epassport', '/api/nid/mobile',
      '/api/device/activate', '/api/device/status', '/api/device/event',
      '/api/device/heartbeat', '/api/device/socket', '/api/ai/socket',
      '/api/admin/devices',
    ]);
    if (knownPaths.has(pathname)
      || /^\/api\/admin\/devices\/[^/]+(?:\/(?:regenerate|unbind))?$/.test(pathname)
      || /^\/(?:gemini\/)?v1beta\/models\//.test(pathname)) {
      sendError(res, 405, 'Method Not Allowed', {}, cors);
    } else {
      sendError(res, 404, 'Not Found', {}, cors);
    }
    return;
  }
  if (method === 'GET') {
    serveStatic(req, res, cors, pathname);
    return;
  }
  sendError(res, 404, 'Not Found', {}, cors);
}

// ---------------------------------------------------------------------------
// Server boot
// ---------------------------------------------------------------------------
const server = http.createServer((req, res) => {
  route(req, res).catch((err) => {
    console.error('[server] unhandled error:', err);
    try {
      if (!res.headersSent) sendError(res, 500, 'Internal Server Error');
      else res.end();
    } catch { /* ignore */ }
  });
});

// Node's default requestTimeout (300 s) destroys the socket of any
// generation still running at 5 minutes — the browser only saw
// "Failed to fetch". Non-stream generations now carry their own
// 240 s deadline and answer 504; streams with data flowing may run
// to Railway's 15-minute ceiling.
server.requestTimeout = 900_000;
server.on('upgrade', (req, socket, head) => {
  let pathname = '';
  try { pathname = new URL(req.url, 'http://localhost').pathname; } catch { /* ignore */ }
  if (pathname === '/api/device/socket') {
    deviceSocketHub.handleUpgrade(req, socket, head);
  } else if (pathname === '/api/ai/socket') {
    aiSocketHub.handleUpgrade(req, socket, head);
  } else {
    try { socket.destroy(); } catch { /* ignore */ }
  }
});
server.listen(PORT, () => {
  console.log(`[geminiweb] listening on :${PORT} (backend ${BACKEND_VERSION})`);
  // Cold-load cookie + usage state from MongoDB into memory, and start
  // the Go backend in the background; the API stays up regardless.
  kickStorageInit();
  kickBackendStart();
  // Upload backend DB rotations to MongoDB in the background (60 s);
  // normal requests never hit MongoDB for cookie state.
  startBackendStateWorker();
  // Keep the e-Passport portal session alive in-process (refresh before
  // access-token expiry, on the check queue); no separate cron service.
  startEpassportTokenWorker();
});

function shutdown(signal) {
  console.log(`[geminiweb] ${signal} — shutting down`);
  deviceSocketHub.closeAll();
  aiSocketHub.closeAll();
  stopEpassportTokenWorker();
  stopBackendStateWorker();
  // Best-effort final snapshot while the backend (pool check + WAL) is
  // still up; bounded so shutdown never hangs on MongoDB.
  const finalSnapshot = backupBackendState({ reason: 'shutdown' }).catch(() => {});
  server.close(async () => {
    try {
      await Promise.race([
        Promise.all([usage.flushPersist(), flushCookieWrites(), finalSnapshot]),
        new Promise((r) => setTimeout(r, 4000)),
      ]);
    } catch { /* ignore */ }
    stopBackend();
    process.exit(0);
  });
  setTimeout(() => { stopBackend(); process.exit(0); }, 5000).unref();
}

process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
