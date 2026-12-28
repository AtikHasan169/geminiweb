// geminiweb HTTP server — routing for the Gateway API, the OpenAI /
// Claude / Gemini-native protocol endpoints, the NID/BRN identity check,
// the e-Passport NID check, the cookie admin, and the playground SPA.
// Pure node:http; the only runtime dependency is the MongoDB driver
// (e-Passport session state).
//
// Backend behavior is the original geminiweb/magpie one; geminiwebapi
// contributes only the React shell interface.
import http from 'node:http';
import zlib from 'node:zlib';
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
  epassportApiKeyCandidates,
  hasEpassportApiKey,
  issueSessionToken,
  loginThrottle,
  revokeSessionTokensFromRequest,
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
  runStatelessGenerateStream,
  totalImageBytes,
} from './src/generate.mjs';
import { estimateTokens, usage } from './src/usage.mjs';
import { THINKING_MODES, buildPublicModels, normalizeThinkingMode, publicModel } from './src/models.mjs';
import {
  benefitCheck, brnGuess, brnStart, brnValidate, identityConfigured, mobileNidCheck,
  nidGuess, nidStart, nidValidate,
} from './src/identity.mjs';
import {
  bdrisSearch, bdrisSearchGuess, bdrisSearchStart, bdrisSearchSubmit,
  bdrisVerify,
} from './src/bdris.mjs';
import {
  corsHeaders, errorDetail, errorStatus, isPanelOrigin, parseJsonBody, readBody,
  relaySse, sendError, sendJson, startSse,
} from './src/http.mjs';
import { clientIp, createRateLimiter } from './src/rate-limit.mjs';
import {
  EPASSPORT_HCAPTCHA_SITEKEY,
  epassportAdminLogin,
  epassportAdminRemoveCredentials,
  epassportAdminReset,
  epassportAdminSaveCredentials,
  epassportAdminSave,
  epassportAdminStatus,
  epassportBrnCheck,
  epassportNidCheck,
  epassportPanelLogin,
  epassportPanelSession,
  startEpassportTokenWorker,
  stopEpassportTokenWorker,
} from './src/epassport.mjs';
import {
  incometaxAdminBulkSaveProxy,
  incometaxAdminCapTest,
  incometaxAdminBulkTestProxies,
  incometaxAdminClearProxy,
  incometaxAdminLogin,
  incometaxAdminProfile,
  incometaxAdminProfiles,
  incometaxAdminResendOtp,
  incometaxAdminReset,
  incometaxAdminSaveCredentials,
  incometaxAdminSaveProxy,
  incometaxAdminSeedRefreshToken,
  incometaxAdminStatus,
  incometaxAdminTestProxy,
  incometaxAdminVerifyOtp,
  incometaxConfigured,
  incometaxMobileCheck,
  startIncometaxTokenWorker,
  stopIncometaxTokenWorker,
} from './src/incometax.mjs';
import {
  deviceActivate,
  deviceEvent,
  deviceHeartbeat,
  deviceStatus,
  deviceTouchSeen,
  deviceUpdateLocation,
  deviceValidateToken,
  deviceValidateTokenForSocket,
  devicesAdminCreate,
  devicesAdminDelete,
  devicesAdminList,
  devicesAdminPatch,
  devicesAdminCreateEpassportApiKey,
  devicesAdminListEpassportApiKeys,
  devicesAdminRegenerate,
  devicesAdminRevokeEpassportApiKey,
  devicesAdminUnbind,
  deviceValidateEpassportApiKey,
  setDeviceLiveHooks,
} from './src/devices.mjs';
import { createDeviceSocketHub } from './src/device-socket.mjs';
import {
  GROUP_LIMITS,
  chatAuthorizeCallRoom,
  chatDmList,
  chatMessageAttachment,
  chatMessageAudio,
  chatMessageCreate,
  chatMessageDelete,
  chatMessageMarkPlayed,
  chatMessagesList,
  chatMessagesMarkRead,
  chatPublicGet,
  chatPublicSetEnabled,
  chatSettingsGet,
  chatPublicEnabled,
  chatUnreadSummary,
  chatWarmCache,
  chatFlushPersistence,
  chatInvalidateCache,
  deviceGroupAuthorizeCall,
  deviceGroupGet,
  deviceGroupsAdminAddMember,
  deviceGroupsAdminCreate,
  deviceGroupsAdminDelete,
  deviceGroupsAdminList,
  deviceGroupsAdminPatch,
  deviceGroupsAdminRemoveMember,
  deviceGroupsForDevice,
  setDeviceGroupLiveHooks,
  voiceMessageAudio,
  voiceMessageCreate,
  voiceMessageDelete,
  voiceMessagesList,
} from './src/device-groups.mjs';
import { createAiSocketHub } from './src/ai-socket.mjs';
import {
  FAMILY_CARD_REGISTRY_MAX_BODY_BYTES,
  familyCardRegistryAdminGet,
  familyCardRegistryAdminJson,
  familyCardRegistryAdminList,
  familyCardRegistryAdminPhoto,
  familyCardRegistryAdminThumb,
  familyCardRegistryCheck,
  familyCardRegistrySave,
  startFamilyCardRegistryRetentionWorker,
  stopFamilyCardRegistryRetentionWorker,
} from './src/family-card-registry.mjs';

// Live Admin Devices socket: panel presence + instant control, with
// the 60 s HTTP heartbeat as fallback. Auth is the first socket
// message (device token / admin session token), never the URL.
// WebRTC ICE for group voice calls: public STUN by default; set
// TURN_URL (+ TURN_USERNAME/TURN_CREDENTIAL) for a TURN relay when
// panel devices sit behind strict NAT. Credentials are only handed
// to Admin / authenticated group members (call_joined + group reads).
function groupIceServers() {
  const servers = [{ urls: 'stun:stun.l.google.com:19302' }];
  const turnUrl = (process.env.TURN_URL || '').trim();
  if (turnUrl) {
    const turn = { urls: turnUrl.split(',').map((u) => u.trim()).filter(Boolean) };
    if ((process.env.TURN_USERNAME || '').trim()) {
      turn.username = process.env.TURN_USERNAME.trim();
    }
    if ((process.env.TURN_CREDENTIAL || '').trim()) {
      turn.credential = process.env.TURN_CREDENTIAL.trim();
    }
    servers.push(turn);
  }
  return servers;
}

const deviceSocketHub = createDeviceSocketHub({
  validateDeviceToken: (token) => deviceValidateTokenForSocket(token),
  validateAdminToken: (token) => verifyAdminSessionToken(token),
  authorizeGroupCall: (groupId, actor) => deviceGroupAuthorizeCall(groupId, actor),
  authorizeCallRoom: (ref, actor) => chatAuthorizeCallRoom(ref, actor),
  getPublicEnabled: () => chatPublicEnabled(),
  iceServers: () => groupIceServers(),
  onDeviceLocation: (deviceId, location) => deviceUpdateLocation(deviceId, location),
  onPresence: async (deviceId) => {
    const view = await deviceTouchSeen(deviceId);
    if (view) deviceSocketHub.broadcastAdmin({ type: 'device_updated', device: view });
  },
});
setDeviceLiveHooks({
  onChange: (evt) => {
    // Device status/name changed outside chat service: drop the
    // RAM device cache so authorization never uses stale status.
    chatInvalidateCache('bookmarklet_devices');
    deviceSocketHub.handleDeviceChange(evt);
  },
  isOnline: (id, lastSeenAt) => deviceSocketHub.isOnline(id, lastSeenAt),
});
setDeviceGroupLiveHooks({
  onEvent: (evt) => deviceSocketHub.handleGroupEvent(evt),
  isDeviceOnline: (id, lastSeenAt) => deviceSocketHub.isOnline(id, lastSeenAt),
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

let staticDirCache = { dir: null, at: 0 };
function staticDir() {
  if (staticDirCache.dir && Date.now() - staticDirCache.at < 5000) {
    return staticDirCache.dir;
  }
  const dir = fs.existsSync(path.join(DIST_DIR, 'index.html'))
    ? DIST_DIR : PUBLIC_DIR;
  staticDirCache = { dir, at: Date.now() };
  return dir;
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

// Protocol-native error shapes: OpenAI {error:{message,type,param,
// code}}, Claude {type:'error',error:{type,message}}, Gemini
// {error:{code,message,status}}. Gateway routes keep {detail}.
function openAiErrorType(status) {
  if (status === 401) return 'authentication_error';
  if (status === 403) return 'permission_error';
  if (status === 404) return 'not_found_error';
  if (status === 429) return 'rate_limit_error';
  if (status >= 500) return 'server_error';
  return 'invalid_request_error';
}

function openAiError(res, cors, status, message, code = null, headers = {}) {
  sendJson(res, status, {
    error: { message, type: openAiErrorType(status), param: null, code },
  }, { ...cors, ...headers });
}

function claudeErrorType(status) {
  if (status === 401) return 'authentication_error';
  if (status === 403) return 'permission_error';
  if (status === 404) return 'not_found_error';
  if (status === 413) return 'request_too_large';
  if (status === 429) return 'rate_limit_error';
  if (status === 529) return 'overloaded_error';
  if (status >= 500) return 'api_error';
  return 'invalid_request_error';
}

function claudeError(res, cors, status, message, headers = {}) {
  sendJson(res, status, {
    type: 'error',
    error: { type: claudeErrorType(status), message },
  }, { ...cors, ...headers });
}

function geminiErrorStatus(status) {
  if (status === 400 || status === 413) return 'INVALID_ARGUMENT';
  if (status === 401) return 'UNAUTHENTICATED';
  if (status === 403) return 'PERMISSION_DENIED';
  if (status === 404) return 'NOT_FOUND';
  if (status === 429) return 'RESOURCE_EXHAUSTED';
  if (status === 503) return 'UNAVAILABLE';
  if (status === 504) return 'DEADLINE_EXCEEDED';
  return 'INTERNAL';
}

function geminiError(res, cors, status, message, headers = {}) {
  sendJson(res, status, {
    error: { code: status, message, status: geminiErrorStatus(status) },
  }, { ...cors, ...headers });
}

// Client disconnect cancels backend generation on protocol routes
// too (gateway generate already did): no orphan holding a slot.
function clientAbortController(res) {
  const ctrl = new AbortController();
  res.on('close', () => { if (!res.writableEnded) ctrl.abort(); });
  return ctrl;
}

function isAbortError(err) {
  return err?.name === 'AbortError';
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
// Detailed usage + account slot are authenticated-only: the public
// model list carries neither. Authenticated callers (Playground
// login / API key) get the full payload as before.
async function apiModelsPayload(forceRefresh = false, { includeUsage = true } = {}) {
  const live = await liveModelIds(forceRefresh);
  const models = buildPublicModels(live.ids);
  const modelIds = models.map((m) => m.id).filter(Boolean);
  const snap = includeUsage ? usage.snapshot(modelIds) : null;
  const enriched = models.map((m) => publicModel(
    m, snap ? (snap.models[m.id] || undefined) : undefined,
  ));
  const status = cookieStatus();
  const payload = {
    models: enriched,
    liveDiscovered: live.ids.length > 0,
    accountSlot: includeUsage ? String(status.authUser || '') : '',
    defaultModel: enriched[0]?.id || 'gemini-2.5-flash',
    thinkingModes: THINKING_MODES,
  };
  if (snap) payload.usage = snap;
  return payload;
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

const gzipCache = new Map();
function serveStatic(req, res, cors, pathname) {
  const dir = staticDir();
  const file = pathname === '/' || pathname.startsWith('/admin') ? 'index.html' : pathname.slice(1);
  if (file.includes('..')) { sendError(res, 400, 'Bad path.', {}, cors); return; }
  const full = path.join(dir, file);
  if (!full.startsWith(dir + path.sep) && full !== dir) {
    sendError(res, 400, 'Bad path.', {}, cors);
    return;
  }
  const sendFile = (filePath, data) => {
    const ext = path.extname(filePath);
    const hashed = /\/assets\//.test(filePath.replace(/\\/g, '/'));
    const headers = {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      // Vite assets are content-hashed: cache forever. index.html
      // must revalidate so a new deploy is picked up at once.
      'Cache-Control': hashed
        ? 'public, max-age=31536000, immutable' : 'no-cache',
      ...cors,
    };
    const compressible = ['.js', '.css', '.html', '.json', '.svg']
      .includes(ext) && data.length > 1024;
    if (compressible
      && /\bgzip\b/.test(String(req.headers['accept-encoding'] || ''))) {
      const key = `${filePath}:${data.length}`;
      let gz = gzipCache.get(key);
      if (!gz) {
        gz = zlib.gzipSync(data, { level: 6 });
        if (gzipCache.size > 64) gzipCache.clear();
        gzipCache.set(key, gz);
      }
      res.writeHead(200, {
        ...headers, 'Content-Encoding': 'gzip', Vary: 'Accept-Encoding',
      });
      res.end(gz);
      return;
    }
    res.writeHead(200, headers);
    res.end(data);
  };
  fs.readFile(full, (err, data) => {
    if (err) {
      // SPA fallback: unknown UI paths serve index.html (API paths are
      // routed before this and never reach here).
      const indexPath = path.join(dir, 'index.html');
      fs.readFile(indexPath, (err2, indexData) => {
        if (err2) { sendError(res, 404, 'Not Found', {}, cors); return; }
        sendFile(indexPath, indexData);
      });
      return;
    }
    sendFile(full, data);
  });
}

// Identity/mobile/e-Passport rate limits, per actor (device id, or
// admin+IP). Generous enough for a full-family panel batch (each
// member is start+guess+validate), tight enough to stop abuse
// loops burning upstream/OCR/portal quota. Health probes exempt.
const IDENTITY_LIMITS = {
  start: createRateLimiter({ limit: 60, windowMs: 60_000 }),
  guess: createRateLimiter({ limit: 60, windowMs: 60_000 }),
  validate: createRateLimiter({ limit: 60, windowMs: 60_000 }),
  mobile: createRateLimiter({ limit: 30, windowMs: 60_000 }),
  benefit: createRateLimiter({ limit: 30, windowMs: 60_000 }),
  epassport: createRateLimiter({ limit: 30, windowMs: 60_000 }),
  // BDRIS e-Verify: one upstream verification + one OCR generation
  // per call, so the same budget as the e-Passport check.
  brn_verify: createRateLimiter({ limit: 30, windowMs: 60_000 }),
};

// e-Passport portal login from Admin: tight per-admin+IP limit, since
// each attempt presents real portal credentials upstream.
const EPASSPORT_LOGIN_LIMIT = createRateLimiter({ limit: 10, windowMs: 10 * 60_000 });
// Panel saved-credentials login: same tight budget, per authorized
// actor (device id, or admin+IP) — each attempt presents the saved
// portal credentials upstream. Session status is a cheap read with
// its own budget so polling it never eats the check budget.
const EPASSPORT_PANEL_LOGIN_LIMIT = createRateLimiter({ limit: 10, windowMs: 10 * 60_000 });
const EPASSPORT_SESSION_LIMIT = createRateLimiter({ limit: 60, windowMs: 60_000 });
const INCOMETAX_LOGIN_LIMIT = createRateLimiter({ limit: 10, windowMs: 10 * 60_000 });
// Bulk proxy checker: each run tests up to 200 proxies from Railway, so
// it gets its own small budget instead of eating Income Tax login tries.
const INCOMETAX_BULK_PROXY_LIMIT = createRateLimiter({ limit: 6, windowMs: 10 * 60_000 });
const INCOMETAX_CAP_TEST_LIMIT = createRateLimiter({ limit: 10, windowMs: 10 * 60_000 });

// Family Card registry (v4.9.455): full family + photos, encrypted.
// Check/save per authorized actor; Admin list metadata only.
const FAMILY_CARD_CHECK_LIMIT = createRateLimiter({ limit: 60, windowMs: 60_000 });
const FAMILY_CARD_SAVE_LIMIT = createRateLimiter({ limit: 60, windowMs: 60_000 }); // v459: click+consent+submit overwrites
const FAMILY_CARD_ADMIN_LIMIT = createRateLimiter({ limit: 60, windowMs: 60_000 });
const FAMILY_CARD_THUMB_LIMIT = createRateLimiter({ limit: 300, windowMs: 60_000 });

// Voice-message uploads are large-ish; listing/playback is cheap.
const VOICE_UPLOAD_LIMIT = createRateLimiter({ limit: 20, windowMs: 60_000 });
const CHAT_WRITE_LIMIT = createRateLimiter({ limit: 60, windowMs: 60_000 });
const VOICE_READ_LIMIT = createRateLimiter({ limit: 240, windowMs: 60_000 });

function identityLimitBucket(pathname) {
  if (pathname === '/api/nid/mobile') return 'mobile';
  if (pathname === '/api/nid/benefit') return 'benefit';
  if (pathname === '/api/nid/epassport' || pathname === '/api/brn/epassport') return 'epassport';
  if (pathname === '/api/brn/verify' || pathname === '/api/brn/search') return 'brn_verify';
  if (pathname.endsWith('/start')) return 'start';
  if (pathname.endsWith('/guess')) return 'guess';
  if (pathname.endsWith('/validate')) return 'validate';
  if (pathname === '/api/brn/search/submit') return 'validate';
  return null;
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
  const readJsonLimited = async (maxBytes) => parseJsonBody(await readBody(req, maxBytes));
  const query = Object.fromEntries(url.searchParams);

  // Device-token guard: when the bookmarklet panel sends x-device-token
  // on a generate route it must be a currently valid device token
  // (invalid/off/expired/replaced -> 403). Panel-origin generate
  // requests (github.io / *.bhata.gov.bd) must send one at all —
  // omitting it there was the device-off bypass. Same-origin
  // Playground, localhost dummy, and non-browser API-key clients
  // (no/panel-foreign Origin) are deliberately not device-gated, so
  // Playground/API-key generation keeps working; an Admin session
  // is also exempt. Origin is browser-set, so this controls honest
  // panel browsers, not API-key holders outside the panel.
  //
  // Identity routes are stricter: only an Admin login session (website)
  // or a valid active panel device token may use them. The API key,
  // either password sent directly, and activation keys alone get 401.
  // Sole exception: POST /api/nid/epassport and POST /api/brn/epassport
  // also accept the owner's
  // EPASSPORT_API_KEY (x-api-key / Bearer) and per-device e-Passport
  // API keys (gw_ep_…, attached to existing device records) for
  // non-panel projects. Bookmarklet device-token flow is unchanged.
  const deviceToken = req.headers['x-device-token'];
  const identityPath = /^\/api\/(?:nid|brn)(?:\/|$)/.test(pathname);
  const familyCardPath = /^\/api\/family-card(?:\/|$)/.test(pathname);
  let familyCardActor = null;
  let identityActor = null;
  const guardedPath = method === 'POST' && (
    pathname === '/api/generate' || pathname === '/api/generate/fast'
    || pathname === '/v1/chat/completions'
    || pathname === '/v1/messages' || pathname === '/v1/messages/count_tokens'
    || /^\/(?:gemini\/)?v1beta\/models\/.+/.test(pathname)
  );
  if (identityPath) {
    if (method === 'POST'
      && (pathname === '/api/nid/epassport' || pathname === '/api/brn/epassport')
      && hasEpassportApiKey(req)) {
      identityActor = `epassport-api-key:${clientIp(req)}`;
    } else if (method === 'POST'
      && (pathname === '/api/nid/epassport' || pathname === '/api/brn/epassport')
      && epassportApiKeyCandidates(req)
        .some((candidate) => candidate.startsWith('gw_ep_'))) {
      // Per-device API key on an existing device record. Only gw_ep_
      // candidates reach the device store, so Admin-session Bearer
      // tokens and the panel device token are never treated as keys.
      let keyCheck = null;
      for (const candidate of epassportApiKeyCandidates(req)) {
        if (!candidate.startsWith('gw_ep_')) continue;
        keyCheck = await deviceValidateEpassportApiKey(candidate);
        if (keyCheck.ok || keyCheck.code === 'store_unavailable') break;
      }
      if (keyCheck && keyCheck.ok) {
        identityActor = `epassport-api-key:device:${keyCheck.device.id}`;
      } else if (keyCheck && keyCheck.code === 'store_unavailable') {
        sendJson(res, 503, keyCheck.payload, cors);
        return;
      } else if (keyCheck
        && (keyCheck.code === 'device_off' || keyCheck.code === 'device_expired')) {
        sendJson(res, 403, {
          ok: false,
          error: keyCheck.code === 'device_off'
            ? 'This device is turned off.' : 'This device has expired.',
          code: keyCheck.code,
        }, cors);
        return;
      } else {
        sendJson(res, 401, {
          ok: false,
          error: 'Invalid e-Passport API key.',
          code: 'api_key_invalid',
        }, cors);
        return;
      }
    } else if (hasAdminSession(req)) {
      identityActor = `admin:${clientIp(req)}`;
    } else {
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
      identityActor = `device:${check.device?.id || 'unknown'}`;
    }
    // Panel e-Passport session/login: authorized by the identity guard
    // above (Admin session or active device token), rate limited per
    // actor before any credential is presented upstream.
    if ((method === 'GET' && pathname === '/api/nid/epassport/session')
      || (method === 'POST' && pathname === '/api/nid/epassport/login')) {
      const isLogin = pathname.endsWith('/login');
      const verdict = (isLogin ? EPASSPORT_PANEL_LOGIN_LIMIT : EPASSPORT_SESSION_LIMIT)
        .hit(identityActor);
      if (!verdict.allowed) {
        sendJson(res, 429, {
          ok: false,
          error: isLogin
            ? 'Too many e-Passport login attempts. Wait a few minutes and try again.'
            : 'Too many e-Passport session checks. Wait a moment and try again.',
          code: 'rate_limited',
          retry_after: verdict.retryAfter,
          ...(isLogin
            ? { login_needed: true, sitekey: EPASSPORT_HCAPTCHA_SITEKEY }
            : {}),
        }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
        return;
      }
    }
    const bucket = method === 'POST' ? identityLimitBucket(pathname) : null;
    if (bucket) {
      const verdict = IDENTITY_LIMITS[bucket].hit(identityActor);
      if (!verdict.allowed) {
        sendJson(res, 429, {
          ok: false,
          error: 'Too many identity checks. Wait a moment and try again.',
          code: 'rate_limited',
          retry_after: verdict.retryAfter,
        }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
        return;
      }
    }
  } else if (familyCardPath) {
    // Same strict auth as identity routes: Admin session or active
    // panel device token only. API key / passwords alone get 401.
    if (hasAdminSession(req)) {
      familyCardActor = { type: 'admin', id: `admin:${clientIp(req)}` };
    } else {
      if (!deviceToken) {
        sendJson(res, 401, {
          ok: false,
          error: 'Family checker requires Admin login or an active panel device.',
          code: 'unauthorized',
        }, cors);
        return;
      }
      const check = await deviceValidateToken(deviceToken);
      if (!check.ok) {
        const status = check.payload.code === 'store_unavailable' ? 503 : 403;
        sendJson(res, status, check.payload, cors);
        return;
      }
      familyCardActor = { type: 'device', id: check.device?.id || 'unknown',
        name: check.device?.name || null };
    }
    const limit = pathname === '/api/family-card/save'
      ? FAMILY_CARD_SAVE_LIMIT : FAMILY_CARD_CHECK_LIMIT;
    const verdict = limit.hit(`${familyCardActor.type}:${familyCardActor.id}`);
    if (!verdict.allowed) {
      sendJson(res, 429, {
        ok: false, error: 'Too many family checker requests. Wait a moment and try again.',
        code: 'rate_limited', retry_after: verdict.retryAfter,
      }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
      return;
    }
  } else if (guardedPath && (deviceToken || isPanelOrigin(req.headers.origin))) {
    if (!deviceToken) {
      if (!hasAdminSession(req)) {
        sendJson(res, 403, {
          ok: false,
          error: 'Panel generation requires an active device. Activate the bookmarklet first.',
          code: 'device_required',
          detail: 'Panel generation requires an active device. Activate the bookmarklet first.',
        }, cors);
        return;
      }
    } else {
      const check = await deviceValidateToken(deviceToken);
      if (!check.ok) {
        const status = check.payload.code === 'store_unavailable' ? 503 : 403;
        sendJson(res, status, check.payload, cors);
        return;
      }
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
    const loginIp = clientIp(req);
    const throttle = loginThrottle.check(loginIp);
    if (throttle.blocked) {
      sendJson(res, 429, {
        detail: 'Too many failed login attempts. Try again later.',
        code: 'rate_limited',
        retry_after: throttle.retryAfter,
      }, { ...cors, 'Retry-After': String(throttle.retryAfter) });
      return;
    }
    if (!adminPasswordMatches(body.password)) {
      loginThrottle.recordFailure(loginIp);
      sendJson(res, 401, {
        detail: adminPasswordSeparate ? 'Invalid ADMIN_PASSWORD.' : 'Invalid APP_PASSWORD.',
      }, cors);
      return;
    }
    loginThrottle.recordSuccess(loginIp);
    const token = issueSessionToken();
    sendJson(res, 200, { ok: true, adminToken: token }, {
      ...cors,
      'Set-Cookie': sessionCookieHeader(token, req),
    });
    return;
  }
  if (method === 'POST' && pathname === '/api/logout') {
    // Server-side revocation of the presented session token(s);
    // other remembered logins/devices keep working.
    revokeSessionTokensFromRequest(req);
    sendJson(res, 200, { ok: true }, { ...cors, 'Set-Cookie': clearSessionCookieHeader(req) });
    return;
  }

  // -- Family Card registry (v4.9.455) --------------------------------------
  if (method === 'POST' && (pathname === '/api/family-card/check'
      || pathname === '/api/family-card/save')) {
    let body;
    try {
      body = await readJsonLimited(FAMILY_CARD_REGISTRY_MAX_BODY_BYTES);
    } catch (err) {
      sendError(res, errorStatus(err), errorDetail(err), {}, cors);
      return;
    }
    if (!isPlainObject(body)) {
      sendJson(res, 400, { ok: false, error: 'Expected JSON object.', code: 'validation_error' }, cors);
      return;
    }
    const { status, payload } = pathname.endsWith('/check')
      ? await familyCardRegistryCheck(body)
      : await familyCardRegistrySave(body, familyCardActor);
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'GET' && pathname === '/api/admin/family-card') {
    // Saved-family labels are citizen data too: same issued Admin
    // session gate as Profile/JSON, with an exact JSON reason the
    // Admin card can show instead of a misleading empty list.
    if (!hasAdminSession(req)) {
      sendJson(res, 401, {
        ok: false,
        error: 'Saved Family Card list requires an Admin login session. Sign in again, then tap Refresh.',
        code: 'unauthorized',
        detail: 'Saved Family Card list requires an Admin login session. Sign in again, then tap Refresh.',
      }, cors);
      return;
    }
    const verdict = FAMILY_CARD_ADMIN_LIMIT.hit(`admin:${clientIp(req)}`);
    if (!verdict.allowed) {
      sendJson(res, 429, {
        ok: false, error: 'Too many saved-family requests. Wait a moment and try again.',
        code: 'rate_limited', retry_after: verdict.retryAfter,
      }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
      return;
    }
    const { status, payload } = await familyCardRegistryAdminList(query);
    sendJson(res, status, payload, { ...cors, 'Cache-Control': 'no-store' });
    return;
  }
  // Saved-family Profile / JSON: full citizen data, so an
  // issued Admin session only (same strict gate as Income Tax
  // profiles) — API key, device token and passwords alone get 401.
  const fcAdminMatch = method === 'GET'
    && pathname.match(/^\/api\/admin\/family-card\/(fcfam_[a-f0-9]{64})(?:\/(json|thumb|photo\/(?:image|signature|house_image)))?$/);
  if (fcAdminMatch) {
    if (!hasAdminSession(req)) {
      sendJson(res, 401, {
        ok: false,
        error: 'Saved Family Card data requires an Admin login session.',
        code: 'unauthorized',
        detail: 'Saved Family Card data requires an Admin login session.',
      }, cors);
      return;
    }
    const [, fcId, fcKind] = fcAdminMatch;
    const verdict = (fcKind === 'thumb' || (fcKind || '').startsWith('photo/')
      ? FAMILY_CARD_THUMB_LIMIT : FAMILY_CARD_ADMIN_LIMIT)
      .hit(`admin:${clientIp(req)}`);
    if (!verdict.allowed) {
      sendJson(res, 429, {
        ok: false, error: 'Too many saved-family requests. Wait a moment and try again.',
        code: 'rate_limited', retry_after: verdict.retryAfter,
      }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
      return;
    }
    if (fcKind === 'thumb' || (fcKind || '').startsWith('photo/')) {
      const { status, payload } = fcKind === 'thumb'
        ? await familyCardRegistryAdminThumb(fcId)
        : await familyCardRegistryAdminPhoto(
          fcId, fcKind.slice('photo/'.length));
      if (status !== 200 || !payload.data) {
        sendJson(res, status, payload, { ...cors, 'Cache-Control': 'no-store' });
        return;
      }
      res.writeHead(200, {
        'Content-Type': payload.mimeType,
        'Content-Length': payload.data.length,
        'Cache-Control': 'private, no-store',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'none'; sandbox",
        ...cors,
      });
      res.end(payload.data);
      return;
    }
    if (!fcKind) {
      const { status, payload } = await familyCardRegistryAdminGet(fcId, {
        photos: query.photos === 'meta' ? 'meta' : 'full',
      });
      sendJson(res, status, payload, { ...cors, 'Cache-Control': 'no-store' });
      return;
    }
    const { status, payload } = await familyCardRegistryAdminJson(fcId);
    if (status !== 200 || !payload.data) {
      sendJson(res, status, payload, { ...cors, 'Cache-Control': 'no-store' });
      return;
    }
    const asciiName = payload.fileName.replace(/[^\x20-\x7e]/g, '_')
      .replace(/["\\]/g, '_');
    res.writeHead(200, {
      'Content-Type': payload.mimeType,
      'Content-Length': payload.data.length,
      'Content-Disposition': `attachment; filename="${asciiName}"; `
        + `filename*=UTF-8''${encodeURIComponent(payload.fileName)}`,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      ...cors,
    });
    res.end(payload.data);
    return;
  }

  // -- Usage ---------------------------------------------------------------
  if (method === 'GET' && pathname === '/api/usage') {
    if (!isAuthenticated(req, url)) { apiUnauthorized(res, cors); return; }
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
    const authenticated = isAuthenticated(req, url);
    if (refresh && !authenticated) { apiUnauthorized(res, cors); return; }
    sendJson(res, 200, await apiModelsPayload(refresh, { includeUsage: authenticated }), {
      ...cors,
      'Cache-Control': 'no-store',
    });
    return;
  }
  if (method === 'GET' && pathname === '/v1/models') {
    if (!isAuthenticated(req, url)) {
      openAiError(res, cors, 401, UNAUTHORIZED_401, 'invalid_api_key');
      return;
    }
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
    if (!isAuthenticated(req, url)) {
      claudeError(res, cors, 401, UNAUTHORIZED_401);
      return;
    }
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
  // Portal login with username + password + hCaptcha. Stricter than the
  // config routes: an issued Admin session only — the API key and either
  // password sent directly never count, because this presents real
  // e-Passport credentials upstream. Password is never logged/returned;
  // stored only encrypted when the admin explicitly saves it.
  if (method === 'POST' && pathname === '/api/admin/epassport/login') {
    if (!hasAdminSession(req)) {
      sendJson(res, 401, {
        ok: false,
        error: 'e-Passport login requires an Admin login session.',
        code: 'unauthorized',
        detail: 'e-Passport login requires an Admin login session.',
      }, cors);
      return;
    }
    const verdict = EPASSPORT_LOGIN_LIMIT.hit(`admin:${clientIp(req)}`);
    if (!verdict.allowed) {
      sendJson(res, 429, {
        ok: false,
        error: 'Too many e-Passport login attempts. Wait a few minutes and try again.',
        code: 'rate_limited',
        retry_after: verdict.retryAfter,
      }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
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
    const { status, payload } = await epassportAdminLogin(body);
    sendJson(res, status, payload, cors);
    return;
  }
  // Saved portal login (encrypted in MongoDB). Same strict gate as
  // login: issued Admin session only, same rate limiter; the password
  // is never returned or logged.
  if (method === 'POST' && (pathname === '/api/admin/epassport/credentials'
    || pathname === '/api/admin/epassport/credentials/remove')) {
    if (!hasAdminSession(req)) {
      sendJson(res, 401, {
        ok: false,
        error: 'Saved e-Passport login requires an Admin login session.',
        code: 'unauthorized',
        detail: 'Saved e-Passport login requires an Admin login session.',
      }, cors);
      return;
    }
    const verdict = EPASSPORT_LOGIN_LIMIT.hit(`admin:${clientIp(req)}`);
    if (!verdict.allowed) {
      sendJson(res, 429, {
        ok: false,
        error: 'Too many e-Passport login attempts. Wait a few minutes and try again.',
        code: 'rate_limited',
        retry_after: verdict.retryAfter,
      }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
      return;
    }
    if (pathname.endsWith('/remove')) {
      const { status, payload } = await epassportAdminRemoveCredentials();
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
    const { status, payload } = await epassportAdminSaveCredentials(body);
    sendJson(res, status, payload, cors);
    return;
  }

  // -- Income Tax login session admin -------------------------------------
  // Status follows the other admin reads; anything presenting real
  // Income Tax credentials/tokens upstream requires an issued Admin
  // session only (same strict gate as e-Passport login).
  if (method === 'GET' && pathname === '/api/admin/incometax') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const { status, payload } = await incometaxAdminStatus();
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'GET' && (pathname === '/api/admin/incometax/profiles'
    || /^\/api\/admin\/incometax\/profiles\/[a-f0-9]{64}$/.test(pathname))) {
    if (!hasAdminSession(req)) {
      sendJson(res, 401, {
        ok: false,
        error: 'Income Tax profiles require an Admin login session.',
        code: 'unauthorized',
        detail: 'Income Tax profiles require an Admin login session.',
      }, cors);
      return;
    }
    const { status, payload } = pathname === '/api/admin/incometax/profiles'
      ? await incometaxAdminProfiles({ query: url.searchParams.get('q') || '' })
      : await incometaxAdminProfile(pathname.split('/').pop());
    sendJson(res, status, payload, cors);
    return;
  }
  if (method === 'POST' && [
    '/api/admin/incometax/login',
    '/api/admin/incometax/cap/test',
    '/api/admin/incometax/otp',
    '/api/admin/incometax/otp/resend',
    '/api/admin/incometax/credentials',
    '/api/admin/incometax/seed',
    '/api/admin/incometax/reset', '/api/admin/incometax/profiles',
    '/api/admin/incometax/proxy', '/api/admin/incometax/proxy/test',
    '/api/admin/incometax/proxy/clear',
    '/api/admin/incometax/proxy/bulk/test',
    '/api/admin/incometax/proxy/bulk/save',
  ].includes(pathname)) {
    if (!hasAdminSession(req)) {
      sendJson(res, 401, {
        ok: false,
        error: 'Income Tax login requires an Admin login session.',
        code: 'unauthorized',
        detail: 'Income Tax login requires an Admin login session.',
      }, cors);
      return;
    }
    const isBulkProxy = pathname.startsWith('/api/admin/incometax/proxy/bulk/');
    const isCapTest = pathname.endsWith('/cap/test');
    const verdict = (isCapTest ? INCOMETAX_CAP_TEST_LIMIT
      : isBulkProxy ? INCOMETAX_BULK_PROXY_LIMIT : INCOMETAX_LOGIN_LIMIT)
      .hit(`admin:${clientIp(req)}`);
    if (!verdict.allowed) {
      sendJson(res, 429, {
        ok: false,
        error: isCapTest ? 'Too many captcha solver tests. Wait a few minutes and try again.' : isBulkProxy ? 'Too many bulk proxy tests. Wait a few minutes and try again.' : 'Too many Income Tax login attempts. Wait a few minutes and try again.',
        code: 'rate_limited',
        retry_after: verdict.retryAfter,
      }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
      return;
    }
    let body = {};
    if (!pathname.endsWith('/reset') && !pathname.endsWith('/otp/resend') && !pathname.endsWith('/proxy/clear') && !pathname.endsWith('/cap/test')) {
      try {
        body = await readJson();
      } catch (err) {
        const status = err && err.status === 413 ? 413 : 400;
        sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
        return;
      }
    }
    const handler = pathname.endsWith('/cap/test') ? () => incometaxAdminCapTest()
      : pathname.endsWith('/proxy/bulk/test') ? incometaxAdminBulkTestProxies
      : pathname.endsWith('/proxy/bulk/save') ? incometaxAdminBulkSaveProxy
      : pathname.endsWith('/proxy/test') ? incometaxAdminTestProxy
      : pathname.endsWith('/proxy/clear') ? () => incometaxAdminClearProxy()
      : pathname.endsWith('/proxy') ? incometaxAdminSaveProxy
      : pathname.endsWith('/login') ? incometaxAdminLogin
      : pathname.endsWith('/otp/resend') ? () => incometaxAdminResendOtp()
      : pathname.endsWith('/otp') ? incometaxAdminVerifyOtp
      : pathname.endsWith('/credentials') ? incometaxAdminSaveCredentials
      : pathname.endsWith('/seed') ? incometaxAdminSeedRefreshToken
      : () => incometaxAdminReset();
    const { status, payload } = await handler(body);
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
    const ip = clientIp(req);
    const { status, payload } = await deviceActivate(body, { ip });
    sendJson(res, status, payload, cors);
    return;
  }
  if ((method === 'GET' || method === 'POST') && pathname === '/api/device/status') {
    // Bhata identity + sidebar counts: POST JSON body preferred
    // ({bhataUser, sidebarCounts}, same shape as activate/heartbeat)
    // so PII stays out of URLs/logs; x-bhata-* headers also accepted.
    // The legacy GET query form remains a compat fallback until the
    // panel switches over.
    const decode = (value) => {
      if (!value) return undefined;
      try { return decodeURIComponent(String(value)); } catch { return String(value); }
    };
    let body = {};
    if (method === 'POST') {
      try {
        body = await readJson();
      } catch (err) {
        const status = err && err.status === 413 ? 413 : 400;
        sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
        return;
      }
      if (!isPlainObject(body)) body = {};
    }
    const bodyUser = isPlainObject(body.bhataUser) ? body.bhataUser : {};
    const pick = (...values) => values.find(
      (v) => v !== undefined && v !== null && v !== '',
    );
    const bhataUser = {
      id: pick(bodyUser.id, query.bhataUserId, req.headers['x-bhata-user-id']),
      username: decode(pick(bodyUser.username, query.bhataUsername,
        req.headers['x-bhata-username'])),
      name: decode(pick(bodyUser.name, bodyUser.fullName, query.bhataUserName,
        query.bhataFullName, req.headers['x-bhata-user-name'])),
      role: decode(pick(bodyUser.role, query.bhataUserRole,
        req.headers['x-bhata-user-role'])),
      mobile: pick(bodyUser.mobile, query.bhataUserMobile,
        req.headers['x-bhata-user-mobile']),
      email: decode(pick(bodyUser.email, query.bhataEmail,
        req.headers['x-bhata-email'])),
      area: decode(pick(bodyUser.area, query.bhataArea, req.headers['x-bhata-area'])),
      union: decode(pick(bodyUser.union, query.bhataUnion, req.headers['x-bhata-union'])),
      upazila: decode(pick(bodyUser.upazila, query.bhataUpazila,
        req.headers['x-bhata-upazila'])),
      district: decode(pick(bodyUser.district, query.bhataDistrict,
        req.headers['x-bhata-district'])),
    };
    const bodyCounts = isPlainObject(body.sidebarCounts) ? body.sidebarCounts : {};
    const sidebarCounts = {};
    for (const field of ['draftNew', 'draftTransferred', 'submittedNew',
      'submittedTransferred', 'unlisted']) {
      const raw = bodyCounts[field]
        ?? query[field]
        ?? query[`sidebar${field[0].toUpperCase()}${field.slice(1)}`];
      sidebarCounts[field] = raw === undefined || raw === null || raw === ''
        ? null : Number(raw);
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
      // Directory payload carries Public on/off: no extra
      // status request for Admin to hide/show Public.
      const publicEnabled = await chatPublicEnabled();
      sendJson(res, status,
        { ...payload, publicEnabled, enabled: publicEnabled }, cors);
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
  // Per-device e-Passport API keys, attached to existing device
  // records (same device ids). Create/regenerate returns the key once;
  // list shows prefix/last4 + usage only; revoke clears the hash.
  if (method === 'GET' && pathname === '/api/admin/epassport/api-keys') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const { status, payload } = await devicesAdminListEpassportApiKeys();
    sendJson(res, status, payload, cors);
    return;
  }
  const adminDeviceApiKeyMatch = pathname.match(
    /^\/api\/admin\/devices\/([^/]+)\/epassport-api-key$/);
  if (adminDeviceApiKeyMatch && (method === 'POST' || method === 'DELETE')) {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const id = decodeURIComponent(adminDeviceApiKeyMatch[1]);
    const { status, payload } = method === 'POST'
      ? await devicesAdminCreateEpassportApiKey(id)
      : await devicesAdminRevokeEpassportApiKey(id);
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


  // -- Device groups + chat (text/voice/attachment/location) --------------
  // Admin: existing admin auth (session / ADMIN_PASSWORD). Panel:
  // active x-device-token; group membership / DM party / Public
  // active-device rules are enforced in device-groups.mjs. DM
  // history is only for its two parties (Admin never sees
  // device-device DMs). Text, audio, attachment bytes+metadata and
  // location fields are encrypted at rest. Live calls
  // (group/Public/DM) signal over /api/device/socket with
  // call_invite auto-accept for online audience members.
  const withCallState = (payload) => {
    if (!payload || typeof payload !== 'object') return payload;
    const decorateGroup = (group) => (group && group.id
      ? { ...group, call: deviceSocketHub.getCallState(group.id) }
      : group);
    const decorateConv = (conv) => {
      if (!conv || !conv.type) return conv;
      const ref = conv.type === 'group' ? { type: 'group', id: conv.id }
        : conv.type === 'public' ? { type: 'public' }
          : { type: 'dm', conversationId: conv.id };
      return { ...conv, call: deviceSocketHub.getCallStateForRoom(ref) };
    };
    const hasChat = payload.ok && (payload.groups || payload.group
      || payload.public || payload.room || payload.conversations
      || payload.conversation);
    return {
      ...payload,
      ...(Array.isArray(payload.groups)
        ? { groups: payload.groups.map(decorateGroup) } : {}),
      ...(payload.group ? { group: decorateGroup(payload.group) } : {}),
      ...(payload.public ? { public: decorateConv(payload.public) } : {}),
      ...(payload.room ? { room: decorateConv(payload.room) } : {}),
      ...(Array.isArray(payload.conversations)
        ? { conversations: payload.conversations.map(decorateConv) } : {}),
      ...(payload.conversation
        ? { conversation: decorateConv(payload.conversation) } : {}),
      // ICE/TURN credentials only on success for an authorized
      // conversation read: probing ids must not collect them.
      ...(hasChat ? { iceServers: groupIceServers() } : {}),
    };
  };
  const readGroupJson = async (maxBytes) => {
    try {
      return { body: await readJsonLimited(maxBytes) };
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      return {
        errorStatus: status,
        errorPayload: {
          ok: false,
          error: status === 413 ? 'Request body exceeds the size limit.' : 'Invalid JSON body.',
          code: status === 413 ? 'payload_too_large' : 'bad_request',
        },
      };
    }
  };
  const chatRateLimited = (limiter, actorKey) => {
    const verdict = limiter.hit(actorKey);
    if (verdict.allowed) return false;
    sendJson(res, 429, {
      ok: false,
      error: 'Too many chat requests. Wait a moment and try again.',
      code: 'rate_limited',
      retry_after: verdict.retryAfter,
    }, { ...cors, 'Retry-After': String(verdict.retryAfter) });
    return true;
  };
  const sendAttachment = (result) => {
    // ASCII fallback + RFC 5987 name; always a download (never
    // inline) with nosniff + sandboxed CSP, so an uploaded file
    // cannot execute in this origin even if a client opens it.
    const asciiName = result.fileName.replace(/[^\x20-\x7e]/g, '_')
      .replace(/["\\]/g, '_');
    res.writeHead(200, {
      'Content-Type': result.mimeType,
      'Content-Length': result.data.length,
      'Content-Disposition': `attachment; filename="${asciiName}"; `
        + `filename*=UTF-8''${encodeURIComponent(result.fileName)}`,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox",
      ...cors,
    });
    res.end(result.data);
  };
  const sendAudio = (audioResult) => {
    res.writeHead(200, {
      'Content-Type': audioResult.mimeType,
      'Content-Length': audioResult.audio.length,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...cors,
    });
    res.end(audioResult.audio);
  };
  // Unified message sub-routes. tail = segments after 'messages'
  // (or after 'voice-messages' when voiceOnly). Returns true when
  // handled. Shapes:
  //   GET    messages                 list (?limit=&before=)
  //   POST   messages                 {kind:'text',text} |
  //                                   {kind:'voice',mimeType,
  //                                    durationMs,audioBase64} |
  //                                   {kind:'attachment',fileName,
  //                                    mimeType,size,dataBase64,
  //                                    caption?} |
  //                                   {kind:'location',latitude,
  //                                    longitude,accuracy,
  //                                    capturedAt,label?}
  //   POST   messages/read            {} | {upToId} | {messageIds}
  //   GET    messages/:id/audio       voice audio bytes
  //   GET    messages/:id/attachment  attachment file bytes
  //   GET    messages/:id             voice audio bytes (compat)
  //   POST   messages/:id/played      mark voice played (+read)
  //   DELETE messages/:id             sender or Admin (party only)
  const handleChatMessages = async (actor, actorKey, ref, tail, voiceOnly = false) => {
    const seg = (tail || []).filter(Boolean).map((x) => decodeURIComponent(x));
    if (seg.length === 0 && method === 'GET') {
      if (chatRateLimited(VOICE_READ_LIMIT, actorKey)) return true;
      const { status, payload } = voiceOnly
        ? await voiceMessagesList(ref.id, actor, query)
        : await chatMessagesList(ref, actor, query);
      sendJson(res, status, withCallState(payload), cors);
      return true;
    }
    if (seg.length === 0 && method === 'POST') {
      const declared = Number(req.headers['content-length'] || 0);
      const limiter = declared > 64 * 1024 ? VOICE_UPLOAD_LIMIT : CHAT_WRITE_LIMIT;
      if (chatRateLimited(limiter, actorKey)) return true;
      const { body, errorStatus, errorPayload } = await readGroupJson(
        GROUP_LIMITS.messageMaxBodyBytes);
      if (errorPayload) { sendJson(res, errorStatus, errorPayload, cors); return true; }
      const { status, payload } = voiceOnly
        ? await voiceMessageCreate(ref.id, actor, body)
        : await chatMessageCreate(ref, actor, body);
      sendJson(res, status, payload, cors);
      return true;
    }
    if (!voiceOnly && seg.length === 1 && seg[0] === 'read' && method === 'POST') {
      if (chatRateLimited(VOICE_READ_LIMIT, actorKey)) return true;
      const { body, errorStatus, errorPayload } = await readGroupJson(64 * 1024);
      if (errorPayload) { sendJson(res, errorStatus, errorPayload, cors); return true; }
      const { status, payload } = await chatMessagesMarkRead(ref, actor, body || {});
      sendJson(res, status, payload, cors);
      return true;
    }
    if (seg.length >= 1 && seg.length <= 2) {
      const messageId = seg[0];
      if (!voiceOnly && method === 'GET' && seg[1] === 'attachment') {
        if (chatRateLimited(VOICE_READ_LIMIT, actorKey)) return true;
        const attachmentResult = await chatMessageAttachment(ref, messageId, actor);
        if (attachmentResult.status !== 200) {
          sendJson(res, attachmentResult.status, attachmentResult.payload, cors);
          return true;
        }
        sendAttachment(attachmentResult);
        return true;
      }
      if (method === 'GET' && (seg.length === 1 || seg[1] === 'audio')) {
        if (chatRateLimited(VOICE_READ_LIMIT, actorKey)) return true;
        const audioResult = voiceOnly
          ? await voiceMessageAudio(ref.id, messageId, actor)
          : await chatMessageAudio(ref, messageId, actor);
        if (audioResult.status !== 200) {
          sendJson(res, audioResult.status, audioResult.payload, cors);
          return true;
        }
        sendAudio(audioResult);
        return true;
      }
      if (!voiceOnly && method === 'POST' && seg[1] === 'played') {
        if (chatRateLimited(VOICE_READ_LIMIT, actorKey)) return true;
        const { status, payload } = await chatMessageMarkPlayed(ref, messageId, actor);
        sendJson(res, status, payload, cors);
        return true;
      }
      if (method === 'DELETE' && seg.length === 1) {
        const { status, payload } = voiceOnly
          ? await voiceMessageDelete(ref.id, messageId, actor)
          : await chatMessageDelete(ref, messageId, actor);
        sendJson(res, status, payload, cors);
        return true;
      }
    }
    return false;
  };
  const adminActor = { kind: 'admin' };
  const adminKey = () => `admin:${clientIp(req)}`;
  // Returns {actor, actorKey, device} or null (error already sent).
  const requireDeviceActor = async () => {
    if (!deviceToken) {
      sendJson(res, 401, {
        ok: false, error: 'An active bookmarklet device token is required.',
        code: 'device_required',
      }, cors);
      return null;
    }
    const check = await deviceValidateToken(deviceToken);
    if (!check.ok) {
      sendJson(res, check.payload.code === 'store_unavailable' ? 503 : 403,
        check.payload, cors);
      return null;
    }
    return {
      device: check.device,
      actor: {
        kind: 'device', deviceId: check.device.id, deviceName: check.device.name,
      },
      actorKey: `device:${check.device.id}`,
    };
  };
  const tailAfter = (pathnameValue, marker) => {
    const at = pathnameValue.indexOf(marker);
    if (at < 0) return null;
    const rest = pathnameValue.slice(at + marker.length);
    return rest ? rest.replace(/^\//, '').split('/') : [];
  };

  // Admin chat: Public room on/off setting (admin-auth only),
  // unread summary, Public room, DMs (Admin's own only).
  if (pathname === '/api/admin/chat/settings'
    && (method === 'GET' || method === 'PATCH')) {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    if (method === 'GET') {
      const { status, payload } = await chatSettingsGet();
      sendJson(res, status, payload, cors);
      return;
    }
    const { body, errorStatus, errorPayload } = await readGroupJson(64 * 1024);
    if (errorPayload) { sendJson(res, errorStatus, errorPayload, cors); return; }
    const { status, payload } = await chatPublicSetEnabled(body);
    sendJson(res, status, payload, cors);
    return;
  }
  if (pathname === '/api/admin/chat/unread' && method === 'GET') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const { status, payload } = await chatUnreadSummary(adminActor);
    sendJson(res, status, payload, cors);
    return;
  }
  if (pathname === '/api/admin/public' && method === 'GET') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const { status, payload } = await chatPublicGet(adminActor);
    sendJson(res, status, withCallState(payload), cors);
    return;
  }
  if (pathname.startsWith('/api/admin/public/messages')) {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const handled = await handleChatMessages(
      adminActor, adminKey(), { type: 'public' },
      tailAfter(pathname, '/api/admin/public/messages'));
    if (handled) return;
    sendError(res, 405, 'Method Not Allowed', {}, cors);
    return;
  }
  if (pathname === '/api/admin/dm' && method === 'GET') {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const { status, payload } = await chatDmList(adminActor);
    sendJson(res, status, withCallState(payload), cors);
    return;
  }
  const adminDmMatch = pathname.match(/^\/api\/admin\/dm\/([^/]+)\/messages(?:\/(.+))?$/);
  if (adminDmMatch) {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const handled = await handleChatMessages(
      adminActor, adminKey(),
      { type: 'dm', peer: decodeURIComponent(adminDmMatch[1]) },
      adminDmMatch[2] ? adminDmMatch[2].split('/') : []);
    if (handled) return;
    sendError(res, 405, 'Method Not Allowed', {}, cors);
    return;
  }

  if (pathname === '/api/admin/device-groups' && (method === 'GET' || method === 'POST')) {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    if (method === 'GET') {
      const { status, payload } = await deviceGroupsAdminList();
      sendJson(res, status, withCallState(payload), cors);
      return;
    }
    const { body, errorStatus, errorPayload } = await readGroupJson(64 * 1024);
    if (errorPayload) { sendJson(res, errorStatus, errorPayload, cors); return; }
    const { status, payload } = await deviceGroupsAdminCreate(body);
    sendJson(res, status, withCallState(payload), cors);
    return;
  }
  const adminGroupMatch = pathname.match(
    /^\/api\/admin\/device-groups\/([^/]+)(?:\/(members)(?:\/([^/]+))?|\/(voice-messages|messages)(?:\/(.+))?)?$/,
  );
  if (adminGroupMatch) {
    if (!isAdminAuthenticated(req, url)) { adminUnauthorized(res, cors); return; }
    const groupId = decodeURIComponent(adminGroupMatch[1]);
    if (adminGroupMatch[4]) {
      const handled = await handleChatMessages(
        adminActor, adminKey(), { type: 'group', id: groupId },
        adminGroupMatch[5] ? adminGroupMatch[5].split('/') : [],
        adminGroupMatch[4] === 'voice-messages');
      if (handled) return;
    } else if (adminGroupMatch[2] && method === 'POST' && !adminGroupMatch[3]) {
      const { body, errorStatus, errorPayload } = await readGroupJson(64 * 1024);
      if (errorPayload) { sendJson(res, errorStatus, errorPayload, cors); return; }
      const { status, payload } = await deviceGroupsAdminAddMember(groupId, body);
      sendJson(res, status, withCallState(payload), cors);
      return;
    } else if (adminGroupMatch[2] && method === 'DELETE' && adminGroupMatch[3]) {
      const { status, payload } = await deviceGroupsAdminRemoveMember(
        groupId, decodeURIComponent(adminGroupMatch[3]));
      sendJson(res, status, withCallState(payload), cors);
      return;
    } else if (!adminGroupMatch[2] && method === 'GET') {
      const { status, payload } = await deviceGroupGet(groupId, adminActor);
      sendJson(res, status, withCallState(payload), cors);
      return;
    } else if (!adminGroupMatch[2] && method === 'PATCH') {
      const { body, errorStatus, errorPayload } = await readGroupJson(64 * 1024);
      if (errorPayload) { sendJson(res, errorStatus, errorPayload, cors); return; }
      const { status, payload } = await deviceGroupsAdminPatch(groupId, body);
      sendJson(res, status, withCallState(payload), cors);
      return;
    } else if (!adminGroupMatch[2] && method === 'DELETE') {
      const { status, payload } = await deviceGroupsAdminDelete(groupId);
      sendJson(res, status, payload, cors);
      return;
    }
    sendError(res, 405, 'Method Not Allowed', {}, cors);
    return;
  }

  // Panel chat: unread, Public, DMs, groups.
  if (pathname === '/api/device/chat/unread' && method === 'GET') {
    const auth = await requireDeviceActor();
    if (!auth) return;
    const { status, payload } = await chatUnreadSummary(auth.actor);
    sendJson(res, status, payload, cors);
    return;
  }
  if (pathname === '/api/device/public' && method === 'GET') {
    const auth = await requireDeviceActor();
    if (!auth) return;
    const { status, payload } = await chatPublicGet(auth.actor);
    sendJson(res, status, withCallState(payload), cors);
    return;
  }
  if (pathname.startsWith('/api/device/public/messages')) {
    const auth = await requireDeviceActor();
    if (!auth) return;
    const handled = await handleChatMessages(
      auth.actor, auth.actorKey, { type: 'public' },
      tailAfter(pathname, '/api/device/public/messages'));
    if (handled) return;
    sendError(res, 405, 'Method Not Allowed', {}, cors);
    return;
  }
  if (pathname === '/api/device/dm' && method === 'GET') {
    const auth = await requireDeviceActor();
    if (!auth) return;
    const { status, payload } = await chatDmList(auth.actor);
    sendJson(res, status, withCallState(payload), cors);
    return;
  }
  const deviceDmMatch = pathname.match(/^\/api\/device\/dm\/([^/]+)\/messages(?:\/(.+))?$/);
  if (deviceDmMatch) {
    const auth = await requireDeviceActor();
    if (!auth) return;
    const handled = await handleChatMessages(
      auth.actor, auth.actorKey,
      { type: 'dm', peer: decodeURIComponent(deviceDmMatch[1]) },
      deviceDmMatch[2] ? deviceDmMatch[2].split('/') : []);
    if (handled) return;
    sendError(res, 405, 'Method Not Allowed', {}, cors);
    return;
  }
  if (pathname === '/api/device/groups' && method === 'GET') {
    const auth = await requireDeviceActor();
    if (!auth) return;
    const { status, payload } = await deviceGroupsForDevice(auth.device);
    sendJson(res, status, withCallState(payload), cors);
    return;
  }
  const deviceGroupMatch = pathname.match(
    /^\/api\/device\/groups\/([^/]+)(?:\/(voice-messages|messages)(?:\/(.+))?)?$/,
  );
  if (deviceGroupMatch) {
    const auth = await requireDeviceActor();
    if (!auth) return;
    const groupId = decodeURIComponent(deviceGroupMatch[1]);
    if (deviceGroupMatch[2]) {
      const handled = await handleChatMessages(
        auth.actor, auth.actorKey, { type: 'group', id: groupId },
        deviceGroupMatch[3] ? deviceGroupMatch[3].split('/') : [],
        deviceGroupMatch[2] === 'voice-messages');
      if (handled) return;
    } else if (method === 'GET') {
      const { status, payload } = await deviceGroupGet(groupId, auth.actor);
      sendJson(res, status, withCallState(payload), cors);
      return;
    }
    sendError(res, 405, 'Method Not Allowed', {}, cors);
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
        req, req.headers['content-type'] || '', rawBody, { query, headers: req.headers, signal: clientCtrl.signal }, fast,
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
    if (!isAuthenticated(req, url)) {
      openAiError(res, cors, 401, UNAUTHORIZED_401, 'invalid_api_key');
      return;
    }
    let body;
    try {
      body = await readJson();
    } catch {
      openAiError(res, cors, 400, 'Invalid JSON body.');
      return;
    }
    if (!isPlainObject(body) || !Array.isArray(body.messages)) {
      openAiError(res, cors, 400, "Field 'messages' is required.");
      return;
    }
    const clientCtrl = clientAbortController(res);
    let sseStarted = false;
    try {
      await requireBackend();
      if (!body.messages.length) {
        openAiError(res, cors, 400, "Field 'messages' cannot be empty.");
        return;
      }
      const reqModel = typeof body.model === 'string' && body.model ? body.model : 'gemini-2.5-flash';
      const { prompt, images } = await extractOpenAIPrompt(body, { signal: clientCtrl.signal });
      if (!prompt) {
        openAiError(res, cors, 400, 'Messages contain no text prompt.');
        return;
      }
      if (totalImageBytes(images) > MAX_TOTAL_BYTES) {
        openAiError(res, cors, 413, 'Total image payload exceeds 20 MB limit.');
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
        openAiError(res, cors, 429, err.message, 'rate_limit_exceeded', err.headers || {});
        return;
      }
      const live = await liveModelIds();
      const completionId = newId('chatcmpl-');
      const created = Math.floor(Date.now() / 1000);
      if (body.stream) {
        // True incremental streaming: role chunk first, then one
        // chunk per upstream delta as it arrives.
        startSse(res, cors);
        sseStarted = true;
        let streamModel = reqModel;
        let collectedText = '';
        let collectedThoughts = '';
        let recorded = false;
        const recordUsage = () => {
          if (recorded) return {};
          recorded = true;
          return usage.recordCompleted(
            streamModel, promptTokens,
            estimateTokens(collectedText), estimateTokens(collectedThoughts),
          );
        };
        const writeChunk = (delta, finishReason = null, extra = {}) => {
          if (res.writableEnded || res.destroyed) return;
          res.write(`data: ${JSON.stringify({
            id: completionId, object: 'chat.completion.chunk', created,
            model: streamModel,
            choices: [{ index: 0, delta, finish_reason: finishReason }],
            ...extra,
          })}\n\n`);
        };
        try {
          const gen = await runStatelessGenerateStream({
            prompt,
            images,
            requestedModel: reqModel,
            thinkingMode: resolvedMode,
            jsonMode: useJson,
            jsonSchema,
            liveModels: live.ids,
            signal: clientCtrl.signal,
            onStart: (info) => {
              streamModel = info.model;
              writeChunk({ role: 'assistant', content: '' });
            },
            onDelta: ({ text, thoughts }) => {
              collectedText += text;
              collectedThoughts += thoughts;
              const delta = {};
              if (thoughts) delta.reasoning_content = thoughts;
              if (text) delta.content = text;
              writeChunk(delta);
            },
          });
          streamModel = gen.model;
          collectedText = gen.text;
          collectedThoughts = gen.thoughts;
          const reasoningTokens = estimateTokens(collectedThoughts);
          const completionTokens = estimateTokens(collectedText) + reasoningTokens;
          recordUsage();
          writeChunk({}, 'stop', {
            usage: {
              prompt_tokens: promptTokens,
              completion_tokens: completionTokens,
              total_tokens: promptTokens + completionTokens,
            },
          });
          if (!res.writableEnded) {
            res.write('data: [DONE]\n\n');
            res.end();
          }
        } catch (err) {
          recordUsage();
          if (isAbortError(err) || res.destroyed || res.writableEnded) return;
          const status = errorStatus(err);
          res.write(`data: ${JSON.stringify({
            error: {
              message: errorDetail(err),
              type: openAiErrorType(status),
              param: null,
              code: err.code || null,
            },
          })}\n\n`);
          res.write('data: [DONE]\n\n');
          res.end();
        }
        return;
      }
      const gen = await runStatelessGenerate({
        prompt,
        images,
        requestedModel: reqModel,
        thinkingMode: resolvedMode,
        jsonMode: useJson,
        jsonSchema,
        liveModels: live.ids,
        signal: clientCtrl.signal,
      });
      const reasoningTokens = gen.thoughts ? estimateTokens(gen.thoughts) : 0;
      const rawCompletionTokens = estimateTokens(gen.text);
      const completionTokens = rawCompletionTokens + reasoningTokens;
      const headers = usage.recordCompleted(
        gen.model, promptTokens, rawCompletionTokens, reasoningTokens,
      );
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
      if (isAbortError(err) || res.destroyed || res.writableEnded) return;
      if (sseStarted) { try { res.end(); } catch { /* ignore */ } return; }
      const status = errorStatus(err);
      openAiError(res, cors, status, errorDetail(err), err.code || null, err.headers || {});
    }
    return;
  }

  // -- Claude protocol ------------------------------------------------------
  if (method === 'POST' && pathname === '/v1/messages/count_tokens') {
    if (!isAuthenticated(req, url)) {
      claudeError(res, cors, 401, UNAUTHORIZED_401);
      return;
    }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      claudeError(res, cors, 400, 'Invalid JSON body.');
      return;
    }
    const { prompt } = await extractClaudePrompt(isPlainObject(body) ? body : {}, { withImages: false });
    sendJson(res, 200, { input_tokens: estimateTokens(prompt) }, cors);
    return;
  }
  if (method === 'POST' && pathname === '/v1/messages') {
    if (!isAuthenticated(req, url)) {
      claudeError(res, cors, 401, UNAUTHORIZED_401);
      return;
    }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      claudeError(res, cors, 400, 'Invalid JSON body.');
      return;
    }
    if (!isPlainObject(body) || !Array.isArray(body.messages) || !body.messages.length) {
      claudeError(res, cors, 400, "Field 'messages' must be a non-empty array.");
      return;
    }
    const clientCtrl = clientAbortController(res);
    let sseStarted = false;
    try {
      await requireBackend();
      const { prompt, images } = await extractClaudePrompt(body, { signal: clientCtrl.signal });
      if (!prompt) {
        claudeError(res, cors, 400, 'Messages contain no text prompt.');
        return;
      }
      if (totalImageBytes(images) > MAX_TOTAL_BYTES) {
        claudeError(res, cors, 413, 'Total image payload exceeds 20 MB limit.');
        return;
      }
      const reqModel = String(body.model || 'gemini-2.5-flash').trim() || 'gemini-2.5-flash';
      const resolvedMode = resolveClaudeThinkingMode(body, reqModel);
      const inTok = estimateTokens(prompt);
      try {
        checkReserveOrThrow(reqModel, inTok);
      } catch (err) {
        claudeError(res, cors, 429, err.message, err.headers || {});
        return;
      }
      const live = await liveModelIds();
      const msgId = newId('msg_');
      if (body.stream) {
        // True incremental streaming: message_start, then thinking /
        // text content blocks opened and delta'd as upstream arrives.
        startSse(res, cors);
        sseStarted = true;
        const fmt = (evt, data) => {
          if (!res.writableEnded && !res.destroyed) {
            res.write(`event: ${evt}\ndata: ${JSON.stringify(data)}\n\n`);
          }
        };
        let streamModel = reqModel;
        let collectedText = '';
        let collectedThoughts = '';
        let recorded = false;
        const recordUsage = () => {
          if (recorded) return;
          recorded = true;
          usage.recordCompleted(
            streamModel, inTok,
            estimateTokens(collectedText), estimateTokens(collectedThoughts),
          );
        };
        let blockIdx = -1;
        let openBlock = null; // 'thinking' | 'text' | null
        const closeBlock = () => {
          if (openBlock === null) return;
          fmt('content_block_stop', { type: 'content_block_stop', index: blockIdx });
          openBlock = null;
        };
        const openBlockOf = (kind) => {
          if (openBlock === kind) return;
          closeBlock();
          blockIdx += 1;
          openBlock = kind;
          fmt('content_block_start', {
            type: 'content_block_start',
            index: blockIdx,
            content_block: kind === 'thinking'
              ? { type: 'thinking', thinking: '' }
              : { type: 'text', text: '' },
          });
        };
        try {
          const gen = await runStatelessGenerateStream({
            prompt,
            images,
            requestedModel: reqModel,
            thinkingMode: resolvedMode,
            liveModels: live.ids,
            signal: clientCtrl.signal,
            onStart: (info) => {
              streamModel = info.model;
              fmt('message_start', {
                type: 'message_start',
                message: {
                  id: msgId, type: 'message', role: 'assistant', model: streamModel,
                  content: [], stop_reason: null, stop_sequence: null,
                  usage: { input_tokens: inTok, output_tokens: 0 },
                },
              });
            },
            onDelta: ({ text, thoughts }) => {
              if (thoughts) {
                collectedThoughts += thoughts;
                openBlockOf('thinking');
                fmt('content_block_delta', {
                  type: 'content_block_delta', index: blockIdx,
                  delta: { type: 'thinking_delta', thinking: thoughts },
                });
              }
              if (text) {
                collectedText += text;
                openBlockOf('text');
                fmt('content_block_delta', {
                  type: 'content_block_delta', index: blockIdx,
                  delta: { type: 'text_delta', text },
                });
              }
            },
          });
          streamModel = gen.model;
          collectedText = gen.text;
          collectedThoughts = gen.thoughts;
          if (openBlock === null) openBlockOf('text');
          closeBlock();
          const outTok = estimateTokens(collectedText) + estimateTokens(collectedThoughts);
          recordUsage();
          fmt('message_delta', {
            type: 'message_delta',
            delta: { stop_reason: 'end_turn', stop_sequence: null },
            usage: { output_tokens: outTok },
          });
          fmt('message_stop', { type: 'message_stop' });
          if (!res.writableEnded) res.end();
        } catch (err) {
          recordUsage();
          if (isAbortError(err) || res.destroyed || res.writableEnded) return;
          const status = errorStatus(err);
          fmt('error', {
            type: 'error',
            error: { type: claudeErrorType(status), message: errorDetail(err) },
          });
          if (!res.writableEnded) res.end();
        }
        return;
      }
      const gen = await runStatelessGenerate({
        prompt,
        images,
        requestedModel: reqModel,
        thinkingMode: resolvedMode,
        liveModels: live.ids,
        signal: clientCtrl.signal,
      });
      const rawOutTok = estimateTokens(gen.text);
      const thoughtTok = gen.thoughts ? estimateTokens(gen.thoughts) : 0;
      const outTok = rawOutTok + thoughtTok;
      const headers = usage.recordCompleted(gen.model, inTok, rawOutTok, thoughtTok);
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
      if (isAbortError(err) || res.destroyed || res.writableEnded) return;
      if (sseStarted) { try { res.end(); } catch { /* ignore */ } return; }
      claudeError(res, cors, errorStatus(err), errorDetail(err), err.headers || {});
    }
    return;
  }

  // -- Gemini-native protocol ----------------------------------------------
  if (method === 'GET' && (pathname === '/v1beta/models' || pathname === '/gemini/v1beta/models')) {
    if (!isAuthenticated(req, url)) {
      geminiError(res, cors, 401, UNAUTHORIZED_401);
      return;
    }
    const payload = await apiModelsPayload();
    sendJson(res, 200, { models: payload.models.map(geminiModelObject) }, cors);
    return;
  }
  const geminiGetMatch = pathname.match(/^\/(?:gemini\/)?v1beta\/models\/(.+)$/);
  if (method === 'GET' && geminiGetMatch) {
    if (!isAuthenticated(req, url)) {
      geminiError(res, cors, 401, UNAUTHORIZED_401);
      return;
    }
    const rawId = decodeURIComponent(geminiGetMatch[1]).trim().replace(/^models\//, '');
    const payload = await apiModelsPayload();
    const match = payload.models.find((m) => m.id === rawId);
    if (!match) {
      geminiError(res, cors, 404, `Model models/${rawId} not found.`);
      return;
    }
    sendJson(res, 200, geminiModelObject(match), cors);
    return;
  }
  const geminiPostMatch = pathname.match(/^\/(?:gemini\/)?v1beta\/models\/(.+)$/);
  if (method === 'POST' && geminiPostMatch) {
    if (!isAuthenticated(req, url)) {
      geminiError(res, cors, 401, UNAUTHORIZED_401);
      return;
    }
    const modelAction = decodeURIComponent(geminiPostMatch[1]);
    if (!modelAction.includes(':')) {
      geminiError(res, cors, 400,
        'Invalid Gemini endpoint. Use /v1beta/models/{model}:generateContent or :streamGenerateContent.');
      return;
    }
    const colon = modelAction.lastIndexOf(':');
    const reqModel = modelAction.slice(0, colon).trim() || 'gemini-2.5-flash';
    const action = modelAction.slice(colon + 1).trim();
    if (!['generateContent', 'streamGenerateContent'].includes(action)) {
      geminiError(res, cors, 404, `Unsupported action :${action}.`);
      return;
    }
    let body;
    try {
      body = await readJson();
    } catch (err) {
      geminiError(res, cors, 400, 'Invalid JSON body.');
      return;
    }
    const contents = isPlainObject(body) && Array.isArray(body.contents) ? body.contents : [];
    if (!contents.length) {
      geminiError(res, cors, 400, "Field 'contents' must be a non-empty array.");
      return;
    }
    const clientCtrl = clientAbortController(res);
    let sseStarted = false;
    try {
      await requireBackend();
      const { prompt, images } = await extractGeminiPrompt(body, { signal: clientCtrl.signal });
      if (!prompt) {
        geminiError(res, cors, 400, 'Contents contain no text prompt.');
        return;
      }
      if (totalImageBytes(images) > MAX_TOTAL_BYTES) {
        geminiError(res, cors, 413, 'Total image payload exceeds 20 MB limit.');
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
        geminiError(res, cors, 429, err.message, err.headers || {});
        return;
      }
      const live = await liveModelIds();
      if (action === 'streamGenerateContent') {
        // True incremental streaming: one GenerateContentResponse
        // chunk per upstream delta, final chunk carries usage.
        startSse(res, cors);
        sseStarted = true;
        let streamModel = reqModel;
        let collectedText = '';
        let collectedThoughts = '';
        let recorded = false;
        const recordUsage = () => {
          if (recorded) return;
          recorded = true;
          usage.recordCompleted(
            streamModel, inTok,
            estimateTokens(collectedText), estimateTokens(collectedThoughts),
          );
        };
        const writeChunk = (parts, extra = {}) => {
          if (res.writableEnded || res.destroyed) return;
          res.write(`data: ${JSON.stringify({
            candidates: [{ content: { role: 'model', parts }, index: 0 }],
            modelVersion: streamModel,
            ...extra,
          })}\n\n`);
        };
        try {
          const gen = await runStatelessGenerateStream({
            prompt,
            images,
            requestedModel: reqModel,
            thinkingMode: resolvedMode,
            jsonMode: useJson,
            jsonSchema,
            liveModels: live.ids,
            signal: clientCtrl.signal,
            onStart: (info) => { streamModel = info.model; },
            onDelta: ({ text, thoughts }) => {
              const parts = [];
              if (thoughts) {
                collectedThoughts += thoughts;
                parts.push({ text: thoughts, thought: true });
              }
              if (text) {
                collectedText += text;
                parts.push({ text });
              }
              if (parts.length) writeChunk(parts);
            },
          });
          streamModel = gen.model;
          collectedText = gen.text;
          collectedThoughts = gen.thoughts;
          const thoughtTok = estimateTokens(collectedThoughts);
          const outTok = estimateTokens(collectedText);
          recordUsage();
          const usageMeta = {
            promptTokenCount: inTok,
            candidatesTokenCount: outTok,
            totalTokenCount: inTok + outTok + thoughtTok,
          };
          if (thoughtTok) usageMeta.thoughtsTokenCount = thoughtTok;
          if (!res.writableEnded && !res.destroyed) {
            res.write(`data: ${JSON.stringify({
              candidates: [{
                content: { role: 'model', parts: [] },
                finishReason: 'STOP',
                index: 0,
              }],
              usageMetadata: usageMeta,
              modelVersion: streamModel,
            })}\n\n`);
            res.end();
          }
        } catch (err) {
          recordUsage();
          if (isAbortError(err) || res.destroyed || res.writableEnded) return;
          const status = errorStatus(err);
          res.write(`data: ${JSON.stringify({
            error: { code: status, message: errorDetail(err), status: geminiErrorStatus(status) },
          })}\n\n`);
          res.end();
        }
        return;
      }
      const gen = await runStatelessGenerate({
        prompt,
        images,
        requestedModel: reqModel,
        thinkingMode: resolvedMode,
        jsonMode: useJson,
        jsonSchema,
        liveModels: live.ids,
        signal: clientCtrl.signal,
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
      sendJson(res, 200, {
        candidates: [{
          content: { role: 'model', parts },
          finishReason: 'STOP',
          index: 0,
        }],
        usageMetadata: usageMeta,
        modelVersion: gen.model,
      }, { ...cors, ...headers });
    } catch (err) {
      if (isAbortError(err) || res.destroyed || res.writableEnded) return;
      if (sseStarted) { try { res.end(); } catch { /* ignore */ } return; }
      geminiError(res, cors, errorStatus(err), errorDetail(err), err.headers || {});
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
  // Panel e-Passport session: login_needed / sitekey / credentials_saved
  // / verification_required for the shared portal session. Identity
  // guard above (Admin session or active panel device token only) +
  // per-actor rate limit; no username/phone/token detail is returned.
  if (pathname === '/api/nid/epassport/session' && method === 'GET') {
    const { status, payload } = await epassportPanelSession();
    sendJson(res, status, payload, cors);
    return;
  }
  // Panel e-Passport login: {captcha_token, verification_code?} only,
  // refreshing the shared session with the saved credentials. A
  // username/password field is rejected, never accepted or logged.
  if (pathname === '/api/nid/epassport/login' && method === 'POST') {
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, {
        ok: false,
        error: 'Invalid JSON body.',
        code: 'bad_request',
        login_needed: true,
        sitekey: EPASSPORT_HCAPTCHA_SITEKEY,
        verification_required: false,
      }, cors);
      return;
    }
    const { status, payload } = await epassportPanelLogin(body);
    sendJson(res, status, payload, cors);
    return;
  }
  // e-Passport NID check: {nid, dob} or {nid, day, month, year};
  // BRN twin POST /api/brn/epassport: {brn, dob} (17 digits starting
  // with the DOB year). Optional
  // x-epassport-key gate (panel check key, else EPASSPORT_CHECK_KEY);
  // panel config + session state in MongoDB. A valid EPASSPORT_API_KEY
  // (identity guard above) is sufficient on its own. Failures a fresh
  // login can fix carry login_needed:true + sitekey for the panel login.
  if ((pathname === '/api/nid/epassport' || pathname === '/api/brn/epassport')
    && method === 'POST') {
    let body;
    try {
      body = await readJson();
    } catch (err) {
      const status = err && err.status === 413 ? 413 : 400;
      sendJson(res, status, { ok: false, error: 'Invalid JSON body.', code: 'bad_request' }, cors);
      return;
    }
    const checkFn = pathname === '/api/brn/epassport'
      ? epassportBrnCheck : epassportNidCheck;
    const { status, payload } = await checkFn(body, {
      checkKey: req.headers['x-epassport-key'],
      apiKeyAuthorized: String(identityActor || '').startsWith('epassport-api-key:'),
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
      // New eTIN login-session flow when configured in Admin; the old
      // VerifyMobileAgainstNid flow remains only as the unconfigured
      // fallback. A configured-but-blocked session surfaces its exact
      // needs-admin-login reason instead of silently falling back.
      const result = await incometaxConfigured()
        ? await incometaxMobileCheck(body, { includeProfile: hasAdminSession(req) })
        : await mobileNidCheck(body);
      sendJson(res, 200, { ok: true, ...result }, cors);
    } catch (err) {
      sendJson(res, errorStatus(err), {
        ok: false, error: errorDetail(err), code: err.code || 'upstream_error',
        upstream: err.upstream || null,
      }, cors);
    }
    return;
  }

  // FC Bhata benefit check: {type:'nid'|'brn', id, dob}. Same identity
  // guard (Admin session or panel device token only, /api/nid/ path).
  if (pathname === '/api/nid/benefit' && method === 'POST') {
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
      const result = await benefitCheck(body);
      sendJson(res, 200, { ok: true, ...result }, cors);
    } catch (err) {
      sendJson(res, errorStatus(err), { ok: false, error: errorDetail(err), code: err.code || 'upstream_error' }, cors);
    }
    return;
  }


  // BDRIS BRN verification, selectable method: eVerify (default,
  // everify flow) or search (bdris.gov.bd search-by-ubrn-and-dob,
  // BRN+DOB only, direct JSON) via method:'search' here or
  // POST /api/brn/search (auto captcha OCR, panel path); legacy
  // captcha trio stays separate. Visible-captcha session flow for
  // the playground: POST /api/brn/search/start shows the captcha,
  // /guess OCR-prefills it at the same time (editable by hand),
  // /submit posts {session_id, brn, dob, captcha}; a wrong captcha
  // answers captcha_wrong with a fresh session_id + captcha_image.
  // {brn, dob, name_en, mobile} (upstream aliases accountNo/date/
  // nameEn/mobileNo also accepted; recordType BIRTH|DEATH). Server
  // solves the ALTCHA proof of work, posts the verification, OCRs
  // the PDF report image, and returns the structured record plus
  // the legacy BRN data shape. Same identity guard as above (Admin
  // session or panel device token only, /api/brn/ path); the legacy
  // captcha flow (/api/brn/start|guess|validate) is unchanged.
  if ((pathname === '/api/brn/verify' || pathname === '/api/brn/search'
    || pathname === '/api/brn/search/start'
    || pathname === '/api/brn/search/guess'
    || pathname === '/api/brn/search/submit') && method === 'POST') {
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
    if (pathname.startsWith('/api/brn/search/') && !identityConfigured()) {
      sendJson(res, 500, {
        ok: false,
        error: 'identity check not configured (IDENTITY_SESSION_SECRET or APP_PASSWORD)',
        code: 'not_configured',
      }, cors);
      return;
    }
    try {
      const { status, payload } = pathname === '/api/brn/search'
        ? await bdrisSearch(body)
        : pathname === '/api/brn/search/start' ? await bdrisSearchStart()
        : pathname === '/api/brn/search/guess' ? await bdrisSearchGuess(body)
        : pathname === '/api/brn/search/submit' ? await bdrisSearchSubmit(body)
        : await bdrisVerify(body);
      sendJson(res, status, payload, cors);
    } catch (err) {
      sendJson(res, errorStatus(err), {
        ok: false,
        error: errorDetail(err),
        code: err.code || 'upstream_error',
        ...(err.stage ? { stage: err.stage } : {}),
        ...(err.fieldErrors ? { fieldErrors: err.fieldErrors } : {}),
        // Wrong visible captcha: fresh session + image to retype.
        ...(err.session_id ? { session_id: err.session_id } : {}),
        ...(err.captcha_image ? { captcha_image: err.captcha_image } : {}),
      }, cors);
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
      '/api/admin/epassport/login', '/api/admin/epassport/credentials',
      '/api/admin/epassport/credentials/remove',
      '/api/admin/epassport/api-keys',
      '/api/admin/incometax', '/api/admin/incometax/login',
      '/api/admin/incometax/otp', '/api/admin/incometax/otp/resend',
      '/api/admin/incometax/credentials', '/api/admin/incometax/seed',
      '/api/admin/incometax/reset', '/api/admin/incometax/profiles',
      '/api/admin/incometax/proxy', '/api/admin/incometax/proxy/test',
      '/api/admin/incometax/proxy/clear',
      '/api/admin/incometax/proxy/bulk/test',
      '/api/admin/incometax/proxy/bulk/save',
      '/api/generate', '/api/generate/fast', '/v1/chat/completions',
      '/v1/messages', '/v1/messages/count_tokens', '/v1beta/models',
      '/gemini/v1beta/models', '/api/nid/health', '/api/brn/health',
      '/api/nid/start', '/api/brn/start', '/api/nid/guess', '/api/brn/guess',
      '/api/nid/validate', '/api/brn/validate', '/api/brn/verify', '/api/brn/search',
      '/api/brn/search/start', '/api/brn/search/guess', '/api/brn/search/submit',
      '/api/nid/epassport', '/api/brn/epassport',
      '/api/nid/epassport/session', '/api/nid/epassport/login',
      '/api/nid/mobile', '/api/nid/benefit',
      '/api/device/activate', '/api/device/status', '/api/device/event',
      '/api/device/heartbeat', '/api/device/socket', '/api/ai/socket',
      '/api/admin/devices', '/api/admin/device-groups', '/api/device/groups',
      '/api/admin/chat/unread', '/api/device/chat/unread',
      '/api/admin/chat/settings',
      '/api/admin/public', '/api/device/public',
      '/api/admin/dm', '/api/device/dm',
    ]);
    if (knownPaths.has(pathname)
      || /^\/api\/admin\/devices\/[^/]+(?:\/(?:regenerate|unbind|epassport-api-key))?$/.test(pathname)
      || /^\/api\/admin\/device-groups\/[^/]+(?:\/(?:members(?:\/[^/]+)?|(?:voice-)?messages(?:\/.+)?))?$/.test(pathname)
      || /^\/api\/device\/groups\/[^/]+(?:\/(?:voice-)?messages(?:\/.+)?)?$/.test(pathname)
      || /^\/api\/(?:admin|device)\/public\/messages(?:\/.+)?$/.test(pathname)
      || /^\/api\/(?:admin|device)\/dm\/[^/]+\/messages(?:\/.+)?$/.test(pathname)
      || /^\/api\/admin\/family-card\/submissions\/[^/]+$/.test(pathname)
      || pathname === '/api/admin/family-card'
      || /^\/api\/admin\/family-card\/fcfam_[a-f0-9]{64}(?:\/(?:json|thumb|photo\/(?:image|signature|house_image)))?$/.test(pathname)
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
// Redeploy/startup: download chat data (groups/messages/devices)
// from Mongo into RAM in the BACKGROUND; background queue syncs
// new data back. Do not block listen on it (was up to 15 s of
// dead startup): every chat read/write awaits the same
// single-flight cache load, so early chat calls just wait for
// the load they need while health/other APIs serve at once.
void Promise.race([
  chatWarmCache(),
  new Promise((resolve) => setTimeout(() => resolve(null), 15000)),
]).then((warmed) => {
  console.log('[geminiweb] chat RAM cache warm:',
    warmed ? JSON.stringify(warmed.counts) : 'timeout/unavailable');
}).catch(() => {
  console.log('[geminiweb] chat RAM cache warm failed; lazy load');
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
  startIncometaxTokenWorker();
  // Family registry retention: NID/extraction pictures after
  // 1 day, full family data after 3 days (hourly cleanup).
  startFamilyCardRegistryRetentionWorker();
});

function shutdown(signal) {
  console.log(`[geminiweb] ${signal} — shutting down`);
  deviceSocketHub.closeAll();
  aiSocketHub.closeAll();
  stopEpassportTokenWorker();
  stopIncometaxTokenWorker();
  stopFamilyCardRegistryRetentionWorker();
  stopBackendStateWorker();
  // Best-effort final snapshot while the backend (pool check + WAL) is
  // still up; bounded so shutdown never hangs on MongoDB.
  const finalSnapshot = backupBackendState({ reason: 'shutdown' }).catch(() => {});
  server.close(async () => {
    try {
      await Promise.race([
        Promise.all([usage.flushPersist(), flushCookieWrites(), finalSnapshot, chatFlushPersistence(3500)]),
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
