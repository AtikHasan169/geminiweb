// Management of the gemini-web2api-go backend binary.
// The binary is the known-working Gemini Web implementation (from
// magpie-gemini-web's pinned release v4.33.1-magpie.2). This module downloads
// it (SHA-256 verified), writes its config/secrets, starts it, polls until
// it answers, and speaks to its OpenAI-compatible /v1 API and its
// /admin/api/* API. No Gemini Web protocol is reimplemented here.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import {
  BACKEND_BASE,
  BACKEND_BASE_URL,
  BACKEND_LINUX_X64_ASSET,
  BACKEND_LINUX_X64_SHA256,
  BACKEND_MODEL_TIMEOUT_MS,
  BACKEND_ORIGIN,
  BACKEND_PORT,
  BACKEND_START_TIMEOUT_MS,
  BINARY_PATH,
  DATA_DIR,
  UPSTREAM_BASE_URL,
  UPSTREAM_LINUX_X64_ASSET,
  UPSTREAM_LINUX_X64_SHA256,
  dataPath,
} from './config.mjs';
import { restoreBackendState } from './backend-state.mjs';

const CONFIG_NAME = 'config.json';
const SECRETS_NAME = 'secrets.json';
const DB_NAME = 'gemini.db';
const LOG_NAME = 'backend.log';
const PID_NAME = 'backend.pid';

let child = null;
let ensurePromise = null;

function sha256File(file) {
  const hash = crypto.createHash('sha256');
  hash.update(fs.readFileSync(file));
  return hash.digest('hex');
}

function binDir() {
  return path.dirname(BINARY_PATH);
}

export function binaryExists() {
  try {
    return fs.statSync(BINARY_PATH).isFile();
  } catch {
    return false;
  }
}

async function downloadTo(url, destTmp) {
  const res = await fetch(url, { signal: AbortSignal.timeout(120_000) });
  if (!res.ok) throw new Error(`download failed: HTTP ${res.status} for ${url}`);
  const buf = Buffer.from(await res.arrayBuffer());
  fs.writeFileSync(destTmp, buf);
  return buf;
}

// Verify a downloaded file's SHA-256, then install it as the binary.
export function installBinaryFile(tmpPath, expectedSha256, dest = BINARY_PATH) {
  const got = sha256File(tmpPath);
  if (got !== expectedSha256) {
    throw new Error(`SHA256 checksum mismatch: expected ${expectedSha256}, got ${got}`);
  }
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.renameSync(tmpPath, dest);
  fs.chmodSync(dest, 0o700);
  return { ok: true, path: dest, sha256: got };
}

// Download the linux-x64 binary and verify its SHA-256. Magpie release
// first, upstream zexadev release as fallback.
export async function downloadBinary() {
  fs.mkdirSync(binDir(), { recursive: true });
  const tmp = path.join(binDir(), `.gemini-web2api-go.tmp.${Date.now()}.${crypto.randomBytes(4).toString('hex')}`);
  const attempts = [
    { url: BACKEND_BASE_URL + BACKEND_LINUX_X64_ASSET, sha256: BACKEND_LINUX_X64_SHA256 },
    { url: UPSTREAM_BASE_URL + UPSTREAM_LINUX_X64_ASSET, sha256: UPSTREAM_LINUX_X64_SHA256 },
  ];
  let lastError = null;
  for (const { url, sha256 } of attempts) {
    try {
      await downloadTo(url, tmp);
      return installBinaryFile(tmp, sha256);
    } catch (err) {
      lastError = err;
      try { fs.unlinkSync(tmp); } catch { /* ignore */ }
    }
  }
  throw lastError || new Error('binary download failed');
}

export async function ensureBinary() {
  if (binaryExists()) {
    // A pre-existing binary is trusted only if it matches a pinned hash, or
    // if it was explicitly provided via GEMINIWEB_BINARY_PATH (tests).
    if (process.env.GEMINIWEB_BINARY_PATH) return { ok: true, path: BINARY_PATH, cached: true };
    const got = sha256File(BINARY_PATH);
    if (got === BACKEND_LINUX_X64_SHA256 || got === UPSTREAM_LINUX_X64_SHA256) {
      return { ok: true, path: BINARY_PATH, cached: true };
    }
    // Hash mismatch: re-download.
  }
  return downloadBinary();
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return null;
  }
}

function writeJsonSecure(file, obj) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(obj, null, 2));
  fs.chmodSync(file, 0o600);
}

// Create config.json / secrets.json if missing (magpie defaults).
export function ensureDataFiles() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const configFile = dataPath(CONFIG_NAME);
  let config = readJson(configFile);
  if (!config || config.host !== '127.0.0.1' || !Number.isInteger(config.port)) {
    config = {
      host: '127.0.0.1',
      port: BACKEND_PORT,
      log_requests: false,
      multi_turn: false,
      temporary_chat: true,
    };
    writeJsonSecure(configFile, config);
  }
  const secretsFile = dataPath(SECRETS_NAME);
  let secrets = readJson(secretsFile);
  if (!secrets || typeof secrets.apiKey !== 'string' || typeof secrets.adminToken !== 'string') {
    secrets = {
      apiKey: 'gw_' + crypto.randomBytes(32).toString('hex'),
      adminToken: crypto.randomBytes(32).toString('hex'),
    };
    writeJsonSecure(secretsFile, secrets);
  }
  return { config, secrets };
}

export function readLocalSetup() {
  const config = readJson(dataPath(CONFIG_NAME));
  const secrets = readJson(dataPath(SECRETS_NAME));
  if (!config || !secrets) return null;
  const origin = `http://127.0.0.1:${config.port}`;
  return {
    origin,
    baseURL: `${origin}/v1`,
    apiKey: secrets.apiKey,
    adminToken: secrets.adminToken,
    config,
  };
}

// Probe the backend: 'up' (answers with our key), 'foreign' (answers, wrong
// key), 'down' (no answer).
export async function backendState(setup) {
  try {
    const res = await fetch(`${setup.baseURL}/models`, {
      headers: { Authorization: `Bearer ${setup.apiKey}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(2000),
    });
    if (res.ok) return 'up';
    return 'foreign';
  } catch {
    return 'down';
  }
}

function launchArgs(setup) {
  return [
    '--config', dataPath(CONFIG_NAME),
    '--db', dataPath(DB_NAME),
  ];
}

function spawnBackend(setup) {
  const logFd = fs.openSync(dataPath(LOG_NAME), 'a');
  const env = { ...process.env, API_KEY: setup.apiKey, ADMIN_TOKEN: setup.adminToken };
  const isScript = BINARY_PATH.endsWith('.mjs') || BINARY_PATH.endsWith('.js');
  const cmd = isScript ? process.execPath : BINARY_PATH;
  const args = isScript ? [BINARY_PATH, ...launchArgs(setup)] : launchArgs(setup);
  const proc = spawn(cmd, args, {
    env,
    detached: true,
    stdio: ['ignore', logFd, logFd],
    windowsHide: true,
  });
  fs.writeFileSync(dataPath(PID_NAME), String(proc.pid));
  proc.unref();
  return proc;
}

async function waitForUp(setup, timeoutMs = BACKEND_START_TIMEOUT_MS) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if ((await backendState(setup)) === 'up') return true;
    await new Promise((r) => setTimeout(r, 300));
  }
  return false;
}

// Ensure the backend binary is downloaded and running. Idempotent; concurrent
// callers share one in-flight attempt.
export async function ensureBackend(options = {}) {
  if (ensurePromise) return ensurePromise;
  ensurePromise = (async () => {
    await ensureBinary();
    const setup = ensureDataFiles();
    const local = readLocalSetup();
    if (!local) throw new Error('backend setup could not be read');
    const state = await backendState(local);
    if (state === 'up') {
      // Already running on this DB: load snapshot metadata only, never
      // swap DB files under a live backend.
      await restoreBackendState({ ...options.backendState, backendRunning: true });
      return local;
    }
    if (state === 'foreign') {
      throw new Error(`${local.origin} is already used by another service; change "port" in config.json`);
    }
    // Cold start: download the backend DB state (rotated cookie pool)
    // from MongoDB into the ephemeral data dir BEFORE spawning, so the
    // backend starts from it. Absent/corrupt snapshot or unreachable
    // MongoDB never blocks the spawn: the cookie-record seed sync in
    // server.mjs remains the fallback.
    await restoreBackendState(options.backendState || {});
    child = spawnBackend(local);
    const up = await waitForUp(local);
    if (!up) {
      try { process.kill(-child.pid, 'SIGTERM'); } catch { /* ignore */ }
      throw new Error(`Gemini Web backend did not start within ${BACKEND_START_TIMEOUT_MS / 1000}s; see ${dataPath(LOG_NAME)}`);
    }
    return local;
  })();
  try {
    return await ensurePromise;
  } finally {
    ensurePromise = null;
  }
}

// Call the backend's OpenAI-compatible /v1 API (Bearer apiKey).
export async function backendRequest(pathname, { method = 'GET', body = null, timeoutMs = 0, stream = false, signal = null } = {}) {
  const setup = readLocalSetup();
  if (!setup) throw new Error('backend is not configured');
  const headers = {
    Authorization: `Bearer ${setup.apiKey}`,
    // Stream calls must say so: with Accept: application/json the
    // backend may buffer the whole answer and send it as one delta.
    // identity encoding keeps any compression layer from coalescing
    // small SSE frames into one block.
    Accept: stream ? 'text/event-stream' : 'application/json',
    ...(stream ? { 'Accept-Encoding': 'identity' } : {}),
  };
  let payload;
  if (body !== null && body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const init = { method, headers, redirect: 'error' };
  if (payload !== undefined) init.body = payload;
  if (stream) {
    // Stream timeout bounds time-to-headers only; once chunks flow the
    // caller's relay/cancel owns the body lifetime. A whole-body timeout
    // would kill long legitimate streams.
    const ctrl = new AbortController();
    const timer = timeoutMs > 0
      ? setTimeout(() => ctrl.abort(new DOMException('The operation timed out.', 'TimeoutError')), timeoutMs)
      : null;
    init.signal = signal ? AbortSignal.any([signal, ctrl.signal]) : ctrl.signal;
    try {
      return await fetch(`${setup.baseURL}${pathname}`, init);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  const signals = [];
  if (timeoutMs > 0) signals.push(AbortSignal.timeout(timeoutMs));
  if (signal) signals.push(signal);
  if (signals.length) init.signal = signals.length === 1 ? signals[0] : AbortSignal.any(signals);
  return fetch(`${setup.baseURL}${pathname}`, init);
}

// Call the backend's admin API (Bearer adminToken).
export async function adminRequest(pathname, { method = 'GET', body = null, timeoutMs = 60_000 } = {}) {
  const setup = readLocalSetup();
  if (!setup) throw new Error('backend is not configured');
  const headers = { Authorization: `Bearer ${setup.adminToken}` };
  let payload;
  if (body !== null && body !== undefined) {
    headers['Content-Type'] = 'application/json';
    payload = typeof body === 'string' ? body : JSON.stringify(body);
  }
  const res = await fetch(`${setup.origin}/admin/api/${pathname}`, {
    method,
    headers,
    body: payload,
    redirect: 'error',
    signal: AbortSignal.timeout(timeoutMs),
  });
  return res;
}

// Backend root status: GET / -> { version, models, ... }
export async function backendStatus() {
  const setup = readLocalSetup();
  if (!setup) return { status: 'not-configured' };
  try {
    const res = await fetch(`${setup.origin}/`, { signal: AbortSignal.timeout(2000) });
    if (!res.ok) return { status: 'down', httpStatus: res.status };
    const data = await res.json().catch(() => ({}));
    return { status: 'ok', version: data.version || 'unknown', models: data.models, capabilities: data.capabilities };
  } catch {
    return { status: 'down' };
  }
}

export async function listBackendModels() {
  const res = await backendRequest('/models', { timeoutMs: BACKEND_MODEL_TIMEOUT_MS });
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    const err = new Error(`backend /models failed: HTTP ${res.status} ${text.slice(0, 200)}`);
    err.status = res.status;
    throw err;
  }
  const data = await res.json();
  if (!data || !Array.isArray(data.data)) throw new Error('backend /models returned no data array');
  return data.data;
}

export function stopBackend() {
  if (child) {
    try { process.kill(-child.pid, 'SIGTERM'); } catch { try { child.kill('SIGTERM'); } catch { /* ignore */ } }
    child = null;
  }
  try {
    const pid = Number(fs.readFileSync(dataPath(PID_NAME), 'utf8').trim());
    if (pid) { try { process.kill(pid, 'SIGTERM'); } catch { /* ignore */ } }
  } catch { /* no pid file */ }
}
