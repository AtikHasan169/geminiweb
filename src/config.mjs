// Shared configuration and constants for geminiweb.
// All secrets come from environment variables; nothing secret is hardcoded here.
import { homedir } from 'node:os';
import path from 'node:path';

export const VERSION = '1.0.0';

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------
export const PORT = Number(process.env.PORT || 8080);

// ---------------------------------------------------------------------------
// Auth
// ---------------------------------------------------------------------------
// First non-empty wins, mirroring geminiwebapi's password env order.
// Values are cleaned the same way (strip + surrounding quotes removed).
function cleanEnv(value) {
  let v = String(value || '').trim();
  if (v.length >= 2 && ((v[0] === '"' && v.at(-1) === '"') || (v[0] === "'" && v.at(-1) === "'"))) {
    v = v.slice(1, -1).trim();
  }
  return v;
}

// APP_PASSWORD (or GATEWAY_PASSWORD) is the API/panel key only: it can
// call generate/models/identity but must never open Admin, because panel
// users hold it. ADMIN_PASSWORD is the Admin login only. When
// ADMIN_PASSWORD is unset the API key still opens Admin (legacy
// behaviour) and the Admin UI/status warns to set it.
export const APP_PASSWORD =
  cleanEnv(process.env.APP_PASSWORD) ||
  cleanEnv(process.env.GATEWAY_PASSWORD) ||
  cleanEnv(process.env.VITE_APP_PASSWORD) ||
  '';

export const ADMIN_PASSWORD = cleanEnv(process.env.ADMIN_PASSWORD);

// Owner API key for POST /api/nid/epassport only. When unset, that
// route keeps its existing Admin-session / panel-device-token auth.
export const EPASSPORT_API_KEY = cleanEnv(process.env.EPASSPORT_API_KEY);

export const SESSION_SECRET =
  cleanEnv(process.env.SESSION_SECRET) ||
  cleanEnv(process.env.COOKIE_ENCRYPTION_SECRET) ||
  '';

export const IDENTITY_SESSION_SECRET =
  cleanEnv(process.env.IDENTITY_SESSION_SECRET) || APP_PASSWORD;

// Session cookie issued at login; 30-day sliding TTL (refreshed on auth/status).
// Was 12 h (geminiwebapi parity) — caused daily auto-logout for the owner.
export const SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000;

// ---------------------------------------------------------------------------
// Upload limits (non-Vercel values from geminiwebapi: 20 MB total / 20 MB file)
// ---------------------------------------------------------------------------
export const MAX_TOTAL_BYTES = 20_000_000;
export const MAX_SINGLE_FILE_BYTES = 20_000_000;
export const ACCEPTED_IMAGE_MIMES = new Set(['image/jpeg', 'image/png', 'image/webp']);

// ---------------------------------------------------------------------------
// Usage / rate limits (same defaults as geminiwebapi)
// ---------------------------------------------------------------------------
export const RATE_LIMITS = {
  rpm: Number(process.env.RATE_LIMIT_RPM || 60),
  rpd: Number(process.env.RATE_LIMIT_RPD || 1500),
  tpm: Number(process.env.RATE_LIMIT_TPM || 250000),
  tpd: Number(process.env.RATE_LIMIT_TPD || 2000000),
};

// ---------------------------------------------------------------------------
// gemini-web2api-go backend binary (pinned from magpie-gemini-web
// lib/backend-release.json: v4.33.1-magpie.2)
// ---------------------------------------------------------------------------
export const BACKEND_VERSION = '4.33.1-magpie.2';
export const BACKEND_TAG = 'backend-v4.33.1-magpie.2';
export const BACKEND_REPO = 'BUKOWSKIREAL/magpie-gemini-web';
export const BACKEND_BASE_URL =
  `https://github.com/${BACKEND_REPO}/releases/download/${BACKEND_TAG}/`;
export const BACKEND_LINUX_X64_ASSET =
  'gemini-web2api-go_v4.33.1-magpie.2_linux_amd64';
export const BACKEND_LINUX_X64_SHA256 =
  'fdcc66a2efea30fc0d5c202f6d9ecfa054e06052903802c4fb0be09894c61ee4';
// Upstream fallback channel (zexadev/gemini-web2api-go v4.33.1).
export const UPSTREAM_BASE_URL =
  'https://github.com/zexadev/gemini-web2api-go/releases/download/v4.33.1/';
export const UPSTREAM_LINUX_X64_ASSET = 'gemini-web2api-go_v4.33.1_linux_amd64';
export const UPSTREAM_LINUX_X64_SHA256 =
  '62b783fd8bc20b8cb23710746369d00414cab4f869104dd18103249cb65b0c9d';

// Data dir: binary, config.json, secrets.json, gemini.db, logs, usage file.
export const DATA_DIR =
  process.env.GEMINIWEB_DATA_DIR ||
  path.join(process.cwd(), 'data');
export const BINARY_PATH =
  process.env.GEMINIWEB_BINARY_PATH ||
  path.join(DATA_DIR, 'bin', 'gemini-web2api-go');
export const BACKEND_PORT = Number(process.env.GEMINIWEB_BACKEND_PORT || 8083);
export const BACKEND_ORIGIN = `http://127.0.0.1:${BACKEND_PORT}`;
export const BACKEND_BASE = `${BACKEND_ORIGIN}/v1`;

// Backend timeouts (magpie defaults): generate 570 s, model list 10 s,
// backend start poll 20 s.
export const BACKEND_REQUEST_TIMEOUT_MS = 570_000;
export const BACKEND_MODEL_TIMEOUT_MS = 10_000;
export const BACKEND_START_TIMEOUT_MS = 20_000;

// Default generate behaviour.
export const DEFAULT_TEMPORARY =
  !['0', 'false', 'no', 'off'].includes(
    (process.env.GEMINI_TEMPORARY || 'true').trim().toLowerCase(),
  );
export const IDENTITY_OCR_MODEL =
  process.env.IDENTITY_OCR_MODEL || 'gemini-3.5-flash-lite';

// Identity check.
export const IDENTITY_SESSION_TTL_S = 600; // 10 min, stateless HMAC blob
export const IDENTITY_UPSTREAM_TIMEOUT_MS = 30_000;
export const IDENTITY_OCR_TIMEOUT_MS = 20_000;
export const NID_BASE_URL =
  process.env.NID_BASE_URL || 'https://services.nidw.gov.bd';
export const BRN_BASE_URL =
  process.env.BRN_BASE_URL || 'https://everify.bdris.gov.bd';
export const TIN_BASE_URL =
  process.env.TIN_BASE_URL || 'https://secure.incometax.gov.bd';

export function dataPath(name) {
  return path.join(DATA_DIR, name);
}

export function homeDataDir() {
  return DATA_DIR;
}

export { homedir };
