# geminiweb — Gemini Gateway

A Gemini Web wrapper API + playground dashboard, hosted on **Railway only**.
Same features as `geminiwebapi`, rebuilt on a different engine: instead of
reimplementing the Gemini Web protocol, this server downloads, verifies and
runs the known-working **`gemini-web2api-go`** binary (v4.33.1-magpie.2, the
engine behind `magpie-gemini-web`) and forwards requests to its
OpenAI-compatible `/v1` API. Photos go through the binary too, which is the
whole point — the Python reimplementation's image path hangs.

## What it serves

| Route | What it does |
|---|---|
| `GET /` | Playground dashboard (model picker, chat, photo attach, streaming, API key field, admin, docs) |
| `GET /api/health` | `{status, maxUploadBytes, maxSingleFileBytes, backend}` |
| `GET /api/models` | Model catalog (friendly IDs, live-discovered flag, usage) |
| `POST /api/generate`, `POST /api/generate/fast` | Gateway generate — JSON, multipart, or raw image body. `"stream": true` returns SSE (unlike geminiwebapi, where the flag was ignored). |
| `POST /v1/chat/completions`, `GET /v1/models` | OpenAI-compatible (stream supported) |
| `POST /v1/messages`, `POST /v1/messages/count_tokens`, `GET /claude/v1/models` | Claude-compatible (stream supported) |
| `GET/POST /v1beta/models…`, `GET/POST /gemini/v1beta/models…` | Gemini-native `:generateContent` / `:streamGenerateContent` |
| `POST /api/login`, `GET /api/auth/status`, `POST /api/logout` | Password login (12 h HMAC session cookie) |
| `GET/POST/DELETE /api/admin/cookies`, `POST /api/admin/cookies/refresh` | Google cookie admin (paste full cookie header + authuser; the backend validates it live) |
| `GET /api/usage`, `GET/POST /api/admin/usage…` | Usage snapshot, limits config, reset |
| `GET /api/nid/health\|start\|guess\|validate`, `GET /api/brn/health\|start\|guess\|validate` | NID/BRN identity check (stateless HMAC sessions, OCR via the wrapper itself) |
| `POST /api/nid/epassport` | e-Passport NID check (`{nid, dob}` or `{nid, day, month, year}`; panel config + session state in MongoDB, optional `x-epassport-key` gate) |
| `GET/POST /api/admin/epassport`, `POST /api/admin/epassport/reset` | e-Passport admin panel config (refresh token / phone / check key in MongoDB; status never returns secret values) |

Auth: `Authorization: Bearer <APP_PASSWORD>`, `X-API-Key`, or `?key=`.
When no `APP_PASSWORD` is set, no auth is required.

## e-Passport NID check

`POST /api/nid/epassport` checks an NID against the e-Passport portal
(`www.epassport.gov.bd`): it deletes all existing drafts on the account,
creates a fresh draft, saves the holder name + date of birth, runs the
portal's NID check, and deletes the check draft afterwards. Checks are
serialized in-process because the portal account and session are shared.

Request body: `{"nid": "...", "dob": "DD/MM/YYYY"}` (`DD-MM-YYYY` and
`YYYY-MM-DD` also accepted) or `{"nid": "...", "day": 15, "month": 1,
"year": 1990}`. The NID must be 10, 13 or 17 digits. A passed check
returns `200 {"ok": true, "result": {"status": "PASSED", "fullName": …,
"fatherFullName": …, "motherFullName": …, "dateOfBirth": …,
"placeOfBirth": …}}`; a non-passed check returns `200` with
`"ok": false` and the same result shape. Errors are
`{"ok": false, "error": …, "code": …}` with `400 bad_request`,
`401 unauthorized`, `500 not_configured` or `502 upstream_error`.

Configuration: in Railway, set only these variables for this route (see
`.env.example`):

- `MONGODB_URI` — **required**. Holds the panel configuration and the
  session state (collection `epassport_session`, documents `config` and
  `active_session`). `MONGO_URI` / `MONGODB_URL` are also accepted, as
  are Railway MongoDB's `MONGO_URL` (preferred) and `MONGO_PUBLIC_URL`,
  so referencing the Railway MongoDB service variables works as-is. The
  database name comes from `MONGODB_DB_NAME` / `MONGODB_DATABASE`, else
  the URI path, else `gemini_gateway`. The MongoDB URI itself cannot be
  stored in MongoDB, so it stays a Railway variable.
- `EPASSPORT_STATE_SECRET` — optional but recommended. When set, the
  panel config and session state in MongoDB are stored AES-256-GCM
  encrypted; without it they are stored plain in your own MongoDB.

Everything else is set in the admin panel (Admin → e-Passport NID, or
`GET/POST /api/admin/epassport` + `POST /api/admin/epassport/reset`,
admin only): the refresh-token seed, the phone number saved on the check
draft, and the optional check key requests must send in the
`x-epassport-key` header. Saving or clearing the refresh token deletes
the stored session; Reset clears the panel config and the session.
Status responses never contain the refresh token or check key.

`EPASSPORT_REFRESH_TOKEN`, `EPASSPORT_PHONE` and `EPASSPORT_CHECK_KEY`
still work as env fallback: a non-empty panel value wins per-field, and
the env value applies when the panel field is empty.

MongoDB is a cold-start load + write-back store for this route, not a
per-check database hit: the panel config and token state are loaded once
into memory, a check with a still-valid cached access token makes zero
MongoDB calls, and MongoDB is written back only when tokens rotate
(persisted before use) or the panel config changes. The cached config is
reloaded after a 60-second TTL, so panel changes made in the other
project appear within a minute; saving in this project's panel updates
its cache immediately. When the cached access token has expired, the
token state is re-read from MongoDB once before any refresh exchange (the
other project may have rotated it), and once more if an exchange fails,
before the seed-token retry.

Use the **same `MONGODB_URI`** (and, when set, the **same
`EPASSPORT_STATE_SECRET`**) in this project and in the Python project —
the stored config/session format is shared byte-compatibly, so both
projects use (and rotate) one session and one panel configuration.
Never commit real values for any of these.

## Models

Friendly IDs (same as geminiwebapi): `gemini-3.6-flash` (default),
`gemini-auto`, `gemini-3.5-flash-lite`, `gemini-4-hydrogen`,
`gemini-4-neon`, `gemini-4-carbon`, plus compat aliases
`gemini-2.5-flash` → 3.6 Flash, `gemini-3.0-flash` → 4 Hydrogen,
`gemini-2.5-pro` → 4 Neon, `gemini-3.0-pro` → 4 Carbon (by design), and
the live-picker pins `gemini-everyday-help` → Hydrogen,
`gemini-deeper-analysis-neon` → Neon,
`gemini-code-and-complex-work-carbon` → Carbon.

## Run locally

```bash
npm install                # MongoDB driver (e-Passport session state)
node server.mjs            # listens on :8080 (PORT env overrides)
```

The first start downloads the backend binary into `./data/bin` (SHA-256
verified) and starts it on `127.0.0.1:8083`. Open `http://localhost:8080`,
sign in with `APP_PASSWORD`, then Admin → paste the Google cookie.

## Deploy on Railway

1. Railway → New project → **Deploy from GitHub repo** → `AtikHasan169/geminiweb`.
2. Railway builds the `Dockerfile` (Node 22; the binary is downloaded and
   verified at build time).
3. Variables:
   - `APP_PASSWORD` — **required**, your API + playground password.
   - `IDENTITY_SESSION_SECRET` — optional, secret for NID/BRN sessions
     (falls back to `APP_PASSWORD`).
   - `GEMINIWEB_DATA_DIR=/data` — set when a volume is attached.
   - For `POST /api/nid/epassport`: only `MONGODB_URI` (required for
     that route, same value in both projects) plus optional
     `EPASSPORT_STATE_SECRET` (same value in both projects). The refresh
     token, phone and check key are set in Admin → e-Passport NID — see
     the e-Passport section above.
4. Optional but recommended: add a **Volume** mounted at `/data` so the
   Google cookie survives redeploys. Without it, re-paste the cookie after
   each deploy.
5. Deploy, open the Railway domain, sign in, Admin → paste the Google
   cookie (private window, `gemini.google.com` request — must contain
   `OSID`) → Save & validate. Test with a photo in the Playground.

No Vercel files exist in this repo — Railway only, by design.

## Tests

```bash
npm test   # node --test, offline/mocked — no Gemini calls, no binary needed
```

## Layout

- `server.mjs` — HTTP server + routing
- `src/config.mjs` — env, constants, pinned binary release
- `src/models.mjs` — model catalog, friendly-ID resolution, thinking modes
- `src/auth.mjs` — password + HMAC session auth
- `src/usage.mjs` — rate limits + usage counters (file-backed)
- `src/binary.mjs` — download/verify/start the Go backend, admin API client
- `src/cookies.mjs` — Google cookie parse/import/refresh
- `src/generate.mjs` — gateway + OpenAI/Claude/Gemini protocol translation
- `src/images.mjs` — image input normalisation, multipart parsing
- `src/identity.mjs` — NID/BRN start/guess/validate, HMAC session blobs
- `src/epassport.mjs` — e-Passport NID check + admin panel config, MongoDB config/session state (plain or AES-256-GCM encrypted)
- `src/http.mjs` — small HTTP helpers
- `ui/` — React studio interface (Vite + Tailwind; `npm run build:ui` → `dist/`, built in the Dockerfile and served at `/`)
- `public/` — static fallback interface, served only when `dist/` has not been built
- `scripts/download-binary.mjs` — binary download (build-time + fallback)
