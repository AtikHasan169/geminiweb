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
| `GET /api/health` | `{status, maxUploadBytes, maxSingleFileBytes}` |
| `GET /api/models` | All 22 live backend models exactly as returned (nothing hidden). Public list carries no usage/account slot; detailed usage + `?refresh=1` require auth |
| `POST /api/generate`, `POST /api/generate/fast` | Gateway generate — JSON, multipart, or raw image body. `"stream": true` returns SSE (unlike geminiwebapi, where the flag was ignored). |
| `POST /v1/chat/completions`, `GET /v1/models` | OpenAI-compatible (stream supported) |
| `POST /v1/messages`, `POST /v1/messages/count_tokens`, `GET /claude/v1/models` | Claude-compatible (stream supported) |
| `GET/POST /v1beta/models…`, `GET/POST /gemini/v1beta/models…` | Gemini-native `:generateContent` / `:streamGenerateContent` |
| `POST /api/login`, `GET /api/auth/status`, `POST /api/logout` | Password login (30-day sliding HMAC session; per-IP brute-force throttle; logout revokes the presented token) |
| `GET/POST/DELETE /api/admin/cookies`, `POST /api/admin/cookies/refresh` | Google cookie admin (paste full cookie header + authuser; the backend validates it live) |
| `GET /api/usage`, `GET/POST /api/admin/usage…` | Usage snapshot (auth required), limits config, reset |
| `GET /api/python-bundle` | Admin only. `{files: [{path, content}]}` with this server's Node source (the geminiwebapi route returned its Python bundle in the same shape) |
| `GET /api/nid/health`, `POST /api/nid/start\|guess\|validate`, `GET /api/brn/health`, `POST /api/brn/start\|guess\|validate` | NID/BRN identity check (Admin session or valid panel `x-device-token` only; stateless HMAC sessions, OCR via the wrapper itself) |
| `POST /api/brn/verify`, `POST /api/brn/search` | BDRIS e-Verify birth/death verification (`{brn, dob, name_en, mobile}`, upstream aliases `accountNo`/`date`/`nameEn`/`mobileNo` accepted, `recordType` `BIRTH\|DEATH`; Admin session or valid panel `x-device-token` only, rate limited per actor). Server holds the everify session, solves the ALTCHA proof-of-work captcha, posts the verification, OCRs the image-only PDF report through the wrapper itself, and returns `{verified, ocr, record, result:{status:SUCCESS\|OCR_FAILED, data}}` — `data` is the legacy BRN validate shape, so panel name checks work unchanged. `include_pdf`/`include_image` add base64 report/image. Upstream input rejection is `bdris_rejected` with exact message/fieldErrors; edge/network failure is 502 `brn_unreachable` with the failing `stage`. Selectable method: `method:'everify'` (default, above) or `method:'search'` / `POST /api/brn/search` = bdris.gov.bd `search-by-ubrn-and-dob` correction search (`{brn, dob}` only, no name/mobile; server holds homepage+correction session/CSRF, OCRs the inline image captcha with fresh-page retry x5, returns direct JSON `record`/`records` + legacy data shape, empty list = `FAILED No Record Found`); visible-captcha session for the playground: `POST /api/brn/search/start` -> `{session_id, captcha_image}` (captcha shown immediately), `POST /api/brn/search/guess` -> OCR prefill `{captcha_guess, ocr_ok}` (one attempt per session, editable by hand at the same time, not only after OCR failure), `POST /api/brn/search/submit` `{session_id, brn, dob, captcha}` -> same record payload; wrong captcha = 400 `captcha_wrong` with a fresh `session_id` + `captcha_image` to retype; session is the encrypted identity blob (upstream cookies/CSRF inside, 10 min). `method:'captcha'` names the legacy `/api/brn/start|guess|validate` trio, which stays unchanged. All three methods are visible in the website playground: Admin → BRN Playground (opens on Search) and Playground → Identity Check tabs BRN (Search) / BRN (eVerify) / BRN (captcha), Admin-login only |
| `POST /api/nid/epassport` | e-Passport NID check (`{nid, dob}` or `{nid, day, month, year}`; Admin session, valid panel `x-device-token`, owner `EPASSPORT_API_KEY`, or a per-device e-Passport API key (`gw_ep_…`, attached to an existing device record) via `x-api-key` / `Authorization: Bearer`; panel config + session state in MongoDB, optional `x-epassport-key` gate for panel/Admin calls; failures a fresh login can fix carry `login_needed: true` + `sitekey`) |
| `GET /api/nid/epassport/session`, `POST /api/nid/epassport/login` | Panel shared-session status/login (Admin session or valid panel `x-device-token` only, rate limited per actor). Session returns only `configured`/`login_needed`/`sitekey`/`credentials_saved`/`verification_required`. Login body is exactly `{captcha_token, verification_code?}` and refreshes the shared session with the saved credentials only — a `username`/`password` field is rejected, never accepted, returned or logged; exact codes include `credentials_not_saved`, `verification_required`/`verification_invalid`, `captcha_failed`, `account_locked`, `login_failed` |
| `GET/POST /api/admin/epassport`, `POST /api/admin/epassport/reset`, `POST /api/admin/epassport/login`, `POST /api/admin/epassport/credentials[/remove]` | e-Passport admin panel config (refresh token / phone / check key in MongoDB; status never returns secret values). Login is Admin-session only + rate limited: username + password + hCaptcha token, fresh tokens saved to the session state. Saved login credentials are optional, always AES-256-GCM encrypted in MongoDB, and the password is never returned |
| `POST /api/device/activate`, `GET /api/device/status`, `POST /api/device/event` | Bookmarklet activation-key devices: activate a key (binds one browser, replaces the previous), check status with `x-device-token`, count autofill/extract/identity-check work (fingerprint-deduped). Optional bhata user + sidebar counts are recorded for progress; only hashed fingerprints, never raw citizen IDs |
| `GET/POST/PATCH/DELETE /api/admin/devices…` | Device admin (Admin → Devices): create/regenerate short `FCP-XXXXXX` keys (legacy long keys still work; shown once, hash-only storage in MongoDB `bookmarklet_devices`), off/on, expiry, unbind, progress/rates/daily stats, editable previous baseline + previous working days |
| `POST/DELETE /api/admin/devices/:id/epassport-api-key`, `GET /api/admin/epassport/api-keys` | Per-device e-Passport API keys on existing device records (same device ids, no separate identity system): Admin → Devices → Controls → Create/Regenerate/Revoke e-Passport API key. `gw_ep_…` key shown once, SHA-256 hash only in `bookmarklet_devices`, prefix/last4 + usage count + last-used in list; off/expired device keys fail; opens `POST /api/nid/epassport` only |
| `POST /api/family-card/submissions` | Successful Family Card Submit record from the bookmarklet (active `x-device-token` only; complete family JSON + Family ID + official score, photo binary/data URLs and credential fields stripped, payload AES-256-GCM encrypted in MongoDB `family_card_submissions`, deduped by Family ID + device + bhata user) |
| `GET /api/admin/family-card/submissions`, `GET /api/admin/family-card/submissions/:id`, `GET /api/admin/family-card/submissions/export` | Family Card submission records (issued Admin session only; list is metadata-only, read/export decrypt complete records, export capped at 100) |
| `POST /api/family-card/check\|save`, `GET /api/admin/family-card`, `GET /api/admin/family-card/:id[/json]` | Saved-family checker (Admin session or active panel device for check/save; full family + photos AES-256-GCM encrypted in MongoDB `family_card_families`, HMAC lookup keys). Admin → Family Card Saved Families lists name/Draft/status, Profile shows applicant photo + signature and full JSON, Download JSON only (existing panel-import shape); Profile/JSON require an issued Admin session |
| `POST /api/nid/mobile` | Number-belongs-to check (`{nid, dob, mobile}`; Admin session or valid panel `x-device-token` only) |
| `POST /api/nid/benefit` | FC Bhata benefit check (`{type:"nid\|brn", id, dob}` dob YYYY-MM-DD; Admin session or valid panel `x-device-token` only; returns benefit/programme/applied verdict) |
| `WS /api/ai/socket` | AI generation socket (first-message auth: API key / admin session, plus active device token from panel origins; HTTP generate remains the fallback) |
| `WS /api/device/socket` | Live Admin Devices presence/control socket (first-message auth); also group/Public/DM live voice-call signaling with `call_invite` auto-accept for online members |
| `…/device-groups…`, `…/public…`, `…/dm…`, `…/chat/unread` (Admin + panel variants) | Device chat: Admin groups, Public room (all active devices + Admin), and personal DMs (Admin↔device and device↔device; DM history only for its two parties — Admin never sees device-device DMs). Unified text (≤2000 chars) + voice (≤120 s / 2 MiB) messages, AES-256-GCM encrypted at rest, 30-day retention, 500/conversation, unread/read/played state |
| `POST /api/device/status` | Device status with bhata identity + sidebar counts in the JSON body (PII out of the URL; legacy GET query form kept as compat fallback) |

Auth: `APP_PASSWORD` is the API/panel key (`Authorization: Bearer`,
`X-API-Key` / `x-goog-api-key` headers) for generate/models only — it
does not unlock Identity Check. `?key=` is deprecated: it now
authenticates the API key only, never Admin, so put the key in a
header instead of the URL. `ADMIN_PASSWORD` is the Admin login
(`POST /api/login` → `gateway_session` cookie / session token, also
accepted as `X-Admin-Token`); an admin session can also use the API
and website Identity Check. Identity endpoints accept only that admin
session or a valid active panel `x-device-token`, and are rate
limited per device/admin — except `POST /api/nid/epassport`, which
also accepts the owner-only `EPASSPORT_API_KEY` env value and
per-device `gw_ep_…` e-Passport API keys (created per existing device
in Admin → Devices) as `x-api-key` or `Authorization: Bearer`
(rate limited per IP / per device; they open no other route and
never Admin). Panel-origin generation
(atikhasan169.github.io / *.bhata.gov.bd) requires an active device
token; same-origin Playground and non-browser API-key clients are
not device-gated. Credentialed CORS is limited to those panel
origins, localhost, and same origin. When `ADMIN_PASSWORD` is unset
the API key still opens Admin (legacy) and `/api/auth/status` + the
Admin UI warn to set it.

Generation budget is 240s end to end (queue + upstream): set client
timeouts to at least 240 seconds. Protocol streaming
(OpenAI/Claude/Gemini) emits deltas incrementally, and a client
disconnect cancels the upstream generation. Remote image URLs are
SSRF-guarded (private/localhost/metadata targets blocked, redirects
revalidated, 20 MB streaming cap).

## e-Passport NID check

`POST /api/nid/epassport` checks an NID against the e-Passport portal
(`www.epassport.gov.bd`) using ONE dedicated check draft that is reused
for every check: it saves the holder name + date of birth on that draft
and runs the portal's NID check. The draft id is stored in the MongoDB
session state, so the check occupies exactly one of the account's
application/draft slots (limit may be 5-6) and existing drafts are never
deleted or reused. Only if the stored check draft becomes unusable
(gone/locked/already verified) is that one draft deleted and replaced,
with the check retried once; if creating it is blocked by the account
limit, the route returns a clear `502 upstream_error` naming the limit.
Checks are serialized in a FIFO queue in-process because several users
share the one portal account, session and check draft.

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

- `MONGODB_URI` — **required** for MongoDB storage. Holds ALL gateway
  state: the Google cookie record (`cookie_sessions/active_session`),
  the backend DB snapshot (`backend_state/gemini_db_snapshot`, the
  Go backend's `gemini.db` with the Google-rotated cookie pool,
  gzip + AES-256-GCM encrypted),
  usage counters + limits config (`usage_limits/gateway_usage_state`),
  and the e-Passport panel configuration and session state
  (`epassport_session`, documents `config` and `active_session`). `MONGO_URI` / `MONGODB_URL` are also accepted, as
  are Railway MongoDB's `MONGO_URL` (preferred) and `MONGO_PUBLIC_URL`,
  so referencing the Railway MongoDB service variables works as-is. The
  database name comes from `MONGODB_DB_NAME` / `MONGODB_DATABASE`, else
  the URI path, else `gemini_gateway`. The MongoDB URI itself cannot be
  stored in MongoDB, so it stays a Railway variable.
- `EPASSPORT_STATE_SECRET` — optional but recommended. When set, the
  cookie record and the e-Passport panel config/session state in
  MongoDB are stored AES-256-GCM encrypted (cookie encryption secret
  chain: `COOKIE_ENCRYPTION_SECRET` / `SESSION_SECRET` /
  `EPASSPORT_STATE_SECRET` / `APP_PASSWORD`); without any secret they
  are stored plain in your own MongoDB.
  Family Card submission payloads are always encrypted with a
  server-only secret (never the panel-held `APP_PASSWORD`) and the write
  is refused when none is configured; optionally set
  `FAMILY_CARD_SUBMISSION_SECRET` to give that collection its own secret.

Everything else is set in the admin panel (Admin → e-Passport NID, or
`GET/POST /api/admin/epassport` + `POST /api/admin/epassport/reset`,
admin only): the refresh-token seed, the phone number saved on the check
draft, and the optional check key requests must send in the
`x-epassport-key` header. Saving or clearing the refresh token deletes
the stored session; Reset clears the panel config and the session.
Status responses never contain the refresh token or check key.

When the refresh token dies (rotated elsewhere), Admin → e-Passport NID
also has Portal Login: username + password + hCaptcha solved in the
card, posted to `POST /api/admin/epassport/login` (issued Admin session
only — API key / direct passwords get 401 — and rate limited to 10
attempts per 10 minutes per admin+IP). The server runs the portal's
password grant (`grant_type=password` with `recaptcha`, plus
`verificationCode` on the same request when the portal asks for one;
the card reveals that field on a `verification_required` answer). The
password is never logged or returned. It is stored only when the admin
explicitly saves it (Save Credentials button, or the checkbox after a
successful login): always AES-256-GCM encrypted in MongoDB
(`login_credentials` document, `EPASSPORT_STATE_SECRET` or the existing
storage-secret fallback; saving is refused without a secret, never
plain). After that the username prefills, the password field stays
blank with a saved indicator, and a blank-password login uses the saved
password server-side only with a fresh hCaptcha token + Admin session.
Remove Saved Login deletes it; Reset clears it too. The returned
access + refresh tokens replace the stored
session (check draft id preserved, panel refresh-token seed cleared,
phone/check key kept) and the background worker owns rotation from
there. If hCaptcha restricts its sitekey to the e-Passport domain, the
widget/login fails with a clear `captcha_failed` error and the manual
refresh-token save below it remains the fallback.

Authorized panel devices can refresh the same shared session without
Admin: `GET /api/nid/epassport/session` reports `login_needed` (no
usable/refreshable session), the public hCaptcha `sitekey`,
`credentials_saved` and `verification_required`, and
`POST /api/nid/epassport/login` with exactly
`{captcha_token, verification_code?}` runs the same login with the
saved credentials only (10 attempts per 10 minutes per device/admin;
a `username`/`password` field is rejected outright). Without saved
credentials it answers `409 credentials_not_saved` without calling
the portal. Check failures a fresh login can fix (dead/uncertain
refresh token, no session, access token rejected after a refresh)
carry `login_needed: true` + `sitekey` so the panel can offer the
captcha; other failures do not.

`EPASSPORT_REFRESH_TOKEN`, `EPASSPORT_PHONE` and `EPASSPORT_CHECK_KEY`
still work as env fallback: a non-empty panel value wins per-field, and
the env value applies when the panel field is empty.

MongoDB is a cold-start load + write-back store for everything, not a
per-request database hit: the cookie record and usage state are loaded
once into memory at boot, and the backend DB snapshot is downloaded
into the ephemeral data dir (`/tmp/geminiweb-data` in the Docker image)
before the backend spawns, so the pool starts with the latest
Google-rotated cookie. Rotations upload back in the background (60 s
worker, plus paste/check/generate/shutdown hooks; generate only
schedules, it never waits on MongoDB). When no snapshot exists yet (or
it is corrupt), the stored cookie record is re-synced into the backend
pool as before, and the first snapshot is taken after that seed/paste.
Reads and the generate hot path use the in-memory cache only, usage
counters are written back debounced in the background, and admin
cookie save/delete and usage config/reset await their write. Admin →
cookie status shows the snapshot's last backup/restore
(`backendState` in `GET /api/admin/cookies`). An existing file store
(`data/cookie-status.json` / `data/usage.json`) is migrated to MongoDB
on first cold load; without MongoDB the file store remains the
fallback, so the `/data` volume is no longer required when MongoDB is
configured (it then only holds backend runtime files). For this route: the panel config and token state are loaded once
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

`GET /api/models` shows all 22 models the backend currently reports,
exactly as returned — media-special, thinking twins, everything;
nothing is filtered or hidden, and the name is the id. Use those ids
as-is. Friendly aliases still resolve when generating
(`gemini-auto`, `gemini-3.6-flash` default, `gemini-3.5-flash-lite`,
`gemini-4-hydrogen`, `gemini-4-neon`, `gemini-4-carbon`, compat
`gemini-2.5-flash` → 3.6 Flash, `gemini-3.0-flash` → 4 Hydrogen,
`gemini-2.5-pro` → 4 Neon, `gemini-3.0-pro` → 4 Carbon, live-picker
pins `gemini-everyday-help`, `gemini-deeper-analysis-neon`,
`gemini-code-and-complex-work-carbon`). When the backend list is
unavailable the friendly catalog is the fallback.

## Run locally

```bash
npm install                # MongoDB driver (cookie + usage + e-Passport storage)
node server.mjs            # listens on :8080 (PORT env overrides)
```

The first start downloads the backend binary into `./data/bin` (SHA-256
verified) and starts it on `127.0.0.1:8083`. Open `http://localhost:8080`,
sign in with `ADMIN_PASSWORD`, then Admin → paste the Google cookie.

## Deploy on Railway

1. Railway → New project → **Deploy from GitHub repo** → `AtikHasan169/geminiweb`.
2. Railway builds the `Dockerfile` (Node 22; the binary is downloaded and
   verified at build time).
3. Variables:
   - `APP_PASSWORD` — **required**, your API/panel key (generate/models/
     identity). Panel users hold it; it cannot open Admin.
   - `ADMIN_PASSWORD` — **required**, Admin login only, different from
     `APP_PASSWORD`. Without it the API key can still open Admin
     (legacy) and the Admin UI warns.
   - `IDENTITY_SESSION_SECRET` — optional, secret for NID/BRN sessions
     (falls back to `APP_PASSWORD`).
   - `EPASSPORT_API_KEY` — optional, owner API key for
     `POST /api/nid/epassport` only (`x-api-key` or Bearer), so other
     projects need no panel device token. Unset disables this auth.
   - `GEMINIWEB_DATA_DIR` — leave unset (the image uses ephemeral
     `/tmp/geminiweb-data`); set only when a volume is attached.
   - `MONGODB_URI` — **required** for persistent storage (cookie, usage,
     e-Passport); Railway MongoDB's `MONGO_URL` / `MONGO_PUBLIC_URL`
     references also work. Optional `EPASSPORT_STATE_SECRET` encrypts
     the cookie + e-Passport records at rest. The refresh token, phone
     and check key are set in Admin → e-Passport NID — see above.
4. No **Volume** is required when MongoDB is configured — the cookie
   record, usage and the backend DB snapshot (rotated cookie pool)
   survive redeploys via MongoDB, restored into ephemeral storage at
   cold start. Remove any old `GEMINIWEB_DATA_DIR=/data` variable and
   volume if present. Without MongoDB, a volume keeps the file
   fallback.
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
- `src/mongo.mjs` — shared MongoDB helper (env/DB resolution, AES-GCM blobs, doc store)
- `src/usage.mjs` — rate limits + usage counters (MongoDB cold-load + debounced write-back, file fallback)
- `src/binary.mjs` — download/verify/start the Go backend, admin API client
- `src/cookies.mjs` — Google cookie parse/import/refresh (MongoDB record, cold-load + write-back, backend-pool re-sync)
- `src/backend-state.mjs` — backend DB (`gemini.db`) MongoDB snapshot: cold-start restore into ephemeral storage before spawn, background write-back of rotations
- `src/generate.mjs` — gateway + OpenAI/Claude/Gemini protocol translation
- `src/images.mjs` — image input normalisation, multipart parsing
- `src/identity.mjs` — NID/BRN start/guess/validate, AES-256-GCM encrypted session blobs, one OCR guess per session
- `src/bdris.mjs` — BDRIS e-Verify BRN/death verification: everify session, ALTCHA proof-of-work solve, PDF report image extraction + OCR to structured record
- `src/epassport.mjs` — e-Passport NID check + admin panel config, MongoDB config/session state (plain or AES-256-GCM encrypted)
- `src/devices.mjs` — activation-key device control + bhata progress/daily stats (MongoDB `bookmarklet_devices`)
- `src/family-card-submissions.mjs` — encrypted complete successful-submit records + official score (MongoDB `family_card_submissions`)
- `src/family-card-registry.mjs` — encrypted saved-family checker + Admin Profile/JSON (MongoDB `family_card_families`)
- `src/http.mjs` — small HTTP helpers, narrowed credentialed CORS
- `src/rate-limit.mjs` — per-actor fixed-window limiter (identity/mobile/e-Passport)
- `src/ai-socket.mjs` / `src/device-socket.mjs` — AI generation socket / live Admin Devices socket
- `ui/` — React studio interface (Vite + Tailwind; `npm run build:ui` → `dist/`, built in the Dockerfile and served at `/`)
- `public/` — static fallback interface, served only when `dist/` has not been built
- `scripts/download-binary.mjs` — binary download (build-time + fallback)
