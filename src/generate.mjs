// Generation for geminiweb: gateway /api/generate (+/fast) and the
// OpenAI / Claude / Gemini-native protocol endpoints. Everything funnels
// through the gemini-web2api-go binary's OpenAI-compatible /v1 API — the
// Gemini Web protocol itself is never reimplemented here.
//
// Backend behavior is the original geminiweb/magpie one; "stream": true
// on /api/generate relays the binary's SSE chunks.
import { randomUUID } from 'node:crypto';
import { backendRequest } from './binary.mjs';
import { scheduleBackendStateBackup } from './backend-state.mjs';
import {
  DEFAULT_TEMPORARY,
  MAX_SINGLE_FILE_BYTES,
  MAX_TOTAL_BYTES,
} from './config.mjs';
import { binaryModelFor, normalizeThinkingMode, selectTargetModel } from './models.mjs';
import { estimateTokens, usage } from './usage.mjs';
import {
  dataUriFor,
  detectMime,
  extractValidJson,
  parseMultipart,
  stageBase64Image,
  stageFlexibleImage,
  stageImageUrl,
} from './images.mjs';
import { sseHeaders } from './http.mjs';

export function asBool(val) {
  if (typeof val === 'boolean') return val;
  return ['1', 'true', 'yes', 'on'].includes(String(val ?? '').trim().toLowerCase());
}

const KNOWN_THINKING_MODES = new Set([
  'off', 'none', 'false', '0', 'disabled', 'minimal', 'min', 'low', 'fast',
  'light', 'medium', 'med', 'standard', 'balanced', 'high', 'deep',
  'extended', 'max', 'true', '1', 'enabled', 'auto', 'adaptive', 'default',
]);
// Original precedence: explicit thinking:false forces off; an invalid
// explicit mode falls back to auto/natural.
function resolveParseThinking(rawMode, useThinking, thinkingPresent, fast) {
  if (thinkingPresent && !useThinking) return 'off';
  if (rawMode !== null && rawMode !== undefined &&
      !KNOWN_THINKING_MODES.has(String(rawMode).trim().toLowerCase())) return 'auto';
  return normalizeThinkingMode(
    rawMode !== null && rawMode !== undefined ? rawMode : (fast && !useThinking ? 'off' : null),
    useThinking,
  );
}

function httpError(status, message, extra = {}) {
  return Object.assign(new Error(message), { status, ...extra });
}

export function rateLimitError(limited) {
  return httpError(429, limited.message, {
    code: 'RATE_LIMIT_EXCEEDED',
    scope: limited.scope,
    retryAfter: limited.retryAfter,
    headers: limited.headers,
  });
}

function checkReserveOrThrow(modelId, promptTokens) {
  const limited = usage.checkAndReserve(modelId, promptTokens);
  if (limited) throw rateLimitError(limited);
}

// Optional progress hooks for the AI socket (accepted after reserve,
// generating once a backend queue slot is held). HTTP callers pass
// neither; a throwing hook must never fail a generation.
function notifyHook(fn, arg) {
  if (typeof fn !== 'function') return;
  try { fn(arg); } catch { /* ignore */ }
}

// ---------------------------------------------------------------------------
// Gateway generate input parsing (geminiwebapi _handle_generate_request).
// `meta` carries query params + headers for the raw/form fallbacks.
// Returns { prompt, model, thinkingMode, useThinking, jsonMode, jsonSchema,
//           temporary (bool|null), images, payloadBytes, stream }
// ---------------------------------------------------------------------------
export async function parseGenerateInput(req, contentType, rawBody, meta = {}, fast = false) {
  const ct = String(contentType || '').toLowerCase();
  const defaultModel = fast ? 'gemini-auto' : 'gemini-3.6-flash';
  const query = meta.query || {};
  const headers = meta.headers || req?.headers || {};
  const out = {
    prompt: '',
    model: defaultModel,
    thinkingMode: 'auto',
    useThinking: false,
    jsonMode: false,
    jsonSchema: null,
    temporary: null,
    images: [],
    payloadBytes: 0,
    stream: false,
  };

  if (ct.startsWith('image/') || ct.includes('application/octet-stream')) {
    if (!rawBody || rawBody.length === 0) {
      throw httpError(400, 'Raw binary image request body is empty.');
    }
    if (rawBody.length > MAX_SINGLE_FILE_BYTES) {
      throw httpError(413, 'Image payload exceeds 20 MB limit.');
    }
    const mime = detectMime(rawBody);
    if (!mime) {
      throw httpError(400, 'Unsupported image type (unknown). Allowed: JPEG, PNG, WEBP.');
    }
    out.images = [{ mime, base64: rawBody.toString('base64'), bytes: rawBody.length }];
    out.payloadBytes = rawBody.length;
    out.prompt = String(query.prompt || headers['x-prompt'] ||
      'Extract all visible text and structured fields into clean JSON.').trim();
    out.model = String(query.model || headers['x-model'] || defaultModel).trim() || defaultModel;
    const rawThinkingMode = query.thinking_mode || headers['x-thinking-mode'] || null;
    const rawThinking = query.thinking ?? headers['x-thinking'] ?? null;
    out.useThinking = rawThinking !== null ? asBool(rawThinking) : false;
    out.thinkingMode = resolveParseThinking(
      rawThinkingMode, out.useThinking, rawThinking !== null, fast);
    const rawJson = query.json_mode ?? headers['x-json-mode'] ?? null;
    out.jsonMode = rawJson !== null ? asBool(rawJson) : false;
    const rawTemporary = query.temporary ?? headers['x-temporary'] ?? null;
    out.temporary = rawTemporary !== null ? asBool(rawTemporary) : null;
    out.stream = asBool(query.stream ?? headers['x-stream']);
    return out;
  }

  if (ct.includes('application/json')) {
    let body;
    try {
      body = JSON.parse(rawBody.toString('utf8'));
    } catch {
      throw httpError(400, 'Invalid JSON request body.');
    }
    if (!body || typeof body !== 'object' || Array.isArray(body)) {
      throw httpError(400, 'JSON request body must be an object.');
    }
    out.prompt = typeof body.prompt === 'string' ? body.prompt.trim() : '';
    if (!out.prompt) throw httpError(400, "prompt is required and must be non-empty.");
    out.model = String(body.model || defaultModel).trim() || defaultModel;
    const rawThinkingMode = body.thinking_mode || body.thinkingMode || null;
    out.useThinking = body.thinking !== undefined && body.thinking !== null
      ? asBool(body.thinking) : false;
    out.thinkingMode = resolveParseThinking(
      rawThinkingMode, out.useThinking,
      body.thinking !== undefined && body.thinking !== null, fast);
    const rawJsonMode = body.json_mode ?? body.jsonMode;
    out.jsonMode = rawJsonMode !== undefined && rawJsonMode !== null
      ? asBool(rawJsonMode) : false;
    const rawTemporary = body.temporary !== undefined && body.temporary !== null
      ? body.temporary
      : (query.temporary !== undefined ? query.temporary : headers['x-temporary']);
    out.temporary = rawTemporary !== undefined && rawTemporary !== null
      ? asBool(rawTemporary) : null;
    out.jsonSchema = body.json_schema ?? body.jsonSchema ?? null;
    out.stream = asBool(body.stream);
    const rawImages = body.images !== undefined && body.images !== null
      ? body.images
      : (body.files !== undefined && body.files !== null ? body.files : body.images_base64);
    let imageItems = [];
    if (Array.isArray(rawImages)) imageItems = rawImages;
    else if ((typeof rawImages === 'string' || (rawImages && typeof rawImages === 'object')) && rawImages) {
      imageItems = [rawImages];
    }
    out.payloadBytes = rawBody.length;
    let imageBytes = 0;
    for (let i = 0; i < imageItems.length; i++) {
      const item = imageItems[i];
      if (typeof item === 'string' && !item.trim()) continue;
      const img = await stageFlexibleImage(item, i + 1, { signal: meta.signal });
      imageBytes += img.bytes;
      if (imageBytes > MAX_TOTAL_BYTES) {
        throw httpError(413, 'Total upload payload exceeds 20 MB limit.');
      }
      out.images.push(img);
    }
    return out;
  }

  // Everything else is form data (multipart or urlencoded), like FastAPI.
  let fields = {};
  let files = [];
  if (ct.includes('multipart/form-data')) {
    ({ fields, files } = parseMultipart(rawBody, contentType));
  } else {
    const params = new URLSearchParams(rawBody.toString('utf8'));
    for (const [k, v] of params) {
      if (k in fields) fields[k] = [].concat(fields[k], v);
      else fields[k] = v;
    }
  }
  const first = (name) => {
    const v = fields[name];
    return Array.isArray(v) ? v[0] : v;
  };
  out.prompt = String(first('prompt') || query.prompt || headers['x-prompt'] || '').trim();
  if (!out.prompt) throw httpError(400, "prompt is required and must be non-empty.");
  out.model = String(first('model') || defaultModel).trim() || defaultModel;
  const rawThinkingMode = first('thinking_mode') || query.thinking_mode ||
    headers['x-thinking-mode'] || null;
  out.useThinking = first('thinking') !== undefined ? asBool(first('thinking')) : false;
  out.thinkingMode = resolveParseThinking(
    rawThinkingMode, out.useThinking, first('thinking') !== undefined, fast);
  out.jsonMode = first('json_mode') !== undefined ? asBool(first('json_mode')) : false;
  const rawTemporary = first('temporary') !== undefined
    ? first('temporary')
    : (query.temporary !== undefined ? query.temporary : headers['x-temporary']);
  out.temporary = rawTemporary !== undefined && rawTemporary !== null
    ? asBool(rawTemporary) : null;
  out.stream = asBool(first('stream') ?? query.stream ?? headers['x-stream']);

  // Original order: uploaded files in document order, then base64 text
  // fields. Text `images`/`files` fields are ignored.
  const rawItems = [...files];
  for (const name of ['images_base64', 'files_base64']) {
    const v = fields[name];
    if (v !== undefined) rawItems.push(...(Array.isArray(v) ? v : [v]));
  }
  out.payloadBytes = rawBody.length;
  let imageBytes = 0;
  let imgIdx = 0;
  for (const item of rawItems) {
    if (item && typeof item === 'object' && Buffer.isBuffer(item.buffer)) {
      if (!item.filename && !item.mime) continue;
      imgIdx += 1;
      const raw = item.buffer;
      if (!raw.length) continue;
      if (raw.length > MAX_SINGLE_FILE_BYTES) {
        throw httpError(413, `Image #${imgIdx} exceeds 20 MB limit.`);
      }
      const ctype = detectMime(raw);
      if (!ctype) {
        throw httpError(400,
          `Unsupported file type for file #${imgIdx}: unknown. Allowed: JPEG, PNG, WEBP.`);
      }
      imageBytes += raw.length;
      if (imageBytes > MAX_TOTAL_BYTES) {
        throw httpError(413, 'Total upload payload exceeds 20 MB limit.');
      }
      out.images.push({ mime: ctype, base64: raw.toString('base64'), bytes: raw.length });
    } else if (typeof item === 'string' && item.trim()) {
      imgIdx += 1;
      const img = await stageFlexibleImage(item.trim(), imgIdx, { signal: meta.signal });
      imageBytes += img.bytes;
      if (imageBytes > MAX_TOTAL_BYTES) {
        throw httpError(413, 'Total upload payload exceeds 20 MB limit.');
      }
      out.images.push(img);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Binary call
// ---------------------------------------------------------------------------
function openAIMessages(prompt, images) {
  const content = [{ type: 'text', text: prompt }];
  for (const img of images || []) {
    content.push({ type: 'image_url', image_url: { url: dataUriFor(img.mime, img.base64) } });
  }
  return [{ role: 'user', content }];
}

// ---------------------------------------------------------------------------
// Backend generation concurrency gate.
//
// The Go binary caps in-flight upstream requests per IP slot
// (per_ip_concurrent, default 5) and refuses the excess locally with
// 429 "direct IP slot full: concurrent limit reached (configure proxies
// to scale)". Panel extraction + captcha OCR guesses + several users
// sharing this gateway easily exceed that, and the refusal used to fail
// the request outright. Queue generations FIFO here instead, one slot
// below the backend default so cookie checks / background backend work
// still have headroom. A slot-full 429 that still slips through (cookie
// check holding a slot, a lower runtime limit, a slot leaked by a
// timed-out request) is a local refusal — nothing was generated — so it
// is retried with backoff inside a bounded budget. Genuine upstream
// errors are never retried or hidden.
// ---------------------------------------------------------------------------
const BACKEND_CONCURRENCY = (() => {
  const n = Number(process.env.GEMINIWEB_BACKEND_CONCURRENCY || 4);
  return Number.isInteger(n) && n >= 1 && n <= 20 ? n : 4;
})();
const SLOT_QUEUE_WAIT_MS = 120_000;
const SLOT_RETRY_BUDGET_MS = 120_000;
// Total wall-clock budget for one generation (queue + backend attempts +
// inner[31] retries). The old per-attempt 570 s backend timeout, stacked
// with queue wait and retries, ran far past Node's default 300 s
// requestTimeout and Railway's 5-minute no-data edge limit: the socket
// was destroyed mid-generation and the browser only saw "Failed to
// fetch" while the orphan kept holding a backend slot. Bound the whole
// call and answer a proper 504 instead.
export function generateDeadlineMs() {
  const n = Number(process.env.GEMINIWEB_GENERATE_TIMEOUT_MS || 240_000);
  return Number.isFinite(n) && n >= 1000 ? n : 240_000;
}
function generationTimeoutError() {
  return httpError(504,
    'Gemini generation timed out. The pooled Google cookie may be expired/invalid or the model is unavailable; check Admin cookie Pool status, or try again / another model.',
    { code: 'GENERATION_TIMEOUT' });
}
function normalizeBackendError(err, signal) {
  if (signal?.aborted || err?.name === 'AbortError') {
    return err?.name === 'AbortError' ? err : new DOMException('The operation was aborted.', 'AbortError');
  }
  if (err?.name === 'TimeoutError') return generationTimeoutError();
  return err;
}

let activeBackendCalls = 0;
const backendWaiters = [];

function acquireBackendSlot(waitMs, signal = null) {
  if (signal?.aborted) {
    return Promise.reject(new DOMException('The operation was aborted.', 'AbortError'));
  }
  if (activeBackendCalls < BACKEND_CONCURRENCY && backendWaiters.length === 0) {
    activeBackendCalls += 1;
    return Promise.resolve(makeSlotRelease());
  }
  return new Promise((resolve, reject) => {
    const waiter = { resolve, reject, timer: null, onAbort: null };
    const settle = () => {
      clearTimeout(waiter.timer);
      if (signal && waiter.onAbort) signal.removeEventListener('abort', waiter.onAbort);
    };
    waiter.settle = settle;
    waiter.timer = setTimeout(() => {
      const idx = backendWaiters.indexOf(waiter);
      if (idx !== -1) backendWaiters.splice(idx, 1);
      settle();
      reject(httpError(429,
        'Backend generation queue timed out waiting for a free slot; retry shortly.',
        { code: 'BACKEND_SLOT_QUEUE_TIMEOUT' }));
    }, Math.max(0, waitMs));
    if (signal) {
      waiter.onAbort = () => {
        const idx = backendWaiters.indexOf(waiter);
        if (idx !== -1) backendWaiters.splice(idx, 1);
        settle();
        reject(new DOMException('The operation was aborted.', 'AbortError'));
      };
      signal.addEventListener('abort', waiter.onAbort, { once: true });
    }
    backendWaiters.push(waiter);
  });
}

function makeSlotRelease() {
  let released = false;
  return () => {
    if (released) return;
    released = true;
    activeBackendCalls -= 1;
    while (backendWaiters.length > 0 && activeBackendCalls < BACKEND_CONCURRENCY) {
      const waiter = backendWaiters.shift();
      waiter.settle?.();
      activeBackendCalls += 1;
      waiter.resolve(makeSlotRelease());
    }
  };
}

export function isBackendSlotFullError(err) {
  return err?.status === 429 &&
    /(?:direct IP|all proxy) slots? full: concurrent limit reached/.test(String(err?.message || ''));
}

function slotRetryDelayMs(attempt) {
  const base = Number(process.env.GEMINIWEB_BACKEND_SLOT_RETRY_MS || 1000);
  const start = Number.isFinite(base) && base > 0 ? base : 1000;
  return Math.min(start * 2 ** attempt, 10_000);
}

// Hold the gate slot until the streamed body ends, errors, or is
// cancelled by the client — the backend slot is held that long too.
function wrapStreamResponse(res, release) {
  if (!res.body) {
    release();
    return res;
  }
  const reader = res.body.getReader();
  const body = new ReadableStream({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (done) {
          release();
          controller.close();
        } else {
          controller.enqueue(value);
        }
      } catch (err) {
        release();
        controller.error(err);
      }
    },
    async cancel(reason) {
      try { await reader.cancel(reason); } finally { release(); }
    },
  });
  return new Response(body, {
    status: res.status,
    statusText: res.statusText,
    headers: res.headers,
  });
}

async function binaryRequest(body, { stream = false, timeoutMs, deadlineAt, signal = null, onStage = null } = {}) {
  const startedAt = Date.now();
  const deadline = deadlineAt || startedAt + (timeoutMs || generateDeadlineMs());
  // Callers with a short budget (identity OCR: 20 s) must not queue past
  // the point where their own timeout abandons the call — a queued call
  // that later runs anyway would burn a slot as an orphan. Queue wait is
  // at most half the remaining budget so generation keeps the rest.
  const remainingAtStart = deadline - startedAt;
  if (remainingAtStart <= 0) throw generationTimeoutError();
  const waitMs = Math.min(SLOT_QUEUE_WAIT_MS, Math.floor(remainingAtStart / 2));
  const release = await acquireBackendSlot(waitMs, signal);
  notifyHook(onStage, 'generating');
  let transferred = false;
  try {
    const retryDeadline = Math.min(deadline - 1000, startedAt + SLOT_RETRY_BUDGET_MS);
    for (let attempt = 0; ; attempt += 1) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) throw generationTimeoutError();
      let res;
      try {
        res = await backendRequest('/chat/completions', {
          method: 'POST',
          body,
          // Non-stream: remaining budget covers headers + body read.
          // Stream: time-to-headers only (see binary.mjs).
          timeoutMs: remaining,
          stream,
          signal,
        });
      } catch (err) {
        throw normalizeBackendError(err, signal);
      }
      if (res.ok) {
        if (stream) {
          transferred = true;
          return wrapStreamResponse(res, release);
        }
        return res;
      }
      const text = await res.text().catch(() => '');
      let message = text.slice(0, 300);
      try {
        const parsed = JSON.parse(text);
        message = parsed?.error?.message || parsed?.detail || parsed?.message || message;
      } catch { /* keep raw */ }
      const err = new Error(message || `HTTP ${res.status}`);
      err.status = res.status >= 400 && res.status < 600 ? res.status : 502;
      err.code = err.status === 401 || err.status === 403
        ? 'GOOGLE_COOKIES_INVALID' : 'GENERATION_ERROR';
      if (/no SNlM0e in page|cookie expired or not signed in/i.test(message)) {
        // Backend pool holds an account but Google no longer accepts the
        // stored snapshot (rotated out / device-bound session). No code
        // path can revive it: rotation read-back does not exist in the
        // backend admin API, so say exactly what the user must do.
        err.message = 'Pooled Google cookie expired or not signed in. Paste a fresh full cookie in Admin -> Cookie pool (image extraction needs a signed-in account).';
        err.code = 'GOOGLE_COOKIES_INVALID';
      }
      if (!isBackendSlotFullError(err)) throw err;
      const delay = slotRetryDelayMs(attempt);
      if (Date.now() + delay > retryDeadline) throw err;
      await new Promise((r) => setTimeout(r, delay));
    }
  } finally {
    if (!transferred) release();
  }
}

// Gemini sometimes answers StreamGenerate with a failure frame instead of
// content (binary: "upstream returned a failure reply (inner[31] set)") —
// transient upstream/account hiccup, not a request-shape error. One fresh
// retry clears most; a second failure is reported with guidance instead of
// the raw slot name alone.
export function isUpstreamFailureReply(err) {
  return /failure reply \(inner\[31\] set\)/.test(String(err?.message || ''));
}

export const FALLBACK_BINARY_MODEL = 'gemini-3.6-flash';

export async function withUpstreamRetry(fn, fallbackFn = null) {
  try {
    return await fn();
  } catch (err) {
    if (!isUpstreamFailureReply(err)) throw err;
    try {
      return await fn();
    } catch (err2) {
      if (!isUpstreamFailureReply(err2)) throw err2;
      // Same model failed twice: a validated cookie + discovered models
      // with StreamGenerate failure frames usually means this model/mode
      // is unavailable for the account (paid mode on free account, quota)
      // rather than a dead session. One attempt on the canonical default
      // Flash model separates model failure from cookie failure.
      if (fallbackFn) {
        try {
          return await fallbackFn();
        } catch (err3) {
          if (isUpstreamFailureReply(err3)) {
            err3.message += ` — Gemini returned a failure reply on this model and on fallback ${FALLBACK_BINARY_MODEL}. The pooled Google cookie may be expired/invalid, its authuser may not match the account slot (/u/N), or the account/IP is blocked; check Admin cookie Pool status and authuser.`;
            err3.code = 'UPSTREAM_FAILURE_REPLY';
          }
          throw err3;
        }
      }
      err2.message += ' — Gemini returned a failure reply twice. The pooled Google cookie may be expired/invalid, its authuser may not match the account slot (/u/N), or this model is unavailable for the account; check Admin cookie Pool status and authuser, or try another model.';
      err2.code = 'UPSTREAM_FAILURE_REPLY';
      throw err2;
    }
  }
}

export async function binaryChat({ modelId, reasoningEffort, messages, jsonMode, jsonSchema, timeoutMs, deadlineMs, deadlineAt, signal = null, onStage = null }) {
  // One deadline shared by the first attempt, inner[31] retry and the
  // fallback model — retries must not each get a fresh 570 s.
  const deadline = deadlineAt || Date.now() + (timeoutMs || deadlineMs || generateDeadlineMs());
  const attempt = async (id, effort) => {
    const body = { model: id, messages, stream: false };
    if (effort && effort !== 'none') body.reasoning_effort = effort;
    if (jsonMode) {
      body.response_format = jsonSchema
        ? { type: 'json_schema', json_schema: { schema: jsonSchema } }
        : { type: 'json_object' };
    }
    const res = await binaryRequest(body, { deadlineAt: deadline, signal, onStage });
    try {
      return await res.json();
    } catch (err) {
      throw normalizeBackendError(err, signal);
    }
  };
  const baseId = String(modelId || '').replace(/-thinking(-medium)?$/, '');
  const fallbackFn = baseId && baseId !== FALLBACK_BINARY_MODEL
    ? async () => {
      const out = await attempt(FALLBACK_BINARY_MODEL, 'none');
      if (out && typeof out === 'object') out.__fallbackModel = FALLBACK_BINARY_MODEL;
      return out;
    }
    : null;
  return withUpstreamRetry(() => attempt(modelId, reasoningEffort), fallbackFn);
}

export async function binaryChatStream({ modelId, reasoningEffort, messages, jsonMode, jsonSchema, signal = null, onStage = null }) {
  const body = { model: modelId, messages, stream: true };
  if (reasoningEffort && reasoningEffort !== 'none') body.reasoning_effort = reasoningEffort;
  if (jsonMode) {
    body.response_format = jsonSchema
      ? { type: 'json_schema', json_schema: { schema: jsonSchema } }
      : { type: 'json_object' };
  }
  return binaryRequest(body, { stream: true, signal, onStage });
}

export function messageTextAndThoughts(openAiResponse) {
  const message = openAiResponse?.choices?.[0]?.message || {};
  return {
    text: typeof message.content === 'string' ? message.content : '',
    thoughts: typeof message.reasoning_content === 'string' ? message.reasoning_content : '',
  };
}

// One stateless generate through the binary (geminiwebapi
// run_stateless_generate): json_mode prompt prefix + extract/repair,
// temporary resolution. Returns { text, thoughts, model, thinking_mode,
// thinking_enabled, temporary }.
export async function runStatelessGenerate({
  prompt,
  images = [],
  requestedModel,
  thinkingMode,
  legacyThinking = null,
  jsonMode = false,
  jsonSchema = null,
  temporary = null,
  liveModels = [],
  timeoutMs,
  signal = null,
  onStage = null,
}) {
  let effectivePrompt = prompt;
  if (jsonMode) {
    const schemaNote = jsonSchema
      ? `Match this JSON Schema strictly:\n${JSON.stringify(jsonSchema)}`
      : 'Return a single valid JSON object or array.';
    effectivePrompt =
      'Respond with valid JSON ONLY. Do not use markdown code fences and do not include any text outside the JSON.\n' +
      `${schemaNote}\n\n${prompt}`;
  }
  const target = selectTargetModel(requestedModel, thinkingMode, legacyThinking, liveModels);
  const { id: binaryModelId, reasoningEffort } = binaryModelFor(
    target.model, target.mode, null, target.thinkingEnabled,
  );
  const isTemporary = temporary !== null && temporary !== undefined
    ? Boolean(temporary) : DEFAULT_TEMPORARY;

  let fallbackModel = null;
  const deadlineAt = Date.now() + (timeoutMs || generateDeadlineMs());
  const call = async (text, extraMessages = []) => {
    const openAi = await binaryChat({
      modelId: binaryModelId,
      reasoningEffort,
      messages: [...openAIMessages(text, images), ...extraMessages],
      jsonMode,
      jsonSchema,
      deadlineAt,
      signal,
      onStage,
    });
    if (openAi?.__fallbackModel) fallbackModel = openAi.__fallbackModel;
    return messageTextAndThoughts(openAi);
  };

  let { text, thoughts } = await call(effectivePrompt);
  if (jsonMode) {
    const valid = extractValidJson(text);
    if (valid) {
      text = valid;
    } else if (text.trim()) {
      try {
        const repaired = await call(effectivePrompt, [
          { role: 'assistant', content: text },
          { role: 'user', content: 'Your previous reply was not valid JSON. Reply again with strict JSON ONLY (no markdown fences, no commentary).' },
        ]);
        const validRepaired = extractValidJson(repaired.text);
        if (validRepaired) {
          text = validRepaired;
          if (repaired.thoughts) thoughts = repaired.thoughts;
        }
      } catch { /* keep the original reply, like geminiwebapi */ }
    }
  }
  // Successful generate may have rotated the pooled cookie inside
  // gemini.db: schedule a debounced background snapshot to MongoDB.
  // The request itself never touches MongoDB for cookie state.
  scheduleBackendStateBackup('generate');
  return {
    text,
    thoughts,
    model: fallbackModel || target.activeModel,
    thinking_mode: target.mode,
    thinking_enabled: fallbackModel ? false : target.thinkingEnabled,
    temporary: isTemporary,
  };
}

// ---------------------------------------------------------------------------
// True incremental streaming for the protocol endpoints: upstream SSE
// deltas are forwarded to onDelta as they arrive (the old protocol
// handlers generated in full, then faked one chunk). Disconnect
// (signal abort) cancels the upstream read and releases the backend
// slot. An inner[31] failure frame before any delta retries once,
// then once on the fallback model, like the non-stream path; after
// deltas have flowed an error is reported, never silently restarted.
// No new timeout is added: binaryChatStream keeps the existing
// time-to-headers budget and streams may run while data flows.
// ---------------------------------------------------------------------------
export async function consumeUpstreamSse(response, { signal = null, onDelta } = {}) {
  if (!response || !response.body) {
    throw httpError(502, 'Upstream stream had no body.', { code: 'GENERATION_ERROR' });
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  const onAbort = () => { try { reader.cancel().catch(() => {}); } catch { /* ignore */ } };
  if (signal) signal.addEventListener('abort', onAbort, { once: true });
  let buffer = '';
  let terminal = false;
  let text = '';
  let thoughts = '';
  const processBlock = (block) => {
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
    }
    const data = dataLines.join('\n');
    if (!data) return false;
    if (data === '[DONE]') return true;
    let parsed = null;
    try { parsed = JSON.parse(data); } catch { return false; }
    if (parsed && parsed.error) {
      const upstream = parsed.error;
      const message = typeof upstream === 'string'
        ? upstream
        : String(upstream.message || 'Generation failed.');
      throw httpError(
        Number.isInteger(upstream.status) ? upstream.status : 502,
        message,
        { code: typeof upstream.code === 'string' && upstream.code ? upstream.code : 'GENERATION_ERROR' },
      );
    }
    const choice = parsed?.choices?.[0];
    const delta = choice?.delta || {};
    const dText = typeof delta.content === 'string' ? delta.content : '';
    const dThoughts = typeof delta.reasoning_content === 'string'
      ? delta.reasoning_content : '';
    if (dText || dThoughts) {
      text += dText;
      thoughts += dThoughts;
      if (onDelta) onDelta({ text: dText, thoughts: dThoughts });
    }
    return choice?.finish_reason !== null && choice?.finish_reason !== undefined;
  };
  try {
    for (;;) {
      if (signal?.aborted) {
        throw new DOMException('The operation was aborted.', 'AbortError');
      }
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const blocks = buffer.split(/\r?\n\r?\n/);
      buffer = blocks.pop() || '';
      for (const block of blocks) {
        if (block.trim() && processBlock(block)) { terminal = true; break; }
      }
      if (terminal) break;
    }
    if (!terminal && !signal?.aborted) {
      buffer += decoder.decode();
      if (buffer.trim()) processBlock(buffer.trim());
    }
    if (signal?.aborted) {
      throw new DOMException('The operation was aborted.', 'AbortError');
    }
  } finally {
    if (signal) signal.removeEventListener('abort', onAbort);
    if (terminal || signal?.aborted) {
      try { await reader.cancel(); } catch { /* ignore */ }
    }
    try { reader.releaseLock(); } catch { /* ignore */ }
  }
  return { text, thoughts };
}

export async function runStatelessGenerateStream({
  prompt,
  images = [],
  requestedModel,
  thinkingMode,
  legacyThinking = null,
  jsonMode = false,
  jsonSchema = null,
  temporary = null,
  liveModels = [],
  signal = null,
  onStart = null,
  onDelta = null,
  onStage = null,
}) {
  let effectivePrompt = prompt;
  if (jsonMode) {
    const schemaNote = jsonSchema
      ? `Match this JSON Schema strictly:\n${JSON.stringify(jsonSchema)}`
      : 'Return a single valid JSON object or array.';
    effectivePrompt =
      'Respond with valid JSON ONLY. Do not use markdown code fences and do not include any text outside the JSON.\n' +
      `${schemaNote}\n\n${prompt}`;
  }
  const target = selectTargetModel(requestedModel, thinkingMode, legacyThinking, liveModels);
  const { id: binaryModelId, reasoningEffort } = binaryModelFor(
    target.model, target.mode, null, target.thinkingEnabled,
  );
  const isTemporary = temporary !== null && temporary !== undefined
    ? Boolean(temporary) : DEFAULT_TEMPORARY;
  const info = {
    model: target.activeModel,
    thinking_mode: target.mode,
    thinking_enabled: target.thinkingEnabled,
    temporary: isTemporary,
  };
  if (onStart) onStart(info);

  let emitted = false;
  const attempt = async (modelId, effort) => {
    const response = await binaryChatStream({
      modelId,
      reasoningEffort: effort,
      messages: openAIMessages(effectivePrompt, images),
      jsonMode,
      jsonSchema,
      signal,
      onStage,
    });
    return consumeUpstreamSse(response, {
      signal,
      onDelta: (delta) => {
        emitted = true;
        if (onDelta) onDelta(delta);
      },
    });
  };
  const baseId = String(binaryModelId || '').replace(/-thinking(-medium)?$/, '');
  let fallbackModel = null;
  const fallbackFn = baseId && baseId !== FALLBACK_BINARY_MODEL
    ? async () => {
      if (emitted) {
        throw httpError(502, 'Gemini returned a failure reply mid-stream.', {
          code: 'UPSTREAM_FAILURE_REPLY',
        });
      }
      const out = await attempt(FALLBACK_BINARY_MODEL, 'none');
      fallbackModel = FALLBACK_BINARY_MODEL;
      return out;
    }
    : null;
  let attempts = 0;
  const { text, thoughts } = await withUpstreamRetry(
    async () => {
      attempts += 1;
      if (attempts > 1 && emitted) {
        // Deltas already reached the client: never restart silently.
        throw httpError(502, 'Gemini returned a failure reply (inner[31] set) mid-stream.', {
          code: 'UPSTREAM_FAILURE_REPLY',
        });
      }
      return attempt(binaryModelId, reasoningEffort);
    },
    fallbackFn,
  );
  scheduleBackendStateBackup('generate');
  return {
    text,
    thoughts,
    model: fallbackModel || target.activeModel,
    thinking_mode: target.mode,
    thinking_enabled: fallbackModel ? false : target.thinkingEnabled,
    temporary: isTemporary,
  };
}

// ---------------------------------------------------------------------------
// Gateway /api/generate and /api/generate/fast
// ---------------------------------------------------------------------------
export async function handleGenerate(parsed, { fast = false, liveModels = [], signal = null, onReserved = null, onStage = null } = {}) {
  const startedAt = Date.now();
  const promptTokens = estimateTokens(parsed.prompt);
  const reserveTarget = selectTargetModel(
    parsed.model, parsed.thinkingMode, parsed.useThinking, liveModels);
  checkReserveOrThrow(reserveTarget.activeModel, promptTokens);
  notifyHook(onReserved);
  const gen = await runStatelessGenerate({
    prompt: parsed.prompt,
    images: parsed.images,
    requestedModel: parsed.model,
    thinkingMode: parsed.thinkingMode,
    legacyThinking: parsed.useThinking,
    jsonMode: parsed.jsonMode,
    jsonSchema: parsed.jsonSchema,
    temporary: parsed.temporary,
    liveModels,
    signal,
    onStage,
  });
  const headers = usage.recordCompleted(
    gen.model,
    promptTokens,
    estimateTokens(gen.text),
    gen.thoughts ? estimateTokens(gen.thoughts) : 0,
  );
  return {
    payload: {
      success: true,
      mode: fast ? 'fast_binary' : 'standard',
      model: gen.model,
      thinking_mode: gen.thinking_mode,
      thinking_enabled: gen.thinking_enabled,
      temporary: gen.temporary,
      thoughts: gen.thoughts,
      images_processed: parsed.images.length,
      payload_bytes: parsed.payloadBytes,
      duration_ms: Math.max(1, Math.round(Date.now() - startedAt)),
      text: gen.text,
    },
    headers,
  };
}

// Streaming superset: relays the binary's OpenAI SSE chunks. Usage is
// counted from the relayed text by the caller via recordStreamUsage.
export async function handleGenerateStream(parsed, { fast = false, liveModels = [], signal = null, onReserved = null, onStage = null } = {}) {
  const promptTokens = estimateTokens(parsed.prompt);
  const target = selectTargetModel(parsed.model, parsed.thinkingMode, parsed.useThinking, liveModels);
  checkReserveOrThrow(target.activeModel, promptTokens);
  notifyHook(onReserved);
  const { id: binaryModelId, reasoningEffort } = binaryModelFor(
    target.model, target.mode, null, target.thinkingEnabled,
  );
  let prompt = parsed.prompt;
  if (parsed.jsonMode) {
    const schemaNote = parsed.jsonSchema
      ? `Match this JSON Schema strictly:\n${JSON.stringify(parsed.jsonSchema)}`
      : 'Return a single valid JSON object or array.';
    prompt =
      'Respond with valid JSON ONLY. Do not use markdown code fences and do not include any text outside the JSON.\n' +
      `${schemaNote}\n\n${prompt}`;
  }
  const response = await binaryChatStream({
    modelId: binaryModelId,
    reasoningEffort,
    messages: openAIMessages(prompt, parsed.images),
    jsonMode: parsed.jsonMode,
    jsonSchema: parsed.jsonSchema,
    signal,
    onStage,
  });
  return {
    response,
    headers: usage.buildRateLimitHeaders(target.activeModel),
    activeModel: target.activeModel,
    promptTokens,
    thinking_mode: target.mode,
    thinking_enabled: target.thinkingEnabled,
    temporary: parsed.temporary !== null && parsed.temporary !== undefined
      ? Boolean(parsed.temporary) : DEFAULT_TEMPORARY,
  };
}

// ---------------------------------------------------------------------------
// Protocol prompt extraction (geminiwebapi flattening rules)
// ---------------------------------------------------------------------------
export async function extractOpenAIPrompt(body, { signal = null } = {}) {
  const messages = Array.isArray(body.messages) ? body.messages : [];
  const segments = [];
  const images = [];
  let imgIdx = 0;
  for (const msg of messages) {
    if (!msg || typeof msg !== 'object') continue;
    const role = String(msg.role || 'user').toUpperCase();
    const content = msg.content;
    if (typeof content === 'string') {
      if (content.trim()) {
        segments.push(messages.length === 1 && role === 'USER'
          ? content.trim() : `${role}: ${content.trim()}`);
      }
    } else if (Array.isArray(content)) {
      const textBits = [];
      for (const part of content) {
        if (!part || typeof part !== 'object') continue;
        if (part.type === 'text' && typeof part.text === 'string' && part.text.trim()) {
          textBits.push(part.text.trim());
        } else if (part.type === 'image_url' && part.image_url) {
          const urlVal = typeof part.image_url === 'string'
            ? part.image_url : String(part.image_url.url || '');
          if (urlVal) {
            imgIdx += 1;
            images.push(await stageImageUrl(urlVal, imgIdx, { signal }));
          }
        }
      }
      if (textBits.length) {
        const joined = textBits.join('\n');
        segments.push(messages.length === 1 && role === 'USER' ? joined : `${role}: ${joined}`);
      }
    }
  }
  return { prompt: segments.join('\n\n').trim(), images };
}

export async function extractClaudePrompt(body, { withImages = true, signal = null } = {}) {
  const segments = [];
  const images = [];
  let imgIdx = 0;
  const systemVal = body.system;
  if (typeof systemVal === 'string' && systemVal.trim()) {
    segments.push(`SYSTEM: ${systemVal.trim()}`);
  } else if (Array.isArray(systemVal)) {
    const bits = systemVal
      .filter((b) => b && typeof b === 'object' && b.type === 'text' && String(b.text || '').trim())
      .map((b) => String(b.text).trim());
    if (bits.length) segments.push(`SYSTEM: ${bits.join('\n')}`);
  }
  const messages = Array.isArray(body.messages) ? body.messages : [];
  for (const msg of messages) {
    if (!msg || typeof msg !== 'object') continue;
    const role = String(msg.role || 'user').toUpperCase();
    const content = msg.content;
    if (typeof content === 'string') {
      if (content.trim()) {
        segments.push(messages.length === 1 && !systemVal && role === 'USER'
          ? content.trim() : `${role}: ${content.trim()}`);
      }
    } else if (Array.isArray(content)) {
      const textBits = [];
      for (const block of content) {
        if (!block || typeof block !== 'object') continue;
        if (block.type === 'text' && typeof block.text === 'string' && block.text.trim()) {
          textBits.push(block.text.trim());
        } else if (block.type === 'image' && block.source && typeof block.source === 'object' && withImages) {
          const src = block.source;
          imgIdx += 1;
          if (src.type === 'base64' && src.data) {
            images.push(await stageBase64Image(
              String(src.data), String(src.media_type || 'image/jpeg'), imgIdx,
            ));
          } else if (src.type === 'url' && src.url) {
            images.push(await stageImageUrl(String(src.url), imgIdx, { signal }));
          } else {
            imgIdx -= 1;
          }
        } else if (block.type === 'tool_result') {
          const sub = block.content;
          if (typeof sub === 'string' && sub.trim()) textBits.push(sub.trim());
          else if (Array.isArray(sub)) {
            for (const item of sub) {
              if (item && typeof item === 'object' && item.type === 'text' &&
                  String(item.text || '').trim()) {
                textBits.push(String(item.text).trim());
              }
            }
          }
        }
      }
      if (textBits.length) {
        const joined = textBits.join('\n');
        segments.push(messages.length === 1 && !systemVal && role === 'USER'
          ? joined : `${role}: ${joined}`);
      }
    }
  }
  return { prompt: segments.join('\n\n').trim(), images };
}

export async function extractGeminiPrompt(body, { signal = null } = {}) {
  const contents = Array.isArray(body.contents) ? body.contents : [];
  const segments = [];
  const images = [];
  let imgIdx = 0;
  const sysInst = body.systemInstruction || body.system_instruction;
  if (sysInst && typeof sysInst === 'object' && Array.isArray(sysInst.parts)) {
    const sysText = sysInst.parts
      .filter((p) => p && typeof p === 'object' && String(p.text || '').trim())
      .map((p) => String(p.text).trim())
      .join('\n');
    if (sysText) segments.push(`SYSTEM: ${sysText}`);
  }
  for (const c of contents) {
    if (!c || typeof c !== 'object') continue;
    const role = String(c.role || 'user').toUpperCase();
    const textBits = [];
    for (const part of c.parts || []) {
      if (!part || typeof part !== 'object') continue;
      if (typeof part.text === 'string' && part.text.trim()) textBits.push(part.text.trim());
      const inline = part.inlineData || part.inline_data;
      if (inline && typeof inline === 'object' && inline.data) {
        imgIdx += 1;
        images.push(await stageBase64Image(
          String(inline.data),
          String(inline.mimeType || inline.mime_type || 'image/jpeg'),
          imgIdx,
        ));
      }
      const fileData = part.fileData || part.file_data;
      if (fileData && typeof fileData === 'object') {
        const uri = String(fileData.fileUri || fileData.file_uri || '');
        if (uri.startsWith('http://') || uri.startsWith('https://')) {
          imgIdx += 1;
          images.push(await stageImageUrl(uri, imgIdx, { signal }));
        }
      }
    }
    if (textBits.length) {
      const joined = textBits.join('\n');
      segments.push(contents.length === 1 && !sysInst && role === 'USER'
        ? joined : `${role}: ${joined}`);
    }
  }
  return { prompt: segments.join('\n\n').trim(), images };
}

function budgetToMode(budget) {
  if (budget <= 0) return 'off';
  if (budget <= 1024) return 'minimal';
  if (budget <= 4096) return 'low';
  if (budget <= 16384) return 'medium';
  return 'high';
}

export function resolveClaudeThinkingMode(body, reqModel) {
  const explicit = body.thinking_mode || body.thinkingMode;
  if (explicit) {
    return normalizeThinkingMode(String(explicit), reqModel.toLowerCase().includes('thinking'));
  }
  const thinkingObj = body.thinking && typeof body.thinking === 'object' ? body.thinking : {};
  const tType = String(thinkingObj.type || '').trim().toLowerCase();
  if (['disabled', 'off', 'none'].includes(tType)) return 'off';
  if (['enabled', 'adaptive'].includes(tType)) {
    const budget = thinkingObj.budget_tokens;
    if (typeof budget === 'number') return budgetToMode(budget);
    return 'high';
  }
  return reqModel.toLowerCase().includes('thinking') ? 'high' : 'auto';
}

export function resolveGeminiThinkingMode(genCfg, reqModel) {
  const tCfg = genCfg.thinkingConfig || genCfg.thinking_config;
  if (tCfg && typeof tCfg === 'object') {
    const level = String(
      tCfg.thinkingLevel || tCfg.thinking_level || tCfg.thinkingMode || '',
    ).trim().toLowerCase();
    if (level) {
      return normalizeThinkingMode(level, reqModel.toLowerCase().includes('thinking'));
    }
    const budget = tCfg.thinkingBudget !== undefined && tCfg.thinkingBudget !== null
      ? tCfg.thinkingBudget : tCfg.thinking_budget;
    if (typeof budget === 'number') return budgetToMode(budget);
    return 'high';
  }
  return reqModel.toLowerCase().includes('thinking') ? 'high' : 'auto';
}

export function totalImageBytes(images) {
  return (images || []).reduce((sum, img) => sum + img.bytes, 0);
}

export { checkReserveOrThrow, sseHeaders };
export function newId(prefix) {
  return `${prefix}${randomUUID().replace(/-/g, '').slice(0, 24)}`;
}
