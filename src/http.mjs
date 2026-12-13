// Minimal HTTP helpers for geminiweb (node:http, no dependencies).
import { MAX_TOTAL_BYTES } from './config.mjs';

const EXPOSE_HEADERS = [
  'Retry-After',
  'Content-Disposition',
  'X-RateLimit-Limit-Requests',
  'X-RateLimit-Remaining-Requests',
  'X-RateLimit-Reset-Requests',
  'X-RateLimit-Limit-Tokens',
  'X-RateLimit-Remaining-Tokens',
  'X-RateLimit-Reset-Tokens',
  'X-RateLimit-Model',
  'X-RateLimit-Model-Limit-Day',
  'X-RateLimit-Model-Remaining-Day',
  'X-RateLimit-Model-Limit-RPM',
  'X-RateLimit-Model-Remaining-RPM',
].join(', ');

// Credentialed CORS is narrowed to known browser origins: the panel
// (atikhasan169.github.io), the bhata site the panel runs on
// (*.bhata.gov.bd), localhost dummy/dev, and same origin (Playground).
// Any other Origin gets no Access-Control-Allow-Origin, so browsers
// block reading the response. Non-browser API clients send no Origin
// and are unaffected (CORS never applied to them).
function parseOrigin(origin) {
  if (!origin || typeof origin !== 'string') return null;
  try {
    const url = new URL(origin);
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    return url;
  } catch {
    return null;
  }
}

export function isPanelOrigin(origin) {
  const url = parseOrigin(origin);
  if (!url) return false;
  const host = url.hostname.toLowerCase();
  return host === 'atikhasan169.github.io'
    || host === 'bhata.gov.bd'
    || host.endsWith('.bhata.gov.bd');
}

export function isAllowedCorsOrigin(origin, reqHost = '') {
  const url = parseOrigin(origin);
  if (!url) return false;
  const host = url.hostname.toLowerCase();
  if (isPanelOrigin(origin)) return true;
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return true;
  const hostHeader = String(reqHost || '').toLowerCase();
  return Boolean(hostHeader) && url.host.toLowerCase() === hostHeader;
}

export function corsHeaders(req) {
  const origin = req.headers.origin;
  const base = { Vary: 'Origin' };
  if (!origin || !isAllowedCorsOrigin(origin, req.headers.host)) return base;
  return {
    ...base,
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, x-api-key, x-goog-api-key, X-Admin-Token, X-Prompt, X-Model, X-Thinking-Mode, X-Thinking, X-Json-Mode, X-Temporary, X-Stream, X-Epassport-Key, X-Device-Token, X-Bhata-User-Id, X-Bhata-User-Name, X-Bhata-User-Role, X-Bhata-Username, X-Bhata-User-Mobile, X-Bhata-Email, X-Bhata-Area, X-Bhata-Union, X-Bhata-Upazila, X-Bhata-District',
    'Access-Control-Expose-Headers': EXPOSE_HEADERS,
  };
}

export function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

// extra = extra BODY fields (e.g. {code}); headers go in the 5th arg.
export function sendError(res, status, detail, extra = {}, headers = {}) {
  sendJson(res, status, { detail, ...extra }, headers);
}

export function rateLimitHeaders(limited) {
  if (!limited) return {};
  if (limited.headers) return limited.headers;
  return { 'Retry-After': String(limited.retryAfter || 60) };
}

// Read the full request body as a Buffer. The default cap is the
// gateway upload limit; sensitive JSON routes may pass a tighter cap.
export function readBody(req, maxBytes = MAX_TOTAL_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooBig = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        tooBig = true;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooBig) {
        reject(Object.assign(new Error('Upload exceeds the size limit.'), {
          status: 413,
          code: 'payload_too_large',
        }));
        return;
      }
      resolve(Buffer.concat(chunks));
    });
    req.on('error', reject);
  });
}

export function parseJsonBody(rawBody) {
  const text = Buffer.isBuffer(rawBody) ? rawBody.toString('utf8') : String(rawBody || '');
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw Object.assign(new Error('Invalid JSON body.'), { status: 400, code: 'bad_request' });
  }
}

export function errorStatus(err) {
  if (err && Number.isInteger(err.status) && err.status >= 400 && err.status < 600) return err.status;
  return 500;
}

export function errorDetail(err) {
  return (err && err.message) ? err.message : 'Internal error.';
}

export function sseHeaders() {
  return {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  };
}

// Open the SSE response immediately: disable Nagle (small deltas must not
// wait for a full TCP segment), flush headers, and send a comment frame so
// proxies/edges start forwarding instead of buffering until first content.
// Callers may do this before the upstream request so the client sees the
// stream open while the backend is still thinking.
export function startSse(res, cors = {}) {
  try { res.socket?.setNoDelay(true); } catch { /* ignore */ }
  res.writeHead(200, { ...sseHeaders(), ...cors });
  if (typeof res.flushHeaders === 'function') res.flushHeaders();
  res.write(': connected\n\n');
}

// Relay an upstream SSE response to the client, re-framed event by event.
//
// Why re-frame instead of raw passthrough: upstream TCP chunks coalesce
// unpredictably (undici/edge/browser), and the Go backend sometimes
// delivers the whole answer as ONE delta (first frame 1 char, second
// frame everything) — the client then sees no streaming at all. Parsing
// events as they arrive and writing each one immediately keeps delivery
// incremental; an oversized single delta is split into small delta
// events paced a few ms apart so it still arrives progressively instead
// of in one block. Total text/order/finish semantics are preserved.
const SPLIT_DELTA_MIN = 256; // only split deltas bigger than this
const SPLIT_PIECE_CHARS = 64;
const SPLIT_MAX_PIECES = 40; // bounds added pacing delay (~0.5 s worst)
const SPLIT_PACE_MS = 12;

function splitDeltaText(text) {
  const pieceChars = Math.max(
    SPLIT_PIECE_CHARS,
    Math.ceil(text.length / SPLIT_MAX_PIECES),
  );
  const pieces = [];
  for (let i = 0; i < text.length; i += pieceChars) {
    pieces.push(text.slice(i, i + pieceChars));
  }
  return pieces;
}

export async function relaySse(upstreamRes, req, res, cors, onComplete = null, { alreadyStarted = false } = {}) {
  if (!alreadyStarted) startSse(res, cors);
  // Heartbeat comment during long thought phases with no deltas, so edges
  // do not buffer/close and the client knows the stream is alive.
  const heartbeat = setInterval(() => {
    if (!res.writableEnded) { try { res.write(': ping\n\n'); } catch { /* ignore */ } }
  }, 15_000);
  heartbeat.unref?.();
  let sawDone = false;
  let clientGone = false;
  let collectedText = '';
  let collectedThoughts = '';
  req.on('close', () => {
    clientGone = true;
    try { upstreamRes.body.cancel(); } catch { /* ignore */ }
  });

  const writeEvent = (block) => {
    if (!clientGone && !res.writableEnded) res.write(`${block}\n\n`);
  };

  // Emit one parsed SSE block; returns true when the block is terminal.
  // Terminal means [DONE], an SSE error, a finish reason, or a gateway
  // done event. The upstream body may stay open after any of those
  // (keep-alive), and waiting for it to close held the backend queue
  // slot and left the client stuck on "Sending..." — so the relay
  // ends and cancels upstream on the terminal event itself. This is
  // not a timeout: a silent-but-running generation is left alone.
  const emitBlock = async (block) => {
    const dataLines = [];
    for (const line of block.split(/\r?\n/)) {
      if (line.startsWith('data:')) dataLines.push(line.slice(5).trim());
    }
    const data = dataLines.join('\n');
    if (data === '[DONE]') {
      sawDone = true;
      writeEvent(block);
      return true;
    }
    let parsed = null;
    try { parsed = data ? JSON.parse(data) : null; } catch { /* passthrough */ }
    const terminal = Boolean(parsed && (
      parsed.error
      || parsed.done === true
      || parsed.type === 'message_stop'
      || (parsed.choices?.[0]?.finish_reason !== null
        && parsed.choices?.[0]?.finish_reason !== undefined)
      || parsed.candidates?.[0]?.finishReason
    ));
    const delta = parsed?.choices?.[0]?.delta;
    if (delta && typeof delta === 'object') {
      if (typeof delta.content === 'string') collectedText += delta.content;
      if (typeof delta.reasoning_content === 'string') {
        collectedThoughts += delta.reasoning_content;
      }
      const bigField = ['content', 'reasoning_content'].find(
        (f) => typeof delta[f] === 'string' && delta[f].length > SPLIT_DELTA_MIN,
      );
      if (bigField) {
        const pieces = splitDeltaText(delta[bigField]);
        for (let i = 0; i < pieces.length; i += 1) {
          if (clientGone || res.writableEnded) return terminal;
          if (i > 0) await new Promise((r) => setTimeout(r, SPLIT_PACE_MS));
          const clone = JSON.parse(JSON.stringify(parsed));
          const d = clone.choices[0].delta;
          d[bigField] = pieces[i];
          // The other text field rides only on the first piece; role too.
          const other = bigField === 'content' ? 'reasoning_content' : 'content';
          if (i > 0) { delete d[other]; delete d.role; }
          if (i < pieces.length - 1) {
            clone.choices[0].finish_reason = null;
            delete clone.usage;
          }
          writeEvent(`data: ${JSON.stringify(clone)}`);
        }
        return terminal;
      }
    }
    writeEvent(block);
    return terminal;
  };

  try {
    const decoder = new TextDecoder();
    let buffer = '';
    let terminal = false;
    for await (const chunk of upstreamRes.body) {
      if (clientGone || res.writableEnded) break;
      buffer += decoder.decode(chunk, { stream: true });
      const blocks = buffer.split(/\r?\n\r?\n/);
      buffer = blocks.pop() || '';
      for (const block of blocks) {
        if (block.trim() && await emitBlock(block)) { terminal = true; break; }
      }
      if (terminal) break;
    }
    if (!terminal && !clientGone && !res.writableEnded) {
      buffer += decoder.decode();
      if (buffer.trim()) await emitBlock(buffer.trim());
    }
    if (terminal || clientGone || res.writableEnded) {
      // Release the upstream body (and with it the backend queue slot
      // wrapStreamResponse holds) instead of waiting for a close that
      // may never come after a terminal event.
      try { await upstreamRes.body.cancel(); } catch { /* ignore */ }
    }
  } catch {
    // Upstream aborted mid-stream; end with what we have.
  }
  clearInterval(heartbeat);
  if (!res.writableEnded) {
    if (!sawDone) res.write('data: [DONE]\n\n');
    res.end();
  }
  if (onComplete) {
    try { onComplete(collectedText, collectedThoughts); } catch { /* ignore */ }
  }
}
