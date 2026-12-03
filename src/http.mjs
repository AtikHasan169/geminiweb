// Minimal HTTP helpers for geminiweb (node:http, no dependencies).
import { MAX_TOTAL_BYTES } from './config.mjs';

const EXPOSE_HEADERS = [
  'Retry-After',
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

export function corsHeaders(req) {
  const origin = req.headers.origin || '*';
  return {
    'Access-Control-Allow-Origin': origin,
    'Access-Control-Allow-Credentials': 'true',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-API-Key, x-api-key, x-goog-api-key, X-Admin-Token, X-Prompt, X-Model, X-Thinking-Mode, X-Thinking, X-Json-Mode, X-Temporary, X-Epassport-Key, X-Device-Token, X-Bhata-User-Id, X-Bhata-User-Name, X-Bhata-User-Role, X-Bhata-Username',
    'Access-Control-Expose-Headers': EXPOSE_HEADERS,
    Vary: 'Origin',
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

// Read the full request body as a Buffer (enforces the 20 MB cap).
export function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let tooBig = false;
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > MAX_TOTAL_BYTES) {
        tooBig = true;
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (tooBig) {
        reject(Object.assign(new Error('Upload exceeds the size limit.'), { status: 413 }));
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
    'Cache-Control': 'no-cache',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  };
}

// Relay an upstream SSE response to the client. The upstream body is a
// WHATWG ReadableStream (no .on()), so consume it with async iteration.
// NOTE: stream chunks are Uint8Array — Uint8Array.toString() gives a
// comma-joined list of byte values, NOT text. Decode via Buffer first.
export async function relaySse(upstreamRes, req, res, cors, onComplete = null) {
  res.writeHead(200, { ...sseHeaders(), ...cors });
  let sawDone = false;
  let clientGone = false;
  let tail = '';
  let collectedText = '';
  let collectedThoughts = '';
  let pending = '';
  req.on('close', () => {
    clientGone = true;
    try { upstreamRes.body.cancel(); } catch { /* ignore */ }
  });
  try {
    for await (const chunk of upstreamRes.body) {
      if (clientGone || res.writableEnded) break;
      const s = Buffer.from(chunk).toString('utf8');
      // Check against the tail so a [DONE] split across chunk boundaries is seen.
      if ((tail + s).includes('[DONE]')) sawDone = true;
      tail = (tail + s).slice(-16);
      if (onComplete) {
        pending += s;
        const blocks = pending.split('\n\n');
        pending = blocks.pop();
        for (const block of blocks) {
          for (const line of block.split('\n')) {
            if (!line.startsWith('data:')) continue;
            const data = line.slice(5).trim();
            if (!data || data === '[DONE]') continue;
            try {
              const delta = JSON.parse(data).choices?.[0]?.delta || {};
              if (typeof delta.content === 'string') collectedText += delta.content;
              if (typeof delta.reasoning_content === 'string') collectedThoughts += delta.reasoning_content;
            } catch { /* partial line */ }
          }
        }
      }
      res.write(chunk);
    }
  } catch {
    // Upstream aborted mid-stream; end with what we have.
  }
  if (!res.writableEnded) {
    if (!sawDone) res.write('data: [DONE]\n\n');
    res.end();
  }
  if (onComplete) {
    try { onComplete(collectedText, collectedThoughts); } catch { /* ignore */ }
  }
}
