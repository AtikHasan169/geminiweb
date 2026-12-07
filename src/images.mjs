// Image input handling for geminiweb (original behavior).
// Only JPEG/PNG/WEBP by magic bytes; 20 MB per file.
// Remote http(s) images are SSRF-guarded: private/localhost/
// link-local/metadata IPs and hostnames are blocked, DNS answers
// are validated and pinned for the connection (no rebinding gap),
// every redirect hop is revalidated, and the body is streamed
// under the size cap instead of buffered whole.
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { ACCEPTED_IMAGE_MIMES, MAX_SINGLE_FILE_BYTES } from './config.mjs';

export const MAX_LIMIT_LABEL = '20 MB';

function httpError(status, message) {
  return Object.assign(new Error(message), { status });
}

// Strict magic-byte detection: unknown bytes are not an image.
export function detectMime(buf) {
  if (buf && buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf && buf.length >= 4 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png';
  if (buf && buf.length >= 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}

export function dataUriFor(mime, base64) {
  return `data:${mime};base64,${base64}`;
}

export function decodeBase64Bytes(b64Str, index) {
  const cleaned = String(b64Str || '').replace(/\s+/g, '');
  if (!cleaned) throw httpError(400, `Empty base64 image payload at index ${index}.`);
  // Python base64.b64decode is strict about alphabet/padding placement;
  // Buffer.from is lenient, so validate first.
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned)) {
    throw httpError(400, `Invalid base64 image string at index ${index}.`);
  }
  let padded = cleaned;
  const pad = padded.length % 4;
  if (pad) padded += '='.repeat(4 - pad);
  let raw;
  try {
    raw = Buffer.from(padded, 'base64');
    // Round-trip check catches invalid padding bits Python rejects.
    if (raw.toString('base64').replace(/=+$/, '') !== cleaned.replace(/=+$/, '')) {
      throw new Error('invalid');
    }
  } catch {
    throw httpError(400, `Invalid base64 image string at index ${index}.`);
  }
  if (!raw.length) throw httpError(400, `Empty base64 image payload at index ${index}.`);
  if (raw.length > MAX_SINGLE_FILE_BYTES) {
    throw httpError(413, `Image #${index} exceeds ${MAX_LIMIT_LABEL} limit.`);
  }
  return raw;
}

function toImage(buf, mime) {
  return { mime, base64: buf.toString('base64'), bytes: buf.length };
}

const DATA_URL_RE = /^data:([^;,]+)?(;base64)?,([\s\S]+)$/;

// ---------------------------------------------------------------------------
// Remote image SSRF guard
// ---------------------------------------------------------------------------
function parseIpv4(ip) {
  const parts = String(ip).split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((part) => (/^\d+$/.test(part) ? Number(part) : NaN));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return nums;
}

function isBlockedIpv4([a, b, c]) {
  if (a === 0 || a === 10 || a === 127) return true; // this-host, private, loopback
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT shared space
  if (a === 169 && b === 254) return true; // link-local + cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // private
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF special / TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay (deprecated)
  if (a === 192 && b === 168) return true; // private
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // multicast + reserved + broadcast
  return false;
}

function parseIpv6Groups(ip) {
  let text = String(ip).toLowerCase().split('%')[0];
  // Embedded IPv4 tail (::ffff:127.0.0.1) -> two hex groups.
  const v4Tail = text.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (v4Tail) {
    const nums = parseIpv4(v4Tail[1]);
    if (!nums) return null;
    const hi = ((nums[0] << 8) | nums[1]).toString(16);
    const lo = ((nums[2] << 8) | nums[3]).toString(16);
    text = `${text.slice(0, v4Tail.index)}${hi}:${lo}`;
  }
  const [head, tail] = text.split('::');
  const headGroups = head ? head.split(':').filter(Boolean) : [];
  const tailGroups = tail ? tail.split(':').filter(Boolean) : [];
  let groups;
  if (text.includes('::')) {
    const missing = 8 - headGroups.length - tailGroups.length;
    if (missing < 0) return null;
    groups = [...headGroups, ...Array(missing).fill('0'), ...tailGroups];
  } else {
    groups = headGroups;
  }
  if (groups.length !== 8) return null;
  const nums = groups.map((g) => parseInt(g, 16));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 0xffff)) return null;
  return nums;
}

export function isBlockedIp(ip) {
  const text = String(ip || '').trim().replace(/^\[|\]$/g, '');
  const v4 = parseIpv4(text);
  if (v4) return isBlockedIpv4(v4);
  const g = parseIpv6Groups(text);
  if (!g) return true; // unparseable address: fail closed
  const embeddedV4 = () => [
    (g[6] >> 8) & 0xff, g[6] & 0xff, (g[7] >> 8) & 0xff, g[7] & 0xff,
  ];
  if (g.every((n) => n === 0)) return true; // :: unspecified
  if (g.slice(0, 7).every((n) => n === 0) && g[7] === 1) return true; // ::1
  if (g.slice(0, 5).every((n) => n === 0) && g[5] === 0xffff) {
    return isBlockedIpv4(embeddedV4()); // IPv4-mapped
  }
  if (g.slice(0, 6).every((n) => n === 0)) {
    return isBlockedIpv4(embeddedV4()); // IPv4-compatible (deprecated)
  }
  if (g[0] === 0x64 && g[1] === 0xff9b) return isBlockedIpv4(embeddedV4()); // NAT64
  if (g[0] === 0x2002) {
    // 6to4 embeds the IPv4 relay in groups 1-2.
    return isBlockedIpv4([(g[1] >> 8) & 0xff, g[1] & 0xff, (g[2] >> 8) & 0xff, g[2] & 0xff]);
  }
  if ((g[0] & 0xfe00) === 0xfc00) return true; // unique-local fc00::/7
  if ((g[0] & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((g[0] & 0xff00) === 0xff00) return true; // multicast
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true; // discard 100::/64
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // documentation
  if (g[0] === 0x2001 && g[1] === 0x0002) return true; // benchmarking
  return false;
}

function isBlockedHostname(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/\.$/, '');
  if (!host) return true;
  if (host === 'localhost' || host.endsWith('.localhost')) return true;
  if (host.endsWith('.local') || host.endsWith('.internal')) return true;
  if (host === 'metadata.google.internal' || host === 'instance-data') return true;
  // Single-label names are intranet hosts, never public image CDNs.
  if (!host.includes('.') && !net.isIP(host)) return true;
  return false;
}

const defaultLookup = (hostname) => dns.promises.lookup(hostname, {
  all: true, verbatim: true,
});

// Validate one URL hop and return the addresses the connection may
// use. Any blocked answer blocks the hop (a mixed answer set is a
// rebinding attempt, not a CDN).
export async function validateRemoteImageUrl(url, index, lookupImpl = defaultLookup) {
  const blocked = () => httpError(400, `Remote image #${index} URL is not allowed.`);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw blocked();
  if (url.username || url.password) throw blocked();
  const hostname = url.hostname.replace(/^\[|\]$/g, '');
  if (isBlockedHostname(hostname)) throw blocked();
  if (net.isIP(hostname)) {
    if (isBlockedIp(hostname)) throw blocked();
    return [{ address: hostname, family: net.isIP(hostname) }];
  }
  let answers;
  try {
    answers = await lookupImpl(hostname);
  } catch {
    throw httpError(400, `Remote image #${index} fetch failed (DNS lookup failed).`);
  }
  const list = (Array.isArray(answers) ? answers : [answers])
    .map((a) => (typeof a === 'string' ? { address: a, family: net.isIP(a) } : a))
    .filter((a) => a && a.address);
  if (!list.length) {
    throw httpError(400, `Remote image #${index} fetch failed (DNS lookup failed).`);
  }
  if (list.some((a) => isBlockedIp(a.address))) throw blocked();
  return list;
}

// One HTTP(S) GET pinned to a validated address: the custom lookup
// answers only with pre-validated IPs, so DNS cannot rebind between
// validation and connect. TLS SNI/certificate name stay the hostname.
function pinnedRequest(url, addresses, { headers, signal }) {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === 'https:' ? https : http;
    const lookup = (hostname, options, callback) => {
      if (typeof options === 'function') { callback = options; options = {}; }
      if (options && options.all) {
        callback(null, addresses.map((a) => ({ address: a.address, family: a.family || net.isIP(a.address) })));
      } else {
        const first = addresses[0];
        callback(null, first.address, first.family || net.isIP(first.address));
      }
    };
    const req = transport.request(url, {
      method: 'GET',
      headers,
      lookup,
      signal,
      servername: net.isIP(url.hostname.replace(/^\[|\]$/g, ''))
        ? undefined : url.hostname,
    }, (res) => {
      resolve({
        status: res.statusCode || 0,
        headers: res.headers,
        body: res,
        cancel: () => { try { res.destroy(); } catch { /* ignore */ } },
      });
    });
    req.on('error', reject);
    req.end();
  });
}

function headerValue(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === 'function') return headers.get(name);
  const value = headers[name] ?? headers[name.toLowerCase()];
  return Array.isArray(value) ? value[0] : (value ?? null);
}

async function readBodyCapped(response, index, maxBytes) {
  const declared = Number(headerValue(response.headers, 'content-length'));
  if (Number.isFinite(declared) && declared > maxBytes) {
    try { response.cancel?.(); } catch { /* ignore */ }
    try { await response.body?.cancel?.(); } catch { /* ignore */ }
    throw httpError(413, `Remote image #${index} exceeds ${MAX_LIMIT_LABEL} limit.`);
  }
  const chunks = [];
  let total = 0;
  const push = (chunk) => {
    total += chunk.length;
    if (total > maxBytes) {
      throw httpError(413, `Remote image #${index} exceeds ${MAX_LIMIT_LABEL} limit.`);
    }
    chunks.push(Buffer.from(chunk));
  };
  const body = response.body;
  if (body && typeof body.getReader === 'function') {
    const reader = body.getReader();
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        push(value);
      }
    } catch (err) {
      try { await reader.cancel(); } catch { /* ignore */ }
      throw err;
    }
  } else if (body && typeof body[Symbol.asyncIterator] === 'function') {
    try {
      for await (const chunk of body) push(chunk);
    } catch (err) {
      try { response.cancel?.(); } catch { /* ignore */ }
      throw err;
    }
  } else if (typeof response.arrayBuffer === 'function') {
    push(Buffer.from(await response.arrayBuffer()));
  }
  return Buffer.concat(chunks);
}

const REMOTE_IMAGE_TIMEOUT_MS = 20_000;
const REMOTE_IMAGE_MAX_REDIRECTS = 5;

export async function fetchRemoteImageBytes(urlStr, index, options = {}) {
  const maxBytes = options.maxBytes || MAX_SINGLE_FILE_BYTES;
  const lookupImpl = options.lookupImpl || defaultLookup;
  // Whole-chain deadline (redirects included), same 20 s the plain
  // fetch used before; a caller disconnect signal aborts sooner.
  const timeoutSignal = AbortSignal.timeout(REMOTE_IMAGE_TIMEOUT_MS);
  const signal = options.signal
    ? AbortSignal.any([options.signal, timeoutSignal])
    : timeoutSignal;
  let url;
  try {
    url = new URL(urlStr);
  } catch {
    throw httpError(400, `Remote image #${index} URL is not allowed.`);
  }
  for (let hop = 0; hop <= REMOTE_IMAGE_MAX_REDIRECTS; hop += 1) {
    const addresses = await validateRemoteImageUrl(url, index, lookupImpl);
    let response;
    try {
      if (options.fetchImpl) {
        const res = await options.fetchImpl(url.toString(), {
          headers: { 'User-Agent': 'gemini-gateway/2.0' },
          redirect: 'manual',
          signal,
        });
        response = {
          status: res.status,
          headers: res.headers,
          body: res.body,
          cancel: () => { try { res.body?.cancel?.(); } catch { /* ignore */ } },
          arrayBuffer: res.arrayBuffer?.bind(res),
        };
      } else {
        response = await pinnedRequest(url, addresses, {
          headers: {
            'User-Agent': 'gemini-gateway/2.0',
            Accept: 'image/jpeg,image/png,image/webp,*/*;q=0.8',
            'Accept-Encoding': 'identity',
          },
          signal,
        });
      }
    } catch (err) {
      if (err && Number.isInteger(err.status)) throw err;
      if (options.signal?.aborted) throw err;
      throw httpError(400, `Remote image #${index} fetch failed (${err.message || 'network error'}).`);
    }
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = headerValue(response.headers, 'location');
      try { response.cancel?.(); } catch { /* ignore */ }
      try { await response.body?.cancel?.(); } catch { /* ignore */ }
      if (!location || hop === REMOTE_IMAGE_MAX_REDIRECTS) {
        throw httpError(400, `Remote image #${index} fetch failed (HTTP ${response.status}).`);
      }
      try {
        url = new URL(location, url);
      } catch {
        throw httpError(400, `Remote image #${index} URL is not allowed.`);
      }
      continue; // next hop revalidates hostname + DNS + pinned IP
    }
    if (response.status < 200 || response.status >= 300) {
      try { response.cancel?.(); } catch { /* ignore */ }
      throw httpError(400, `Remote image #${index} fetch failed (HTTP ${response.status}).`);
    }
    return readBodyCapped(response, index, maxBytes);
  }
  throw httpError(400, `Remote image #${index} fetch failed (too many redirects).`);
}

// Data URI, http(s) URL, or bare base64. options ({fetchImpl,
// lookupImpl, maxBytes, signal}) exist for tests + disconnect abort.
export async function stageImageUrl(urlStr, index, options = {}) {
  const trimmed = String(urlStr || '').trim();
  const m = DATA_URL_RE.exec(trimmed);
  if (m) {
    const raw = m[2]
      ? decodeBase64Bytes(m[3], index)
      : Buffer.from(decodeURIComponent(m[3]), 'utf8');
    const mime = detectMime(raw);
    if (!mime || !ACCEPTED_IMAGE_MIMES.has(mime)) {
      throw httpError(400, `Unsupported image type (${mime || 'unknown'}). Allowed: JPEG, PNG, WEBP.`);
    }
    return toImage(raw, mime);
  }
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    const raw = await fetchRemoteImageBytes(trimmed, index, options);
    const mime = detectMime(raw);
    if (!mime) {
      throw httpError(400, 'Unsupported remote image type (unknown).');
    }
    return toImage(raw, mime);
  }
  const raw = decodeBase64Bytes(trimmed, index);
  const mime = detectMime(raw);
  if (!mime) throw httpError(400, 'Unsupported image type (unknown). Allowed: JPEG, PNG, WEBP.');
  return toImage(raw, mime);
}

export async function stageBase64Image(b64Data, rawMime, index) {
  const trimmed = String(b64Data || '').trim();
  const m = DATA_URL_RE.exec(trimmed);
  let raw;
  let mime;
  if (m) {
    raw = m[2]
      ? decodeBase64Bytes(m[3], index)
      : Buffer.from(decodeURIComponent(m[3]), 'utf8');
    mime = detectMime(raw);
  } else {
    raw = decodeBase64Bytes(trimmed, index);
    mime = detectMime(raw);
  }
  if (!mime || !ACCEPTED_IMAGE_MIMES.has(mime)) {
    throw httpError(400, `Unsupported image type (${mime || 'unknown'}). Allowed: JPEG, PNG, WEBP.`);
  }
  return toImage(raw, mime);
}


export async function stageFlexibleImage(item, index, options = {}) {
  if (typeof item === 'string') return stageImageUrl(item, index, options);
  if (item && typeof item === 'object' && !Buffer.isBuffer(item)) {
    const rawMime = String(item.mime_type || item.mimeType || item.media_type || 'image/jpeg');
    let dataVal = item.data || item.base64 || item.url || item.image_url;
    if (dataVal && typeof dataVal === 'object') dataVal = dataVal.url || dataVal.data;
    if (typeof dataVal === 'string' && dataVal.trim()) {
      const s = dataVal.trim();
      if (s.startsWith('data:') || s.startsWith('http://') || s.startsWith('https://')) {
        return stageImageUrl(s, index, options);
      }
      return stageBase64Image(s, rawMime, index);
    }
  }
  if (Buffer.isBuffer(item)) {
    if (item.length > MAX_SINGLE_FILE_BYTES) {
      throw httpError(413, `Image #${index} exceeds ${MAX_LIMIT_LABEL} limit.`);
    }
    const mime = detectMime(item);
    if (!mime) throw httpError(400, 'Unsupported image type (unknown). Allowed: JPEG, PNG, WEBP.');
    return toImage(item, mime);
  }
  throw httpError(400,
    `Invalid image entry at index ${index}. Expected base64 string, data: URI, or {data, mime_type}.`);
}

// Back-compat wrappers (older callers/tests).
export async function normalizeImage(item, index = 1) {
  return stageFlexibleImage(item, index);
}

export async function normalizeImages(items) {
  const list = Array.isArray(items) ? items : [items];
  const out = [];
  for (let i = 0; i < list.length; i++) {
    out.push(await stageFlexibleImage(list[i], i + 1));
  }
  return out;
}

// ---------------------------------------------------------------------------
// Minimal multipart/form-data parser (no dependencies).
// Returns { fields: {name: string|string[]}, files: [{name, filename, mime, buffer}] }
// in document order via `entries` too (geminiwebapi iterates form.getlist
// per field name, so order across names is files, images, images_base64,
// files_base64 — the caller reproduces that).
// ---------------------------------------------------------------------------
export function parseMultipart(bodyBuffer, contentType) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType || '');
  if (!m) throw httpError(400, 'multipart/form-data without a boundary.');
  const boundary = Buffer.from(`--${(m[1] || m[2]).trim()}`);
  const fields = {};
  const files = [];
  let start = 0;
  const addField = (name, value) => {
    if (name in fields) fields[name] = [].concat(fields[name], value);
    else fields[name] = value;
  };
  while (true) {
    const bIdx = bodyBuffer.indexOf(boundary, start);
    if (bIdx === -1) break;
    let pos = bIdx + boundary.length;
    if (bodyBuffer[pos] === 0x2d && bodyBuffer[pos + 1] === 0x2d) break;
    if (bodyBuffer[pos] === 0x0d && bodyBuffer[pos + 1] === 0x0a) pos += 2;
    const headerEnd = bodyBuffer.indexOf('\r\n\r\n', pos);
    if (headerEnd === -1) break;
    const headerText = bodyBuffer.toString('utf8', pos, headerEnd);
    const dataStart = headerEnd + 4;
    const next = bodyBuffer.indexOf(boundary, dataStart);
    if (next === -1) break;
    let dataEnd = next;
    if (bodyBuffer[dataEnd - 2] === 0x0d && bodyBuffer[dataEnd - 1] === 0x0a) dataEnd -= 2;
    const data = bodyBuffer.subarray(dataStart, dataEnd);
    const disp = /Content-Disposition:\s*form-data;\s*name="([^"]*)"(?:;\s*filename="([^"]*)")?/i.exec(headerText);
    const typeM = /Content-Type:\s*([^\r;]+)/i.exec(headerText);
    if (disp) {
      const name = disp[1];
      const filename = disp[2];
      if (filename !== undefined) {
        files.push({
          name,
          filename,
          mime: typeM ? typeM[1].trim() : '',
          buffer: Buffer.from(data),
        });
      } else {
        addField(name, data.toString('utf8'));
      }
    }
    start = next;
  }
  return { fields, files };
}

// Returns the JSON substring or null.
export function extractValidJson(text) {
  const trimmed = String(text || '').trim();
  if (!trimmed) return null;
  const candidates = [trimmed];
  const fence = /^```[a-zA-Z0-9_+-]*\s*\n([\s\S]*?)\n?```$/i.exec(trimmed);
  const unfenced = fence ? fence[1].trim() : trimmed;
  if (unfenced !== trimmed) candidates.push(unfenced);
  for (const [opener, closer] of [['{', '}'], ['[', ']']]) {
    const start = unfenced.indexOf(opener);
    const end = unfenced.lastIndexOf(closer);
    if (start !== -1 && end > start) candidates.push(unfenced.slice(start, end + 1));
  }
  for (const candidate of candidates) {
    try {
      JSON.parse(candidate);
      return candidate;
    } catch { /* next */ }
  }
  // Balanced-scan fallback: first complete object/array in prose.
  for (let i = 0; i < unfenced.length; i++) {
    const opener = unfenced[i];
    if (opener !== '{' && opener !== '[') continue;
    const closer = opener === '{' ? '}' : ']';
    let depth = 0; let inStr = false; let esc = false;
    for (let j = i; j < unfenced.length; j++) {
      const ch = unfenced[j];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === '"') inStr = false;
        continue;
      }
      if (ch === '"') inStr = true;
      else if (ch === opener) depth++;
      else if (ch === closer && --depth === 0) {
        const candidate = unfenced.slice(i, j + 1);
        try { JSON.parse(candidate); return candidate; } catch { break; }
      }
    }
  }
  return null;
}

export function isValidJson(text) {
  try {
    JSON.parse(text);
    return true;
  } catch {
    return false;
  }
}
