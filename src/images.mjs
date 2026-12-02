// Image input handling for geminiweb (original behavior).
// Only JPEG/PNG/WEBP by magic bytes; 20 MB per file.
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

// Data URI, http(s) URL, or bare base64.
export async function stageImageUrl(urlStr, index) {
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
    const res = await fetch(trimmed, {
      headers: { 'User-Agent': 'gemini-gateway/2.0' },
      signal: AbortSignal.timeout(20_000),
    });
    if (!res.ok) {
      throw httpError(400, `Remote image #${index} fetch failed (HTTP ${res.status}).`);
    }
    const raw = Buffer.from(await res.arrayBuffer());
    if (raw.length > MAX_SINGLE_FILE_BYTES) {
      throw httpError(413, `Remote image #${index} exceeds ${MAX_LIMIT_LABEL} limit.`);
    }
    const mime = detectMime(raw);
    if (!mime) {
      throw httpError(400, `Unsupported remote image type (unknown).`);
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


export async function stageFlexibleImage(item, index) {
  if (typeof item === 'string') return stageImageUrl(item, index);
  if (item && typeof item === 'object' && !Buffer.isBuffer(item)) {
    const rawMime = String(item.mime_type || item.mimeType || item.media_type || 'image/jpeg');
    let dataVal = item.data || item.base64 || item.url || item.image_url;
    if (dataVal && typeof dataVal === 'object') dataVal = dataVal.url || dataVal.data;
    if (typeof dataVal === 'string' && dataVal.trim()) {
      const s = dataVal.trim();
      if (s.startsWith('data:') || s.startsWith('http://') || s.startsWith('https://')) {
        return stageImageUrl(s, index);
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
