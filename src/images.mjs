// Image input handling for geminiweb.
// Accepts the same shapes geminiwebapi accepts: raw base64 string, data URI,
// http(s) URL (fetched, 20 s timeout), or an object {data|base64|url|
// image_url, mime_type|mimeType|media_type}. Only JPEG/PNG/WEBP (magic-byte
// detected). Enforces the 20 MB per-file / 20 MB total limits.
import { ACCEPTED_IMAGE_MIMES, MAX_SINGLE_FILE_BYTES, MAX_TOTAL_BYTES } from './config.mjs';

export function detectMime(buf) {
  if (!buf || buf.length < 4) return null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return 'image/jpeg';
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return 'image/png';
  if (buf.length >= 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
  return null;
}

export function dataUriFor(mime, base64) {
  return `data:${mime};base64,${base64}`;
}

// Normalize one image input to { mime, base64, bytes }.
export async function normalizeImage(item) {
  let buf = null;
  let declaredMime = null;

  if (typeof item === 'string') {
    const s = item.trim();
    if (s.startsWith('data:')) {
      const m = s.match(/^data:([^;,]+)?(;base64)?,(.*)$/s);
      if (!m) throw Object.assign(new Error('Invalid data URI image.'), { status: 400 });
      declaredMime = m[1] || null;
      buf = Buffer.from(m[3], 'base64');
    } else if (/^https?:\/\//i.test(s)) {
      const res = await fetch(s, { signal: AbortSignal.timeout(20_000) });
      if (!res.ok) throw Object.assign(new Error(`Could not fetch image URL: HTTP ${res.status}`), { status: 400 });
      buf = Buffer.from(await res.arrayBuffer());
    } else {
      buf = Buffer.from(s, 'base64');
    }
  } else if (Buffer.isBuffer(item)) {
    buf = item;
  } else if (item && typeof item === 'object') {
    declaredMime = item.mime_type || item.mimeType || item.media_type || null;
    const raw = item.data ?? item.base64 ?? item.url ?? item.image_url ?? null;
    if (raw === null || raw === undefined) {
      throw Object.assign(new Error('Image object has no data, base64 or url.'), { status: 400 });
    }
    if (typeof raw === 'string' && /^https?:\/\//i.test(raw.trim())) {
      const res = await fetch(raw.trim(), { signal: AbortSignal.timeout(20_000) });
      if (!res.ok) throw Object.assign(new Error(`Could not fetch image URL: HTTP ${res.status}`), { status: 400 });
      buf = Buffer.from(await res.arrayBuffer());
    } else if (typeof raw === 'string' && raw.trim().startsWith('data:')) {
      const nested = await normalizeImage(raw.trim());
      return nested;
    } else if (typeof raw === 'string') {
      buf = Buffer.from(raw, 'base64');
    } else if (Buffer.isBuffer(raw)) {
      buf = raw;
    } else {
      throw Object.assign(new Error('Unsupported image value.'), { status: 400 });
    }
    if (typeof raw === 'object' && raw !== null && typeof raw.url === 'string') {
      // { image_url: { url } } shape (OpenAI style)
      const nested = await normalizeImage(raw.url);
      return nested;
    }
  } else {
    throw Object.assign(new Error('Unsupported image value.'), { status: 400 });
  }

  if (!buf || buf.length === 0) throw Object.assign(new Error('Empty image.'), { status: 400 });
  if (buf.length > MAX_SINGLE_FILE_BYTES) {
    throw Object.assign(new Error(`Image exceeds the ${MAX_SINGLE_FILE_BYTES} byte limit.`), { status: 413 });
  }
  const mime = detectMime(buf);
  if (!mime) throw Object.assign(new Error('Unsupported image type (only JPEG, PNG and WEBP).'), { status: 400 });
  if (declaredMime && declaredMime !== mime) {
    // Trust the magic bytes over the declared type.
  }
  return { mime, base64: buf.toString('base64'), bytes: buf.length };
}

export async function normalizeImages(items) {
  const list = Array.isArray(items) ? items : [items];
  const out = [];
  let total = 0;
  for (const item of list) {
    const img = await normalizeImage(item);
    total += img.bytes;
    if (total > MAX_TOTAL_BYTES) {
      throw Object.assign(new Error(`Images exceed the ${MAX_TOTAL_BYTES} byte total limit.`), { status: 413 });
    }
    out.push(img);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Minimal multipart/form-data parser (no dependencies).
// Returns { fields: {name: string|string[]}, files: [{name, filename, mime, buffer}] }.
// ---------------------------------------------------------------------------
export function parseMultipart(bodyBuffer, contentType) {
  const m = /boundary=(?:"([^"]+)"|([^;]+))/i.exec(contentType || '');
  if (!m) throw Object.assign(new Error('multipart/form-data without a boundary.'), { status: 400 });
  const boundary = Buffer.from(`--${(m[1] || m[2]).trim()}`);
  const fields = {};
  const files = [];
  let start = 0;
  const addField = (name, value) => {
    if (name in fields) {
      fields[name] = [].concat(fields[name], value);
    } else {
      fields[name] = value;
    }
  };
  while (true) {
    const bIdx = bodyBuffer.indexOf(boundary, start);
    if (bIdx === -1) break;
    let pos = bIdx + boundary.length;
    if (bodyBuffer[pos] === 0x2d && bodyBuffer[pos + 1] === 0x2d) break; // -- end
    if (bodyBuffer[pos] === 0x0d && bodyBuffer[pos + 1] === 0x0a) pos += 2;
    const headerEnd = bodyBuffer.indexOf('\r\n\r\n', pos);
    if (headerEnd === -1) break;
    const headerText = bodyBuffer.toString('utf8', pos, headerEnd);
    const dataStart = headerEnd + 4;
    let next = bodyBuffer.indexOf(boundary, dataStart);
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
          mime: (typeM && typeM[1].trim()) || 'application/octet-stream',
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

// Find the first balanced JSON object/array in text (for json_mode repair).
export function extractValidJson(text) {
  if (!text) return null;
  const start = text.search(/[{[]/);
  if (start === -1) return null;
  const open = text[start];
  const close = open === '{' ? '}' : ']';
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      if (esc) esc = false;
      else if (ch === '\\') esc = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') { inStr = true; continue; }
    if (ch === open) depth++;
    else if (ch === close) {
      depth--;
      if (depth === 0) {
        const candidate = text.slice(start, i + 1);
        try { return JSON.parse(candidate); } catch { return null; }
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
