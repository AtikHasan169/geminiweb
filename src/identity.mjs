// NID / BRN identity check for geminiweb.
// Replicates geminiwebapi's api/identity_check.py + api/identity_routes.py:
// stateless HMAC-signed session blobs (10 min TTL), captcha start/guess/
// validate against services.nidw.gov.bd (NID) and everify.bdris.gov.bd
// (BRN). OCR goes through this wrapper's own generate path. No auth on
// these routes by design; OCR calls are usage-counted. Nothing here logs
// NIDs, BRNs, DOBs or the session secret.
import crypto from 'node:crypto';
import {
  BRN_BASE_URL,
  IDENTITY_OCR_MODEL,
  IDENTITY_OCR_TIMEOUT_MS,
  IDENTITY_SESSION_SECRET,
  IDENTITY_SESSION_TTL_S,
  IDENTITY_UPSTREAM_TIMEOUT_MS,
  NID_BASE_URL,
} from './config.mjs';
import { binaryChat } from './generate.mjs';
import { resolveThinking, selectModel } from './models.mjs';
import { estimateTokens, usage } from './usage.mjs';

const CAPTCHA_PROMPT =
  'Read the exact captcha characters shown in this image.\n' +
  'Return ONLY JSON in this format: {"captcha": "..."} with no markdown or extra text.';

// ---------------------------------------------------------------------------
// Stateless HMAC session blob
// Format: base64url(JSON payload, sorted keys, no padding) + "." +
//         base64url(HMAC-SHA256(secret, body_b64))
// ---------------------------------------------------------------------------
function b64urlJson(obj) {
  const sorted = {};
  for (const k of Object.keys(obj).sort()) sorted[k] = obj[k];
  return Buffer.from(JSON.stringify(sorted)).toString('base64url');
}

export function issueSessionBlob(payload) {
  const body = b64urlJson({ ...payload, exp: Math.floor(Date.now() / 1000) + IDENTITY_SESSION_TTL_S });
  const sig = crypto.createHmac('sha256', IDENTITY_SESSION_SECRET).update(body).digest();
  return `${body}.${sig.toString('base64url')}`;
}

export function verifySessionBlob(blob, kind) {
  if (!blob || typeof blob !== 'string') {
    throw Object.assign(new Error('session expired'), { status: 400, code: 'bad_session' });
  }
  const dot = blob.lastIndexOf('.');
  if (dot === -1) {
    throw Object.assign(new Error('session expired'), { status: 400, code: 'bad_session' });
  }
  const body = blob.slice(0, dot);
  const sig = blob.slice(dot + 1);
  const expected = crypto.createHmac('sha256', IDENTITY_SESSION_SECRET).update(body).digest();
  const given = Buffer.from(sig, 'base64url');
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    throw Object.assign(new Error('session expired'), { status: 400, code: 'bad_session' });
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    throw Object.assign(new Error('session expired'), { status: 400, code: 'bad_session' });
  }
  if (payload.kind !== kind) {
    throw Object.assign(new Error('session expired'), { status: 400, code: 'bad_session' });
  }
  if (typeof payload.exp !== 'number' || payload.exp * 1000 < Date.now()) {
    throw Object.assign(new Error('session expired'), { status: 400, code: 'bad_session' });
  }
  return payload;
}

export function identityConfigured() {
  return Boolean(IDENTITY_SESSION_SECRET);
}

// ---------------------------------------------------------------------------
// Upstream HTTP helpers (cookie jar + timeout)
// ---------------------------------------------------------------------------
export function newJar() {
  return [];
}

export function jarToHeader(jar) {
  return jar.map((c) => `${c.name}=${c.value}`).join('; ');
}

export function collectCookies(jar, res) {
  const raw = res.headers.getSetCookie ? res.headers.getSetCookie() : [];
  for (const line of raw) {
    const first = line.split(';')[0];
    const eq = first.indexOf('=');
    if (eq === -1) continue;
    const name = first.slice(0, eq).trim();
    const value = first.slice(eq + 1).trim();
    const existing = jar.findIndex((c) => c.name === name);
    if (existing >= 0) jar[existing].value = value;
    else jar.push({ name, value });
  }
  return jar;
}

async function upstreamGet(url, jar, { headers = {} } = {}) {
  const res = await fetch(url, {
    headers: { ...headers, ...(jar.length ? { Cookie: jarToHeader(jar) } : {}) },
    redirect: 'manual',
    signal: AbortSignal.timeout(IDENTITY_UPSTREAM_TIMEOUT_MS),
  });
  collectCookies(jar, res);
  return res;
}

function stripHtml(s) {
  return String(s || '').replace(/<[^>]*>/g, '').replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').trim();
}

// ---------------------------------------------------------------------------
// OCR (captcha guess) — via the wrapper's own generate path.
// `ocrImpl` is injectable for tests.
// ---------------------------------------------------------------------------
export async function ocrCaptcha(imageB64, mime, ocrImpl = null) {
  const model = selectModel(IDENTITY_OCR_MODEL);
  const { mode } = resolveThinking(model, 'off');
  const limited = usage.checkAndReserve(model.id, estimateTokens(CAPTCHA_PROMPT));
  if (limited) return { captcha_guess: '', ocr_ok: false, ocr_error: 'failed' };
  const run = ocrImpl || (async () => {
    const openAi = await binaryChat({
      modelId: model.id,
      reasoningEffort: 'none',
      messages: [{
        role: 'user',
        content: [
          { type: 'text', text: CAPTCHA_PROMPT },
          { type: 'image_url', image_url: { url: `data:${mime};base64,${imageB64}` } },
        ],
      }],
      jsonMode: false,
      timeoutMs: IDENTITY_OCR_TIMEOUT_MS,
    });
    const text = openAi?.choices?.[0]?.message?.content || '';
    usage.recordCompleted(model.id, estimateTokens(text), 0);
    return text;
  });

  const started = Date.now();
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const text = await Promise.race([
        run(),
        new Promise((_, reject) => setTimeout(() => reject(new Error('ocr timeout')), IDENTITY_OCR_TIMEOUT_MS)),
      ]);
      const captcha = parseCaptchaText(text);
      return { captcha_guess: captcha, ocr_ok: captcha !== '', ocr_error: captcha !== '' ? '' : 'failed' };
    } catch (err) {
      // One retry if the first attempt dies quickly (<10 s).
      if (attempt === 0 && Date.now() - started < 10_000) continue;
      return { captcha_guess: '', ocr_ok: false, ocr_error: err.message.includes('timeout') ? 'timeout' : 'failed' };
    }
  }
  return { captcha_guess: '', ocr_ok: false, ocr_error: 'failed' };
}

export function parseCaptchaText(text) {
  if (!text) return '';
  const t = String(text).trim();
  // JSON object with a captcha key.
  try {
    const obj = JSON.parse(t);
    if (obj && typeof obj.captcha === 'string') return obj.captcha.trim();
  } catch { /* not bare JSON */ }
  const fenced = t.match(/```(?:json)?\s*([\s\S]*?)\s*```/);
  if (fenced) {
    try {
      const obj = JSON.parse(fenced[1]);
      if (obj && typeof obj.captcha === 'string') return obj.captcha.trim();
    } catch { /* fall through */ }
    return fenced[1].trim();
  }
  const inline = t.match(/"captcha"\s*:\s*"([^"]*)"/);
  if (inline) return inline[1].trim();
  return t.replace(/^["']|["']$/g, '').trim();
}

// Solve a maths captcha ("35 + 20 = ?", "84-16", "2+2", unicode minus/times).
export function solveMathCaptcha(text) {
  if (!text) return null;
  let t = String(text).replace(/[=?]/g, '').trim();
  t = t.replace(/−/g, '-').replace(/×/g, '*').replace(/x/gi, '*').replace(/÷/g, '/');
  const m = t.match(/(-?\d+(?:\.\d+)?)\s*([+\-*/])\s*(-?\d+(?:\.\d+)?)/);
  if (!m) return null;
  const a = Number(m[1]);
  const b = Number(m[3]);
  let result;
  switch (m[2]) {
    case '+': result = a + b; break;
    case '-': result = a - b; break;
    case '*': result = a * b; break;
    case '/': result = b === 0 ? null : a / b; break;
    default: return null;
  }
  if (result === null || !Number.isFinite(result)) return null;
  return String(Number.isInteger(result) ? result : Math.round(result * 100) / 100);
}

// ---------------------------------------------------------------------------
// NID (services.nidw.gov.bd)
// ---------------------------------------------------------------------------
export async function nidStart(fetchImpl = fetch) {
  const jar = newJar();
  let page;
  try {
    const res = await upstreamGet(`${NID_BASE_URL}/nid-pub/claim-account`, jar);
    page = await res.text();
  } catch (err) {
    throw Object.assign(new Error(`NID site unreachable: ${err.message}`), { status: 502, code: 'nid_unreachable' });
  }
  const csrfMatch = page.match(/<meta\s+name="_csrf"\s+content="([^"]+)"/i) ||
    page.match(/name="_csrf"[^>]*content="([^"]+)"/i);
  const csrf = csrfMatch ? csrfMatch[1] : '';
  let imageBuf;
  try {
    const res = await upstreamGet(`${NID_BASE_URL}/nid-pub/captcha/?t=${Date.now()}`, jar);
    imageBuf = Buffer.from(await res.arrayBuffer());
  } catch (err) {
    throw Object.assign(new Error(`NID site unreachable: ${err.message}`), { status: 502, code: 'nid_unreachable' });
  }
  const cookies = jar.map((c) => ({ ...c, domain: 'services.nidw.gov.bd', path: '/', secure: true, expires: 0 }));
  const sessionId = issueSessionBlob({
    kind: 'nid',
    csrf,
    cookies,
    image_b64: imageBuf.toString('base64'),
    mime: 'image/png',
  });
  return {
    session_id: sessionId,
    captcha_image: `data:image/png;base64,${imageBuf.toString('base64')}`,
  };
}

export async function nidGuess(sessionId, ocrImpl = null) {
  const payload = verifySessionBlob(sessionId, 'nid');
  return ocrCaptcha(payload.image_b64, payload.mime || 'image/png', ocrImpl);
}

function nidCookiesHeader(payload) {
  return (payload.cookies || []).map((c) => `${c.name}=${c.value}`).join('; ');
}

export async function nidValidate(body) {
  for (const f of ['session_id', 'nid', 'day', 'month', 'year', 'captcha']) {
    if (body[f] === undefined || body[f] === null || body[f] === '') {
      throw Object.assign(new Error(`missing field: ${f}`), { status: 400, code: 'bad_request' });
    }
  }
  const payload = verifySessionBlob(body.session_id, 'nid');
  const form = new URLSearchParams({
    nid: String(body.nid),
    day: String(body.day),
    month: String(body.month),
    year: String(body.year),
    captcha: String(body.captcha),
  });
  let res;
  try {
    res = await fetch(`${NID_BASE_URL}/nid-pub/claim-account/validate`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-CSRF-TOKEN': payload.csrf || '',
        Cookie: nidCookiesHeader(payload),
      },
      body: form.toString(),
      signal: AbortSignal.timeout(IDENTITY_UPSTREAM_TIMEOUT_MS),
    });
  } catch (err) {
    throw Object.assign(new Error(`NID site unreachable: ${err.message}`), { status: 502, code: 'nid_unreachable' });
  }
  const text = await res.text();
  let result;
  try {
    result = JSON.parse(text);
  } catch {
    throw Object.assign(new Error('NID site returned an unparseable response.'), { status: 502, code: 'nid_unreachable' });
  }
  const out = { result };
  // On SUCCESS with a template, fetch the partial view and parse its fields.
  if (result && result.status === 'SUCCESS' && result.success && result.success.template) {
    try {
      const tplRes = await fetch(result.success.template, {
        headers: { Cookie: nidCookiesHeader(payload) },
        signal: AbortSignal.timeout(IDENTITY_UPSTREAM_TIMEOUT_MS),
      });
      const tpl = await tplRes.text();
      out.fields = parseFormFields(tpl);
    } catch {
      // fetch failure -> result without fields (same as upstream behaviour)
    }
  }
  return out;
}

// Parse <input>/<select>/<textarea> elements into field descriptors.
export function parseFormFields(html) {
  const fields = [];
  const inputRe = /<input\b([^>]*?)>/gi;
  let m;
  while ((m = inputRe.exec(html)) !== null) {
    const attrs = m[1];
    const get = (name) => {
      const mm = attrs.match(new RegExp(`${name}\\s*=\\s*"([^"]*)"`, 'i')) ||
        attrs.match(new RegExp(`${name}\\s*=\\s*'([^']*)'`, 'i'));
      return mm ? mm[1] : '';
    };
    fields.push({
      tag: 'input',
      name: get('name'),
      id: get('id'),
      type: get('type') || 'text',
      value: get('value'),
    });
  }
  const selectRe = /<select\b([^>]*?)>([\s\S]*?)<\/select>/gi;
  while ((m = selectRe.exec(html)) !== null) {
    const attrs = m[1];
    const inner = m[2];
    const get = (name) => {
      const mm = attrs.match(new RegExp(`${name}\\s*=\\s*"([^"]*)"`, 'i'));
      return mm ? mm[1] : '';
    };
    const selectedTag = inner.match(/<option\b[^>]*\bselected\b[^>]*>/i);
    let value = '';
    if (selectedTag) {
      const vm = selectedTag[0].match(/value\s*=\s*"([^"]*)"/i) ||
        selectedTag[0].match(/value\s*=\s*'([^']*)'/i);
      if (vm) {
        value = vm[1];
      } else {
        const tm = inner.match(/<option\b[^>]*\bselected\b[^>]*>([^<]*)<\/option>/i);
        if (tm) value = (tm[1] || '').trim();
      }
    } else {
      const first = inner.match(/<option\b[^>]*value\s*=\s*"([^"]*)"/i);
      if (first) value = first[1];
    }
    fields.push({
      tag: 'select',
      name: get('name'),
      id: get('id'),
      type: 'select',
      value,
    });
  }
  const taRe = /<textarea\b([^>]*?)>([\s\S]*?)<\/textarea>/gi;
  while ((m = taRe.exec(html)) !== null) {
    const attrs = m[1];
    const get = (name) => {
      const mm = attrs.match(new RegExp(`${name}\\s*=\\s*"([^"]*)"`, 'i'));
      return mm ? mm[1] : '';
    };
    fields.push({
      tag: 'textarea',
      name: get('name'),
      id: get('id'),
      type: 'textarea',
      value: (m[2] || '').trim(),
    });
  }
  return fields;
}

// ---------------------------------------------------------------------------
// BRN (everify.bdris.gov.bd)
// ---------------------------------------------------------------------------
function detectImageMime(buf) {
  if (!buf || buf.length < 4) return 'image/png';
  if (buf[0] === 0x47 && buf[1] === 0x49 && buf[2] === 0x46) return 'image/gif';
  if (buf[0] === 0xff && buf[1] === 0xd8) return 'image/jpeg';
  if (buf[0] === 0x89 && buf[1] === 0x50) return 'image/png';
  return 'image/png';
}

// BDRIS only serves the real captcha to browser-like requests: without a
// browser User-Agent/Referer the homepage sets a reduced cookie set, and the
// captcha image request then gets BDRIS's placeholder GIF (black + red X,
// HTTP 200, valid GIF — no error signal). Teal sends these headers; match it.
const BRN_BROWSER_HEADERS = {
  'User-Agent':
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36',
  Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
  'Accept-Language': 'en-US,en;q=0.9',
  Origin: BRN_BASE_URL,
  Referer: `${BRN_BASE_URL}/`,
};

// Real BDRIS captchas are multi-KB GIFs (measured 3.6–4.7 KB); the placeholder
// BDRIS serves without the session cookies is 1237 bytes (md5
// 7748ae3666d0361a89af8b50169b69ef, 2 colours, no digits).
const BRN_CAPTCHA_MIN_BYTES = 2000;

async function brnFetchPageAndCaptcha() {
  const jar = newJar();
  let page;
  try {
    const res = await upstreamGet(`${BRN_BASE_URL}/`, jar, { headers: BRN_BROWSER_HEADERS });
    page = await res.text();
  } catch (err) {
    throw Object.assign(new Error(`BDRIS site unreachable: ${err.message}`), { status: 502, code: 'brn_unreachable' });
  }
  const hidden = (name) => {
    const m = page.match(new RegExp(`<input[^>]*name="${name}"[^>]*value="([^"]*)"`, 'i')) ||
      page.match(new RegExp(`<input[^>]*value="([^"]*)"[^>]*name="${name}"`, 'i'));
    return m ? m[1] : '';
  };
  const token = hidden('__RequestVerificationToken');
  const captchaDe = hidden('CaptchaDeText');
  const imgMatch = page.match(/<img[^>]*id="CaptchaImage"[^>]*src="([^"]+)"/i) ||
    page.match(/<img[^>]*src="([^"]+)"[^>]*id="CaptchaImage"/i);
  const imgSrc = imgMatch ? imgMatch[1] : '';
  if (!imgSrc) {
    throw Object.assign(new Error('BDRIS site returned no captcha image.'), { status: 502, code: 'brn_unreachable' });
  }
  const imgUrl = imgSrc.startsWith('http') ? imgSrc : `${BRN_BASE_URL}${imgSrc.startsWith('/') ? '' : '/'}${imgSrc}`;
  let imageBuf;
  try {
    const res = await upstreamGet(imgUrl, jar, { headers: BRN_BROWSER_HEADERS });
    imageBuf = Buffer.from(await res.arrayBuffer());
  } catch (err) {
    throw Object.assign(new Error(`BDRIS site unreachable: ${err.message}`), { status: 502, code: 'brn_unreachable' });
  }
  const mime = detectImageMime(imageBuf);
  const cookies = jar.map((c) => ({ ...c, domain: 'everify.bdris.gov.bd', path: '/', secure: true, expires: 0 }));
  const sessionId = issueSessionBlob({
    kind: 'brn',
    token,
    captcha_de: captchaDe,
    cookies,
    image_b64: imageBuf.toString('base64'),
    mime,
  });
  return {
    session_id: sessionId,
    captcha_image: `data:${mime};base64,${imageBuf.toString('base64')}`,
    image_bytes: imageBuf.length,
  };
}

export async function brnStart() {
  // A placeholder image means the session cookies did not take; retry once
  // with a fresh page load instead of handing the panel a useless image.
  // If it persists, fail as brn_unreachable so the panel says "try again"
  // rather than showing a black box with a red X.
  let last = await brnFetchPageAndCaptcha();
  if (last.image_bytes < BRN_CAPTCHA_MIN_BYTES) last = await brnFetchPageAndCaptcha();
  if (last.image_bytes < BRN_CAPTCHA_MIN_BYTES) {
    throw Object.assign(new Error('BDRIS site returned no usable captcha image.'), { status: 502, code: 'brn_unreachable' });
  }
  return { session_id: last.session_id, captcha_image: last.captcha_image };
}

export async function brnGuess(sessionId, ocrImpl = null) {
  const payload = verifySessionBlob(sessionId, 'brn');
  const ocr = await ocrCaptcha(payload.image_b64, payload.mime || 'image/png', ocrImpl);
  const question = ocr.captcha_guess || '';
  const solved = solveMathCaptcha(question);
  return {
    captcha_guess: solved !== null ? solved : question,
    captcha_question: question,
    ocr_ok: ocr.ocr_ok,
    ocr_error: ocr.ocr_error,
  };
}

function titleCase(s) {
  return String(s || '')
    .toLowerCase()
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

const BRN_MONTHS = {
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
  jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
};

function normalizeBrnDate(s) {
  const t = String(s || '').trim();
  const m = t.match(/^(\d{4})-(\d{2})-(\d{2})/) || t.match(/^(\d{2})\/(\d{2})\/(\d{4})/);
  if (m) {
    if (m[0].includes('-')) return `${m[3]}/${m[2]}/${m[1]}`;
    return t;
  }
  // BDRIS header dates print as "25 November 2026".
  const dm = t.match(/^(\d{1,2})\s+([A-Za-z]+)\s+(\d{4})/);
  if (dm) {
    const mo = BRN_MONTHS[dm[2].slice(0, 3).toLowerCase()];
    if (mo) return `${String(dm[1]).padStart(2, '0')}/${String(mo).padStart(2, '0')}/${dm[3]}`;
  }
  return t;
}

// Extract the result page's tables as grids of plain-text cells, in
// document order (stdlib only — no dependency). Rows are <tr>, cells
// are <td> or <th>; nested markup inside a cell is stripped and
// internal whitespace collapsed.
function extractBrnTables(html) {
  const tables = [];
  const tableRe = /<table[^>]*>([\s\S]*?)<\/table>/gi;
  let tm;
  while ((tm = tableRe.exec(html)) !== null) {
    const rows = [];
    const rowRe = /<tr[^>]*>([\s\S]*?)<\/tr>/gi;
    let rm;
    while ((rm = rowRe.exec(tm[1])) !== null) {
      const cells = [];
      const cellRe = /<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/gi;
      let cm;
      while ((cm = cellRe.exec(rm[1])) !== null) {
        cells.push(stripHtml(cm[1]).replace(/\s+/g, ' '));
      }
      rows.push(cells);
    }
    tables.push(rows);
  }
  return tables;
}

export function parseBrnResult(html) {
  const text = String(html || '');
  if (/no\s*record\s*found/i.test(text)) {
    return { status: 'FAILED', error: 'No Record Found' };
  }
  const danger = text.match(/class="[^"]*text-danger[^"]*"[^>]*>([^<]+)</i);
  if (danger && stripHtml(danger[1])) {
    return { status: 'FAILED', error: stripHtml(danger[1]) };
  }
  // BDRIS result pages carry TWO positional tables — labels are Bangla,
  // so label matching cannot work. Table 0 is the header (row 2 =
  // registration date / office / issuance date, row 4 = date of birth /
  // BRN / sex) and table 1 is the names (row 0 = person, row 1 = place
  // of birth, row 2 = mother, row 3 = mother nationality, row 4 =
  // father, row 5 = father nationality; cell [1] = Bangla value,
  // cell [3] = English value). The old label/value regex matched only
  // garbage from the header table (e.g. dob: "Birth Registration
  // Number / Sex") and still returned SUCCESS, so the panel marked the
  // BRN correct with no portal names to compare. Mirror teal's
  // positional parse instead.
  const tables = extractBrnTables(text);
  const shapeError = { status: 'FAILED', error: 'Unexpected result page shape from BDRIS.' };
  if (tables.length < 2) return shapeError;
  const t1 = tables[0];
  const t2 = tables[1];
  if (t1.length < 5 || (t1[2] || []).length < 3 || (t1[4] || []).length < 3) return shapeError;
  if (t2.length < 6) return shapeError;
  const rowPair = (rowIdx) => {
    const row = t2[rowIdx] || [];
    if (row.length < 4) return null;
    return [row[1], row[3]];
  };
  const pairs = [0, 1, 2, 3, 4, 5].map(rowPair);
  if (pairs.some((p) => p === null)) return shapeError;
  const [nameBn, nameEn] = pairs[0];
  const [pobBn, pobEn] = pairs[1];
  const [motherBn, motherEn] = pairs[2];
  const [motherNatBn, motherNatEn] = pairs[3];
  const [fatherBn, fatherEn] = pairs[4];
  const [fatherNatBn, fatherNatEn] = pairs[5];
  // NEVER return SUCCESS without the names — a SUCCESS with no portal
  // names makes the panel mark the BRN correct while the name check
  // silently does nothing.
  if (!nameBn || !fatherBn || !motherBn) return shapeError;
  const emMatch = text.match(/<em[^>]*>([\s\S]*?)<\/em>/i);
  const officeEm = emMatch ? stripHtml(emMatch[1]).trim().replace(/\.+$/, '') : '';
  const sexRaw = titleCase(t1[4][2] || '');
  const data = {
    brn: t1[4][1],
    dor: normalizeBrnDate(t1[2][0]),
    doi: normalizeBrnDate(t1[2][2]),
    dob: normalizeBrnDate(t1[4][0]),
    sex: (sexRaw === 'Male' || sexRaw === 'Female') ? sexRaw : 'Male',
    address1: titleCase(t1[2][1] || ''),
    address2: titleCase(officeEm),
    name_bangla: nameBn,
    name_english: nameEn,
    pob_bangla: pobBn && !pobBn.includes('বাংলাদেশ') ? `${pobBn}, বাংলাদেশ` : pobBn,
    pob_english: pobEn && !pobEn.toLowerCase().includes('bangladesh') ? `${pobEn}, Bangladesh` : pobEn,
    mother_bangla: motherBn,
    mother_english: motherEn,
    mother_n_bangla: motherNatBn || 'বাংলাদেশী',
    mother_n_english: motherNatEn || 'Bangladeshi',
    father_bangla: fatherBn,
    father_english: fatherEn,
    father_n_bangla: fatherNatBn || 'বাংলাদেশী',
    father_n_english: fatherNatEn || 'Bangladeshi',
  };
  for (const k of Object.keys(data)) {
    if (k.endsWith('_english')) data[k] = titleCase(data[k]);
  }
  return { status: 'SUCCESS', data };
}

export async function brnValidate(body) {
  for (const f of ['session_id', 'brn', 'day', 'month', 'year', 'captcha']) {
    if (body[f] === undefined || body[f] === null || body[f] === '') {
      throw Object.assign(new Error(`missing field: ${f}`), { status: 400, code: 'bad_request' });
    }
  }
  const day = Number(body.day);
  const month = Number(body.month);
  const year = Number(body.year);
  if (!Number.isInteger(day) || !Number.isInteger(month) || !Number.isInteger(year)) {
    throw Object.assign(new Error('day, month and year must be numbers.'), { status: 400, code: 'bad_request' });
  }
  const payload = verifySessionBlob(body.session_id, 'brn');
  const birthDate = `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  const form = new FormData();
  form.append('__RequestVerificationToken', payload.token || '');
  form.append('UBRN', String(body.brn));
  form.append('BirthDate', birthDate);
  form.append('CaptchaDeText', payload.captcha_de || '');
  form.append('CaptchaInputText', String(body.captcha));
  let res;
  try {
    res = await fetch(`${BRN_BASE_URL}/UBRNVerification/Search`, {
      method: 'POST',
      headers: { Cookie: nidCookiesHeader(payload) },
      body: form,
      redirect: 'manual',
      signal: AbortSignal.timeout(IDENTITY_UPSTREAM_TIMEOUT_MS),
    });
  } catch (err) {
    throw Object.assign(new Error(`BDRIS site unreachable: ${err.message}`), { status: 502, code: 'brn_unreachable' });
  }
  const html = await res.text();
  return { result: parseBrnResult(html) };
}
