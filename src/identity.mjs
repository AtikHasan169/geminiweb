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
import { binaryModelFor, selectModel } from './models.mjs';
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
  const limited = usage.checkAndReserve(IDENTITY_OCR_MODEL, estimateTokens(CAPTCHA_PROMPT));
  if (limited) return { captcha_guess: '', ocr_ok: false, ocr_error: 'failed' };
  const run = ocrImpl || (async () => {
    const openAi = await binaryChat({
      modelId: binaryModelFor(model, 'off').id,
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
    const thoughts = openAi?.choices?.[0]?.message?.reasoning_content || '';
    usage.recordCompleted(
      IDENTITY_OCR_MODEL,
      estimateTokens(CAPTCHA_PROMPT),
      estimateTokens(text),
      estimateTokens(thoughts),
    );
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
  const cleaned = String(text).trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/, '')
    .trim();
  try {
    const parsed = JSON.parse(cleaned);
    if (parsed && typeof parsed === 'object' && 'captcha' in parsed) {
      return String(parsed.captcha).trim();
    }
    return cleaned.replace(/^"+|"+$/g, '').trim();
  } catch {
    return cleaned.replace(/^"+|"+$/g, '').trim();
  }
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
    const template = String(result.success.template);
    const partialUrl = template.startsWith('/claim-account/')
      ? `${NID_BASE_URL}/nid-pub${template}`
      : `${NID_BASE_URL}${template}`;
    try {
      const tplRes = await fetch(partialUrl, {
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

// Parse <input>/<select>/<textarea> elements into field descriptors
// (geminiwebapi _FieldParser: document order, null for absent attrs).
export function parseFormFields(html) {
  const fields = [];
  const tagRe = /<(input|select|textarea)\b([^>]*?)>/gi;
  let m;
  while ((m = tagRe.exec(html)) !== null) {
    const attrs = m[2];
    const get = (name) => {
      const mm = attrs.match(new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, 'i')) ||
        attrs.match(new RegExp(`\\b${name}\\s*=\\s*'([^']*)'`, 'i'));
      return mm ? mm[1] : null;
    };
    fields.push({
      tag: m[1].toLowerCase(),
      name: get('name'),
      id: get('id'),
      type: get('type'),
      value: get('value'),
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

// BDRIS (behind F5) only serves the real captcha to browser-like requests
// carrying the homepage session cookies; a bare Node fetch gets a reduced
// cookie set and the image endpoint answers a 1,237-byte black/red-X
// placeholder GIF with HTTP 200. Browser headers on BOTH requests + the
// full cookie jar are required, and a placeholder-sized image must never
// be returned as a successful captcha.
const BRN_BROWSER_HEADERS = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36',
  Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
  'Accept-Language': 'en-US,en;q=0.9',
  Origin: BRN_BASE_URL,
  Referer: `${BRN_BASE_URL}/`,
};
const BRN_CAPTCHA_MIN_BYTES = 2000;

async function brnStartAttempt() {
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
  return { jar, token, captchaDe, imageBuf };
}

export async function brnStart() {
  let attempt = await brnStartAttempt();
  if (attempt.imageBuf.length < BRN_CAPTCHA_MIN_BYTES) {
    // Placeholder image — retry once with a fresh session/cookie jar.
    attempt = await brnStartAttempt();
  }
  const { jar, token, captchaDe, imageBuf } = attempt;
  if (imageBuf.length < BRN_CAPTCHA_MIN_BYTES) {
    throw Object.assign(
      new Error('BDRIS site returned a placeholder captcha image.'),
      { status: 502, code: 'brn_unreachable' },
    );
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
  };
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

function normalizeBrnDate(s) {
  const t = String(s || '').trim();
  const m = t.match(/^(\d{4})-(\d{2})-(\d{2})/) || t.match(/^(\d{2})\/(\d{2})\/(\d{4})/);
  if (!m) return t;
  if (m[0].includes('-')) return `${m[3]}/${m[2]}/${m[1]}`;
  return t;
}

// Map a BDRIS result-table label to a data field key.
const BRN_LABEL_MAP = [
  [/birth\s*registration\s*(no|number)|brn/i, 'brn'],
  [/date\s*of\s*registration/i, 'dor'],
  [/date\s*of\s*issue/i, 'doi'],
  [/date\s*of\s*birth/i, 'dob'],
  [/sex|gender/i, 'sex'],
  [/address.*1|present\s*address/i, 'address1'],
  [/address.*2|permanent\s*address/i, 'address2'],
  [/name.*bangla|name\s*\(bengali\)/i, 'name_bangla'],
  [/name.*english/i, 'name_english'],
  [/place\s*of\s*birth.*bangla/i, 'pob_bangla'],
  [/place\s*of\s*birth.*english/i, 'pob_english'],
  [/mother'?s?\s*name.*bangla/i, 'mother_bangla'],
  [/mother'?s?\s*name.*english/i, 'mother_english'],
  [/mother'?s?\s*nationality.*bangla/i, 'mother_n_bangla'],
  [/mother'?s?\s*nationality.*english/i, 'mother_n_english'],
  [/father'?s?\s*name.*bangla/i, 'father_bangla'],
  [/father'?s?\s*name.*english/i, 'father_english'],
  [/father'?s?\s*nationality.*bangla/i, 'father_n_bangla'],
  [/father'?s?\s*nationality.*english/i, 'father_n_english'],
];

export function parseBrnResult(html) {
  const text = String(html || '');
  // A wrong/unread captcha must surface as a captcha error (panel:
  // unverifiable), never as mismatch/not-found. BDRIS redisplays the form
  // with <p class="text-danger">Captcha is not valid</p> — but an earlier
  // static BirthDate validation span ("Expected format: yyyy-MM-dd only")
  // also carries text-danger, so captcha failure is checked FIRST, before
  // the generic danger extraction and before "No Record Found" (the
  // "Record not found or wrong Captcha answer." variant also fires on a
  // misread captcha).
  if (/captcha\s+is\s+not\s+valid|wrong\s+captcha|captcha[^<]{0,40}(invalid|incorrect|wrong|not\s+valid)/i.test(text)) {
    return { status: 'FAILED', error: 'Captcha is not valid' };
  }
  if (/no\s*record\s*found/i.test(text)) {
    return { status: 'FAILED', error: 'No Record Found' };
  }
  const dangerMessages = [...text.matchAll(/class="[^"]*text-danger[^"]*"[^>]*>([^<]+)</gi)]
    .map((mm) => stripHtml(mm[1]))
    .filter((msg) => msg
      && !/^expected format:/i.test(msg)
      && !/^\d+\s+digits only$/i.test(msg)
      && !/^required$/i.test(msg)
      && !/must be a date/i.test(msg));
  if (dangerMessages.length) {
    return { status: 'FAILED', error: dangerMessages[0] };
  }
  const data = {};
  const rowRe = /<tr[^>]*>\s*<td[^>]*>([\s\S]*?)<\/td>\s*<td[^>]*>([\s\S]*?)<\/td>\s*<\/tr>/gi;
  let m;
  while ((m = rowRe.exec(text)) !== null) {
    const label = stripHtml(m[1]);
    const value = stripHtml(m[2]);
    if (!label || !value) continue;
    for (const [re, key] of BRN_LABEL_MAP) {
      if (re.test(label) && !(key in data)) {
        data[key] = value;
        break;
      }
    }
  }
  if (Object.keys(data).length === 0) {
    return { status: 'FAILED', error: 'No Record Found' };
  }
  for (const d of ['dor', 'doi', 'dob']) {
    if (data[d]) data[d] = normalizeBrnDate(data[d]);
  }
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
