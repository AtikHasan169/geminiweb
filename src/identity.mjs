// NID / BRN identity check for geminiweb.
// Replicates geminiwebapi's api/identity_check.py + api/identity_routes.py:
// stateless AES-256-GCM-encrypted session blobs (10 min TTL; the blob
// carries upstream cookies/CSRF/captcha image, so it is encrypted,
// not merely signed), captcha start/guess/validate against
// services.nidw.gov.bd (NID) and everify.bdris.gov.bd (BRN). OCR
// goes through this wrapper's own generate path and each session
// gets exactly one OCR guess attempt. Route auth (Admin session or
// panel device token) lives in server.mjs. Nothing here logs NIDs,
// BRNs, DOBs or the session secret.
import crypto from 'node:crypto';
import {
  BRN_BASE_URL,
  IDENTITY_OCR_MODEL,
  IDENTITY_OCR_TIMEOUT_MS,
  IDENTITY_SESSION_SECRET,
  IDENTITY_SESSION_TTL_S,
  IDENTITY_UPSTREAM_TIMEOUT_MS,
  NID_BASE_URL,
  TIN_BASE_URL,
} from './config.mjs';
import { normalizeBanglaDigits } from './digits.mjs';
import { binaryChat } from './generate.mjs';
import { binaryModelFor, selectModel } from './models.mjs';
import { estimateTokens, usage } from './usage.mjs';

const CAPTCHA_PROMPT =
  'Read the exact captcha characters shown in this image.\n' +
  'Return ONLY JSON in this format: {"captcha": "..."} with no markdown or extra text.';

// ---------------------------------------------------------------------------
// Stateless encrypted session blob
// Format: v2.<iv>.<tag>.<ciphertext> (base64url, AES-256-GCM; key is
// SHA-256 of the session secret with a domain label). The payload
// holds upstream cookies/CSRF/captcha image, so signing alone (the
// old format) leaked them to anyone holding the blob; legacy signed
// blobs are rejected — an in-flight check simply starts a fresh
// captcha. Each blob carries a random jti binding the one OCR guess
// attempt allowed per session.
// ---------------------------------------------------------------------------
function sessionBlobKey() {
  return crypto.createHash('sha256')
    .update(`geminiweb-identity-session:${IDENTITY_SESSION_SECRET}`)
    .digest();
}

function badSession() {
  return Object.assign(new Error('session expired'), { status: 400, code: 'bad_session' });
}

export function issueSessionBlob(payload) {
  const body = JSON.stringify({
    ...payload,
    jti: payload.jti || crypto.randomBytes(12).toString('base64url'),
    exp: Math.floor(Date.now() / 1000) + IDENTITY_SESSION_TTL_S,
  });
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', sessionBlobKey(), iv);
  const ciphertext = Buffer.concat([cipher.update(body, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return ['v2', iv.toString('base64url'), tag.toString('base64url'),
    ciphertext.toString('base64url')].join('.');
}

export function verifySessionBlob(blob, kind) {
  if (!blob || typeof blob !== 'string') throw badSession();
  const parts = blob.split('.');
  if (parts.length !== 4 || parts[0] !== 'v2') throw badSession();
  let payload;
  try {
    const decipher = crypto.createDecipheriv(
      'aes-256-gcm', sessionBlobKey(), Buffer.from(parts[1], 'base64url'),
    );
    decipher.setAuthTag(Buffer.from(parts[2], 'base64url'));
    const plain = Buffer.concat([
      decipher.update(Buffer.from(parts[3], 'base64url')),
      decipher.final(),
    ]);
    payload = JSON.parse(plain.toString('utf8'));
  } catch {
    throw badSession();
  }
  if (!payload || payload.kind !== kind) throw badSession();
  if (typeof payload.exp !== 'number' || payload.exp * 1000 < Date.now()) {
    throw badSession();
  }
  return payload;
}

// One OCR guess per session: the first guess claims the blob's jti
// (before OCR runs, so concurrent guesses cannot both burn OCR);
// later guesses answer already_guessed and the panel falls back to
// manual captcha entry. In-memory until the blob's own expiry.
const claimedGuesses = new Map(); // jti -> exp ms

export function claimGuessAttempt(payload) {
  const now = Date.now();
  for (const [jti, expiry] of claimedGuesses) {
    if (expiry <= now) claimedGuesses.delete(jti);
  }
  const jti = payload && payload.jti;
  if (!jti) return false;
  if (claimedGuesses.has(jti)) return false;
  if (claimedGuesses.size > 10_000) {
    for (const key of claimedGuesses.keys()) {
      claimedGuesses.delete(key);
      if (claimedGuesses.size <= 10_000) break;
    }
  }
  claimedGuesses.set(jti, (payload.exp || 0) * 1000 || now + IDENTITY_SESSION_TTL_S * 1000);
  return true;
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
  if (!claimGuessAttempt(payload)) {
    return { captcha_guess: '', ocr_ok: false, ocr_error: 'already_guessed' };
  }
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
    nid: normalizeBanglaDigits(body.nid),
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
  if (!claimGuessAttempt(payload)) {
    return {
      captcha_guess: '', captcha_question: '',
      ocr_ok: false, ocr_error: 'already_guessed',
    };
  }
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
  // BDRIS result pages carry TWO positional tables — labels are Bangla,
  // so English label matching cannot work and previously returned
  // SUCCESS with one garbage field and no names, leaving the panel
  // with nothing to compare. Table 0 is the header (row 2 =
  // registration date / office / issuance date, row 4 = date of birth /
  // BRN / sex) and table 1 is the names (row 0 = person, row 1 = place
  // of birth, row 2 = mother, row 3 = mother nationality, row 4 =
  // father, row 5 = father nationality; cell [1] = Bangla value,
  // cell [3] = English value). Never SUCCESS without the names.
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
  form.append('UBRN', normalizeBanglaDigits(body.brn));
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

// ---------------------------------------------------------------------------
// Mobile-vs-NID (secure.incometax.gov.bd TIN application)
// POST /TinApplication/VerifyMobileAgainstNid, form-encoded
// NID + DOB (YYYY-MM-DD) + mobileNumber (+8801...). Success answers
// {success:true,id,name} — the name the NID/mobile belongs to;
// failure answers {success:false,ErrorMessage,errorFor}. The upstream
// id is not forwarded. Nothing here logs NID/DOB/mobile.
// /TinApplication/Index now redirects to the login page but still
// sets the ASP.NET_SessionId cookie the captured browser flow carried;
// prime that session first (fail-soft: a priming failure still tries
// the verify POST exactly as before).
// ---------------------------------------------------------------------------
const TIN_USER_AGENT =
  'Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36';

export function normalizeTinMobile(raw) {
  const digits = String(raw || '').replace(/\D+/g, '');
  let intl = '';
  if (/^8801[3-9]\d{8}$/.test(digits)) intl = '+' + digits;
  else if (/^01[3-9]\d{8}$/.test(digits)) intl = '+88' + digits;
  return intl;
}

export const NEIR_RECAPTCHA_SITE_KEY = '6Lfkyj8sAAAAANt9MIrh-WqgIJI8CIc_ektBL96S';
export const NEIR_RECAPTCHA_ACTION = 'CITIZEN_REGISTRATION';
const NEIR_CREATE_URL = 'https://neir.btrc.gov.bd/services/NeirUserManagementV1/api/citizen-user/create';

export function classifyNeirMobilePayload(status, payload) {
  if (payload && payload.success === true) {
    return { success: true, source: 'neir', name: '' };
  }
  const message = String((payload && (payload.errorMessage || payload.replyMessage || payload.message)) || '');
  if (/not registered|not matched|does not match|mismatch|invalid.*(mobile|msisdn|nid|doc|digit)|mobile.*invalid|no record|not found/i.test(message)) {
    return { success: false, source: 'neir', error: 'Mobile number not registered using the provided NID last 4 digits', errorFor: 'mobile' };
  }
  return null;
}

export async function neirMobileCheck(nid, mobileNumber, recaptchaToken, fetchImpl = fetch) {
  const token = String(recaptchaToken || '').trim();
  if (!token || token.length > 8192) {
    throw Object.assign(new Error('NEIR reCAPTCHA completion is required.'), {
      status: 428, code: 'mobile_neir_recaptcha_required', fallback: 'neir',
      recaptcha_site_key: NEIR_RECAPTCHA_SITE_KEY, recaptcha_action: NEIR_RECAPTCHA_ACTION,
    });
  }
  let res;
  try {
    res = await fetchImpl(NEIR_CREATE_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json, text/plain, */*',
        Origin: 'https://neir.btrc.gov.bd',
        Referer: 'https://neir.btrc.gov.bd/',
        'User-Agent': TIN_USER_AGENT,
        'X-RECAPTCHA-TOKEN': token,
      },
      body: JSON.stringify({
        name: 'MD. RAHIM UDDIN',
        msisdn: mobileNumber.replace(/^\+/, ''),
        docDigits: nid.slice(-4),
        purpose: 'registration',
      }),
      signal: AbortSignal.timeout(IDENTITY_UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    throw Object.assign(new Error('NEIR site unreachable.'), { status: 502, code: 'neir_unverifiable' });
  }
  let payload;
  try { payload = JSON.parse(await res.text()); } catch { payload = null; }
  const classified = classifyNeirMobilePayload(res.status, payload);
  if (classified) return classified;
  // Success sends an OTP; it is never entered or forwarded. Unknown,
  // reCAPTCHA, already-registered and rate-limit answers are not proof
  // of mismatch, so they stay unverifiable. replyMessage is not forwarded.
  throw Object.assign(new Error('NEIR could not verify the mobile number.'), {
    status: 502, code: 'neir_unverifiable',
  });
}

async function mobileNidCheckIncomeTax(body, fetchImpl = fetch) {
  const nid = normalizeBanglaDigits((body && body.nid) || '').replace(/\D+/g, '');
  const dob = String((body && body.dob) || '').trim();
  const mobileNumber = normalizeTinMobile(body && (body.mobile ?? body.mobileNumber));
  if (!/^(?:\d{10}|\d{13}|\d{17})$/.test(nid)
      || !/^\d{4}-\d{2}-\d{2}$/.test(dob) || !mobileNumber) {
    throw Object.assign(
      new Error('nid, dob (YYYY-MM-DD) and a valid mobile number are required.'),
      { status: 400, code: 'bad_request' },
    );
  }
  const form = new URLSearchParams({ NID: nid, DOB: dob, mobileNumber });
  const jar = newJar();
  try {
    const prime = await fetchImpl(`${TIN_BASE_URL}/TinApplication/Index`, {
      headers: { 'User-Agent': TIN_USER_AGENT },
      redirect: 'manual',
      signal: AbortSignal.timeout(Math.min(10_000, IDENTITY_UPSTREAM_TIMEOUT_MS)),
    });
    collectCookies(jar, prime);
    await prime.text().catch(() => '');
  } catch { /* fail-soft: verify without a primed session */ }
  let res;
  try {
    res = await fetchImpl(`${TIN_BASE_URL}/TinApplication/VerifyMobileAgainstNid`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Requested-With': 'XMLHttpRequest',
        Origin: TIN_BASE_URL,
        Referer: `${TIN_BASE_URL}/TinApplication/Index`,
        'User-Agent': TIN_USER_AGENT,
        ...(jar.length ? { Cookie: jarToHeader(jar) } : {}),
      },
      body: form.toString(),
      signal: AbortSignal.timeout(IDENTITY_UPSTREAM_TIMEOUT_MS),
    });
  } catch {
    throw Object.assign(new Error('Income Tax site unreachable.'), { status: 502, code: 'upstream_error' });
  }
  let payload;
  try {
    payload = JSON.parse(await res.text());
  } catch {
    throw Object.assign(new Error('Income Tax site returned an unparseable response.'), { status: 502, code: 'upstream_error' });
  }
  if (payload && payload.success === true && typeof payload.name === 'string' && payload.name.trim()) {
    return { success: true, name: payload.name.replace(/\s+/g, ' ').trim() };
  }
  if (payload && payload.success === false) {
    return {
      success: false,
      error: typeof payload.ErrorMessage === 'string' ? payload.ErrorMessage.slice(0, 200) : 'Invalid National ID (NID)',
      errorFor: typeof payload.errorFor === 'string' ? payload.errorFor.slice(0, 40) : '',
    };
  }
  throw Object.assign(new Error('Income Tax site returned an unexpected response.'), { status: 502, code: 'upstream_error' });
}


export async function mobileNidCheck(body, fetchImpl = fetch) {
  const nid = normalizeBanglaDigits((body && body.nid) || '').replace(/\D+/g, '');
  const mobileNumber = normalizeTinMobile(body && (body.mobile ?? body.mobileNumber));
  const token = body && (body.recaptcha_token || body.recaptchaToken);
  if (body && body.fallback === 'neir') {
    if (!/^(?:\d{10}|\d{13}|\d{17})$/.test(nid) || !mobileNumber) {
      throw Object.assign(new Error('nid and a valid mobile number are required.'),
        { status: 400, code: 'bad_request' });
    }
    return neirMobileCheck(nid, mobileNumber, token, fetchImpl);
  }
  try {
    return await mobileNidCheckIncomeTax(body, fetchImpl);
  } catch (err) {
    if (!err || err.code !== 'upstream_error') throw err;
    if (token) return neirMobileCheck(nid, mobileNumber, token, fetchImpl);
    throw Object.assign(new Error('Income Tax site unavailable; NEIR reCAPTCHA fallback is available.'), {
      status: 428, code: 'mobile_neir_recaptcha_required', fallback: 'neir',
      recaptcha_site_key: NEIR_RECAPTCHA_SITE_KEY, recaptcha_action: NEIR_RECAPTCHA_ACTION,
    });
  }
}


// ---------------------------------------------------------------------------
// FC Bhata benefit check (halnagad eligibility preview, no token).
// beneficiary_id = receiving even on HTTP 422 gender_not_female /
// can_offer_migrate:false; application_id only = applied, not
// receiving. Returns a clean verdict only — no raw upstream payload,
// no beneficiary/application ids, nothing logged.
// ---------------------------------------------------------------------------
const BHATA_BENEFIT_URLS = [
  'https://familycard-api.bhata.gov.bd/api/v1/global/online-application/family-card-halnagad/eligibility',
  'https://fc.bhata.gov.bd/api/v1/global/online-application/family-card-halnagad/eligibility',
];

export function classifyBenefitPayload(status, payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { benefit: null, verdict: 'unverifiable', program: '', program_en: '', applied: false };
  }
  if (payload.data && typeof payload.data === 'object' && !Array.isArray(payload.data)
      && !('beneficiary_id' in payload) && !('application_id' in payload)
      && !('current_program' in payload) && !('errors' in payload)) {
    payload = payload.data;
  }
  const cp = payload.current_program;
  const programBn = cp && typeof cp === 'object' ? String(cp.name_bn || '') : '';
  const programEn = cp && typeof cp === 'object' ? String(cp.name_en || '')
    : (typeof cp === 'string' ? cp : '');
  const program = (programBn || programEn).trim().slice(0, 200);
  const base = { program, program_en: programEn.trim().slice(0, 200) };
  if (payload.beneficiary_id || payload.migrate_source === 'beneficiary') {
    return { benefit: true, verdict: 'benefit', applied: false, ...base };
  }
  const rawErrors = Array.isArray(payload.errors) ? payload.errors
    : (payload.errors ? [payload.errors] : []);
  const codes = rawErrors.map((e) => (typeof e === 'string' ? e : e && e.code));
  const messages = [...rawErrors.map((e) => e && e.message), payload.message]
    .filter(Boolean).join(' ');
  if (codes.includes('application_missing')
      || /application_missing|No other-program application found/i.test(messages)) {
    return { benefit: false, verdict: 'none', applied: false, ...base };
  }
  if (payload.application_id || payload.migrate_source === 'application'
      || payload.can_offer_migrate) {
    return { benefit: false, verdict: 'application', applied: true, ...base };
  }
  if (status === 200 || status === 422) {
    return { benefit: false, verdict: 'none', applied: false, ...base };
  }
  return { benefit: null, verdict: 'unverifiable', applied: false, ...base };
}

export async function benefitCheck(body, fetchImpl = fetch) {
  const typeRaw = String((body && (body.type ?? body.verification_type)) ?? 'nid').toLowerCase();
  const isBrn = typeRaw === 'brn' || typeRaw === '2';
  const id = normalizeBanglaDigits((body && (body.id ?? body.nid ?? body.brn ?? body.verification_number)) || '')
    .replace(/\D+/g, '');
  const dob = String((body && body.dob) || '').trim();
  const idOk = isBrn ? /^\d{17}$/.test(id) : /^(?:\d{10}|\d{13}|\d{17})$/.test(id);
  if (!idOk || !/^\d{4}-\d{2}-\d{2}$/.test(dob)) {
    throw Object.assign(
      new Error('id, type (nid/brn) and dob (YYYY-MM-DD) are required.'),
      { status: 400, code: 'bad_request' },
    );
  }
  const payloadBody = JSON.stringify({
    verification_number: id,
    verification_type: isBrn ? 2 : 1,
    date_of_birth: dob,
    preview: true,
  });
  for (const url of BHATA_BENEFIT_URLS) {
   for (let attempt = 0; attempt < 3; attempt += 1) {
    let res;
    try {
      res = await fetchImpl(url, {
        method: 'POST',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          Origin: 'https://fc.bhata.gov.bd',
          Referer: 'https://fc.bhata.gov.bd/',
          'Accept-Language': 'bn-BD,bn;q=0.9,en;q=0.8',
          'User-Agent': 'Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36',
        },
        body: payloadBody,
        signal: AbortSignal.timeout(IDENTITY_UPSTREAM_TIMEOUT_MS),
      });
    } catch { continue; }
    let payload = null;
    try { payload = JSON.parse(await res.text()); } catch { payload = null; }
    if (payload && typeof payload === 'object') {
      return { type: isBrn ? 'brn' : 'nid', ...classifyBenefitPayload(res.status, payload) };
    }
   }
  }
  return {
    type: isBrn ? 'brn' : 'nid', benefit: null, verdict: 'unverifiable',
    program: '', program_en: '', applied: false,
  };
}
