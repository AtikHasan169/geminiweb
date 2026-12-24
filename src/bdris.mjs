// BDRIS e-Verify birth/death registration verification for geminiweb.
//
// New everify.bdris.gov.bd flow (the React SPA, analysed 2026-12-24):
//   1. GET /                       — session cookies for the TSPD edge layer
//   2. GET /altcha/v1/challenge    — ALTCHA proof-of-work captcha
//   3. POST /birth-death-verification-service/api/verification
//      {recordType, accountNo, date, nameEn, mobileNo|email,
//       accountType, altcha} -> PDF report (image-only, no text layer)
//   4. Extract the report image from the PDF and OCR it through this
//      wrapper's own generate path into structured JSON.
//
// This is separate from the legacy BRN captcha flow in identity.mjs
// (/api/brn/start|guess|validate), which stays untouched as the
// fallback. Unlike that flow this one needs the English name and a
// mobile number up front, and needs no manual captcha answer.
//
// Route auth (Admin session or panel device token) lives in
// server.mjs, same identity guard as every /api/brn/* route.
// Nothing here logs BRNs, DOBs, names, mobiles or cookies.
import crypto from 'node:crypto';
import zlib from 'node:zlib';
import {
  BRN_BASE_URL,
  IDENTITY_OCR_MODEL,
  IDENTITY_UPSTREAM_TIMEOUT_MS,
} from './config.mjs';
import { normalizeBanglaDigits } from './digits.mjs';
import { binaryChat } from './generate.mjs';
import { extractValidJson } from './images.mjs';
import { collectCookies, jarToHeader, newJar } from './identity.mjs';
import { binaryModelFor, selectModel } from './models.mjs';
import { estimateTokens, usage } from './usage.mjs';

export const BDRIS_OCR_TIMEOUT_MS =
  Number(process.env.BDRIS_OCR_TIMEOUT_MS || 90_000);
const ALTCHA_MAX_NUMBER_CAP = 2_000_000;
const BROWSER_UA =
  'Mozilla/5.0 (Linux; Android 14; Mobile) AppleWebKit/537.36 '
  + '(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36';

function httpError(status, message, code, extra = {}) {
  return Object.assign(new Error(message), { status, code, ...extra });
}
function badRequest(message) {
  return httpError(400, message, 'bad_request');
}
function unreachable(stage, err) {
  const detail = err && err.name === 'TimeoutError'
    ? 'timed out'
    : String((err && err.message) || err || 'network error');
  return httpError(
    502,
    `BDRIS site unreachable at ${stage}: ${detail}`,
    'brn_unreachable',
    { stage },
  );
}

// Upstream error text is shown to the caller, so strip anything that
// looks like a citizen identifier before forwarding it.
function sanitizeUpstreamText(text) {
  return String(text || '')
    .replace(/\d{9,}/g, '[number]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 300);
}

// ---------------------------------------------------------------------------
// Input normalization / validation. Accepts the bookmarklet member
// shape ({brn, dob, name_en, mobile}) and the upstream shape
// ({accountNo, date, nameEn, mobileNo}) alike. Errors name the field
// only — never the supplied value.
// ---------------------------------------------------------------------------
function normalizeDate(body) {
  const raw = body.dob ?? body.date ?? body.dateOfBirth ?? '';
  if (body.day !== undefined || body.month !== undefined || body.year !== undefined) {
    const day = Number(body.day);
    const month = Number(body.month);
    const year = Number(body.year);
    if (!Number.isInteger(day) || !Number.isInteger(month) || !Number.isInteger(year)) {
      throw badRequest('day, month and year must be numbers.');
    }
    return isoDate(year, month, day);
  }
  const t = normalizeBanglaDigits(raw).trim();
  let m = t.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})$/);
  if (m) return isoDate(Number(m[1]), Number(m[2]), Number(m[3]));
  m = t.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$/);
  if (m) return isoDate(Number(m[3]), Number(m[2]), Number(m[1]));
  if (/^\d{8}$/.test(t)) {
    return isoDate(Number(t.slice(4)), Number(t.slice(2, 4)), Number(t.slice(0, 2)));
  }
  throw badRequest('dob must be a real date (YYYY-MM-DD or DD-MM-YYYY).');
}

function isoDate(year, month, day) {
  const dt = new Date(Date.UTC(year, month - 1, day));
  if (dt.getUTCFullYear() !== year || dt.getUTCMonth() !== month - 1
    || dt.getUTCDate() !== day) {
    throw badRequest('dob must be a real date (YYYY-MM-DD or DD-MM-YYYY).');
  }
  const iso = `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
  if (iso > new Date().toISOString().slice(0, 10)) {
    throw badRequest('dob must not be in the future.');
  }
  return iso;
}

export function normalizeBdrisInput(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw badRequest('Invalid JSON body.');
  }
  const recordType = String(body.recordType || body.record_type || 'BIRTH')
    .trim().toUpperCase();
  if (recordType !== 'BIRTH' && recordType !== 'DEATH') {
    throw badRequest('recordType must be BIRTH or DEATH.');
  }
  const accountType = String(body.accountType || body.account_type || 'BANGLADESH')
    .trim().toUpperCase();
  if (accountType !== 'BANGLADESH' && accountType !== 'MISSION') {
    throw badRequest('accountType must be BANGLADESH or MISSION.');
  }
  const brn = normalizeBanglaDigits(body.brn ?? body.accountNo ?? body.account_no ?? '')
    .replace(/\D+/g, '');
  if (!/^\d{17}$/.test(brn)) {
    throw badRequest('brn must be exactly 17 digits.');
  }
  const date = normalizeDate(body);
  // English name as printed on the certificate. Dots are dropped
  // ("Md. Sample" -> "MD SAMPLE"): the upstream form validator accepts
  // letters, spaces, hyphens and apostrophes only.
  const nameEn = String(body.nameEn ?? body.name_en ?? body.name ?? '')
    .replace(/\./g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .toUpperCase();
  if (!/^[A-Z][A-Z '-]*$/.test(nameEn)) {
    throw badRequest('nameEn is required (English letters only, as in the BRN).');
  }
  let mobileNo = normalizeBanglaDigits(body.mobileNo ?? body.mobile ?? '')
    .replace(/\D+/g, '');
  if (mobileNo.startsWith('880')) mobileNo = mobileNo.slice(2);
  const email = String(body.email || '').trim();
  if (accountType === 'BANGLADESH') {
    if (!/^01[3-9]\d{8}$/.test(mobileNo)) {
      throw badRequest('mobile must be 01[3-9] followed by 8 digits.');
    }
  } else if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw badRequest('email is required for MISSION accountType.');
  }
  const truthy = (v) => v === true || v === 1
    || ['1', 'true', 'yes', 'on'].includes(String(v ?? '').trim().toLowerCase());
  return {
    recordType,
    accountType,
    brn,
    date,
    nameEn,
    mobileNo: accountType === 'BANGLADESH' ? mobileNo : '',
    email: accountType === 'MISSION' ? email : '',
    includePdf: truthy(body.include_pdf ?? body.includePdf),
    includeImage: truthy(body.include_image ?? body.includeImage),
    ocr: body.ocr === undefined ? true : truthy(body.ocr),
  };
}

// ---------------------------------------------------------------------------
// ALTCHA proof of work: find number where hash(salt + number) equals
// the challenge hash. Chunked with setImmediate yields so a long
// solve never blocks the server's event loop.
// ---------------------------------------------------------------------------
export async function solveAltcha(challenge) {
  const ch = challenge && typeof challenge.challenge === 'object'
    ? challenge.challenge : challenge;
  if (!ch || typeof ch !== 'object') {
    throw httpError(502, 'BDRIS ALTCHA challenge had an unexpected shape.',
      'brn_unreachable', { stage: 'altcha_challenge' });
  }
  const algorithm = String(ch.algorithm || 'SHA-256');
  const hashName = {
    'SHA-256': 'sha256', 'SHA-384': 'sha384', 'SHA-512': 'sha512',
  }[algorithm.toUpperCase()];
  const salt = String(ch.salt || '');
  const target = String(ch.challenge || '').toLowerCase();
  const signature = String(ch.signature || '');
  if (!hashName || !salt || !/^[0-9a-f]+$/.test(target) || !signature) {
    throw httpError(502, 'BDRIS ALTCHA challenge had an unexpected shape.',
      'brn_unreachable', { stage: 'altcha_challenge' });
  }
  const maxNumber = Math.min(
    Number(ch.maxnumber ?? ch.maxNumber ?? 1_000_000) || 1_000_000,
    ALTCHA_MAX_NUMBER_CAP,
  );
  const started = Date.now();
  for (let n = 0; n <= maxNumber; n++) {
    if (crypto.createHash(hashName).update(salt + n).digest('hex') === target) {
      const payload = {
        algorithm,
        challenge: ch.challenge,
        number: n,
        salt,
        signature,
        took: Date.now() - started,
      };
      return Buffer.from(JSON.stringify(payload)).toString('base64');
    }
    if (n > 0 && n % 20_000 === 0) {
      await new Promise((resolve) => { setImmediate(resolve); });
    }
  }
  throw httpError(502,
    `BDRIS ALTCHA challenge could not be solved up to ${maxNumber}.`,
    'brn_unreachable', { stage: 'altcha_solve' });
}

// ---------------------------------------------------------------------------
// PDF report image extraction. The BDRIS PDF is image-only (one
// FlateDecode image XObject, no text layer). Extract the largest
// image and re-encode it as PNG (RGB or grayscale, 8-bit).
// ---------------------------------------------------------------------------
const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function pngChunk(tag, data) {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(data.length, 0);
  head.write(tag, 4, 'ascii');
  const tail = Buffer.alloc(4);
  tail.writeUInt32BE(crc32(Buffer.concat([head.subarray(4), data])), 0);
  return Buffer.concat([head, data, tail]);
}

export function extractPdfImagePng(pdf) {
  if (!Buffer.isBuffer(pdf) || pdf.subarray(0, 4).toString() !== '%PDF') {
    return null;
  }
  let best = null;
  let searchFrom = 0;
  for (;;) {
    const streamAt = pdf.indexOf('stream', searchFrom);
    if (streamAt === -1) break;
    searchFrom = streamAt + 6;
    // The dictionary sits right before the stream keyword.
    const dictStart = pdf.lastIndexOf('<<', streamAt);
    if (dictStart === -1 || streamAt - dictStart > 2048) continue;
    const dict = pdf.subarray(dictStart, streamAt).toString('latin1');
    if (!/\/Subtype\s*\/Image/.test(dict)) continue;
    const width = Number((dict.match(/\/Width\s+(\d+)/) || [])[1]);
    const height = Number((dict.match(/\/Height\s+(\d+)/) || [])[1]);
    const bits = Number((dict.match(/\/BitsPerComponent\s+(\d+)/) || [])[1] || 8);
    if (!width || !height || bits !== 8) continue;
    const channels = /\/DeviceGray/.test(dict) ? 1 : 3;
    let dataStart = streamAt + 6;
    if (pdf[dataStart] === 0x0d && pdf[dataStart + 1] === 0x0a) dataStart += 2;
    else if (pdf[dataStart] === 0x0a || pdf[dataStart] === 0x0d) dataStart += 1;
    const declaredLength = Number((dict.match(/\/Length\s+(\d+)/) || [])[1]);
    let raw;
    if (declaredLength > 0 && dataStart + declaredLength <= pdf.length) {
      raw = pdf.subarray(dataStart, dataStart + declaredLength);
    } else {
      const endAt = pdf.indexOf('endstream', dataStart);
      if (endAt === -1) continue;
      raw = pdf.subarray(dataStart, endAt);
      while (raw.length && (raw[raw.length - 1] === 0x0a || raw[raw.length - 1] === 0x0d)) {
        raw = raw.subarray(0, raw.length - 1);
      }
    }
    let pixels;
    try {
      pixels = /\/FlateDecode/.test(dict) ? zlib.inflateSync(raw) : Buffer.from(raw);
    } catch {
      continue;
    }
    const stride = width * channels;
    if (pixels.length < stride * height) continue;
    if (!best || width * height > best.width * best.height) {
      best = { width, height, channels, pixels, stride };
    }
  }
  if (!best) return null;
  const rows = Buffer.alloc((best.stride + 1) * best.height);
  for (let y = 0; y < best.height; y++) {
    rows[y * (best.stride + 1)] = 0; // PNG filter: none
    best.pixels.copy(
      rows, y * (best.stride + 1) + 1, y * best.stride, (y + 1) * best.stride,
    );
  }
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(best.width, 0);
  ihdr.writeUInt32BE(best.height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = best.channels === 1 ? 0 : 2; // color type gray / RGB
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', zlib.deflateSync(rows)),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);
}

// ---------------------------------------------------------------------------
// OCR of the report image through the wrapper's own generate path
// (same model/usage accounting as the identity captcha OCR).
// `ocrImpl(pngBuffer) -> object` is injectable for tests.
// ---------------------------------------------------------------------------
export const BDRIS_OCR_FIELDS = [
  'registrationDate', 'registrationOffice', 'issuanceDate', 'gender',
  'nameBn', 'nameEn', 'motherNameBn', 'motherNameEn',
  'fatherNameBn', 'fatherNameEn', 'motherNationalityBn',
  'motherNationalityEn', 'fatherNationalityBn', 'fatherNationalityEn',
  'birthRegistrationNumber', 'dateOfBirth',
];

const OCR_PROMPT =
  'OCR this BDRIS birth/death registration verification record image. '
  + 'Return ONLY one JSON object, no markdown, with exactly these keys: '
  + `${BDRIS_OCR_FIELDS.join(', ')}. `
  + 'Dates as YYYY-MM-DD or null if blank. Names exactly as printed, '
  + 'Bangla names in Bangla script, English names in English. '
  + 'Blank field = null. Do not guess or invent any value.';

async function ocrReportImage(png, ocrImpl = null) {
  if (ocrImpl) return ocrImpl(png);
  const model = selectModel(IDENTITY_OCR_MODEL);
  const limited = usage.checkAndReserve(
    IDENTITY_OCR_MODEL, estimateTokens(OCR_PROMPT),
  );
  if (limited) {
    throw httpError(429, 'OCR generation budget is rate limited.',
      'rate_limited');
  }
  const openAi = await binaryChat({
    modelId: binaryModelFor(model, 'off').id,
    reasoningEffort: 'none',
    messages: [{
      role: 'user',
      content: [
        { type: 'text', text: OCR_PROMPT },
        {
          type: 'image_url',
          image_url: { url: `data:image/png;base64,${png.toString('base64')}` },
        },
      ],
    }],
    jsonMode: true,
    timeoutMs: BDRIS_OCR_TIMEOUT_MS,
  });
  const text = openAi?.choices?.[0]?.message?.content || '';
  const thoughts = openAi?.choices?.[0]?.message?.reasoning_content || '';
  usage.recordCompleted(
    IDENTITY_OCR_MODEL,
    estimateTokens(OCR_PROMPT),
    estimateTokens(text),
    estimateTokens(thoughts),
  );
  const valid = extractValidJson(text);
  if (!valid) throw new Error('OCR returned no JSON.');
  const parsed = JSON.parse(valid);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('OCR returned no JSON object.');
  }
  return parsed;
}

function cleanOcrValue(value) {
  if (value === null || value === undefined) return null;
  const text = String(value).replace(/\s+/g, ' ').trim();
  if (!text || /^(null|none|n\/a|-)$/i.test(text)) return null;
  return text;
}

function cleanOcrDate(value) {
  const text = cleanOcrValue(value);
  if (!text) return null;
  const m = text.match(/^(\d{4})-(\d{2})-(\d{2})/)
    || text.match(/^(\d{2})\/(\d{2})\/(\d{4})$/);
  if (!m) return null;
  const [y, mo, d] = m[0].includes('-')
    ? [m[1], m[2], m[3]] : [m[3], m[2], m[1]];
  const dt = new Date(Date.UTC(Number(y), Number(mo) - 1, Number(d)));
  if (dt.getUTCFullYear() !== Number(y) || dt.getUTCMonth() !== Number(mo) - 1
    || dt.getUTCDate() !== Number(d)) return null;
  return `${y}-${mo}-${d}`;
}

function titleCase(s) {
  return String(s || '').toLowerCase().replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function dmy(iso) {
  if (!iso) return '';
  const [y, mo, d] = iso.split('-');
  return `${d}/${mo}/${y}`;
}

// Merge OCR output with the verified input. Input wins for the
// identity fields the upstream just verified (BRN, date); printed
// names come from OCR so the panel name check compares the portal
// spelling, not the caller's own input echoed back.
export function buildBdrisRecord(input, ocr) {
  const fields = {};
  for (const key of BDRIS_OCR_FIELDS) fields[key] = cleanOcrValue(ocr?.[key]);
  const record = {
    recordType: input.recordType,
    registrationNumber: input.brn,
    birthRegistrationNumber: input.brn,
    dateOfBirth: input.date,
    nameEn: fields.nameEn ? fields.nameEn.toUpperCase() : input.nameEn,
    nameBn: fields.nameBn,
    motherNameBn: fields.motherNameBn,
    motherNameEn: fields.motherNameEn
      ? fields.motherNameEn.toUpperCase() : null,
    fatherNameBn: fields.fatherNameBn,
    fatherNameEn: fields.fatherNameEn
      ? fields.fatherNameEn.toUpperCase() : null,
    motherNationalityBn: fields.motherNationalityBn,
    motherNationalityEn: fields.motherNationalityEn,
    fatherNationalityBn: fields.fatherNationalityBn,
    fatherNationalityEn: fields.fatherNationalityEn,
    gender: fields.gender ? titleCase(fields.gender) : null,
    registrationDate: cleanOcrDate(fields.registrationDate),
    registrationOffice: fields.registrationOffice,
    issuanceDate: cleanOcrDate(fields.issuanceDate),
    mobileNo: input.mobileNo || null,
  };
  // Same data shape the legacy /api/brn/validate returns, so the
  // bookmarklet name check / pickers work unchanged on either flow.
  // Blank stays blank here — no invented nationality or sex.
  const data = {
    brn: record.birthRegistrationNumber,
    dob: dmy(record.dateOfBirth),
    dor: dmy(record.registrationDate),
    doi: dmy(record.issuanceDate),
    sex: record.gender || '',
    address1: record.registrationOffice
      ? titleCase(record.registrationOffice) : '',
    address2: '',
    name_bangla: record.nameBn || '',
    name_english: titleCase(record.nameEn),
    pob_bangla: '',
    pob_english: '',
    mother_bangla: record.motherNameBn || '',
    mother_english: record.motherNameEn ? titleCase(record.motherNameEn) : '',
    mother_n_bangla: record.motherNationalityBn || '',
    mother_n_english: record.motherNationalityEn || '',
    father_bangla: record.fatherNameBn || '',
    father_english: record.fatherNameEn ? titleCase(record.fatherNameEn) : '',
    father_n_bangla: record.fatherNationalityBn || '',
    father_n_english: record.fatherNationalityEn || '',
  };
  return { record, data };
}

// ---------------------------------------------------------------------------
// Main verification. Returns { status, payload } like epassportNidCheck.
// `fetchImpl` / `ocrImpl` are injectable for tests.
// ---------------------------------------------------------------------------
export async function bdrisVerify(body, { fetchImpl = fetch, ocrImpl = null } = {}) {
  const input = normalizeBdrisInput(body);
  const started = Date.now();
  const jar = newJar();
  const baseHeaders = {
    'User-Agent': BROWSER_UA,
    'Accept-Language': 'en-US,en;q=0.9,bn;q=0.8',
  };
  const call = async (stage, url, init = {}) => {
    let res;
    try {
      res = await fetchImpl(url, {
        ...init,
        headers: {
          ...baseHeaders,
          ...(init.headers || {}),
          ...(jar.length ? { Cookie: jarToHeader(jar) } : {}),
        },
        redirect: 'manual',
        signal: AbortSignal.timeout(IDENTITY_UPSTREAM_TIMEOUT_MS),
      });
    } catch (err) {
      throw unreachable(stage, err);
    }
    collectCookies(jar, res);
    return res;
  };

  // 1. Homepage session (TSPD cookies). Fail-soft like the phone
  // script: a homepage failure still tries the challenge, and the
  // exact failing stage is named if the flow then dies.
  try {
    const home = await call('homepage', `${BRN_BASE_URL}/`, {
      headers: { Accept: 'text/html,*/*' },
    });
    await home.arrayBuffer().catch(() => {});
  } catch { /* continue; challenge stage reports its own failure */ }

  // 2. ALTCHA challenge + solve.
  const challengeRes = await call(
    'altcha_challenge', `${BRN_BASE_URL}/altcha/v1/challenge`, {
      headers: { Accept: 'application/json', Referer: `${BRN_BASE_URL}/` },
    },
  );
  if (!challengeRes.ok) {
    throw httpError(502,
      `BDRIS ALTCHA challenge failed (HTTP ${challengeRes.status}).`,
      'brn_unreachable', { stage: 'altcha_challenge' });
  }
  let challenge;
  try {
    challenge = await challengeRes.json();
  } catch {
    throw httpError(502, 'BDRIS ALTCHA challenge was not JSON.',
      'brn_unreachable', { stage: 'altcha_challenge' });
  }
  const altcha = await solveAltcha(challenge);

  // 3. Verification POST -> PDF.
  const upstreamBody = {
    recordType: input.recordType,
    accountNo: input.brn,
    date: input.date,
    nameEn: input.nameEn,
    accountType: input.accountType,
    altcha,
    ...(input.accountType === 'BANGLADESH'
      ? { mobileNo: input.mobileNo } : { email: input.email }),
  };
  const verifyRes = await call(
    'verification',
    `${BRN_BASE_URL}/birth-death-verification-service/api/verification`,
    {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/pdf,application/json',
        Referer: `${BRN_BASE_URL}/`,
        Origin: BRN_BASE_URL,
      },
      body: JSON.stringify(upstreamBody),
    },
  );
  const responseBytes = Buffer.from(await verifyRes.arrayBuffer());
  const isPdf = responseBytes.subarray(0, 4).toString() === '%PDF';
  if (!verifyRes.ok || !isPdf) {
    let upstream = null;
    try { upstream = JSON.parse(responseBytes.toString('utf8')); } catch { /* not JSON */ }
    if (upstream && (upstream.message || upstream.fieldErrors)) {
      const fieldErrors = upstream.fieldErrors
        && typeof upstream.fieldErrors === 'object'
        ? {
          field: sanitizeUpstreamText(upstream.fieldErrors.field),
          message: sanitizeUpstreamText(upstream.fieldErrors.message),
        }
        : null;
      const message = sanitizeUpstreamText(upstream.message)
        || (fieldErrors && fieldErrors.message)
        || 'BDRIS rejected the verification.';
      // A 4xx from upstream is a definitive answer about the input
      // (wrong BRN/DOB/name/mobile); 5xx/403/429 is the edge layer.
      if (verifyRes.status >= 400 && verifyRes.status < 500
        && verifyRes.status !== 403 && verifyRes.status !== 429) {
        throw httpError(verifyRes.status, message, 'bdris_rejected',
          { stage: 'verification', fieldErrors });
      }
      throw httpError(502, `BDRIS verification failed: ${message}`,
        'brn_unreachable', { stage: 'verification', fieldErrors });
    }
    throw httpError(502,
      `BDRIS verification returned an unexpected response (HTTP ${verifyRes.status}).`,
      'brn_unreachable', { stage: 'verification' });
  }

  // 4. PDF received = upstream verified BRN + date + name + mobile.
  // OCR the report image for the structured record. Never SUCCESS
  // without the Bangla names (same rule as the legacy BRN flow): an
  // OCR failure is verified:true with result.status OCR_FAILED, so
  // the caller can fall back instead of trusting a nameless pass.
  const png = extractPdfImagePng(responseBytes);
  let ocr = null;
  let ocrError = '';
  if (!input.ocr) {
    ocrError = 'disabled';
  } else if (!png) {
    ocrError = 'report image could not be extracted from the PDF';
  } else {
    try {
      ocr = await ocrReportImage(png, ocrImpl);
    } catch (err) {
      ocrError = sanitizeUpstreamText(err.message) || 'OCR failed';
    }
  }
  const { record, data } = buildBdrisRecord(input, ocr || {});
  const hasNames = Boolean(record.nameBn && record.motherNameBn
    && record.fatherNameBn);
  const payload = {
    ok: true,
    verified: true,
    source: 'bdris-everify',
    ocr: ocr && hasNames ? 'ok' : `failed: ${ocrError || 'names missing in OCR result'}`,
    record,
    result: hasNames
      ? { status: 'SUCCESS', data }
      : {
        status: 'OCR_FAILED',
        error: 'BDRIS verified the record, but OCR did not return the names.',
        data,
      },
    duration_ms: Date.now() - started,
    ...(input.includePdf
      ? { pdf_base64: responseBytes.toString('base64') } : {}),
    ...(input.includeImage && png
      ? { image_base64: png.toString('base64') } : {}),
  };
  return { status: 200, payload };
}
