// Identity check tests (offline, mocked upstreams + mocked OCR).
import test, { after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-identity-'));
process.env.GEMINIWEB_DATA_DIR = tmpDir;
process.env.APP_PASSWORD = 'test-secret-123';
process.env.GEMINIWEB_BINARY_PATH = path.join(tmpDir, 'stub.mjs');
process.env.GEMINIWEB_BACKEND_PORT = '18085';

const SECRET = 'test-secret-123';
const PNG_BYTES = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
// Real BDRIS captchas are ~3.6 KB; the placeholder is 1,237 bytes.
const GIF_BYTES = Buffer.concat([Buffer.from('GIF89a', 'ascii'), Buffer.alloc(3600)]);
const PLACEHOLDER_GIF_BYTES = Buffer.concat([Buffer.from('GIF89a', 'ascii'), Buffer.alloc(1231)]);
let brnCaptchaMode = 'real'; // 'real' | 'placeholder-then-real' | 'placeholder'
let brnImageHits = 0;
const brnRequests = [];
let nidValidateBody = null;
let brnValidateBody = null;

// --- Mock upstream fetch (NID + BDRIS) ------------------------------------
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  const headers = new Headers({ 'Content-Type': 'text/html' });
  const ok = (body, extraHeaders = {}) => {
    const h = new Headers({ 'Content-Type': 'text/html', ...extraHeaders });
    return new Response(body, { status: 200, headers: h });
  };
  if (u.includes('/nid-pub/claim-account/validate')) {
    nidValidateBody = init.body;
    return new Response(JSON.stringify({
      status: 'SUCCESS',
      success: { template: 'https://services.nidw.gov.bd/nid-pub/partial/1' },
    }), { status: 200, headers: new Headers({ 'Content-Type': 'application/json' }) });
  }
  if (u.includes('/nid-pub/partial/1')) {
    return ok('<form><input name="fullName" id="fullName" type="text" value="Atik Hasan">'
      + '<select name="gender" id="gender"><option value="1">Male</option><option value="2" selected>Female</option></select>'
      + '<textarea name="notes" id="notes">hello</textarea></form>');
  }
  if (u.includes('/nid-pub/captcha/')) {
    return new Response(PNG_BYTES, { status: 200, headers: new Headers({ 'Content-Type': 'image/png' }) });
  }
  if (u.includes('/nid-pub/claim-account')) {
    headers.append('set-cookie', 'SID=mock-sid-1; Path=/; HttpOnly');
    headers.append('set-cookie', 'HSID=mock-hsid-1; Path=/');
    return new Response('<html><head><meta name="_csrf" content="CSRF-ABC-123"></head></html>', { status: 200, headers });
  }
  if (u.includes('/UBRNVerification/Search')) {
    brnValidateBody = init.body;
    return ok(BRN_RESULT_HTML);
  }
  if (u.includes('/captcha.gif')) {
    brnRequests.push({ url: u, headers: init.headers || {} });
    brnImageHits += 1;
    const placeholder = brnCaptchaMode === 'placeholder'
      || (brnCaptchaMode === 'placeholder-then-real' && brnImageHits === 1);
    return new Response(placeholder ? PLACEHOLDER_GIF_BYTES : GIF_BYTES, {
      status: 200, headers: new Headers({ 'Content-Type': 'image/gif' }),
    });
  }
  if (u === 'https://everify.bdris.gov.bd/') {
    brnRequests.push({ url: u, headers: init.headers || {} });
    const h = new Headers({ 'Content-Type': 'text/html' });
    h.append('set-cookie', 'ASP.NET_SessionId=mock-brn-session; Path=/; HttpOnly');
    h.append('set-cookie', 'TS01mock=f5-session-cookie; Path=/');
    return new Response('<html><body><form>'
      + '<input type="hidden" name="__RequestVerificationToken" value="TOKEN-XYZ">'
      + '<input type="hidden" name="CaptchaDeText" value="DE-123">'
      + '<img id="CaptchaImage" src="/captcha.gif">'
      + '</form></body></html>', { status: 200, headers: h });
  }
  throw new Error(`unexpected upstream URL in test: ${u}`);
};


// Real BDRIS result shape: TWO positional tables with Bangla labels.
// Table 0 header: row 2 = registration date / office / issue date,
// row 4 = date of birth / BRN / sex. Table 1 names: rows person /
// place of birth / mother / mother nationality / father / father
// nationality, cell [1] Bangla value, cell [3] English value.
const BRN_RESULT_HTML = '<table>'
  + '<tr><td colspan="3">জন্ম নিবন্ধন তথ্য</td></tr>'
  + '<tr><td>নিবন্ধনের তারিখ</td><td>নিবন্ধন অফিস</td><td>ইস্যুর তারিখ</td></tr>'
  + '<tr><td>25 November 2026</td><td>কুষ্টিয়া পৌরসভা</td><td>26 November 2026</td></tr>'
  + '<tr><td>জন্ম তারিখ</td><td>জন্ম নিবন্ধন নম্বর</td><td>লিঙ্গ</td></tr>'
  + '<tr><td>15/01/1990</td><td>20001234567890123</td><td>Male</td></tr></table>'
  + '<table>'
  + '<tr><td>নাম</td><td>আতিক হাসান</td><td>Name</td><td>atik hasan</td></tr>'
  + '<tr><td>জন্মস্থান</td><td>কুষ্টিয়া</td><td>Place of Birth</td><td>kushtia</td></tr>'
  + '<tr><td>মায়ের নাম</td><td>মোছাঃ ফাতেমা বেগম</td><td>Mother Name</td><td>mst fatema begum</td></tr>'
  + '<tr><td>মায়ের জাতীয়তা</td><td>বাংলাদেশী</td><td>Mother Nationality</td><td>bangladeshi</td></tr>'
  + '<tr><td>বাবার নাম</td><td>মোঃ আব্দুল হাসান</td><td>Father Name</td><td>md abdul hasan</td></tr>'
  + '<tr><td>বাবার জাতীয়তা</td><td>বাংলাদেশী</td><td>Father Nationality</td><td>bangladeshi</td></tr></table>';

const identity = await import('../src/identity.mjs');

test('session blob: issue/verify round trip, tamper + expiry rejected', () => {
  const blob = identity.issueSessionBlob({ kind: 'nid', csrf: 'x' });
  const payload = identity.verifySessionBlob(blob, 'nid');
  assert.equal(payload.kind, 'nid');
  assert.equal(payload.csrf, 'x');
  assert.ok(payload.exp > Math.floor(Date.now() / 1000));
  // Wrong kind.
  assert.throws(() => identity.verifySessionBlob(blob, 'brn'), /session expired/);
  // Tampered body.
  const [body, sig] = blob.split('.');
  const tamperedBody = body.slice(0, -2) + 'xx';
  assert.throws(() => identity.verifySessionBlob(`${tamperedBody}.${sig}`, 'nid'), /session expired/);
  // Expired blob (crafted with the known secret).
  const expiredBody = Buffer.from(JSON.stringify({ exp: 1, kind: 'nid' })).toString('base64url');
  const expiredSig = crypto.createHmac('sha256', SECRET).update(expiredBody).digest().toString('base64url');
  assert.throws(
    () => identity.verifySessionBlob(`${expiredBody}.${expiredSig}`, 'nid'),
    /session expired/,
  );
  assert.equal(identity.identityConfigured(), true);
});

test('parseCaptchaText handles JSON, fenced JSON and bare text', () => {
  assert.equal(identity.parseCaptchaText('{"captcha": "AB12"}'), 'AB12');
  assert.equal(identity.parseCaptchaText('```json\n{"captcha": "9x8"}\n```'), '9x8');
  assert.equal(identity.parseCaptchaText('  hello  '), 'hello');
  assert.equal(identity.parseCaptchaText(''), '');
});

test('solveMathCaptcha handles + - x / and unicode operators', () => {
  assert.equal(identity.solveMathCaptcha('35 + 20 = ?'), '55');
  assert.equal(identity.solveMathCaptcha('84-16'), '68');
  assert.equal(identity.solveMathCaptcha('2+2'), '4');
  assert.equal(identity.solveMathCaptcha('6 × 7 = ?'), '42');
  assert.equal(identity.solveMathCaptcha('20 ÷ 4'), '5');
  assert.equal(identity.solveMathCaptcha('10 − 3'), '7');
  assert.equal(identity.solveMathCaptcha('not maths'), null);
  assert.equal(identity.solveMathCaptcha(''), null);
});

test('parseFormFields extracts inputs, selects and textareas', () => {
  const fields = identity.parseFormFields(
    '<input name="a" id="a" type="text" value="v1">'
    + '<select name="b" id="b"><option value="1">One</option><option value="2" selected>Two</option></select>'
    + '<textarea name="c" id="c">notes</textarea>',
  );
  assert.deepEqual(fields[0], { tag: 'input', name: 'a', id: 'a', type: 'text', value: 'v1' });
  assert.deepEqual(fields[1], { tag: 'select', name: 'b', id: 'b', type: null, value: null });
  assert.deepEqual(fields[2], { tag: 'textarea', name: 'c', id: 'c', type: null, value: null });
});

test('parseBrnResult reads the positional Bangla-label BDRIS tables', () => {
  const ok = identity.parseBrnResult(BRN_RESULT_HTML);
  assert.equal(ok.status, 'SUCCESS');
  assert.equal(ok.data.brn, '20001234567890123');
  assert.equal(ok.data.dob, '15/01/1990');
  assert.equal(ok.data.dor, '25/11/2026');
  assert.equal(ok.data.doi, '26/11/2026');
  assert.equal(ok.data.name_bangla, 'আতিক হাসান');
  assert.equal(ok.data.name_english, 'Atik Hasan');
  assert.equal(ok.data.father_bangla, 'মোঃ আব্দুল হাসান');
  assert.equal(ok.data.father_english, 'Md Abdul Hasan');
  assert.equal(ok.data.mother_bangla, 'মোছাঃ ফাতেমা বেগম');
  assert.equal(ok.data.mother_english, 'Mst Fatema Begum');
  assert.deepEqual(identity.parseBrnResult('<p>No Record Found</p>'), { status: 'FAILED', error: 'No Record Found' });
});

test('parseBrnResult never returns SUCCESS without portal names', () => {
  // Header-only garbage shape that used to return SUCCESS with
  // data.dob = "Birth Registration Number Sex" and no names at all,
  // so the panel showed BRN correct with no mismatch data.
  const garbage = identity.parseBrnResult(
    '<table><tr><td>Date of Birth</td><td>Birth Registration Number Sex</td></tr></table>',
  );
  assert.equal(garbage.status, 'FAILED');
  assert.match(garbage.error, /unexpected result page shape/i);
});

test('parseBrnResult: wrong captcha is a captcha error, never mismatch/not-found', () => {
  // Real BDRIS form-redisplay shape: static BirthDate text-danger span
  // appears BEFORE the actual captcha failure message.
  const wrongCaptcha = identity.parseBrnResult(
    '<span class="field-validation-error text-danger" data-valmsg-for="BirthDate">Expected format: yyyy-MM-dd only</span>'
    + '<p class="text-danger">Captcha is not valid</p>',
  );
  assert.equal(wrongCaptcha.status, 'FAILED');
  assert.match(wrongCaptcha.error, /captcha/i);
  assert.doesNotMatch(wrongCaptcha.error, /no record found/i);
  // Ambiguous BDRIS wording also fires on a misread captcha.
  const ambiguous = identity.parseBrnResult('<p class="text-danger">Record not found or wrong Captcha answer.</p>');
  assert.match(ambiguous.error, /captcha/i);
  assert.doesNotMatch(ambiguous.error, /^no record found$/i);
});

test('NID start → guess → validate round trip (mocked upstream + OCR)', async () => {
  const start = await identity.nidStart();
  assert.ok(start.session_id);
  assert.ok(start.captcha_image.startsWith('data:image/png;base64,'));
  const payload = identity.verifySessionBlob(start.session_id, 'nid');
  assert.equal(payload.csrf, 'CSRF-ABC-123');
  assert.ok(payload.cookies.some((c) => c.name === 'SID'));

  const guess = await identity.nidGuess(start.session_id, async () => '{"captcha": "AB12"}');
  assert.equal(guess.captcha_guess, 'AB12');
  assert.equal(guess.ocr_ok, true);

  const validated = await identity.nidValidate({
    session_id: start.session_id, nid: '1234567890',
    day: 15, month: 1, year: 1990, captcha: 'AB12',
  });
  assert.equal(validated.result.status, 'SUCCESS');
  assert.ok(Array.isArray(validated.fields));
  assert.equal(validated.fields[0].name, 'fullName');
  assert.equal(validated.fields[0].value, 'Atik Hasan');
});

test('NID validate rejects missing fields and bad sessions', async () => {
  await assert.rejects(
    () => identity.nidValidate({ session_id: 'x', nid: '1' }),
    (err) => err.code === 'bad_request',
  );
  await assert.rejects(
    () => identity.nidValidate({ session_id: 'bogus', nid: '123456789012', day: 1, month: 1, year: 1990, captcha: 'x' }),
    (err) => err.code === 'bad_session',
  );
});

test('BRN start → guess (math solve) → validate round trip', async () => {
  const start = await identity.brnStart();
  assert.ok(start.session_id);
  assert.ok(start.captcha_image.startsWith('data:image/gif;base64,'));
  const payload = identity.verifySessionBlob(start.session_id, 'brn');
  assert.equal(payload.token, 'TOKEN-XYZ');
  assert.equal(payload.captcha_de, 'DE-123');

  const guess = await identity.brnGuess(start.session_id, async () => '{"captcha": "35 + 20 = ?"}');
  assert.equal(guess.captcha_question, '35 + 20 = ?');
  assert.equal(guess.captcha_guess, '55');
  assert.equal(guess.ocr_ok, true);

  const validated = await identity.brnValidate({
    session_id: start.session_id, brn: '20001234567890123',
    day: 15, month: 1, year: 1990, captcha: '55',
  });
  assert.equal(validated.result.status, 'SUCCESS');
  assert.equal(validated.result.data.brn, '20001234567890123');
  assert.equal(validated.result.data.dob, '15/01/1990');
  assert.equal(validated.result.data.name_english, 'Atik Hasan');
});

test('BRN start sends browser headers and carries homepage cookies to the image', async () => {
  brnCaptchaMode = 'real';
  brnImageHits = 0;
  brnRequests.length = 0;
  await identity.brnStart();
  assert.equal(brnRequests.length, 2);
  for (const req of brnRequests) {
    assert.match(req.headers['User-Agent'], /Chrome\/157/);
    assert.ok(req.headers.Accept);
    assert.ok(req.headers['Accept-Language']);
    assert.equal(req.headers.Origin, 'https://everify.bdris.gov.bd');
    assert.equal(req.headers.Referer, 'https://everify.bdris.gov.bd/');
  }
  const imageReq = brnRequests.find((r) => r.url.includes('/captcha.gif'));
  assert.match(imageReq.headers.Cookie, /ASP\.NET_SessionId=mock-brn-session/);
  assert.match(imageReq.headers.Cookie, /TS01mock=f5-session-cookie/);
});

test('BRN start retries once when BDRIS returns the placeholder captcha', async () => {
  brnCaptchaMode = 'placeholder-then-real';
  brnImageHits = 0;
  brnRequests.length = 0;
  const start = await identity.brnStart();
  const bytes = Buffer.from(start.captcha_image.split(',')[1], 'base64').length;
  assert.ok(bytes >= 2000);
  assert.equal(brnImageHits, 2);
  assert.equal(brnRequests.filter((r) => r.url === 'https://everify.bdris.gov.bd/').length, 2);
  brnCaptchaMode = 'real';
});

test('BRN start never returns the placeholder captcha as success', async () => {
  brnCaptchaMode = 'placeholder';
  brnImageHits = 0;
  await assert.rejects(
    () => identity.brnStart(),
    (err) => err.code === 'brn_unreachable' && err.status === 502,
  );
  assert.equal(brnImageHits, 2); // initial attempt + exactly one retry
  brnCaptchaMode = 'real';
});

test('BRN validate rejects non-numeric dates', async () => {
  const start = await identity.brnStart();
  await assert.rejects(
    () => identity.brnValidate({ session_id: start.session_id, brn: '20001234567890123', day: 'x', month: 1, year: 1990, captcha: '1' }),
    (err) => err.code === 'bad_request',
  );
});

// Mobile-vs-NID (Income Tax TIN): synthetic values only.
test('mobile NID check forwards form-encoded and returns holder name', async () => {
  let seen = null;
  const fetchImpl = async (url, init) => {
    seen = { url: String(url), init };
    return new Response(JSON.stringify({ success: true, id: 42, name: 'SYNTHETIC PERSON' }),
      { status: 200, headers: new Headers({ 'Content-Type': 'application/json' }) });
  };
  const out = await identity.mobileNidCheck(
    { nid: '1234567890', dob: '1990-01-15', mobile: '01712345678' }, fetchImpl);
  assert.deepEqual(out, { success: true, name: 'SYNTHETIC PERSON' });
  assert.ok(seen.url.endsWith('/TinApplication/VerifyMobileAgainstNid'));
  const form = new URLSearchParams(seen.init.body);
  assert.equal(form.get('NID'), '1234567890');
  assert.equal(form.get('DOB'), '1990-01-15');
  assert.equal(form.get('mobileNumber'), '+8801712345678');
  assert.equal(seen.init.headers['Content-Type'], 'application/x-www-form-urlencoded');
});

test('mobile NID check failure shape and validation', async () => {
  const fetchImpl = async () => new Response(
    JSON.stringify({ success: false, ErrorMessage: 'Invalid National ID (NID)', errorFor: 'NID' }),
    { status: 200, headers: new Headers({ 'Content-Type': 'application/json' }) });
  const out = await identity.mobileNidCheck(
    { nid: '1234567890', dob: '1990-01-15', mobile: '+8801712345678' }, fetchImpl);
  assert.deepEqual(out, { success: false, error: 'Invalid National ID (NID)', errorFor: 'NID' });
  await assert.rejects(
    () => identity.mobileNidCheck({ nid: '123', dob: '1990-01-15', mobile: '01712345678' }, fetchImpl),
    (err) => err.code === 'bad_request' && err.status === 400,
  );
  await assert.rejects(
    () => identity.mobileNidCheck({ nid: '1234567890', dob: '15-01-1990', mobile: '01712345678' }, fetchImpl),
    (err) => err.code === 'bad_request',
  );
  const down = async () => { throw new Error('down'); };
  await assert.rejects(
    () => identity.mobileNidCheck({ nid: '1234567890', dob: '1990-01-15', mobile: '01712345678' }, down),
    (err) => err.code === 'upstream_error' && err.status === 502 && /Income Tax site unreachable/.test(err.message),
  );
});

test('mobile NID check primes TIN session cookie, fail-soft', async () => {
  const calls = [];
  const fetchImpl = async (url, init) => {
    calls.push({ url: String(url), init });
    if (String(url).endsWith('/TinApplication/Index')) {
      return new Response('Object moved', {
        status: 302,
        headers: new Headers({
          Location: '/Registration/Login',
          'Set-Cookie': 'ASP.NET_SessionId=synthetic-session; path=/; HttpOnly',
        }),
      });
    }
    return new Response(JSON.stringify({ success: true, id: 42, name: 'SYNTHETIC PERSON' }),
      { status: 200, headers: new Headers({ 'Content-Type': 'application/json' }) });
  };
  const out = await identity.mobileNidCheck(
    { nid: '1234567890', dob: '1990-01-15', mobile: '01712345678' }, fetchImpl);
  assert.deepEqual(out, { success: true, name: 'SYNTHETIC PERSON' });
  assert.equal(calls.length, 2);
  assert.ok(calls[0].url.endsWith('/TinApplication/Index'));
  assert.equal(calls[0].init.redirect, 'manual');
  assert.ok(calls[1].url.endsWith('/TinApplication/VerifyMobileAgainstNid'));
  assert.equal(calls[1].init.headers.Cookie, 'ASP.NET_SessionId=synthetic-session');
  // Priming failure must not block the verify POST.
  const primeDown = async (url) => {
    if (String(url).endsWith('/TinApplication/Index')) throw new Error('down');
    return new Response(JSON.stringify({ success: false, ErrorMessage: 'Invalid National ID (NID)', errorFor: 'NID' }),
      { status: 200, headers: new Headers({ 'Content-Type': 'application/json' }) });
  };
  const out2 = await identity.mobileNidCheck(
    { nid: '1234567890', dob: '1990-01-15', mobile: '01712345678' }, primeDown);
  assert.equal(out2.success, false);
});


test('benefit check: beneficiary on 422 gender gate, application-only, none, unverifiable', async () => {
  const seen = [];
  const mk = (status, payload) => async (url, init) => {
    seen.push({ url: String(url), body: JSON.parse(init.body) });
    return new Response(JSON.stringify(payload), { status, headers: { 'Content-Type': 'application/json' } });
  };
  const yes = await identity.benefitCheck(
    { type: 'nid', id: '1234567890', dob: '1990-01-15' },
    mk(422, { beneficiary_id: '999', can_offer_migrate: false,
      current_program: { id: 3, name_bn: 'প্রতিবন্ধী ভাতা', name_en: 'Disability Allowance' },
      errors: [{ code: 'gender_not_female' }] }));
  assert.equal(yes.benefit, true); assert.equal(yes.verdict, 'benefit');
  assert.equal(yes.program, 'প্রতিবন্ধী ভাতা');
  assert.equal(seen[0].body.verification_type, 1); assert.equal(seen[0].body.preview, true);
  assert.ok(!JSON.stringify(yes).includes('999'));
  const app = await identity.benefitCheck(
    { type: 'brn', id: '12345678901234567', dob: '1990-01-15' },
    mk(200, { application_id: '9', beneficiary_id: null, migrate_source: 'application',
      current_program: { name_bn: 'বয়স্ক ভাতা' }, can_offer_migrate: true }));
  assert.equal(app.benefit, false); assert.equal(app.applied, true);
  assert.equal(seen[1].body.verification_type, 2);
  const none = await identity.benefitCheck(
    { type: 'brn', id: '12345678901234567', dob: '1990-01-15' },
    mk(422, { beneficiary_id: null, application_id: null, current_program: null,
      errors: [{ code: 'application_missing' }] }));
  assert.equal(none.verdict, 'none');
  const exactNone = await identity.benefitCheck(
    { type: 'nid', id: '1234567890', dob: '1990-01-15' },
    mk(422, { status: false, eligible: false, can_offer_migrate: false,
      migrate_source: 'application', access_token: null, beneficiary_id: null,
      application_id: null, main_program_id: null, current_program: null,
      pmt_first_edit_allowed: true,
      errors: [{ code: 'application_missing',
        message: 'No other-program application found for this NID.' }],
      message: 'No other-program application found for this NID.' }));
  assert.equal(exactNone.benefit, false);
  assert.equal(exactNone.verdict, 'none');
  assert.equal(exactNone.applied, false);
  const nestedNone = await identity.benefitCheck(
    { type: 'nid', id: '1234567890', dob: '1990-01-15' },
    mk(422, { data: { migrate_source: 'application', beneficiary_id: null,
      application_id: null, current_program: null,
      errors: [{ code: 'application_missing' }] } }));
  assert.equal(nestedNone.benefit, false); assert.equal(nestedNone.verdict, 'none');
  let attempts = 0;
  const retried = await identity.benefitCheck(
    { type: 'nid', id: '1234567890', dob: '1990-01-15' },
    async () => {
      attempts += 1;
      if (attempts === 1) throw new Error('reset');
      return new Response(JSON.stringify({ migrate_source: 'application',
        beneficiary_id: null, application_id: null, current_program: null,
        errors: [{ code: 'application_missing' }] }), { status: 422 });
    });
  assert.equal(retried.verdict, 'none'); assert.equal(attempts, 2);
  const down = await identity.benefitCheck(
    { type: 'nid', id: '1234567890', dob: '1990-01-15' },
    async () => { throw new Error('down'); });
  assert.equal(down.verdict, 'unverifiable'); assert.equal(down.benefit, null);
  await assert.rejects(
    () => identity.benefitCheck({ type: 'brn', id: '123', dob: '1990-01-15' }, mk(200, {})),
    (err) => err.code === 'bad_request');
});

test('Bangla/mixed digits normalize to English before every upstream NID/BRN payload', async () => {
  // /api/nid/validate — separators preserved exactly as before.
  const nidStartRes = await identity.nidStart();
  await identity.nidValidate({
    session_id: nidStartRes.session_id, nid: '১2৩৪ ৫৬৭৮-৯০',
    day: 15, month: 1, year: 1990, captcha: 'AB12',
  });
  assert.equal(new URLSearchParams(nidValidateBody).get('nid'), '1234 5678-90');

  // /api/brn/validate — separators preserved exactly as before.
  const brnStartRes = await identity.brnStart();
  await identity.brnValidate({
    session_id: brnStartRes.session_id, brn: '২000 ১২৩৪৫৬৭৮৯০১২৩',
    day: 15, month: 1, year: 1990, captcha: '55',
  });
  assert.equal(brnValidateBody.get('UBRN'), '2000 1234567890123');

  // /api/nid/mobile — existing separator stripping still applies.
  let mobileForm = null;
  await identity.mobileNidCheck(
    { nid: '১২৩৪-৫৬৭৮ ৯০', dob: '1990-01-15', mobile: '01712345678' },
    async (url, init) => {
      if (String(url).endsWith('/TinApplication/VerifyMobileAgainstNid')) {
        mobileForm = new URLSearchParams(init.body);
      }
      return new Response(JSON.stringify({ success: true, name: 'SYNTHETIC PERSON' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } });
    });
  assert.equal(mobileForm.get('NID'), '1234567890');

  // /api/nid/benefit — NID and BRN, incl. the verification_number alias.
  const benefitBodies = [];
  const benefitFetch = async (url, init) => {
    benefitBodies.push(JSON.parse(init.body));
    return new Response(JSON.stringify({
      beneficiary_id: null, application_id: null, current_program: null,
      errors: [{ code: 'application_missing' }],
    }), { status: 422, headers: { 'Content-Type': 'application/json' } });
  };
  await identity.benefitCheck(
    { type: 'nid', id: '১২৩৪-৫৬৭৮ ৯০', dob: '1990-01-15' }, benefitFetch);
  await identity.benefitCheck(
    { type: 'brn', verification_number: '২000-১২৩৪৫৬৭৮৯০১২৩', dob: '1990-01-15' }, benefitFetch);
  assert.equal(benefitBodies[0].verification_number, '1234567890');
  assert.equal(benefitBodies[0].verification_type, 1);
  assert.equal(benefitBodies[1].verification_number, '20001234567890123');
  assert.equal(benefitBodies[1].verification_type, 2);

  // Invalid Bangla-digit input is still rejected, never sent upstream.
  let upstreamHits = 0;
  const countingFetch = async () => { upstreamHits += 1; throw new Error('must not be called'); };
  await assert.rejects(
    () => identity.mobileNidCheck(
      { nid: '১২৩', dob: '1990-01-15', mobile: '01712345678' }, countingFetch),
    (err) => err.code === 'bad_request' && err.status === 400);
  await assert.rejects(
    () => identity.benefitCheck(
      { type: 'brn', id: '১২৩৪৫৬৭৮৯০১২৩৪৫৬', dob: '1990-01-15' }, countingFetch),
    (err) => err.code === 'bad_request' && err.status === 400);
  await assert.rejects(
    () => identity.benefitCheck(
      { type: 'nid', id: '১২৩৪৫৬৭৮৯X', dob: '1990-01-15' }, countingFetch),
    (err) => err.code === 'bad_request' && err.status === 400);
  assert.equal(upstreamHits, 0);
});

test('12-digit NID passes unchanged on captcha, mobile and benefit; BRN stays 17 only', async () => {
  const nid12 = '123456789012';
  // NID captcha: Bangla 12 digits normalize, separators preserved.
  const nidStartRes = await identity.nidStart();
  await identity.nidValidate({
    session_id: nidStartRes.session_id, nid: '১২৩৪ ৫৬৭৮-৯০১২',
    day: 15, month: 1, year: 1990, captcha: 'AB12',
  });
  assert.equal(new URLSearchParams(nidValidateBody).get('nid'), '1234 5678-9012');
  // Invalid NID lengths rejected before upstream/session use.
  await assert.rejects(
    () => identity.nidValidate({
      session_id: nidStartRes.session_id, nid: '12345678901',
      day: 15, month: 1, year: 1990, captcha: 'AB12',
    }),
    (err) => err.code === 'bad_request' && /10, 12, 13 or 17/.test(err.message));
  // BRN 12 digits rejected.
  const brnStartRes = await identity.brnStart();
  await assert.rejects(
    () => identity.brnValidate({
      session_id: brnStartRes.session_id, brn: nid12,
      day: 15, month: 1, year: 1990, captcha: '55',
    }),
    (err) => err.code === 'bad_request' && /17 digits/.test(err.message));
  // Mobile: Bangla 12 digits reach Income Tax unchanged (English form).
  let mobileForm = null;
  await identity.mobileNidCheck(
    { nid: '১২৩৪৫৬৭৮৯০১২', dob: '1990-01-15', mobile: '01712345678' },
    async (url, init) => {
      if (String(url).endsWith('/TinApplication/VerifyMobileAgainstNid')) {
        mobileForm = new URLSearchParams(init.body);
      }
      return new Response(JSON.stringify({ success: true, name: 'SYNTHETIC PERSON' }),
        { status: 200, headers: { 'Content-Type': 'application/json' } });
    });
  assert.equal(mobileForm.get('NID'), nid12);
  // Benefit: 12-digit NID unchanged; 12-digit BRN rejected, no upstream.
  const benefitBodies = [];
  await identity.benefitCheck(
    { type: 'nid', id: '১২৩৪৫৬৭৮৯০১২', dob: '1990-01-15' },
    async (url, init) => {
      benefitBodies.push(JSON.parse(init.body));
      return new Response(JSON.stringify({
        beneficiary_id: null, application_id: null, current_program: null,
        errors: [{ code: 'application_missing' }],
      }), { status: 422, headers: { 'Content-Type': 'application/json' } });
    });
  assert.equal(benefitBodies[0].verification_number, nid12);
  assert.equal(benefitBodies[0].verification_type, 1);
  let upstreamHits = 0;
  await assert.rejects(
    () => identity.benefitCheck(
      { type: 'brn', id: nid12, dob: '1990-01-15' },
      async () => { upstreamHits += 1; throw new Error('must not be called'); }),
    (err) => err.code === 'bad_request' && err.status === 400);
  assert.equal(upstreamHits, 0);
});

after(() => { globalThis.fetch = realFetch; });

test('mobile check Income Tax maintenance and unparseable errors are clear', async () => {
  const maintenance = async () => new Response(
    '<html><title>Under Maintenance - NBR TIN Registration</title></html>', { status: 200 });
  await assert.rejects(
    () => identity.mobileNidCheck({ nid: '1234567890', dob: '1990-01-15', mobile: '01712345678' }, maintenance),
    (err) => err.code === 'upstream_error' && err.status === 502
      && /Income Tax site is under maintenance/.test(err.message),
  );
  const unparseable = async () => new Response('<html>unexpected</html>', { status: 200 });
  await assert.rejects(
    () => identity.mobileNidCheck({ nid: '1234567890', dob: '1990-01-15', mobile: '01712345678' }, unparseable),
    (err) => err.code === 'upstream_error' && err.status === 502
      && /unparseable response/.test(err.message),
  );
});
