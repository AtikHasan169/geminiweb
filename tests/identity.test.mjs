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
const GIF_BYTES = Buffer.concat([Buffer.from('GIF89a', 'ascii'), Buffer.alloc(3594)]);
let mockCaptchaBytes = GIF_BYTES;
const seenRequests = [];

// --- Mock upstream fetch (NID + BDRIS) ------------------------------------
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init = {}) => {
  const u = String(url);
  seenRequests.push({ url: u, headers: { ...(init.headers || {}) } });
  const headers = new Headers({ 'Content-Type': 'text/html' });
  const ok = (body, extraHeaders = {}) => {
    const h = new Headers({ 'Content-Type': 'text/html', ...extraHeaders });
    return new Response(body, { status: 200, headers: h });
  };
  if (u.includes('/nid-pub/claim-account/validate')) {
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
    // Real BDRIS result shape: two positional tables (labels are Bangla),
    // table 0 = header (row 2: reg date / office / issuance date, row 4:
    // dob / brn / sex), table 1 = names (row 0: person, row 1: place of
    // birth, row 2: mother, row 3: mother nationality, row 4: father,
    // row 5: father nationality; cell [1] = Bangla, cell [3] = English).
    return ok('<table class="table table-hover">'
      + '<tr><td>Birth Registration Record Verification</td></tr>'
      + '<tr><td>Registration Date</td><td>Registration Office</td><td>Issuance Date</td></tr>'
      + '<tr><td>25 November 2026</td><td>CHAPRA UNION PARISHAD</td><td>25 November 2026</td></tr>'
      + '<tr><td>Date of Birth</td><td>Birth Registration Number</td><td>Sex</td></tr>'
      + '<tr><td>15 January 1990</td><td>20001234567890123</td><td>FEMALE</td></tr></table>'
      + '<table class="table table-hover">'
      + '<tr><td>নিবন্ধিত ব্যক্তির নাম</td><td>আতিক হাসান</td><td>Registered Person Name</td><td>ATIK HASAN</td><td></td></tr>'
      + '<tr><td>জন্মস্থান</td><td>কুষ্টিয়া</td><td>Place of Birth</td><td>KUSHTIA</td></tr>'
      + '<tr><td>মাতার নাম</td><td>মোছাঃ ফাতেমা বেগম</td><td>Mother\'s Name</td><td>MST FATEMA BEGUM</td></tr>'
      + '<tr><td>মাতার জাতীয়তা</td><td>বাংলাদেশী</td><td>Mother\'s Nationality</td><td>Bangladeshi</td></tr>'
      + '<tr><td>পিতার নাম</td><td>মোঃ আব্দুল করিম</td><td>Father\'s Name</td><td>MD ABDUL KARIM</td></tr>'
      + '<tr><td>পিতার জাতীয়তা</td><td>বাংলাদেশী</td><td>Father\'s Nationality</td><td>Bangladeshi</td></tr></table>'
      + '<em>CHAPRA, KUMARKHALI, KUSHTIA.</em>');
  }
  if (u.includes('/captcha.gif')) {
    return new Response(mockCaptchaBytes, { status: 200, headers: new Headers({ 'Content-Type': 'image/gif' }) });
  }
  if (u === 'https://everify.bdris.gov.bd/') {
    const h = new Headers({ 'Content-Type': 'text/html' });
    h.append('set-cookie', 'TS018a6c6e=mock-ts-1; Path=/');
    return new Response('<html><body><form>'
      + '<input type="hidden" name="__RequestVerificationToken" value="TOKEN-XYZ">'
      + '<input type="hidden" name="CaptchaDeText" value="DE-123">'
      + '<img id="CaptchaImage" src="/captcha.gif">'
      + '</form></body></html>', { status: 200, headers: h });
  }
  throw new Error(`unexpected upstream URL in test: ${u}`);
};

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
  assert.deepEqual(fields[1], { tag: 'select', name: 'b', id: 'b', type: 'select', value: '2' });
  assert.deepEqual(fields[2], { tag: 'textarea', name: 'c', id: 'c', type: 'textarea', value: 'notes' });
});

const REAL_BRN_HTML = '<table class="table table-hover">'
  + '<tr><td>Birth Registration Record Verification</td></tr>'
  + '<tr><td>Registration Date</td><td>Registration Office</td><td>Issuance Date</td></tr>'
  + '<tr><td>25 November 2026</td><td>CHAPRA UNION PARISHAD</td><td>25 November 2026</td></tr>'
  + '<tr><td>Date of Birth</td><td>Birth Registration Number</td><td>Sex</td></tr>'
  + '<tr><td>15 January 1990</td><td>20001234567890123</td><td>FEMALE</td></tr></table>'
  + '<table class="table table-hover">'
  + '<tr><td>নিবন্ধিত ব্যক্তির নাম</td><td>আতিক হাসান</td><td>Registered Person Name</td><td>ATIK HASAN</td><td></td></tr>'
  + '<tr><td>জন্মস্থান</td><td>কুষ্টিয়া</td><td>Place of Birth</td><td>KUSHTIA</td></tr>'
  + '<tr><td>মাতার নাম</td><td>মোছাঃ ফাতেমা বেগম</td><td>Mother\'s Name</td><td>MST FATEMA BEGUM</td></tr>'
  + '<tr><td>মাতার জাতীয়তা</td><td>বাংলাদেশী</td><td>Mother\'s Nationality</td><td>Bangladeshi</td></tr>'
  + '<tr><td>পিতার নাম</td><td>মোঃ আব্দুল করিম</td><td>Father\'s Name</td><td>MD ABDUL KARIM</td></tr>'
  + '<tr><td>পিতার জাতীয়তা</td><td>বাংলাদেশী</td><td>Father\'s Nationality</td><td>Bangladeshi</td></tr></table>'
  + '<em>CHAPRA, KUMARKHALI, KUSHTIA.</em>';

test('parseBrnResult parses the real two-table BDRIS shape positionally', () => {
  const ok = identity.parseBrnResult(REAL_BRN_HTML);
  assert.equal(ok.status, 'SUCCESS');
  assert.equal(ok.data.brn, '20001234567890123');
  assert.equal(ok.data.dor, '25/11/2026');
  assert.equal(ok.data.doi, '25/11/2026');
  assert.equal(ok.data.dob, '15/01/1990');
  assert.equal(ok.data.sex, 'Female');
  assert.equal(ok.data.address1, 'Chapra Union Parishad');
  assert.equal(ok.data.address2, 'Chapra, Kumarkhali, Kushtia');
  assert.equal(ok.data.name_bangla, 'আতিক হাসান');
  assert.equal(ok.data.name_english, 'Atik Hasan');
  assert.equal(ok.data.pob_bangla, 'কুষ্টিয়া, বাংলাদেশ');
  assert.equal(ok.data.pob_english, 'Kushtia, Bangladesh');
  assert.equal(ok.data.mother_bangla, 'মোছাঃ ফাতেমা বেগম');
  assert.equal(ok.data.mother_english, 'Mst Fatema Begum');
  assert.equal(ok.data.mother_n_bangla, 'বাংলাদেশী');
  assert.equal(ok.data.mother_n_english, 'Bangladeshi');
  assert.equal(ok.data.father_bangla, 'মোঃ আব্দুল করিম');
  assert.equal(ok.data.father_english, 'Md Abdul Karim');
  assert.equal(ok.data.father_n_bangla, 'বাংলাদেশী');
  assert.equal(ok.data.father_n_english, 'Bangladeshi');
  assert.deepEqual(identity.parseBrnResult('<p>No Record Found</p>'), { status: 'FAILED', error: 'No Record Found' });
});

test('parseBrnResult fails instead of returning SUCCESS with garbage', () => {
  // Live failure (2026-12-02): the old label/value regex matched only the
  // header table and returned SUCCESS with one garbage field
  // { dob: "Birth Registration Number / Sex" } and no names — the panel
  // then marked the BRN correct while the name check silently did nothing.
  const headerOnly = '<table class="table table-hover">'
    + '<tr><td>Birth Registration Record Verification</td></tr>'
    + '<tr><td>Registration Date</td><td>Registration Office</td><td>Issuance Date</td></tr>'
    + '<tr><td>25 November 2026</td><td>CHAPRA UNION PARISHAD</td><td>25 November 2026</td></tr>'
    + '<tr><td>Date of Birth</td><td>Birth Registration Number</td><td>Sex</td></tr>'
    + '<tr><td>15 January 1990</td><td>20001234567890123</td><td>FEMALE</td></tr></table>';
  assert.deepEqual(
    identity.parseBrnResult(headerOnly),
    { status: 'FAILED', error: 'Unexpected result page shape from BDRIS.' },
  );
  // Structurally fine tables but no names: never SUCCESS without names.
  const nameless = REAL_BRN_HTML
    .replace('<td>আতিক হাসান</td>', '<td></td>')
    .replace('<td>মোছাঃ ফাতেমা বেগম</td>', '<td></td>')
    .replace('<td>মোঃ আব্দুল করিম</td>', '<td></td>');
  assert.deepEqual(
    identity.parseBrnResult(nameless),
    { status: 'FAILED', error: 'Unexpected result page shape from BDRIS.' },
  );
  // A short second table (missing the father rows) also fails.
  const shortSecond = REAL_BRN_HTML.slice(0, REAL_BRN_HTML.indexOf('<tr><td>পিতার নাম</td>'))
    + '</table><em>CHAPRA, KUMARKHALI, KUSHTIA.</em>';
  assert.equal(identity.parseBrnResult(shortSecond).status, 'FAILED');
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
    () => identity.nidValidate({ session_id: 'bogus', nid: '1', day: 1, month: 1, year: 1990, captcha: 'x' }),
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

test('BRN validate rejects non-numeric dates', async () => {
  const start = await identity.brnStart();
  await assert.rejects(
    () => identity.brnValidate({ session_id: start.session_id, brn: '1', day: 'x', month: 1, year: 1990, captcha: '1' }),
    (err) => err.code === 'bad_request',
  );
});

test('BRN start sends browser headers and carries homepage cookies to the captcha image', async () => {
  seenRequests.length = 0;
  const start = await identity.brnStart();
  assert.ok(start.session_id);
  const home = seenRequests.find((r) => r.url === 'https://everify.bdris.gov.bd/');
  assert.ok(home, 'homepage was requested');
  assert.match(home.headers['User-Agent'] || '', /Mozilla/);
  const img = seenRequests.find((r) => r.url.includes('/captcha.gif'));
  assert.ok(img, 'captcha image was requested');
  assert.match(img.headers.Cookie || '', /TS018a6c6e=mock-ts-1/);
});

test('BRN start rejects the BDRIS placeholder image instead of returning it', async () => {
  seenRequests.length = 0;
  mockCaptchaBytes = Buffer.alloc(1237);
  try {
    await assert.rejects(
      () => identity.brnStart(),
      (err) => err.code === 'brn_unreachable',
    );
  } finally {
    mockCaptchaBytes = GIF_BYTES;
  }
  // One retry: the placeholder-sized image was fetched twice.
  assert.equal(seenRequests.filter((r) => r.url.includes('/captcha.gif')).length, 2);
});

after(() => { globalThis.fetch = realFetch; });
