// BDRIS e-Verify BRN verification tests (offline, mocked upstream
// + mocked OCR). The legacy BRN captcha flow stays in identity tests.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'geminiweb-bdris-'));
process.env.GEMINIWEB_DATA_DIR = tmpDir;
process.env.APP_PASSWORD = 'test-app-password';
process.env.GEMINIWEB_BINARY_PATH = path.join(tmpDir, 'stub.mjs');
process.env.GEMINIWEB_BACKEND_PORT = '18086';

const {
  bdrisSearch, bdrisSearchGuess, bdrisSearchStart, bdrisSearchSubmit,
  bdrisVerify, buildBdrisRecord, buildBdrisSearchRecord,
  extractBdrisCaptchaPng, extractBdrisCsrf, extractPdfImagePng,
  normalizeBdrisInput, normalizeBdrisSearchInput, normalizeBrnMethod,
  solveAltcha,
} = await import('../src/bdris.mjs');

const BRN = '20061234567890123';
const INPUT = {
  brn: BRN,
  dob: '2006-11-01',
  name_en: 'Md. Sample Hasan',
  mobile: '01712345678',
};

// Minimal image-only PDF like the BDRIS report: one FlateDecode
// image XObject, no text layer.
function makePdf({ width = 4, height = 3, channels = 3 } = {}) {
  const pixels = Buffer.alloc(width * height * channels, 200);
  const stream = zlib.deflateSync(pixels);
  const colorSpace = channels === 1 ? '/DeviceGray' : '/DeviceRGB';
  const dict = `<< /Type /XObject /Subtype /Image /Width ${width} `
    + `/Height ${height} /ColorSpace ${colorSpace} `
    + `/BitsPerComponent 8 /Filter /FlateDecode /Length ${stream.length} >>`;
  return Buffer.concat([
    Buffer.from(`%PDF-1.4\n1 0 obj\n${dict}\nstream\n`, 'latin1'),
    stream,
    Buffer.from('\nendstream\nendobj\n%%EOF\n', 'latin1'),
  ]);
}

function altchaChallenge(number = 4242, algorithm = 'SHA-256') {
  const salt = 'testsalt123';
  const hashName = algorithm.toLowerCase().replace('-', '');
  return {
    algorithm,
    challenge: crypto.createHash(hashName).update(salt + number).digest('hex'),
    salt,
    signature: 'test-signature',
    maxnumber: 1000000,
  };
}

const OCR_FIELDS = {
  registrationDate: '2010-01-07',
  registrationOffice: 'CHAPRA UNION PARISHAD',
  issuanceDate: null,
  gender: 'Male',
  nameBn: 'মোঃ নমুনা হাসান',
  nameEn: 'MD SAMPLE HASAN',
  motherNameBn: 'মোছাঃ নমুনা খাতুন',
  motherNameEn: 'MST SAMPLE KHATUN',
  fatherNameBn: 'মোঃ নমুনা হোসেন',
  fatherNameEn: 'MD SAMPLE HOSSAIN',
  motherNationalityBn: null,
  motherNationalityEn: null,
  fatherNationalityBn: null,
  fatherNationalityEn: null,
  birthRegistrationNumber: BRN,
  dateOfBirth: '2006-11-01',
};

// Mock BDRIS upstream recording every call.
function mockUpstream({ verifyStatus = 200, verifyBody = null } = {}) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    calls.push({ url: u, init });
    if (u === 'https://everify.bdris.gov.bd/') {
      const headers = new Headers({ 'Content-Type': 'text/html' });
      headers.append('set-cookie', 'TS01mock=edge-session; Path=/');
      return new Response('<html></html>', { status: 200, headers });
    }
    if (u.endsWith('/altcha/v1/challenge')) {
      return Response.json(altchaChallenge());
    }
    if (u.endsWith('/birth-death-verification-service/api/verification')) {
      if (verifyBody !== null) {
        return new Response(
          typeof verifyBody === 'string' ? verifyBody : JSON.stringify(verifyBody),
          {
            status: verifyStatus,
            headers: new Headers({ 'Content-Type': 'application/json' }),
          },
        );
      }
      return new Response(makePdf(), {
        status: 200,
        headers: new Headers({ 'Content-Type': 'application/pdf' }),
      });
    }
    throw new Error(`unexpected upstream URL in test: ${u}`);
  };
  return { calls, fetchImpl };
}

test('normalizeBdrisInput: bookmarklet shape, dots dropped, Bangla digits', () => {
  const input = normalizeBdrisInput({
    brn: '২০০৬১২৩৪৫৬৭৮৯০১২৩',
    dob: '01-11-2006',
    name_en: 'Md.  Sample   Hasan',
    mobile: '+8801712345678',
  });
  assert.equal(input.brn, BRN);
  assert.equal(input.date, '2006-11-01');
  assert.equal(input.nameEn, 'MD SAMPLE HASAN');
  assert.equal(input.mobileNo, '01712345678');
  assert.equal(input.recordType, 'BIRTH');
  assert.equal(input.ocr, true);
});

test('normalizeBdrisInput: exact validation errors, no value echo', () => {
  for (const [body, pattern] of [
    [{ ...INPUT, brn: '123' }, /17 digits/],
    [{ ...INPUT, dob: '2006-02-30' }, /real date/],
    [{ ...INPUT, dob: '2999-01-01' }, /future/],
    [{ ...INPUT, name_en: 'নমুনা হাসান' }, /English letters/],
    [{ ...INPUT, name_en: '' }, /English letters/],
    [{ ...INPUT, mobile: '01236365714' }, /mobile must be/],
    [{ ...INPUT, recordType: 'OTHER' }, /BIRTH or DEATH/],
    [{ ...INPUT, accountType: 'MISSION' }, /email is required/],
  ]) {
    assert.throws(
      () => normalizeBdrisInput(body),
      (err) => err.status === 400 && err.code === 'bad_request'
        && pattern.test(err.message)
        && !err.message.includes(BRN)
        && !err.message.includes('01712345678'),
    );
  }
});

test('solveAltcha: SHA-256 and SHA-512 payloads', async () => {
  for (const algorithm of ['SHA-256', 'SHA-512']) {
    const payload = JSON.parse(
      Buffer.from(await solveAltcha(altchaChallenge(777, algorithm)), 'base64')
        .toString(),
    );
    assert.equal(payload.number, 777);
    assert.equal(payload.algorithm, algorithm);
    assert.equal(payload.signature, 'test-signature');
  }
  await assert.rejects(
    () => solveAltcha({ algorithm: 'MD5', challenge: 'ab', salt: 's', signature: 'x' }),
    (err) => err.status === 502 && err.stage === 'altcha_challenge',
  );
});

test('extractPdfImagePng: RGB and grayscale image-only PDFs', () => {
  for (const channels of [3, 1]) {
    const png = extractPdfImagePng(makePdf({ width: 5, height: 2, channels }));
    assert.ok(png);
    assert.equal(png.subarray(1, 4).toString(), 'PNG');
    assert.equal(png.readUInt32BE(16), 5);
    assert.equal(png.readUInt32BE(20), 2);
    assert.equal(png[25], channels === 1 ? 0 : 2);
  }
  assert.equal(extractPdfImagePng(Buffer.from('not a pdf')), null);
  assert.equal(extractPdfImagePng(Buffer.from('%PDF-1.4 no image')), null);
});

test('bdrisVerify: full flow returns record + legacy data shape', async () => {
  const { calls, fetchImpl } = mockUpstream();
  let ocrPng = null;
  const { status, payload } = await bdrisVerify(INPUT, {
    fetchImpl,
    ocrImpl: async (png) => { ocrPng = png; return OCR_FIELDS; },
  });
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(payload.verified, true);
  assert.equal(payload.ocr, 'ok');
  assert.equal(payload.record.nameBn, 'মোঃ নমুনা হাসান');
  assert.equal(payload.record.motherNameEn, 'MST SAMPLE KHATUN');
  assert.equal(payload.record.registrationDate, '2010-01-07');
  assert.equal(payload.record.issuanceDate, null);
  assert.equal(payload.record.motherNationalityBn, null);
  assert.equal(payload.result.status, 'SUCCESS');
  assert.equal(payload.result.data.name_bangla, 'মোঃ নমুনা হাসান');
  assert.equal(payload.result.data.name_english, 'Md Sample Hasan');
  assert.equal(payload.result.data.father_bangla, 'মোঃ নমুনা হোসেন');
  assert.equal(payload.result.data.dob, '01/11/2006');
  assert.equal(payload.result.data.dor, '07/01/2010');
  assert.equal(payload.result.data.sex, 'Male');
  assert.equal(payload.result.data.address1, 'Chapra Union Parishad');
  assert.equal(payload.pdf_base64, undefined);
  assert.ok(ocrPng && ocrPng.subarray(1, 4).toString() === 'PNG');

  // Upstream contract: session cookie carried, ALTCHA solved,
  // exact verification body.
  assert.equal(calls.length, 3);
  assert.match(calls[1].init.headers.Cookie, /TS01mock=edge-session/);
  const sent = JSON.parse(calls[2].init.body);
  assert.equal(sent.recordType, 'BIRTH');
  assert.equal(sent.accountNo, BRN);
  assert.equal(sent.date, '2006-11-01');
  assert.equal(sent.nameEn, 'MD SAMPLE HASAN');
  assert.equal(sent.mobileNo, '01712345678');
  assert.equal(sent.accountType, 'BANGLADESH');
  const altcha = JSON.parse(Buffer.from(sent.altcha, 'base64').toString());
  assert.equal(altcha.number, 4242);
});

test('bdrisVerify: include_pdf / include_image only on request', async () => {
  const { fetchImpl } = mockUpstream();
  const { payload } = await bdrisVerify(
    { ...INPUT, include_pdf: true, include_image: true },
    { fetchImpl, ocrImpl: async () => OCR_FIELDS },
  );
  assert.equal(
    Buffer.from(payload.pdf_base64, 'base64').subarray(0, 4).toString(),
    '%PDF',
  );
  assert.equal(
    Buffer.from(payload.image_base64, 'base64').subarray(1, 4).toString(),
    'PNG',
  );
});

test('bdrisVerify: OCR failure is verified but never SUCCESS', async () => {
  const { fetchImpl } = mockUpstream();
  const { payload } = await bdrisVerify(INPUT, {
    fetchImpl,
    ocrImpl: async () => { throw new Error('backend down'); },
  });
  assert.equal(payload.verified, true);
  assert.match(payload.ocr, /^failed: backend down/);
  assert.equal(payload.result.status, 'OCR_FAILED');
  assert.equal(payload.record.nameBn, null);
  assert.equal(payload.record.nameEn, 'MD SAMPLE HASAN');
});

test('bdrisVerify: upstream rejection is exact, identifiers stripped', async () => {
  const { fetchImpl } = mockUpstream({
    verifyStatus: 400,
    verifyBody: {
      message: `No record found for ${BRN}`,
      fieldErrors: { field: 'accountNo', message: 'Record not found' },
    },
  });
  await assert.rejects(
    () => bdrisVerify(INPUT, { fetchImpl, ocrImpl: async () => OCR_FIELDS }),
    (err) => err.status === 400
      && err.code === 'bdris_rejected'
      && err.stage === 'verification'
      && err.fieldErrors.field === 'accountNo'
      && !err.message.includes(BRN),
  );
});

test('bdrisVerify: edge block (403) is unreachable, not a rejection', async () => {
  const { fetchImpl } = mockUpstream({
    verifyStatus: 403,
    verifyBody: '<html>blocked</html>',
  });
  await assert.rejects(
    () => bdrisVerify(INPUT, { fetchImpl, ocrImpl: async () => OCR_FIELDS }),
    (err) => err.status === 502 && err.code === 'brn_unreachable'
      && err.stage === 'verification',
  );
});

test('bdrisVerify: network reset names the failing stage', async () => {
  const fetchImpl = async (url) => {
    if (String(url).endsWith('/altcha/v1/challenge')) {
      throw new Error('fetch failed');
    }
    return new Response('<html></html>', { status: 200 });
  };
  await assert.rejects(
    () => bdrisVerify(INPUT, { fetchImpl }),
    (err) => err.status === 502 && err.code === 'brn_unreachable'
      && err.stage === 'altcha_challenge'
      && /altcha_challenge/.test(err.message),
  );
});

test('buildBdrisRecord: printed English name wins over input echo', () => {
  const input = normalizeBdrisInput({ ...INPUT, name_en: 'Sample Hasan' });
  const { record, data } = buildBdrisRecord(input, OCR_FIELDS);
  assert.equal(record.nameEn, 'MD SAMPLE HASAN');
  assert.equal(data.name_english, 'Md Sample Hasan');
  assert.equal(record.birthRegistrationNumber, BRN);
});

// --- Search method (search-by-ubrn-and-dob) -------------------------------
const SEARCH_ROW = {
  personNameBn: 'মোঃ নমুনা হাসান',
  personNameEn: 'MD SAMPLE HASAN ',
  motherNameBn: 'মোছাঃ নমুনা খাতুন ',
  motherNameEn: 'MST SAMPLE KHATUN ',
  fatherNameBn: 'মোঃ নমুনা হোসেন',
  fatherNameEn: 'MD SAMPLE HOSSAIN ',
  birthPlaceLocationId: 1,
  permAddrLocationId: 1,
  prsntAddrLocationId: 1,
  officeAddressBn: 'চাপড়া, কুমারখালী, কুষ্টিয়া',
  officeAddressEn: 'CHAPRA, KUMARKHALI, KUSHTIA',
  phone: '',
  email: '',
  registrationOfficeNameBn: 'চাপড়া ইউনিয়ন পরিষদ',
  registrationOfficeNameEn: 'CHAPRA UNION PARISHAD',
};

function mockSearchUpstream({ rows = [SEARCH_ROW], wrongCaptchaFirst = false } = {}) {
  const calls = [];
  let searches = 0;
  const captchaPng = Buffer.from([0x89, 0x50, 0x4e, 0x47]);
  const page = '<html><head>'
    + '<meta name="_csrf" content="test-csrf-token">'
    + '<meta name="_csrf_headerName" content="X-CSRF-TOKEN">'
    + `</head><body><img id="captcha" src="data:image/png;base64,${captchaPng.toString('base64')}"></body></html>`;
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    calls.push({ url: u, init });
    if (u === 'https://bdris.gov.bd/') {
      const headers = new Headers({ 'Content-Type': 'text/html' });
      headers.append('set-cookie', 'JSESSIONID=mock; Path=/');
      return new Response('<html>home</html>', { status: 200, headers });
    }
    if (u === 'https://bdris.gov.bd/br/correction') {
      return new Response(page, {
        status: 200, headers: new Headers({ 'Content-Type': 'text/html' }),
      });
    }
    if (u === 'https://bdris.gov.bd/api/br/search-by-ubrn-and-dob') {
      searches++;
      if (wrongCaptchaFirst && searches === 1) {
        return Response.json(
          { code: 'EXCEPTION', message: 'ভুল ক্যাপচা দেওয়া হয়েছে', success: false },
          { status: 400 },
        );
      }
      return Response.json(rows);
    }
    throw new Error(`unexpected upstream URL in test: ${u}`);
  };
  return { calls, fetchImpl };
}

test('normalizeBrnMethod: everify default, search aliases, captcha, bad', () => {
  assert.equal(normalizeBrnMethod({}), 'everify');
  assert.equal(normalizeBrnMethod({ method: 'e-verify' }), 'everify');
  assert.equal(normalizeBrnMethod({ method: 'search' }), 'search');
  assert.equal(normalizeBrnMethod({ method: 'search-by-ubrn-and-dob' }), 'search');
  assert.equal(normalizeBrnMethod({ method: 'captcha' }), 'captcha');
  assert.throws(() => normalizeBrnMethod({ method: 'nope' }), /method must be/);
});

test('normalizeBdrisSearchInput: BRN+DOB only, office type derived', () => {
  const input = normalizeBdrisSearchInput({ brn: BRN, dob: '01-11-2006' });
  assert.equal(input.date, '2006-11-01');
  assert.equal(input.officeAddressType, 'BANGLADESH');
  assert.equal(
    normalizeBdrisSearchInput({ ubrn: '20060001234567890', dob: '2006-11-01' })
      .officeAddressType,
    'MISSION',
  );
  assert.throws(
    () => normalizeBdrisSearchInput({ brn: '123', dob: '2006-11-01' }),
    /17 digits/,
  );
});

test('extractBdrisCsrf/CaptchaPng: correction page shapes', () => {
  const html = '<meta content="tok123" name="_csrf">'
    + '<meta name="_csrf_headerName" content="X-CSRF-TOKEN">'
    + '<img src="data:image/png;base64,iVBORw==" id="captcha">';
  assert.deepEqual(extractBdrisCsrf(html),
    { token: 'tok123', header: 'X-CSRF-TOKEN' });
  assert.equal(extractBdrisCaptchaPng(html)[1], 0x50);
});

test('bdrisSearch: direct JSON record, legacy data shape, exact form', async () => {
  const { calls, fetchImpl } = mockSearchUpstream();
  const { status, payload } = await bdrisSearch(
    { brn: BRN, dob: '01-11-2006' },
    { fetchImpl, captchaOcrImpl: async () => 'p5naf' },
  );
  assert.equal(status, 200);
  assert.equal(payload.method, 'search');
  assert.equal(payload.verified, true);
  assert.equal(payload.result.status, 'SUCCESS');
  assert.equal(payload.record.nameBn, 'মোঃ নমুনা হাসান');
  assert.equal(payload.record.nameEn, 'MD SAMPLE HASAN');
  assert.equal(payload.record.phone, null);
  assert.equal(payload.result.data.name_english, 'Md Sample Hasan');
  assert.equal(payload.result.data.dob, '01/11/2006');
  const post = calls.find((c) => c.url.endsWith('/search-by-ubrn-and-dob'));
  const form = new URLSearchParams(post.init.body);
  assert.equal(form.get('ubrn'), BRN);
  assert.equal(form.get('personBirthDate'), '01/11/2006');
  assert.equal(form.get('captchaAns'), 'p5naf');
  assert.equal(form.get('officeAddressType'), 'BANGLADESH');
  assert.equal(post.init.headers['X-CSRF-TOKEN'], 'test-csrf-token');
  assert.equal(post.init.headers.client, 'bris');
});

test('bdrisSearch: wrong captcha reloads fresh page and retries', async () => {
  const { calls, fetchImpl } = mockSearchUpstream({ wrongCaptchaFirst: true });
  const { payload } = await bdrisSearch(
    { brn: BRN, dob: '2006-11-01' },
    { fetchImpl, captchaOcrImpl: async () => 'abc12' },
  );
  assert.equal(payload.result.status, 'SUCCESS');
  assert.equal(payload.attempts, 2);
  assert.equal(
    calls.filter((c) => c.url.endsWith('/br/correction')).length, 2);
});

test('bdrisSearch: empty list is No Record Found, not an error', async () => {
  const { fetchImpl } = mockSearchUpstream({ rows: [] });
  const { payload } = await bdrisSearch(
    { brn: BRN, dob: '2006-11-01' },
    { fetchImpl, captchaOcrImpl: async () => 'abc12' },
  );
  assert.equal(payload.verified, false);
  assert.equal(payload.record, null);
  assert.equal(payload.result.error, 'No Record Found');
});

test('bdrisVerify method search: no name/mobile needed; captcha named', async () => {
  const { fetchImpl } = mockSearchUpstream();
  const { payload } = await bdrisVerify(
    { method: 'search', brn: BRN, dob: '2006-11-01' },
    { fetchImpl, captchaOcrImpl: async () => 'abc12' },
  );
  assert.equal(payload.method, 'search');
  assert.equal(payload.result.status, 'SUCCESS');
  await assert.rejects(
    () => bdrisVerify({ method: 'captcha', brn: BRN, dob: '2006-11-01' }),
    /\/api\/brn\/start/,
  );
});

test('buildBdrisSearchRecord: trimmed exact spellings, blank null', () => {
  const input = normalizeBdrisSearchInput({ brn: BRN, dob: '2006-11-01' });
  const { record, data } = buildBdrisSearchRecord(input, SEARCH_ROW);
  assert.equal(record.motherNameEn, 'MST SAMPLE KHATUN');
  assert.equal(record.email, null);
  assert.equal(data.mother_bangla, 'মোছাঃ নমুনা খাতুন');
});

test('bdrisSearch session: start shows captcha, guess prefills, submit records', async () => {
  const { calls, fetchImpl } = mockSearchUpstream();
  const start = await bdrisSearchStart({ fetchImpl });
  assert.equal(start.status, 200);
  assert.ok(start.payload.session_id);
  assert.match(start.payload.captcha_image, /^data:image\/png;base64,/);
  // Session blob is encrypted: no CSRF token or cookie in plain form.
  assert.equal(start.payload.session_id.includes('test-csrf-token'), false);
  assert.equal(start.payload.session_id.includes('JSESSIONID'), false);

  const guess = await bdrisSearchGuess(
    { session_id: start.payload.session_id },
    { captchaOcrImpl: async () => 'p5 naf!' },
  );
  assert.equal(guess.payload.captcha_guess, 'p5naf');
  assert.equal(guess.payload.ocr_ok, true);
  // One OCR attempt per session, like the legacy captcha flow.
  const again = await bdrisSearchGuess(
    { session_id: start.payload.session_id },
    { captchaOcrImpl: async () => 'zzzzz' },
  );
  assert.equal(again.payload.captcha_guess, '');
  assert.equal(again.payload.ocr_error, 'already_guessed');

  // Hand-corrected captcha (not the OCR text) is what gets submitted,
  // with the session cookie + CSRF held server-side in the blob.
  const submit = await bdrisSearchSubmit(
    {
      session_id: start.payload.session_id,
      brn: BRN, dob: '01-11-2006', captcha: 'hand1',
    },
    { fetchImpl },
  );
  assert.equal(submit.payload.result.status, 'SUCCESS');
  assert.equal(submit.payload.record.nameBn, 'মোঃ নমুনা হাসান');
  const post = calls.find((c) => c.url.endsWith('/search-by-ubrn-and-dob'));
  assert.equal(new URLSearchParams(post.init.body).get('captchaAns'), 'hand1');
  assert.equal(post.init.headers['X-CSRF-TOKEN'], 'test-csrf-token');
  assert.match(post.init.headers.Cookie, /JSESSIONID=mock/);
});

test('bdrisSearchSubmit: wrong captcha returns fresh visible session', async () => {
  const { calls, fetchImpl } = mockSearchUpstream({ wrongCaptchaFirst: true });
  const start = await bdrisSearchStart({ fetchImpl });
  const err = await bdrisSearchSubmit(
    {
      session_id: start.payload.session_id,
      brn: BRN, dob: '2006-11-01', captcha: 'wrong',
    },
    { fetchImpl },
  ).then(() => null, (e) => e);
  assert.equal(err.status, 400);
  assert.equal(err.code, 'captcha_wrong');
  assert.ok(err.session_id);
  assert.notEqual(err.session_id, start.payload.session_id);
  assert.match(err.captcha_image, /^data:image\/png;base64,/);
  // Fresh session is guessable + submittable without starting over.
  const guess = await bdrisSearchGuess(
    { session_id: err.session_id },
    { captchaOcrImpl: async () => 'abc12' },
  );
  assert.equal(guess.payload.captcha_guess, 'abc12');
  const submit = await bdrisSearchSubmit(
    { session_id: err.session_id, brn: BRN, dob: '2006-11-01', captcha: 'abc12' },
    { fetchImpl },
  );
  assert.equal(submit.payload.result.status, 'SUCCESS');
  assert.equal(
    calls.filter((c) => c.url.endsWith('/br/correction')).length, 2);
});

test('bdrisSearchGuess/Submit: bad session and missing captcha rejected', async () => {
  await assert.rejects(
    () => bdrisSearchGuess({ session_id: 'nope' }), /session expired/);
  await assert.rejects(
    () => bdrisSearchSubmit(
      { session_id: 'nope', brn: BRN, dob: '2006-11-01', captcha: 'abc12' }),
    /session expired/,
  );
  const { fetchImpl } = mockSearchUpstream();
  const start = await bdrisSearchStart({ fetchImpl });
  await assert.rejects(
    () => bdrisSearchSubmit(
      { session_id: start.payload.session_id, brn: BRN, dob: '2006-11-01' },
      { fetchImpl },
    ),
    /captcha answer is required/,
  );
});
