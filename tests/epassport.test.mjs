// e-Passport NID checker tests (offline, fake fetch + fake state store).
// All NID / DOB / phone / token values below are fake.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeStateDoc,
  encodeStateDoc,
  epassportNidCheck,
  normalizePhone,
  resolveMongoDbName,
} from '../src/epassport.mjs';

const FAKE_NID = '1234567890';
const FAKE_DOB = '15/01/1990';
const BASE_ENV = {
  MONGODB_URI: 'mongodb://localhost:27017/gemini_gateway',
  EPASSPORT_PHONE: '01700000000',
  EPASSPORT_REFRESH_TOKEN: 'refresh-seed',
};

function jsonResponse(status, obj) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

const COMMON_DATA = {
  '/common-data/genders': [
    { identifier: 'g-female', data: 'Female' },
    { identifier: 'g-male', data: 'Male' },
  ],
  '/common-data/professions': [
    { id: 'p-teacher', name: 'Teacher' },
    { id: 'p-student', name: 'Student' },
  ],
  '/common-data/religions': [
    { id: 'r-other', value: 'Other' },
    { id: 'r-islam', value: 'Islam' },
  ],
  '/common-data/citizenship-types': [
    { id: 'c-birth', data: 'By Birth' },
    { id: 'c-descent', data: 'By Descent' },
  ],
  '/common-data/nationalities': [
    { id: 'n-other', name: 'Other' },
    { id: 'n-bd', name: 'Bangladeshi' },
  ],
  '/common-data/districts': [
    { id: 'd-dhaka', name: 'Dhaka' },
    { id: 'd-kushtia', name: 'Kushtia' },
  ],
  '/common-data/countries/phone-codes/new': [
    { identifier: 'IND91', country: 'India', countryAbbr: 'IND' },
    { identifier: 'BGD880', country: 'Bangladesh', countryAbbr: 'BGD' },
  ],
};

function makeHarness({ doc = null, listContent, checkContent, env = {} } = {}) {
  const calls = [];
  const events = [];
  const savedDocs = [];
  let storedDoc = doc;

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const method = init.method || 'GET';
    let body = null;
    if (typeof init.body === 'string' && init.body) {
      try { body = JSON.parse(init.body); } catch { body = init.body; }
    }
    calls.push({ method, path: u.pathname, search: u.search, headers: init.headers || {}, body });
    events.push(`fetch:${method} ${u.pathname}`);

    if (u.pathname === '/auth/v1/oauth/token') {
      const form = new URLSearchParams(init.body);
      if (form.get('refresh_token') === 'refresh-bad') {
        return jsonResponse(401, { error: 'invalid_grant' });
      }
      return jsonResponse(200, {
        access_token: 'access-new',
        refresh_token: 'refresh-rotated',
        expires_in: 899,
      });
    }
    if (method === 'GET' && u.pathname === '/api/v1/registrations') {
      return jsonResponse(200, {
        content: listContent ?? [
          { location: 'A', registrations: [{ id: 11 }, { id: 12 }] },
          { location: 'B', registrations: [{ id: 13 }] },
        ],
        count: 3,
      });
    }
    if (method === 'DELETE' && /^\/api\/v1\/registrations\/[^/]+$/.test(u.pathname)) {
      return jsonResponse(200, {});
    }
    if (method === 'POST' && u.pathname === '/api/v1/registrations') {
      return jsonResponse(201, { content: { id: 99 } });
    }
    if (method === 'GET' && u.pathname.startsWith('/api/v1/common-data/')) {
      const key = u.pathname.replace('/api/v1', '');
      return jsonResponse(200, { content: COMMON_DATA[key] || [] });
    }
    if (method === 'PUT' && u.pathname === '/api/v1/registrations/99/personal-information') {
      return jsonResponse(200, { content: { id: 99 } });
    }
    if (method === 'GET' && u.pathname === '/api/v1/registrations/99/nid') {
      return jsonResponse(200, {
        content: checkContent ?? {
          checkStatus: 'PASSED',
          fullName: 'Fake Person',
          fatherFullName: 'Fake Father',
          motherFullName: 'Fake Mother',
          dateOfBirth: '1990-01-15',
          placeOfBirth: 'Kushtia',
        },
      });
    }
    return jsonResponse(404, { error: 'unexpected' });
  };

  const options = {
    fetchImpl,
    env: { ...BASE_ENV, ...env },
    loadState: async () => storedDoc,
    saveState: async (nextDoc) => {
      events.push('save');
      savedDocs.push(nextDoc);
      storedDoc = nextDoc;
    },
  };
  return {
    calls,
    events,
    savedDocs,
    options,
    get doc() { return storedDoc; },
    portalCalls() { return calls.filter((c) => c.path.startsWith('/api/v1/')); },
    tokenCalls() { return calls.filter((c) => c.path === '/auth/v1/oauth/token'); },
  };
}

function validAccessDoc() {
  return {
    _id: 'active_session',
    state: {
      refresh_token: 'refresh-stored',
      access_token: 'access-stored',
      access_expires_at: Date.now() / 1000 + 600,
    },
    updated_at: Date.now() / 1000,
  };
}

function expiredAccessDoc(refreshToken = 'refresh-stored') {
  return {
    _id: 'active_session',
    state: {
      refresh_token: refreshToken,
      access_token: 'access-expired',
      access_expires_at: Date.now() / 1000 - 10,
    },
    updated_at: Date.now() / 1000,
  };
}

test('token reuse: valid stored access token skips the refresh exchange', async () => {
  const h = makeHarness({ doc: validAccessDoc() });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(payload.result.status, 'PASSED');
  assert.equal(payload.result.fullName, 'Fake Person');
  assert.equal(payload.result.fatherFullName, 'Fake Father');
  assert.equal(payload.result.motherFullName, 'Fake Mother');
  assert.equal(h.tokenCalls().length, 0);
  assert.equal(h.savedDocs.length, 0);
  assert.equal(h.portalCalls()[0].headers.Authorization, 'Bearer access-stored');
});

test('refresh + rotation persisted to the store before the access token is used', async () => {
  const h = makeHarness({ doc: expiredAccessDoc() });
  const before = Date.now() / 1000;
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(h.tokenCalls().length, 1);
  assert.ok(h.tokenCalls()[0].headers.Authorization.startsWith('Basic '));
  assert.ok(h.tokenCalls()[0].headers['User-Agent'].includes('Mozilla/5.0'));
  assert.equal(h.savedDocs.length, 1);
  const saved = h.savedDocs[0];
  assert.equal(saved._id, 'active_session');
  assert.equal(saved.state.refresh_token, 'refresh-rotated');
  assert.equal(saved.state.access_token, 'access-new');
  assert.ok(saved.state.access_expires_at >= before + 899);
  assert.ok(saved.state.access_expires_at <= Date.now() / 1000 + 899);
  assert.ok(saved.updated_at >= before);
  // Save happens after the exchange and before any portal call.
  const saveAt = h.events.indexOf('save');
  assert.ok(h.events.indexOf('fetch:POST /auth/v1/oauth/token') < saveAt);
  assert.ok(saveAt < h.events.indexOf('fetch:GET /api/v1/registrations'));
  assert.equal(h.portalCalls()[0].headers.Authorization, 'Bearer access-new');
});

test('stored refresh failure retries once with the env seed', async () => {
  const h = makeHarness({ doc: expiredAccessDoc('refresh-bad') });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(h.tokenCalls().length, 2);
  assert.equal(h.doc.state.refresh_token, 'refresh-rotated');
});

test('order: delete-all-first (grouped list) + create + save + check + delete-after', async () => {
  const h = makeHarness({ doc: validAccessDoc() });
  const { status } = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  assert.equal(status, 200);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(seq.slice(0, 5), [
    'GET /api/v1/registrations',
    'DELETE /api/v1/registrations/11',
    'DELETE /api/v1/registrations/12',
    'DELETE /api/v1/registrations/13',
    'POST /api/v1/registrations',
  ]);
  assert.deepEqual(h.portalCalls()[4].body, { registrationType: 'NEW_PASSPORT' });
  const saveAt = seq.indexOf('PUT /api/v1/registrations/99/personal-information');
  const checkAt = seq.indexOf('GET /api/v1/registrations/99/nid');
  assert.ok(saveAt > 4);
  assert.ok(checkAt > saveAt);
  assert.equal(seq[seq.length - 1], 'DELETE /api/v1/registrations/99');
  assert.equal(h.portalCalls()[checkAt].search, `?NID=${FAKE_NID}`);
});

test('dict-shaped draft list is also deleted first', async () => {
  const h = makeHarness({
    doc: validAccessDoc(),
    listContent: { registrations: [{ id: 21 }] },
  });
  const { status } = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  assert.equal(status, 200);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(seq.slice(0, 3), [
    'GET /api/v1/registrations',
    'DELETE /api/v1/registrations/21',
    'POST /api/v1/registrations',
  ]);
});

test('personal-information payload: country match, phone code, normalized phone, defaults', async () => {
  const h = makeHarness({ doc: validAccessDoc() });
  await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  const save = h.portalCalls().find((c) => c.method === 'PUT');
  assert.equal(save.body.applyForMyself, true);
  assert.equal(save.body.fullName, 'Siam Ahmed');
  assert.equal(save.body.givenName, 'Siam');
  assert.equal(save.body.surname, 'Ahmed');
  assert.equal(save.body.dob, '1990-01-15');
  assert.equal(save.body.placeOfBirth, 'Kushtia');
  assert.equal(save.body.gender, 'g-male');
  assert.equal(save.body.genderId, 'g-male');
  assert.deepEqual(save.body.profession, { id: 'p-student' });
  assert.deepEqual(save.body.religion, { id: 'r-islam' });
  assert.deepEqual(save.body.citizenshipType, { id: 'c-birth' });
  assert.deepEqual(save.body.nationality, { id: 'n-bd' });
  assert.deepEqual(save.body.district, { id: 'd-kushtia' });
  assert.deepEqual(save.body.country, { id: 'BGD' });
  assert.equal(save.body.phoneCode, 'BGD880');
  assert.equal(save.body.phoneNumber, '8801700000000');
});

test('day/month/year input and ISO dob input both normalize', async () => {
  const h1 = makeHarness({ doc: validAccessDoc() });
  const r1 = await epassportNidCheck(
    { nid: FAKE_NID, day: 15, month: 1, year: 1990 }, h1.options,
  );
  assert.equal(r1.status, 200);
  assert.equal(h1.portalCalls().find((c) => c.method === 'PUT').body.dob, '1990-01-15');

  const h2 = makeHarness({ doc: validAccessDoc() });
  const r2 = await epassportNidCheck(
    { nid: '1234 5678 90', dob: '1990-01-15' }, h2.options,
  );
  assert.equal(r2.status, 200);
  assert.equal(h2.portalCalls().find((c) => c.method === 'PUT').body.dob, '1990-01-15');
});

test('validation: bad NID and impossible DOB are 400 bad_request with no upstream calls', async () => {
  const h = makeHarness({ doc: validAccessDoc() });
  for (const body of [
    { nid: '12345', dob: FAKE_DOB },
    { nid: '123456789a', dob: FAKE_DOB },
    { nid: FAKE_NID, dob: '30/02/1990' },
    { nid: FAKE_NID, dob: '1990-13-01' },
    { nid: FAKE_NID, dob: 'not-a-date' },
    { nid: FAKE_NID },
    {},
    null,
  ]) {
    const { status, payload } = await epassportNidCheck(body, h.options);
    assert.equal(status, 400, JSON.stringify(body));
    assert.equal(payload.ok, false);
    assert.equal(payload.code, 'bad_request');
  }
  assert.equal(h.calls.length, 0);
});

test('not configured: missing Mongo URI / phone, and no seed with empty store', async () => {
  const h1 = makeHarness({ doc: validAccessDoc() });
  const r1 = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB },
    { ...h1.options, env: { EPASSPORT_PHONE: '01700000000' } },
  );
  assert.equal(r1.status, 500);
  assert.equal(r1.payload.code, 'not_configured');

  const r2 = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB },
    { ...h1.options, env: { MONGODB_URI: 'mongodb://localhost:27017/gemini_gateway' } },
  );
  assert.equal(r2.status, 500);
  assert.equal(r2.payload.code, 'not_configured');

  const h3 = makeHarness({ doc: null, env: { EPASSPORT_REFRESH_TOKEN: '' } });
  const r3 = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h3.options);
  assert.equal(r3.status, 500);
  assert.equal(r3.payload.code, 'not_configured');
  assert.equal(h3.calls.length, 0);
});

test('seed from env is used when the store is empty', async () => {
  const h = makeHarness({ doc: null });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(h.tokenCalls().length, 1);
  assert.equal(h.doc.state.refresh_token, 'refresh-rotated');
});

test('non-PASSED content returns 200 ok:false with the result, draft still deleted', async () => {
  const h = makeHarness({
    doc: validAccessDoc(),
    checkContent: {
      checkStatus: 'FAILED',
      fullName: null,
      fatherFullName: null,
      motherFullName: null,
      dateOfBirth: null,
      placeOfBirth: null,
    },
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, false);
  assert.equal(payload.result.status, 'FAILED');
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.equal(seq[seq.length - 1], 'DELETE /api/v1/registrations/99');
});

test('missing check content is a 502 and the draft is still deleted', async () => {
  const h = makeHarness({ doc: validAccessDoc(), checkContent: null });
  // checkContent null falls back to the harness default, so override fetch:
  const options = {
    ...h.options,
    fetchImpl: async (url, init) => {
      if (String(url).includes('/nid?')) return jsonResponse(500, {});
      return h.options.fetchImpl(url, init);
    },
  };
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, options,
  );
  assert.equal(status, 502);
  assert.equal(payload.code, 'upstream_error');
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.equal(seq[seq.length - 1], 'DELETE /api/v1/registrations/99');
});

test('encrypted blob round-trip: save encrypts, next check reads and reuses', async () => {
  const secret = 'fake-state-secret';
  const h = makeHarness({
    doc: expiredAccessDoc(),
    env: { EPASSPORT_STATE_SECRET: secret },
  });
  const r1 = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  assert.equal(r1.status, 200);
  assert.equal(h.savedDocs.length, 1);
  const saved = h.savedDocs[0];
  assert.equal(saved._id, 'active_session');
  assert.equal(typeof saved.blob, 'string');
  assert.equal(saved.state, undefined);
  assert.ok(Buffer.from(saved.blob, 'base64').length > 12 + 16);
  const decoded = decodeStateDoc(saved, secret);
  assert.equal(decoded.refresh_token, 'refresh-rotated');
  assert.equal(decoded.access_token, 'access-new');

  // Second check reads the blob back and reuses the still-valid access token.
  const r2 = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  assert.equal(r2.status, 200);
  assert.equal(h.tokenCalls().length, 1);
});

test('plain state is readable when a secret is set; the next save encrypts', async () => {
  const secret = 'fake-state-secret';
  const h = makeHarness({
    doc: expiredAccessDoc(),
    env: { EPASSPORT_STATE_SECRET: secret },
  });
  const { status } = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  assert.equal(status, 200);
  assert.equal(typeof h.doc.blob, 'string');
  assert.equal(h.doc.state, undefined);
});

test('blob without the secret is 500 not_configured', async () => {
  const blobDoc = encodeStateDoc(
    {
      refresh_token: 'refresh-stored',
      access_token: 'access-stored',
      access_expires_at: Date.now() / 1000 + 600,
    },
    'fake-state-secret',
  );
  const h = makeHarness({ doc: blobDoc });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 500);
  assert.equal(payload.code, 'not_configured');
  assert.equal(h.calls.length, 0);
});

test('check-key gate runs first, then validation, then config', async () => {
  const h = makeHarness({
    doc: validAccessDoc(),
    env: { EPASSPORT_CHECK_KEY: 'fake-check-key' },
  });
  // Wrong/missing key beats an invalid body.
  for (const checkKey of [undefined, 'wrong-key']) {
    const { status, payload } = await epassportNidCheck(
      { nid: 'bad' }, { ...h.options, checkKey },
    );
    assert.equal(status, 401);
    assert.equal(payload.code, 'unauthorized');
  }
  // Correct key + invalid body -> validation error.
  const bad = await epassportNidCheck(
    { nid: 'bad' }, { ...h.options, checkKey: 'fake-check-key' },
  );
  assert.equal(bad.status, 400);
  // Correct key + valid body -> runs.
  const good = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...h.options, checkKey: 'fake-check-key' },
  );
  assert.equal(good.status, 200);

  // Gate also beats missing configuration.
  const unconfigured = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB },
    { ...h.options, env: { EPASSPORT_CHECK_KEY: 'fake-check-key' } },
  );
  assert.equal(unconfigured.status, 401);
  const configured = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB },
    { ...h.options, env: { EPASSPORT_CHECK_KEY: 'fake-check-key' }, checkKey: 'fake-check-key' },
  );
  assert.equal(configured.status, 500);
  assert.equal(configured.payload.code, 'not_configured');
});

test('Mongo store unreachable is a 502 upstream_error', async () => {
  const h = makeHarness({ doc: validAccessDoc() });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB },
    { ...h.options, loadState: async () => { throw new Error('connect failed'); } },
  );
  assert.equal(status, 502);
  assert.equal(payload.code, 'upstream_error');
});

test('phone normalization and Mongo DB name resolution', () => {
  assert.equal(normalizePhone('01700000000'), '8801700000000');
  assert.equal(normalizePhone('+8801700000000'), '8801700000000');
  assert.equal(normalizePhone('008801700000000'), '8801700000000');
  assert.equal(normalizePhone('1700000000'), '8801700000000');
  assert.equal(
    resolveMongoDbName({}, 'mongodb://localhost:27017/mydb'),
    'mydb',
  );
  assert.equal(
    resolveMongoDbName({ MONGODB_DB_NAME: 'envdb' }, 'mongodb://localhost:27017/mydb'),
    'envdb',
  );
  assert.equal(
    resolveMongoDbName({ MONGODB_DATABASE: 'envdb2' }, 'mongodb://localhost:27017'),
    'envdb2',
  );
  assert.equal(resolveMongoDbName({}, 'mongodb://localhost:27017'), 'gemini_gateway');
  assert.equal(resolveMongoDbName({}, 'mongodb+srv://host.example.net/?retryWrites=true'), 'gemini_gateway');
});
