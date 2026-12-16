// e-Passport NID checker tests (offline, fake fetch + fake state store).
// All NID / DOB / phone / token values below are fake.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeConfigDoc,
  decodeStateDoc,
  encodeConfigDoc,
  encodeStateDoc,
  epassportAdminLogin,
  epassportAdminRemoveCredentials,
  epassportAdminReset,
  epassportAdminSaveCredentials,
  epassportAdminSave,
  epassportAdminStatus,
  EPASSPORT_HCAPTCHA_SITEKEY,
  epassportNidCheck,
  epassportPanelLogin,
  epassportPanelSession,
  epassportTokenWorkerTick,
  startEpassportTokenWorker,
  stopEpassportTokenWorker,
  mongoUriFromEnv,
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

function makeHarness({
  doc = null, listContent, checkContent, env = {},
  createResult, putResult, checkResult, listResult, deleteResult,
} = {}) {
  const calls = [];
  const events = [];
  const savedDocs = [];
  let storedDoc = doc;
  let nextDraftId = 99;
  let createCount = 0;
  let listCount = 0;
  let deleteCount = 0;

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
      listCount += 1;
      const override = typeof listResult === 'function'
        ? listResult(listCount) : listResult;
      if (override) return jsonResponse(override.status, override.body);
      return jsonResponse(200, {
        content: listContent ?? [
          { location: 'A', registrations: [{ id: 11 }, { id: 12 }] },
          { location: 'B', registrations: [{ id: 13 }] },
        ],
        count: 3,
      });
    }
    const deleteMatch = method === 'DELETE'
      && u.pathname.match(/^\/api\/v1\/registrations\/([^/]+)$/);
    if (deleteMatch) {
      deleteCount += 1;
      const override = typeof deleteResult === 'function'
        ? deleteResult(deleteMatch[1], deleteCount) : deleteResult;
      if (override) return jsonResponse(override.status, override.body);
      return jsonResponse(200, {});
    }
    if (method === 'POST' && u.pathname === '/api/v1/registrations') {
      createCount += 1;
      const override = typeof createResult === 'function'
        ? createResult(createCount) : createResult;
      if (override) return jsonResponse(override.status, override.body);
      const id = nextDraftId;
      nextDraftId += 1;
      return jsonResponse(201, { content: { id } });
    }
    if (method === 'GET' && u.pathname.startsWith('/api/v1/common-data/')) {
      const key = u.pathname.replace('/api/v1', '');
      return jsonResponse(200, { content: COMMON_DATA[key] || [] });
    }
    const putMatch = method === 'PUT'
      && u.pathname.match(/^\/api\/v1\/registrations\/([^/]+)\/personal-information$/);
    if (putMatch) {
      const override = typeof putResult === 'function'
        ? putResult(putMatch[1]) : putResult;
      if (override) return jsonResponse(override.status, override.body);
      return jsonResponse(200, { content: { id: putMatch[1] } });
    }
    const checkMatch = method === 'GET'
      && u.pathname.match(/^\/api\/v1\/registrations\/([^/]+)\/nid$/);
    if (checkMatch) {
      const override = typeof checkResult === 'function'
        ? checkResult(checkMatch[1]) : checkResult;
      if (override) return jsonResponse(override.status, override.body);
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

function validAccessDoc(checkDraftId = '') {
  return {
    _id: 'active_session',
    state: {
      refresh_token: 'refresh-stored',
      access_token: 'access-stored',
      access_expires_at: Date.now() / 1000 + 600,
      check_draft_id: checkDraftId,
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
  // First check creates the dedicated check draft and persists its id.
  assert.equal(h.savedDocs.length, 1);
  assert.equal(h.savedDocs[0].state.check_draft_id, '99');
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
  // Rotation save first, then the check-draft id persist.
  assert.equal(h.savedDocs.length, 2);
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

test('stored refresh failure never reuses the consumed seed; refresh-dead error', async () => {
  const h = makeHarness({ doc: expiredAccessDoc('refresh-bad') });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  // The env seed was consumed when the stored session was created;
  // exchanging it again could revoke the grant, so it is never retried.
  assert.equal(status, 502);
  assert.equal(payload.code, 'upstream_error');
  assert.match(payload.error, /refresh token is no longer valid/);
  assert.match(payload.error, /Log in again with hCaptcha/);
  // A dead refresh token is exactly what the panel login fixes.
  assert.equal(payload.login_needed, true);
  assert.equal(payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
  assert.equal(h.tokenCalls().length, 1);
});

test('first check: list + create ONE check draft + save + check, existing drafts untouched', async () => {
  const h = makeHarness({ doc: validAccessDoc() });
  const { status } = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  assert.equal(status, 200);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(seq.slice(0, 2), [
    'GET /api/v1/registrations',
    'POST /api/v1/registrations',
  ]);
  assert.deepEqual(h.portalCalls()[1].body, { registrationType: 'NEW_PASSPORT' });
  const saveAt = seq.indexOf('PUT /api/v1/registrations/99/personal-information');
  const checkAt = seq.indexOf('GET /api/v1/registrations/99/nid');
  assert.ok(saveAt > 1);
  assert.ok(checkAt > saveAt);
  assert.equal(seq[seq.length - 1], 'GET /api/v1/registrations/99/nid');
  // Existing drafts (11/12/13) are never deleted; the check draft is kept.
  assert.equal(seq.some((entry) => entry.startsWith('DELETE')), false);
  assert.equal(h.portalCalls()[checkAt].search, `?NID=${FAKE_NID}`);
  assert.equal(h.doc.state.check_draft_id, '99');
});

test('dict-shaped draft list: existing draft untouched, check draft created', async () => {
  const h = makeHarness({
    doc: validAccessDoc(),
    listContent: { registrations: [{ id: 21 }] },
  });
  const { status } = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  assert.equal(status, 200);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(seq.slice(0, 2), [
    'GET /api/v1/registrations',
    'POST /api/v1/registrations',
  ]);
  assert.equal(seq.some((entry) => entry.startsWith('DELETE')), false);
});

test('reuse: stored check draft is reused after reconcile list, no create/delete calls', async () => {
  const h = makeHarness({ doc: validAccessDoc('77') });
  const first = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  const second = await epassportNidCheck({ nid: FAKE_NID, dob: '02/03/1991' }, h.options);
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.equal(seq.filter((entry) => entry === 'GET /api/v1/registrations').length, 2);
  assert.equal(seq.some((entry) => entry === 'POST /api/v1/registrations'), false);
  assert.equal(seq.some((entry) => entry.startsWith('DELETE')), false);
  const puts = h.portalCalls().filter((c) => c.method === 'PUT');
  assert.deepEqual(puts.map((c) => c.path), [
    '/api/v1/registrations/77/personal-information',
    '/api/v1/registrations/77/personal-information',
  ]);
  assert.deepEqual(puts.map((c) => c.body.dob), ['1990-01-15', '1991-03-02']);
  // Steady-state reuse writes nothing to MongoDB.
  assert.equal(h.savedDocs.length, 0);
});

test('duplicate cleanup: stored matching draft kept, extra matching deleted, others untouched', async () => {
  const h = makeHarness({
    doc: validAccessDoc('77'),
    listContent: [
      {
        location: 'Others',
        registrations: [
          { id: 77, name: 'SIAM AHMED', status: 'INCOMPLETE', creationDateTime: '2026-12-01T10:00:00Z' },
          { id: 78, fullName: 'Siam Ahmed', status: 'Incomplete', creationDateTime: '2026-12-02T10:00:00Z' },
          { id: 79, applicantName: 'Other Person', status: 'INCOMPLETE' },
          { id: 80, name: 'Siam Ahmed', status: 'SUBMITTED' },
          { id: 81, name: 'Siam Ahmed' },
        ],
      },
    ],
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.equal(seq[0], 'GET /api/v1/registrations');
  assert.deepEqual(seq.filter((entry) => entry.startsWith('DELETE')), [
    'DELETE /api/v1/registrations/78',
  ]);
  assert.equal(seq.some((entry) => entry === 'POST /api/v1/registrations'), false);
  assert.ok(seq.includes('PUT /api/v1/registrations/77/personal-information'));
  assert.equal(seq[seq.length - 1], 'GET /api/v1/registrations/77/nid');
  assert.equal(h.savedDocs.length, 0);
});

test('duplicate cleanup: stored id not listed adopts oldest matching, deletes extra, no create', async () => {
  const h = makeHarness({
    doc: validAccessDoc('66'),
    listContent: {
      registrations: [
        { id: 78, name: 'SIAM AHMED', status: 'INCOMPLETE', creationDateTime: '2026-12-02T10:00:00Z' },
        { id: 77, name: 'Siam Ahmed', status: 'incomplete', creationDateTime: '2026-12-01T10:00:00Z' },
        { id: 79, name: 'Other Person', status: 'INCOMPLETE', creationDateTime: '2026-11-01T10:00:00Z' },
      ],
    },
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(seq.filter((entry) => entry.startsWith('DELETE')), [
    'DELETE /api/v1/registrations/78',
  ]);
  assert.equal(seq.some((entry) => entry === 'POST /api/v1/registrations'), false);
  assert.ok(seq.includes('PUT /api/v1/registrations/77/personal-information'));
  assert.equal(h.doc.state.check_draft_id, '77');
});

test('duplicate cleanup: extra delete failure still checks on kept draft', async () => {
  const h = makeHarness({
    doc: validAccessDoc('77'),
    listContent: [
      { id: 77, name: 'Siam Ahmed', status: 'INCOMPLETE' },
      { id: 78, name: 'Siam Ahmed', status: 'INCOMPLETE' },
    ],
    deleteResult: (id) => (id === '78'
      ? { status: 500, body: { message: 'delete failed' } }
      : null),
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(seq.filter((entry) => entry.startsWith('DELETE')), [
    'DELETE /api/v1/registrations/78',
  ]);
  assert.ok(seq.includes('PUT /api/v1/registrations/77/personal-information'));
});

test('duplicate cleanup: list failure proceeds on stored draft', async () => {
  const h = makeHarness({
    doc: validAccessDoc('77'),
    listResult: { status: 500, body: { message: 'list failed' } },
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.equal(seq.filter((entry) => entry === 'GET /api/v1/registrations').length, 1);
  assert.equal(seq.some((entry) => entry === 'POST /api/v1/registrations'), false);
  assert.ok(seq.includes('PUT /api/v1/registrations/77/personal-information'));
});

test('duplicate cleanup: list 401 surfaces for refresh retry', async () => {
  const h = makeHarness({
    doc: validAccessDoc('77'),
    listContent: [
      { id: 77, name: 'Siam Ahmed', status: 'INCOMPLETE' },
      { id: 78, name: 'Siam Ahmed', status: 'INCOMPLETE' },
    ],
    listResult: (count) => (count === 1
      ? { status: 401, body: { error: 'unauthorized' } }
      : null),
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(h.tokenCalls().length, 1);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.equal(seq.filter((entry) => entry === 'GET /api/v1/registrations').length, 2);
  assert.deepEqual(seq.filter((entry) => entry.startsWith('DELETE')), [
    'DELETE /api/v1/registrations/78',
  ]);
  assert.ok(seq.includes('PUT /api/v1/registrations/77/personal-information'));
});

test('duplicate cleanup: adopted draft unusable deletes it and creates once', async () => {
  const h = makeHarness({
    doc: validAccessDoc(),
    listContent: [
      { id: 77, name: 'Siam Ahmed', status: 'INCOMPLETE', creationDateTime: '2026-12-01T10:00:00Z' },
      { id: 78, name: 'Siam Ahmed', status: 'INCOMPLETE', creationDateTime: '2026-12-02T10:00:00Z' },
    ],
    putResult: (id) => (id === '77'
      ? { status: 409, body: { message: 'Registration is locked' } }
      : null),
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(seq.filter((entry) => entry.startsWith('DELETE')), [
    'DELETE /api/v1/registrations/78',
    'DELETE /api/v1/registrations/77',
  ]);
  assert.equal(seq.filter((entry) => entry === 'POST /api/v1/registrations').length, 1);
  assert.ok(seq.includes('PUT /api/v1/registrations/99/personal-information'));
  assert.equal(h.doc.state.check_draft_id, '99');
});

test('locked stored draft: only it is deleted, one fresh draft created, check retried once', async () => {
  const h = makeHarness({
    doc: validAccessDoc('77'),
    putResult: (id) => (id === '77'
      ? { status: 409, body: { message: 'Registration is locked' } }
      : null),
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.deepEqual(seq.filter((entry) => entry.startsWith('DELETE')), [
    'DELETE /api/v1/registrations/77',
  ]);
  assert.equal(seq.filter((entry) => entry === 'POST /api/v1/registrations').length, 1);
  assert.ok(seq.includes('PUT /api/v1/registrations/99/personal-information'));
  assert.equal(seq[seq.length - 1], 'GET /api/v1/registrations/99/nid');
  assert.equal(h.doc.state.check_draft_id, '99');
});

test('gone stored draft at check time also recreates once', async () => {
  const h = makeHarness({
    doc: validAccessDoc('77'),
    checkResult: (id) => (id === '77'
      ? { status: 404, body: { message: 'Registration not found' } }
      : null),
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(h.doc.state.check_draft_id, '99');
});

test('limit: create blocked at account limit is a clear 502, nothing deleted', async () => {
  const h = makeHarness({
    doc: validAccessDoc(),
    listContent: [
      { location: 'A', registrations: [{ id: 1 }, { id: 2 }, { id: 3 }] },
      { location: 'B', registrations: [{ id: 4 }, { id: 5 }, { id: 6 }] },
    ],
    createResult: { status: 400, body: { message: 'Maximum application limit exceeded' } },
  });
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 502);
  assert.equal(payload.code, 'upstream_error');
  assert.match(payload.error, /application limit reached/);
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.equal(seq.some((entry) => entry.startsWith('DELETE')), false);
  assert.equal(h.savedDocs.length, 0);
});

test('queue: concurrent checks from shared users run FIFO on the one draft', async () => {
  const h = makeHarness({ doc: validAccessDoc('77') });
  const dobs = ['01/01/1990', '02/02/1991', '03/03/1992'];
  const results = await Promise.all(dobs.map(
    (dob) => epassportNidCheck({ nid: FAKE_NID, dob }, h.options),
  ));
  assert.deepEqual(results.map((r) => r.status), [200, 200, 200]);
  const puts = h.portalCalls().filter((c) => c.method === 'PUT');
  assert.deepEqual(puts.map((c) => c.body.dob), ['1990-01-01', '1991-02-02', '1992-03-03']);
  assert.ok(puts.every((c) => c.path === '/api/v1/registrations/77/personal-information'));
  const seq = h.portalCalls().map((c) => `${c.method} ${c.path}`);
  assert.equal(seq.some((entry) => entry.startsWith('DELETE')), false);
  assert.equal(seq.some((entry) => entry === 'POST /api/v1/registrations'), false);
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

test('Bangla/mixed-digit NID normalizes to English before the portal check', async () => {
  const h = makeHarness({ doc: validAccessDoc() });
  const { status, payload } = await epassportNidCheck(
    { nid: '১2৩৪ ৫৬৭৮৯০', dob: FAKE_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  const check = h.portalCalls().find((c) => c.path.endsWith('/nid'));
  assert.equal(check.search, `?NID=${FAKE_NID}`);
  // Invalid Bangla-digit input is still rejected with no upstream calls.
  const h2 = makeHarness({ doc: validAccessDoc() });
  for (const nid of ['১২৩৪৫', '১২৩৪৫৬৭৮৯a']) {
    const bad = await epassportNidCheck({ nid, dob: FAKE_DOB }, h2.options);
    assert.equal(bad.status, 400);
    assert.equal(bad.payload.code, 'bad_request');
  }
  assert.equal(h2.calls.length, 0);
  // 12-digit NID (Bangla digits) passes unchanged to the portal.
  const h3 = makeHarness({ doc: validAccessDoc() });
  const r12 = await epassportNidCheck(
    { nid: '১২৩৪৫৬৭৮৯০১২', dob: FAKE_DOB }, h3.options,
  );
  assert.equal(r12.status, 200);
  assert.equal(
    h3.portalCalls().find((c) => c.path.endsWith('/nid')).search,
    '?NID=123456789012',
  );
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

test('non-PASSED content returns 200 ok:false with the result, draft kept for reuse', async () => {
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
  assert.equal(seq[seq.length - 1], 'GET /api/v1/registrations/99/nid');
  assert.equal(seq.some((entry) => entry.startsWith('DELETE')), false);
});

test('missing check content is a 502 and the draft is kept (5xx is not draft-unusable)', async () => {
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
  // The intercepted NID call is not recorded by the harness; the save is.
  assert.equal(seq[seq.length - 1], 'PUT /api/v1/registrations/99/personal-information');
  assert.equal(seq.some((entry) => entry.startsWith('DELETE')), false);
});

test('encrypted blob round-trip: save encrypts, next check reads and reuses', async () => {
  const secret = 'fake-state-secret';
  const h = makeHarness({
    doc: expiredAccessDoc(),
    env: { EPASSPORT_STATE_SECRET: secret },
  });
  const r1 = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, h.options);
  assert.equal(r1.status, 200);
  // Rotation save + check-draft id persist, both encrypted.
  assert.equal(h.savedDocs.length, 2);
  assert.ok(h.savedDocs.every((doc) => typeof doc.blob === 'string'));
  const saved = h.savedDocs[1];
  assert.equal(saved._id, 'active_session');
  assert.equal(typeof saved.blob, 'string');
  assert.equal(saved.state, undefined);
  assert.ok(Buffer.from(saved.blob, 'base64').length > 12 + 16);
  const decoded = decodeStateDoc(saved, secret);
  assert.equal(decoded.refresh_token, 'refresh-rotated');
  assert.equal(decoded.access_token, 'access-new');
  assert.equal(decoded.check_draft_id, '99');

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

// ---------------------------------------------------------------------------
// Admin-panel configuration (config document beside active_session)
// ---------------------------------------------------------------------------
const MONGO_ENV = { MONGODB_URI: 'mongodb://localhost:27017/gemini_gateway' };

function makeStore(initial = {}) {
  const docs = new Map(Object.entries(initial));
  const counts = { load: {}, save: {}, delete: {} };
  const bump = (kind, id) => { counts[kind][id] = (counts[kind][id] || 0) + 1; };
  return {
    docs,
    counts,
    resetCounts() {
      for (const kind of Object.values(counts)) {
        for (const id of Object.keys(kind)) delete kind[id];
      }
    },
    loadDoc: async (id) => { bump('load', id); return docs.get(id) ?? null; },
    saveDoc: async (id, doc) => { bump('save', id); docs.set(id, doc); },
    deleteDoc: async (id) => { bump('delete', id); docs.delete(id); },
  };
}

test('admin save -> check uses panel refresh token, phone and check key', async () => {
  const h = makeHarness();
  const store = makeStore();
  const options = { fetchImpl: h.options.fetchImpl, env: { ...MONGO_ENV }, store };

  const saved = await epassportAdminSave(
    {
      refresh_token: 'panel-refresh-token',
      phone: '01711111111',
      check_key: 'panel-check-key',
    },
    options,
  );
  assert.equal(saved.status, 200);
  assert.equal(saved.payload.configured, true);
  assert.equal(saved.payload.mongo_configured, true);
  assert.equal(saved.payload.mongo_reachable, true);
  assert.equal(saved.payload.encryption_on, false);
  assert.equal(saved.payload.has_refresh_token, true);
  assert.equal(saved.payload.refresh_token_source, 'panel');
  assert.equal(saved.payload.phone, '8801711111111');
  assert.equal(saved.payload.phone_source, 'panel');
  assert.equal(saved.payload.has_check_key, true);
  assert.equal(saved.payload.check_key_source, 'panel');
  assert.equal(saved.payload.token_state_present, false);
  assert.equal(typeof saved.payload.config_updated_at, 'number');

  const configDoc = store.docs.get('config');
  assert.equal(configDoc._id, 'config');
  assert.deepEqual(configDoc.config, {
    refresh_token: 'panel-refresh-token',
    phone: '8801711111111',
    check_key: 'panel-check-key',
  });
  assert.equal(typeof configDoc.updated_at, 'number');

  // The panel check key gates the check.
  const noKey = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(noKey.status, 401);
  const wrongKey = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'wrong-key' },
  );
  assert.equal(wrongKey.status, 401);
  assert.equal(h.calls.length, 0);

  const good = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'panel-check-key' },
  );
  assert.equal(good.status, 200);
  assert.equal(good.payload.ok, true);
  assert.equal(h.tokenCalls().length, 1);
  assert.ok(String(h.tokenCalls()[0].body).includes('refresh_token=panel-refresh-token'));
  assert.equal(
    h.portalCalls().find((c) => c.method === 'PUT').body.phoneNumber,
    '8801711111111',
  );
  assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-rotated');
});

test('admin status and save responses never leak the refresh token or check key', async () => {
  const store = makeStore();
  const options = { env: { ...MONGO_ENV }, store };
  const saved = await epassportAdminSave(
    {
      refresh_token: 'panel-refresh-token',
      phone: '01711111111',
      check_key: 'panel-check-key',
    },
    options,
  );
  const status = await epassportAdminStatus(options);
  for (const payload of [saved.payload, status.payload]) {
    const text = JSON.stringify(payload);
    assert.ok(!text.includes('panel-refresh-token'));
    assert.ok(!text.includes('panel-check-key'));
  }
});

test('admin reset clears panel config and stored session', async () => {
  const h = makeHarness();
  const store = makeStore({
    config: encodeConfigDoc(
      { refresh_token: 'panel-refresh-token', phone: '8801711111111', check_key: 'panel-check-key' },
      '',
    ),
    active_session: validAccessDoc(),
  });
  const options = { fetchImpl: h.options.fetchImpl, env: { ...MONGO_ENV }, store };
  const reset = await epassportAdminReset(options);
  assert.equal(reset.status, 200);
  assert.equal(store.docs.size, 0);
  assert.equal(reset.payload.configured, false);
  assert.equal(reset.payload.has_refresh_token, false);
  assert.equal(reset.payload.refresh_token_source, null);
  assert.equal(reset.payload.phone, '');
  assert.equal(reset.payload.phone_source, null);
  assert.equal(reset.payload.has_check_key, false);
  assert.equal(reset.payload.token_state_present, false);
  assert.equal(reset.payload.config_updated_at, null);

  const check = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(check.status, 500);
  assert.equal(check.payload.code, 'not_configured');
  assert.equal(h.calls.length, 0);
});

test('env fallback applies per-field when panel values are empty', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: expiredAccessDoc('refresh-stored') });
  const env = { ...BASE_ENV, EPASSPORT_CHECK_KEY: 'env-check-key' };
  const options = { fetchImpl: h.options.fetchImpl, env, store };

  const status = await epassportAdminStatus(options);
  assert.equal(status.payload.configured, true);
  assert.equal(status.payload.refresh_token_source, 'env');
  assert.equal(status.payload.phone, '01700000000');
  assert.equal(status.payload.phone_source, 'env');
  assert.equal(status.payload.check_key_source, 'env');
  assert.equal(status.payload.token_state_present, true);
  assert.equal(typeof status.payload.token_state_updated_at, 'number');
  assert.equal(typeof status.payload.access_expires_at, 'number');

  // Saving only the phone keeps the env refresh seed / check key and does
  // not delete the stored session.
  const saved = await epassportAdminSave({ phone: '01722222222' }, options);
  assert.equal(saved.status, 200);
  assert.equal(saved.payload.phone, '8801722222222');
  assert.equal(saved.payload.phone_source, 'panel');
  assert.equal(saved.payload.refresh_token_source, 'env');
  assert.equal(saved.payload.check_key_source, 'env');
  assert.ok(store.docs.has('active_session'));

  // Stored refresh token is exchanged (seed not reused), panel phone used.
  const check = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'env-check-key' },
  );
  assert.equal(check.status, 200);
  assert.equal(h.tokenCalls().length, 1);
  assert.equal(
    h.portalCalls().find((c) => c.method === 'PUT').body.phoneNumber,
    '8801722222222',
  );
});

test('mongoUriFromEnv accepts Railway MONGO_URL / MONGO_PUBLIC_URL', () => {
  assert.equal(mongoUriFromEnv({}), '');
  assert.equal(
    mongoUriFromEnv({ MONGO_PUBLIC_URL: 'mongodb://public.example/db' }),
    'mongodb://public.example/db',
  );
  // Private Railway URL wins over the public one.
  assert.equal(
    mongoUriFromEnv({
      MONGO_URL: 'mongodb://private.example/db',
      MONGO_PUBLIC_URL: 'mongodb://public.example/db',
    }),
    'mongodb://private.example/db',
  );
  // Existing names keep priority over the Railway names.
  assert.equal(
    mongoUriFromEnv({
      MONGODB_URI: 'mongodb://primary.example/db',
      MONGO_URL: 'mongodb://private.example/db',
    }),
    'mongodb://primary.example/db',
  );
  assert.equal(
    mongoUriFromEnv({ MONGO_URL: '  mongodb://private.example/db  ' }),
    'mongodb://private.example/db',
  );
});

test('admin save/reset without MongoDB is 500; status reports env info', async () => {
  const env = {
    EPASSPORT_PHONE: '01700000000',
    EPASSPORT_REFRESH_TOKEN: 'env-refresh-seed',
    EPASSPORT_CHECK_KEY: 'env-check-key',
  };
  const saved = await epassportAdminSave({ phone: '01711111111' }, { env });
  assert.equal(saved.status, 500);
  assert.equal(saved.payload.code, 'not_configured');
  assert.ok(saved.payload.error.includes('MONGODB_URI'));

  const reset = await epassportAdminReset({ env });
  assert.equal(reset.status, 500);
  assert.equal(reset.payload.code, 'not_configured');
  assert.ok(reset.payload.error.includes('MONGODB_URI'));

  const status = await epassportAdminStatus({ env });
  assert.equal(status.status, 200);
  assert.equal(status.payload.configured, false);
  assert.equal(status.payload.mongo_configured, false);
  assert.equal(status.payload.mongo_reachable, null);
  assert.equal(status.payload.refresh_token_source, 'env');
  assert.equal(status.payload.phone, '01700000000');
  assert.equal(status.payload.phone_source, 'env');
  assert.equal(status.payload.check_key_source, 'env');
  assert.equal(status.payload.token_state_present, false);
  assert.ok(!JSON.stringify(status.payload).includes('env-refresh-seed'));
  assert.ok(!JSON.stringify(status.payload).includes('env-check-key'));
});

test('saving or clearing the refresh token deletes the old session; omitted fields are unchanged', async () => {
  const store = makeStore({ active_session: validAccessDoc() });
  const options = { env: { ...MONGO_ENV }, store };
  await epassportAdminSave(
    { refresh_token: 'first-panel-token', phone: '01711111111', check_key: 'panel-check-key' },
    options,
  );
  assert.equal(store.docs.has('active_session'), false);

  // Omitted refresh_token/check_key stay; session is left alone.
  store.docs.set('active_session', validAccessDoc());
  const phoneOnly = await epassportAdminSave({ phone: '01733333333' }, options);
  assert.equal(phoneOnly.payload.refresh_token_source, 'panel');
  assert.equal(phoneOnly.payload.check_key_source, 'panel');
  assert.equal(store.docs.get('config').config.refresh_token, 'first-panel-token');
  assert.equal(store.docs.get('config').config.check_key, 'panel-check-key');
  assert.ok(store.docs.has('active_session'));

  // A new refresh token clears the old session again.
  const replaced = await epassportAdminSave({ refresh_token: 'second-panel-token' }, options);
  assert.equal(replaced.payload.token_state_present, false);
  assert.equal(store.docs.has('active_session'), false);
  assert.equal(store.docs.get('config').config.refresh_token, 'second-panel-token');

  // Empty/null clears a field; clearing the refresh token also deletes
  // the session.
  store.docs.set('active_session', validAccessDoc());
  const cleared = await epassportAdminSave(
    { refresh_token: '', phone: null, check_key: '' },
    options,
  );
  assert.equal(cleared.payload.has_refresh_token, false);
  assert.equal(cleared.payload.phone, '');
  assert.equal(cleared.payload.has_check_key, false);
  assert.equal(store.docs.has('active_session'), false);
  assert.deepEqual(store.docs.get('config').config, {
    refresh_token: '',
    phone: '',
    check_key: '',
  });
});

test('admin save validation errors are 400 and change nothing', async () => {
  const store = makeStore();
  const options = { env: { ...MONGO_ENV }, store };
  for (const body of [
    { refresh_token: 'short' },
    { refresh_token: 'has space in token' },
    { refresh_token: ' trailing-space ' },
    { refresh_token: 12345678 },
    { phone: '12345' },
    { phone: '+441234567890' },
    { phone: '88017abc11111' },
    { phone: 8801711111111 },
    { check_key: 'x'.repeat(201) },
    { check_key: 42 },
    null,
    [],
    'nope',
  ]) {
    const { status, payload } = await epassportAdminSave(body, options);
    assert.equal(status, 400, JSON.stringify(body));
    assert.equal(payload.ok, false);
    assert.equal(payload.code, 'bad_request');
  }
  assert.equal(store.docs.size, 0);

  // Boundary values are accepted.
  const ok = await epassportAdminSave(
    {
      refresh_token: '12345678',
      phone: '+880 1711-111111',
      check_key: 'x'.repeat(200),
    },
    options,
  );
  assert.equal(ok.status, 200);
  assert.equal(store.docs.get('config').config.phone, '8801711111111');
});

test('encrypted panel config round-trips and the check uses it', async () => {
  const h = makeHarness();
  const store = makeStore();
  const env = { ...MONGO_ENV, EPASSPORT_STATE_SECRET: 'fake-state-secret' };
  const options = { fetchImpl: h.options.fetchImpl, env, store };
  const saved = await epassportAdminSave(
    {
      refresh_token: 'panel-refresh-token',
      phone: '01711111111',
      check_key: 'panel-check-key',
    },
    options,
  );
  assert.equal(saved.status, 200);
  assert.equal(saved.payload.encryption_on, true);
  const configDoc = store.docs.get('config');
  assert.equal(typeof configDoc.blob, 'string');
  assert.equal(configDoc.config, undefined);
  assert.deepEqual(decodeConfigDoc(configDoc, 'fake-state-secret'), {
    refresh_token: 'panel-refresh-token',
    phone: '8801711111111',
    check_key: 'panel-check-key',
  });
  assert.ok(!JSON.stringify(saved.payload).includes('panel-refresh-token'));

  const check = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'panel-check-key' },
  );
  assert.equal(check.status, 200);
  assert.equal(typeof store.docs.get('active_session').blob, 'string');
});

test('undecryptable config blob: status reports error, check is 500, reset recovers', async () => {
  const h = makeHarness();
  const store = makeStore({
    config: encodeConfigDoc(
      { refresh_token: 'panel-refresh-token', phone: '8801711111111', check_key: 'panel-check-key' },
      'other-secret',
    ),
  });
  const env = { ...MONGO_ENV, EPASSPORT_STATE_SECRET: 'fake-state-secret' };
  const options = { fetchImpl: h.options.fetchImpl, env, store };

  const status = await epassportAdminStatus(options);
  assert.equal(status.status, 200);
  assert.equal(status.payload.configured, false);
  assert.equal(status.payload.mongo_reachable, true);
  assert.equal(typeof status.payload.error, 'string');
  assert.equal(typeof status.payload.config_updated_at, 'number');
  assert.ok(!JSON.stringify(status.payload).includes('panel-refresh-token'));

  const check = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'panel-check-key' },
  );
  assert.equal(check.status, 500);
  assert.equal(check.payload.code, 'not_configured');
  assert.equal(h.calls.length, 0);

  const reset = await epassportAdminReset(options);
  assert.equal(reset.status, 200);
  assert.equal(store.docs.size, 0);
});

test('config load failure is 502 before the check; status stays 200 unreachable', async () => {
  const h = makeHarness();
  const store = {
    loadDoc: async () => { throw new Error('connect failed'); },
    saveDoc: async () => { throw new Error('connect failed'); },
    deleteDoc: async () => { throw new Error('connect failed'); },
  };
  const env = { ...BASE_ENV, EPASSPORT_CHECK_KEY: 'env-check-key' };
  const options = { fetchImpl: h.options.fetchImpl, env, store };

  // Even with the correct env key, a possible panel key must not be
  // bypassed when the config cannot be loaded.
  const check = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'env-check-key' },
  );
  assert.equal(check.status, 502);
  assert.equal(check.payload.code, 'upstream_error');
  assert.equal(h.calls.length, 0);

  const status = await epassportAdminStatus(options);
  assert.equal(status.status, 200);
  assert.equal(status.payload.mongo_configured, true);
  assert.equal(status.payload.mongo_reachable, false);
  assert.equal(status.payload.configured, false);
  assert.equal(status.payload.phone, '01700000000');
});

test('status refresh source falls back to the stored session', async () => {
  const store = makeStore({ active_session: validAccessDoc('77') });
  const env = { ...MONGO_ENV, EPASSPORT_PHONE: '01700000000' };
  const status = await epassportAdminStatus({ env, store });
  assert.equal(status.payload.has_refresh_token, true);
  assert.equal(status.payload.refresh_token_source, 'state');
  assert.equal(status.payload.configured, true);
  assert.equal(status.payload.token_state_present, true);
  assert.equal(status.payload.has_check_draft, true);
  assert.equal(JSON.stringify(status.payload).includes('"77"'), false);
});

// ---------------------------------------------------------------------------
// In-memory cache: MongoDB is cold-start load + write-back, not per-check
// ---------------------------------------------------------------------------
const NO_MONGO_CALLS = { load: {}, save: {}, delete: {} };

test('cache: second check within the TTL makes no MongoDB calls', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: validAccessDoc() });
  const options = { fetchImpl: h.options.fetchImpl, env: { ...BASE_ENV }, store };

  const first = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(first.status, 200);
  // Cold start loads the config and the token state once each; the
  // first check persists the new check draft id once.
  assert.deepEqual(store.counts.load, { config: 1, active_session: 1 });
  assert.deepEqual(store.counts.save, { active_session: 1 });
  assert.deepEqual(store.counts.delete, {});

  store.resetCounts();
  const second = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(second.status, 200);
  assert.equal(second.payload.ok, true);
  assert.deepEqual(store.counts, NO_MONGO_CALLS);
  assert.equal(h.tokenCalls().length, 0);
});

test('cache: config reloads once after the 60s TTL, picking up other-project changes', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const h = makeHarness();
    const store = makeStore({
      config: encodeConfigDoc(
        { refresh_token: '', phone: '8801711111111', check_key: '' }, '',
      ),
      active_session: validAccessDoc(),
    });
    const options = { fetchImpl: h.options.fetchImpl, env: { ...MONGO_ENV }, store };
    const lastPhone = () => h.portalCalls().filter((c) => c.method === 'PUT').at(-1).body.phoneNumber;

    const first = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
    assert.equal(first.status, 200);
    assert.equal(lastPhone(), '8801711111111');

    // The other project changes the panel phone in MongoDB.
    store.docs.set('config', encodeConfigDoc(
      { refresh_token: '', phone: '8801722222222', check_key: '' }, '',
    ));

    // Within the TTL the cached config is still served, zero MongoDB calls.
    store.resetCounts();
    const second = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
    assert.equal(second.status, 200);
    assert.equal(lastPhone(), '8801711111111');
    assert.deepEqual(store.counts, NO_MONGO_CALLS);

    // After the TTL the next check reloads the config exactly once (the
    // still-valid cached access token needs no state read or write).
    t.mock.timers.tick(61_000);
    store.resetCounts();
    const third = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
    assert.equal(third.status, 200);
    assert.equal(lastPhone(), '8801722222222');
    assert.deepEqual(store.counts, {
      load: { config: 1 },
      save: {},
      delete: {},
    });
    assert.equal(h.tokenCalls().length, 0);
  } finally {
    t.mock.timers.reset();
  }
});

test('cache: expired cached access re-reads MongoDB once and uses a fresher state, no exchange', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const h = makeHarness();
    const store = makeStore({
      active_session: {
        _id: 'active_session',
        state: {
          refresh_token: 'refresh-stored',
          access_token: 'access-stored',
          access_expires_at: Date.now() / 1000 + 70,
        },
        updated_at: Date.now() / 1000,
      },
    });
    const options = { fetchImpl: h.options.fetchImpl, env: { ...BASE_ENV }, store };

    const first = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
    assert.equal(first.status, 200);
    assert.equal(h.portalCalls()[0].headers.Authorization, 'Bearer access-stored');

    // Cached access token ages past the usable window (config still
    // within its TTL); meanwhile the other project rotated and saved a
    // fresh access token to MongoDB.
    t.mock.timers.tick(20_000);
    store.docs.set('active_session', {
      _id: 'active_session',
      state: {
        refresh_token: 'refresh-fresher',
        access_token: 'access-fresher',
        access_expires_at: Date.now() / 1000 + 600,
        check_draft_id: '99',
      },
      updated_at: Date.now() / 1000,
    });

    store.resetCounts();
    const callsBefore = h.calls.length;
    const second = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
    assert.equal(second.status, 200);
    assert.deepEqual(store.counts, {
      load: { active_session: 1 },
      save: {},
      delete: {},
    });
    assert.equal(h.tokenCalls().length, 0);
    assert.equal(h.calls[callsBefore].headers.Authorization, 'Bearer access-fresher');
  } finally {
    t.mock.timers.reset();
  }
});

test('cache: exchange persists the rotation and caches it for the next check', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: expiredAccessDoc() });
  const options = { fetchImpl: h.options.fetchImpl, env: { ...BASE_ENV }, store };

  const first = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(first.status, 200);
  assert.equal(h.tokenCalls().length, 1);
  // Rotation save + check-draft id persist.
  assert.deepEqual(store.counts.save, { active_session: 2, refresh_attempt: 1 });
  assert.equal(store.docs.get('active_session').state.check_draft_id, '99');
  assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-rotated');
  assert.equal(store.docs.get('active_session').state.access_token, 'access-new');

  store.resetCounts();
  const callsBefore = h.calls.length;
  const second = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(second.status, 200);
  assert.deepEqual(store.counts, NO_MONGO_CALLS);
  assert.equal(h.tokenCalls().length, 1);
  assert.equal(h.calls[callsBefore].headers.Authorization, 'Bearer access-new');
});

test('cache: failed exchange re-reads MongoDB once and uses the state rotated meanwhile', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: expiredAccessDoc('refresh-bad') });
  // While our exchange is in flight, the other project rotates and saves
  // a fresh access token; our stored refresh token is now invalid.
  const fetchImpl = async (url, init) => {
    if (String(url).includes('/auth/v1/oauth/token')) {
      store.docs.set('active_session', {
        _id: 'active_session',
        state: {
          refresh_token: 'refresh-fresher',
          access_token: 'access-fresher',
          access_expires_at: Date.now() / 1000 + 600,
          check_draft_id: '99',
        },
        updated_at: Date.now() / 1000,
      });
    }
    return h.options.fetchImpl(url, init);
  };
  const options = { fetchImpl, env: { ...BASE_ENV }, store };

  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  // One failed exchange, then the re-read state is used: no seed retry,
  // nothing written back.
  assert.equal(h.tokenCalls().length, 1);
  assert.deepEqual(store.counts.save, { refresh_attempt: 1 });
  assert.equal(store.counts.load.active_session, 2);
  assert.equal(h.portalCalls()[0].headers.Authorization, 'Bearer access-fresher');
});

test('cache: admin save updates the cache immediately for the next check', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: validAccessDoc() });
  const options = { fetchImpl: h.options.fetchImpl, env: { ...BASE_ENV }, store };

  const warm = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(warm.status, 200);

  const saved = await epassportAdminSave(
    { phone: '01711111111', check_key: 'panel-check-key' }, options,
  );
  assert.equal(saved.status, 200);

  // The new phone and check key apply at once, with no MongoDB read to
  // learn about them and no token exchange.
  store.resetCounts();
  const noKey = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(noKey.status, 401);
  const good = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'panel-check-key' },
  );
  assert.equal(good.status, 200);
  assert.deepEqual(store.counts, NO_MONGO_CALLS);
  assert.equal(h.tokenCalls().length, 0);
  assert.equal(
    h.portalCalls().filter((c) => c.method === 'PUT').at(-1).body.phoneNumber,
    '8801711111111',
  );
});

test('cache: admin reset invalidates the cache immediately', async () => {
  const h = makeHarness();
  const store = makeStore({
    config: encodeConfigDoc(
      { refresh_token: 'panel-refresh-token', phone: '8801711111111', check_key: 'panel-check-key' },
      '',
    ),
    active_session: validAccessDoc(),
  });
  const options = { fetchImpl: h.options.fetchImpl, env: { ...MONGO_ENV }, store };

  const warm = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'panel-check-key' },
  );
  assert.equal(warm.status, 200);

  const reset = await epassportAdminReset(options);
  assert.equal(reset.status, 200);
  assert.equal(store.docs.size, 0);

  store.resetCounts();
  const callsBefore = h.calls.length;
  const check = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
  assert.equal(check.status, 500);
  assert.equal(check.payload.code, 'not_configured');
  assert.deepEqual(store.counts, NO_MONGO_CALLS);
  assert.equal(h.calls.length, callsBefore);
});

test('cache: config reload failure after the TTL keeps serving the cached config', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const h = makeHarness();
    const store = makeStore({
      config: encodeConfigDoc(
        { refresh_token: '', phone: '8801711111111', check_key: 'panel-check-key' }, '',
      ),
      active_session: validAccessDoc(),
    });
    const options = { fetchImpl: h.options.fetchImpl, env: { ...MONGO_ENV }, store };

    const warm = await epassportNidCheck(
      { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'panel-check-key' },
    );
    assert.equal(warm.status, 200);

    // MongoDB becomes unreachable and the config TTL expires: the gate
    // still applies to the previously loaded config (no bypass), and a
    // correctly keyed check still runs on the cached access token.
    t.mock.timers.tick(61_000);
    store.loadDoc = async () => { throw new Error('connect failed'); };
    const noKey = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
    assert.equal(noKey.status, 401);
    const good = await epassportNidCheck(
      { nid: FAKE_NID, dob: FAKE_DOB }, { ...options, checkKey: 'panel-check-key' },
    );
    assert.equal(good.status, 200);
    assert.equal(h.tokenCalls().length, 0);
  } finally {
    t.mock.timers.reset();
  }
});

// ---------------------------------------------------------------------------
// Token lifecycle: seed -> rotation -> worker refresh -> restart, portal
// 401 mid-check, and the background token worker.
// ---------------------------------------------------------------------------
function makeChainHarness() {
  const presented = [];
  const grants = new Map([
    ['seed-token', { access: 'access-1', refresh: 'refresh-1' }],
    ['refresh-1', { access: 'access-2', refresh: 'refresh-2' }],
    ['refresh-2', { access: 'access-3', refresh: 'refresh-3' }],
  ]);
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const method = init.method || 'GET';
    if (u.pathname === '/auth/v1/oauth/token') {
      const token = new URLSearchParams(init.body).get('refresh_token');
      presented.push(token);
      const grant = grants.get(token);
      if (!grant) return jsonResponse(401, { error: 'invalid_grant' });
      grants.delete(token); // rotation: presented token is now dead
      return jsonResponse(200, {
        access_token: grant.access, refresh_token: grant.refresh, expires_in: 899,
      });
    }
    if (method === 'GET' && u.pathname.startsWith('/api/v1/common-data/')) {
      return jsonResponse(200, { content: COMMON_DATA[u.pathname.replace('/api/v1', '')] || [] });
    }
    if (method === 'GET' && u.pathname === '/api/v1/registrations') {
      return jsonResponse(200, { content: [], count: 0 });
    }
    if (method === 'POST' && u.pathname === '/api/v1/registrations') {
      return jsonResponse(201, { content: { id: 99 } });
    }
    if (method === 'PUT' && /personal-information$/.test(u.pathname)) {
      return jsonResponse(200, { content: { id: 99 } });
    }
    if (method === 'GET' && /\/nid$/.test(u.pathname)) {
      return jsonResponse(200, {
        content: {
          checkStatus: 'PASSED', fullName: 'Fake Person',
          fatherFullName: 'Fake Father', motherFullName: 'Fake Mother',
        },
      });
    }
    return jsonResponse(404, { error: 'unexpected' });
  };
  return { fetchImpl, presented };
}

test('lifecycle: admin seed -> check -> worker refresh before expiry -> restart -> rotated only', async (t) => {
  t.mock.timers.enable({ apis: ['Date'] });
  try {
    const chain = makeChainHarness();
    const store = makeStore();
    const options = { fetchImpl: chain.fetchImpl, env: { ...MONGO_ENV }, store };

    const saved = await epassportAdminSave(
      { refresh_token: 'seed-token', phone: '01711111111' }, options,
    );
    assert.equal(saved.status, 200);

    const first = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options);
    assert.equal(first.status, 200);
    assert.equal(first.payload.ok, true);
    assert.deepEqual(chain.presented, ['seed-token']);
    assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-1');
    assert.equal(store.docs.get('active_session').state.access_token, 'access-1');
    assert.equal(store.docs.get('active_session').state.check_draft_id, '99');

    // Worker tick while the access token is fresh: no exchange.
    const early = await epassportTokenWorkerTick(options);
    assert.equal(early.refreshed, false);
    assert.deepEqual(chain.presented, ['seed-token']);

    // 800s later the access token is inside the 2-minute lead window:
    // the worker refreshes and persists the rotation.
    t.mock.timers.tick(800_000);
    const tick = await epassportTokenWorkerTick(options);
    assert.equal(tick.refreshed, true);
    assert.deepEqual(chain.presented, ['seed-token', 'refresh-1']);
    assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-2');
    assert.equal(store.docs.get('active_session').state.access_token, 'access-2');
    assert.equal(store.docs.get('active_session').state.check_draft_id, '99');

    const status = await epassportAdminStatus(options);
    assert.equal(typeof status.payload.last_token_refresh_ok_at, 'number');
    assert.ok(status.payload.next_token_refresh_at > Date.now() / 1000);

    // Restart: a brand-new store identity over the same Mongo documents
    // cold-loads the rotated state; the still-valid access token is
    // reused with no exchange and the dead seed is never presented.
    const restartedStore = {
      loadDoc: async (id) => store.docs.get(id) ?? null,
      saveDoc: async (id, doc) => { store.docs.set(id, doc); },
      deleteDoc: async (id) => { store.docs.delete(id); },
    };
    const restarted = { fetchImpl: chain.fetchImpl, env: { ...MONGO_ENV }, store: restartedStore };
    const second = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, restarted);
    assert.equal(second.status, 200);
    assert.equal(second.payload.ok, true);
    assert.deepEqual(chain.presented, ['seed-token', 'refresh-1']);

    // After that access token expires, the check exchanges refresh-2.
    t.mock.timers.tick(850_000);
    const third = await epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, restarted);
    assert.equal(third.status, 200);
    assert.deepEqual(chain.presented, ['seed-token', 'refresh-1', 'refresh-2']);
    assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-3');
  } finally {
    t.mock.timers.reset();
  }
});

test('portal 401 mid-check forces one refresh and retries once, draft kept', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: validAccessDoc('99') });
  let putCount = 0;
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    if ((init.method || 'GET') === 'PUT' && /personal-information$/.test(u.pathname)) {
      putCount += 1;
      if (init.headers.Authorization === 'Bearer access-stored') {
        return jsonResponse(401, { error: 'unauthorized' });
      }
    }
    return h.options.fetchImpl(url, init);
  };
  const options = { fetchImpl, env: { ...BASE_ENV }, store };
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(putCount, 2);
  assert.equal(h.tokenCalls().length, 1);
  assert.equal(h.portalCalls().filter((c) => c.method === 'DELETE').length, 0);
  assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-rotated');
  assert.equal(store.docs.get('active_session').state.check_draft_id, '99');
});

test('portal 401 again after refresh is a clear re-seed error, draft kept', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: validAccessDoc('99') });
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    if (u.pathname.startsWith('/api/v1/')) return jsonResponse(401, { error: 'unauthorized' });
    return h.options.fetchImpl(url, init);
  };
  const options = { fetchImpl, env: { ...BASE_ENV }, store };
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB }, options,
  );
  assert.equal(status, 502);
  assert.match(payload.error, /rejected again after a token refresh/);
  assert.equal(h.tokenCalls().length, 1);
  assert.equal(store.docs.get('active_session').state.check_draft_id, '99');
});

test('worker: due refresh persists rotation; status shows last/next refresh', async () => {
  const h = makeHarness();
  const store = makeStore({
    active_session: {
      _id: 'active_session',
      state: {
        refresh_token: 'refresh-stored',
        access_token: 'access-stored',
        access_expires_at: Date.now() / 1000 + 60,
        check_draft_id: '99',
      },
      updated_at: Date.now() / 1000,
    },
  });
  const options = { fetchImpl: h.options.fetchImpl, env: { ...BASE_ENV }, store };
  const tick = await epassportTokenWorkerTick(options);
  assert.equal(tick.refreshed, true);
  assert.equal(h.tokenCalls().length, 1);
  assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-rotated');
  assert.equal(store.docs.get('active_session').state.check_draft_id, '99');
  const status = await epassportAdminStatus(options);
  assert.equal(typeof status.payload.last_token_refresh_ok_at, 'number');
  assert.equal(status.payload.last_token_refresh_error, null);
  assert.ok(status.payload.next_token_refresh_at > Date.now() / 1000 + 600);
});

test('worker: seed-only config exchanges the seed and stores the rotation', async () => {
  const chain = makeChainHarness();
  const store = makeStore({
    config: encodeConfigDoc(
      { refresh_token: 'seed-token', phone: '8801711111111', check_key: '' }, '',
    ),
  });
  const options = { fetchImpl: chain.fetchImpl, env: { ...MONGO_ENV }, store };
  const tick = await epassportTokenWorkerTick(options);
  assert.equal(tick.refreshed, true);
  assert.deepEqual(chain.presented, ['seed-token']);
  assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-1');
});

test('worker: dead refresh token backs off and status reports the error', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: expiredAccessDoc('refresh-bad') });
  const options = { fetchImpl: h.options.fetchImpl, env: { ...BASE_ENV }, store };
  const originalError = console.error;
  console.error = () => {};
  try {
    const first = await epassportTokenWorkerTick(options);
    assert.equal(first.refreshed, false);
    assert.match(first.error, /refresh token is no longer valid/);
    const second = await epassportTokenWorkerTick(options);
    assert.equal(second.backoff, true);
    assert.equal(h.tokenCalls().length, 1);
  } finally {
    console.error = originalError;
  }
  const status = await epassportAdminStatus(options);
  assert.match(status.payload.last_token_refresh_error, /no longer valid/);
  assert.ok(status.payload.next_token_refresh_at > Date.now() / 1000 + 600);
});

test('worker: concurrent tick and check share the queue, one exchange only', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: expiredAccessDoc() });
  let exchanges = 0;
  const fetchImpl = async (url, init = {}) => {
    if (String(url).includes('/auth/v1/oauth/token')) {
      exchanges += 1;
      await new Promise((resolve) => { setTimeout(resolve, 30); });
    }
    return h.options.fetchImpl(url, init);
  };
  const options = { fetchImpl, env: { ...BASE_ENV }, store };
  const [tick, check] = await Promise.all([
    epassportTokenWorkerTick(options),
    epassportNidCheck({ nid: FAKE_NID, dob: FAKE_DOB }, options),
  ]);
  assert.equal(exchanges, 1);
  assert.equal(tick.refreshed, true);
  assert.equal(check.status, 200);
  assert.equal(check.payload.ok, true);
});

test('worker: start returns an unref timer and stop clears it', async () => {
  const timer = startEpassportTokenWorker({ env: {}, intervalMs: 60_000 });
  try {
    assert.equal(typeof timer.hasRef, 'function');
    assert.equal(timer.hasRef(), false);
  } finally {
    stopEpassportTokenWorker();
  }
});

// ---------------------------------------------------------------------------
// Admin portal login (username + password + hCaptcha, mocked upstream)
// ---------------------------------------------------------------------------
const LOGIN_BODY = {
  username: 'fake-user@example.com',
  password: 'fake-password-marker',
  captcha_token: 'fake-captcha-token-1234567890',
};

function makeLoginFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const call = {
      url: String(url),
      method: init.method || 'GET',
      headers: init.headers || {},
      form: new URLSearchParams(init.body || ''),
    };
    calls.push(call);
    return handler(call, calls.length);
  };
  return { calls, fetchImpl };
}

function loginSuccessResponse() {
  return jsonResponse(200, {
    access_token: 'login-access-marker',
    refresh_token: 'login-refresh-marker',
    expires_in: 899,
  });
}

test('admin login: password grant stores tokens, preserves draft, clears seed', async () => {
  assert.equal(EPASSPORT_HCAPTCHA_SITEKEY, '12baaa15-55cb-409a-bbbe-900132d52afa');
  const store = makeStore({
    config: encodeConfigDoc({
      refresh_token: 'old-panel-seed',
      phone: '8801711111111',
      check_key: 'panel-check-key',
    }, ''),
    active_session: {
      _id: 'active_session',
      state: {
        refresh_token: 'dead-refresh',
        access_token: 'dead-access',
        access_expires_at: Date.now() / 1000 - 10,
        check_draft_id: '77',
      },
      updated_at: Date.now() / 1000,
    },
  });
  const { calls, fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const options = { fetchImpl, env: { ...MONGO_ENV }, store };
  const before = Date.now() / 1000;

  const result = await epassportAdminLogin({ ...LOGIN_BODY }, options);
  assert.equal(result.status, 200);
  assert.equal(result.payload.ok, true);
  assert.equal(result.payload.login_ok, true);
  assert.equal(result.payload.configured, true);
  assert.equal(result.payload.token_state_present, true);
  assert.equal(result.payload.has_check_draft, true);

  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, 'https://www.epassport.gov.bd/auth/v1/oauth/token');
  assert.equal(calls[0].method, 'POST');
  assert.ok(calls[0].headers.Authorization.startsWith('Basic '));
  assert.equal(calls[0].headers.Origin, 'https://www.epassport.gov.bd');
  assert.equal(calls[0].form.get('grant_type'), 'password');
  assert.equal(calls[0].form.get('username'), LOGIN_BODY.username);
  assert.equal(calls[0].form.get('password'), LOGIN_BODY.password);
  assert.equal(calls[0].form.get('recaptcha'), LOGIN_BODY.captcha_token);
  assert.equal(calls[0].form.get('verificationCode'), null);

  const state = store.docs.get('active_session').state;
  assert.equal(state.access_token, 'login-access-marker');
  assert.equal(state.refresh_token, 'login-refresh-marker');
  assert.ok(state.access_expires_at >= before + 899);
  assert.equal(state.check_draft_id, '77');
  // Panel seed cleared; phone and check key preserved.
  assert.deepEqual(store.docs.get('config').config, {
    refresh_token: '',
    phone: '8801711111111',
    check_key: 'panel-check-key',
  });
  // Password and tokens never appear in the response.
  const text = JSON.stringify(result.payload);
  assert.ok(!text.includes(LOGIN_BODY.password));
  assert.ok(!text.includes('login-access-marker'));
  assert.ok(!text.includes('login-refresh-marker'));
  assert.ok(!text.includes(LOGIN_BODY.captcha_token));

  // Worker owns rotation from here: fresh access token, no exchange.
  const tick = await epassportTokenWorkerTick(options);
  assert.equal(tick.refreshed, false);
  assert.equal(calls.length, 1);
});

test('admin login: verification code required/invalid, then success with code', async () => {
  const store = makeStore({
    config: encodeConfigDoc({ refresh_token: '', phone: '8801711111111', check_key: '' }, ''),
  });
  const { calls, fetchImpl } = makeLoginFetch((call, n) => {
    if (n === 1) {
      return jsonResponse(400, { error_description: 'Verification code required' });
    }
    if (n === 2) {
      return jsonResponse(400, { error_description: 'Invalid verification code' });
    }
    return loginSuccessResponse();
  });
  const options = { fetchImpl, env: { ...MONGO_ENV }, store };

  const required = await epassportAdminLogin({ ...LOGIN_BODY }, options);
  assert.equal(required.status, 422);
  assert.equal(required.payload.code, 'verification_required');
  assert.equal(required.payload.verification_required, true);
  assert.ok(!store.docs.has('active_session'));

  const invalid = await epassportAdminLogin(
    { ...LOGIN_BODY, verification_code: '123456' }, options,
  );
  assert.equal(invalid.status, 422);
  assert.equal(invalid.payload.code, 'verification_invalid');
  assert.equal(invalid.payload.verification_required, true);
  assert.equal(calls[1].form.get('verificationCode'), '123456');
  assert.ok(!store.docs.has('active_session'));

  const ok = await epassportAdminLogin(
    { ...LOGIN_BODY, verificationCode: '12345678' }, options,
  );
  assert.equal(ok.status, 200);
  assert.equal(calls[2].form.get('verificationCode'), '12345678');
  assert.equal(store.docs.get('active_session').state.refresh_token, 'login-refresh-marker');
});

test('admin login: captcha rejection surfaces the domain-restriction error', async () => {
  const store = makeStore();
  const { fetchImpl } = makeLoginFetch(() => jsonResponse(400, {
    error_description: 'Invalid captcha response marker',
  }));
  const result = await epassportAdminLogin(
    { ...LOGIN_BODY },
    { fetchImpl, env: { ...MONGO_ENV }, store },
  );
  assert.equal(result.status, 422);
  assert.equal(result.payload.code, 'captcha_failed');
  assert.match(result.payload.error, /restricted/);
  assert.match(result.payload.error, /manual/);
  assert.ok(!JSON.stringify(result.payload).includes('marker'));
  assert.ok(!JSON.stringify(result.payload).includes(LOGIN_BODY.password));
  assert.equal(store.docs.size, 0);
});

test('admin login: bad credentials are generic 422, never 401 or raw upstream', async () => {
  const store = makeStore();
  const { fetchImpl } = makeLoginFetch(() => jsonResponse(401, {
    error: 'invalid_grant',
    error_description: 'Bad credentials raw-marker',
  }));
  const result = await epassportAdminLogin(
    { ...LOGIN_BODY },
    { fetchImpl, env: { ...MONGO_ENV }, store },
  );
  assert.equal(result.status, 422);
  assert.equal(result.payload.code, 'login_failed');
  assert.ok(!JSON.stringify(result.payload).includes('raw-marker'));
  assert.ok(!JSON.stringify(result.payload).includes(LOGIN_BODY.password));
  assert.equal(store.docs.size, 0);
});

test('admin login: validation and missing MongoDB never call upstream', async () => {
  const { calls, fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const store = makeStore();
  const options = { fetchImpl, env: { ...MONGO_ENV }, store };
  for (const body of [
    {},
    { username: LOGIN_BODY.username, captcha_token: LOGIN_BODY.captcha_token },
    { username: LOGIN_BODY.username, password: LOGIN_BODY.password },
    { ...LOGIN_BODY, verification_code: '12345' },
    { ...LOGIN_BODY, password: 123 },
    'not-an-object',
  ]) {
    const result = await epassportAdminLogin(body, options);
    assert.equal(result.status, 400, JSON.stringify(body));
    assert.equal(result.payload.code, 'bad_request');
  }
  const noMongo = await epassportAdminLogin(
    { ...LOGIN_BODY }, { fetchImpl, env: {}, store },
  );
  assert.equal(noMongo.status, 500);
  assert.equal(noMongo.payload.code, 'not_configured');
  assert.equal(calls.length, 0);
  assert.equal(store.docs.size, 0);
});

test('admin login: MongoDB preflight failure does not burn the captcha', async () => {
  const { calls, fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const store = {
    loadDoc: async () => { throw new Error('connect failed'); },
    saveDoc: async () => {},
    deleteDoc: async () => {},
  };
  const result = await epassportAdminLogin(
    { ...LOGIN_BODY },
    { fetchImpl, env: { ...MONGO_ENV }, store },
  );
  assert.equal(result.status, 502);
  assert.equal(calls.length, 0);
});

test('admin login: token storage failure is generic and leaks nothing', async () => {
  const store = makeStore({
    config: encodeConfigDoc({ refresh_token: 'old-panel-seed', phone: '8801711111111', check_key: '' }, ''),
  });
  const realSave = store.saveDoc;
  store.saveDoc = async (id, doc) => {
    if (id === 'active_session') throw new Error('write failed');
    return realSave(id, doc);
  };
  const { fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const result = await epassportAdminLogin(
    { ...LOGIN_BODY },
    { fetchImpl, env: { ...MONGO_ENV }, store },
  );
  assert.equal(result.status, 502);
  assert.equal(result.payload.code, 'storage_failed');
  const text = JSON.stringify(result.payload);
  assert.ok(!text.includes(LOGIN_BODY.password));
  assert.ok(!text.includes('login-refresh-marker'));
  // Seed untouched because the session was never stored.
  assert.equal(store.docs.get('config').config.refresh_token, 'old-panel-seed');
  assert.ok(!store.docs.has('active_session'));
});

test('admin login: seed-clear failure still succeeds with stored session', async () => {
  const store = makeStore({
    config: encodeConfigDoc({ refresh_token: 'old-panel-seed', phone: '8801711111111', check_key: '' }, ''),
  });
  const realSave = store.saveDoc;
  store.saveDoc = async (id, doc) => {
    if (id === 'config') throw new Error('write failed');
    return realSave(id, doc);
  };
  const { fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const result = await epassportAdminLogin(
    { ...LOGIN_BODY },
    { fetchImpl, env: { ...MONGO_ENV }, store },
  );
  assert.equal(result.status, 200);
  assert.equal(result.payload.login_ok, true);
  assert.equal(result.payload.seed_clear_failed, true);
  assert.equal(store.docs.get('active_session').state.refresh_token, 'login-refresh-marker');
});

test('saved login: encrypted save, status username only, blank-password login, remove', async () => {
  const store = makeStore({
    config: encodeConfigDoc({ refresh_token: '', phone: '8801711111111', check_key: '' }, ''),
  });
  const env = { ...MONGO_ENV, EPASSPORT_STATE_SECRET: 'fake-state-secret' };
  const { calls, fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const options = { fetchImpl, env, store };

  const saved = await epassportAdminSaveCredentials(
    { username: LOGIN_BODY.username, password: LOGIN_BODY.password }, options,
  );
  assert.equal(saved.status, 200);
  assert.equal(saved.payload.credentials_saved, true);
  assert.equal(saved.payload.has_saved_login, true);
  assert.equal(saved.payload.saved_login_username, LOGIN_BODY.username);
  assert.ok(!JSON.stringify(saved.payload).includes(LOGIN_BODY.password));
  const doc = store.docs.get('login_credentials');
  assert.ok(doc && typeof doc.blob === 'string' && doc.blob.length > 20);
  assert.ok(!JSON.stringify(doc).includes(LOGIN_BODY.password));
  assert.ok(!JSON.stringify(doc).includes(LOGIN_BODY.username));

  // Blank username + blank password + fresh captcha uses the saved login.
  const login = await epassportAdminLogin(
    { username: '', password: '', captcha_token: LOGIN_BODY.captcha_token }, options,
  );
  assert.equal(login.status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].form.get('username'), LOGIN_BODY.username);
  assert.equal(calls[0].form.get('password'), LOGIN_BODY.password);
  assert.ok(!JSON.stringify(login.payload).includes(LOGIN_BODY.password));

  // Blank password is never used for a different username.
  const wrong = await epassportAdminLogin(
    { username: 'other@example.com', password: '', captcha_token: LOGIN_BODY.captcha_token },
    options,
  );
  assert.equal(wrong.status, 400);
  assert.equal(calls.length, 1);

  const removed = await epassportAdminRemoveCredentials(options);
  assert.equal(removed.status, 200);
  assert.equal(removed.payload.has_saved_login, false);
  assert.ok(!store.docs.has('login_credentials'));
});

test('saved login: no encryption secret refuses to store plain', async () => {
  const store = makeStore();
  const result = await epassportAdminSaveCredentials(
    { username: LOGIN_BODY.username, password: LOGIN_BODY.password },
    { env: { ...MONGO_ENV }, store },
  );
  assert.equal(result.status, 500);
  assert.equal(result.payload.code, 'not_configured');
  assert.equal(store.docs.size, 0);
});

test('saved login: checkbox saves only after successful login', async () => {
  const env = { ...MONGO_ENV, APP_PASSWORD: 'fake-app-secret' };
  const failStore = makeStore();
  const fail = makeLoginFetch(() => jsonResponse(401, { error_description: 'Bad credentials' }));
  const failed = await epassportAdminLogin(
    { ...LOGIN_BODY, save_credentials: true },
    { fetchImpl: fail.fetchImpl, env, store: failStore },
  );
  assert.equal(failed.status, 422);
  assert.ok(!failStore.docs.has('login_credentials'));

  const store = makeStore();
  const okFetch = makeLoginFetch(() => loginSuccessResponse());
  const ok = await epassportAdminLogin(
    { ...LOGIN_BODY, save_credentials: true },
    { fetchImpl: okFetch.fetchImpl, env, store },
  );
  assert.equal(ok.status, 200);
  assert.equal(ok.payload.has_saved_login, true);
  assert.ok(store.docs.get('login_credentials').blob);

  const noSaveStore = makeStore();
  const noSaveFetch = makeLoginFetch(() => loginSuccessResponse());
  const noSave = await epassportAdminLogin(
    { ...LOGIN_BODY, save_credentials: false },
    { fetchImpl: noSaveFetch.fetchImpl, env, store: noSaveStore },
  );
  assert.equal(noSave.status, 200);
  assert.ok(!noSaveStore.docs.has('login_credentials'));
});

test('ambiguous refresh response quarantines the token (no automatic reuse)', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: expiredAccessDoc('refresh-ambiguous') });
  let tokenCalls = 0;
  const fetchImpl = async (url, init) => {
    if (String(url).includes('/auth/v1/oauth/token')) {
      tokenCalls += 1;
      throw new Error('socket reset after upstream rotation');
    }
    return h.options.fetchImpl(url, init);
  };
  const options = { fetchImpl, env: { ...BASE_ENV }, store };
  const first = await epassportTokenWorkerTick(options);
  assert.equal(first.refreshed, false);
  assert.match(first.error, /uncertain/);
  const second = await epassportTokenWorkerTick(options);
  assert.equal(second.refreshed, false);
  assert.equal(tokenCalls, 1, 'same refresh token must never be exchanged twice');
});

test('cross-instance lease: waiter re-reads rotated state, no second exchange', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: expiredAccessDoc('refresh-shared') });
  let leaseOwner = 'other-instance';
  store.acquireLease = async (id, owner) => {
    if (leaseOwner && leaseOwner !== owner) return false;
    leaseOwner = owner;
    return true;
  };
  store.releaseLease = async (id, owner) => {
    if (leaseOwner === owner) leaseOwner = null;
  };
  const options = { fetchImpl: h.options.fetchImpl, env: { ...BASE_ENV }, store };
  const tick = epassportTokenWorkerTick(options);
  await new Promise((resolve) => { setTimeout(resolve, 600); });
  // Other instance rotated and persisted while we waited for the lease.
  store.docs.set('active_session', validAccessDoc('99'));
  leaseOwner = null;
  const result = await tick;
  assert.equal(result.refreshed, true);
  assert.equal(h.tokenCalls().length, 0);
});

test('persist failure after rotation retains new tokens, never reuses old', async () => {
  const h = makeHarness();
  const store = makeStore({ active_session: expiredAccessDoc('refresh-old') });
  const realSave = store.saveDoc;
  let failStateSave = true;
  store.saveDoc = async (id, doc) => {
    if (id === 'active_session' && failStateSave) throw new Error('mongo down');
    return realSave(id, doc);
  };
  const options = { fetchImpl: h.options.fetchImpl, env: { ...BASE_ENV }, store };
  const first = await epassportTokenWorkerTick(options);
  assert.equal(first.refreshed, false);
  failStateSave = false;
  const second = await epassportTokenWorkerTick(options);
  assert.equal(second.refreshed, true);
  assert.equal(h.tokenCalls().length, 1, 'old token exchanged only once');
  assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-rotated');
});

// ---------------------------------------------------------------------------
// Panel session + saved-credentials-only login (authorized panel route)
// ---------------------------------------------------------------------------
const PANEL_ENV = {
  ...MONGO_ENV,
  EPASSPORT_STATE_SECRET: 'fake-panel-state-secret',
  EPASSPORT_PHONE: '01700000000',
};

async function storeWithSavedLogin(initial = {}) {
  const store = makeStore(initial);
  const options = { env: { ...PANEL_ENV }, store };
  const saved = await epassportAdminSaveCredentials(
    { username: LOGIN_BODY.username, password: LOGIN_BODY.password }, options,
  );
  assert.equal(saved.status, 200);
  return { store, options };
}

test('panel session: usable/refreshable needs no login, dead/no session does', async () => {
  // Usable access token.
  {
    const store = makeStore({ active_session: validAccessDoc('77') });
    const { status, payload } = await epassportPanelSession(
      { env: { ...PANEL_ENV }, store },
    );
    assert.equal(status, 200);
    assert.deepEqual(payload, {
      ok: true,
      configured: true,
      login_needed: false,
      sitekey: EPASSPORT_HCAPTCHA_SITEKEY,
      credentials_saved: false,
      verification_required: false,
    });
  }
  // Expired access + refresh token: check/worker refreshes, no captcha.
  {
    const store = makeStore({ active_session: expiredAccessDoc('refresh-stored') });
    const { payload } = await epassportPanelSession({ env: { ...PANEL_ENV }, store });
    assert.equal(payload.login_needed, false);
    assert.equal(payload.configured, true);
  }
  // No session, no seed, saved credentials: login needed and runnable.
  {
    const { options } = await storeWithSavedLogin();
    const { status, payload } = await epassportPanelSession(options);
    assert.equal(status, 200);
    assert.equal(payload.login_needed, true);
    assert.equal(payload.credentials_saved, true);
    assert.equal(payload.configured, false);
    assert.equal(payload.code, undefined);
    const text = JSON.stringify(payload);
    assert.ok(!text.includes(LOGIN_BODY.username));
    assert.ok(!text.includes(LOGIN_BODY.password));
    assert.ok(!text.includes('01700000000'));
  }
  // No session and no saved credentials: exact credentials_not_saved code.
  {
    const store = makeStore();
    const { payload } = await epassportPanelSession({ env: { ...PANEL_ENV }, store });
    assert.equal(payload.login_needed, true);
    assert.equal(payload.credentials_saved, false);
    assert.equal(payload.code, 'credentials_not_saved');
    assert.equal(payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
    assert.equal(payload.verification_required, false);
  }
  // No MongoDB / unreachable store: no captcha prompt that cannot work.
  {
    const noMongo = await epassportPanelSession({ env: {} });
    assert.equal(noMongo.status, 500);
    assert.equal(noMongo.payload.code, 'not_configured');
    assert.equal(noMongo.payload.login_needed, false);
    assert.equal(noMongo.payload.credentials_saved, false);
    assert.equal(noMongo.payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);

    const store = {
      loadDoc: async () => { throw new Error('connect failed'); },
      saveDoc: async () => {},
      deleteDoc: async () => {},
    };
    const down = await epassportPanelSession({ env: { ...PANEL_ENV }, store });
    assert.equal(down.status, 502);
    assert.equal(down.payload.code, 'upstream_error');
    assert.equal(down.payload.login_needed, false);
  }
});

test('panel session: credentials load even when a check primed config/state', async () => {
  // Saved-login document from a donor store, so this store's cache is
  // primed by the check alone (config/state only, credentials null).
  const donor = await storeWithSavedLogin();
  const store = makeStore({
    login_credentials: donor.store.docs.get('login_credentials'),
    active_session: encodeStateDoc({
      refresh_token: 'refresh-stored',
      access_token: 'access-valid',
      access_expires_at: Date.now() / 1000 + 600,
      check_draft_id: '77',
    }, PANEL_ENV.EPASSPORT_STATE_SECRET),
  });
  const options = { env: { ...PANEL_ENV }, store };
  const h = makeHarness();
  const check = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_DOB },
    { ...options, fetchImpl: h.options.fetchImpl },
  );
  assert.equal(check.status, 200);
  const session = await epassportPanelSession(options);
  assert.equal(session.payload.login_needed, false);
  assert.equal(session.payload.credentials_saved, true);
  assert.ok(store.docs.has('login_credentials'));
});

test('panel login: captcha only refreshes the shared session via saved credentials', async () => {
  const { store, options } = await storeWithSavedLogin({
    config: encodeConfigDoc(
      { refresh_token: 'old-panel-seed', phone: '8801711111111', check_key: 'panel-check-key' },
      PANEL_ENV.EPASSPORT_STATE_SECRET,
    ),
    active_session: {
      _id: 'active_session',
      state: {
        refresh_token: 'refresh-dead',
        access_token: 'access-old',
        access_expires_at: Date.now() / 1000 - 10,
        check_draft_id: '77',
      },
      updated_at: Date.now() / 1000,
    },
  });
  // Re-encode the session in the encrypted shape the secret implies.
  store.docs.set('active_session', encodeStateDoc(
    store.docs.get('active_session').state, PANEL_ENV.EPASSPORT_STATE_SECRET,
  ));
  const { calls, fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const result = await epassportPanelLogin(
    { captcha_token: LOGIN_BODY.captcha_token },
    { ...options, fetchImpl },
  );
  assert.equal(result.status, 200);
  assert.deepEqual(result.payload, {
    ok: true,
    configured: true,
    login_needed: false,
    sitekey: EPASSPORT_HCAPTCHA_SITEKEY,
    credentials_saved: true,
    verification_required: false,
    login_ok: true,
  });
  // Saved credentials presented upstream server-side only.
  assert.equal(calls.length, 1);
  assert.equal(calls[0].form.get('grant_type'), 'password');
  assert.equal(calls[0].form.get('username'), LOGIN_BODY.username);
  assert.equal(calls[0].form.get('password'), LOGIN_BODY.password);
  assert.equal(calls[0].form.get('recaptcha'), LOGIN_BODY.captcha_token);
  assert.equal(calls[0].form.get('verificationCode'), null);
  // Shared session replaced, draft preserved, seed cleared.
  const state = decodeStateDoc(
    store.docs.get('active_session'), PANEL_ENV.EPASSPORT_STATE_SECRET,
  );
  assert.equal(state.access_token, 'login-access-marker');
  assert.equal(state.refresh_token, 'login-refresh-marker');
  assert.equal(state.check_draft_id, '77');
  assert.equal(
    decodeConfigDoc(store.docs.get('config'), PANEL_ENV.EPASSPORT_STATE_SECRET).refresh_token,
    '',
  );
  const text = JSON.stringify(result.payload);
  for (const secret of [
    LOGIN_BODY.username, LOGIN_BODY.password, LOGIN_BODY.captcha_token,
    'login-access-marker', 'login-refresh-marker', '8801711111111', 'panel-check-key',
  ]) {
    assert.ok(!text.includes(secret), `panel login payload leaks ${secret}`);
  }
  // Session status now reports no login needed.
  const session = await epassportPanelSession({ ...options, fetchImpl });
  assert.equal(session.payload.login_needed, false);
  assert.equal(session.payload.credentials_saved, true);
});

test('panel login: username/password and other fields are rejected, never used', async () => {
  const { options } = await storeWithSavedLogin();
  const { calls, fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const opts = { ...options, fetchImpl };
  for (const body of [
    { username: 'attacker@example.com', captcha_token: LOGIN_BODY.captcha_token },
    { password: 'supplied-password-marker', captcha_token: LOGIN_BODY.captcha_token },
    { username: '', password: '', captcha_token: LOGIN_BODY.captcha_token },
    { captcha_token: LOGIN_BODY.captcha_token, save_credentials: true },
    { captcha_token: LOGIN_BODY.captcha_token, recaptcha: LOGIN_BODY.captcha_token },
    { verification_code: '123456' },
    { captcha_token: 'short' },
    { captcha_token: LOGIN_BODY.captcha_token, verification_code: '12345' },
    { captcha_token: LOGIN_BODY.captcha_token, verification_code: 123456 },
    'not-an-object',
    null,
  ]) {
    const result = await epassportPanelLogin(body, opts);
    assert.equal(result.status, 400, JSON.stringify(body));
    assert.equal(result.payload.code, 'bad_request');
    assert.equal(result.payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
    assert.equal(result.payload.credentials_saved, true);
    assert.equal(result.payload.verification_required, false);
    assert.ok(!JSON.stringify(result.payload).includes('supplied-password-marker'));
    assert.ok(!JSON.stringify(result.payload).includes('attacker@example.com'));
  }
  assert.equal(calls.length, 0, 'rejected bodies never reach the portal');
});

test('panel login: no saved credentials is 409 credentials_not_saved, captcha unburned', async () => {
  const store = makeStore();
  const { calls, fetchImpl } = makeLoginFetch(() => loginSuccessResponse());
  const result = await epassportPanelLogin(
    { captcha_token: LOGIN_BODY.captcha_token },
    { env: { ...PANEL_ENV }, store, fetchImpl },
  );
  assert.equal(result.status, 409);
  assert.equal(result.payload.code, 'credentials_not_saved');
  assert.equal(result.payload.login_needed, true);
  assert.equal(result.payload.credentials_saved, false);
  assert.equal(result.payload.verification_required, false);
  assert.equal(result.payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
  assert.equal(calls.length, 0);
  assert.ok(!store.docs.has('active_session'));
});

test('panel login: verification/captcha/login failures keep exact codes, sanitized', async () => {
  const { options } = await storeWithSavedLogin();
  const answers = [
    jsonResponse(400, { error_description: 'Verification code required raw-marker' }),
    jsonResponse(400, { error_description: 'Invalid verification code raw-marker' }),
    jsonResponse(400, { error_description: 'Invalid captcha response raw-marker' }),
    jsonResponse(401, { error_description: 'Bad credentials raw-marker' }),
    loginSuccessResponse(),
  ];
  const { calls, fetchImpl } = makeLoginFetch(() => answers.shift());
  const opts = { ...options, fetchImpl };

  const required = await epassportPanelLogin(
    { captcha_token: LOGIN_BODY.captcha_token }, opts,
  );
  assert.equal(required.status, 422);
  assert.equal(required.payload.code, 'verification_required');
  assert.equal(required.payload.verification_required, true);
  assert.equal(required.payload.login_needed, true);
  assert.equal(required.payload.credentials_saved, true);

  const invalid = await epassportPanelLogin(
    { captcha_token: LOGIN_BODY.captcha_token, verification_code: '123456' }, opts,
  );
  assert.equal(invalid.status, 422);
  assert.equal(invalid.payload.code, 'verification_invalid');
  assert.equal(invalid.payload.verification_required, true);
  assert.equal(calls[1].form.get('verificationCode'), '123456');

  const captcha = await epassportPanelLogin(
    { captcha_token: LOGIN_BODY.captcha_token }, opts,
  );
  assert.equal(captcha.status, 422);
  assert.equal(captcha.payload.code, 'captcha_failed');
  assert.equal(captcha.payload.verification_required, false);
  assert.match(captcha.payload.error, /restricted/);

  const rejected = await epassportPanelLogin(
    { captcha_token: LOGIN_BODY.captcha_token }, opts,
  );
  assert.equal(rejected.status, 422);
  assert.equal(rejected.payload.code, 'login_failed');
  assert.match(rejected.payload.error, /saved e-Passport login was rejected/i);

  for (const result of [required, invalid, captcha, rejected]) {
    const text = JSON.stringify(result.payload);
    assert.ok(!text.includes('raw-marker'));
    assert.ok(!text.includes(LOGIN_BODY.username));
    assert.ok(!text.includes(LOGIN_BODY.password));
    assert.equal(result.payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
  }

  const ok = await epassportPanelLogin(
    { captcha_token: LOGIN_BODY.captcha_token, verification_code: '12345678' }, opts,
  );
  assert.equal(ok.status, 200);
  assert.equal(ok.payload.login_needed, false);
  assert.equal(calls[4].form.get('verificationCode'), '12345678');
});

test('check failures: login_needed only where a fresh login can fix it', async () => {
  // No stored session and no seed.
  {
    const h = makeHarness({ env: { EPASSPORT_REFRESH_TOKEN: '' } });
    const { status, payload } = await epassportNidCheck(
      { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
    );
    assert.equal(status, 500);
    assert.equal(payload.code, 'not_configured');
    assert.equal(payload.login_needed, true);
    assert.equal(payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
    assert.equal(h.calls.length, 0);
    // Session status agrees afterwards.
    const session = await epassportPanelSession(h.options);
    assert.equal(session.payload.login_needed, true);
    assert.equal(session.payload.credentials_saved, false);
  }
  // Ambiguous refresh response: quarantined, login needed.
  {
    const store = makeStore({ active_session: expiredAccessDoc('refresh-ambiguous') });
    const fetchImpl = async () => { throw new Error('socket reset'); };
    const { status, payload } = await epassportNidCheck(
      { nid: FAKE_NID, dob: FAKE_DOB },
      { fetchImpl, env: { ...BASE_ENV }, store },
    );
    assert.equal(status, 502);
    assert.equal(payload.login_needed, true);
    assert.equal(payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
    const session = await epassportPanelSession(
      { fetchImpl, env: { ...BASE_ENV }, store },
    );
    assert.equal(session.payload.login_needed, true);
  }
  // Access token rejected again after a forced refresh.
  {
    const h = makeHarness({
      doc: validAccessDoc('77'),
      listResult: { status: 401, body: { error: 'unauthorized' } },
    });
    const { status, payload } = await epassportNidCheck(
      { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
    );
    assert.equal(status, 502);
    assert.equal(payload.code, 'upstream_error');
    assert.equal(payload.login_needed, true);
    assert.equal(payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
  }
  // Undecryptable stored session: a login replaces it.
  {
    const h = makeHarness({ doc: { _id: 'active_session', blob: 'not-a-real-blob' } });
    const { status, payload } = await epassportNidCheck(
      { nid: FAKE_NID, dob: FAKE_DOB }, h.options,
    );
    assert.equal(status, 500);
    assert.equal(payload.code, 'not_configured');
    assert.equal(payload.login_needed, true);
    assert.equal(payload.sitekey, EPASSPORT_HCAPTCHA_SITEKEY);
  }
  // Bad input and check-key failures never prompt a login.
  {
    const h = makeHarness({ doc: validAccessDoc() });
    const bad = await epassportNidCheck({ nid: '123', dob: FAKE_DOB }, h.options);
    assert.equal(bad.status, 400);
    assert.equal(bad.payload.login_needed, undefined);
    assert.equal(bad.payload.sitekey, undefined);

    const gated = makeHarness({
      doc: validAccessDoc(),
      env: { EPASSPORT_CHECK_KEY: 'env-check-key' },
    });
    const unauthorized = await epassportNidCheck(
      { nid: FAKE_NID, dob: FAKE_DOB }, gated.options,
    );
    assert.equal(unauthorized.status, 401);
    assert.equal(unauthorized.payload.login_needed, undefined);
    assert.equal(unauthorized.payload.sitekey, undefined);
  }
});
