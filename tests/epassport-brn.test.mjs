// e-Passport BRN (BRC) checker tests (offline, fake fetch + fake
// state store). All BRN / NID / DOB / phone / token values are fake.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  epassportBrnCheck,
  epassportNidCheck,
  parseEpassportBrnInput,
} from '../src/epassport.mjs';

const FAKE_BRN = '20061234567890123';
const FAKE_BRN_DOB = '17/12/2006';
const FAKE_NID = '1234567890';
const FAKE_NID_DOB = '15/01/1990';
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
  '/common-data/genders': [{ identifier: 'g-female', data: 'Female' }],
  '/common-data/professions': [{ id: 'p-student', name: 'Student' }],
  '/common-data/religions': [{ id: 'r-islam', value: 'Islam' }],
  '/common-data/citizenship-types': [{ id: 'c-birth', data: 'By Birth' }],
  '/common-data/nationalities': [{ id: 'n-bd', name: 'Bangladeshi' }],
  '/common-data/districts': [{ id: 'd-kushtia', name: 'Kushtia' }],
  '/common-data/countries/phone-codes/new': [
    { identifier: 'BGD880', country: 'Bangladesh', countryAbbr: 'BGD' },
  ],
};

function makeHarness({ brcContent, nidContent, checkDelayMs = 0 } = {}) {
  const calls = [];
  let storedDoc = {
    _id: 'active_session',
    state: {
      refresh_token: 'refresh-stored',
      access_token: 'access-stored',
      access_expires_at: Date.now() / 1000 + 600,
      check_draft_id: '42',
    },
    updated_at: Date.now() / 1000,
  };
  let activeChecks = 0;
  let maxActiveChecks = 0;
  const checkOrder = [];

  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const method = init.method || 'GET';
    let body = null;
    if (typeof init.body === 'string' && init.body) {
      try { body = JSON.parse(init.body); } catch { body = init.body; }
    }
    calls.push({ method, path: u.pathname, search: u.search, body });

    if (method === 'GET' && u.pathname === '/api/v1/registrations') {
      return jsonResponse(200, {
        content: [{ location: 'A', registrations: [{ id: 42 }] }],
        count: 1,
      });
    }
    if (method === 'GET' && u.pathname.startsWith('/api/v1/common-data/')) {
      return jsonResponse(200, { content: COMMON_DATA[u.pathname.replace('/api/v1', '')] || [] });
    }
    if (method === 'PUT' && /\/personal-information$/.test(u.pathname)) {
      return jsonResponse(200, { content: { id: 42 } });
    }
    const checkMatch = method === 'GET'
      && u.pathname.match(/^\/api\/v1\/registrations\/([^/]+)\/(nid|brc)$/);
    if (checkMatch) {
      activeChecks += 1;
      maxActiveChecks = Math.max(maxActiveChecks, activeChecks);
      checkOrder.push(checkMatch[2]);
      if (checkDelayMs) await new Promise((r) => setTimeout(r, checkDelayMs));
      activeChecks -= 1;
      if (checkMatch[2] === 'brc') {
        return jsonResponse(200, {
          content: brcContent ?? {
            checkStatus: 'PASSED',
            checkType: 'BRC',
            fullName: 'Fake Person',
            fatherFullName: 'Fake Father',
            motherFullName: 'Fake Mother',
            dateOfBirth: '2006-12-17',
            placeOfBirth: 'Kushtia',
            brc: FAKE_BRN,
            nid: null,
          },
        });
      }
      return jsonResponse(200, {
        content: nidContent ?? {
          checkStatus: 'PASSED',
          checkType: 'NID',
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

  return {
    calls,
    checkOrder,
    get maxActiveChecks() { return maxActiveChecks; },
    options: {
      fetchImpl,
      env: { ...BASE_ENV },
      loadState: async () => storedDoc,
      saveState: async (nextDoc) => { storedDoc = nextDoc; },
    },
  };
}

test('BRN input validation: 17 digits, DOB-year prefix, Bangla digits', () => {
  assert.deepEqual(
    parseEpassportBrnInput({ brn: FAKE_BRN, dob: FAKE_BRN_DOB }),
    { brn: FAKE_BRN, dob: '2006-12-17' },
  );
  assert.deepEqual(
    parseEpassportBrnInput({ brn: '২০০৬১২৩৪৫৬৭৮৯০১২৩', dob: '2006-12-17' }),
    { brn: FAKE_BRN, dob: '2006-12-17' },
  );
  for (const body of [
    { brn: '2006123456789012', dob: FAKE_BRN_DOB }, // 16 digits
    { brn: '200612345678901234', dob: FAKE_BRN_DOB }, // 18 digits
    { brn: FAKE_BRN, dob: '17/12/2007' }, // year mismatch
    { brn: FAKE_BRN, dob: '31/02/2006' }, // impossible date
    { brn: '', dob: FAKE_BRN_DOB },
    { dob: FAKE_BRN_DOB },
    null,
  ]) {
    assert.throws(
      () => parseEpassportBrnInput(body),
      (err) => err.status === 400 && err.code === 'bad_request',
    );
  }
});

test('BRN PASSED: brc?BRC= check on shared draft, names + checkType mapped', async () => {
  const h = makeHarness();
  const { status, payload } = await epassportBrnCheck(
    { brn: FAKE_BRN, dob: FAKE_BRN_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal(payload.result.status, 'PASSED');
  assert.equal(payload.result.checkType, 'BRC');
  assert.equal(payload.result.fullName, 'Fake Person');
  assert.equal(payload.result.fatherFullName, 'Fake Father');
  assert.equal(payload.result.motherFullName, 'Fake Mother');
  assert.equal(payload.result.dateOfBirth, '2006-12-17');
  const put = h.calls.find((c) => c.method === 'PUT');
  assert.equal(put.path, '/api/v1/registrations/42/personal-information');
  assert.equal(put.body.dob, '2006-12-17');
  const check = h.calls.find((c) => c.path.endsWith('/brc'));
  assert.equal(check.path, '/api/v1/registrations/42/brc');
  assert.equal(check.search, `?BRC=${FAKE_BRN}`);
  assert.equal(h.calls.some((c) => c.path.endsWith('/nid')), false);
});

test('BRN FAILED with null names: ok:false, no invented names', async () => {
  const h = makeHarness({
    brcContent: {
      checkStatus: 'FAILED',
      checkType: 'BRC',
      dateOfBirth: '2006-12-17',
      placeOfBirth: null,
      fullName: null,
      motherFullName: null,
      fatherFullName: null,
      passportValidFrom: null,
      passportValidUntil: null,
      passportNumber: null,
      passportKind: null,
      brc: FAKE_BRN,
      nid: null,
    },
  });
  const { status, payload } = await epassportBrnCheck(
    { brn: FAKE_BRN, dob: FAKE_BRN_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, false);
  assert.equal(payload.result.status, 'FAILED');
  assert.equal(payload.result.checkType, 'BRC');
  assert.equal(payload.result.fullName, null);
  assert.equal(payload.result.fatherFullName, null);
  assert.equal(payload.result.motherFullName, null);
});

test('BRN validation failure never reaches the portal', async () => {
  const h = makeHarness();
  const { status, payload } = await epassportBrnCheck(
    { brn: FAKE_BRN, dob: '17/12/2007' }, h.options,
  );
  assert.equal(status, 400);
  assert.equal(payload.ok, false);
  assert.equal(h.calls.length, 0);
});

test('NID bookmarklet path unchanged: nid?NID=, no checkType in result', async () => {
  const h = makeHarness();
  const { status, payload } = await epassportNidCheck(
    { nid: FAKE_NID, dob: FAKE_NID_DOB }, h.options,
  );
  assert.equal(status, 200);
  assert.equal(payload.ok, true);
  assert.equal('checkType' in payload.result, false);
  const check = h.calls.find((c) => c.path.endsWith('/nid'));
  assert.equal(check.search, `?NID=${FAKE_NID}`);
  assert.equal(h.calls.some((c) => c.path.endsWith('/brc')), false);
});

test('NID and BRN checks share one FIFO queue (never concurrent)', async () => {
  const h = makeHarness({ checkDelayMs: 30 });
  const [nid, brn] = await Promise.all([
    epassportNidCheck({ nid: FAKE_NID, dob: FAKE_NID_DOB }, h.options),
    epassportBrnCheck({ brn: FAKE_BRN, dob: FAKE_BRN_DOB }, h.options),
  ]);
  assert.equal(nid.payload.ok, true);
  assert.equal(brn.payload.ok, true);
  assert.equal(h.maxActiveChecks, 1);
  assert.deepEqual(h.checkOrder, ['nid', 'brc']);
});

test('check-key gate applies to BRN; apiKeyAuthorized bypasses it', async () => {
  const env = { EPASSPORT_PHONE: '01700000000', EPASSPORT_CHECK_KEY: 'fake-check-key' };
  const gated = await epassportBrnCheck(
    { brn: FAKE_BRN, dob: FAKE_BRN_DOB }, { env },
  );
  assert.equal(gated.status, 401);
  const wrongKey = await epassportBrnCheck(
    { brn: FAKE_BRN, dob: FAKE_BRN_DOB }, { env, checkKey: 'wrong' },
  );
  assert.equal(wrongKey.status, 401);
  // Right key (or a verified gw_ep_/EPASSPORT_API_KEY actor) passes the
  // gate and only then hits the no-MongoDB not_configured outcome.
  const rightKey = await epassportBrnCheck(
    { brn: FAKE_BRN, dob: FAKE_BRN_DOB }, { env, checkKey: 'fake-check-key' },
  );
  assert.equal(rightKey.status, 500);
  assert.equal(rightKey.payload.code, 'not_configured');
  const apiKey = await epassportBrnCheck(
    { brn: FAKE_BRN, dob: FAKE_BRN_DOB }, { env, apiKeyAuthorized: true },
  );
  assert.equal(apiKey.status, 500);
  assert.equal(apiKey.payload.code, 'not_configured');
});

test('playground + docs wiring: BRN (e-Passport) tab posts /api/brn/epassport', () => {
  const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
  const card = fs.readFileSync(
    path.join(root, 'ui/src/components/IdentityCheckCard.tsx'), 'utf8',
  );
  assert.ok(card.includes("'brn-epassport'"));
  assert.ok(card.includes("label: 'BRN (e-Passport)'"));
  assert.ok(card.includes("'/api/brn/epassport'"));
  assert.ok(card.includes('BRN must start with the date-of-birth year.'));
  const docs = fs.readFileSync(
    path.join(root, 'ui/src/components/DocsView.tsx'), 'utf8',
  );
  assert.ok(docs.includes('POST /api/brn/epassport'));
});
