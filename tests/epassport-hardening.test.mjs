// e-Passport expiry/race hardening tests (offline, fake fetch/store).
// All tokens/ids below are fake.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  epassportAdminStatus,
  epassportNidCheck,
  epassportTokenWorkerTick,
} from '../src/epassport.mjs';

const ENV = {
  MONGODB_URI: 'mongodb://localhost:27017/gemini_gateway',
  EPASSPORT_PHONE: '01700000000',
  EPASSPORT_REFRESH_TOKEN: 'refresh-seed',
};
const INPUT = { nid: '1234567890', dob: '15/01/1990' };

function jsonResponse(status, obj) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function makeStore(initial = {}) {
  const docs = new Map(Object.entries(initial));
  return {
    docs,
    loadDoc: async (id) => docs.get(id) ?? null,
    saveDoc: async (id, doc) => { docs.set(id, doc); },
    deleteDoc: async (id) => { docs.delete(id); },
  };
}

function stateDoc(overrides = {}) {
  return {
    _id: 'active_session',
    state: {
      refresh_token: 'refresh-stored',
      access_token: 'access-stored',
      access_expires_at: Date.now() / 1000 + 600,
      check_draft_id: '77',
      ...overrides,
    },
    updated_at: Date.now() / 1000,
  };
}

// Portal fake: list keeps stored draft 77, PUT/check behaviour injected.
function portalFetch({ put, check, create, list } = {}) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    const u = new URL(String(url));
    const method = init.method || 'GET';
    calls.push({ method, path: u.pathname });
    if (u.pathname === '/auth/v1/oauth/token') {
      return jsonResponse(200, {
        access_token: 'access-new', refresh_token: 'refresh-rotated', expires_in: 899,
      });
    }
    if (method === 'GET' && u.pathname === '/api/v1/registrations') {
      if (list) return list(calls.filter((c) => c.path === u.pathname).length);
      return jsonResponse(200, { content: [{ registrations: [{ id: 77 }] }] });
    }
    if (method === 'POST' && u.pathname === '/api/v1/registrations') {
      if (create) return create();
      return jsonResponse(201, { content: { id: 88 } });
    }
    if (method === 'DELETE') return jsonResponse(200, {});
    if (method === 'PUT') return put ? put(u.pathname) : jsonResponse(200, { content: {} });
    if (method === 'GET' && /\/nid$/.test(u.pathname)) {
      return check ? check(u.pathname) : jsonResponse(200, {
        content: { checkStatus: 'PASSED', fullName: 'Fake Person' },
      });
    }
    if (u.pathname.startsWith('/api/v1/common-data/')) {
      return jsonResponse(200, { content: [] });
    }
    return jsonResponse(404, { error: 'unexpected' });
  };
  return { calls, fetchImpl };
}

test('hardening: non-2xx check body with PASSED is rejected, draft kept', async () => {
  const store = makeStore({ active_session: stateDoc() });
  const { calls, fetchImpl } = portalFetch({
    check: () => jsonResponse(500, { content: { checkStatus: 'PASSED' } }),
  });
  const result = await epassportNidCheck(INPUT, { fetchImpl, env: { ...ENV }, store });
  assert.equal(result.status, 502);
  assert.equal(calls.filter((c) => c.method === 'DELETE').length, 0);
});

test('hardening: bare 400 validation on save never deletes the draft', async () => {
  const store = makeStore({ active_session: stateDoc() });
  const { calls, fetchImpl } = portalFetch({
    put: () => jsonResponse(400, { message: 'dob is invalid' }),
  });
  const result = await epassportNidCheck(INPUT, { fetchImpl, env: { ...ENV }, store });
  assert.equal(result.status, 502);
  assert.equal(calls.filter((c) => c.method === 'DELETE').length, 0);
  assert.equal(calls.filter((c) => c.method === 'POST').length, 0);
});

test('hardening: proven-gone draft (404) recreates once and checks', async () => {
  const store = makeStore({ active_session: stateDoc() });
  const { calls, fetchImpl } = portalFetch({
    put: (path) => (path.includes('/77/')
      ? jsonResponse(404, { message: 'not found' })
      : jsonResponse(200, { content: {} })),
  });
  const result = await epassportNidCheck(INPUT, { fetchImpl, env: { ...ENV }, store });
  assert.equal(result.status, 200);
  assert.equal(result.payload.ok, true);
  assert.equal(calls.filter((c) => c.method === 'DELETE').length, 1);
  assert.equal(store.docs.get('active_session').state.check_draft_id, '88');
});

test('hardening: ambiguous draft create adopts matching draft, no orphan', async () => {
  const store = makeStore({ active_session: stateDoc({ check_draft_id: '' }) });
  let listCount = 0;
  const { fetchImpl } = portalFetch({
    list: () => {
      listCount += 1;
      return listCount === 1
        ? jsonResponse(200, { content: [] })
        : jsonResponse(200, {
          content: [{ registrations: [{ id: 55, name: 'Siam Ahmed', status: 'INCOMPLETE' }] }],
        });
    },
    create: () => { throw new Error('socket reset'); },
  });
  const result = await epassportNidCheck(INPUT, { fetchImpl, env: { ...ENV }, store });
  assert.equal(result.status, 200);
  assert.equal(store.docs.get('active_session').state.check_draft_id, '55');
});

test('hardening: marker read failure fails closed before exchange', async () => {
  const store = makeStore({
    active_session: stateDoc({ access_expires_at: Date.now() / 1000 - 10 }),
  });
  const realLoad = store.loadDoc;
  store.loadDoc = async (id) => {
    if (id === 'refresh_attempt') throw new Error('mongo down');
    return realLoad(id);
  };
  let tokenCalls = 0;
  const fetchImpl = async () => { tokenCalls += 1; return jsonResponse(200, {}); };
  const result = await epassportTokenWorkerTick({ fetchImpl, env: { ...ENV }, store });
  assert.equal(result.refreshed, false);
  assert.equal(tokenCalls, 0);
});

test('hardening: other quarantined marker survives a successful exchange', async () => {
  const otherHash = crypto.createHash('sha256').update('some-other-token').digest('hex');
  const store = makeStore({
    active_session: stateDoc({ access_expires_at: Date.now() / 1000 - 10 }),
    refresh_attempt: { _id: 'refresh_attempt', markers: { [otherHash]: 123 } },
  });
  const { fetchImpl } = portalFetch();
  const result = await epassportTokenWorkerTick({ fetchImpl, env: { ...ENV }, store });
  assert.equal(result.refreshed, true);
  const marker = store.docs.get('refresh_attempt');
  assert.ok(marker && marker.markers[otherHash] === 123, 'other quarantine preserved');
});

test('hardening: 429 refresh is ambiguous and quarantines the token', async () => {
  const store = makeStore({
    active_session: stateDoc({ access_expires_at: Date.now() / 1000 - 10 }),
  });
  let tokenCalls = 0;
  const fetchImpl = async () => { tokenCalls += 1; return jsonResponse(429, {}); };
  const options = { fetchImpl, env: { ...ENV }, store };
  const first = await epassportTokenWorkerTick(options);
  assert.equal(first.refreshed, false);
  const second = await epassportTokenWorkerTick(options);
  assert.equal(second.refreshed, false);
  assert.equal(tokenCalls, 1, 'same refresh token never re-exchanged after 429');
});

test('hardening: missing/huge expires_in bounded (300 fallback, 3600 cap)', async () => {
  for (const [expiresIn, expected] of [[undefined, 300], [999999, 3600], ['899abc', 300]]) {
    const store = makeStore({
      active_session: stateDoc({ access_expires_at: Date.now() / 1000 - 10 }),
    });
    const before = Date.now() / 1000;
    const fetchImpl = async () => jsonResponse(200, {
      access_token: 'access-new',
      refresh_token: 'refresh-rotated',
      ...(expiresIn === undefined ? {} : { expires_in: expiresIn }),
    });
    const result = await epassportTokenWorkerTick({ fetchImpl, env: { ...ENV }, store });
    assert.equal(result.refreshed, true);
    const expiry = store.docs.get('active_session').state.access_expires_at;
    assert.ok(expiry >= before + expected - 2 && expiry <= Date.now() / 1000 + expected,
      `expires_in=${expiresIn} -> ~${expected}s, got ${expiry - before}`);
  }
});

test('hardening: far-future stored expiry is not trusted, refresh exchanged', async () => {
  const store = makeStore({
    active_session: stateDoc({ access_expires_at: Date.now() / 1000 + 86400 }),
  });
  const { calls, fetchImpl } = portalFetch();
  const result = await epassportTokenWorkerTick({ fetchImpl, env: { ...ENV }, store });
  assert.equal(result.refreshed, true);
  assert.equal(calls.filter((c) => c.path === '/auth/v1/oauth/token').length, 1);
});

test('hardening: status reload never discards pending unpersisted rotation', async () => {
  const store = makeStore({
    active_session: stateDoc({ access_expires_at: Date.now() / 1000 - 10 }),
  });
  const realSave = store.saveDoc;
  let failStateSave = true;
  store.saveDoc = async (id, doc) => {
    if (id === 'active_session' && failStateSave) throw new Error('mongo down');
    return realSave(id, doc);
  };
  const { calls, fetchImpl } = portalFetch();
  const options = { fetchImpl, env: { ...ENV }, store };
  const first = await epassportTokenWorkerTick(options);
  assert.equal(first.refreshed, false);
  const status = await epassportAdminStatus(options);
  assert.ok(status.payload.access_expires_at > Date.now() / 1000 + 300,
    'pending rotation expiry shown, not the stale stored doc');
  failStateSave = false;
  const second = await epassportTokenWorkerTick(options);
  assert.equal(second.refreshed, true);
  assert.equal(calls.filter((c) => c.path === '/auth/v1/oauth/token').length, 1);
  assert.equal(store.docs.get('active_session').state.refresh_token, 'refresh-rotated');
});
