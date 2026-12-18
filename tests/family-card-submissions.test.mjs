// Family Card successful-submit storage tests (offline, fake Mongo).
// All people/IDs below are synthetic fixtures, never citizen data.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createFamilyCardSubmissionService,
  sanitizeSubmissionValue,
} from '../src/family-card-submissions.mjs';

class FakeCollection {
  constructor() {
    this.docs = new Map();
    this.indexes = [];
  }

  matches(doc, query) {
    return Object.entries(query).every(([key, value]) => doc[key] === value);
  }

  async createIndex(spec, options) {
    this.indexes.push({ spec, options });
    return 'idx';
  }

  async findOne(query) {
    for (const doc of this.docs.values()) {
      if (this.matches(doc, query)) return structuredClone(doc);
    }
    return null;
  }

  find(query = {}) {
    let rows = [...this.docs.values()].filter((doc) => this.matches(doc, query));
    const cursor = {
      sort(spec) {
        const [[field, direction]] = Object.entries(spec);
        rows = rows.sort((a, b) => String(a[field]).localeCompare(String(b[field])) * direction);
        return cursor;
      },
      skip(count) {
        rows = rows.slice(count);
        return cursor;
      },
      limit(count) {
        rows = rows.slice(0, count);
        return cursor;
      },
      async toArray() {
        return structuredClone(rows);
      },
    };
    return cursor;
  }

  async countDocuments(query = {}) {
    return [...this.docs.values()].filter((doc) => this.matches(doc, query)).length;
  }

  async updateOne(query, update, options = {}) {
    for (const doc of this.docs.values()) {
      if (this.matches(doc, query)) {
        Object.assign(doc, structuredClone(update.$set || {}));
        return { matchedCount: 1, modifiedCount: 1, upsertedCount: 0 };
      }
    }
    if (!options.upsert) return { matchedCount: 0, modifiedCount: 0, upsertedCount: 0 };
    const doc = {
      ...structuredClone(query),
      ...structuredClone(update.$setOnInsert || {}),
      ...structuredClone(update.$set || {}),
    };
    this.docs.set(doc._id, doc);
    return { matchedCount: 0, modifiedCount: 0, upsertedCount: 1, upsertedId: doc._id };
  }
}

const DEVICE = { id: 'device-test-1', name: 'Test tablet', status: 'active' };

function makeService(extra = {}) {
  const collection = new FakeCollection();
  let nowMs = Date.parse('2026-12-13T12:00:00.000Z');
  const service = createFamilyCardSubmissionService({
    collection,
    env: { FAMILY_CARD_SUBMISSION_SECRET: 'test-submission-secret' },
    now: () => nowMs,
    ...extra,
  });
  return {
    collection,
    service,
    advance(ms) { nowMs += ms; },
  };
}

function validBody(overrides = {}) {
  return {
    family_id: 'FAMILY-TEST-001',
    score: 812,
    source: 'normal',
    panel_version: '4.9.999',
    submitted_at: '2026-12-13T11:59:00.000Z',
    bhata_user: {
      id: 'bhata-user-test',
      name: 'Test Enumerator',
      role: 'enumerator',
      password: 'must-not-store',
      cookie: 'must-not-store',
    },
    family: {
      head: {
        name_en: 'TEST HEAD',
        nid: '0000000000',
        mobile: '01000000000',
        applicant_photo: 'uploads/test/applicant.jpg',
        applicant_photo_data_url: 'data:image/jpeg;base64,AAAA',
        signature: `data:image/png;base64,${'A'.repeat(2000)}`,
        house_photo: 'A'.repeat(1024),
        access_token: 'must-not-store',
        nested: {
          authorization: 'Bearer must-not-store',
          keep_me: 'yes',
        },
      },
      members: [
        { name_en: 'TEST MEMBER', relation: 'Son', photo: 'uploads/test/member.jpg' },
      ],
      pmt: { answers: [{ variable_id: 47, sub_variables: [435] }] },
    },
    submit_response: {
      success: true,
      message: 'Submitted',
      data: {
        family_id: 'FAMILY-TEST-001',
        score: 812,
        token: 'must-not-store',
        set_cookie: 'must-not-store',
      },
    },
    ...overrides,
  };
}

test('save requires a validated device context', async () => {
  const { service, collection } = makeService();
  const result = await service.save(validBody(), null);
  assert.equal(result.status, 401);
  assert.equal(result.payload.code, 'device_required');
  assert.equal(collection.docs.size, 0);
});

test('complete payload is encrypted, secrets/photos stripped, paths kept', async () => {
  const { service, collection } = makeService();
  const result = await service.save(validBody(), DEVICE);
  assert.equal(result.status, 201, JSON.stringify(result.payload));
  assert.equal(result.payload.created, true);
  assert.equal(result.payload.submission.family_id, 'FAMILY-TEST-001');
  assert.equal(result.payload.submission.score, 812);
  assert.ok(result.payload.submission.stripped_fields >= 6);

  assert.equal(collection.docs.size, 1);
  const stored = [...collection.docs.values()][0];
  const storedJson = JSON.stringify(stored);
  assert.ok(!storedJson.includes('TEST HEAD'), 'complete family data must not be plaintext');
  assert.ok(!storedJson.includes('0000000000'), 'citizen identifiers must not be plaintext');
  assert.ok(!storedJson.includes('must-not-store'));
  assert.ok(!storedJson.includes('data:image'));
  assert.equal(typeof stored.blob, 'string');
  assert.equal(stored.familyId, 'FAMILY-TEST-001');
  assert.equal(stored.score, 812);
  assert.equal(stored.deviceId, DEVICE.id);
  assert.ok(stored.userKeyHash);
  assert.ok(!('bhataUser' in stored));

  const read = await service.adminRead(stored._id);
  assert.equal(read.status, 200, JSON.stringify(read.payload));
  const family = read.payload.submission.family;
  assert.equal(family.head.name_en, 'TEST HEAD');
  assert.equal(family.head.applicant_photo, 'uploads/test/applicant.jpg');
  assert.equal(family.members[0].photo, 'uploads/test/member.jpg');
  assert.equal(family.head.nested.keep_me, 'yes');
  assert.ok(!('applicant_photo_data_url' in family.head));
  assert.ok(!('signature' in family.head));
  assert.ok(!('house_photo' in family.head));
  assert.ok(!('access_token' in family.head));
  assert.ok(!('authorization' in family.head.nested));
  assert.ok(!('token' in read.payload.submission.submit_response.data));
  assert.ok(!('set_cookie' in read.payload.submission.submit_response.data));
  assert.equal(read.payload.submission.bhata_user.id, 'bhata-user-test');
  assert.ok(!('password' in read.payload.submission.bhata_user));
  assert.ok(!('cookie' in read.payload.submission.bhata_user));
});

test('dedupe upserts by family_id + device + bhata user', async () => {
  const { service, collection, advance } = makeService();
  const first = await service.save(validBody(), DEVICE);
  assert.equal(first.status, 201);
  advance(60_000);
  const updatedBody = validBody({ score: 811 });
  updatedBody.family.head.mobile = '01000000001';
  updatedBody.submit_response.data.score = 811;
  const second = await service.save(updatedBody, DEVICE);
  assert.equal(second.status, 200);
  assert.equal(second.payload.created, false);
  assert.equal(second.payload.submission.id, first.payload.submission.id);
  assert.equal(second.payload.submission.created_at, first.payload.submission.created_at);
  assert.notEqual(second.payload.submission.updated_at, first.payload.submission.updated_at);
  assert.equal(collection.docs.size, 1);

  const otherUser = validBody();
  otherUser.bhata_user = { id: 'bhata-user-other', name: 'Other Test User' };
  const third = await service.save(otherUser, DEVICE);
  assert.equal(third.status, 201);
  assert.notEqual(third.payload.submission.id, first.payload.submission.id);
  assert.equal(collection.docs.size, 2);

  const otherDevice = await service.save(validBody(), {
    id: 'device-test-2', name: 'Other tablet', status: 'active',
  });
  assert.equal(otherDevice.status, 201);
  assert.equal(collection.docs.size, 3);
});

test('family_id and score may be extracted from nested submit response', async () => {
  const { service } = makeService();
  const body = validBody();
  delete body.family_id;
  delete body.score;
  const result = await service.save(body, DEVICE);
  assert.equal(result.status, 201, JSON.stringify(result.payload));
  assert.equal(result.payload.submission.family_id, 'FAMILY-TEST-001');
  assert.equal(result.payload.submission.score, 812);
});

test('strict validation rejects unknown, failed, oversized and invalid records', async () => {
  const { service, collection } = makeService();
  const cases = [
    [{ ...validBody(), extra: true }, 400],
    [validBody({ family_id: '' }), 400],
    [validBody({ family_id: 'bad id with spaces' }), 400],
    [validBody({ score: -1 }), 400],
    [validBody({ score: 1001 }), 400],
    [validBody({ score: 'not-a-number' }), 400],
    [validBody({ family: {} }), 400],
    [validBody({ family: [] }), 400],
    [validBody({ source: 'draft' }), 400],
    [validBody({ submitted_at: 'not-a-date' }), 400],
    [validBody({ submit_response: { success: false } }), 400],
    [validBody({ family: { head: { name: 'x'.repeat(10_001) } } }), 400],
  ];
  for (const [body, status] of cases) {
    const result = await service.save(body, DEVICE);
    assert.equal(result.status, status, JSON.stringify(result.payload));
  }
  assert.equal(collection.docs.size, 0);

  let deep = { leaf: true };
  for (let i = 0; i < 25; i += 1) deep = { child: deep };
  assert.equal((await service.save(validBody({ family: deep }), DEVICE)).status, 400);
});

test('no encryption secret refuses plaintext storage', async () => {
  const collection = new FakeCollection();
  const service = createFamilyCardSubmissionService({
    collection,
    // The panel API key is not a server-only encryption secret.
    env: { APP_PASSWORD: 'panel-held-key', GATEWAY_PASSWORD: 'panel-held-key-2' },
    now: () => Date.parse('2026-12-13T12:00:00.000Z'),
  });
  const result = await service.save(validBody(), DEVICE);
  assert.equal(result.status, 503);
  assert.equal(result.payload.code, 'encryption_not_configured');
  assert.equal(collection.docs.size, 0);
});

test('admin list is metadata-only; read/export decrypt complete records', async () => {
  const { service } = makeService();
  await service.save(validBody(), DEVICE);
  const second = validBody({ family_id: 'FAMILY-TEST-002', score: 700 });
  second.submit_response.data.family_id = 'FAMILY-TEST-002';
  second.submit_response.data.score = 700;
  await service.save(second, DEVICE);

  const list = await service.adminList({ limit: 10, offset: 0 });
  assert.equal(list.status, 200);
  assert.equal(list.payload.total, 2);
  assert.equal(list.payload.submissions.length, 2);
  assert.ok(!JSON.stringify(list.payload).includes('TEST HEAD'));
  assert.ok(!('family' in list.payload.submissions[0]));

  const filtered = await service.adminList({ family_id: 'FAMILY-TEST-002' });
  assert.equal(filtered.payload.submissions.length, 1);
  assert.equal(filtered.payload.submissions[0].score, 700);

  const exported = await service.adminExport({ limit: 100 });
  assert.equal(exported.status, 200);
  assert.equal(exported.payload.count, 2);
  assert.equal(exported.payload.submissions[0].family.head.name_en, 'TEST HEAD');

  assert.equal((await service.adminList({ limit: 101 })).status, 400);
  assert.equal((await service.adminRead('fcsub_not-a-real-id')).status, 404);
});

test('sanitizer drops prototype keys and makes Mongo-unsafe keys safe', async () => {
  const stats = { stripped: 0 };
  const clean = sanitizeSubmissionValue(JSON.parse(
    '{"__proto__":{"polluted":true},"a.b":1,"$where":2,"safe":3}',
  ), stats);
  assert.deepEqual(clean, { a_b: 1, _where: 2, safe: 3 });
  assert.equal({}.polluted, undefined);
  assert.equal(stats.stripped, 1);
});
