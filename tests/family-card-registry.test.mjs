// Family Card registry tests (offline, fake Mongo). Synthetic only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createFamilyCardRegistryService } from '../src/family-card-registry.mjs';

class FakeCollection {
  constructor() { this.docs = new Map(); }
  matches(doc, query) {
    return Object.entries(query).every(([key, value]) => {
      if (value && typeof value === 'object' && Array.isArray(value.$in)) {
        const field = doc[key];
        return Array.isArray(field)
          ? field.some((x) => value.$in.includes(x))
          : value.$in.includes(field);
      }
      return doc[key] === value;
    });
  }
  async createIndex() { return 'idx'; }
  async countDocuments() { return this.docs.size; }
  async findOne(query) {
    for (const doc of this.docs.values()) {
      if (this.matches(doc, query)) return structuredClone(doc);
    }
    return null;
  }
  find(query = {}) {
    let rows = [...this.docs.values()].filter((d) => this.matches(d, query));
    const cursor = {
      sort() { return cursor; },
      skip(n) { rows = rows.slice(n); return cursor; },
      limit(n) { rows = rows.slice(0, n); return cursor; },
      async toArray() { return structuredClone(rows); },
    };
    return cursor;
  }
  async updateOne(query, update, options = {}) {
    for (const doc of this.docs.values()) {
      if (this.matches(doc, query)) {
        Object.assign(doc, structuredClone(update.$set || {}));
        return { matchedCount: 1, upsertedCount: 0 };
      }
    }
    if (!options.upsert) return { matchedCount: 0, upsertedCount: 0 };
    const doc = { ...structuredClone(query),
      ...structuredClone(update.$setOnInsert || {}),
      ...structuredClone(update.$set || {}) };
    this.docs.set(doc._id, doc);
    return { matchedCount: 0, upsertedCount: 1, upsertedId: doc._id };
  }
}

const DEVICE = { type: 'device', id: 'device-test-1' };
const HEAD_A = { head_nid: '19901234567890123', head_dob: '1990-01-02' };
const HEAD_B = { head_nid: '19951234567890456', head_dob: '1995-03-04' };
const PHOTO = 'data:image/jpeg;base64,/9j/4AAQSkZJRg==';

function makeService(extra = {}) {
  const collection = new FakeCollection();
  const service = createFamilyCardRegistryService({
    collection, secret: 'test-registry-secret', ...extra,
  });
  return { collection, service };
}
function saveBody(head, extra = {}) {
  return {
    ...head, status: 'submitted', draft_id: 'draft-1', family_id: 'fam-1',
    source: 'normal', panel_version: 'v4.9.455-live',
    family: { head: { nid: head.head_nid, dob: head.head_dob,
        name_bn: 'টেস্ট নাম', name_en: 'TEST' },
      family_members: [], token: 'must-strip' },
    photos: { head: [{ name: 'Card.jpg', base64: '/9j/4AAQ' }],
      other: [], pulled: [{ slot: 'image', name: 'a.jpg', dataUrl: PHOTO }] },
    result: { status: 'submitted', score: 840 },
    ...extra,
  };
}

test('save all info encrypted, check same head loads family+photos', async () => {
  const { collection, service } = makeService();
  const saved = await service.save(saveBody(HEAD_A), DEVICE);
  assert.equal(saved.status, 201);
  assert.equal(saved.payload.saved.photo_count, 2);
  const raw = [...collection.docs.values()][0];
  const rawJson = JSON.stringify(raw);
  assert.ok(!rawJson.includes(HEAD_A.head_nid), 'no plaintext NID');
  assert.ok(!rawJson.includes('draft-1'), 'no plaintext draft id');
  assert.ok(!rawJson.includes('/9j/4AAQ'), 'no plaintext photo');
  const check = await service.check({ ...HEAD_A });
  assert.equal(check.status, 200);
  assert.equal(check.payload.found, true);
  assert.equal(check.payload.saved.draft_id, 'draft-1');
  assert.equal(check.payload.saved.family_id, 'fam-1');
  assert.equal(check.payload.saved.status, 'submitted');
  assert.equal(check.payload.saved.photos.pulled[0].dataUrl, PHOTO);
  assert.equal(check.payload.saved.family.token, undefined, 'secret stripped');
});

test('same draft/family ID different head conflicts on check and save', async () => {
  const { service } = makeService();
  await service.save(saveBody(HEAD_A), DEVICE);
  const check = await service.check({ ...HEAD_B, draft_id: 'draft-1' });
  assert.equal(check.payload.conflict, true);
  assert.equal(check.payload.code, 'id_conflict');
  // v4.9.472: conflict alert names the showed person.
  assert.equal(check.payload.conflict_head_name_bn, 'টেস্ট নাম');
  assert.equal(check.payload.conflict_head_name_en, 'TEST');
  assert.match(check.payload.error, /saved head: টেস্ট নাম \(TEST\)/);
  assert.ok(!JSON.stringify(check.payload).includes(HEAD_A.head_nid));
  const save = await service.save(saveBody(HEAD_B), DEVICE);
  assert.equal(save.status, 409);
  assert.equal(save.payload.code, 'id_conflict');
  assert.equal(save.payload.conflict_head_name_bn, 'টেস্ট নাম');
  assert.equal(save.payload.conflict_head_name_en, 'TEST');
  assert.match(save.payload.error, /saved head: টেস্ট নাম \(TEST\)/);
  const stillA = await service.check({ ...HEAD_A });
  assert.equal(stillA.payload.found, true);
  const notB = await service.check({ ...HEAD_B });
  assert.equal(notB.payload.found, false);
});

test('conflict without saved head name stays blank, never invented', async () => {
  const { service } = makeService();
  const body = saveBody(HEAD_A);
  delete body.family.head.name_bn;
  delete body.family.head.name_en;
  await service.save(body, DEVICE);
  const check = await service.check({ ...HEAD_B, draft_id: 'draft-1' });
  assert.equal(check.payload.conflict, true);
  assert.equal(check.payload.conflict_head_name_bn, '');
  assert.equal(check.payload.conflict_head_name_en, '');
  assert.ok(!check.payload.error.includes('saved head:'));
});

test('same head update upserts one record, old IDs still conflict', async () => {
  const { collection, service } = makeService();
  await service.save(saveBody(HEAD_A, { status: 'draft-ready', family_id: '' }), DEVICE);
  const again = await service.save(saveBody(HEAD_A, { draft_id: 'draft-2' }), DEVICE);
  assert.equal(again.status, 200);
  assert.equal(collection.docs.size, 1);
  const oldId = await service.check({ ...HEAD_B, draft_id: 'draft-1' });
  assert.equal(oldId.payload.conflict, true);
});

test('mongo unavailable is exact 503, never not-found', async () => {
  const service = createFamilyCardRegistryService({
    getCollection: async () => null, secret: 'x',
  });
  const check = await service.check({ ...HEAD_A });
  assert.equal(check.status, 503);
  assert.equal(check.payload.code, 'store_unavailable');
  assert.match(check.payload.error, /MongoDB/);
  const save = await service.save(saveBody(HEAD_A), DEVICE);
  assert.equal(save.status, 503);
});

test('validation: head exact, status, ids, photo shape', async () => {
  const { service } = makeService();
  assert.equal((await service.check({ head_nid: '123', head_dob: '1990-01-02' })).status, 400);
  assert.equal((await service.check(
    { head_nid: '19911234567890123', head_dob: '1990-01-02' })).status, 400,
  '17-digit year mismatch');
  assert.equal((await service.save(saveBody(HEAD_A, { status: 'running' }), DEVICE)).status, 400);
  // v459: no Draft/Family ID snapshot saves by head exact alone
  assert.equal((await service.save(
    saveBody(HEAD_A, { status: 'autofill', draft_id: '', family_id: '' }), DEVICE)).status, 201);
  assert.equal((await service.save(saveBody(HEAD_A, {
    photos: { pulled: [{ slot: 'image', dataUrl: 'https://example.com/x.jpg' }] },
  }), DEVICE)).status, 400);
  assert.equal((await service.save(saveBody(HEAD_A), null)).status, 401);
});

test('admin list labels only, profile/json full saved family', async () => {
  const { service } = makeService();
  await service.save(saveBody(HEAD_A), DEVICE);
  const list = await service.adminList({});
  assert.equal(list.status, 200);
  assert.equal(list.payload.families.length, 1);
  assert.equal(list.payload.count, 1, 'exact total count');
  assert.equal(list.payload.returned, 1);
  assert.equal(list.payload.families[0].head_name_en, 'TEST');
  assert.equal(list.payload.families[0].draft_id, 'draft-1');
  assert.equal(list.payload.families[0].head_nid, HEAD_A.head_nid,
    'Admin list shows head NID from encrypted label');
  assert.ok(!JSON.stringify(list.payload).includes(HEAD_A.head_dob),
    'list has no DOB');
  assert.ok(!JSON.stringify(list.payload).includes('/9j/4AAQ'));
  const id = list.payload.families[0].id;
  const profile = await service.adminGet(id);
  assert.equal(profile.status, 200);
  assert.equal(profile.payload.profile.head_nid, HEAD_A.head_nid);
  assert.equal(profile.payload.profile.family.head.name_en, 'TEST');
  assert.equal(profile.payload.profile.photos.pulled[0].dataUrl, PHOTO);
  const json = await service.adminJson(id);
  assert.equal(json.status, 200);
  assert.match(json.payload.fileName,
    new RegExp(`^TEST_${HEAD_A.head_nid}_\\d{4}-\\d{2}-\\d{2}\\.json$`),
    'Admin JSON name matches panel Export naming');
  const imported = JSON.parse(json.payload.data.toString('utf8'));
  assert.equal(imported.head.name_en, 'TEST');
  assert.equal(imported.images.pulled[0].dataUrl, PHOTO,
    'JSON is existing panel-import shape');
  assert.equal(imported._family_card_saved.draft_id, 'draft-1');
  assert.equal((await service.adminGet('../etc')).status, 400);
});


test('admin JSON filename exact panel Export: English, area, NID, date', async () => {
  const fixedNow = Date.parse('2026-12-19T00:00:00Z');
  const { service } = makeService({ now: () => fixedNow });
  await service.save(saveBody(HEAD_A, {
    family: {
      head: {
        nid: HEAD_A.head_nid, dob: HEAD_A.head_dob,
        name_en: 'MST. TEST KHATUN', name_bn: 'মোছাঃ টেস্ট খাতুন',
      },
      form_defaults: { village: 'Char Chapra' },
      family_members: [],
    },
  }), DEVICE);
  const list = await service.adminList({});
  const json = await service.adminJson(list.payload.families[0].id);
  assert.equal(json.payload.fileName,
    `MST_TEST_KHATUN_Char_Chapra_${HEAD_A.head_nid}_2026-12-19.json`);
});

test('admin JSON filename Bangla fallback and FC_backup exact', async () => {
  const fixedNow = Date.parse('2026-12-19T00:00:00Z');
  const bangla = makeService({ now: () => fixedNow });
  await bangla.service.save(saveBody(HEAD_A, {
    family: {
      head: {
        nid: HEAD_A.head_nid, dob: HEAD_A.head_dob,
        name_bn: 'মোছাঃ টেস্ট খাতুন', address_union_name: 'চাপড়া',
      },
      family_members: [],
    },
  }), DEVICE);
  let list = await bangla.service.adminList({});
  let json = await bangla.service.adminJson(list.payload.families[0].id);
  assert.equal(json.payload.fileName,
    `মোছাঃ_টেস্ট_খাতুন_চাপড়া_${HEAD_A.head_nid}_2026-12-19.json`);

  const blank = makeService({ now: () => fixedNow });
  await blank.service.save(saveBody(HEAD_B, {
    family: { head: { nid: HEAD_B.head_nid, dob: HEAD_B.head_dob },
      family_members: [] },
  }), DEVICE);
  list = await blank.service.adminList({});
  json = await blank.service.adminJson(list.payload.families[0].id);
  assert.equal(json.payload.fileName,
    `FC_backup_${HEAD_B.head_nid}_2026-12-19.json`);
});

test('admin list uses encrypted label, full blob only for profile', async () => {
  const { collection, service } = makeService();
  await service.save(saveBody(HEAD_A), DEVICE);
  const raw = [...collection.docs.values()][0];
  assert.ok(raw.labelBlob, 'small encrypted label stored');
  assert.ok(!JSON.stringify(raw).includes('TEST'), 'label name encrypted');
  const id = raw._id;
  const goodBlob = raw.blob;
  raw.blob = 'broken-full-blob';
  const list = await service.adminList({});
  assert.equal(list.status, 200);
  assert.equal(list.payload.count, 1);
  assert.equal(list.payload.families[0].head_name_en, 'TEST');
  assert.equal(list.payload.families[0].draft_id, 'draft-1');
  assert.equal(list.payload.families[0].label_error, undefined);
  const brokenProfile = await service.adminGet(id);
  assert.equal(brokenProfile.status, 500);
  assert.equal(brokenProfile.payload.code, 'decryption_failed');
  raw.blob = goodBlob;
  const profile = await service.adminGet(id);
  assert.equal(profile.status, 200);
  assert.equal(profile.payload.profile.status, 'submitted');
});

test('admin profile photo-meta small, photo binary slots, JSON full', async () => {
  const { service } = makeService();
  await service.save(saveBody(HEAD_A, {
    photos: {
      head: [], other: [],
      pulled: [
        { slot: 'image', name: 'a.jpg', dataUrl: PHOTO },
        { slot: 'signature', name: 's.jpg', dataUrl: PHOTO },
        { slot: 'house_image', name: 'h.jpg', dataUrl: PHOTO },
      ],
    },
  }), DEVICE);
  const list = await service.adminList({});
  const id = list.payload.families[0].id;
  const meta = await service.adminGet(id, { photos: 'meta' });
  assert.equal(meta.status, 200);
  assert.equal(meta.payload.profile.photos.pulled.length, 3);
  assert.equal(meta.payload.profile.photos.pulled[0].has_photo, true);
  assert.ok(!JSON.stringify(meta.payload).includes('/9j/4AAQ'),
    'profile meta carries no photo bytes');
  for (const slot of ['image', 'signature', 'house_image']) {
    const photo = await service.adminPhoto(id, slot);
    assert.equal(photo.status, 200, slot);
    assert.equal(photo.payload.mimeType, 'image/jpeg');
    assert.ok(photo.payload.data.length > 0);
  }
  assert.equal((await service.adminPhoto(id, 'passport')).status, 400);
  const full = await service.adminGet(id);
  assert.equal(full.payload.profile.photos.pulled[0].dataUrl, PHOTO,
    'default profile remains full for compatibility');
  const json = await service.adminJson(id);
  const imported = JSON.parse(json.payload.data.toString('utf8'));
  assert.equal(imported.images.pulled.length, 3);
  assert.equal(imported.images.pulled[0].dataUrl, PHOTO,
    'Download JSON remains full');
});

test('admin profile timeout names profile, not list/Auto-Fill', async () => {
  const hanging = {
    async createIndex() { return 'idx'; },
    async findOne() { return new Promise(() => {}); },
  };
  const service = createFamilyCardRegistryService({
    collection: hanging, secret: 'test-registry-secret', adminTimeoutMs: 25,
  });
  const id = `fcfam_${'a'.repeat(64)}`;
  const profile = await service.adminGet(id, { photos: 'meta' });
  assert.equal(profile.status, 503);
  assert.equal(profile.payload.code, 'store_timeout');
  assert.match(profile.payload.error, /Saved family profile timed out on server/);
  assert.match(profile.payload.error, /MongoDB did not answer/);
  assert.doesNotMatch(profile.payload.error, /Auto-Fill/);
});

test('admin JSON retries transient store failure, projects blob only, stays full', async () => {
  const { collection, service } = makeService({ retryDelayMs: 1 });
  await service.save(saveBody(HEAD_A), DEVICE);
  const list = await service.adminList({});
  const id = list.payload.families[0].id;
  const realFindOne = collection.findOne.bind(collection);
  let calls = 0;
  let seenOptions = null;
  collection.findOne = async (query, options) => {
    calls += 1;
    seenOptions = options;
    if (calls === 1) throw new Error('transient MongoDB failure');
    return realFindOne(query, options);
  };
  const json = await service.adminJson(id);
  assert.equal(json.status, 200);
  assert.equal(calls, 2, 'one safe retry for transient store failure');
  assert.deepEqual(Object.keys(seenOptions.projection).sort(), [
    '_id', 'blob', 'createdAt', 'deviceId', 'panelVersion',
    'photoCount', 'status', 'updatedAt',
  ], 'no hashes/label/thumb blobs in JSON load');
  assert.ok(seenOptions.maxTimeMS > 0
    && seenOptions.maxTimeMS < 40_000,
  'each attempt bounded inside the 40s server budget');
  const imported = JSON.parse(json.payload.data.toString('utf8'));
  assert.equal(imported.images.pulled[0].dataUrl, PHOTO,
    'Download JSON remains full after retry');
  assert.match(json.payload.fileName, /\.json$/);
});

test('admin JSON hanging store retries once then exact JSON timeout', async () => {
  let calls = 0;
  const hanging = {
    async createIndex() { return 'idx'; },
    async findOne() { calls += 1; return new Promise(() => {}); },
  };
  const service = createFamilyCardRegistryService({
    collection: hanging, secret: 'test-registry-secret',
    adminDocTimeoutMs: 120, retryDelayMs: 1,
  });
  const id = `fcfam_${'b'.repeat(64)}`;
  const json = await service.adminJson(id);
  assert.equal(calls, 2, 'one retry inside the total budget');
  assert.equal(json.status, 503);
  assert.equal(json.payload.code, 'store_timeout');
  assert.match(json.payload.error,
    /Saved family JSON timed out on server after 1 seconds/);
  assert.match(json.payload.error, /MongoDB did not answer/);
  assert.doesNotMatch(json.payload.error, /Auto-Fill/);
});

test('admin list timeout is exact 503, never stuck loading', async () => {
  const hanging = {
    async createIndex() { return 'idx'; },
    find() {
      const cursor = {
        sort() { return cursor; },
        skip() { return cursor; },
        limit() { return cursor; },
        maxTimeMS() { return cursor; },
        toArray() { return new Promise(() => {}); },
      };
      return cursor;
    },
  };
  const service = createFamilyCardRegistryService({
    collection: hanging, secret: 'test-registry-secret', adminTimeoutMs: 25,
  });
  const list = await service.adminList({});
  assert.equal(list.status, 503);
  assert.equal(list.payload.code, 'store_timeout');
  assert.match(list.payload.error, /timed out/);
  assert.match(list.payload.error, /Tap Refresh/);
});

test('v459 every-click overwrite: snapshot no ID, refill, consent, submit, no downgrade', async () => {
  const { collection, service } = makeService();
  const snap = await service.save(saveBody(HEAD_A, {
    status: 'autofill', draft_id: '', family_id: '',
    family: { head: { nid: HEAD_A.head_nid, dob: HEAD_A.head_dob, name_en: 'V1' } },
  }), DEVICE);
  assert.equal(snap.status, 201);
  assert.equal(snap.payload.saved.status, 'autofill');
  assert.equal(snap.payload.saved.draft_id, '');
  const refill = await service.save(saveBody(HEAD_A, {
    status: 'autofill', draft_id: 'draft-9', family_id: '',
    family: { head: { nid: HEAD_A.head_nid, dob: HEAD_A.head_dob, name_en: 'V2' } },
  }), DEVICE);
  assert.equal(refill.status, 200);
  assert.equal(collection.docs.size, 1, 'same head one record');
  let check = await service.check({ ...HEAD_A });
  assert.equal(check.payload.saved.family.head.name_en, 'V2', 'latest overwrites');
  const consent = await service.save(saveBody(HEAD_A, {
    status: 'consent', draft_id: '', family_id: '',
    family: { head: { nid: HEAD_A.head_nid, dob: HEAD_A.head_dob, name_en: 'V3' } },
  }), DEVICE);
  assert.equal(consent.payload.saved.status, 'consent');
  assert.equal(consent.payload.saved.draft_id, 'draft-9', 'saved Draft ID preserved');
  const submit = await service.save(saveBody(HEAD_A, {
    status: 'submitted', draft_id: '', family_id: 'fam-9',
    family: { head: { nid: HEAD_A.head_nid, dob: HEAD_A.head_dob, name_en: 'V4' } },
  }), DEVICE);
  assert.equal(submit.payload.saved.status, 'submitted');
  assert.equal(submit.payload.saved.draft_id, 'draft-9');
  const after = await service.save(saveBody(HEAD_A, {
    status: 'autofill', draft_id: '', family_id: '',
    family: { head: { nid: HEAD_A.head_nid, dob: HEAD_A.head_dob, name_en: 'V5' } },
  }), DEVICE);
  assert.equal(after.payload.saved.status, 'submitted', 'never downgraded');
  assert.equal(after.payload.saved.family_id, 'fam-9', 'Family ID preserved');
  check = await service.check({ ...HEAD_A });
  assert.equal(check.payload.saved.family.head.name_en, 'V5', 'data still latest');
  assert.equal(collection.docs.size, 1);
});

test('save retries one transient Mongo failure and succeeds', async () => {
  const collection = new FakeCollection();
  const realFindOne = collection.findOne.bind(collection);
  let calls = 0;
  collection.findOne = async (q) => {
    calls += 1;
    if (calls === 1) throw new Error('connection reset (synthetic)');
    return realFindOne(q);
  };
  const service = createFamilyCardRegistryService({
    collection, secret: 'test-registry-secret', retryDelayMs: 0,
  });
  const saved = await service.save(saveBody(HEAD_A), DEVICE);
  assert.equal(saved.status, 201);
  assert.ok(calls >= 2, 'retried after transient failure');
});

test('hanging Mongo save returns exact store_timeout, never hangs', async () => {
  const hanging = {
    async createIndex() { return 'idx'; },
    findOne() { return new Promise(() => {}); },
  };
  const service = createFamilyCardRegistryService({
    collection: hanging, secret: 'test-registry-secret',
    storeTimeoutMs: 25, retryDelayMs: 0,
  });
  const saved = await service.save(saveBody(HEAD_A), DEVICE);
  assert.equal(saved.status, 503);
  assert.equal(saved.payload.code, 'store_timeout');
  assert.match(saved.payload.error, /save timed out on server/);
  assert.match(saved.payload.error, /Press Auto-Fill again/);
});

test('mongo not configured is exact, distinct from unreachable', async () => {
  const service = createFamilyCardRegistryService({
    getCollection: async () => null, secret: 'x', retryDelayMs: 0,
  });
  const saved = await service.save(saveBody(HEAD_A), DEVICE);
  assert.equal(saved.status, 503);
  assert.match(saved.payload.error, /not configured on the backend/);
});

test('v466 submitted-by device assigned + server bhata, masked, dates/helping', async () => {
  const { collection, service } = makeService();
  const actor = { type: 'device', id: 'device-test-9', name: 'Assigned Device Name' };
  const body = saveBody(HEAD_A, {
    status: 'autofill',
    bhata_user: {
      id: 20485, username: 'test.enumerator', fullName: 'Server Full Name',
      role: 'enumerator', mobile: '01700000608', area: 'Test Union',
      password: 'must-strip',
    },
    family: {
      head: { name_en: 'TEST', mobile: '01800000123', mfs_provider_id: 680 },
      family_members: [{ name_en: 'M1' }], ward_no: '8',
      village: 'Test Village', post_code: '7010',
    },
  });
  const saved = await service.save(body, actor);
  assert.equal(saved.status, 201);
  const rawJson = JSON.stringify([...collection.docs.values()][0]);
  assert.ok(!rawJson.includes('Assigned Device Name'), 'assigned name encrypted');
  assert.ok(!rawJson.includes('Server Full Name'), 'server name encrypted');
  assert.ok(!rawJson.includes('01700000608'), 'bhata mobile never plaintext');
  assert.ok(!rawJson.includes('01800000123'), 'head mobile encrypted at rest');
  const list = await service.adminList({});
  const row = list.payload.families[0];
  assert.equal(row.submitted_by.device_assigned_name, 'Assigned Device Name');
  assert.equal(row.submitted_by.device_id, 'device-test-9');
  assert.equal(row.submitted_by.bhata_full_name, 'Server Full Name');
  assert.equal(row.submitted_by.bhata_username, 'test.enumerator');
  assert.equal(row.submitted_by.bhata_user_id, '20485');
  assert.equal(row.submitted_by.bhata_mobile_masked, '••••0608');
  assert.equal(row.submitted_by.bhata_role, 'enumerator');
  assert.ok(row.first_saved_at && row.last_saved_at);
  assert.equal(row.submitted_at, null);
  assert.equal(row.helping.member_count, 2);
  assert.equal(row.helping.ward_no, '8');
  assert.equal(row.head_mobile, '01800000123');
  assert.equal(row.helping.head_mobile, '01800000123');
  assert.equal(row.helping.head_mobile_masked, '••••0123');
  assert.equal(row.mfs_provider_id, '680');
  assert.equal(row.mfs_provider_name, 'নগদ (Nagad)');
  assert.equal(row.helping.mfs_provider_name, 'নগদ (Nagad)');
  assert.equal(row.helping.pmt_score, 840);
  assert.ok(!JSON.stringify(list.payload).includes('01700000608'));
  // Submit overwrite keeps both names + first date, sets submitted date.
  const sub = await service.save(saveBody(HEAD_A, { status: 'submitted' }), actor);
  assert.equal(sub.payload.saved.submitted_by.bhata_full_name, 'Server Full Name');
  assert.ok(sub.payload.saved.submitted_at);
  assert.equal(sub.payload.saved.first_saved_at, row.first_saved_at);
  const profile = await service.adminGet(row.id);
  assert.equal(profile.payload.profile.submitted_by.device_assigned_name,
    'Assigned Device Name');
  assert.equal(profile.payload.profile.bhata_user.mobile, '••••0608',
    'profile bhata mobile masked');
  assert.equal(profile.payload.profile.head_mobile, '01800000123');
  assert.equal(profile.payload.profile.helping.head_mobile, '01800000123');
  assert.equal(profile.payload.profile.mfs_provider_name, 'নগদ (Nagad)');
});

test('admin thumb returns applicant photo bytes, exact 404 without', async () => {
  const { service } = makeService();
  await service.save(saveBody(HEAD_A), DEVICE);
  const list = await service.adminList({});
  const thumb = await service.adminThumb(list.payload.families[0].id);
  assert.equal(thumb.status, 200);
  assert.equal(thumb.payload.mimeType, 'image/jpeg');
  assert.ok(thumb.payload.data.length > 0);
  const { service: empty } = makeService();
  await empty.save(saveBody(HEAD_A, { photos: { head: [], other: [], pulled: [] } }), DEVICE);
  const list2 = await empty.adminList({});
  const none = await empty.adminThumb(list2.payload.families[0].id);
  assert.equal(none.status, 404);
  assert.equal(none.payload.code, 'no_photo');
});

test('fast list/thumb: thumbBlob saved, legacy label+thumb self-heal once', async () => {
  const { collection, service } = makeService();
  await service.save(saveBody(HEAD_A), DEVICE);
  const raw = [...collection.docs.values()][0];
  assert.ok(raw.thumbBlob, 'applicant-only thumbBlob stored encrypted');
  assert.ok(!JSON.stringify(raw).includes('/9j/4AAQ'), 'no plaintext photo');
  // Legacy record: no label, no thumbBlob. First list/thumb
  // decrypt full payload once and self-heal both small blobs.
  delete raw.labelBlob;
  delete raw.thumbBlob;
  const list = await service.adminList({});
  assert.equal(list.payload.families[0].head_nid, HEAD_A.head_nid);
  assert.ok(raw.labelBlob, 'label self-healed for fast later lists');
  const thumb = await service.adminThumb(list.payload.families[0].id);
  assert.equal(thumb.status, 200);
  assert.ok(raw.thumbBlob, 'thumbBlob self-healed for fast later thumbs');
  // Fast path needs no full blob at all.
  delete raw.blob;
  const list2 = await service.adminList({});
  assert.equal(list2.payload.families[0].head_nid, HEAD_A.head_nid);
  const thumb2 = await service.adminThumb(list.payload.families[0].id);
  assert.equal(thumb2.status, 200);
});

test('application id + PMT score exact visible, preserved on snapshot', async () => {
  const { service } = makeService();
  await service.save(saveBody(HEAD_A, {
    result: { status: 'submitted', applicationId: 'app-77', score: '812' },
  }), DEVICE);
  let list = await service.adminList({});
  assert.equal(list.payload.families[0].application_id, 'app-77');
  assert.equal(list.payload.families[0].helping.pmt_score, 812);
  const profile = await service.adminGet(list.payload.families[0].id);
  assert.equal(profile.payload.profile.application_id, 'app-77');
  assert.equal(profile.payload.profile.helping.pmt_score, 812);
  // Autofill snapshot without IDs/score never erases them.
  await service.save(saveBody(HEAD_A, {
    status: 'autofill', draft_id: '', family_id: '',
    result: { status: 'autofill', applicationId: '', score: null },
  }), DEVICE);
  list = await service.adminList({});
  assert.equal(list.payload.families[0].application_id, 'app-77');
  assert.equal(list.payload.families[0].family_id, 'fam-1');
  assert.equal(list.payload.families[0].draft_id, 'draft-1');
  assert.equal(list.payload.families[0].helping.pmt_score, 812);
});

test('registry indexes are ensured once across fresh collection objects', async () => {
  const { resetMongoIndexCacheForTests } = await import('../src/mongo.mjs');
  resetMongoIndexCacheForTests();
  let createIndexCalls = 0;
  let collectionObjects = 0;
  const service = createFamilyCardRegistryService({
    secret: 'test-registry-secret',
    getCollection: async () => {
      collectionObjects += 1;
      // getMongoCollection returns a fresh object per operation; the
      // old WeakSet therefore retriggered all four indexes every time.
      return {
        namespace: 'gemini_gateway.family_card_families',
        async createIndex() { createIndexCalls += 1; return 'idx'; },
        async findOne() { return null; },
      };
    },
  });
  assert.equal((await service.check({ ...HEAD_A })).status, 200);
  assert.equal((await service.check({ ...HEAD_A })).status, 200);
  assert.equal((await service.check({ ...HEAD_B })).status, 200);
  // Index creation is fire-and-forget; let its promises settle.
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(collectionObjects, 3);
  assert.equal(createIndexCalls, 4);
  resetMongoIndexCacheForTests();
});

test('v470 submitted source/warning exposed in list/profile and preserved', async () => {
  const { service } = makeService();
  const warning = 'submitted website read-back failed — HTTP 404 '
    + 'for 1234567890123';
  await service.save(saveBody(HEAD_A, {
    family: {
      head: { nid: HEAD_A.head_nid, dob: HEAD_A.head_dob, name_en: 'TEST' },
      family_members: [],
      _submitted_source470: {
        data_source: 'panel-fallback',
        readback_source: '',
        photo_sources: {
          image: 'panel-fallback', signature: 'missing',
          house_image: 'website-submitted-readback', evil: 'panel-fallback',
        },
        fallback_fields: ['head.village', 'bad field', 'head.village'],
        warning,
      },
    },
    result: {
      status: 'submitted', score: 840,
      submitted_data_source470: 'panel-fallback',
      submitted_photo_sources470: {
        image: 'panel-fallback', signature: 'missing',
        house_image: 'website-submitted-readback',
      },
      submitted_readback470: {
        ok: false, mismatch: false, source: '', warning,
        fallback_fields: ['head.village'],
      },
    },
  }), DEVICE);

  let list = await service.adminList({});
  let source = list.payload.families[0].submitted_data_source;
  assert.equal(source.data_source, 'panel-fallback');
  assert.match(source.warning, /read-back failed/);
  assert.ok(!source.warning.includes('1234567890123'),
    'long digit runs masked in warning');
  assert.deepEqual(source.fallback_fields, ['head.village']);
  assert.deepEqual(source.photo_sources, {
    image: 'panel-fallback', signature: 'missing',
    house_image: 'website-submitted-readback',
  });
  assert.equal(source.readback_ok, false);

  const profile = await service.adminGet(list.payload.families[0].id);
  assert.deepEqual(profile.payload.profile.submitted_data_source, source);

  // Later Auto-Fill snapshot cannot downgrade submitted status or
  // erase the exact source/warning.
  await service.save(saveBody(HEAD_A, {
    status: 'autofill', draft_id: '', family_id: '',
    result: { status: 'autofill', score: null },
  }), DEVICE);
  list = await service.adminList({});
  assert.equal(list.payload.families[0].status, 'submitted');
  source = list.payload.families[0].submitted_data_source;
  assert.equal(source.data_source, 'panel-fallback');
  assert.match(source.warning, /read-back failed/);
});

test('v470 submitted source label backfills once, bounded pending exact', async () => {
  const { encryptJsonBlob } = await import('../src/mongo.mjs');
  const { collection, service } = makeService();
  await service.save(saveBody(HEAD_A, {
    result: {
      status: 'submitted', score: 840,
      submitted_data_source470: 'website-readback+panel-fallback',
      submitted_photo_sources470: {
        image: 'website-submitted-readback',
        signature: 'panel-fallback',
        house_image: 'website-submitted-readback',
      },
      submitted_readback470: {
        ok: true, mismatch: false, source: 'applied read-back',
        warning: 'website read-back lacked signature photo',
        fallback_fields: ['head.village'],
      },
    },
  }), DEVICE);
  const doc = [...collection.docs.values()][0];
  // Older label: no submitted-source fields/check flag.
  doc.labelBlob = encryptJsonBlob({
    head_nid: HEAD_A.head_nid, ids_checked: true,
    pmt_score_checked: 999,
    helping: { member_count: 1, pmt_score: 840 },
    submitted_by: { device_assigned_name: 'KeepMe' },
  }, 'test-registry-secret');
  let labelWrites = 0;
  const originalUpdateOne = collection.updateOne.bind(collection);
  collection.updateOne = async (query, update, options) => {
    if (update?.$set?.labelBlob) labelWrites += 1;
    return originalUpdateOne(query, update, options);
  };
  let list = await service.adminList({});
  assert.equal(
    list.payload.families[0].submitted_data_source.data_source,
    'website-readback+panel-fallback');
  assert.equal(
    list.payload.families[0].submitted_data_source.readback_source,
    'applied read-back');
  assert.equal(labelWrites, 1);
  list = await service.adminList({});
  assert.equal(labelWrites, 1, 'healed source label not backfilled again');
});

test('head phone + MFS provider variants, invalid missing, stale label backfill once', async () => {
  const { encryptJsonBlob } = await import('../src/mongo.mjs');
  const { collection, service } = makeService();
  await service.save(saveBody(HEAD_A, {
    family: {
      head: {
        name_en: 'TEST', mobile: '+880 1812-345678',
        mfs_name: 'বিকাশ',
      },
      family_members: [],
    },
  }), DEVICE);
  let list = await service.adminList({});
  assert.equal(list.payload.families[0].head_mobile, '01812345678');
  assert.equal(list.payload.families[0].mfs_provider_id, '679');
  assert.equal(list.payload.families[0].mfs_provider_name, 'বিকাশ (Bkash)');

  // Older label: masked phone only, no provider/check flags.
  const doc = [...collection.docs.values()][0];
  doc.labelBlob = encryptJsonBlob({
    head_nid: HEAD_A.head_nid, ids_checked: true,
    pmt_score_checked: 999, submitted_source_checked: 1,
    helping: {
      member_count: 1, pmt_score: 840,
      head_mobile_masked: '••••5678',
    },
  }, 'test-registry-secret');
  let labelWrites = 0;
  const originalUpdateOne = collection.updateOne.bind(collection);
  collection.updateOne = async (query, update, options) => {
    if (update?.$set?.labelBlob) labelWrites += 1;
    return originalUpdateOne(query, update, options);
  };
  list = await service.adminList({});
  assert.equal(list.payload.families[0].head_mobile, '01812345678');
  assert.equal(list.payload.families[0].mfs_provider_name, 'বিকাশ (Bkash)');
  assert.equal(labelWrites, 1);
  list = await service.adminList({});
  assert.equal(labelWrites, 1, 'healed phone/provider label not backfilled again');

  // Invalid phone/provider stays missing, never invented.
  const invalid = makeService();
  await invalid.service.save(saveBody(HEAD_B, {
    family: {
      head: { name_en: 'TEST', mobile: '12345', mfs_provider_id: 999 },
      family_members: [],
    },
  }), DEVICE);
  const invalidList = await invalid.service.adminList({});
  assert.equal(invalidList.payload.families[0].head_mobile, '');
  assert.equal(invalidList.payload.families[0].mfs_provider_id, '');
  assert.equal(invalidList.payload.families[0].mfs_provider_name, '');
  const invalidProfile = await invalid.service.adminGet(
    invalidList.payload.families[0].id);
  assert.equal(invalidProfile.payload.profile.head_mobile, '');
  assert.equal(invalidProfile.payload.profile.mfs_provider_name, '');
});

// --- Timeout budgets: save 2x25s+0.4s, check 2x12s+0.4s ---------
test('timeout defaults: save attempt 25s total 50.4s, check 12s total 24.4s', async () => {
  const mod = await import('../src/family-card-registry.mjs');
  assert.equal(mod.FAMILY_CARD_REGISTRY_SAVE_TIMEOUT_MS, 25_000);
  assert.equal(mod.FAMILY_CARD_REGISTRY_CHECK_TIMEOUT_MS, 12_000);
  assert.equal(mod.FAMILY_CARD_REGISTRY_RETRY_DELAY_MS, 400);
  assert.equal(
    mod.FAMILY_CARD_REGISTRY_SAVE_TIMEOUT_MS * 2
      + mod.FAMILY_CARD_REGISTRY_RETRY_DELAY_MS, 50_400,
    'save retryOnce total budget inside panel 60s fetch');
  assert.equal(
    mod.FAMILY_CARD_REGISTRY_CHECK_TIMEOUT_MS * 2
      + mod.FAMILY_CARD_REGISTRY_RETRY_DELAY_MS, 24_400);
});

test('check/save hanging store retries once, label names total budget', async () => {
  for (const [action, options] of [
    ['check', { checkTimeoutMs: 400 }],
    ['save', { saveTimeoutMs: 400 }],
  ]) {
    let calls = 0;
    const hanging = {
      async createIndex() { return 'idx'; },
      findOne() { calls += 1; return new Promise(() => {}); },
    };
    const service = createFamilyCardRegistryService({
      collection: hanging, secret: 'test-registry-secret',
      retryDelayMs: 300, ...options,
    });
    const started = Date.now();
    const out = action === 'check'
      ? await service.check({ ...HEAD_A })
      : await service.save(saveBody(HEAD_A), DEVICE);
    const elapsed = Date.now() - started;
    assert.equal(calls, 2, `${action} one retry`);
    assert.ok(elapsed >= 1000, `${action} waited both attempts + delay`);
    assert.equal(out.status, 503);
    assert.equal(out.payload.code, 'store_timeout');
    // Total budget 400*2+300=1100ms -> label 2 seconds (ceil),
    // never the 1-second single-attempt label.
    assert.match(out.payload.error,
      new RegExp(`${action} timed out on server after 2 seconds`));
  }
});

// --- Delta save protocol v1 ---------------------------------------
const PHOTO2 = 'data:image/jpeg;base64,/9j/4AAQSkZJRgABAQ==';
function deltaBaselineBody(head, extra = {}) {
  return saveBody(head, {
    status: 'autofill', source: 'halnagad',
    family: {
      head: { nid: head.head_nid, dob: head.head_dob,
        name_bn: 'টেস্ট নাম', name_en: 'TEST',
        mobile: '01800000111', mfs_provider_id: 679 },
      village: 'Test Village', ward_no: '8',
      programme: { selected: ['p1'] },
      pmt: { floor: 'tin', rooms: 2 },
      cash: { food: 1500, clothing: 0 },
      bank: { bank_name: 'Sonali Bank' },
      address: { present: 'Chapra', permanent: 'Chapra' },
      family_members: [{ name_en: 'MEMBER ONE', age: 40 }],
    },
    photos: {
      head: [{ name: 'Card.jpg', base64: '/9j/4AAQ' }],
      other: [],
      pulled: [
        { slot: 'image', name: 'a.jpg', dataUrl: PHOTO, hash: 'hash-image-1' },
        { slot: 'signature', name: 's.jpg', dataUrl: PHOTO, hash: 'hash-sig-1' },
        { slot: 'house_image', name: 'h.jpg', dataUrl: PHOTO, hash: 'hash-house-1' },
      ],
    },
    result: { status: 'autofill', score: 840, note: 'keep-me' },
    bhata_user: { id: 7, username: 'enum.one', fullName: 'Enum One' },
    ...extra,
  });
}
function deltaBody(head, delta, extra = {}) {
  return {
    ...head, status: 'consent',
    delta: { version: 1, changed_paths: [], removed_paths: [],
      photo_slots: [], ...delta },
    ...extra,
  };
}

test('delta one field merges, unchanged family/photos/IDs/source preserved', async () => {
  const { service } = makeService();
  const first = await service.save(deltaBaselineBody(HEAD_A), DEVICE);
  assert.equal(first.status, 201, 'first save full payload accepted');
  assert.equal(first.payload.delta.applied, false);
  const saved = await service.save(deltaBody(HEAD_A,
    { changed_paths: ['head.mobile'] },
    { family: { head: { mobile: '01800000222' } } }), DEVICE);
  assert.equal(saved.status, 200);
  assert.equal(saved.payload.created, false);
  assert.equal(saved.payload.delta.applied, true);
  assert.deepEqual(saved.payload.delta.changed_paths, ['head.mobile']);
  assert.equal(saved.payload.saved.status, 'consent');
  assert.equal(saved.payload.saved.draft_id, 'draft-1', 'ID preserved');
  assert.equal(saved.payload.saved.family_id, 'fam-1', 'ID preserved');
  assert.equal(saved.payload.saved.source, 'halnagad', 'source preserved');
  assert.equal(saved.payload.saved.photo_count, 4, 'photos preserved');
  const check = await service.check({ ...HEAD_A });
  const fam = check.payload.saved.family;
  assert.equal(fam.head.mobile, '01800000222', 'changed field applied');
  assert.equal(fam.head.name_en, 'TEST', 'unchanged head field kept');
  assert.equal(fam.village, 'Test Village');
  assert.deepEqual(fam.programme, { selected: ['p1'] });
  assert.deepEqual(fam.pmt, { floor: 'tin', rooms: 2 });
  assert.deepEqual(fam.cash, { food: 1500, clothing: 0 });
  assert.deepEqual(fam.bank, { bank_name: 'Sonali Bank' });
  assert.deepEqual(fam.address, { present: 'Chapra', permanent: 'Chapra' });
  assert.equal(fam.family_members[0].name_en, 'MEMBER ONE');
  assert.equal(check.payload.saved.photos.pulled.length, 3);
  assert.equal(check.payload.saved.result.note, 'keep-me',
    'result preserved');
  assert.equal(check.payload.saved.result.score, undefined,
    'stale score dropped when delta carries no score');
});

test('delta one photo replace + removal exact, other slots preserved', async () => {
  const { service } = makeService();
  await service.save(deltaBaselineBody(HEAD_A), DEVICE);
  const saved = await service.save(deltaBody(HEAD_A, {
    photo_slots: [
      { category: 'pulled', slot: 'signature', action: 'replace',
        hash: 'hash-sig-2' },
      { category: 'pulled', slot: 'house_image', action: 'remove' },
      { category: 'pulled', slot: 'missing_slot', action: 'remove' },
    ],
  }, {
    photos: { pulled: [{ slot: 'signature', name: 's2.jpg',
      dataUrl: PHOTO2, hash: 'hash-sig-2' }] },
  }), DEVICE);
  assert.equal(saved.status, 200);
  assert.equal(saved.payload.saved.photo_count, 3,
    'one removed, replace keeps count, missing remove is no-op');
  const check = await service.check({ ...HEAD_A });
  const pulled = check.payload.saved.photos.pulled;
  assert.deepEqual(pulled.map((x) => x.slot), ['image', 'signature'],
    'slot order preserved, house removed');
  assert.equal(pulled[0].dataUrl, PHOTO, 'unchanged photo kept');
  assert.equal(pulled[1].dataUrl, PHOTO2, 'changed photo replaced');
  assert.equal(check.payload.saved.photos.head.length, 1,
    'head category photo kept');
  // New slot appends; name-only identity works for slotless photos.
  const appended = await service.save(deltaBody(HEAD_A, {
    photo_slots: [
      { category: 'other', slot: 'member_photo', action: 'replace' },
      { category: 'head', name: 'Card.jpg', action: 'remove' },
    ],
  }, {
    photos: { other: [{ slot: 'member_photo', dataUrl: PHOTO2 }] },
  }), DEVICE);
  assert.equal(appended.status, 200);
  const after = await service.check({ ...HEAD_A });
  assert.equal(after.payload.saved.photos.other[0].slot, 'member_photo');
  assert.equal(after.payload.saved.photos.head.length, 0);
});

test('delta member array replaces whole, removed path deletes exact', async () => {
  const { service } = makeService();
  await service.save(deltaBaselineBody(HEAD_A), DEVICE);
  const saved = await service.save(deltaBody(HEAD_A, {
    changed_paths: ['family_members'],
    removed_paths: ['head.mobile', 'cash.clothing'],
  }, {
    family: { family_members: [
      { name_en: 'MEMBER TWO', age: 41 },
      { name_en: 'MEMBER THREE', age: 12 },
    ] },
  }), DEVICE);
  assert.equal(saved.status, 200);
  const check = await service.check({ ...HEAD_A });
  const fam = check.payload.saved.family;
  assert.deepEqual(fam.family_members.map((m) => m.name_en),
    ['MEMBER TWO', 'MEMBER THREE'], 'whole member array replaced');
  assert.equal(fam.head.mobile, undefined,
    'removed mobile not re-added by preservation');
  assert.equal(fam.head.name_en, 'TEST');
  assert.deepEqual(fam.cash, { food: 1500 });
});

test('delta no-change succeeds and only status moves', async () => {
  const { collection, service } = makeService();
  await service.save(deltaBaselineBody(HEAD_A), DEVICE);
  const before = await service.check({ ...HEAD_A });
  const saved = await service.save(
    deltaBody(HEAD_A, {}, { status: 'draft-ready' }), DEVICE);
  assert.equal(saved.status, 200);
  assert.equal(saved.payload.saved.status, 'draft-ready');
  assert.equal(collection.docs.size, 1);
  const after = await service.check({ ...HEAD_A });
  assert.deepEqual(after.payload.saved.family, before.payload.saved.family);
  assert.deepEqual(after.payload.saved.photos, before.payload.saved.photos);
});

test('delta without baseline is exact 409, creates nothing', async () => {
  const { collection, service } = makeService();
  const saved = await service.save(deltaBody(HEAD_A,
    { changed_paths: ['head.mobile'] },
    { family: { head: { mobile: '01800000222' } } }), DEVICE);
  assert.equal(saved.status, 409);
  assert.equal(saved.payload.code, 'delta_baseline_missing');
  assert.match(saved.payload.error, /Resend the full family/);
  assert.equal(collection.docs.size, 0, 'no partial record created');
});

test('submitted full overwrite exact; delta after submitted keeps status', async () => {
  const { service } = makeService();
  await service.save(deltaBaselineBody(HEAD_A), DEVICE);
  await service.save(deltaBody(HEAD_A,
    { changed_paths: ['head.mobile'] },
    { family: { head: { mobile: '01800000222' } } }), DEVICE);
  const submitted = await service.save(saveBody(HEAD_A, {
    status: 'submitted',
    family: { head: { nid: HEAD_A.head_nid, dob: HEAD_A.head_dob,
      name_en: 'FINAL' }, family_members: [] },
    photos: { head: [], other: [],
      pulled: [{ slot: 'image', dataUrl: PHOTO2 }] },
    result: { status: 'submitted', score: 900 },
  }), DEVICE);
  assert.equal(submitted.status, 200);
  assert.equal(submitted.payload.saved.status, 'submitted');
  let check = await service.check({ ...HEAD_A });
  assert.equal(check.payload.saved.family.head.name_en, 'FINAL');
  assert.equal(check.payload.saved.family.village, undefined,
    'full overwrite drops fields absent from submitted payload');
  assert.equal(check.payload.saved.photos.pulled.length, 1,
    'full overwrite drops absent photos');
  // Delta snapshot after submitted merges data, never downgrades.
  const after = await service.save(deltaBody(HEAD_A,
    { changed_paths: ['village'] },
    { status: 'autofill', family: { village: 'New Village' } }), DEVICE);
  assert.equal(after.status, 200);
  assert.equal(after.payload.saved.status, 'submitted',
    'submitted status preserved');
  check = await service.check({ ...HEAD_A });
  assert.equal(check.payload.saved.family.village, 'New Village');
  assert.equal(check.payload.saved.result.score, 900,
    'submitted score preserved by delta');
  // Delta may never carry the submitted status itself.
  const bad = await service.save(deltaBody(HEAD_A,
    { changed_paths: ['village'] },
    { status: 'submitted', family: { village: 'X' } }), DEVICE);
  assert.equal(bad.status, 400);
  assert.equal(bad.payload.code, 'delta_submitted_requires_full');
});

test('delta ID conflict exact, other family unchanged', async () => {
  const { collection, service } = makeService();
  await service.save(deltaBaselineBody(HEAD_A), DEVICE);
  await service.save(deltaBaselineBody(HEAD_B,
    { draft_id: 'draft-b', family_id: 'fam-b' }), DEVICE);
  const conflict = await service.save(deltaBody(HEAD_B,
    { changed_paths: ['head.mobile'] },
    { draft_id: 'draft-1',
      family: { head: { mobile: '01800000999' } } }), DEVICE);
  assert.equal(conflict.status, 409);
  assert.equal(conflict.payload.code, 'id_conflict');
  assert.equal(conflict.payload.conflict_head_name_en, 'TEST');
  const checkB = await service.check({ ...HEAD_B });
  assert.equal(checkB.payload.saved.family.head.mobile, '01800000111',
    'conflicting delta not applied');
  assert.equal(collection.docs.size, 2);
  // Delta for a head with no baseline but another family's ID:
  // conflict wins over baseline-missing.
  const headC = { head_nid: '20001234567890789', head_dob: '2000-05-06' };
  const conflictC = await service.save(deltaBody(headC,
    { changed_paths: ['head.mobile'] },
    { family_id: 'fam-1',
      family: { head: { mobile: '01800000999' } } }), DEVICE);
  assert.equal(conflictC.status, 409);
  assert.equal(conflictC.payload.code, 'id_conflict');
});

test('delta validation: paths, pollution, undeclared data, photo slots', async () => {
  const { service } = makeService();
  await service.save(deltaBaselineBody(HEAD_A), DEVICE);
  const bad = [
    [{ changed_paths: ['__proto__.polluted'] },
      { family: { head: {} } }],
    [{ changed_paths: ['head.constructor'] },
      { family: { head: { constructor: 'x' } } }],
    [{ changed_paths: ['family_members.0.name_en'] },
      { family: { family_members: [{ name_en: 'X' }] } }],
    [{ changed_paths: ['head.mobile'] },
      { family: { head: { mobile: '01800000222', name_en: 'SNEAK' } } }],
    [{ changed_paths: ['head.mobile', 'village'] },
      { family: { head: { mobile: '01800000222' } } }],
    [{ changed_paths: ['head'], removed_paths: ['head.mobile'] },
      { family: { head: { name_en: 'X' } } }],
    [{ removed_paths: ['head.mobile'] },
      { family: { head: { mobile: '01800000222' } } }],
    [{ photo_slots: [{ category: 'pulled', slot: 'image',
        action: 'replace' }] }, {}],
    [{}, { photos: { pulled: [{ slot: 'image', dataUrl: PHOTO2 }] } }],
    [{ photo_slots: [{ category: 'pulled', slot: 'image',
        action: 'remove' }] },
      { photos: { pulled: [{ slot: 'image', dataUrl: PHOTO2 }] } }],
    [{ changed_paths: ['family_members'] },
      { family: { family_members: { name_en: 'not-array' } } }],
  ];
  for (const [delta, extra] of bad) {
    const out = await service.save(deltaBody(HEAD_A, delta, extra), DEVICE);
    assert.equal(out.status, 400, JSON.stringify(delta));
  }
  assert.equal({}.polluted, undefined, 'no prototype pollution');
  const version = await service.save(
    { ...HEAD_A, status: 'consent', delta: { version: 2 } }, DEVICE);
  assert.equal(version.status, 400);
  const flagOnly = await service.save(
    { ...HEAD_A, status: 'consent', delta: true }, DEVICE);
  assert.equal(flagOnly.status, 400);
  const check = await service.check({ ...HEAD_A });
  assert.equal(check.payload.saved.family.head.mobile, '01800000111',
    'invalid deltas changed nothing');
});

test('delta result shallow merge + removed keys + explicit score', async () => {
  const { service } = makeService();
  await service.save(deltaBaselineBody(HEAD_A), DEVICE);
  const saved = await service.save(deltaBody(HEAD_A, {
    changed_paths: ['pmt.rooms'],
    removed_result_keys: ['note'],
  }, {
    family: { pmt: { rooms: 3 } },
    result: { score: 855, stage: 'consent' },
  }), DEVICE);
  assert.equal(saved.status, 200);
  const check = await service.check({ ...HEAD_A });
  assert.equal(check.payload.saved.family.pmt.rooms, 3);
  assert.equal(check.payload.saved.family.pmt.floor, 'tin',
    'unchanged PMT leaf kept');
  assert.equal(check.payload.saved.result.score, 855,
    'explicit delta score kept');
  assert.equal(check.payload.saved.result.stage, 'consent');
  assert.equal(check.payload.saved.result.note, undefined,
    'removed result key deleted');
  assert.equal(check.payload.saved.result.status, 'autofill',
    'unchanged result key kept');
});
