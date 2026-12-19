// Family Card PMT calculation/display tests. Synthetic shape only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculateFamilyPmtScore,
  familyPmtDisplayRows,
} from '../src/family-card-pmt.mjs';
import { createFamilyCardRegistryService } from '../src/family-card-registry.mjs';

function sampleFamily() {
  return {
    head: {
      age: 61,
      education_status_id: 190,
      no_of_room_name: '২',
      no_of_room: 502,
      pmt_kitchen: 297,
      pmt_dining: 292,
      pmt_land: 405,
      pmt_ownership: 572,
      pmt_occupation: 402,
      pmt_lpg: 590,
      pmt_diesel: 596,
      pmt_remittance: 276,
      pmt_water: 399,
      pmt_latrine: 386,
      pmt_electricity: 568,
      pmt_fuel: 550,
      pmt_assets: [435, 559, 563, 561, 591, 592],
      pmt_assets_explicit: true,
      pmt_floor: 537,
      pmt_wall: 338,
      pmt_roof: 396,
    },
    family_members: [
      { relation: 'Husband', relationship_id: 159, age: 55, education_status_id: 190 },
      { relation: 'Son', relationship_id: 160, age: 17, education_status_id: 90 },
    ],
    form_defaults: {
      total_members: 3,
      children_under_18: 1,
      area_type_id: 1,
      is_ethnic: 0,
      pmt: {
        22: 402, 25: 405, 29: 276, 30: 338, 33: 292, 36: 297,
        40: 399, 41: 386, 47: [435, 559, 563, 561, 591, 592],
        393: 396, 500: 502, 536: 537, 548: 550, 567: 568,
        571: 572, 579: 590, 595: 596,
      },
    },
  };
}

test('PMT score calculates from saved answers when score is null shape', () => {
  assert.equal(calculateFamilyPmtScore(sampleFamily()), 826);
  const rows = familyPmtDisplayRows(sampleFamily());
  assert.equal(rows.length, 24);
  assert.deepEqual(rows.find((row) => row.qid === 500), {
    qid: 500,
    question: 'খানায় মোট রুম/কক্ষ সংখ্যা',
    answer: '২',
  });
  assert.match(rows.find((row) => row.qid === 47).answer, /মোবাইল ফোন/);
  assert.equal(rows.find((row) => row.qid === 536).answer,
    'ঢালাই (সিমেন্ট/কংক্রিট/ইট /পোড়ামাটি)');
});

test('incomplete manual PMT answers are not guessed', () => {
  const family = sampleFamily();
  delete family.head.pmt_floor;
  delete family.form_defaults.pmt[536];
  assert.equal(calculateFamilyPmtScore(family), null);
  assert.equal(familyPmtDisplayRows(family).some((row) => row.qid === 536), false);
});

class FakeCollection {
  constructor() { this.docs = new Map(); }
  async createIndex() { return 'idx'; }
  async countDocuments() { return this.docs.size; }
  async findOne(query) {
    for (const doc of this.docs.values()) {
      if (Object.entries(query).every(([k, v]) => doc[k] === v
        || (v && Array.isArray(v.$in)
          && Array.isArray(doc[k]) && doc[k].some((x) => v.$in.includes(x))))) {
        return structuredClone(doc);
      }
    }
    return null;
  }
  find() {
    let rows = [...this.docs.values()];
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
      if (doc._id === query._id) {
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

test('registry calculates missing score, preserves provided score, returns PMT rows', async () => {
  const service = createFamilyCardRegistryService({
    collection: new FakeCollection(),
    secret: 'test-pmt-secret',
  });
  const identity = { head_nid: '19651234567890123', head_dob: '1965-01-01' };
  const actor = { type: 'device', id: 'device-pmt-test' };
  await service.save({
    ...identity,
    status: 'submitted',
    family: sampleFamily(),
    result: { score: null },
  }, actor);
  let list = await service.adminList({});
  assert.equal(list.payload.families[0].helping.pmt_score, 826);
  let profile = await service.adminGet(list.payload.families[0].id);
  assert.equal(profile.payload.profile.pmt_score, 826);
  assert.equal(profile.payload.profile.pmt_rows.length, 24);
  assert.equal(profile.payload.profile.pmt_rows
    .find((row) => row.qid === 500).answer, '২');

  await service.save({
    ...identity,
    status: 'submitted',
    family: sampleFamily(),
    result: { score: 812 },
  }, actor);
  list = await service.adminList({});
  assert.equal(list.payload.families[0].helping.pmt_score, 812);
  profile = await service.adminGet(list.payload.families[0].id);
  assert.equal(profile.payload.profile.pmt_score, 812);
});
