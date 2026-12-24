// Family Card family registry (v4.9.455, Atik approved 2026-12-18).
//
// Save-all-info checker: on Request finish the panel saves the full
// family record + photos + Draft/Family ID + status; before a later
// save/upload the panel checks by head NID+DOB exact (and any known
// Draft/Family ID). Same head -> saved family returned for alert/load
// (no repeat entry). Same Draft/Family ID under a different head ->
// conflict, caller must stop. Mongo unavailable -> exact 503, never
// a silent "not found".
//
// Privacy: the full payload (family, photos, result, bhata user) is
// AES-256-GCM encrypted with the existing storage-secret helper
// before MongoDB; no encryption secret = write refused, never
// plaintext. Lookup keys are HMAC-SHA256 hashes (head NID+DOB,
// draft id, family id) keyed by the same server-only secrets, so
// citizen IDs are not stored or logged in plaintext. Credential-like
// fields are stripped by sanitizeSubmissionValue; photo bytes are
// accepted only in the explicit photos slots below, size-capped,
// and live only inside the encrypted blob.
import crypto from 'node:crypto';
import { sanitizeBhataUser } from './devices.mjs';
import {
  calculateFamilyPmtScore,
  familyPmtBreakdown,
  familyPmtDisplayRows,
  PMT_CALCULATION_VERSION,
} from './family-card-pmt.mjs';
import { sanitizeSubmissionValue } from './family-card-submissions.mjs';
import {
  cleanEnvValue,
  decryptJsonBlob,
  encryptJsonBlob,
  ensureMongoIndexesOnce,
  getMongoCollection,
} from './mongo.mjs';

export const FAMILY_CARD_REGISTRY_COLLECTION = 'family_card_families';
// Panel save fetch allows 60s per attempt. Server save budget is
// two 25s attempts + 400ms retry delay = 50.4s total, so a slow
// MongoDB answer returns the exact 503 inside the panel bound
// instead of the old 2x7s budget failing a save that only needed
// more time. Check is two 12s attempts + 400ms = 24.4s total.
// Timeout labels always name the total retry budget, never one
// attempt.
export const FAMILY_CARD_REGISTRY_CHECK_TIMEOUT_MS = 12_000;
export const FAMILY_CARD_REGISTRY_SAVE_TIMEOUT_MS = 25_000;
export const FAMILY_CARD_REGISTRY_RETRY_DELAY_MS = 400;
export const FAMILY_CARD_REGISTRY_DELTA_VERSION = 1;
export const FAMILY_CARD_REGISTRY_MAX_BODY_BYTES = 14 * 1024 * 1024;
export const FAMILY_CARD_REGISTRY_MAX_PAYLOAD_BYTES = 12 * 1024 * 1024;
// Retention approved 2026-12-24: NID/extraction document pictures
// (photos.head + photos.other) are removed after 1 day; the full
// family record, including form photos, is deleted after 3 days.
// Age is from last save (updatedAt), all statuses including submitted.
export const FAMILY_CARD_NID_PHOTO_RETENTION_MS = 24 * 60 * 60 * 1000;
export const FAMILY_CARD_FAMILY_RETENTION_MS = 3 * 24 * 60 * 60 * 1000;

const STATUSES = new Set(['autofill', 'consent', 'draft-ready', 'submitted', 'stopped']);
// (v4.9.459) Stage rank: a later AutoFill snapshot overwrites the
// family data (latest wins) but never downgrades a submitted
// record back to a snapshot stage.
const STATUS_RANK = { stopped: 0, autofill: 1, consent: 2, 'draft-ready': 3, submitted: 4 };
const PHOTO_CATEGORIES = ['head', 'other', 'pulled'];
const MAX_PHOTOS_PER_CATEGORY = 30;
const MAX_PHOTO_CHARS = 4 * 1024 * 1024;
// Admin "Photos" is the three bhata form slots only
// (applicant/signature/house). Stored categories also carry NID
// card uploads and duplicate pulled copies, which made the list
// show 6/7; count distinct canonical slots with bytes instead.
const FORM_PHOTO_SLOT_ALIASES = {
  image: ['image', 'applicant', 'applicant_photo', 'photo'],
  signature: ['signature'],
  house_image: ['house_image', 'house', 'home', 'house_photo'],
};
function formPhotoCount(photos) {
  if (!isPlainObject(photos)) return 0;
  const all = PHOTO_CATEGORIES.flatMap((cat) =>
    (Array.isArray(photos[cat]) ? photos[cat] : [])
      .map((ph) => ({ cat, ph })));
  const hasBytes = (ph) => !!(ph && (ph.dataUrl || ph.base64));
  let count = 0;
  for (const [slot, aliases] of Object.entries(FORM_PHOTO_SLOT_ALIASES)) {
    if (all.some(({ ph }) => hasBytes(ph)
      && aliases.includes(String((ph && ph.slot) || '').toLowerCase()))) {
      count += 1;
    } else if (slot === 'image'
      && all.some(({ cat, ph }) => cat === 'pulled' && hasBytes(ph)
        && !String((ph && ph.slot) || '').trim())) {
      // Legacy pulled applicant photo without a slot stamp.
      count += 1;
    }
  }
  return count;
}

function result(status, payload) { return { status, payload }; }
function errorResult(status, code, error) {
  return result(status, { ok: false, error, code });
}
function validationError(error) {
  return errorResult(400, 'validation_error', error);
}
function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function digitsOnly(v) {
  return String(v ?? '')
    .replace(/[০-৯]/g, (d) => '০১২৩৪৫৬৭৮৯'.indexOf(d))
    .replace(/\D+/g, '');
}
export function parseHeadIdentity(body) {
  if (!isPlainObject(body)) return null;
  const nid = digitsOnly(body.head_nid ?? body.headNid ?? body.nid);
  const dobRaw = String(body.head_dob ?? body.headDob ?? body.dob ?? '').trim();
  const dobDigits = digitsOnly(dobRaw);
  let dob = '';
  const iso = dobRaw.match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (iso) dob = iso[0];
  else if (/^\d{8}$/.test(dobDigits)) {
    // DDMMYYYY (panel display order) only when unambiguous year last.
    dob = `${dobDigits.slice(4)}-${dobDigits.slice(2, 4)}-${dobDigits.slice(0, 2)}`;
  }
  if (![10, 13, 17].includes(nid.length) || !dob) return null;
  const [y, m, d] = dob.split('-').map(Number);
  const dt = new Date(Date.UTC(y, m - 1, d));
  if (dt.getUTCFullYear() !== y || dt.getUTCMonth() !== m - 1
    || dt.getUTCDate() !== d || y < 1900 || y > new Date().getUTCFullYear()) {
    return null;
  }
  // 17-digit NID must start with the DOB birth year (panel rule).
  if (nid.length === 17 && !nid.startsWith(String(y))) return null;
  return { nid, dob };
}
function parseRecordId(v) {
  if (v === undefined || v === null || v === '') return '';
  if (typeof v !== 'string' && typeof v !== 'number') return null;
  const id = String(v).trim();
  if (!id) return '';
  if (id.length > 128 || !/^[\p{L}\p{N}][\p{L}\p{N}._/-]*$/u.test(id)) return null;
  return id;
}
function registrySecrets(env, options) {
  const secrets = [];
  const add = (v) => {
    const s = cleanEnvValue(v || '');
    if (s && !secrets.includes(s)) secrets.push(s);
  };
  if (options.secret) add(options.secret);
  for (const name of [
    'FAMILY_CARD_SUBMISSION_SECRET', 'COOKIE_ENCRYPTION_SECRET',
    'SESSION_SECRET', 'EPASSPORT_STATE_SECRET', 'ADMIN_PASSWORD',
  ]) add(env ? env[name] : '');
  return secrets;
}
function hmac(secret, value) {
  return crypto.createHmac('sha256', secret).update(String(value), 'utf8').digest('hex');
}
function hashVariants(secrets, kind, value) {
  return secrets.map((s) => hmac(s, `fc455:${kind}:${value}`));
}
function intersects(a, b) {
  const set = new Set(a || []);
  return (b || []).some((x) => set.has(x));
}
// (v4.9.466) Submitted-by: keep BOTH names Atik asked for — the
// assigned device name (Admin device list) and the server bhata
// account full name — plus username/user ID/role and mobile
// masked only (last 4). Lives inside the encrypted payload/label.
export function maskMobile466(v) {
  const d = digitsOnly(v);
  if (d.length < 4) return null;
  return `••••${d.slice(-4)}`;
}
// Head/applicant phone for Admin list/profile. Only a valid
// Bangladesh mobile stands; Bangla digits and +880 normalize to
// the saved 01... form. Invalid/short values stay missing rather
// than being presented as a phone number. The full value lives
// only inside the encrypted payload/label and Admin responses.
export function normalizeHeadMobile(v) {
  let d = digitsOnly(v);
  if (d.length === 13 && d.startsWith('880')) d = `0${d.slice(3)}`;
  return /^01[3-9]\d{8}$/.test(d) ? d : '';
}
function headMobileInfo(payload) {
  const fam = payload && isPlainObject(payload.family) ? payload.family : {};
  const head = isPlainObject(fam.head) ? fam.head : {};
  const candidates = [
    head.mobile, head.mobile_number, head.phone, head.applicant_mobile,
    fam.mobile, fam.applicant_mobile, fam.mobile_number, fam.phone,
  ];
  for (const candidate of candidates) {
    const mobile = normalizeHeadMobile(candidate);
    if (mobile) return mobile;
  }
  // Label payloads carry the already-validated summary.
  return normalizeHeadMobile(payload && payload.helping
    && payload.helping.head_mobile);
}
// Saved mobile-banking account provider only. This is the
// provider/type (bKash/Nagad/etc.), never an invented account
// number. Panel payload carries head.mfs_provider_id; pulled /
// imported variants may carry a name/provider string instead.
const MFS_PROVIDERS = new Map([
  ['679', { id: '679', label: 'বিকাশ (Bkash)' }],
  ['680', { id: '680', label: 'নগদ (Nagad)' }],
  ['681', { id: '681', label: 'রকেট (Rocket)' }],
  ['682', { id: '682', label: 'উপায় (Upay)' }],
  ['683', { id: '683', label: 'এমক্যাশ (mCash)' }],
  ['684', { id: '684', label: 'কোন হিসাব খোলা নাই' }],
]);
function mfsProviderInfo(payload) {
  const fam = payload && isPlainObject(payload.family) ? payload.family : {};
  const head = isPlainObject(fam.head) ? fam.head : {};
  const candidates = [
    head.mfs_provider_id, head.mfs_provider, head.mfs_name,
    head.mobile_banking_provider_id, head.mobile_banking_provider,
    fam.mfs_provider_id, fam.mfs_provider, fam.mfs_name,
    fam.mobile_banking_provider_id, fam.mobile_banking_provider,
    payload && payload.helping && payload.helping.mfs_provider_id,
    payload && payload.helping && payload.helping.mfs_provider_name,
  ];
  for (const candidate of candidates) {
    if (candidate === null || candidate === undefined) continue;
    const raw = String(candidate).trim();
    if (!raw) continue;
    const byId = MFS_PROVIDERS.get(digitsOnly(raw));
    if (byId && /^\d+$/.test(digitsOnly(raw))
        && digitsOnly(raw).length === raw.replace(/[০-৯]/g, '0').length) {
      return byId;
    }
    const lower = raw.toLowerCase();
    if (raw.includes('বিকাশ') || lower.includes('bkash')
        || lower.includes('bikash')) return MFS_PROVIDERS.get('679');
    if (raw.includes('নগদ') || lower.includes('nagad')) {
      return MFS_PROVIDERS.get('680');
    }
    if (raw.includes('রকেট') || lower.includes('rocket')) {
      return MFS_PROVIDERS.get('681');
    }
    if (raw.includes('উপায়') || raw.includes('উপায়')
        || lower.includes('upay')) return MFS_PROVIDERS.get('682');
    if (raw.includes('এমক্যাশ') || lower.includes('mcash')
        || lower.includes('m-cash')) return MFS_PROVIDERS.get('683');
    if (raw.includes('কোন হিসাব খোলা নাই')
        || lower.includes('no account')) return MFS_PROVIDERS.get('684');
  }
  return { id: '', label: '' };
}
function submittedBy466(actor, bhataUser, previous) {
  const prev = isPlainObject(previous) ? previous : {};
  const u = isPlainObject(bhataUser) ? bhataUser : null;
  const text = (v, max=120) => (typeof v === 'string' && v.trim()
    ? v.trim().slice(0, max) : null);
  const out = {
    actor_type: actor && actor.type ? String(actor.type) : (prev.actor_type || null),
    device_id: actor && actor.type === 'device' && actor.id
      ? String(actor.id).slice(0, 128) : (prev.device_id || null),
    device_assigned_name: text(actor && actor.name, 120)
      || prev.device_assigned_name || null,
    bhata_username: text(u && u.username, 80) || prev.bhata_username || null,
    bhata_full_name: text(u && (u.fullName || u.name), 120)
      || prev.bhata_full_name || null,
    bhata_user_id: u && u.id !== null && u.id !== undefined && String(u.id).trim()
      ? String(u.id).trim().slice(0, 64) : (prev.bhata_user_id || null),
    bhata_mobile_masked: (u && maskMobile466(u.mobile))
      || prev.bhata_mobile_masked || null,
    bhata_role: text(u && u.role, 60) || prev.bhata_role || null,
    bhata_area: text(u && (u.area || u.union || u.upazila || u.district), 120)
      || prev.bhata_area || null,
  };
  return Object.values(out).some(Boolean) ? out : null;
}
// (v4.9.470) Submitted data provenance. The panel saves the
// exact source/warning in result metadata and family metadata;
// Admin must show it instead of silently presenting panel
// fallback as exact website data. Only allowlisted source/photo
// values and bounded field names leave the encrypted payload.
// Warning text is exact panel wording, with long digit runs
// masked so an ID can never ride along in a warning string.
const SUBMITTED_DATA_SOURCES = new Map([
  ['website-readback', 'website-readback'],
  ['website', 'website-readback'],
  ['website-readback+panel-fallback', 'website-readback+panel-fallback'],
  ['website+panel-fallback', 'website-readback+panel-fallback'],
  ['website+panel', 'website-readback+panel-fallback'],
  ['panel-fallback', 'panel-fallback'],
  ['panel', 'panel-fallback'],
]);
const SUBMITTED_PHOTO_SOURCES = new Map([
  ['website-submitted-readback', 'website-submitted-readback'],
  ['website-readback', 'website-submitted-readback'],
  ['website', 'website-submitted-readback'],
  ['panel-fallback', 'panel-fallback'],
  ['panel', 'panel-fallback'],
  ['missing', 'missing'],
]);
function cleanSubmittedWarning(v) {
  if (typeof v !== 'string') return '';
  return v.replace(/\s+/g, ' ').trim()
    .replace(/\d{10,}/g, (m) => `••••${m.slice(-4)}`)
    .slice(0, 500);
}
function cleanFallbackFields(v) {
  if (!Array.isArray(v)) return [];
  return [...new Set(v
    .filter((x) => typeof x === 'string'
      && /^[A-Za-z][A-Za-z0-9_.-]{0,119}$/.test(x.trim()))
    .map((x) => x.trim()))].slice(0, 40);
}
function cleanPhotoSources(v) {
  if (!isPlainObject(v)) return {};
  const out = {};
  for (const slot of ['image', 'signature', 'house_image']) {
    const source = SUBMITTED_PHOTO_SOURCES.get(
      String(v[slot] || '').trim().toLowerCase());
    if (source) out[slot] = source;
  }
  return out;
}
function sanitizeSubmittedDataSource(raw) {
  if (!isPlainObject(raw)) return null;
  const dataSource = SUBMITTED_DATA_SOURCES.get(
    String(raw.data_source || raw.dataSource || raw.source || '')
      .trim().toLowerCase()) || '';
  const warning = cleanSubmittedWarning(raw.warning);
  const fallbackFields = cleanFallbackFields(
    raw.fallback_fields ?? raw.fallbackFields);
  const photoSources = cleanPhotoSources(
    raw.photo_sources ?? raw.photoSources);
  const readbackSource = typeof raw.readback_source === 'string'
    && /^[A-Za-z0-9][A-Za-z0-9 _./-]{0,119}$/.test(raw.readback_source.trim())
    ? raw.readback_source.trim() : '';
  if (!dataSource && !warning && !fallbackFields.length
    && !Object.keys(photoSources).length) return null;
  return {
    data_source: dataSource,
    warning,
    fallback_fields: fallbackFields,
    photo_sources: photoSources,
    readback_source: readbackSource,
    readback_ok: typeof raw.readback_ok === 'boolean'
      ? raw.readback_ok : null,
    mismatch: raw.mismatch === true,
  };
}
function submittedDataSourceInfo(payload) {
  if (!isPlainObject(payload)) return null;
  // Label payloads carry the already-sanitized summary.
  const fromLabel = sanitizeSubmittedDataSource(
    payload.submitted_data_source);
  if (fromLabel) return fromLabel;
  const res = isPlainObject(payload.result) ? payload.result : {};
  const fam = isPlainObject(payload.family) ? payload.family : {};
  const meta = isPlainObject(fam._submitted_source470)
    ? fam._submitted_source470 : {};
  const readback = isPlainObject(res.submitted_readback470)
    ? res.submitted_readback470 : {};
  return sanitizeSubmittedDataSource({
    data_source: res.submitted_data_source470 || meta.data_source,
    warning: readback.warning || meta.warning,
    fallback_fields: readback.fallback_fields || meta.fallback_fields,
    photo_sources: res.submitted_photo_sources470 || meta.photo_sources,
    readback_source: readback.source || meta.readback_source,
    readback_ok: typeof readback.ok === 'boolean' ? readback.ok : null,
    mismatch: readback.mismatch === true,
  });
}
// Application ID + PMT score exact visible in Admin like bhata.
// Panel saves applicationId/score inside result; older/autofill
// saves may carry them on family/head or as numeric strings.
function deriveApplicationId(payload) {
  const fam = payload && isPlainObject(payload.family) ? payload.family : {};
  const head = isPlainObject(fam.head) ? fam.head : {};
  const res = payload && isPlainObject(payload.result) ? payload.result : {};
  const cands = [payload && payload.application_id, payload && payload.applicationId,
    res.applicationId, res.application_id, fam.application_id, fam.applicationId,
    head.application_id, head.applicationId];
  for (const c of cands) {
    if ((typeof c === 'string' || typeof c === 'number') && String(c).trim()) {
      return String(c).trim().slice(0, 128);
    }
  }
  return '';
}
function providedPmtScore(payload) {
  const fam = payload && isPlainObject(payload.family) ? payload.family : {};
  const head = isPlainObject(fam.head) ? fam.head : {};
  const res = payload && isPlainObject(payload.result) ? payload.result : {};
  const cands = [res.score, res.pmt_score, res.pmtScore,
    payload && payload.pmt_score, fam.pmt_score, fam.pmtScore, fam.score,
    head.pmt_score, head.pmtScore, head.pmt_score_total, head.score];
  for (const c of cands) {
    if (typeof c === 'number' && Number.isFinite(c)) return c;
    if (typeof c === 'string' && /^-?\d+(\.\d+)?$/.test(c.trim())) return Number(c);
  }
  return null;
}
function derivePmtScore(payload) {
  const fam = payload && isPlainObject(payload.family) ? payload.family : {};
  // Existing Auto-Fill snapshots may carry score:null. Calculate
  // from the saved PMT answers in geminiweb; a provided/server
  // score always wins and incomplete PMT stays null.
  const provided = providedPmtScore(payload);
  return provided !== null ? provided : calculateFamilyPmtScore(fam);
}
function pmtLabelInfo(payload) {
  const breakdown = derivePmtBreakdown(payload);
  return {
    pmt_score: breakdown.score,
    pmt_source: breakdown.source,
    // Server score present and only the derived spouse-education
    // answer is unreconstructable: label the server score without
    // an incomplete warning (the score itself is authoritative).
    pmt_missing: breakdown.complete
      || (breakdown.source === 'server'
        && breakdown.missing.length === 1
        && breakdown.missing[0].qid === 18) ? []
      : breakdown.missing.map((m) => ({ qid: m.qid, question: m.question })),
  };
}
function derivePmtBreakdown(payload) {
  const fam = payload && isPlainObject(payload.family) ? payload.family : {};
  return familyPmtBreakdown(fam, providedPmtScore(payload));
}
function helping466(payload) {
  const fam = payload && isPlainObject(payload.family) ? payload.family : {};
  const head = isPlainObject(fam.head) ? fam.head : {};
  const members = Array.isArray(fam.family_members) ? fam.family_members
    : (Array.isArray(fam.familyMembers) ? fam.familyMembers
      : (Array.isArray(fam.members) ? fam.members : []));
  const text = (v) => (typeof v === 'string' || typeof v === 'number'
    ? String(v).slice(0, 120) : '');
  const headMobile = headMobileInfo(payload);
  const mfsProvider = mfsProviderInfo(payload);
  return {
    member_count: members.length + (Object.keys(head).length ? 1 : 0),
    ward_no: text(fam.ward_no || head.ward_no),
    village: text(fam.village || fam.gram || head.village || head.gram),
    post_code: text(fam.post_code || head.post_code),
    head_mobile: headMobile,
    head_mobile_masked: maskMobile466(headMobile) || '',
    // Versioned checked flag: older labels carried only the
    // masked mobile, so adminList backfills the full Admin-only
    // value once, inside the existing bounded full-blob budget.
    head_mobile_checked: 1,
    mfs_provider_id: mfsProvider.id,
    mfs_provider_name: mfsProvider.label,
    mfs_provider_checked: 1,
    ...pmtLabelInfo(payload),
  };
}

function sanitizePhotos(raw) {
  if (raw === undefined || raw === null) return { head: [], other: [], pulled: [] };
  if (!isPlainObject(raw)) throw Object.assign(
    new Error('photos must be an object.'), { code: 'validation_error' });
  const out = { head: [], other: [], pulled: [] };
  for (const cat of PHOTO_CATEGORIES) {
    const list = raw[cat] === undefined ? [] : raw[cat];
    if (!Array.isArray(list) || list.length > MAX_PHOTOS_PER_CATEGORY) {
      throw Object.assign(new Error(`photos.${cat} must be a short list.`),
        { code: 'validation_error' });
    }
    for (const item of list) {
      if (!isPlainObject(item)) continue;
      const entry = {};
      for (const key of ['name', 'slot', 'source', 'hash', 'oldPath',
        'sourcePath', 'oldHash']) {
        if (typeof item[key] === 'string' && item[key].length <= 512) {
          entry[key] = item[key];
        }
      }
      if (item.replace === true) entry.replace = true;
      if (item.captured === true) entry.captured = true;
      if (isPlainObject(item.owner)) {
        entry.owner = sanitizeSubmissionValue(item.owner, { stripped: 0 });
      }
      if (isPlainObject(item.documentOwner)) {
        entry.documentOwner = sanitizeSubmissionValue(
          item.documentOwner, { stripped: 0 });
      }
      if (Array.isArray(item.person_ids)) {
        entry.person_ids = item.person_ids
          .filter((x) => typeof x === 'string' || typeof x === 'number')
          .slice(0, 50).map(String);
      }
      if (isPlainObject(item.sourceProof)) {
        entry.sourceProof = sanitizeSubmissionValue(
          item.sourceProof, { stripped: 0 });
      }
      if (isPlainObject(item.sourceRecord)) {
        entry.sourceRecord = sanitizeSubmissionValue(
          item.sourceRecord, { stripped: 0 });
      }
      const base64 = typeof item.base64 === 'string' ? item.base64 : '';
      const dataUrl = typeof item.dataUrl === 'string' ? item.dataUrl : '';
      if (base64) {
        if (base64.length > MAX_PHOTO_CHARS
          || !/^[A-Za-z0-9+/=\s]+$/.test(base64)) {
          throw Object.assign(new Error('A saved photo is oversized or invalid.'),
            { code: 'validation_error' });
        }
        entry.base64 = base64;
      } else if (dataUrl) {
        if (dataUrl.length > MAX_PHOTO_CHARS
          || !/^data:image\/(?:jpeg|jpg|png|webp);base64,[A-Za-z0-9+/=\s]+$/i.test(dataUrl)) {
          throw Object.assign(new Error('A saved photo is oversized or invalid.'),
            { code: 'validation_error' });
        }
        entry.dataUrl = dataUrl;
      } else {
        continue; // no bytes: nothing to save for this slot
      }
      out[cat].push(entry);
    }
  }
  return out;
}


// Panel delta protocol v1 (finalized with panel, 2026-12-20).
// Full:  { delta:false, delta_mode:'full', delta_version:1,
//   base_snapshot_hash, snapshot_hash, changes:[], deleted_paths:[],
//   photo_changes:[{slot,category,index,hash}],
//   photo_deleted_slots:[], family, photos, meta }
// Delta: { delta:true, delta_mode:'delta', delta_version:1,
//   base_snapshot_hash, snapshot_hash,
//   changes:[{path:'family.head.mobile'
//     |'family.family_members[1].income'|'family["a.b"]', value}],
//   deleted_paths:[path], photos:{head:[changed only],other:[],
//   pulled:[]}, photo_changes:[{slot:'head:0'|'pulled:image',
//   category,index,hash}] in the same order as photos[category],
//   photo_deleted_slots:[slot], meta }  // NO family key
// meta (whole): head_nid, head_dob, draft_id, family_id, status,
// source, panel_version, result, bhata_user.
// Server merges delta onto the stored exact-head record and
// preserves unchanged family/photos/IDs/source and any submitted
// status. Delta with no baseline, or a base_snapshot_hash that
// does not match the stored snapshot_hash, is HTTP 400
// delta_baseline_missing so the panel resends full (not a
// transient queue retry). Submitted saves are full only.
// Legacy full saves without delta/meta fields keep working.
const DELTA_FORBIDDEN_KEYS = new Set([
  '__proto__', 'constructor', 'prototype',
]);
function deltaError(message, code = 'validation_error') {
  return Object.assign(new Error(message), { code });
}
// Safe path parser, no eval: family (.identifier | [index] |
// ["quoted key"] | ['quoted key'])*  -> segments relative to
// family, each {key} or {index}. [] means the family root.
function parseDeltaPath(raw) {
  if (typeof raw !== 'string' || raw.length > 300
      || !raw.startsWith('family')) {
    throw deltaError(`delta path must start with family: ${raw}`);
  }
  let rest = raw.slice('family'.length);
  const segments = [];
  while (rest.length) {
    let match = rest.match(/^\.([A-Za-z_$][A-Za-z0-9_$]*)/);
    if (match) {
      segments.push({ key: match[1] });
      rest = rest.slice(match[0].length);
      continue;
    }
    match = rest.match(/^\[(\d{1,6})\]/);
    if (match) {
      const index = Number(match[1]);
      if (index > 1000) {
        throw deltaError(`delta path index too large: ${raw}`);
      }
      segments.push({ index });
      rest = rest.slice(match[0].length);
      continue;
    }
    match = rest.match(/^\["((?:[^"\\]|\\.)*)"\]/);
    if (match) {
      let key;
      try { key = JSON.parse(`"${match[1]}"`); } catch {
        throw deltaError(`delta path quoted key is invalid: ${raw}`);
      }
      segments.push({ key });
      rest = rest.slice(match[0].length);
      continue;
    }
    match = rest.match(/^\['([^'\\]*)'\]/);
    if (match) {
      segments.push({ key: match[1] });
      rest = rest.slice(match[0].length);
      continue;
    }
    throw deltaError(`delta path is invalid: ${raw}`);
  }
  if (segments.length > 12) {
    throw deltaError(`delta path is nested too deeply: ${raw}`);
  }
  for (const segment of segments) {
    if (segment.key !== undefined
        && (!segment.key || segment.key.length > 128
          || DELTA_FORBIDDEN_KEYS.has(segment.key))) {
      throw deltaError(`delta path key is invalid: ${raw}`);
    }
  }
  return segments;
}
function parsePhotoSlot(raw) {
  if (typeof raw !== 'string' || raw.length > 160) {
    throw deltaError(`photo slot is invalid: ${raw}`);
  }
  const colon = raw.indexOf(':');
  const category = colon > 0 ? raw.slice(0, colon) : '';
  const rest = colon > 0 ? raw.slice(colon + 1) : '';
  if (!PHOTO_CATEGORIES.includes(category) || !rest || rest.length > 128) {
    throw deltaError(`photo slot is invalid: ${raw}`);
  }
  return /^\d+$/.test(rest)
    ? { slot: raw, category, type: 'index', index: Number(rest) }
    : { slot: raw, category, type: 'slot', name: rest };
}
function parsePanelDelta(body, status) {
  const present = ['delta', 'delta_mode', 'delta_version', 'changes',
    'deleted_paths', 'photo_changes', 'photo_deleted_slots',
    'base_snapshot_hash', 'snapshot_hash']
    .some((key) => key in body);
  const hash = (value, field) => {
    if (value === undefined || value === null || value === '') return '';
    if (typeof value !== 'string' || value.length > 128) {
      throw deltaError(`${field} must be a short string.`);
    }
    return value;
  };
  const spec = {
    version: FAMILY_CARD_REGISTRY_DELTA_VERSION,
    mode: 'full', legacy: !present,
    baseSnapshotHash: hash(body.base_snapshot_hash, 'base_snapshot_hash'),
    snapshotHash: hash(body.snapshot_hash, 'snapshot_hash'),
    changes: [], deletedPaths: [], photoChanges: [], photoDeletedSlots: [],
  };
  if (!present) return spec;
  if (body.delta_version !== FAMILY_CARD_REGISTRY_DELTA_VERSION) {
    throw deltaError(
      `delta_version must be ${FAMILY_CARD_REGISTRY_DELTA_VERSION}.`);
  }
  if (body.delta !== undefined && typeof body.delta !== 'boolean') {
    throw deltaError('delta must be true or false.');
  }
  if (body.delta_mode !== undefined
      && !['full', 'delta'].includes(body.delta_mode)) {
    throw deltaError("delta_mode must be 'full' or 'delta'.");
  }
  const mode = body.delta_mode
    || (body.delta === true ? 'delta' : 'full');
  if ((body.delta === true && mode !== 'delta')
      || (body.delta === false && mode !== 'full')) {
    throw deltaError('delta and delta_mode disagree.');
  }
  spec.mode = mode;
  const list = (value, field, max) => {
    if (value === undefined || value === null) return [];
    if (!Array.isArray(value) || value.length > max) {
      throw deltaError(`${field} must be a short list.`);
    }
    return value;
  };
  spec.changes = list(body.changes, 'changes', 2000).map((raw) => {
    if (!isPlainObject(raw) || !('value' in raw)) {
      throw deltaError('changes entries need path and value.');
    }
    return { path: raw.path, segments: parseDeltaPath(raw.path),
      value: raw.value };
  });
  spec.deletedPaths = list(body.deleted_paths, 'deleted_paths', 2000)
    .map((raw) => {
      const segments = parseDeltaPath(raw);
      if (!segments.length) {
        throw deltaError('deleted_paths must not delete family itself.');
      }
      return { path: raw, segments };
    });
  const seenSlots = new Set();
  spec.photoChanges = list(body.photo_changes, 'photo_changes', 90)
    .map((raw) => {
      if (!isPlainObject(raw)) {
        throw deltaError('photo_changes entries must be objects.');
      }
      const parsed = parsePhotoSlot(raw.slot);
      if (raw.category !== parsed.category) {
        throw deltaError(
          `photo_changes category must match slot: ${raw.slot}`);
      }
      if (!Number.isInteger(raw.index) || raw.index < 0
          || raw.index > 1000) {
        throw deltaError(
          `photo_changes index must be a small integer: ${raw.slot}`);
      }
      if (seenSlots.has(parsed.slot)) {
        throw deltaError(`photo_changes duplicates slot ${parsed.slot}.`);
      }
      seenSlots.add(parsed.slot);
      return { ...parsed, index: raw.index,
        hash: hash(raw.hash, 'photo_changes.hash') };
    });
  spec.photoDeletedSlots = list(
    body.photo_deleted_slots, 'photo_deleted_slots', 90)
    .map((raw) => parsePhotoSlot(raw));
  if (mode === 'full') {
    if (spec.changes.length || spec.deletedPaths.length
        || spec.photoDeletedSlots.length) {
      throw deltaError(
        'full save must carry empty changes/deleted_paths/'
        + 'photo_deleted_slots.');
    }
    return spec;
  }
  if (status === 'submitted') {
    throw deltaError(
      'Submitted save must be a full authoritative payload, not delta.',
      'delta_submitted_requires_full');
  }
  if ('family' in body) {
    throw deltaError('delta save must not carry a family key.');
  }
  return spec;
}
// Delta photos pair 1:1, in order, with photo_changes of the
// same category. Count mismatch (including a no-bytes entry the
// sanitizer dropped) is exact validation, never a silent skip.
function pairDeltaPhotos(deltaPhotos, spec) {
  const paired = [];
  for (const category of PHOTO_CATEGORIES) {
    const entries = deltaPhotos[category] || [];
    const changes = spec.photoChanges.filter(
      (change) => change.category === category);
    if (entries.length !== changes.length) {
      throw deltaError(
        `delta photos.${category} count must match photo_changes `
        + `for ${category} (${entries.length} != ${changes.length}).`);
    }
    changes.forEach((change, i) => {
      const entry = { ...entries[i] };
      if (change.hash) entry.hash = change.hash;
      paired.push({ change, entry });
    });
  }
  return paired;
}
function deltaDeletePath(root, segments) {
  let node = root;
  for (const segment of segments.slice(0, -1)) {
    if (node === null || typeof node !== 'object') return;
    node = segment.index !== undefined ? node[segment.index] : node[segment.key];
  }
  if (node === null || typeof node !== 'object') return;
  const last = segments.at(-1);
  if (last.index !== undefined) {
    if (Array.isArray(node) && last.index < node.length) {
      node.splice(last.index, 1);
    }
  } else if (!Array.isArray(node)) {
    delete node[last.key];
  }
}
function deltaSetPath(root, segments, value) {
  let node = root;
  for (let i = 0; i < segments.length - 1; i += 1) {
    const segment = segments[i];
    const wantArray = segments[i + 1].index !== undefined;
    const current = segment.index !== undefined
      ? node[segment.index] : node[segment.key];
    if (current === null || typeof current !== 'object'
        || Array.isArray(current) !== wantArray) {
      const fresh = wantArray ? [] : {};
      if (segment.index !== undefined) {
        while (node.length < segment.index) node.push(null);
        node[segment.index] = fresh;
      } else {
        node[segment.key] = fresh;
      }
      node = fresh;
    } else {
      node = current;
    }
  }
  const last = segments.at(-1);
  if (last.index !== undefined) {
    while (node.length < last.index) node.push(null);
    node[last.index] = structuredClone(value);
  } else {
    node[last.key] = structuredClone(value);
  }
}
function mergeDeltaFamily(oldFamily, spec) {
  let merged = structuredClone(isPlainObject(oldFamily) ? oldFamily : {});
  // Deletions first, deepest/highest array index first so splices
  // do not shift later deletion targets; change indices then
  // refer to the post-deletion (new snapshot) shape. Changes
  // apply in panel order, last write wins.
  const deletions = [...spec.deletedPaths].sort((a, b) => {
    if (a.segments.length !== b.segments.length) {
      return b.segments.length - a.segments.length;
    }
    const ai = a.segments.at(-1).index ?? -1;
    const bi = b.segments.at(-1).index ?? -1;
    return bi - ai;
  });
  for (const deleted of deletions) {
    deltaDeletePath(merged, deleted.segments);
  }
  for (const change of spec.changes) {
    if (change.value === undefined) {
      if (change.segments.length) deltaDeletePath(merged, change.segments);
      continue;
    }
    if (!change.segments.length) {
      if (!isPlainObject(change.value)) {
        throw deltaError('changes path family must carry an object.');
      }
      merged = structuredClone(change.value);
      continue;
    }
    deltaSetPath(merged, change.segments, change.value);
  }
  return merged;
}
function mergeDeltaPhotos(oldPhotos, spec, paired) {
  const merged = { head: [], other: [], pulled: [] };
  for (const category of PHOTO_CATEGORIES) {
    merged[category] = structuredClone(
      isPlainObject(oldPhotos) && Array.isArray(oldPhotos[category])
        ? oldPhotos[category] : []);
  }
  // Deleted slots first: name slots filter, index slots splice
  // descending. Replacement indices then refer to the new
  // snapshot order.
  for (const deleted of spec.photoDeletedSlots) {
    if (deleted.type === 'slot') {
      merged[deleted.category] = merged[deleted.category]
        .filter((entry) => entry.slot !== deleted.name);
    }
  }
  const indexDeletions = spec.photoDeletedSlots
    .filter((deleted) => deleted.type === 'index')
    .sort((a, b) => b.index - a.index);
  for (const deleted of indexDeletions) {
    const list = merged[deleted.category];
    if (deleted.index < list.length) list.splice(deleted.index, 1);
  }
  for (const { change, entry } of paired) {
    const list = merged[change.category];
    if (change.type === 'slot') {
      const first = list.findIndex((item) => item.slot === change.name);
      const kept = list.filter((item) => item.slot !== change.name);
      if (first >= 0) {
        kept.splice(Math.min(first, kept.length), 0, structuredClone(entry));
      } else {
        kept.push(structuredClone(entry));
      }
      merged[change.category] = kept;
    } else if (change.index < list.length) {
      list[change.index] = structuredClone(entry);
    } else {
      list.push(structuredClone(entry));
    }
  }
  return merged;
}

export function createFamilyCardRegistryService(options = {}) {
  const env = options.env || process.env;
  const now = typeof options.now === 'function' ? options.now : () => Date.now();
  const adminTimeoutMs = Number.isFinite(options.adminTimeoutMs)
    && options.adminTimeoutMs > 0 ? options.adminTimeoutMs : 12_000;
  // Profile/photo/JSON load one full encrypted document. The
  // Admin UI allows 45s for these GETs, so the server budget is
  // 40s total (one transient retry inside that budget), not the
  // 12s list bound that timed out Download JSON while the list
  // itself loaded. Tests may shrink it via adminDocTimeoutMs;
  // an explicit adminTimeoutMs also shrinks it for timeout tests.
  const adminDocTimeoutMs = Number.isFinite(options.adminDocTimeoutMs)
    && options.adminDocTimeoutMs > 0 ? options.adminDocTimeoutMs
    : (Number.isFinite(options.adminTimeoutMs)
      && options.adminTimeoutMs > 0 ? options.adminTimeoutMs : 40_000);
  // Check/save attempt budgets (see constants above). Tests may
  // shrink either attempt, or both via the legacy storeTimeoutMs.
  const positiveMs = (value) => (Number.isFinite(value) && value > 0
    ? value : null);
  const checkTimeoutMs = positiveMs(options.checkTimeoutMs)
    || positiveMs(options.storeTimeoutMs)
    || FAMILY_CARD_REGISTRY_CHECK_TIMEOUT_MS;
  const saveTimeoutMs = positiveMs(options.saveTimeoutMs)
    || positiveMs(options.storeTimeoutMs)
    || FAMILY_CARD_REGISTRY_SAVE_TIMEOUT_MS;
  const retryDelayMs = Number.isFinite(options.retryDelayMs)
    ? options.retryDelayMs : FAMILY_CARD_REGISTRY_RETRY_DELAY_MS;
  // Exact total budget label for a retryOnce attempt pair.
  const retryTotalMs = (attemptMs) => attemptMs * 2 + retryDelayMs;

  async function collection() {
    if (options.collection) return options.collection;
    if (typeof options.getCollection === 'function') return options.getCollection();
    return getMongoCollection(FAMILY_CARD_REGISTRY_COLLECTION, env);
  }
  function requireSecrets() {
    const secrets = registrySecrets(env, options);
    if (!secrets.length) {
      throw Object.assign(new Error(
        'Family Card registry needs an encryption secret '
        + '(set FAMILY_CARD_SUBMISSION_SECRET, COOKIE_ENCRYPTION_SECRET, '
        + 'SESSION_SECRET, EPASSPORT_STATE_SECRET, or ADMIN_PASSWORD).'),
      { code: 'encryption_not_configured' });
    }
    return secrets;
  }
  async function withStore(fn, storeOptions = {}) {
    const timeoutMs = Number(storeOptions.timeoutMs || 0);
    const action = storeOptions.action || 'check';
    const logStoreError = (stage, err) => {
      // Exact server log for diagnosis; never citizen data/payload.
      try {
        console.error('[family-card-registry] store error', {
          action, stage,
          name: err && err.name ? String(err.name).slice(0, 80) : 'Error',
          code: err && err.code ? String(err.code).slice(0, 80) : '',
          message: String((err && err.message) || err || '')
            .slice(0, 240),
        });
      } catch { /* logging must never break the response */ }
    };
    const runOnce = async () => {
      let col;
      try {
        col = await collection();
      } catch (err) {
        logStoreError('connect', err);
        return errorResult(503, 'store_unavailable',
          action.startsWith('admin-') || action === 'list'
            ? `Saved family ${action.replace('admin-', '')} failed on server `
              + '— MongoDB connection failed (unreachable). Tap Refresh '
              + 'to try again.'
            : `Family checker ${action} failed on server — MongoDB `
              + 'connection failed (unreachable). Press Auto-Fill again '
              + 'to retry.');
      }
      if (!col) {
        logStoreError('connect', new Error('MongoDB not configured'));
        return errorResult(503, 'store_unavailable',
          action.startsWith('admin-') || action === 'list'
            ? `Saved family ${action.replace('admin-', '')} failed on server `
              + '— MongoDB is not configured on the backend.'
            : `Family checker ${action} failed on server — MongoDB is `
              + 'not configured on the backend.');
      }
      try {
        // Fire-and-forget once per process/collection. The old
        // WeakSet keyed by Collection object never matched because
        // getMongoCollection returns a fresh object every call, so
        // every operation issued four competing createIndex commands.
        void ensureMongoIndexesOnce(FAMILY_CARD_REGISTRY_COLLECTION, col, [
          [{ headHashes: 1 }],
          [{ draftHashes: 1 }],
          [{ familyHashes: 1 }],
          [{ updatedAt: -1 }],
        ]);
        const operationStartedAt = Date.now();
        const operationResult = await fn(col);
        const operationMs = Date.now() - operationStartedAt;
        if (operationMs >= 2000) {
          try {
            console.warn('[family-card-registry] slow store operation', {
              action, stage: 'operation', ms: operationMs,
            });
          } catch { /* logging must never break the response */ }
        }
        return operationResult;
      } catch (err) {
        if (err && err.code === 'validation_error') return validationError(err.message);
        if (err && err.code === 'encryption_not_configured') {
          return errorResult(503, 'encryption_not_configured', err.message);
        }
        if (err && err.code === 'decryption_failed') {
          return errorResult(500, 'decryption_failed', err.message);
        }
        logStoreError('operation', err);
        return errorResult(503, 'store_unavailable',
          action.startsWith('admin-') || action === 'list'
            ? `Saved family ${action.replace('admin-', '')} failed on server `
              + '— MongoDB operation failed (unreachable or rejected). '
              + 'Tap Refresh to try again.'
            : `Family checker ${action} failed on server — MongoDB `
              + 'operation failed (unreachable or rejected). Press '
              + 'Auto-Fill again to retry.');
      }
    };
    const runTimed = async () => {
      if (!timeoutMs) return runOnce();
      let timer = null;
      try {
        return await Promise.race([
          runOnce(),
          new Promise((resolve) => {
            timer = setTimeout(() => {
              logStoreError('timeout',
                new Error(`no answer in ${timeoutMs}ms`));
              resolve(errorResult(503, 'store_timeout',
                action === 'list'
                  ? `Saved families timed out after ${Math.ceil((storeOptions.timeoutLabelMs || timeoutMs) / 1000)} seconds `
                    + '— MongoDB did not answer. Tap Refresh to try again.'
                  : action.startsWith('admin-')
                    ? `Saved family ${action.replace('admin-', '')} timed out `
                      + `on server after ${Math.ceil((storeOptions.timeoutLabelMs || timeoutMs) / 1000)} seconds `
                      + '— MongoDB did not answer. Tap Refresh to try again.'
                    : `Family checker ${action} timed out on server after `
                      + `${Math.ceil((storeOptions.timeoutLabelMs || timeoutMs) / 1000)} seconds — MongoDB did not `
                      + 'answer. Press Auto-Fill again to retry.'));
            }, timeoutMs);
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    };
    let out = await runTimed();
    // One automatic retry for a transient store failure/timeout
    // (the one-time save failure Atik saw). Save is an upsert of
    // the same head record, so retrying cannot duplicate it.
    if (storeOptions.retryOnce && out && out.status === 503
        && ['store_unavailable', 'store_timeout'].includes(out.payload?.code)) {
      if (retryDelayMs > 0) {
        await new Promise((r) => setTimeout(r, retryDelayMs));
      }
      out = await runTimed();
    }
    return out;
  }
  function decryptBlob(blob, secrets) {
    for (const secret of secrets) {
      try { return decryptJsonBlob(blob, secret); } catch { /* next */ }
    }
    throw Object.assign(new Error(
      'Saved family cannot be decrypted; check the storage encryption secret.'),
    { code: 'decryption_failed' });
  }
  function decryptPayload(doc, secrets) {
    return decryptBlob(doc.blob, secrets);
  }
  function labelPayload(payload) {
    const head = payload && isPlainObject(payload.family)
      && isPlainObject(payload.family.head) ? payload.family.head : {};
    const text = (v) => (typeof v === 'string' && v.length <= 200 ? v : '');
    return {
      draft_id: payload ? (payload.draft_id || '') : '',
      family_id: payload ? (payload.family_id || '') : '',
      application_id: payload ? deriveApplicationId(payload) : '',
      ids_checked: true,
      // Versioned: a label whose PMT score is null is rechecked
      // once when the calculation learns new payload shapes.
      // The old boolean marked null scores checked forever.
      pmt_score_checked: PMT_CALCULATION_VERSION,
      // Head NID lives only inside this encrypted label (and the
      // encrypted full payload); Admin list/profile may show it,
      // plaintext storage/logs never carry it.
      head_nid: payload ? (payload.head_nid || '') : '',
      head_name_bn: text(head.name_bn || head.nameBn),
      head_name_en: text(head.name_en || head.nameEn),
      // (v4.9.466) Encrypted label carries submitted-by + helping
      // info so Admin list/search never decrypts the full blob.
      submitted_by: payload ? (payload.submitted_by || null) : null,
      // v470 provenance in the encrypted label so list rows show
      // website-readback/panel-fallback without decrypting the
      // full family/photos blob. Checked flag lets older labels
      // self-heal once, bounded in adminList.
      submitted_data_source: payload
        ? submittedDataSourceInfo(payload) : null,
      submitted_source_checked: 1,
      photo_count: payload ? formPhotoCount(payload.photos) : 0,
      photo_count_checked: 1,
      submitted_at: payload ? (payload.submitted_at || null) : null,
      first_saved_at: payload ? (payload.first_saved_at || null) : null,
      helping: payload ? helping466(payload) : null,
    };
  }
  // (v4.9.472) Conflict alert must name the person: the panel
  // shows whose saved family owns the Draft/Family ID, so the
  // operator sees the showed person's name, not only "different
  // family". Check/save are authenticated panel-device/Admin
  // only; name comes from the encrypted label, full payload as
  // fallback. Missing name stays blank, never invented.
  function savedHeadName(doc, secrets) {
    const text = (v) => (typeof v === 'string' && v.length <= 200
      ? v.trim() : '');
    try {
      if (doc && doc.labelBlob) {
        const label = decryptBlob(doc.labelBlob, secrets);
        const bn = text(label && label.head_name_bn);
        const en = text(label && label.head_name_en);
        if (bn || en) return { bn, en };
      }
    } catch { /* fall through to full payload */ }
    try {
      const payload = decryptPayload(doc, secrets);
      const head = payload && isPlainObject(payload.family)
        && isPlainObject(payload.family.head)
        ? payload.family.head : {};
      return {
        bn: text(payload?.head_name_bn || head.name_bn || head.nameBn),
        en: text(payload?.head_name_en || head.name_en || head.nameEn),
      };
    } catch {
      return { bn: '', en: '' };
    }
  }
  function savedHeadNameText(name) {
    if (!name) return '';
    if (name.bn && name.en && name.bn !== name.en) {
      return `${name.bn} (${name.en})`;
    }
    return name.bn || name.en || '';
  }
  async function findByHashes(col, field, variants) {
    if (!variants.length) return null;
    // Real Mongo: array field + $in. Fake collections in tests
    // implement the same shape.
    return col.findOne({ [field]: { $in: variants } });
  }
  function metaView(doc, payload) {
    const head = payload && isPlainObject(payload.family)
      && isPlainObject(payload.family.head) ? payload.family.head : {};
    const text = (v) => (typeof v === 'string' && v.length <= 200 ? v : '');
    return {
      status: doc.status,
      snapshot_hash: payload ? (payload.snapshot_hash || null) : null,
      draft_id: payload ? (payload.draft_id || '') : '',
      family_id: payload ? (payload.family_id || '') : '',
      application_id: payload ? deriveApplicationId(payload) : '',
      head_name_bn: text(payload?.head_name_bn || head.name_bn || head.nameBn),
      head_name_en: text(payload?.head_name_en || head.name_en || head.nameEn),
      head_mobile: headMobileInfo(payload),
      head_mobile_pending:
        !!(payload && payload.head_mobile_pending),
      mfs_provider_id: mfsProviderInfo(payload).id,
      mfs_provider_name: mfsProviderInfo(payload).label,
      mfs_provider_pending:
        !!(payload && payload.mfs_provider_pending),
      source: doc.source || null,
      panel_version: doc.panelVersion || null,
      updated_at: doc.updatedAt,
      created_at: doc.createdAt,
      first_saved_at: (payload && payload.first_saved_at) || doc.createdAt || null,
      last_saved_at: doc.updatedAt || null,
      submitted_at: (payload && payload.submitted_at) || null,
      submitted_data_source: submittedDataSourceInfo(payload),
      submitted_data_source_pending:
        !!(payload && payload.submitted_data_source_pending),
      submitted_by: (payload && payload.submitted_by)
        || submittedBy466(
          doc.deviceId ? { type: 'device', id: doc.deviceId } : null,
          payload && payload.bhata_user, null),
      helping: payload ? { ...(payload.helping || {}),
        ...(payload.family ? helping466(payload) : {}),
        head_mobile: headMobileInfo(payload),
        head_mobile_masked:
          maskMobile466(headMobileInfo(payload)) || '',
        head_mobile_pending: !!payload.head_mobile_pending,
        mfs_provider_id: mfsProviderInfo(payload).id,
        mfs_provider_name: mfsProviderInfo(payload).label,
        mfs_provider_pending: !!payload.mfs_provider_pending,
        pmt_score: derivePmtScore(payload)
          ?? (payload.helping ? payload.helping.pmt_score ?? null : null),
        pmt_source: payload.family
          ? derivePmtBreakdown(payload).source
          : (payload.helping?.pmt_source
            ?? (payload.helping?.pmt_score != null ? 'server' : 'incomplete')),
        pmt_missing: payload.family
          ? pmtLabelInfo(payload).pmt_missing
          : (Array.isArray(payload.helping?.pmt_missing)
            ? payload.helping.pmt_missing : []),
      } : null,
      photo_count: payload && payload.photos
        ? formPhotoCount(payload.photos)
        : (typeof payload?.photo_count === 'number'
          ? Math.min(3, Math.max(0, payload.photo_count))
          : Math.min(3, doc.photoCount || 0)),
    };
  }
  // Profile JSON without photo bytes: full dataUrls made the
  // profile response megabytes on mobile data and the browser
  // aborted before it finished. Metadata keeps slot/name and
  // whether bytes exist; Admin UI then loads each photo as a
  // separate binary response. Download JSON stays full.
  function photoMetaView(photos) {
    const out = {};
    for (const [cat, rows] of Object.entries(
      isPlainObject(photos) ? photos : {})) {
      out[cat] = (Array.isArray(rows) ? rows : []).map((ph) => ({
        name: ph && typeof ph.name === 'string' ? ph.name : '',
        slot: ph && typeof ph.slot === 'string' ? ph.slot : '',
        has_photo: !!(ph && (ph.dataUrl || ph.base64)),
      }));
    }
    for (const cat of ['head', 'other', 'pulled']) {
      if (!Array.isArray(out[cat])) out[cat] = [];
    }
    return out;
  }
  function profileView(doc, payload, options = {}) {
    return {
      id: doc._id,
      ...metaView(doc, payload),
      head_nid: payload.head_nid || '',
      head_dob: payload.head_dob || '',
      family: payload.family,
      pmt_score: derivePmtScore(payload),
      pmt_breakdown: derivePmtBreakdown(payload),
      pmt_rows: familyPmtDisplayRows(payload.family),
      photos: options.photoMeta
        ? photoMetaView(payload.photos)
        : (payload.photos || { head: [], other: [], pulled: [] }),
      result: payload.result || null,
      bhata_user: payload.bhata_user ? { ...payload.bhata_user,
        mobile: maskMobile466(payload.bhata_user.mobile) } : null,
    };
  }
  // Direct panel-import shape: the family record itself, photos in
  // the existing `images` carrier, saved metadata beside it. The
  // panel Import button loads this without any conversion.
  function importView(doc, payload) {
    const family = isPlainObject(payload.family) ? payload.family : {};
    return {
      ...family,
      images: payload.photos || { head: [], other: [], pulled: [] },
      _family_card_saved: {
        id: doc._id,
        status: doc.status,
        draft_id: payload.draft_id || '',
        family_id: payload.family_id || '',
        application_id: deriveApplicationId(payload),
        head_nid: payload.head_nid || '',
        head_dob: payload.head_dob || '',
        source: doc.source || null,
        panel_version: doc.panelVersion || null,
        updated_at: doc.updatedAt,
        created_at: doc.createdAt,
        result: payload.result || null,
        bhata_user: payload.bhata_user ? { ...payload.bhata_user,
          mobile: maskMobile466(payload.bhata_user.mobile) } : null,
        submitted_by: payload.submitted_by || null,
        submitted_data_source: submittedDataSourceInfo(payload),
        submitted_at: payload.submitted_at || null,
        first_saved_at: payload.first_saved_at || doc.createdAt || null,
      },
    };
  }
  // Applicant photo only, for the small encrypted thumbBlob.
  // The list thumbnail must not decrypt the full family +
  // all-photos payload on every Admin open (slow data).
  function applicantPhotoRaw(payload) {
    const photos = (payload && payload.photos) || {};
    const pulled = Array.isArray(photos.pulled) ? photos.pulled : [];
    const head = Array.isArray(photos.head) ? photos.head : [];
    const applicant = pulled.find((ph) => ['image', 'applicant',
      'applicant_photo', 'photo'].includes(
      String((ph && ph.slot) || '').toLowerCase()))
      || pulled[0] || head[0] || null;
    return applicant ? String(applicant.dataUrl || applicant.base64 || '') : '';
  }
  function thumbResult(raw) {
    const m = String(raw).match(
      /^data:(image\/(?:jpeg|jpg|png|webp));base64,([A-Za-z0-9+/=\s]+)$/i);
    const b64 = m ? m[2] : (/^[A-Za-z0-9+/=\s]+$/.test(String(raw))
      ? String(raw) : '');
    if (!b64) {
      return errorResult(404, 'no_photo',
        'No applicant photo saved for this family.');
    }
    return result(200, {
      mimeType: m ? m[1].toLowerCase().replace('image/jpg', 'image/jpeg')
        : 'image/jpeg',
      data: Buffer.from(b64.replace(/\s+/g, ''), 'base64'),
    });
  }
  async function loadAdminDoc(id, actionLabel = 'profile') {
    if (!/^fcfam_[a-f0-9]{64}$/.test(String(id || ''))) {
      return { error: validationError('Saved family id is invalid.') };
    }
    // _id is MongoDB's built-in indexed key; no extra index is
    // needed for this lookup. Project only the encrypted blob
    // plus the small metadata profile/JSON views read, never the
    // lookup hashes, label blob, or thumbnail blob.
    const attemptTimeoutMs = Math.max(1,
      Math.floor((adminDocTimeoutMs - 400) / 2));
    return withStore(async (col) => {
      const secrets = requireSecrets();
      const doc = await col.findOne({ _id: id }, {
        projection: {
          _id: 1, blob: 1, status: 1, deviceId: 1,
          panelVersion: 1, updatedAt: 1, createdAt: 1,
          photoCount: 1,
        },
        maxTimeMS: attemptTimeoutMs,
      });
      if (!doc) {
        return { error: errorResult(404, 'not_found',
          'Saved family not found.') };
      }
      return { doc, payload: decryptPayload(doc, secrets) };
    }, {
      // Two attempts share the 40s server budget inside the
      // UI's 45s GET bound; a transient store timeout or
      // unavailable answer retries once, exact label retained.
      timeoutMs: attemptTimeoutMs,
      timeoutLabelMs: adminDocTimeoutMs,
      action: `admin-${actionLabel}`,
      retryOnce: true,
    });
  }

  async function check(body) {
    const head = parseHeadIdentity(body);
    if (!head) return validationError('head_nid and head_dob (exact) are required.');
    const draftId = parseRecordId(body.draft_id ?? body.draftId);
    const familyId = parseRecordId(body.family_id ?? body.familyId);
    if (draftId === null || familyId === null) {
      return validationError('draft_id/family_id is invalid.');
    }
    return withStore(async (col) => {
      const secrets = requireSecrets();
      const headVariants = hashVariants(secrets, 'head', `${head.nid}|${head.dob}`);
      for (const [field, kind, value] of [
        ['draftHashes', 'draft', draftId],
        ['familyHashes', 'family', familyId],
      ]) {
        if (!value) continue;
        const doc = await findByHashes(
          col, field, hashVariants(secrets, kind, value));
        if (doc && !intersects(doc.headHashes, headVariants)) {
          const conflictName = savedHeadName(doc, secrets);
          const conflictNameText = savedHeadNameText(conflictName);
          return result(200, {
            ok: true, found: false, conflict: true,
            code: 'id_conflict', id_type: kind,
            conflict_head_name_bn: conflictName.bn,
            conflict_head_name_en: conflictName.en,
            error: `This ${kind} ID is already saved for a different family`
              + (conflictNameText
                ? ` — saved head: ${conflictNameText}` : '')
              + ' (head NID + date of birth differ). '
              + 'Stop — do not save or upload.',
          });
        }
      }
      const doc = await findByHashes(col, 'headHashes', headVariants);
      if (!doc) return result(200, { ok: true, found: false, conflict: false });
      const payload = decryptPayload(doc, secrets);
      return result(200, {
        ok: true, found: true, conflict: false,
        saved: {
          ...metaView(doc, payload),
          family: payload.family,
          photos: payload.photos,
          result: payload.result || null,
        },
      });
        }, {
      timeoutMs: checkTimeoutMs,
      timeoutLabelMs: retryTotalMs(checkTimeoutMs),
      action: 'check', retryOnce: true,
    });
  }

  async function save(body, actor) {
    if (!actor || !actor.type) {
      return errorResult(401, 'unauthorized',
        'Family checker requires Admin login or an active panel device.');
    }
    if (!isPlainObject(body)) {
      return validationError('family must be a non-empty JSON object.');
    }
    if (body.meta !== undefined && body.meta !== null
        && !isPlainObject(body.meta)) {
      return validationError('meta must be an object.');
    }
    // Panel protocol carries identity/status/IDs/result whole in
    // meta; legacy saves carry them top-level. Meta wins, but a
    // top-level identity that disagrees with meta is exact
    // validation, never a silent pick.
    const meta = isPlainObject(body.meta) ? body.meta : {};
    const effective = { ...body };
    for (const key of ['head_nid', 'head_dob', 'draft_id', 'family_id',
      'status', 'source', 'panel_version', 'result', 'bhata_user',
      'application_id']) {
      if (key in meta) effective[key] = meta[key];
    }
    const topHead = parseHeadIdentity(body);
    const head = parseHeadIdentity(effective);
    if (!head) return validationError('head_nid and head_dob (exact) are required.');
    if (topHead && (topHead.nid !== head.nid || topHead.dob !== head.dob)) {
      return validationError('meta head identity disagrees with top-level.');
    }
    const status = String(effective.status || '').trim().toLowerCase();
    if (!STATUSES.has(status)) {
      return validationError("status must be 'autofill', 'consent', 'draft-ready', 'submitted' or 'stopped'.");
    }
    let deltaSpec;
    try {
      deltaSpec = parsePanelDelta(body, status);
    } catch (err) {
      return errorResult(400, err.code || 'validation_error', err.message);
    }
    const isDelta = deltaSpec.mode === 'delta';
    // Full save needs the whole family; delta carries no family.
    if (!isDelta && (!isPlainObject(body.family)
        || !Object.keys(body.family).length)) {
      return validationError('family must be a non-empty JSON object.');
    }
    const draftId = parseRecordId(effective.draft_id ?? body.draftId);
    const familyId = parseRecordId(effective.family_id ?? body.familyId);
    if (draftId === null || familyId === null) {
      return validationError('draft_id/family_id is invalid.');
    }
    // (v4.9.459) No Draft/Family ID yet is fine: an AutoFill-click
    // snapshot saves by head NID+DOB exact alone; IDs attach on a
    // later overwrite when the website creates them.
    let source = effective.source === undefined
      || effective.source === null || effective.source === ''
      ? null : String(effective.source).trim().toLowerCase();
    if (source !== null && !['normal', 'halnagad'].includes(source)) {
      return validationError("source must be 'normal' or 'halnagad'.");
    }
    let panelVersion = effective.panel_version ?? body.panelVersion;
    if (panelVersion !== undefined && panelVersion !== null
      && (typeof panelVersion !== 'string' || panelVersion.length > 64)) {
      return validationError('panel_version must be a short string.');
    }
    let family; let photos; let resultPayload;
    let deltaPairedPhotos = null;
    const stats = { stripped: 0 };
    try {
      family = isDelta ? {}
        : sanitizeSubmissionValue(body.family, stats);
      photos = sanitizePhotos(body.photos ?? body.images);
      resultPayload = isPlainObject(effective.result)
        ? sanitizeSubmissionValue(effective.result, stats) : null;
      if (isDelta) {
        for (const change of deltaSpec.changes) {
          change.value = sanitizeSubmissionValue(change.value, stats);
        }
        deltaPairedPhotos = pairDeltaPhotos(photos, deltaSpec);
      }
    } catch (err) {
      return validationError(err.message);
    }
    if (!isPlainObject(family)
      || (!isDelta && !Object.keys(family).length)) {
      return validationError('family must contain data after sanitization.');
    }
    // Re-merging the same delta on the one store retry is
    // idempotent if the first attempt actually wrote.
    const deltaResult = resultPayload;
    const resultExplicit = 'result' in effective;
    const bhataExplicit = 'bhata_user' in effective || 'bhataUser' in body;
    let photoCount = formPhotoCount(photos);
    const deltaApplicationChange = isDelta
      ? deltaSpec.changes.find((change) => change.path
        === 'family.application_id') : null;
    const applicationId = parseRecordId(
      effective.application_id ?? body.applicationId
      ?? (isPlainObject(effective.result)
        ? (effective.result.applicationId
          ?? effective.result.application_id) : undefined)
      ?? (deltaApplicationChange ? deltaApplicationChange.value : undefined)
      ?? (isPlainObject(family)
        ? (family.application_id ?? family.applicationId) : undefined));
    if (applicationId === null) {
      return validationError('application_id is invalid.');
    }
    const payload = {
      version: 1,
      head_nid: head.nid, head_dob: head.dob,
      draft_id: draftId, family_id: familyId,
      application_id: applicationId, status,
      family, photos, result: resultPayload,
      snapshot_hash: deltaSpec.snapshotHash || null,
      bhata_user: sanitizeBhataUser(
        effective.bhata_user ?? body.bhataUser),
      submitted_by: null, submitted_data_source: null,
      submitted_at: null, first_saved_at: null,
    };
    let payloadBytes = Buffer.byteLength(JSON.stringify(payload), 'utf8');
    if (payloadBytes > FAMILY_CARD_REGISTRY_MAX_PAYLOAD_BYTES) {
      return errorResult(413, 'payload_too_large',
        'Saved family (with photos) exceeds the storage size limit.');
    }
    return withStore(async (col) => {
      const secrets = requireSecrets();
      const headVariants = hashVariants(secrets, 'head', `${head.nid}|${head.dob}`);
      const draftVariants = draftId ? hashVariants(secrets, 'draft', draftId) : [];
      const familyVariants = familyId ? hashVariants(secrets, 'family', familyId) : [];
      for (const [field, kind, variants] of [
        ['draftHashes', 'draft', draftVariants],
        ['familyHashes', 'family', familyVariants],
      ]) {
        if (!variants.length) continue;
        const other = await findByHashes(col, field, variants);
        if (other && !intersects(other.headHashes, headVariants)) {
          const conflictName = savedHeadName(other, secrets);
          const conflictNameText = savedHeadNameText(conflictName);
          return result(409, {
            ok: false, code: 'id_conflict',
            conflict_head_name_bn: conflictName.bn,
            conflict_head_name_en: conflictName.en,
            error: `This ${kind} ID is already saved for a different family`
              + (conflictNameText
                ? ` — saved head: ${conflictNameText}` : '')
              + ' (head NID + date of birth differ). Not saved.',
          });
        }
      }
      const existing = await findByHashes(col, 'headHashes', headVariants);
      if (isDelta && !existing) {
        // Never create a partial record from a delta: the panel
        // baseline is gone, so it must resend the full family.
        // HTTP 400 validation (not transient) with the exact code
        // the panel full-retries on.
        return errorResult(400, 'delta_baseline_missing',
          'Family checker delta save has no saved baseline for this '
          + 'head (NID + date of birth). Resend the full family save.');
      }
      // (v4.9.459) Latest data overwrites the one head record, but
      // a snapshot without IDs keeps the IDs already saved, and a
      // submitted record is never downgraded by a later snapshot.
      let previousSubmittedBy = null;
      if (existing) {
        let old = null;
        try {
          old = decryptPayload(existing, secrets);
        } catch (err) {
          // Full save keeps the old label/status guard. Delta
          // merge into an unreadable baseline would lose every
          // unchanged field, so it fails exact instead.
          if (isDelta) throw err;
        }
        if (old) {
          if (isDelta) {
            // Already-applied delta (store retry after the first
            // attempt wrote, or panel resend): snapshot_hash is
            // the stored one, so skip the merge exact instead of
            // re-applying array/photo index deletions twice.
            const alreadyApplied = !!deltaSpec.snapshotHash
              && old.snapshot_hash === deltaSpec.snapshotHash;
            if (!alreadyApplied && deltaSpec.baseSnapshotHash
                && old.snapshot_hash
                && deltaSpec.baseSnapshotHash !== old.snapshot_hash) {
              return errorResult(400, 'delta_baseline_missing',
                'Family checker delta baseline does not match the '
                + 'saved snapshot for this head. Resend the full '
                + 'family save.');
            }
            payload.family = alreadyApplied
              ? structuredClone(old.family || {})
              : mergeDeltaFamily(old.family, deltaSpec);
            payload.photos = alreadyApplied
              ? structuredClone(old.photos
                || { head: [], other: [], pulled: [] })
              : mergeDeltaPhotos(old.photos, deltaSpec, deltaPairedPhotos);
            // meta.result is whole: present replaces exact,
            // omitted preserves the saved result.
            payload.result = resultExplicit
              ? deltaResult
              : (isPlainObject(old.result)
                ? structuredClone(old.result) : null);
            if (!source) source = existing.source || null;
            if (!panelVersion) {
              panelVersion = existing.panelVersion || null;
            }
            photoCount = formPhotoCount(payload.photos);
          }
          if (!payload.draft_id && old.draft_id) payload.draft_id = old.draft_id;
          if (!payload.family_id && old.family_id) payload.family_id = old.family_id;
          if (!payload.application_id) {
            payload.application_id = deriveApplicationId(old);
          }
          // Snapshot without a score never erases a saved PMT score.
          // Delta result is whole from meta, so no score
          // re-injection there.
          if (!isDelta && derivePmtScore(payload) === null
              && derivePmtScore(old) !== null) {
            payload.result = { ...(isPlainObject(payload.result)
              ? payload.result : {}), score: derivePmtScore(old) };
          }
          // A later snapshot with blank/invalid contact fields
          // never erases the saved valid phone/provider. A new
          // valid value always wins.
          if (!isDelta) {
            if (!isPlainObject(payload.family.head)) {
              payload.family.head = {};
            }
            if (!headMobileInfo(payload) && headMobileInfo(old)) {
              payload.family.head.mobile = headMobileInfo(old);
            }
          }
          if (!isDelta && !mfsProviderInfo(payload).id
              && mfsProviderInfo(old).id) {
            payload.family.head.mfs_provider_id =
              mfsProviderInfo(old).id;
          }
          previousSubmittedBy = old.submitted_by
            || submittedBy466(existing.deviceId
              ? { type: 'device', id: existing.deviceId } : null,
            old.bhata_user, null);
          payload.first_saved_at = old.first_saved_at
            || existing.createdAt || null;
          payload.submitted_at = old.submitted_at || null;
          // A later snapshot never downgrades submitted status;
          // it must not erase the v470 source/warning either.
          if (!submittedDataSourceInfo(payload)) {
            payload.submitted_data_source =
              submittedDataSourceInfo(old);
          }
          // Delta: bhata_user omitted preserves, object replaces,
          // explicit null removes. Full save keeps old behaviour.
          if (!payload.bhata_user && old.bhata_user
              && !(isDelta && bhataExplicit)) {
            payload.bhata_user = old.bhata_user;
          }
        }
        if ((STATUS_RANK[existing.status] || 0) > (STATUS_RANK[payload.status] || 0)
            && existing.status === 'submitted') {
          payload.status = 'submitted';
        }
      }
      const effectiveStatus = payload.status;
      const saveNowIso = new Date(now()).toISOString();
      if (!payload.first_saved_at) {
        payload.first_saved_at = existing?.createdAt || saveNowIso;
      }
      if (effectiveStatus === 'submitted' && !payload.submitted_at) {
        payload.submitted_at = saveNowIso;
      }
      payload.submitted_by = submittedBy466(
        actor, payload.bhata_user, previousSubmittedBy);
      // Merged delta payload must still fit the storage limit.
      payloadBytes = Buffer.byteLength(JSON.stringify(payload), 'utf8');
      if (payloadBytes > FAMILY_CARD_REGISTRY_MAX_PAYLOAD_BYTES) {
        return errorResult(413, 'payload_too_large',
          'Saved family (with photos) exceeds the storage size limit.');
      }
      const draftVariantsAll = payload.draft_id
        ? hashVariants(secrets, 'draft', payload.draft_id) : draftVariants;
      const familyVariantsAll = payload.family_id
        ? hashVariants(secrets, 'family', payload.family_id) : familyVariants;
      const nowIso = new Date(now()).toISOString();
      const mergeHashes = (old, next) => [...new Set([...(old || []), ...next])];
      const doc = {
        _id: existing ? existing._id
          : `fcfam_${hmac(secrets[0], `fc455:head:${head.nid}|${head.dob}`)}`,
        version: 1,
        status: effectiveStatus, source,
        panelVersion: panelVersion ? panelVersion.trim() : null,
        headHashes: mergeHashes(existing?.headHashes, headVariants),
        draftHashes: mergeHashes(existing?.draftHashes, draftVariantsAll),
        familyHashes: mergeHashes(existing?.familyHashes, familyVariantsAll),
        actorType: actor.type,
        deviceId: actor.type === 'device' ? String(actor.id || '') : null,
        photoCount, payloadBytes,
        strippedFields: stats.stripped,
        updatedAt: nowIso,
        // Small encrypted label so Admin list never has to decrypt
        // the full family + photos payload just to show a row.
        labelBlob: encryptJsonBlob(labelPayload(payload), secrets[0]),
        // Applicant-only encrypted thumbnail source; null is
        // stored explicitly so the thumb endpoint can 404
        // without decrypting the full payload.
        thumbBlob: applicantPhotoRaw(payload)
          ? encryptJsonBlob({ raw: applicantPhotoRaw(payload) }, secrets[0])
          : null,
        blob: encryptJsonBlob(payload, secrets[0]),
      };
      const { _id, ...fields } = doc;
      await col.updateOne({ _id }, {
        $set: fields,
        $unset: { retentionNidStrippedAt: '' },
        $setOnInsert: { createdAt: existing?.createdAt || nowIso },
      }, { upsert: true });
      return result(existing ? 200 : 201, {
        ok: true, created: !existing,
        delta: {
          version: deltaSpec.version,
          mode: deltaSpec.mode,
          applied: isDelta,
          base_snapshot_hash: deltaSpec.baseSnapshotHash || null,
          snapshot_hash: deltaSpec.snapshotHash || null,
        },
        saved: metaView({ ...doc, createdAt: existing?.createdAt || nowIso }, payload),
      });
        }, {
      timeoutMs: saveTimeoutMs,
      timeoutLabelMs: retryTotalMs(saveTimeoutMs),
      action: 'save', retryOnce: true,
    });
  }

  async function adminList(query = {}) {
    const limitRaw = query.limit === undefined ? 50 : Number(query.limit);
    const offsetRaw = query.offset === undefined ? 0 : Number(query.offset);
    if (!Number.isInteger(limitRaw) || limitRaw < 1 || limitRaw > 100
      || !Number.isInteger(offsetRaw) || offsetRaw < 0 || offsetRaw > 100_000) {
      return validationError('Invalid list query.');
    }
    return withStore(async (col) => {
      const secrets = requireSecrets();
      // List rows need labels only. Exclude the full encrypted
      // family/photos blob and lookup hashes from the list query;
      // legacy records without labelBlob fetch their blob one by
      // one below, still inside the admin timeout.
      let cursor = col.find({}, {
        projection: {
          blob: 0, thumbBlob: 0,
          headHashes: 0, draftHashes: 0, familyHashes: 0,
        },
      });
      if (cursor && typeof cursor.sort === 'function') {
        cursor = cursor.sort({ updatedAt: -1 });
      }
      if (cursor && typeof cursor.skip === 'function') cursor = cursor.skip(offsetRaw);
      if (cursor && typeof cursor.limit === 'function') cursor = cursor.limit(limitRaw);
      if (cursor && typeof cursor.maxTimeMS === 'function') {
        cursor = cursor.maxTimeMS(Math.max(1000, adminTimeoutMs - 2000));
      }
      // Exact total and the page load in parallel, not serial:
      // each Mongo round trip is visible on mobile data.
      const [docs, total] = await Promise.all([
        cursor.toArray(),
        typeof col.countDocuments === 'function'
          ? col.countDocuments({}).catch(() => null)
          : Promise.resolve(null),
      ]);
      // Rows decrypt in small batches. A legacy row, or a row
      // whose label PMT score is null from an older calculation
      // version, self-heals its small encrypted label once from
      // the full payload. Bounded per list load (20 full blobs,
      // 4 at a time) so a page of stale labels cannot stampede
      // MongoDB; remaining rows say exact pending and heal on
      // the next Refresh. A healed incomplete row stores its
      // exact missing PMT questions and is not rechecked until
      // the calculation version changes or the family is saved.
      let fullBlobBudget = 20;
      const loadRow = async (doc) => {
        let payload = null;
        let labelError = false;
        try {
          if (doc.labelBlob) {
            payload = decryptBlob(doc.labelBlob, secrets);
          }
          const labelScore = payload && payload.helping
            ? payload.helping.pmt_score : null;
          const stalePmtLabel = !!payload
            && Number(payload.pmt_score_checked || 0)
              < PMT_CALCULATION_VERSION
            && ((labelScore === null || labelScore === undefined)
              || (Array.isArray(payload.helping?.pmt_missing)
                && payload.helping.pmt_missing.length > 0));
          const staleSourceLabel = !!payload
            && Number(payload.submitted_source_checked || 0) < 1;
          const stalePhoneLabel = !!payload
            && Number(payload.helping?.head_mobile_checked || 0) < 1;
          const staleMfsLabel = !!payload
            && Number(payload.helping?.mfs_provider_checked || 0) < 1;
          const stalePhotoCountLabel = !!payload
            && Number(payload.photo_count_checked || 0) < 1;
          const needsFull = !payload || !payload.head_nid
            || !payload.ids_checked || stalePmtLabel
            || staleSourceLabel || stalePhoneLabel || staleMfsLabel
            || stalePhotoCountLabel;
          if (needsFull) {
            if (fullBlobBudget <= 0) {
              if (!payload) throw new Error('missing blob');
              payload = { ...payload,
                ...(staleSourceLabel && doc.status === 'submitted'
                  ? { submitted_data_source_pending: true } : {}),
                ...(stalePhoneLabel
                  ? { head_mobile_pending: true } : {}),
                ...(staleMfsLabel
                  ? { mfs_provider_pending: true } : {}),
                helping: { ...(payload.helping || {}),
                  ...(stalePhoneLabel
                    ? { head_mobile: '', head_mobile_pending: true }
                    : {}),
                  ...(staleMfsLabel
                    ? { mfs_provider_id: '', mfs_provider_name: '',
                      mfs_provider_pending: true }
                    : {}),
                  ...(stalePmtLabel ? {
                    pmt_score: null, pmt_source: 'incomplete',
                    pmt_missing: [{ qid: 0,
                      question: 'PMT হিসাব যাচাই বাকি — Refresh করুন' }],
                  } : {}) } };
            } else {
              fullBlobBudget -= 1;
              const legacy = doc.blob ? doc : await col.findOne(
                { _id: doc._id }, { projection: { blob: 1 } });
              if (!legacy || !legacy.blob) {
                if (!payload) throw new Error('missing blob');
                if (stalePhoneLabel || staleMfsLabel) {
                  payload = { ...payload,
                    ...(stalePhoneLabel
                      ? { head_mobile_pending: true } : {}),
                    ...(staleMfsLabel
                      ? { mfs_provider_pending: true } : {}),
                    helping: { ...(payload.helping || {}),
                      ...(stalePhoneLabel
                        ? { head_mobile: '', head_mobile_pending: true }
                        : {}),
                      ...(staleMfsLabel
                        ? { mfs_provider_id: '', mfs_provider_name: '',
                          mfs_provider_pending: true }
                        : {}) } };
                }
              } else {
                const full = decryptPayload(legacy, secrets);
                const healed = labelPayload(full);
                if (payload) {
                  // Preserve label metadata a full-payload label
                  // rebuild could blank (submitted-by/dates).
                  for (const key of ['submitted_by', 'submitted_at',
                    'submitted_data_source',
                    'first_saved_at', 'head_nid', 'head_name_bn',
                    'head_name_en']) {
                    if (!healed[key] && payload[key]) {
                      healed[key] = payload[key];
                    }
                  }
                }
                payload = healed;
                try {
                  await col.updateOne({ _id: doc._id }, {
                    $set: {
                      labelBlob: encryptJsonBlob(healed, secrets[0]),
                      photoCount: healed.photo_count || 0,
                    },
                  });
                } catch { /* next save rewrites the label */ }
              }
            }
          }
        } catch {
          // Keep the row visible with exact status/date/photo
          // count; Profile then names the decryption failure.
          labelError = true;
        }
        return {
          id: doc._id, ...metaView(doc, payload),
          head_nid: payload ? (payload.head_nid || '') : '',
          device_id: doc.deviceId || null,
          ...(labelError ? { label_error: true } : {}),
        };
      };
      const families = [];
      for (let i = 0; i < docs.length; i += 4) {
        families.push(...await Promise.all(
          docs.slice(i, i + 4).map(loadRow)));
      }
      return result(200, {
        ok: true, limit: limitRaw, offset: offsetRaw,
        count: typeof total === 'number' ? total : families.length,
        returned: families.length,
        families,
      });
    }, { timeoutMs: adminTimeoutMs, action: 'list' });
  }

  async function adminGet(id, options = {}) {
    const loaded = await loadAdminDoc(id, 'profile');
    if (loaded.error) return loaded.error;
    if (loaded.status) return loaded;
    return result(200, {
      ok: true,
      profile: profileView(loaded.doc, loaded.payload, {
        photoMeta: options.photos === 'meta',
      }),
    });
  }
  // One profile photo as binary bytes (Admin-session gated in
  // server.mjs). Keeps the profile JSON small; a slow photo no
  // longer blocks the whole profile. Slot names are canonical
  // bhata slots; aliases match BhataProfileView bySlot lists.
  async function adminPhoto(id, slot) {
    const aliases = {
      image: ['image', 'applicant', 'applicant_photo', 'photo'],
      signature: ['signature'],
      house_image: ['house_image', 'house', 'home', 'house_photo'],
    }[String(slot || '')];
    if (!aliases) return validationError('Saved family photo slot is invalid.');
    const loaded = await loadAdminDoc(id, 'photo');
    if (loaded.error) return loaded.error;
    if (loaded.status) return loaded;
    const photos = (loaded.payload && loaded.payload.photos) || {};
    const pulled = Array.isArray(photos.pulled) ? photos.pulled : [];
    const all = ['pulled', 'head', 'other']
      .flatMap((cat) => (Array.isArray(photos[cat]) ? photos[cat] : []));
    const hit = pulled.find((ph) => aliases.includes(
      String((ph && ph.slot) || '').toLowerCase()))
      || all.find((ph) => aliases.includes(
        String((ph && ph.slot) || '').toLowerCase()));
    const raw = hit
      ? String(hit.dataUrl || hit.base64 || '')
      : (slot === 'image' ? applicantPhotoRaw(loaded.payload) : '');
    if (!raw) {
      return errorResult(404, 'no_photo',
        'No photo saved for this slot.');
    }
    return thumbResult(raw);
  }
  // Applicant photo thumbnail for the Admin list (visible before
  // Profile expand). Admin-session gated in server.mjs; bytes
  // only, no-store. Legacy records work: photo is read from the
  // encrypted payload, applicant slot first.
  async function adminThumb(id) {
    if (!/^fcfam_[a-f0-9]{64}$/.test(String(id || ''))) {
      return validationError('Saved family id is invalid.');
    }
    return withStore(async (col) => {
      const secrets = requireSecrets();
      // Fast path: applicant-only encrypted thumbBlob, no full
      // family/all-photos decrypt per row.
      const doc = await col.findOne(
        { _id: id }, { projection: { thumbBlob: 1 } });
      if (!doc) {
        return errorResult(404, 'not_found', 'Saved family not found.');
      }
      if ('thumbBlob' in doc) {
        if (!doc.thumbBlob) return thumbResult('');
        return thumbResult(decryptBlob(doc.thumbBlob, secrets).raw || '');
      }
      // Legacy record: decrypt full payload once, self-heal
      // thumbBlob so later opens are fast.
      const legacy = await col.findOne(
        { _id: id }, { projection: { blob: 1 } });
      if (!legacy || !legacy.blob) {
        return errorResult(404, 'not_found', 'Saved family not found.');
      }
      const raw = applicantPhotoRaw(decryptPayload(legacy, secrets));
      try {
        await col.updateOne({ _id: id }, {
          $set: {
            thumbBlob: raw
              ? encryptJsonBlob({ raw }, secrets[0]) : null,
          },
        });
      } catch { /* next save writes thumbBlob */ }
      return thumbResult(raw);
    }, { timeoutMs: adminTimeoutMs, action: 'admin-photo' });
  }
  async function adminJson(id) {
    const loaded = await loadAdminDoc(id, 'JSON');
    if (loaded.error) return loaded.error;
    if (loaded.status) return loaded;
    const body = Buffer.from(
      JSON.stringify(importView(loaded.doc, loaded.payload), null, 2), 'utf8');
    return result(200, {
      fileName: exportFileName(loaded.payload, new Date(now())),
      mimeType: 'application/json',
      data: body,
    });
  }

  async function cleanupRetention() {
    const col = await collection();
    if (!col) return { deleted: 0, stripped: 0, failed: 0 };
    const secrets = requireSecrets();
    const nowMs = now();
    const deleteBefore = new Date(
      nowMs - FAMILY_CARD_FAMILY_RETENTION_MS).toISOString();
    const stripBefore = new Date(
      nowMs - FAMILY_CARD_NID_PHOTO_RETENTION_MS).toISOString();
    let deleted = 0; let stripped = 0; let failed = 0;

    // Full deletion first, all statuses. Conditional on updatedAt
    // so a record saved again after selection is never deleted.
    let cursor = col.find(
      { updatedAt: { $lte: deleteBefore } },
      { projection: { _id: 1, updatedAt: 1 } });
    if (cursor && typeof cursor.limit === 'function') cursor = cursor.limit(500);
    for (const doc of await cursor.toArray()) {
      try {
        const out = await col.deleteOne(
          { _id: doc._id, updatedAt: { $lte: deleteBefore } });
        deleted += Number(out?.deletedCount || 0);
      } catch { failed += 1; }
    }

    // Strip only NID/extraction document pictures. Form photos in
    // photos.pulled, family JSON, label and applicant thumb remain
    // until the 3-day full deletion. updatedAt is not changed, so
    // stripping never extends retention. Marker avoids decrypting
    // the same large blob every cleanup run.
    cursor = col.find({
      updatedAt: { $gt: deleteBefore, $lte: stripBefore },
      retentionNidStrippedAt: { $exists: false },
    }, { projection: { _id: 1, updatedAt: 1, blob: 1 } });
    if (cursor && typeof cursor.limit === 'function') cursor = cursor.limit(100);
    for (const doc of await cursor.toArray()) {
      try {
        const payload = decryptPayload(doc, secrets);
        const photos = isPlainObject(payload.photos) ? payload.photos : {};
        const hadDocumentPhotos = ['head', 'other'].some(
          (cat) => Array.isArray(photos[cat]) && photos[cat].length);
        payload.photos = {
          head: [], other: [],
          pulled: Array.isArray(photos.pulled) ? photos.pulled : [],
        };
        const payloadBytes = Buffer.byteLength(
          JSON.stringify(payload), 'utf8');
        const out = await col.updateOne(
          { _id: doc._id, updatedAt: doc.updatedAt },
          { $set: {
            blob: encryptJsonBlob(payload, secrets[0]),
            payloadBytes,
            photoCount: formPhotoCount(payload.photos),
            retentionNidStrippedAt: new Date(nowMs).toISOString(),
          } });
        if (Number(out?.matchedCount || 0) > 0) {
          stripped += hadDocumentPhotos ? 1 : 0;
        }
      } catch { failed += 1; }
    }
    return { deleted, stripped, failed };
  }

  return {
    check, save, adminList, adminGet, adminJson, adminThumb,
    adminPhoto, cleanupRetention,
  };
}


// Admin Download JSON uses the panel Export filename exact:
// HeadName_AreaName_NID_YYYY-MM-DD.json. English head name is
// preferred, Bangla is the fallback; area is the per-family
// village, then the saved village/gram, then address/union;
// NID digits only; filesystem-safe underscores; blank parts are
// omitted and a missing head name keeps FC_backup.
function exportFileName(payload, downloadedAt = new Date()) {
  const record = payload && isPlainObject(payload.family)
    ? payload.family : {};
  const date = downloadedAt instanceof Date
    && !Number.isNaN(downloadedAt.getTime())
    ? downloadedAt.toISOString().slice(0, 10)
    : new Date().toISOString().slice(0, 10);
  const clean = (value, max) => String(value == null ? '' : value)
    .normalize('NFC')
    .replace(/[^\p{L}\p{M}\p{N}]+/gu, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, max)
    .replace(/_+$/g, '');
  const head = isPlainObject(record.head) ? record.head : record;
  const defs = isPlainObject(record.form_defaults)
    ? record.form_defaults : {};
  const name = clean(head.name_en || head.nameEn, 80)
    || clean(head.name_bn || head.nameBn, 80);
  const area = clean(defs.village, 40)
    || clean(helping466(payload).village, 40)
    || clean(head.address_text, 40)
    || clean(head.address_union_name, 40)
    || clean(head.permanent_address_text, 40)
    || clean(head.permanent_address_union_name, 40);
  const nid = digitsOnly(head.nid || head.nid_or_brn || head.brn_id
    || (payload && payload.head_nid) || '');
  const parts = [name || 'FC_backup'];
  if (area) parts.push(area);
  if (nid) parts.push(nid);
  parts.push(date);
  return `${parts.join('_')}.json`;
}

const defaultService = createFamilyCardRegistryService();
export const familyCardRegistryCheck = (body) => defaultService.check(body);
export const familyCardRegistrySave = (body, actor) => defaultService.save(body, actor);
export const familyCardRegistryAdminList = (query) => defaultService.adminList(query);
export const familyCardRegistryAdminGet = (id, options) =>
  defaultService.adminGet(id, options);
export const familyCardRegistryAdminJson = (id) => defaultService.adminJson(id);
export const familyCardRegistryAdminThumb = (id) => defaultService.adminThumb(id);
export const familyCardRegistryAdminPhoto = (id, slot) =>
  defaultService.adminPhoto(id, slot);
export const familyCardRegistryCleanupRetention = () =>
  defaultService.cleanupRetention();

let retentionTimer = null;
export function startFamilyCardRegistryRetentionWorker() {
  if (retentionTimer) return retentionTimer;
  const run = async () => {
    try {
      const out = await familyCardRegistryCleanupRetention();
      if (out.deleted || out.stripped || out.failed) {
        console.log('[family-card-registry] retention cleanup', out);
      }
    } catch (err) {
      console.error('[family-card-registry] retention cleanup failed', {
        name: err && err.name ? String(err.name).slice(0, 80) : 'Error',
        code: err && err.code ? String(err.code).slice(0, 80) : '',
      });
    }
  };
  // First run shortly after startup, then hourly. unref so tests /
  // shutdown are never held open by retention alone.
  const first = setTimeout(run, 30_000);
  if (typeof first.unref === 'function') first.unref();
  retentionTimer = setInterval(run, 60 * 60 * 1000);
  if (typeof retentionTimer.unref === 'function') retentionTimer.unref();
  return retentionTimer;
}
export function stopFamilyCardRegistryRetentionWorker() {
  if (retentionTimer) clearInterval(retentionTimer);
  retentionTimer = null;
}
