// Family Card PMT calculation + Bangla display for Admin Saved
// Families. Question/option labels and raw option scores are the
// bhata getApplicationPageData reference values (24 questions,
// 152 options). Proven server formula:
//   round(871 + raw selected option scores
//         - 7 * household_size / rooms)
// A provided/server score is preserved by the registry; this
// module only calculates when that score is missing. Manual
// floor/wall/roof/rooms/Q22/LPG answers are never guessed:
// incomplete PMT returns score null with the selected rows only.

const PMT_QUESTIONS = [[576,"খানাটি ক্ষুদ্র নৃগোষ্ঠী কি না",[[577,"হ্যা",0],[578,"না",0]]],[530,"খানাটি বা বাসস্থানটি কোথায় অবস্থিত",[[531,"সিটি কর্পোরেশন",12],[532,"জেলা পৌরসভা/উপজেলার পৌরসভা/যে কোন পৌরসভায়",12],[533,"কেন্দ্রীয উপজেলায়/উপজেলা শহরে",12],[534,"ইউনিয়ন/পল্লী এলাকায়",0],[535,"ক্যান্টনমেন্ট বা সেনানিবাস",12]]],[571,"ভূমির বা বসতঘরের মালিকানা ধরণ",[[572,"নিজস্ব",0],[573,"ভাড়া (একক)",0],[574,"ভাড়া (সাবলেট)",0],[575,"বিনা ভাড়া",0],[605,"সরকারী খাস জমি/ আশ্রয়ন",0]]],[1,"খানার সদস্য সংখ্যা",[[442,"১",0],[443,"২",-20],[444,"৩",-40],[445,"৪",-40],[446,"৫",-50],[521,"৬",-60],[522,"৭",-60],[523,"৮",-60],[524,"৯",-60],[525,"১০",-60]]],[7,"খানার শিশু সংখ্যা",[[329,"০",0],[330,"১",-7],[331,"২",-14],[332,"৩",-16],[333,"৪",-21],[526,"৫",-21],[527,"৬",-21],[528,"৭",-21]]],[12,"খানার প্রধানের বয়স",[[439,"১৮-৪০ বছর",0],[440,"৪১-৫৯ বছর",4],[441,"৬০ বছরের বেশী",0]]],[14,"খানা প্রধানের শিক্ষা (সর্বোচ্চ ডিগ্রি সম্পন্ন)",[[382,"ক্লাস ১-৫ এর মধ্যে",0],[383,"ক্লাস ৬-১২ এর মধ্যে",5],[384,"ক্লাস ১৩ এর উপরে",14],[385,"নিরক্ষর",0]]],[18,"স্বামীর শিক্ষা (সর্বোচ্চ ডিগ্রি সম্পন্ন)",[[409,"ক্লাস ১-৫ শ্রেণি পর্যন্ত",0],[410,"ক্লাস ৬-১২ শ্রেণি পর্যন্ত",0],[411,"ক্লাস ১৩ শ্রেণির বেশী",18],[412,"নিরক্ষর",0],[604,"স্বামী নেই/ প্রযোজ্য নয়",0]]],[500,"খানায় মোট রুম/কক্ষ সংখ্যা",[[501,"১",0],[502,"২",0],[503,"৩",0],[504,"৪",0],[505,"৫",0],[506,"৬",0],[507,"৭",0],[508,"৮",0],[509,"৯",0],[510,"১০",0],[511,"১১",0],[512,"১২",0],[513,"১৩",0],[514,"১৪",0],[515,"১৫",0],[516,"১৬",0],[517,"১৭",0],[518,"১৮",0],[519,"১৯",0],[520,"২০",0]]],[36,"খানায় কি পৃথক রান্নাঘর আছে?",[[297,"হ্যা",-5],[298,"না",0]]],[33,"খানায় কি পৃথক খাবার ঘর/কক্ষ আছে?",[[291,"হ্যা",6],[292,"না",0]]],[536,"খানার প্রধান বসতঘরের মেঝে বা ফ্লোর কি দিয়ে তৈরী",[[537,"ঢালাই (সিমেন্ট/কংক্রিট/ইট /পোড়ামাটি)",0],[538,"টাইলস/মোজাইক",0],[539,"মাটি",0],[540,"কাঠ",0],[541,"বাঁশ/চাটাই/তালগাছ/সুপারি গাছের গুড়ি",0]]],[393,"খানার প্রধান ঘরের ছাদ কি দিয়ে তৈরী",[[396,"টিন/কাঠ",0],[397,"বাঁশ/খড়",0],[398,"ইট/সিমেন্ট",15],[542,"ট্যালী",0]]],[30,"খানার প্রধান ঘরের দেয়াল কি দিয়ে তৈরী?",[[338,"টিন/কাঠের",0],[339,"খড়/বাঁশ",0],[340,"মাটির",0],[341,"ইট/সিমেন্ট",0],[603,"মিশ্র ইট/টিন/বাঁশ/কাঠ/মাটি",0]]],[40,"খানায় খাবার পানির উৎস কি?",[[399,"টিউবওয়েল",0],[400,"সাপ্লাই",0],[401,"ঝরনা/ছড়া/ঝিরি",0],[543,"বোতলজাত পানি",0],[544,"কূপ/কুয়া",0],[545,"পুকুর/নদী/খাল/লেক",0],[546,"বৃষ্টির পানি",0],[547,"ওয়াটার এটিএম বুথ (ড্রিংকওয়েল)",0]]],[548,"রান্নার জ্বালানির প্রধান উপকরণ কি",[[549,"খড়/পাতা/তুষ/ভূষি",0],[550,"কাঠ/খড়ি/লাকড়ি",0],[551,"কয়লা/চারকোল/শুকনো গোবর",0],[552,"কেরোসিন/প্যারাফিন",0],[553,"পেট্রোল/ডিজেল",0],[554,"বিদ্যুৎ",0],[555,"সাপ্লাই গ্যাস",0],[556,"এলপিজি গ্যাস",0],[557,"বায়োগ্যাস",0],[558,"অন্যান্য",0]]],[579,"খানায় রান্নার জ্বালানির প্রধান উপকরণ এলপিজি গ্যাস হলে প্রতিমাসে এলপিজি গ্যাস ব্যবহারের পরিমান",[[590,"০ কেজি",0],[580,"০৫ কেজি",0],[581,"১০ কেজি",0],[582,"১২ কেজি",0],[583,"১৫ কেজি",0],[584,"২০ কেজি",0],[585,"২৫ কেজি",0],[586,"৩০ কেজি",0],[587,"৩৫ কেজি",0],[588,"৪০ কেজি",0],[589,"৫০ কেজি",0]]],[41,"খানার সদস্যগণ কি ধরণের পায়খানা/টয়লেট ব্যবহার করে?",[[386,"স্যানিটারি/ উন্নত ল্যাট্রিন",7],[387,"পিট/গর্ত",0],[388,"কাঁচা/ঝুলন্ত",0]]],[567,"খানায় বিদ্যুৎ লাইনের উৎস",[[568,"জাতীয় গ্রিড",0],[569,"সৌরবিদ্যুৎ(সোলার)",0],[570,"বিদ্যুৎ সুবিধা নেই",0]]],[25,"খানার সকল সদস্যের মালিকানাধীন মোট জমির পরিমাণ কত?",[[405,"০.৫০ একর বা তার কম",5],[406,"০.৫১-১.৫ একর পর্যন্ত",10],[407,"১.৫ একর বা তার বেশি",17],[408,"কোন জমি নেই",0]]],[29,"গত ২ বছরে আপনার খানা বিদেশে অবস্থানরত কারো নিকট হতে কোন অর্থ গ্রহণ করেছে কি?",[[275,"হ্যা",9],[276,"না",0]]],[22,"খানার কোন সদস্য কি কৃষি অথবা অকৃষি শ্রমিক হিসেবে নিয়োজিত আছেন?",[[402,"কৃষি খাতে শ্রম",-9],[403,"অকৃষি খাতে শ্রম",-4],[404,"শ্রমিক/দিনমজুর নেই",0]]],[595,"কৃষি কাজে ডিজেল ব্যবহার হলে তার মাসিক আনুমানিক পরিমাণ",[[596,"০ কেজি",0],[597,"১-৫ কেজি",0],[598,"৬-১০ কেজি",0],[599,"১১-১৫ কেজি",0],[600,"১৬-২০ কেজি",0],[601,"২১-২৫ কেজি",0],[602,"২৬-৩০ কেজি",0]]],[47,"খানার মালিকানাধীন নিম্নের পরিসম্পদ গুলোর কোনটি আছে ? (একাধিক উত্তর হতে পারে)",[[422,"কম্পিউটার/ল্যাপটপ",21],[424,"গাড়ী",9],[425,"মোটর সাইকেল",11],[430,"টেলিভিশন",7],[435,"মোবাইল ফোন",14],[436,"ক্যামেরা",21],[429,"রেফ্রিজারেটর/ওভেন/ওয়াশিং মেশিন",14],[529,"কার্পেট",30],[437,"কৃষি সেচের পাওয়ার পাম্প",8],[560,"সোলার প্যানেল",0],[559,"বৈদ্যুতিক পাখা",0],[562,"সোফা সেট",0],[563,"খাট",0],[564,"ডাইনিং টেবিল",0],[565,"আলমারি/ওয়ারড্রব /শোকেস/ ড্রেসিং টেবিল",0],[561,"পাওয়ার টিলার",0],[591,"টিউবওয়েল",0],[566,"নৌকা",0],[592,"সাইকেল/রিকশা",0],[593,"হিটার/ইনডাকশন চুলা",0],[594,"ভিসিআর/ভিসিপি/ডিশ সংযোগ",0]]]];
const QUESTION_BY_ID = new Map(PMT_QUESTIONS.map(([qid, question, options]) => [
  qid,
  {
    qid,
    question,
    options: new Map(options.map(([id, label, score]) => [id, { id, label, score }])),
  },
]));
const COUNT_OPTION = {
  1: { 1: 442, 2: 443, 3: 444, 4: 445, 5: 446, 6: 521, 7: 522, 8: 523, 9: 524, 10: 525 },
  7: { 0: 329, 1: 330, 2: 331, 3: 332, 4: 333, 5: 526, 6: 527, 7: 528 },
};
const PICK_DEFAULTS = {
  ownership: 572, kitchen: 297, dining: 292, water: 399,
  fuel: 550, latrine: 386, electricity: 568, land: 405,
  diesel: 596, lpg: 590, remittance: 276,
};
const ASSET_DEFAULT_IDS = [559, 563, 435, 591];
const AGRICULTURE_IDS = new Set([151, 210]);
const LABOUR_IDS = new Set([109, 150, 214, 215, 216, 217, 218, 219, 221]);
// Legacy panel home_combo index -> floor/wall/roof option IDs.
const HOME_COMBOS = [
  { floor: 539, wall: 340, roof: 396 },
  { floor: 539, wall: 338, roof: 396 },
  { floor: 539, wall: 341, roof: 396 },
  { floor: 537, wall: 338, roof: 396 },
  { floor: 537, wall: 341, roof: 396 },
  { floor: 537, wall: 341, roof: 398 },
];
export const PMT_CALCULATION_VERSION = 3;

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}
function banglaDigits(v) {
  return String(v ?? '').replace(/[০-৯]/g,
    (d) => '০১২৩৪৫৬৭৮৯'.indexOf(d));
}
function numericValue(v) {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v === 'boolean') return v ? 1 : 0;
  if (isPlainObject(v)) {
    return numericValue(v.id ?? v.value_id ?? v.value
      ?? v.option_id ?? v.sub_variable_id);
  }
  const text = banglaDigits(v).trim();
  if (!/^-?\d+(?:\.\d+)?$/.test(text)) return null;
  const n = Number(text);
  return Number.isFinite(n) ? n : null;
}
function truthyFlag(v) {
  if (v === true) return true;
  const n = numericValue(v);
  if (n !== null) return n === 1;
  return /^(?:yes|y|true|হ্যা|হ্যাঁ)$/i.test(String(v ?? '').trim());
}
function dobParts(v) {
  const raw = banglaDigits(v).trim()
    .replace(/\[[^\]]*\]/g, '')
    .replace(/\s+/g, '');
  let m = raw.match(/^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})$/);
  if (m) return { y: Number(m[1]), m: Number(m[2]), d: Number(m[3]) };
  m = raw.match(/^(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})$/);
  if (m) return { y: Number(m[3]), m: Number(m[2]), d: Number(m[1]) };
  return null;
}
function dobKey(v) {
  const p = dobParts(v);
  return p ? `${p.y}-${String(p.m).padStart(2, '0')}-${String(p.d).padStart(2, '0')}` : '';
}
function ageYears(person) {
  const p = dobParts(person && (person.dob || person.date_of_birth
    || person.dateOfBirth || person.birth_date));
  if (p && p.y >= 1900 && p.m >= 1 && p.m <= 12 && p.d >= 1 && p.d <= 31) {
    const now = new Date();
    let age = now.getFullYear() - p.y;
    if (now.getMonth() + 1 < p.m
      || (now.getMonth() + 1 === p.m && now.getDate() < p.d)) age -= 1;
    if (age >= 0 && age < 130) return age;
  }
  const age = numericValue(person && person.age);
  return age !== null && age >= 0 && age < 130 ? Math.floor(age) : null;
}
function answerIds(raw) {
  if (raw === undefined || raw === null || raw === false || raw === '') return [];
  const list = Array.isArray(raw) ? raw : [raw];
  return [...new Set(list.map((v) => numericValue(isPlainObject(v)
    ? (v.id ?? v.sub_variable_id ?? v.subVariableId ?? v.option_id
      ?? v.optionId ?? v.value_id ?? v.value)
    : v)).filter((n) => n !== null && n > 0))];
}
function pulledIds(pulled, qid) {
  if (!Array.isArray(pulled)) return undefined;
  const entry = pulled.find((e) => e && numericValue(
    e.variable_id ?? e.question_id ?? e.pmt_variable_id
      ?? e.variableId ?? e.questionId ?? e.id) === qid);
  if (!entry) return undefined;
  const answers = entry.answers ?? entry.sub_variables
    ?? entry.subvariables ?? entry.subVariables ?? entry.children
    ?? entry.selected_options ?? entry.selectedOptions
    ?? entry.option_ids ?? entry.optionIds ?? entry.value
    ?? entry.answer_id ?? entry.answerId;
  const ids = answerIds(answers);
  return ids.length ? ids : undefined;
}
function pmtMapIds(map, qid) {
  if (!isPlainObject(map)) return undefined;
  if (!Object.prototype.hasOwnProperty.call(map, qid)
      && !Object.prototype.hasOwnProperty.call(map, String(qid))) {
    return undefined;
  }
  return answerIds(map[qid] ?? map[String(qid)]);
}
function firstPlainObject(...values) {
  return values.find(isPlainObject) || {};
}
function firstArray(...values) {
  return values.find(Array.isArray) || [];
}
function personIdentity(person) {
  if (!isPlainObject(person)) return '';
  const id = banglaDigits(person.nid ?? person.nid_or_brn
    ?? person.verification_number ?? person.brn_id ?? '')
    .replace(/\D+/g, '');
  const dob = dobKey(person.dob ?? person.date_of_birth
    ?? person.dateOfBirth ?? person.birth_date);
  return id && dob ? `${id}|${dob}` : '';
}

export function familyPmtSelection(family) {
  const fam = isPlainObject(family) ? family : {};
  const head = [fam.head, fam.applicant, fam.beneficiary,
    fam.self_member, fam.selfMember].find(isPlainObject)
    || (fam.head === undefined && (fam.nid || fam.nid_or_brn
      || fam.verification_number) ? fam : null);
  const rawMembers = firstArray(fam.family_members, fam.familyMembers,
    fam.members, head && head.family_members, head && head.members)
    .filter(isPlainObject);
  const headIdentity = personIdentity(head);
  const members = rawMembers.filter((m) => {
    const rel = numericValue(m.relationship_id ?? m.relation_id
      ?? m.relationshipId ?? m.relationId);
    if (rel === 260 || truthyFlag(m.is_self ?? m.isSelf ?? m.self)
      || /^(?:self|head|head\/self)$/i.test(String(m.relation || '').trim())) {
      return false;
    }
    const identity = personIdentity(m);
    return !(headIdentity && identity && identity === headIdentity);
  });
  const defs = firstPlainObject(fam.form_defaults, fam.formDefaults,
    fam.defaults, head && head.form_defaults);
  const overrideMaps = [defs.pmt, fam.pmt, head && head.pmt,
    fam.application_pmt, fam.pmt_values].filter(isPlainObject);
  const corrections = firstPlainObject(
    isPlainObject(fam.corrections) ? fam.corrections.head : null,
    isPlainObject(fam.corrections) ? fam.corrections.applicant : null);
  const correctionPmt = isPlainObject(corrections.pmt)
    ? corrections.pmt : {};
  const pulled = firstArray(head && head.pmt_answers,
    fam.pmt_answers, fam.application_pmt, fam.pmt_values,
    defs.pmt_answers, head && head.application_pmt);
  const selected = {};
  if (!head) {
    return {
      selected, householdSize: 0, rooms: null, complete: false,
      missing: PMT_QUESTIONS.map(([qid, question]) => ({ qid, question })),
    };
  }

  const idsOf = answerIds;
  const has = (obj, key) => Object.prototype.hasOwnProperty.call(obj, key);
  const set = (qid, raw, allowEmpty = false) => {
    let ids = idsOf(raw);
    if (qid === 500) ids = ids.map((id) => (id >= 1 && id <= 20 ? 500 + id : id));
    const valid = QUESTION_BY_ID.get(qid)?.options;
    const ok = valid ? ids.filter((id) => valid.has(id)) : [];
    if (ok.length || allowEmpty) selected[qid] = qid === 47 ? ok : ok.slice(0, 1);
    return ok;
  };
  const source = (qid, headKey) => {
    const correctionIds = pmtMapIds(correctionPmt, qid);
    if (correctionIds !== undefined) {
      return { present: true, explicit: true, ids: correctionIds };
    }
    if (headKey && head[headKey] !== undefined && head[headKey] !== null
      && String(head[headKey]).trim() !== '') {
      return { present: true, explicit: false, ids: idsOf(head[headKey]) };
    }
    if (headKey && has(corrections, headKey)) {
      return { present: true, explicit: true, ids: idsOf(corrections[headKey]) };
    }
    for (const map of overrideMaps) {
      const ids = pmtMapIds(map, qid);
      if (ids !== undefined) {
        return { present: true, explicit: true, ids };
      }
    }
    const ids = pulledIds(pulled, qid);
    if (ids && ids.length) return { present: true, explicit: false, ids };
    return { present: false, explicit: false, ids: [] };
  };
  const pickManual = (qid, headKey) => {
    const src = source(qid, headKey);
    if (src.present && src.ids.length) set(qid, src.ids);
  };
  const pickGeneric = (qid, headKey, fallback) => {
    const src = source(qid, headKey);
    if (src.present) {
      if (src.ids.length) set(qid, src.ids);
      else if (!src.explicit) set(qid, [fallback]);
    } else set(qid, [fallback]);
  };
  const pickDerived = (qid, derivedIds) => {
    if (derivedIds && derivedIds.length) { set(qid, derivedIds); return; }
    const src = source(qid, null);
    if (src.present && src.ids.length) set(qid, src.ids);
  };

  const ethnic = defs.is_ethnic ?? head.is_ethnic ?? 0;
  pickDerived(576, [truthyFlag(ethnic) ? 577 : 578]);
  const area = numericValue(defs.area_type_id ?? defs.areaTypeId
    ?? head.area_type_id ?? head.areaTypeId ?? 1);
  pickDerived(530, [area === 2 ? 532 : (area === 3 ? 531 : 534)]);

  const declaredHousehold = numericValue(defs.total_members
    ?? defs.totalMembers ?? fam.total_members ?? fam.household_size
    ?? fam.householdSize ?? head.household_size);
  const householdSize = rawMembers.length
    ? 1 + members.length
    : Math.max(1, Math.floor(declaredHousehold || 1));
  set(1, [COUNT_OPTION[1][Math.min(10, householdSize)]]);

  const declaredChildren = numericValue(defs.children_under_18
    ?? defs.childrenUnder18 ?? fam.children_under_18);
  if (declaredChildren !== null && declaredChildren >= 0) {
    set(7, [COUNT_OPTION[7][Math.min(7, Math.floor(declaredChildren))]]);
  } else {
    const kids = [head, ...members].filter((person) => {
      const age = ageYears(person);
      const marital = numericValue(person.maritial_status_id
        ?? person.marital_status_id ?? person.marital_status) || 0;
      const marriedMinor = age !== null && age < 18
        && (marital === 101 || ['Husband', 'Wife', 'Daughter-in-law', 'Son-in-law']
          .includes(person.relation));
      return age !== null && age < 18 && !marriedMinor;
    }).length;
    set(7, [COUNT_OPTION[7][Math.min(7, kids)]]);
  }

  const headAge = ageYears({ ...head, dob: head.dob || corrections.dob });
  pickDerived(12, headAge === null ? []
    : [headAge < 41 ? 439 : (headAge < 60 ? 440 : 441)]);
  const eduBand = {
    88: 'illit', 188: 0, 189: 0, 190: 0, 191: 0, 192: 1, 89: 1,
    193: 1, 90: 1, 91: 1, 92: 2, 93: 2, 194: 2, 195: 2,
    196: 2, 197: 2, 198: 2, 199: 0, 94: 0,
  };
  const headBand = eduBand[numericValue(head.education_status_id
    ?? head.educationStatusId ?? corrections.education_status_id)];
  pickDerived(14, headBand === undefined ? []
    : [{ illit: 385, 0: 382, 1: 383, 2: 384 }[headBand]]);
  const spouse = members.find((m) => /^(?:husband|wife|স্বামী|স্ত্রী)$/i
      .test(String(m.relation || m.relationship || m.relation_name
        || m.relationship_name || m.relation_bn || '').trim())
    || [159, 186].includes(numericValue(m.relationship_id
      ?? m.relation_id ?? m.relationshipId ?? m.relationId
      ?? m.relation_type_id) || 0));
  if (!spouse) pickDerived(18, [604]);
  else {
    // Spouse education may live on the member row under alias
    // keys, or in member corrections keyed by identity/index.
    const memberCorrections = firstPlainObject(
      isPlainObject(fam.corrections) ? fam.corrections.members : null);
    const spouseIdentity = personIdentity(spouse);
    const spouseCorr = (spouseIdentity && isPlainObject(
      memberCorrections[spouseIdentity])
      ? memberCorrections[spouseIdentity] : null)
      || (Array.isArray(fam.corrections?.members)
        ? fam.corrections.members.find((c) => isPlainObject(c)
          && personIdentity(c) === spouseIdentity) : null)
      || {};
    const spouseBand = eduBand[numericValue(
      spouse.education_status_id ?? spouse.educationStatusId
      ?? spouse.education_id ?? spouse.educationId
      ?? spouse.education ?? spouseCorr.education_status_id
      ?? spouseCorr.education_id)];
    pickDerived(18, spouseBand === undefined ? []
      : [{ illit: 412, 0: 409, 1: 410, 2: 411 }[spouseBand]]);
  }

  pickGeneric(571, 'pmt_ownership', PICK_DEFAULTS.ownership);
  pickGeneric(36, 'pmt_kitchen', PICK_DEFAULTS.kitchen);
  pickGeneric(33, 'pmt_dining', PICK_DEFAULTS.dining);
  pickGeneric(40, 'pmt_water', PICK_DEFAULTS.water);
  pickGeneric(548, 'pmt_fuel', PICK_DEFAULTS.fuel);
  pickGeneric(41, 'pmt_latrine', PICK_DEFAULTS.latrine);
  pickGeneric(567, 'pmt_electricity', PICK_DEFAULTS.electricity);
  pickGeneric(25, 'pmt_land', PICK_DEFAULTS.land);
  pickGeneric(595, 'pmt_diesel', PICK_DEFAULTS.diesel);

  const abroadAny = members.some((m) => truthyFlag(m.is_abroad ?? m.isAbroad ?? m.abroad));
  if (abroadAny || truthyFlag(head.abroad_derived_from_members)) {
    const src = source(29, 'pmt_remittance');
    if (!(src.present && src.explicit && !src.ids.length)) {
      set(29, [abroadAny ? 275 : 276]);
    }
  } else pickGeneric(29, 'pmt_remittance', PICK_DEFAULTS.remittance);

  pickManual(536, 'pmt_floor');
  pickManual(30, 'pmt_wall');
  pickManual(393, 'pmt_roof');
  const homeCombo = HOME_COMBOS[numericValue(
    head.home_combo ?? fam.home_combo ?? defs.home_combo)];
  if (homeCombo) {
    if (!selected[536]) set(536, [homeCombo.floor]);
    if (!selected[30]) set(30, [homeCombo.wall]);
    if (!selected[393]) set(393, [homeCombo.roof]);
  }
  pickManual(500, 'no_of_room');
  if (!selected[500]) {
    // Room count may be saved only as its Bangla/English label
    // (no_of_room_name) or as a count on the family/defaults.
    const roomLabel = numericValue(head.no_of_room_name
      ?? head.noOfRoomName ?? fam.no_of_room ?? fam.noOfRoom
      ?? defs.no_of_room ?? defs.rooms ?? fam.rooms);
    if (roomLabel !== null && roomLabel >= 1 && roomLabel <= 20) {
      set(500, [500 + Math.floor(roomLabel)]);
    }
  }

  const professionIds = [head, ...members].flatMap((person) => [
    person.profession, person.profession_id,
    person.livelihood_profession_id, person.livelihoodProfessionId,
  ].map(numericValue).filter((n) => n !== null));
  if (professionIds.some((id) => AGRICULTURE_IDS.has(id))) set(22, [402]);
  else {
    const src = source(22, 'pmt_occupation');
    if (src.present && src.ids.length) set(22, src.ids);
    else if (!src.explicit && !professionIds.some((id) => LABOUR_IDS.has(id))) {
      set(22, [404]);
    }
  }

  const fuel = selected[548] && selected[548][0];
  const lpg = source(579, 'pmt_lpg');
  if (lpg.present && lpg.ids.length) {
    if (!(fuel === 556 && lpg.ids.length === 1 && lpg.ids[0] === 590 && !lpg.explicit)) {
      set(579, lpg.ids);
    }
  } else if (!lpg.explicit && fuel !== 556) set(579, [PICK_DEFAULTS.lpg]);

  const assets = source(47, 'pmt_assets');
  if (truthyFlag(head.pmt_assets_explicit) && Array.isArray(head.pmt_assets)
    && !assets.explicit) {
    set(47, head.pmt_assets, true);
  } else if (assets.present) {
    if (assets.ids.length) set(47, assets.ids);
    else if (assets.explicit) set(47, [], true);
    else set(47, ASSET_DEFAULT_IDS);
  } else set(47, ASSET_DEFAULT_IDS);

  const rooms = selected[500] && selected[500][0] ? selected[500][0] - 500 : null;
  const missing = PMT_QUESTIONS
    .filter(([qid]) => !selected[qid]
      || (!selected[qid].length && qid !== 47)
      || (qid === 500 && !rooms))
    .map(([qid, question]) => ({ qid, question }));
  const complete = missing.length === 0 && !!rooms;
  return { selected, householdSize, rooms, complete, missing };
}

export const PMT_BASE_SCORE = 871;

// Transparent calculation breakdown for Admin. A provided/server
// score is labelled source:'server' and never replaced; the
// calculated check is included only as calculated_score. With no
// server score, a complete PMT is source:'calculated'. Incomplete
// manual answers are source:'incomplete' with exact missing
// questions and no invented score or math.
export function familyPmtBreakdown(family, providedScore = null) {
  const { selected, householdSize, rooms, complete, missing }
    = familyPmtSelection(family);
  const serverScore = typeof providedScore === 'number'
    && Number.isFinite(providedScore) ? providedScore : null;
  let raw = 0;
  for (const [qid, ids] of Object.entries(selected)) {
    const options = QUESTION_BY_ID.get(Number(qid))?.options;
    for (const id of ids) raw += options?.get(id)?.score || 0;
  }
  const deduction = complete ? 7 * householdSize / rooms : null;
  const unrounded = complete ? PMT_BASE_SCORE + raw - deduction : null;
  const calculatedScore = complete ? Math.round(unrounded) : null;
  return {
    source: serverScore !== null ? 'server'
      : (complete ? 'calculated' : 'incomplete'),
    complete,
    base: PMT_BASE_SCORE,
    raw_option_total: complete ? raw : null,
    household_size: householdSize || null,
    rooms: rooms || null,
    deduction,
    unrounded,
    rounded: calculatedScore,
    calculated_score: calculatedScore,
    server_score: serverScore,
    score: serverScore !== null ? serverScore : calculatedScore,
    // Exact check only: UI shows the math as a check beside a
    // server score only when it reproduces that score exactly.
    calculated_matches_server: serverScore !== null && complete
      ? calculatedScore === serverScore : null,
    missing,
  };
}

export function calculateFamilyPmtScore(family) {
  return familyPmtBreakdown(family).calculated_score;
}

export function familyPmtDisplayRows(family) {
  const { selected } = familyPmtSelection(family);
  const rows = [];
  for (const [qid, question] of PMT_QUESTIONS) {
    const ids = selected[qid];
    if (!ids || (!ids.length && qid !== 47)) continue;
    const options = QUESTION_BY_ID.get(qid).options;
    const optionScores = ids.map((id) => ({
      id,
      label: options.get(id)?.label || '',
      score: options.get(id)?.score || 0,
    }));
    rows.push({
      qid,
      question,
      answer: ids.length
        ? optionScores.map((o) => o.label).filter(Boolean).join(', ')
        : 'কোনটি নেই',
      // Per-question option score so the raw total can be verified
      // by adding the PMT rows (assets question sums its options).
      score: optionScores.reduce((sum, o) => sum + o.score, 0),
      option_scores: optionScores,
    });
  }
  return rows;
}
