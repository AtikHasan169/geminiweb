import type { ReactNode } from 'react';
import { formatIncome, householdIncome } from './bhata-income.mjs';

/**
 * Saved Family profile rendered like the bhata website profile / official
 * application PDF: white sheet, Nikosh Bangla font (Hind Siliguri web
 * fallback), navy #1c3b68 section bars, bordered label/value tables,
 * sections in bhata order, exact photo slots
 * (image = applicant, signature, house_image = home/house).
 * Bangla option labels come from the bhata offline reference lookups.
 */

export interface BhataPhoto {
  name?: string; slot?: string; base64?: string; dataUrl?: string;
  has_photo?: boolean; photo_error?: boolean;
}
export interface BhataProfileData {
  status?: string;
  draft_id?: string;
  family_id?: string;
  application_id?: string;
  result?: Record<string, unknown> | null;
  head_name_bn?: string;
  head_name_en?: string;
  head_nid?: string;
  head_dob?: string;
  pmt_score?: number | null;
  pmt_breakdown?: {
    source: 'server' | 'calculated' | 'incomplete';
    complete: boolean;
    base: number;
    raw_option_total: number | null;
    household_size: number | null;
    rooms: number | null;
    deduction: number | null;
    unrounded: number | null;
    rounded: number | null;
    calculated_score: number | null;
    server_score: number | null;
    score: number | null;
    calculated_matches_server: boolean | null;
    missing: { qid: number; question: string }[];
  } | null;
  pmt_rows?: {
    qid: number; question: string; answer: string; score?: number;
    option_scores?: { id: number; label: string; score: number }[];
  }[];
  family?: Record<string, unknown>;
  photos?: Record<string, BhataPhoto[]>;
  head_mobile?: string;
  head_mobile_pending?: boolean;
  mfs_provider_id?: string;
  mfs_provider_name?: string;
  mfs_provider_pending?: boolean;
  helping?: {
    member_count?: number; ward_no?: string; village?: string;
    post_code?: string; head_mobile?: string; head_mobile_masked?: string;
    head_mobile_pending?: boolean; mfs_provider_id?: string;
    mfs_provider_name?: string; mfs_provider_pending?: boolean;
    pmt_score?: number | null;
  } | null;
}

const EDU: Record<string, string> = { '88': 'নিরক্ষর', '188': 'প্রাক-প্রাথমিক', '189': '১ম শ্রেণি', '190': '১ম–৪র্থ শ্রেণি পাশ', '191': '৫ম/পিইসি/ইবতেদায়ী', '192': '৬ষ্ঠ–৭ম', '89': 'অষ্টম শ্রেণি/জেএসসি', '193': '৯ম', '90': 'এসএসসি/দাখিল', '91': 'এইচএসসি/আলিম', '92': 'স্নাতক (সম্মান)', '93': 'স্নাতকোত্তর/কামিল', '194': 'পিএইচডি', '195': 'এমবিবিএস/বিডিএস', '196': 'নার্সিং/মিডওয়াইফারি', '197': 'ইঞ্জিনিয়ারিং (বিএসসি+)', '198': 'ডিপ্লোমা', '199': 'উপানুষ্ঠানিক', '94': 'অন্যান্য' };
const PROF: Record<string, string> = { '210': 'কৃষিকাজ', '211': 'ব্যবসা', '212': 'বেসরকারি চাকরি', '213': 'সরকারি চাকরি', '214': 'কৃষি/অকৃষি দিনমজুর', '215': 'গার্মেন্টস কর্মী', '216': 'রিকশা/ভ্যানচালক', '217': 'পরিবহন শ্রমিক', '218': 'হোটেল/রেস্টুরেন্ট কর্মী', '219': 'গৃহকর্মী', '220': 'ছাত্র/ছাত্রী', '221': 'শিক্ষানবিশ', '222': 'বেকার', '223': 'অবসরপ্রাপ্ত/পেনশনভোগী', '224': 'বয়স্ক/অক্ষম/অসুস্থ', '225': 'গৃহিণী', '275': 'প্রযোজ্য নয়', '226': 'অন্যান্য' };
const REL: Record<string, string> = { '260': 'নিজ', '157': 'পিতা', '158': 'মাতা', '159': 'স্বামী', '160': 'পুত্র', '161': 'কন্যা', '173': 'দাদা', '174': 'দাদী', '175': 'ভাই', '176': 'বোন', '177': 'শ্বশুর', '178': 'শ্বাশুড়ি', '179': 'দেবর', '180': 'ননদ', '182': 'ছেলের বউ', '183': 'নাতি', '184': 'নাতিন', '186': 'স্ত্রী', '187': 'জামাতা', '262': 'বেতনভুক্ত গৃহকর্মী', '263': 'অন্যান্য আত্মীয়', '264': 'অনাত্মীয়', '265': 'শ্যালক/শ্যালিকা' };
const CASH: Record<string, string> = { '266': 'খাদ্য ও পরিবারের ভরণপোষণ', '267': 'চিকিৎসা', '268': 'সন্তানের শিক্ষা', '269': 'বাসস্থান নির্মান/মেরামত', '270': 'পোশাক/বস্ত্র/কাপড় ক্রয়', '271': 'আয়বর্ধক কর্মসূচি', '272': 'সঞ্চয়', '273': 'ঋণ পরিশোধ', '274': 'অন্যান্য' };
const RELIGION: Record<string, string> = { '96': 'ইসলাম', '97': 'হিন্দু', '98': 'বৌদ্ধ', '99': 'খ্রিষ্টান', '100': 'অন্যান্য' };
const GENDER: Record<string, string> = { '23': 'পুরুষ', '24': 'নারী', '95': 'হিজড়া', '1': 'পুরুষ', '2': 'নারী', '3': 'হিজড়া' };
const MARITAL: Record<string, string> = { '1': 'বিবাহিত', '2': 'অবিবাহিত', '3': 'বিধবা/বিপত্নীক', '4': 'তালাকপ্রাপ্ত', '5': 'পৃথক' };
const BANK: Record<string, string> = { '1': 'সোনালী ব্যাংক (Sonali Bank)', '4': 'বাংলাদেশ কৃষি ব্যাংক', '5': 'রাজশাহী কৃষি উন্নয়ন ব্যাংক', '11': 'জনতা ব্যাংক লিমিটেড', '13': 'অগ্রণী ব্যাংক লিমিটেড', '14': 'রূপালী ব্যাংক', '15': 'ব্র্যাক ব্যাংক লিমিটেড', '16': 'ডাচ বাংলা ব্যাংক লিমিটেড', '17': 'ইস্টার্ন ব্যাংক লিমিটেড', '18': 'ইউনাইটেড কমার্শিয়াল ব্যাংক লিমিটেড', '20': 'ঢাকা ব্যাংক লিমিটেড', '21': 'ইসলামী ব্যাংক বাংলাদেশ লিমিটেড', '22': 'উত্তরা ব্যাংক লিমিটেড', '23': 'পূবালী ব্যাংক লিমিটেড', '26': 'দ্য সিটি ব্যাংক পিএলসি', '30': 'প্রাইম ব্যাংক লিমিটেড', '31': 'সোশ্যাল ইসলামী ব্যাংক লিমিটেড', '33': 'আল-আরাফাহ ইসলামী ব্যাংক লিমিটেড', '37': 'ব্যাংক এশিয়া লিমিটেড', '44': 'এবি ব্যাংক', '64': 'এনআরবি কমার্শিয়াল ব্যাংক লিমিটেড', '65': 'মধুমতি ব্যাংক লিমিটেড', '66': 'এনআরবিসি ব্যাংক' };
const BRANCH: Record<string, string> = { '7815': 'নন্দলালপুর শাখা (Nandalalpur Branch)' };

type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v && typeof v === 'object' && !Array.isArray(v) ? v as Rec : {});
const txt = (v: unknown): string => (typeof v === 'string' || typeof v === 'number' ? String(v).trim() : '');
const pick = (o: Rec, keys: string[]): string => {
  for (const k of keys) { const v = txt(o[k]); if (v) return v; }
  return '';
};
const label = (map: Record<string, string>, v: unknown): string => {
  const s = txt(v);
  return s ? (map[s] || '') : '';
};
const yesNo = (v: unknown): string => (v === 1 || v === '1' || v === true ? 'হ্যাঁ'
  : v === 2 || v === '2' || v === 0 || v === '0' || v === false ? 'না' : '');
function ageFromDob(dob: string): string {
  const m = dob.match(/(\d{4})-(\d{2})-(\d{2})/);
  if (!m) return '';
  const now = new Date();
  let age = now.getFullYear() - Number(m[1]);
  if (now.getMonth() + 1 < Number(m[2])
    || (now.getMonth() + 1 === Number(m[2]) && now.getDate() < Number(m[3]))) age -= 1;
  return age >= 0 && age < 130 ? String(age) : '';
}
export function bhataPhotoSrc(photo?: BhataPhoto): string {
  if (!photo) return '';
  if (photo.dataUrl) return photo.dataUrl;
  if (photo.base64) return `data:image/jpeg;base64,${photo.base64}`;
  return '';
}

const FONT = "'Nikosh','Hind Siliguri','Noto Sans Bengali','Segoe UI',sans-serif";
const NAVY = '#1c3b68';

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="mt-4">
      <h4 className="px-3 py-1.5 text-[15px] font-bold text-white" style={{ background: NAVY }}>
        {title}
      </h4>
      <div className="border border-t-0 border-slate-400">{children}</div>
    </section>
  );
}

function Rows({ rows }: { rows: [string, ReactNode][] }) {
  const shown = rows.filter(([, v]) => v !== '' && v !== null && v !== undefined);
  if (!shown.length) return <p className="px-3 py-2 text-sm text-slate-500">তথ্য সংরক্ষিত নেই</p>;
  return (
    <table className="w-full border-collapse text-sm">
      <tbody>
        {shown.map(([k, v]) => (
          <tr key={k} className="border-b border-slate-300 last:border-b-0">
            <th className="w-[38%] border-r border-slate-300 bg-[#eef2f7] px-3 py-1.5 text-left align-top font-semibold text-slate-700 sm:w-[30%]">{k}</th>
            <td className="px-3 py-1.5 align-top text-slate-900">{v}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function PhotoBox({ title, photo, tall }: { title: string; photo?: BhataPhoto; tall?: boolean }) {
  const src = bhataPhotoSrc(photo);
  return (
    <figure className="border border-slate-400 bg-white p-1.5 text-center">
      {src
        ? <img src={src} alt={title} className={`w-full object-cover ${tall ? 'h-36' : 'h-24'}`} />
        : <div className={`flex w-full items-center justify-center bg-slate-50 px-2 text-center text-xs text-slate-400 ${tall ? 'h-36' : 'h-24'}`}>{photo?.photo_error ? 'ছবি লোড হয়নি' : photo?.has_photo ? 'ছবি লোড হচ্ছে…' : 'ছবি নেই'}</div>}
      <figcaption className="pt-1 text-xs font-semibold text-slate-700">{title}</figcaption>
    </figure>
  );
}

export function BhataProfileView({ profile, nidNode, renderId, statusText, savedText, footer }: {
  profile: BhataProfileData;
  nidNode?: ReactNode;
  // Click-to-copy renderer for Application/Family/Draft IDs;
  // called only with a real value, never the — placeholder.
  renderId?: (label: string, value: string) => ReactNode;
  statusText: string;
  savedText?: string;
  footer?: ReactNode;
}) {
  const fam = rec(profile.family);
  const head = rec(fam.head);
  const defaults = rec(fam.form_defaults);
  const members = (Array.isArray(fam.family_members) ? fam.family_members : []).map(rec);
  const cash = (Array.isArray(fam.cash_usages) ? fam.cash_usages : []).map(rec);
  const pulled = Array.isArray(profile.photos?.pulled) ? profile.photos.pulled : [];
  const allPhotos = Object.values(profile.photos || {}).flat();
  const bySlot = (slots: string[]) => pulled.find((p) => slots.includes(String(p.slot || '').toLowerCase()))
    || allPhotos.find((p) => slots.includes(String(p.slot || '').toLowerCase()));
  const applicantPhoto = bySlot(['image', 'applicant', 'applicant_photo', 'photo']);
  const signaturePhoto = bySlot(['signature']);
  const housePhoto = bySlot(['house_image', 'house', 'home', 'house_photo']);

  const headNameBn = txt(head.name_bn) || profile.head_name_bn || '';
  const headNameEn = txt(head.name_en) || profile.head_name_en || '';
  const dob = profile.head_dob || pick(head, ['dob', 'date_of_birth']);
  const age = txt(head.age) || ageFromDob(dob);
  const cashTotal = cash.reduce((sum, c) => sum + (Number(c.amount) || 0), 0);
  const result = rec(profile.result);
  const applicationId = profile.application_id
    || pick(result, ['applicationId', 'application_id'])
    || pick(fam, ['application_id', 'applicationId'])
    || pick(head, ['application_id', 'applicationId']);
  const familyId = profile.family_id || pick(result, ['familyId', 'family_id']);
  const draftId = profile.draft_id || pick(result, ['draftId', 'draft_id']);
  const scoreRaw = profile.pmt_score ?? profile.helping?.pmt_score ?? result.score
    ?? result.pmt_score ?? fam.pmt_score ?? head.pmt_score;
  const pmtScore = typeof scoreRaw === 'number' ? scoreRaw
    : (typeof scoreRaw === 'string' && /^-?\d+(\.\d+)?$/.test(scoreRaw.trim())
      ? Number(scoreRaw) : null);
  const pmtRows = Array.isArray(profile.pmt_rows) ? profile.pmt_rows : [];
  const pmtBreakdown = profile.pmt_breakdown || null;
  // Show the math when geminiweb calculated the score, or as an
  // exact check beside a server score. A server score is never
  // presented as calculated, and incomplete PMT shows no math.
  const showPmtMath = !!pmtBreakdown && pmtBreakdown.complete
    && (pmtBreakdown.source === 'calculated'
      || (pmtBreakdown.source === 'server'
        && pmtBreakdown.calculated_matches_server === true));
  const pmtScoreLabel = pmtBreakdown?.source === 'server'
    ? 'PMT স্কোর (সার্ভার)'
    : pmtBreakdown?.source === 'calculated'
      ? 'PMT স্কোর (হিসাব করা)'
      : 'PMT স্কোর';
  const fmtNum = (v: number | null | undefined): string => (
    typeof v === 'number' && Number.isFinite(v)
      ? String(Math.round(v * 100) / 100) : '—');
  const signed = (v: number | null | undefined): string => (
    typeof v === 'number' && Number.isFinite(v)
      ? `${v > 0 ? '+' : ''}${fmtNum(v)}` : '—');
  const roomRow = pmtRows.find((row) => row.qid === 500);
  // no_of_room is the internal PMT option ID (for example 502);
  // the visible room count is its Bangla label (for example ২).
  const roomCount = roomRow?.answer || txt(head.no_of_room_name)
    || (typeof head.no_of_room === 'number' && head.no_of_room >= 1 && head.no_of_room <= 20
      ? String(head.no_of_room) : '');
  const headMobile = profile.head_mobile
    || profile.helping?.head_mobile || '';
  const headMobilePending = !headMobile
    && !!(profile.head_mobile_pending
      || profile.helping?.head_mobile_pending);
  const mfsProviderName = profile.mfs_provider_name
    || profile.helping?.mfs_provider_name || '';
  const mfsProviderPending = !mfsProviderName
    && !!(profile.mfs_provider_pending
      || profile.helping?.mfs_provider_pending);

  const income = householdIncome(head, members);
  const memberRows = [
    { r: head, relation: 'নিজ (খানাপ্রধান)' },
    ...income.members.map((r) => ({
      r,
      relation: label(REL, r.relationship_id) || pick(r, ['relation', 'relationship', 'relation_name']) || 'সদস্য',
    })),
  ];

  return (
    <div className="bg-white px-4 py-5 text-slate-900 sm:px-6" style={{ fontFamily: FONT }}>
      {/* Official header, photo top-right like bhata PDF */}
      <div className="flex items-start gap-4">
        <div className="min-w-0 flex-1 text-center">
          <p className="text-lg font-bold" style={{ color: NAVY }}>গণপ্রজাতন্ত্রী বাংলাদেশ সরকার</p>
          <p className="text-[15px] font-semibold text-slate-800">সমাজসেবা অধিদপ্তর</p>
          <p className="mt-1 text-base font-bold" style={{ color: NAVY }}>পরিবার কার্ড অনলাইন আবেদনপত্র</p>
          <p className="mt-1.5 text-[13px] leading-relaxed text-slate-700">
            আবেদন আইডি: {applicationId && applicationId !== '—'
              ? (renderId ? renderId('আবেদন আইডি', applicationId) : <b>{applicationId}</b>)
              : <b>—</b>}{' · '}
            পরিবার আইডি: {familyId && familyId !== '—'
              ? (renderId ? renderId('পরিবার আইডি', familyId) : <b>{familyId}</b>)
              : <b>—</b>}{' · '}
            খসড়া আইডি: {draftId && draftId !== '—'
              ? (renderId ? renderId('খসড়া আইডি', draftId) : <b>{draftId}</b>)
              : <b>—</b>}
          </p>
          <p className="mt-0.5 text-[13px] text-slate-700">
            PMT স্কোর: <b>{pmtScore !== null ? pmtScore : '—'}</b>{' · '}
            অবস্থা: <b>{statusText}</b>
            {savedText ? <>{' · '}সংরক্ষিত: {savedText}</> : null}
          </p>
        </div>
        <div className="w-24 shrink-0 sm:w-28">
          <PhotoBox title="আবেদনকারীর ছবি" photo={applicantPhoto} tall />
        </div>
      </div>

      <Section title="ব্যক্তিগত তথ্য">
        <Rows rows={[
          ['নাম (বাংলা)', headNameBn],
          ['নাম (ইংরেজি)', headNameEn],
          ['জাতীয় পরিচয়পত্র নম্বর', nidNode || profile.head_nid || pick(head, ['nid', 'nid_or_brn'])],
          ['জন্ম তারিখ', dob ? `${dob}${age ? ` (বয়স ${age})` : ''}` : ''],
          ['পিতার নাম', pick(head, ['father_name_bn', 'father_name_en'])],
          ['মাতার নাম', pick(head, ['mother_name_bn', 'mother_name_en'])],
          ['স্বামী/স্ত্রীর নাম', pick(head, ['spouse_name_bn', 'husband_name_bn', 'spouse_name', 'husband_name'])],
          ['লিঙ্গ', label(GENDER, head.gender_id) || txt(head.gender)],
          ['ধর্ম', label(RELIGION, head.religion_id) || txt(head.religion) || txt(defaults.religion_label)],
          ['বৈবাহিক অবস্থা', label(MARITAL, head.maritial_status_id ?? head.marital_status)],
          ['শিক্ষাগত যোগ্যতা', label(EDU, head.education_status_id)],
          ['পেশা', label(PROF, head.livelihood_profession_id ?? head.profession)
            || pick(head, ['profession_alias', 'profession_name'])],
          ['মোবাইল নম্বর', headMobile
            ? (renderId
              ? renderId('মোবাইল নম্বর', headMobile)
              : <b>{headMobile}</b>)
            : (headMobilePending
              ? 'যাচাই বাকি — Refresh করুন' : '—')],
          ['মোবাইল ব্যাংকিং হিসাব', mfsProviderName
            || (mfsProviderPending
              ? 'যাচাই বাকি — Refresh করুন' : '—')],
          ['বার্ষিক আয় (টাকা)', formatIncome(head.estimate_annual_income)],
          ['মোট বার্ষিক আয় (টাকা)', formatIncome(income.total)],
          ['প্রতিবন্ধী কি না', yesNo(head.is_disabled)],
          ['সামাজিক নিরাপত্তা কর্মসূচির আওতাভুক্ত', yesNo(head.is_ssnp_covered)],
          ['সমাজসেবা অধিদপ্তরের সুবিধাভোগী', yesNo(head.is_dss_training_or_financial_benefit)],
        ]} />
      </Section>

      <Section title="ঠিকানার তথ্য">
        <Rows rows={[
          ['গ্রাম/মহল্লা', profile.helping?.village || pick(defaults, ['village', 'gram']) || pick(fam, ['village', 'gram'])],
          ['ওয়ার্ড নং', profile.helping?.ward_no || txt(defaults.ward_no)],
          ['ইউনিয়ন/পৌরসভা', pick(fam, ['permanent_address_union_name', 'address_union_name', 'union_name'])],
          ['উপজেলা/থানা', pick(fam, ['permanent_address_thana_name', 'address_thana_name', 'thana_name', 'upazila_name'])],
          ['জেলা', pick(fam, ['permanent_address_district_name', 'address_district_name', 'district_name'])],
          ['বিভাগ', pick(fam, ['permanent_address_division_name', 'address_division_name', 'division_name'])],
          ['পোস্ট কোড', profile.helping?.post_code || txt(defaults.post_code) || txt(fam.post_code)],
        ]} />
      </Section>

      <Section title="কর্মসূচির তথ্য">
        <Rows rows={[
          ['কর্মসূচি', pick(fam, ['program_name', 'programme_name', 'current_program']) || 'পরিবার কার্ড'],
          ['খানার মোট সদস্য', txt(defaults.total_members) || String(memberRows.length)],
          ['পুরুষ সদস্য', txt(defaults.male_count)],
          ['নারী সদস্য', txt(defaults.female_count)],
          ['১৮ বছরের নিচে শিশু', txt(defaults.children_under_18)],
          ['প্রবাসী সদস্য', txt(defaults.bidesh_count)],
          ['ক্ষুদ্র নৃগোষ্ঠী', yesNo(defaults.is_ethnic)],
        ]} />
      </Section>

      <Section title="ব্যাংক তথ্য">
        <Rows rows={[
          ['ব্যাংকের নাম', label(BANK, pick(fam, ['bank_name_id', 'bank_id'])
            || pick(head, ['bank_name_id', 'bank_id'])
            || pick(fam, ['bank_name']) || pick(head, ['bank_name']))
            || pick(fam, ['bank_name']) || pick(head, ['bank_name'])],
          ['শাখার নাম', label(BRANCH, pick(fam, ['branch_name_id', 'branch_id'])
            || pick(head, ['branch_name_id', 'branch_id'])
            || pick(fam, ['branch_name']) || pick(head, ['branch_name']))
            || pick(fam, ['branch_name']) || pick(head, ['branch_name'])],
          ['হিসাবের ধরন', pick(fam, ['account_type_name'])],
          ['হিসাবধারী', headNameBn || headNameEn],
        ]} />
      </Section>

      <Section title="PMT তথ্য">
        <Rows rows={[
          [pmtScoreLabel, pmtScore !== null ? String(pmtScore) : '—'],
          ['ঘরের সংখ্যা', roomCount],
        ]} />
        {showPmtMath && pmtBreakdown && (
          <div className="border-t border-slate-300 bg-gradient-to-b from-white/85 to-slate-50/70 px-3 py-3 shadow-[inset_0_1px_0_rgba(255,255,255,0.85)] backdrop-blur-xl">
            <p className="text-[11px] font-bold tracking-[0.08em] text-slate-500 uppercase">
              {pmtBreakdown.source === 'server'
                ? 'হিসাব যাচাই (সার্ভার স্কোরের সঙ্গে মিলেছে)'
                : 'স্কোরের হিসাব'}
            </p>
            <p className="mt-1.5 text-sm leading-relaxed text-slate-800">
              ভিত্তি <b>{fmtNum(pmtBreakdown.base)}</b>
              {' + '}অপশন স্কোরের যোগফল <b>{signed(pmtBreakdown.raw_option_total)}</b>
              {' − '}(7 × খানার সদস্য <b>{fmtNum(pmtBreakdown.household_size)}</b>
              {' ÷ '}ঘর <b>{fmtNum(pmtBreakdown.rooms)}</b>
              {' = '}<b>{fmtNum(pmtBreakdown.deduction)}</b>)
              {' = '}<b>{fmtNum(pmtBreakdown.unrounded)}</b>
              {' → '}রাউন্ড করে <b>{fmtNum(pmtBreakdown.rounded)}</b>
            </p>
            <p className="mt-1 font-mono text-xs break-all text-slate-500">
              {fmtNum(pmtBreakdown.base)} + ({fmtNum(pmtBreakdown.raw_option_total)})
              {' − '}(7 × {fmtNum(pmtBreakdown.household_size)} ÷ {fmtNum(pmtBreakdown.rooms)})
              {' = '}{fmtNum(pmtBreakdown.unrounded)} → {fmtNum(pmtBreakdown.rounded)}
            </p>
          </div>
        )}
        {pmtBreakdown && !pmtBreakdown.complete
          && pmtBreakdown.missing.length > 0
          && !(pmtBreakdown.source === 'server'
            && pmtBreakdown.missing.length === 1
            && pmtBreakdown.missing[0].qid === 18) && (
          <div className="border-t border-slate-300 bg-amber-50/80 px-3 py-3">
            <p className="text-sm font-semibold text-amber-900">
              PMT হিসাব অসম্পূর্ণ — নিচের উত্তর সংরক্ষিত নেই, তাই স্কোর হিসাব করা হয়নি:
            </p>
            <ul className="mt-1 list-disc pl-5 text-sm text-amber-900">
              {pmtBreakdown.missing.map((m) => (
                <li key={m.qid}>{m.question}</li>
              ))}
            </ul>
          </div>
        )}
        <Rows rows={pmtRows
          .filter((row) => row.qid !== 500)
          .map((row): [string, ReactNode] => [
            row.question,
            <span key={row.qid}>
              {row.answer}
              {typeof row.score === 'number' && (
                <span className="ml-2 inline-flex items-center rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-[11px] font-semibold text-slate-600">
                  স্কোর {signed(row.score)}
                </span>
              )}
              {row.option_scores && row.option_scores.length > 1 && (
                <span className="mt-1 block text-xs text-slate-500">
                  {row.option_scores
                    .map((o) => `${o.label} (${signed(o.score)})`).join(' · ')}
                </span>
              )}
            </span>,
          ])} />
      </Section>

      <Section title="পরিবারের সদস্যদের তথ্য">
        <div className="overflow-x-auto">
          <table className="w-full min-w-[640px] border-collapse text-sm">
            <thead>
              <tr className="bg-[#eef2f7] text-left text-slate-700">
                {['ক্রমিক', 'নাম', 'সম্পর্ক', 'বয়স', 'শিক্ষা', 'পেশা', 'আয় (টাকা)', 'জন্ম তারিখ'].map((h) => (
                  <th key={h} className="border-b border-r border-slate-300 px-2.5 py-1.5 font-semibold last:border-r-0">{h}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {memberRows.map(({ r, relation }, i) => {
                const mDob = pick(r, ['dob', 'date_of_birth']);
                return (
                  <tr key={i} className="border-b border-slate-300 last:border-b-0">
                    <td className="border-r border-slate-300 px-2.5 py-1.5">{i + 1}</td>
                    <td className="border-r border-slate-300 px-2.5 py-1.5 font-semibold">
                      {txt(r.name_bn) || txt(r.name_en) || (i === 0 ? headNameBn || headNameEn : 'সদস্য')}
                    </td>
                    <td className="border-r border-slate-300 px-2.5 py-1.5">{relation}</td>
                    <td className="border-r border-slate-300 px-2.5 py-1.5">{txt(r.age) || ageFromDob(mDob) || '—'}</td>
                    <td className="border-r border-slate-300 px-2.5 py-1.5">{label(EDU, r.education_status_id) || '—'}</td>
                    <td className="border-r border-slate-300 px-2.5 py-1.5">
                      {label(PROF, r.livelihood_profession_id ?? r.profession)
                        || pick(r, ['profession_alias', 'profession_name']) || '—'}
                    </td>
                    <td className="border-r border-slate-300 px-2.5 py-1.5 text-right">{formatIncome(r.estimate_annual_income)}</td>
                    <td className="px-2.5 py-1.5">{mDob || '—'}</td>
                  </tr>
                );
              })}
            </tbody>
            <tfoot>
              <tr className="bg-[#eef2f7] font-bold">
                <td colSpan={6} className="border-r border-slate-300 px-2.5 py-1.5 text-right">মোট বার্ষিক আয় (টাকা)</td>
                <td className="border-r border-slate-300 px-2.5 py-1.5 text-right">{formatIncome(income.total)}</td>
                <td className="px-2.5 py-1.5" />
              </tr>
            </tfoot>
          </table>
        </div>
      </Section>

      {cash.length > 0 && (
        <Section title="নগদ অর্থের ব্যবহার">
          <table className="w-full border-collapse text-sm">
            <tbody>
              {cash.map((c, i) => (
                <tr key={i} className="border-b border-slate-300">
                  <td className="border-r border-slate-300 px-3 py-1.5">
                    {label(CASH, c.lookup_id) || txt(c.other_detail) || 'খাত'}
                  </td>
                  <td className="w-28 px-3 py-1.5 text-right">{txt(c.amount)} টাকা</td>
                </tr>
              ))}
              <tr className="bg-[#eef2f7] font-bold">
                <td className="border-r border-slate-300 px-3 py-1.5">মোট</td>
                <td className="px-3 py-1.5 text-right">{cashTotal} টাকা</td>
              </tr>
            </tbody>
          </table>
        </Section>
      )}

      <Section title="ছবি ও স্বাক্ষর">
        <div className="grid grid-cols-3 gap-3 p-3">
          <PhotoBox title="আবেদনকারীর ছবি" photo={applicantPhoto} tall />
          <PhotoBox title="স্বাক্ষর" photo={signaturePhoto} tall />
          <PhotoBox title="বাড়ির ছবি" photo={housePhoto} tall />
        </div>
      </Section>

      {footer}
    </div>
  );
}
