import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  formatIncome, householdIncome,
} from '../ui/src/components/bhata-income.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const card = fs.readFileSync(
  path.join(ROOT, 'ui/src/components/FamilyCardAdminCard.tsx'), 'utf8');

test('saved families fetch timeout/retry exact, profile photos lazy binary', () => {
  assert.match(card, /const FETCH_TIMEOUT_MS = 15_000/);
  assert.match(card, /const PROFILE_FETCH_TIMEOUT_MS = 45_000/);
  assert.match(card, /new AbortController\(\)/);
  assert.match(card, /Saved families list/);
  assert.match(card, /did not finish within/);
  assert.match(card, /download\/connection too slow or server did not answer/);
  assert.doesNotMatch(card, /server\/MongoDB did not answer/);
  assert.match(card, /retryOnce: true/);
  assert.match(card, /store_timeout/);
  assert.match(card, /store_unavailable/);
  assert.match(card, /\?photos=meta/);
  assert.match(card, /\/photo\/\$\{slot\}/);
  assert.match(card, /loadProfilePhotos/);
  assert.match(card, /URL\.createObjectURL\(blob\)/);
  assert.match(card, /photo_error: failed/);
  const view = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/BhataProfileView.tsx'), 'utf8');
  assert.match(view, /ছবি লোড হচ্ছে/);
  assert.match(view, /ছবি লোড হয়নি/);
});

test('saved families auth, empty and count states are exact', () => {
  assert.match(card, /requires an Admin login session\. Sign in again, then tap Refresh/);
  assert.match(card, /saved \$\{total === 1 \? 'family' : 'families'\} in MongoDB/);
  assert.match(card, /No saved family in MongoDB yet/);
  assert.match(card, /Saved to MongoDB family checker/);
  assert.match(card, /Manual website submit alone does not save here/);
  assert.match(card, /No saved family matches this search/);
  assert.doesNotMatch(card, /Download ZIP/);
});

test('profile loading is visible and profile scrolls into view', () => {
  assert.match(card, /Loading profile…/);
  assert.match(card, /profileRef\.current\?\.scrollIntoView/);
  assert.match(card, /Applicant photo/);
  const view = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/BhataProfileView.tsx'), 'utf8');
  assert.match(view, /স্বাক্ষর/);
  assert.match(view, /বাড়ির ছবি/);
  assert.match(card, /Download JSON/);
});

test('saved families card is stable: memo, load once, no lock loop', () => {
  assert.match(card, /export const FamilyCardAdminCard = memo\(/);
  assert.match(card, /loadInFlightRef/);
  assert.match(card, /tokenRef\.current/);
  assert.doesNotMatch(card, /onUnauthorized\?\.\(\)/);
  assert.match(card, /refreshing…/);
  assert.match(card, /showing latest/);
});

test('submitted-by concise: device + bhata account names only', () => {
  assert.match(card, /\['Device', b\?\.device_assigned_name/);
  assert.match(card, /\['Bhata account', b\?\.bhata_full_name/);
  // Username/Role/Area/Mobile/User ID/Device ID are not displayed;
  // they remain backend/search data only.
  assert.doesNotMatch(card, /\['Username'/);
  assert.doesNotMatch(card, /\['Role'/);
  assert.doesNotMatch(card, /\['Area'/);
  assert.doesNotMatch(card, /\['Mobile'/);
  assert.doesNotMatch(card, /\['Device ID'/);
  assert.doesNotMatch(card, /\['User ID'/);
  assert.match(card, /return b\.device_assigned_name \|\| 'Unnamed device'/);
  assert.doesNotMatch(card, /\[b\.device_assigned_name, b\.device_id\]/);
  // Search still covers the hidden fields internally.
  assert.match(card, /f\.submitted_by\?\.bhata_username/);
  assert.match(card, /f\.submitted_by\?\.bhata_user_id/);
  assert.match(card, /f\.submitted_by\?\.device_id/);
  assert.match(card, /'First saved'/);
  assert.match(card, /'Last saved'/);
  assert.match(card, /'Submitted', family\.submitted_at/);
  assert.match(card, /phone, bKash\/Nagad, Draft\/Family ID, device, ward, village or date/);
});

test('saved family card professional glass, definitions not chip soup', () => {
  // One restrained translucent surface with highlight edge; status
  // is the only pill, ordinary metadata uses aligned definitions.
  assert.match(card, /function SubmittedByMeta/);
  assert.match(card, /const glassSurface = '[^']*bg-gradient-to-b from-white\/85[^']*backdrop-blur-xl/);
  assert.match(card, /inset_0_1px_0_rgba\(255,255,255,0\.85\)/);
  assert.match(card, /<article key=\{family\.id\}/);
  assert.match(card, /rounded-\[20px\] p-4[^`]*\$\{glassSurface\}/);
  assert.equal((card.match(/<SubmittedByMeta family=/g) || []).length, 2);
  assert.doesNotMatch(card, /glassChip|MetaChip/);
  // Name hierarchy, one status pill, quiet mono identity line.
  assert.match(card, /family\.head_name_en \|\| family\.head_name_bn/);
  assert.match(card, /statusPillClass\(family\.status\)/);
  assert.match(card, /<CopyIdValue label="Application" value=\{family\.application_id\} \/>/);
  assert.match(card, /font-mono text-xs font-medium break-all/);
  // Aligned summary strip: PMT/members/photos/saved date once.
  assert.match(card, /<SummaryStat label="PMT"/);
  assert.match(card, /<SummaryStat label="Members"/);
  assert.match(card, /<SummaryStat label="Photos"/);
  assert.match(card, /<SummaryStat label="Saved"/);
  assert.match(card, /grid-cols-\[0\.72fr_1fr_0\.78fr_1\.35fr\] divide-x/);
  // Submitted-by is a two-column definition layout with only the
  // device and Bhata account names. Dates live once in definitions.
  assert.match(card, /<dl className="mt-3 grid grid-cols-2/);
  assert.match(card, /function Definition/);
  assert.doesNotMatch(card, /submittedByLine|helpingLine/);
  assert.doesNotMatch(card, /\['Members', h\?\.member_count/);
  assert.doesNotMatch(card, /\['PMT', typeof h\?\.pmt_score/);
});

test('list row applicant thumbnail visible before profile', () => {
  assert.match(card, /function FamilyThumb/);
  assert.match(card, /\/thumb/);
  assert.match(card, /alt="Applicant photo"/);
  assert.match(card, /<FamilyThumb id=\{family\.id\}/);
  assert.match(card, /No photo/);
});

test('device filter/visit and date filters with AM/PM exact time', () => {
  assert.match(card, /Filter saved families by device/);
  assert.match(card, /All devices/);
  assert.match(card, /Visit device/);
  assert.match(card, /setDeviceFilter\(deviceKey\(family\)\)/);
  for (const label of ['Today', 'Yesterday', 'This week', 'This month', 'Exact date', 'Date range']) {
    assert.match(card, new RegExp(label));
  }
  assert.match(card, /type="date" aria-label="Exact saved date"/);
  assert.match(card, /Saved date range from/);
  assert.match(card, /Saved date range to/);
  assert.match(card, /timeZone: 'Asia\/Dhaka'/);
  assert.match(card, /hour12: true/);
  assert.match(card, /Clear filters/);
});

test('Download JSON keeps exact UTF-8 panel Export filename', () => {
  assert.match(card, /filename\\\*=UTF-8''/);
  assert.match(card, /decodeURIComponent\(utf8Match\[1\]\)/);
  assert.match(card, /a\.download = downloadName/);
  assert.doesNotMatch(card, /family-card-saved\.json/);
});

test('head NID in list row, profile and search', () => {
  assert.match(card, /head_nid\?: string/);
  assert.match(card, /<CopyNid nid=\{family\.head_nid\} \/>/);
  assert.match(card, /<CopyNid nid=\{profile\.head_nid\} \/>/);
  assert.match(card, /f\.head_name_en, f\.head_nid, f\.application_id, f\.draft_id/);
  assert.match(card, /Search name, NID, phone, bKash\/Nagad, Draft\/Family ID/);
});

test('NID/Application/Family/Draft click to copy, caches fast re-expand', () => {
  assert.match(card, /function CopyIdValue/);
  assert.match(card, /function CopyNid/);
  assert.match(card, /navigator\.clipboard\.writeText\(clean\)/);
  assert.match(card, /title=\{`Click to copy \$\{label\}`\}/);
  assert.match(card, /aria-label=\{`Copy \$\{label\} \$\{clean\}`\}/);
  assert.match(card, /Copied/);
  // Placeholder is never copyable.
  assert.match(card, /if \(!clean \|\| clean === '—'\) return null/);
  assert.match(card, /<CopyNid nid=\{family\.head_nid\} \/>/);
  assert.match(card, /<CopyNid nid=\{profile\.head_nid\} \/>/);
  assert.match(card, /<CopyIdValue label="Application" value=\{family\.application_id\} \/>/);
  assert.match(card, /<CopyIdValue label="Family" value=\{family\.family_id\} \/>/);
  assert.match(card, /<CopyIdValue label="Draft" value=\{family\.draft_id\} \/>/);
  // Profile header IDs use the same copy renderer, real values only.
  assert.match(card, /renderId=\{\(label, value\) => \(/);
  assert.match(card, /<CopyIdValue label=\{label\} value=\{value\} showLabel=\{false\} \/>/);
  const view = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/BhataProfileView.tsx'), 'utf8');
  assert.match(view, /renderId\?: \(label: string, value: string\) => ReactNode/);
  assert.match(view, /renderId\('আবেদন আইডি', applicationId\)/);
  assert.match(view, /renderId\('পরিবার আইডি', familyId\)/);
  assert.match(view, /renderId\('খসড়া আইডি', draftId\)/);
  assert.match(view, /applicationId !== '—'/);
  assert.match(card, /let listCache/);
  assert.match(card, /const thumbCache = new Map/);
  assert.match(card, /thumbCache\.has\(key\)/);
});

test('profile matches bhata website/PDF style with minimize toggle', () => {
  const view = fs.readFileSync(path.join(ROOT, 'ui/src/components/BhataProfileView.tsx'), 'utf8');
  assert.match(card, /Family Card Profile/);
  assert.match(card, /BhataProfileView/);
  assert.match(view, /গণপ্রজাতন্ত্রী বাংলাদেশ সরকার/);
  assert.match(view, /সমাজসেবা অধিদপ্তর/);
  assert.match(view, /পরিবার কার্ড অনলাইন আবেদনপত্র/);
  assert.match(view, /Nikosh/);
  assert.match(view, /Hind Siliguri/);
  assert.match(view, /#1c3b68/);
  for (const section of ['ব্যক্তিগত তথ্য', 'ঠিকানার তথ্য', 'কর্মসূচির তথ্য',
    'ব্যাংক তথ্য', 'PMT তথ্য', 'পরিবারের সদস্যদের তথ্য', 'নগদ অর্থের ব্যবহার',
    'ছবি ও স্বাক্ষর']) {
    assert.ok(view.includes(section), `missing bhata section ${section}`);
  }
  // Exact photo slots: applicant, signature, home/house.
  assert.match(view, /'house_image'/);
  assert.match(view, /বাড়ির ছবি/);
  assert.match(view, /আবেদনকারীর ছবি/);
  assert.match(view, /স্বাক্ষর/);
  assert.match(card, /profileMinimized/);
  assert.match(card, /Minimize profile/);
  assert.match(card, /Expand profile/);
  assert.match(card, /aria-expanded=\{!profileMinimized\}/);
  // Application/Family/Draft IDs + PMT score exact visible like bhata.
  for (const label of ['আবেদন আইডি', 'পরিবার আইডি', 'খসড়া আইডি', 'PMT স্কোর']) {
    assert.ok(view.includes(label), `missing ID/PMT label ${label}`);
  }
  assert.match(view, /applicationId && applicationId !== '—'/);
  assert.match(card, /family\.application_id/);
  assert.match(card, /<SummaryStat label="PMT"/);
});

test('PMT profile shows room label, full answers, transparent math', () => {
  const view = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/BhataProfileView.tsx'), 'utf8');
  assert.match(view, /pmt_breakdown\?: \{/);
  assert.match(view, /source: 'server' \| 'calculated' \| 'incomplete'/);
  assert.match(view, /roomRow\?\.answer \|\| txt\(head\.no_of_room_name\)/);
  assert.doesNotMatch(view, /\['ঘরের সংখ্যা', txt\(head\.no_of_room\)/);
  assert.match(view, /\.filter\(\(row\) => row\.qid !== 500\)/);
  // Per-question option score beside each answer.
  assert.match(view, /স্কোর \{signed\(row\.score\)\}/);
  assert.match(view, /row\.option_scores/);
  // Transparent calculation with exact numbers and rounding.
  assert.match(view, /স্কোরের হিসাব/);
  assert.match(view, /ভিত্তি/);
  assert.match(view, /অপশন স্কোরের যোগফল/);
  assert.match(view, /রাউন্ড করে/);
  assert.match(view, /pmtBreakdown\.raw_option_total/);
  assert.match(view, /pmtBreakdown\.household_size/);
  assert.match(view, /pmtBreakdown\.deduction/);
  assert.match(view, /pmtBreakdown\.unrounded/);
  // Server score labelled server; math only as exact check.
  assert.match(view, /PMT স্কোর \(সার্ভার\)/);
  assert.match(view, /PMT স্কোর \(হিসাব করা\)/);
  assert.match(view, /calculated_matches_server === true/);
  assert.match(view, /হিসাব যাচাই \(সার্ভার স্কোরের সঙ্গে মিলেছে\)/);
  // Incomplete: exact missing, no invented math.
  assert.match(view, /PMT হিসাব অসম্পূর্ণ/);
  assert.match(view, /pmtBreakdown\.missing\.map/);
  const card = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/FamilyCardAdminCard.tsx'), 'utf8');
  assert.match(card, /pmt_missing\?:/);
  assert.match(card, /PMT হিসাব অসম্পূর্ণ — সংরক্ষিত উত্তর নেই/);
  assert.match(card, /family\.helping\.pmt_missing\.map/);
});


test('profile shows every member income and household total once', () => {
  const head = {
    nid: '1111111111', dob: '1990-01-01', estimate_annual_income: 0,
  };
  const members = [
    { relationship_id: 159, estimate_annual_income: 70000 },
    { relationship_id: 161, estimate_annual_income: 0 },
  ];
  const income = householdIncome(head, members);
  assert.deepEqual(income.incomes, [0, 70000, 0]);
  assert.equal(income.total, 70000);
  assert.equal(formatIncome(income.total), '70,000');
  assert.equal(formatIncome(0), '0');
  assert.equal(formatIncome(undefined), '—');

  // A duplicated self/head row inside family_members is not counted
  // or displayed a second time.
  const deduped = householdIncome(head, [
    { is_self: true, relationship_id: 260, estimate_annual_income: 0 },
    ...members,
  ]);
  assert.equal(deduped.members.length, 2);
  assert.equal(deduped.total, 70000);

  // Missing member income makes the household total unknown, not 0.
  assert.equal(householdIncome(head, [
    { relationship_id: 159 },
  ]).total, null);

  const view = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/BhataProfileView.tsx'), 'utf8');
  assert.match(view, /'আয় \(টাকা\)'/);
  assert.match(view, /formatIncome\(r\.estimate_annual_income\)/);
  assert.match(view, /মোট বার্ষিক আয় \(টাকা\)/);
  assert.match(view, /formatIncome\(income\.total\)/);
});

test('v470 submitted data source/warning glass line in list and profile', () => {
  assert.match(card, /interface SubmittedDataSource/);
  assert.match(card, /submitted_data_source\?: SubmittedDataSource \| null/);
  assert.match(card, /submitted_data_source_pending\?: boolean/);
  assert.match(card, /function SubmittedDataSourceMeta/);
  assert.match(card, /Submitted data source/);
  assert.match(card, /Website read-back · ওয়েবসাইট থেকে যাচাই করা তথ্য/);
  assert.match(card, /Website \+ panel fallback · ওয়েবসাইট \+ প্যানেল fallback/);
  assert.match(card, /Panel fallback · প্যানেলের তথ্য \(website read-back হয়নি\)/);
  assert.match(card, /Data source যাচাই বাকি — Refresh করুন/);
  assert.match(card, /Data source not recorded · পুরোনো save-এ source নেই/);
  assert.match(card, /Website photo bytes could not be downloaded — panel photo fallback used/);
  assert.match(card, /panel fallback field/);
  assert.match(card, /<details className="mt-1">/);
  assert.match(card, /Details \(\{fallbackFields\.length\} fallback field/);
  assert.match(card, /fallbackFields\.join\(', '\)/);
  assert.match(card, /Photo source:/);
  assert.match(card, /Applicant photo/);
  assert.match(card, /House photo/);
  assert.match(card, /website-submitted-readback/);
  assert.match(card, /AlertTriangle/);
  assert.match(card, /ShieldCheck/);
  assert.match(card, /backdrop-blur-xl/);
  // Shared SubmittedByMeta is rendered in list row and profile
  // footer, so the source line appears in both surfaces.
  assert.equal((card.match(/<SubmittedByMeta family=/g) || []).length, 2);
  assert.match(card, /<SubmittedDataSourceMeta family=\{family\} \/>/);
  // Search covers source/warning/fallback/photo provenance.
  assert.match(card, /f\.submitted_data_source\?\.data_source/);
  assert.match(card, /f\.submitted_data_source\?\.warning/);
  assert.match(card, /f\.submitted_data_source\?\.fallback_fields/);
});

test('head phone + mobile banking provider in list preview and profile', () => {
  assert.match(card, /head_mobile\?: string/);
  assert.match(card, /mfs_provider_name\?: string/);
  assert.match(card, /<CopyIdValue label="Phone"/);
  assert.match(card, /family\.head_mobile \|\| family\.helping\?\.head_mobile/);
  assert.match(card, /মোবাইল ব্যাংকিং হিসাব/);
  assert.match(card, /family\.mfs_provider_name/);
  assert.match(card, /head_mobile_pending/);
  assert.match(card, /mfs_provider_pending/);
  assert.match(card, /যাচাই বাকি — Refresh করুন/);
  // Search covers phone and provider.
  assert.match(card, /f\.head_mobile, f\.helping\?\.head_mobile/);
  assert.match(card, /f\.mfs_provider_name/);
  assert.match(card, /f\.helping\?\.mfs_provider_name/);
  // Masked duplicate in submitted-by definitions is gone.
  assert.doesNotMatch(card, /\['Head mobile', h\?\.head_mobile_masked/);

  const view = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/BhataProfileView.tsx'), 'utf8');
  assert.match(view, /head_mobile\?: string/);
  assert.match(view, /mfs_provider_name\?: string/);
  assert.match(view, /\['মোবাইল নম্বর', headMobile/);
  assert.match(view, /renderId\('মোবাইল নম্বর', headMobile\)/);
  assert.match(view, /\['মোবাইল ব্যাংকিং হিসাব', mfsProviderName/);
  assert.doesNotMatch(view, /head_mobile_masked \|\| ''/);
});

test('Admin compact source, photo cap, bank names, PMT server spouse-only', () => {
  assert.match(card, /Math\.min\(3, Math\.max\(0, family\.photo_count/);
  const view = fs.readFileSync(
    path.join(ROOT, 'ui/src/components/BhataProfileView.tsx'), 'utf8');
  assert.match(view, /'1': 'সোনালী ব্যাংক \(Sonali Bank\)'/);
  assert.match(view, /'7815': 'নন্দলালপুর শাখা \(Nandalalpur Branch\)'/);
  assert.match(view, /label\(BANK, pick\(fam, \['bank_name_id', 'bank_id'\]\)/);
  assert.match(view, /label\(BRANCH, pick\(fam, \['branch_name_id', 'branch_id'\]\)/);
  assert.match(view, /pmtBreakdown\.source === 'server'[\s\S]*?missing\[0\]\.qid === 18/);
});
