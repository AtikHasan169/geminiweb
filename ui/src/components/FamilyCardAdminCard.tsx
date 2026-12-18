import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  BarChart3, Calendar, CheckCircle2, ChevronDown, ChevronUp, Clock,
  Download, FileJson, FileText, HeartHandshake, IdCard, Landmark,
  MapPin, RefreshCw, ShieldCheck, Smartphone, UserRound, Users,
} from 'lucide-react';

interface SubmittedBy {
  actor_type?: string | null;
  device_id?: string | null;
  device_assigned_name?: string | null;
  bhata_username?: string | null;
  bhata_full_name?: string | null;
  bhata_user_id?: string | null;
  bhata_mobile_masked?: string | null;
  bhata_role?: string | null;
  bhata_area?: string | null;
}
interface Helping {
  member_count?: number;
  ward_no?: string;
  village?: string;
  post_code?: string;
  head_mobile_masked?: string;
  pmt_score?: number | null;
}
interface SavedFamilyMeta {
  id: string;
  status?: string;
  draft_id?: string;
  family_id?: string;
  head_name_bn?: string;
  head_name_en?: string;
  head_nid?: string;
  source?: string | null;
  panel_version?: string | null;
  updated_at?: string;
  created_at?: string;
  photo_count?: number;
  first_saved_at?: string | null;
  last_saved_at?: string | null;
  submitted_at?: string | null;
  submitted_by?: SubmittedBy | null;
  helping?: Helping | null;
  label_error?: boolean;
}

interface SavedPhoto {
  name?: string;
  slot?: string;
  base64?: string;
  dataUrl?: string;
}

interface SavedFamilyProfile extends SavedFamilyMeta {
  head_dob?: string;
  family?: Record<string, unknown>;
  photos?: Record<string, SavedPhoto[]>;
  result?: Record<string, unknown> | null;
  bhata_user?: Record<string, unknown> | null;
}

interface Props {
  adminToken?: string | null;
  onUnauthorized?: () => void;
}

const btn = 'inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 transition hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800';
const primaryBtn = 'inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-lg bg-emerald-700 px-3 py-2 text-xs font-semibold text-white transition hover:bg-emerald-800 disabled:cursor-not-allowed disabled:opacity-50';

function text(v: unknown): string {
  return typeof v === 'string' || typeof v === 'number' ? String(v) : '';
}
function headOf(profile: SavedFamilyProfile | null): Record<string, unknown> {
  const head = profile?.family?.head;
  return head && typeof head === 'object' && !Array.isArray(head)
    ? head as Record<string, unknown> : {};
}
const FETCH_TIMEOUT_MS = 15_000;

async function fetchWithTimeout(
  input: string, init: RequestInit, label: string,
): Promise<Response> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    return await fetch(input, { ...init, signal: controller.signal });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new Error(
        `${label} timed out after ${FETCH_TIMEOUT_MS / 1000} seconds `
        + '— server/MongoDB did not answer. Tap Refresh to try again.');
    }
    throw new Error(
      `${label} could not reach the server. Check connection, then tap Refresh.`);
  } finally {
    window.clearTimeout(timer);
  }
}

function photoSrc(photo: SavedPhoto): string {
  if (photo.dataUrl) return photo.dataUrl;
  if (photo.base64) return `data:image/jpeg;base64,${photo.base64}`;
  return '';
}

function fmtDate(v?: string | null): string {
  if (!v) return '';
  const d = new Date(v);
  if (Number.isNaN(d.getTime())) return '';
  // Exact Dhaka date/time with AM/PM, e.g. 19/12/2026, 2:24:15 AM.
  return new Intl.DateTimeFormat('en-GB', {
    timeZone: 'Asia/Dhaka', day: '2-digit', month: '2-digit', year: 'numeric',
    hour: 'numeric', minute: '2-digit', second: '2-digit', hour12: true,
  }).format(d).replace(' am', ' AM').replace(' pm', ' PM');
}
type DateFilter = 'all' | 'today' | 'yesterday' | 'week' | 'month' | 'exact' | 'range';
function dhakaDateKey(v: string | Date): string {
  const d = typeof v === 'string' ? new Date(v) : v;
  if (Number.isNaN(d.getTime())) return '';
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Asia/Dhaka', year: 'numeric', month: '2-digit', day: '2-digit',
  }).formatToParts(d);
  const get = (t: string) => parts.find((x) => x.type === t)?.value || '';
  return `${get('year')}-${get('month')}-${get('day')}`;
}
function shiftDateKey(key: string, days: number): string {
  const d = new Date(`${key}T00:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}
function familyDateKey(f: SavedFamilyMeta): string {
  const v = f.last_saved_at || f.updated_at || f.submitted_at || f.first_saved_at;
  return v ? dhakaDateKey(v) : '';
}
function deviceKey(f: SavedFamilyMeta): string {
  return f.submitted_by?.device_id || f.submitted_by?.device_assigned_name || '';
}
function deviceLabel(f: SavedFamilyMeta): string {
  const b = f.submitted_by;
  if (!b?.device_id && !b?.device_assigned_name) return 'Device not recorded';
  return [b.device_assigned_name, b.device_id].filter(Boolean).join(' · ');
}
function submittedByLine(f: SavedFamilyMeta): string {
  const b = f.submitted_by;
  if (!b) return 'Submitted by: not recorded (older save)';
  const parts = [
    b.device_assigned_name ? `Device (assigned): ${b.device_assigned_name}` : '',
    b.device_id ? `Device ID: ${b.device_id}` : '',
    b.bhata_full_name ? `Bhata (server): ${b.bhata_full_name}` : '',
    b.bhata_username ? `Username: ${b.bhata_username}` : '',
    b.bhata_user_id ? `User ID: ${b.bhata_user_id}` : '',
    b.bhata_mobile_masked ? `Mobile: ${b.bhata_mobile_masked}` : '',
    b.bhata_role ? `Role: ${b.bhata_role}` : '',
    b.bhata_area ? `Area: ${b.bhata_area}` : '',
  ].filter(Boolean);
  return parts.length ? `Submitted by — ${parts.join(' · ')}`
    : 'Submitted by: not recorded (older save)';
}
function helpingLine(f: SavedFamilyMeta): string {
  const h = f.helping;
  const parts = [
    h?.member_count ? `${h.member_count} members` : '',
    h?.ward_no ? `Ward ${h.ward_no}` : '',
    h?.village || '',
    h?.post_code ? `Post ${h.post_code}` : '',
    h?.head_mobile_masked ? `Head mobile ${h.head_mobile_masked}` : '',
    typeof h?.pmt_score === 'number' ? `PMT score ${h.pmt_score}` : '',
    f.first_saved_at ? `First saved ${fmtDate(f.first_saved_at)}` : '',
    f.last_saved_at || f.updated_at
      ? `Last saved ${fmtDate(f.last_saved_at || f.updated_at)}` : '',
    f.submitted_at ? `Submitted ${fmtDate(f.submitted_at)}` : '',
  ].filter(Boolean);
  return parts.join(' · ');
}

// Head NID click-to-copy (list row + profile). Clipboard API
// first, textarea fallback for older mobile browsers; exact
// Copied feedback, never a silent tap.
function CopyNid({ nid }: { nid: string }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(nid);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = nid;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); } catch { /* keep NID visible */ }
      ta.remove();
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  }
  return (
    <button type="button" title="Click to copy NID" aria-label={`Copy NID ${nid}`}
      onClick={() => void copy()}
      className="cursor-pointer rounded px-1 font-semibold text-emerald-700 underline decoration-dotted underline-offset-2 hover:bg-emerald-50 dark:text-emerald-300 dark:hover:bg-emerald-950">
      NID {nid}{copied ? ' · Copied' : ''}
    </button>
  );
}

// Session caches: Admin sections unmount when shrunk, so
// re-expanding refetched list + every thumbnail (slow data).
// Cached rows/thumbs show instantly, list still refreshes in
// the background on expand.
let listCache: {
  families: SavedFamilyMeta[]; total: number; loadedAt: string;
} | null = null;
const thumbCache = new Map<string, string>();


// Mockup profile helpers (dummy-data mockup given 2026-12-18):
// navy header, photo+signature left, icon detail rows, members
// table, Address/Programme and Bank/PMT cards.
function pickText(obj: Record<string, unknown>, keys: string[]): string {
  for (const k of keys) {
    const v = text(obj[k]).trim();
    if (v && !/^\d+$/.test(v)) return v;
  }
  return '';
}
function ageFromDob(dob: string): string {
  const d = new Date(dob);
  if (!dob || Number.isNaN(d.getTime())) return '';
  const now = new Date();
  let age = now.getFullYear() - d.getFullYear();
  if (now < new Date(now.getFullYear(), d.getMonth(), d.getDate())) age -= 1;
  return age >= 0 && age < 130 ? String(age) : '';
}
function initialsOf(name: string): string {
  const parts = name.replace(/^(md\.?|mst\.?|mrs\.?|mr\.?|miss)\s+/i, '')
    .split(/\s+/).filter(Boolean);
  return (parts.slice(0, 2).map((w) => w[0]).join('') || '?').toUpperCase();
}
const AVATAR_BG = ['bg-[#123a6d]', 'bg-teal-600', 'bg-sky-600', 'bg-violet-600', 'bg-rose-600', 'bg-amber-600'];
function statusLabel(status?: string): string {
  const v = (status || 'saved').replace(/[-_]/g, ' ');
  return v.charAt(0).toUpperCase() + v.slice(1);
}

// Applicant photo thumbnail in the list row, visible before
// Profile expand. Fetched with the Admin session (blob URL,
// revoked on unmount); placeholder when no photo saved.
function FamilyThumb({ id, photoCount, cacheKey, headers }: {
  id: string; photoCount?: number; cacheKey?: string;
  headers: () => Record<string, string>;
}) {
  const key = cacheKey || id;
  const [src, setSrc] = useState(() => thumbCache.get(key) || '');
  useEffect(() => {
    if (!photoCount || thumbCache.has(key)) return undefined;
    let alive = true;
    let url = '';
    fetchWithTimeout(`/api/admin/family-card/${id}/thumb`, {
      headers: headers(), cache: 'no-store',
    }, 'Applicant photo thumbnail')
      .then(async (res) => {
        if (!res.ok) return;
        const blob = await res.blob();
        if (!alive || !blob.size) return;
        url = URL.createObjectURL(blob);
        thumbCache.set(key, url);
        setSrc(url);
      })
      .catch(() => {});
    return () => { alive = false; };
  }, [id, photoCount, key, headers]);
  if (src) {
    return (
      <img src={src} alt="Applicant photo"
        className="h-14 w-14 shrink-0 rounded-xl border border-slate-200 object-cover dark:border-slate-700" />
    );
  }
  return (
    <div aria-hidden="true"
      className="flex h-14 w-14 shrink-0 items-center justify-center rounded-xl border border-slate-200 bg-slate-50 text-[10px] text-slate-400 dark:border-slate-700 dark:bg-slate-900">
      {photoCount ? 'Photo…' : 'No photo'}
    </div>
  );
}

// Admin-only saved Family Card families (MongoDB checker registry).
// List shows name/Draft/status labels; Profile and JSON load
// the full encrypted record only after an explicit Admin click.
// JSON is the direct panel-import shape (family + images).
export const FamilyCardAdminCard = memo(function FamilyCardAdminCard({ adminToken }: Props) {
  const [families, setFamilies] = useState<SavedFamilyMeta[]>(
    () => listCache?.families || []);
  const [profile, setProfile] = useState<SavedFamilyProfile | null>(null);
  const [profileMinimized, setProfileMinimized] = useState(false);
  const [query, setQuery] = useState('');
  const [deviceFilter, setDeviceFilter] = useState('');
  const [dateFilter, setDateFilter] = useState<DateFilter>('all');
  const [exactDate, setExactDate] = useState('');
  const [rangeFrom, setRangeFrom] = useState('');
  const [rangeTo, setRangeTo] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [loaded, setLoaded] = useState(() => !!listCache);
  const [loadedAt, setLoadedAt] = useState(() => listCache?.loadedAt || '');
  const [total, setTotal] = useState(() => listCache?.total || 0);
  const profileRef = useRef<HTMLDivElement | null>(null);
  // Stable load: parent Admin re-renders (usage poll, device
  // updates) and sliding-token rotation must not retrigger the
  // list fetch or remount/flicker this card. Token is read from
  // a ref; the effect below runs once per mount.
  const tokenRef = useRef(adminToken);
  tokenRef.current = adminToken;
  const loadInFlightRef = useRef<Promise<void> | null>(null);

  const headers = useCallback((): Record<string, string> => (
    tokenRef.current ? { Authorization: `Bearer ${tokenRef.current}` } : {}
  ), []);

  const load = useCallback((): Promise<void> => {
    if (loadInFlightRef.current) return loadInFlightRef.current;
    const run = (async () => {
      setBusy('list'); setError('');
      try {
        const res = await fetchWithTimeout('/api/admin/family-card?limit=100', {
          headers: headers(), cache: 'no-store',
        }, 'Saved families list');
        const data = await res.json().catch(() => ({})) as {
          families?: SavedFamilyMeta[]; count?: number; returned?: number;
          error?: string; detail?: string;
        };
        if (res.status === 401) {
          // Exact status only. Calling onUnauthorized here locked
          // the whole Admin view, remounted every card on unlock,
          // refetched, and looped (visible flicker).
          setError(data.error || data.detail
            || 'Saved Family Card list requires an Admin login session. Sign in again, then tap Refresh.');
          return;
        }
        if (!res.ok) {
          throw new Error(data.error || data.detail
            || `Saved families could not load (HTTP ${res.status}).`);
        }
        if (!Array.isArray(data.families)) {
          throw new Error('Saved families list returned an invalid response. Tap Refresh.');
        }
        const nextTotal = typeof data.count === 'number'
          ? data.count : data.families.length;
        const nextLoadedAt = fmtDate(new Date().toISOString());
        listCache = {
          families: data.families, total: nextTotal,
          loadedAt: nextLoadedAt,
        };
        setFamilies(data.families);
        setTotal(nextTotal);
        setLoaded(true);
        setLoadedAt(nextLoadedAt);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Saved families could not load.');
      } finally { setBusy(''); }
    })();
    loadInFlightRef.current = run;
    void run.finally(() => {
      if (loadInFlightRef.current === run) loadInFlightRef.current = null;
    });
    return run;
  }, [headers]);

  useEffect(() => { void load(); }, [load]);

  const devices = useMemo(() => {
    const map = new Map<string, { key: string; label: string; count: number }>();
    for (const f of families) {
      const key = deviceKey(f);
      if (!key) continue;
      const cur = map.get(key);
      if (cur) cur.count += 1;
      else map.set(key, { key, label: deviceLabel(f), count: 1 });
    }
    return [...map.values()].sort((a, b) => a.label.localeCompare(b.label));
  }, [families]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    const today = dhakaDateKey(new Date());
    const yesterday = shiftDateKey(today, -1);
    const dow = new Date(`${today}T00:00:00Z`).getUTCDay();
    const weekFrom = shiftDateKey(today, -((dow + 6) % 7));
    const weekTo = shiftDateKey(weekFrom, 6);
    const monthFrom = `${today.slice(0, 8)}01`;
    return families.filter((f) => {
      if (deviceFilter && deviceKey(f) !== deviceFilter) return false;
      const key = familyDateKey(f);
      if (dateFilter === 'today' && key !== today) return false;
      if (dateFilter === 'yesterday' && key !== yesterday) return false;
      if (dateFilter === 'week' && (!key || key < weekFrom || key > weekTo)) return false;
      if (dateFilter === 'month' && (!key || key < monthFrom || key > today)) return false;
      if (dateFilter === 'exact' && exactDate && key !== exactDate) return false;
      if (dateFilter === 'range') {
        if (rangeFrom && (!key || key < rangeFrom)) return false;
        if (rangeTo && (!key || key > rangeTo)) return false;
      }
      if (!q) return true;
      return [
        f.head_name_bn, f.head_name_en, f.head_nid, f.draft_id, f.family_id, f.status, f.source,
        f.submitted_by?.device_assigned_name, f.submitted_by?.device_id,
        f.submitted_by?.bhata_username, f.submitted_by?.bhata_full_name,
        f.submitted_by?.bhata_user_id, f.submitted_by?.bhata_mobile_masked,
        f.submitted_by?.bhata_role, f.submitted_by?.bhata_area,
        f.helping?.ward_no, f.helping?.village, f.helping?.post_code,
        f.first_saved_at, f.last_saved_at, f.submitted_at,
        fmtDate(f.first_saved_at), fmtDate(f.last_saved_at), fmtDate(f.submitted_at),
      ].some((v) => text(v).toLowerCase().includes(q));
    });
  }, [families, query, deviceFilter, dateFilter, exactDate, rangeFrom, rangeTo]);

  async function viewProfile(id: string) {
    setBusy(`profile:${id}`); setError('');
    try {
      const res = await fetchWithTimeout(`/api/admin/family-card/${id}`, {
        headers: headers(), cache: 'no-store',
      }, 'Saved family profile');
      const data = await res.json().catch(() => ({})) as {
        profile?: SavedFamilyProfile; error?: string; detail?: string;
      };
      if (res.status === 401) {
        setError(data.error || data.detail
          || 'Saved Family Card profile requires an Admin login session. Sign in again.');
        return;
      }
      if (!res.ok || !data.profile) {
        throw new Error(data.error || data.detail
          || `Profile could not load (HTTP ${res.status}).`);
      }
      setProfile(data.profile);
      setProfileMinimized(false);
      window.setTimeout(() => {
        profileRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 50);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Profile could not load.');
    } finally { setBusy(''); }
  }

  async function downloadJson(id: string) {
    setBusy(`json:${id}`); setError('');
    try {
      const res = await fetchWithTimeout(`/api/admin/family-card/${id}/json`, {
        headers: headers(), cache: 'no-store',
      }, 'Saved family JSON');
      if (res.status === 401) {
        const data = await res.json().catch(() => ({})) as { error?: string; detail?: string };
        setError(data.error || data.detail
          || 'Saved Family Card JSON requires an Admin login session. Sign in again.');
        return;
      }
      if (!res.ok) {
        const data = await res.json().catch(() => ({})) as { error?: string; detail?: string };
        throw new Error(data.error || data.detail
          || `JSON download failed (HTTP ${res.status}).`);
      }
      const blob = await res.blob();
      const disposition = res.headers.get('Content-Disposition') || '';
      // Prefer RFC 5987 filename* so Bangla panel-Export names
      // stay exact; filename= is only the ASCII fallback.
      const utf8Match = disposition.match(/filename\*=UTF-8''([^;]+)/i);
      const asciiMatch = disposition.match(/filename="([^"]+)"/);
      let downloadName = asciiMatch?.[1] || 'FC_backup.json';
      if (utf8Match?.[1]) {
        try { downloadName = decodeURIComponent(utf8Match[1]); } catch { /* keep ASCII */ }
      }
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = downloadName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'JSON download failed.');
    } finally { setBusy(''); }
  }

  const head = headOf(profile);
  const members = Array.isArray(profile?.family?.family_members)
    ? profile.family.family_members : [];
  const pulledPhotos = Array.isArray(profile?.photos?.pulled)
    ? profile.photos.pulled : [];
  const applicantPhoto = pulledPhotos.find((photo) =>
    ['image', 'applicant', 'applicant_photo', 'photo'].includes(
      String(photo.slot || '').toLowerCase()));
  const signaturePhoto = pulledPhotos.find((photo) =>
    String(photo.slot || '').toLowerCase() === 'signature');
  const photoGroups = Object.entries(profile?.photos || {})
    .filter(([, list]) => Array.isArray(list) && list.length);
  const fam = (profile?.family || {}) as Record<string, unknown>;
  const headName = text(head.name_en) || profile?.head_name_en
    || profile?.head_name_bn || 'Saved family profile';
  const headDob = profile?.head_dob || text(head.dob) || text(head.date_of_birth);
  const headAge = text(head.age) || ageFromDob(headDob);
  const memberRows = [
    {
      name: headName, relation: 'Head', age: headAge,
      education: pickText(head, ['education', 'education_name', 'education_status']),
      profession: pickText(head, ['profession_alias', 'profession_name', 'profession']),
    },
    ...members.map((m) => {
      const r = (m && typeof m === 'object' ? m : {}) as Record<string, unknown>;
      return {
        name: text(r.name_en) || text(r.name_bn) || 'Member',
        relation: pickText(r, ['relation', 'relationship', 'relation_name']) || 'Member',
        age: text(r.age) || ageFromDob(text(r.dob) || text(r.date_of_birth)),
        education: pickText(r, ['education', 'education_name', 'education_status']),
        profession: pickText(r, ['profession_alias', 'profession_name', 'profession']),
      };
    }),
  ];
  const addressRows: [string, string][] = ([
    ['Village', profile?.helping?.village || pickText(fam, ['village', 'gram'])],
    ['Ward', profile?.helping?.ward_no ? `Ward ${profile.helping.ward_no}` : ''],
    ['Union', pickText(fam, ['permanent_address_union_name', 'address_union_name', 'union_name'])],
    ['Upazila', pickText(fam, ['permanent_address_thana_name', 'address_thana_name', 'thana_name', 'upazila_name'])],
    ['District', pickText(fam, ['permanent_address_district_name', 'address_district_name', 'district_name'])],
    ['Division', pickText(fam, ['permanent_address_division_name', 'address_division_name', 'division_name'])],
    ['Post Code', profile?.helping?.post_code || text(fam.post_code)],
  ] as [string, string][]).filter(([, v]) => v);
  const programmeRows: [string, string][] = ([
    ['Scheme', pickText(fam, ['program_name', 'programme_name', 'current_program']) || 'Family Card'],
    ['Status', statusLabel(profile?.status)],
    ['Family ID', profile?.family_id || ''],
    ['Draft ID', profile?.draft_id || ''],
  ] as [string, string][]).filter(([, v]) => v);
  const bankRows: [string, string][] = ([
    ['Bank Name', pickText(fam, ['bank_name']) || pickText(head, ['bank_name'])],
    ['Branch', pickText(fam, ['branch_name']) || pickText(head, ['branch_name'])],
    ['Account Holder', headName],
  ] as [string, string][]).filter(([, v]) => v);
  const pmtScore = typeof profile?.helping?.pmt_score === 'number'
    ? profile.helping.pmt_score : null;
  const detailRows = profile ? ([
    [IdCard, 'NID Number', profile.head_nid || ''],
    [Calendar, 'Date of Birth', headDob ? `${headDob}${headAge ? ` · Age ${headAge}` : ''}` : ''],
    [Smartphone, 'Mobile', profile.helping?.head_mobile_masked || ''],
    [FileText, 'Draft ID', profile.draft_id || ''],
    [FileText, 'Family ID', profile.family_id || ''],
    [Clock, 'Saved Time', fmtDate(profile.last_saved_at || profile.updated_at)],
  ] as const).filter(([, , v]) => v) : [];

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm ring-1 ring-slate-900/[0.02] sm:p-6 dark:border-slate-800 dark:bg-[#111827]">
      <div className="mb-4 flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4 dark:border-slate-800">
        <div className="flex items-start gap-2.5">
          <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-50 text-emerald-700 ring-1 ring-emerald-100 dark:bg-emerald-950/60 dark:text-emerald-400 dark:ring-emerald-900/60">
            <ShieldCheck className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-slate-100">
              Family Card Saved Families
            </h2>
            <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              MongoDB checker records. Profile view with applicant photo and signature, plus JSON download.
            </p>
          </div>
        </div>
        <button type="button" className={btn} disabled={busy === 'list'} onClick={() => void load()}>
          <RefreshCw className="h-3.5 w-3.5" /> Refresh
        </button>
      </div>

      <input
        aria-label="Search saved Family Card families"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        placeholder="Search name, NID, Draft/Family ID, device, bhata username, user ID, ward, village or date…"
        className="min-h-[44px] w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
      />
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <select
          aria-label="Filter saved families by device"
          value={deviceFilter}
          onChange={(e) => setDeviceFilter(e.target.value)}
          className="min-h-[40px] max-w-full rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs font-semibold text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200"
        >
          <option value="">All devices</option>
          {devices.map((d) => (
            <option key={d.key} value={d.key}>{d.label} ({d.count})</option>
          ))}
        </select>
        {([
          ['all', 'All dates'], ['today', 'Today'], ['yesterday', 'Yesterday'],
          ['week', 'This week'], ['month', 'This month'],
          ['exact', 'Exact date'], ['range', 'Date range'],
        ] as [DateFilter, string][]).map(([value, label]) => (
          <button
            key={value} type="button"
            aria-pressed={dateFilter === value}
            className={dateFilter === value ? primaryBtn : btn}
            onClick={() => setDateFilter(value)}
          >{label}</button>
        ))}
        {dateFilter === 'exact' && (
          <input type="date" aria-label="Exact saved date" value={exactDate}
            onChange={(e) => setExactDate(e.target.value)}
            className="min-h-[40px] rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200" />
        )}
        {dateFilter === 'range' && (
          <>
            <input type="date" aria-label="Saved date range from" value={rangeFrom}
              onChange={(e) => setRangeFrom(e.target.value)}
              className="min-h-[40px] rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200" />
            <span className="text-xs text-slate-500">to</span>
            <input type="date" aria-label="Saved date range to" value={rangeTo}
              onChange={(e) => setRangeTo(e.target.value)}
              className="min-h-[40px] rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs text-slate-700 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200" />
          </>
        )}
        {(deviceFilter || dateFilter !== 'all' || query.trim()) && (
          <button type="button" className={btn} onClick={() => {
            setDeviceFilter(''); setDateFilter('all'); setExactDate('');
            setRangeFrom(''); setRangeTo(''); setQuery('');
          }}>Clear filters</button>
        )}
      </div>
      {error && (
        <div role="alert" className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-3 text-xs text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300">
          {error}
        </div>
      )}

      <p role="status" className="mt-3 text-xs text-slate-500 dark:text-slate-400">
        {loaded
          ? `${total} saved ${total === 1 ? 'family' : 'families'} in MongoDB${families.length < total ? ` · showing latest ${families.length}` : ''} · ${visible.length} shown${deviceFilter ? ` · device ${devices.find((d) => d.key === deviceFilter)?.label || deviceFilter}` : ''}${loadedAt ? ` · checked ${loadedAt}` : ''}${busy === 'list' ? ' · refreshing…' : ''}`
          : busy === 'list'
            ? 'Loading saved families…'
            : 'Saved families not loaded yet.'}
      </p>

      <div className="mt-4 space-y-2">
        {visible.length === 0 && (
          <div className="rounded-xl bg-slate-50 px-3.5 py-3 text-xs leading-relaxed text-slate-500 dark:bg-slate-900 dark:text-slate-400">
            {busy === 'list' && !loaded
              ? 'Loading saved families…'
              : error
                ? 'Saved families could not be shown. Fix the error above, then tap Refresh.'
                : !loaded
                  ? 'Saved families not loaded yet. Tap Refresh.'
                  : query.trim() || deviceFilter || dateFilter !== 'all'
                    ? 'No saved family matches this search/filter.'
                    : 'No saved family in MongoDB yet. A family appears here only after panel Request finish shows “Saved to MongoDB family checker”. Manual website submit alone does not save here.'}
            {busy !== 'list' && (
              <button type="button" className={`${btn} ml-2`} onClick={() => void load()}>
                <RefreshCw className="h-3.5 w-3.5" /> Refresh
              </button>
            )}
          </div>
        )}
        {visible.map((family) => (
          <div key={family.id} className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 px-3.5 py-3 dark:border-slate-800">
            <FamilyThumb id={family.id} photoCount={family.photo_count}
              cacheKey={`${family.id}:${family.updated_at || ''}`} headers={headers} />
            <div className="min-w-0 flex-1">
              <p className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                {family.head_name_en || family.head_name_bn || 'Saved family'}
              </p>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {family.head_name_bn && family.head_name_en ? `${family.head_name_bn} · ` : ''}
                {family.status || 'saved'}
                {family.head_nid ? <> · <CopyNid nid={family.head_nid} /></> : ''}
                {family.draft_id ? ` · Draft ${family.draft_id}` : ''}
                {family.family_id ? ` · Family ${family.family_id}` : ''}
                {` · ${family.photo_count || 0} photos`}
                {family.updated_at ? ` · ${fmtDate(family.updated_at)}` : ''}
                {family.label_error ? ' · label could not be decrypted — tap Profile for exact error' : ''}
              </p>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {submittedByLine(family)}
              </p>
              {helpingLine(family) && (
                <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                  {helpingLine(family)}
                </p>
              )}
            </div>
            <div className="flex flex-wrap gap-2">
              {deviceKey(family) && deviceFilter !== deviceKey(family) && (
                <button type="button" className={btn} onClick={() => setDeviceFilter(deviceKey(family))}>
                  Visit device
                </button>
              )}
              <button type="button" className={primaryBtn} disabled={!!busy}
                aria-expanded={profile?.id === family.id && !profileMinimized}
                onClick={() => {
                  if (profile?.id === family.id) {
                    setProfileMinimized((v) => !v);
                    if (profileMinimized) {
                      window.setTimeout(() => profileRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 50);
                    }
                  } else void viewProfile(family.id);
                }}>
                <UserRound className="h-3.5 w-3.5" />
                {busy === `profile:${family.id}` ? 'Loading profile…'
                  : profile?.id === family.id
                    ? (profileMinimized ? 'Expand profile' : 'Minimize profile')
                    : 'Profile'}
                {profile?.id === family.id
                  ? (profileMinimized
                    ? <ChevronDown className="h-3.5 w-3.5" />
                    : <ChevronUp className="h-3.5 w-3.5" />)
                  : null}
              </button>
              <button type="button" className={btn} disabled={!!busy} onClick={() => void downloadJson(family.id)}>
                <FileJson className="h-3.5 w-3.5" /> Download JSON
              </button>
            </div>
          </div>
        ))}
      </div>

      {profile && (
        <div ref={profileRef} className="mt-5 scroll-mt-4 overflow-hidden rounded-2xl border border-slate-200 bg-slate-50 shadow-sm dark:border-slate-800 dark:bg-slate-950/40">
          {/* Mockup navy profile header */}
          <div className="flex flex-wrap items-center gap-3 bg-gradient-to-r from-[#0a2a5e] to-[#123a6d] px-4 py-3 text-white">
            <button type="button" aria-label={profileMinimized ? 'Expand profile' : 'Minimize profile'}
              aria-expanded={!profileMinimized}
              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-white/40 text-white transition hover:bg-white/10"
              onClick={() => setProfileMinimized((v) => !v)}>
              {profileMinimized ? <ChevronDown className="h-4 w-4" /> : <ChevronUp className="h-4 w-4" />}
            </button>
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-white/40">
              <Users className="h-5 w-5" />
            </div>
            <div className="min-w-0 flex-1">
              <h3 className="truncate text-base font-bold sm:text-lg">Family Card Profile</h3>
              <p className="truncate text-xs text-blue-100">
                Saved Family · Admin View{profileMinimized ? ` · ${headName}` : ''}
              </p>
            </div>
            <button type="button" disabled={!!busy} onClick={() => void downloadJson(profile.id)}
              className="inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-lg bg-white px-3 py-2 text-xs font-bold text-[#0a2a5e] transition hover:bg-blue-50 disabled:cursor-not-allowed disabled:opacity-50">
              <Download className="h-3.5 w-3.5" /> Download JSON
            </button>
          </div>

          {!profileMinimized && (
            <div className="space-y-3 p-3 sm:p-4">
              {/* Head card: photo + signature left, details right */}
              <div className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
                <div className="grid gap-4 sm:grid-cols-[190px_1fr]">
                  <div className="space-y-3">
                    <figure className="rounded-2xl border-2 border-dashed border-blue-200 bg-blue-50/60 p-2 dark:border-blue-900 dark:bg-blue-950/30">
                      {applicantPhoto && photoSrc(applicantPhoto) ? (
                        <img src={photoSrc(applicantPhoto)} alt="Applicant photo"
                          className="h-44 w-full rounded-xl object-cover" />
                      ) : (
                        <div className="flex h-44 flex-col items-center justify-center gap-2 text-slate-400">
                          <UserRound className="h-16 w-16" />
                          <span className="text-xs">Applicant Photo</span>
                        </div>
                      )}
                      <figcaption className="pt-2 text-center text-xs font-semibold text-slate-600 dark:text-slate-300">
                        Applicant photo
                      </figcaption>
                    </figure>
                    <figure className="rounded-2xl border border-slate-200 bg-white p-2 dark:border-slate-700 dark:bg-slate-900">
                      {signaturePhoto && photoSrc(signaturePhoto) ? (
                        <img src={photoSrc(signaturePhoto)} alt="Signature"
                          className="h-20 w-full rounded-lg object-contain" />
                      ) : (
                        <div className="flex h-20 items-center justify-center rounded-lg bg-slate-50 text-xs text-slate-500 dark:bg-slate-800">
                          Not saved
                        </div>
                      )}
                      <figcaption className="pt-1 text-center text-[11px] text-slate-500 dark:text-slate-400">
                        Signature
                      </figcaption>
                    </figure>
                  </div>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0">
                        <h4 className="break-words text-2xl font-extrabold tracking-tight text-[#0a2a5e] dark:text-blue-100">
                          {headName}
                        </h4>
                        <p className="mt-0.5 text-sm text-slate-600 dark:text-slate-300">
                          Head of Household
                          {(text(head.name_bn) || profile.head_name_bn) && (
                            <span className="ml-2 rounded-md bg-blue-50 px-2 py-0.5 text-xs font-semibold text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">
                              {text(head.name_bn) || profile.head_name_bn}
                            </span>
                          )}
                        </p>
                      </div>
                      <span className="inline-flex items-center gap-1 rounded-full bg-emerald-50 px-2.5 py-1 text-xs font-bold text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:ring-emerald-900">
                        <CheckCircle2 className="h-3.5 w-3.5" /> {statusLabel(profile.status)}
                      </span>
                    </div>
                    <dl className="mt-3 space-y-2.5">
                      {detailRows.map(([Icon, label, value]) => (
                        <div key={label} className="flex items-center gap-3">
                          <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-blue-50 text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">
                            <Icon className="h-4 w-4" />
                          </span>
                          <div className="min-w-0">
                            <dt className="text-[11px] text-slate-500 dark:text-slate-400">{label}</dt>
                            <dd className="break-words text-sm font-bold text-slate-900 dark:text-slate-100">{label === 'NID Number' && profile.head_nid ? <CopyNid nid={profile.head_nid} /> : value}</dd>
                          </div>
                        </div>
                      ))}
                    </dl>
                  </div>
                </div>
                <div className="mt-4 grid grid-cols-3 divide-x divide-slate-200 rounded-xl bg-slate-50 py-3 text-center dark:divide-slate-800 dark:bg-slate-900">
                  <div className="px-2">
                    <CheckCircle2 className="mx-auto h-5 w-5 text-emerald-600" />
                    <p className="mt-1 text-xs font-bold text-slate-800 dark:text-slate-100">{statusLabel(profile.status)}</p>
                    <p className="text-[11px] text-slate-500">Saved record</p>
                  </div>
                  <div className="px-2">
                    <FileText className="mx-auto h-5 w-5 text-[#123a6d] dark:text-blue-300" />
                    <p className="mt-1 text-xs font-bold text-slate-800 dark:text-slate-100">{memberRows.length} members</p>
                    <p className="text-[11px] text-slate-500">Form data</p>
                  </div>
                  <div className="px-2">
                    <ShieldCheck className="mx-auto h-5 w-5 text-[#123a6d] dark:text-blue-300" />
                    <p className="mt-1 text-xs font-bold text-slate-800 dark:text-slate-100">Admin Only</p>
                    <p className="text-[11px] text-slate-500">MongoDB record</p>
                  </div>
                </div>
                <p className="mt-3 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  {submittedByLine(profile)}
                </p>
                {helpingLine(profile) && (
                  <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                    {helpingLine(profile)}
                  </p>
                )}
              </div>

              {/* Family Members table */}
              <div className="overflow-hidden rounded-2xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-[#111827]">
                <div className="flex items-center gap-2.5 px-4 py-3">
                  <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-50 text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">
                    <Users className="h-4 w-4" />
                  </span>
                  <h4 className="text-base font-extrabold text-[#0a2a5e] dark:text-blue-100">Family Members</h4>
                  <span className="rounded-md bg-[#0a2a5e] px-2 py-0.5 text-xs font-bold text-white">{memberRows.length}</span>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full min-w-[520px] text-left text-sm">
                    <thead>
                      <tr className="bg-blue-50 text-[11px] uppercase tracking-wide text-slate-600 dark:bg-blue-950/50 dark:text-slate-300">
                        <th className="px-4 py-2 font-bold">Member</th>
                        <th className="px-3 py-2 font-bold">Relation</th>
                        <th className="px-3 py-2 font-bold">Age</th>
                        <th className="px-3 py-2 font-bold">Education</th>
                        <th className="px-3 py-2 font-bold">Profession</th>
                      </tr>
                    </thead>
                    <tbody>
                      {memberRows.map((m, i) => (
                        <tr key={`${m.name}-${i}`} className="border-t border-slate-100 dark:border-slate-800">
                          <td className="px-4 py-2.5">
                            <span className="flex items-center gap-2.5">
                              <span aria-hidden="true"
                                className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-xs font-bold text-white ${AVATAR_BG[i % AVATAR_BG.length]}`}>
                                {initialsOf(m.name)}
                              </span>
                              <span className="min-w-0">
                                <span className="block truncate font-bold text-slate-900 dark:text-slate-100">{m.name}</span>
                                <span className="block text-xs text-slate-500">{m.relation}</span>
                              </span>
                            </span>
                          </td>
                          <td className="px-3 py-2.5">
                            <span className="rounded-md bg-blue-50 px-2 py-0.5 text-xs font-semibold text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">
                              {m.relation}
                            </span>
                          </td>
                          <td className="px-3 py-2.5 text-slate-700 dark:text-slate-200">{m.age || '—'}</td>
                          <td className="px-3 py-2.5 text-slate-700 dark:text-slate-200">{m.education || '—'}</td>
                          <td className="px-3 py-2.5 text-slate-700 dark:text-slate-200">{m.profession || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>

              {/* Address / Programme */}
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="flex items-center gap-2 text-base font-extrabold text-[#0a2a5e] dark:text-blue-100">
                      <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-50 text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">
                        <MapPin className="h-4 w-4" />
                      </span>
                      Address
                    </h4>
                    <span className="rounded-md bg-blue-50 px-2 py-0.5 text-xs font-semibold text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">Saved</span>
                  </div>
                  <dl className="mt-3 space-y-2">
                    {addressRows.length ? addressRows.map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-3 text-sm">
                        <dt className="text-slate-500">{k}</dt>
                        <dd className="text-right font-semibold text-slate-800 dark:text-slate-100">{v}</dd>
                      </div>
                    )) : <p className="text-sm text-slate-500">No address saved.</p>}
                  </dl>
                </div>
                <div className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
                  <div className="flex items-center justify-between gap-2">
                    <h4 className="flex items-center gap-2 text-base font-extrabold text-[#0a2a5e] dark:text-blue-100">
                      <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-50 text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">
                        <HeartHandshake className="h-4 w-4" />
                      </span>
                      Programme
                    </h4>
                    <span className="rounded-full bg-emerald-50 px-2.5 py-1 text-xs font-bold text-emerald-700 ring-1 ring-emerald-200 dark:bg-emerald-950/60 dark:text-emerald-300 dark:ring-emerald-900">
                      {statusLabel(profile.status)}
                    </span>
                  </div>
                  <dl className="mt-3 space-y-2">
                    {programmeRows.map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-3 text-sm">
                        <dt className="text-slate-500">{k}</dt>
                        <dd className="break-all text-right font-semibold text-slate-800 dark:text-slate-100">{v}</dd>
                      </div>
                    ))}
                  </dl>
                </div>
              </div>

              {/* Bank / PMT */}
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
                  <h4 className="flex items-center gap-2 text-base font-extrabold text-[#0a2a5e] dark:text-blue-100">
                    <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-50 text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">
                      <Landmark className="h-4 w-4" />
                    </span>
                    Bank Account
                  </h4>
                  <dl className="mt-3 space-y-2">
                    {bankRows.length ? bankRows.map(([k, v]) => (
                      <div key={k} className="flex justify-between gap-3 text-sm">
                        <dt className="text-slate-500">{k}</dt>
                        <dd className="text-right font-semibold text-slate-800 dark:text-slate-100">{v}</dd>
                      </div>
                    )) : <p className="text-sm text-slate-500">No bank saved.</p>}
                  </dl>
                </div>
                <div className="rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
                  <h4 className="flex items-center gap-2 text-base font-extrabold text-[#0a2a5e] dark:text-blue-100">
                    <span className="flex h-9 w-9 items-center justify-center rounded-lg bg-blue-50 text-[#123a6d] dark:bg-blue-950 dark:text-blue-200">
                      <BarChart3 className="h-4 w-4" />
                    </span>
                    PMT Score
                  </h4>
                  {pmtScore !== null ? (
                    <>
                      <p className="mt-3 text-3xl font-extrabold text-[#0a2a5e] dark:text-blue-100">
                        {pmtScore}
                        <span className="ml-1 text-sm font-semibold text-slate-500">server score</span>
                      </p>
                      <div className="mt-2 h-2 overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                        <div className="h-full rounded-full bg-emerald-500"
                          style={{ width: `${Math.max(0, Math.min(100, pmtScore / 10))}%` }} />
                      </div>
                    </>
                  ) : (
                    <p className="mt-3 text-sm text-slate-500">No PMT score saved yet.</p>
                  )}
                </div>
              </div>

              {photoGroups.length > 0 && (
                <div className="space-y-3 rounded-2xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-[#111827]">
                  {photoGroups.map(([category, list]) => (
                    <div key={category}>
                      <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">{category} photos</p>
                      <div className="flex flex-wrap gap-2">
                        {list.map((photo, index) => {
                          const src = photoSrc(photo);
                          return src ? (
                            <img key={`${category}-${index}`} src={src}
                              alt={photo.slot || photo.name || `${category} photo ${index + 1}`}
                              className="h-24 w-24 rounded-xl border border-slate-200 object-cover dark:border-slate-700" />
                          ) : null;
                        })}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              <div className="flex flex-wrap gap-2">
                <button type="button" className={btn} onClick={() => setProfileMinimized(true)}>
                  <ChevronUp className="h-3.5 w-3.5" /> Minimize profile
                </button>
                <button type="button" disabled={!!busy} onClick={() => void downloadJson(profile.id)}
                  className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-lg bg-[#0a2a5e] px-3 py-2 text-xs font-bold text-white transition hover:bg-[#123a6d] disabled:cursor-not-allowed disabled:opacity-50">
                  <Download className="h-3.5 w-3.5" /> Download JSON
                </button>
              </div>

              <details>
                <summary className="cursor-pointer text-xs font-semibold text-[#123a6d] dark:text-blue-300">
                  Full JSON
                </summary>
                <pre className="mt-2 max-h-96 overflow-auto rounded-xl bg-slate-950 p-3 text-[11px] leading-relaxed text-slate-100">
                  {JSON.stringify(profile.family || {}, null, 2)}
                </pre>
              </details>
            </div>
          )}
        </div>
      )}
    </section>
  );
});
