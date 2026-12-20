import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle, Check, ChevronDown, ChevronUp, Copy, Download,
  FileJson, RefreshCw, ShieldCheck, UserRound, Users,
} from 'lucide-react';
import { BhataProfileView } from './BhataProfileView';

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
  head_mobile?: string;
  head_mobile_masked?: string;
  head_mobile_pending?: boolean;
  mfs_provider_id?: string;
  mfs_provider_name?: string;
  mfs_provider_pending?: boolean;
  pmt_score?: number | null;
  pmt_source?: 'server' | 'calculated' | 'incomplete' | string;
  pmt_missing?: { qid: number; question: string }[];
}
interface SubmittedDataSource {
  data_source?: 'website-readback'
    | 'website-readback+panel-fallback' | 'panel-fallback' | string;
  warning?: string;
  fallback_fields?: string[];
  photo_sources?: Record<string, string>;
  readback_source?: string;
  readback_ok?: boolean | null;
  mismatch?: boolean;
}
interface SavedFamilyMeta {
  id: string;
  status?: string;
  draft_id?: string;
  family_id?: string;
  application_id?: string;
  head_name_bn?: string;
  head_name_en?: string;
  head_nid?: string;
  head_mobile?: string;
  head_mobile_pending?: boolean;
  mfs_provider_id?: string;
  mfs_provider_name?: string;
  mfs_provider_pending?: boolean;
  source?: string | null;
  panel_version?: string | null;
  updated_at?: string;
  created_at?: string;
  photo_count?: number;
  first_saved_at?: string | null;
  last_saved_at?: string | null;
  submitted_at?: string | null;
  submitted_data_source?: SubmittedDataSource | null;
  submitted_data_source_pending?: boolean;
  submitted_by?: SubmittedBy | null;
  helping?: Helping | null;
  label_error?: boolean;
}

interface SavedPhoto {
  name?: string;
  slot?: string;
  base64?: string;
  dataUrl?: string;
  has_photo?: boolean;
  photo_error?: boolean;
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

const btn = 'inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl border border-slate-200/90 bg-white/80 px-3.5 whitespace-nowrap py-2 text-xs font-semibold text-slate-700 shadow-[0_1px_2px_rgba(15,23,42,0.04)] backdrop-blur transition hover:border-slate-300 hover:bg-white hover:text-slate-900 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700/80 dark:bg-slate-900/70 dark:text-slate-200 dark:hover:border-slate-600 dark:hover:bg-slate-800';
const primaryBtn = 'inline-flex min-h-[40px] items-center justify-center gap-1.5 rounded-xl bg-emerald-700 px-3.5 whitespace-nowrap py-2 text-xs font-semibold text-white shadow-[0_1px_2px_rgba(6,78,59,0.18),inset_0_1px_0_rgba(255,255,255,0.16)] transition hover:bg-emerald-800 disabled:cursor-not-allowed disabled:opacity-50';

function text(v: unknown): string {
  return typeof v === 'string' || typeof v === 'number' ? String(v) : '';
}
function headOf(profile: SavedFamilyProfile | null): Record<string, unknown> {
  const head = profile?.family?.head;
  return head && typeof head === 'object' && !Array.isArray(head)
    ? head as Record<string, unknown> : {};
}
const FETCH_TIMEOUT_MS = 15_000;
// Profile/JSON/photo bodies can be large on mobile data. The
// old 15s abort covered only response headers, then claimed
// MongoDB did not answer even when the download was simply
// slow. Profile payloads now exclude photo bytes, photos load
// as separate binary responses, and these GETs get a bounded
// 45s body-covering timeout plus one automatic retry.
const PROFILE_FETCH_TIMEOUT_MS = 45_000;

interface FetchBodyOptions {
  timeoutMs?: number;
  retryOnce?: boolean;
}

async function fetchBodyWithTimeout<T>(
  input: string,
  init: RequestInit,
  label: string,
  read: (res: Response) => Promise<T>,
  shouldRetry: (res: Response, data: T) => boolean,
  options: FetchBodyOptions = {},
): Promise<{ res: Response; data: T }> {
  const timeoutMs = options.timeoutMs || FETCH_TIMEOUT_MS;
  const attempts = options.retryOnce ? 2 : 1;
  let lastError: Error | null = null;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    const controller = new AbortController();
    let timedOut = false;
    const timer = window.setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    try {
      const res = await fetch(input, { ...init, signal: controller.signal });
      // Timer stays active while the body downloads/parses.
      const data = await read(res);
      if (attempt < attempts && shouldRetry(res, data)) {
        await new Promise((r) => window.setTimeout(r, 800));
        continue;
      }
      return { res, data };
    } catch (err) {
      lastError = timedOut
        ? new Error(
          `${label} did not finish within ${timeoutMs / 1000} seconds `
          + '— download/connection too slow or server did not answer. '
          + 'Tap Refresh/Profile again.')
        : new Error(
          `${label} could not reach the server. Check connection, `
          + 'then tap Refresh/Profile again.');
      if (attempt < attempts) {
        await new Promise((r) => window.setTimeout(r, 800));
        continue;
      }
      throw lastError;
    } finally {
      window.clearTimeout(timer);
    }
  }
  throw lastError || new Error(`${label} could not load.`);
}

async function fetchJsonWithTimeout<T>(
  input: string, init: RequestInit, label: string,
  options: FetchBodyOptions = {},
): Promise<{ res: Response; data: T }> {
  return fetchBodyWithTimeout<T>(
    input, init, label,
    async (res) => res.json().catch(() => ({})) as Promise<T>,
    (res, data) => res.status === 503
      && ['store_timeout', 'store_unavailable'].includes(
        String((data as { code?: string })?.code || '')),
    options,
  );
}

async function fetchBlobWithTimeout(
  input: string, init: RequestInit, label: string,
  options: FetchBodyOptions = {},
): Promise<{
  res: Response; blob: Blob;
  data: { error?: string; detail?: string; code?: string };
}> {
  const out = await fetchBodyWithTimeout(
    input, init, label,
    async (res) => (res.ok
      ? { blob: await res.blob(), data: {} }
      : {
        blob: new Blob([]),
        data: await res.json().catch(() => ({})) as {
          error?: string; detail?: string; code?: string;
        },
      }),
    (res, data) => res.status === 503
      && ['store_timeout', 'store_unavailable'].includes(
        String(data.data?.code || '')),
    options,
  );
  return { res: out.res, blob: out.data.blob, data: out.data.data };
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
  // Device ID stays internal for filtering/Visit device; the
  // assigned name is the only device label shown.
  return b.device_assigned_name || 'Unnamed device';
}
// Submitted-by + family summary. Professional glass treatment:
// one quiet translucent surface with a fine highlight edge, then
// aligned label/value definitions. Chips are reserved for status;
// ordinary metadata is not turned into a row of pills. The same
// component is used in the list card and profile footer.
const glassSurface = 'border border-slate-200/80 bg-gradient-to-b from-white/85 to-slate-50/65 shadow-[inset_0_1px_0_rgba(255,255,255,0.85),0_1px_2px_rgba(15,23,42,0.04),0_16px_36px_-28px_rgba(15,23,42,0.35)] backdrop-blur-xl dark:border-slate-700/70 dark:from-slate-900/80 dark:to-slate-900/55 dark:shadow-[inset_0_1px_0_rgba(255,255,255,0.06),0_1px_2px_rgba(0,0,0,0.25),0_16px_36px_-28px_rgba(0,0,0,0.8)]';
const metaLabel = 'text-[10px] font-semibold tracking-[0.08em] text-slate-400 uppercase dark:text-slate-500';
const metaValue = 'mt-0.5 min-w-0 text-[13px] leading-snug font-medium break-words text-slate-700 dark:text-slate-200';

function Definition({ label, value }: { label: string; value: string }) {
  return (
    <div className="min-w-0">
      <dt className={metaLabel}>{label}</dt>
      <dd className={metaValue}>{value}</dd>
    </div>
  );
}

// v470 submitted provenance: website read-back data/photos win,
// panel is fallback only. Show the exact source and warning in
// list + profile so panel fallback is never mistaken for exact
// bhata submitted data.
function SubmittedDataSourceMeta({ family }: { family: SavedFamilyMeta }) {
  const info = family.submitted_data_source;
  const pending = !!family.submitted_data_source_pending;
  const isSubmitted = String(family.status || '').toLowerCase() === 'submitted';
  if (!info && !pending && !isSubmitted) return null;

  const source = info?.data_source || '';
  const sourceText = pending
    ? 'Data source যাচাই বাকি — Refresh করুন'
    : source === 'website-readback'
      ? 'Website read-back · ওয়েবসাইট থেকে যাচাই করা তথ্য'
      : source === 'website-readback+panel-fallback'
        ? 'Website + panel fallback · ওয়েবসাইট + প্যানেল fallback'
        : source === 'panel-fallback'
          ? 'Panel fallback · প্যানেলের তথ্য (website read-back হয়নি)'
          : 'Data source not recorded · পুরোনো save-এ source নেই';
  const warning = String(info?.warning || '').trim();
  const fallbackFields = Array.isArray(info?.fallback_fields)
    ? info.fallback_fields.filter(Boolean) : [];
  const photoLabels: Record<string, string> = {
    image: 'Applicant photo',
    signature: 'Signature',
    house_image: 'House photo',
  };
  const photoRows = Object.entries(info?.photo_sources || {})
    .filter(([slot]) => photoLabels[slot])
    .map(([slot, value]) => {
      const label = value === 'website-submitted-readback'
        ? 'Website'
        : value === 'panel-fallback' ? 'Panel fallback' : 'Missing';
      return `${photoLabels[slot]}: ${label}`;
    });
  const hasWarning = pending || !!warning || fallbackFields.length > 0
    || photoRows.some((row) => !row.endsWith(': Website'))
    || source === 'panel-fallback'
    || source === 'website-readback+panel-fallback';
  const Icon = hasWarning ? AlertTriangle : ShieldCheck;

  return (
    <div className={`mt-3.5 rounded-xl border px-3 py-2.5 backdrop-blur-xl ${
      hasWarning
        ? 'border-amber-200/80 bg-amber-50/70 text-amber-950 shadow-[inset_0_1px_0_rgba(255,255,255,0.75)] dark:border-amber-900/60 dark:bg-amber-950/35 dark:text-amber-100'
        : 'border-emerald-200/80 bg-emerald-50/60 text-emerald-950 shadow-[inset_0_1px_0_rgba(255,255,255,0.75)] dark:border-emerald-900/60 dark:bg-emerald-950/30 dark:text-emerald-100'
    }`}>
      <div className="flex min-w-0 items-start gap-2">
        <Icon aria-hidden="true" className={`mt-0.5 h-4 w-4 shrink-0 ${
          hasWarning
            ? 'text-amber-600 dark:text-amber-300'
            : 'text-emerald-600 dark:text-emerald-300'
        }`} />
        <div className="min-w-0">
          <p className="text-[10px] font-semibold tracking-[0.08em] uppercase opacity-60">
            Submitted data source
          </p>
          <p className="mt-0.5 text-[13px] leading-snug font-semibold break-words">
            {sourceText}
          </p>
          {info?.readback_source && (
            <p className="mt-1 text-xs leading-relaxed break-words opacity-75">
              Read-back: {info.readback_source}
            </p>
          )}
          {(warning || fallbackFields.length > 0) && (
            <div className="mt-1.5 text-xs leading-relaxed break-words">
              <p role="alert">
                <span className="font-semibold">Warning:</span>{' '}
                {[
                  photoRows.some((row) => row.endsWith(': Panel fallback'))
                    ? 'Website photo bytes could not be downloaded — panel photo fallback used'
                    : '',
                  fallbackFields.length > 0
                    ? `${fallbackFields.length} panel fallback field${fallbackFields.length === 1 ? '' : 's'}`
                    : '',
                  !photoRows.some((row) => row.endsWith(': Panel fallback'))
                    && fallbackFields.length === 0
                    ? 'Website read-back warning — see details' : '',
                ].filter(Boolean).join(' · ')}
              </p>
              <details className="mt-1">
                <summary className="cursor-pointer font-semibold opacity-80">
                  Details ({fallbackFields.length} fallback field{fallbackFields.length === 1 ? '' : 's'})
                </summary>
                {warning && <p className="mt-1 break-words opacity-90">{warning}</p>}
                {fallbackFields.length > 0 && (
                  <p className="mt-1 font-mono text-[11px] break-all opacity-80">
                    {fallbackFields.join(', ')}
                  </p>
                )}
              </details>
            </div>
          )}
          {photoRows.length > 0 && (
            <p className="mt-1.5 text-xs leading-relaxed break-words">
              <span className="font-semibold">Photo source:</span>{' '}
              {photoRows.join(' · ')}
            </p>
          )}
        </div>
      </div>
    </div>
  );
}

function SubmittedByMeta({ family }: { family: SavedFamilyMeta }) {
  const b = family.submitted_by;
  const h = family.helping;
  // Only the assigned device and Bhata account names are shown;
  // assignment already identifies who submitted. Username, role,
  // area, mobile and IDs remain in backend/search data only.
  const submittedRows: [string, string][] = [
    ['Device', b?.device_assigned_name || ''],
    ['Bhata account', b?.bhata_full_name || ''],
  ].filter(([, v]) => v) as [string, string][];
  const recordRows: [string, string][] = [
    ['Ward', h?.ward_no || ''],
    ['Village', h?.village || ''],
    ['Post code', h?.post_code || ''],
    ['First saved', family.first_saved_at ? fmtDate(family.first_saved_at) : ''],
    ['Last saved', family.last_saved_at || family.updated_at
      ? fmtDate(family.last_saved_at || family.updated_at) : ''],
    ['Submitted', family.submitted_at ? fmtDate(family.submitted_at) : ''],
  ].filter(([, v]) => v) as [string, string][];

  return (
    <div className={`mt-4 min-w-0 rounded-2xl px-4 py-3.5 ${glassSurface}`}>
      <div className="flex items-center justify-between gap-3">
        <h3 className="text-[11px] font-bold tracking-[0.1em] text-slate-500 uppercase dark:text-slate-400">
          Submitted by
        </h3>
        {!submittedRows.length && (
          <span className="text-xs text-slate-400 dark:text-slate-500">
            Not recorded (older save)
          </span>
        )}
      </div>
      {submittedRows.length > 0 && (
        <dl className="mt-3 grid grid-cols-2 gap-x-5 gap-y-3 sm:gap-x-8">
          {submittedRows.map(([label, value]) => (
            <Definition key={label} label={label} value={value} />
          ))}
        </dl>
      )}
      {recordRows.length > 0 && (
        <dl className="mt-3.5 grid grid-cols-2 gap-x-6 gap-y-3 border-t border-slate-200/70 pt-3.5 sm:grid-cols-3 dark:border-slate-700/60">
          {recordRows.map(([label, value]) => (
            <Definition key={label} label={label} value={value} />
          ))}
        </dl>
      )}
      <SubmittedDataSourceMeta family={family} />
    </div>
  );
}

// ID click-to-copy (NID, Application, Family and Draft IDs in
// list row + profile). Clipboard API first, textarea fallback
// for older mobile browsers; exact Copied feedback, never a
// silent tap. Placeholder values are never copyable.
function CopyIdValue({ label, value, showLabel = true }: {
  label: string; value: string; showLabel?: boolean;
}) {
  const [copied, setCopied] = useState(false);
  const clean = String(value || '').trim();
  if (!clean || clean === '—') return null;
  async function copy() {
    try {
      await navigator.clipboard.writeText(clean);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = clean;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); } catch { /* keep ID visible */ }
      ta.remove();
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  }
  return (
    <button type="button" title={`Click to copy ${label}`}
      aria-label={`Copy ${label} ${clean}`}
      onClick={() => void copy()}
      className="group inline-flex max-w-full cursor-pointer items-center gap-1.5 rounded-md px-1 py-0.5 font-mono text-xs font-medium break-all text-slate-600 transition hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800 dark:hover:text-white">
      {showLabel && (
        <span className="font-sans text-[10px] font-semibold tracking-[0.08em] text-slate-400 uppercase dark:text-slate-500">{label}</span>
      )}
      <span className={showLabel ? '' : 'font-sans text-[13px] font-bold text-slate-700'}>{clean}</span>
      {copied
        ? <Check aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
        : <Copy aria-hidden="true" className="h-3.5 w-3.5 shrink-0 text-slate-300 transition group-hover:text-slate-500 dark:text-slate-600 dark:group-hover:text-slate-400" />}
      {copied && <span className="font-sans text-[11px] font-semibold text-emerald-700 dark:text-emerald-300">Copied</span>}
    </button>
  );
}

function CopyNid({ nid }: { nid: string }) {
  return <CopyIdValue label="NID" value={nid} />;
}

// Session caches: Admin sections unmount when shrunk, so
// re-expanding refetched list + every thumbnail (slow data).
// Cached rows/thumbs show instantly, list still refreshes in
// the background on expand.
let listCache: {
  families: SavedFamilyMeta[]; total: number; loadedAt: string;
} | null = null;
const thumbCache = new Map<string, string>();


function statusLabel(status?: string): string {
  const v = (status || 'saved').replace(/[-_]/g, ' ');
  return v.charAt(0).toUpperCase() + v.slice(1);
}

function statusPillClass(status?: string): string {
  const v = (status || '').toLowerCase();
  if (v.includes('submit')) {
    return 'border-emerald-200/80 bg-emerald-50/80 text-emerald-800 dark:border-emerald-800/60 dark:bg-emerald-950/50 dark:text-emerald-300';
  }
  if (v.includes('stop') || v.includes('fail') || v.includes('error')) {
    return 'border-red-200/80 bg-red-50/80 text-red-700 dark:border-red-900/60 dark:bg-red-950/50 dark:text-red-300';
  }
  if (v.includes('consent') || v.includes('draft')) {
    return 'border-amber-200/80 bg-amber-50/80 text-amber-800 dark:border-amber-900/60 dark:bg-amber-950/50 dark:text-amber-300';
  }
  return 'border-slate-200/90 bg-slate-50/80 text-slate-600 dark:border-slate-700/80 dark:bg-slate-800/60 dark:text-slate-300';
}

function SummaryStat({ label, value, title }: {
  label: string; value: string; title?: string;
}) {
  return (
    <div className="min-w-0 px-2.5 first:pl-0 sm:px-4 sm:first:pl-0">
      <dt className={metaLabel}>{label}</dt>
      <dd title={title} className="mt-0.5 truncate text-sm font-semibold tracking-tight text-slate-800 tabular-nums dark:text-slate-100">
        {value}
      </dd>
    </div>
  );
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
    fetchBlobWithTimeout(`/api/admin/family-card/${id}/thumb`, {
      headers: headers(), cache: 'no-store',
    }, 'Applicant photo thumbnail')
      .then(async ({ res, blob }) => {
        if (!res.ok) return;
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
        className="h-16 w-16 shrink-0 rounded-2xl object-cover shadow-[0_1px_2px_rgba(15,23,42,0.08)] ring-1 ring-slate-900/10 dark:ring-white/10" />
    );
  }
  return (
    <div aria-hidden="true"
      className="flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl bg-gradient-to-b from-slate-50 to-slate-100 px-1 text-center text-[10px] font-medium text-slate-400 ring-1 ring-slate-900/[0.06] dark:from-slate-800 dark:to-slate-900 dark:text-slate-500 dark:ring-white/[0.06]">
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
  const profilePhotoUrlsRef = useRef<string[]>([]);
  const revokeProfilePhotoUrls = useCallback(() => {
    for (const url of profilePhotoUrlsRef.current) {
      URL.revokeObjectURL(url);
    }
    profilePhotoUrlsRef.current = [];
  }, []);
  useEffect(() => revokeProfilePhotoUrls, [revokeProfilePhotoUrls]);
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
        const { res, data } = await fetchJsonWithTimeout<{
          families?: SavedFamilyMeta[]; count?: number; returned?: number;
          error?: string; detail?: string;
        }>('/api/admin/family-card?limit=100', {
          headers: headers(), cache: 'no-store',
        }, 'Saved families list', { timeoutMs: 30_000, retryOnce: true });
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
        f.head_name_bn, f.head_name_en, f.head_nid, f.application_id, f.draft_id, f.family_id, f.status, f.source,
        f.submitted_by?.device_assigned_name, f.submitted_by?.device_id,
        f.submitted_by?.bhata_username, f.submitted_by?.bhata_full_name,
        f.submitted_by?.bhata_user_id, f.submitted_by?.bhata_mobile_masked,
        f.submitted_by?.bhata_role, f.submitted_by?.bhata_area,
        f.helping?.ward_no, f.helping?.village, f.helping?.post_code, f.helping?.pmt_score,
        f.head_mobile, f.helping?.head_mobile, f.helping?.head_mobile_masked,
        f.mfs_provider_id, f.mfs_provider_name,
        f.helping?.mfs_provider_id, f.helping?.mfs_provider_name,
        f.submitted_data_source?.data_source,
        f.submitted_data_source?.warning,
        f.submitted_data_source?.readback_source,
        ...(f.submitted_data_source?.fallback_fields || []),
        ...Object.entries(f.submitted_data_source?.photo_sources || {})
          .flatMap(([slot, value]) => [slot, value]),
        f.first_saved_at, f.last_saved_at, f.submitted_at,
        fmtDate(f.first_saved_at), fmtDate(f.last_saved_at), fmtDate(f.submitted_at),
      ].some((v) => text(v).toLowerCase().includes(q));
    });
  }, [families, query, deviceFilter, dateFilter, exactDate, rangeFrom, rangeTo]);

  async function loadProfilePhotos(
    id: string, profileData: SavedFamilyProfile,
  ) {
    const slots: [string, string[]][] = [
      ['image', ['image', 'applicant', 'applicant_photo', 'photo']],
      ['signature', ['signature']],
      ['house_image', ['house_image', 'house', 'home', 'house_photo']],
    ];
    const all = Object.values(profileData.photos || {}).flat();
    await Promise.all(slots.map(async ([slot, aliases]) => {
      const present = all.some((ph) => aliases.includes(
        String(ph.slot || '').toLowerCase())
        && (ph.has_photo || ph.dataUrl || ph.base64));
      if (!present) return;
      let objectUrl = '';
      let failed = false;
      try {
        const { res, blob } = await fetchBlobWithTimeout(
          `/api/admin/family-card/${id}/photo/${slot}`, {
            headers: headers(), cache: 'no-store',
          }, 'Saved family photo',
          { timeoutMs: PROFILE_FETCH_TIMEOUT_MS, retryOnce: true });
        if (!res.ok || !blob.size) failed = true;
        else {
          objectUrl = URL.createObjectURL(blob);
          profilePhotoUrlsRef.current.push(objectUrl);
        }
      } catch {
        failed = true;
      }
      setProfile((prev) => {
        if (!prev || prev.id !== id) return prev;
        const photos = { ...(prev.photos || {}) };
        const pulled = [...(photos.pulled || [])];
        const idx = pulled.findIndex((ph) => aliases.includes(
          String(ph.slot || '').toLowerCase()));
        const entry: SavedPhoto = {
          ...(idx >= 0 ? pulled[idx] : {}),
          slot,
          has_photo: true,
          photo_error: failed,
          ...(objectUrl ? { dataUrl: objectUrl } : {}),
        };
        if (idx >= 0) pulled[idx] = entry;
        else pulled.push(entry);
        photos.pulled = pulled;
        return { ...prev, photos };
      });
    }));
  }

  async function viewProfile(id: string) {
    setBusy(`profile:${id}`); setError('');
    revokeProfilePhotoUrls();
    try {
      const { res, data } = await fetchJsonWithTimeout<{
        profile?: SavedFamilyProfile; error?: string; detail?: string;
      }>(`/api/admin/family-card/${id}?photos=meta`, {
        headers: headers(), cache: 'no-store',
      }, 'Saved family profile',
      { timeoutMs: PROFILE_FETCH_TIMEOUT_MS, retryOnce: true });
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
      // Photos load separately as binary; a slow/failed photo
      // shows its exact slot state and never blocks profile.
      void loadProfilePhotos(id, data.profile);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Profile could not load.');
    } finally { setBusy(''); }
  }

  async function downloadJson(id: string) {
    setBusy(`json:${id}`); setError('');
    try {
      const { res, blob, data } = await fetchBlobWithTimeout(
        `/api/admin/family-card/${id}/json`, {
          headers: headers(), cache: 'no-store',
        }, 'Saved family JSON',
        { timeoutMs: PROFILE_FETCH_TIMEOUT_MS, retryOnce: true });
      if (res.status === 401) {
        setError(data.error || data.detail
          || 'Saved Family Card JSON requires an Admin login session. Sign in again.');
        return;
      }
      if (!res.ok) {
        throw new Error(data.error || data.detail
          || `JSON download failed (HTTP ${res.status}).`);
      }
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
  const headName = text(head.name_en) || profile?.head_name_en
    || profile?.head_name_bn || 'Saved family profile';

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
        placeholder="Search name, NID, phone, bKash/Nagad, Draft/Family ID, device, ward, village or date…"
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

      <div className="mt-4 space-y-3">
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
          <article key={family.id}
            className={`min-w-0 rounded-[20px] p-4 transition duration-200 hover:border-slate-300/90 hover:shadow-[inset_0_1px_0_rgba(255,255,255,0.9),0_2px_4px_rgba(15,23,42,0.04),0_20px_40px_-28px_rgba(15,23,42,0.4)] sm:p-5 dark:hover:border-slate-600/80 ${glassSurface}`}>
            <div className="flex min-w-0 items-start gap-3.5 sm:gap-4">
              <FamilyThumb id={family.id} photoCount={family.photo_count}
                cacheKey={`${family.id}:${family.updated_at || ''}`} headers={headers} />
              <div className="min-w-0 flex-1 pt-0.5">
                <div className="flex min-w-0 items-start justify-between gap-3">
                  <div className="min-w-0">
                    <h3 className="min-w-0 text-[15px] leading-snug font-semibold tracking-[-0.01em] break-words text-slate-900 dark:text-slate-50">
                      {family.head_name_en || family.head_name_bn || 'Saved family'}
                    </h3>
                    {family.head_name_bn && family.head_name_en
                      && family.head_name_bn !== family.head_name_en && (
                      <p className="mt-0.5 min-w-0 text-[13px] leading-snug break-words text-slate-500 dark:text-slate-400">
                        {family.head_name_bn}
                      </p>
                    )}
                  </div>
                  <span className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] leading-none font-semibold capitalize ${statusPillClass(family.status)}`}>
                    <span aria-hidden="true" className="h-1.5 w-1.5 rounded-full bg-current opacity-70" />
                    {statusLabel(family.status)}
                  </span>
                </div>
                <div className="mt-2 flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
                  {family.head_nid && <CopyNid nid={family.head_nid} />}
                  {(family.head_mobile || family.helping?.head_mobile)
                    ? (
                      <CopyIdValue label="Phone"
                        value={family.head_mobile || family.helping?.head_mobile || ''} />
                    )
                    : (
                      <span className="inline-flex items-center gap-1.5 px-1 py-0.5">
                        <span className="text-[10px] font-semibold tracking-[0.08em] text-slate-400 uppercase dark:text-slate-500">Phone</span>
                        <span className="font-mono text-xs font-medium text-slate-600 dark:text-slate-300">
                          {(family.head_mobile_pending
                            || family.helping?.head_mobile_pending)
                            ? 'যাচাই বাকি — Refresh করুন' : '—'}
                        </span>
                      </span>
                    )}
                  <span className="inline-flex min-w-0 items-center gap-1.5 px-1 py-0.5">
                    <span className="text-[10px] font-semibold tracking-[0.08em] text-slate-400 uppercase dark:text-slate-500">
                      মোবাইল ব্যাংকিং হিসাব
                    </span>
                    <span className="min-w-0 text-xs font-medium break-words text-slate-600 dark:text-slate-300">
                      {family.mfs_provider_name
                        || family.helping?.mfs_provider_name
                        || ((family.mfs_provider_pending
                          || family.helping?.mfs_provider_pending)
                          ? 'যাচাই বাকি — Refresh করুন' : '—')}
                    </span>
                  </span>
                  {family.application_id && (
                    <CopyIdValue label="Application" value={family.application_id} />
                  )}
                  {family.family_id && (
                    <CopyIdValue label="Family" value={family.family_id} />
                  )}
                  {family.draft_id && (
                    <CopyIdValue label="Draft" value={family.draft_id} />
                  )}
                </div>
              </div>
            </div>

            <dl className="mt-4 grid grid-cols-[0.72fr_1fr_0.78fr_1.35fr] divide-x divide-slate-200/80 border-y border-slate-200/70 py-3 dark:divide-slate-700/60 dark:border-slate-700/60">
              <SummaryStat label="PMT"
                title={typeof family.helping?.pmt_score === 'number'
                  ? (family.helping.pmt_source === 'server'
                    ? 'Server PMT score' : 'Calculated PMT score')
                  : (family.helping?.pmt_missing?.length
                    ? `PMT incomplete — missing: ${family.helping.pmt_missing.map((m) => m.question).join('; ')}`
                    : 'PMT score not saved')}
                value={typeof family.helping?.pmt_score === 'number'
                  ? String(family.helping.pmt_score) : '—'} />
              <SummaryStat label="Members"
                value={family.helping?.member_count
                  ? String(family.helping.member_count) : '—'} />
              <SummaryStat label="Photos"
                value={String(Math.min(3, Math.max(0, family.photo_count || 0)))} />
              <SummaryStat label="Saved"
                value={(fmtDate(family.last_saved_at || family.updated_at) || '—').split(',')[0]} />
            </dl>

            {typeof family.helping?.pmt_score !== 'number'
              && !!family.helping?.pmt_missing?.length && (
              <p className="mt-3 rounded-xl border border-amber-200/80 bg-amber-50/80 px-3 py-2 text-xs leading-relaxed text-amber-900 dark:border-amber-900/60 dark:bg-amber-950/40 dark:text-amber-200">
                PMT হিসাব অসম্পূর্ণ — সংরক্ষিত উত্তর নেই:{' '}
                {family.helping.pmt_missing.map((m) => m.question).join(' · ')}
              </p>
            )}
            {family.label_error && (
              <p role="alert" className="mt-3 text-xs font-medium text-red-600 dark:text-red-400">
                Label could not be decrypted — tap Profile for exact error
              </p>
            )}
            <SubmittedByMeta family={family} />

            <div className="mt-4 grid grid-cols-2 items-center gap-2 sm:flex sm:flex-wrap">
              {deviceKey(family) && deviceFilter !== deviceKey(family) && (
                <button type="button" className={`${btn} col-span-2 sm:mr-auto sm:col-span-1`} onClick={() => setDeviceFilter(deviceKey(family))}>
                  Visit device
                </button>
              )}
              <button type="button" className={`${primaryBtn} w-full sm:w-auto`} disabled={!!busy}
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
              <button type="button" className={`${btn} w-full sm:w-auto`} disabled={!!busy} onClick={() => void downloadJson(family.id)}>
                <FileJson className="h-3.5 w-3.5" /> Download JSON
              </button>
            </div>
          </article>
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
              {/* Bhata website profile / official PDF style sheet */}
              <div className="overflow-hidden rounded-lg border border-slate-300 shadow-sm">
                <BhataProfileView
                  profile={profile}
                  statusText={statusLabel(profile.status)}
                  savedText={fmtDate(profile.last_saved_at || profile.updated_at)}
                  nidNode={profile.head_nid ? <CopyNid nid={profile.head_nid} /> : undefined}
                  renderId={(label, value) => (
                    <CopyIdValue label={label} value={value} showLabel={false} />
                  )}
                  footer={(
                    <div className="mt-4 border-t border-slate-300 pt-0.5">
                      <SubmittedByMeta family={profile} />
                    </div>
                  )}
                />
              </div>

              <div className="flex flex-wrap gap-2">
                <button type="button" className={btn} onClick={() => setProfileMinimized(true)}>
                  <ChevronUp className="h-3.5 w-3.5" /> Minimize profile
                </button>
                <button type="button" disabled={!!busy} onClick={() => void downloadJson(profile.id)}
                  className="inline-flex min-h-[40px] flex-1 items-center justify-center gap-1.5 rounded-lg bg-[#1c3b68] px-3 py-2 text-xs font-bold text-white transition hover:bg-[#2b4872] disabled:cursor-not-allowed disabled:opacity-50">
                  <Download className="h-3.5 w-3.5" /> Download JSON
                </button>
              </div>

              <details>
                <summary className="cursor-pointer text-xs font-semibold text-[#1c3b68] dark:text-blue-300">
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
