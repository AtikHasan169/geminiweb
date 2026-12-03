import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Check, Copy, KeyRound, MonitorSmartphone, RefreshCw } from 'lucide-react';

type SidebarCounts = {
  draftNew: number | null;
  draftTransferred: number | null;
  submittedNew: number | null;
  submittedTransferred: number | null;
  unlisted: number | null;
};

interface BhataUser {
  id: string | null;
  username?: string | null;
  name: string | null;
  fullName?: string | null;
  role: string | null;
  mobile?: string | null;
  email?: string | null;
  area?: string | null;
  union?: string | null;
  upazila?: string | null;
  district?: string | null;
  seenAt?: string;
}

interface DailyStat {
  date: string;
  sidebarCounts: SidebarCounts | null;
  firstSidebarCounts: SidebarCounts | null;
  changeThatDay: SidebarCounts | null;
  changeSinceActivation: SidebarCounts | null;
  counts: { work: number; extract: number; identityCheck: number };
  lastSeenAt: string | null;
}

interface RateRow {
  key: string;
  previous: number | null;
  now: number | null;
  change: number | null;
  beforeRatePerDay: number | null;
  afterRatePerDay: number | null;
  rateChange: number | null;
}

interface DeviceProgress {
  todayWork: number;
  yesterdayWork: number;
  last7Days: { date: string; work: number; submittedNewDelta: number | null }[];
  sevenDayAverageWork: number;
  bestDay: { date: string; work: number } | null;
  activeDays: number;
  streakDays: number;
  extractToAutofillRatio: number | null;
  identityChecks: number;
  trend: string;
  flags: { noWorkToday: boolean; slowToday: boolean; fallingTrend: boolean };
  beforeAfter: {
    previousDays: number | null;
    needsPreviousDays: boolean;
    beforePerDay: number | null;
    afterPerDay: number | null;
    improvementPercent: number | null;
    perDayChange: number | null;
    headline: string | null;
  };
  rateTable: RateRow[];
}

interface DeviceAdmin {
  id: string;
  name: string;
  keyPrefix: string;
  keyLast4: string;
  status: 'active' | 'off' | 'expired';
  expiresAt: string | null;
  createdAt: string;
  lastSeenAt: string | null;
  online: boolean;
  lastSeenAgoSeconds: number | null;
  installationId: string | null;
  boundAt: string | null;
  counts: { work: number; extract: number; identityCheck: number };
  lastWorkAt: string | null;
  lastBhataUser: BhataUser | null;
  bhataAccountHistory: (BhataUser & {
    firstSeenAt: string;
    lastSeenAt: string;
    sidebarCountsDelta: SidebarCounts | null;
  })[];
  fingerprintCount: number;
  sidebarCounts: SidebarCounts | null;
  sidebarCountsDelta: SidebarCounts | null;
  sidebarCountsUpdatedAt: string | null;
  baseline: { counts: SidebarCounts; at: string } | null;
  previousWork: { startDate?: string; workingDays?: number } | null;
  dailyStats: DailyStat[];
  todayWork: number;
  submittedNewChangeToday: number | null;
  submittedNewChangeSinceActivation: number | null;
  progress: DeviceProgress;
  rateTable: RateRow[];
}

interface DevicesAdminCardProps {
  adminToken?: string | null;
  onUnauthorized?: () => void;
}

type ExpiryMode = 'days' | 'date' | 'none';

const SIDEBAR_LABELS: { key: keyof SidebarCounts; label: string }[] = [
  { key: 'draftNew', label: 'Draft new (খসড়া নতুন)' },
  { key: 'draftTransferred', label: 'Draft transferred (খসড়া স্থানান্তরিত)' },
  { key: 'submittedNew', label: 'Submitted new (জমাকৃত নতুন)' },
  { key: 'submittedTransferred', label: 'Submitted transferred (জমাকৃত স্থানান্তরিত)' },
  { key: 'unlisted', label: 'Unlisted (তালিকাভুক্ত নয়)' },
];

const RATE_LABELS: Record<string, string> = {
  draftNew: 'Draft new (খসড়া নতুন)',
  draftTransferred: 'Draft transferred (খসড়া স্থানান্তরিত)',
  submittedNew: 'Submitted new (জমাকৃত নতুন)',
  submittedTransferred: 'Submitted transferred (জমাকৃত স্থানান্তরিত)',
  unlisted: 'Unlisted (তালিকাভুক্ত নয়)',
  work: 'Panel work (autofill)',
  extract: 'Panel extract',
  identityCheck: 'Panel identity checks',
};

function formatDate(value: string | null | undefined): string {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : date.toLocaleString();
}

function fmt(value: number | null | undefined): string {
  return value === null || value === undefined ? '—' : String(value);
}

function fmtSigned(value: number | null | undefined): string {
  if (value === null || value === undefined) return '—';
  return value > 0 ? `+${value}` : String(value);
}

function countsLine(counts: SidebarCounts | null): string {
  if (!counts) return '—';
  return SIDEBAR_LABELS.map(({ key }) => fmt(counts[key])).join(' / ');
}

function signedCountsLine(counts: SidebarCounts | null): string {
  if (!counts) return '—';
  return SIDEBAR_LABELS.map(({ key }) => fmtSigned(counts[key])).join(' / ');
}

function agoLabel(seconds: number | null): string {
  if (seconds === null) return 'never seen';
  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  return `${Math.floor(seconds / 86400)}d ago`;
}

function bhataLabel(user: BhataUser | null): string {
  if (!user) return 'unknown account';
  const parts = [user.name || user.fullName, user.username,
    user.id ? `id ${user.id}` : null, user.role].filter(Boolean);
  return parts.length ? parts.join(' · ') : 'unknown account';
}

function statusBadgeClass(status: DeviceAdmin['status']): string {
  if (status === 'active') {
    return 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300';
  }
  if (status === 'expired') {
    return 'border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200';
  }
  return 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300';
}

function TrendBars({ days }: { days: { date: string; work: number }[] }) {
  const max = Math.max(1, ...days.map((d) => d.work));
  return (
    <span className="inline-flex h-8 items-end gap-0.5" aria-label="Last 7 days work trend">
      {days.map((day) => (
        <span
          key={day.date}
          title={`${day.date}: ${day.work} work`}
          className={`w-1.5 rounded-sm ${day.work > 0 ? 'bg-emerald-500' : 'bg-slate-300 dark:bg-slate-700'}`}
          style={{ height: `${Math.max(8, (day.work / max) * 100)}%` }}
        />
      ))}
    </span>
  );
}

export function DevicesAdminCard({ adminToken, onUnauthorized }: DevicesAdminCardProps) {
  const [devices, setDevices] = useState<DeviceAdmin[] | null>(null);
  const [name, setName] = useState('');
  const [expiryMode, setExpiryMode] = useState<ExpiryMode>('days');
  const [days, setDays] = useState('30');
  const [expiryDate, setExpiryDate] = useState('');
  const [creating, setCreating] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [shownKey, setShownKey] = useState<{ key: string; deviceName: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [expiryInputs, setExpiryInputs] = useState<Record<string, string>>({});
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const headers = useCallback(
    (extra: Record<string, string> = {}): Record<string, string> => ({
      ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}),
      ...extra,
    }),
    [adminToken],
  );

  const loadDevices = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/devices', { headers: headers() });
      if (res.status === 401) {
        onUnauthorized?.();
        return;
      }
      const body = (await res.json().catch(() => ({}))) as {
        devices?: DeviceAdmin[];
        error?: string;
      };
      if (!res.ok) {
        setDevices([]);
        setFeedback({ type: 'err', text: body.error || 'Failed to load devices.' });
        return;
      }
      setDevices(body.devices || []);
    } catch {
      setFeedback({ type: 'err', text: 'Network error while loading devices.' });
    }
  }, [headers, onUnauthorized]);

  useEffect(() => {
    void loadDevices();
  }, [loadDevices]);

  async function request(
    path: string,
    init: RequestInit,
  ): Promise<{ ok: boolean; body: Record<string, unknown> }> {
    const res = await fetch(path, { ...init, headers: headers(init.headers as Record<string, string>) });
    if (res.status === 401) {
      onUnauthorized?.();
      return { ok: false, body: {} };
    }
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok) {
      setFeedback({
        type: 'err',
        text: String(body.error || body.detail || `Request failed (HTTP ${res.status}).`),
      });
      return { ok: false, body };
    }
    return { ok: true, body };
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (creating || !name.trim()) return;
    const payload: Record<string, unknown> = { name: name.trim() };
    if (expiryMode === 'days') {
      const parsed = Number(days);
      if (!Number.isFinite(parsed) || parsed <= 0) {
        setFeedback({ type: 'err', text: 'Days must be a positive number.' });
        return;
      }
      payload.days = parsed;
    } else if (expiryMode === 'date') {
      if (!expiryDate) {
        setFeedback({ type: 'err', text: 'Pick an expiry date.' });
        return;
      }
      payload.expiresAt = new Date(`${expiryDate}T23:59:59`).toISOString();
    } else {
      payload.expiresAt = null;
    }
    setCreating(true);
    setFeedback(null);
    try {
      const { ok, body } = await request('/api/admin/devices', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!ok) return;
      const device = body.device as DeviceAdmin;
      setShownKey({ key: String(body.key || ''), deviceName: device.name });
      setCopied(false);
      setName('');
      setFeedback({ type: 'ok', text: `Created device “${device.name}”. Copy the key now — it is shown only once.` });
      await loadDevices();
    } catch {
      setFeedback({ type: 'err', text: 'Network error while creating the device.' });
    } finally {
      setCreating(false);
    }
  }

  async function act(
    device: DeviceAdmin,
    action: string,
    run: () => Promise<{ ok: boolean; body: Record<string, unknown> }>,
    okText: string,
  ) {
    if (busy) return;
    setBusy(`${device.id}:${action}`);
    setFeedback(null);
    try {
      const { ok, body } = await run();
      if (!ok) return;
      if (action === 'regenerate') {
        setShownKey({ key: String(body.key || ''), deviceName: device.name });
        setCopied(false);
      }
      setFeedback({ type: 'ok', text: okText });
      await loadDevices();
    } catch {
      setFeedback({ type: 'err', text: 'Network error. Please try again.' });
    } finally {
      setBusy(null);
    }
  }

  const patch = (device: DeviceAdmin, payload: Record<string, unknown>) =>
    request(`/api/admin/devices/${encodeURIComponent(device.id)}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });

  const inputClass =
    'min-h-[44px] w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100';
  const labelClass = 'mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300';
  const smallButtonClass =
    'inline-flex min-h-[36px] items-center rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-700 transition-colors hover:border-emerald-400 hover:text-emerald-700 disabled:opacity-50 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200 dark:hover:border-emerald-400 dark:hover:text-emerald-300';
  const smallInputClass =
    'min-h-[36px] w-full rounded-lg border border-slate-200 bg-white px-2 py-1.5 text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-100';

  const ranked = devices
    ? [...devices].sort((a, b) =>
      b.progress.todayWork - a.progress.todayWork
      || b.progress.sevenDayAverageWork - a.progress.sevenDayAverageWork)
    : [];

  return (
    <section className="rounded-xl border border-slate-200 bg-white p-4 sm:p-6 dark:border-slate-800 dark:bg-[#111827]">
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4 dark:border-slate-800">
        <div className="flex items-start gap-2.5">
          <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400">
            <MonitorSmartphone className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Devices
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Activation keys for the Family Card Pro panel. One key binds one browser;
              activating again replaces the previous browser. Stored in MongoDB.
            </p>
          </div>
        </div>
        <button type="button" onClick={() => void loadDevices()} className={smallButtonClass}>
          <RefreshCw className="mr-1.5 h-3.5 w-3.5" />
          Refresh
        </button>
      </div>

      {shownKey && (
        <div className="mb-4 rounded-lg border border-emerald-200 bg-emerald-50 px-3.5 py-3 dark:border-emerald-900/70 dark:bg-emerald-950/60">
          <p className="text-xs font-medium text-emerald-800 dark:text-emerald-200">
            Activation key for “{shownKey.deviceName}” — shown only once, copy it now:
          </p>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <code className="rounded-md bg-white px-3 py-2 font-mono text-sm font-bold tracking-wide text-slate-900 dark:bg-[#090D16] dark:text-slate-100">
              {shownKey.key}
            </code>
            <button
              type="button"
              className={smallButtonClass}
              onClick={() => {
                void navigator.clipboard.writeText(shownKey.key).then(() => setCopied(true));
              }}
            >
              {copied ? <Check className="mr-1.5 h-3.5 w-3.5" /> : <Copy className="mr-1.5 h-3.5 w-3.5" />}
              {copied ? 'Copied' : 'Copy key'}
            </button>
            <button type="button" className={smallButtonClass} onClick={() => setShownKey(null)}>
              Done
            </button>
          </div>
        </div>
      )}

      <form onSubmit={handleCreate} className="mb-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div>
          <label htmlFor="device-name" className={labelClass}>Device name</label>
          <input
            id="device-name"
            type="text"
            autoComplete="off"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Rahim tablet"
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor="device-expiry-mode" className={labelClass}>Expiry</label>
          <select
            id="device-expiry-mode"
            value={expiryMode}
            onChange={(e) => setExpiryMode(e.target.value as ExpiryMode)}
            className={inputClass}
          >
            <option value="days">After days</option>
            <option value="date">On date</option>
            <option value="none">No expiry</option>
          </select>
        </div>
        {expiryMode === 'days' && (
          <div>
            <label htmlFor="device-days" className={labelClass}>Days</label>
            <input
              id="device-days"
              type="number"
              min="1"
              value={days}
              onChange={(e) => setDays(e.target.value)}
              className={inputClass}
            />
          </div>
        )}
        {expiryMode === 'date' && (
          <div>
            <label htmlFor="device-expiry-date" className={labelClass}>Expiry date</label>
            <input
              id="device-expiry-date"
              type="date"
              value={expiryDate}
              onChange={(e) => setExpiryDate(e.target.value)}
              className={inputClass}
            />
          </div>
        )}
        <div className="flex items-end">
          <button
            type="submit"
            disabled={creating || !name.trim()}
            className="inline-flex min-h-[44px] w-full items-center justify-center gap-1.5 rounded-lg bg-emerald-700 px-4 py-2 text-sm font-semibold text-white transition-colors hover:bg-emerald-800 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-emerald-600 dark:hover:bg-emerald-500"
          >
            <KeyRound className="h-4 w-4" />
            {creating ? 'Creating…' : 'Create device + key'}
          </button>
        </div>
      </form>

      {feedback && (
        <div
          role={feedback.type === 'err' ? 'alert' : 'status'}
          className={`mb-4 rounded-lg border px-3.5 py-2.5 text-xs ${
            feedback.type === 'err'
              ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
          }`}
        >
          {feedback.text}
        </div>
      )}

      {devices === null ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">Loading devices…</p>
      ) : devices.length === 0 ? (
        <p className="text-sm text-slate-500 dark:text-slate-400">
          No devices yet. Create one above to get an activation key.
        </p>
      ) : (
        <>
          <div className="mb-6 overflow-x-auto">
            <h3 className="mb-2 text-sm font-semibold text-slate-900 dark:text-slate-100">
              Progress ranking (today)
            </h3>
            <table className="w-full min-w-[720px] text-left text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-700 dark:text-slate-400">
                  <th className="py-2 pr-3 font-medium">Device / bhata user</th>
                  <th className="py-2 pr-3 font-medium">Today</th>
                  <th className="py-2 pr-3 font-medium">Yesterday</th>
                  <th className="py-2 pr-3 font-medium">7-day avg</th>
                  <th className="py-2 pr-3 font-medium">Best day</th>
                  <th className="py-2 pr-3 font-medium">Streak</th>
                  <th className="py-2 pr-3 font-medium">Extract/work</th>
                  <th className="py-2 pr-3 font-medium">Identity</th>
                  <th className="py-2 pr-3 font-medium">Last 7 days</th>
                  <th className="py-2 font-medium">Notes</th>
                </tr>
              </thead>
              <tbody>
                {ranked.map((device) => (
                  <tr key={device.id} className="border-b border-slate-100 dark:border-slate-800">
                    <td className="py-2 pr-3">
                      <span className="font-semibold text-slate-900 dark:text-slate-100">{device.name}</span>
                      <span className="block text-slate-500 dark:text-slate-400">
                        {bhataLabel(device.lastBhataUser)} · {device.online ? 'Online' : 'Offline'} ({agoLabel(device.lastSeenAgoSeconds)})
                      </span>
                    </td>
                    <td className="py-2 pr-3 tabular-nums">{device.progress.todayWork}</td>
                    <td className="py-2 pr-3 tabular-nums">{device.progress.yesterdayWork}</td>
                    <td className="py-2 pr-3 tabular-nums">{device.progress.sevenDayAverageWork}</td>
                    <td className="py-2 pr-3 tabular-nums">
                      {device.progress.bestDay
                        ? `${device.progress.bestDay.work} (${device.progress.bestDay.date})` : '—'}
                    </td>
                    <td className="py-2 pr-3 tabular-nums">{device.progress.streakDays}d</td>
                    <td className="py-2 pr-3 tabular-nums">{fmt(device.progress.extractToAutofillRatio)}</td>
                    <td className="py-2 pr-3 tabular-nums">{device.progress.identityChecks}</td>
                    <td className="py-2 pr-3"><TrendBars days={device.progress.last7Days} /></td>
                    <td className="py-2 text-slate-600 dark:text-slate-300">
                      {[
                        device.progress.flags.noWorkToday ? 'No work yet today' : null,
                        device.progress.flags.slowToday ? 'Slower than usual today' : null,
                        device.progress.flags.fallingTrend ? 'Trend falling — may need support' : null,
                      ].filter(Boolean).join(' · ') || '—'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <ul className="space-y-3">
            {devices.map((device) => (
              <li
                key={device.id}
                className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-3 dark:border-slate-700 dark:bg-[#090D16]"
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {device.name}
                  </span>
                  <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${statusBadgeClass(device.status)}`}>
                    {device.status}
                  </span>
                  <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${
                    device.online
                      ? 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
                      : 'border-slate-200 bg-slate-100 text-slate-500 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-400'
                  }`}>
                    {device.online ? 'Online' : 'Offline'} · {agoLabel(device.lastSeenAgoSeconds)}
                  </span>
                  <code className="font-mono text-xs text-slate-500 dark:text-slate-400">
                    {device.keyPrefix}…{device.keyLast4}
                  </code>
                </div>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  Bhata account: {bhataLabel(device.lastBhataUser)}
                  {' · '}Work {device.counts.work} (unique families {device.fingerprintCount})
                  {' · '}Extract {device.counts.extract}
                  {' · '}Identity check {device.counts.identityCheck}
                  {' · '}Today work {device.todayWork}
                  {' · '}Submitted new today {fmtSigned(device.submittedNewChangeToday)}
                  {' · '}since activation {fmtSigned(device.submittedNewChangeSinceActivation)}
                  {' · '}Expires {device.expiresAt ? formatDate(device.expiresAt) : 'never'}
                  {' · '}Last seen {formatDate(device.lastSeenAt)}
                  {' · '}Last work {formatDate(device.lastWorkAt)}
                  {' · '}Browser {device.installationId ? `${device.installationId}…` : 'not bound'}
                  {device.boundAt ? ` (bound ${formatDate(device.boundAt)})` : ''}
                </p>
                <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                  Sidebar counts (draft new / draft transferred / submitted new /
                  submitted transferred / unlisted): now {countsLine(device.sidebarCounts)}
                  {' · '}Previous (before activation) {countsLine(device.baseline?.counts ?? null)}
                  {device.baseline ? ` at ${formatDate(device.baseline.at)}` : ''}
                  {' · '}Change {signedCountsLine(device.sidebarCountsDelta)}
                  {' · '}Updated {formatDate(device.sidebarCountsUpdatedAt)}
                </p>
                <dl className="mt-2 grid grid-cols-2 gap-x-4 gap-y-1 text-xs sm:grid-cols-3 lg:grid-cols-5">
                  {([
                    ['Username', device.lastBhataUser?.username],
                    ['Full name', device.lastBhataUser?.fullName || device.lastBhataUser?.name],
                    ['User ID', device.lastBhataUser?.id],
                    ['Mobile', device.lastBhataUser?.mobile],
                    ['Email', device.lastBhataUser?.email],
                    ['Role', device.lastBhataUser?.role],
                    ['Area', device.lastBhataUser?.area],
                    ['Union', device.lastBhataUser?.union],
                    ['Upazila', device.lastBhataUser?.upazila],
                    ['District', device.lastBhataUser?.district],
                  ] as [string, string | null | undefined][]).map(([label, value]) => (
                    <div key={label}>
                      <dt className="text-slate-500 dark:text-slate-400">{label}</dt>
                      <dd className="font-medium text-slate-700 dark:text-slate-200">{value || '—'}</dd>
                    </div>
                  ))}
                </dl>
                <p className="mt-1 text-xs font-medium text-slate-700 dark:text-slate-200">
                  {device.progress.beforeAfter.headline
                    || 'Before vs after: set previous days to see the improvement rate.'}
                  {device.progress.beforeAfter.perDayChange !== null
                    && ` (${fmtSigned(device.progress.beforeAfter.perDayChange)}/day)`}
                </p>
                {device.bhataAccountHistory.length > 1 && (
                  <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                    Account history:{' '}
                    {device.bhataAccountHistory.map((entry) =>
                      `${bhataLabel(entry)} (${formatDate(entry.firstSeenAt)} – ${formatDate(entry.lastSeenAt)})`,
                    ).join(' · ')}
                  </p>
                )}

                <details className="mt-2.5">
                  <summary className="cursor-pointer text-xs font-semibold text-emerald-700 dark:text-emerald-300">
                    Progress, rates and daily stats
                  </summary>
                  <div className="mt-3 space-y-4">
                    <p className="text-xs text-slate-600 dark:text-slate-300">
                      Today {device.progress.todayWork} vs yesterday {device.progress.yesterdayWork}
                      {' · '}7-day average {device.progress.sevenDayAverageWork}/day
                      {' · '}Active days {device.progress.activeDays}
                      {' · '}Streak {device.progress.streakDays} day(s)
                      {' · '}Trend {device.progress.trend}
                    </p>
                    <div className="overflow-x-auto">
                      <table className="w-full min-w-[640px] text-left text-xs">
                        <thead>
                          <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-700 dark:text-slate-400">
                            <th className="py-1.5 pr-3 font-medium">Count</th>
                            <th className="py-1.5 pr-3 font-medium">Previous</th>
                            <th className="py-1.5 pr-3 font-medium">Now</th>
                            <th className="py-1.5 pr-3 font-medium">Change</th>
                            <th className="py-1.5 pr-3 font-medium">Before rate/day</th>
                            <th className="py-1.5 pr-3 font-medium">After rate/day</th>
                            <th className="py-1.5 font-medium">Rate change</th>
                          </tr>
                        </thead>
                        <tbody>
                          {device.rateTable.map((row) => (
                            <tr key={row.key} className="border-b border-slate-100 dark:border-slate-800">
                              <td className="py-1.5 pr-3">{RATE_LABELS[row.key] || row.key}</td>
                              <td className="py-1.5 pr-3 tabular-nums">{fmt(row.previous)}</td>
                              <td className="py-1.5 pr-3 tabular-nums">{fmt(row.now)}</td>
                              <td className="py-1.5 pr-3 tabular-nums">{fmtSigned(row.change)}</td>
                              <td className="py-1.5 pr-3 tabular-nums">{fmt(row.beforeRatePerDay)}</td>
                              <td className="py-1.5 pr-3 tabular-nums">{fmt(row.afterRatePerDay)}</td>
                              <td className="py-1.5 tabular-nums">{fmtSigned(row.rateChange)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                      <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">
                        Panel rows: previous rate is 0 — there was no bookmarklet before.
                      </p>
                    </div>

                    <form
                      className="flex flex-wrap items-end gap-2"
                      onSubmit={(e) => {
                        e.preventDefault();
                        const data = new FormData(e.currentTarget);
                        const workingDays = String(data.get('workingDays') || '').trim();
                        const startDate = String(data.get('startDate') || '').trim();
                        const payload = workingDays
                          ? { previousWorkingDays: Number(workingDays) }
                          : { previousWork: { startDate } };
                        void act(device, 'previous-work',
                          () => patch(device, payload),
                          `Saved previous work for “${device.name}”.`);
                      }}
                    >
                      <div>
                        <label className={labelClass}>Previous working days</label>
                        <input
                          name="workingDays"
                          type="number"
                          min="1"
                          defaultValue={device.previousWork?.workingDays ?? ''}
                          placeholder="e.g. 10"
                          className={smallInputClass}
                        />
                      </div>
                      <div>
                        <label className={labelClass}>or previous work start date</label>
                        <input
                          name="startDate"
                          type="date"
                          defaultValue={device.previousWork?.startDate ?? ''}
                          className={smallInputClass}
                        />
                      </div>
                      <button type="submit" disabled={busy !== null} className={smallButtonClass}>
                        Save previous days
                      </button>
                    </form>

                    <form
                      key={`${device.id}-${device.baseline?.at || 'none'}`}
                      className="space-y-2"
                      onSubmit={(e) => {
                        e.preventDefault();
                        const data = new FormData(e.currentTarget);
                        const counts: Record<string, number | null> = {};
                        for (const { key } of SIDEBAR_LABELS) {
                          const raw = String(data.get(key) || '').trim();
                          counts[key] = raw === '' ? null : Number(raw);
                        }
                        const date = String(data.get('baselineDate') || '').trim();
                        void act(device, 'baseline',
                          () => patch(device, {
                            baseline: { counts, ...(date ? { date } : {}) },
                          }),
                          `Saved Previous (before activation) baseline for “${device.name}”.`);
                      }}
                    >
                      <p className="text-xs font-medium text-slate-700 dark:text-slate-200">
                        Edit Previous (before activation) baseline
                      </p>
                      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
                        {SIDEBAR_LABELS.map(({ key, label }) => (
                          <div key={key}>
                            <label className={labelClass}>{label}</label>
                            <input
                              name={key}
                              type="number"
                              min="0"
                              defaultValue={device.baseline?.counts[key] ?? ''}
                              className={smallInputClass}
                            />
                          </div>
                        ))}
                        <div>
                          <label className={labelClass}>Baseline date</label>
                          <input name="baselineDate" type="date" className={smallInputClass} />
                        </div>
                      </div>
                      <button type="submit" disabled={busy !== null} className={smallButtonClass}>
                        Save baseline
                      </button>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">
                        Day-by-day data before first activation cannot be recovered from
                        sidebar totals alone, so no past daily rows are shown for that period.
                      </p>
                    </form>

                    {device.dailyStats.length > 0 && (
                      <div className="overflow-x-auto">
                        <table className="w-full min-w-[720px] text-left text-xs">
                          <thead>
                            <tr className="border-b border-slate-200 text-slate-500 dark:border-slate-700 dark:text-slate-400">
                              <th className="py-1.5 pr-3 font-medium">Date (Dhaka)</th>
                              <th className="py-1.5 pr-3 font-medium">Sidebar counts</th>
                              <th className="py-1.5 pr-3 font-medium">Change that day</th>
                              <th className="py-1.5 pr-3 font-medium">Change since activation</th>
                              <th className="py-1.5 pr-3 font-medium">Work / Extract / Identity</th>
                              <th className="py-1.5 font-medium">Last seen</th>
                            </tr>
                          </thead>
                          <tbody>
                            {[...device.dailyStats].reverse().map((day) => (
                              <tr key={day.date} className="border-b border-slate-100 dark:border-slate-800">
                                <td className="py-1.5 pr-3 tabular-nums">{day.date}</td>
                                <td className="py-1.5 pr-3 tabular-nums">{countsLine(day.sidebarCounts)}</td>
                                <td className="py-1.5 pr-3 tabular-nums">{signedCountsLine(day.changeThatDay)}</td>
                                <td className="py-1.5 pr-3 tabular-nums">{signedCountsLine(day.changeSinceActivation)}</td>
                                <td className="py-1.5 pr-3 tabular-nums">
                                  {day.counts.work} / {day.counts.extract} / {day.counts.identityCheck}
                                </td>
                                <td className="py-1.5">{formatDate(day.lastSeenAt)}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                </details>

                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  {device.status === 'off' ? (
                    <button
                      type="button"
                      disabled={busy !== null}
                      className={smallButtonClass}
                      onClick={() => void act(device, 'on',
                        () => patch(device, { status: 'active' }),
                        `Turned “${device.name}” on.`)}
                    >
                      Turn on
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busy !== null}
                      className={smallButtonClass}
                      onClick={() => void act(device, 'off',
                        () => patch(device, { status: 'off' }),
                        `Turned “${device.name}” off.`)}
                    >
                      Turn off
                    </button>
                  )}
                  <button
                    type="button"
                    disabled={busy !== null}
                    className={smallButtonClass}
                    onClick={() => {
                      const base = Math.max(
                        Date.now(),
                        device.expiresAt ? Date.parse(device.expiresAt) : 0,
                      );
                      void act(device, 'extend',
                        () => patch(device, {
                          expiresAt: new Date(base + 30 * 24 * 60 * 60 * 1000).toISOString(),
                        }),
                        `Extended “${device.name}” by 30 days.`);
                    }}
                  >
                    Extend +30 days
                  </button>
                  <input
                    type="date"
                    aria-label={`Set expiry date for ${device.name}`}
                    value={expiryInputs[device.id] || ''}
                    onChange={(e) => setExpiryInputs((prev) => ({ ...prev, [device.id]: e.target.value }))}
                    className="min-h-[36px] rounded-lg border border-slate-200 bg-white px-2 py-1.5 text-xs text-slate-900 outline-none focus:border-emerald-500 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-100"
                  />
                  <button
                    type="button"
                    disabled={busy !== null || !expiryInputs[device.id]}
                    className={smallButtonClass}
                    onClick={() => void act(device, 'expiry',
                      () => patch(device, {
                        expiresAt: new Date(`${expiryInputs[device.id]}T23:59:59`).toISOString(),
                      }),
                      `Set expiry for “${device.name}”.`)}
                  >
                    Set expiry
                  </button>
                  <button
                    type="button"
                    disabled={busy !== null}
                    className={smallButtonClass}
                    onClick={() => void act(device, 'no-expiry',
                      () => patch(device, { expiresAt: null }),
                      `Removed expiry for “${device.name}”.`)}
                  >
                    No expiry
                  </button>
                  <button
                    type="button"
                    disabled={busy !== null}
                    className={smallButtonClass}
                    onClick={() => {
                      if (!window.confirm(`Regenerate the key for “${device.name}”? The old key and the bound browser stop working immediately.`)) return;
                      void act(device, 'regenerate',
                        () => request(`/api/admin/devices/${encodeURIComponent(device.id)}/regenerate`, { method: 'POST' }),
                        `New key for “${device.name}” — copy it now, it is shown only once.`);
                    }}
                  >
                    Regenerate key
                  </button>
                  <button
                    type="button"
                    disabled={busy !== null}
                    className={smallButtonClass}
                    onClick={() => {
                      if (!window.confirm(`Unbind “${device.name}”? The current browser stops working until the key is entered again.`)) return;
                      void act(device, 'unbind',
                        () => request(`/api/admin/devices/${encodeURIComponent(device.id)}/unbind`, { method: 'POST' }),
                        `Unbound “${device.name}”.`);
                    }}
                  >
                    Unbind
                  </button>
                  <button
                    type="button"
                    disabled={busy !== null}
                    className={`${smallButtonClass} hover:border-red-400 hover:text-red-600 dark:hover:border-red-400 dark:hover:text-red-400`}
                    onClick={() => {
                      if (!window.confirm(`Delete device “${device.name}” and its counts? This cannot be undone.`)) return;
                      void act(device, 'delete',
                        () => request(`/api/admin/devices/${encodeURIComponent(device.id)}`, { method: 'DELETE' }),
                        `Deleted “${device.name}”.`);
                    }}
                  >
                    Delete
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
