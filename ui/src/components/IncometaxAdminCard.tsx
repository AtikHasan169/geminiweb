import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Globe, KeyRound, LogIn, RotateCcw, ShieldCheck } from 'lucide-react';

interface IncometaxStatus {
  configured?: boolean;
  mongo_configured?: boolean;
  encryption_available?: boolean;
  has_credentials?: boolean;
  saved_mobile?: string;
  has_session?: boolean;
  has_refresh_token?: boolean;
  access_expires_at?: string | null;
  user_type?: number | null;
  needs_admin_login?: boolean;
  otp_pending?: boolean;
  last_error?: string | null;
  last_refresh_at?: string | null;
  otp_required?: boolean;
  login_ok?: boolean;
  message?: string;
  upstream?: { step?: string; status?: number; message?: string; cause?: string } | null;
  transport?: { mode?: string; configured?: boolean; valid?: boolean; source?: string; protocol?: string | null; host?: string | null; port?: number | null; has_stored_proxy?: boolean; hint?: string };
  proxy_saved?: boolean;
  proxy_cleared?: boolean;
  proxy_test?: { ok?: boolean; reachable?: boolean; http_status?: number; latency_ms?: number; diagnosis?: string; summary?: string; generic?: { ok?: boolean; http_status?: number; latency_ms?: number; cause?: string | null } | null; incometax?: { ok?: boolean; http_status?: number; latency_ms?: number; cause?: string | null } | null; exit?: { ip?: string | null; country?: string | null; country_code?: string | null; city?: string | null } | null; cause?: string | null } | null;
  code?: string;
  error?: string;
  detail?: string;
}

interface IncometaxAdminCardProps {
  adminToken?: string | null;
  onUnauthorized?: () => void;
}

// Income Tax (eTIN) login session for the Number Belongs To check.
// Number + password are stored only encrypted in MongoDB and never shown
// again; the server refreshes the token 5 min before expiry and re-logs in
// with the stored number/password if refresh fails. If the site demands
// captcha/OTP, status says exactly that and the refresh-token seed
// (copied from the browser localStorage after a manual login) is the
// working path.
export function IncometaxAdminCard({ adminToken, onUnauthorized }: IncometaxAdminCardProps) {
  const [status, setStatus] = useState<IncometaxStatus | null>(null);
  const [mobile, setMobile] = useState('');
  const [password, setPassword] = useState('');
  const [otp, setOtp] = useState('');
  const [seed, setSeed] = useState('');
  const [proxyUrl, setProxyUrl] = useState('');
  const [busy, setBusy] = useState('');
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string; raw?: unknown } | null>(null);
  const [profiles, setProfiles] = useState<Array<Record<string, unknown>>>([]);
  const [selected, setSelected] = useState<Record<string, unknown> | null>(null);
  const [profileQuery, setProfileQuery] = useState('');
  const [nowTick, setNowTick] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNowTick(Date.now()), 1000);
    return () => clearInterval(t);
  }, []);

  const headers = useCallback(
    (extra: Record<string, string> = {}): Record<string, string> => ({
      ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}),
      ...extra,
    }),
    [adminToken],
  );

  const loadStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/incometax', { headers: headers() });
      if (res.status === 401) { onUnauthorized?.(); return; }
      if (res.ok) setStatus((await res.json()) as IncometaxStatus);
    } catch {
      // Keep last known status on transient network error.
    }
  }, [headers, onUnauthorized]);

  const loadProfiles = useCallback(async () => {
    try {
      const res = await fetch(`/api/admin/incometax/profiles${profileQuery.trim() ? `?q=${encodeURIComponent(profileQuery.trim())}` : ''}`, { headers: headers() });
      if (res.status === 401) { onUnauthorized?.(); return; }
      if (res.ok) {
        const data = (await res.json()) as { profiles?: Array<Record<string, unknown>> };
        setProfiles(data.profiles || []);
      }
    } catch { /* keep last list */ }
  }, [headers, onUnauthorized, profileQuery]);

  useEffect(() => { void loadStatus(); void loadProfiles(); }, [loadStatus, loadProfiles]);

  async function viewProfile(id: string) {
    try {
      const res = await fetch(`/api/admin/incometax/profiles/${id}`, { headers: headers() });
      if (res.status === 401) { onUnauthorized?.(); return; }
      if (res.ok) setSelected((await res.json()) as Record<string, unknown>);
    } catch { /* ignore */ }
  }

  async function post(path: string, body: Record<string, unknown> | null, okText: string) {
    const res = await fetch(path, {
      method: 'POST',
      headers: headers(body ? { 'Content-Type': 'application/json' } : {}),
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
    if (res.status === 401) { onUnauthorized?.(); return null; }
    const data = (await res.json().catch(() => ({}))) as IncometaxStatus;
    if (!res.ok) {
      setFeedback({ type: 'err', text: data.error || data.detail || 'Income Tax request failed.', raw: { http_status: res.status, code: data.code || null, error: data.error || data.detail || null, upstream: data.upstream || null, proxy_test: data.proxy_test || null } });
      void loadStatus();
      return null;
    }
    setStatus(data);
    setFeedback({ type: 'ok', text: data.message || okText, raw: data.proxy_test ? { proxy_test: data.proxy_test } : undefined });
    return data;
  }

  async function handleSaveCredentials(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy('credentials'); setFeedback(null);
    try {
      const data = await post('/api/admin/incometax/credentials',
        { mobile: mobile.trim(), password },
        'Saved Income Tax number + password encrypted in MongoDB.');
      if (data) setPassword('');
    } finally { setBusy(''); }
  }

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    if (busy) return;
    setBusy('login'); setFeedback(null);
    try {
      const data = await post('/api/admin/incometax/login',
        { mobile: mobile.trim(), password, save_credentials: true },
        'Logged in to Income Tax. Fresh tokens saved; the server now owns refresh.');
      if (data) {
        setPassword('');
        if (data.otp_required) {
          setFeedback({ type: 'ok', text: data.message || 'OTP sent. Enter it below to finish login.' });
        }
      }
    } finally { setBusy(''); }
  }

  async function handleOtp(e: FormEvent) {
    e.preventDefault();
    if (busy || !otp.trim()) return;
    setBusy('otp'); setFeedback(null);
    try {
      const data = await post('/api/admin/incometax/otp', { otp: otp.trim() },
        'OTP verified. Income Tax session saved; the server now owns refresh.');
      if (data) setOtp('');
    } finally { setBusy(''); }
  }

  async function handleResendOtp() {
    if (busy) return;
    setBusy('resend'); setFeedback(null);
    try {
      await post('/api/admin/incometax/otp/resend', null, 'OTP resent.');
    } finally { setBusy(''); }
  }

  async function handleSeed(e: FormEvent) {
    e.preventDefault();
    if (busy || !seed.trim()) return;
    setBusy('seed'); setFeedback(null);
    try {
      const data = await post('/api/admin/incometax/seed', { refresh_token: seed.trim() },
        'Refresh token seed saved and verified. The server now owns refresh.');
      if (data) setSeed('');
    } finally { setBusy(''); }
  }


  async function handleSaveProxy(e: FormEvent) {
    e.preventDefault();
    if (busy || !proxyUrl.trim()) return;
    setBusy('proxy-save'); setFeedback(null);
    try {
      const data = await post('/api/admin/incometax/proxy',
        { proxy_url: proxyUrl.trim() },
        'Income Tax proxy saved encrypted in MongoDB.');
      if (data) setProxyUrl('');
    } finally { setBusy(''); }
  }

  async function handleTestProxy() {
    if (busy) return;
    setBusy('proxy-test'); setFeedback(null);
    try {
      await post('/api/admin/incometax/proxy/test',
        proxyUrl.trim() ? { proxy_url: proxyUrl.trim() } : {},
        'Income Tax proxy test completed.');
    } finally { setBusy(''); }
  }

  async function handleClearProxy() {
    if (busy) return;
    if (!window.confirm('Clear the Admin-saved Income Tax proxy? Environment proxy or direct egress will be used.')) return;
    setBusy('proxy-clear'); setFeedback(null);
    try {
      const data = await post('/api/admin/incometax/proxy/clear', null,
        'Admin Income Tax proxy cleared.');
      if (data) setProxyUrl('');
    } finally { setBusy(''); }
  }

  async function handleReset() {
    if (busy) return;
    if (!window.confirm('Clear the saved Income Tax number, password and tokens?')) return;
    setBusy('reset'); setFeedback(null);
    try {
      const data = await post('/api/admin/incometax/reset', null, 'Income Tax login cleared.');
      if (data) { setMobile(''); setPassword(''); setOtp(''); setSeed(''); }
    } finally { setBusy(''); }
  }

  const statusText = !status
    ? 'Loading…'
    : [
        status.configured ? 'Configured' : 'Not configured',
        status.has_session ? 'session: active' : 'session: none',
        status.has_refresh_token ? 'refresh token: saved' : 'refresh token: not saved',
        status.access_expires_at
          ? `expires ${new Date(status.access_expires_at).toLocaleTimeString()} (${Math.max(0, Math.floor((Date.parse(status.access_expires_at) - nowTick) / 60000))}m ${String(Math.max(0, Math.floor(((Date.parse(status.access_expires_at) - nowTick) % 60000) / 1000))).padStart(2, '0')}s left of 90m)`
          : 'expires: —',
        status.last_refresh_at
          ? `last refresh ${new Date(status.last_refresh_at).toLocaleTimeString()}`
          : 'last refresh: —',
        status.needs_admin_login ? 'needs Admin login' : 'auto-refresh on',
        status.transport?.configured ? `transport: ${status.transport.protocol || 'invalid'} proxy ${status.transport.host || ''}:${status.transport.port || ''} (${status.transport.source || 'env'})` : 'transport: direct',
      ].join(' · ');

  const warning = !status
    ? ''
    : !status.mongo_configured
      ? 'MongoDB is not set. Set MONGODB_URI in Railway, then save the Income Tax login here.'
      : !status.encryption_available
        ? 'No encryption secret is set. Set SESSION_SECRET (or EPASSPORT_STATE_SECRET / APP_PASSWORD) in Railway before saving credentials.'
        : status.last_error || '';

  const inputClass =
    'min-h-[44px] w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100';
  const labelClass = 'mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300';
  const primaryBtn =
    'inline-flex min-h-[44px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2 text-sm font-semibold text-white shadow-sm transition-colors hover:bg-emerald-800 disabled:cursor-not-allowed disabled:opacity-50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/50';
  const ghostBtn =
    'inline-flex min-h-[44px] w-full sm:w-auto items-center justify-center gap-1.5 rounded-xl border border-slate-200 bg-white px-4 py-2 text-sm font-semibold text-slate-700 shadow-sm transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200 dark:hover:bg-slate-800 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/50';

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6 dark:border-slate-800 dark:bg-[#111827]">
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4 dark:border-slate-800">
        <div className="flex items-start gap-2.5">
          <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-50 text-emerald-700 ring-1 ring-emerald-100 dark:bg-emerald-950/60 dark:text-emerald-400 dark:ring-emerald-900/60">
            <KeyRound className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-slate-100">
              Income Tax (Number Belongs To)
            </h2>
            <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Log in with mobile number + password. Tokens refresh automatically 5 min before
              expiry; if refresh fails the server re-logs in with the saved number/password.
              Credentials are stored only encrypted in MongoDB, never shown again.
            </p>
          </div>
        </div>
        <div className="flex max-w-full items-start gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-xs leading-relaxed font-medium break-words tabular-nums text-slate-600 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-300">
          <ShieldCheck
            className={`h-4 w-4 shrink-0 ${status?.configured && !status?.needs_admin_login ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}`}
          />
          <span>{statusText}</span>
        </div>
      </div>

      {warning && (
        <div className="mb-4 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-3 text-xs leading-relaxed break-words text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200">
          {warning}
        </div>
      )}
      {feedback && (
        <div
          role={feedback.type === 'err' ? 'alert' : 'status'}
          className={`mb-4 rounded-xl border px-3.5 py-3 text-xs leading-relaxed break-words whitespace-pre-line ${
            feedback.type === 'err'
              ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300'
              : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
          }`}
        >
          {feedback.text}
          {feedback.raw != null && (
            <details className="mt-2">
              <summary className="cursor-pointer text-xs font-semibold">Raw error</summary>
              <pre className="mt-2 max-h-[240px] overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-900 p-3 font-mono text-xs leading-relaxed text-slate-100 dark:bg-black/60">
                {JSON.stringify(feedback.raw, null, 2)}
              </pre>
            </details>
          )}
        </div>
      )}


      <form onSubmit={handleSaveProxy} className="mb-5 space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-700 dark:bg-[#090D16]">
        <div className="flex items-start gap-2.5">
          <Globe className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400" />
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Bangladesh Proxy</h3>
            <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Write-only. Stored encrypted in MongoDB and used before the
              INCOMETAX_PROXY_URL environment fallback. Test checks generic HTTPS
              exit IP/country and the Income Tax homepage separately through the
              same route, and says exactly which one failed and why.
            </p>
          </div>
        </div>
        <div>
          <label htmlFor="incometax-proxy" className={labelClass}>Proxy URL</label>
          <input
            id="incometax-proxy"
            type="password"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={proxyUrl}
            onChange={(e) => setProxyUrl(e.target.value)}
            disabled={Boolean(busy)}
            placeholder={status?.transport?.has_stored_proxy
              ? `Saved (${status.transport.protocol || ''} ${status.transport.host || ''}:${status.transport.port || ''}) — paste a new one to replace`
              : 'socks5://user:pass@host:port or host:port@user:pass'}
            className={inputClass}
          />
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="submit" disabled={Boolean(busy) || !proxyUrl.trim()} className={primaryBtn}>
            {busy === 'proxy-save' ? 'Saving…' : status?.transport?.has_stored_proxy ? 'Replace Proxy' : 'Save Proxy'}
          </button>
          <button type="button" onClick={() => void handleTestProxy()} disabled={Boolean(busy)} className={ghostBtn}>
            {busy === 'proxy-test' ? 'Testing…' : proxyUrl.trim() ? 'Test Entered Proxy' : 'Test Connection'}
          </button>
          {status?.transport?.has_stored_proxy && (
            <button type="button" onClick={() => void handleClearProxy()} disabled={Boolean(busy)} className={ghostBtn}>
              {busy === 'proxy-clear' ? 'Clearing…' : 'Clear Proxy'}
            </button>
          )}
        </div>
        {status?.transport?.hint && (
          <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">{status.transport.hint}</p>
        )}
      </form>

      <form onSubmit={handleLogin} className="space-y-4">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div>
            <label htmlFor="incometax-mobile" className={labelClass}>Mobile number</label>
            <input
              id="incometax-mobile"
              type="tel"
              autoComplete="username"
              inputMode="numeric"
              value={mobile}
              onChange={(e) => setMobile(e.target.value)}
              disabled={Boolean(busy)}
              placeholder={status?.has_credentials ? `Saved (${status.saved_mobile || ''}) — leave blank to use it` : '01XXXXXXXXX'}
              className={inputClass}
            />
          </div>
          <div>
            <label htmlFor="incometax-password" className={labelClass}>Password</label>
            <input
              id="incometax-password"
              type="password"
              autoComplete="current-password"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={Boolean(busy)}
              placeholder={status?.has_credentials ? 'Saved (encrypted) — leave blank to use it' : 'Income Tax password'}
              className={inputClass}
            />
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <button type="submit" disabled={Boolean(busy)} className={primaryBtn}>
            <LogIn className="h-4 w-4" />
            {busy === 'login' ? 'Logging in…' : 'Log In to Income Tax'}
          </button>
          <button
            type="button"
            onClick={(e) => void handleSaveCredentials(e)}
            disabled={Boolean(busy) || !mobile.trim() || !password}
            className={ghostBtn}
          >
            {busy === 'credentials' ? 'Saving…' : 'Save Credentials Only'}
          </button>
          <button type="button" onClick={() => void handleReset()} disabled={Boolean(busy)} className={ghostBtn}>
            <RotateCcw className="h-4 w-4" />
            Reset
          </button>
        </div>
      </form>

      {(status?.otp_pending || busy === 'otp') && (
        <form onSubmit={handleOtp} className="mt-5 space-y-3 border-t border-slate-100 pt-5 dark:border-slate-800">
          <div>
            <label htmlFor="incometax-otp" className={labelClass}>OTP</label>
            <input
              id="incometax-otp"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              maxLength={8}
              value={otp}
              onChange={(e) => setOtp(e.target.value)}
              disabled={Boolean(busy)}
              placeholder="OTP from SMS"
              className={inputClass}
            />
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="submit" disabled={Boolean(busy) || !otp.trim()} className={primaryBtn}>
              {busy === 'otp' ? 'Verifying…' : 'Verify OTP'}
            </button>
            <button type="button" onClick={() => void handleResendOtp()} disabled={Boolean(busy)} className={ghostBtn}>
              {busy === 'resend' ? 'Resending…' : 'Resend OTP'}
            </button>
          </div>
        </form>
      )}

      <form onSubmit={handleSeed} className="mt-5 space-y-3 border-t border-slate-100 pt-5 dark:border-slate-800">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Refresh Token Seed (browser login)
          </h3>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            If password login is blocked by captcha, log in on secure.incometax.gov.bd in the
            browser, copy <span className="font-mono">refreshToken</span> from localStorage, and
            paste it here. It is verified by an immediate refresh, stored encrypted, and never
            shown again.
          </p>
        </div>
        <div>
          <label htmlFor="incometax-seed" className={labelClass}>Refresh token</label>
          <input
            id="incometax-seed"
            type="password"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={seed}
            onChange={(e) => setSeed(e.target.value)}
            disabled={Boolean(busy)}
            placeholder={status?.has_refresh_token ? 'Saved — paste a new one to replace' : 'Paste refreshToken'}
            className={inputClass}
          />
        </div>
        <button type="submit" disabled={Boolean(busy) || !seed.trim()} className={ghostBtn}>
          {busy === 'seed' ? 'Verifying…' : 'Save Refresh Token Seed'}
        </button>
      </form>

      <div className="mt-5 border-t border-slate-100 pt-5 dark:border-slate-800">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Saved Verify History ({profiles.length})
          </h3>
          <button type="button" onClick={() => void loadProfiles()} className={ghostBtn}>
            Refresh
          </button>
        </div>
        <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
          Every successful verify is saved encrypted in MongoDB with full profile and photo.
        </p>
        <input aria-label="Search saved Income Tax data" value={profileQuery} onChange={(e) => setProfileQuery(e.target.value)} placeholder="Search name, NID, PIN or mobile…" className={`${inputClass} mt-3`} />
        <div className="mt-3 space-y-2">
          {profiles.map((item) => (
            <button
              key={String(item.id)}
              type="button"
              onClick={() => void viewProfile(String(item.id))}
              aria-pressed={selected?.id === item.id}
              className={`flex min-h-[44px] w-full flex-wrap items-center justify-between gap-2 rounded-xl border px-3.5 py-2.5 text-left text-xs focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500/50 ${selected?.id === item.id ? 'border-emerald-300 bg-emerald-50 dark:border-emerald-800 dark:bg-emerald-950/40' : 'border-slate-200 bg-slate-50 dark:border-slate-700 dark:bg-[#090D16]'}`}
            >
              <span className="font-semibold text-slate-900 dark:text-slate-100">
                {String(item.name || item.nameEn || 'Unknown')}
              </span>
              <span className="font-mono text-slate-500 dark:text-slate-400">
                {String(item.national_id_masked || item.pin_masked || '')} · {String(item.checked_mobile || '')} · checks {String(item.check_count || 0)}
                {item.last_checked_at
                  ? ` · ${new Date(String(item.last_checked_at)).toLocaleString()}` : ''}
              </span>
            </button>
          ))}
          {profiles.length === 0 && (
            <p className="text-xs text-slate-500 dark:text-slate-400">No saved verify history yet.</p>
          )}
        </div>
        {selected && (() => {
          const profile = (selected.profile && typeof selected.profile === 'object'
            ? selected.profile : {}) as Record<string, unknown>;
          const photo = typeof profile.photo === 'string' ? profile.photo : '';
          const raw = photo
            ? { ...selected, profile: { ...profile, photo: '<base64 photo shown above>' } }
            : selected;
          return (
            <div className="mt-4 space-y-3">
              <div className="flex flex-col gap-3 sm:flex-row sm:items-start">
                {photo && (
                  <img
                    src={`data:image/jpeg;base64,${photo}`}
                    alt={String(profile.nameEn || profile.name || 'Income Tax photo')}
                    width={128}
                    height={160}
                    className="h-40 w-32 shrink-0 rounded-lg border border-slate-200 object-cover dark:border-slate-700"
                  />
                )}
                <dl className="grid flex-1 grid-cols-1 gap-x-6 gap-y-2 min-[480px]:grid-cols-2">
                  {([
                    ['Name', profile.name], ['Name (English)', profile.nameEn],
                    ['Father', profile.father], ['Mother', profile.mother],
                    ['Spouse', profile.spouse], ['Gender', profile.gender],
                    ['Blood group', profile.bloodGroup], ['Date of birth', profile.dateOfBirth],
                    ['National ID', profile.nationalId], ['PIN', profile.pin],
                    ['Checked mobile', selected.checked_mobile],
                    ['Checks', selected.check_count],
                    ['First checked', selected.first_checked_at
                      ? new Date(String(selected.first_checked_at)).toLocaleString() : ''],
                    ['Last checked', selected.last_checked_at
                      ? new Date(String(selected.last_checked_at)).toLocaleString() : ''],
                  ] as Array<[string, unknown]>)
                    .filter(([, v]) => v !== '' && v != null)
                    .map(([label, value]) => (
                      <div key={label} className="flex flex-col">
                        <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">{label}</dt>
                        <dd className="break-words text-sm text-slate-900 dark:text-slate-100">{String(value)}</dd>
                      </div>
                    ))}
                </dl>
              </div>
              {(['permanentAddress', 'presentAddress'] as const).map((key) => {
                const a = profile[key] && typeof profile[key] === 'object' ? profile[key] as Record<string, unknown> : null;
                if (!a) return null;
                const text = [a.homeOrHoldingNo, a.additionalVillageOrRoad, a.additionalMouzaOrMoholla, a.unionOrWard, a.wardForUnionPorishod ? `Ward ${String(a.wardForUnionPorishod)}` : '', a.upozila, a.postOffice, a.postalCode, a.district, a.division].map((v) => String(v || '')).filter((v) => v && v !== '-').join(', ');
                return text ? <p key={key} className="text-sm text-slate-700 dark:text-slate-300"><b>{key === 'permanentAddress' ? 'Permanent address: ' : 'Present address: '}</b>{text}</p> : null;
              })}
              {photo && <a className={ghostBtn} href={`data:image/jpeg;base64,${photo}`} download="incometax-photo.jpg">Download photo</a>}
              <details open className="group">
                <summary className="cursor-pointer py-1 text-xs font-semibold text-slate-600 dark:text-slate-400">
                  Saved profile (raw)
                </summary>
                <pre className="mt-2 max-h-[360px] overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-900 p-3 font-mono text-xs leading-relaxed text-slate-100 dark:bg-black/60">
                  {JSON.stringify(raw, null, 2)}
                </pre>
              </details>
            </div>
          );
        })()}
      </div>
    </section>
  );
}
