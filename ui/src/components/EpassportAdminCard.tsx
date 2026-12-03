import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { KeyRound, RotateCcw, ShieldCheck } from 'lucide-react';

interface EpassportStatus {
  configured?: boolean;
  mongo_configured?: boolean;
  mongo_reachable?: boolean | null;
  encryption_on?: boolean;
  has_refresh_token?: boolean;
  refresh_token_source?: string | null;
  phone?: string;
  has_check_key?: boolean;
  check_key_source?: string | null;
  token_state_present?: boolean;
  access_expires_at?: string | number | null;
  last_token_refresh_ok_at?: string | number | null;
  last_token_refresh_error?: string | null;
  next_token_refresh_at?: string | number | null;
  error?: string | null;
}

interface EpassportAdminCardProps {
  adminToken?: string | null;
  onUnauthorized?: () => void;
}

export function EpassportAdminCard({ adminToken, onUnauthorized }: EpassportAdminCardProps) {
  const [status, setStatus] = useState<EpassportStatus | null>(null);
  const [refreshToken, setRefreshToken] = useState('');
  const [phone, setPhone] = useState('');
  const [checkKey, setCheckKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [feedback, setFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const headers = useCallback(
    (extra: Record<string, string> = {}): Record<string, string> => ({
      ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}),
      ...extra,
    }),
    [adminToken],
  );

  const applyStatus = useCallback((data: EpassportStatus) => {
    setStatus(data);
    setPhone(data.phone || '');
  }, []);

  const loadStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/admin/epassport', { headers: headers() });
      if (res.status === 401) {
        onUnauthorized?.();
        return;
      }
      if (res.ok) applyStatus((await res.json()) as EpassportStatus);
    } catch {
      // Keep last known status on transient network error.
    }
  }, [applyStatus, headers, onUnauthorized]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    if (saving) return;
    setSaving(true);
    setFeedback(null);
    const payload: Record<string, string> = { phone: phone.trim() };
    if (refreshToken.trim()) payload.refresh_token = refreshToken.trim();
    if (checkKey.trim()) payload.check_key = checkKey.trim();
    try {
      const res = await fetch('/api/admin/epassport', {
        method: 'POST',
        headers: headers({ 'Content-Type': 'application/json' }),
        body: JSON.stringify(payload),
      });
      if (res.status === 401) {
        onUnauthorized?.();
        return;
      }
      const body = (await res.json().catch(() => ({}))) as EpassportStatus & {
        error?: string;
        detail?: string;
      };
      if (!res.ok) {
        setFeedback({ type: 'err', text: body.error || body.detail || 'Failed to save e-Passport config.' });
        return;
      }
      setRefreshToken('');
      setCheckKey('');
      applyStatus(body);
      setFeedback({ type: 'ok', text: 'Saved e-Passport config.' });
    } catch {
      setFeedback({ type: 'err', text: 'Network error while saving e-Passport config.' });
    } finally {
      setSaving(false);
    }
  }

  async function handleReset() {
    if (resetting) return;
    if (!window.confirm('Reset e-Passport config and token state? The refresh token, phone and check key saved in the panel will be cleared.')) return;
    setResetting(true);
    setFeedback(null);
    try {
      const res = await fetch('/api/admin/epassport/reset', {
        method: 'POST',
        headers: headers(),
      });
      if (res.status === 401) {
        onUnauthorized?.();
        return;
      }
      const body = (await res.json().catch(() => ({}))) as EpassportStatus & {
        error?: string;
        detail?: string;
      };
      if (!res.ok) {
        setFeedback({ type: 'err', text: body.error || body.detail || 'Failed to reset e-Passport config.' });
        return;
      }
      setRefreshToken('');
      setCheckKey('');
      applyStatus(body);
      setFeedback({ type: 'ok', text: 'Cleared e-Passport config and token state.' });
    } catch {
      setFeedback({ type: 'err', text: 'Network error while resetting e-Passport config.' });
    } finally {
      setResetting(false);
    }
  }

  const statusText = !status
    ? 'Loading…'
    : [
        status.configured ? 'Configured' : 'Not configured',
        status.has_refresh_token
          ? `token: ${status.refresh_token_source || 'saved'}`
          : 'token: not saved',
        status.has_check_key ? 'check key: set' : 'check key: not set',
        status.encryption_on ? 'encryption on' : 'encryption off',
        status.last_token_refresh_ok_at
          ? `last refresh ${new Date(Number(status.last_token_refresh_ok_at) * 1000).toLocaleTimeString()}`
          : 'last refresh: —',
        status.next_token_refresh_at
          ? `next refresh ${new Date(Number(status.next_token_refresh_at) * 1000).toLocaleTimeString()}`
          : 'next refresh: —',
      ].join(' · ');

  const warning = !status
    ? ''
    : !status.mongo_configured
      ? 'MongoDB is not set. Set MONGODB_URI in Railway (Railway MongoDB MONGO_URL also works), then save the e-Passport config here.'
      : status.mongo_reachable === false
        ? 'MongoDB is unreachable, so e-Passport config cannot be loaded or saved right now.'
        : status.error || status.last_token_refresh_error || '';

  const inputClass =
    'min-h-[44px] w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100';
  const labelClass = 'mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300';

  return (
    <section className="rounded-2xl border border-slate-200 bg-white p-4 shadow-sm sm:p-6 dark:border-slate-800 dark:bg-[#111827]">
      <div className="mb-5 flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 pb-4 dark:border-slate-800">
        <div className="flex items-start gap-2.5">
          <div className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-emerald-50 text-emerald-700 ring-1 ring-emerald-100 dark:bg-emerald-950/60 dark:text-emerald-400 dark:ring-emerald-900/60">
            <KeyRound className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-bold tracking-tight text-slate-900 sm:text-lg dark:text-slate-100">
              e-Passport NID
            </h2>
            <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
              Refresh token, phone and optional check key for POST /api/nid/epassport, stored in
              MongoDB.
            </p>
          </div>
        </div>
        <div className="flex max-w-full items-start gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-[11px] leading-relaxed font-medium break-words text-slate-600 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-300">
          <ShieldCheck
            className={`h-4 w-4 shrink-0 ${status?.configured ? 'text-emerald-600 dark:text-emerald-400' : 'text-slate-400'}`}
          />
          <span>{statusText}</span>
        </div>
      </div>

      {warning && (
        <div className="mb-4 rounded-xl border border-amber-300 bg-amber-50 px-3.5 py-3 text-xs leading-relaxed break-words text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200">
          {warning}
        </div>
      )}

      <form onSubmit={handleSave} className="space-y-4">
        <div>
          <label htmlFor="epassport-refresh-token" className={labelClass}>
            Refresh Token
          </label>
          <input
            id="epassport-refresh-token"
            type="password"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={refreshToken}
            onChange={(e) => setRefreshToken(e.target.value)}
            placeholder={
              status?.has_refresh_token
                ? `Saved (${status.refresh_token_source || 'saved'}) — leave blank to keep`
                : 'Not saved'
            }
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor="epassport-phone" className={labelClass}>
            Phone
          </label>
          <input
            id="epassport-phone"
            type="tel"
            autoComplete="off"
            value={phone}
            onChange={(e) => setPhone(e.target.value)}
            placeholder="01…"
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor="epassport-check-key" className={labelClass}>
            Check Key (optional)
          </label>
          <input
            id="epassport-check-key"
            type="password"
            autoComplete="off"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={checkKey}
            onChange={(e) => setCheckKey(e.target.value)}
            placeholder={
              status?.has_check_key
                ? `Saved (${status.check_key_source || 'saved'}) — leave blank to keep`
                : 'Not saved'
            }
            className={inputClass}
          />
        </div>

        <p className="text-xs leading-relaxed text-slate-500 dark:text-slate-400">
          {status?.encryption_on
            ? 'Encryption on (EPASSPORT_STATE_SECRET): stored config and token state are encrypted at rest. '
            : 'Encryption off: without EPASSPORT_STATE_SECRET stored config and token state are plain in your MongoDB. '}
          Leave the refresh token or check key blank to keep the saved value; Reset clears all
          e-Passport config and token state.
        </p>

        {feedback && (
          <div
            role={feedback.type === 'err' ? 'alert' : 'status'}
            className={`rounded-xl border px-3.5 py-3 text-xs leading-relaxed break-words ${
              feedback.type === 'err'
                ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300'
                : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
            }`}
          >
            {feedback.text}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-3 pt-1">
          <button
            type="button"
            onClick={() => void handleReset()}
            disabled={resetting}
            className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-1.5 rounded-xl border border-slate-200 bg-slate-50 px-4 py-2 text-sm font-semibold whitespace-nowrap text-slate-700 shadow-sm transition-colors hover:border-red-400 hover:text-red-600 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:opacity-50 sm:flex-none dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200 dark:hover:border-red-400 dark:hover:text-red-400"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>{resetting ? 'Resetting…' : 'Reset'}</span>
          </button>
          <button
            type="submit"
            disabled={saving}
            className="min-h-[44px] flex-1 rounded-xl bg-emerald-700 px-4 py-2 text-sm font-semibold whitespace-nowrap text-white shadow-sm transition-colors hover:bg-emerald-800 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:flex-none dark:bg-emerald-600 dark:hover:bg-emerald-500"
          >
            {saving ? 'Saving…' : 'Save e-Passport Config'}
          </button>
        </div>
      </form>
    </section>
  );
}
