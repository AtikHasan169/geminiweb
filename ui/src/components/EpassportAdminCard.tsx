import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { KeyRound, LogIn, RotateCcw, ShieldCheck } from 'lucide-react';

// Public hCaptcha sitekey from the e-Passport portal bundle. hCaptcha
// may restrict it to the portal domain; if the widget cannot verify
// here, the card says so and the manual refresh-token save stays.
const EPASSPORT_HCAPTCHA_SITEKEY = '12baaa15-55cb-409a-bbbe-900132d52afa';

interface HcaptchaApi {
  render: (
    container: HTMLElement,
    options: {
      sitekey: string;
      theme?: 'light' | 'dark';
      callback: (token: string) => void;
      'expired-callback': () => void;
      'error-callback': () => void;
    },
  ) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId?: string) => void;
}

declare global {
  interface Window {
    hcaptcha?: HcaptchaApi;
  }
}

let hcaptchaScriptPromise: Promise<void> | null = null;

function loadHcaptchaScript(): Promise<void> {
  if (window.hcaptcha) return Promise.resolve();
  if (hcaptchaScriptPromise) return hcaptchaScriptPromise;
  hcaptchaScriptPromise = new Promise<void>((resolve, reject) => {
    const script = document.createElement('script');
    script.src = 'https://js.hcaptcha.com/1/api.js?render=explicit';
    script.async = true;
    script.defer = true;
    script.onload = () => {
      if (window.hcaptcha) resolve();
      else reject(new Error('hCaptcha did not initialise.'));
    };
    script.onerror = () => reject(new Error('hCaptcha script failed to load.'));
    document.head.appendChild(script);
  });
  // A failed load may be retried on the next mount.
  hcaptchaScriptPromise.catch(() => {
    hcaptchaScriptPromise = null;
  });
  return hcaptchaScriptPromise;
}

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
  login_ok?: boolean;
  seed_clear_failed?: boolean;
  has_saved_login?: boolean;
  saved_login_username?: string;
  saved_login_updated_at?: string | number | null;
  saved_login_encryption_available?: boolean;
  saved_login_error?: string | null;
  credentials_saved?: boolean;
  credentials_removed?: boolean;
  credentials_save_failed?: boolean;
  verification_required?: boolean;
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
  // Portal login: password lives in component state only and is cleared
  // after every attempt; it is stored (encrypted, server-side) only
  // when the admin explicitly saves it. It is never sent back here.
  const [loginUsername, setLoginUsername] = useState('');
  const [loginPassword, setLoginPassword] = useState('');
  const [verificationCode, setVerificationCode] = useState('');
  const [showVerification, setShowVerification] = useState(false);
  const [captchaToken, setCaptchaToken] = useState('');
  const [captchaError, setCaptchaError] = useState('');
  const [loggingIn, setLoggingIn] = useState(false);
  const [saveCredentials, setSaveCredentials] = useState(true);
  const [savingCredentials, setSavingCredentials] = useState(false);
  const [removingCredentials, setRemovingCredentials] = useState(false);
  const [loginFeedback, setLoginFeedback] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);
  const captchaContainerRef = useRef<HTMLDivElement | null>(null);
  const captchaWidgetRef = useRef<string | null>(null);

  const resetCaptcha = useCallback(() => {
    setCaptchaToken('');
    try {
      if (captchaWidgetRef.current) window.hcaptcha?.reset(captchaWidgetRef.current);
    } catch {
      // Widget already gone; the next solve re-renders it.
    }
  }, []);

  useEffect(() => {
    let cancelled = false;
    const domainError =
      'hCaptcha could not load or verify on this domain. The sitekey may be '
      + 'restricted to epassport.gov.bd; use the manual refresh token below.';
    loadHcaptchaScript()
      .then(() => {
        if (cancelled || !captchaContainerRef.current || !window.hcaptcha) return;
        if (captchaWidgetRef.current) return;
        captchaWidgetRef.current = window.hcaptcha.render(captchaContainerRef.current, {
          sitekey: EPASSPORT_HCAPTCHA_SITEKEY,
          theme: document.documentElement.classList.contains('dark') ? 'dark' : 'light',
          callback: (token) => {
            setCaptchaToken(token);
            setCaptchaError('');
          },
          'expired-callback': () => setCaptchaToken(''),
          'error-callback': () => {
            setCaptchaToken('');
            setCaptchaError(domainError);
          },
        });
      })
      .catch(() => {
        if (!cancelled) setCaptchaError(domainError);
      });
    return () => {
      cancelled = true;
      try {
        if (captchaWidgetRef.current) window.hcaptcha?.remove(captchaWidgetRef.current);
      } catch {
        // Ignore teardown errors.
      }
      captchaWidgetRef.current = null;
    };
  }, []);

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
    if (data.saved_login_username) setLoginUsername(data.saved_login_username);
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

  async function handleLogin(e: FormEvent) {
    e.preventDefault();
    if (loggingIn || !captchaToken) return;
    if ((!loginUsername.trim() && !status?.has_saved_login)
      || (!loginPassword && !status?.has_saved_login)) return;
    setLoggingIn(true);
    setLoginFeedback(null);
    const payload: Record<string, string | boolean> = {
      username: loginUsername.trim(),
      password: loginPassword,
      captcha_token: captchaToken,
      save_credentials: saveCredentials,
    };
    if (showVerification && verificationCode.trim()) {
      payload.verification_code = verificationCode.trim();
    }
    try {
      const res = await fetch('/api/admin/epassport/login', {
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
        if (body.verification_required) setShowVerification(true);
        setLoginFeedback({
          type: 'err',
          text: body.error || body.detail || 'e-Passport login failed.',
        });
        return;
      }
      applyStatus(body);
      setLoginFeedback({
        type: 'ok',
        text: body.credentials_save_failed
          ? 'Logged in and saved the fresh tokens, but the encrypted saved login could not be stored (check the encryption secret).'
          : body.seed_clear_failed
            ? 'Logged in and saved the fresh tokens, but the old saved refresh-token seed could not be cleared. Reset and save the phone again if checks misbehave.'
          : body.configured
            ? 'Logged in to e-Passport. Fresh tokens saved; the server now owns rotation.'
            : 'Logged in and saved the fresh tokens. Save the phone below to finish configuration.',
      });
    } catch {
      setLoginFeedback({ type: 'err', text: 'Network error during e-Passport login.' });
    } finally {
      // Password, verification code and the one-shot captcha token are
      // cleared after every attempt, success or failure.
      setLoginPassword('');
      setVerificationCode('');
      resetCaptcha();
      setLoggingIn(false);
    }
  }

  async function handleSaveCredentials() {
    if (savingCredentials || !loginUsername.trim() || !loginPassword) return;
    setSavingCredentials(true);
    setLoginFeedback(null);
    try {
      const res = await fetch('/api/admin/epassport/credentials', {
        method: 'POST',
        headers: headers({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ username: loginUsername.trim(), password: loginPassword }),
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
        setLoginFeedback({
          type: 'err',
          text: body.error || body.detail || 'Failed to save the e-Passport login.',
        });
        return;
      }
      applyStatus(body);
      setLoginFeedback({
        type: 'ok',
        text: 'Saved login encrypted in MongoDB. Next time, leave the password blank and just solve hCaptcha.',
      });
    } catch {
      setLoginFeedback({ type: 'err', text: 'Network error while saving the e-Passport login.' });
    } finally {
      setLoginPassword('');
      setSavingCredentials(false);
    }
  }

  async function handleRemoveCredentials() {
    if (removingCredentials) return;
    if (!window.confirm('Remove the saved e-Passport login from MongoDB?')) return;
    setRemovingCredentials(true);
    setLoginFeedback(null);
    try {
      const res = await fetch('/api/admin/epassport/credentials/remove', {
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
        setLoginFeedback({
          type: 'err',
          text: body.error || body.detail || 'Failed to remove the saved e-Passport login.',
        });
        return;
      }
      applyStatus(body);
      setLoginFeedback({ type: 'ok', text: 'Removed the saved e-Passport login.' });
    } catch {
      setLoginFeedback({ type: 'err', text: 'Network error while removing the saved e-Passport login.' });
    } finally {
      setLoginPassword('');
      setRemovingCredentials(false);
    }
  }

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
    if (!window.confirm('Reset e-Passport config and token state? The refresh token, phone, check key and saved login in the panel will be cleared.')) return;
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
      setLoginPassword('');
      setVerificationCode('');
      setShowVerification(false);
      resetCaptcha();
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
        : status.saved_login_error || status.error || status.last_token_refresh_error || '';

  const inputClass =
    'min-h-[44px] w-full rounded-xl border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100';
  const labelClass = 'mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300';

  const renderFeedback = (item: { type: 'ok' | 'err'; text: string } | null) =>
    item ? (
      <div
        role={item.type === 'err' ? 'alert' : 'status'}
        className={`rounded-xl border px-3.5 py-3 text-xs leading-relaxed break-words ${
          item.type === 'err'
            ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300'
            : 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-900/70 dark:bg-emerald-950/60 dark:text-emerald-300'
        }`}
      >
        {item.text}
      </div>
    ) : null;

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
              Log in with hCaptcha, or save a refresh token manually. Phone and optional check
              key for POST /api/nid/epassport, stored in MongoDB.
            </p>
          </div>
        </div>
        <div className="flex max-w-full items-start gap-1.5 rounded-full border border-slate-200 bg-slate-50 px-2.5 py-1 font-mono text-xs leading-relaxed font-medium break-words text-slate-600 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-300">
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

      <form onSubmit={handleLogin} className="space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Portal Login
          </h3>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            Username + password + hCaptcha. The fresh refresh token is saved in MongoDB and
            the server owns rotation. The password is stored only if you save it below —
            always encrypted in MongoDB, never shown again; after that, leave it blank and
            just solve hCaptcha.
          </p>
        </div>
        <div>
          <label htmlFor="epassport-login-username" className={labelClass}>
            Username
          </label>
          <input
            id="epassport-login-username"
            type="text"
            autoComplete="username"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={loginUsername}
            onChange={(e) => setLoginUsername(e.target.value)}
            disabled={loggingIn}
            placeholder="e-Passport username"
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor="epassport-login-password" className={labelClass}>
            Password
          </label>
          <input
            id="epassport-login-password"
            type="password"
            autoComplete="current-password"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
            value={loginPassword}
            onChange={(e) => setLoginPassword(e.target.value)}
            disabled={loggingIn}
            placeholder={
              status?.has_saved_login
                ? 'Saved (encrypted) — leave blank to use it'
                : 'e-Passport password'
            }
            className={inputClass}
          />
        </div>
        {showVerification && (
          <div>
            <label htmlFor="epassport-login-verification" className={labelClass}>
              Verification Code
            </label>
            <input
              id="epassport-login-verification"
              type="text"
              inputMode="numeric"
              autoComplete="one-time-code"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
              maxLength={8}
              value={verificationCode}
              onChange={(e) => setVerificationCode(e.target.value)}
              disabled={loggingIn}
              placeholder="6 or 8 character code"
              className={inputClass}
            />
          </div>
        )}
        <div>
          <span className={labelClass}>hCaptcha</span>
          <div className="overflow-x-auto">
            <div ref={captchaContainerRef} />
          </div>
          {captchaError && (
            <p role="alert" className="mt-1.5 text-xs leading-relaxed break-words text-red-700 dark:text-red-300">
              {captchaError}
            </p>
          )}
        </div>

        <label className="flex min-h-[44px] cursor-pointer items-center gap-2.5 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
          <input
            type="checkbox"
            checked={saveCredentials}
            onChange={(e) => setSaveCredentials(e.target.checked)}
            disabled={loggingIn}
            className="h-4 w-4 shrink-0 accent-emerald-700"
          />
          <span>
            Save username + password encrypted in MongoDB after a successful login
            {status?.has_saved_login ? ' (updates the saved login)' : ''}
          </span>
        </label>

        {renderFeedback(loginFeedback)}

        <div className="flex flex-wrap items-center justify-end gap-3 pt-1">
          {status?.has_saved_login && (
            <button
              type="button"
              onClick={() => void handleRemoveCredentials()}
              disabled={removingCredentials || loggingIn}
              className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-1.5 rounded-xl border border-slate-200 bg-slate-50 px-4 py-2 text-sm font-semibold whitespace-nowrap text-slate-700 shadow-sm transition-colors hover:border-red-400 hover:text-red-600 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:opacity-50 sm:flex-none dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200 dark:hover:border-red-400 dark:hover:text-red-400"
            >
              <span>{removingCredentials ? 'Removing…' : 'Remove Saved Login'}</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => void handleSaveCredentials()}
            disabled={savingCredentials || loggingIn || !loginUsername.trim() || !loginPassword}
            className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-1.5 rounded-xl border border-slate-200 bg-slate-50 px-4 py-2 text-sm font-semibold whitespace-nowrap text-slate-700 shadow-sm transition-colors hover:border-emerald-500 hover:text-emerald-700 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:flex-none dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200"
          >
            <span>{savingCredentials ? 'Saving…' : 'Save Credentials'}</span>
          </button>
          <button
            type="submit"
            disabled={
              loggingIn
              || !captchaToken
              || (!loginUsername.trim() && !status?.has_saved_login)
              || (!loginPassword && !status?.has_saved_login)
            }
            className="inline-flex min-h-[44px] flex-1 items-center justify-center gap-1.5 rounded-xl bg-emerald-700 px-4 py-2 text-sm font-semibold whitespace-nowrap text-white shadow-sm transition-colors hover:bg-emerald-800 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:flex-none dark:bg-emerald-700 dark:hover:bg-emerald-800"
          >
            <LogIn className="h-3.5 w-3.5" />
            <span>{loggingIn ? 'Logging in…' : 'Log In to e-Passport'}</span>
          </button>
        </div>
      </form>

      <div className="my-5 border-t border-slate-100 dark:border-slate-800" />

      <form onSubmit={handleSave} className="space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Manual Refresh Token
          </h3>
          <p className="mt-0.5 text-xs leading-relaxed text-slate-500 dark:text-slate-400">
            Fallback if hCaptcha is restricted to the e-Passport domain.
          </p>
        </div>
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
          e-Passport config, token state and saved login.
        </p>

        {renderFeedback(feedback)}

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
            className="min-h-[44px] flex-1 rounded-xl bg-emerald-700 px-4 py-2 text-sm font-semibold whitespace-nowrap text-white shadow-sm transition-colors hover:bg-emerald-800 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-not-allowed disabled:opacity-50 sm:flex-none dark:bg-emerald-700 dark:hover:bg-emerald-800"
          >
            {saving ? 'Saving…' : 'Save e-Passport Config'}
          </button>
        </div>
      </form>
    </section>
  );
}
