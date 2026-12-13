import { memo, useRef, useState } from 'react';
import { AlertCircle, CheckCircle2, IdCard, Lock, RefreshCw, ShieldCheck } from 'lucide-react';

type Method = 'nid-epassport' | 'nid-captcha' | 'brn' | 'mobile' | 'benefit';

interface ApiError {
  message: string;
  code?: string;
  status?: number;
  fallback?: string;
  recaptcha_site_key?: string;
  recaptcha_action?: string;
  detail?: string;
  actionUrl?: string;
  actionLabel?: string;
}

declare global {
  interface Window {
    grecaptcha?: {
      ready: (callback: () => void) => void;
      execute: (siteKey: string, options: { action: string }) => Promise<string>;
    };
  }
}

const inputClass =
  'min-h-[44px] w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 font-mono text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100';
const labelClass = 'mb-1.5 block text-xs font-medium text-slate-700 dark:text-slate-300';
const primaryBtnClass =
  'inline-flex min-h-[44px] items-center justify-center gap-2 whitespace-nowrap rounded-lg bg-emerald-700 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-emerald-800 disabled:cursor-not-allowed disabled:opacity-50 dark:bg-emerald-700 dark:hover:bg-emerald-800';
const ghostBtnClass =
  'inline-flex min-h-[44px] items-center justify-center gap-2 whitespace-nowrap rounded-lg border border-slate-200 px-4 py-2 text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-50 disabled:cursor-not-allowed disabled:opacity-50 dark:border-slate-700 dark:text-slate-200 dark:hover:bg-slate-800';

async function postJson(
  path: string,
  body: unknown,
  adminToken?: string | null,
): Promise<Record<string, unknown>> {
  let res: Response;
  try {
    res = await fetch(path, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(adminToken ? { Authorization: `Bearer ${adminToken}` } : {}),
      },
      body: JSON.stringify(body ?? {}),
    });
  } catch {
    throw { message: 'Network error — could not reach the server.' } as ApiError;
  }
  const data = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!data) throw { message: `Server returned HTTP ${res.status} with no JSON body.` } as ApiError;
  if (!res.ok || data.ok === false) {
    // A completed check with a negative verdict still carries a result;
    // only treat it as an error when there is no result to show.
    if (data.result && typeof data.result === 'object') return data;
    throw {
      message: typeof data.error === 'string' ? data.error : `Request failed (HTTP ${res.status}).`,
      code: typeof data.code === 'string' ? data.code : undefined,
      status: res.status,
      fallback: typeof data.fallback === 'string' ? data.fallback : undefined,
      recaptcha_site_key:
        typeof data.recaptcha_site_key === 'string' ? data.recaptcha_site_key : undefined,
      recaptcha_action:
        typeof data.recaptcha_action === 'string' ? data.recaptcha_action : undefined,
    } as ApiError;
  }
  return data;
}

// Bangla digits (০-৯) → English, then the existing space/hyphen
// separator stripping. The API normalizes again server-side.
function cleanIdentityNumber(value: string): string {
  return value
    .replace(/[০-৯]/g, (ch) => String('০১২৩৪৫৬৭৮৯'.indexOf(ch)))
    .replace(/[\s-]/g, '');
}

function parseDob(dob: string): { day: number; month: number; year: number } | null {
  const m = dob.trim().match(/^(\d{1,2})[/-](\d{1,2})[/-](\d{4})$/);
  if (!m) return null;
  const day = Number(m[1]);
  const month = Number(m[2]);
  const year = Number(m[3]);
  if (day < 1 || day > 31 || month < 1 || month > 12) return null;
  return { day, month, year };
}

function dobIso(dob: string): string {
  const p = parseDob(dob);
  if (!p) return '';
  return `${p.year}-${String(p.month).padStart(2, '0')}-${String(p.day).padStart(2, '0')}`;
}

function ErrorBox({ error }: { error: ApiError }) {
  return (
    <div
      role="alert"
      className="flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3.5 py-3 text-sm text-red-700 dark:border-red-900/70 dark:bg-red-950/50 dark:text-red-300"
    >
      <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
      <span className="whitespace-pre-wrap break-words">
        {error.message}
        {error.detail && (
          <>
            {'\n'}
            <span className="text-xs opacity-80">Browser detail: {error.detail}</span>
          </>
        )}
        {error.actionUrl && (
          <>
            {'\n'}
            <a
              href={error.actionUrl}
              target="_blank"
              rel="noopener noreferrer"
              className="font-semibold underline underline-offset-2"
            >
              {error.actionLabel || 'Open'}
            </a>
          </>
        )}
        {error.code === 'not_configured' && (
          <>
            {' '}
            Configure it in Admin → e-Passport NID (refresh token + phone), with MONGODB_URI set in
            Railway.
          </>
        )}
      </span>
    </div>
  );
}

function ResultRows({ rows }: { rows: Array<[string, string]> }) {
  const shown = rows.filter(([, value]) => value !== '' && value !== 'null' && value !== 'undefined');
  if (shown.length === 0) return null;
  return (
    <dl className="grid grid-cols-1 gap-x-6 gap-y-2 sm:grid-cols-2">
      {shown.map(([label, value]) => (
        <div key={label} className="flex flex-col">
          <dt className="text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
            {label}
          </dt>
          <dd className="break-words text-sm text-slate-900 dark:text-slate-100">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ResultPanel({
  ok,
  title,
  rows,
  raw,
}: {
  ok: boolean;
  title: string;
  rows: Array<[string, string]>;
  raw: unknown;
}) {
  return (
    <div
      className={`rounded-lg border p-3.5 ${
        ok
          ? 'border-emerald-200 bg-emerald-50/70 dark:border-emerald-900/60 dark:bg-emerald-950/30'
          : 'border-amber-200 bg-amber-50/70 dark:border-amber-900/60 dark:bg-amber-950/30'
      }`}
    >
      <div
        className={`mb-2 flex items-center gap-1.5 text-sm font-semibold ${
          ok ? 'text-emerald-800 dark:text-emerald-300' : 'text-amber-800 dark:text-amber-300'
        }`}
      >
        {ok ? <CheckCircle2 className="h-4 w-4" /> : <AlertCircle className="h-4 w-4" />}
        {title}
      </div>
      <ResultRows rows={rows} />
      <details className="group mt-2">
        <summary className="flex cursor-pointer items-center select-none py-1 text-xs font-semibold text-slate-600 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200">
          Raw response
        </summary>
        <pre className="mt-2 max-h-[320px] overflow-auto whitespace-pre-wrap break-words rounded-lg bg-slate-900 p-3 font-mono text-xs leading-relaxed text-slate-100 dark:bg-black/60">
          {JSON.stringify(raw, null, 2)}
        </pre>
      </details>
    </div>
  );
}

function str(value: unknown): string {
  return value === null || value === undefined ? '' : String(value);
}

function EpassportNidCheck({ adminToken }: { adminToken?: string | null }) {
  const [nid, setNid] = useState('');
  const [dob, setDob] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [data, setData] = useState<Record<string, unknown> | null>(null);

  async function handleCheck() {
    if (running) return;
    setError(null);
    setData(null);
    const cleanNid = cleanIdentityNumber(nid);
    if (!/^\d{10}$|^\d{13}$|^\d{17}$/.test(cleanNid)) {
      setError({ message: 'NID number must be 10, 13 or 17 digits.' });
      return;
    }
    if (!parseDob(dob)) {
      setError({ message: 'Date of birth must be DD/MM/YYYY.' });
      return;
    }
    setRunning(true);
    try {
      setData(await postJson('/api/nid/epassport', { nid: cleanNid, dob: dob.trim() }, adminToken));
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setRunning(false);
    }
  }

  const result = (data?.result ?? {}) as Record<string, unknown>;
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="identity-nid-epassport-number" className={labelClass}>
            NID number
          </label>
          <input
            id="identity-nid-epassport-number"
            type="text"
            inputMode="numeric"
            autoComplete="off"
            value={nid}
            onChange={(e) => setNid(e.target.value)}
            placeholder="10, 13 or 17 digits"
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor="identity-nid-epassport-dob" className={labelClass}>
            Date of birth (DD/MM/YYYY)
          </label>
          <input
            id="identity-nid-epassport-dob"
            type="text"
            inputMode="numeric"
            autoComplete="off"
            value={dob}
            onChange={(e) => setDob(e.target.value)}
            placeholder="DD/MM/YYYY"
            className={inputClass}
          />
        </div>
      </div>
      <button type="button" onClick={() => void handleCheck()} disabled={running} className={primaryBtnClass}>
        <ShieldCheck className="h-3.5 w-3.5" />
        {running ? 'Checking…' : 'Check NID (e-Passport)'}
      </button>
      {error && <ErrorBox error={error} />}
      {data && (
        <ResultPanel
          ok={data.ok === true}
          title={`Status: ${str(result.status) || '—'}`}
          rows={[
            ['Name', str(result.fullName)],
            ['Father', str(result.fatherFullName)],
            ['Mother', str(result.motherFullName)],
            ['Date of birth', str(result.dateOfBirth)],
            ['Place of birth', str(result.placeOfBirth)],
          ]}
          raw={data}
        />
      )}
    </div>
  );
}

function CaptchaCheck({ kind, adminToken }: { kind: 'nid' | 'brn'; adminToken?: string | null }) {
  const isNid = kind === 'nid';
  const numberLabel = isNid ? 'NID number' : 'BRN number';
  const [number, setNumber] = useState('');
  const [dob, setDob] = useState('');
  const [sessionId, setSessionId] = useState('');
  const [captchaImage, setCaptchaImage] = useState('');
  const [captcha, setCaptcha] = useState('');
  const [guessing, setGuessing] = useState(false);
  const [starting, setStarting] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [data, setData] = useState<Record<string, unknown> | null>(null);
  const captchaRef = useRef('');
  captchaRef.current = captcha;

  async function handleStart() {
    if (starting) return;
    setError(null);
    setData(null);
    setStarting(true);
    try {
      const started = await postJson(`/api/${kind}/start`, {}, adminToken);
      const sid = str(started.session_id);
      setSessionId(sid);
      setCaptchaImage(str(started.captcha_image));
      setCaptcha('');
      captchaRef.current = '';
      if (sid) {
        setGuessing(true);
        postJson(`/api/${kind}/guess`, { session_id: sid }, adminToken)
          .then((guess) => {
            const value = str(guess.captcha_guess);
            if (value && captchaRef.current === '') setCaptcha(value);
          })
          .catch(() => {
            // AI guess is best-effort; the user can type the captcha.
          })
          .finally(() => setGuessing(false));
      }
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setStarting(false);
    }
  }

  async function handleValidate() {
    if (running) return;
    setError(null);
    setData(null);
    const cleanNumber = cleanIdentityNumber(number);
    if (!/^\d+$/.test(cleanNumber)) {
      setError({ message: `${numberLabel} must be digits only.` });
      return;
    }
    const parsedDob = parseDob(dob);
    if (!parsedDob) {
      setError({ message: 'Date of birth must be DD/MM/YYYY.' });
      return;
    }
    if (!sessionId) {
      setError({ message: 'Start the check first to load a captcha.' });
      return;
    }
    if (!captcha.trim()) {
      setError({ message: 'Enter the captcha answer.' });
      return;
    }
    setRunning(true);
    try {
      const body: Record<string, unknown> = {
        session_id: sessionId,
        day: parsedDob.day,
        month: parsedDob.month,
        year: parsedDob.year,
        captcha: captcha.trim(),
      };
      body[isNid ? 'nid' : 'brn'] = cleanNumber;
      setData(await postJson(`/api/${kind}/validate`, body, adminToken));
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setRunning(false);
    }
  }

  const result = (data?.result ?? {}) as Record<string, unknown>;
  const brnData = (result.data ?? {}) as Record<string, unknown>;
  const fields = Array.isArray(data?.fields) ? (data.fields as Array<Record<string, unknown>>) : [];
  const ok = str(result.status).toUpperCase() === 'SUCCESS';
  const rows: Array<[string, string]> = isNid
    ? fields
        .filter((f) => str(f.value) !== '')
        .map((f) => [str(f.name) || str(f.id) || 'Field', str(f.value)] as [string, string])
    : [
        ['Name (Bangla)', str(brnData.name_bangla)],
        ['Name (English)', str(brnData.name_english)],
        ['Father (Bangla)', str(brnData.father_bangla)],
        ['Father (English)', str(brnData.father_english)],
        ['Mother (Bangla)', str(brnData.mother_bangla)],
        ['Mother (English)', str(brnData.mother_english)],
        ['Date of birth', str(brnData.dob)],
        ['Sex', str(brnData.sex)],
        ['Place of birth (Bangla)', str(brnData.pob_bangla)],
        ['Place of birth (English)', str(brnData.pob_english)],
        ['BRN', str(brnData.brn)],
      ];

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor={`identity-${kind}-number`} className={labelClass}>
            {numberLabel}
          </label>
          <input
            id={`identity-${kind}-number`}
            type="text"
            inputMode="numeric"
            autoComplete="off"
            value={number}
            onChange={(e) => setNumber(e.target.value)}
            placeholder={isNid ? '10, 13 or 17 digits' : '17 digits'}
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor={`identity-${kind}-dob`} className={labelClass}>
            Date of birth (DD/MM/YYYY)
          </label>
          <input
            id={`identity-${kind}-dob`}
            type="text"
            inputMode="numeric"
            autoComplete="off"
            value={dob}
            onChange={(e) => setDob(e.target.value)}
            placeholder="DD/MM/YYYY"
            className={inputClass}
          />
        </div>
      </div>

      {captchaImage ? (
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div>
            <span className={labelClass}>Captcha{guessing ? ' (AI reading…)' : ''}</span>
            <img
              src={captchaImage}
              alt={`${isNid ? 'NID' : 'BRN'} captcha`}
              className="h-14 rounded-lg border border-slate-200 bg-white object-contain px-2 dark:border-slate-700"
            />
          </div>
          <div className="flex-1">
            <label htmlFor={`identity-${kind}-captcha`} className={labelClass}>
              Captcha answer
            </label>
            <input
              id={`identity-${kind}-captcha`}
              type="text"
              autoComplete="off"
              value={captcha}
              onChange={(e) => setCaptcha(e.target.value)}
              placeholder={guessing ? 'AI guess incoming…' : 'Type the captcha'}
              className={inputClass}
            />
          </div>
        </div>
      ) : null}

      <div className="flex flex-wrap gap-2">
        <button type="button" onClick={() => void handleStart()} disabled={starting} className={ghostBtnClass}>
          <RefreshCw className={`h-3.5 w-3.5 ${starting ? 'animate-spin' : ''}`} />
          {captchaImage ? 'New captcha' : `Start ${isNid ? 'NID' : 'BRN'} check`}
        </button>
        <button
          type="button"
          onClick={() => void handleValidate()}
          disabled={running || !sessionId}
          className={primaryBtnClass}
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          {running ? 'Checking…' : `Check ${isNid ? 'NID' : 'BRN'}`}
        </button>
      </div>

      {error && <ErrorBox error={error} />}
      {data && (
        <ResultPanel
          ok={ok}
          title={
            ok
              ? `Status: ${str(result.status)}`
              : `Status: ${str(result.status) || 'FAILED'}${str(result.error) ? ` — ${str(result.error)}` : ''}`
          }
          rows={rows}
          raw={data}
        />
      )}
    </div>
  );
}


const recaptchaLoads = new Map<string, Promise<void>>();

// Keep the browser's own error text for display, minus anything that
// looks like a site key, token, or URL query string.
function sanitizeRecaptchaError(err: unknown): string {
  const raw =
    err instanceof Error ? err.message : typeof err === 'string' ? err : '';
  const cleaned = raw
    .replace(/https?:\/\/\S+/g, (url) => url.split('?')[0])
    .replace(/[A-Za-z0-9_-]{24,}/g, '[redacted]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 200);
  return cleaned || 'unknown browser error';
}

function loadRecaptchaScript(host: string, siteKey: string): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const script = document.createElement('script');
    script.src = `https://${host}/recaptcha/api.js?render=${encodeURIComponent(siteKey)}`;
    script.async = true;
    script.defer = true;
    script.dataset.neirRecaptcha = siteKey;
    script.onload = () => resolve();
    script.onerror = () => {
      script.remove();
      reject(new Error(`reCAPTCHA script could not load from ${host}.`));
    };
    document.head.appendChild(script);
  });
}

function loadRecaptcha(siteKey: string): Promise<void> {
  const existing = recaptchaLoads.get(siteKey);
  if (existing) return existing;
  // One retry through recaptcha.net covers networks/browsers that block
  // www.google.com; it does not change the site key's domain binding.
  const loading = loadRecaptchaScript('www.google.com', siteKey).catch(() =>
    loadRecaptchaScript('www.recaptcha.net', siteKey),
  );
  recaptchaLoads.set(siteKey, loading);
  loading.catch(() => recaptchaLoads.delete(siteKey));
  return loading;
}

async function executeNeirRecaptcha(siteKey: string, action: string): Promise<string> {
  await loadRecaptcha(siteKey);
  const grecaptcha = window.grecaptcha;
  if (!grecaptcha) throw new Error('Invisible reCAPTCHA is unavailable in this browser.');
  await new Promise<void>((resolve, reject) => {
    const timer = window.setTimeout(
      () => reject(new Error('Invisible reCAPTCHA ready timed out (site key may not be valid for this domain).')),
      15000,
    );
    try {
      grecaptcha.ready(() => {
        window.clearTimeout(timer);
        resolve();
      });
    } catch (err) {
      window.clearTimeout(timer);
      reject(new Error(`Invisible reCAPTCHA ready failed: ${sanitizeRecaptchaError(err)}`));
    }
  });
  let token: string;
  try {
    token = await Promise.race([
      grecaptcha.execute(siteKey, { action }),
      new Promise<never>((_, reject) =>
        window.setTimeout(
          () => reject(new Error('Invisible reCAPTCHA execute timed out (site key may not be valid for this domain).')),
          15000,
        ),
      ),
    ]);
  } catch (err) {
    throw new Error(`Invisible reCAPTCHA execute failed: ${sanitizeRecaptchaError(err)}`);
  }
  if (!token) throw new Error('Invisible reCAPTCHA returned no token.');
  return token;
}

function MobileBelongsCheck({ adminToken }: { adminToken?: string | null }) {
  const [nid, setNid] = useState('');
  const [dob, setDob] = useState('');
  const [mobile, setMobile] = useState('');
  const [running, setRunning] = useState(false);
  const [stage, setStage] = useState('');
  const [error, setError] = useState<ApiError | null>(null);
  const [data, setData] = useState<Record<string, unknown> | null>(null);
  async function handleCheck() {
    if (running) return;
    setError(null); setData(null); setStage('');
    const cleanNid = cleanIdentityNumber(nid);
    if (!/^\d{10}$|^\d{13}$|^\d{17}$/.test(cleanNid)) { setError({ message: 'NID number must be 10, 13 or 17 digits.' }); return; }
    if (!parseDob(dob)) { setError({ message: 'Date of birth must be DD/MM/YYYY.' }); return; }
    const cleanMobile = mobile.replace(/[\s-]/g, '');
    if (!/^01[3-9]\d{8}$/.test(cleanMobile)) { setError({ message: 'Mobile number must be 11 digits starting 01.' }); return; }
    const body = { nid: cleanNid, dob: dobIso(dob), mobile: cleanMobile };
    setRunning(true);
    try {
      setStage('Checking Income Tax…');
      try {
        setData(await postJson('/api/nid/mobile', body, adminToken));
      } catch (err) {
        const apiError = err as ApiError;
        if (apiError.status !== 428 || apiError.fallback !== 'neir') throw apiError;
        if (!apiError.recaptcha_site_key || !apiError.recaptcha_action) {
          throw { message: 'Income Tax is unavailable and the NEIR fallback details were missing.' } as ApiError;
        }
        setStage('Income Tax unavailable. Running invisible NEIR reCAPTCHA…');
        let token: string;
        try {
          token = await executeNeirRecaptcha(apiError.recaptcha_site_key, apiError.recaptcha_action);
        } catch (recaptchaErr) {
          throw {
            message:
              'NEIR invisible reCAPTCHA could not run on this site, so the fallback check was not sent. ' +
              'The NEIR site key is bound to the NEIR domain, so token generation here may be blocked. ' +
              'Open NEIR and complete the registration check there instead.',
            code: 'neir_recaptcha_unavailable',
            detail: sanitizeRecaptchaError(recaptchaErr),
            actionUrl: 'https://neir.btrc.gov.bd/',
            actionLabel: 'Open NEIR',
          } as ApiError;
        }
        setStage('Checking with NEIR fallback…');
        setData(await postJson('/api/nid/mobile', {
          ...body,
          fallback: 'neir',
          neir_recaptcha_token: token,
          recaptcha_token: token,
        }, adminToken));
      }
    } catch (err) { setError(err as ApiError); } finally { setRunning(false); setStage(''); }
  }
  const ok = data?.success === true;
  const source = str(data?.source).toLowerCase() === 'neir' ? 'NEIR fallback' : 'Income Tax';
  const title = ok
    ? (source === 'NEIR fallback' ? 'Number belongs to this NID' : 'Number belongs to')
    : 'Not matched / could not verify';
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div><label htmlFor="identity-mobile-nid" className={labelClass}>NID number</label>
          <input id="identity-mobile-nid" type="text" inputMode="numeric" autoComplete="off" value={nid} onChange={(e) => setNid(e.target.value)} placeholder="10, 13 or 17 digits" className={inputClass} /></div>
        <div><label htmlFor="identity-mobile-dob" className={labelClass}>Date of birth (DD/MM/YYYY)</label>
          <input id="identity-mobile-dob" type="text" inputMode="numeric" autoComplete="off" value={dob} onChange={(e) => setDob(e.target.value)} placeholder="DD/MM/YYYY" className={inputClass} /></div>
        <div><label htmlFor="identity-mobile-number" className={labelClass}>Mobile number</label>
          <input id="identity-mobile-number" type="text" inputMode="numeric" autoComplete="off" value={mobile} onChange={(e) => setMobile(e.target.value)} placeholder="01XXXXXXXXX" className={inputClass} /></div>
      </div>
      <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-3 text-[13px] leading-relaxed text-slate-600 dark:border-slate-800 dark:bg-[#070B12] dark:text-slate-400">
        <strong className="font-semibold text-slate-900 dark:text-slate-100">NEIR fallback:</strong>{' '}
        if Income Tax is unavailable, this manual check tries invisible reCAPTCHA and checks the
        mobile against the NID last 4 digits using the placeholder name{' '}
        <strong className="font-semibold text-slate-900 dark:text-slate-100">MD. RAHIM UDDIN</strong>.
        NEIR may send an OTP on success and returns belongs yes/no without the owner name.
        The NEIR site key is bound to the NEIR domain, so reCAPTCHA may not run on this site;
        if it fails, use{' '}
        <a
          href="https://neir.btrc.gov.bd/"
          target="_blank"
          rel="noopener noreferrer"
          className="font-semibold underline underline-offset-2"
        >
          Open NEIR
        </a>{' '}
        and complete the check there.
      </div>
      <button type="button" onClick={() => void handleCheck()} disabled={running} className={primaryBtnClass}>
        <ShieldCheck className="h-3.5 w-3.5" />{running ? 'Checking…' : 'Check Number Belongs To'}
      </button>
      {stage && <p aria-live="polite" className="text-xs font-medium text-slate-600 dark:text-slate-400">{stage}</p>}
      {error && <ErrorBox error={error} />}
      {data && <ResultPanel ok={ok} title={title}
        rows={[
          ['Source', source],
          ['Name', str(data.name)],
          ['Result', ok ? 'Belongs to this NID' : str(data.error)],
        ]} raw={data} />}
    </div>
  );
}

function BenefitCheck({ adminToken }: { adminToken?: string | null }) {
  const [kind, setKind] = useState<'nid' | 'brn'>('nid');
  const [id, setId] = useState('');
  const [dob, setDob] = useState('');
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [data, setData] = useState<Record<string, unknown> | null>(null);
  async function handleCheck() {
    if (running) return;
    setError(null); setData(null);
    const cleanId = cleanIdentityNumber(id);
    if (kind === 'brn' ? !/^\d{17}$/.test(cleanId) : !/^\d{10}$|^\d{13}$|^\d{17}$/.test(cleanId)) {
      setError({ message: kind === 'brn' ? 'BRN number must be 17 digits.' : 'NID number must be 10, 13 or 17 digits.' }); return;
    }
    if (!parseDob(dob)) { setError({ message: 'Date of birth must be DD/MM/YYYY.' }); return; }
    setRunning(true);
    try {
      setData(await postJson('/api/nid/benefit', { type: kind, id: cleanId, dob: dobIso(dob) }, adminToken));
    } catch (err) { setError(err as ApiError); } finally { setRunning(false); }
  }
  const verdict = str(data?.verdict);
  const title = verdict === 'benefit' ? 'Benefit: YES' : verdict === 'application' ? 'Applied only — not receiving'
    : verdict === 'none' ? 'Benefit: nai' : "Benefit: couldn't verify";
  return (
    <div className="space-y-3">
      <div className="flex items-center gap-1 rounded-lg border border-slate-200/80 bg-slate-100 p-1 dark:border-slate-800 dark:bg-[#070B12] w-fit">
        {(['nid', 'brn'] as const).map((k) => (
          <button key={k} type="button" aria-pressed={kind === k} onClick={() => setKind(k)}
            className={`min-h-[38px] rounded-md px-3 py-1.5 text-xs font-semibold uppercase ${kind === k ? 'bg-white text-slate-900 shadow-xs ring-1 ring-slate-200 dark:bg-[#1A2334] dark:text-white dark:ring-slate-700' : 'text-slate-600 dark:text-slate-400'}`}>{k}</button>
        ))}
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div><label htmlFor="identity-benefit-id" className={labelClass}>{kind === 'brn' ? 'BRN number' : 'NID number'}</label>
          <input id="identity-benefit-id" type="text" inputMode="numeric" autoComplete="off" value={id} onChange={(e) => setId(e.target.value)} placeholder={kind === 'brn' ? '17 digits' : '10, 13 or 17 digits'} className={inputClass} /></div>
        <div><label htmlFor="identity-benefit-dob" className={labelClass}>Date of birth (DD/MM/YYYY)</label>
          <input id="identity-benefit-dob" type="text" inputMode="numeric" autoComplete="off" value={dob} onChange={(e) => setDob(e.target.value)} placeholder="DD/MM/YYYY" className={inputClass} /></div>
      </div>
      <button type="button" onClick={() => void handleCheck()} disabled={running} className={primaryBtnClass}>
        <ShieldCheck className="h-3.5 w-3.5" />{running ? 'Checking…' : 'Check FC Bhata Benefit'}
      </button>
      {error && <ErrorBox error={error} />}
      {data && <ResultPanel ok={verdict === 'benefit'} title={title}
        rows={[['Programme', str(data.program)], ['Programme (English)', str(data.program_en)],
          ['Applied', data.applied === true ? 'Yes (application only)' : 'No']]} raw={data} />}
    </div>
  );
}

const METHODS: Array<{ id: Method; label: string }> = [
  { id: 'nid-epassport', label: 'NID (e-Passport)' },
  { id: 'nid-captcha', label: 'NID (captcha)' },
  { id: 'brn', label: 'BRN (captcha)' },
  { id: 'mobile', label: 'Number Belongs To' },
  { id: 'benefit', label: 'FC Bhata Benefit' },
];

// Memoized on lock/token props, so playground stream updates must not
// re-render it. Website use is Admin-login only; the panel uses its
// device token against the same endpoints.
export const IdentityCheckCard = memo(function IdentityCheckCard({
  adminToken,
  locked,
}: {
  adminToken?: string | null;
  locked: boolean;
}) {
  const [method, setMethod] = useState<Method>('nid-epassport');
  return (
    <section className="rounded-xl border border-slate-200 bg-white p-3.5 sm:p-4 dark:border-slate-800 dark:bg-[#0D1320]">
      <div className={`${locked ? 'mb-2.5' : 'mb-3'} flex flex-wrap items-start justify-between gap-3`}>
        <div className="flex items-start gap-2.5">
          <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-emerald-50 text-emerald-700 dark:bg-emerald-950/60 dark:text-emerald-400">
            <IdCard className="h-4 w-4" />
          </div>
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">Identity Check</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              NID, BRN, number belongs-to, or FC Bhata benefit.
            </p>
          </div>
        </div>
        {!locked && (
        <div className="scroll-fade-x flex max-w-full items-center gap-1 overflow-x-auto rounded-lg border border-slate-200/80 bg-slate-100 p-1 dark:border-slate-800 dark:bg-[#070B12]">
          {METHODS.map((item) => (
            <button
              key={item.id}
              type="button"
              aria-pressed={method === item.id}
              onClick={() => setMethod(item.id)}
              className={`min-h-[38px] shrink-0 whitespace-nowrap rounded-md px-3 py-1.5 text-xs font-semibold transition-colors sm:min-h-[44px] sm:text-[13px] ${
                method === item.id
                  ? 'bg-white text-slate-900 shadow-xs ring-1 ring-slate-200 dark:bg-[#1A2334] dark:text-white dark:ring-slate-700'
                  : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
        )}
      </div>
      {locked ? (
        <div className="flex items-start gap-2.5 rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-[13px] leading-relaxed text-slate-600 dark:border-slate-800 dark:bg-[#070B12] dark:text-slate-400">
          <Lock className="mt-0.5 h-4 w-4 shrink-0 text-emerald-700 dark:text-emerald-400" />
          <span>
            <strong className="font-semibold text-slate-900 dark:text-slate-100">Identity Check is locked.</strong> Log in with the Admin password to use it
            on the website. The API key or activation key alone does not unlock it; activated
            panel devices can still check from the panel.
          </span>
        </div>
      ) : (
        <>
          {method === 'nid-epassport' && <EpassportNidCheck adminToken={adminToken} />}
          {method === 'nid-captcha' && <CaptchaCheck kind="nid" adminToken={adminToken} />}
          {method === 'brn' && <CaptchaCheck kind="brn" adminToken={adminToken} />}
          {method === 'mobile' && <MobileBelongsCheck adminToken={adminToken} />}
          {method === 'benefit' && <BenefitCheck adminToken={adminToken} />}
        </>
      )}
    </section>
  );
});
