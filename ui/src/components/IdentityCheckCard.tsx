import { memo, useEffect, useRef, useState } from 'react';
import { AlertCircle, CheckCircle2, IdCard, Lock, RefreshCw, ShieldCheck } from 'lucide-react';

type Method =
  | 'nid-epassport'
  | 'brn-epassport'
  | 'nid-captcha'
  | 'brn-search'
  | 'brn-everify'
  | 'brn-captcha'
  | 'mobile'
  | 'benefit';

interface ApiError {
  message: string;
  code?: string;
  stage?: string;
  status?: number;
  // Wrong visible captcha: server hands back a fresh session+image.
  session_id?: string;
  captcha_image?: string;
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
      stage: typeof data.stage === 'string' ? data.stage : undefined,
      status: res.status,
      session_id: typeof data.session_id === 'string' ? data.session_id : undefined,
      captcha_image: typeof data.captcha_image === 'string' ? data.captcha_image : undefined,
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
        {error.stage && <> (stage: {error.stage})</>}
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

function EpassportCheck({
  adminToken,
  kind = 'nid',
}: {
  adminToken?: string | null;
  kind?: 'nid' | 'brn';
}) {
  const isBrn = kind === 'brn';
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
    if (isBrn ? !/^\d{17}$/.test(cleanNid) : !/^(?:\d{10}|\d{12}|\d{13}|\d{17})$/.test(cleanNid)) {
      setError({
        message: isBrn
          ? 'BRN number must be 17 digits.'
          : 'NID number must be 10, 12, 13 or 17 digits.',
      });
      return;
    }
    const parsedDob = parseDob(dob);
    if (!parsedDob) {
      setError({ message: 'Date of birth must be DD/MM/YYYY.' });
      return;
    }
    if (isBrn && cleanNid.slice(0, 4) !== String(parsedDob.year)) {
      setError({ message: 'BRN must start with the date-of-birth year.' });
      return;
    }
    setRunning(true);
    try {
      setData(
        await postJson(
          isBrn ? '/api/brn/epassport' : '/api/nid/epassport',
          isBrn ? { brn: cleanNid, dob: dob.trim() } : { nid: cleanNid, dob: dob.trim() },
          adminToken,
        ),
      );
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
          <label htmlFor={`identity-${kind}-epassport-number`} className={labelClass}>
            {isBrn ? 'BRN number' : 'NID number'}
          </label>
          <input
            id={`identity-${kind}-epassport-number`}
            type="text"
            inputMode="numeric"
            autoComplete="off"
            value={nid}
            onChange={(e) => setNid(e.target.value)}
            placeholder={isBrn ? '17 digits' : '10, 12, 13 or 17 digits'}
            className={inputClass}
          />
        </div>
        <div>
          <label htmlFor={`identity-${kind}-epassport-dob`} className={labelClass}>
            Date of birth (DD/MM/YYYY)
          </label>
          <input
            id={`identity-${kind}-epassport-dob`}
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
        {running ? 'Checking…' : isBrn ? 'Check BRN (e-Passport)' : 'Check NID (e-Passport)'}
      </button>
      {error && <ErrorBox error={error} />}
      {data && (
        <ResultPanel
          ok={data.ok === true}
          title={`Status: ${str(result.status) || '—'}`}
          rows={[
            ...(isBrn ? [['Check type', str(result.checkType)] as [string, string]] : []),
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
    if (isNid ? !/^(?:\d{10}|\d{12}|\d{13}|\d{17})$/.test(cleanNumber) : !/^\d{17}$/.test(cleanNumber)) {
      setError({ message: isNid ? 'NID number must be 10, 12, 13 or 17 digits.' : 'BRN number must be 17 digits.' });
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
            placeholder={isNid ? '10, 12, 13 or 17 digits' : '17 digits'}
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



// Shared rows for the two BDRIS BRN methods (Search direct JSON and
// eVerify PDF OCR). Both return {record, result:{status,data}}; the
// record keys differ slightly per method, blank rows are hidden.
function brnRecordRows(data: Record<string, unknown>): Array<[string, string]> {
  const record = (data.record && typeof data.record === 'object'
    ? data.record : {}) as Record<string, unknown>;
  return [
    ['Method', str(data.method)],
    ['Source', str(data.source)],
    ['Name (Bangla)', str(record.nameBn)],
    ['Name (English)', str(record.nameEn)],
    ['Father (Bangla)', str(record.fatherNameBn)],
    ['Father (English)', str(record.fatherNameEn)],
    ['Mother (Bangla)', str(record.motherNameBn)],
    ['Mother (English)', str(record.motherNameEn)],
    ['Gender', str(record.gender)],
    ['Date of birth', str(record.dateOfBirth)],
    ['BRN', str(record.birthRegistrationNumber)],
    ['Registration date', str(record.registrationDate)],
    ['Issuance date', str(record.issuanceDate)],
    ['Registration office', str(record.registrationOffice)],
    ['Registration office (Bangla)', str(record.registrationOfficeBn)],
    ['Office address', str(record.officeAddressEn)],
    ['Office address (Bangla)', str(record.officeAddressBn)],
    ['Phone', str(record.phone)],
    ['Email', str(record.email)],
    ['OCR', str(data.ocr)],
    ['Attempts', data.attempts == null ? '' : str(data.attempts)],
  ];
}

function brnResultTitle(data: Record<string, unknown>): string {
  const result = (data.result ?? {}) as Record<string, unknown>;
  const status = str(result.status) || (data.verified === true ? 'SUCCESS' : 'FAILED');
  return `Status: ${status}${str(result.error) ? ` — ${str(result.error)}` : ''}`;
}

// BRN Search: bdris.gov.bd search-by-ubrn-and-dob. BRN + DOB only,
// no English name, no mobile. The captcha is VISIBLE from the start
// and OCR-prefilled at the same time (editable by hand, never only
// after an OCR failure): start shows the image immediately, guess
// fills the answer when ready unless the user already typed, submit
// posts the held session. Wrong captcha swaps in a fresh image.
function BrnSearchCheck({ adminToken }: { adminToken?: string | null }) {
  const [brn, setBrn] = useState('');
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
  const startedOnceRef = useRef(false);

  function guessCaptcha(sid: string) {
    setGuessing(true);
    postJson('/api/brn/search/guess', { session_id: sid }, adminToken)
      .then((guess) => {
        const value = str(guess.captcha_guess);
        if (value && captchaRef.current === '') setCaptcha(value);
      })
      .catch(() => {
        // OCR prefill is best-effort; the captcha stays typeable.
      })
      .finally(() => setGuessing(false));
  }

  async function handleStart() {
    if (starting) return;
    setError(null);
    setStarting(true);
    try {
      const started = await postJson('/api/brn/search/start', {}, adminToken);
      const sid = str(started.session_id);
      setSessionId(sid);
      setCaptchaImage(str(started.captcha_image));
      setCaptcha('');
      captchaRef.current = '';
      if (sid) guessCaptcha(sid);
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setStarting(false);
    }
  }

  // Captcha visible as soon as the tab opens, OCR reading beside it.
  useEffect(() => {
    if (startedOnceRef.current) return;
    startedOnceRef.current = true;
    void handleStart();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleCheck() {
    if (running) return;
    setError(null);
    setData(null);
    const cleanBrn = cleanIdentityNumber(brn);
    if (!/^\d{17}$/.test(cleanBrn)) {
      setError({ message: 'BRN number must be 17 digits.' });
      return;
    }
    if (!parseDob(dob)) {
      setError({ message: 'Date of birth must be DD/MM/YYYY.' });
      return;
    }
    if (!sessionId) {
      setError({ message: 'Load a captcha first (New captcha).' });
      return;
    }
    if (!captcha.trim()) {
      setError({ message: 'Enter the captcha answer.' });
      return;
    }
    setRunning(true);
    try {
      setData(await postJson('/api/brn/search/submit', {
        session_id: sessionId,
        brn: cleanBrn,
        dob: dobIso(dob),
        captcha: captcha.trim(),
      }, adminToken));
    } catch (err) {
      const apiErr = err as ApiError;
      setError(apiErr);
      if (apiErr.code === 'captcha_wrong' && apiErr.session_id) {
        // Fresh visible captcha from the same session; OCR prefills it.
        setSessionId(apiErr.session_id);
        setCaptchaImage(apiErr.captcha_image || '');
        setCaptcha('');
        captchaRef.current = '';
        guessCaptcha(apiErr.session_id);
      }
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-3">
      <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
        Best method: BRN + date of birth only, direct JSON record — no name
        or mobile needed. The captcha is shown below and AI-prefilled at the
        same time; correct it by hand if the reading looks wrong.
      </p>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="identity-brn-search-number" className={labelClass}>BRN number</label>
          <input id="identity-brn-search-number" type="text" inputMode="numeric" autoComplete="off"
            value={brn} onChange={(e) => setBrn(e.target.value)} placeholder="17 digits" className={inputClass} />
        </div>
        <div>
          <label htmlFor="identity-brn-search-dob" className={labelClass}>Date of birth (DD/MM/YYYY)</label>
          <input id="identity-brn-search-dob" type="text" inputMode="numeric" autoComplete="off"
            value={dob} onChange={(e) => setDob(e.target.value)} placeholder="DD/MM/YYYY" className={inputClass} />
        </div>
      </div>
      {captchaImage ? (
        <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div>
            <span className={labelClass}>Captcha{guessing ? ' (AI reading…)' : ''}</span>
            <img
              src={captchaImage}
              alt="BRN search captcha"
              className="h-14 rounded-lg border border-slate-200 bg-white object-contain px-2 dark:border-slate-700"
            />
          </div>
          <div className="flex-1">
            <label htmlFor="identity-brn-search-captcha" className={labelClass}>
              Captcha answer (AI prefilled — edit if wrong)
            </label>
            <input
              id="identity-brn-search-captcha"
              type="text"
              autoComplete="off"
              value={captcha}
              onChange={(e) => setCaptcha(e.target.value)}
              placeholder={guessing ? 'AI reading incoming…' : 'Type the captcha'}
              className={inputClass}
            />
          </div>
        </div>
      ) : (
        <p aria-live="polite" className="text-xs font-medium text-slate-600 dark:text-slate-400">
          {starting ? 'Loading captcha…' : 'No captcha loaded yet.'}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <button type="button" onClick={() => void handleStart()} disabled={starting} className={ghostBtnClass}>
          <RefreshCw className={`h-3.5 w-3.5 ${starting ? 'animate-spin' : ''}`} />
          {captchaImage ? 'New captcha' : 'Load captcha'}
        </button>
        <button
          type="button"
          onClick={() => void handleCheck()}
          disabled={running || !sessionId}
          className={primaryBtnClass}
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          {running ? 'Searching BDRIS…' : 'Check BRN (Search)'}
        </button>
      </div>
      {error && <ErrorBox error={error} />}
      {data && (
        <ResultPanel ok={data.verified === true} title={brnResultTitle(data)}
          rows={brnRecordRows(data)} raw={data} />
      )}
    </div>
  );
}

// BRN eVerify: everify.bdris.gov.bd verification. Needs BRN + DOB +
// English name + mobile; the server solves the ALTCHA proof of work,
// receives the PDF report and OCRs it into the same record shape.
function BrnEverifyCheck({ adminToken }: { adminToken?: string | null }) {
  const [recordType, setRecordType] = useState<'BIRTH' | 'DEATH'>('BIRTH');
  const [brn, setBrn] = useState('');
  const [dob, setDob] = useState('');
  const [nameEn, setNameEn] = useState('');
  const [mobile, setMobile] = useState('');
  const [includePdf, setIncludePdf] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);
  const [data, setData] = useState<Record<string, unknown> | null>(null);

  async function handleCheck() {
    if (running) return;
    setError(null);
    setData(null);
    const cleanBrn = cleanIdentityNumber(brn);
    if (!/^\d{17}$/.test(cleanBrn)) {
      setError({ message: 'BRN number must be 17 digits.' });
      return;
    }
    if (!parseDob(dob)) {
      setError({ message: 'Date of birth must be DD/MM/YYYY.' });
      return;
    }
    if (!/^[A-Za-z][A-Za-z .'-]*$/.test(nameEn.trim())) {
      setError({ message: 'English name is required (letters only, as in the BRN).' });
      return;
    }
    const cleanMobile = cleanIdentityNumber(mobile);
    if (!/^01[3-9]\d{8}$/.test(cleanMobile)) {
      setError({ message: 'Mobile number must be 11 digits starting 01.' });
      return;
    }
    setRunning(true);
    try {
      setData(await postJson('/api/brn/verify', {
        method: 'everify',
        recordType,
        brn: cleanBrn,
        dob: dobIso(dob),
        name_en: nameEn.trim(),
        mobile: cleanMobile,
        include_pdf: includePdf,
      }, adminToken));
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setRunning(false);
    }
  }

  const pdfBase64 = str(data?.pdf_base64);
  const raw = pdfBase64 && data
    ? { ...data, pdf_base64: '<base64 PDF shown as download above>' }
    : data;
  return (
    <div className="space-y-3">
      <p className="text-xs leading-relaxed text-slate-600 dark:text-slate-400">
        eVerify method: BRN + date of birth + English name + mobile. The
        server solves the ALTCHA captcha, gets the PDF report and OCRs it.
      </p>
      <div className="flex items-center gap-1 rounded-lg border border-slate-200/80 bg-slate-100 p-1 dark:border-slate-800 dark:bg-[#070B12] w-fit">
        {(['BIRTH', 'DEATH'] as const).map((t) => (
          <button key={t} type="button" aria-pressed={recordType === t} onClick={() => setRecordType(t)}
            className={`min-h-[38px] rounded-md px-3 py-1.5 text-xs font-semibold ${recordType === t ? 'bg-white text-slate-900 shadow-xs ring-1 ring-slate-200 dark:bg-[#1A2334] dark:text-white dark:ring-slate-700' : 'text-slate-600 dark:text-slate-400'}`}>
            {t === 'BIRTH' ? 'Birth' : 'Death'}
          </button>
        ))}
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div>
          <label htmlFor="identity-brn-everify-number" className={labelClass}>BRN number</label>
          <input id="identity-brn-everify-number" type="text" inputMode="numeric" autoComplete="off"
            value={brn} onChange={(e) => setBrn(e.target.value)} placeholder="17 digits" className={inputClass} />
        </div>
        <div>
          <label htmlFor="identity-brn-everify-dob" className={labelClass}>Date of birth (DD/MM/YYYY)</label>
          <input id="identity-brn-everify-dob" type="text" inputMode="numeric" autoComplete="off"
            value={dob} onChange={(e) => setDob(e.target.value)} placeholder="DD/MM/YYYY" className={inputClass} />
        </div>
        <div>
          <label htmlFor="identity-brn-everify-name" className={labelClass}>Name (English, as in BRN)</label>
          <input id="identity-brn-everify-name" type="text" autoComplete="off"
            value={nameEn} onChange={(e) => setNameEn(e.target.value)} placeholder="MD SAMPLE NAME"
            className={`${inputClass} font-sans`} />
        </div>
        <div>
          <label htmlFor="identity-brn-everify-mobile" className={labelClass}>Mobile number</label>
          <input id="identity-brn-everify-mobile" type="text" inputMode="numeric" autoComplete="off"
            value={mobile} onChange={(e) => setMobile(e.target.value)} placeholder="01XXXXXXXXX" className={inputClass} />
        </div>
      </div>
      <label className="flex min-h-[44px] cursor-pointer items-center gap-2 text-xs font-medium text-slate-700 dark:text-slate-300">
        <input type="checkbox" checked={includePdf} onChange={(e) => setIncludePdf(e.target.checked)}
          className="h-4 w-4 accent-emerald-700" />
        Include PDF report (download after check)
      </label>
      <button type="button" onClick={() => void handleCheck()} disabled={running} className={primaryBtnClass}>
        <ShieldCheck className="h-3.5 w-3.5" />
        {running ? 'Verifying on eVerify…' : 'Check BRN (eVerify)'}
      </button>
      {running && (
        <p aria-live="polite" className="text-xs font-medium text-slate-600 dark:text-slate-400">
          Solving ALTCHA, verifying, OCR reading the PDF report…
        </p>
      )}
      {error && <ErrorBox error={error} />}
      {data && (
        <div className="space-y-3">
          {pdfBase64 && (
            <a className={primaryBtnClass} href={`data:application/pdf;base64,${pdfBase64}`}
              download="bdris-verification.pdf">Download PDF report</a>
          )}
          <ResultPanel ok={data.verified === true} title={brnResultTitle(data)}
            rows={brnRecordRows(data)} raw={raw} />
        </div>
      )}
    </div>
  );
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
    if (!/^(?:\d{10}|\d{12}|\d{13}|\d{17})$/.test(cleanNid)) { setError({ message: 'NID number must be 10, 12, 13 or 17 digits.' }); return; }
    if (!parseDob(dob)) { setError({ message: 'Date of birth must be DD/MM/YYYY.' }); return; }
    const cleanMobile = mobile.replace(/[\s-]/g, '');
    if (!/^01[3-9]\d{8}$/.test(cleanMobile)) { setError({ message: 'Mobile number must be 11 digits starting 01.' }); return; }
    const body = { nid: cleanNid, dob: dobIso(dob), mobile: cleanMobile };
    setRunning(true);
    try {
      setStage('Checking Income Tax…');
      setData(await postJson('/api/nid/mobile', body, adminToken));
    } catch (err) { setError(err as ApiError); } finally { setRunning(false); setStage(''); }
  }
  const ok = data?.success === true;
  const title = ok ? 'Number belongs to' : 'Not matched / could not verify';
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
        <div><label htmlFor="identity-mobile-nid" className={labelClass}>NID number</label>
          <input id="identity-mobile-nid" type="text" inputMode="numeric" autoComplete="off" value={nid} onChange={(e) => setNid(e.target.value)} placeholder="10, 12, 13 or 17 digits" className={inputClass} /></div>
        <div><label htmlFor="identity-mobile-dob" className={labelClass}>Date of birth (DD/MM/YYYY)</label>
          <input id="identity-mobile-dob" type="text" inputMode="numeric" autoComplete="off" value={dob} onChange={(e) => setDob(e.target.value)} placeholder="DD/MM/YYYY" className={inputClass} /></div>
        <div><label htmlFor="identity-mobile-number" className={labelClass}>Mobile number</label>
          <input id="identity-mobile-number" type="text" inputMode="numeric" autoComplete="off" value={mobile} onChange={(e) => setMobile(e.target.value)} placeholder="01XXXXXXXXX" className={inputClass} /></div>
      </div>
      <button type="button" onClick={() => void handleCheck()} disabled={running} className={primaryBtnClass}>
        <ShieldCheck className="h-3.5 w-3.5" />{running ? 'Checking…' : 'Check Number Belongs To'}
      </button>
      {stage && <p aria-live="polite" className="text-xs font-medium text-slate-600 dark:text-slate-400">{stage}</p>}
      {error && <ErrorBox error={error} />}
      {data && (() => {
        const profile = (data.profile && typeof data.profile === 'object'
          ? data.profile : {}) as Record<string, unknown>;
        const addr = (value: unknown) => {
          if (!value || typeof value !== 'object') return '';
          const a = value as Record<string, unknown>;
          return [a.homeOrHoldingNo, a.additionalVillageOrRoad, a.additionalMouzaOrMoholla,
            a.unionOrWard, a.wardForUnionPorishod ? `Ward ${str(a.wardForUnionPorishod)}` : '',
            a.upozila, a.postOffice, a.postalCode, a.district, a.division]
            .map(str).filter((v) => v && v !== '-').join(', ');
        };
        const photo = str(profile.photo);
        const raw = photo
          ? { ...data, profile: { ...profile, photo: '<base64 photo shown above>' } }
          : data;
        return (
          <div className="space-y-3">
            {photo && (
              <img
                src={`data:image/jpeg;base64,${photo}`}
                alt={str(profile.nameEn) || str(data.name) || 'Income Tax photo'}
                width={128}
                height={160}
                className="h-40 w-32 shrink-0 rounded-lg border border-slate-200 object-cover dark:border-slate-700"
              />
            )}
            {photo && <a className={primaryBtnClass} href={`data:image/jpeg;base64,${photo}`} download="incometax-photo.jpg">Download photo</a>}
            <ResultPanel ok={ok} title={title}
              rows={[
                ['Source', data.cached === true ? 'Database (saved, no OTP)' : 'Income Tax'],
                ['Name', str(profile.name) || str(data.name)],
                ['Name (English)', str(profile.nameEn)],
                ['Father', str(profile.father)],
                ['Mother', str(profile.mother)],
                ['Spouse', str(profile.spouse)],
                ['Gender', str(profile.gender)],
                ['Blood group', str(profile.bloodGroup)],
                ['Date of birth', str(profile.dateOfBirth)],
                ['National ID', str(profile.nationalId)],
                ['PIN', str(profile.pin)],
                ['Permanent address', addr(profile.permanentAddress)],
                ['Present address', addr(profile.presentAddress)],
                ['Request ID', str(profile.requestId)],
                ['Attachment', [str(profile.attachmentName), str(profile.attachExt),
                  profile.attachmentType != null ? `type ${str(profile.attachmentType)}` : '']
                  .filter(Boolean).join(' · ')],
                ['Imported', profile.isImported === true ? 'Yes' : ''],
                ['OTP verified', profile.isOtpVerified === true ? 'Yes' : 'No'],
                ['Result', ok ? 'Belongs to this NID' : str(data.error)],
                ['OTP sent', data.otp_sent === true ? 'Yes — OTP sent to this number' : ''],
              ]} raw={raw} />
          </div>
        );
      })()}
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
    if (kind === 'brn' ? !/^\d{17}$/.test(cleanId) : !/^(?:\d{10}|\d{12}|\d{13}|\d{17})$/.test(cleanId)) {
      setError({ message: kind === 'brn' ? 'BRN number must be 17 digits.' : 'NID number must be 10, 12, 13 or 17 digits.' }); return;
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
          <input id="identity-benefit-id" type="text" inputMode="numeric" autoComplete="off" value={id} onChange={(e) => setId(e.target.value)} placeholder={kind === 'brn' ? '17 digits' : '10, 12, 13 or 17 digits'} className={inputClass} /></div>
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
  { id: 'brn-epassport', label: 'BRN (e-Passport)' },
  { id: 'nid-captcha', label: 'NID (captcha)' },
  { id: 'brn-search', label: 'BRN (Search)' },
  { id: 'brn-everify', label: 'BRN (eVerify)' },
  { id: 'brn-captcha', label: 'BRN (captcha)' },
  { id: 'mobile', label: 'Number Belongs To' },
  { id: 'benefit', label: 'FC Bhata Benefit' },
];

// Memoized on lock/token props, so playground stream updates must not
// re-render it. Website use is Admin-login only; the panel uses its
// device token against the same endpoints.
export const IdentityCheckCard = memo(function IdentityCheckCard({
  adminToken,
  locked,
  initialMethod = 'nid-epassport',
}: {
  adminToken?: string | null;
  locked: boolean;
  initialMethod?: Method;
}) {
  const [method, setMethod] = useState<Method>(initialMethod);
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
              NID, BRN (e-Passport / Search / eVerify / captcha), number belongs-to, or FC Bhata benefit.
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
          {method === 'nid-epassport' && <EpassportCheck adminToken={adminToken} />}
          {method === 'brn-epassport' && <EpassportCheck adminToken={adminToken} kind="brn" />}
          {method === 'nid-captcha' && <CaptchaCheck kind="nid" adminToken={adminToken} />}
          {method === 'brn-search' && <BrnSearchCheck adminToken={adminToken} />}
          {method === 'brn-everify' && <BrnEverifyCheck adminToken={adminToken} />}
          {method === 'brn-captcha' && <CaptchaCheck kind="brn" adminToken={adminToken} />}
          {method === 'mobile' && <MobileBelongsCheck adminToken={adminToken} />}
          {method === 'benefit' && <BenefitCheck adminToken={adminToken} />}
        </>
      )}
    </section>
  );
});
