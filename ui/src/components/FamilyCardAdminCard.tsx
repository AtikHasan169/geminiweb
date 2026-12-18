import { useCallback, useEffect, useMemo, useState } from 'react';
import { Download, FileJson, RefreshCw, ShieldCheck, UserRound } from 'lucide-react';

interface SavedFamilyMeta {
  id: string;
  status?: string;
  draft_id?: string;
  family_id?: string;
  head_name_bn?: string;
  head_name_en?: string;
  source?: string | null;
  panel_version?: string | null;
  updated_at?: string;
  created_at?: string;
  photo_count?: number;
}

interface SavedPhoto {
  name?: string;
  slot?: string;
  base64?: string;
  dataUrl?: string;
}

interface SavedFamilyProfile extends SavedFamilyMeta {
  head_nid?: string;
  head_dob?: string;
  family?: Record<string, unknown>;
  photos?: Record<string, SavedPhoto[]>;
  result?: Record<string, unknown> | null;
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
function photoSrc(photo: SavedPhoto): string {
  if (photo.dataUrl) return photo.dataUrl;
  if (photo.base64) return `data:image/jpeg;base64,${photo.base64}`;
  return '';
}

// Admin-only saved Family Card families (MongoDB checker registry).
// List shows name/Draft/status labels; Profile and JSON load
// the full encrypted record only after an explicit Admin click.
// JSON is the direct panel-import shape (family + images).
export function FamilyCardAdminCard({ adminToken, onUnauthorized }: Props) {
  const [families, setFamilies] = useState<SavedFamilyMeta[]>([]);
  const [profile, setProfile] = useState<SavedFamilyProfile | null>(null);
  const [query, setQuery] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const headers = useCallback((): Record<string, string> => (
    adminToken ? { Authorization: `Bearer ${adminToken}` } : {}
  ), [adminToken]);

  const load = useCallback(async () => {
    setBusy('list'); setError('');
    try {
      const res = await fetch('/api/admin/family-card?limit=100', {
        headers: headers(), cache: 'no-store',
      });
      if (res.status === 401) { onUnauthorized?.(); return; }
      const data = await res.json().catch(() => ({})) as {
        families?: SavedFamilyMeta[]; error?: string; detail?: string;
      };
      if (!res.ok) throw new Error(data.error || data.detail || 'Saved families could not load.');
      setFamilies(data.families || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Saved families could not load.');
    } finally { setBusy(''); }
  }, [headers, onUnauthorized]);

  useEffect(() => { void load(); }, [load]);

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return families;
    return families.filter((f) => [
      f.head_name_bn, f.head_name_en, f.draft_id, f.family_id, f.status, f.source,
    ].some((v) => text(v).toLowerCase().includes(q)));
  }, [families, query]);

  async function viewProfile(id: string) {
    setBusy(`profile:${id}`); setError('');
    try {
      const res = await fetch(`/api/admin/family-card/${id}`, {
        headers: headers(), cache: 'no-store',
      });
      if (res.status === 401) { onUnauthorized?.(); return; }
      const data = await res.json().catch(() => ({})) as {
        profile?: SavedFamilyProfile; error?: string; detail?: string;
      };
      if (!res.ok || !data.profile) {
        throw new Error(data.error || data.detail || 'Profile could not load.');
      }
      setProfile(data.profile);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Profile could not load.');
    } finally { setBusy(''); }
  }

  async function downloadJson(id: string) {
    setBusy(`json:${id}`); setError('');
    try {
      const res = await fetch(`/api/admin/family-card/${id}/json`, {
        headers: headers(), cache: 'no-store',
      });
      if (res.status === 401) { onUnauthorized?.(); return; }
      if (!res.ok) {
        const data = await res.json().catch(() => ({})) as { error?: string; detail?: string };
        throw new Error(data.error || data.detail || 'JSON download failed.');
      }
      const blob = await res.blob();
      const disposition = res.headers.get('Content-Disposition') || '';
      const match = disposition.match(/filename="([^"]+)"/);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = match?.[1] || 'family-card-saved.json';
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
        placeholder="Search name, Draft ID, Family ID or status…"
        className="min-h-[44px] w-full rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-sm text-slate-900 outline-none focus:border-emerald-500 focus:ring-2 focus:ring-emerald-500/20 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-100"
      />
      {error && (
        <div role="alert" className="mt-3 rounded-xl border border-red-200 bg-red-50 px-3.5 py-3 text-xs text-red-700 dark:border-red-900/70 dark:bg-red-950/60 dark:text-red-300">
          {error}
        </div>
      )}

      <div className="mt-4 space-y-2">
        {visible.length === 0 && (
          <p className="rounded-xl bg-slate-50 px-3.5 py-3 text-xs text-slate-500 dark:bg-slate-900 dark:text-slate-400">
            {busy === 'list' ? 'Loading saved families…' : 'No saved family found.'}
          </p>
        )}
        {visible.map((family) => (
          <div key={family.id} className="flex flex-wrap items-center gap-3 rounded-xl border border-slate-200 px-3.5 py-3 dark:border-slate-800">
            <div className="min-w-0 flex-1">
              <p className="truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                {family.head_name_en || family.head_name_bn || 'Saved family'}
              </p>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {family.head_name_bn && family.head_name_en ? `${family.head_name_bn} · ` : ''}
                {family.status || 'saved'}
                {family.draft_id ? ` · Draft ${family.draft_id}` : ''}
                {family.family_id ? ` · Family ${family.family_id}` : ''}
                {` · ${family.photo_count || 0} photos`}
                {family.updated_at ? ` · ${new Date(family.updated_at).toLocaleString()}` : ''}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button type="button" className={primaryBtn} disabled={!!busy} onClick={() => void viewProfile(family.id)}>
                <UserRound className="h-3.5 w-3.5" /> Profile
              </button>
              <button type="button" className={btn} disabled={!!busy} onClick={() => void downloadJson(family.id)}>
                <FileJson className="h-3.5 w-3.5" /> Download JSON
              </button>
            </div>
          </div>
        ))}
      </div>

      {profile && (
        <div className="mt-5 rounded-2xl border border-emerald-200 bg-emerald-50/50 p-4 dark:border-emerald-900/70 dark:bg-emerald-950/30">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h3 className="text-base font-bold text-slate-900 dark:text-slate-100">
                {text(head.name_en) || profile.head_name_en || profile.head_name_bn || 'Saved family profile'}
              </h3>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-300">
                {text(head.name_bn) || profile.head_name_bn}
                {profile.head_nid ? ` · NID ${profile.head_nid}` : ''}
                {profile.head_dob ? ` · DOB ${profile.head_dob}` : ''}
                {profile.draft_id ? ` · Draft ${profile.draft_id}` : ''}
                {profile.family_id ? ` · Family ${profile.family_id}` : ''}
                {` · ${profile.status || 'saved'} · ${members.length} members`}
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <button type="button" className={btn} disabled={!!busy} onClick={() => void downloadJson(profile.id)}>
                <Download className="h-3.5 w-3.5" /> Download JSON
              </button>
            </div>
          </div>

          {(applicantPhoto || signaturePhoto) && (
            <div className="mt-4 grid grid-cols-2 gap-3 sm:max-w-md">
              {[
                ['Applicant photo', applicantPhoto],
                ['Signature', signaturePhoto],
              ].map(([label, photo]) => (
                <figure key={label as string} className="rounded-xl border border-slate-200 bg-white p-2 dark:border-slate-700 dark:bg-slate-900">
                  {photo && photoSrc(photo as SavedPhoto) ? (
                    <img
                      src={photoSrc(photo as SavedPhoto)}
                      alt={label as string}
                      className="h-36 w-full rounded-lg object-contain"
                    />
                  ) : (
                    <div className="flex h-36 items-center justify-center rounded-lg bg-slate-50 text-xs text-slate-500 dark:bg-slate-800">
                      Not saved
                    </div>
                  )}
                  <figcaption className="pt-2 text-center text-xs font-semibold text-slate-700 dark:text-slate-200">
                    {label as string}
                  </figcaption>
                </figure>
              ))}
            </div>
          )}

          {photoGroups.length > 0 && (
            <div className="mt-4 space-y-3">
              {photoGroups.map(([category, list]) => (
                <div key={category}>
                  <p className="mb-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">{category} photos</p>
                  <div className="flex flex-wrap gap-2">
                    {list.map((photo, index) => {
                      const src = photoSrc(photo);
                      return src ? (
                        <img
                          key={`${category}-${index}`}
                          src={src}
                          alt={photo.slot || photo.name || `${category} photo ${index + 1}`}
                          className="h-24 w-24 rounded-xl border border-slate-200 object-cover dark:border-slate-700"
                        />
                      ) : null;
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}

          <details className="mt-4">
            <summary className="cursor-pointer text-xs font-semibold text-emerald-800 dark:text-emerald-300">
              Full JSON
            </summary>
            <pre className="mt-2 max-h-96 overflow-auto rounded-xl bg-slate-950 p-3 text-[11px] leading-relaxed text-slate-100">
              {JSON.stringify(profile.family || {}, null, 2)}
            </pre>
          </details>
        </div>
      )}
    </section>
  );
}
