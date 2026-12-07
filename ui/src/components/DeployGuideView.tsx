import { useState } from 'react';
import { Check, Copy, Database, HardDrive, Rocket, Server, Terminal } from 'lucide-react';

interface DeployGuideViewProps {
  adminToken?: string | null;
}

const RAILWAY_ENV_TEMPLATE = `# Required: API/panel key for all protocols (cannot open Admin)
APP_PASSWORD=<redacted>

# Required: Admin login only, different from APP_PASSWORD
ADMIN_PASSWORD=your-admin-password

# Required for cookie + usage + e-Passport storage (MongoDB, cold-start loaded)
MONGODB_URI=mongodb+srv://<user>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority

# Optional: encrypts cookie + e-Passport config/token state at rest
EPASSPORT_STATE_SECRET=<long-random-string>

# Runtime data for the backend binary (file fallback store when MongoDB is absent)
GEMINIWEB_DATA_DIR=/data`;

const RAILWAY_CLI_COMMANDS = `# Install Railway CLI (if not installed)
npm i -g @railway/cli

# Authenticate & link project
railway login
railway init

# Deploy the Dockerfile (React UI build + Node gateway on dynamic $PORT)
railway up`;

export function DeployGuideView(_props: DeployGuideViewProps) {
  const [copied, setCopied] = useState<string | null>(null);

  async function copyBlock(key: string, text: string) {
    await navigator.clipboard.writeText(text);
    setCopied(key);
    setTimeout(() => setCopied(null), 1600);
  }

  const cardClass =
    'rounded-lg border border-slate-200 bg-slate-50/70 p-4 dark:border-slate-800 dark:bg-[#090D16]';
  const preClass =
    'overflow-x-auto rounded-lg border border-slate-200 bg-white p-3 font-mono text-xs leading-relaxed text-slate-800 dark:border-slate-800 dark:bg-[#111827] dark:text-slate-200';
  const copyBtnClass =
    'inline-flex min-h-[40px] items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-3 py-1.5 text-xs sm:min-h-[44px] sm:px-3.5 sm:text-[13px] font-semibold text-slate-700 transition-colors hover:bg-slate-100 dark:border-slate-700 dark:bg-[#090D16] dark:text-slate-200';

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111827]">
        <div className="flex flex-wrap items-center gap-2">
          <Rocket className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Railway Deployment (geminiweb)
          </h2>
          <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 font-mono text-xs font-semibold text-emerald-700 dark:text-emerald-300">
            Node Gateway + React Studio
          </span>
        </div>
        <p className="mt-1 text-xs leading-relaxed sm:text-[13px] text-slate-600 dark:text-slate-400">
          This repo deploys as one Railway service: the Dockerfile builds the React studio into{' '}
          <code className="font-mono">dist/</code>, then the Node gateway serves it alongside the
          API on the dynamic <code className="font-mono">$PORT</code>, with healthchecks at{' '}
          <code className="font-mono">/api/health</code>.
        </p>
        <div className="mt-5 grid grid-cols-1 gap-4 lg:grid-cols-3">
          <div className={cardClass}>
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-xs font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                1. Connect Repo
              </span>
              <Server className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" />
            </div>
            <p className="text-xs leading-relaxed sm:text-[13px] text-slate-600 dark:text-slate-300">
              In Railway: <strong>New Project → Deploy from GitHub repo</strong> and pick this
              repository. Railway detects <code className="font-mono">railway.json</code> and
              builds the <code className="font-mono">Dockerfile</code> automatically.
            </p>
            <ul className="mt-2.5 space-y-1.5 text-xs leading-relaxed sm:text-[13px] text-slate-600 dark:text-slate-300">
              <li>&bull; <strong>UI build:</strong> Vite compiles the React studio at image build time.</li>
              <li>&bull; <strong>Backend:</strong> gemini-web2api-go binary downloaded + SHA-256 verified in the build.</li>
              <li>&bull; <strong>Healthcheck:</strong> <code className="font-mono">/api/health</code> stays up while the backend starts.</li>
            </ul>
          </div>
          <div className={cardClass}>
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-xs font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                2. Volume &amp; MongoDB
              </span>
              <Database className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" />
            </div>
            <div className="space-y-2 text-xs leading-relaxed sm:text-[13px] text-slate-600 dark:text-slate-300">
              <p>
                <span className="inline-flex items-center gap-1 font-semibold text-slate-900 dark:text-slate-100">
                  <HardDrive className="h-3 w-3 text-emerald-600" /> Volume:
                </span>{' '}
                optional when MongoDB is configured — cookie, usage, and e-Passport state
                live in MongoDB. A volume at <code className="font-mono">/data</code> only
                holds backend runtime files and the file fallback.
              </p>
              <p>
                <strong className="text-slate-900 dark:text-slate-100">MongoDB:</strong> set{' '}
                <code className="font-mono">MONGODB_URI</code> (or Railway{' '}
                <code className="font-mono">MONGO_URL</code>) for cookie, usage, and
                e-Passport storage; everything else is configured from Admin.
              </p>
            </div>
          </div>
          <div className={cardClass}>
            <div className="mb-2 flex items-center justify-between">
              <span className="font-mono text-xs font-semibold uppercase tracking-wider text-emerald-700 dark:text-emerald-400">
                3. Variables &amp; CLI
              </span>
              <Terminal className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" />
            </div>
            <p className="text-xs leading-relaxed sm:text-[13px] text-slate-600 dark:text-slate-300">
              Paste the variables below into the Railway Variables tab (Raw Editor), then deploy.
              After login, save the Google cookie and e-Passport config from Admin.
            </p>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111827]">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold sm:text-[15px] text-slate-900 dark:text-slate-100">Railway Variables</h3>
          <button type="button" onClick={() => void copyBlock('env', RAILWAY_ENV_TEMPLATE)} className={copyBtnClass}>
            {copied === 'env' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copied === 'env' ? 'Copied!' : 'Copy'}</span>
          </button>
        </div>
        <pre className={preClass}>{RAILWAY_ENV_TEMPLATE}</pre>
      </div>

      <div className="rounded-xl border border-slate-200 bg-white p-5 dark:border-slate-800 dark:bg-[#111827]">
        <div className="mb-3 flex items-center justify-between">
          <h3 className="text-sm font-semibold sm:text-[15px] text-slate-900 dark:text-slate-100">Railway CLI</h3>
          <button type="button" onClick={() => void copyBlock('cli', RAILWAY_CLI_COMMANDS)} className={copyBtnClass}>
            {copied === 'cli' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
            <span>{copied === 'cli' ? 'Copied!' : 'Copy'}</span>
          </button>
        </div>
        <pre className={preClass}>{RAILWAY_CLI_COMMANDS}</pre>
      </div>
    </div>
  );
}
