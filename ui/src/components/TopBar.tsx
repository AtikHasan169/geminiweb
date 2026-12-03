import { RefreshCw } from 'lucide-react';
import type { StudioView } from '../types.ts';

interface TopBarProps {
  activeView: StudioView;
  onSelectView: (view: StudioView) => void;
  primaryActionLabel: string;
  onPrimaryAction: () => void;
  primaryActionDisabled: boolean;
  primaryActionLoading?: boolean;
}

const NAV_ITEMS: Array<{ id: StudioView; label: string }> = [
  { id: 'playground', label: 'Playground' },
  { id: 'models', label: 'Models' },
  { id: 'docs', label: 'API Docs' },
  { id: 'admin', label: 'Cookie Admin' },
  { id: 'deploy', label: 'Deploy' },
];

export function TopBar({
  activeView,
  onSelectView,
  primaryActionLabel,
  onPrimaryAction,
  primaryActionDisabled,
  primaryActionLoading = false,
}: TopBarProps) {
  return (
    <header className="border-b border-slate-200 bg-white shadow-[0_1px_0_rgb(15_23_42/0.02)] dark:border-slate-800 dark:bg-[#0D1320]">
      <div className="mx-auto flex max-w-[1400px] items-center justify-between gap-4 px-4 py-3 md:gap-8 md:px-6 md:py-3.5">
        <button
          type="button"
          onClick={() => onSelectView('playground')}
          className="shrink-0 whitespace-nowrap rounded text-left text-base font-bold tracking-tight text-slate-900 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500 dark:text-slate-100"
        >
          Gemini Gateway
        </button>

        <nav
          aria-label="Primary navigation"
          className="hidden items-center gap-6 overflow-x-auto text-sm font-medium text-slate-600 md:flex dark:text-slate-400"
        >
          {NAV_ITEMS.map((item) => {
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectView(item.id)}
                className={`shrink-0 cursor-pointer rounded-md px-1 py-2 whitespace-nowrap transition-colors hover:text-slate-900 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none dark:hover:text-slate-100 ${
                  active
                    ? 'font-semibold text-slate-950 underline decoration-emerald-500 decoration-2 underline-offset-8 dark:text-white'
                    : ''
                }`}
              >
                {item.label}
              </button>
            );
          })}
        </nav>

        <div className="flex shrink-0 items-center">
          <button
            type="button"
            onClick={onPrimaryAction}
            disabled={primaryActionDisabled}
            className="inline-flex min-h-[40px] shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-lg bg-emerald-700 px-3.5 py-2 text-xs font-semibold text-white shadow-sm transition-colors hover:bg-emerald-800 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-wait disabled:opacity-70 md:px-4 dark:bg-emerald-600 dark:hover:bg-emerald-500"
          >
            {primaryActionLoading && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
            {primaryActionLabel}
          </button>
        </div>
      </div>
    </header>
  );
}
