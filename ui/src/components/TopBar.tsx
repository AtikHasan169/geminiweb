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
    <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/92 backdrop-blur-md dark:border-slate-800 dark:bg-[#0D1320]/92">
      <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-3 px-4 py-2.5 sm:gap-4 md:gap-8 md:px-6 md:py-3">
        <button
          type="button"
          onClick={() => onSelectView('playground')}
          className="flex min-h-[44px] shrink-0 items-center gap-2.5 whitespace-nowrap rounded-xl text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-500"
        >
          <span aria-hidden="true" className="flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-700 text-sm font-bold text-white dark:bg-emerald-700">G</span>
          <span className="leading-tight">
            <span className="block text-base font-bold tracking-tight text-slate-900 dark:text-slate-100">Gemini Gateway</span>
            <span className="hidden text-xs font-medium text-slate-500 lg:block dark:text-slate-400">Playground · Models · Admin</span>
          </span>
        </button>

        <nav
          aria-label="Primary navigation"
          className="hidden min-w-0 items-center gap-1 overflow-x-auto rounded-full border border-slate-200 bg-slate-100/80 p-1 text-sm font-medium text-slate-600 lg:flex dark:border-slate-800 dark:bg-[#090D16] dark:text-slate-400"
        >
          {NAV_ITEMS.map((item) => {
            const active = activeView === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectView(item.id)}
                aria-current={active ? 'page' : undefined}
                className={`inline-flex min-h-[44px] shrink-0 cursor-pointer items-center rounded-full px-2.5 py-2 whitespace-nowrap lg:px-3.5 transition-colors hover:text-slate-900 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none dark:hover:text-slate-100 ${
                  active
                    ? 'bg-white font-semibold text-slate-950 shadow-sm ring-1 ring-slate-200 dark:bg-[#1E293B] dark:text-white dark:ring-slate-700'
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
            className="inline-flex min-h-[44px] shrink-0 items-center justify-center gap-1.5 whitespace-nowrap rounded-xl border border-slate-300 bg-white px-4 py-2 text-sm font-semibold text-slate-800 transition-colors hover:border-emerald-600 hover:text-emerald-700 focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none disabled:cursor-wait disabled:opacity-60 dark:border-slate-700 dark:bg-[#111827] dark:text-slate-100 dark:hover:border-emerald-500 dark:hover:text-emerald-300"
          >
            {primaryActionLoading && <RefreshCw className="h-3.5 w-3.5 animate-spin" />}
            {primaryActionLabel}
          </button>
        </div>
      </div>
    </header>
  );
}
