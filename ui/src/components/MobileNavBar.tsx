import { BookOpen, Cpu, KeyRound, Package, TerminalSquare } from 'lucide-react';
import type { StudioView } from '../types.ts';

interface MobileNavBarProps {
  activeView: StudioView;
  onSelectView: (view: StudioView) => void;
}

const MOBILE_TABS: Array<{
  id: StudioView;
  label: string;
  Icon: typeof TerminalSquare;
}> = [
  { id: 'playground', label: 'Test', Icon: TerminalSquare },
  { id: 'models', label: 'Models', Icon: Cpu },
  { id: 'docs', label: 'Docs', Icon: BookOpen },
  { id: 'admin', label: 'Admin', Icon: KeyRound },
  { id: 'deploy', label: 'Deploy', Icon: Package },
];

export function MobileNavBar({ activeView, onSelectView }: MobileNavBarProps) {
  return (
    <nav
      aria-label="Mobile navigation"
      style={{ paddingBottom: 'env(safe-area-inset-bottom)' }}
      className="fixed right-0 bottom-0 left-0 z-40 border-t border-slate-200 bg-white/95 backdrop-blur-md lg:hidden dark:border-slate-800 dark:bg-[#0D1320]/95"
    >
      <div className="grid h-[68px] grid-cols-5 px-1">
        {MOBILE_TABS.map(({ id, label, Icon }) => {
          const active = activeView === id;
          return (
            <button
              key={id}
              type="button"
              onClick={() => onSelectView(id)}
              aria-current={active ? 'page' : undefined}
              className={`m-1 flex min-h-[44px] flex-col items-center justify-center gap-1 rounded-xl px-1 transition-colors focus-visible:ring-2 focus-visible:ring-emerald-500/40 focus-visible:outline-none ${
                active
                  ? 'bg-emerald-50 text-emerald-800 ring-1 ring-emerald-200 dark:bg-emerald-950/70 dark:text-emerald-200 dark:ring-emerald-900'
                  : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
              }`}
            >
              <Icon className="h-5 w-5 shrink-0" />
              <span className={`text-xs leading-none ${active ? 'font-semibold' : 'font-medium'}`}>
                {label}
              </span>
            </button>
          );
        })}
      </div>
    </nav>
  );
}
