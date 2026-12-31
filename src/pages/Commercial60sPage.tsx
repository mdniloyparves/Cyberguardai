import type { PublicRoute } from '../components/PublicLayout';
import { CyberGuardCommercialPlayer } from '../components/CyberGuardCommercialPlayer';

export function Commercial60sPage({
  onNavigate,
}: {
  onNavigate: (route: PublicRoute | 'dashboard') => void;
}) {
  return (
    <div className="bg-[#070B14] text-slate-100 min-h-[calc(100vh-4rem)] py-8 lg:py-12 px-4 sm:px-6 lg:px-10">
      <div className="max-w-6xl mx-auto space-y-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={() => onNavigate('home')}
            className="text-xs font-medium text-[#00F0FF] hover:text-cyan-200 transition-colors cursor-pointer"
          >
            &larr; Back to Home
          </button>
          <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-400">
            <span className="inline-flex items-center gap-1.5 text-[#10B981]">
              <span className="w-2 h-2 rounded-full bg-[#10B981] animate-pulse" />
              60-SECOND COMMERCIAL
            </span>
            <span>10 Security Engines &middot; Web Audio Synth</span>
          </div>
        </div>

        <CyberGuardCommercialPlayer
          variant="full"
          showStoryboard
          onStartTrial={() => onNavigate('register')}
        />
      </div>
    </div>
  );
}
