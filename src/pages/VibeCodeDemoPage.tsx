import { ArrowLeft, ArrowRight, ShieldCheck, Wrench } from 'lucide-react';
import {
  VIBE_CODE_META,
  type VibeCodeBillingCycle,
  type VibeCodePlanId,
} from '../../shared/vibeCode';
import { VibeCodeWorkspace } from '../components/VibeCodeWorkspace';

export interface VibeCodeDemoPageProps {
  onBack: () => void;
  onStartPlan: (planId: VibeCodePlanId, cycle: VibeCodeBillingCycle) => void;
}

export function VibeCodeDemoPage({ onBack, onStartPlan }: VibeCodeDemoPageProps) {
  return (
    <div className="max-w-7xl mx-auto px-6 py-12 space-y-10">
      <div className="space-y-4">
        <button
          type="button"
          onClick={onBack}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-cyan-300 transition-colors cursor-pointer"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
          <span>Back to Products</span>
        </button>

        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="space-y-2 max-w-3xl">
            <p className="text-xs font-mono text-emerald-400 uppercase tracking-wider">
              Interactive Sandbox · No Credit Card Required
            </p>
            <div className="flex items-center gap-3">
              <Wrench className="w-6 h-6 text-cyan-400 shrink-0" />
              <h1 className="text-2xl lg:text-4xl font-semibold text-white tracking-tight">
                {VIBE_CODE_META.name}
              </h1>
            </div>
            <p className="text-sm text-slate-300 leading-relaxed">
              {VIBE_CODE_META.tagline} Test AI-generated snippets from Cursor, Lovable, Bolt,
              Base44, Replit, or AI Studio safely right in your browser.
            </p>
          </div>
          <div className="flex flex-wrap gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="px-4 py-2.5 text-xs font-semibold bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md cursor-pointer"
            >
              Start Free
            </button>
            <button
              type="button"
              onClick={() => onStartPlan('professional', 'yearly')}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
            >
              <span>Upgrade to Professional</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      <VibeCodeWorkspace mode="demo" />

      {/* Upgrade CTA Banner */}
      <section className="bg-gradient-to-r from-[#0a1628] via-[#0b1f38] to-[#081c24] border border-cyan-500/40 rounded-2xl p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
        <div className="space-y-2 max-w-2xl">
          <div className="inline-flex items-center gap-2 text-xs font-mono text-emerald-300">
            <ShieldCheck className="w-4 h-4" />
            <span>READY FOR PRODUCTION GUARDRAILS?</span>
          </div>
          <h2 className="text-xl lg:text-2xl font-semibold text-white">
            Automate PR Security Audits &amp; Runtime Guard 24/7
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed">
            Unlock continuous GitHub PR scanning, 1-click auto-patching, dependency drift alerts,
            and live uptime monitoring starting at $19/month — or save 20% with annual billing.
          </p>
        </div>
        <div className="flex flex-wrap gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onStartPlan('free', 'monthly')}
            className="px-5 py-2.5 text-xs font-semibold bg-[#0f1a2e] hover:bg-[#172846] text-white border border-[#243859] rounded-md cursor-pointer"
          >
            Start Free
          </button>
          <button
            type="button"
            onClick={() => onStartPlan('professional', 'yearly')}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
          >
            <span>Subscribe Now</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </section>

      <p className="text-[11px] text-slate-500 leading-relaxed">{VIBE_CODE_META.disclaimer}</p>
    </div>
  );
}
