import { AlertTriangle, ArrowRight, ShieldAlert } from 'lucide-react';
import {
  PHISHGUARD_META,
  type PhishGuardBillingCycle,
  type PhishGuardPlanId,
} from '../../shared/phishGuard';
import { PhishGuardWorkspace } from '../components/PhishGuardWorkspace';

export interface PhishGuardDemoPageProps {
  onBack: () => void;
  onStartPlan: (planId?: PhishGuardPlanId, cycle?: PhishGuardBillingCycle) => void;
}

export function PhishGuardDemoPage({ onBack, onStartPlan }: PhishGuardDemoPageProps) {
  return (
    <div className="bg-[#050a14]">
      <div className="max-w-6xl mx-auto px-6 lg:px-10 py-14 lg:py-20 space-y-8">
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={onBack}
              className="text-xs font-medium text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer"
            >
              &larr; Back to Products
            </button>
            <span className="text-[11px] font-mono text-cyan-300">
              No credit card required &middot; Safe interactive sandbox
            </span>
          </div>

          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="space-y-3 max-w-3xl">
              <div className="flex items-center gap-2.5 text-red-400">
                <ShieldAlert className="w-5 h-5" />
                <span className="text-xs font-mono uppercase tracking-wider">
                  {PHISHGUARD_META.name} Interactive Demo
                </span>
              </div>
              <h1 className="text-3xl lg:text-4xl font-semibold text-white tracking-tight">
                Live Phishing, Spoofing &amp; Deepfake Scam Defense Sandbox
              </h1>
              <p className="text-sm text-slate-300 leading-relaxed">
                Test suspicious links, raw email headers (SPF/DKIM/DMARC), typo-squatted brand domains,
                and voice/video impersonation cues safely inside your browser before connecting live threat feeds.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer self-start lg:self-auto whitespace-nowrap"
            >
              <span>Start Free (15 Scans/mo)</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="bg-[#0a1426]/90 border border-cyan-500/30 rounded-lg px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5 backdrop-blur-sm">
          <AlertTriangle className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <span>{PHISHGUARD_META.disclaimer}</span>
        </div>

        <PhishGuardWorkspace mode="demo" />

        {/* Upgrade Banner */}
        <section className="bg-gradient-to-r from-[#1a0d16] via-[#0a1222] to-[#0a1c2e] border border-cyan-500/40 rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <p className="text-xs font-mono text-cyan-400 uppercase tracking-wider">
              Upgrade to Live Threat Intelligence
            </p>
            <h3 className="text-xl font-semibold text-white">
              Enable VirusTotal, Google Safe Browsing &amp; continuous Brand Domain Watch
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed">
              Start free with 15 scans/month (one trial per email) or choose Professional ($39/mo)
              for unlimited scans, 5 monitored brand domains, AI deepfake verification, and REST API webhooks.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="px-4 py-2.5 text-xs font-semibold bg-[#0f1a2e] hover:bg-[#172846] text-white border border-[#243859] rounded-md cursor-pointer"
            >
              Start Free
            </button>
            <button
              type="button"
              onClick={() => onStartPlan('professional', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer"
            >
              <span>Subscribe to Professional</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
