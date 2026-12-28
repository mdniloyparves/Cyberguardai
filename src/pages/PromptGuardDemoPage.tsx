import { AlertTriangle, ArrowRight, ShieldBan } from 'lucide-react';
import {
  PROMPTGUARD_META,
  type PromptGuardBillingCycle,
  type PromptGuardPlanId,
} from '../../shared/promptGuard';
import { PromptGuardWorkspace } from '../components/PromptGuardWorkspace';

export interface PromptGuardDemoPageProps {
  onBack: () => void;
  onStartPlan: (planId?: PromptGuardPlanId, cycle?: PromptGuardBillingCycle) => void;
}

export function PromptGuardDemoPage({ onBack, onStartPlan }: PromptGuardDemoPageProps) {
  return (
    <div className="bg-[#050814]">
      <div className="max-w-6xl mx-auto px-6 lg:px-10 py-14 lg:py-20 space-y-8">
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={onBack}
              className="text-xs font-medium text-violet-300 hover:text-violet-200 transition-colors cursor-pointer"
            >
              &larr; Back to Products
            </button>
            <span className="text-[11px] font-mono text-violet-300">
              No credit card required &middot; Safe interactive LLM firewall sandbox
            </span>
          </div>

          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="space-y-3 max-w-3xl">
              <div className="flex items-center gap-2.5 text-rose-400">
                <ShieldBan className="w-5 h-5" />
                <span className="text-xs font-mono uppercase tracking-wider">
                  {PROMPTGUARD_META.name} Interactive Demo
                </span>
              </div>
              <h1 className="text-3xl lg:text-4xl font-semibold text-white tracking-tight">
                Live LLM Prompt Firewall &amp; Jailbreak Blocker Sandbox
              </h1>
              <p className="text-sm text-slate-300 leading-relaxed">
                Test prompt injections, DAN jailbreaks, PII/API key exfiltration, system-prompt output
                redaction, and custom guardrail policies safely before routing production LLM traffic.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-violet-600 hover:bg-violet-500 text-white rounded-md cursor-pointer self-start lg:self-auto whitespace-nowrap"
            >
              <span>Start Free (2,500 Prompts/mo)</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="bg-[#0c1129]/90 border border-violet-500/30 rounded-lg px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5 backdrop-blur-sm">
          <AlertTriangle className="w-4 h-4 text-violet-400 shrink-0 mt-0.5" />
          <span>{PROMPTGUARD_META.disclaimer}</span>
        </div>

        <PromptGuardWorkspace mode="demo" />

        {/* Upgrade Banner */}
        <section className="bg-gradient-to-r from-[#1d0c1e] via-[#0a1024] to-[#131036] border border-violet-500/40 rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <p className="text-xs font-mono text-violet-400 uppercase tracking-wider">
              Upgrade to Production LLM Gateway
            </p>
            <h3 className="text-xl font-semibold text-white">
              Route OpenAI, Gemini, Claude &amp; Llama through edge firewall guardrails
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed">
              Start free with 2,500 inspected prompts/month (one trial per email) or choose Professional
              ($79/mo) for 500,000 prompts/month, 15 endpoints, Slack/Webhook attack alerts, and REST API proxy keys.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="px-4 py-2.5 text-xs font-semibold bg-[#111730] hover:bg-[#192145] text-white border border-[#2a315e] rounded-md cursor-pointer"
            >
              Start Free
            </button>
            <button
              type="button"
              onClick={() => onStartPlan('professional', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-violet-600 hover:bg-violet-500 text-white rounded-md cursor-pointer"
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
