import { AlertTriangle, ArrowRight, Shield } from 'lucide-react';
import {
  WEBGUARD_META,
  type WebGuardBillingCycle,
  type WebGuardPlanId,
} from '../../shared/webGuard';
import { WebGuardWorkspace } from '../components/WebGuardWorkspace';

export interface WebGuardDemoPageProps {
  onBack: () => void;
  onStartPlan: (planId?: WebGuardPlanId, cycle?: WebGuardBillingCycle) => void;
}

export function WebGuardDemoPage({ onBack, onStartPlan }: WebGuardDemoPageProps) {
  return (
    <div className="bg-[#050814]">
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
              No credit card required · Safe interactive WAF sandbox
            </span>
          </div>

          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
            <div className="space-y-3 max-w-3xl">
              <div className="flex items-center gap-2.5 text-amber-400">
                <Shield className="w-5 h-5" />
                <span className="text-xs font-mono tracking-wide">
                  {WEBGUARD_META.name} Interactive Demo
                </span>
              </div>
              <h1 className="text-3xl lg:text-4xl font-semibold text-white tracking-tight">
                Live Web Application Firewall &amp; Bot Mitigation Sandbox
              </h1>
              <p className="text-sm text-slate-300 leading-relaxed">
                Test SQL injection, XSS, and path traversal payloads in real time, toggle JS Challenge,
                Rate Limiting, and Geo-Blocking rules, explore the threat origin map, and generate instant DNS/Nginx WAF onboarding configs.
              </p>
            </div>
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white rounded-md cursor-pointer self-start lg:self-auto whitespace-nowrap"
            >
              <span>Start Free (50K Req/mo)</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        <div className="bg-[#081224]/90 border border-cyan-500/30 rounded-lg px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5 backdrop-blur-sm">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <span>{WEBGUARD_META.disclaimer}</span>
        </div>

        <WebGuardWorkspace mode="demo" maxDomains={3} />

        {/* Upgrade Banner */}
        <section className="bg-gradient-to-r from-[#09182e] via-[#071021] to-[#1a1308] border border-cyan-500/40 rounded-xl p-6 lg:p-8 flex flex-col lg:flex-row lg:items-center justify-between gap-6">
          <div className="space-y-2 max-w-2xl">
            <p className="text-xs font-mono text-cyan-400 tracking-wide">
              Deploy Production Edge WAF
            </p>
            <h3 className="text-xl font-semibold text-white">
              Protect websites, e-commerce stores &amp; SaaS APIs from OWASP Top 10 attacks
            </h3>
            <p className="text-sm text-slate-300 leading-relaxed">
              Start free with 1 domain and 50,000 inspected requests/month (one trial per email) or choose Professional
              ($69/mo) for 15 domains, 10M requests/month, AI behavioral anomaly detection, custom WAF rules, and Slack/Webhook alerts.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="px-4 py-2.5 text-xs font-semibold bg-[#0e1c36] hover:bg-[#15284c] text-white border border-[#24395e] rounded-md cursor-pointer"
            >
              Start Free
            </button>
            <button
              type="button"
              onClick={() => onStartPlan('professional', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white rounded-md cursor-pointer"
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
