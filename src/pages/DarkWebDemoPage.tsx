import { useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bell,
  Eye,
  KeyRound,
  Play,
  ShieldAlert,
} from 'lucide-react';
import {
  DARKWEB_META,
  type DarkWebBillingCycle,
  type DarkWebPlanId,
} from '../../shared/darkWeb';
import { DarkWebPlansGrid } from '../components/DarkWebPlansGrid';
import { DarkWebWorkspace } from '../components/DarkWebWorkspace';

export interface DarkWebDemoPageProps {
  onBack: () => void;
  onStartPlan: (planId?: DarkWebPlanId, cycle?: DarkWebBillingCycle) => void;
  onContactSales?: () => void;
}

const HIGHLIGHTS = [
  {
    icon: ShieldAlert,
    title: 'Stealer Logs & Forum Intelligence',
    desc: 'Continuously searches RedLine, LummaC2, Raccoon logs, combo lists, and paste sites for exposed employee credentials.',
  },
  {
    icon: KeyRound,
    title: 'API Key & VIP Credential Masking',
    desc: 'Flags leaked secrets and executive accounts with masked previews (pa****24) and step-by-step rotation playbooks.',
  },
  {
    icon: Bell,
    title: '24/7 Watchlist & Instant Alerts',
    desc: 'Monitor domains, executives, and brand keywords with automated Email, Webhook, Slack, and Telegram alerts.',
  },
];

export function DarkWebDemoPage({
  onBack,
  onStartPlan,
  onContactSales,
}: DarkWebDemoPageProps) {
  const [billingCycle, setBillingCycle] = useState<DarkWebBillingCycle>('monthly');
  const [autoDemo, setAutoDemo] = useState(false);
  const demoRef = useRef<HTMLDivElement | null>(null);

  const handleLaunchDemo = () => {
    setAutoDemo(true);
    demoRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div className="bg-[#070B14] text-slate-100">
      <div className="max-w-7xl mx-auto px-6 lg:px-10 py-14 lg:py-20 space-y-16">
        {/* Hero */}
        <section className="space-y-8">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={onBack}
              className="text-xs font-medium text-[#06B6D4] hover:text-cyan-300 transition-colors cursor-pointer"
            >
              &larr; Back to Products
            </button>
            <span className="text-[11px] font-mono text-[#8B5CF6]">
              No signup required &middot; Interactive Breach Intelligence Sandbox
            </span>
          </div>

          <div className="max-w-4xl space-y-4">
            <div className="flex items-center gap-2.5 text-[#8B5CF6]">
              <Eye className="w-5 h-5" />
              <span className="text-xs font-mono">{DARKWEB_META.category}</span>
            </div>
            <h1 className="text-3xl sm:text-4xl lg:text-5xl font-semibold text-white tracking-tight leading-[1.12] [text-wrap:balance]">
              {DARKWEB_META.name}: Catch leaked passwords and API keys before attackers use them.
            </h1>
            <p className="text-sm sm:text-base text-slate-300 leading-relaxed max-w-3xl">
              {DARKWEB_META.description}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleLaunchDemo}
              className="inline-flex items-center gap-2 px-6 py-3 text-xs font-semibold bg-[#8B5CF6] hover:bg-violet-500 text-white rounded-lg transition-colors cursor-pointer shadow-[0_0_24px_rgba(139,92,246,0.3)] whitespace-nowrap"
            >
              <Play className="w-4 h-4" />
              <span>Try Live Demo</span>
            </button>
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-3 text-xs font-semibold bg-[#111827] hover:bg-slate-800 text-[#06B6D4] border border-[#06B6D4]/40 rounded-lg transition-colors cursor-pointer whitespace-nowrap"
            >
              <span>Start Free (3 Email Checks)</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
            {HIGHLIGHTS.map((item) => {
              const Icon = item.icon;
              return (
                <div
                  key={item.title}
                  className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-2.5"
                >
                  <Icon className="w-5 h-5 text-[#8B5CF6]" />
                  <h2 className="text-sm font-semibold text-white">{item.title}</h2>
                  <p className="text-xs text-slate-400 leading-relaxed">{item.desc}</p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Interactive Demo Workspace */}
        <section ref={demoRef} className="space-y-4 scroll-mt-16">
          <div className="bg-[#111827] border border-purple-500/30 rounded-lg px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <span>{DARKWEB_META.disclaimer}</span>
          </div>

          <DarkWebWorkspace
            mode="demo"
            planLabel="Live Demo"
            autoDemoOnMount={autoDemo}
          />
        </section>

        {/* 4-Tier Pricing */}
        <section className="space-y-6 pt-8 border-t border-slate-800">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
            <div className="space-y-2 max-w-2xl">
              <p className="text-xs font-mono text-[#8B5CF6]">Pricing &amp; Plans</p>
              <h2 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
                Continuous dark web protection built for security teams
              </h2>
            </div>
            <button
              type="button"
              onClick={() => onStartPlan('professional', billingCycle)}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-[#8B5CF6] hover:bg-violet-500 text-white rounded-md cursor-pointer self-start lg:self-auto whitespace-nowrap"
            >
              <span>Upgrade to Professional</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <DarkWebPlansGrid
            billingCycle={billingCycle}
            onBillingCycleChange={setBillingCycle}
            onSelectPlan={(planId, cycle) => onStartPlan(planId, cycle)}
            onContactSales={onContactSales}
          />
        </section>
      </div>
    </div>
  );
}
