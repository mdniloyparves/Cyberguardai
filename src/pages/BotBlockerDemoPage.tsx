import { useRef, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bot,
  Code2,
  Play,
  ShieldCheck,
} from 'lucide-react';
import {
  BOTBLOCKER_META,
  type BotBlockerBillingCycle,
  type BotBlockerPlanId,
} from '../../shared/botBlocker';
import { BotBlockerPlansGrid } from '../components/BotBlockerPlansGrid';
import { BotBlockerWorkspace } from '../components/BotBlockerWorkspace';

export interface BotBlockerDemoPageProps {
  onBack: () => void;
  onStartPlan: (planId?: BotBlockerPlanId, cycle?: BotBlockerBillingCycle) => void;
  onContactSales?: () => void;
}

const HIGHLIGHTS = [
  {
    icon: Activity,
    title: 'Real-Time Bot Traffic Defense',
    desc: 'Separates legitimate human visitors from credential stuffers, carding scripts, scrapers, and Layer-7 DDoS floods in real time.',
  },
  {
    icon: ShieldCheck,
    title: 'AI Behavioral Rules Engine',
    desc: 'Toggle shields for login protection, payment gateway carding defense, API rate limiting, and headless browser fingerprinting.',
  },
  {
    icon: Code2,
    title: '1-Click JS Integration Snippet',
    desc: 'Generate a site key and embed one lightweight async script tag to protect checkout flows, logins, and public APIs.',
  },
];

export function BotBlockerDemoPage({
  onBack,
  onStartPlan,
  onContactSales,
}: BotBlockerDemoPageProps) {
  const [billingCycle, setBillingCycle] = useState<BotBlockerBillingCycle>('monthly');
  const [autoSimulate, setAutoSimulate] = useState(false);
  const demoRef = useRef<HTMLDivElement | null>(null);

  const handleLaunchDemo = (triggerAttack: boolean) => {
    if (triggerAttack) setAutoSimulate(true);
    demoRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  return (
    <div className="bg-[#090D16] text-slate-100">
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
            <span className="text-[11px] font-mono text-[#10B981]">
              No signup required &middot; Interactive Bot Defense Sandbox
            </span>
          </div>

          <div className="max-w-4xl space-y-4">
            <div className="flex items-center gap-2.5 text-[#06B6D4]">
              <Bot className="w-5 h-5" />
              <span className="text-xs font-mono tracking-wide uppercase">
                {BOTBLOCKER_META.category}
              </span>
            </div>
            <h1 className="text-3xl sm:text-4xl lg:text-5xl font-semibold text-white tracking-tight leading-[1.12]">
              {BOTBLOCKER_META.name}: Stop malicious bots before they touch your logins or checkout.
            </h1>
            <p className="text-sm sm:text-base text-slate-300 leading-relaxed max-w-3xl">
              {BOTBLOCKER_META.description}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={() => handleLaunchDemo(true)}
              className="inline-flex items-center gap-2 px-6 py-3 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-lg transition-colors cursor-pointer shadow-[0_0_24px_rgba(6,182,212,0.28)]"
            >
              <Play className="w-4 h-4" />
              <span>Try Live Demo</span>
            </button>
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-3 text-xs font-semibold bg-[#111827] hover:bg-slate-800 text-[#10B981] border border-[#10B981]/40 rounded-lg transition-colors cursor-pointer"
            >
              <span>Start Free (1,000 req/mo)</span>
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
                  <Icon className="w-5 h-5 text-[#06B6D4]" />
                  <h2 className="text-sm font-semibold text-white">{item.title}</h2>
                  <p className="text-xs text-slate-400 leading-relaxed">{item.desc}</p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Interactive Demo Workspace */}
        <section ref={demoRef} className="space-y-4 scroll-mt-16">
          <div className="bg-[#111827] border border-[#06B6D4]/30 rounded-lg px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <span>{BOTBLOCKER_META.disclaimer}</span>
          </div>

          <BotBlockerWorkspace
            mode="demo"
            planLabel="Live Demo"
            autoSimulateOnMount={autoSimulate}
          />
        </section>

        {/* 4-Tier Pricing Matrix */}
        <section className="space-y-6 pt-8 border-t border-slate-800">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
            <div className="space-y-2 max-w-2xl">
              <p className="text-xs font-mono text-[#06B6D4] uppercase tracking-wider">
                Pricing &amp; Plans
              </p>
              <h2 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
                Transparent bot protection built to scale with traffic
              </h2>
            </div>
            <button
              type="button"
              onClick={() => onStartPlan('professional', billingCycle)}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md cursor-pointer self-start lg:self-auto"
            >
              <span>Upgrade to Professional</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <BotBlockerPlansGrid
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
