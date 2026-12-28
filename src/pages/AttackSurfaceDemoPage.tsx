import React, { useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  Globe,
  Layers,
  Play,
  Radar,
  Server,
  Sparkles,
} from 'lucide-react';
import {
  ATTACK_SURFACE_DEMO_DOMAIN,
  ATTACK_SURFACE_FAQ,
  ATTACK_SURFACE_META,
  isValidEasDomain,
  normalizeEasDomain,
  type AttackSurfaceBillingCycle,
  type AttackSurfacePlanId,
} from '../../shared/attackSurface';
import { AttackSurfacePlansGrid } from '../components/AttackSurfacePlansGrid';
import { AttackSurfaceWorkspace } from '../components/AttackSurfaceWorkspace';

export interface AttackSurfaceDemoPageProps {
  onBack: () => void;
  onStartPlan: (planId?: AttackSurfacePlanId, cycle?: AttackSurfaceBillingCycle) => void;
  onContactSales?: () => void;
}

const FEATURES = [
  {
    icon: Layers,
    title: 'Public-Facing Asset Discovery',
    desc: 'Automatically maps subdomains, IP addresses, cloud buckets, SSL/TLS certificates, and web applications into one searchable CSV-exportable inventory.',
  },
  {
    icon: Server,
    title: 'Exposed Services & DNS Health',
    desc: 'Continuously monitors open ports (22, 80, 443, 3389, 8080), outdated software versions, expiring SSL certs, DNS misconfigurations, and shadow IT.',
  },
  {
    icon: Sparkles,
    title: 'AI Risk Score & Remediation',
    desc: 'Scores external risk from 0–100 with severity classification and plain-English step-by-step fix instructions inside the AI Remediation Advisor.',
  },
];

export function AttackSurfaceDemoPage({
  onBack,
  onStartPlan,
  onContactSales,
}: AttackSurfaceDemoPageProps) {
  const [heroDomain, setHeroDomain] = useState(ATTACK_SURFACE_DEMO_DOMAIN);
  const [activeDomain, setActiveDomain] = useState(ATTACK_SURFACE_DEMO_DOMAIN);
  const [heroError, setHeroError] = useState<string | null>(null);
  const [billingCycle, setBillingCycle] = useState<AttackSurfaceBillingCycle>('monthly');
  const [openFaq, setOpenFaq] = useState<number | null>(0);
  const demoRef = useRef<HTMLDivElement | null>(null);

  const launchScan = (raw: string) => {
    const clean = normalizeEasDomain(raw);
    if (!isValidEasDomain(clean)) {
      setHeroError('Enter a valid public root domain (for example, example.com).');
      return;
    }
    setHeroError(null);
    setActiveDomain(clean);
    demoRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleHeroSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    launchScan(heroDomain);
  };

  return (
    <div className="bg-[#050914]">
      <div className="max-w-7xl mx-auto px-6 lg:px-10 py-14 lg:py-20 space-y-16">
        {/* Hero Section with Quick Domain Scan Bar */}
        <section className="space-y-8">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <button
              type="button"
              onClick={onBack}
              className="text-xs font-medium text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer"
            >
              &larr; Back to Products
            </button>
            <span className="text-[11px] font-mono text-cyan-300">
              No signup required &middot; Safe EASM Live Demo
            </span>
          </div>

          <div className="max-w-4xl space-y-4">
            <div className="flex items-center gap-2.5 text-cyan-400">
              <Radar className="w-5 h-5" />
              <span className="text-xs font-mono tracking-wide uppercase">
                {ATTACK_SURFACE_META.category}
              </span>
            </div>
            <h1 className="text-3xl sm:text-4xl lg:text-5xl font-semibold text-white tracking-tight leading-[1.12]">
              {ATTACK_SURFACE_META.name}: Map and fix your external footprint before attackers do.
            </h1>
            <p className="text-sm sm:text-base text-slate-300 leading-relaxed max-w-3xl">
              {ATTACK_SURFACE_META.description}
            </p>
          </div>

          <form
            onSubmit={handleHeroSubmit}
            className="max-w-2xl bg-[#071122] border border-cyan-500/40 rounded-xl p-2 flex flex-col sm:flex-row gap-2"
          >
            <div className="relative flex-1">
              <Globe className="w-4 h-4 text-cyan-400 absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={heroDomain}
                onChange={(e) => setHeroDomain(e.target.value)}
                placeholder="example.com"
                aria-label="Root domain for quick scan"
                className="w-full pl-10 pr-3 py-2.5 text-sm bg-transparent text-white placeholder-slate-500 outline-none font-mono"
              />
            </div>
            <button
              type="submit"
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-lg transition-colors cursor-pointer shrink-0"
            >
              <Play className="w-3.5 h-3.5" />
              <span>Try Live Demo</span>
            </button>
          </form>
          {heroError && <p className="text-xs text-rose-300">{heroError}</p>}

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
            {FEATURES.map((f) => {
              const Icon = f.icon;
              return (
                <div
                  key={f.title}
                  className="bg-[#071020] border border-[#192b4a] rounded-xl p-5 space-y-2.5"
                >
                  <Icon className="w-5 h-5 text-cyan-400" />
                  <h2 className="text-sm font-semibold text-white">{f.title}</h2>
                  <p className="text-xs text-slate-400 leading-relaxed">{f.desc}</p>
                </div>
              );
            })}
          </div>
        </section>

        {/* Interactive Live Demo Workspace */}
        <section ref={demoRef} className="space-y-4 scroll-mt-16">
          <div className="bg-[#081224]/90 border border-cyan-500/30 rounded-lg px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <span>{ATTACK_SURFACE_META.disclaimer}</span>
          </div>

          <AttackSurfaceWorkspace
            mode="demo"
            initialDomain={activeDomain}
            maxDomains={5}
            planLabel="Live Demo"
          />
        </section>

        {/* Pricing Table */}
        <section className="space-y-6 pt-8 border-t border-[#16243d]">
          <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
            <div className="space-y-2 max-w-2xl">
              <p className="text-xs font-mono text-cyan-400 uppercase tracking-wider">
                Pricing &amp; Plans
              </p>
              <h2 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
                Scale external monitoring with your attack surface
              </h2>
            </div>
            <button
              type="button"
              onClick={() => onStartPlan('free', 'monthly')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md cursor-pointer self-start lg:self-auto"
            >
              <span>Start Free (1 Domain)</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>

          <AttackSurfacePlansGrid
            billingCycle={billingCycle}
            onBillingCycleChange={setBillingCycle}
            onSelectPlan={(planId, cycle) => onStartPlan(planId, cycle)}
            onContactSales={onContactSales}
          />
        </section>

        {/* FAQ */}
        <section className="space-y-5 pt-8 border-t border-[#16243d] max-w-4xl">
          <h2 className="text-2xl font-semibold text-white tracking-tight">
            Frequently Asked Questions
          </h2>
          <div className="space-y-2.5">
            {ATTACK_SURFACE_FAQ.map((item, idx) => {
              const isOpen = openFaq === idx;
              return (
                <div
                  key={item.q}
                  className="bg-[#071020] border border-[#192b4a] rounded-xl overflow-hidden"
                >
                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => setOpenFaq(isOpen ? null : idx)}
                    className="w-full px-5 py-4 flex items-center justify-between gap-4 text-left cursor-pointer"
                  >
                    <span className="text-sm font-medium text-white">{item.q}</span>
                    <ChevronDown
                      className={`w-4 h-4 text-cyan-400 shrink-0 transition-transform ${
                        isOpen ? 'rotate-180' : ''
                      }`}
                    />
                  </button>
                  {isOpen && (
                    <div className="px-5 pb-4 text-xs text-slate-300 leading-relaxed border-t border-[#152845] pt-3">
                      {item.a}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      </div>
    </div>
  );
}
