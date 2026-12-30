import { CheckCircle2 } from 'lucide-react';
import {
  DARKWEB_PLAN_ORDER,
  DARKWEB_PLANS,
  formatDarkWebDomainLimit,
  formatDarkWebEmailLimit,
  type DarkWebBillingCycle,
  type DarkWebPlanId,
} from '../../shared/darkWeb';

interface DarkWebPlansGridProps {
  billingCycle: DarkWebBillingCycle;
  onBillingCycleChange: (cycle: DarkWebBillingCycle) => void;
  onSelectPlan: (planId: DarkWebPlanId, cycle: DarkWebBillingCycle) => void;
  onContactSales?: () => void;
  activePlanId?: DarkWebPlanId | null;
  freeTrialClaimed?: boolean;
  busy?: boolean;
}

export function DarkWebPlansGrid({
  billingCycle,
  onBillingCycleChange,
  onSelectPlan,
  onContactSales,
  activePlanId = null,
  freeTrialClaimed = false,
  busy = false,
}: DarkWebPlansGridProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div
          role="group"
          aria-label="DarkWeb Watchdog billing cycle"
          className="inline-flex items-center p-1 bg-[#111827] border border-purple-500/30 rounded-lg self-start"
        >
          <button
            type="button"
            onClick={() => onBillingCycleChange('monthly')}
            className={`px-4 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              billingCycle === 'monthly'
                ? 'bg-[#8B5CF6] text-white font-semibold'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            Monthly
          </button>
          <button
            type="button"
            onClick={() => onBillingCycleChange('yearly')}
            className={`px-4 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              billingCycle === 'yearly'
                ? 'bg-[#8B5CF6] text-white font-semibold'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            Yearly &middot; Save 20%
          </button>
        </div>
        <p className="text-xs text-slate-400">
          {billingCycle === 'yearly'
            ? 'Billed annually with 20% savings across all paid tiers.'
            : 'Switch to yearly billing to save 20% on paid plans.'}
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-5">
        {DARKWEB_PLAN_ORDER.map((planId) => {
          const plan = DARKWEB_PLANS[planId];
          const isCurrent = activePlanId === plan.id;
          const isFreeLocked = plan.id === 'free' && freeTrialClaimed && !isCurrent;
          const displayPrice =
            billingCycle === 'yearly' ? `$${plan.yearlyMonthlyPriceUsd}` : `$${plan.monthlyPriceUsd}`;

          return (
            <div
              key={plan.id}
              className={`rounded-xl p-6 flex flex-col justify-between gap-6 border transition-colors bg-[#111827] ${
                plan.mostPopular
                  ? 'border-[#8B5CF6] shadow-[0_0_28px_rgba(139,92,246,0.16)]'
                  : 'border-slate-800 hover:border-[#8B5CF6]/50'
              }`}
            >
              <div className="space-y-4">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                    {plan.mostPopular && (
                      <span className="text-[11px] font-mono text-[#8B5CF6] uppercase tracking-wide whitespace-nowrap">
                        Most Popular
                      </span>
                    )}
                    {isCurrent && (
                      <span className="text-[11px] font-mono text-[#06B6D4] uppercase tracking-wide whitespace-nowrap">
                        Active
                      </span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">{plan.target}</p>
                </div>

                <div className="space-y-1 pt-1">
                  <div className="flex items-baseline gap-1.5">
                    <span className="text-3xl font-semibold text-white font-mono tabular-nums">
                      {displayPrice}
                    </span>
                    <span className="text-xs text-slate-400">/month</span>
                  </div>
                  <p className="text-[11px] text-slate-400 font-mono tabular-nums">
                    {plan.id === 'free'
                      ? 'One-time trial per account/email'
                      : billingCycle === 'yearly'
                        ? `Billed $${plan.yearlyTotalUsd.toLocaleString()}/yr`
                        : 'Billed monthly via Airtm'}
                  </p>
                </div>

                <div className="border-t border-slate-800 pt-4 space-y-1.5 text-xs font-mono tabular-nums text-slate-300">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Domains</span>
                    <span className="text-[#8B5CF6]">
                      {formatDarkWebDomainLimit(plan.maxDomains)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Emails</span>
                    <span className="text-[#06B6D4]">
                      {formatDarkWebEmailLimit(plan.maxEmails)}
                    </span>
                  </div>
                </div>

                <ul className="space-y-2.5 pt-2">
                  {plan.features.map((feat) => (
                    <li key={feat} className="flex items-start gap-2 text-xs text-slate-200">
                      <CheckCircle2 className="w-3.5 h-3.5 text-[#06B6D4] shrink-0 mt-0.5" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-2 pt-2">
                <button
                  type="button"
                  disabled={busy || isCurrent || isFreeLocked}
                  onClick={() => onSelectPlan(plan.id, billingCycle)}
                  className={`w-full py-2.5 text-xs font-semibold rounded-md transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap ${
                    plan.mostPopular
                      ? 'bg-[#8B5CF6] hover:bg-violet-500 text-white'
                      : plan.id === 'free'
                        ? 'bg-[#06B6D4]/15 hover:bg-[#06B6D4]/25 text-[#06B6D4] border border-[#06B6D4]/40'
                        : 'bg-[#070B14] hover:bg-slate-800 text-white border border-slate-700'
                  }`}
                >
                  {isCurrent
                    ? 'Current Plan'
                    : isFreeLocked
                      ? 'Free Trial Used'
                      : plan.ctaLabel}
                </button>
                {plan.secondaryCtaLabel && onContactSales && (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={onContactSales}
                    className="w-full py-2 text-[11px] font-medium text-[#8B5CF6] hover:text-violet-300 border border-[#8B5CF6]/35 hover:border-[#8B5CF6]/60 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                  >
                    {plan.secondaryCtaLabel}
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
