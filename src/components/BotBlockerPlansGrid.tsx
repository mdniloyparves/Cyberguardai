import { CheckCircle2 } from 'lucide-react';
import {
  BOTBLOCKER_PLAN_ORDER,
  BOTBLOCKER_PLANS,
  formatBotBlockerDomainLimit,
  formatBotBlockerRequestLimit,
  type BotBlockerBillingCycle,
  type BotBlockerPlanId,
} from '../../shared/botBlocker';

interface BotBlockerPlansGridProps {
  billingCycle: BotBlockerBillingCycle;
  onBillingCycleChange: (cycle: BotBlockerBillingCycle) => void;
  onSelectPlan: (planId: BotBlockerPlanId, cycle: BotBlockerBillingCycle) => void;
  onContactSales?: () => void;
  activePlanId?: BotBlockerPlanId | null;
  freeTrialClaimed?: boolean;
  busy?: boolean;
}

export function BotBlockerPlansGrid({
  billingCycle,
  onBillingCycleChange,
  onSelectPlan,
  onContactSales,
  activePlanId = null,
  freeTrialClaimed = false,
  busy = false,
}: BotBlockerPlansGridProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div
          role="group"
          aria-label="BotBlocker AI billing cycle"
          className="inline-flex items-center p-1 bg-[#111827] border border-cyan-500/25 rounded-lg self-start"
        >
          <button
            type="button"
            onClick={() => onBillingCycleChange('monthly')}
            className={`px-4 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
              billingCycle === 'monthly'
                ? 'bg-[#06B6D4] text-[#090D16] font-semibold'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            Monthly
          </button>
          <button
            type="button"
            onClick={() => onBillingCycleChange('yearly')}
            className={`px-4 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
              billingCycle === 'yearly'
                ? 'bg-[#06B6D4] text-[#090D16] font-semibold'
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
        {BOTBLOCKER_PLAN_ORDER.map((planId) => {
          const plan = BOTBLOCKER_PLANS[planId];
          const isCurrent = activePlanId === plan.id;
          const isFreeLocked = plan.id === 'free' && freeTrialClaimed && !isCurrent;
          const displayPrice =
            billingCycle === 'yearly' ? `$${plan.yearlyMonthlyPriceUsd}` : `$${plan.monthlyPriceUsd}`;

          return (
            <div
              key={plan.id}
              className={`rounded-xl p-6 flex flex-col justify-between gap-6 border transition-colors ${
                plan.mostPopular
                  ? 'bg-[#111827] border-[#06B6D4] shadow-[0_0_24px_rgba(6,182,212,0.12)]'
                  : 'bg-[#111827] border-slate-800 hover:border-[#06B6D4]/50'
              }`}
            >
              <div className="space-y-4">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                    {plan.mostPopular && (
                      <span className="text-[11px] font-mono text-[#06B6D4] uppercase tracking-wide">
                        Most Popular
                      </span>
                    )}
                    {isCurrent && (
                      <span className="text-[11px] font-mono text-[#10B981] uppercase tracking-wide">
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
                    <span className="text-xs text-slate-400">/mo</span>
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
                    <span className="text-slate-400">Requests</span>
                    <span className="text-[#06B6D4]">
                      {formatBotBlockerRequestLimit(plan.monthlyRequestLimit)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Domains</span>
                    <span className="text-[#10B981]">
                      {formatBotBlockerDomainLimit(plan.maxDomains)}
                    </span>
                  </div>
                </div>

                <ul className="space-y-2.5 pt-2">
                  {plan.features.map((feat) => (
                    <li key={feat} className="flex items-start gap-2 text-xs text-slate-200">
                      <CheckCircle2 className="w-3.5 h-3.5 text-[#10B981] shrink-0 mt-0.5" />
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
                  className={`w-full py-2.5 text-xs font-semibold rounded-md transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
                    plan.mostPopular
                      ? 'bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16]'
                      : plan.id === 'free'
                        ? 'bg-[#10B981]/15 hover:bg-[#10B981]/25 text-[#10B981] border border-[#10B981]/40'
                        : 'bg-[#090D16] hover:bg-slate-800 text-white border border-slate-700'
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
                    className="w-full py-2 text-[11px] font-medium text-[#06B6D4] hover:text-cyan-300 border border-[#06B6D4]/30 hover:border-[#06B6D4]/60 rounded-md transition-colors cursor-pointer"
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
