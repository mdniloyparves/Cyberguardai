import { CheckCircle2 } from 'lucide-react';
import {
  ATTACK_SURFACE_PLAN_ORDER,
  ATTACK_SURFACE_PLANS,
  formatAttackSurfaceDomainLimit,
  type AttackSurfaceBillingCycle,
  type AttackSurfacePlanId,
} from '../../shared/attackSurface';

interface AttackSurfacePlansGridProps {
  billingCycle: AttackSurfaceBillingCycle;
  onBillingCycleChange: (cycle: AttackSurfaceBillingCycle) => void;
  onSelectPlan: (planId: AttackSurfacePlanId, cycle: AttackSurfaceBillingCycle) => void;
  onContactSales?: () => void;
  activePlanId?: AttackSurfacePlanId | null;
  freeTrialClaimed?: boolean;
  busy?: boolean;
}

export function AttackSurfacePlansGrid({
  billingCycle,
  onBillingCycleChange,
  onSelectPlan,
  onContactSales,
  activePlanId = null,
  freeTrialClaimed = false,
  busy = false,
}: AttackSurfacePlansGridProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div
          role="group"
          aria-label="AttackSurface AI billing cycle"
          className="inline-flex items-center p-1 bg-[#081224] border border-[#192b4a] rounded-lg self-start"
        >
          <button
            type="button"
            onClick={() => onBillingCycleChange('monthly')}
            className={`px-4 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer ${
              billingCycle === 'monthly'
                ? 'bg-cyan-500 text-slate-950 font-semibold'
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
                ? 'bg-cyan-500 text-slate-950 font-semibold'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            Yearly &middot; Save 20%
          </button>
        </div>
        <p className="text-xs text-slate-400">
          {billingCycle === 'yearly'
            ? 'Billed annually (20% off Starter & Professional).'
            : 'Switch to yearly billing to save 20% on paid plans.'}
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-5">
        {ATTACK_SURFACE_PLAN_ORDER.map((planId) => {
          const plan = ATTACK_SURFACE_PLANS[planId];
          const isCurrent = activePlanId === plan.id;
          const isFreeLocked = plan.id === 'free' && freeTrialClaimed && !isCurrent;
          const displayPrice = plan.isCustomPricing
            ? 'Custom'
            : billingCycle === 'yearly'
              ? `$${plan.yearlyMonthlyPriceUsd}`
              : `$${plan.monthlyPriceUsd}`;

          return (
            <div
              key={plan.id}
              className={`rounded-xl p-6 flex flex-col justify-between gap-6 border transition-colors ${
                plan.mostPopular
                  ? 'bg-[#09182e] border-cyan-400/70'
                  : 'bg-[#070f1e] border-[#192b4a] hover:border-cyan-500/40'
              }`}
            >
              <div className="space-y-4">
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                    {plan.mostPopular && (
                      <span className="text-[11px] font-mono text-cyan-300">Most Popular</span>
                    )}
                    {isCurrent && (
                      <span className="text-[11px] font-mono text-emerald-300">Active</span>
                    )}
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">{plan.target}</p>
                </div>

                <div className="space-y-1 pt-1">
                  <div className="flex items-baseline gap-1.5">
                    <span className="text-3xl font-semibold text-white font-mono tabular-nums">
                      {displayPrice}
                    </span>
                    {!plan.isCustomPricing && (
                      <span className="text-xs text-slate-400">/mo</span>
                    )}
                  </div>
                  <p className="text-[11px] text-slate-400 font-mono tabular-nums">
                    {plan.isCustomPricing
                      ? 'Annual contract & SLA'
                      : plan.id === 'free'
                        ? 'One-time trial per account/email'
                        : billingCycle === 'yearly'
                          ? `Billed $${plan.yearlyTotalUsd.toLocaleString()}/yr`
                          : 'Billed monthly via Airtm'}
                  </p>
                </div>

                <div className="border-t border-[#162845] pt-4 space-y-1 text-xs font-mono tabular-nums text-slate-300">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Scope</span>
                    <span className="text-cyan-200">
                      {formatAttackSurfaceDomainLimit(plan.maxDomains)}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-400">Cadence</span>
                    <span className="text-slate-200">{plan.scanCadence}</span>
                  </div>
                </div>

                <ul className="space-y-2.5 pt-2">
                  {plan.features.map((feat) => (
                    <li key={feat} className="flex items-start gap-2 text-xs text-slate-200">
                      <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-2 pt-2">
                {plan.isCustomPricing ? (
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      onContactSales
                        ? onContactSales()
                        : onSelectPlan(plan.id, billingCycle)
                    }
                    className="w-full py-2.5 text-xs font-semibold bg-[#0f203d] hover:bg-[#17305b] text-cyan-200 border border-cyan-500/40 rounded-md transition-colors cursor-pointer disabled:opacity-50"
                  >
                    Contact Sales
                  </button>
                ) : (
                  <button
                    type="button"
                    disabled={busy || isCurrent || isFreeLocked}
                    onClick={() => onSelectPlan(plan.id, billingCycle)}
                    className={`w-full py-2.5 text-xs font-semibold rounded-md transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed ${
                      plan.mostPopular
                        ? 'bg-cyan-500 hover:bg-cyan-400 text-slate-950'
                        : 'bg-[#0f203d] hover:bg-[#17305b] text-white border border-[#243d66]'
                    }`}
                  >
                    {isCurrent
                      ? 'Current Plan'
                      : isFreeLocked
                        ? 'Free Trial Used'
                        : plan.ctaLabel}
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
