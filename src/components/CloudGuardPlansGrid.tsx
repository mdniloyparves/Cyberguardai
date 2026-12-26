import { CheckCircle2, Cloud } from 'lucide-react';
import {
  CLOUDGUARD_PLAN_ORDER,
  CLOUDGUARD_PLANS,
  formatCloudGuardLimit,
  type CloudGuardBillingCycle,
  type CloudGuardPlanId,
} from '../../shared/cloudGuard';

export interface CloudGuardPlansGridProps {
  billingCycle: CloudGuardBillingCycle;
  onBillingCycleChange: (cycle: CloudGuardBillingCycle) => void;
  currentPlanId?: CloudGuardPlanId | null;
  currentStatus?: string | null;
  freeTrialClaimed?: boolean;
  busy?: boolean;
  onSelectPlan: (planId: CloudGuardPlanId, billingCycle: CloudGuardBillingCycle) => void;
  onContactSales?: () => void;
}

export function CloudGuardPlansGrid({
  billingCycle,
  onBillingCycleChange,
  currentPlanId = null,
  currentStatus = null,
  freeTrialClaimed = false,
  busy = false,
  onSelectPlan,
  onContactSales,
}: CloudGuardPlansGridProps) {
  return (
    <div className="space-y-6">
      {/* Monthly / Yearly Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="group"
          aria-label="CloudGuard AI billing cycle"
          className="inline-flex items-center p-1 bg-[#050a14] border border-[#1d3252] rounded-lg"
        >
          <button
            type="button"
            aria-pressed={billingCycle === 'monthly'}
            onClick={() => onBillingCycleChange('monthly')}
            className={`px-4 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer ${
              billingCycle === 'monthly'
                ? 'bg-cyan-600 text-white'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            Monthly
          </button>
          <button
            type="button"
            aria-pressed={billingCycle === 'yearly'}
            onClick={() => onBillingCycleChange('yearly')}
            className={`px-4 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer inline-flex items-center gap-2 ${
              billingCycle === 'yearly'
                ? 'bg-cyan-600 text-white'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <span>Yearly</span>
            <span
              className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                billingCycle === 'yearly'
                  ? 'bg-white/20 text-white'
                  : 'bg-cyan-500/15 text-cyan-300'
              }`}
            >
              Save 20%
            </span>
          </button>
        </div>

        <p className="text-xs text-slate-400">
          {billingCycle === 'yearly'
            ? 'Annual billing saves 20% across Starter, Professional, and Enterprise.'
            : 'Switch to Yearly billing to save 20% on paid CloudGuard AI tiers.'}
        </p>
      </div>

      {/* 4-Tier Responsive Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 items-stretch">
        {CLOUDGUARD_PLAN_ORDER.map((planId) => {
          const plan = CLOUDGUARD_PLANS[planId];
          const isPopular = Boolean(plan.mostPopular);
          const isCurrent =
            currentPlanId === planId && currentStatus === 'active';
          const isFreeDisabled = planId === 'free' && freeTrialClaimed;

          const displayMonthlyPrice =
            billingCycle === 'yearly'
              ? plan.yearlyMonthlyPriceUsd
              : plan.monthlyPriceUsd;

          let buttonLabel = plan.ctaLabel;
          if (isCurrent) {
            buttonLabel = 'Current Plan';
          } else if (isFreeDisabled) {
            buttonLabel = 'Free Trial Already Used';
          }

          return (
            <div
              key={plan.id}
              className={`relative rounded-xl p-6 flex flex-col justify-between gap-6 border backdrop-blur-sm transition-colors ${
                isCurrent
                  ? 'bg-[#0a1628]/90 border-emerald-500/80'
                  : isPopular
                    ? 'bg-[#0b1830]/95 border-cyan-500/80 shadow-lg shadow-cyan-950/40'
                    : 'bg-[#0a1222]/90 border-[#1a2b47] hover:border-cyan-500/50'
              }`}
            >
              {isPopular && (
                <div className="absolute -top-3 left-5">
                  <span className="inline-block px-2.5 py-0.5 text-[11px] font-semibold tracking-wide bg-cyan-500 text-slate-950 rounded">
                    Most Popular
                  </span>
                </div>
              )}

              <div className="space-y-4">
                <div className={isPopular ? 'pt-1' : ''}>
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                    <Cloud
                      className={`w-4 h-4 shrink-0 ${
                        isPopular ? 'text-cyan-400' : 'text-slate-500'
                      }`}
                    />
                  </div>
                  <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                    {plan.target}
                  </p>
                </div>

                <div>
                  <p className="text-3xl font-semibold text-white font-mono tabular-nums">
                    ${displayMonthlyPrice}
                    {planId === 'enterprise' ? '+' : ''}
                    <span className="text-xs font-sans font-normal text-slate-400 ml-1">
                      / month
                    </span>
                  </p>
                  {planId !== 'free' && billingCycle === 'yearly' && (
                    <p className="text-[11px] font-mono text-cyan-300 mt-1 tabular-nums">
                      ${plan.yearlyTotalUsd.toLocaleString()} billed yearly (save $
                      {(plan.monthlyPriceUsd * 12 - plan.yearlyTotalUsd).toLocaleString()}/yr)
                    </p>
                  )}
                  {planId === 'enterprise' && (
                    <p className="text-[11px] text-slate-400 mt-1">
                      Custom pricing available for multi-org deployments
                    </p>
                  )}
                  {planId === 'free' && (
                    <p className="text-[11px] text-slate-400 mt-1">
                      1-time free trial per email / account
                    </p>
                  )}
                </div>

                <div className="pt-3 border-t border-[#16243d] space-y-1.5 text-xs font-mono tabular-nums text-slate-300">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500 font-sans">Cloud Accounts</span>
                    <span>
                      {plan.maxCloudAccounts < 0
                        ? 'Unlimited'
                        : formatCloudGuardLimit(plan.maxCloudAccounts, 'account', 'accounts')}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500 font-sans">Assets</span>
                    <span>
                      {plan.maxAssets < 0
                        ? 'Unlimited'
                        : plan.maxAssets.toLocaleString()}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500 font-sans">Scan Cadence</span>
                    <span className="text-right">{plan.scanCadence}</span>
                  </div>
                </div>

                <ul className="space-y-2.5 pt-2">
                  {plan.features.map((feat) => (
                    <li
                      key={feat}
                      className="flex items-start gap-2.5 text-xs text-slate-300 leading-relaxed"
                    >
                      <CheckCircle2
                        className={`w-4 h-4 shrink-0 mt-0.5 ${
                          isPopular ? 'text-cyan-400' : 'text-emerald-400'
                        }`}
                      />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="space-y-2">
                <button
                  type="button"
                  disabled={busy || isCurrent || isFreeDisabled}
                  onClick={() => onSelectPlan(plan.id, billingCycle)}
                  className={`w-full py-2.5 px-4 text-xs font-semibold rounded-md transition-colors cursor-pointer disabled:opacity-55 disabled:cursor-not-allowed ${
                    isCurrent
                      ? 'bg-emerald-950/60 border border-emerald-700/70 text-emerald-300'
                      : isPopular
                        ? 'bg-cyan-500 hover:bg-cyan-400 text-slate-950'
                        : planId === 'free'
                          ? 'bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859]'
                          : 'bg-[#10203a] hover:bg-[#163056] text-slate-100 border border-cyan-500/40'
                  }`}
                >
                  {buttonLabel}
                </button>
                {plan.secondaryCtaLabel && onContactSales && (
                  <button
                    type="button"
                    onClick={onContactSales}
                    className="w-full py-1.5 text-[11px] font-medium text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer"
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
