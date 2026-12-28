import { CheckCircle2, Flame, MinusCircle } from 'lucide-react';
import {
  PROMPTGUARD_PLAN_ORDER,
  PROMPTGUARD_PLANS,
  formatPromptGuardLimit,
  type PromptGuardBillingCycle,
  type PromptGuardPlanId,
} from '../../shared/promptGuard';

export interface PromptGuardPlansGridProps {
  billingCycle: PromptGuardBillingCycle;
  onBillingCycleChange: (cycle: PromptGuardBillingCycle) => void;
  currentPlanId?: PromptGuardPlanId | null;
  currentStatus?: string | null;
  freeTrialClaimed?: boolean;
  busy?: boolean;
  onSelectPlan: (planId: PromptGuardPlanId, billingCycle: PromptGuardBillingCycle) => void;
  onContactSales?: () => void;
}

export function PromptGuardPlansGrid({
  billingCycle,
  onBillingCycleChange,
  currentPlanId = null,
  currentStatus = null,
  freeTrialClaimed = false,
  busy = false,
  onSelectPlan,
  onContactSales,
}: PromptGuardPlansGridProps) {
  return (
    <div className="space-y-6">
      {/* Monthly / Annual Toggle */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div
          role="group"
          aria-label="PromptGuard AI billing cycle"
          className="inline-flex items-center p-1 bg-[#050a14] border border-violet-900/60 rounded-lg"
        >
          <button
            type="button"
            aria-pressed={billingCycle === 'monthly'}
            onClick={() => onBillingCycleChange('monthly')}
            className={`px-4 py-1.5 text-xs font-semibold rounded-md transition-colors cursor-pointer ${
              billingCycle === 'monthly'
                ? 'bg-violet-600 text-white'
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
                ? 'bg-violet-600 text-white'
                : 'text-slate-400 hover:text-white'
            }`}
          >
            <span>Annual</span>
            <span
              className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                billingCycle === 'yearly'
                  ? 'bg-white/20 text-white'
                  : 'bg-violet-500/20 text-violet-300'
              }`}
            >
              Save 20%
            </span>
          </button>
        </div>

        <p className="text-xs text-slate-400">
          {billingCycle === 'yearly'
            ? 'Annual billing saves 20% across Starter, Professional, and Enterprise.'
            : 'Switch to Annual billing to save 20% on paid PromptGuard AI tiers.'}
        </p>
      </div>

      {/* 4-Tier Responsive Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 items-stretch">
        {PROMPTGUARD_PLAN_ORDER.map((planId) => {
          const plan = PROMPTGUARD_PLANS[planId];
          const isPopular = Boolean(plan.mostPopular);
          const isCurrent = currentPlanId === planId && currentStatus === 'active';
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
                  ? 'bg-[#0f0b24]/90 border-emerald-500/80'
                  : isPopular
                    ? 'bg-[#120e2e]/95 border-violet-500/90 shadow-lg shadow-violet-950/50'
                    : 'bg-[#0a1222]/90 border-[#1e2747] hover:border-violet-500/50'
              }`}
            >
              {isPopular && (
                <div className="absolute -top-3 left-5">
                  <span className="inline-block px-2.5 py-0.5 text-[11px] font-semibold tracking-wide bg-gradient-to-r from-violet-500 to-rose-500 text-white rounded">
                    Most Popular
                  </span>
                </div>
              )}

              <div className="space-y-4">
                <div className={isPopular ? 'pt-1' : ''}>
                  <div className="flex items-center justify-between gap-2">
                    <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                    <Flame
                      className={`w-4 h-4 shrink-0 ${
                        isPopular ? 'text-rose-400' : 'text-violet-400/80'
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
                    <p className="text-[11px] font-mono text-violet-300 mt-1 tabular-nums">
                      ${plan.yearlyTotalUsd.toLocaleString()} billed annually (save $
                      {(plan.monthlyPriceUsd * 12 - plan.yearlyTotalUsd).toLocaleString()}/yr)
                    </p>
                  )}
                  {planId === 'enterprise' && (
                    <p className="text-[11px] text-slate-400 mt-1">
                      Custom VPC, SLA &amp; guardrail fine-tuning available
                    </p>
                  )}
                  {planId === 'free' && (
                    <p className="text-[11px] text-slate-400 mt-1">
                      1-time free trial per registered user email
                    </p>
                  )}
                </div>

                {/* Explicit Plan Limits */}
                <div className="pt-3 border-t border-[#1e2747] space-y-1.5 text-xs font-mono tabular-nums text-slate-300">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500 font-sans">Prompts / mo</span>
                    <span>
                      {plan.monthlyPromptLimit < 0
                        ? 'Unlimited'
                        : plan.monthlyPromptLimit.toLocaleString()}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500 font-sans">AI Endpoints</span>
                    <span>
                      {plan.maxEndpoints < 0
                        ? 'Unlimited'
                        : formatPromptGuardLimit(plan.maxEndpoints, 'endpoint', 'endpoints')}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-slate-500 font-sans">Team Seats</span>
                    <span>
                      {plan.maxSeats < 0
                        ? 'Unlimited'
                        : formatPromptGuardLimit(plan.maxSeats, 'seat', 'seats')}
                    </span>
                  </div>
                </div>

                {/* Features */}
                <ul className="space-y-2 pt-2">
                  {plan.features.map((feat) => (
                    <li
                      key={feat}
                      className="flex items-start gap-2.5 text-xs text-slate-300 leading-relaxed"
                    >
                      <CheckCircle2
                        className={`w-4 h-4 shrink-0 mt-0.5 ${
                          isPopular ? 'text-violet-400' : 'text-emerald-400'
                        }`}
                      />
                      <span>{feat}</span>
                    </li>
                  ))}
                </ul>

                {/* Limitations */}
                {plan.limitations.length > 0 && (
                  <ul className="space-y-1.5 pt-2 border-t border-[#1e2747]">
                    {plan.limitations.map((lim) => (
                      <li
                        key={lim}
                        className="flex items-start gap-2 text-[11px] text-slate-500 leading-relaxed"
                      >
                        <MinusCircle className="w-3.5 h-3.5 shrink-0 mt-0.5 text-slate-600" />
                        <span>{lim}</span>
                      </li>
                    ))}
                  </ul>
                )}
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
                        ? 'bg-violet-600 hover:bg-violet-500 text-white'
                        : planId === 'free'
                          ? 'bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859]'
                          : 'bg-[#171236] hover:bg-[#22194f] text-violet-100 border border-violet-500/40'
                  }`}
                >
                  {buttonLabel}
                </button>
                {plan.secondaryCtaLabel && onContactSales && (
                  <button
                    type="button"
                    onClick={onContactSales}
                    className="w-full py-1.5 text-[11px] font-medium text-violet-300 hover:text-violet-200 transition-colors cursor-pointer"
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
