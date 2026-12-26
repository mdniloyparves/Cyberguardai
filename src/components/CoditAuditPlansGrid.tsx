import { CheckCircle2 } from 'lucide-react';
import {
  CODIT_AUDIT_PLAN_ORDER,
  CODIT_AUDIT_PLANS,
  formatCoditLimit,
  type CoditAuditPlanId,
} from '../../shared/coditAudit';

export interface CoditAuditPlansGridProps {
  currentPlanId?: CoditAuditPlanId | null;
  currentStatus?: string | null;
  freeTrialClaimed?: boolean;
  busy?: boolean;
  onSelectPlan: (planId: CoditAuditPlanId) => void;
  onContactEnterprise?: () => void;
}

export function CoditAuditPlansGrid({
  currentPlanId = null,
  currentStatus = null,
  freeTrialClaimed = false,
  busy = false,
  onSelectPlan,
  onContactEnterprise,
}: CoditAuditPlansGridProps) {
  return (
    <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-4 items-stretch">
      {CODIT_AUDIT_PLAN_ORDER.map((planId) => {
        const plan = CODIT_AUDIT_PLANS[planId];
        const isPopular = Boolean(plan.mostPopular);
        const isCurrent =
          currentPlanId === planId && currentStatus === 'active';
        const isFreeDisabled = planId === 'free' && freeTrialClaimed;

        let buttonLabel = plan.ctaLabel;
        if (isCurrent) {
          buttonLabel = 'Current Plan';
        } else if (isFreeDisabled) {
          buttonLabel = 'Free Trial Already Used';
        } else if (planId !== 'free') {
          buttonLabel = 'Subscribe via Airtm';
        }

        return (
          <div
            key={plan.id}
            className={`relative bg-[#0a1222] rounded-lg p-6 flex flex-col justify-between gap-6 border transition-colors ${
              isCurrent
                ? 'border-emerald-500/80'
                : isPopular
                  ? 'border-blue-500/80 bg-[#0c162b]'
                  : 'border-[#1a2b47] hover:border-[#2a426b]'
            }`}
          >
            {isPopular && (
              <div className="absolute -top-3 left-5">
                <span className="inline-block px-2.5 py-0.5 text-[11px] font-semibold tracking-wide bg-blue-600 text-white rounded">
                  Most Popular
                </span>
              </div>
            )}

            <div className="space-y-4">
              <div className={isPopular ? 'pt-1' : ''}>
                <h3 className="text-lg font-semibold text-white">{plan.name}</h3>
                <p className="text-xs text-slate-400 mt-1 leading-relaxed">{plan.audience}</p>
              </div>

              <div>
                <p className="text-3xl font-semibold text-white font-mono tabular-nums">
                  {plan.monthlyPriceDisplay}
                  <span className="text-xs font-sans font-normal text-slate-400 ml-1">
                    {plan.priceSuffix}
                  </span>
                </p>
              </div>

              <div className="pt-3 border-t border-[#16243d] space-y-1.5 text-xs font-mono tabular-nums text-slate-300">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500 font-sans">Repositories</span>
                  <span>{formatCoditLimit(plan.maxRepos, 'repo', 'repos')}</span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500 font-sans">LOC / month</span>
                  <span>
                    {plan.maxLocPerMonth < 0
                      ? 'Unlimited'
                      : plan.maxLocPerMonth.toLocaleString()}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-slate-500 font-sans">Audits</span>
                  <span>
                    {plan.maxAudits < 0
                      ? 'Unlimited'
                      : plan.isOneTimeTrial
                        ? '1 (one-time)'
                        : `${plan.maxAudits}/mo`}
                  </span>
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
                        isPopular ? 'text-blue-400' : 'text-emerald-400'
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
                onClick={() => onSelectPlan(plan.id)}
                className={`w-full py-2.5 px-4 text-xs font-semibold rounded-md transition-colors cursor-pointer disabled:opacity-55 disabled:cursor-not-allowed ${
                  isCurrent
                    ? 'bg-emerald-950/60 border border-emerald-700/70 text-emerald-300'
                    : isPopular
                      ? 'bg-blue-600 hover:bg-blue-500 text-white'
                      : planId === 'free'
                        ? 'bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859]'
                        : 'bg-[#122038] hover:bg-[#1a2e50] text-slate-100 border border-[#243859]'
                }`}
              >
                {buttonLabel}
              </button>
              {planId === 'enterprise' && onContactEnterprise && (
                <button
                  type="button"
                  onClick={onContactEnterprise}
                  className="w-full py-1.5 text-[11px] font-medium text-slate-400 hover:text-white transition-colors cursor-pointer"
                >
                  Request Custom Enterprise Quote
                </button>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
