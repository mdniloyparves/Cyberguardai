import { getCurrentPeriodKey, PERIOD_KEY_PATTERN } from './scanQuotaPolicy.ts';
import { SUBSCRIPTION_PLANS, type PlanId } from './types.ts';

export type SubscriptionLifecycleStatus =
  | 'active'
  | 'trial_exhausted'
  | 'pending_provider'
  | 'past_due'
  | 'canceled'
  | 'refunded'
  | 'expired';

export type BillingPaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export type BillingWebhookEventType =
  | 'payment.succeeded'
  | 'payment.failed'
  | 'payment.refunded'
  | 'subscription.renewed'
  | 'subscription.canceled'
  | 'subscription.expired';

export interface BillingSubscriptionSnapshot {
  ownerId: string;
  planId: PlanId;
  status: SubscriptionLifecycleStatus;
  monthlyScanLimit: number;
  scansUsedThisPeriod: number;
  paymentProviderConnected: boolean;
  periodKey?: string;
  currentPeriodEnd?: string | null;
  cancelAtPeriodEnd?: boolean;
  lastPaymentId?: string;
}

const ALLOWED_SUBSCRIPTION_TRANSITIONS: Record<
  SubscriptionLifecycleStatus,
  readonly SubscriptionLifecycleStatus[]
> = {
  active: ['active', 'past_due', 'canceled', 'refunded', 'expired', 'trial_exhausted'],
  trial_exhausted: ['active', 'pending_provider'],
  pending_provider: ['active', 'trial_exhausted', 'canceled', 'expired'],
  past_due: ['active', 'canceled', 'expired', 'refunded'],
  canceled: ['active', 'expired', 'refunded'],
  refunded: ['active', 'trial_exhausted', 'expired'],
  expired: ['active', 'trial_exhausted'],
};

const ALLOWED_PAYMENT_TRANSITIONS: Record<
  BillingPaymentStatus,
  readonly BillingPaymentStatus[]
> = {
  pending_verification: ['approved', 'rejected'],
  approved: ['refunded'],
  rejected: [],
  refunded: [],
};

export function canTransitionSubscriptionStatus(
  from: SubscriptionLifecycleStatus,
  to: SubscriptionLifecycleStatus,
): boolean {
  const allowed = ALLOWED_SUBSCRIPTION_TRANSITIONS[from];
  return Array.isArray(allowed) && allowed.includes(to);
}

export function canTransitionPaymentStatus(
  from: BillingPaymentStatus,
  to: BillingPaymentStatus,
): boolean {
  const allowed = ALLOWED_PAYMENT_TRANSITIONS[from];
  return Array.isArray(allowed) && allowed.includes(to);
}

export function computeNextPeriodEndIso(fromDate = new Date(), cycleDays = 30): string {
  const end = new Date(fromDate.getTime() + cycleDays * 24 * 60 * 60 * 1000);
  return end.toISOString();
}

export function evaluateMonthlyQuotaReset(
  sub: BillingSubscriptionSnapshot,
  now = new Date(),
): {
  eligible: boolean;
  reason: string;
  nextPeriodKey: string;
  nextPeriodEnd: string | null;
  nextScanLimit: number;
  nextScansUsed: number;
} {
  const currentKey = getCurrentPeriodKey(now);

  if (sub.planId === 'free') {
    return {
      eligible: false,
      reason: 'Free trial quota is strictly one-time and never resets monthly.',
      nextPeriodKey: sub.periodKey && PERIOD_KEY_PATTERN.test(sub.periodKey) ? sub.periodKey : currentKey,
      nextPeriodEnd: null,
      nextScanLimit: sub.monthlyScanLimit,
      nextScansUsed: sub.scansUsedThisPeriod,
    };
  }

  if (sub.status !== 'active') {
    return {
      eligible: false,
      reason: `Cannot reset monthly quota while subscription status is "${sub.status}".`,
      nextPeriodKey: sub.periodKey || currentKey,
      nextPeriodEnd: sub.currentPeriodEnd ?? null,
      nextScanLimit: sub.monthlyScanLimit,
      nextScansUsed: sub.scansUsedThisPeriod,
    };
  }

  if (sub.cancelAtPeriodEnd) {
    return {
      eligible: false,
      reason: 'Subscription is scheduled to cancel at period end; renewal quota reset is skipped.',
      nextPeriodKey: sub.periodKey || currentKey,
      nextPeriodEnd: sub.currentPeriodEnd ?? null,
      nextScanLimit: sub.monthlyScanLimit,
      nextScansUsed: sub.scansUsedThisPeriod,
    };
  }

  if (sub.periodKey && PERIOD_KEY_PATTERN.test(sub.periodKey) && sub.periodKey >= currentKey) {
    return {
      eligible: false,
      reason: `Quota for billing period ${currentKey} is already active.`,
      nextPeriodKey: sub.periodKey,
      nextPeriodEnd: sub.currentPeriodEnd ?? null,
      nextScanLimit: sub.monthlyScanLimit,
      nextScansUsed: sub.scansUsedThisPeriod,
    };
  }

  const plan = SUBSCRIPTION_PLANS[sub.planId];
  return {
    eligible: true,
    reason: `Monthly quota reset for ${plan.name} (${currentKey}).`,
    nextPeriodKey: currentKey,
    nextPeriodEnd: computeNextPeriodEndIso(now),
    nextScanLimit: plan.monthlyScanLimit,
    nextScansUsed: 0,
  };
}

export function applyLifecycleEventToSubscription(
  current: BillingSubscriptionSnapshot,
  eventType: BillingWebhookEventType,
  options: {
    planId?: PlanId;
    paymentId?: string;
    now?: Date;
  } = {},
):
  | { ok: true; next: BillingSubscriptionSnapshot; actionSummary: string }
  | { ok: false; reason: string } {
  const now = options.now ?? new Date();
  const targetPlanId: PlanId = options.planId ?? current.planId;
  const plan = SUBSCRIPTION_PLANS[targetPlanId];

  if (eventType === 'payment.succeeded' || eventType === 'subscription.renewed') {
    if (targetPlanId === 'free') {
      return { ok: false, reason: 'Paid activation or renewal requires a paid plan (pro or business).' };
    }
    if (!canTransitionSubscriptionStatus(current.status, 'active')) {
      return { ok: false, reason: `Illegal transition from "${current.status}" to "active".` };
    }
    return {
      ok: true,
      next: {
        ...current,
        planId: targetPlanId,
        status: 'active',
        monthlyScanLimit: plan.monthlyScanLimit,
        scansUsedThisPeriod: 0,
        paymentProviderConnected: true,
        periodKey: getCurrentPeriodKey(now),
        currentPeriodEnd: computeNextPeriodEndIso(now),
        cancelAtPeriodEnd: false,
        ...(options.paymentId ? { lastPaymentId: options.paymentId } : {}),
      },
      actionSummary:
        eventType === 'subscription.renewed'
          ? `Renewed ${plan.name} and reset monthly scan quota to 0/${plan.monthlyScanLimit}.`
          : `Activated ${plan.name} after verified payment (${plan.monthlyScanLimit} scans/month).`,
    };
  }

  if (eventType === 'payment.failed') {
    if (!canTransitionSubscriptionStatus(current.status, 'past_due')) {
      return { ok: false, reason: `Illegal transition from "${current.status}" to "past_due".` };
    }
    return {
      ok: true,
      next: {
        ...current,
        status: 'past_due',
      },
      actionSummary: 'Marked subscription past_due due to failed payment notification.',
    };
  }

  if (eventType === 'subscription.canceled') {
    if (current.planId === 'free') {
      return { ok: false, reason: 'Free trial subscriptions cannot be canceled for renewal.' };
    }
    if (!canTransitionSubscriptionStatus(current.status, 'canceled')) {
      return { ok: false, reason: `Illegal transition from "${current.status}" to "canceled".` };
    }
    return {
      ok: true,
      next: {
        ...current,
        status: 'canceled',
        cancelAtPeriodEnd: true,
      },
      actionSummary: `Subscription canceled. Auto-renewal disabled for ${plan.name}.`,
    };
  }

  if (eventType === 'payment.refunded') {
    if (!canTransitionSubscriptionStatus(current.status, 'refunded')) {
      return { ok: false, reason: `Illegal transition from "${current.status}" to "refunded".` };
    }
    return {
      ok: true,
      next: {
        ...current,
        status: 'refunded',
        monthlyScanLimit: 0,
        cancelAtPeriodEnd: true,
        ...(options.paymentId ? { lastPaymentId: options.paymentId } : {}),
      },
      actionSummary: 'Payment refunded; paid quota access revoked.',
    };
  }

  if (eventType === 'subscription.expired') {
    if (!canTransitionSubscriptionStatus(current.status, 'expired')) {
      return { ok: false, reason: `Illegal transition from "${current.status}" to "expired".` };
    }
    return {
      ok: true,
      next: {
        ...current,
        status: 'expired',
        monthlyScanLimit: 0,
      },
      actionSummary: 'Subscription expired; scan quota suspended until renewal.',
    };
  }

  return { ok: false, reason: `Unsupported billing event type: ${String(eventType)}` };
}

export function isExpectedPlanAmountUsd(planId: PlanId, amountUsd: number): boolean {
  if (planId !== 'pro' && planId !== 'business') return false;
  return SUBSCRIPTION_PLANS[planId].monthlyPriceUsd === amountUsd;
}
