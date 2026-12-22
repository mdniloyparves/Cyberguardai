import type { PlanId } from './types.ts';

export interface QuotaSubscriptionState {
  ownerId: string;
  planId: PlanId;
  status: 'active' | 'trial_exhausted' | 'pending_provider' | 'past_due' | 'canceled' | 'refunded' | 'expired';
  monthlyScanLimit: number;
  scansUsedThisPeriod: number;
  paymentProviderConnected: boolean;
  lastScanId?: string;
  periodKey?: string;
}

export const PERIOD_KEY_PATTERN = /^[0-9]{4}-(0[1-9]|1[0-2])$/;

export function getCurrentPeriodKey(date = new Date()): string {
  const year = date.getUTCFullYear();
  const month = String(date.getUTCMonth() + 1).padStart(2, '0');
  return `${year}-${month}`;
}

export function evaluateSubscriptionQuota(sub: QuotaSubscriptionState | null): {
  allowed: boolean;
  code: 'ok' | 'missing_subscription' | 'trial_exhausted' | 'inactive' | 'quota_exceeded';
  message: string;
} {
  if (!sub) {
    return {
      allowed: false,
      code: 'missing_subscription',
      message:
        'No active subscription found for this account. Please sign out and sign back in to initialize your account.',
    };
  }
  if (sub.status === 'trial_exhausted') {
    return {
      allowed: false,
      code: 'trial_exhausted',
      message:
        'Free trial already used for this user ID or email. Upgrade to Pro or Business via Airtm (mdniloyparves76@gmail.com) to run scans.',
    };
  }
  if (sub.status !== 'active') {
    return {
      allowed: false,
      code: 'inactive',
      message: `Your subscription is currently ${sub.status}. Please contact support or renew your plan to continue scanning.`,
    };
  }
  if (!Number.isInteger(sub.monthlyScanLimit) || !Number.isInteger(sub.scansUsedThisPeriod)) {
    return {
      allowed: false,
      code: 'inactive',
      message: 'Subscription quota state is invalid. Please contact support to verify your account.',
    };
  }
  if (sub.scansUsedThisPeriod >= sub.monthlyScanLimit) {
    return {
      allowed: false,
      code: 'quota_exceeded',
      message: `Monthly scan quota reached (${sub.scansUsedThisPeriod}/${sub.monthlyScanLimit}). Upgrade your plan via Airtm to continue scanning.`,
    };
  }
  return { allowed: true, code: 'ok', message: 'Quota available.' };
}
