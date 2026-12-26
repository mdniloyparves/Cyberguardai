import type { CloudGuardProvider } from './cloudGuard';
import {
  CLOUDGUARD_COMPLIANCE_CONTROLS,
  CLOUDGUARD_PROVIDERS,
  computeMultiCloudCompliancePercentage,
  computeProviderCompliance,
  getControlStatus,
  type CloudGuardComplianceStateMap,
} from './cloudGuardCompliance';

export type CloudGuardAnalyticsRange = '7d' | '30d' | '90d';
export type CloudGuardAnalyticsProviderFilter = 'all' | CloudGuardProvider;

export interface CloudGuardTrendPoint {
  dateLabel: string;
  isoDate: string;
  overallScore: number;
  cisScore: number;
  soc2Score: number;
  awsScore: number;
  azureScore: number;
  gcpScore: number;
  criticalVulns: number;
  highVulns: number;
  mediumVulns: number;
  totalVulns: number;
  resolvedVulns: number;
}

export interface CloudGuardAnalyticsSummary {
  latestCompliance: number;
  complianceDelta: number;
  openVulns: number;
  vulnDelta: number;
  criticalOpen: number;
  highOpen: number;
  mediumOpen: number;
  resolvedTotal: number;
  riskIndex: number;
  riskLabel: 'Low' | 'Moderate' | 'Elevated' | 'High';
}

export interface CloudGuardRiskSnapshot {
  id: string;
  recordedAtIso: string;
  label: string;
  overallCompliance: number;
  cisCompliance: number;
  soc2Compliance: number;
  awsCompliance: number;
  azureCompliance: number;
  gcpCompliance: number;
  openVulns: number;
  criticalOpen: number;
  highOpen: number;
  mediumOpen: number;
  riskIndex: number;
}

const MONTH_SHORT = [
  'Jan',
  'Feb',
  'Mar',
  'Apr',
  'May',
  'Jun',
  'Jul',
  'Aug',
  'Sep',
  'Oct',
  'Nov',
  'Dec',
] as const;

function clampPercent(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

function formatShortDate(date: Date): string {
  return `${MONTH_SHORT[date.getUTCMonth()]} ${date.getUTCDate()}`;
}

function getRangeConfig(range: CloudGuardAnalyticsRange): { points: number; stepDays: number } {
  if (range === '7d') return { points: 7, stepDays: 1 };
  if (range === '30d') return { points: 10, stepDays: 3 };
  return { points: 12, stepDays: 7 };
}

function countOpenBySeverity(
  state: CloudGuardComplianceStateMap,
  providerFilter: CloudGuardAnalyticsProviderFilter,
): { critical: number; high: number; medium: number } {
  const providers: readonly CloudGuardProvider[] =
    providerFilter === 'all' ? CLOUDGUARD_PROVIDERS : [providerFilter];

  let critical = 0;
  let high = 0;
  let medium = 0;

  for (const control of CLOUDGUARD_COMPLIANCE_CONTROLS) {
    for (const provider of providers) {
      const status = getControlStatus(state, control, provider);
      if (status === 'fail' || status === 'in_progress') {
        if (control.severity === 'critical') critical += 1;
        else if (control.severity === 'high') high += 1;
        else medium += 1;
      }
    }
  }

  return { critical, high, medium };
}

function computeRiskIndex(
  compliancePercent: number,
  criticalOpen: number,
  highOpen: number,
  mediumOpen: number,
): number {
  const weightedFindings = criticalOpen * 6 + highOpen * 3 + mediumOpen * 1.5;
  const raw = Math.round(weightedFindings * 0.55 + (100 - compliancePercent) * 0.75);
  return clampPercent(raw);
}

export function getRiskLabel(riskIndex: number): CloudGuardAnalyticsSummary['riskLabel'] {
  if (riskIndex < 25) return 'Low';
  if (riskIndex < 45) return 'Moderate';
  if (riskIndex < 68) return 'Elevated';
  return 'High';
}

/**
 * Builds a deterministic historical compliance and vulnerability trend series
 * anchored at the final point (`Today`) to the current CIS & SOC 2 Matrix state.
 */
export function buildCloudGuardTrendSeries(
  range: CloudGuardAnalyticsRange,
  complianceState: CloudGuardComplianceStateMap,
  providerFilter: CloudGuardAnalyticsProviderFilter = 'all',
  anchorDate: Date = new Date(),
): CloudGuardTrendPoint[] {
  const { points, stepDays } = getRangeConfig(range);

  const awsCurrent = computeProviderCompliance(
    CLOUDGUARD_COMPLIANCE_CONTROLS,
    complianceState,
    'aws',
    'all',
  ).percentage;
  const azureCurrent = computeProviderCompliance(
    CLOUDGUARD_COMPLIANCE_CONTROLS,
    complianceState,
    'azure',
    'all',
  ).percentage;
  const gcpCurrent = computeProviderCompliance(
    CLOUDGUARD_COMPLIANCE_CONTROLS,
    complianceState,
    'gcp',
    'all',
  ).percentage;

  const overallCurrent =
    providerFilter === 'all'
      ? computeMultiCloudCompliancePercentage(
          CLOUDGUARD_COMPLIANCE_CONTROLS,
          complianceState,
          'all',
        )
      : computeProviderCompliance(
          CLOUDGUARD_COMPLIANCE_CONTROLS,
          complianceState,
          providerFilter,
          'all',
        ).percentage;

  const cisCurrent =
    providerFilter === 'all'
      ? computeMultiCloudCompliancePercentage(
          CLOUDGUARD_COMPLIANCE_CONTROLS,
          complianceState,
          'cis',
        )
      : computeProviderCompliance(
          CLOUDGUARD_COMPLIANCE_CONTROLS,
          complianceState,
          providerFilter,
          'cis',
        ).percentage;

  const soc2Current =
    providerFilter === 'all'
      ? computeMultiCloudCompliancePercentage(
          CLOUDGUARD_COMPLIANCE_CONTROLS,
          complianceState,
          'soc2',
        )
      : computeProviderCompliance(
          CLOUDGUARD_COMPLIANCE_CONTROLS,
          complianceState,
          providerFilter,
          'soc2',
        ).percentage;

  const currentVulns = countOpenBySeverity(complianceState, providerFilter);

  // Larger historical drift for longer windows so remediation trend reads clearly
  const driftScale = range === '7d' ? 0.45 : range === '30d' ? 1.0 : 1.55;
  const scaleFactor = providerFilter === 'all' ? 3 : 1;

  const baseUtc = Date.UTC(
    anchorDate.getUTCFullYear(),
    anchorDate.getUTCMonth(),
    anchorDate.getUTCDate(),
  );

  const series: CloudGuardTrendPoint[] = [];

  for (let i = 0; i < points; i += 1) {
    const stepsFromEnd = points - 1 - i;
    const progress = points === 1 ? 1 : i / (points - 1);
    const remaining = 1 - progress;
    const pointDate = new Date(baseUtc - stepsFromEnd * stepDays * 86_400_000);

    // Subtle deterministic ripple for non-final points (zero at anchor point)
    const wave = stepsFromEnd === 0 ? 0 : Math.round(Math.sin(i * 1.45 + 0.6) * 1.8);
    const waveAlt = stepsFromEnd === 0 ? 0 : Math.round(Math.cos(i * 1.2 + 0.4) * 1.6);

    const awsScore = clampPercent(awsCurrent - remaining * 11 * driftScale + wave);
    const azureScore = clampPercent(azureCurrent - remaining * 13 * driftScale - waveAlt);
    const gcpScore = clampPercent(gcpCurrent - remaining * 14 * driftScale + waveAlt);

    const overallScore =
      stepsFromEnd === 0
        ? overallCurrent
        : clampPercent(overallCurrent - remaining * 12.5 * driftScale + wave);

    const cisScore =
      stepsFromEnd === 0
        ? cisCurrent
        : clampPercent(cisCurrent - remaining * 13.5 * driftScale + waveAlt);

    const soc2Score =
      stepsFromEnd === 0
        ? soc2Current
        : clampPercent(soc2Current - remaining * 11.5 * driftScale - wave);

    const criticalVulns =
      stepsFromEnd === 0
        ? currentVulns.critical
        : Math.max(
            0,
            currentVulns.critical + Math.round(remaining * 2.2 * driftScale * scaleFactor + (i % 3 === 0 ? 1 : 0)),
          );
    const highVulns =
      stepsFromEnd === 0
        ? currentVulns.high
        : Math.max(
            0,
            currentVulns.high + Math.round(remaining * 3.1 * driftScale * scaleFactor + Math.abs(wave) * 0.4),
          );
    const mediumVulns =
      stepsFromEnd === 0
        ? currentVulns.medium
        : Math.max(
            0,
            currentVulns.medium + Math.round(remaining * 2.6 * driftScale * scaleFactor),
          );

    const totalVulns = criticalVulns + highVulns + mediumVulns;
    const resolvedVulns = Math.max(
      0,
      Math.round((0.8 + progress * 1.4) * driftScale * scaleFactor + (i % 2 === 0 ? 1 : 0)),
    );

    series.push({
      dateLabel: stepsFromEnd === 0 ? 'Today' : formatShortDate(pointDate),
      isoDate: pointDate.toISOString().slice(0, 10),
      overallScore,
      cisScore,
      soc2Score,
      awsScore,
      azureScore,
      gcpScore,
      criticalVulns,
      highVulns,
      mediumVulns,
      totalVulns,
      resolvedVulns,
    });
  }

  return series;
}

export function computeCloudGuardAnalyticsSummary(
  series: readonly CloudGuardTrendPoint[],
): CloudGuardAnalyticsSummary {
  if (series.length === 0) {
    return {
      latestCompliance: 0,
      complianceDelta: 0,
      openVulns: 0,
      vulnDelta: 0,
      criticalOpen: 0,
      highOpen: 0,
      mediumOpen: 0,
      resolvedTotal: 0,
      riskIndex: 0,
      riskLabel: 'Low',
    };
  }
  const first = series[0];
  const last = series[series.length - 1];
  const resolvedTotal = series.reduce((sum, pt) => sum + pt.resolvedVulns, 0);
  const riskIndex = computeRiskIndex(
    last.overallScore,
    last.criticalVulns,
    last.highVulns,
    last.mediumVulns,
  );

  return {
    latestCompliance: last.overallScore,
    complianceDelta: last.overallScore - first.overallScore,
    openVulns: last.totalVulns,
    vulnDelta: last.totalVulns - first.totalVulns,
    criticalOpen: last.criticalVulns,
    highOpen: last.highVulns,
    mediumOpen: last.mediumVulns,
    resolvedTotal,
    riskIndex,
    riskLabel: getRiskLabel(riskIndex),
  };
}

function escapeCsvCell(value: string): string {
  const neutralized = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  if (/[",\r\n]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

export function buildAnalyticsCsv(series: readonly CloudGuardTrendPoint[]): string {
  const header = [
    'Date',
    'Overall Compliance %',
    'CIS Benchmark %',
    'SOC 2 Type II %',
    'AWS %',
    'Azure %',
    'GCP %',
    'Critical Open',
    'High Open',
    'Medium Open',
    'Total Open',
    'Resolved',
  ];
  const rows = series.map((pt) => [
    pt.isoDate,
    String(pt.overallScore),
    String(pt.cisScore),
    String(pt.soc2Score),
    String(pt.awsScore),
    String(pt.azureScore),
    String(pt.gcpScore),
    String(pt.criticalVulns),
    String(pt.highVulns),
    String(pt.mediumVulns),
    String(pt.totalVulns),
    String(pt.resolvedVulns),
  ]);
  return [header, ...rows].map((row) => row.map(escapeCsvCell).join(',')).join('\n');
}
