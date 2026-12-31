export type AlertSeverityLevel = 'critical' | 'high' | 'medium';
export type AudioThresholdLevel = AlertSeverityLevel | 'off';

export interface ThreatAlertSources {
  agentShield: boolean;
  threatCenter: boolean;
  coreScans: boolean;
  attackSurface: boolean;
}

export interface ThreatAlertSettings {
  notificationMinSeverity: AlertSeverityLevel;
  audioMinSeverity: AudioThresholdLevel;
  minExposureCount: number;
  minRiskScore: number;
  audioCooldownSeconds: number;
  enabledSources: ThreatAlertSources;
}

const STORAGE_PREFIX = 'cg_threat_alert_settings_v1_';

export const DEFAULT_THREAT_ALERT_SETTINGS: ThreatAlertSettings = {
  notificationMinSeverity: 'critical',
  audioMinSeverity: 'critical',
  minExposureCount: 1,
  minRiskScore: 70,
  audioCooldownSeconds: 3,
  enabledSources: {
    agentShield: true,
    threatCenter: true,
    coreScans: true,
    attackSurface: true,
  },
};

const SEVERITY_RANK: Record<AlertSeverityLevel, number> = {
  medium: 1,
  high: 2,
  critical: 3,
};

export function meetsSeverityThreshold(
  severity: AlertSeverityLevel,
  minSeverity: AlertSeverityLevel,
): boolean {
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[minSeverity];
}

export function meetsAudioThreshold(
  severity: AlertSeverityLevel,
  audioThreshold: AudioThresholdLevel,
): boolean {
  if (audioThreshold === 'off') return false;
  return SEVERITY_RANK[severity] >= SEVERITY_RANK[audioThreshold];
}

function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  if (typeof value !== 'number' || !Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, Math.round(value)));
}

function isSeverity(val: unknown): val is AlertSeverityLevel {
  return val === 'critical' || val === 'high' || val === 'medium';
}

function isAudioThreshold(val: unknown): val is AudioThresholdLevel {
  return val === 'off' || isSeverity(val);
}

export function sanitizeThreatAlertSettings(raw: unknown): ThreatAlertSettings {
  if (!raw || typeof raw !== 'object') return DEFAULT_THREAT_ALERT_SETTINGS;
  const obj = raw as Partial<ThreatAlertSettings>;
  const sources = (obj.enabledSources && typeof obj.enabledSources === 'object'
    ? obj.enabledSources
    : {}) as Partial<ThreatAlertSources>;

  return {
    notificationMinSeverity: isSeverity(obj.notificationMinSeverity)
      ? obj.notificationMinSeverity
      : DEFAULT_THREAT_ALERT_SETTINGS.notificationMinSeverity,
    audioMinSeverity: isAudioThreshold(obj.audioMinSeverity)
      ? obj.audioMinSeverity
      : DEFAULT_THREAT_ALERT_SETTINGS.audioMinSeverity,
    minExposureCount: clampInt(
      obj.minExposureCount,
      1,
      20,
      DEFAULT_THREAT_ALERT_SETTINGS.minExposureCount,
    ),
    minRiskScore: clampInt(
      obj.minRiskScore,
      0,
      100,
      DEFAULT_THREAT_ALERT_SETTINGS.minRiskScore,
    ),
    audioCooldownSeconds: clampInt(
      obj.audioCooldownSeconds,
      1,
      60,
      DEFAULT_THREAT_ALERT_SETTINGS.audioCooldownSeconds,
    ),
    enabledSources: {
      agentShield:
        typeof sources.agentShield === 'boolean'
          ? sources.agentShield
          : DEFAULT_THREAT_ALERT_SETTINGS.enabledSources.agentShield,
      threatCenter:
        typeof sources.threatCenter === 'boolean'
          ? sources.threatCenter
          : DEFAULT_THREAT_ALERT_SETTINGS.enabledSources.threatCenter,
      coreScans:
        typeof sources.coreScans === 'boolean'
          ? sources.coreScans
          : DEFAULT_THREAT_ALERT_SETTINGS.enabledSources.coreScans,
      attackSurface:
        typeof sources.attackSurface === 'boolean'
          ? sources.attackSurface
          : DEFAULT_THREAT_ALERT_SETTINGS.enabledSources.attackSurface,
    },
  };
}

export function loadThreatAlertSettings(uid: string | null): ThreatAlertSettings {
  if (!uid) return DEFAULT_THREAT_ALERT_SETTINGS;
  try {
    const raw = window.localStorage.getItem(`${STORAGE_PREFIX}${uid}`);
    if (!raw) return DEFAULT_THREAT_ALERT_SETTINGS;
    return sanitizeThreatAlertSettings(JSON.parse(raw));
  } catch {
    return DEFAULT_THREAT_ALERT_SETTINGS;
  }
}

export function saveThreatAlertSettings(uid: string | null, settings: ThreatAlertSettings): void {
  if (!uid) return;
  try {
    const safe = sanitizeThreatAlertSettings(settings);
    window.localStorage.setItem(`${STORAGE_PREFIX}${uid}`, JSON.stringify(safe));
  } catch {
    // Ignore storage write failures in restricted browsing modes
  }
}
