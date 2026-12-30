import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Bot,
  Check,
  Code2,
  Copy,
  Download,
  FileText,
  Gauge,
  Globe,
  KeyRound,
  Pencil,
  Play,
  Plus,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
  Users,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  BOTBLOCKER_ATTACK_PRESETS,
  BOTBLOCKER_MAX_CUSTOM_RULES,
  BOTBLOCKER_RULE_CATALOG,
  BOTBLOCKER_SEED_THREATS,
  buildBotBlockerApiKeyValue,
  buildBotBlockerCsv,
  buildBotBlockerSnippet,
  createDefaultBotBlockerRules,
  createDefaultBotBlockerWebhookConfig,
  createInitialTrafficSeries,
  createSeedCustomRules,
  evaluateSimulatedAttack,
  evaluateWebhookDispatchPolicy,
  generateBotBlockerKeyPrefix,
  type BotAttackPreset,
  type BotBlockerAction,
  type BotBlockerAlertMessageInput,
  type BotBlockerBotType,
  type BotBlockerCustomRule,
  type BotBlockerRules,
  type BotBlockerThreatRow,
  type BotBlockerTrafficPoint,
  type BotBlockerWebhookConfig,
} from '../../shared/botBlocker';
import { useAuth } from '../contexts/AuthContext';
import { exportBotBlockerReportPdf } from '../services/botBlockerReportPdf';
import {
  getBotBlockerAuthHeader,
  getBotBlockerRuleConfig,
  revokeBotBlockerApiKey,
  saveBotBlockerApiKeyRecord,
  saveBotBlockerRules,
  subscribeUserBotBlockerApiKeys,
  writeBotBlockerAuditLog,
  type BotBlockerApiKeyDoc,
} from '../services/botBlockerService';
import { BotBlockerRuleBuilderModal } from './BotBlockerRuleBuilderModal';
import {
  BotBlockerWebhookPanel,
  type BotBlockerWebhookDelivery,
} from './BotBlockerWebhookPanel';

export interface BotBlockerWorkspaceProps {
  mode: 'demo' | 'live';
  planLabel?: string;
  requestLimitLabel?: string;
  autoSimulateOnMount?: boolean;
}

interface SimulationBanner {
  presetLabel: string;
  botType: BotBlockerBotType;
  requestCount: number;
  blockedCount: number;
  challengedCount: number;
  rateLimitedCount: number;
  passedCount: number;
  primaryAction: BotBlockerAction;
  effectiveScore: number;
  ruleActive: boolean;
}

const ACTION_TEXT_COLOR: Record<BotBlockerAction, string> = {
  Blocked: 'text-[#EF4444]',
  Challenged: 'text-amber-400',
  'Rate-Limited': 'text-[#06B6D4]',
};

const ACTION_DOT_COLOR: Record<BotBlockerAction, string> = {
  Blocked: 'bg-[#EF4444]',
  Challenged: 'bg-amber-400',
  'Rate-Limited': 'bg-[#06B6D4]',
};

const BOT_TYPE_OPTIONS: readonly ('All' | BotBlockerBotType)[] = [
  'All',
  'Credential Stuffing',
  'Scraper Bot',
  'Carding Bot',
  'DDoS Flood',
  'Headless Browser',
];

const ACTION_OPTIONS: readonly ('All' | BotBlockerAction)[] = [
  'All',
  'Blocked',
  'Challenged',
  'Rate-Limited',
];

function formatClockLabel(): string {
  const now = new Date();
  const hh = String(now.getHours()).padStart(2, '0');
  const mm = String(now.getMinutes()).padStart(2, '0');
  const ss = String(now.getSeconds()).padStart(2, '0');
  return `${hh}:${mm}:${ss}`;
}

export function BotBlockerWorkspace({
  mode,
  planLabel = 'Live Demo',
  requestLimitLabel,
  autoSimulateOnMount = false,
}: BotBlockerWorkspaceProps) {
  const { user } = useAuth();
  const [rules, setRules] = useState<BotBlockerRules>(() => createDefaultBotBlockerRules());
  const [traffic, setTraffic] = useState<BotBlockerTrafficPoint[]>(() =>
    createInitialTrafficSeries(),
  );
  const [threats, setThreats] = useState<BotBlockerThreatRow[]>(() => [...BOTBLOCKER_SEED_THREATS]);
  const [totalInspected, setTotalInspected] = useState(148_420);
  const [totalBlocked, setTotalBlocked] = useState(13_730);
  const [avgScore, setAvgScore] = useState(89);

  const [typeFilter, setTypeFilter] = useState<'All' | BotBlockerBotType>('All');
  const [actionFilter, setActionFilter] = useState<'All' | BotBlockerAction>('All');

  const [simulatingId, setSimulatingId] = useState<string | null>(null);
  const [simBanner, setSimBanner] = useState<SimulationBanner | null>(null);
  const [ruleNotice, setRuleNotice] = useState<string | null>(null);
  const [customRules, setCustomRules] = useState<BotBlockerCustomRule[]>(() =>
    createSeedCustomRules(),
  );
  const [ruleModalOpen, setRuleModalOpen] = useState(false);
  const [editingRule, setEditingRule] = useState<BotBlockerCustomRule | null>(null);
  const [webhookConfig, setWebhookConfig] = useState<BotBlockerWebhookConfig>(() =>
    createDefaultBotBlockerWebhookConfig(),
  );
  const [webhookBusy, setWebhookBusy] = useState(false);
  const [webhookNotice, setWebhookNotice] = useState<string | null>(null);
  const [webhookDeliveries, setWebhookDeliveries] = useState<BotBlockerWebhookDelivery[]>([]);
  const [sentWebhookTimestamps, setSentWebhookTimestamps] = useState<number[]>([]);
  const [digestQueue, setDigestQueue] = useState<BotBlockerAlertMessageInput[]>([]);

  const [siteDomain, setSiteDomain] = useState('shop.example.com');
  const [keyLabel, setKeyLabel] = useState('Production Checkout & Login');
  const [activeRawKey, setActiveRawKey] = useState<string>('bb-live-demo92a7x4k8p1m5q3z6');
  const [savedKeys, setSavedKeys] = useState<BotBlockerApiKeyDoc[]>([]);
  const [keyBusy, setKeyBusy] = useState(false);
  const [copiedKey, setCopiedKey] = useState(false);
  const [copiedSnippet, setCopiedSnippet] = useState(false);
  const [keyNotice, setKeyNotice] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<'csv' | 'pdf' | null>(null);

  const mountedAutoRanRef = useRef(false);

  // Load persisted rules, custom rules, webhook config & API keys in live mode
  useEffect(() => {
    if (mode !== 'live' || !user?.uid) return;
    let cancelled = false;
    void getBotBlockerRuleConfig(user.uid).then((loaded) => {
      if (!cancelled) {
        setRules(loaded.rules);
        setCustomRules(loaded.customRules);
        setWebhookConfig(loaded.webhookConfig);
      }
    });
    const unsub = subscribeUserBotBlockerApiKeys(user.uid, (docs) => {
      if (!cancelled) setSavedKeys(docs);
    });
    return () => {
      cancelled = true;
      unsub();
    };
  }, [mode, user?.uid]);

  // Subtle live telemetry pulse for real-time traffic chart feel
  useEffect(() => {
    const id = window.setInterval(() => {
      setTraffic((prev) => {
        if (prev.length === 0) return prev;
        const last = prev[prev.length - 1];
        const nextHuman = Math.max(200, last.human + Math.round((Math.random() - 0.45) * 140));
        const nextCred = Math.max(20, last.credentialStuffing + Math.round((Math.random() - 0.48) * 30));
        const nextScrape = Math.max(40, last.scrapers + Math.round((Math.random() - 0.48) * 35));
        const nextCard = Math.max(8, last.carding + Math.round((Math.random() - 0.5) * 14));
        const nextDdos = Math.max(10, last.ddos + Math.round((Math.random() - 0.5) * 18));
        const nextPoint: BotBlockerTrafficPoint = {
          time: formatClockLabel(),
          human: nextHuman,
          credentialStuffing: nextCred,
          scrapers: nextScrape,
          carding: nextCard,
          ddos: nextDdos,
          totalBots: nextCred + nextScrape + nextCard + nextDdos,
        };
        return [...prev.slice(-11), nextPoint];
      });
    }, 5000);
    return () => window.clearInterval(id);
  }, []);

  const activeRuleCount = useMemo(
    () => Object.values(rules).filter(Boolean).length,
    [rules],
  );

  const filteredThreats = useMemo(() => {
    return threats.filter((row) => {
      if (typeFilter !== 'All' && row.botType !== typeFilter) return false;
      if (actionFilter !== 'All' && row.action !== actionFilter) return false;
      return true;
    });
  }, [threats, typeFilter, actionFilter]);

  const snippet = useMemo(
    () => buildBotBlockerSnippet(activeRawKey, siteDomain),
    [activeRawKey, siteDomain],
  );

  const runSimulation = async (preset: BotAttackPreset) => {
    if (simulatingId) return;
    setSimulatingId(preset.id);

    // Try authenticated API endpoint in live mode with deterministic local fallback
    let result = evaluateSimulatedAttack(preset, rules);
    if (mode === 'live' && user?.uid) {
      try {
        const authHeader = await getBotBlockerAuthHeader();
        const res = await fetch('/api/botblocker/simulate', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...authHeader },
          body: JSON.stringify({ presetId: preset.id, rules }),
        });
        if (res.ok) {
          const data = (await res.json()) as { result?: typeof result };
          if (data.result) result = data.result;
        }
      } catch {
        // Fallback already computed deterministically
      }
      void writeBotBlockerAuditLog({
        ownerId: user.uid,
        actorEmail: user.email || '',
        eventType: 'botblocker_attack_simulated',
        targetResource: preset.endpoint,
        details: `Simulated ${preset.requestCount} ${preset.botType} requests (${result.blockedCount} blocked, ${result.challengedCount} challenged).`,
      });
    }

    // Small staged visual delay to show real-time detection
    await new Promise((r) => window.setTimeout(r, 380));

    const mitigatedTotal =
      result.blockedCount + result.challengedCount + result.rateLimitedCount;

    setTotalInspected((n) => n + preset.requestCount);
    setTotalBlocked((n) => n + mitigatedTotal);
    setAvgScore((prev) => Math.round((prev * 3 + result.effectiveScore) / 4));

    const spikeCred = preset.botType === 'Credential Stuffing' ? preset.requestCount : 90;
    const spikeScrape = preset.botType === 'Scraper Bot' ? preset.requestCount : 130;
    const spikeCard = preset.botType === 'Carding Bot' ? preset.requestCount : 24;
    const spikeDdos = preset.botType === 'DDoS Flood' ? preset.requestCount : 35;

    setTraffic((prev) => [
      ...prev.slice(-11),
      {
        time: `${formatClockLabel()}`,
        human: 980,
        credentialStuffing: spikeCred,
        scrapers: spikeScrape,
        carding: spikeCard,
        ddos: spikeDdos,
        totalBots: spikeCred + spikeScrape + spikeCard + spikeDdos,
      },
    ]);

    const octets = preset.ip.split('.');
    const randLast = Math.floor(10 + Math.random() * 235);
    const liveIp = `${octets[0]}.${octets[1]}.${octets[2]}.${randLast}`;

    const newRow: BotBlockerThreatRow = {
      id: `sim-${Date.now()}`,
      ip: liveIp,
      countryCode: preset.countryCode,
      countryFlag: preset.countryFlag,
      countryName: preset.countryName,
      botType: preset.botType,
      threatScore: result.effectiveScore,
      action: result.primaryAction,
      endpoint: preset.endpoint,
      requestsBlocked: mitigatedTotal,
      timeLabel: 'Just now',
    };
    setThreats((prev) => [newRow, ...prev].slice(0, 14));

    setSimBanner({
      presetLabel: preset.label,
      botType: preset.botType,
      requestCount: preset.requestCount,
      blockedCount: result.blockedCount,
      challengedCount: result.challengedCount,
      rateLimitedCount: result.rateLimitedCount,
      passedCount: result.passedCount,
      primaryAction: result.primaryAction,
      effectiveScore: result.effectiveScore,
      ruleActive: rules[preset.requiredRule],
    });

    if (
      webhookConfig.enabled &&
      webhookConfig.autoDispatch &&
      webhookConfig.events.includes('attack_spike_detected') &&
      result.effectiveScore >= webhookConfig.minThreatScore
    ) {
      void handleDispatchWebhookAlert(webhookConfig, {
        eventType: 'attack_spike_detected',
        severity: result.effectiveScore >= 90 ? 'critical' : 'high',
        title: `${preset.requestCount.toLocaleString()} ${preset.botType} Requests Mitigated`,
        summary: `BotBlocker AI mitigated ${mitigatedTotal.toLocaleString()} of ${preset.requestCount.toLocaleString()} automated requests targeting ${preset.endpoint}.`,
        botType: preset.botType,
        ip: liveIp,
        endpoint: preset.endpoint,
        threatScore: result.effectiveScore,
        requestsBlocked: mitigatedTotal,
        channelLabel: webhookConfig.channelLabel,
        mentionTag: webhookConfig.mentionTag,
      });
    }

    setSimulatingId(null);
  };

  useEffect(() => {
    if (autoSimulateOnMount && !mountedAutoRanRef.current) {
      mountedAutoRanRef.current = true;
      void runSimulation(BOTBLOCKER_ATTACK_PRESETS[0]);
    }
  }, [autoSimulateOnMount]);

  const handleToggleRule = async (key: keyof BotBlockerRules, title: string) => {
    const nextRules: BotBlockerRules = { ...rules, [key]: !rules[key] };
    setRules(nextRules);
    setRuleNotice(`${title} ${nextRules[key] ? 'enabled' : 'disabled'}.`);
    if (mode === 'live' && user?.uid) {
      try {
        await saveBotBlockerRules({
          uid: user.uid,
          email: user.email || '',
          rules: nextRules,
          customRules,
          webhookConfig,
          changedLabel: title,
        });
      } catch {
        // Keep local toggle responsive; show concise notice
        setRuleNotice(`${title} updated locally (sign in with verified session to sync).`);
      }
    }
  };

  const openNewRuleModal = () => {
    setEditingRule(null);
    setRuleModalOpen(true);
  };

  const openEditRuleModal = (rule: BotBlockerCustomRule) => {
    setEditingRule(rule);
    setRuleModalOpen(true);
  };

  const handleSaveCustomRule = async (savedRule: BotBlockerCustomRule) => {
    const exists = customRules.some((r) => r.id === savedRule.id);
    if (!exists && customRules.length >= BOTBLOCKER_MAX_CUSTOM_RULES) {
      setRuleNotice(`Maximum of ${BOTBLOCKER_MAX_CUSTOM_RULES} custom rules reached.`);
      return;
    }
    const nextCustomRules = exists
      ? customRules.map((r) => (r.id === savedRule.id ? savedRule : r))
      : [savedRule, ...customRules];
    setCustomRules(nextCustomRules);
    setRuleNotice(
      `Custom rule "${savedRule.name}" ${exists ? 'updated' : 'created'} (${savedRule.action}).`,
    );

    if (mode === 'live' && user?.uid) {
      try {
        await saveBotBlockerRules({
          uid: user.uid,
          email: user.email || '',
          rules,
          customRules: nextCustomRules,
          webhookConfig,
          changedLabel: savedRule.name,
          auditEvent: 'botblocker_custom_rule_saved',
          auditDetails: `${exists ? 'Updated' : 'Created'} ${savedRule.type} rule: ${savedRule.expression}`,
        });
      } catch {
        setRuleNotice(`"${savedRule.name}" saved locally (sign in with verified session to sync).`);
      }
    }
  };

  const handleToggleCustomRule = async (target: BotBlockerCustomRule) => {
    const nextCustomRules = customRules.map((r) =>
      r.id === target.id ? { ...r, enabled: !r.enabled } : r,
    );
    const nextEnabled = !target.enabled;
    setCustomRules(nextCustomRules);
    setRuleNotice(`Custom rule "${target.name}" ${nextEnabled ? 'enabled' : 'disabled'}.`);
    if (mode === 'live' && user?.uid) {
      try {
        await saveBotBlockerRules({
          uid: user.uid,
          email: user.email || '',
          rules,
          customRules: nextCustomRules,
          webhookConfig,
          changedLabel: target.name,
          auditEvent: 'botblocker_custom_rule_saved',
          auditDetails: `${nextEnabled ? 'Enabled' : 'Disabled'} custom rule "${target.name}".`,
        });
      } catch {
        setRuleNotice(`"${target.name}" updated locally.`);
      }
    }
  };

  const handleDeleteCustomRule = async (target: BotBlockerCustomRule) => {
    const nextCustomRules = customRules.filter((r) => r.id !== target.id);
    setCustomRules(nextCustomRules);
    setRuleNotice(`Deleted custom rule "${target.name}".`);
    if (mode === 'live' && user?.uid) {
      try {
        await saveBotBlockerRules({
          uid: user.uid,
          email: user.email || '',
          rules,
          customRules: nextCustomRules,
          webhookConfig,
          changedLabel: target.name,
          auditEvent: 'botblocker_custom_rule_deleted',
          auditDetails: `Deleted custom rule "${target.name}" (${target.expression}).`,
        });
      } catch {
        setRuleNotice(`Deleted "${target.name}" locally.`);
      }
    }
  };

  const handleSaveWebhookConfig = async (nextConfig: BotBlockerWebhookConfig) => {
    setWebhookConfig(nextConfig);
    setWebhookNotice(
      `Saved ${nextConfig.provider === 'slack' ? 'Slack' : 'Discord'} webhook configuration${nextConfig.enabled ? ' (active)' : ' (paused)'}.`,
    );
    if (mode === 'live' && user?.uid) {
      setWebhookBusy(true);
      try {
        await saveBotBlockerRules({
          uid: user.uid,
          email: user.email || '',
          rules,
          customRules,
          webhookConfig: nextConfig,
          changedLabel: `${nextConfig.provider}:${nextConfig.channelLabel || 'alerts'}`,
          auditEvent: 'botblocker_webhook_saved',
          auditDetails: `Saved ${nextConfig.provider} alert webhook (${nextConfig.enabled ? 'enabled' : 'disabled'}, minScore=${nextConfig.minThreatScore}).`,
        });
      } catch {
        setWebhookNotice('Saved locally (sign in with a verified session to sync to cloud).');
      } finally {
        setWebhookBusy(false);
      }
    }
  };

  const sentLastHourCount = useMemo(() => {
    const cutoff = Date.now() - 3_600_000;
    return sentWebhookTimestamps.filter((t) => t >= cutoff).length;
  }, [sentWebhookTimestamps]);

  const handleDispatchWebhookAlert = async (
    targetConfig: BotBlockerWebhookConfig,
    alert: BotBlockerAlertMessageInput,
    options?: { isManualDigestFlush?: boolean },
  ) => {
    const policy = evaluateWebhookDispatchPolicy({
      config: targetConfig,
      sentLastHourCount,
      isTest: alert.isTest,
      isManualDigestFlush: options?.isManualDigestFlush,
    });

    if (policy.decision === 'queue_digest') {
      setDigestQueue((prev) => [alert, ...prev].slice(0, 50));
      setWebhookDeliveries((prev) =>
        [
          {
            id: `dig_q_${Date.now()}`,
            provider: targetConfig.provider,
            eventType: alert.eventType,
            title: alert.title,
            status: 'queued' as const,
            statusCode: null,
            latencyMs: 0,
            message: policy.reason,
            timeLabel: 'Queued',
          },
          ...prev,
        ].slice(0, 12),
      );
      setWebhookNotice(policy.reason);
      return;
    }

    if (policy.decision === 'rate_limited' || policy.decision === 'suppressed_quiet_hours') {
      setWebhookDeliveries((prev) =>
        [
          {
            id: `cap_wh_${Date.now()}`,
            provider: targetConfig.provider,
            eventType: alert.eventType,
            title: alert.title,
            status: 'throttled' as const,
            statusCode: 429,
            latencyMs: 0,
            message: policy.reason,
            timeLabel: 'Held',
          },
          ...prev,
        ].slice(0, 12),
      );
      setWebhookNotice(policy.reason);
      return;
    }

    setWebhookBusy(true);
    setWebhookNotice(null);
    const providerLabel = targetConfig.provider === 'slack' ? 'Slack' : 'Discord';

    try {
      setSentWebhookTimestamps((prev) => [...prev.slice(-119), Date.now()]);
      if (mode === 'live' && user?.uid && targetConfig.url.trim()) {
        const authHeader = await getBotBlockerAuthHeader();
        const res = await fetch('/api/botblocker/webhooks/dispatch', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...authHeader },
          body: JSON.stringify({
            provider: targetConfig.provider,
            url: targetConfig.url.trim(),
            channelLabel: targetConfig.channelLabel,
            mentionTag: targetConfig.mentionTag,
            ...alert,
          }),
        });
        const data = (await res.json()) as {
          ok?: boolean;
          deliveryId?: string;
          statusCode?: number | null;
          latencyMs?: number;
          message?: string;
          error?: string;
        };
        const ok = Boolean(res.ok && data.ok);
        const msg =
          data.message || data.error || (ok ? `Alert delivered to ${providerLabel}.` : 'Delivery failed.');
        setWebhookDeliveries((prev) =>
          [
            {
              id: data.deliveryId || `bb_wh_${Date.now()}`,
              provider: targetConfig.provider,
              eventType: alert.eventType,
              title: alert.title,
              status: (ok ? 'sent' : 'failed') as BotBlockerWebhookDelivery['status'],
              statusCode: data.statusCode ?? res.status,
              latencyMs: data.latencyMs ?? 0,
              message: msg,
              timeLabel: 'Just now',
            },
            ...prev,
          ].slice(0, 12),
        );
        setWebhookNotice(msg);

        void writeBotBlockerAuditLog({
          ownerId: user.uid,
          actorEmail: user.email || '',
          eventType: 'botblocker_webhook_dispatched',
          targetResource: `${targetConfig.provider}:${targetConfig.channelLabel || 'webhook'}`,
          details: `${ok ? 'Delivered' : 'Failed'} ${alert.eventType} alert (${alert.isTest ? 'test' : 'live'}).`,
        });
      } else {
        // Demo sandbox preview receipt
        await new Promise((r) => window.setTimeout(r, 260));
        const latencyMs = 118 + Math.floor(Math.random() * 64);
        const msg = `Simulated ${providerLabel} alert delivery (${latencyMs}ms). Connect a live URL while signed in for real HTTP dispatch.`;
        setWebhookDeliveries((prev) =>
          [
            {
              id: `demo_wh_${Date.now()}`,
              provider: targetConfig.provider,
              eventType: alert.eventType,
              title: alert.title,
              status: 'simulated' as const,
              statusCode: 200,
              latencyMs,
              message: msg,
              timeLabel: 'Just now',
            },
            ...prev,
          ].slice(0, 12),
        );
        setWebhookNotice(msg);
      }
    } catch {
      const msg = `Unable to reach the server to dispatch the ${providerLabel} alert.`;
      setWebhookDeliveries((prev) =>
        [
          {
            id: `err_wh_${Date.now()}`,
            provider: targetConfig.provider,
            eventType: alert.eventType,
            title: alert.title,
            status: 'failed' as const,
            statusCode: null,
            latencyMs: 0,
            message: msg,
            timeLabel: 'Just now',
          },
          ...prev,
        ].slice(0, 12),
      );
      setWebhookNotice(msg);
    } finally {
      setWebhookBusy(false);
    }
  };

  const handleGenerateKey = async () => {
    const freshKey = buildBotBlockerApiKeyValue();
    setActiveRawKey(freshKey);
    setKeyNotice(null);

    if (mode === 'live' && user?.uid) {
      setKeyBusy(true);
      try {
        await saveBotBlockerApiKeyRecord({
          uid: user.uid,
          email: user.email || '',
          label: keyLabel,
          domain: siteDomain,
          rawKey: freshKey,
        });
        setKeyNotice(
          `Generated and saved hashed key ${generateBotBlockerKeyPrefix(freshKey)} for ${siteDomain}.`,
        );
      } catch {
        setKeyNotice('Generated a local key preview (save requires active authenticated session).');
      } finally {
        setKeyBusy(false);
      }
    } else {
      setKeyNotice(
        `Generated demo key ${generateBotBlockerKeyPrefix(freshKey)}. Copy the JS snippet below to preview integration.`,
      );
    }
  };

  const handleRevokeKey = async (docItem: BotBlockerApiKeyDoc) => {
    if (mode !== 'live' || !user?.uid) return;
    setKeyBusy(true);
    try {
      await revokeBotBlockerApiKey({
        uid: user.uid,
        email: user.email || '',
        keyId: docItem.id,
        keyPrefix: docItem.keyPrefix,
      });
      setKeyNotice(`Revoked key ${docItem.keyPrefix}.`);
    } catch {
      setKeyNotice('Unable to revoke key right now.');
    } finally {
      setKeyBusy(false);
    }
  };

  const copyText = (text: string, which: 'key' | 'snippet') => {
    void navigator.clipboard?.writeText(text);
    if (which === 'key') {
      setCopiedKey(true);
      window.setTimeout(() => setCopiedKey(false), 1800);
    } else {
      setCopiedSnippet(true);
      window.setTimeout(() => setCopiedSnippet(false), 1800);
    }
  };

  const buildReportPayload = () => ({
    planLabel,
    generatedAtIso: new Date().toISOString(),
    totalInspected,
    totalBlocked,
    avgThreatScore: avgScore,
    rules,
    traffic,
    threats: filteredThreats,
  });

  const handleExportCsv = () => {
    const payload = buildReportPayload();
    const csv = buildBotBlockerCsv(payload);
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `botblocker-threat-report-${payload.generatedAtIso.slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setExportNotice('csv');
    window.setTimeout(() => setExportNotice(null), 2400);

    if (mode === 'live' && user?.uid) {
      void writeBotBlockerAuditLog({
        ownerId: user.uid,
        actorEmail: user.email || '',
        eventType: 'botblocker_report_exported',
        targetResource: 'botblocker-threat-report.csv',
        details: `Exported CSV report with ${payload.traffic.length} traffic intervals and ${payload.threats.length} threat log entries.`,
      });
    }
  };

  const handleExportPdf = () => {
    const payload = buildReportPayload();
    exportBotBlockerReportPdf(payload);

    setExportNotice('pdf');
    window.setTimeout(() => setExportNotice(null), 2400);

    if (mode === 'live' && user?.uid) {
      void writeBotBlockerAuditLog({
        ownerId: user.uid,
        actorEmail: user.email || '',
        eventType: 'botblocker_report_exported',
        targetResource: 'botblocker-threat-report.pdf',
        details: `Exported PDF report with ${payload.traffic.length} traffic intervals and ${payload.threats.length} threat log entries.`,
      });
    }
  };

  return (
    <div className="space-y-6 text-slate-100">
      {/* Top Action Bar & Attack Simulator Triggers */}
      <div className="bg-[#111827] border border-cyan-500/30 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-[#06B6D4] text-xs font-mono uppercase tracking-wider">
              <Zap className="w-4 h-4" />
              <span>Real-Time Attack Simulator &middot; {planLabel}</span>
            </div>
            <h2 className="text-lg font-semibold text-white">
              Stress-test BotBlocker AI against live automated threats
            </h2>
            <p className="text-xs text-slate-400">
              Launch a simulated burst (such as 5,000 Credential Stuffing requests) and watch the
              traffic graph, KPI counters, and IP blocking feed update instantly.
            </p>
          </div>
          <button
            type="button"
            disabled={Boolean(simulatingId)}
            onClick={() => void runSimulation(BOTBLOCKER_ATTACK_PRESETS[0])}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-xs font-semibold bg-[#EF4444] hover:bg-red-500 text-white rounded-lg transition-colors cursor-pointer shrink-0 disabled:opacity-60 shadow-[0_0_20px_rgba(239,68,68,0.28)]"
          >
            <Play className="w-3.5 h-3.5" />
            <span>
              {simulatingId === BOTBLOCKER_ATTACK_PRESETS[0].id
                ? 'Mitigating 5,000 requests...'
                : 'Simulate Bot Attack'}
            </span>
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-2.5">
          {BOTBLOCKER_ATTACK_PRESETS.map((preset) => {
            const isRunning = simulatingId === preset.id;
            const ruleOn = rules[preset.requiredRule];
            return (
              <button
                key={preset.id}
                type="button"
                disabled={Boolean(simulatingId)}
                onClick={() => void runSimulation(preset)}
                className="text-left p-3 rounded-lg bg-[#090D16] border border-slate-800 hover:border-[#06B6D4]/60 transition-colors cursor-pointer disabled:opacity-50 space-y-1"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[11px] font-mono text-[#06B6D4]">
                    {preset.requestCount.toLocaleString()} req
                  </span>
                  <span
                    className={`text-[10px] font-mono ${
                      ruleOn ? 'text-[#10B981]' : 'text-amber-400'
                    }`}
                  >
                    {ruleOn ? 'Shield ON' : 'Shield OFF'}
                  </span>
                </div>
                <p className="text-xs font-medium text-white">
                  {isRunning ? 'Blocking burst...' : preset.botType}
                </p>
                <p className="text-[11px] font-mono text-slate-400 truncate">{preset.endpoint}</p>
              </button>
            );
          })}
        </div>

        {simBanner && (
          <div
            role="status"
            className={`p-4 rounded-lg border text-xs flex flex-col lg:flex-row lg:items-center justify-between gap-3 ${
              simBanner.ruleActive
                ? 'bg-[#090D16] border-[#10B981]/50'
                : 'bg-[#090D16] border-amber-500/50'
            }`}
          >
            <div className="space-y-1">
              <div className="flex items-center gap-2">
                {simBanner.ruleActive ? (
                  <ShieldCheck className="w-4 h-4 text-[#10B981] shrink-0" />
                ) : (
                  <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
                )}
                <span className="font-semibold text-white">
                  {simBanner.ruleActive ? 'Attack Mitigated' : 'Partial Mitigation (Rule Disabled)'}
                  : {simBanner.requestCount.toLocaleString()} {simBanner.botType} requests
                </span>
              </div>
              <p className="text-slate-400">
                {simBanner.ruleActive
                  ? 'BotBlocker AI fingerprinted the burst and inserted the offending source IP into the live block table.'
                  : 'Re-enable the corresponding AI Behavioral Rule below to automatically block 90%+ of this attack class.'}
              </p>
            </div>
            <div className="grid grid-cols-4 gap-3 font-mono tabular-nums text-[11px] shrink-0">
              <div>
                <p className="text-slate-500">Blocked</p>
                <p className="text-[#EF4444] font-semibold">
                  {simBanner.blockedCount.toLocaleString()}
                </p>
              </div>
              <div>
                <p className="text-slate-500">Challenged</p>
                <p className="text-amber-400 font-semibold">
                  {simBanner.challengedCount.toLocaleString()}
                </p>
              </div>
              <div>
                <p className="text-slate-500">Limited</p>
                <p className="text-[#06B6D4] font-semibold">
                  {simBanner.rateLimitedCount.toLocaleString()}
                </p>
              </div>
              <div>
                <p className="text-slate-500">Passed</p>
                <p className="text-slate-200 font-semibold">
                  {simBanner.passedCount.toLocaleString()}
                </p>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* 4-KPI Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-1.5">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Requests Inspected</span>
            <Users className="w-4 h-4 text-[#06B6D4]" />
          </div>
          <p className="text-2xl font-semibold text-white font-mono tabular-nums">
            {totalInspected.toLocaleString()}
          </p>
          <p className="text-[11px] text-slate-400 font-mono">
            {requestLimitLabel ?? 'Real-time rolling window'}
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-1.5">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Malicious Bots Blocked</span>
            <Bot className="w-4 h-4 text-[#EF4444]" />
          </div>
          <p className="text-2xl font-semibold text-[#EF4444] font-mono tabular-nums">
            {totalBlocked.toLocaleString()}
          </p>
          <p className="text-[11px] text-[#10B981] font-mono tabular-nums">
            {((totalBlocked / Math.max(1, totalInspected)) * 100).toFixed(1)}% threat traffic stopped
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-1.5">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Active AI Rules</span>
            <SlidersHorizontal className="w-4 h-4 text-[#10B981]" />
          </div>
          <p className="text-2xl font-semibold text-[#10B981] font-mono tabular-nums">
            {activeRuleCount} / {BOTBLOCKER_RULE_CATALOG.length}
          </p>
          <p className="text-[11px] text-slate-400 font-mono">
            Behavioral fingerprinting active
          </p>
        </div>

        <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-1.5">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Avg Threat Score</span>
            <Activity className="w-4 h-4 text-amber-400" />
          </div>
          <p className="text-2xl font-semibold text-white font-mono tabular-nums">
            {avgScore} <span className="text-sm text-slate-400 font-normal">/ 100</span>
          </p>
          <p className="text-[11px] text-slate-400 font-mono">High-confidence scoring</p>
        </div>
      </div>

      {/* Live Bot Traffic Monitor Chart */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-white">Live Bot Traffic Monitor</h3>
            <p className="text-xs text-slate-400">
              Human Traffic vs. Credential Stuffing, Scraper Bots, Carding Bots, and DDoS floods.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-[11px] font-mono text-[#10B981] mr-1">
              Updates live every 5s
            </span>
            <button
              type="button"
              onClick={handleExportCsv}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-[#090D16] hover:bg-slate-800 text-[#06B6D4] border border-[#06B6D4]/40 rounded-md transition-colors cursor-pointer"
            >
              {exportNotice === 'csv' ? (
                <>
                  <Check className="w-3.5 h-3.5 text-[#10B981]" />
                  <span>CSV Exported</span>
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  <span>Export CSV</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleExportPdf}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md transition-colors cursor-pointer"
            >
              {exportNotice === 'pdf' ? (
                <>
                  <Check className="w-3.5 h-3.5" />
                  <span>PDF Exported</span>
                </>
              ) : (
                <>
                  <FileText className="w-3.5 h-3.5" />
                  <span>Export PDF</span>
                </>
              )}
            </button>
          </div>
        </div>

        <div className="h-[300px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={traffic} margin={{ top: 10, right: 12, left: 0, bottom: 0 }}>
              <defs>
                <linearGradient id="bbHumanFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#10B981" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#10B981" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="bbCredFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#EF4444" stopOpacity={0.45} />
                  <stop offset="95%" stopColor="#EF4444" stopOpacity={0.03} />
                </linearGradient>
                <linearGradient id="bbScraperFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#06B6D4" stopOpacity={0.38} />
                  <stop offset="95%" stopColor="#06B6D4" stopOpacity={0.02} />
                </linearGradient>
                <linearGradient id="bbCardFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#F59E0B" stopOpacity={0.35} />
                  <stop offset="95%" stopColor="#F59E0B" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#1F2937" strokeDasharray="3 3" vertical={false} />
              <XAxis dataKey="time" stroke="#94A3B8" tick={{ fontSize: 11 }} />
              <YAxis stroke="#94A3B8" tick={{ fontSize: 11 }} />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#090D16',
                  borderColor: '#1E293B',
                  borderRadius: '8px',
                  fontSize: '12px',
                  color: '#F8FAFC',
                }}
              />
              <Legend wrapperStyle={{ fontSize: '11px' }} />
              <Area
                type="monotone"
                dataKey="human"
                name="Human Traffic"
                stroke="#10B981"
                strokeWidth={2}
                fill="url(#bbHumanFill)"
              />
              <Area
                type="monotone"
                dataKey="credentialStuffing"
                name="Credential Stuffing"
                stroke="#EF4444"
                strokeWidth={2}
                fill="url(#bbCredFill)"
              />
              <Area
                type="monotone"
                dataKey="scrapers"
                name="Scraper Bots"
                stroke="#06B6D4"
                strokeWidth={2}
                fill="url(#bbScraperFill)"
              />
              <Area
                type="monotone"
                dataKey="carding"
                name="Carding Bots"
                stroke="#F59E0B"
                strokeWidth={1.75}
                fill="url(#bbCardFill)"
              />
              <Area
                type="monotone"
                dataKey="ddos"
                name="DDoS Flood"
                stroke="#A855F7"
                strokeWidth={1.5}
                fillOpacity={0}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Main Split: Threat Intelligence IP Table + AI Behavioral Rules Engine */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Threat Intelligence & IP Blocking Table */}
        <div className="xl:col-span-7 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-white">
                Threat Intelligence &amp; IP Blocking ({filteredThreats.length})
              </h3>
              <p className="text-xs text-slate-400">
                Blocked, challenged, and rate-limited bot sources with real-time threat scores.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <select
                aria-label="Filter by bot type"
                value={typeFilter}
                onChange={(e) => setTypeFilter(e.target.value as 'All' | BotBlockerBotType)}
                className="px-2.5 py-1.5 text-xs bg-[#090D16] border border-slate-700 rounded-md text-slate-200 outline-none focus:border-[#06B6D4]"
              >
                {BOT_TYPE_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt === 'All' ? 'All Bot Types' : opt}
                  </option>
                ))}
              </select>
              <select
                aria-label="Filter by action taken"
                value={actionFilter}
                onChange={(e) => setActionFilter(e.target.value as 'All' | BotBlockerAction)}
                className="px-2.5 py-1.5 text-xs bg-[#090D16] border border-slate-700 rounded-md text-slate-200 outline-none focus:border-[#06B6D4]"
              >
                {ACTION_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt === 'All' ? 'All Actions' : opt}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] font-mono uppercase tracking-wider text-slate-400">
                  <th className="py-2.5 pr-4">IP Address</th>
                  <th className="py-2.5 pr-4">Country</th>
                  <th className="py-2.5 pr-4">Bot Type</th>
                  <th className="py-2.5 pr-4">Threat Score</th>
                  <th className="py-2.5 pr-4">Action Taken</th>
                  <th className="py-2.5 text-right">Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filteredThreats.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-6 text-center text-slate-400">
                      No blocked IPs match the current filters.
                    </td>
                  </tr>
                ) : (
                  filteredThreats.map((row) => (
                    <tr
                      key={row.id}
                      className="hover:bg-[#090D16]/70 transition-colors"
                    >
                      <td className="py-3 pr-4 font-mono text-white">
                        <div>{row.ip}</div>
                        <div className="text-[10px] text-slate-500">{row.endpoint}</div>
                      </td>
                      <td className="py-3 pr-4 whitespace-nowrap text-slate-200">
                        <span className="mr-1.5" aria-hidden="true">
                          {row.countryFlag}
                        </span>
                        {row.countryCode}
                      </td>
                      <td className="py-3 pr-4 text-slate-200 whitespace-nowrap">
                        {row.botType}
                      </td>
                      <td className="py-3 pr-4 min-w-[110px]">
                        <div className="flex items-center gap-2">
                          <div className="flex-1 h-1.5 rounded-full bg-[#090D16] overflow-hidden">
                            <div
                              className={`h-full rounded-full ${
                                row.threatScore >= 90
                                  ? 'bg-[#EF4444]'
                                  : row.threatScore >= 75
                                    ? 'bg-amber-400'
                                    : 'bg-[#06B6D4]'
                              }`}
                              style={{ width: `${row.threatScore}%` }}
                            />
                          </div>
                          <span className="font-mono tabular-nums text-white w-7 text-right">
                            {row.threatScore}
                          </span>
                        </div>
                      </td>
                      <td className="py-3 pr-4 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1.5 font-mono text-[11px] font-medium ${ACTION_TEXT_COLOR[row.action]}`}
                        >
                          <span className={`w-1.5 h-1.5 rounded-full ${ACTION_DOT_COLOR[row.action]}`} />
                          {row.action}
                        </span>
                      </td>
                      <td className="py-3 text-right font-mono text-[11px] text-slate-400 whitespace-nowrap">
                        {row.timeLabel}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* AI Behavioral Rules Engine */}
        <div className="xl:col-span-5 bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <h3 className="text-sm font-semibold text-white">AI Behavioral Rules Engine</h3>
              <p className="text-xs text-slate-400">
                Toggle smart mitigation shields or author custom IP rate-limit &amp; User-Agent
                expressions.
              </p>
            </div>
            <button
              type="button"
              onClick={openNewRuleModal}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md transition-colors cursor-pointer shrink-0"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Custom Rule</span>
            </button>
          </div>

          <div className="space-y-3">
            {BOTBLOCKER_RULE_CATALOG.map((rule) => {
              const enabled = rules[rule.key];
              return (
                <div
                  key={rule.key}
                  className="p-3.5 rounded-lg bg-[#090D16] border border-slate-800 flex items-start justify-between gap-4"
                >
                  <div className="space-y-1">
                    <p className="text-xs font-semibold text-white">{rule.title}</p>
                    <p className="text-[11px] text-slate-400 leading-relaxed">
                      {rule.description}
                    </p>
                    <p className="text-[10px] font-mono text-[#06B6D4]">
                      Target: {rule.protectsAgainst}
                    </p>
                  </div>
                  <button
                    type="button"
                    role="switch"
                    aria-checked={enabled}
                    aria-label={rule.title}
                    onClick={() => void handleToggleRule(rule.key, rule.title)}
                    className={`relative inline-flex h-6 w-11 shrink-0 rounded-full transition-colors cursor-pointer ${
                      enabled ? 'bg-[#10B981]' : 'bg-slate-700'
                    }`}
                  >
                    <span
                      className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform mt-0.5 ${
                        enabled ? 'translate-x-5.5' : 'translate-x-0.5'
                      }`}
                    />
                  </button>
                </div>
              );
            })}
          </div>

          {ruleNotice && (
            <p className="text-[11px] font-mono text-[#10B981]">{ruleNotice}</p>
          )}
        </div>
      </div>

      {/* Custom IP Rate-Limiting & User-Agent Rules Panel */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-[#06B6D4]">
              <SlidersHorizontal className="w-4 h-4" />
              <h3 className="text-sm font-semibold text-white">
                Custom IP Rate-Limiting &amp; User-Agent Rules (
                {customRules.filter((r) => r.enabled).length} / {customRules.length} active)
              </h3>
            </div>
            <p className="text-xs text-slate-400">
              Write deterministic firewall expressions with CIDR/wildcard IP caps, User-Agent glob
              matching, and a built-in test bench.
            </p>
          </div>
          <button
            type="button"
            disabled={customRules.length >= BOTBLOCKER_MAX_CUSTOM_RULES}
            onClick={openNewRuleModal}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold bg-[#090D16] hover:bg-slate-800 text-[#06B6D4] border border-[#06B6D4]/50 rounded-md transition-colors cursor-pointer disabled:opacity-50 shrink-0"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>Open Rule Builder</span>
          </button>
        </div>

        {customRules.length === 0 ? (
          <div className="p-6 rounded-lg bg-[#090D16] border border-dashed border-slate-800 text-center space-y-2">
            <p className="text-xs text-slate-400">
              No custom expressions yet. Launch the Rule Builder to add an IP rate limit or
              User-Agent blocking rule.
            </p>
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {customRules.map((rule) => (
              <div
                key={rule.id}
                className={`p-4 rounded-lg bg-[#090D16] border transition-colors space-y-2.5 ${
                  rule.enabled ? 'border-slate-800' : 'border-slate-800/50 opacity-70'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      {rule.type === 'ip_rate_limit' ? (
                        <Gauge className="w-3.5 h-3.5 text-[#06B6D4] shrink-0" />
                      ) : (
                        <Globe className="w-3.5 h-3.5 text-[#EF4444] shrink-0" />
                      )}
                      <p className="text-xs font-semibold text-white truncate">{rule.name}</p>
                      <span
                        className={`text-[10px] font-mono uppercase ${
                          rule.action === 'Block'
                            ? 'text-[#EF4444]'
                            : rule.action === 'Challenge'
                              ? 'text-amber-400'
                              : 'text-[#06B6D4]'
                        }`}
                      >
                        {rule.action}
                      </span>
                    </div>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      aria-label={`Edit rule ${rule.name}`}
                      onClick={() => openEditRuleModal(rule)}
                      className="p-1 text-slate-400 hover:text-[#06B6D4] cursor-pointer"
                    >
                      <Pencil className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      aria-label={`Delete rule ${rule.name}`}
                      onClick={() => void handleDeleteCustomRule(rule)}
                      className="p-1 text-slate-400 hover:text-[#EF4444] cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={rule.enabled}
                      aria-label={`Toggle ${rule.name}`}
                      onClick={() => void handleToggleCustomRule(rule)}
                      className={`relative inline-flex h-5 w-9 shrink-0 rounded-full transition-colors cursor-pointer ${
                        rule.enabled ? 'bg-[#10B981]' : 'bg-slate-700'
                      }`}
                    >
                      <span
                        className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform mt-0.5 ${
                          rule.enabled ? 'translate-x-4.5' : 'translate-x-0.5'
                        }`}
                      />
                    </button>
                  </div>
                </div>
                <pre className="text-[11px] leading-relaxed font-mono text-cyan-200 bg-[#111827] border border-slate-800/90 rounded px-2.5 py-2 overflow-x-auto whitespace-pre-wrap break-all">
                  {rule.expression}
                </pre>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Automated Alert Webhooks (Slack & Discord) */}
      <BotBlockerWebhookPanel
        mode={mode}
        config={webhookConfig}
        deliveries={webhookDeliveries}
        sentLastHourCount={sentLastHourCount}
        digestQueueCount={digestQueue.length}
        busy={webhookBusy}
        notice={webhookNotice}
        onSaveConfig={handleSaveWebhookConfig}
        onDispatchAlert={handleDispatchWebhookAlert}
        onFlushDigest={async (cfg) => {
          if (digestQueue.length === 0) return;
          const totalBlockedSum = digestQueue.reduce(
            (sum, item) => sum + (item.requestsBlocked || 0),
            0,
          );
          const highestScore = Math.max(
            ...digestQueue.map((item) => item.threatScore ?? 80),
          );
          const count = digestQueue.length;
          setDigestQueue([]);
          await handleDispatchWebhookAlert(
            cfg,
            {
              eventType: 'attack_spike_detected',
              severity: highestScore >= 90 ? 'critical' : 'high',
              title: `BotBlocker AI Digest: ${count} Security Incidents`,
              summary: `Batched digest containing ${count} queued incident(s) with ${totalBlockedSum.toLocaleString()} total mitigated requests.`,
              threatScore: highestScore,
              requestsBlocked: totalBlockedSum,
              channelLabel: cfg.channelLabel,
              mentionTag: cfg.mentionTag,
            },
            { isManualDigestFlush: true },
          );
        }}
      />

      {/* Quick Integration Snippet & API Key Generator */}
      <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-[#06B6D4]">
              <Code2 className="w-4 h-4" />
              <h3 className="text-sm font-semibold text-white">
                Quick Integration Snippet &amp; API Key Generator
              </h3>
            </div>
            <p className="text-xs text-slate-400">
              Generate a unique site key and paste this single async script tag into your{' '}
              <code className="text-cyan-300 font-mono">&lt;head&gt;</code> to protect your site in
              one step.
            </p>
          </div>
          <button
            type="button"
            disabled={keyBusy}
            onClick={() => void handleGenerateKey()}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md transition-colors cursor-pointer disabled:opacity-60 shrink-0"
          >
            <KeyRound className="w-3.5 h-3.5" />
            <span>{keyBusy ? 'Generating...' : 'Generate New API Key'}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 space-y-3">
            <div className="space-y-1.5">
              <label className="block text-[11px] font-mono text-slate-400 uppercase">
                Protected Domain
              </label>
              <input
                type="text"
                value={siteDomain}
                onChange={(e) => setSiteDomain(e.target.value)}
                placeholder="shop.example.com"
                className="w-full px-3 py-2 text-xs bg-[#090D16] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
              />
            </div>
            <div className="space-y-1.5">
              <label className="block text-[11px] font-mono text-slate-400 uppercase">
                Key Label
              </label>
              <input
                type="text"
                value={keyLabel}
                onChange={(e) => setKeyLabel(e.target.value)}
                placeholder="Production Checkout & Login"
                className="w-full px-3 py-2 text-xs bg-[#090D16] border border-slate-700 rounded-md text-white outline-none focus:border-[#06B6D4]"
              />
            </div>
            <div className="space-y-1.5">
              <label className="block text-[11px] font-mono text-slate-400 uppercase">
                Active Site Key
              </label>
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  readOnly
                  value={activeRawKey}
                  className="flex-1 px-3 py-2 text-xs bg-[#090D16] border border-slate-700 rounded-md text-[#10B981] font-mono outline-none"
                />
                <button
                  type="button"
                  onClick={() => copyText(activeRawKey, 'key')}
                  className="px-3 py-2 text-xs bg-[#090D16] hover:bg-slate-800 border border-slate-700 rounded-md text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
                >
                  {copiedKey ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-[#10B981]" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      <span>Copy</span>
                    </>
                  )}
                </button>
              </div>
            </div>
            {keyNotice && <p className="text-[11px] font-mono text-[#10B981]">{keyNotice}</p>}
          </div>

          <div className="lg:col-span-7 flex flex-col justify-between bg-[#090D16] border border-slate-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono text-slate-400">
                index.html &middot; JavaScript Edge Sensor
              </span>
              <button
                type="button"
                onClick={() => copyText(snippet, 'snippet')}
                className="inline-flex items-center gap-1.5 px-3 py-1 text-[11px] font-medium bg-[#111827] hover:bg-slate-800 border border-slate-700 rounded text-[#06B6D4] cursor-pointer"
              >
                {copiedSnippet ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-[#10B981]" />
                    <span>Copied Snippet</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy Snippet</span>
                  </>
                )}
              </button>
            </div>
            <pre className="text-[11px] leading-relaxed font-mono text-cyan-200 overflow-x-auto whitespace-pre">
              {snippet}
            </pre>
          </div>
        </div>

        {mode === 'live' && savedKeys.length > 0 && (
          <div className="border-t border-slate-800 pt-4 space-y-2.5">
            <p className="text-xs font-semibold text-white">Saved Site Keys (Hashed in Cloud)</p>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
              {savedKeys.map((k) => (
                <div
                  key={k.id}
                  className="p-3 rounded-lg bg-[#090D16] border border-slate-800 flex items-center justify-between gap-3 text-xs"
                >
                  <div className="min-w-0">
                    <p className="text-white font-medium truncate">{k.label}</p>
                    <p className="font-mono text-[11px] text-slate-400 truncate">
                      {k.keyPrefix} &middot; {k.domain}
                    </p>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <span
                      className={`text-[10px] font-mono uppercase ${
                        k.status === 'active' ? 'text-[#10B981]' : 'text-slate-500'
                      }`}
                    >
                      {k.status}
                    </span>
                    {k.status === 'active' && (
                      <button
                        type="button"
                        aria-label={`Revoke key ${k.keyPrefix}`}
                        onClick={() => void handleRevokeKey(k)}
                        className="p-1 text-slate-400 hover:text-[#EF4444] cursor-pointer"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
      <BotBlockerRuleBuilderModal
        open={ruleModalOpen}
        editingRule={editingRule}
        onClose={() => setRuleModalOpen(false)}
        onSave={handleSaveCustomRule}
      />
    </div>
  );
}
