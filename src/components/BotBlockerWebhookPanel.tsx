import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  Bell,
  Check,
  CheckCircle2,
  Clock,
  Code2,
  Send,
  ShieldAlert,
  Webhook,
  Zap,
} from 'lucide-react';
import { maskWebhookUrl, validateAlertWebhookUrl } from '../../shared/alertWebhooks';
import {
  BOTBLOCKER_DIGEST_INTERVAL_OPTIONS,
  BOTBLOCKER_WEBHOOK_EVENTS,
  buildBotBlockerDiscordPayload,
  buildBotBlockerSlackPayload,
  type BotBlockerAlertMessageInput,
  type BotBlockerWebhookAlertType,
  type BotBlockerWebhookConfig,
  type BotBlockerWebhookDigestInterval,
  type BotBlockerWebhookProvider,
} from '../../shared/botBlocker';

export interface BotBlockerWebhookDelivery {
  id: string;
  provider: BotBlockerWebhookProvider;
  eventType: BotBlockerWebhookAlertType;
  title: string;
  status: 'sent' | 'simulated' | 'queued' | 'throttled' | 'failed';
  statusCode: number | null;
  latencyMs: number;
  message: string;
  timeLabel: string;
}

export interface BotBlockerWebhookPanelProps {
  mode: 'demo' | 'live';
  config: BotBlockerWebhookConfig;
  deliveries: BotBlockerWebhookDelivery[];
  sentLastHourCount: number;
  digestQueueCount: number;
  busy: boolean;
  notice: string | null;
  onSaveConfig: (next: BotBlockerWebhookConfig) => Promise<void> | void;
  onDispatchAlert: (
    config: BotBlockerWebhookConfig,
    alert: BotBlockerAlertMessageInput,
    options?: { isManualDigestFlush?: boolean },
  ) => Promise<void> | void;
  onFlushDigest?: (config: BotBlockerWebhookConfig) => Promise<void> | void;
}

function SlackMark() {
  return (
    <span className="inline-flex items-center justify-center w-6 h-6 rounded-md bg-emerald-500/15 text-[#10B981] font-mono text-xs font-bold shrink-0">
      #
    </span>
  );
}

function DiscordMark() {
  return (
    <span className="inline-flex items-center justify-center w-6 h-6 rounded-md bg-cyan-500/15 text-[#06B6D4] font-mono text-xs font-bold shrink-0">
      D
    </span>
  );
}

export function BotBlockerWebhookPanel({
  mode,
  config,
  deliveries,
  sentLastHourCount,
  digestQueueCount,
  busy,
  notice,
  onSaveConfig,
  onDispatchAlert,
  onFlushDigest,
}: BotBlockerWebhookPanelProps) {
  const [draft, setDraft] = useState<BotBlockerWebhookConfig>(config);
  const [showPreview, setShowPreview] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [syncedFromProp, setSyncedFromProp] = useState(config);

  // Sync local draft when persisted config loads from Firestore
  if (
    syncedFromProp.url !== config.url ||
    syncedFromProp.provider !== config.provider ||
    syncedFromProp.enabled !== config.enabled ||
    syncedFromProp.autoDispatch !== config.autoDispatch ||
    syncedFromProp.digestInterval !== config.digestInterval ||
    syncedFromProp.maxAlertsPerHour !== config.maxAlertsPerHour
  ) {
    setSyncedFromProp(config);
    setDraft(config);
  }

  const urlValidation = useMemo(() => {
    if (!draft.url.trim()) return null;
    return validateAlertWebhookUrl(draft.url, draft.provider);
  }, [draft.url, draft.provider]);

  const previewAlert: BotBlockerAlertMessageInput = useMemo(
    () => ({
      eventType: draft.events[0] || 'attack_spike_detected',
      severity: 'critical',
      title: '5,000 Credential Stuffing Requests Mitigated',
      summary:
        'BotBlocker AI detected a high-velocity login spray against /api/v1/auth/login and automatically blocked the source IP.',
      botType: 'Credential Stuffing',
      ip: '194.26.135.82',
      endpoint: '/api/v1/auth/login',
      threatScore: 97,
      requestsBlocked: 4975,
      channelLabel: draft.channelLabel,
      mentionTag: draft.mentionTag,
    }),
    [draft.events, draft.channelLabel, draft.mentionTag],
  );

  const previewJson = useMemo(() => {
    const payload =
      draft.provider === 'slack'
        ? buildBotBlockerSlackPayload(previewAlert)
        : buildBotBlockerDiscordPayload(previewAlert);
    return JSON.stringify(payload, null, 2);
  }, [draft.provider, previewAlert]);

  const toggleEvent = (eventId: BotBlockerWebhookAlertType) => {
    setDraft((prev) => {
      const exists = prev.events.includes(eventId);
      const nextEvents = exists
        ? prev.events.filter((e) => e !== eventId)
        : [...prev.events, eventId];
      return { ...prev, events: nextEvents };
    });
  };

  const handleSave = async () => {
    setLocalError(null);
    if (draft.url.trim()) {
      const check = validateAlertWebhookUrl(draft.url, draft.provider);
      if (!check.ok) {
        setLocalError(check.error);
        return;
      }
    }
    if (draft.enabled && !draft.url.trim()) {
      setLocalError(`Enter a valid ${draft.provider === 'slack' ? 'Slack' : 'Discord'} webhook URL before enabling alerts.`);
      return;
    }
    if (draft.events.length === 0) {
      setLocalError('Select at least one security event to subscribe to.');
      return;
    }
    await onSaveConfig({ ...draft, url: draft.url.trim() });
  };

  const handleSendTest = async () => {
    setLocalError(null);
    if (mode === 'live' || draft.url.trim()) {
      if (!draft.url.trim()) {
        setLocalError('Enter your Slack or Discord webhook URL to send a live test alert.');
        return;
      }
      const check = validateAlertWebhookUrl(draft.url, draft.provider);
      if (!check.ok) {
        setLocalError(check.error);
        return;
      }
    }
    await onDispatchAlert(draft, {
      eventType: draft.events[0] || 'attack_spike_detected',
      severity: 'high',
      title: 'BotBlocker AI Webhook Test',
      summary:
        'Your Slack/Discord alert destination is connected and verified. Automated bot attack alerts meeting your score threshold will route here.',
      channelLabel: draft.channelLabel,
      mentionTag: draft.mentionTag,
      isTest: true,
    });
  };

  const handleSendSampleAttack = async () => {
    setLocalError(null);
    if (mode === 'live' && draft.url.trim()) {
      const check = validateAlertWebhookUrl(draft.url, draft.provider);
      if (!check.ok) {
        setLocalError(check.error);
        return;
      }
    }
    await onDispatchAlert(draft, {
      ...previewAlert,
      isTest: false,
    });
  };

  return (
    <div className="bg-[#111827] border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-[#06B6D4]">
            <Webhook className="w-4 h-4" />
            <h3 className="text-sm font-semibold text-white">
              Automated Alert Webhooks (Slack &amp; Discord)
            </h3>
          </div>
          <p className="text-xs text-slate-400">
            Route real-time attack spikes, auto-blocked IPs, and custom rule hits directly to your
            SOC channel via HTTPS server-side dispatch.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <span>Enable Alerts</span>
            <button
              type="button"
              role="switch"
              aria-checked={draft.enabled}
              aria-label="Enable automated webhook alerts"
              onClick={() => setDraft((prev) => ({ ...prev, enabled: !prev.enabled }))}
              className={`relative inline-flex h-6 w-11 shrink-0 rounded-full transition-colors cursor-pointer ${
                draft.enabled ? 'bg-[#10B981]' : 'bg-slate-700'
              }`}
            >
              <span
                className={`inline-block h-5 w-5 transform rounded-full bg-white transition-transform mt-0.5 ${
                  draft.enabled ? 'translate-x-5.5' : 'translate-x-0.5'
                }`}
              />
            </button>
          </label>
        </div>
      </div>

      {/* Main Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Destination Config */}
        <div className="xl:col-span-7 space-y-4">
          {/* Provider Selector */}
          <div className="grid grid-cols-2 gap-2.5">
            <button
              type="button"
              onClick={() => {
                setLocalError(null);
                setDraft((prev) => ({ ...prev, provider: 'slack' }));
              }}
              className={`flex items-center gap-2.5 p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                draft.provider === 'slack'
                  ? 'bg-emerald-500/10 border-[#10B981] text-white'
                  : 'bg-[#090D16] border-slate-800 text-slate-400 hover:border-slate-700'
              }`}
            >
              <SlackMark />
              <div className="min-w-0">
                <p className="text-xs font-semibold">Slack Webhook</p>
                <p className="text-[10px] font-mono text-slate-400 truncate">
                  hooks.slack.com/services/...
                </p>
              </div>
            </button>

            <button
              type="button"
              onClick={() => {
                setLocalError(null);
                setDraft((prev) => ({ ...prev, provider: 'discord' }));
              }}
              className={`flex items-center gap-2.5 p-3 rounded-lg border text-left transition-colors cursor-pointer ${
                draft.provider === 'discord'
                  ? 'bg-cyan-500/10 border-[#06B6D4] text-white'
                  : 'bg-[#090D16] border-slate-800 text-slate-400 hover:border-slate-700'
              }`}
            >
              <DiscordMark />
              <div className="min-w-0">
                <p className="text-xs font-semibold">Discord Webhook</p>
                <p className="text-[10px] font-mono text-slate-400 truncate">
                  discord.com/api/webhooks/...
                </p>
              </div>
            </button>
          </div>

          {/* URL Input */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <label
                htmlFor="bb-webhook-url"
                className="text-[11px] font-mono uppercase text-slate-400"
              >
                {draft.provider === 'slack' ? 'Slack' : 'Discord'} Incoming Webhook URL
              </label>
              {config.url && urlValidation?.ok && (
                <span className="text-[10px] font-mono text-[#10B981]">
                  Saved: {maskWebhookUrl(config.url)}
                </span>
              )}
            </div>
            <input
              id="bb-webhook-url"
              type="url"
              autoComplete="off"
              maxLength={400}
              value={draft.url}
              onChange={(e) => {
                setLocalError(null);
                setDraft((prev) => ({ ...prev, url: e.target.value }));
              }}
              placeholder={
                draft.provider === 'slack'
                  ? 'https://hooks.slack.com/services/T000000/B000000/XXXXXXXX'
                  : 'https://discord.com/api/webhooks/123456789012345678/XXXXXXXX'
              }
              className="w-full px-3 py-2 text-xs bg-[#090D16] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
            />
            {urlValidation && (
              <p
                className={`text-[11px] font-mono flex items-center gap-1.5 ${
                  urlValidation.ok ? 'text-[#10B981]' : 'text-[#EF4444]'
                }`}
              >
                {urlValidation.ok ? (
                  <>
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                    <span>Verified HTTPS {draft.provider === 'slack' ? 'Slack' : 'Discord'} destination</span>
                  </>
                ) : (
                  <>
                    <AlertCircle className="w-3.5 h-3.5 shrink-0" />
                    <span>{urlValidation.error}</span>
                  </>
                )}
              </p>
            )}
          </div>

          {/* Channel / Mention / Score Threshold */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1.5">
              <label
                htmlFor="bb-webhook-channel"
                className="block text-[11px] font-mono uppercase text-slate-400"
              >
                Channel Label
              </label>
              <input
                id="bb-webhook-channel"
                type="text"
                maxLength={60}
                value={draft.channelLabel}
                onChange={(e) => setDraft((prev) => ({ ...prev, channelLabel: e.target.value }))}
                placeholder="#soc-bot-alerts"
                className="w-full px-3 py-2 text-xs bg-[#090D16] border border-slate-700 rounded-md text-white outline-none focus:border-[#06B6D4]"
              />
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="bb-webhook-mention"
                className="block text-[11px] font-mono uppercase text-slate-400"
              >
                Channel Mention
              </label>
              <select
                id="bb-webhook-mention"
                value={draft.mentionTag}
                onChange={(e) =>
                  setDraft((prev) => ({
                    ...prev,
                    mentionTag: e.target.value as BotBlockerWebhookConfig['mentionTag'],
                  }))
                }
                className="w-full px-3 py-2 text-xs bg-[#090D16] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
              >
                <option value="none">No mention</option>
                <option value="here">@here</option>
                <option value="channel">@channel / @everyone</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label
                htmlFor="bb-webhook-score"
                className="flex items-center justify-between text-[11px] font-mono uppercase text-slate-400"
              >
                <span>Min Score</span>
                <span className="text-[#06B6D4] tabular-nums">{draft.minThreatScore}</span>
              </label>
              <input
                id="bb-webhook-score"
                type="range"
                min={50}
                max={100}
                value={draft.minThreatScore}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, minThreatScore: Number(e.target.value) }))
                }
                className="w-full accent-[#06B6D4] mt-2 cursor-pointer"
              />
            </div>
          </div>

          {/* Auto-Dispatch Toggle */}
          <div className="p-3 rounded-lg bg-[#090D16] border border-slate-800 flex items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Zap className="w-4 h-4 text-amber-400 shrink-0" />
              <div>
                <p className="text-xs font-medium text-white">
                  Auto-Dispatch on Simulated &amp; Live Attack Spikes
                </p>
                <p className="text-[11px] text-slate-400">
                  Automatically sends an alert whenever a detected threat meets score &ge;{' '}
                  {draft.minThreatScore}.
                </p>
              </div>
            </div>
            <button
              type="button"
              role="switch"
              aria-checked={draft.autoDispatch}
              aria-label="Auto-dispatch alerts on attack spikes"
              onClick={() => setDraft((prev) => ({ ...prev, autoDispatch: !prev.autoDispatch }))}
              className={`relative inline-flex h-5 w-9 shrink-0 rounded-full transition-colors cursor-pointer ${
                draft.autoDispatch ? 'bg-[#06B6D4]' : 'bg-slate-700'
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform mt-0.5 ${
                  draft.autoDispatch ? 'translate-x-4.5' : 'translate-x-0.5'
                }`}
              />
            </button>
          </div>
        </div>

        {/* Right: Event Subscriptions */}
        <div className="xl:col-span-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-mono uppercase tracking-wider text-slate-400 flex items-center gap-1.5">
              <Bell className="w-3.5 h-3.5 text-[#06B6D4]" />
              Subscribed Alert Events
            </span>
            <button
              type="button"
              onClick={() => setShowPreview((p) => !p)}
              className="inline-flex items-center gap-1 text-[11px] font-mono text-[#06B6D4] hover:text-cyan-300 cursor-pointer"
            >
              <Code2 className="w-3.5 h-3.5" />
              <span>{showPreview ? 'Hide Payload' : 'Preview JSON'}</span>
            </button>
          </div>

          {showPreview ? (
            <pre className="h-[235px] overflow-auto p-3 rounded-lg bg-[#090D16] border border-cyan-500/30 text-[10px] font-mono leading-relaxed text-cyan-200 whitespace-pre-wrap break-words">
              {previewJson}
            </pre>
          ) : (
            <div className="space-y-2">
              {BOTBLOCKER_WEBHOOK_EVENTS.map((ev) => {
                const checked = draft.events.includes(ev.id);
                return (
                  <label
                    key={ev.id}
                    className={`flex items-start gap-2.5 p-3 rounded-lg border cursor-pointer transition-colors ${
                      checked
                        ? 'bg-[#090D16] border-cyan-500/40'
                        : 'bg-[#090D16]/60 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      onChange={() => toggleEvent(ev.id)}
                      className="mt-0.5 rounded border-slate-700 bg-[#111827] accent-[#06B6D4]"
                    />
                    <div className="space-y-0.5">
                      <p className="text-xs font-medium text-white">{ev.label}</p>
                      <p className="text-[11px] text-slate-400">{ev.description}</p>
                    </div>
                  </label>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Notification Settings: Frequency Caps & Digest Intervals */}
      <div className="border-t border-slate-800 pt-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2 text-[#06B6D4]">
              <Clock className="w-4 h-4" />
              <h4 className="text-xs font-semibold text-white">
                Notification Settings &middot; Frequency Caps &amp; Digest Intervals
              </h4>
            </div>
            <p className="text-[11px] text-slate-400">
              Prevent alert fatigue during DDoS spikes with hourly delivery caps, batched digests,
              deduplication, and quiet hours.
            </p>
          </div>
          {digestQueueCount > 0 && onFlushDigest && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void onFlushDigest(draft)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-[11px] font-semibold bg-[#06B6D4]/15 hover:bg-[#06B6D4]/25 text-[#06B6D4] border border-[#06B6D4]/40 rounded-md cursor-pointer shrink-0"
            >
              <Send className="w-3 h-3" />
              <span>Flush {digestQueueCount} Queued Digest Alerts</span>
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
          {BOTBLOCKER_DIGEST_INTERVAL_OPTIONS.map((opt) => {
            const active = (draft.digestInterval || 'realtime') === opt.value;
            return (
              <button
                key={opt.value}
                type="button"
                onClick={() =>
                  setDraft((prev) => ({
                    ...prev,
                    digestInterval: opt.value as BotBlockerWebhookDigestInterval,
                  }))
                }
                className={`text-left p-3 rounded-lg border transition-colors cursor-pointer space-y-0.5 ${
                  active
                    ? 'bg-cyan-500/10 border-[#06B6D4] text-white'
                    : 'bg-[#090D16] border-slate-800 text-slate-400 hover:border-slate-700'
                }`}
              >
                <p className="text-xs font-semibold text-white">{opt.label}</p>
                <p className="text-[10px] text-slate-400 leading-snug">{opt.description}</p>
              </button>
            );
          })}
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="p-3.5 rounded-lg bg-[#090D16] border border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400">Max Alerts / Hour</span>
              <span className="text-[#06B6D4] tabular-nums">
                {draft.maxAlertsPerHour ?? 12} / hr
              </span>
            </div>
            <input
              aria-label="Max webhook alerts per hour"
              type="range"
              min={1}
              max={60}
              value={draft.maxAlertsPerHour ?? 12}
              onChange={(e) =>
                setDraft((prev) => ({ ...prev, maxAlertsPerHour: Number(e.target.value) }))
              }
              className="w-full accent-[#06B6D4] cursor-pointer"
            />
            <div className="flex items-center justify-between text-[10px] font-mono tabular-nums text-slate-400">
              <span>Sent this hour: {sentLastHourCount}</span>
              <span
                className={
                  sentLastHourCount >= (draft.maxAlertsPerHour ?? 12)
                    ? 'text-[#EF4444]'
                    : 'text-[#10B981]'
                }
              >
                {sentLastHourCount >= (draft.maxAlertsPerHour ?? 12) ? 'Cap reached' : 'Within cap'}
              </span>
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-[#090D16] border border-slate-800 space-y-2">
            <label
              htmlFor="bb-dedupe-window"
              className="block text-[11px] font-mono text-slate-400"
            >
              Incident Deduplication
            </label>
            <select
              id="bb-dedupe-window"
              value={draft.dedupeWindowMinutes ?? 5}
              onChange={(e) =>
                setDraft((prev) => ({ ...prev, dedupeWindowMinutes: Number(e.target.value) }))
              }
              className="w-full px-3 py-2 text-xs bg-[#111827] border border-slate-700 rounded-md text-white font-mono outline-none focus:border-[#06B6D4]"
            >
              <option value={0}>Off (deliver duplicates)</option>
              <option value={1}>Collapse within 1 min</option>
              <option value={5}>Collapse within 5 min</option>
              <option value={15}>Collapse within 15 min</option>
              <option value={60}>Collapse within 60 min</option>
            </select>
            <p className="text-[10px] text-slate-400">
              Groups identical bot type + endpoint events before dispatching.
            </p>
          </div>

          <div className="p-3.5 rounded-lg bg-[#090D16] border border-slate-800 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-mono text-slate-400">Quiet Hours</span>
              <button
                type="button"
                role="switch"
                aria-checked={Boolean(draft.quietHoursEnabled)}
                aria-label="Enable quiet hours suppression"
                onClick={() =>
                  setDraft((prev) => ({ ...prev, quietHoursEnabled: !prev.quietHoursEnabled }))
                }
                className={`relative inline-flex h-5 w-9 shrink-0 rounded-full transition-colors cursor-pointer ${
                  draft.quietHoursEnabled ? 'bg-[#10B981]' : 'bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform mt-0.5 ${
                    draft.quietHoursEnabled ? 'translate-x-4.5' : 'translate-x-0.5'
                  }`}
                />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-2">
              <input
                aria-label="Quiet hours start"
                type="time"
                disabled={!draft.quietHoursEnabled}
                value={draft.quietHoursStart || '22:00'}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, quietHoursStart: e.target.value }))
                }
                className="px-2 py-1.5 text-xs bg-[#111827] border border-slate-700 rounded text-white font-mono disabled:opacity-40"
              />
              <input
                aria-label="Quiet hours end"
                type="time"
                disabled={!draft.quietHoursEnabled}
                value={draft.quietHoursEnd || '07:00'}
                onChange={(e) =>
                  setDraft((prev) => ({ ...prev, quietHoursEnd: e.target.value }))
                }
                className="px-2 py-1.5 text-xs bg-[#111827] border border-slate-700 rounded text-white font-mono disabled:opacity-40"
              />
            </div>
            <p className="text-[10px] text-slate-400">
              Suppresses non-test webhook alerts during off-shift windows.
            </p>
          </div>
        </div>
      </div>

      {/* Inline Validation / Status */}
      {localError && (
        <div className="p-3 rounded-lg bg-red-500/10 border border-[#EF4444]/40 text-xs text-[#EF4444] flex items-start gap-2">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{localError}</span>
        </div>
      )}
      {notice && !localError && (
        <p className="text-[11px] font-mono text-[#10B981] flex items-center gap-1.5">
          <Check className="w-3.5 h-3.5 shrink-0" />
          <span>{notice}</span>
        </p>
      )}

      {/* Action Buttons */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1 border-t border-slate-800">
        <p className="text-[11px] text-slate-400">
          {mode === 'live'
            ? 'Live dispatches run server-side with strict Slack/Discord HTTPS destination checks.'
            : 'Demo mode previews delivery receipts locally. Sign in with a real webhook URL to send live alerts.'}
        </p>
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleSendSampleAttack()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#090D16] hover:bg-slate-800 text-[#EF4444] border border-red-500/40 rounded-md transition-colors cursor-pointer disabled:opacity-50"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            <span>Dispatch Attack Alert</span>
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleSendTest()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#090D16] hover:bg-slate-800 text-[#06B6D4] border border-[#06B6D4]/50 rounded-md transition-colors cursor-pointer disabled:opacity-50"
          >
            <Send className="w-3.5 h-3.5" />
            <span>{busy ? 'Sending...' : 'Send Test Alert'}</span>
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleSave()}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md transition-colors cursor-pointer disabled:opacity-50"
          >
            <Check className="w-3.5 h-3.5" />
            <span>Save Webhook</span>
          </button>
        </div>
      </div>

      {/* Recent Dispatch Log */}
      {deliveries.length > 0 && (
        <div className="border-t border-slate-800 pt-4 space-y-2.5">
          <p className="text-xs font-semibold text-white">Recent Alert Dispatches</p>
          <div className="space-y-2">
            {deliveries.slice(0, 6).map((d) => (
              <div
                key={d.id}
                className="p-3 rounded-lg bg-[#090D16] border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs"
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`text-[10px] font-mono uppercase font-semibold ${
                        d.status === 'sent'
                          ? 'text-[#10B981]'
                          : d.status === 'simulated'
                            ? 'text-[#06B6D4]'
                            : d.status === 'queued'
                              ? 'text-purple-400'
                              : d.status === 'throttled'
                                ? 'text-amber-400'
                                : 'text-[#EF4444]'
                      }`}
                    >
                      {d.status === 'sent'
                        ? 'Delivered'
                        : d.status === 'simulated'
                          ? 'Simulated'
                          : d.status === 'queued'
                            ? 'Queued'
                            : d.status === 'throttled'
                              ? 'Capped'
                              : 'Failed'}
                    </span>
                    <span className="font-mono text-[10px] uppercase text-slate-400">
                      {d.provider}
                    </span>
                    <span className="text-white font-medium truncate">{d.title}</span>
                  </div>
                  <p className="text-[11px] text-slate-400 truncate">{d.message}</p>
                </div>
                <div className="flex items-center gap-3 font-mono text-[10px] text-slate-400 shrink-0">
                  {d.statusCode !== null && <span>HTTP {d.statusCode}</span>}
                  <span>{d.latencyMs}ms</span>
                  <span>{d.timeLabel}</span>
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
