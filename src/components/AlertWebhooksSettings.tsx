import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  BellRing,
  CheckCircle2,
  Eye,
  EyeOff,
  Hash,
  Loader2,
  MessageSquare,
  Plus,
  Send,
  ShieldCheck,
  Trash2,
  Webhook,
  XCircle,
} from 'lucide-react';
import {
  ALERT_WEBHOOK_EVENTS,
  ALERT_WEBHOOK_LIMITS,
  maskWebhookUrl,
  validateAlertWebhookUrl,
  type AlertWebhookEventId,
  type AlertWebhookProvider,
  type AlertWebhookRecord,
  type AlertWebhookSeverity,
} from '../../shared/alertWebhooks';
import { useAuth } from '../contexts/AuthContext';
import { formatReadableError } from '../lib/http';
import {
  createAlertWebhook,
  deleteAlertWebhook,
  listUserAlertWebhooks,
  updateAlertWebhook,
} from '../services/alertWebhookService';

const DEFAULT_EVENTS: AlertWebhookEventId[] = [
  'critical_url_threat',
  'critical_cloud_misconfig',
  'critical_code_vulnerability',
];

function ProviderBadge({ provider }: { provider: AlertWebhookProvider }) {
  if (provider === 'slack') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-300 bg-emerald-500/10 border border-emerald-500/30 px-2.5 py-0.5 rounded-md">
        <Hash className="w-3.5 h-3.5 shrink-0" />
        Slack
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-indigo-300 bg-indigo-500/10 border border-indigo-500/30 px-2.5 py-0.5 rounded-md">
      <MessageSquare className="w-3.5 h-3.5 shrink-0" />
      Discord
    </span>
  );
}

function formatShortTime(value?: unknown): string {
  if (!value) return 'Never';
  try {
    const d =
      typeof value === 'string'
        ? new Date(value)
        : typeof value === 'object' && value !== null && 'toDate' in value && typeof (value as { toDate: () => Date }).toDate === 'function'
          ? (value as { toDate: () => Date }).toDate()
          : null;
    if (!d || Number.isNaN(d.getTime())) return 'Recently';
    return d.toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return 'Recently';
  }
}

export function AlertWebhooksSettings() {
  const { user, getIdToken } = useAuth();
  const [webhooks, setWebhooks] = useState<AlertWebhookRecord[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  // Add form state
  const [provider, setProvider] = useState<AlertWebhookProvider>('slack');
  const [name, setName] = useState('');
  const [channelLabel, setChannelLabel] = useState('');
  const [url, setUrl] = useState('');
  const [showUrl, setShowUrl] = useState(false);
  const [minSeverity, setMinSeverity] = useState<AlertWebhookSeverity>('critical');
  const [mentionTag, setMentionTag] = useState<'none' | 'here' | 'channel'>('none');
  const [events, setEvents] = useState<AlertWebhookEventId[]>(DEFAULT_EVENTS);
  const [saving, setSaving] = useState(false);
  const [formMsg, setFormMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  // Per-webhook action state
  const [testingId, setTestingId] = useState<string | null>(null);
  const [testFeedback, setTestFeedback] = useState<
    Record<string, { ok: boolean; text: string }>
  >({});
  const [togglingId, setTogglingId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editSeverity, setEditSeverity] = useState<AlertWebhookSeverity>('critical');
  const [editMention, setEditMention] = useState<'none' | 'here' | 'channel'>('none');
  const [editEvents, setEditEvents] = useState<AlertWebhookEventId[]>([]);
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  const loadWebhooks = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setLoadError(null);
    try {
      const rows = await listUserAlertWebhooks(user.uid);
      setWebhooks(rows);
    } catch (err) {
      setLoadError(formatReadableError(err, 'Unable to load saved alert webhooks.'));
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    void loadWebhooks();
  }, [loadWebhooks]);

  const liveUrlValidation = useMemo(() => {
    if (!url.trim()) return null;
    return validateAlertWebhookUrl(url, provider);
  }, [url, provider]);

  const stats = useMemo(() => {
    const active = webhooks.filter((w) => w.enabled).length;
    const slack = webhooks.filter((w) => w.provider === 'slack').length;
    const discord = webhooks.filter((w) => w.provider === 'discord').length;
    return { active, slack, discord, total: webhooks.length };
  }, [webhooks]);

  const toggleEvent = (id: AlertWebhookEventId) => {
    setEvents((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const toggleEditEvent = (id: AlertWebhookEventId) => {
    setEditEvents((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const handleProviderSwitch = (next: AlertWebhookProvider) => {
    setProvider(next);
    setFormMsg(null);
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user) {
      setFormMsg({ type: 'err', text: 'Sign in to configure alert webhooks.' });
      return;
    }
    if (webhooks.length >= ALERT_WEBHOOK_LIMITS.maxPerUser) {
      setFormMsg({
        type: 'err',
        text: `You can save up to ${ALERT_WEBHOOK_LIMITS.maxPerUser} alert webhooks per account. Remove an unused webhook first.`,
      });
      return;
    }
    const check = validateAlertWebhookUrl(url, provider);
    if (!check.ok) {
      setFormMsg({ type: 'err', text: check.error });
      return;
    }
    if (events.length === 0) {
      setFormMsg({ type: 'err', text: 'Select at least one security event to forward.' });
      return;
    }

    setSaving(true);
    setFormMsg(null);
    setActionMsg(null);
    try {
      const created = await createAlertWebhook({
        uid: user.uid,
        name,
        provider,
        url: check.normalized,
        channelLabel,
        minSeverity,
        events,
        mentionTag,
      });
      setWebhooks((prev) => [created, ...prev]);
      setName('');
      setChannelLabel('');
      setUrl('');
      setShowUrl(false);
      setMinSeverity('critical');
      setMentionTag('none');
      setEvents(DEFAULT_EVENTS);
      setFormMsg({
        type: 'ok',
        text: `${provider === 'slack' ? 'Slack' : 'Discord'} webhook saved. Send a test alert below to confirm channel delivery.`,
      });
    } catch (err) {
      setFormMsg({
        type: 'err',
        text: formatReadableError(err, 'Could not save webhook configuration.'),
      });
    } finally {
      setSaving(false);
    }
  };

  const handleToggleEnabled = async (webhook: AlertWebhookRecord) => {
    setTogglingId(webhook.id);
    setActionMsg(null);
    const nextEnabled = !webhook.enabled;
    try {
      await updateAlertWebhook(webhook.id, { enabled: nextEnabled });
      setWebhooks((prev) =>
        prev.map((item) =>
          item.id === webhook.id ? { ...item, enabled: nextEnabled } : item,
        ),
      );
    } catch (err) {
      setActionMsg({
        type: 'err',
        text: formatReadableError(err, 'Unable to update webhook status.'),
      });
    } finally {
      setTogglingId(null);
    }
  };

  const startEdit = (webhook: AlertWebhookRecord) => {
    setEditingId(webhook.id);
    setEditSeverity(webhook.minSeverity);
    setEditMention(webhook.mentionTag || 'none');
    setEditEvents(webhook.events);
    setActionMsg(null);
  };

  const handleSaveEdit = async (webhookId: string) => {
    if (editEvents.length === 0) {
      setActionMsg({ type: 'err', text: 'Select at least one security event.' });
      return;
    }
    setUpdatingId(webhookId);
    setActionMsg(null);
    try {
      await updateAlertWebhook(webhookId, {
        minSeverity: editSeverity,
        mentionTag: editMention,
        events: editEvents,
      });
      setWebhooks((prev) =>
        prev.map((item) =>
          item.id === webhookId
            ? {
                ...item,
                minSeverity: editSeverity,
                mentionTag: editMention,
                events: Array.from(new Set(editEvents)),
              }
            : item,
        ),
      );
      setEditingId(null);
      setActionMsg({ type: 'ok', text: 'Webhook alert rules updated.' });
    } catch (err) {
      setActionMsg({
        type: 'err',
        text: formatReadableError(err, 'Unable to update webhook rules.'),
      });
    } finally {
      setUpdatingId(null);
    }
  };

  const handleTest = async (webhook: AlertWebhookRecord) => {
    setTestingId(webhook.id);
    setActionMsg(null);
    try {
      const token = await getIdToken(true).catch(() => getIdToken(false).catch(() => null));
      if (!token) {
        throw new Error('Your session expired. Please sign in again to send a test alert.');
      }

      const res = await fetch('/api/settings/webhooks/test', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          provider: webhook.provider,
          url: webhook.url,
          webhookName: webhook.name,
          minSeverity: webhook.minSeverity,
          events: webhook.events.length ? webhook.events : DEFAULT_EVENTS,
          mentionTag: webhook.mentionTag || 'none',
        }),
      });

      const data = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        statusCode?: number | null;
        latencyMs?: number;
        message?: string;
        error?: string;
      };

      const ok = Boolean(res.ok && data.ok);
      const statusCode = typeof data.statusCode === 'number' ? data.statusCode : null;
      const nowIso = new Date().toISOString();
      const summaryText = ok
        ? `Delivered${statusCode ? ` (HTTP ${statusCode})` : ''}${typeof data.latencyMs === 'number' ? ` in ${data.latencyMs}ms` : ''}.`
        : data.message || data.error || 'Delivery failed. Check the webhook URL and channel permissions.';

      setTestFeedback((prev) => ({
        ...prev,
        [webhook.id]: { ok, text: summaryText },
      }));

      setWebhooks((prev) =>
        prev.map((item) =>
          item.id === webhook.id
            ? {
                ...item,
                lastTestStatus: ok ? 'success' : 'failed',
                lastTestCode: statusCode,
                lastTestedAt: nowIso,
              }
            : item,
        ),
      );

      // Persist test outcome when connected
      await updateAlertWebhook(webhook.id, {
        lastTestStatus: ok ? 'success' : 'failed',
        lastTestCode: statusCode,
        lastTestedAt: nowIso,
      }).catch(() => undefined);
    } catch (err) {
      const msg = formatReadableError(err, 'Unable to send test alert.');
      setTestFeedback((prev) => ({
        ...prev,
        [webhook.id]: { ok: false, text: msg },
      }));
    } finally {
      setTestingId(null);
    }
  };

  const handleDelete = async (webhookId: string) => {
    setDeletingId(webhookId);
    setActionMsg(null);
    try {
      await deleteAlertWebhook(webhookId);
      setWebhooks((prev) => prev.filter((item) => item.id !== webhookId));
      setConfirmDeleteId(null);
      setActionMsg({ type: 'ok', text: 'Webhook removed.' });
    } catch (err) {
      setActionMsg({
        type: 'err',
        text: formatReadableError(err, 'Unable to remove webhook.'),
      });
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-xs text-slate-400">Active Webhooks</p>
          <p className="text-2xl font-semibold text-white font-mono tabular-nums mt-1">
            {stats.active}
            <span className="text-sm text-slate-500 font-normal">
              {' '}
              / {ALERT_WEBHOOK_LIMITS.maxPerUser}
            </span>
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-xs text-slate-400">Slack Channels</p>
          <p className="text-2xl font-semibold text-emerald-300 font-mono tabular-nums mt-1">
            {stats.slack}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-xs text-slate-400">Discord Channels</p>
          <p className="text-2xl font-semibold text-indigo-300 font-mono tabular-nums mt-1">
            {stats.discord}
          </p>
        </div>
        <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-4">
          <p className="text-xs text-slate-400">Protected Delivery</p>
          <p className="text-sm font-medium text-cyan-300 mt-2 inline-flex items-center gap-1.5">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            HTTPS Allowlist
          </p>
        </div>
      </div>

      {/* Add Webhook Card */}
      <form
        onSubmit={handleCreate}
        className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <BellRing className="w-4 h-4 text-cyan-400" />
              Add Slack or Discord Alert Webhook
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Forward automated critical security alerts directly to your incident response channel.
            </p>
          </div>
          <span className="text-xs text-slate-400 font-mono tabular-nums">
            {stats.total}/{ALERT_WEBHOOK_LIMITS.maxPerUser} configured
          </span>
        </div>

        {/* Provider Selector */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <button
            type="button"
            onClick={() => handleProviderSwitch('slack')}
            className={`text-left p-4 rounded-lg border transition-colors ${
              provider === 'slack'
                ? 'bg-emerald-500/10 border-emerald-400/60 text-white'
                : 'bg-[#070e1c] border-[#1a2b47] text-slate-300 hover:border-slate-500'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-sm font-semibold">
                <Hash className="w-4 h-4 text-emerald-400" />
                Slack Incoming Webhook
              </span>
              {provider === 'slack' && (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              )}
            </div>
            <p className="text-xs text-slate-400 mt-1.5 font-mono truncate">
              https://hooks.slack.com/services/...
            </p>
          </button>

          <button
            type="button"
            onClick={() => handleProviderSwitch('discord')}
            className={`text-left p-4 rounded-lg border transition-colors ${
              provider === 'discord'
                ? 'bg-indigo-500/10 border-indigo-400/60 text-white'
                : 'bg-[#070e1c] border-[#1a2b47] text-slate-300 hover:border-slate-500'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="inline-flex items-center gap-2 text-sm font-semibold">
                <MessageSquare className="w-4 h-4 text-indigo-400" />
                Discord Channel Webhook
              </span>
              {provider === 'discord' && (
                <CheckCircle2 className="w-4 h-4 text-indigo-400 shrink-0" />
              )}
            </div>
            <p className="text-xs text-slate-400 mt-1.5 font-mono truncate">
              https://discord.com/api/webhooks/...
            </p>
          </button>
        </div>

        {/* Inputs */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1" htmlFor="webhook-name">
              Friendly Name
            </label>
            <input
              id="webhook-name"
              type="text"
              required
              maxLength={ALERT_WEBHOOK_LIMITS.maxNameLength}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={provider === 'slack' ? 'SOC Incident Room' : 'SecOps War Room'}
              className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white placeholder:text-slate-600 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1" htmlFor="webhook-channel">
              Channel Label <span className="text-slate-500">(optional)</span>
            </label>
            <input
              id="webhook-channel"
              type="text"
              maxLength={ALERT_WEBHOOK_LIMITS.maxChannelLabelLength}
              value={channelLabel}
              onChange={(e) => setChannelLabel(e.target.value)}
              placeholder={provider === 'slack' ? '#sec-alerts' : '#security-incidents'}
              className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white placeholder:text-slate-600 focus:outline-none focus:border-cyan-400"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs text-slate-400 mb-1" htmlFor="webhook-url">
            {provider === 'slack' ? 'Slack' : 'Discord'} Webhook URL
          </label>
          <div className="relative">
            <input
              id="webhook-url"
              type={showUrl ? 'text' : 'password'}
              required
              maxLength={ALERT_WEBHOOK_LIMITS.maxUrlLength}
              autoComplete="off"
              spellCheck={false}
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder={
                provider === 'slack'
                  ? 'https://hooks.slack.com/services/T000000/B000000/XXXXXXXX'
                  : 'https://discord.com/api/webhooks/123456789012345678/XXXXXXXX'
              }
              className="w-full pl-3.5 pr-10 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm font-mono text-white placeholder:text-slate-600 focus:outline-none focus:border-cyan-400"
            />
            <button
              type="button"
              onClick={() => setShowUrl((prev) => !prev)}
              aria-label={showUrl ? 'Hide webhook URL' : 'Show webhook URL'}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-white p-1"
            >
              {showUrl ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>
          {liveUrlValidation && !liveUrlValidation.ok && (
            <p className="text-xs text-amber-300 mt-1.5 flex items-center gap-1.5">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
              {liveUrlValidation.error}
            </p>
          )}
          {liveUrlValidation && liveUrlValidation.ok && (
            <p className="text-xs text-emerald-400 mt-1.5 flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              Verified HTTPS endpoint on {liveUrlValidation.hostname}
            </p>
          )}
        </div>

        {/* Severity & Mention */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1" htmlFor="webhook-severity">
              Minimum Alert Severity
            </label>
            <select
              id="webhook-severity"
              value={minSeverity}
              onChange={(e) => setMinSeverity(e.target.value as AlertWebhookSeverity)}
              className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-cyan-400"
            >
              <option value="critical">Critical alerts only</option>
              <option value="high">High &amp; Critical alerts</option>
            </select>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1" htmlFor="webhook-mention">
              Channel Mention Tag
            </label>
            <select
              id="webhook-mention"
              value={mentionTag}
              onChange={(e) =>
                setMentionTag(e.target.value as 'none' | 'here' | 'channel')
              }
              className="w-full px-3.5 py-2 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-cyan-400"
            >
              <option value="none">No mention tag</option>
              <option value="here">@here (online responders)</option>
              <option value="channel">
                {provider === 'slack' ? '@channel' : '@everyone'} (all members)
              </option>
            </select>
          </div>
        </div>

        {/* Event Checkboxes */}
        <div>
          <p className="text-xs text-slate-400 mb-2">Security Events to Forward</p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {ALERT_WEBHOOK_EVENTS.map((ev) => {
              const checked = events.includes(ev.id);
              return (
                <label
                  key={ev.id}
                  className={`flex items-start gap-2.5 p-3 rounded-lg border cursor-pointer transition-colors ${
                    checked
                      ? 'bg-cyan-500/10 border-cyan-400/50 text-white'
                      : 'bg-[#070e1c] border-[#1a2b47] text-slate-300 hover:border-slate-500'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggleEvent(ev.id)}
                    className="mt-0.5 accent-cyan-400 shrink-0"
                  />
                  <span className="min-w-0">
                    <span className="block text-xs font-semibold">{ev.label}</span>
                    <span className="block text-[11px] text-slate-400 leading-snug mt-0.5">
                      {ev.description}
                    </span>
                  </span>
                </label>
              );
            })}
          </div>
        </div>

        {formMsg && (
          <div
            className={`text-xs rounded-md px-3.5 py-2.5 border flex items-start gap-2 ${
              formMsg.type === 'ok'
                ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
                : 'bg-red-500/10 border-red-500/40 text-red-300'
            }`}
          >
            {formMsg.type === 'ok' ? (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            ) : (
              <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <span>{formMsg.text}</span>
          </div>
        )}

        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 pt-1">
          <p className="text-xs text-slate-400 leading-relaxed">
            URLs are masked after saving and only accepted from official Slack or Discord HTTPS domains. Test alerts send through our authenticated server.
          </p>
          <button
            type="submit"
            disabled={saving || (liveUrlValidation !== null && !liveUrlValidation.ok)}
            className="inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-md bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-semibold text-sm transition-colors shrink-0"
          >
            {saving ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Plus className="w-4 h-4" />
            )}
            Save Webhook
          </button>
        </div>
      </form>

      {/* Saved Webhooks List */}
      <div className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-6 space-y-4">
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-base font-semibold text-white flex items-center gap-2">
            <Webhook className="w-4 h-4 text-cyan-400" />
            Configured Alert Webhooks
          </h2>
          {loading && <Loader2 className="w-4 h-4 text-slate-400 animate-spin" />}
        </div>

        {loadError && (
          <div className="text-xs rounded-md px-3.5 py-2.5 bg-red-500/10 border border-red-500/40 text-red-300">
            {loadError}
          </div>
        )}

        {actionMsg && (
          <div
            className={`text-xs rounded-md px-3.5 py-2.5 border ${
              actionMsg.type === 'ok'
                ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
                : 'bg-red-500/10 border-red-500/40 text-red-300'
            }`}
          >
            {actionMsg.text}
          </div>
        )}

        {!loading && webhooks.length === 0 && (
          <div className="text-center py-10 px-4 border border-dashed border-[#243859] rounded-lg bg-[#070e1c]">
            <BellRing className="w-7 h-7 text-slate-500 mx-auto mb-2" />
            <p className="text-sm font-medium text-slate-200">No alert webhooks configured yet</p>
            <p className="text-xs text-slate-400 mt-1 max-w-md mx-auto">
              Connect a Slack or Discord webhook above to automatically alert your team whenever critical threats or misconfigurations are detected.
            </p>
          </div>
        )}

        {webhooks.length > 0 && (
          <div className="space-y-3">
            {webhooks.map((wh) => {
              const feedback = testFeedback[wh.id];
              const isEditing = editingId === wh.id;
              const isConfirmingDelete = confirmDeleteId === wh.id;

              return (
                <div
                  key={wh.id}
                  className="bg-[#070e1c] border border-[#1a2b47] rounded-lg p-4 space-y-3"
                >
                  <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-3">
                    <div className="space-y-1.5 min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <ProviderBadge provider={wh.provider} />
                        <span className="text-sm font-semibold text-white">{wh.name}</span>
                        {wh.channelLabel && (
                          <span className="text-xs font-mono text-slate-400">
                            {wh.channelLabel}
                          </span>
                        )}
                        <span
                          className={`text-[11px] font-medium px-2 py-0.5 rounded border ${
                            wh.enabled
                              ? 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10'
                              : 'text-slate-400 border-slate-600/50 bg-slate-800/40'
                          }`}
                        >
                          {wh.enabled ? 'Active' : 'Paused'}
                        </span>
                        <span
                          className={`text-[11px] font-medium px-2 py-0.5 rounded border ${
                            wh.minSeverity === 'critical'
                              ? 'text-red-300 border-red-500/30 bg-red-500/10'
                              : 'text-amber-300 border-amber-500/30 bg-amber-500/10'
                          }`}
                        >
                          {wh.minSeverity === 'critical' ? 'Critical only' : 'High & Critical'}
                        </span>
                      </div>

                      <p className="text-xs font-mono text-slate-400 break-all">
                        {maskWebhookUrl(wh.url)}
                      </p>

                      <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                        {wh.events.map((evId) => {
                          const meta = ALERT_WEBHOOK_EVENTS.find((e) => e.id === evId);
                          return (
                            <span
                              key={evId}
                              className="text-[11px] text-cyan-200 bg-cyan-500/10 border border-cyan-500/20 px-2 py-0.5 rounded"
                            >
                              {meta ? meta.label : evId}
                            </span>
                          );
                        })}
                        {wh.mentionTag && wh.mentionTag !== 'none' && (
                          <span className="text-[11px] text-amber-200 bg-amber-500/10 border border-amber-500/25 px-2 py-0.5 rounded font-mono">
                            @{wh.mentionTag === 'channel' && wh.provider === 'discord' ? 'everyone' : wh.mentionTag}
                          </span>
                        )}
                      </div>

                      <p className="text-[11px] text-slate-500 pt-0.5">
                        Last test:{' '}
                        {wh.lastTestStatus ? (
                          <span
                            className={
                              wh.lastTestStatus === 'success'
                                ? 'text-emerald-400'
                                : 'text-red-400'
                            }
                          >
                            {wh.lastTestStatus === 'success' ? 'Succeeded' : 'Failed'}
                            {wh.lastTestCode ? ` (HTTP ${wh.lastTestCode})` : ''} ·{' '}
                            {formatShortTime(wh.lastTestedAt)}
                          </span>
                        ) : (
                          'Not tested yet'
                        )}
                      </p>
                    </div>

                    {/* Controls */}
                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={testingId === wh.id}
                        onClick={() => void handleTest(wh)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-200 text-xs font-medium disabled:opacity-50 transition-colors"
                      >
                        {testingId === wh.id ? (
                          <Loader2 className="w-3.5 h-3.5 animate-spin" />
                        ) : (
                          <Send className="w-3.5 h-3.5" />
                        )}
                        Send Test Alert
                      </button>

                      <button
                        type="button"
                        disabled={togglingId === wh.id}
                        onClick={() => void handleToggleEnabled(wh)}
                        className="px-3 py-1.5 rounded-md bg-[#0a1222] hover:bg-[#132138] border border-[#243859] text-slate-200 text-xs font-medium disabled:opacity-50 transition-colors"
                      >
                        {wh.enabled ? 'Pause' : 'Enable'}
                      </button>

                      <button
                        type="button"
                        onClick={() => (isEditing ? setEditingId(null) : startEdit(wh))}
                        className="px-3 py-1.5 rounded-md bg-[#0a1222] hover:bg-[#132138] border border-[#243859] text-slate-200 text-xs font-medium transition-colors"
                      >
                        {isEditing ? 'Close' : 'Edit Rules'}
                      </button>

                      {isConfirmingDelete ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={deletingId === wh.id}
                            onClick={() => void handleDelete(wh.id)}
                            className="px-2.5 py-1.5 rounded-md bg-red-600 hover:bg-red-500 text-white text-xs font-semibold disabled:opacity-50"
                          >
                            {deletingId === wh.id ? 'Removing…' : 'Confirm'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteId(null)}
                            className="px-2.5 py-1.5 rounded-md bg-[#0a1222] border border-[#243859] text-slate-300 text-xs"
                          >
                            Cancel
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmDeleteId(wh.id)}
                          aria-label={`Remove ${wh.name}`}
                          className="p-1.5 rounded-md bg-[#0a1222] hover:bg-red-500/15 border border-[#243859] hover:border-red-500/40 text-slate-400 hover:text-red-300 transition-colors"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </div>
                  </div>

                  {/* Inline test feedback */}
                  {feedback && (
                    <div
                      className={`text-xs rounded-md px-3 py-2 border flex items-center gap-2 ${
                        feedback.ok
                          ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                          : 'bg-red-500/10 border-red-500/30 text-red-300'
                      }`}
                    >
                      {feedback.ok ? (
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      ) : (
                        <XCircle className="w-3.5 h-3.5 shrink-0" />
                      )}
                      <span>{feedback.text}</span>
                    </div>
                  )}

                  {/* Inline Edit Rules drawer */}
                  {isEditing && (
                    <div className="pt-3 mt-1 border-t border-[#16243d] space-y-3">
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">
                            Minimum Severity
                          </label>
                          <select
                            value={editSeverity}
                            onChange={(e) =>
                              setEditSeverity(e.target.value as AlertWebhookSeverity)
                            }
                            className="w-full px-3 py-1.5 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white"
                          >
                            <option value="critical">Critical alerts only</option>
                            <option value="high">High &amp; Critical alerts</option>
                          </select>
                        </div>
                        <div>
                          <label className="block text-[11px] text-slate-400 mb-1">
                            Channel Mention
                          </label>
                          <select
                            value={editMention}
                            onChange={(e) =>
                              setEditMention(
                                e.target.value as 'none' | 'here' | 'channel',
                              )
                            }
                            className="w-full px-3 py-1.5 bg-[#050a14] border border-[#243859] rounded-md text-xs text-white"
                          >
                            <option value="none">No mention tag</option>
                            <option value="here">@here</option>
                            <option value="channel">
                              {wh.provider === 'slack' ? '@channel' : '@everyone'}
                            </option>
                          </select>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                        {ALERT_WEBHOOK_EVENTS.map((ev) => (
                          <label
                            key={ev.id}
                            className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer"
                          >
                            <input
                              type="checkbox"
                              checked={editEvents.includes(ev.id)}
                              onChange={() => toggleEditEvent(ev.id)}
                              className="accent-cyan-400"
                            />
                            <span>{ev.label}</span>
                          </label>
                        ))}
                      </div>

                      <div className="flex justify-end gap-2">
                        <button
                          type="button"
                          onClick={() => setEditingId(null)}
                          className="px-3 py-1.5 rounded-md border border-[#243859] text-slate-300 text-xs"
                        >
                          Cancel
                        </button>
                        <button
                          type="button"
                          disabled={updatingId === wh.id}
                          onClick={() => void handleSaveEdit(wh.id)}
                          className="px-3 py-1.5 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs disabled:opacity-50"
                        >
                          {updatingId === wh.id ? 'Saving…' : 'Save Rules'}
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
