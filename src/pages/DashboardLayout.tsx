import React, { useEffect, useState } from 'react';
import {
  Bot,
  BotMessageSquare,
  Cloud,
  Code2,
  Cpu,
  Eye,
  FileText,
  FileWarning,
  Film,
  History,
  Image as ImageIcon,
  KeyRound,
  LayoutDashboard,
  Link2,
  LogOut,
  MailWarning,
  Menu,
  Radar,
  Settings,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  Volume2,
  VolumeX,
  Wrench,
  X,
} from 'lucide-react';
import { motion } from 'framer-motion';
import { CriticalThreatToastBar } from '../components/CriticalThreatToastBar';
import { LogoReticle } from '../components/MotionGraphics';
import { ThreatAlertSettingsModal } from '../components/ThreatAlertSettingsModal';
import { useAuth } from '../contexts/AuthContext';
import {
  loadAlertAudioEnabled,
  playAudioEnabledChime,
  saveAlertAudioEnabled,
} from '../utils/threatAlertAudio';
import {
  loadThreatAlertSettings,
  saveThreatAlertSettings,
  type ThreatAlertSettings,
} from '../utils/threatAlertSettings';

export type DashboardRoute =
  | 'overview'
  | 'image-detector'
  | 'video-detector'
  | 'url-scanner'
  | 'phishing-detector'
  | 'malware-scanner'
  | 'agentshield'
  | 'codit-audit'
  | 'cloudguard-ai'
  | 'vibe-code'
  | 'phishguard-ai'
  | 'promptguard-ai'
  | 'webguard-ai'
  | 'attacksurface-ai'
  | 'botblocker-ai'
  | 'darkweb-watchdog'
  | 'assistant'
  | 'scan-history'
  | 'threat-center'
  | 'reports'
  | 'settings'
  | 'security'
  | 'admin';

interface DashboardLayoutProps {
  currentRoute: DashboardRoute;
  onNavigate: (route: DashboardRoute) => void;
  onExitToPublic: () => void;
  children: React.ReactNode;
}

const ROUTE_TITLES: Record<DashboardRoute, string> = {
  overview: 'Dashboard Overview',
  'image-detector': 'Deepfake Image Detector',
  'video-detector': 'Deepfake Video Detector',
  'url-scanner': 'URL Security Scanner',
  'phishing-detector': 'Phishing Detector',
  'malware-scanner': 'Malware Static Analysis',
  agentshield: 'AgentShield AI',
  'codit-audit': 'Codit Audit',
  'cloudguard-ai': 'CloudGuard AI',
  'vibe-code': 'Vibe-Code Maintenance & Security',
  'phishguard-ai': 'PhishGuard AI',
  'promptguard-ai': 'PromptGuard AI',
  'webguard-ai': 'WebGuard AI',
  'attacksurface-ai': 'AttackSurface AI',
  'botblocker-ai': 'BotBlocker AI',
  'darkweb-watchdog': 'DarkWeb Watchdog',
  assistant: 'AI Security Assistant',
  'scan-history': 'Scan History',
  'threat-center': 'Threat Intelligence Center',
  reports: 'Reports & Export',
  settings: 'Settings & Billing',
  security: 'Enterprise Security',
  admin: 'Admin Console',
};

export function DashboardLayout({
  currentRoute,
  onNavigate,
  onExitToPublic,
  children,
}: DashboardLayoutProps) {
  const { user, profile, subscription, isAdmin, firestoreNotice, verificationBannerNotice, retryFirestore, signOut, resendVerificationEmail } = useAuth();
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [verifyStatus, setVerifyStatus] = useState<'idle' | 'sending' | 'sent' | 'error'>('idle');
  const [verifyNotice, setVerifyNotice] = useState<string | null>(null);
  const [verifyCooldown, setVerifyCooldown] = useState(0);
  const [alertAudioEnabled, setAlertAudioEnabled] = useState<boolean>(() =>
    loadAlertAudioEnabled(),
  );
  const [alertSettings, setAlertSettings] = useState<ThreatAlertSettings>(() =>
    loadThreatAlertSettings(user?.uid ?? null),
  );
  const [alertSettingsOpen, setAlertSettingsOpen] = useState(false);

  useEffect(() => {
    setAlertSettings(loadThreatAlertSettings(user?.uid ?? null));
  }, [user?.uid]);

  const handleToggleAlertAudio = () => {
    const next = !alertAudioEnabled;
    setAlertAudioEnabled(next);
    saveAlertAudioEnabled(next);
    if (next) {
      playAudioEnabledChime();
      if (alertSettings.audioMinSeverity === 'off') {
        const restored: ThreatAlertSettings = {
          ...alertSettings,
          audioMinSeverity: 'critical',
        };
        setAlertSettings(restored);
        saveThreatAlertSettings(user?.uid ?? null, restored);
      }
    }
  };

  const handleSaveAlertSettings = (next: ThreatAlertSettings, shouldEnableAudio?: boolean) => {
    setAlertSettings(next);
    saveThreatAlertSettings(user?.uid ?? null, next);
    if (typeof shouldEnableAudio === 'boolean') {
      const wasEnabled = alertAudioEnabled;
      setAlertAudioEnabled(shouldEnableAudio);
      saveAlertAudioEnabled(shouldEnableAudio);
      if (shouldEnableAudio && !wasEnabled) {
        playAudioEnabledChime();
      }
    }
  };

  useEffect(() => {
    if (verifyCooldown <= 0) return;
    const timer = window.setInterval(() => {
      setVerifyCooldown((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [verifyCooldown]);

  const handleResendVerification = async () => {
    if (verifyStatus === 'sending' || verifyCooldown > 0) return;
    setVerifyStatus('sending');
    setVerifyNotice(null);
    try {
      await resendVerificationEmail();
      setVerifyStatus('sent');
      setVerifyNotice('Verification email sent. Check your inbox and spam folder.');
      setVerifyCooldown(60);
    } catch (err) {
      setVerifyStatus('error');
      setVerifyNotice(
        err instanceof Error
          ? err.message
          : 'Unable to send verification email right now. Please try again later.',
      );
      setVerifyCooldown(60);
    }
  };

  const navGroups: Array<{
    label: string;
    items: Array<{ id: DashboardRoute; label: string; icon: React.ComponentType<{ className?: string }> }>;
  }> = [
    {
      label: 'Workspace',
      items: [{ id: 'overview', label: 'Overview', icon: LayoutDashboard }],
    },
    {
      label: 'AI Security Suite',
      items: [
        { id: 'agentshield', label: 'AgentShield AI', icon: Cpu },
        { id: 'codit-audit', label: 'Codit Audit', icon: Code2 },
        { id: 'cloudguard-ai', label: 'CloudGuard AI', icon: Cloud },
        { id: 'vibe-code', label: 'Vibe-Code Security', icon: Wrench },
        { id: 'phishguard-ai', label: 'PhishGuard AI', icon: ShieldAlert },
        { id: 'promptguard-ai', label: 'PromptGuard AI', icon: ShieldBan },
        { id: 'webguard-ai', label: 'WebGuard AI', icon: Shield },
        { id: 'attacksurface-ai', label: 'AttackSurface AI', icon: Radar },
        { id: 'botblocker-ai', label: 'BotBlocker AI', icon: Bot },
        { id: 'darkweb-watchdog', label: 'DarkWeb Watchdog', icon: Eye },
      ],
    },
    {
      label: 'Detection Tools',
      items: [
        { id: 'image-detector', label: 'Image Detector', icon: ImageIcon },
        { id: 'video-detector', label: 'Video Detector', icon: Film },
        { id: 'url-scanner', label: 'URL Scanner', icon: Link2 },
        { id: 'phishing-detector', label: 'Phishing Detector', icon: MailWarning },
        { id: 'malware-scanner', label: 'Malware Scanner', icon: FileWarning },
      ],
    },
    {
      label: 'Intelligence',
      items: [
        { id: 'assistant', label: 'AI Assistant', icon: BotMessageSquare },
        { id: 'scan-history', label: 'Scan History', icon: History },
        { id: 'threat-center', label: 'Threat Center', icon: Radar },
        { id: 'reports', label: 'Reports', icon: FileText },
      ],
    },
    {
      label: 'Account',
      items: [
        { id: 'settings', label: 'Settings & Billing', icon: Settings },
        { id: 'security', label: 'Security Center', icon: KeyRound },
        ...(isAdmin ? [{ id: 'admin' as DashboardRoute, label: 'Admin Panel', icon: ShieldCheck }] : []),
      ],
    },
  ];

  const handleSelect = (route: DashboardRoute) => {
    setSidebarOpen(false);
    onNavigate(route);
  };

  const handleSignOut = async () => {
    await signOut();
    onExitToPublic();
  };

  const sidebarContent = (
    <div className="flex flex-col h-full bg-[#321c12] border-r border-[#5a3727]">
      <div className="h-16 px-5 flex items-center justify-between border-b border-[#16243d] shrink-0">
        <motion.button
          type="button"
          onClick={onExitToPublic}
          initial={{ opacity: 0, x: -6 }}
          animate={{ opacity: 1, x: 0 }}
          transition={{ duration: 0.36, ease: [0.16, 1, 0.3, 1] }}
          className="flex items-center gap-3 text-base font-semibold text-white cursor-pointer whitespace-nowrap"
        >
          <LogoReticle>
            <img
              src="/assets/aistudio/Cyber_guard_acccc523.jpg"
              alt="CyberGuard AI logo"
              className="w-8 h-8 rounded object-cover shrink-0"
            />
          </LogoReticle>
          <span>CyberGuard AI</span>
        </motion.button>
        <button
          type="button"
          aria-label="Close sidebar"
          onClick={() => setSidebarOpen(false)}
          className="lg:hidden p-1.5 text-slate-400 hover:text-white"
        >
          <X className="w-5 h-5" />
        </button>
      </div>

      <nav aria-label="Console navigation" className="flex-1 overflow-y-auto px-3 py-5 space-y-6">
        {navGroups.map((group) => (
          <div key={group.label}>
            <p className="px-3 mb-2 text-[11px] font-medium text-slate-500">{group.label}</p>
            <div className="space-y-1">
              {group.items.map((item) => {
                const Icon = item.icon;
                const active = currentRoute === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    data-nav-id={item.id}
                    aria-current={active ? 'page' : undefined}
                    onClick={() => handleSelect(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2 text-sm font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap border-l-2 ${
                      active
                        ? 'bg-blue-600/15 text-blue-400 border-blue-500'
                        : 'text-slate-300 border-transparent hover:bg-[#0f1a2e] hover:text-white'
                    }`}
                  >
                    <Icon className={`w-4 h-4 shrink-0 ${active ? 'text-blue-400' : 'text-slate-400'}`} />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="p-4 border-t border-[#16243d] space-y-3 shrink-0">
        {subscription && (
          <div className="text-xs text-slate-400 space-y-1.5 px-1">
            <div className="flex items-center justify-between">
              <span className={subscription.status === 'trial_exhausted' ? 'text-amber-300 font-medium' : 'capitalize'}>
                {subscription.status === 'trial_exhausted'
                  ? 'Trial Exhausted'
                  : `${subscription.planId} plan`}
              </span>
              <span className="font-mono tabular-nums text-slate-300">
                {subscription.scansUsedThisPeriod}/{subscription.monthlyScanLimit}
              </span>
            </div>
            <div className="w-full h-1.5 bg-[#122038] rounded-full overflow-hidden">
              <div
                className="h-full bg-blue-500 transition-all"
                style={{
                  width: `${Math.min(
                    100,
                    subscription.monthlyScanLimit > 0
                      ? (subscription.scansUsedThisPeriod / subscription.monthlyScanLimit) * 100
                      : 0,
                  )}%`,
                }}
              />
            </div>
          </div>
        )}

        <div className="flex items-center justify-between gap-2 pt-2 border-t border-[#16243d]">
          <div className="min-w-0 px-1">
            <p className="text-xs font-medium text-slate-200 truncate">
              {profile?.displayName || user?.displayName || 'Analyst'}
            </p>
            <p className="text-[11px] text-slate-500 truncate">{user?.email}</p>
          </div>
          <button
            type="button"
            title="Sign out"
            onClick={handleSignOut}
            className="p-2 text-slate-400 hover:text-white hover:bg-[#122038] rounded-md transition-colors cursor-pointer shrink-0"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-[#2b1810] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:block w-64 shrink-0 sticky top-0 h-screen">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer */}
      {sidebarOpen && (
        <div className="lg:hidden fixed inset-0 z-50 flex">
          <div className="w-64 max-w-[85vw] h-full">{sidebarContent}</div>
          <div
            className="flex-1 bg-black/60"
            onClick={() => setSidebarOpen(false)}
            aria-hidden="true"
          />
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="sticky top-0 z-30 h-16 bg-[#2b1810]/90 backdrop-blur-md border-b border-[#5a3727] px-4 lg:px-8 flex items-center justify-between gap-4 no-print">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open menu"
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden p-2 text-slate-300 hover:text-white rounded-md"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm text-slate-400 truncate">
              <span>Console</span>
              <span className="mx-2 text-slate-600">/</span>
              <span className="text-white font-medium">{ROUTE_TITLES[currentRoute]}</span>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              aria-pressed={alertAudioEnabled}
              title={
                alertAudioEnabled
                  ? 'Critical threat audio cues enabled (click to mute)'
                  : 'Enable futuristic audio cues for critical threats'
              }
              onClick={handleToggleAlertAudio}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                alertAudioEnabled
                  ? 'bg-cyan-500/15 border-cyan-400/50 text-cyan-200 hover:bg-cyan-500/25'
                  : 'bg-[#3b2116]/80 border-[#5a3727] text-slate-300 hover:text-white hover:border-[#7c4d38]'
              }`}
            >
              {alertAudioEnabled ? (
                <Volume2 className="w-3.5 h-3.5 text-cyan-300" />
              ) : (
                <VolumeX className="w-3.5 h-3.5 text-slate-400" />
              )}
              <span className="hidden sm:inline">Alert Audio</span>
            </button>

            <button
              type="button"
              aria-label="Alert threshold settings"
              title="Configure threat alert thresholds"
              onClick={() => setAlertSettingsOpen(true)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border bg-[#3b2116]/80 border-[#5a3727] text-slate-300 hover:text-white hover:border-[#7c4d38] transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              <span className="hidden md:inline">Thresholds</span>
            </button>

            {currentRoute !== 'url-scanner' && (
              <button
                type="button"
                onClick={() => onNavigate('url-scanner')}
                className="px-3.5 py-1.5 text-xs font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                New URL Scan
              </button>
            )}
          </div>
        </header>

        <CriticalThreatToastBar
          onNavigate={onNavigate}
          audioEnabled={alertAudioEnabled}
          onToggleAudio={handleToggleAlertAudio}
          settings={alertSettings}
          onOpenSettings={() => setAlertSettingsOpen(true)}
        />

        <ThreatAlertSettingsModal
          open={alertSettingsOpen}
          settings={alertSettings}
          audioEnabled={alertAudioEnabled}
          onClose={() => setAlertSettingsOpen(false)}
          onSave={handleSaveAlertSettings}
        />

        {firestoreNotice && (
          <div className="bg-red-950/45 border-b border-red-800/70 px-4 lg:px-8 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs text-red-200 no-print">
            <span>{firestoreNotice}</span>
            <button
              type="button"
              onClick={() => void retryFirestore()}
              className="font-semibold underline hover:text-white cursor-pointer whitespace-nowrap"
            >
              Retry connection
            </button>
          </div>
        )}

        {user && !user.emailVerified && (
          <div className="bg-amber-950/40 border-b border-amber-800/60 px-4 lg:px-8 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-200 no-print">
            <span>
              {verifyNotice
                ? verifyNotice
                : verificationBannerNotice
                  ? verificationBannerNotice
                  : 'Your email address is not yet verified. Verify your email to unlock full administrative and account security checks.'}
            </span>
            <button
              type="button"
              disabled={verifyStatus === 'sending' || verifyCooldown > 0}
              onClick={() => void handleResendVerification()}
              className="font-medium underline hover:text-white disabled:opacity-60 disabled:no-underline disabled:cursor-not-allowed cursor-pointer whitespace-nowrap"
            >
              {verifyStatus === 'sending'
                ? 'Sending...'
                : verifyCooldown > 0
                  ? verifyStatus === 'sent'
                    ? `Sent (${verifyCooldown}s)`
                    : `Retry in ${verifyCooldown}s`
                  : 'Resend verification email'}
            </button>
          </div>
        )}

        {subscription?.status === 'trial_exhausted' && currentRoute !== 'settings' && (
          <div className="bg-amber-950/45 border-b border-amber-700/70 px-4 lg:px-8 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs text-amber-200 no-print">
            <span>
              Free trial already used for this user ID or email. Upgrade via Airtm (
              <span className="font-mono text-white">mdniloyparves76@gmail.com</span>) to activate a
              paid plan.
            </span>
            <button
              type="button"
              onClick={() => onNavigate('settings')}
              className="font-medium underline hover:text-white cursor-pointer whitespace-nowrap"
            >
              Go to Billing &amp; Airtm Checkout
            </button>
          </div>
        )}

        <main className="flex-1 p-4 lg:p-8 max-w-[1400px] w-full mx-auto">{children}</main>
      </div>
    </div>
  );
}
