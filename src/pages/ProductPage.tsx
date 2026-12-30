import { useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Bot,
  BotMessageSquare,
  Cloud,
  Code2,
  Cpu,
  Eye,
  FileText,
  FileWarning,
  Film,
  Image as ImageIcon,
  Link2,
  MailWarning,
  Radar,
  Server,
  Shield,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Sparkles,
  Wrench,
} from 'lucide-react';
import {
  AGENT_SHIELD_DISCLAIMER,
  AGENT_SHIELD_PLAN_ORDER,
  AGENT_SHIELD_PLANS,
} from '../../shared/agentShield';
import {
  CLOUDGUARD_META,
  type CloudGuardBillingCycle,
  type CloudGuardPlanId,
} from '../../shared/cloudGuard';
import { CODIT_AUDIT_META, type CoditAuditPlanId } from '../../shared/coditAudit';
import {
  VIBE_CODE_META,
  type VibeCodeBillingCycle,
  type VibeCodePlanId,
} from '../../shared/vibeCode';
import {
  PHISHGUARD_META,
  type PhishGuardBillingCycle,
  type PhishGuardPlanId,
} from '../../shared/phishGuard';
import {
  PROMPTGUARD_META,
  type PromptGuardBillingCycle,
  type PromptGuardPlanId,
} from '../../shared/promptGuard';
import {
  WEBGUARD_META,
  type WebGuardBillingCycle,
  type WebGuardPlanId,
} from '../../shared/webGuard';
import {
  ATTACK_SURFACE_META,
  type AttackSurfaceBillingCycle,
  type AttackSurfacePlanId,
} from '../../shared/attackSurface';
import {
  BOTBLOCKER_META,
  type BotBlockerBillingCycle,
  type BotBlockerPlanId,
} from '../../shared/botBlocker';
import {
  DARKWEB_META,
  type DarkWebBillingCycle,
  type DarkWebPlanId,
} from '../../shared/darkWeb';
import { SUBSCRIPTION_PLANS, type PlanId } from '../../shared/types';
import { CloudGuardPlansGrid } from '../components/CloudGuardPlansGrid';
import { CoditAuditPlansGrid } from '../components/CoditAuditPlansGrid';
import { PhishGuardPlansGrid } from '../components/PhishGuardPlansGrid';
import { PromptGuardPlansGrid } from '../components/PromptGuardPlansGrid';
import { VibeCodePlansGrid } from '../components/VibeCodePlansGrid';
import { WebGuardPlansGrid } from '../components/WebGuardPlansGrid';
import { AttackSurfacePlansGrid } from '../components/AttackSurfacePlansGrid';
import { BotBlockerPlansGrid } from '../components/BotBlockerPlansGrid';
import { DarkWebPlansGrid } from '../components/DarkWebPlansGrid';
import { MotionCard, RevealBlock } from '../components/MotionGraphics';
import type { PublicRoute } from '../components/PublicLayout';
import { useAuth } from '../contexts/AuthContext';

interface ProductPageProps {
  onNavigate: (route: PublicRoute | 'dashboard') => void;
  onOpenCheckout?: (planId: PlanId) => void;
  onOpenAgentShield: () => void;
  onOpenCoditAudit: (planId?: CoditAuditPlanId) => void;
  onOpenCloudGuard: (planId?: CloudGuardPlanId, cycle?: CloudGuardBillingCycle) => void;
  onOpenCloudGuardDemo: () => void;
  onOpenVibeCode: (planId?: VibeCodePlanId, cycle?: VibeCodeBillingCycle) => void;
  onOpenVibeCodeDemo: () => void;
  onOpenPhishGuard: (planId?: PhishGuardPlanId, cycle?: PhishGuardBillingCycle) => void;
  onOpenPhishGuardDemo: () => void;
  onOpenPromptGuard: (planId?: PromptGuardPlanId, cycle?: PromptGuardBillingCycle) => void;
  onOpenPromptGuardDemo: () => void;
  onOpenWebGuard: (planId?: WebGuardPlanId, cycle?: WebGuardBillingCycle) => void;
  onOpenWebGuardDemo: () => void;
  onOpenAttackSurface: (planId?: AttackSurfacePlanId, cycle?: AttackSurfaceBillingCycle) => void;
  onOpenAttackSurfaceDemo: () => void;
  onOpenBotBlocker: (planId?: BotBlockerPlanId, cycle?: BotBlockerBillingCycle) => void;
  onOpenBotBlockerDemo: () => void;
  onOpenDarkWeb: (planId?: DarkWebPlanId, cycle?: DarkWebBillingCycle) => void;
  onOpenDarkWebDemo: () => void;
}

const CORE_MODULES = [
  {
    icon: ImageIcon,
    title: 'Deepfake Image Detector',
    description:
      'MIME and magic-byte upload validation, SHA-256 hashing, preliminary visual notes, and modular adapter hooks for external ML detectors.',
  },
  {
    icon: Film,
    title: 'Deepfake Video Detector',
    description:
      'Video format validation with local duration and resolution metadata, ready for external frame and lip-sync verification backends.',
  },
  {
    icon: Link2,
    title: 'Zero-SSRF URL Scanner',
    description:
      'Static inspection for RFC 3986 syntax, punycode labels, userinfo deception, IP literals, and lure patterns without fetching target hosts.',
  },
  {
    icon: MailWarning,
    title: 'Phishing & Social Engineering',
    description:
      'Analyzes email, SMS, and chat content for urgency cues, impersonation indicators, and embedded links without visiting untrusted URLs.',
  },
  {
    icon: FileWarning,
    title: 'Malware Static Analysis',
    description:
      'Evaluates uploaded file hashes, structural attributes, and static risk signals safely without executing untrusted payloads.',
  },
  {
    icon: Radar,
    title: 'Threat Intelligence & IOCs',
    description:
      'Tracks URL reputation, malicious domains, and IOC lookups with clear separation between live API lookups and sample demo entries.',
  },
  {
    icon: BotMessageSquare,
    title: 'Defensive AI Security Assistant',
    description:
      'Scoped exclusively to defensive security guidance, report explanations, hardening checklists, and incident triage support.',
  },
  {
    icon: FileText,
    title: 'Reports, Audit & Export',
    description:
      'Owner-isolated Cloud Firestore scan history, timestamped PDF report exports, and role-gated administrative controls.',
  },
];

const AGENT_SHIELD_CAPABILITIES = [
  'AI agent discovery, inventory, and environment tracking (production, staging, dev)',
  'Permission scope monitoring and least-privilege risk scoring',
  'Prompt injection pattern detection across user and system instructions',
  'Unauthorized tool and API access checks with compound permission validation',
  'Sensitive data leakage detection and secret/PII redaction',
  'Threat alerts, incident triage status tracking, PDF/CSV exports, and audit logs',
];

export function ProductPage({
  onNavigate,
  onOpenCheckout,
  onOpenAgentShield,
  onOpenCoditAudit,
  onOpenCloudGuard,
  onOpenCloudGuardDemo,
  onOpenVibeCode,
  onOpenVibeCodeDemo,
  onOpenPhishGuard,
  onOpenPhishGuardDemo,
  onOpenPromptGuard,
  onOpenPromptGuardDemo,
  onOpenWebGuard,
  onOpenWebGuardDemo,
  onOpenAttackSurface,
  onOpenAttackSurfaceDemo,
  onOpenBotBlocker,
  onOpenBotBlockerDemo,
  onOpenDarkWeb,
  onOpenDarkWebDemo,
}: ProductPageProps) {
  const { user } = useAuth();
  const [cloudGuardCycle, setCloudGuardCycle] = useState<CloudGuardBillingCycle>('monthly');
  const [vibeCodeCycle, setVibeCodeCycle] = useState<VibeCodeBillingCycle>('monthly');
  const [phishGuardCycle, setPhishGuardCycle] = useState<PhishGuardBillingCycle>('monthly');
  const [promptGuardCycle, setPromptGuardCycle] = useState<PromptGuardBillingCycle>('monthly');
  const [webGuardCycle, setWebGuardCycle] = useState<WebGuardBillingCycle>('monthly');
  const [attackSurfaceCycle, setAttackSurfaceCycle] = useState<AttackSurfaceBillingCycle>('monthly');
  const [botBlockerCycle, setBotBlockerCycle] = useState<BotBlockerBillingCycle>('monthly');
  const [darkWebCycle, setDarkWebCycle] = useState<DarkWebBillingCycle>('monthly');
  const corePlans = Object.values(SUBSCRIPTION_PLANS);

  return (
    <div className="max-w-7xl mx-auto px-6 py-16 space-y-20">
      {/* Page Hero */}
      <RevealBlock className="max-w-3xl space-y-5">
        <p className="text-xs font-medium text-blue-400 tracking-wide">Product Suite</p>
        <h1 className="text-4xl lg:text-5xl font-semibold tracking-tight text-white leading-[1.12]">
          Five integrated security products. One unified platform.
        </h1>
        <p className="text-base text-slate-300 leading-relaxed">
          CyberGuard AI combines human-facing threat and media verification,{' '}
          <span className="text-white font-medium">AgentShield AI</span> for autonomous AI agents,{' '}
          <span className="text-white font-medium">Codit Audit</span> for AI-powered source code
          auditing, <span className="text-cyan-300 font-medium">CloudGuard AI</span> for
          continuous multi-cloud posture monitoring, and{' '}
          <span className="text-emerald-300 font-medium">Vibe-Code Maintenance &amp; Security</span>{' '}
          for AI-generated codebases—under shared authentication, isolated Firestore records, and Airtm billing.
        </p>
        <div className="flex flex-wrap items-center gap-3 pt-2">
          <button
            type="button"
            onClick={() => onNavigate(user ? 'dashboard' : 'register')}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors cursor-pointer"
          >
            <span>{user ? 'Open Console' : 'Start Free Workspace'}</span>
            <ArrowRight className="w-4 h-4" />
          </button>
          <button
            type="button"
            onClick={onOpenAgentShield}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md transition-colors cursor-pointer"
          >
            <Cpu className="w-4 h-4 text-blue-400" />
            <span>Open AgentShield AI</span>
          </button>
          <a
            href="#codit-audit"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md transition-colors"
          >
            <Code2 className="w-4 h-4 text-emerald-400" />
            <span>Codit Audit Plans</span>
          </a>
          <a
            href="#cloudguard-ai"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-cyan-200 border border-cyan-500/40 rounded-md transition-colors"
          >
            <Cloud className="w-4 h-4 text-cyan-400" />
            <span>CloudGuard AI</span>
          </a>
          <a
            href="#vibe-code"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-emerald-200 border border-emerald-500/40 rounded-md transition-colors"
          >
            <Wrench className="w-4 h-4 text-emerald-400" />
            <span>Vibe-Code Security</span>
          </a>
          <a
            href="#phishguard-ai"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-red-200 border border-red-500/40 rounded-md transition-colors"
          >
            <ShieldAlert className="w-4 h-4 text-red-400" />
            <span>PhishGuard AI</span>
          </a>
          <a
            href="#promptguard-ai"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#111730] hover:bg-[#192145] text-violet-200 border border-violet-500/40 rounded-md transition-colors"
          >
            <ShieldBan className="w-4 h-4 text-violet-400" />
            <span>PromptGuard AI</span>
          </a>
          <a
            href="#webguard-ai"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#0a182d] hover:bg-[#112545] text-cyan-200 border border-cyan-500/40 rounded-md transition-colors"
          >
            <Shield className="w-4 h-4 text-cyan-400" />
            <span>WebGuard AI</span>
          </a>
          <a
            href="#attacksurface-ai"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#07192d] hover:bg-[#0d2a49] text-cyan-100 border border-cyan-400/40 rounded-md transition-colors"
          >
            <Radar className="w-4 h-4 text-cyan-300" />
            <span>AttackSurface AI</span>
          </a>
          <a
            href="#botblocker-ai"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#111827] hover:bg-slate-800 text-[#06B6D4] border border-[#06B6D4]/45 rounded-md transition-colors"
          >
            <Bot className="w-4 h-4 text-[#06B6D4]" />
            <span>BotBlocker AI</span>
          </a>
          <a
            href="#darkweb-watchdog"
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-[#070B14] hover:bg-[#111827] text-[#8B5CF6] border border-[#8B5CF6]/45 rounded-md transition-colors"
          >
            <Eye className="w-4 h-4 text-[#8B5CF6]" />
            <span>DarkWeb Watchdog</span>
          </a>
          <button
            type="button"
            onClick={() => onNavigate('pricing')}
            className="px-5 py-2.5 text-sm font-medium text-slate-300 hover:text-white border border-[#1e304d] hover:border-slate-500 rounded-md transition-colors cursor-pointer"
          >
            Compare Pricing
          </button>
        </div>
      </RevealBlock>

      {/* Product 1: CyberGuard AI Core */}
      <section className="space-y-8 border-t border-[#16243d] pt-14">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="max-w-2xl">
            <p className="text-xs font-mono text-blue-400 mb-2">PRODUCT 01</p>
            <h2 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
              CyberGuard AI Core Suite
            </h2>
            <p className="text-sm text-slate-400 mt-2 leading-relaxed">
              Defensive inspection tools for URLs, phishing messages, suspicious files, deepfake
              media adapters, and threat intelligence workflows.
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigate('features')}
            className="inline-flex items-center gap-1.5 text-sm font-medium text-blue-400 hover:text-blue-300 cursor-pointer shrink-0"
          >
            <span>Explore detailed features</span>
            <ArrowRight className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
          {CORE_MODULES.map((mod, idx) => {
            const Icon = mod.icon;
            return (
              <MotionCard
                key={mod.title}
                delay={idx * 0.03}
                className="bg-[#0a1222] border border-[#1a2b47] hover:border-blue-500/40 transition-colors rounded-lg p-5 space-y-3"
              >
                <Icon className="w-5 h-5 text-blue-400" />
                <h3 className="text-sm font-semibold text-white">{mod.title}</h3>
                <p className="text-xs text-slate-400 leading-relaxed">{mod.description}</p>
              </MotionCard>
            );
          })}
        </div>

        <div className="bg-[#070e1c] border border-[#1a2b47] rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <p className="text-sm font-medium text-white">Core Platform Plans</p>
            <p className="text-xs text-slate-400">
              {corePlans
                .map((p) => `${p.name}: $${p.monthlyPriceUsd}/mo (${p.monthlyScanLimit} scans)`)
                .join(' · ')}
            </p>
          </div>
          {onOpenCheckout && (
            <button
              type="button"
              onClick={() => onOpenCheckout('pro')}
              className="px-4 py-2 text-xs font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md transition-colors cursor-pointer shrink-0"
            >
              Subscribe to Core Pro
            </button>
          )}
        </div>
      </section>

      {/* Product 2: AgentShield AI */}
      <section className="space-y-8 border-t border-[#16243d] pt-14">
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
          <div className="lg:col-span-6 space-y-5">
            <p className="text-xs font-mono text-cyan-400">PRODUCT 02</p>
            <h2 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight">
              AgentShield AI
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Built directly inside the CyberGuard AI console to inventory autonomous agents, detect
              prompt injection and secret leakage, audit tool permissions, and enforce per-tier
              agent and monthly scan quotas server-side.
            </p>
            <ul className="space-y-2.5 text-sm text-slate-300">
              {AGENT_SHIELD_CAPABILITIES.map((cap) => (
                <li key={cap} className="flex items-start gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>{cap}</span>
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap items-center gap-3 pt-2">
              <button
                type="button"
                onClick={onOpenAgentShield}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors cursor-pointer"
              >
                <span>Launch AgentShield AI</span>
                <ArrowRight className="w-4 h-4" />
              </button>
              <span className="text-xs text-slate-400">
                Includes Simulated Demo mode with no quota usage
              </span>
            </div>
          </div>

          <div className="lg:col-span-6 grid grid-cols-1 sm:grid-cols-2 gap-4">
            {AGENT_SHIELD_PLAN_ORDER.map((planId) => {
              const plan = AGENT_SHIELD_PLANS[planId];
              return (
                <div
                  key={plan.id}
                  className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-5 flex flex-col justify-between gap-4"
                >
                  <div className="space-y-2">
                    <div className="flex items-baseline justify-between gap-2">
                      <h3 className="text-base font-semibold text-white">{plan.name}</h3>
                      <span className="text-lg font-semibold font-mono tabular-nums text-white">
                        ${plan.monthlyPriceUsd}
                        <span className="text-xs font-sans font-normal text-slate-400">/mo</span>
                      </span>
                    </div>
                    <p className="text-xs text-slate-400">{plan.audience}</p>
                    <p className="text-xs text-slate-200 font-mono tabular-nums pt-2 border-t border-[#16243d]">
                      {plan.maxAgents} agents · {plan.monthlyScanLimit.toLocaleString()} scans/mo
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={onOpenAgentShield}
                    className="w-full py-2 text-xs font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-200 border border-[#243859] rounded-md transition-colors cursor-pointer"
                  >
                    Open in Console
                  </button>
                </div>
              );
            })}
          </div>
        </div>

        <p className="text-[11px] text-slate-500 leading-relaxed pt-4 border-t border-[#16243d]">
          {AGENT_SHIELD_DISCLAIMER}
        </p>
      </section>

      {/* Product 3: Codit Audit */}
      <section id="codit-audit" className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <p className="text-xs font-mono text-emerald-400">
              PRODUCT 03 · {CODIT_AUDIT_META.category.toUpperCase()}
            </p>
            <h2 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight flex items-center gap-3">
              <Code2 className="w-7 h-7 text-emerald-400 shrink-0" />
              <span>{CODIT_AUDIT_META.name}</span>
            </h2>
            <p className="text-sm lg:text-base text-slate-300 leading-relaxed">
              {CODIT_AUDIT_META.tagline}
            </p>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 pt-2">
              {CODIT_AUDIT_META.keyFeatures.map((feat) => (
                <div key={feat} className="flex items-start gap-2 text-sm text-slate-200">
                  <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                  <span>{feat}</span>
                </div>
              ))}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => onOpenCoditAudit('professional')}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors cursor-pointer"
            >
              <span>Subscribe to Codit Audit</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenCoditAudit()}
              className="px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md transition-colors cursor-pointer"
            >
              View Plans in Console
            </button>
          </div>
        </div>

        <CoditAuditPlansGrid
          onSelectPlan={(planId) => onOpenCoditAudit(planId)}
          onContactEnterprise={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {CODIT_AUDIT_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>). The Free
          plan is strictly limited to one trial per user account and email address.
        </p>
      </section>

      {/* Product 4: CloudGuard AI */}
      <section id="cloudguard-ai" className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <p className="text-xs font-mono text-cyan-400">
              PRODUCT 04 · {CLOUDGUARD_META.category.toUpperCase()}
            </p>
            <h2 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight flex items-center gap-3">
              <Cloud className="w-7 h-7 text-cyan-400 shrink-0" />
              <span>{CLOUDGUARD_META.name}</span>
            </h2>
            <p className="text-sm lg:text-base text-cyan-200/90 font-medium">
              {CLOUDGUARD_META.tagline}
            </p>
            <p className="text-sm text-slate-300 leading-relaxed">{CLOUDGUARD_META.description}</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Server className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>AWS, Azure &amp; GCP Posture</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <AlertTriangle className="w-4 h-4 text-amber-300 shrink-0" />
                <span>Exposed Bucket &amp; IAM Alerts</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>AI Terraform / CLI Fixes</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenCloudGuardDemo}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer"
            >
              <span>Try Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenCloudGuard(undefined, cloudGuardCycle)}
              className="px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md transition-colors cursor-pointer"
            >
              Open Workspace
            </button>
          </div>
        </div>

        <CloudGuardPlansGrid
          billingCycle={cloudGuardCycle}
          onBillingCycleChange={setCloudGuardCycle}
          onSelectPlan={(planId, cycle) => onOpenCloudGuard(planId, cycle)}
          onContactSales={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {CLOUDGUARD_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>).
        </p>
      </section>

      {/* Product 5: Vibe-Code Maintenance & Security */}
      <section id="vibe-code" className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <p className="text-xs font-mono text-emerald-400">
              PRODUCT 05 · {VIBE_CODE_META.category.toUpperCase()}
            </p>
            <h2 className="text-2xl lg:text-3xl font-semibold text-white tracking-tight flex items-center gap-3">
              <Wrench className="w-7 h-7 text-emerald-400 shrink-0" />
              <span>{VIBE_CODE_META.name}</span>
            </h2>
            <p className="text-sm lg:text-base text-emerald-200/90 font-medium">
              {VIBE_CODE_META.tagline}
            </p>
            <p className="text-sm text-slate-300 leading-relaxed">{VIBE_CODE_META.description}</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Code2 className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>AI Codebase Static Scanner</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Sparkles className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>1-Click Auto-Patch Diff Viewer</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Dependency &amp; Runtime Guard</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenVibeCodeDemo}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 rounded-md transition-colors cursor-pointer"
            >
              <span>Try Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenVibeCode(undefined, vibeCodeCycle)}
              className="px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md transition-colors cursor-pointer"
            >
              Open Workspace
            </button>
          </div>
        </div>

        <VibeCodePlansGrid
          billingCycle={vibeCodeCycle}
          onBillingCycleChange={setVibeCodeCycle}
          onSelectPlan={(planId, cycle) => onOpenVibeCode(planId, cycle)}
          onContactSales={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {VIBE_CODE_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>).
        </p>
      </section>

      {/* PhishGuard AI Flagship Section */}
      <section id="phishguard-ai" className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <div className="flex items-center gap-2 text-red-400">
              <ShieldAlert className="w-5 h-5" />
              <span className="text-xs font-mono uppercase tracking-wider">
                Flagship &middot; {PHISHGUARD_META.category}
              </span>
            </div>
            <h2 className="text-3xl font-semibold text-white tracking-tight">
              {PHISHGUARD_META.name}
            </h2>
            <p className="text-base text-red-100/90">{PHISHGUARD_META.tagline}</p>
            <p className="text-sm text-slate-400 leading-relaxed">{PHISHGUARD_META.description}</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Link2 className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>VirusTotal &amp; Safe Browsing URLs</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <MailWarning className="w-4 h-4 text-red-400 shrink-0" />
                <span>SPF / DKIM / DMARC Header Forensics</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>Lookalike Watch &amp; Deepfake Checks</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenPhishGuardDemo}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer"
            >
              <span>Try Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenPhishGuard(undefined, phishGuardCycle)}
              className="px-5 py-2.5 text-sm font-medium bg-[#0f1a2e] hover:bg-[#172846] text-slate-100 border border-[#243859] rounded-md transition-colors cursor-pointer"
            >
              Open Workspace
            </button>
          </div>
        </div>

        <PhishGuardPlansGrid
          billingCycle={phishGuardCycle}
          onBillingCycleChange={setPhishGuardCycle}
          onSelectPlan={(planId, cycle) => onOpenPhishGuard(planId, cycle)}
          onContactSales={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {PHISHGUARD_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>).
        </p>
      </section>

      {/* PromptGuard AI Flagship Section */}
      <section id="promptguard-ai" className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <div className="flex items-center gap-2 text-violet-400">
              <ShieldBan className="w-5 h-5" />
              <span className="text-xs font-mono uppercase tracking-wider">
                Flagship &middot; {PROMPTGUARD_META.category}
              </span>
            </div>
            <h2 className="text-3xl font-semibold text-white tracking-tight">
              {PROMPTGUARD_META.name}
            </h2>
            <p className="text-base text-violet-100/90">{PROMPTGUARD_META.tagline}</p>
            <p className="text-sm text-slate-400 leading-relaxed">{PROMPTGUARD_META.description}</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldBan className="w-4 h-4 text-rose-400 shrink-0" />
                <span>Prompt Injection &amp; Jailbreak Blocker</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldCheck className="w-4 h-4 text-violet-400 shrink-0" />
                <span>System Prompt &amp; PII Output Guard</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Code2 className="w-4 h-4 text-indigo-400 shrink-0" />
                <span>1-Line OpenAI / Gemini Proxy API</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenPromptGuardDemo}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-violet-600 hover:bg-violet-500 text-white rounded-md transition-colors cursor-pointer"
            >
              <span>Try Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenPromptGuard(undefined, promptGuardCycle)}
              className="px-5 py-2.5 text-sm font-medium bg-[#111730] hover:bg-[#192145] text-violet-100 border border-violet-500/40 rounded-md transition-colors cursor-pointer"
            >
              Open Workspace
            </button>
          </div>
        </div>

        <PromptGuardPlansGrid
          billingCycle={promptGuardCycle}
          onBillingCycleChange={setPromptGuardCycle}
          onSelectPlan={(planId, cycle) => onOpenPromptGuard(planId, cycle)}
          onContactSales={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {PROMPTGUARD_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>).
        </p>
      </section>

      {/* WebGuard AI Flagship Section */}
      <section id="webguard-ai" className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <div className="flex items-center gap-2 text-cyan-400">
              <Shield className="w-5 h-5" />
              <span className="text-xs font-mono uppercase tracking-wider">
                Flagship &middot; {WEBGUARD_META.category}
              </span>
            </div>
            <h2 className="text-3xl font-semibold text-white tracking-tight">
              {WEBGUARD_META.name}
            </h2>
            <p className="text-base text-cyan-100/90">{WEBGUARD_META.tagline}</p>
            <p className="text-sm text-slate-400 leading-relaxed">{WEBGUARD_META.description}</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Shield className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>OWASP Top 10 WAF &amp; SQLi/XSS Inspector</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Radar className="w-4 h-4 text-amber-300 shrink-0" />
                <span>Bot Traffic Analysis &amp; Geo-Blocking</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldCheck className="w-4 h-4 text-sky-400 shrink-0" />
                <span>CNAME, Cloudflare &amp; Nginx Onboarding</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenWebGuardDemo}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer"
            >
              <span>Try Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenWebGuard(undefined, webGuardCycle)}
              className="px-5 py-2.5 text-sm font-medium bg-[#0a182d] hover:bg-[#112545] text-cyan-100 border border-cyan-500/40 rounded-md transition-colors cursor-pointer"
            >
              Open Workspace
            </button>
          </div>
        </div>

        <WebGuardPlansGrid
          billingCycle={webGuardCycle}
          onBillingCycleChange={setWebGuardCycle}
          onSelectPlan={(planId, cycle) => onOpenWebGuard(planId, cycle)}
          onContactSales={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {WEBGUARD_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>).
        </p>
      </section>

      {/* AttackSurface AI Flagship Section */}
      <section id="attacksurface-ai" className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <div className="flex items-center gap-2 text-cyan-300">
              <Radar className="w-5 h-5" />
              <span className="text-xs font-mono uppercase tracking-wider">
                Flagship &middot; {ATTACK_SURFACE_META.category}
              </span>
            </div>
            <h2 className="text-3xl font-semibold text-white tracking-tight">
              {ATTACK_SURFACE_META.name}
            </h2>
            <p className="text-base text-cyan-100/90">{ATTACK_SURFACE_META.tagline}</p>
            <p className="text-sm text-slate-400 leading-relaxed">{ATTACK_SURFACE_META.description}</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Radar className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Subdomains, IPs, Buckets &amp; SSL Certs</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Server className="w-4 h-4 text-amber-300 shrink-0" />
                <span>Open Ports, Outdated Banners &amp; Shadow IT</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Sparkles className="w-4 h-4 text-sky-400 shrink-0" />
                <span>0–100 Risk Gauge &amp; AI Remediation Advisor</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenAttackSurfaceDemo}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-cyan-500 hover:bg-cyan-400 text-slate-950 rounded-md transition-colors cursor-pointer"
            >
              <span>Try Live Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenAttackSurface(undefined, attackSurfaceCycle)}
              className="px-5 py-2.5 text-sm font-medium bg-[#0a182d] hover:bg-[#112545] text-cyan-100 border border-cyan-500/40 rounded-md transition-colors cursor-pointer"
            >
              Open Workspace
            </button>
          </div>
        </div>

        <AttackSurfacePlansGrid
          billingCycle={attackSurfaceCycle}
          onBillingCycleChange={setAttackSurfaceCycle}
          onSelectPlan={(planId, cycle) => onOpenAttackSurface(planId, cycle)}
          onContactSales={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {ATTACK_SURFACE_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>).
        </p>
      </section>

      {/* BotBlocker AI Flagship Section */}
      <section
        id="botblocker-ai"
        className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20 bg-[#090D16] -mx-6 px-6 py-12 rounded-2xl"
      >
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <div className="flex items-center gap-2 text-[#06B6D4]">
              <Bot className="w-5 h-5" />
              <span className="text-xs font-mono uppercase tracking-wider">
                Flagship &middot; {BOTBLOCKER_META.category}
              </span>
            </div>
            <h2 className="text-3xl font-semibold text-white tracking-tight">
              {BOTBLOCKER_META.name}
            </h2>
            <p className="text-base text-cyan-100/90">{BOTBLOCKER_META.tagline}</p>
            <p className="text-sm text-slate-400 leading-relaxed">{BOTBLOCKER_META.description}</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Bot className="w-4 h-4 text-[#EF4444] shrink-0" />
                <span>Credential Stuffing, Carding &amp; Scrapers</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldCheck className="w-4 h-4 text-[#10B981] shrink-0" />
                <span>AI Behavioral Rules Engine</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Code2 className="w-4 h-4 text-[#06B6D4] shrink-0" />
                <span>1-Click JS Snippet &amp; Site Key Generator</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenBotBlockerDemo}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-[#06B6D4] hover:bg-cyan-400 text-[#090D16] rounded-md transition-colors cursor-pointer"
            >
              <span>Try Live Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenBotBlocker(undefined, botBlockerCycle)}
              className="px-5 py-2.5 text-sm font-medium bg-[#111827] hover:bg-slate-800 text-cyan-100 border border-[#06B6D4]/40 rounded-md transition-colors cursor-pointer"
            >
              Open Workspace
            </button>
          </div>
        </div>

        <BotBlockerPlansGrid
          billingCycle={botBlockerCycle}
          onBillingCycleChange={setBotBlockerCycle}
          onSelectPlan={(planId, cycle) => onOpenBotBlocker(planId, cycle)}
          onContactSales={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {BOTBLOCKER_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>).
        </p>
      </section>

      {/* DarkWeb Watchdog Flagship Section */}
      <section
        id="darkweb-watchdog"
        className="space-y-8 border-t border-[#16243d] pt-14 scroll-mt-20 bg-[#070B14] -mx-6 px-6 py-12 rounded-2xl"
      >
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
          <div className="max-w-3xl space-y-3">
            <div className="flex items-center gap-2 text-[#8B5CF6]">
              <Eye className="w-5 h-5" />
              <span className="text-xs font-mono uppercase tracking-wider">
                Flagship &middot; {DARKWEB_META.category}
              </span>
            </div>
            <h2 className="text-3xl font-semibold text-white tracking-tight">
              {DARKWEB_META.name}
            </h2>
            <p className="text-base text-purple-100/90">{DARKWEB_META.tagline}</p>
            <p className="text-sm text-slate-400 leading-relaxed">{DARKWEB_META.description}</p>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-2">
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <Eye className="w-4 h-4 text-[#8B5CF6] shrink-0" />
                <span>Domain &amp; Email Breach Scanner</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldAlert className="w-4 h-4 text-[#EF4444] shrink-0" />
                <span>Masked Passwords, API Keys &amp; Stealer Logs</span>
              </div>
              <div className="flex items-center gap-2 text-xs text-slate-200">
                <ShieldCheck className="w-4 h-4 text-[#06B6D4] shrink-0" />
                <span>24/7 Watchlist &amp; Multi-Channel Alerts</span>
              </div>
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onOpenDarkWebDemo}
              className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold bg-[#8B5CF6] hover:bg-purple-500 text-white rounded-md transition-colors cursor-pointer"
            >
              <span>Try Live Demo</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              type="button"
              onClick={() => onOpenDarkWeb(undefined, darkWebCycle)}
              className="px-5 py-2.5 text-sm font-medium bg-[#111827] hover:bg-slate-800 text-cyan-100 border border-[#06B6D4]/40 rounded-md transition-colors cursor-pointer"
            >
              Open Workspace
            </button>
          </div>
        </div>

        <DarkWebPlansGrid
          billingCycle={darkWebCycle}
          onBillingCycleChange={setDarkWebCycle}
          onSelectPlan={(planId, cycle) => onOpenDarkWeb(planId, cycle)}
          onContactSales={() => onNavigate('contact')}
        />

        <p className="text-[11px] text-slate-500 leading-relaxed pt-2">
          {DARKWEB_META.disclaimer} Paid tiers are verified via Airtm (
          <span className="font-mono text-slate-300">mdniloyparves76@gmail.com</span>).
        </p>
      </section>

      {/* Bottom CTA */}
      <section className="bg-[#0a1222] border border-[#1e304d] rounded-lg p-8 md:p-12 flex flex-col md:flex-row items-start md:items-center justify-between gap-6">
        <div className="max-w-xl space-y-2">
          <h2 className="text-2xl font-semibold text-white">
            Ready to inspect links, media, AI agents, source code, cloud posture, and AI-built apps in one workspace?
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Create a free account to explore CyberGuard AI, AgentShield AI, Codit Audit,
            CloudGuard AI, and Vibe-Code Maintenance &amp; Security with persistent history and clear audit logs.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('home')}
            className="px-5 py-2.5 text-sm font-medium text-slate-300 hover:text-white border border-[#243859] rounded-md transition-colors cursor-pointer"
          >
            Back to Home
          </button>
          <button
            type="button"
            onClick={() => onNavigate(user ? 'dashboard' : 'register')}
            className="px-5 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors cursor-pointer"
          >
            {user ? 'Open Console' : 'Create Free Account'}
          </button>
        </div>
      </section>
    </div>
  );
}
