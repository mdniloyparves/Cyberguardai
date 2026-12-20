import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { ArrowRight, CheckCircle2, FileCheck2, Link2, MailWarning, Shield, ShieldCheck } from 'lucide-react';
import { SUBSCRIPTION_PLANS } from '../../shared/types';
import {
  AmbientGridBackdrop,
  HeroForensicOverlay,
  MotionCard,
  RevealBlock,
  ScrollProgressBar,
} from '../components/MotionGraphics';
import type { PublicRoute } from '../components/PublicLayout';
import { useAuth } from '../contexts/AuthContext';
import { submitContactInquiry } from '../services/firestoreService';

const HERO_IMG = '/src/assets/images/hero_cyber_ops_1797744450963.jpg';
const PRISM_IMG = '/src/assets/images/forensic_media_prism_1797744452022.jpg';
const VAULT_IMG = '/src/assets/images/network_infrastructure_vault_1797744451365.jpg';

function ImageFrame({
  src,
  alt,
  className = '',
}: {
  src: string;
  alt: string;
  className?: string;
}) {
  const [failed, setFailed] = useState(false);

  if (failed) {
    return (
      <div
        className={`flex flex-col items-center justify-center bg-gradient-to-br from-[#0d1b36] to-[#050a14] border border-[#1e304d] text-slate-400 p-8 ${className}`}
      >
        <Shield className="w-10 h-10 text-blue-500/70 mb-3" />
        <span className="text-sm text-center">{alt}</span>
      </div>
    );
  }

  return (
    <img
      src={src}
      alt={alt}
      referrerPolicy="no-referrer"
      onError={() => setFailed(true)}
      className={`object-cover ${className}`}
    />
  );
}

export function HomePage({ onNavigate }: { onNavigate: (route: PublicRoute | 'dashboard') => void }) {
  const { user } = useAuth();

  return (
    <div>
      <ScrollProgressBar />
      {/* Hero Section with Ambient Kinetic Grid & Forensic Scan Reticle */}
      <section className="relative overflow-hidden">
        <AmbientGridBackdrop />
        <div className="relative max-w-7xl mx-auto px-6 pt-16 pb-20 lg:pt-24 lg:pb-24">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-stretch">
            <motion.div
              initial={{ opacity: 0, y: 16 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.5, ease: [0.16, 1, 0.3, 1] }}
              className="lg:col-span-6 flex flex-col justify-center"
            >
              <p className="text-xs font-medium tracking-wide text-blue-400 mb-4">
                Enterprise Cybersecurity · Media Forensics · Defensive AI
              </p>
              <h1 className="text-[clamp(2.25rem,4vw,3.5rem)] leading-[1.1] font-semibold tracking-tight text-white mb-6">
                Detect threats. Verify reality. Protect digital identity.
              </h1>
              <p className="text-base text-slate-300 leading-relaxed max-w-xl mb-8">
                CyberGuard AI unites zero-SSRF URL triage, AI-assisted phishing analysis, modular
                deepfake forensic adapters, and auditable PDF reporting in a single workspace built
                for transparent security decisions.
              </p>
              <div className="flex flex-wrap items-center gap-4">
                <motion.button
                  whileHover={{ y: -1 }}
                  whileTap={{ scale: 0.98 }}
                  transition={{ duration: 0.16 }}
                  type="button"
                  onClick={() => onNavigate(user ? 'dashboard' : 'register')}
                  className="inline-flex items-center gap-2 px-6 py-3 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors cursor-pointer"
                >
                  <span>{user ? 'Go to Dashboard' : 'Start Free Workspace'}</span>
                  <ArrowRight className="w-4 h-4" />
                </motion.button>
                <motion.button
                  whileHover={{ y: -1 }}
                  whileTap={{ scale: 0.98 }}
                  transition={{ duration: 0.16 }}
                  type="button"
                  onClick={() => onNavigate('features')}
                  className="px-6 py-3 text-sm font-medium text-slate-200 hover:text-white border border-[#243859] hover:border-blue-500/60 rounded-md transition-colors cursor-pointer"
                >
                  Explore Capabilities
                </motion.button>
              </div>
            </motion.div>
            <motion.div
              initial={{ opacity: 0, scale: 0.98 }}
              animate={{ opacity: 1, scale: 1 }}
              transition={{ duration: 0.55, delay: 0.08, ease: [0.16, 1, 0.3, 1] }}
              className="lg:col-span-6"
            >
              <div className="relative h-full min-h-[300px] lg:min-h-[420px] rounded-lg overflow-hidden border border-[#1e304d]">
                <ImageFrame
                  src={HERO_IMG}
                  alt="Enterprise cybersecurity operations center"
                  className="w-full h-full"
                />
                <div className="absolute inset-0 bg-gradient-to-t from-[#050a14]/85 via-[#050a14]/15 to-transparent" />
                <HeroForensicOverlay />
                <div className="absolute bottom-5 left-6 right-6 text-xs text-slate-200 flex items-center justify-between gap-4">
                  <span>Server-side verification &amp; encrypted audit storage</span>
                  <span className="font-mono text-blue-300 whitespace-nowrap">SHA-256 · Zero-SSRF</span>
                </div>
              </div>
            </motion.div>
          </div>

          {/* Full-width factual architecture strip below hero */}
          <RevealBlock delay={0.12} className="mt-14 pt-8 border-t border-[#16243d] grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-8">
          <div>
            <p className="text-2xl font-semibold text-white font-mono tabular-nums">11+</p>
            <p className="text-sm text-slate-400 mt-1">Isolated Firestore security collections</p>
          </div>
          <div>
            <p className="text-2xl font-semibold text-white font-mono tabular-nums">0</p>
            <p className="text-sm text-slate-400 mt-1">Fabricated deepfake or threat scores</p>
          </div>
          <div>
            <p className="text-2xl font-semibold text-white font-mono tabular-nums">100%</p>
            <p className="text-sm text-slate-400 mt-1">Static URL inspection without auto-fetching</p>
          </div>
          <div>
            <p className="text-2xl font-semibold text-white font-mono tabular-nums">PDF</p>
            <p className="text-sm text-slate-400 mt-1">Timestamped reports with honest limitations</p>
          </div>
          </RevealBlock>
        </div>
      </section>

      {/* Capabilities Asymmetric Bento */}
      <section className="max-w-7xl mx-auto px-6 py-20 border-t border-[#16243d]">
        <RevealBlock className="max-w-2xl mb-12">
          <h2 className="text-3xl font-semibold tracking-tight text-white mb-4">
            Built for transparent verification
          </h2>
          <p className="text-slate-400 text-base leading-relaxed">
            Every detector clearly separates verified static checks, AI-assisted observations, and
            external ML services that are not yet connected.
          </p>
        </RevealBlock>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <MotionCard delay={0.04} className="lg:col-span-2 bg-[#0a1222] border border-[#1a2b47] hover:border-blue-500/40 transition-colors rounded-lg overflow-hidden flex flex-col md:flex-row">
            <div className="md:w-1/2 min-h-[240px]">
              <ImageFrame
                src={PRISM_IMG}
                alt="Optical prism representing media forensics"
                className="w-full h-full"
              />
            </div>
            <div className="md:w-1/2 p-8 flex flex-col justify-between">
              <div>
                <p className="text-xs font-medium text-blue-400 mb-2">01. Media Forensics</p>
                <h3 className="text-xl font-semibold text-white mb-3">
                  Deepfake Image &amp; Video Adapters
                </h3>
                <p className="text-sm text-slate-300 leading-relaxed">
                  Uploads are validated by MIME type and binary magic bytes, fingerprinted with
                  SHA-256, and routed to modular Python/PyTorch/OpenCV detector interfaces. Gemini
                  provides preliminary visual notes only when clearly disclosed.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigate('features')}
                className="mt-6 inline-flex items-center gap-1.5 text-sm font-medium text-blue-400 hover:text-blue-300 cursor-pointer"
              >
                <span>Inspect adapter architecture</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          </MotionCard>

          <MotionCard delay={0.1} className="bg-[#0a1222] border border-[#1a2b47] hover:border-blue-500/40 transition-colors rounded-lg p-8 flex flex-col justify-between">
            <div>
              <Link2 className="w-6 h-6 text-blue-400 mb-5" />
              <p className="text-xs font-medium text-blue-400 mb-2">02. Network Safety</p>
              <h3 className="text-xl font-semibold text-white mb-3">Zero-SSRF URL Triage</h3>
              <p className="text-sm text-slate-300 leading-relaxed">
                Inspect syntax, punycode labels, userinfo deception, IP literals, and lure keywords
                without ever fetching, opening, or following redirects to untrusted hosts.
              </p>
            </div>
          </MotionCard>

          <MotionCard delay={0.08} className="bg-[#0a1222] border border-[#1a2b47] hover:border-blue-500/40 transition-colors rounded-lg p-8">
            <MailWarning className="w-6 h-6 text-blue-400 mb-5" />
            <p className="text-xs font-medium text-blue-400 mb-2">03. Social Engineering</p>
            <h3 className="text-xl font-semibold text-white mb-3">Phishing Text Detector</h3>
            <p className="text-sm text-slate-300 leading-relaxed">
              Analyze emails, SMS messages, and direct chats for urgency pressure, impersonation
              cues, and embedded URLs using server-side Gemini language assessment.
            </p>
          </MotionCard>

          <MotionCard delay={0.12} className="lg:col-span-2 bg-[#0a1222] border border-[#1a2b47] hover:border-blue-500/40 transition-colors rounded-lg overflow-hidden flex flex-col md:flex-row">
            <div className="md:w-3/5 p-8 flex flex-col justify-between">
              <div>
                <p className="text-xs font-medium text-blue-400 mb-2">04. Governance &amp; Audit</p>
                <h3 className="text-xl font-semibold text-white mb-3">
                  Threat Center, PDF Reports &amp; Role-Gated Admin
                </h3>
                <p className="text-sm text-slate-300 leading-relaxed">
                  Track Indicators of Compromise (separating sample references from user entries),
                  export timestamped PDF reports, and monitor service health from an admin console
                  enforced by cryptographically verified roles.
                </p>
              </div>
              <div className="mt-6 flex items-center gap-6 text-xs text-slate-400">
                <span>Role-based access control</span>
                <span>·</span>
                <span>Immutable audit logs</span>
              </div>
            </div>
            <div className="md:w-2/5 min-h-[220px]">
              <ImageFrame
                src={VAULT_IMG}
                alt="High-security data center corridor"
                className="w-full h-full"
              />
            </div>
          </MotionCard>
        </div>
      </section>

      {/* Conversion CTA */}
      <section className="max-w-7xl mx-auto px-6 py-20 border-t border-[#16243d]">
        <RevealBlock className="relative overflow-hidden bg-[#0a1222] border border-[#1e304d] rounded-lg p-10 md:p-14 flex flex-col md:flex-row items-start md:items-center justify-between gap-8">
          <div aria-hidden="true" className="cg-grid-pattern absolute -inset-12 opacity-30 pointer-events-none [mask-image:radial-gradient(ellipse_60%_70%_at_90%_50%,#000_20%,transparent_80%)]" />
          <div className="relative max-w-xl">
            <h2 className="text-2xl md:text-3xl font-semibold text-white mb-3">
              Start evaluating suspicious links, messages, and media today.
            </h2>
            <p className="text-sm text-slate-300 leading-relaxed">
              Sign in with Google or create an account to access the full dashboard, persistent
              Cloud Firestore history, and PDF reporting tools.
            </p>
          </div>
          <motion.button
            whileHover={{ y: -1 }}
            whileTap={{ scale: 0.98 }}
            transition={{ duration: 0.16 }}
            type="button"
            onClick={() => onNavigate(user ? 'dashboard' : 'register')}
            className="relative px-6 py-3 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {user ? 'Open Dashboard' : 'Create Free Account'}
          </motion.button>
        </RevealBlock>
      </section>
    </div>
  );
}

export function FeaturesPage({ onNavigate }: { onNavigate: (route: PublicRoute | 'dashboard') => void }) {
  const sections = [
    {
      num: '01',
      title: 'Deepfake Image Detector',
      desc: 'In-memory image upload with MIME and magic-byte verification (JPEG, PNG, WebP up to 10 MB), SHA-256 hashing, preliminary Gemini visual observations, and a clean Python/PyTorch adapter contract. When the external ML detector is offline, the console explicitly displays "Detector Not Connected" rather than inventing scores.',
    },
    {
      num: '02',
      title: 'Deepfake Video Detector',
      desc: 'MP4, WebM, and QuickTime video upload validation with local duration and resolution inspection. Designed to plug into an external Python/OpenCV/FFmpeg and PyTorch pipeline for frame extraction, facial landmark tracking, and lip-sync verification.',
    },
    {
      num: '03',
      title: 'URL Security Scanner',
      desc: 'Zero-SSRF static analysis checking RFC 3986 syntax, executable URI schemes, punycode homograph labels, raw IP literals, credential masking (@), subdomain depth, and common lure terminology. Never fetches or executes submitted URLs.',
    },
    {
      num: '04',
      title: 'Phishing & Social Engineering Detector',
      desc: 'Paste email, SMS, or chat transcripts for server-side Gemini language assessment. Automatically extracts embedded URLs without visiting them and clearly labels AI output separately from verified threat intelligence.',
    },
    {
      num: '05',
      title: 'Defensive AI Security Assistant',
      desc: 'Interactive Gemini-powered analyst scoped strictly to defensive security: explain reports, review OWASP headers, plan incident response checklists, and coach teams against phishing lures.',
    },
    {
      num: '06',
      title: 'Threat Intelligence Center & Reporting',
      desc: 'Manage IOCs by type, category, and severity with strict separation between RFC-safe sample data and user-submitted entries. Export any saved scan into a clean, timestamped PDF forensic brief.',
    },
  ];

  return (
    <div className="max-w-7xl mx-auto px-6 py-16">
      <div className="max-w-2xl mb-14">
        <p className="text-xs font-medium text-blue-400 mb-3">Platform Capabilities</p>
        <h1 className="text-4xl font-semibold tracking-tight text-white mb-4">
          Honest security tooling with modular ML interfaces
        </h1>
        <p className="text-slate-300 leading-relaxed">
          Every workflow validates inputs server-side, stores owner-isolated records in Cloud
          Firestore, and avoids simulated accuracy metrics.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {sections.map((item, idx) => (
          <MotionCard
            key={item.num}
            delay={idx * 0.05}
            className="bg-[#0a1222] border border-[#1a2b47] hover:border-blue-500/40 transition-colors rounded-lg p-8"
          >
            <p className="text-xs font-mono text-blue-400 mb-3">{item.num}</p>
            <h2 className="text-xl font-semibold text-white mb-3">{item.title}</h2>
            <p className="text-sm text-slate-300 leading-relaxed">{item.desc}</p>
          </MotionCard>
        ))}
      </div>

      <div className="mt-12 pt-8 border-t border-[#16243d] flex items-center justify-between flex-wrap gap-4">
        <p className="text-sm text-slate-400">
          Ready to inspect suspicious artifacts inside your private workspace?
        </p>
        <button
          type="button"
          onClick={() => onNavigate('register')}
          className="px-5 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
        >
          Launch CyberGuard AI
        </button>
      </div>
    </div>
  );
}

export function PricingPage({ onNavigate }: { onNavigate: (route: PublicRoute | 'dashboard') => void }) {
  const plans = Object.values(SUBSCRIPTION_PLANS);

  return (
    <div className="max-w-7xl mx-auto px-6 py-16">
      <div className="max-w-2xl mb-12">
        <p className="text-xs font-medium text-blue-400 mb-3">SaaS Plans</p>
        <h1 className="text-4xl font-semibold tracking-tight text-white mb-4">
          Transparent tiers for individuals and security teams
        </h1>
        <p className="text-slate-300 leading-relaxed">
          Start on the Free plan immediately. Paid plan upgrades require a connected payment
          provider; CyberGuard AI never simulates completed charges.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {plans.map((plan) => (
          <div
            key={plan.id}
            className={`bg-[#0a1222] rounded-lg p-8 flex flex-col justify-between border ${
              plan.id === 'pro' ? 'border-blue-500/70' : 'border-[#1a2b47]'
            }`}
          >
            <div>
              <p className="text-xs text-blue-400 font-medium mb-1">{plan.audience}</p>
              <h2 className="text-2xl font-semibold text-white">{plan.name}</h2>
              <p className="text-3xl font-semibold text-white font-mono tabular-nums mt-4 mb-6">
                {plan.monthlyPriceDisplay}
              </p>

              <div className="border-t border-[#16243d] pt-5 mb-6 space-y-2 text-xs text-slate-400 font-mono tabular-nums">
                <div className="flex justify-between">
                  <span>Monthly scans</span>
                  <span className="text-slate-200">{plan.monthlyScanLimit.toLocaleString()}</span>
                </div>
                <div className="flex justify-between">
                  <span>Max upload size</span>
                  <span className="text-slate-200">{plan.maxUploadMb} MB</span>
                </div>
              </div>

              <ul className="space-y-3 mb-8">
                {plan.features.map((feat) => (
                  <li key={feat} className="flex items-start gap-2.5 text-sm text-slate-300">
                    <CheckCircle2 className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                    <span>{feat}</span>
                  </li>
                ))}
              </ul>
            </div>

            <button
              type="button"
              onClick={() => onNavigate('register')}
              className={`w-full py-2.5 text-sm font-medium rounded-md transition-colors cursor-pointer ${
                plan.id === 'pro'
                  ? 'bg-blue-600 hover:bg-blue-500 text-white'
                  : 'bg-[#122038] hover:bg-[#1a2e50] text-slate-100 border border-[#243859]'
              }`}
            >
              {plan.id === 'free' ? 'Get Started Free' : 'Create Account & View Billing'}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

export function AboutPage() {
  return (
    <div className="max-w-5xl mx-auto px-6 py-16 space-y-12">
      <div>
        <p className="text-xs font-medium text-blue-400 mb-3">About CyberGuard AI</p>
        <h1 className="text-4xl font-semibold tracking-tight text-white mb-5">
          Security transparency over theatrical dashboards
        </h1>
        <p className="text-base text-slate-300 leading-relaxed max-w-3xl">
          Modern security platforms often blur the line between heuristic guesses, language model
          notes, and verified forensic evidence. CyberGuard AI was engineered around one core
          principle: never report a certainty that the underlying engine has not mathematically
          established.
        </p>
      </div>

      <div className="rounded-lg overflow-hidden border border-[#1e304d] h-72">
        <ImageFrame
          src={VAULT_IMG}
          alt="CyberGuard AI infrastructure corridor"
          className="w-full h-full"
        />
      </div>

      <div className="grid grid-cols-1 md:grid-cols-3 gap-8 border-t border-[#16243d] pt-10">
        <div>
          <ShieldCheck className="w-5 h-5 text-blue-400 mb-3" />
          <h2 className="text-lg font-semibold text-white mb-2">Defensive by Design</h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Every API endpoint, file parser, and AI prompt enforces strict defensive boundaries,
            magic-byte upload verification, and zero-SSRF isolation.
          </p>
        </div>
        <div>
          <FileCheck2 className="w-5 h-5 text-blue-400 mb-3" />
          <h2 className="text-lg font-semibold text-white mb-2">Auditable Ownership</h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Cloud Firestore security rules isolate user scans, IOCs, PII, and PDF reports to the
            verified account owner and authorized server-verified administrators.
          </p>
        </div>
        <div>
          <Shield className="w-5 h-5 text-blue-400 mb-3" />
          <h2 className="text-lg font-semibold text-white mb-2">Modular ML Ready</h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Clean TypeScript adapter interfaces let engineering teams attach Python/PyTorch,
            OpenCV/FFmpeg, threat intel feeds, and billing webhooks without rewriting the console.
          </p>
        </div>
      </div>
    </div>
  );
}

export function ContactPage() {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [company, setCompany] = useState('');
  const [message, setMessage] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [status, setStatus] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatus(null);
    if (!name.trim() || !email.includes('@') || message.trim().length < 10) {
      setStatus({
        type: 'error',
        text: 'Please provide your name, a valid email address, and a message of at least 10 characters.',
      });
      return;
    }
    setSubmitting(true);
    try {
      await submitContactInquiry({ name, email, company, message });
      setStatus({
        type: 'success',
        text: 'Inquiry submitted and stored securely. Our team will review it in the admin queue.',
      });
      setName('');
      setEmail('');
      setCompany('');
      setMessage('');
    } catch (err) {
      setStatus({
        type: 'error',
        text: err instanceof Error ? err.message : 'Unable to send inquiry right now.',
      });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="max-w-3xl mx-auto px-6 py-16">
      <p className="text-xs font-medium text-blue-400 mb-3">Contact Sales &amp; Security</p>
      <h1 className="text-4xl font-semibold tracking-tight text-white mb-4">Get in touch</h1>
      <p className="text-slate-300 mb-10">
        Questions about integrating dedicated PyTorch/OpenCV forensic workers, enterprise SSO, or
        threat intelligence feeds? Send us a message below.
      </p>

      <form
        onSubmit={handleSubmit}
        className="bg-[#0a1222] border border-[#1a2b47] rounded-lg p-8 space-y-5"
      >
        <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
          <div>
            <label className="block text-sm font-medium text-slate-200 mb-1.5" htmlFor="contact-name">
              Full Name
            </label>
            <input
              id="contact-name"
              type="text"
              required
              maxLength={120}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
              placeholder="Alex Morgan"
            />
          </div>
          <div>
            <label className="block text-sm font-medium text-slate-200 mb-1.5" htmlFor="contact-email">
              Work Email
            </label>
            <input
              id="contact-email"
              type="email"
              required
              maxLength={254}
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
              placeholder="alex@company.com"
            />
          </div>
        </div>

        <div>
          <label className="block text-sm font-medium text-slate-200 mb-1.5" htmlFor="contact-company">
            Organization (optional)
          </label>
          <input
            id="contact-company"
            type="text"
            maxLength={160}
            value={company}
            onChange={(e) => setCompany(e.target.value)}
            className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500"
            placeholder="Acme Security Group"
          />
        </div>

        <div>
          <label className="block text-sm font-medium text-slate-200 mb-1.5" htmlFor="contact-msg">
            Message
          </label>
          <textarea
            id="contact-msg"
            rows={5}
            required
            minLength={10}
            maxLength={2000}
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            className="w-full px-3.5 py-2.5 bg-[#050a14] border border-[#243859] rounded-md text-sm text-white focus:outline-none focus:border-blue-500 resize-y"
            placeholder="Tell us about your security workflow, scan volume, or integration needs."
          />
        </div>

        {status && (
          <div
            className={`text-sm p-3.5 rounded-md border ${
              status.type === 'success'
                ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-300'
                : 'bg-red-950/40 border-red-800/70 text-red-300'
            }`}
          >
            {status.text}
          </div>
        )}

        <button
          type="submit"
          disabled={submitting}
          className="px-6 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white rounded-md transition-colors cursor-pointer"
        >
          {submitting ? 'Submitting...' : 'Send Inquiry'}
        </button>
      </form>
    </div>
  );
}

export function PrivacyPolicyPage() {
  return (
    <div className="max-w-4xl mx-auto px-6 py-16 space-y-6">
      <h1 className="text-3xl font-semibold text-white">Privacy Policy</h1>
      <p className="text-xs text-slate-400">Last updated: December 2026</p>
      <div className="space-y-4 text-sm text-slate-300 leading-relaxed">
        <p>
          CyberGuard AI processes account credentials via Firebase Authentication and stores scan
          summaries, indicator metadata, audit records, and generated reports in Cloud Firestore
          under strict per-user ownership rules.
        </p>
        <h2 className="text-lg font-semibold text-white pt-3">1. Media &amp; Content Handling</h2>
        <p>
          Uploaded image and video files are inspected strictly in server memory for MIME type,
          binary signature verification, and SHA-256 hashing. Raw uploaded media binaries are not
          permanently written to public storage or executed.
        </p>
        <h2 className="text-lg font-semibold text-white pt-3">2. URL Triage Safety</h2>
        <p>
          URLs submitted to the scanner are analyzed lexically on the server. CyberGuard AI does not
          fetch, open, render, or follow redirects for user-submitted URLs.
        </p>
        <h2 className="text-lg font-semibold text-white pt-3">3. AI-Assisted Language Processing</h2>
        <p>
          Phishing text analysis, preliminary image observations, and assistant queries are sent
          server-side to the Gemini API with server-side storage disabled (`store: false`). Do not
          submit unredacted passwords, private keys, or regulated secrets into analysis forms.
        </p>
      </div>
    </div>
  );
}

export function TermsOfServicePage() {
  return (
    <div className="max-w-4xl mx-auto px-6 py-16 space-y-6">
      <h1 className="text-3xl font-semibold text-white">Terms of Service</h1>
      <p className="text-xs text-slate-400">Last updated: December 2026</p>
      <div className="space-y-4 text-sm text-slate-300 leading-relaxed">
        <h2 className="text-lg font-semibold text-white pt-2">1. Authorized Defensive Use Only</h2>
        <p>
          CyberGuard AI is restricted strictly to lawful, authorized defensive cybersecurity
          analysis, phishing awareness, and media verification. Offensive misuse, unauthorized
          scanning, or automated abuse is prohibited.
        </p>
        <h2 className="text-lg font-semibold text-white pt-3">2. Forensic Limitations</h2>
        <p>
          AI-assisted language assessments and preliminary visual observations do not constitute
          legal proof or certified forensic authenticity findings. When dedicated ML detector
          services are not connected, reports explicitly note that limitation.
        </p>
        <h2 className="text-lg font-semibold text-white pt-3">3. Subscriptions &amp; Billing</h2>
        <p>
          Monthly scan quotas are enforced per subscription tier. Paid upgrades remain disabled
          until an authorized payment processor is configured by the operator.
        </p>
      </div>
    </div>
  );
}
