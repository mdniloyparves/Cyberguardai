import React, { useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Bot, ChevronDown, Cloud, Code2, Cpu, Eye, Menu, Radar, Shield, ShieldAlert, ShieldBan, ShieldCheck, Wrench, X } from 'lucide-react';
import { LogoReticle } from './MotionGraphics';
import { CONTACT_EMAIL } from '../../shared/types';
import { useAuth } from '../contexts/AuthContext';

export type PublicRoute =
  | 'home'
  | 'product'
  | 'features'
  | 'pricing'
  | 'about'
  | 'contact'
  | 'privacy'
  | 'terms'
  | 'login'
  | 'register'
  | 'reset-password'
  | 'cloudguard-demo'
  | 'vibe-code-demo'
  | 'phishguard-demo'
  | 'promptguard-demo'
  | 'webguard-demo'
  | 'attacksurface-demo'
  | 'botblocker-demo'
  | 'darkweb-demo'
  | 'agentshield-demo'
  | 'commercial';

interface PublicLayoutProps {
  currentRoute: PublicRoute;
  onNavigate: (route: PublicRoute | 'dashboard') => void;
  onOpenCheckout?: () => void;
  onOpenAgentShield?: () => void;
  onOpenCoditAudit?: () => void;
  onOpenCloudGuard?: () => void;
  onOpenVibeCode?: () => void;
  onOpenPhishGuard?: () => void;
  onOpenPromptGuard?: () => void;
  onOpenWebGuard?: () => void;
  onOpenAttackSurface?: () => void;
  onOpenBotBlocker?: () => void;
  onOpenDarkWeb?: () => void;
  children: React.ReactNode;
}

export function PublicLayout({
  currentRoute,
  onNavigate,
  onOpenCheckout,
  onOpenAgentShield,
  onOpenCoditAudit,
  onOpenCloudGuard,
  onOpenVibeCode,
  onOpenPhishGuard,
  onOpenPromptGuard,
  onOpenWebGuard,
  onOpenAttackSurface,
  onOpenBotBlocker,
  onOpenDarkWeb,
  children,
}: PublicLayoutProps) {
  const { user } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [productsMenuOpen, setProductsMenuOpen] = useState(false);
  const productsDropdownRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const handleOutside = (e: MouseEvent) => {
      if (
        productsDropdownRef.current &&
        !productsDropdownRef.current.contains(e.target as Node)
      ) {
        setProductsMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, []);

  const navItems: Array<{ route: PublicRoute; label: string }> = [
    { route: 'home', label: 'Home' },
    { route: 'product', label: 'Products' },
    { route: 'features', label: 'Features' },
    { route: 'pricing', label: 'Pricing' },
    { route: 'about', label: 'About' },
    { route: 'contact', label: 'Contact' },
  ];

  const handleNav = (route: PublicRoute | 'dashboard') => {
    setMobileOpen(false);
    setProductsMenuOpen(false);
    onNavigate(route);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const handleProductAction = (action: () => void) => {
    setMobileOpen(false);
    setProductsMenuOpen(false);
    action();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
      <div className="min-h-screen flex flex-col bg-[#2b1810] text-slate-100">
      {/* Strict 3-zone top bar contract: Wordmark — 4 single-line links — 1 primary action */}
      <header className="sticky top-0 z-40 h-16 bg-[#2b1810]/90 backdrop-blur-md border-b border-[#5a3727]">
        <div className="max-w-7xl mx-auto h-full px-6 flex items-center justify-between gap-8 bg-[#362016]">
          <motion.button
            type="button"
            onClick={() => handleNav('home')}
            initial={{ opacity: 0, x: -8 }}
            animate={{ opacity: 1, x: 0 }}
            transition={{ duration: 0.4, ease: [0.16, 1, 0.3, 1] }}
            className="flex items-center gap-2.5 text-lg font-semibold tracking-tight text-white whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
          >
            <LogoReticle>
              <img
                src="/assets/aistudio/Cyber_guard_acccc523.jpg"
                alt="CyberGuard AI logo"
                className="w-9 h-9 rounded object-cover shrink-0"
              />
            </LogoReticle>
          </motion.button>

          <nav className="hidden md:flex items-center gap-5 lg:gap-7 text-sm font-medium">
            {navItems.map((item) =>
              item.route === 'product' ? (
                <div
                  key={item.route}
                  ref={productsDropdownRef}
                  className="relative"
                  onMouseEnter={() => setProductsMenuOpen(true)}
                  onMouseLeave={() => setProductsMenuOpen(false)}
                >
                  <button
                    type="button"
                    aria-expanded={productsMenuOpen}
                    aria-haspopup="menu"
                    onClick={() => setProductsMenuOpen((prev) => !prev)}
                    className={`inline-flex items-center gap-1 whitespace-nowrap shrink-0 transition-colors cursor-pointer pb-0.5 border-b ${
                      currentRoute === 'product' ||
                      currentRoute === 'cloudguard-demo' ||
                      currentRoute === 'vibe-code-demo' ||
                      currentRoute === 'phishguard-demo' ||
                      currentRoute === 'promptguard-demo' ||
                      currentRoute === 'webguard-demo' ||
                      currentRoute === 'attacksurface-demo' ||
                      currentRoute === 'botblocker-demo' ||
                      currentRoute === 'darkweb-demo'
                        ? 'text-white border-blue-500'
                        : 'text-slate-300 border-transparent hover:text-white hover:border-slate-500'
                    }`}
                  >
                    <span>Products</span>
                    <ChevronDown
                      className={`w-3.5 h-3.5 transition-transform ${
                        productsMenuOpen ? 'rotate-180' : ''
                      }`}
                    />
                  </button>

                  {productsMenuOpen && (
                    <div
                      role="menu"
                      className="absolute left-0 top-full pt-2 w-72 z-50"
                    >
                      <div className="bg-[#0a1222] border border-[#1f3354] rounded-xl shadow-2xl p-2 space-y-1 backdrop-blur-md">
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() => handleNav('product')}
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <ShieldCheck className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">CyberGuard Core</p>
                            <p className="text-[11px] text-slate-400">Threat, phishing &amp; media verification</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenAgentShield ? onOpenAgentShield() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <Cpu className="w-4 h-4 text-blue-400 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">AgentShield AI</p>
                            <p className="text-[11px] text-slate-400">AI agent security &amp; guardrails</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenCoditAudit ? onOpenCoditAudit() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <Code2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">Codit Audit</p>
                            <p className="text-[11px] text-slate-400">AI code security &amp; SAST auditing</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenCloudGuard ? onOpenCloudGuard() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <Cloud className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">CloudGuard AI</p>
                            <p className="text-[11px] text-slate-400">Multi-cloud posture &amp; misconfigurations</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenVibeCode ? onOpenVibeCode() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <Wrench className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">Vibe-Code Security</p>
                            <p className="text-[11px] text-slate-400">Audit &amp; patch AI-generated codebases</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenPhishGuard ? onOpenPhishGuard() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">PhishGuard AI</p>
                            <p className="text-[11px] text-slate-400">Phishing, spoofing &amp; deepfake scams</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenPromptGuard ? onOpenPromptGuard() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <ShieldBan className="w-4 h-4 text-violet-400 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">PromptGuard AI</p>
                            <p className="text-[11px] text-slate-400">LLM firewall &amp; jailbreak blocker</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenWebGuard ? onOpenWebGuard() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <Shield className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">WebGuard AI</p>
                            <p className="text-[11px] text-slate-400">WAF, OWASP &amp; bot mitigation</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenAttackSurface ? onOpenAttackSurface() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <Radar className="w-4 h-4 text-cyan-300 shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">AttackSurface AI</p>
                            <p className="text-[11px] text-slate-400">External attack surface &amp; EASM</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenBotBlocker ? onOpenBotBlocker() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <Bot className="w-4 h-4 text-[#06B6D4] shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">BotBlocker AI</p>
                            <p className="text-[11px] text-slate-400">Bot mitigation &amp; traffic defense</p>
                          </div>
                        </button>
                        <button
                          type="button"
                          role="menuitem"
                          onClick={() =>
                            handleProductAction(() =>
                              onOpenDarkWeb ? onOpenDarkWeb() : onNavigate('product'),
                            )
                          }
                          className="w-full text-left px-3 py-2.5 rounded-lg hover:bg-[#11203b] flex items-start gap-3 transition-colors cursor-pointer"
                        >
                          <Eye className="w-4 h-4 text-[#8B5CF6] shrink-0 mt-0.5" />
                          <div>
                            <p className="text-xs font-semibold text-white">DarkWeb Watchdog</p>
                            <p className="text-[11px] text-slate-400">Breach &amp; stealer log monitoring</p>
                          </div>
                        </button>
                        <div className="border-t border-[#16243d] pt-1 mt-1 space-y-1">
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => handleNav('cloudguard-demo')}
                            className="w-full text-left px-3 py-2 rounded-lg bg-cyan-950/40 hover:bg-cyan-900/50 text-xs font-semibold text-cyan-300 transition-colors cursor-pointer"
                          >
                            Try CloudGuard AI Live Demo &rarr;
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => handleNav('vibe-code-demo')}
                            className="w-full text-left px-3 py-2 rounded-lg bg-emerald-950/40 hover:bg-emerald-900/50 text-xs font-semibold text-emerald-300 transition-colors cursor-pointer"
                          >
                            Try Vibe-Code Security Demo &rarr;
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => handleNav('phishguard-demo')}
                            className="w-full text-left px-3 py-2 rounded-lg bg-red-950/40 hover:bg-red-900/50 text-xs font-semibold text-red-300 transition-colors cursor-pointer"
                          >
                            Try PhishGuard AI Demo &rarr;
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => handleNav('promptguard-demo')}
                            className="w-full text-left px-3 py-2 rounded-lg bg-violet-950/45 hover:bg-violet-900/55 text-xs font-semibold text-violet-300 transition-colors cursor-pointer"
                          >
                            Try PromptGuard AI Demo &rarr;
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => handleNav('webguard-demo')}
                            className="w-full text-left px-3 py-2 rounded-lg bg-sky-950/45 hover:bg-sky-900/55 text-xs font-semibold text-sky-300 transition-colors cursor-pointer"
                          >
                            Try WebGuard AI Demo &rarr;
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => handleNav('attacksurface-demo')}
                            className="w-full text-left px-3 py-2 rounded-lg bg-cyan-950/45 hover:bg-cyan-900/55 text-xs font-semibold text-cyan-200 transition-colors cursor-pointer"
                          >
                            Try AttackSurface AI Demo &rarr;
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => handleNav('botblocker-demo')}
                            className="w-full text-left px-3 py-2 rounded-lg bg-[#090D16] hover:bg-[#111827] border border-[#06B6D4]/30 text-xs font-semibold text-[#06B6D4] transition-colors cursor-pointer"
                          >
                            Try BotBlocker AI Demo &rarr;
                          </button>
                          <button
                            type="button"
                            role="menuitem"
                            onClick={() => handleNav('darkweb-demo')}
                            className="w-full text-left px-3 py-2 rounded-lg bg-[#070B14] hover:bg-[#111827] border border-[#8B5CF6]/40 text-xs font-semibold text-[#8B5CF6] transition-colors cursor-pointer"
                          >
                            Try DarkWeb Watchdog Demo &rarr;
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <button
                  key={item.route}
                  type="button"
                  onClick={() => handleNav(item.route)}
                  className={`whitespace-nowrap shrink-0 transition-colors cursor-pointer pb-0.5 border-b ${
                    currentRoute === item.route
                      ? 'text-white border-blue-500'
                      : 'text-slate-300 border-transparent hover:text-white hover:border-slate-500'
                  }`}
                >
                  {item.label}
                </button>
              ),
            )}
          </nav>

          <div className="hidden md:flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => handleNav(user ? 'dashboard' : 'login')}
              className="px-4 py-2 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-400"
            >
              {user ? 'Open Console' : 'Sign In'}
            </button>
          </div>

          <button
            type="button"
            aria-label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
            onClick={() => setMobileOpen((prev) => !prev)}
            className="md:hidden p-2 text-slate-300 hover:text-white rounded-md"
          >
            {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
          </button>
        </div>

        {mobileOpen && (
          <div className="md:hidden bg-[#0a1222] border-b border-[#1e304d] px-6 py-4 space-y-3">
            {navItems.map((item) => (
              <button
                key={item.route}
                type="button"
                onClick={() => handleNav(item.route)}
                className={`block w-full text-left py-2 text-sm font-medium ${
                  currentRoute === item.route ? 'text-blue-400' : 'text-slate-300'
                }`}
              >
                {item.label}
              </button>
            ))}
            <div className="pl-3 border-l border-[#1f3354] space-y-2 pt-1">
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenAgentShield ? onOpenAgentShield() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-slate-300 hover:text-white py-1"
              >
                AgentShield AI
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenCoditAudit ? onOpenCoditAudit() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-slate-300 hover:text-white py-1"
              >
                Codit Audit
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenCloudGuard ? onOpenCloudGuard() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-cyan-300 hover:text-cyan-200 py-1"
              >
                CloudGuard AI
              </button>
              <button
                type="button"
                onClick={() => handleNav('cloudguard-demo')}
                className="block w-full text-left text-xs font-semibold text-cyan-400 hover:text-cyan-300 py-1"
              >
                Try CloudGuard Demo &rarr;
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenVibeCode ? onOpenVibeCode() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-emerald-300 hover:text-emerald-200 py-1"
              >
                Vibe-Code Maintenance &amp; Security
              </button>
              <button
                type="button"
                onClick={() => handleNav('vibe-code-demo')}
                className="block w-full text-left text-xs font-semibold text-emerald-400 hover:text-emerald-300 py-1"
              >
                Try Vibe-Code Security Demo &rarr;
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenPhishGuard ? onOpenPhishGuard() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-red-300 hover:text-red-200 py-1"
              >
                PhishGuard AI
              </button>
              <button
                type="button"
                onClick={() => handleNav('phishguard-demo')}
                className="block w-full text-left text-xs font-semibold text-red-400 hover:text-red-300 py-1"
              >
                Try PhishGuard AI Demo &rarr;
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenPromptGuard ? onOpenPromptGuard() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-violet-300 hover:text-violet-200 py-1"
              >
                PromptGuard AI
              </button>
              <button
                type="button"
                onClick={() => handleNav('promptguard-demo')}
                className="block w-full text-left text-xs font-semibold text-violet-400 hover:text-violet-300 py-1"
              >
                Try PromptGuard AI Demo &rarr;
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenWebGuard ? onOpenWebGuard() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-sky-300 hover:text-sky-200 py-1"
              >
                WebGuard AI
              </button>
              <button
                type="button"
                onClick={() => handleNav('webguard-demo')}
                className="block w-full text-left text-xs font-semibold text-sky-400 hover:text-sky-300 py-1"
              >
                Try WebGuard AI Demo &rarr;
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenAttackSurface ? onOpenAttackSurface() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-cyan-200 hover:text-cyan-100 py-1"
              >
                AttackSurface AI
              </button>
              <button
                type="button"
                onClick={() => handleNav('attacksurface-demo')}
                className="block w-full text-left text-xs font-semibold text-cyan-300 hover:text-cyan-200 py-1"
              >
                Try AttackSurface AI Demo &rarr;
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenBotBlocker ? onOpenBotBlocker() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-[#06B6D4] hover:text-cyan-200 py-1"
              >
                BotBlocker AI
              </button>
              <button
                type="button"
                onClick={() => handleNav('botblocker-demo')}
                className="block w-full text-left text-xs font-semibold text-[#10B981] hover:text-emerald-300 py-1"
              >
                Try BotBlocker AI Demo &rarr;
              </button>
              <button
                type="button"
                onClick={() =>
                  handleProductAction(() =>
                    onOpenDarkWeb ? onOpenDarkWeb() : onNavigate('product'),
                  )
                }
                className="block w-full text-left text-xs text-[#8B5CF6] hover:text-purple-300 py-1"
              >
                DarkWeb Watchdog
              </button>
              <button
                type="button"
                onClick={() => handleNav('darkweb-demo')}
                className="block w-full text-left text-xs font-semibold text-[#06B6D4] hover:text-cyan-300 py-1"
              >
                Try DarkWeb Watchdog Demo &rarr;
              </button>
            </div>
            {onOpenCheckout && (
              <button
                type="button"
                onClick={() => {
                  setMobileOpen(false);
                  onOpenCheckout();
                }}
                className="w-full mt-2 px-4 py-2.5 text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md cursor-pointer"
              >
                Subscribe Now
              </button>
            )}
            <button
              type="button"
              onClick={() => handleNav(user ? 'dashboard' : 'login')}
              className="w-full mt-2 px-4 py-2.5 text-sm font-medium bg-blue-600 hover:bg-blue-500 text-white rounded-md cursor-pointer"
            >
              {user ? 'Open Console' : 'Sign In'}
            </button>
          </div>
        )}
      </header>

      <main className="flex-1">{children}</main>

      <footer className="border-t border-[#5a3727] bg-[#24130c]">
        <div className="max-w-7xl mx-auto px-6 py-12 grid grid-cols-1 md:grid-cols-4 gap-8">
          <div className="md:col-span-2 space-y-3">
            <div className="flex items-center gap-3 text-white font-semibold">
              <LogoReticle>
                <img
                  src="/assets/aistudio/Cyber_guard_acccc523.jpg"
                  alt="CyberGuard AI logo"
                  className="w-8 h-8 rounded object-cover shrink-0"
                />
              </LogoReticle>
              <span>CyberGuard AI</span>
            </div>
            <p className="text-sm text-slate-400 max-w-md leading-relaxed">
              Detect Threats. Verify Reality. Protect Digital Identity. Built for individuals,
              security analysts, and organizations demanding transparent, auditable verification.
            </p>
          </div>
          <div className="space-y-2.5 text-sm">
            <p className="font-medium text-slate-200">Platform</p>
            <button type="button" onClick={() => handleNav('home')} className="block text-slate-400 hover:text-white transition-colors">
              Home
            </button>
            <button type="button" onClick={() => handleNav('product')} className="block text-slate-400 hover:text-white transition-colors">
              Product
            </button>
            <button type="button" onClick={() => handleNav('features')} className="block text-slate-400 hover:text-white transition-colors">
              Features
            </button>
            <button type="button" onClick={() => handleNav('pricing')} className="block text-slate-400 hover:text-white transition-colors">
              Pricing
            </button>
            <button type="button" onClick={() => handleNav('about')} className="block text-slate-400 hover:text-white transition-colors">
              About
            </button>
            <button type="button" onClick={() => handleNav('contact')} className="block text-slate-400 hover:text-white transition-colors">
              Contact
            </button>
          </div>
          <div className="space-y-2.5 text-sm">
            <p className="font-medium text-slate-200">Legal &amp; Access</p>
            <button type="button" onClick={() => handleNav('privacy')} className="block text-slate-400 hover:text-white transition-colors">
              Privacy Policy
            </button>
            <button type="button" onClick={() => handleNav('terms')} className="block text-slate-400 hover:text-white transition-colors">
              Terms of Service
            </button>
            <button type="button" onClick={() => handleNav('login')} className="block text-slate-400 hover:text-white transition-colors">
              Sign In
            </button>
            <button type="button" onClick={() => handleNav('register')} className="block text-slate-400 hover:text-white transition-colors">
              Create Account
            </button>
          </div>
        </div>
        <div className="border-t border-[#16243d]">
          <div className="max-w-7xl mx-auto px-6 py-5 flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-500">
            <span>© {new Date().getFullYear()} CyberGuard AI. All rights reserved.</span>
            <span>Defensive cybersecurity &amp; media verification platform</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
