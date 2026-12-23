import React, { useState } from 'react';
import { motion } from 'framer-motion';
import { Menu, X } from 'lucide-react';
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
  | 'promo';

interface PublicLayoutProps {
  currentRoute: PublicRoute;
  onNavigate: (route: PublicRoute | 'dashboard') => void;
  onOpenCheckout?: () => void;
  children: React.ReactNode;
}

export function PublicLayout({
  currentRoute,
  onNavigate,
  onOpenCheckout,
  children,
}: PublicLayoutProps) {
  const { user } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);

  const navItems: Array<{ route: PublicRoute; label: string }> = [
    { route: 'home', label: 'Home' },
    { route: 'product', label: 'Product' },
    { route: 'features', label: 'Features' },
    { route: 'pricing', label: 'Pricing' },
    { route: 'about', label: 'About' },
    { route: 'contact', label: 'Contact' },
  ];

  const handleNav = (route: PublicRoute | 'dashboard') => {
    setMobileOpen(false);
    onNavigate(route);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  return (
    <div className="min-h-screen flex flex-col bg-[#050a14] text-slate-100">
      {/* Strict 3-zone top bar contract: Wordmark — 4 single-line links — 1 primary action */}
      <header className="sticky top-0 z-40 h-16 bg-[#050a14]/90 backdrop-blur-md border-b border-[#16243d]">
        <div className="max-w-7xl mx-auto h-full px-6 flex items-center justify-between gap-8 bg-[#070ca0]">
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
            <span className="bg-[#2a09ad] text-[21px] border border-[#ec1bc4] text-[#e5f616]">
              CyberGuard AI
            </span>
          </motion.button>

          <nav className="hidden md:flex items-center gap-5 lg:gap-7 text-sm font-medium">
            {navItems.map((item) => (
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
            ))}
          </nav>

          <div className="hidden md:flex items-center gap-3 shrink-0">
            {onOpenCheckout && (
              <button
                type="button"
                onClick={onOpenCheckout}
                className="px-4 py-2 text-sm font-semibold bg-emerald-600 hover:bg-emerald-500 text-white rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              >
                Subscribe Now
              </button>
            )}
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

      <footer className="border-t border-[#16243d] bg-[#060c18]">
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
            <p className="text-sm text-slate-400">
              Contact:{' '}
              <a
                href={`mailto:${CONTACT_EMAIL}`}
                className="text-slate-300 hover:text-white underline underline-offset-4 font-mono text-xs"
              >
                {CONTACT_EMAIL}
              </a>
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
            <button type="button" onClick={() => handleNav('promo')} className="block text-cyan-400 hover:text-cyan-300 transition-colors">
              Promo Video (30s)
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
