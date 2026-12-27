import { useEffect, useState } from 'react';
import { MotionConfig } from 'framer-motion';
import { ErrorBoundary } from './components/ErrorBoundary';
import { FloatingAssistantWidget } from './components/FloatingAssistantWidget';
import { LiveDemoModal } from './components/LiveDemoModal';
import { PageTransition } from './components/MotionGraphics';
import { PublicLayout, type PublicRoute } from './components/PublicLayout';
import { SubscriptionCheckoutModal } from './components/SubscriptionCheckoutModal';
import type { CloudGuardBillingCycle, CloudGuardPlanId } from '../shared/cloudGuard';
import type { CoditAuditPlanId } from '../shared/coditAudit';
import type { VibeCodeBillingCycle, VibeCodePlanId } from '../shared/vibeCode';
import type { PlanId } from '../shared/types';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { AdminPanelPage } from './pages/AdminPanelPage';
import { AgentShieldPage } from './pages/AgentShieldPage';
import { AssistantPage } from './pages/AssistantPage';
import { AuthPage } from './pages/AuthPages';
import { CloudGuardDemoPage } from './pages/CloudGuardDemoPage';
import { CloudGuardPage } from './pages/CloudGuardPage';
import { CoditAuditPage } from './pages/CoditAuditPage';
import { DashboardLayout, type DashboardRoute } from './pages/DashboardLayout';
import { DashboardOverview } from './pages/DashboardOverview';
import { DeepfakeImagePage } from './pages/DeepfakeImagePage';
import { DeepfakeVideoPage } from './pages/DeepfakeVideoPage';
import { MalwareScannerPage } from './pages/MalwareScannerPage';
import { PhishingDetectorPage } from './pages/PhishingDetectorPage';
import {
  AboutPage,
  ContactPage,
  FeaturesPage,
  HomePage,
  PricingPage,
  PrivacyPolicyPage,
  TermsOfServicePage,
} from './pages/PublicSite';
import { ProductPage } from './pages/ProductPage';
import { PromoVideoPage } from './pages/PromoVideoPage';
import { ReportsPage } from './pages/ReportsPage';
import { ScanHistoryPage, type AssistantExplainPayload } from './pages/ScanHistoryPage';
import { SecretAdminRoute } from './pages/SecretAdminRoute';
import { SecurityCenterPage } from './pages/SecurityCenterPage';
import { SettingsBillingPage } from './pages/SettingsBillingPage';
import { ThreatCenterPage } from './pages/ThreatCenterPage';
import { UrlScannerPage } from './pages/UrlScannerPage';
import { VibeCodeDemoPage } from './pages/VibeCodeDemoPage';
import { VibeCodePage } from './pages/VibeCodePage';

import {
  buildDashboardPath,
  buildPublicPath,
  parseAppPath,
  type AgentShieldTab,
} from './lib/routing';

function AppRouter() {
  const { user, authReady, isAdmin } = useAuth();
  const [initialParsed] = useState(() =>
    parseAppPath(typeof window !== 'undefined' ? window.location.pathname : '/'),
  );
  const [surface, setSurface] = useState<'public' | 'dashboard'>('public');
  const [publicRoute, setPublicRoute] = useState<PublicRoute>(() =>
    initialParsed.kind === 'public'
      ? initialParsed.route
      : initialParsed.kind === 'dashboard'
        ? 'login'
        : 'home',
  );
  const [dashboardRoute, setDashboardRoute] = useState<DashboardRoute>(() =>
    initialParsed.kind === 'dashboard' ? initialParsed.route : 'overview',
  );
  const [agentShieldTab, setAgentShieldTab] = useState<AgentShieldTab>(() =>
    initialParsed.kind === 'dashboard' && initialParsed.agentShieldTab
      ? initialParsed.agentShieldTab
      : 'overview',
  );
  const [pendingDashboardTarget, setPendingDashboardTarget] = useState<{
    route: DashboardRoute;
    tab: AgentShieldTab;
  } | null>(() =>
    initialParsed.kind === 'dashboard'
      ? { route: initialParsed.route, tab: initialParsed.agentShieldTab ?? 'overview' }
      : null,
  );
  const [pendingUrl, setPendingUrl] = useState<string>('');
  const [pendingAssistantContext, setPendingAssistantContext] =
    useState<AssistantExplainPayload | null>(null);
  const [isSecretAdminPath, setIsSecretAdminPath] = useState(
    () => initialParsed.kind === 'admin',
  );
  const [checkoutOpen, setCheckoutOpen] = useState(false);
  const [checkoutPlan, setCheckoutPlan] = useState<PlanId>('pro');
  const [pendingCoditPlan, setPendingCoditPlan] = useState<CoditAuditPlanId | null>(null);
  const [pendingCloudGuardPlan, setPendingCloudGuardPlan] = useState<CloudGuardPlanId | null>(null);
  const [pendingCloudGuardCycle, setPendingCloudGuardCycle] = useState<CloudGuardBillingCycle | null>(null);
  const [pendingVibeCodePlan, setPendingVibeCodePlan] = useState<VibeCodePlanId | null>(null);
  const [pendingVibeCodeCycle, setPendingVibeCodeCycle] = useState<VibeCodeBillingCycle | null>(null);
  const [demoOpen, setDemoOpen] = useState(false);

  const openCheckout = (plan: PlanId = 'pro') => {
    setCheckoutPlan(plan);
    setCheckoutOpen(true);
  };

  const pushUrl = (nextPath: string, replace = false) => {
    if (typeof window === 'undefined') return;
    if (window.location.pathname === nextPath) return;
    if (replace) {
      window.history.replaceState({}, '', nextPath);
    } else {
      window.history.pushState({}, '', nextPath);
    }
  };

  // Resolve pending dashboard/AgentShield route once authentication state finishes loading
  useEffect(() => {
    if (!authReady || isSecretAdminPath) return;

    if (user && pendingDashboardTarget) {
      const target = pendingDashboardTarget;
      setPendingDashboardTarget(null);
      setDashboardRoute(target.route);
      if (target.route === 'agentshield') {
        setAgentShieldTab(target.tab);
      }
      setSurface('dashboard');
      if (target.route !== 'admin') {
        pushUrl(buildDashboardPath(target.route, target.tab), true);
      }
      return;
    }

    if (!user && surface === 'dashboard') {
      setPendingDashboardTarget({ route: dashboardRoute, tab: agentShieldTab });
      setSurface('public');
      setPublicRoute('login');
    }
  }, [authReady, user, isSecretAdminPath, pendingDashboardTarget, surface, dashboardRoute, agentShieldTab]);

  // Sync browser Back/Forward navigation across public, dashboard, AgentShield tabs, and /admin
  useEffect(() => {
    const syncPath = () => {
      const parsed = parseAppPath(window.location.pathname);
      if (parsed.kind === 'admin') {
        setIsSecretAdminPath(true);
        return;
      }
      setIsSecretAdminPath(false);
      if (parsed.kind === 'dashboard') {
        const nextTab = parsed.agentShieldTab ?? 'overview';
        if (user) {
          setPendingDashboardTarget(null);
          setDashboardRoute(parsed.route);
          if (parsed.route === 'agentshield') {
            setAgentShieldTab(nextTab);
          }
          setSurface('dashboard');
        } else {
          setPendingDashboardTarget({ route: parsed.route, tab: nextTab });
          setPublicRoute('login');
          setSurface('public');
        }
        return;
      }
      setPendingDashboardTarget(null);
      setPublicRoute(parsed.route);
      setSurface('public');
    };
    window.addEventListener('popstate', syncPath);
    return () => window.removeEventListener('popstate', syncPath);
  }, [user]);

  const navigateDashboard = (route: DashboardRoute, tabOverride?: AgentShieldTab) => {
    if (route === 'admin') {
      if (!isAdmin) return;
      setDashboardRoute('admin');
      return;
    }
    const nextTab =
      route === 'agentshield' ? (tabOverride ?? agentShieldTab) : agentShieldTab;
    if (route === 'agentshield' && tabOverride) {
      setAgentShieldTab(tabOverride);
    }
    setDashboardRoute(route);
    setSurface('dashboard');
    pushUrl(buildDashboardPath(route, nextTab));
  };

  const handleAgentShieldTabChange = (nextTab: AgentShieldTab) => {
    setAgentShieldTab(nextTab);
    if (surface === 'dashboard' && dashboardRoute === 'agentshield') {
      pushUrl(buildDashboardPath('agentshield', nextTab));
    }
  };

  const handleInspectUrl = (url: string) => {
    setPendingUrl(url);
    navigateDashboard('url-scanner');
  };

  const handleExplainInAssistant = (payload: AssistantExplainPayload) => {
    setPendingAssistantContext(payload);
    navigateDashboard('assistant');
  };

  const navigatePublic = (target: PublicRoute | 'dashboard') => {
    if (target === 'dashboard') {
      if (user) {
        const nextRoute = pendingDashboardTarget?.route ?? dashboardRoute;
        const nextTab = pendingDashboardTarget?.tab ?? agentShieldTab;
        setPendingDashboardTarget(null);
        setDashboardRoute(nextRoute);
        if (nextRoute === 'agentshield') {
          setAgentShieldTab(nextTab);
        }
        setSurface('dashboard');
        if (nextRoute !== 'admin') {
          pushUrl(buildDashboardPath(nextRoute, nextTab));
        }
      } else {
        setPublicRoute('login');
        setSurface('public');
        pushUrl(buildPublicPath('login'));
      }
      return;
    }
    setPendingDashboardTarget(null);
    setPublicRoute(target);
    setSurface('public');
    pushUrl(buildPublicPath(target));
  };

  const openAgentShield = () => {
    if (user) {
      navigateDashboard('agentshield', 'overview');
      return;
    }
    setPendingDashboardTarget({ route: 'agentshield', tab: 'overview' });
    setPublicRoute('login');
    setSurface('public');
    pushUrl(buildPublicPath('login'));
  };

  const openCoditAudit = (planId?: CoditAuditPlanId) => {
    if (planId) {
      setPendingCoditPlan(planId);
    }
    if (user) {
      navigateDashboard('codit-audit');
      return;
    }
    setPendingDashboardTarget({ route: 'codit-audit', tab: 'overview' });
    setPublicRoute('login');
    setSurface('public');
    pushUrl(buildPublicPath('login'));
  };

  const openCloudGuardAI = (planId?: CloudGuardPlanId, cycle?: CloudGuardBillingCycle) => {
    if (planId) {
      setPendingCloudGuardPlan(planId);
    }
    if (cycle) {
      setPendingCloudGuardCycle(cycle);
    }
    if (user) {
      navigateDashboard('cloudguard-ai');
      return;
    }
    setPendingDashboardTarget({ route: 'cloudguard-ai', tab: 'overview' });
    setPublicRoute('login');
    setSurface('public');
    pushUrl(buildPublicPath('login'));
  };

  const openCloudGuardDemo = () => {
    setPendingDashboardTarget(null);
    setPublicRoute('cloudguard-demo');
    setSurface('public');
    pushUrl(buildPublicPath('cloudguard-demo'));
  };

  const openVibeCode = (planId?: VibeCodePlanId, cycle?: VibeCodeBillingCycle) => {
    if (planId) {
      setPendingVibeCodePlan(planId);
    }
    if (cycle) {
      setPendingVibeCodeCycle(cycle);
    }
    if (user) {
      navigateDashboard('vibe-code');
      return;
    }
    setPendingDashboardTarget({ route: 'vibe-code', tab: 'overview' });
    setPublicRoute('login');
    setSurface('public');
    pushUrl(buildPublicPath('login'));
  };

  const openVibeCodeDemo = () => {
    setPendingDashboardTarget(null);
    setPublicRoute('vibe-code-demo');
    setSurface('public');
    pushUrl(buildPublicPath('vibe-code-demo'));
  };

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#050a14] text-slate-300 flex items-center justify-center">
        <p className="text-sm">Initializing CyberGuard AI...</p>
      </div>
    );
  }

  // Secret password- or admin-email-protected /admin route (no public navigation links)
  if (isSecretAdminPath) {
    return (
      <SecretAdminRoute
        onExitToSite={() => {
          pushUrl('/');
          setIsSecretAdminPath(false);
          setPendingDashboardTarget(null);
          setPublicRoute('home');
          setSurface('public');
        }}
      />
    );
  }

  // Protected dashboard route gate
  if (surface === 'dashboard' && user) {
    return (
      <DashboardLayout
        currentRoute={dashboardRoute}
        onNavigate={(r) => navigateDashboard(r)}
        onExitToPublic={() => {
          setPendingDashboardTarget(null);
          setPublicRoute('home');
          setSurface('public');
          pushUrl('/');
        }}
      >
        <PageTransition transitionKey={`dash-${dashboardRoute}`}>
          {dashboardRoute === 'overview' && (
            <DashboardOverview onNavigate={(r) => navigateDashboard(r)} />
          )}
          {dashboardRoute === 'image-detector' && (
            <DeepfakeImagePage onExplainInAssistant={handleExplainInAssistant} />
          )}
          {dashboardRoute === 'video-detector' && <DeepfakeVideoPage />}
          {dashboardRoute === 'url-scanner' && (
            <UrlScannerPage
              initialUrl={pendingUrl}
              onConsumeInitialUrl={() => setPendingUrl('')}
              onExplainInAssistant={handleExplainInAssistant}
            />
          )}
          {dashboardRoute === 'phishing-detector' && (
            <PhishingDetectorPage
              onInspectUrl={handleInspectUrl}
              onExplainInAssistant={handleExplainInAssistant}
            />
          )}
          {dashboardRoute === 'malware-scanner' && (
            <MalwareScannerPage onExplainInAssistant={handleExplainInAssistant} />
          )}
          {dashboardRoute === 'agentshield' && (
            <AgentShieldPage
              initialTab={agentShieldTab}
              onTabChange={handleAgentShieldTabChange}
            />
          )}
          {dashboardRoute === 'codit-audit' && (
            <CoditAuditPage
              initialPlan={pendingCoditPlan}
              onConsumeInitialPlan={() => setPendingCoditPlan(null)}
              onNavigateSettings={() => navigateDashboard('settings')}
            />
          )}
          {dashboardRoute === 'cloudguard-ai' && (
            <CloudGuardPage
              initialPlan={pendingCloudGuardPlan}
              initialCycle={pendingCloudGuardCycle}
              onConsumeInitialPlan={() => {
                setPendingCloudGuardPlan(null);
                setPendingCloudGuardCycle(null);
              }}
              onOpenDemo={() => {
                setPendingDashboardTarget(null);
                setPublicRoute('cloudguard-demo');
                setSurface('public');
                pushUrl(buildPublicPath('cloudguard-demo'));
              }}
              onContactSales={() => {
                setPendingDashboardTarget(null);
                setPublicRoute('contact');
                setSurface('public');
                pushUrl(buildPublicPath('contact'));
              }}
            />
          )}
          {dashboardRoute === 'vibe-code' && (
            <VibeCodePage
              initialPlan={pendingVibeCodePlan}
              initialCycle={pendingVibeCodeCycle}
              onConsumeInitialPlan={() => {
                setPendingVibeCodePlan(null);
                setPendingVibeCodeCycle(null);
              }}
              onOpenDemo={() => {
                setPendingDashboardTarget(null);
                setPublicRoute('vibe-code-demo');
                setSurface('public');
                pushUrl(buildPublicPath('vibe-code-demo'));
              }}
              onContactSales={() => {
                setPendingDashboardTarget(null);
                setPublicRoute('contact');
                setSurface('public');
                pushUrl(buildPublicPath('contact'));
              }}
            />
          )}
          {dashboardRoute === 'assistant' && (
            <AssistantPage
              initialContext={pendingAssistantContext}
              onConsumeInitialContext={() => setPendingAssistantContext(null)}
            />
          )}
          {dashboardRoute === 'scan-history' && (
            <ScanHistoryPage onExplainInAssistant={handleExplainInAssistant} />
          )}
          {dashboardRoute === 'threat-center' && <ThreatCenterPage />}
          {dashboardRoute === 'reports' && <ReportsPage />}
          {dashboardRoute === 'settings' && <SettingsBillingPage />}
          {dashboardRoute === 'security' && <SecurityCenterPage />}
          {dashboardRoute === 'admin' && isAdmin && <AdminPanelPage />}
        </PageTransition>
      </DashboardLayout>
    );
  }

  return (
    <PublicLayout
      currentRoute={publicRoute}
      onNavigate={navigatePublic}
      onOpenCheckout={() => openCheckout('pro')}
      onOpenAgentShield={openAgentShield}
      onOpenCoditAudit={() => openCoditAudit()}
      onOpenCloudGuard={() => openCloudGuardAI()}
      onOpenVibeCode={() => openVibeCode()}
    >
      <PageTransition transitionKey={`pub-${publicRoute}`}>
        {publicRoute === 'home' && (
          <HomePage
            onNavigate={navigatePublic}
            onOpenCheckout={() => openCheckout('pro')}
            onOpenDemo={() => setDemoOpen(true)}
            onOpenAgentShield={openAgentShield}
            onOpenCoditAudit={openCoditAudit}
            onOpenCloudGuard={openCloudGuardAI}
            onOpenCloudGuardDemo={openCloudGuardDemo}
            onOpenVibeCode={openVibeCode}
            onOpenVibeCodeDemo={openVibeCodeDemo}
          />
        )}
        {publicRoute === 'product' && (
          <ProductPage
            onNavigate={navigatePublic}
            onOpenCheckout={(planId) => openCheckout(planId)}
            onOpenAgentShield={openAgentShield}
            onOpenCoditAudit={openCoditAudit}
            onOpenCloudGuard={openCloudGuardAI}
            onOpenCloudGuardDemo={openCloudGuardDemo}
            onOpenVibeCode={openVibeCode}
            onOpenVibeCodeDemo={openVibeCodeDemo}
          />
        )}
        {publicRoute === 'cloudguard-demo' && (
          <CloudGuardDemoPage
            onSelectPlan={(planId, cycle) => openCloudGuardAI(planId, cycle)}
            onBackToProducts={() => navigatePublic('product')}
          />
        )}
        {publicRoute === 'vibe-code-demo' && (
          <VibeCodeDemoPage
            onBack={() => navigatePublic('product')}
            onStartPlan={(planId, cycle) => openVibeCode(planId, cycle)}
          />
        )}
        {publicRoute === 'features' && <FeaturesPage onNavigate={navigatePublic} />}
        {publicRoute === 'pricing' && (
          <PricingPage
            onNavigate={navigatePublic}
            onOpenCheckout={(planId) => openCheckout(planId)}
            onOpenCoditAudit={openCoditAudit}
            onOpenCloudGuard={openCloudGuardAI}
            onOpenCloudGuardDemo={openCloudGuardDemo}
            onOpenVibeCode={openVibeCode}
            onOpenVibeCodeDemo={openVibeCodeDemo}
          />
        )}
        {publicRoute === 'about' && <AboutPage />}
        {publicRoute === 'contact' && <ContactPage />}
        {publicRoute === 'privacy' && <PrivacyPolicyPage />}
        {publicRoute === 'terms' && <TermsOfServicePage />}
        {publicRoute === 'promo' && <PromoVideoPage onNavigate={navigatePublic} />}
        {(publicRoute === 'login' ||
          publicRoute === 'register' ||
          publicRoute === 'reset-password') && (
          <AuthPage mode={publicRoute} onNavigate={navigatePublic} />
        )}
      </PageTransition>
      <SubscriptionCheckoutModal
        open={checkoutOpen}
        initialPlan={checkoutPlan}
        onClose={() => setCheckoutOpen(false)}
        onNavigate={navigatePublic}
      />
      <LiveDemoModal
        open={demoOpen}
        onClose={() => setDemoOpen(false)}
        onNavigate={navigatePublic}
      />
    </PublicLayout>
  );
}

export default function App() {
  return (
    <MotionConfig reducedMotion="user">
      <ErrorBoundary>
        <AuthProvider>
          <AppRouter />
          <FloatingAssistantWidget />
        </AuthProvider>
      </ErrorBoundary>
    </MotionConfig>
  );
}
