import { useState } from 'react';
import { MotionConfig } from 'framer-motion';
import { ErrorBoundary } from './components/ErrorBoundary';
import { PageTransition } from './components/MotionGraphics';
import { PublicLayout, type PublicRoute } from './components/PublicLayout';
import { AuthProvider, useAuth } from './contexts/AuthContext';
import { AdminPanelPage } from './pages/AdminPanelPage';
import { AssistantPage } from './pages/AssistantPage';
import { AuthPage } from './pages/AuthPages';
import { DashboardLayout, type DashboardRoute } from './pages/DashboardLayout';
import { DashboardOverview } from './pages/DashboardOverview';
import { DeepfakeImagePage } from './pages/DeepfakeImagePage';
import { DeepfakeVideoPage } from './pages/DeepfakeVideoPage';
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
import { ReportsPage } from './pages/ReportsPage';
import { ScanHistoryPage, type AssistantExplainPayload } from './pages/ScanHistoryPage';
import { SettingsBillingPage } from './pages/SettingsBillingPage';
import { ThreatCenterPage } from './pages/ThreatCenterPage';
import { UrlScannerPage } from './pages/UrlScannerPage';

function AppRouter() {
  const { user, authReady } = useAuth();
  const [surface, setSurface] = useState<'public' | 'dashboard'>('public');
  const [publicRoute, setPublicRoute] = useState<PublicRoute>('home');
  const [dashboardRoute, setDashboardRoute] = useState<DashboardRoute>('overview');
  const [pendingUrl, setPendingUrl] = useState<string>('');
  const [pendingAssistantContext, setPendingAssistantContext] =
    useState<AssistantExplainPayload | null>(null);

  const handleInspectUrl = (url: string) => {
    setPendingUrl(url);
    setDashboardRoute('url-scanner');
  };

  const handleExplainInAssistant = (payload: AssistantExplainPayload) => {
    setPendingAssistantContext(payload);
    setDashboardRoute('assistant');
  };

  const navigatePublic = (target: PublicRoute | 'dashboard') => {
    if (target === 'dashboard') {
      if (user) {
        setSurface('dashboard');
      } else {
        setPublicRoute('login');
        setSurface('public');
      }
      return;
    }
    setPublicRoute(target);
    setSurface('public');
  };

  if (!authReady) {
    return (
      <div className="min-h-screen bg-[#050a14] text-slate-300 flex items-center justify-center">
        <p className="text-sm">Initializing CyberGuard AI...</p>
      </div>
    );
  }

  // Protected dashboard route gate
  if (surface === 'dashboard' && user) {
    return (
      <DashboardLayout
        currentRoute={dashboardRoute}
        onNavigate={(r) => setDashboardRoute(r)}
        onExitToPublic={() => {
          setPublicRoute('home');
          setSurface('public');
        }}
      >
        <PageTransition transitionKey={`dash-${dashboardRoute}`}>
          {dashboardRoute === 'overview' && <DashboardOverview onNavigate={setDashboardRoute} />}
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
          {dashboardRoute === 'admin' && <AdminPanelPage />}
        </PageTransition>
      </DashboardLayout>
    );
  }

  return (
    <PublicLayout currentRoute={publicRoute} onNavigate={navigatePublic}>
      <PageTransition transitionKey={`pub-${publicRoute}`}>
        {publicRoute === 'home' && <HomePage onNavigate={navigatePublic} />}
        {publicRoute === 'features' && <FeaturesPage onNavigate={navigatePublic} />}
        {publicRoute === 'pricing' && <PricingPage onNavigate={navigatePublic} />}
        {publicRoute === 'about' && <AboutPage />}
        {publicRoute === 'contact' && <ContactPage />}
        {publicRoute === 'privacy' && <PrivacyPolicyPage />}
        {publicRoute === 'terms' && <TermsOfServicePage />}
        {(publicRoute === 'login' ||
          publicRoute === 'register' ||
          publicRoute === 'reset-password') && (
          <AuthPage mode={publicRoute} onNavigate={navigatePublic} />
        )}
      </PageTransition>
    </PublicLayout>
  );
}

export default function App() {
  return (
    <MotionConfig reducedMotion="user">
      <ErrorBoundary>
        <AuthProvider>
          <AppRouter />
        </AuthProvider>
      </ErrorBoundary>
    </MotionConfig>
  );
}
