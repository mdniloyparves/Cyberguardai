import type { PublicRoute } from '../components/PublicLayout';
import type { DashboardRoute } from '../pages/DashboardLayout';

export type AgentShieldTab =
  | 'overview'
  | 'inventory'
  | 'scanner'
  | 'alerts'
  | 'reports'
  | 'billing';

export const AGENT_SHIELD_TABS: readonly AgentShieldTab[] = [
  'overview',
  'inventory',
  'scanner',
  'alerts',
  'reports',
  'billing',
];

const AGENT_SHIELD_TAB_SET = new Set<string>(AGENT_SHIELD_TABS);

const PUBLIC_ROUTE_MAP: Record<string, PublicRoute> = {
  '/': 'home',
  '/home': 'home',
  '/product': 'product',
  '/products': 'product',
  '/features': 'features',
  '/pricing': 'pricing',
  '/about': 'about',
  '/contact': 'contact',
  '/privacy': 'privacy',
  '/terms': 'terms',
  '/login': 'login',
  '/register': 'register',
  '/reset-password': 'reset-password',
  '/products/cloudguard-ai/demo': 'cloudguard-demo',
  '/cloudguard-ai/demo': 'cloudguard-demo',
  '/products/vibe-code/demo': 'vibe-code-demo',
  '/vibe-code/demo': 'vibe-code-demo',
  '/products/phishguard-ai/demo': 'phishguard-demo',
  '/phishguard-ai/demo': 'phishguard-demo',
  '/phishguard/demo': 'phishguard-demo',
  '/products/promptguard-ai/demo': 'promptguard-demo',
  '/promptguard-ai/demo': 'promptguard-demo',
  '/promptguard/demo': 'promptguard-demo',
  '/products/webguard-ai/demo': 'webguard-demo',
  '/webguard-ai/demo': 'webguard-demo',
  '/webguard/demo': 'webguard-demo',
  '/products/attacksurface-ai/demo': 'attacksurface-demo',
  '/attacksurface-ai/demo': 'attacksurface-demo',
  '/attacksurface/demo': 'attacksurface-demo',
  '/products/botblocker-ai/demo': 'botblocker-demo',
  '/botblocker-ai/demo': 'botblocker-demo',
  '/botblocker/demo': 'botblocker-demo',
  '/products/darkweb-watchdog/demo': 'darkweb-demo',
  '/darkweb-watchdog/demo': 'darkweb-demo',
  '/darkweb/demo': 'darkweb-demo',
  '/products/agentshield-ai/demo': 'agentshield-demo',
  '/agentshield-ai/demo': 'agentshield-demo',
  '/agentshield/demo': 'agentshield-demo',
  '/commercial': 'commercial',
  '/promo-60s': 'commercial',
};

const DASHBOARD_ROUTE_MAP: Record<string, DashboardRoute> = {
  '/dashboard': 'overview',
  '/dashboard/overview': 'overview',
  '/overview': 'overview',
  '/image-detector': 'image-detector',
  '/dashboard/image-detector': 'image-detector',
  '/video-detector': 'video-detector',
  '/dashboard/video-detector': 'video-detector',
  '/url-scanner': 'url-scanner',
  '/dashboard/url-scanner': 'url-scanner',
  '/phishing-detector': 'phishing-detector',
  '/dashboard/phishing-detector': 'phishing-detector',
  '/malware-scanner': 'malware-scanner',
  '/dashboard/malware-scanner': 'malware-scanner',
  '/assistant': 'assistant',
  '/dashboard/assistant': 'assistant',
  '/scan-history': 'scan-history',
  '/dashboard/scan-history': 'scan-history',
  '/threat-center': 'threat-center',
  '/dashboard/threat-center': 'threat-center',
  '/reports': 'reports',
  '/dashboard/reports': 'reports',
  '/settings': 'settings',
  '/dashboard/settings': 'settings',
  '/security': 'security',
  '/dashboard/security': 'security',
  '/codit-audit': 'codit-audit',
  '/coditaudit': 'codit-audit',
  '/dashboard/codit-audit': 'codit-audit',
  '/dashboard/coditaudit': 'codit-audit',
  '/cloudguard-ai': 'cloudguard-ai',
  '/cloudguard': 'cloudguard-ai',
  '/dashboard/cloudguard-ai': 'cloudguard-ai',
  '/dashboard/cloudguard': 'cloudguard-ai',
  '/vibe-code': 'vibe-code',
  '/vibecode': 'vibe-code',
  '/dashboard/vibe-code': 'vibe-code',
  '/dashboard/vibecode': 'vibe-code',
  '/phishguard-ai': 'phishguard-ai',
  '/phishguard': 'phishguard-ai',
  '/dashboard/phishguard-ai': 'phishguard-ai',
  '/dashboard/phishguard': 'phishguard-ai',
  '/promptguard-ai': 'promptguard-ai',
  '/promptguard': 'promptguard-ai',
  '/dashboard/promptguard-ai': 'promptguard-ai',
  '/dashboard/promptguard': 'promptguard-ai',
  '/webguard-ai': 'webguard-ai',
  '/webguard': 'webguard-ai',
  '/dashboard/webguard-ai': 'webguard-ai',
  '/dashboard/webguard': 'webguard-ai',
  '/attacksurface-ai': 'attacksurface-ai',
  '/attacksurface': 'attacksurface-ai',
  '/dashboard/attacksurface-ai': 'attacksurface-ai',
  '/dashboard/attacksurface': 'attacksurface-ai',
  '/botblocker-ai': 'botblocker-ai',
  '/botblocker': 'botblocker-ai',
  '/dashboard/botblocker-ai': 'botblocker-ai',
  '/dashboard/botblocker': 'botblocker-ai',
  '/darkweb-watchdog': 'darkweb-watchdog',
  '/darkweb': 'darkweb-watchdog',
  '/dashboard/darkweb-watchdog': 'darkweb-watchdog',
  '/dashboard/darkweb': 'darkweb-watchdog',
};

export type ParsedAppPath =
  | { kind: 'admin' }
  | { kind: 'dashboard'; route: DashboardRoute; agentShieldTab?: AgentShieldTab }
  | { kind: 'public'; route: PublicRoute };

export function normalizePathname(rawPathname: string): string {
  const clean = (rawPathname || '/').split('?')[0].split('#')[0].trim().toLowerCase();
  if (!clean || clean === '/') return '/';
  const collapsed = clean.replace(/\/+/g, '/');
  return collapsed.endsWith('/') ? collapsed.slice(0, -1) : collapsed;
}

export function isAgentShieldTab(value: string | undefined | null): value is AgentShieldTab {
  return Boolean(value && AGENT_SHIELD_TAB_SET.has(value));
}

export function parseAppPath(rawPathname: string): ParsedAppPath {
  const path = normalizePathname(rawPathname);

  if (path === '/admin' || path === '/dashboard/admin') {
    return { kind: 'admin' };
  }

  // Match /agentshield, /agentshield/:tab, /agent-shield, /dashboard/agentshield, /dashboard/agent-shield
  const agentShieldPrefixes = [
    '/agentshield',
    '/agent-shield',
    '/dashboard/agentshield',
    '/dashboard/agent-shield',
  ];
  for (const prefix of agentShieldPrefixes) {
    if (path === prefix) {
      return { kind: 'dashboard', route: 'agentshield', agentShieldTab: 'overview' };
    }
    if (path.startsWith(`${prefix}/`)) {
      const segment = path.slice(prefix.length + 1).split('/')[0];
      return {
        kind: 'dashboard',
        route: 'agentshield',
        agentShieldTab: isAgentShieldTab(segment) ? segment : 'overview',
      };
    }
  }

  const dashRoute = DASHBOARD_ROUTE_MAP[path];
  if (dashRoute) {
    return { kind: 'dashboard', route: dashRoute };
  }

  const pubRoute = PUBLIC_ROUTE_MAP[path];
  if (pubRoute) {
    return { kind: 'public', route: pubRoute };
  }

  return { kind: 'public', route: 'home' };
}

export function buildDashboardPath(
  route: DashboardRoute,
  agentShieldTab: AgentShieldTab = 'overview',
): string {
  if (route === 'agentshield') {
    return agentShieldTab === 'overview' ? '/agentshield' : `/agentshield/${agentShieldTab}`;
  }
  if (route === 'overview') return '/dashboard';
  if (route === 'admin') return '/admin';
  return `/${route}`;
}

export function buildPublicPath(route: PublicRoute): string {
  if (route === 'home') return '/';
  if (route === 'cloudguard-demo') return '/products/cloudguard-ai/demo';
  if (route === 'vibe-code-demo') return '/products/vibe-code/demo';
  if (route === 'phishguard-demo') return '/products/phishguard-ai/demo';
  if (route === 'promptguard-demo') return '/products/promptguard-ai/demo';
  if (route === 'webguard-demo') return '/products/webguard-ai/demo';
  if (route === 'attacksurface-demo') return '/products/attacksurface-ai/demo';
  if (route === 'botblocker-demo') return '/products/botblocker-ai/demo';
  if (route === 'darkweb-demo') return '/products/darkweb-watchdog/demo';
  if (route === 'agentshield-demo') return '/products/agentshield-ai/demo';
  if (route === 'commercial') return '/commercial';
  return `/${route}`;
}
