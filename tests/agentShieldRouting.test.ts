import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import {
  AGENT_SHIELD_TABS,
  buildDashboardPath,
  buildPublicPath,
  isAgentShieldTab,
  normalizePathname,
  parseAppPath,
} from '../src/lib/routing';

const ROOT = process.cwd();

test('normalizePathname strips queries, hashes, trailing slashes, and uppercases', () => {
  assert.equal(normalizePathname('/AgentShield/Scanner/?ref=nav#top'), '/agentshield/scanner');
  assert.equal(normalizePathname('///dashboard///agentshield///'), '/dashboard/agentshield');
  assert.equal(normalizePathname('/'), '/');
  assert.equal(normalizePathname(''), '/');
});

test('parseAppPath resolves all AgentShield AI aliases and all 6 tabs', () => {
  for (const prefix of [
    '/agentshield',
    '/agent-shield',
    '/dashboard/agentshield',
    '/dashboard/agent-shield',
  ]) {
    const base = parseAppPath(prefix);
    assert.deepEqual(base, {
      kind: 'dashboard',
      route: 'agentshield',
      agentShieldTab: 'overview',
    });

    for (const tab of AGENT_SHIELD_TABS) {
      assert.equal(isAgentShieldTab(tab), true);
      assert.deepEqual(parseAppPath(`${prefix}/${tab}`), {
        kind: 'dashboard',
        route: 'agentshield',
        agentShieldTab: tab,
      });
    }

    assert.deepEqual(parseAppPath(`${prefix}/unknown-tab`), {
      kind: 'dashboard',
      route: 'agentshield',
      agentShieldTab: 'overview',
    });
  }
  assert.equal(isAgentShieldTab('admin'), false);
});

test('parseAppPath preserves /admin secret route and prevents /dashboard/admin bypass', () => {
  assert.deepEqual(parseAppPath('/admin'), { kind: 'admin' });
  assert.deepEqual(parseAppPath('/admin/'), { kind: 'admin' });
  assert.deepEqual(parseAppPath('/dashboard/admin'), { kind: 'admin' });
});

test('parseAppPath resolves all existing CyberGuard dashboard and public routes', () => {
  const dashRoutes = [
    ['/dashboard', 'overview'],
    ['/overview', 'overview'],
    ['/image-detector', 'image-detector'],
    ['/dashboard/video-detector', 'video-detector'],
    ['/url-scanner', 'url-scanner'],
    ['/phishing-detector', 'phishing-detector'],
    ['/malware-scanner', 'malware-scanner'],
    ['/assistant', 'assistant'],
    ['/scan-history', 'scan-history'],
    ['/threat-center', 'threat-center'],
    ['/reports', 'reports'],
    ['/settings', 'settings'],
    ['/security', 'security'],
  ] as const;

  for (const [pathname, expectedRoute] of dashRoutes) {
    assert.deepEqual(parseAppPath(pathname), {
      kind: 'dashboard',
      route: expectedRoute,
    });
  }

  assert.deepEqual(parseAppPath('/'), { kind: 'public', route: 'home' });
  assert.deepEqual(parseAppPath('/home'), { kind: 'public', route: 'home' });
  assert.deepEqual(parseAppPath('/product'), { kind: 'public', route: 'product' });
  assert.deepEqual(parseAppPath('/products'), { kind: 'public', route: 'product' });
  assert.deepEqual(parseAppPath('/features'), { kind: 'public', route: 'features' });
  assert.deepEqual(parseAppPath('/pricing'), { kind: 'public', route: 'pricing' });
  assert.deepEqual(parseAppPath('/login'), { kind: 'public', route: 'login' });
  assert.deepEqual(parseAppPath('/register'), { kind: 'public', route: 'register' });
  assert.deepEqual(parseAppPath('/reset-password'), { kind: 'public', route: 'reset-password' });
  assert.deepEqual(parseAppPath('/non-existent-page'), { kind: 'public', route: 'home' });
});

test('buildDashboardPath and buildPublicPath round-trip with parseAppPath', () => {
  for (const tab of AGENT_SHIELD_TABS) {
    const built = buildDashboardPath('agentshield', tab);
    assert.equal(built, tab === 'overview' ? '/agentshield' : `/agentshield/${tab}`);
    assert.deepEqual(parseAppPath(built), {
      kind: 'dashboard',
      route: 'agentshield',
      agentShieldTab: tab,
    });
  }

  assert.equal(buildDashboardPath('overview'), '/dashboard');
  assert.equal(buildDashboardPath('url-scanner'), '/url-scanner');
  assert.equal(buildDashboardPath('admin'), '/admin');
  assert.equal(buildPublicPath('home'), '/');
  assert.equal(buildPublicPath('product'), '/product');
  assert.equal(buildPublicPath('pricing'), '/pricing');
});

test('Sidebar, App router, AgentShield page, Overview card, and Admin tab are properly wired', () => {
  const sidebarSrc = fs.readFileSync(path.join(ROOT, 'src/pages/DashboardLayout.tsx'), 'utf8');
  const appSrc = fs.readFileSync(path.join(ROOT, 'src/App.tsx'), 'utf8');
  const pageSrc = fs.readFileSync(path.join(ROOT, 'src/pages/AgentShieldPage.tsx'), 'utf8');
  const overviewSrc = fs.readFileSync(path.join(ROOT, 'src/pages/DashboardOverview.tsx'), 'utf8');
  const adminSrc = fs.readFileSync(path.join(ROOT, 'src/pages/AdminPanelPage.tsx'), 'utf8');

  // AgentShield AI must appear above Detection Tools and not be gated by isAdmin
  const overviewPos = sidebarSrc.indexOf("id: 'overview'");
  const agentShieldPos = sidebarSrc.indexOf("id: 'agentshield'");
  const detectionToolsPos = sidebarSrc.indexOf("label: 'Detection Tools'");
  assert.ok(overviewPos > -1 && agentShieldPos > overviewPos && agentShieldPos < detectionToolsPos);
  assert.ok(sidebarSrc.includes("label: 'AgentShield AI'"));
  assert.ok(sidebarSrc.includes("agentshield: 'AgentShield AI'"));

  // Admin item stays gated by isAdmin
  assert.ok(sidebarSrc.includes("...(isAdmin ? [{ id: 'admin'"));
  assert.ok(appSrc.includes("dashboardRoute === 'admin' && isAdmin && <AdminPanelPage />"));
  assert.ok(appSrc.includes('<AgentShieldPage'));
  assert.ok(appSrc.includes('initialTab={agentShieldTab}'));
  assert.ok(appSrc.includes('onTabChange={handleAgentShieldTabChange}'));
  assert.ok(appSrc.includes('parseAppPath'));

  // All 6 tabs wired inside AgentShieldPage
  for (const tab of AGENT_SHIELD_TABS) {
    assert.ok(pageSrc.includes(`tab === '${tab}'`), `Missing tab render branch for ${tab}`);
    assert.ok(pageSrc.includes(`id: '${tab}'`), `Missing tab button definition for ${tab}`);
  }
  assert.ok(pageSrc.includes('Promise.allSettled'));

  // DashboardOverview entry link and Admin panel AgentShield tab
  assert.ok(overviewSrc.includes("onNavigate('agentshield')"));
  assert.ok(adminSrc.includes("id: 'agentshield', label: 'AgentShield AI'"));
  assert.ok(adminSrc.includes('<AdminAgentShieldTab'));

  // PublicLayout Home and Product nav links + ProductPage wiring
  const publicLayoutSrc = fs.readFileSync(path.join(ROOT, 'src/components/PublicLayout.tsx'), 'utf8');
  const productSrc = fs.readFileSync(path.join(ROOT, 'src/pages/ProductPage.tsx'), 'utf8');
  assert.ok(publicLayoutSrc.includes("{ route: 'home', label: 'Home' }"));
  assert.ok(publicLayoutSrc.includes("{ route: 'product', label: 'Products' }"));
  assert.ok(appSrc.includes("publicRoute === 'home'"));
  assert.ok(appSrc.includes("publicRoute === 'product'"));
  assert.ok(appSrc.includes('<ProductPage'));
  assert.ok(productSrc.includes('AgentShield AI'));
  assert.ok(productSrc.includes('CyberGuard AI Core Suite'));
});
