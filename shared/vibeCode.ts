export type VibeCodePlanId = 'free' | 'starter' | 'professional' | 'enterprise';

export type VibeCodeBillingCycle = 'monthly' | 'yearly';

export type VibeCodeSubscriptionStatus =
  | 'active'
  | 'trial_exhausted'
  | 'past_due'
  | 'canceled'
  | 'refunded';

export type VibeCodePaymentStatus =
  | 'pending_verification'
  | 'approved'
  | 'rejected'
  | 'refunded';

export type VibeCodeSeverity = 'critical' | 'high' | 'medium' | 'low';

export const VIBE_CODE_YEARLY_DISCOUNT_RATIO = 0.2;

export const VIBE_CODE_META = {
  id: 'vibe-code',
  name: 'Vibe-Code Maintenance & Security',
  shortName: 'Vibe-Code Security',
  category: 'AI-Generated Codebase Security & Maintenance',
  tagline:
    'Automated Security Auditing, Bug Fixing & Continuous Maintenance for AI-Generated Codebases.',
  description:
    'Built for vibe-coders, indie hackers, startups, and agencies shipping apps with Cursor, Lovable, Bolt, Base44, Replit, or AI Studio. Catch exposed secrets, broken auth, SQLi/XSS, insecure RLS policies, and dependency drift before production incidents hit.',
  targetAudience: 'Cursor · Lovable · Bolt · Base44 · Replit · AI Studio builders',
  disclaimer:
    'Code snippet and manifest scans run deterministic static checks locally in your browser without executing untrusted code or fetching remote GitHub repositories. Dependency drift advisories and Runtime Guard latency/error charts use clearly labeled illustrative telemetry until live repository webhooks and runtime collectors are attached.',
} as const;

export interface VibeCodePlanDefinition {
  id: VibeCodePlanId;
  name: string;
  target: string;
  monthlyPriceUsd: number;
  yearlyMonthlyPriceUsd: number;
  yearlyTotalUsd: number;
  maxProjects: number; // -1 = unlimited
  monthlyScanLimit: number; // -1 = unlimited
  maxLinesPerScan: number; // -1 = unlimited
  maxSeats: number; // -1 = unlimited
  isOneTimeTrial: boolean;
  mostPopular?: boolean;
  features: string[];
  limitations: string[];
  ctaLabel: string;
  secondaryCtaLabel?: string;
}

export const VIBE_CODE_PLAN_ORDER: readonly VibeCodePlanId[] = [
  'free',
  'starter',
  'professional',
  'enterprise',
];

export const VIBE_CODE_PLANS: Record<VibeCodePlanId, VibeCodePlanDefinition> = {
  free: {
    id: 'free',
    name: 'Free',
    target: 'Indie builders evaluating AI-generated code safety',
    monthlyPriceUsd: 0,
    yearlyMonthlyPriceUsd: 0,
    yearlyTotalUsd: 0,
    maxProjects: 1,
    monthlyScanLimit: 3,
    maxLinesPerScan: 5000,
    maxSeats: 1,
    isOneTimeTrial: true,
    features: [
      'Basic API key & secret leak detection',
      'OWASP Top 10 vulnerability summary',
      'Community support',
    ],
    limitations: [
      'No auto-fix patches',
      'No continuous GitHub monitoring',
      'No runtime uptime alerts',
    ],
    ctaLabel: 'Start Free',
  },
  starter: {
    id: 'starter',
    name: 'Starter',
    target: 'Solo founders & small launches built with AI tools',
    monthlyPriceUsd: 19,
    yearlyMonthlyPriceUsd: 15,
    yearlyTotalUsd: 180,
    maxProjects: 3,
    monthlyScanLimit: 30,
    maxLinesPerScan: 25000,
    maxSeats: 1,
    isOneTimeTrial: false,
    features: [
      'Everything in Free',
      '1-Click AI Security Auto-Patching',
      'Database RLS & Auth policy checks',
      'Automated dependency vulnerability alerts',
      'Email support',
    ],
    limitations: [
      'Manual scan triggers only (no real-time CI/CD webhooks)',
      '1 team seat',
    ],
    ctaLabel: 'Subscribe Now',
  },
  professional: {
    id: 'professional',
    name: 'Professional',
    target: 'Growing SaaS teams & productized vibe-coding agencies',
    monthlyPriceUsd: 49,
    yearlyMonthlyPriceUsd: 39,
    yearlyTotalUsd: 468,
    maxProjects: 15,
    monthlyScanLimit: -1,
    maxLinesPerScan: 150000,
    maxSeats: 5,
    isOneTimeTrial: false,
    mostPopular: true,
    features: [
      'Everything in Starter',
      'Continuous 24/7 GitHub PR auto-auditing',
      'Real-time runtime error & uptime monitoring',
      'Automated code refactoring & performance optimization',
      'Up to 5 team members',
      'Priority chat & email support',
    ],
    limitations: ['Standard cloud infrastructure only (no custom self-hosted runners)'],
    ctaLabel: 'Subscribe Now',
  },
  enterprise: {
    id: 'enterprise',
    name: 'Enterprise',
    target: 'Regulated organizations & multi-client engineering agencies',
    monthlyPriceUsd: 199,
    yearlyMonthlyPriceUsd: 159,
    yearlyTotalUsd: 1908,
    maxProjects: -1,
    monthlyScanLimit: -1,
    maxLinesPerScan: -1,
    maxSeats: -1,
    isOneTimeTrial: false,
    features: [
      'Everything in Professional',
      'Dedicated AI security fine-tuning on private codebase',
      'Custom compliance reports (SOC2, GDPR, HIPAA readiness)',
      'Self-hosted / VPC deployment option',
      '24/7 dedicated security engineer & SLA guarantee',
      'Custom API & webhook integrations',
    ],
    limitations: [],
    ctaLabel: 'Subscribe Now',
    secondaryCtaLabel: 'Contact Sales',
  },
};

export function getVibeCodeAmountUsd(
  planId: Exclude<VibeCodePlanId, 'free'>,
  billingCycle: VibeCodeBillingCycle,
): number {
  const plan = VIBE_CODE_PLANS[planId];
  return billingCycle === 'yearly' ? plan.yearlyTotalUsd : plan.monthlyPriceUsd;
}

export function formatVibeCodeLimit(value: number, singular: string, plural: string): string {
  if (value < 0) return `Unlimited ${plural}`;
  return `${value.toLocaleString()} ${value === 1 ? singular : plural}`;
}

export function isValidGitHubRepoUrl(rawUrl: string): boolean {
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'https:') return false;
    if (parsed.hostname.toLowerCase() !== 'github.com') return false;
    const segments = parsed.pathname.split('/').filter(Boolean);
    if (segments.length < 2) return false;
    const ownerOk = /^[a-zA-Z0-9_.-]{1,39}$/.test(segments[0]);
    const repoName = segments[1].replace(/\.git$/i, '');
    const repoOk = /^[a-zA-Z0-9_.-]{1,100}$/.test(repoName);
    return ownerOk && repoOk;
  } catch {
    return false;
  }
}

// ---------- Deterministic Static Scanner & 1-Click Auto-Patch Engine ----------

export interface VibeCodeVulnerability {
  id: string;
  ruleId: string;
  title: string;
  category: 'Secrets' | 'Auth & RLS' | 'Injection' | 'XSS' | 'Runtime Safety';
  severity: VibeCodeSeverity;
  cwe: string;
  lineNumber: number;
  snippet: string;
  description: string;
  vulnerableCode: string;
  hardenedCode: string;
  explanation: string;
}

export interface VibeCodeScanResult {
  score: number;
  linesScanned: number;
  sourceLabel: string;
  findings: VibeCodeVulnerability[];
  owaspSummary: Array<{ category: string; count: number }>;
  scannedAtIso: string;
}

interface DetectionRule {
  id: string;
  title: string;
  category: VibeCodeVulnerability['category'];
  severity: VibeCodeSeverity;
  cwe: string;
  pattern: RegExp;
  description: string;
  hardenedReplacement: (matchedLine: string) => string;
  explanation: string;
}

const DETECTION_RULES: readonly DetectionRule[] = [
  {
    id: 'VC-SEC-001',
    title: 'Hardcoded Secret or API Key Exposed',
    category: 'Secrets',
    severity: 'critical',
    cwe: 'CWE-798',
    pattern:
      /(?:sk-[a-zA-Z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|(?:api[_-]?key|secret|service[_-]?role[_-]?key|password)\s*[:=]\s*['"`][A-Za-z0-9/+_=.-]{10,}['"`])/i,
    description:
      'A credential or secret token is committed directly in source code where AI tools often place quick prototypes. Any client bundle or repository leak exposes your account.',
    hardenedReplacement: (line) => {
      const varMatch = line.match(/^\s*(?:export\s+)?(?:const|let|var)?\s*([A-Za-z0-9_]+)/);
      const name = varMatch?.[1] || 'API_SECRET';
      return `const ${name} = process.env.${name.toUpperCase()}; // Loaded securely on server only\nif (!${name}) throw new Error('Missing required env var: ${name.toUpperCase()}');`;
    },
    explanation: 'Move secrets into server-side environment variables and fail fast if unset.',
  },
  {
    id: 'VC-SQL-002',
    title: 'SQL Injection via String Interpolation',
    category: 'Injection',
    severity: 'critical',
    cwe: 'CWE-89',
    pattern: /(?:SELECT|INSERT|UPDATE|DELETE)\b[^;\n]*(?:\$\{[^}]+\}|['"]\s*\+\s*[a-zA-Z_])/i,
    description:
      'Untrusted variables are concatenated directly into a SQL statement, allowing attackers to bypass authentication or exfiltrate database tables.',
    hardenedReplacement: () =>
      `const result = await db.query(\n  'SELECT id, email, role FROM users WHERE email = $1 LIMIT 1',\n  [validatedEmail],\n);`,
    explanation: 'Always use parameterized placeholders ($1, ?) so user input is never parsed as SQL.',
  },
  {
    id: 'VC-RLS-003',
    title: 'Insecure Open RLS Policy (USING true)',
    category: 'Auth & RLS',
    severity: 'critical',
    cwe: 'CWE-284',
    pattern: /CREATE\s+POLICY[\s\S]{0,120}?USING\s*\(\s*true\s*\)|allow\s+read,\s*write\s*:\s*if\s+true/i,
    description:
      'Database or Firestore security policy grants unrestricted access to every authenticated or anonymous caller (common Lovable/Bolt/Supabase prototype mistake).',
    hardenedReplacement: (line) =>
      /allow\s+read/i.test(line)
        ? `allow read, write: if request.auth != null && request.auth.uid == resource.data.ownerId;`
        : `CREATE POLICY "owner_access_only" ON public.items\n  FOR ALL USING (auth.uid() = user_id)\n  WITH CHECK (auth.uid() = user_id);`,
    explanation: 'Bind row-level read/write rules strictly to the authenticated owner UID.',
  },
  {
    id: 'VC-XSS-004',
    title: 'Unsanitized HTML Injection (XSS Risk)',
    category: 'XSS',
    severity: 'high',
    cwe: 'CWE-79',
    pattern: /dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\(/i,
    description:
      'Rendering raw HTML directly into the DOM enables cross-site scripting (XSS) if any portion originates from user input or an AI response.',
    hardenedReplacement: () =>
      `// Prefer safe framework text binding (auto-escaped by React):\nreturn <div className="prose text-slate-200">{safeTextContent}</div>;`,
    explanation: 'Replace raw HTML sinks with framework-escaped text rendering or strict DOMPurify sanitization.',
  },
  {
    id: 'VC-RCE-005',
    title: 'Dynamic Code Execution via eval() or new Function()',
    category: 'Injection',
    severity: 'high',
    cwe: 'CWE-94',
    pattern: /\b(?:eval|new\s+Function)\s*\(/,
    description:
      'Executing dynamically constructed strings opens the application to arbitrary code execution when fed untrusted parameters.',
    hardenedReplacement: () =>
      `// Replace eval() with an explicit allow-listed lookup or JSON.parse():\nconst ALLOWED_OPS = new Map([['sum', (a: number, b: number) => a + b]]);\nconst fn = ALLOWED_OPS.get(operation);\nif (!fn) throw new Error('Unsupported operation');`,
    explanation: 'Use typed JSON parsing or allow-listed dispatch maps instead of dynamic eval.',
  },
  {
    id: 'VC-AUTH-006',
    title: 'Unverified Client-Supplied Role or Auth Bypass',
    category: 'Auth & RLS',
    severity: 'high',
    cwe: 'CWE-863',
    pattern: /req\.body\.isAdmin|req\.headers\['x-user-role'\]|role\s*===\s*['"]admin['"]\s*\|\|\s*true/i,
    description:
      'Authorization trusts client-controlled request payloads or headers, allowing trivial privilege escalation.',
    hardenedReplacement: () =>
      `const session = await verifyServerSession(req);\nif (!session || !session.claims.admin) {\n  return res.status(403).json({ error: 'Forbidden' });\n}`,
    explanation: 'Derive identity and roles exclusively from verified server-side session tokens.',
  },
  {
    id: 'VC-CORS-007',
    title: 'Permissive Wildcard CORS with Credentials',
    category: 'Auth & RLS',
    severity: 'medium',
    cwe: 'CWE-942',
    pattern: /Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|cors\s*\(\s*\{\s*origin\s*:\s*['"]\*['"]/i,
    description:
      'Wildcard CORS origin permits any third-party site to make cross-origin requests against your API.',
    hardenedReplacement: () =>
      `const ALLOWED_ORIGINS = new Set(['https://app.yourdomain.com']);\napp.use(cors({ origin: (origin, cb) => cb(null, !origin || ALLOWED_ORIGINS.has(origin)), credentials: true }));`,
    explanation: 'Restrict CORS origins to an explicit allow-list matching your deployed domains.',
  },
  {
    id: 'VC-ERR-008',
    title: 'Unhandled Async Rejection / Swallowed Catch Block',
    category: 'Runtime Safety',
    severity: 'low',
    cwe: 'CWE-755',
    pattern: /catch\s*\([^)]*\)\s*\{\s*\}/,
    description:
      'Empty catch blocks silently drop runtime failures, masking production outages and broken AI-generated integrations.',
    hardenedReplacement: () =>
      `catch (error) {\n  logger.error('Operation failed', { error: error instanceof Error ? error.message : String(error) });\n  return res.status(500).json({ error: 'Unexpected server error. Please retry.' });\n}`,
    explanation: 'Log sanitized diagnostics and surface safe error states instead of swallowing exceptions.',
  },
];

export const VIBE_CODE_SAMPLE_SNIPPETS: readonly {
  id: string;
  label: string;
  sourceTool: string;
  code: string;
}[] = [
  {
    id: 'cursor-api-route',
    label: 'AI-Generated API Route (Cursor / Bolt)',
    sourceTool: 'Cursor / Bolt',
    code: [
      '// Prototype endpoint generated by AI assistant',
      'const OPENAI_API_KEY = "sk-proj-99aBcDeFgHiJkLmNoPqRsTuVwXyZ1234";',
      '',
      'app.post("/api/users/search", async (req, res) => {',
      '  if (req.body.isAdmin) {',
      '    const rows = await db.query(`SELECT * FROM users WHERE email = \'${req.body.email}\'`);',
      '    res.setHeader("Access-Control-Allow-Origin", "*");',
      '    return res.json({ html: req.body.note, rows });',
      '  }',
      '  try {',
      '    const calc = eval(req.body.expression);',
      '    return res.json({ calc });',
      '  } catch (err) {}',
      '});',
    ].join('\n'),
  },
  {
    id: 'lovable-rls-sql',
    label: 'Insecure Supabase RLS & Frontend XSS (Lovable)',
    sourceTool: 'Lovable / Base44',
    code: [
      '-- Migration generated during rapid prototyping',
      'CREATE POLICY "allow_all_invoices" ON public.invoices FOR ALL USING (true);',
      '',
      '// React component rendering AI markdown directly',
      'export function InvoiceBanner({ message }: { message: string }) {',
      '  return <div dangerouslySetInnerHTML={{ __html: message }} />;',
      '}',
    ].join('\n'),
  },
  {
    id: 'replit-auth-secret',
    label: 'Exposed Key & Wildcard CORS (Replit / AI Studio)',
    sourceTool: 'Replit / AI Studio',
    code: [
      'const SERVICE_ROLE_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_demo_secret_token";',
      'app.use(cors({ origin: "*" }));',
      '',
      'app.get("/api/admin/stats", async (req, res) => {',
      '  if (req.headers[\'x-user-role\'] === "admin") {',
      '    return res.json({ revenue: 142500 });',
      '  }',
      '  return res.status(401).json({ error: "Unauthorized" });',
      '});',
    ].join('\n'),
  },
];

export function scanVibeCodeSnippet(
  code: string,
  sourceLabel = 'Pasted Snippet',
): VibeCodeScanResult {
  const safeCode = code || '';
  const lines = safeCode.split(/\r?\n/);
  const findings: VibeCodeVulnerability[] = [];
  const seenRuleLines = new Set<string>();

  for (const rule of DETECTION_RULES) {
    // Check multiline rules first (like CREATE POLICY ... USING (true))
    if (rule.id === 'VC-RLS-003') {
      const m = rule.pattern.exec(safeCode);
      if (m) {
        const lineNumber = safeCode.slice(0, m.index).split(/\r?\n/).length;
        const snippet = m[0].replace(/\s+/g, ' ').trim().slice(0, 140);
        findings.push({
          id: `${rule.id}-${lineNumber}`,
          ruleId: rule.id,
          title: rule.title,
          category: rule.category,
          severity: rule.severity,
          cwe: rule.cwe,
          lineNumber,
          snippet,
          description: rule.description,
          vulnerableCode: snippet,
          hardenedCode: rule.hardenedReplacement(snippet),
          explanation: rule.explanation,
        });
      }
      continue;
    }

    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      if (!rule.pattern.test(line)) continue;
      const key = `${rule.id}:${idx + 1}`;
      if (seenRuleLines.has(key)) continue;
      seenRuleLines.add(key);

      const trimmed = line.trim().slice(0, 160);
      findings.push({
        id: `${rule.id}-${idx + 1}`,
        ruleId: rule.id,
        title: rule.title,
        category: rule.category,
        severity: rule.severity,
        cwe: rule.cwe,
        lineNumber: idx + 1,
        snippet: trimmed,
        description: rule.description,
        vulnerableCode: trimmed,
        hardenedCode: rule.hardenedReplacement(trimmed),
        explanation: rule.explanation,
      });
    }
  }

  // Deduplicate scoring weights cleanly
  const penalty = findings.reduce((sum, f) => {
    if (f.severity === 'critical') return sum + 22;
    if (f.severity === 'high') return sum + 14;
    if (f.severity === 'medium') return sum + 8;
    return sum + 4;
  }, 0);
  const score = Math.max(8, Math.min(100, 100 - penalty));

  const counts = new Map<string, number>();
  for (const f of findings) {
    counts.set(f.category, (counts.get(f.category) ?? 0) + 1);
  }
  const owaspSummary = Array.from(counts.entries()).map(([category, count]) => ({
    category,
    count,
  }));

  return {
    score,
    linesScanned: safeCode.trim() ? lines.length : 0,
    sourceLabel,
    findings,
    owaspSummary,
    scannedAtIso: new Date().toISOString(),
  };
}

export function applyVibeCodePatch(
  sourceCode: string,
  finding: VibeCodeVulnerability,
): string {
  const lines = sourceCode.split(/\r?\n/);
  const idx = finding.lineNumber - 1;
  if (idx >= 0 && idx < lines.length && lines[idx].trim().length > 0) {
    if (finding.ruleId === 'VC-RLS-003') {
      const replaced = sourceCode.replace(
        /CREATE\s+POLICY[\s\S]{0,120}?USING\s*\(\s*true\s*\)\s*;?|allow\s+read,\s*write\s*:\s*if\s+true\s*;?/i,
        finding.hardenedCode,
      );
      if (replaced !== sourceCode) return replaced;
    }
    const indent = lines[idx].match(/^\s*/)?.[0] ?? '';
    lines[idx] = finding.hardenedCode
      .split('\n')
      .map((l) => `${indent}${l}`)
      .join('\n');
    return lines.join('\n');
  }
  return `${sourceCode.trimEnd()}\n\n${finding.hardenedCode}\n`;
}

// ---------- Dependency & Drift Monitor (Sample + Local Manifest Check) ----------

export interface VibeCodeDependencyAlert {
  id: string;
  ecosystem: 'npm' | 'pip';
  packageName: string;
  currentVersion: string;
  recommendedVersion: string;
  severity: VibeCodeSeverity;
  issueType: 'Outdated' | 'Hallucinated Package' | 'CVE Advisory' | 'Deprecated API';
  summary: string;
  fixCommand: string;
}

export const VIBE_CODE_SAMPLE_DEPENDENCIES: readonly VibeCodeDependencyAlert[] = [
  {
    id: 'dep-lodash',
    ecosystem: 'npm',
    packageName: 'lodash',
    currentVersion: '4.17.15',
    recommendedVersion: '4.17.21',
    severity: 'high',
    issueType: 'CVE Advisory',
    summary: 'Prototype pollution vulnerability (CVE-2021-23337) in template compilation.',
    fixCommand: 'npm install lodash@4.17.21',
  },
  {
    id: 'dep-nextjs',
    ecosystem: 'npm',
    packageName: 'next',
    currentVersion: '14.0.2',
    recommendedVersion: '15.2.4',
    severity: 'critical',
    issueType: 'CVE Advisory',
    summary: 'Middleware header authorization bypass risk on outdated App Router builds.',
    fixCommand: 'npm install next@15.2.4',
  },
  {
    id: 'dep-ai-hallucinated',
    ecosystem: 'npm',
    packageName: 'express-jwt-guard-auto',
    currentVersion: '^1.0.0',
    recommendedVersion: 'jose@5.9.6',
    severity: 'high',
    issueType: 'Hallucinated Package',
    summary:
      'Unverified package name commonly hallucinated by AI coding assistants — replace with vetted `jose`.',
    fixCommand: 'npm uninstall express-jwt-guard-auto && npm install jose@5.9.6',
  },
  {
    id: 'dep-requests',
    ecosystem: 'pip',
    packageName: 'requests',
    currentVersion: '2.28.0',
    recommendedVersion: '2.32.3',
    severity: 'medium',
    issueType: 'Outdated',
    summary: 'Proxy-Authorization header leak fix and updated certifi trust store bundle.',
    fixCommand: 'pip install --upgrade requests==2.32.3',
  },
  {
    id: 'dep-pyyaml',
    ecosystem: 'pip',
    packageName: 'PyYAML',
    currentVersion: '5.3.1',
    recommendedVersion: '6.0.2',
    severity: 'high',
    issueType: 'Deprecated API',
    summary: 'Legacy yaml.load() unsafe deserialization behavior fixed in PyYAML 6.x.',
    fixCommand: 'pip install --upgrade PyYAML==6.0.2',
  },
];

// ---------- Uptime & Runtime Guard (Simulated Evaluation Telemetry) ----------

export interface VibeCodeRuntimePoint {
  timeLabel: string;
  latencyMs: number;
  errorRatePct: number;
  memoryMb: number;
}

export const VIBE_CODE_RUNTIME_SERIES: readonly VibeCodeRuntimePoint[] = [
  { timeLabel: '00:00', latencyMs: 118, errorRatePct: 0.2, memoryMb: 312 },
  { timeLabel: '04:00', latencyMs: 112, errorRatePct: 0.1, memoryMb: 318 },
  { timeLabel: '08:00', latencyMs: 145, errorRatePct: 0.4, memoryMb: 356 },
  { timeLabel: '12:00', latencyMs: 286, errorRatePct: 1.9, memoryMb: 448 },
  { timeLabel: '16:00', latencyMs: 164, errorRatePct: 0.5, memoryMb: 382 },
  { timeLabel: '20:00', latencyMs: 132, errorRatePct: 0.3, memoryMb: 344 },
  { timeLabel: 'Now', latencyMs: 121, errorRatePct: 0.2, memoryMb: 338 },
];

export const VIBE_CODE_RUNTIME_SERVICES: readonly {
  name: string;
  status: 'healthy' | 'degraded';
  uptimePct: string;
  p95Latency: string;
  note: string;
}[] = [
  {
    name: 'Auth & Session API',
    status: 'healthy',
    uptimePct: '99.98%',
    p95Latency: '112 ms',
    note: 'Token validation nominal across edge regions',
  },
  {
    name: 'AI Patch Worker Queue',
    status: 'healthy',
    uptimePct: '99.94%',
    p95Latency: '184 ms',
    note: 'Zero stalled diff jobs in the past 24h',
  },
  {
    name: 'Webhook Ingest Endpoint',
    status: 'degraded',
    uptimePct: '99.41%',
    p95Latency: '286 ms',
    note: 'Brief spike at 12:00 UTC (sample evaluation event)',
  },
  {
    name: 'Dependency Drift Watcher',
    status: 'healthy',
    uptimePct: '100.0%',
    p95Latency: '96 ms',
    note: 'npm & PyPI advisory indexes synced',
  },
];

// ---------- Real-Time Audit Log Definitions & Export ----------

export type VibeCodeAuditEventType =
  | 'vibecode_scan_executed'
  | 'vibecode_file_scanned'
  | 'vibecode_zip_verified'
  | 'vibecode_repo_validated'
  | 'vibecode_patch_applied'
  | 'vibecode_batch_patch_applied'
  | 'vibecode_free_trial_claimed'
  | 'vibecode_payment_submitted'
  | 'vibecode_payment_approved'
  | 'vibecode_payment_rejected'
  | 'vibecode_payment_refunded'
  | 'vibecode_subscription_updated';

export type VibeCodeAuditCategory = 'scans' | 'patches' | 'sources' | 'billing';

export const VIBE_CODE_AUDIT_EVENT_TYPES: readonly VibeCodeAuditEventType[] = [
  'vibecode_scan_executed',
  'vibecode_file_scanned',
  'vibecode_zip_verified',
  'vibecode_repo_validated',
  'vibecode_patch_applied',
  'vibecode_batch_patch_applied',
  'vibecode_free_trial_claimed',
  'vibecode_payment_submitted',
  'vibecode_payment_approved',
  'vibecode_payment_rejected',
  'vibecode_payment_refunded',
  'vibecode_subscription_updated',
] as const;

export const VIBE_CODE_AUDIT_EVENT_META: Record<
  VibeCodeAuditEventType,
  { label: string; category: VibeCodeAuditCategory; tone: 'cyan' | 'emerald' | 'amber' | 'red' }
> = {
  vibecode_scan_executed: { label: 'AI Scan Run', category: 'scans', tone: 'cyan' },
  vibecode_file_scanned: { label: 'File Scanned', category: 'scans', tone: 'cyan' },
  vibecode_zip_verified: { label: 'ZIP Verified', category: 'sources', tone: 'amber' },
  vibecode_repo_validated: { label: 'Repo Verified', category: 'sources', tone: 'amber' },
  vibecode_patch_applied: { label: 'Patch Applied', category: 'patches', tone: 'emerald' },
  vibecode_batch_patch_applied: { label: 'Batch Patch', category: 'patches', tone: 'emerald' },
  vibecode_free_trial_claimed: { label: 'Free Trial Claimed', category: 'billing', tone: 'emerald' },
  vibecode_payment_submitted: { label: 'Payment Submitted', category: 'billing', tone: 'amber' },
  vibecode_payment_approved: { label: 'Payment Approved', category: 'billing', tone: 'emerald' },
  vibecode_payment_rejected: { label: 'Payment Rejected', category: 'billing', tone: 'red' },
  vibecode_payment_refunded: { label: 'Payment Refunded', category: 'billing', tone: 'amber' },
  vibecode_subscription_updated: { label: 'Plan Updated', category: 'billing', tone: 'cyan' },
};

export interface VibeCodeAuditLogEntry {
  id: string;
  ownerId: string;
  actorEmail: string;
  eventType: VibeCodeAuditEventType;
  targetResource: string;
  details: string;
  createdAtIso: string;
  source: 'firestore' | 'session';
}

function escapeCsvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${safe.replace(/"/g, '""')}"`;
}

export function buildVibeCodeAuditCsv(entries: readonly VibeCodeAuditLogEntry[]): string {
  const header = ['Timestamp (UTC)', 'Event', 'Category', 'Target Resource', 'Details', 'Actor Email', 'Source']
    .map(escapeCsvCell)
    .join(',');
  const rows = entries.map((entry) => {
    const meta = VIBE_CODE_AUDIT_EVENT_META[entry.eventType] ?? {
      label: entry.eventType,
      category: 'scans',
    };
    return [
      entry.createdAtIso,
      meta.label,
      meta.category,
      entry.targetResource,
      entry.details,
      entry.actorEmail,
      entry.source,
    ]
      .map((cell) => escapeCsvCell(String(cell ?? '')))
      .join(',');
  });
  return [header, ...rows].join('\n');
}

// ---------- Compliance Mapping & Report Export Helpers ----------

export type VibeCodeComplianceFrameworkId = 'owasp' | 'soc2' | 'iso27001' | 'pci_dss';

export interface VibeCodeComplianceControlResult {
  frameworkId: VibeCodeComplianceFrameworkId;
  frameworkName: string;
  controlId: string;
  controlTitle: string;
  status: 'pass' | 'fail';
  triggeredRuleIds: string[];
}

export interface VibeCodeScanFindingReportItem {
  id: string;
  ruleId: string;
  title: string;
  category: VibeCodeVulnerability['category'];
  severity: VibeCodeSeverity;
  cwe: string;
  lineNumber: number;
  redactedSnippet: string;
  description: string;
  explanation: string;
  hardenedGuidance: string;
}

export interface VibeCodeScanHistoryEntry {
  id: string;
  sourceLabel: string;
  scanKind: 'preset' | 'snippet' | 'file';
  linesScanned: number;
  initialScore: number;
  score: number;
  patchesApplied: number;
  findings: VibeCodeScanFindingReportItem[];
  owaspSummary: Array<{ category: string; count: number }>;
  complianceControls: VibeCodeComplianceControlResult[];
  scannedAtIso: string;
}

const COMPLIANCE_CONTROL_MAP: ReadonlyArray<{
  frameworkId: VibeCodeComplianceFrameworkId;
  frameworkName: string;
  controlId: string;
  controlTitle: string;
  categories: ReadonlyArray<VibeCodeVulnerability['category']>;
}> = [
  {
    frameworkId: 'owasp',
    frameworkName: 'OWASP Top 10 (2021)',
    controlId: 'A01 / A07',
    controlTitle: 'Broken Access Control & Auth/RLS Policies',
    categories: ['Auth & RLS'],
  },
  {
    frameworkId: 'owasp',
    frameworkName: 'OWASP Top 10 (2021)',
    controlId: 'A02 / A03',
    controlTitle: 'Secrets Exposure, Injection & XSS Defense',
    categories: ['Secrets', 'Injection', 'XSS'],
  },
  {
    frameworkId: 'soc2',
    frameworkName: 'SOC 2 Type II',
    controlId: 'CC6.1',
    controlTitle: 'Logical Access & Credential Protection',
    categories: ['Secrets', 'Auth & RLS'],
  },
  {
    frameworkId: 'soc2',
    frameworkName: 'SOC 2 Type II',
    controlId: 'CC7.1 / CC8.1',
    controlTitle: 'Secure Input Handling & Runtime Integrity',
    categories: ['Injection', 'XSS', 'Runtime Safety'],
  },
  {
    frameworkId: 'iso27001',
    frameworkName: 'ISO/IEC 27001',
    controlId: 'A.8.24 / A.8.28',
    controlTitle: 'Secure Coding & Secret Management',
    categories: ['Secrets', 'Injection', 'XSS'],
  },
  {
    frameworkId: 'iso27001',
    frameworkName: 'ISO/IEC 27001',
    controlId: 'A.5.15 / A.8.3',
    controlTitle: 'Access Control & Data Isolation',
    categories: ['Auth & RLS', 'Runtime Safety'],
  },
  {
    frameworkId: 'pci_dss',
    frameworkName: 'PCI-DSS v4.0',
    controlId: 'Req 6.2.4',
    controlTitle: 'Injection, XSS & Attack-Pattern Prevention',
    categories: ['Injection', 'XSS', 'Runtime Safety'],
  },
  {
    frameworkId: 'pci_dss',
    frameworkName: 'PCI-DSS v4.0',
    controlId: 'Req 3.5 / 8.6',
    controlTitle: 'Hardcoded Secret & Auth Policy Hygiene',
    categories: ['Secrets', 'Auth & RLS'],
  },
];

export function redactSecretSnippet(snippet: string): string {
  return snippet
    .replace(/sk-[a-zA-Z0-9_-]{8,}/g, 'sk-***REDACTED***')
    .replace(/AIza[0-9A-Za-z_-]{12,}/g, 'AIza***REDACTED***')
    .replace(/ghp_[A-Za-z0-9]{12,}/g, 'ghp_***REDACTED***')
    .replace(
      /((?:api[_-]?key|secret|service[_-]?role[_-]?key|password)\s*[:=]\s*['"`])[^'"`]{6,}(['"`])/gi,
      '$1***REDACTED***$2',
    )
    .slice(0, 220);
}

export function evaluateVibeCodeCompliance(
  findings: ReadonlyArray<{ ruleId: string; category: VibeCodeVulnerability['category'] }>,
): VibeCodeComplianceControlResult[] {
  return COMPLIANCE_CONTROL_MAP.map((ctrl) => {
    const matchedRules = Array.from(
      new Set(
        findings
          .filter((f) => ctrl.categories.includes(f.category))
          .map((f) => f.ruleId),
      ),
    );
    return {
      frameworkId: ctrl.frameworkId,
      frameworkName: ctrl.frameworkName,
      controlId: ctrl.controlId,
      controlTitle: ctrl.controlTitle,
      status: matchedRules.length === 0 ? 'pass' : 'fail',
      triggeredRuleIds: matchedRules,
    };
  });
}

export function toSanitizedScanHistoryEntry(
  result: VibeCodeScanResult,
  meta: {
    id: string;
    scanKind: 'preset' | 'snippet' | 'file';
    initialScore?: number;
    patchesApplied?: number;
  },
): VibeCodeScanHistoryEntry {
  const sanitizedFindings: VibeCodeScanFindingReportItem[] = result.findings.map((f) => ({
    id: f.id,
    ruleId: f.ruleId,
    title: f.title,
    category: f.category,
    severity: f.severity,
    cwe: f.cwe,
    lineNumber: f.lineNumber,
    redactedSnippet: redactSecretSnippet(f.snippet),
    description: f.description,
    explanation: f.explanation,
    hardenedGuidance: f.hardenedCode.slice(0, 240),
  }));

  return {
    id: meta.id,
    sourceLabel: result.sourceLabel.slice(0, 160),
    scanKind: meta.scanKind,
    linesScanned: result.linesScanned,
    initialScore: meta.initialScore ?? result.score,
    score: result.score,
    patchesApplied: meta.patchesApplied ?? 0,
    findings: sanitizedFindings,
    owaspSummary: result.owaspSummary,
    complianceControls: evaluateVibeCodeCompliance(sanitizedFindings),
    scannedAtIso: result.scannedAtIso,
  };
}

export function getCompliancePassRate(
  controls: ReadonlyArray<VibeCodeComplianceControlResult>,
): number {
  if (!controls.length) return 100;
  const passed = controls.filter((c) => c.status === 'pass').length;
  return Math.round((passed / controls.length) * 100);
}

export function buildVibeCodeVulnerabilityCsv(entry: VibeCodeScanHistoryEntry): string {
  const header = [
    'Scan ID',
    'Timestamp (UTC)',
    'Source',
    'Security Score',
    'Section',
    'Rule / Control ID',
    'Framework / Category',
    'Severity / Status',
    'Line',
    'Title',
    'Detail / Guidance',
    'Redacted Snippet',
  ]
    .map(escapeCsvCell)
    .join(',');

  const findingRows = entry.findings.map((f) =>
    [
      entry.id,
      entry.scannedAtIso,
      entry.sourceLabel,
      `${entry.score}/100`,
      'Vulnerability',
      `${f.ruleId} (${f.cwe})`,
      f.category,
      f.severity.toUpperCase(),
      String(f.lineNumber),
      f.title,
      f.explanation,
      f.redactedSnippet,
    ]
      .map((cell) => escapeCsvCell(String(cell ?? '')))
      .join(','),
  );

  const complianceRows = entry.complianceControls.map((c) =>
    [
      entry.id,
      entry.scannedAtIso,
      entry.sourceLabel,
      `${entry.score}/100`,
      'Compliance',
      c.controlId,
      c.frameworkName,
      c.status.toUpperCase(),
      '',
      c.controlTitle,
      c.triggeredRuleIds.length
        ? `Triggered rules: ${c.triggeredRuleIds.join(', ')}`
        : 'All mapped static checks passed',
      '',
    ]
      .map((cell) => escapeCsvCell(String(cell ?? '')))
      .join(','),
  );

  return [header, ...findingRows, ...complianceRows].join('\n');
}

export function buildVibeCodeScanHistoryCsv(
  entries: ReadonlyArray<VibeCodeScanHistoryEntry>,
): string {
  const header = [
    'Scan ID',
    'Timestamp (UTC)',
    'Source',
    'Type',
    'Lines Scanned',
    'Initial Score',
    'Current Score',
    'Patches Applied',
    'Critical',
    'High',
    'Medium',
    'Low',
    'Total Findings',
    'Compliance Pass Rate',
    'Failed Controls',
  ]
    .map(escapeCsvCell)
    .join(',');

  const rows = entries.map((entry) => {
    const crit = entry.findings.filter((f) => f.severity === 'critical').length;
    const high = entry.findings.filter((f) => f.severity === 'high').length;
    const med = entry.findings.filter((f) => f.severity === 'medium').length;
    const low = entry.findings.filter((f) => f.severity === 'low').length;
    const failedControls = entry.complianceControls
      .filter((c) => c.status === 'fail')
      .map((c) => `${c.frameworkName} ${c.controlId}`)
      .join('; ');
    return [
      entry.id,
      entry.scannedAtIso,
      entry.sourceLabel,
      entry.scanKind,
      String(entry.linesScanned),
      String(entry.initialScore),
      String(entry.score),
      String(entry.patchesApplied),
      String(crit),
      String(high),
      String(med),
      String(low),
      String(entry.findings.length),
      `${getCompliancePassRate(entry.complianceControls)}%`,
      failedControls || 'None',
    ]
      .map((cell) => escapeCsvCell(String(cell ?? '')))
      .join(',');
  });

  return [header, ...rows].join('\n');
}


