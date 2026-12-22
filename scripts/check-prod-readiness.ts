import fs from 'node:fs';
import path from 'node:path';

interface CheckResult {
  status: 'PASS' | 'WARN' | 'FAIL';
  check: string;
  detail: string;
}

const results: CheckResult[] = [];
const root = process.cwd();

function add(status: CheckResult['status'], check: string, detail: string) {
  results.push({ status, check, detail });
}

function readIfExists(relPath: string): string | null {
  const full = path.join(root, relPath);
  return fs.existsSync(full) ? fs.readFileSync(full, 'utf8') : null;
}

// 1. Required config files
for (const file of [
  'Dockerfile',
  '.dockerignore',
  '.env.example',
  'firebase.json',
  'firestore.rules',
  'firestore.indexes.json',
  'wrangler.toml.example',
  'cloudflare/security-config.md',
  'server/observability.ts',
  'server/backgroundJobs.ts',
]) {
  if (fs.existsSync(path.join(root, file))) {
    add('PASS', `File present: ${file}`, 'Found in workspace.');
  } else {
    add('FAIL', `File missing: ${file}`, 'Required for production readiness.');
  }
}

// 2. Validate JSON files
for (const jsonFile of ['firebase.json', 'firestore.indexes.json', 'firebase-blueprint.json', 'package.json']) {
  const content = readIfExists(jsonFile);
  if (!content) {
    add('FAIL', `JSON check: ${jsonFile}`, 'Missing file.');
    continue;
  }
  try {
    JSON.parse(content);
    add('PASS', `JSON valid: ${jsonFile}`, 'Parsed cleanly.');
  } catch (err) {
    add('FAIL', `JSON invalid: ${jsonFile}`, err instanceof Error ? err.message : 'Parse error');
  }
}

// 3. Firestore rules & indexes sanity
const rules = readIfExists('firestore.rules') || '';
if (rules.includes('allow read, write: if true')) {
  add('FAIL', 'Firestore rules open check', 'Detected unsafe allow read, write: if true.');
} else {
  add('PASS', 'Firestore rules open check', 'No global open read/write rule detected.');
}
const indexesRaw = readIfExists('firestore.indexes.json');
if (indexesRaw) {
  const parsed = JSON.parse(indexesRaw) as { indexes?: unknown[] };
  const count = Array.isArray(parsed.indexes) ? parsed.indexes.length : 0;
  add(count >= 5 ? 'PASS' : 'WARN', 'Firestore composite indexes', `${count} index definition(s) declared.`);
}

// 4. Secret hygiene check across source files (never print matched values)
const scanDirs = ['src', 'server', 'shared'];
const secretPatterns = [
  /AIza[0-9A-Za-z_-]{35}/,
  /sk-[A-Za-z0-9]{20,}/,
  /ghp_[A-Za-z0-9]{30,}/,
  /-----BEGIN (RSA |EC )?PRIVATE KEY-----/,
];
let secretHits = 0;
function walk(dir: string) {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (/\.(ts|tsx|js|jsx|mjs)$/.test(entry.name)) {
      const content = fs.readFileSync(full, 'utf8');
      for (const pat of secretPatterns) {
        if (pat.test(content)) {
          secretHits += 1;
          add('FAIL', 'Potential hardcoded secret', `Pattern matched in ${path.relative(root, full)}.`);
        }
      }
    }
  }
}
for (const d of scanDirs) walk(path.join(root, d));
if (secretHits === 0) {
  add('PASS', 'Hardcoded secret scan', 'No private API keys or PEM keys found in src/server/shared.');
}

// 5. Optional production env readiness (status only, never values)
const optionalProdVars = [
  'ALLOWED_ORIGINS',
  'CLOUDFLARE_PROXY_ENABLED',
  'MFA_ENCRYPTION_KEY',
  'PAYMENT_PROVIDER_WEBHOOK_SECRET',
  'TURNSTILE_SECRET_KEY',
  'GEMINI_API_KEY',
];
const missingEnv = optionalProdVars.filter((k) => !(process.env[k] || '').trim());
if (missingEnv.length === 0) {
  add('PASS', 'Production env vars', 'All recommended production variables are present in current environment.');
} else {
  add(
    'WARN',
    'Production env vars (set before deploy)',
    `Unset in local dev shell: ${missingEnv.join(', ')}`,
  );
}

// 6. Dist build check
if (fs.existsSync(path.join(root, 'dist', 'index.html'))) {
  add('PASS', 'Frontend dist build', 'dist/index.html exists.');
} else {
  add('WARN', 'Frontend dist build', 'Run npm run build before deploying.');
}

let fails = 0;
let warns = 0;
for (const r of results) {
  if (r.status === 'FAIL') fails += 1;
  if (r.status === 'WARN') warns += 1;
  console.log(`[${r.status}] ${r.check} — ${r.detail}`);
}
console.log(`\nSummary: ${results.length - fails - warns} PASS, ${warns} WARN, ${fails} FAIL`);
process.exit(fails > 0 ? 1 : 0);
