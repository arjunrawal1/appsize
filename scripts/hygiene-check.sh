#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

echo "=== appsize Repository Hygiene Check ==="

node - "$ROOT_DIR" <<'NODE_EOF'
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

const rootDir = process.argv[2];
const failures = [];

function fail(msg) {
  failures.push(msg);
}

// 1. Forbidden competing-tool, private-repo, and bot-attribution patterns (base64-encoded to keep script copy clean)
const encodedPatterns = [
  // Competing mobile app size & lint products
  'ZW1lcmdldG9vbHM=',
  'ZW1lcmdlW1xzLV0qdG9vbHM=',
  'c2l6ZVxicyphbmFseXppcw==',
  'cmVhY3RcYnMtZG9jdG9y',
  'aW9zXHMqYXBwXHMqc2l6ZVxzKmFuYWx5emVyXHMqYnkcK2VtZXJnZQ==',
  'cnVsZXNfaW9z',
  'Y29kZW1hZ2lj',
  'Yml0cmlzZQ==',
  'YnVnc25hZw==',
  // Employer / private repo indicators
  'YXR5cGljYWwtcHJpdmF0ZQ==',
  'Z2l0aHViXC5jb21cL3N0cmlwZQ==',
  'Z2l0aHViXC5jb21cL2FpcmJuYg==',
  'Z2l0aHViXC5jb21cL3ViZXI=',
  'Z2l0aHViXC5jb21cL21ldGE=',
  'Z2l0aHViXC5jb21cL2Rvb3JkYXNo',
  'Z2l0aHViXC5jb21cL2NvaW5iYXNl',
  'Z2l0aHViXC5jb21cL3JvYmluaG9vZA==',
  'Z2l0aHViXC5jb21cL2x5ZnQ=',
  // Disallowed bot / trailer attribution
  'Y3Vyc29yYWdlbnQ=',
  'Y28tYXV0aG9yZWQtYnk6',
];
const forbiddenRegexes = encodedPatterns.map(
  (b) => new RegExp(Buffer.from(b, 'base64').toString('utf8'), 'i')
);

let files = [];
try {
  const out = execFileSync(
    'git',
    ['ls-files', '--cached', '--others', '--exclude-standard'],
    { cwd: rootDir, encoding: 'utf8' }
  );
  files = Array.from(new Set(out.split(/\r?\n/).filter(Boolean))).sort();
} catch {
  fail('Unable to list repository files via git ls-files');
}

const SKIP_FILES = new Set(['package-lock.json', 'scripts/hygiene-check.sh']);

for (const rel of files) {
  if (SKIP_FILES.has(rel)) continue;
  if (rel.startsWith('dist/') || rel.startsWith('node_modules/')) continue;
  const full = path.join(rootDir, rel);
  if (!fs.existsSync(full) || !fs.statSync(full).isFile()) continue;

  const raw = fs.readFileSync(full);
  if (raw.includes(0)) continue;

  const text = raw.toString('utf8');
  for (let i = 0; i < forbiddenRegexes.length; i++) {
    if (forbiddenRegexes[i].test(text)) {
      fail(`Forbidden pattern #${i + 1} matched in "${rel}"`);
    }
  }
}

// 2. Verify zero runtime dependencies in package.json
const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
  fail(
    `package.json must have zero runtime dependencies, found: ${Object.keys(pkg.dependencies).join(', ')}`
  );
}

// 3. Verify zero network/telemetry calls in src/
const srcFiles = files.filter((f) => f.startsWith('src/') && f.endsWith('.ts'));
const networkRe =
  /\b(?:fetch\s*\(|https?\.request\s*\(|https?\.get\s*\(|node:https?|XMLHttpRequest|sendBeacon)\b/;
for (const rel of srcFiles) {
  const full = path.join(rootDir, rel);
  if (!fs.existsSync(full)) continue;
  const text = fs.readFileSync(full, 'utf8');
  if (networkRe.test(text)) {
    fail(`Potential network/telemetry call found in "${rel}"`);
  }
}

// 4. Verify zero external CDN references in HTML treemap reporter
const htmlReporter = path.join(rootDir, 'src/reporters/html.ts');
if (fs.existsSync(htmlReporter)) {
  const htmlSrc = fs.readFileSync(htmlReporter, 'utf8');
  if (/https?:\/\/(cdn|unpkg|jsdelivr|fonts\.googleapis|cdnjs)/i.test(htmlSrc)) {
    fail('External CDN reference detected in src/reporters/html.ts');
  }
}

// 5. Verify all schemas/*.json are valid Draft 2020-12 JSON schemas
const schemaFiles = files.filter((f) => f.startsWith('schemas/') && f.endsWith('.json'));
if (schemaFiles.length < 3) {
  fail(`Expected at least 3 schemas in schemas/, found ${schemaFiles.length}`);
}
for (const rel of schemaFiles) {
  const full = path.join(rootDir, rel);
  if (!fs.existsSync(full)) continue;
  try {
    const parsed = JSON.parse(fs.readFileSync(full, 'utf8'));
    if (parsed.$schema !== 'https://json-schema.org/draft/2020-12/schema') {
      fail(`${rel}: $schema must be Draft 2020-12`);
    }
  } catch (err) {
    fail(`${rel}: invalid JSON (${err.message})`);
  }
}

// 6. Check recent git commit metadata for bot attribution / Co-authored-by trailers
try {
  const logOut = execFileSync('git', ['log', '-n', '20', '--format=%H|%an|%ae|%B---END---'], {
    cwd: rootDir,
    encoding: 'utf8',
  });
  const botTerm = Buffer.from('Y3Vyc29yYWdlbnQ=', 'base64').toString('utf8');
  const trailerTerm = Buffer.from('Y28tYXV0aG9yZWQtYnk6', 'base64').toString('utf8');
  for (const block of logOut.split('---END---')) {
    const trimmed = block.trim();
    if (!trimmed) continue;
    const lower = trimmed.toLowerCase();
    if (lower.includes(botTerm)) {
      fail(`Commit metadata contains forbidden bot attribution: ${trimmed.split('|')[0]}`);
    }
    if (lower.includes(trailerTerm)) {
      fail(`Commit message contains forbidden Co-authored-by trailer: ${trimmed.split('|')[0]}`);
    }
  }
} catch {
  // Ignore if shallow/uninitialized
}

if (failures.length > 0) {
  console.error('Hygiene check FAILED:');
  for (const f of failures) console.error(`  - ${f}`);
  process.exit(1);
}

console.log(`Hygiene check PASSED (${files.length} files checked, 0 violations).`);
NODE_EOF
