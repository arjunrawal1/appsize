#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CLI="${ROOT_DIR}/dist/cli.js"

if [ ! -f "$CLI" ]; then
  echo "error: ${CLI} not found. Run \`npm run build\` first." >&2
  exit 2
fi

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo "=== appsize Smoke Test Suite ==="

# 1. Generate synthetic iOS (.ipa) and Android (.apk) fixtures via Node (zero external deps)
node - "$TMP_DIR" <<'NODE_EOF'
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');

const tmpDir = process.argv[2];

const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  CRC_TABLE[n] = c >>> 0;
}
function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
function buildZip(files) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const f of files) {
    const nameBuf = Buffer.from(f.path, 'utf8');
    const compress = f.compress ?? true;
    const comp = compress ? zlib.deflateRawSync(f.data) : f.data;
    const method = compress ? 8 : 0;
    const crc = crc32(f.data);
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(f.data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    locals.push(lfh, nameBuf, comp);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(comp.length, 20);
    cdh.writeUInt32LE(f.data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);
    centrals.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + comp.length;
  }
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}
function prngBuf(size, seed) {
  const b = Buffer.allocUnsafe(size);
  let x = seed >>> 0;
  for (let i = 0; i < size; i++) {
    x = (Math.imul(1664525, x) + 1013904223) >>> 0;
    b[i] = (x >>> 24) & 0xff;
  }
  return b;
}
function writeFixedStr(buf, off, str, max) {
  const b = Buffer.from(str, 'ascii');
  b.copy(buf, off, 0, Math.min(b.length, max));
}
function buildThinMachO64(opts) {
  const cpuMap = { arm64: 0x0100000c, x86_64: 0x01000007 };
  const cpuType = cpuMap[opts.cpu || 'arm64'];
  const commands = [];
  const textSections = [{ name: '__text', seg: '__TEXT', size: opts.bodySize || 65536 }];
  if (opts.swiftMeta) {
    textSections.push({ name: '__swift5_reflstr', seg: '__TEXT', size: Math.floor(opts.swiftMeta / 2) });
    textSections.push({ name: '__swift5_fieldmd', seg: '__TEXT', size: opts.swiftMeta - Math.floor(opts.swiftMeta / 2) });
  }
  const textCmd = Buffer.alloc(72 + textSections.length * 80);
  textCmd.writeUInt32LE(0x19, 0);
  textCmd.writeUInt32LE(textCmd.length, 4);
  writeFixedStr(textCmd, 8, '__TEXT', 16);
  textCmd.writeBigUInt64LE(BigInt(opts.bodySize || 65536), 32);
  textCmd.writeBigUInt64LE(BigInt(opts.bodySize || 65536), 48);
  textCmd.writeUInt32LE(textSections.length, 64);
  textSections.forEach((s, idx) => {
    const o = 72 + idx * 80;
    writeFixedStr(textCmd, o, s.name, 16);
    writeFixedStr(textCmd, o + 16, s.seg, 16);
    textCmd.writeBigUInt64LE(BigInt(s.size), o + 40);
  });
  commands.push(textCmd);

  const symCount = opts.unstripped ? 100 : 8;
  const strSize = opts.unstripped ? 24576 : 256;
  const symCmd = Buffer.alloc(24);
  symCmd.writeUInt32LE(0x02, 0);
  symCmd.writeUInt32LE(24, 4);
  commands.push(symCmd);

  const cmdBlob = Buffer.concat(commands);
  const symOff = 32 + cmdBlob.length;
  const nlist = Buffer.alloc(symCount * 16);
  for (let i = 0; i < symCount; i++) {
    nlist.writeUInt32LE(i * 12, i * 16);
    nlist.writeUInt8(opts.unstripped ? (i % 2 === 0 ? 0x24 : 0x0e) : 0x01, i * 16 + 4);
  }
  const strOff = symOff + nlist.length;
  const strBlob = Buffer.alloc(strSize, 0x41);
  cmdBlob.writeUInt32LE(symOff, cmdBlob.length - 16);
  cmdBlob.writeUInt32LE(symCount, cmdBlob.length - 12);
  cmdBlob.writeUInt32LE(strOff, cmdBlob.length - 8);
  cmdBlob.writeUInt32LE(strSize, cmdBlob.length - 4);

  const hdr = Buffer.alloc(32);
  hdr.writeUInt32LE(0xfeedfacf, 0);
  hdr.writeUInt32LE(cpuType, 4);
  hdr.writeUInt32LE(2, 12);
  hdr.writeUInt32LE(commands.length, 16);
  hdr.writeUInt32LE(cmdBlob.length, 20);
  const pad = prngBuf(Math.max(0, (opts.bodySize || 65536) - (hdr.length + cmdBlob.length + nlist.length + strBlob.length)), cpuType);
  return Buffer.concat([hdr, cmdBlob, nlist, strBlob, pad]);
}
function buildFatMachO(slices) {
  const hdrSize = 8 + slices.length * 20;
  const hdr = Buffer.alloc(hdrSize);
  hdr.writeUInt32BE(0xcafebabe, 0);
  hdr.writeUInt32BE(slices.length, 4);
  let off = 4096;
  const parts = [hdr];
  let cur = hdrSize;
  slices.forEach((s, idx) => {
    if (off > cur) { parts.push(Buffer.alloc(off - cur)); cur = off; }
    hdr.writeUInt32BE(s.cpuType, 8 + idx * 20);
    hdr.writeUInt32BE(off, 8 + idx * 20 + 8);
    hdr.writeUInt32BE(s.data.length, 8 + idx * 20 + 12);
    hdr.writeUInt32BE(12, 8 + idx * 20 + 16);
    parts.push(s.data);
    cur += s.data.length;
    off = Math.ceil(cur / 4096) * 4096;
  });
  return Buffer.concat(parts);
}

const plistXml = Buffer.from(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>SmokeApp</string>
  <key>CFBundleIdentifier</key><string>com.example.smoke</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleExecutable</key><string>SmokeApp</string>
  <key>MinimumOSVersion</key><string>16.0</string>
</dict></plist>`);

const cleanArm64 = buildThinMachO64({ cpu: 'arm64', bodySize: 120000, unstripped: false });
const renamedPayload = prngBuf(45000, 77);
fs.writeFileSync(path.join(tmpDir, 'clean.ipa'), buildZip([
  { path: 'Payload/SmokeApp.app/Info.plist', data: plistXml },
  { path: 'Payload/SmokeApp.app/SmokeApp', data: cleanArm64 },
  { path: 'Payload/SmokeApp.app/en.lproj/Localizable.strings', data: Buffer.from('"hi"="hi";') },
  { path: 'Payload/SmokeApp.app/assets/chunk-old.bin', data: renamedPayload, compress: false },
]));

const bloatedArm64 = buildThinMachO64({ cpu: 'arm64', bodySize: 650000, unstripped: true, swiftMeta: 580000 });
const simSlice = buildThinMachO64({ cpu: 'x86_64', bodySize: 120000, unstripped: false });
const sharedImg = prngBuf(135000, 11);
fs.writeFileSync(path.join(tmpDir, 'bloated.ipa'), buildZip([
  { path: 'Payload/SmokeApp.app/Info.plist', data: plistXml },
  { path: 'Payload/SmokeApp.app/SmokeApp', data: buildFatMachO([{ cpuType: 0x0100000c, data: bloatedArm64 }, { cpuType: 0x01000007, data: simSlice }]) },
  { path: 'Payload/SmokeApp.app/hero.png', data: sharedImg, compress: false },
  { path: 'Payload/SmokeApp.app/PlugIns/Widget.appex/hero.png', data: sharedImg, compress: false },
  { path: 'Payload/SmokeApp.app/sound.wav', data: prngBuf(70000, 22), compress: false },
  { path: 'Payload/SmokeApp.app/app.js.map', data: prngBuf(32000, 33) },
  { path: 'Payload/SmokeApp.app/assets/chunk-new.bin', data: renamedPayload, compress: false },
]));
NODE_EOF

# 2. Check --version and --help
echo "[1/10] Checking --version and --help..."
VER="$(node "$CLI" --version)"
test -n "$VER"
node "$CLI" --help | grep -q "appsize why"

# 3. Inspect JSON determinism, shorthand alias, zero underscore keys, and Draft 2020-12 schema validation
echo "[2/10] Checking inspect --json determinism, shorthand, and schema..."
node "$CLI" inspect "${TMP_DIR}/bloated.ipa" --json > "${TMP_DIR}/run1.json"
node "$CLI" "${TMP_DIR}/bloated.ipa" --json > "${TMP_DIR}/run2.json"
node "$CLI" inspect "${TMP_DIR}/clean.ipa" --json > "${TMP_DIR}/clean.json"

# 4. Diff JSON + Markdown + comment-id + HTML treemap + determinism
echo "[3/10] Checking diff --json, --markdown --comment-id, --html, init-ci, and determinism..."
node "$CLI" diff "${TMP_DIR}/clean.json" "${TMP_DIR}/bloated.ipa" --json --html "${TMP_DIR}/diff.html" > "${TMP_DIR}/diff1.json"
node "$CLI" diff "${TMP_DIR}/clean.json" "${TMP_DIR}/bloated.ipa" --json > "${TMP_DIR}/diff2.json"
node "$CLI" inspect "${TMP_DIR}/bloated.ipa" --html "${TMP_DIR}/inspect.html" --quiet > /dev/null
MD_OUT="$(node "$CLI" diff "${TMP_DIR}/clean.json" "${TMP_DIR}/bloated.ipa" --markdown --comment-id ios)"
echo "$MD_OUT" | grep -q "<!-- appsize-pr-comment:ios -->"
echo "$MD_OUT" | grep -q "Renamed / Moved Files"

INIT_DIR="${TMP_DIR}/init-ci-check"
mkdir -p "$INIT_DIR"
(cd "$INIT_DIR" && node "$CLI" init-ci --platform both --baseline artifact > /dev/null)
grep -q "comment-id: ios" "${INIT_DIR}/.github/workflows/appsize.yml"
grep -q "comment-id: android" "${INIT_DIR}/.github/workflows/appsize.yml"
grep -q "save-baseline-artifact: true" "${INIT_DIR}/.github/workflows/appsize.yml"

# 5. Subcommands: why & rules (including config mutations)
echo "[4/10] Checking why and rules subcommands..."
node "$CLI" why 1 "${TMP_DIR}/bloated.ipa" --json > "${TMP_DIR}/why1.json"
node "$CLI" why unstripped-macho "${TMP_DIR}/bloated.ipa" --json > "${TMP_DIR}/why2.json"
node "$CLI" rules list --json > "${TMP_DIR}/rules-list.json"
node "$CLI" rules explain unstripped-macho --json > "${TMP_DIR}/rules-explain.json"

CFG_DIR="${TMP_DIR}/cfg-test"
mkdir -p "$CFG_DIR"
(
  cd "$CFG_DIR"
  node "$CLI" rules disable swift-reflection-metadata --json > /dev/null
  node "$CLI" rules enable swift-reflection-metadata --severity warn --json > /dev/null
  node "$CLI" rules set assets/oversized-loose-images error --json > /dev/null
  node "$CLI" rules category Duplication error --json > /dev/null
  node "$CLI" rules ignore-tag audio --json > /dev/null
  node "$CLI" rules unignore-tag audio --json > /dev/null
)

# 6. --score, --json-out, --json-compact
echo "[5/10] Checking --score, --json-out, and --json-compact..."
SCORE="$(node "$CLI" inspect "${TMP_DIR}/clean.ipa" --score)"
test "$SCORE" = "100"

set +e
node "$CLI" inspect "${TMP_DIR}/bloated.ipa" --category Binary --score > /dev/null 2>&1
OMITTED_CODE=$?
set -e
test "$OMITTED_CODE" -eq 2

node "$CLI" inspect "${TMP_DIR}/clean.ipa" --json-out "${TMP_DIR}/compact.json" --json-compact --quiet > /dev/null
LINE_COUNT="$(wc -l < "${TMP_DIR}/compact.json" | tr -d ' ')"
test "$LINE_COUNT" -eq 1

# 7. Exit codes: 0, 1, 2, custom --warning-exit-code
echo "[6/10] Checking exit codes (0, 1, 2, custom --warning-exit-code)..."
node "$CLI" inspect "${TMP_DIR}/clean.ipa" --max-size 100MB --quiet > /dev/null

set +e
node "$CLI" inspect "${TMP_DIR}/bloated.ipa" --max-size 1KB --quiet > /dev/null
CODE_MAX=$?
node "$CLI" inspect "${TMP_DIR}/bloated.ipa" --min-score 99 --quiet > /dev/null
CODE_SCORE=$?
node "$CLI" inspect "${TMP_DIR}/bloated.ipa" --fail-on error --quiet > /dev/null
CODE_FAIL=$?
node "$CLI" inspect "${TMP_DIR}/missing.ipa" --json > "${TMP_DIR}/err-inspect.json"
CODE_ERR=$?
node "$CLI" diff "${TMP_DIR}/missing.ipa" "${TMP_DIR}/clean.ipa" --json > "${TMP_DIR}/err-diff.json"
CODE_DIFF_ERR=$?
set -e
test "$CODE_MAX" -eq 1
test "$CODE_SCORE" -eq 1
test "$CODE_FAIL" -eq 1
test "$CODE_ERR" -eq 2
test "$CODE_DIFF_ERR" -eq 2

WARN_DIR="${TMP_DIR}/warn-only"
mkdir -p "$WARN_DIR"
cat > "${WARN_DIR}/appsize.config.json" <<'EOF'
{
  "pillars": {
    "Binary": "warn",
    "Assets": "warn",
    "Packaging": "warn",
    "Duplication": "warn"
  }
}
EOF
set +e
(cd "$WARN_DIR" && node "$CLI" inspect "${TMP_DIR}/bloated.ipa" --warning-exit-code 42 --quiet > /dev/null)
CODE_WARN=$?
set -e
test "$CODE_WARN" -eq 42

# 8. Coding-agent env auto-detection
echo "[7/10] Checking coding-agent env auto-detection..."
AGENT_OUT="$(CURSOR_AGENT=1 node "$CLI" inspect "${TMP_DIR}/bloated.ipa" --no-color)"
echo "$AGENT_OUT" | grep -q "Agent guidance:"

# 9. Determinism, zero underscore keys, byte-ledger invariant, and Draft 2020-12 Schema validation
echo "[8/10] Validating JSON determinism, zero underscore keys, ledger invariant & Draft 2020-12 schemas..."
node - "$ROOT_DIR" "$TMP_DIR" "${CFG_DIR}/appsize.config.json" <<'NODE_EOF'
const fs = require('node:fs');
const path = require('node:path');

const [rootDir, tmpDir, cfgFile] = process.argv.slice(2);

function assert(cond, msg) {
  if (!cond) throw new Error(`Assertion failed: ${msg}`);
}

function findUnderscoreKeys(obj, prefix = '', found = []) {
  if (Array.isArray(obj)) {
    obj.forEach((v, i) => findUnderscoreKeys(v, `${prefix}[${i}]`, found));
    return found;
  }
  if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      const full = prefix ? `${prefix}.${k}` : k;
      if (k.includes('_')) found.push(full);
      findUnderscoreKeys(v, full, found);
    }
  }
  return found;
}

// Pure-Node Draft 2020-12 JSON Schema subset validator covering all keywords used in schemas/*.json
function resolveRef(rootSchema, ref) {
  assert(ref.startsWith('#/'), `Unsupported $ref: ${ref}`);
  let cur = rootSchema;
  for (const part of ref.slice(2).split('/')) {
    cur = cur[part];
    assert(cur !== undefined, `Unresolved $ref: ${ref}`);
  }
  return cur;
}

function checkType(val, type) {
  if (type === 'null') return val === null;
  if (type === 'boolean') return typeof val === 'boolean';
  if (type === 'string') return typeof val === 'string';
  if (type === 'number') return typeof val === 'number' && Number.isFinite(val);
  if (type === 'integer') return typeof val === 'number' && Number.isInteger(val);
  if (type === 'array') return Array.isArray(val);
  if (type === 'object') return val !== null && typeof val === 'object' && !Array.isArray(val);
  return false;
}

function validateSchema(rootSchema, schema, value, loc = '$') {
  const errors = [];
  if (schema.$ref) {
    return validateSchema(rootSchema, resolveRef(rootSchema, schema.$ref), value, loc);
  }
  if (schema.type !== undefined) {
    const types = Array.isArray(schema.type) ? schema.type : [schema.type];
    if (!types.some((t) => checkType(value, t))) {
      errors.push(`${loc}: expected type ${types.join('|')}, got ${value === null ? 'null' : Array.isArray(value) ? 'array' : typeof value}`);
      return errors;
    }
  }
  if (schema.const !== undefined && value !== schema.const) {
    errors.push(`${loc}: expected const ${JSON.stringify(schema.const)}, got ${JSON.stringify(value)}`);
  }
  if (schema.enum !== undefined && !schema.enum.includes(value)) {
    errors.push(`${loc}: value ${JSON.stringify(value)} not in enum`);
  }
  if (typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) errors.push(`${loc}: ${value} < minimum ${schema.minimum}`);
    if (schema.maximum !== undefined && value > schema.maximum) errors.push(`${loc}: ${value} > maximum ${schema.maximum}`);
  }
  if (typeof value === 'string') {
    if (schema.minLength !== undefined && value.length < schema.minLength) errors.push(`${loc}: string shorter than ${schema.minLength}`);
    if (schema.pattern !== undefined && !new RegExp(schema.pattern).test(value)) errors.push(`${loc}: string "${value}" does not match ${schema.pattern}`);
  }
  if (Array.isArray(value)) {
    if (schema.minItems !== undefined && value.length < schema.minItems) errors.push(`${loc}: array shorter than ${schema.minItems}`);
    if (schema.items) {
      value.forEach((item, idx) => errors.push(...validateSchema(rootSchema, schema.items, item, `${loc}[${idx}]`)));
    }
  }
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    if (schema.required) {
      for (const req of schema.required) {
        if (!(req in value)) errors.push(`${loc}: missing required property "${req}"`);
      }
    }
    const props = schema.properties || {};
    for (const [k, v] of Object.entries(value)) {
      if (k in props) {
        errors.push(...validateSchema(rootSchema, props[k], v, `${loc}.${k}`));
      } else if (schema.additionalProperties === false) {
        errors.push(`${loc}: unexpected property "${k}"`);
      } else if (schema.additionalProperties && typeof schema.additionalProperties === 'object') {
        errors.push(...validateSchema(rootSchema, schema.additionalProperties, v, `${loc}.${k}`));
      }
    }
  }
  if (schema.oneOf) {
    const matches = schema.oneOf.filter((sub) => validateSchema(rootSchema, sub, value, loc).length === 0).length;
    if (matches !== 1) errors.push(`${loc}: expected exactly 1 oneOf match, got ${matches}`);
  }
  if (schema.if) {
    const condOk = validateSchema(rootSchema, schema.if, value, loc).length === 0;
    if (condOk && schema.then) errors.push(...validateSchema(rootSchema, schema.then, value, loc));
    if (!condOk && schema.else) errors.push(...validateSchema(rootSchema, schema.else, value, loc));
  }
  return errors;
}

const reportSchema = JSON.parse(fs.readFileSync(path.join(rootDir, 'schemas/report.schema.json'), 'utf8'));
const diffSchema = JSON.parse(fs.readFileSync(path.join(rootDir, 'schemas/diff.schema.json'), 'utf8'));
const configSchema = JSON.parse(fs.readFileSync(path.join(rootDir, 'schemas/appsize.config.schema.json'), 'utf8'));

for (const [name, s] of [['report', reportSchema], ['diff', diffSchema], ['config', configSchema]]) {
  assert(s.$schema === 'https://json-schema.org/draft/2020-12/schema', `${name} schema must declare Draft 2020-12`);
}

// Determinism check for inspect
const run1 = JSON.parse(fs.readFileSync(path.join(tmpDir, 'run1.json'), 'utf8'));
const run2 = JSON.parse(fs.readFileSync(path.join(tmpDir, 'run2.json'), 'utf8'));
run1.elapsedMilliseconds = 0;
run2.elapsedMilliseconds = 0;
assert(JSON.stringify(run1) === JSON.stringify(run2), 'inspect --json must be byte-for-byte deterministic');

// Determinism check for diff + SHA-256 rename pairing
const diff1 = JSON.parse(fs.readFileSync(path.join(tmpDir, 'diff1.json'), 'utf8'));
const diff2 = JSON.parse(fs.readFileSync(path.join(tmpDir, 'diff2.json'), 'utf8'));
diff1.elapsedMilliseconds = 0;
diff2.elapsedMilliseconds = 0;
diff1.headAnalysis.elapsedMilliseconds = 0;
diff2.headAnalysis.elapsedMilliseconds = 0;
assert(JSON.stringify(diff1) === JSON.stringify(diff2), 'diff --json must be byte-for-byte deterministic');
assert(diff1.renamedFiles.length === 1 && diff1.renamedFiles[0].fromPath === 'assets/chunk-old.bin' && diff1.renamedFiles[0].toPath === 'assets/chunk-new.bin', 'diff must pair renamed files via SHA-256');

// Verify all 32 rules across 5 pillars are registered
const rulesList = JSON.parse(fs.readFileSync(path.join(tmpDir, 'rules-list.json'), 'utf8'));
assert(rulesList.rules.length === 32, `expected 32 registered rules, got ${rulesList.rules.length}`);

// Verify zero external URLs and virtual sub-nodes in inspect & diff HTML treemaps
for (const htmlName of ['inspect.html', 'diff.html']) {
  const html = fs.readFileSync(path.join(tmpDir, htmlName), 'utf8');
  assert(!/https?:\/\//i.test(html), `${htmlName} must not contain external URLs`);
  assert(html.includes('SmokeApp/__TEXT / Swift Metadata'), `${htmlName} must include Mach-O virtual sub-nodes`);
}

// Byte-ledger non-double-counting invariant
const netSum = run1.audit.findings.reduce((s, f) => s + f.netReclaimableDownloadBytes, 0);
assert(netSum === run1.audit.summary.reclaimableDownloadBytes, 'sum(netReclaimableDownloadBytes) must equal summary.reclaimableDownloadBytes');
assert(run1.audit.summary.reclaimableDownloadBytes <= run1.sizes.downloadSize, 'reclaimableDownloadBytes must be <= downloadSize');

// Zero underscore keys across all JSON outputs
const jsonFiles = ['run1.json', 'clean.json', 'diff1.json', 'why1.json', 'why2.json', 'rules-list.json', 'rules-explain.json', 'err-inspect.json', 'err-diff.json'];
for (const file of jsonFiles) {
  const data = JSON.parse(fs.readFileSync(path.join(tmpDir, file), 'utf8'));
  assert(data.schemaVersion === 1 && Number.isInteger(data.schemaVersion), `${file}: schemaVersion must be integer 1`);
  const badKeys = findUnderscoreKeys(data);
  assert(badKeys.length === 0, `${file}: found underscore keys: ${badKeys.join(', ')}`);
}

// Validate against Draft 2020-12 JSON schemas
const checks = [
  ['run1.json -> report.schema.json', reportSchema, run1],
  ['clean.json -> report.schema.json', reportSchema, JSON.parse(fs.readFileSync(path.join(tmpDir, 'clean.json'), 'utf8'))],
  ['err-inspect.json -> report.schema.json', reportSchema, JSON.parse(fs.readFileSync(path.join(tmpDir, 'err-inspect.json'), 'utf8'))],
  ['diff1.json -> diff.schema.json', diffSchema, diff1],
  ['err-diff.json -> diff.schema.json', diffSchema, JSON.parse(fs.readFileSync(path.join(tmpDir, 'err-diff.json'), 'utf8'))],
  ['appsize.config.json -> appsize.config.schema.json', configSchema, JSON.parse(fs.readFileSync(cfgFile, 'utf8'))],
];

for (const [label, schema, data] of checks) {
  const errs = validateSchema(schema, schema, data);
  assert(errs.length === 0, `${label} failed schema validation:\n  ${errs.slice(0, 10).join('\n  ')}`);
}
NODE_EOF

# 10. Verify install-skill --dry-run and auto-generated docs/rules.md freshness
echo "[9/10] Checking install-skill --dry-run and docs/rules.md freshness..."
SKILL_DIR="${TMP_DIR}/skill-check"
mkdir -p "$SKILL_DIR"
(cd "$SKILL_DIR" && node "$CLI" install-skill --target all --project --dry-run --json > "${TMP_DIR}/install-skill.json")
node - "${TMP_DIR}/install-skill.json" <<'NODE_EOF'
const fs = require('node:fs');
const data = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
if (data.schemaVersion !== 1 || !data.ok || data.command !== 'install-skill' || data.results.length !== 4) {
  throw new Error('install-skill --dry-run --json output invalid');
}
NODE_EOF
node "${ROOT_DIR}/scripts/generate-rule-docs.mjs" --check

echo "[10/10] All smoke checks passed!"
