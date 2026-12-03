import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import { diffAnalyses } from '../src/analyzer/diff.js';
import { analyzeBundle } from '../src/analyzer/inspect.js';
import { estimateDirectoryDeflateSize, openBundleReader } from '../src/archive/reader.js';
import {
  isSupportedCompressionMethod,
  UnsupportedCompressionMethodError,
  ZipReader,
} from '../src/archive/zip.js';
import { runCli } from '../src/cli.js';
import { computeHealthScore } from '../src/engine/scorer.js';
import { renderDiffHtml, renderInspectHtml } from '../src/reporters/html.js';
import { getStickyCommentMarker, renderDiffMarkdown } from '../src/reporters/markdown.js';
import { renderDiffTerminal, renderInspectTerminal } from '../src/reporters/terminal.js';
import type { Finding } from '../src/types.js';
import {
  buildAssetsCar,
  buildBinaryPlist,
  buildElf64,
  buildThinMachO64,
  buildZip,
} from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-m4-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function prngBuf(size: number, seed: number): Buffer {
  const buf = Buffer.allocUnsafe(size);
  let x = seed >>> 0;
  for (let i = 0; i < size; i++) {
    x = (Math.imul(1664525, x) + 1013904223) >>> 0;
    buf[i] = (x >>> 24) & 0xff;
  }
  return buf;
}

function captureCli(args: string[], cwd = tmpDir): { code: number; stdout: string; stderr: string } {
  let stdout = '';
  let stderr = '';
  const code = runCli(args, {
    cwd,
    env: {},
    stdout: (t) => {
      stdout += t;
    },
    stderr: (t) => {
      stderr += t;
    },
  });
  return { code, stdout, stderr };
}

/** Build a ZIP with UTF-8 flag bit 11, optional ZIP64 extra field (0x0001), and custom compressionMethod. */
function buildCustomZip(entries: Array<{
  path: string;
  data: Buffer;
  method?: number;
  utf8Flag?: boolean;
  useZip64Extra?: boolean;
}>): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const nameBuf = Buffer.from(e.path, 'utf8');
    const method = e.method ?? 8;
    const flags = e.utf8Flag ? 0x0800 : 0;
    const payload = method === 8 ? zlib.deflateRawSync(e.data) : e.data;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(45, 4);
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(e.data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    locals.push(lfh, nameBuf, payload);

    let extra = Buffer.alloc(0);
    let cdComp = payload.length;
    let cdUncomp = e.data.length;
    let cdOff = offset;
    if (e.useZip64Extra) {
      extra = Buffer.alloc(4 + 24);
      extra.writeUInt16LE(0x0001, 0);
      extra.writeUInt16LE(24, 2);
      extra.writeBigUInt64LE(BigInt(e.data.length), 4);
      extra.writeBigUInt64LE(BigInt(payload.length), 12);
      extra.writeBigUInt64LE(BigInt(offset), 20);
      cdUncomp = 0xffffffff;
      cdComp = 0xffffffff;
      cdOff = 0xffffffff;
    }

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(45, 4);
    cdh.writeUInt16LE(45, 6);
    cdh.writeUInt16LE(flags, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(cdComp, 20);
    cdh.writeUInt32LE(cdUncomp, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(extra.length, 30);
    cdh.writeUInt32LE(cdOff, 42);
    centrals.push(cdh, nameBuf, extra);
    offset += lfh.length + nameBuf.length + payload.length;
  }

  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cd.length, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...locals, cd, eocd]);
}

describe('Archive Hardening (ZIP64, UTF-8 bit 11, streaming prefix & hash, multi-window deflate)', () => {
  it('reads ZIP64 extra fields, UTF-8 flag bit 11, streaming readEntryPrefix, and streaming SHA-256', () => {
    // 5 MB compressible payload to trigger chunked prefix inflate & chunked SHA-256
    const bigData = Buffer.alloc(5 * 1024 * 1024);
    for (let i = 0; i < bigData.length; i++) {
      bigData[i] = (i * 31 + (i >> 9)) & 0xff;
    }
    const expectedHash = crypto.createHash('sha256').update(bigData).digest('hex');

    const zipPath = path.join(tmpDir, 'hardened.zip');
    fs.writeFileSync(
      zipPath,
      buildCustomZip([
        { path: 'assets/café-日本語.bin', data: bigData, method: 8, utf8Flag: true, useZip64Extra: true },
        { path: 'assets/lzma.bin', data: Buffer.from('lzma-bytes'), method: 14, utf8Flag: true },
      ])
    );

    const zr = new ZipReader(zipPath);
    try {
      const entry = zr.getEntry('assets/café-日本語.bin');
      expect(entry).toBeDefined();
      expect(entry!.isUtf8).toBe(true);
      expect(entry!.uncompressedSize).toBe(bigData.length);
      expect(entry!.compressionMethod).toBe(8);
      expect(isSupportedCompressionMethod(entry!.compressionMethod)).toBe(true);

      const prefix = zr.readEntryPrefix(entry!, 128);
      expect(prefix.length).toBe(128);
      expect(prefix.equals(bigData.subarray(0, 128))).toBe(true);

      const hash = zr.hashEntry(entry!);
      expect(hash).toBe(expectedHash);

      const unsupported = zr.getUnsupportedCompressionEntries();
      expect(unsupported.map((e) => e.path)).toEqual(['assets/lzma.bin']);
      expect(isSupportedCompressionMethod(14)).toBe(false);
      expect(() => zr.readEntry('assets/lzma.bin')).toThrow(UnsupportedCompressionMethodError);
      expect(() => zr.readEntryPrefix('assets/lzma.bin', 16)).toThrow(UnsupportedCompressionMethodError);
    } finally {
      zr.close();
    }
  });

  it('uses multi-window sampled deflate and streaming SHA-256 on > 4 MB directory entries', () => {
    const dirBundle = path.join(tmpDir, 'BigApp.app');
    fs.mkdirSync(dirBundle, { recursive: true });
    const largeFile = path.join(dirBundle, 'weights.bin');
    // 5 MB structured data: first third zeros, middle random, end zeros
    const buf = Buffer.concat([
      Buffer.alloc(1_800_000, 0x00),
      prngBuf(1_800_000, 123),
      Buffer.alloc(1_600_000, 0x00),
    ]);
    fs.writeFileSync(largeFile, buf);

    const est = estimateDirectoryDeflateSize(largeFile, buf.length);
    // Multi-window sees both compressible (start/end) and incompressible (middle) windows
    expect(est).toBeGreaterThan(500_000);
    expect(est).toBeLessThan(buf.length * 0.7);

    const reader = openBundleReader(dirBundle);
    try {
      const digest = reader.hashEntry('weights.bin');
      const expected = crypto.createHash('sha256').update(buf).digest('hex');
      expect(digest).toBe(expected);
    } finally {
      reader.close();
    }
  });

  it('records skippedChecks gracefully when unsupported ZIP compression method blocks deep inspection', () => {
    const apkPath = path.join(tmpDir, 'unsupported-method.apk');
    fs.writeFileSync(
      apkPath,
      buildCustomZip([
        { path: 'classes.dex', data: Buffer.from('not-deflate'), method: 14 },
        { path: 'assets/ok.txt', data: Buffer.from('hello'), method: 8 },
      ])
    );
    const analysis = analyzeBundle(apkPath);
    expect(analysis.complete).toBe(false);
    expect(analysis.skippedChecks.some((sc) => sc.path === 'classes.dex' && sc.reason.includes('method 14'))).toBe(true);
  });
});

describe('Calibrated 0–100 Scorer Formula', () => {
  const makeFinding = (overrides: Partial<Finding>): Finding => ({
    id: 'test/rule',
    ruleId: 'test/rule',
    fingerprint: '0123456789ab',
    pillar: 'Binary',
    severity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    title: 'Test',
    description: 'Test',
    grossReclaimableDownloadBytes: 0,
    grossReclaimableInstallBytes: 0,
    netReclaimableDownloadBytes: 0,
    netReclaimableInstallBytes: 0,
    headlinePoints: 0,
    evidence: {},
    fix: { kind: 'packaging', summary: 'fix', steps: [] },
    docs: 'https://example.com',
    tags: [],
    files: [],
    ...overrides,
  });

  it('matches exponential byte-waste curve and structural penalty caps', () => {
    const dl = 10_000_000;
    // 10% waste in Binary (weight 0.25) -> bytePenalty = 100*(1 - exp(-0.4)) ≈ 33.0
    const res10 = computeHealthScore({
      allFindings: [makeFinding({ pillar: 'Binary', netReclaimableDownloadBytes: 1_000_000 })],
      downloadSize: dl,
      scoreOmittedReason: null,
    });
    const binPillar = res10.pillars.find((p) => p.pillar === 'Binary')!;
    expect(binPillar.bytePenalty).toBeCloseTo(33.0, 0);
    expect(res10.band).toBe('Good');

    // Structural error adds 18 pts, structural warn adds 8 pts, capped at 35 pts
    const resStruct = computeHealthScore({
      allFindings: [
        makeFinding({ id: 's1', pillar: 'Binary', structural: true, severity: 'error' }),
        makeFinding({ id: 's2', pillar: 'Binary', structural: true, severity: 'error' }),
        makeFinding({ id: 's3', pillar: 'Binary', structural: true, severity: 'warn' }),
      ],
      downloadSize: dl,
      scoreOmittedReason: null,
    });
    const structPillar = resStruct.pillars.find((p) => p.pillar === 'Binary')!;
    expect(structPillar.structuralPenalty).toBe(35);
    expect(structPillar.score).toBe(65);
  });

  it('omits headline score when scoreOmittedReason is provided', () => {
    const omitted = computeHealthScore({
      allFindings: [],
      downloadSize: 2_000_000,
      scoreOmittedReason: 'Filtered by --category Binary',
    });
    expect(omitted.score).toBeNull();
    expect(omitted.band).toBeNull();
    expect(omitted.projected).toBeNull();
    expect(omitted.scoreOmittedReason).toContain('Binary');
  });
});

describe('Rich Diff Engine (SHA-256 renames, structural diffs, category budgets) & Markdown', () => {
  it('pairs renamed/moved files by SHA-256, computes Assets.car & framework diffs, and honors --no-renames', () => {
    const movedBlob = prngBuf(48_000, 505);
    const infoPlist = buildBinaryPlist({
      CFBundleDisplayName: 'DiffApp',
      CFBundleIdentifier: 'com.example.diffapp',
      CFBundleShortVersionString: '1.0.0',
      CFBundleExecutable: 'DiffApp',
      MinimumOSVersion: '16.0',
    });
    const bin = buildThinMachO64({ cpuType: 'arm64', bodySize: 80_000, unstripped: false });
    const fwSmall = buildThinMachO64({ cpuType: 'arm64', bodySize: 30_000, unstripped: false });
    const fwLarge = buildThinMachO64({ cpuType: 'arm64', bodySize: 65_000, unstripped: false });

    const baseIpa = path.join(tmpDir, 'diff-base.ipa');
    fs.writeFileSync(
      baseIpa,
      buildZip([
        { path: 'Payload/DiffApp.app/Info.plist', data: infoPlist },
        { path: 'Payload/DiffApp.app/DiffApp', data: bin },
        { path: 'Payload/DiffApp.app/Assets.car', data: buildAssetsCar(['IconA', 'IconB']) },
        { path: 'Payload/DiffApp.app/Frameworks/CoreKit.framework/CoreKit', data: fwSmall },
        { path: 'Payload/DiffApp.app/assets/chunk-aaa111.bin', data: movedBlob, compress: false },
      ])
    );

    const headIpa = path.join(tmpDir, 'diff-head.ipa');
    fs.writeFileSync(
      headIpa,
      buildZip([
        { path: 'Payload/DiffApp.app/Info.plist', data: infoPlist },
        { path: 'Payload/DiffApp.app/DiffApp', data: bin },
        { path: 'Payload/DiffApp.app/Assets.car', data: buildAssetsCar(['IconA', 'IconC']) },
        { path: 'Payload/DiffApp.app/Frameworks/CoreKit.framework/CoreKit', data: fwLarge },
        { path: 'Payload/DiffApp.app/assets/chunk-bbb222.bin', data: movedBlob, compress: false },
      ])
    );

    const baseAnalysis = analyzeBundle(baseIpa);
    const headAnalysis = analyzeBundle(headIpa);

    const diff = diffAnalyses(baseAnalysis, headAnalysis, {
      categoryBudgets: { frameworks: { maxIncrease: '5KB' } },
    });

    // SHA-256 rename pairing moved chunk-aaa111.bin -> chunk-bbb222.bin out of removed/added
    expect(diff.renamedFiles).toHaveLength(1);
    expect(diff.renamedFiles[0]!.fromPath).toBe('assets/chunk-aaa111.bin');
    expect(diff.renamedFiles[0]!.toPath).toBe('assets/chunk-bbb222.bin');
    expect(diff.addedFiles.some((f) => f.path === 'assets/chunk-bbb222.bin')).toBe(false);
    expect(diff.removedFiles.some((f) => f.path === 'assets/chunk-aaa111.bin')).toBe(false);

    // Structural diffs populated
    expect(diff.assetsCarDiff.some((r) => r.name === 'IconC' && r.status === 'added')).toBe(true);
    expect(diff.assetsCarDiff.some((r) => r.name === 'IconB' && r.status === 'removed')).toBe(true);
    expect(diff.frameworkDiff.some((f) => f.name === 'CoreKit.framework' && f.status === 'grown')).toBe(true);

    // Category budget violated
    expect(diff.budget.passed).toBe(false);
    expect(diff.budget.violations.some((v) => v.rule === 'category-max-increase' && v.scope === 'frameworks')).toBe(true);

    // Markdown & terminal render renamed files and structural diffs
    const md = renderDiffMarkdown(diff, { top: 10, commentId: 'ios-prod', artifactName: 'treemap-ios' });
    expect(md).toContain(getStickyCommentMarker('ios-prod'));
    expect(md).toContain('Reclaimable Savings');
    expect(md).toContain('Renamed / Moved Files');
    expect(md).toContain('Top Changed Assets.car Renditions');
    expect(md).toContain('Framework Changes');
    expect(md).toContain('treemap-ios');

    const term = renderDiffTerminal(diff, { color: false });
    expect(term).toContain('Renamed / Moved Files');
    expect(term).toContain('Assets.car Rendition Deltas');

    // --no-renames disables pairing
    const diffNoRenames = diffAnalyses(baseAnalysis, headAnalysis, undefined, { detectRenames: false });
    expect(diffNoRenames.renamedFiles).toHaveLength(0);
    expect(diffNoRenames.addedFiles.some((f) => f.path === 'assets/chunk-bbb222.bin')).toBe(true);
    expect(diffNoRenames.removedFiles.some((f) => f.path === 'assets/chunk-aaa111.bin')).toBe(true);
  });

  it('computes Android abiDiff cleanly', () => {
    const elf1 = buildElf64({ machine: 0xb7, unstripped: false });
    const elf2 = buildElf64({ machine: 0x3e, unstripped: false });
    const baseApk = path.join(tmpDir, 'abi-base.apk');
    const headApk = path.join(tmpDir, 'abi-head.apk');
    fs.writeFileSync(baseApk, buildZip([{ path: 'lib/arm64-v8a/liba.so', data: elf1 }]));
    fs.writeFileSync(
      headApk,
      buildZip([
        { path: 'lib/arm64-v8a/liba.so', data: elf1 },
        { path: 'lib/x86_64/liba.so', data: elf2 },
      ])
    );

    const diff = diffAnalyses(analyzeBundle(baseApk), analyzeBundle(headApk));
    expect(diff.abiDiff.some((a) => a.abi === 'x86_64' && a.status === 'added')).toBe(true);
    const md = renderDiffMarkdown(diff);
    expect(md).toContain('Native ABI Changes');
  });
});

describe('Deep Virtual-Node Zero-CDN HTML Treemap, Terminal Highlights & init-ci', () => {
  it('embeds virtual sub-nodes for Assets.car and Mach-O, click-to-highlight, Changed Only toggle, and zero external URLs', () => {
    const infoPlist = buildBinaryPlist({
      CFBundleDisplayName: 'TreeApp',
      CFBundleIdentifier: 'com.example.treeapp',
      CFBundleShortVersionString: '1.0.0',
      CFBundleExecutable: 'TreeApp',
      MinimumOSVersion: '16.0',
    });
    const bin = buildThinMachO64({ cpuType: 'arm64', bodySize: 120_000, swiftMetadataSize: 60_000 });
    const ipa = path.join(tmpDir, 'treemap.ipa');
    fs.writeFileSync(
      ipa,
      buildZip([
        { path: 'Payload/TreeApp.app/Info.plist', data: infoPlist },
        { path: 'Payload/TreeApp.app/TreeApp', data: bin },
        { path: 'Payload/TreeApp.app/Assets.car', data: buildAssetsCar(['LaunchHero', 'TabIcon']) },
      ])
    );

    const analysis = analyzeBundle(ipa);
    const inspectHtml = renderInspectHtml(analysis);
    expect(inspectHtml).toContain('Assets.car/LaunchHero');
    expect(inspectHtml).toContain('TreeApp/__TEXT / Swift Metadata');
    expect(inspectHtml).toContain('activeFindingId');
    expect(inspectHtml).not.toMatch(/https?:\/\//i);

    const diff = diffAnalyses(analysis, analysis);
    const diffHtml = renderDiffHtml(diff);
    expect(diffHtml).toContain('Changed Only');
    expect(diffHtml).toContain('Full Bundle');
    expect(diffHtml).toContain('Assets.car/LaunchHero');
    expect(diffHtml).not.toMatch(/https?:\/\//i);
  });

  it('renders React Native and Flutter highlight sections in terminal report', () => {
    const rnBundle = path.join(tmpDir, 'rn-term.apk');
    fs.writeFileSync(
      rnBundle,
      buildZip([
        { path: 'assets/index.android.bundle', data: Buffer.from('var a=1;console.log(a);') },
        { path: 'lib/arm64-v8a/libhermes.so', data: buildElf64({ machine: 0xb7, unstripped: false }) },
      ])
    );
    const rnTerm = renderInspectTerminal(analyzeBundle(rnBundle), { color: false });
    expect(rnTerm).toContain('React Native Runtime');
    expect(rnTerm).toContain('JS Engine(s):');

    const flBundle = path.join(tmpDir, 'fl-term.aab');
    fs.writeFileSync(
      flBundle,
      buildZip([
        { path: 'base/lib/arm64-v8a/libapp.so', data: buildElf64({ machine: 0xb7, unstripped: false }) },
        { path: 'base/lib/arm64-v8a/libflutter.so', data: buildElf64({ machine: 0xb7, unstripped: false }) },
        { path: 'base/assets/flutter_assets/NOTICES.Z', data: Buffer.alloc(4096, 1) },
      ])
    );
    const flTerm = renderInspectTerminal(analyzeBundle(flBundle), { color: false });
    expect(flTerm).toContain('Flutter Runtime');
    expect(flTerm).toContain('flutter_assets');
  });

  it('scaffolds init-ci workflows for ios, android, and both with artifact/cache/file baseline strategies', () => {
    const dir = path.join(tmpDir, 'init-ci-tests');
    fs.mkdirSync(dir, { recursive: true });

    const bothCache = captureCli(
      ['init-ci', '--platform', 'both', '--baseline', 'cache', '--output', 'both-cache.yml'],
      dir
    );
    expect(bothCache.code).toBe(0);
    const bothYaml = fs.readFileSync(path.join(dir, 'both-cache.yml'), 'utf8');
    expect(bothYaml).toContain('appsize-ios:');
    expect(bothYaml).toContain('appsize-android:');
    expect(bothYaml).toContain('comment-id: ios');
    expect(bothYaml).toContain('comment-id: android');
    expect(bothYaml).toContain('baseline-strategy: cache');
    expect(bothYaml).toContain('save-baseline-artifact: true');

    const iosFile = captureCli(
      ['init-ci', '--platform', 'ios', '--baseline', 'file', '--output', 'ios-file.yml'],
      dir
    );
    expect(iosFile.code).toBe(0);
    const iosYaml = fs.readFileSync(path.join(dir, 'ios-file.yml'), 'utf8');
    expect(iosYaml).toContain('baseline-strategy: file');
    expect(iosYaml).toContain('base: base-ios-appsize.json');
    expect(iosYaml).not.toContain('save-baseline-artifact: true');

    // Verify action.yml includes all M4 inputs and GITHUB_STEP_SUMMARY integration
    const actionYml = fs.readFileSync(path.resolve('action.yml'), 'utf8');
    for (const token of [
      'baseline-strategy:',
      'save-baseline-artifact:',
      'config:',
      'min-score:',
      'fail-on:',
      'comment-id:',
      'GITHUB_STEP_SUMMARY',
    ]) {
      expect(actionYml).toContain(token);
    }
  });
});
