import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { analyzeBundle } from '../src/analyzer/inspect.js';
import {
  createSyntheticAndroid,
  createSyntheticIpa,
  createSyntheticXcarchive,
} from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-bundles-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

describe('iOS bundle analysis (.ipa and .xcarchive)', () => {
  it('analyzes a bloated .ipa and triggers all expected iOS audit rules', () => {
    const ipaPath = createSyntheticIpa(path.join(tmpDir, 'bloated.ipa'), { bloated: true });
    const result = analyzeBundle(ipaPath);

    expect(result.platform).toBe('ios');
    expect(result.format).toBe('ipa');
    expect(result.ios?.appName).toBe('DemoApp');
    expect(result.ios?.bundleId).toBe('com.example.demoapp');
    expect(result.ios?.version).toBe('2.4.0');
    expect(result.ios?.minOsVersion).toBe('16.0');
    expect(result.ios?.assetsCars).toHaveLength(1);
    expect(result.ios?.assetsCars[0]?.bomValid).toBe(true);
    expect(result.ios?.extensions).toHaveLength(1);

    // Raw thinned arm64 size should be smaller than total raw entries because of x86_64 slice;
    // FairPlay estimate models __TEXT encryption overhead on top of rawDownloadSize.
    expect(result.sizes.rawDownloadSize).toBeDefined();
    expect(result.sizes.rawDownloadSize!).toBeLessThan(result.sizes.totalCompressedSize);
    expect(result.sizes.fairplayOverheadBytes).toBeGreaterThan(0);
    expect(result.sizes.downloadSize).toBe(
      result.sizes.rawDownloadSize! + result.sizes.fairplayOverheadBytes!
    );
    expect(result.sizes.installSize).toBeLessThan(result.sizes.totalUncompressedSize);

    const noFairplay = analyzeBundle(ipaPath, { fairplayEstimate: false });
    expect(noFairplay.sizes.fairplayOverheadBytes).toBe(0);
    expect(noFairplay.sizes.downloadSize).toBe(noFairplay.sizes.rawDownloadSize);
    expect(noFairplay.sizes.downloadSize).toBeLessThan(noFairplay.sizes.totalCompressedSize);

    const ruleIds = new Set(result.audit.findings.map((f) => f.ruleId));
    expect(ruleIds.has('binary/unused-macho-slices')).toBe(true);
    expect(ruleIds.has('binary/unstripped-macho')).toBe(true);
    expect(ruleIds.has('binary/embedded-bitcode')).toBe(true);
    expect(ruleIds.has('packaging/debug-artifacts')).toBe(true);
    expect(ruleIds.has('duplication/duplicate-frameworks-in-extensions')).toBe(true);
    expect(ruleIds.has('duplication/duplicate-files')).toBe(true);
    expect(ruleIds.has('assets/oversized-loose-images')).toBe(true);
    expect(ruleIds.has('assets/uncompressed-media')).toBe(true);
    expect(ruleIds.has('assets/unused-1x-assets')).toBe(true);
    expect(ruleIds.has('binary/swift-reflection-metadata')).toBe(true);

    expect(result.audit.score).not.toBeNull();
    expect(result.audit.score!).toBeLessThan(70);
    expect(result.audit.band).toBe('Poor');
    expect(noFairplay.audit.score!).toBeLessThan(65);
    expect(result.audit.totalReclaimableBytes).toBeGreaterThan(0);
    // Non-double-counting invariant
    const netSum = result.audit.findings.reduce((s, f) => s + f.netReclaimableDownloadBytes, 0);
    expect(netSum).toBe(result.audit.summary.reclaimableDownloadBytes);
    expect(result.audit.summary.reclaimableDownloadBytes).toBeLessThanOrEqual(result.sizes.downloadSize);
  });

  it('scores a clean arm64 .ipa much higher than a bloated .ipa', () => {
    const bloated = analyzeBundle(createSyntheticIpa(path.join(tmpDir, 'b2.ipa'), { bloated: true }));
    const clean = analyzeBundle(createSyntheticIpa(path.join(tmpDir, 'clean.ipa'), { bloated: false }));

    expect(clean.audit.score!).toBeGreaterThan(bloated.audit.score!);
    expect(clean.audit.score!).toBeGreaterThanOrEqual(85);
  });

  it('analyzes .xcarchive directories without flagging sibling dSYMs as bundled debug artifacts', () => {
    const xcarchive = createSyntheticXcarchive(path.join(tmpDir, 'Demo.xcarchive'));
    const result = analyzeBundle(xcarchive);

    expect(result.platform).toBe('ios');
    expect(result.format).toBe('xcarchive');
    expect(result.ios?.appName).toBe('ArchiveApp');
    expect(result.audit.findings.some((f) => f.ruleId === 'packaging/debug-artifacts')).toBe(false);
  });
});

describe('Android bundle analysis (.apk and .aab)', () => {
  it('analyzes a universal .apk with multidex, multi-ABI bloat, and unstripped ELF .so', () => {
    const apkPath = createSyntheticAndroid(path.join(tmpDir, 'universal.apk'), 'apk', {
      unstripped: true,
      multiAbi: true,
    });
    const result = analyzeBundle(apkPath);

    expect(result.platform).toBe('android');
    expect(result.format).toBe('apk');
    expect(result.android?.multidexCount).toBe(2);
    expect(result.android?.totalDexMethods).toBe(57_000);
    expect(result.android?.abis.map((a) => a.abi).sort()).toEqual([
      'arm64-v8a',
      'armeabi-v7a',
      'x86_64',
    ]);

    const rules = new Set(result.audit.findings.map((f) => f.ruleId));
    expect(rules.has('packaging/multi-abi-universal-apk')).toBe(true);
    expect(rules.has('binary/unstripped-elf')).toBe(true);
    expect(rules.has('assets/oversized-loose-images')).toBe(true);
  });

  it('analyzes an .aab and estimates primary-ABI split download size without universal-APK warning', () => {
    const aabPath = createSyntheticAndroid(path.join(tmpDir, 'release.aab'), 'aab', {
      unstripped: false,
      multiAbi: true,
    });
    const result = analyzeBundle(aabPath);

    expect(result.platform).toBe('android');
    expect(result.format).toBe('aab');
    expect(result.android?.primaryAbi).toBe('arm64-v8a');
    expect(result.sizes.downloadSize).toBeLessThan(result.sizes.totalCompressedSize);
    expect(result.audit.findings.some((f) => f.ruleId === 'packaging/multi-abi-universal-apk')).toBe(false);
    expect(result.audit.findings.some((f) => f.ruleId === 'binary/unstripped-elf')).toBe(false);
  });
});
