import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { analyzeBundle } from '../src/analyzer/inspect.js';
import { mergeConfig } from '../src/config/loader.js';
import { parseAssetsCar } from '../src/parsers/assets-car.js';
import {
  buildAssetsCar,
  buildBinaryPlist,
  buildThinMachO64,
  buildZip,
  type ZipInputFile,
} from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-v101-reg-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function writeBundle(name: string, files: ZipInputFile[]): string {
  const out = path.join(tmpDir, name);
  fs.writeFileSync(out, buildZip(files));
  return out;
}

function prngBuf(size: number, seed: number): Buffer {
  const buf = Buffer.allocUnsafe(size);
  let x = seed >>> 0;
  for (let i = 0; i < size; i++) {
    x = (Math.imul(1664525, x) + 1013904223) >>> 0;
    buf[i] = (x >>> 24) & 0xff;
  }
  return buf;
}

function makeBaseIosFiles(extra: ZipInputFile[] = [], bodySize = 64_000): ZipInputFile[] {
  return [
    {
      path: 'Payload/SampleApp.app/Info.plist',
      data: buildBinaryPlist({
        CFBundleDisplayName: 'SampleApp',
        CFBundleIdentifier: 'com.example.sampleapp',
        CFBundleShortVersionString: '1.0.1',
        CFBundleExecutable: 'SampleApp',
        MinimumOSVersion: '16.0',
      }),
    },
    {
      path: 'Payload/SampleApp.app/SampleApp',
      data: buildThinMachO64({ cpuType: 'arm64', bodySize, unstripped: false }),
      compress: false,
    },
    ...extra,
  ];
}

function buildDetailedAssetsCar(
  renditions: Array<{
    name: string;
    scale: number;
    idiom?: number;
    width?: number;
    height?: number;
    pixelFormat?: string;
    encoding?: number;
    payloadSize: number;
  }>
): Buffer {
  const blocks: Buffer[] = [Buffer.alloc(0)];
  const addBlock = (b: Buffer): number => {
    blocks.push(b);
    return blocks.length - 1;
  };

  // KEYFORMAT: Identifier(17), Scale(13), Idiom(15)
  const keyFmt = Buffer.alloc(12 + 3 * 4);
  keyFmt.write('kfmt', 0, 'ascii');
  keyFmt.writeUInt32LE(3, 8);
  keyFmt.writeUInt32LE(17, 12);
  keyFmt.writeUInt32LE(13, 16);
  keyFmt.writeUInt32LE(15, 20);
  const keyFmtIdx = addBlock(keyFmt);

  const facetEntries: Array<{ keyIdx: number; valIdx: number }> = [];
  const renditionEntries: Array<{ keyIdx: number; valIdx: number }> = [];
  const nameToId = new Map<string, number>();
  let nextId = 1;

  for (const r of renditions) {
    let id = nameToId.get(r.name);
    if (id === undefined) {
      id = nextId++;
      nameToId.set(r.name, id);
      const fkKey = Buffer.from(`${r.name}\0`, 'utf8');
      const fkVal = Buffer.alloc(10);
      fkVal.writeUInt16LE(1, 4);
      fkVal.writeUInt16LE(17, 6);
      fkVal.writeUInt16LE(id, 8);
      facetEntries.push({ keyIdx: addBlock(fkKey), valIdx: addBlock(fkVal) });
    }

    const rKey = Buffer.alloc(6);
    rKey.writeUInt16LE(id, 0);
    rKey.writeUInt16LE(r.scale, 2);
    rKey.writeUInt16LE(r.idiom ?? 0, 4);

    const headerSize = 180;
    const csi = Buffer.alloc(headerSize + 12 + r.payloadSize);
    csi.write('CTSI', 0, 'ascii');
    csi.writeUInt32LE(1, 4);
    csi.writeUInt32LE(r.width ?? 256, 12);
    csi.writeUInt32LE(r.height ?? 256, 16);
    csi.writeUInt32LE(r.scale * 100, 20);
    const px = (r.pixelFormat ?? 'ARGB').padEnd(4, ' ').slice(0, 4);
    csi.write(px, 24, 'ascii');
    csi.writeUInt16LE(10, 32);
    Buffer.from(r.name, 'utf8').copy(csi, 36, 0, Math.min(r.name.length, 127));
    csi.writeUInt32LE(0, 164);
    csi.writeUInt32LE(1, 168);
    csi.write('CELM', headerSize, 'ascii');
    csi.writeUInt16LE(0, headerSize + 4);
    csi.writeUInt16LE(r.encoding ?? 4, headerSize + 6);
    csi.writeUInt32LE(r.payloadSize, headerSize + 8);

    renditionEntries.push({ keyIdx: addBlock(rKey), valIdx: addBlock(csi) });
  }

  const makeLeafNode = (entries: Array<{ keyIdx: number; valIdx: number }>): number => {
    const node = Buffer.alloc(12 + entries.length * 8);
    node.writeUInt16BE(1, 0);
    node.writeUInt16BE(entries.length, 2);
    entries.forEach((e, i) => {
      node.writeUInt32BE(e.valIdx, 12 + i * 8);
      node.writeUInt32BE(e.keyIdx, 12 + i * 8 + 4);
    });
    return addBlock(node);
  };
  const makeTreeHeader = (rootIdx: number, pathCount: number): number => {
    const hdr = Buffer.alloc(21);
    hdr.write('tree', 0, 'ascii');
    hdr.writeUInt32BE(1, 4);
    hdr.writeUInt32BE(rootIdx, 8);
    hdr.writeUInt32BE(4096, 12);
    hdr.writeUInt32BE(pathCount, 16);
    return addBlock(hdr);
  };

  const facetTreeIdx = makeTreeHeader(makeLeafNode(facetEntries), facetEntries.length);
  const renditionTreeIdx = makeTreeHeader(makeLeafNode(renditionEntries), renditionEntries.length);

  let cursor = 512;
  const blockTableEntries: Array<{ addr: number; len: number }> = [{ addr: 0, len: 0 }];
  for (let i = 1; i < blocks.length; i++) {
    blockTableEntries.push({ addr: cursor, len: blocks[i]!.length });
    cursor += blocks[i]!.length;
  }

  const indexOffset = cursor;
  const indexTable = Buffer.alloc(4 + blockTableEntries.length * 8);
  indexTable.writeUInt32BE(blockTableEntries.length, 0);
  blockTableEntries.forEach((e, i) => {
    indexTable.writeUInt32BE(e.addr, 4 + i * 8);
    indexTable.writeUInt32BE(e.len, 4 + i * 8 + 4);
  });
  cursor += indexTable.length;

  const varsOffset = cursor;
  const varItems = [
    { name: 'KEYFORMAT', idx: keyFmtIdx },
    { name: 'FACETKEYS', idx: facetTreeIdx },
    { name: 'RENDITIONS', idx: renditionTreeIdx },
  ];
  const varChunks: Buffer[] = [Buffer.alloc(4)];
  varChunks[0]!.writeUInt32BE(varItems.length, 0);
  for (const v of varItems) {
    const nb = Buffer.from(v.name, 'ascii');
    const rec = Buffer.alloc(5 + nb.length);
    rec.writeUInt32BE(v.idx, 0);
    rec.writeUInt8(nb.length, 4);
    nb.copy(rec, 5);
    varChunks.push(rec);
  }
  const varsTable = Buffer.concat(varChunks);

  const header = Buffer.alloc(512);
  header.write('BOMStore', 0, 'ascii');
  header.writeUInt32BE(1, 8);
  header.writeUInt32BE(blocks.length - 1, 12);
  header.writeUInt32BE(indexOffset, 16);
  header.writeUInt32BE(indexTable.length, 20);
  header.writeUInt32BE(varsOffset, 24);
  header.writeUInt32BE(varsTable.length, 28);

  return Buffer.concat([header, ...blocks.slice(1), indexTable, varsTable]);
}

describe('v1.0.1 iOS Edge-Case Regressions', () => {
  describe('Fix 1: duplication/duplicate-assets-car-and-loose container scoping & Safari Web Extensions', () => {
    it('does not falsely collide loose assets across different bundle containers', () => {
      const sdkCar = buildAssetsCar(['close', 'HeroBanner']);
      const bundleCar = buildAssetsCar(['badge']);

      const ipa = writeBundle(
        'dup-cross-container-clean.ipa',
        makeBaseIosFiles([
          { path: 'Payload/SampleApp.app/Frameworks/ThirdPartySDK.framework/Assets.car', data: sdkCar },
          { path: 'Payload/SampleApp.app/ThirdPartyResources.bundle/Assets.car', data: bundleCar },
          // Unrelated Safari Web Extension loose SVG sharing name "close"
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/manifest.json',
            data: Buffer.from('{"manifest_version":3,"name":"Sample"}', 'utf8'),
          },
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/images/close.svg',
            data: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>', 'utf8'),
          },
          // Root app loose image sharing name with ThirdPartySDK.framework and ThirdPartyResources.bundle
          { path: 'Payload/SampleApp.app/HeroBanner@2x.png', data: prngBuf(12_000, 1), compress: false },
          { path: 'Payload/SampleApp.app/badge@2x.png', data: prngBuf(10_000, 2), compress: false },
          // Regular extension loose image sharing name with ThirdPartySDK.framework
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWidget.appex/images/close@2x.png',
            data: prngBuf(8_000, 3),
            compress: false,
          },
        ])
      );

      const report = analyzeBundle(ipa);
      expect(
        report.audit.findings.some((f) => f.ruleId === 'duplication/duplicate-assets-car-and-loose')
      ).toBe(false);
    });

    it('skips loose web assets inside Safari Web Extension .appex even when that .appex has its own Assets.car', () => {
      const extCar = buildAssetsCar(['close', 'popup-logo']);
      const ipa = writeBundle(
        'dup-safari-web-ext-skip.ipa',
        makeBaseIosFiles([
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/manifest.json',
            data: Buffer.from('{"manifest_version":3,"name":"Sample"}', 'utf8'),
          },
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/Assets.car',
            data: extCar,
          },
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/images/close.svg',
            data: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>', 'utf8'),
          },
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/images/popup-logo.png',
            data: prngBuf(16_000, 4),
            compress: false,
          },
        ])
      );

      const report = analyzeBundle(ipa);
      expect(
        report.audit.findings.some((f) => f.ruleId === 'duplication/duplicate-assets-car-and-loose')
      ).toBe(false);
    });

    it('still flags genuine same-container duplicates in main .app, .framework, .appex, and .bundle', () => {
      const rootCar = buildAssetsCar(['HeroBanner']);
      const sdkCar = buildAssetsCar(['close']);
      const widgetCar = buildAssetsCar(['spark']);
      const resBundleCar = buildAssetsCar(['badge']);

      const ipa = writeBundle(
        'dup-same-container-bad.ipa',
        makeBaseIosFiles([
          { path: 'Payload/SampleApp.app/Assets.car', data: rootCar },
          { path: 'Payload/SampleApp.app/images/HeroBanner@2x.png', data: prngBuf(12_000, 10), compress: false },
          { path: 'Payload/SampleApp.app/Frameworks/ThirdPartySDK.framework/Assets.car', data: sdkCar },
          {
            path: 'Payload/SampleApp.app/Frameworks/ThirdPartySDK.framework/close@2x.png',
            data: prngBuf(10_000, 11),
            compress: false,
          },
          { path: 'Payload/SampleApp.app/PlugIns/SampleWidget.appex/Assets.car', data: widgetCar },
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWidget.appex/spark@2x.png',
            data: prngBuf(9_000, 12),
            compress: false,
          },
          { path: 'Payload/SampleApp.app/SDKResources.bundle/Assets.car', data: resBundleCar },
          {
            path: 'Payload/SampleApp.app/SDKResources.bundle/badge@2x.png',
            data: prngBuf(8_000, 13),
            compress: false,
          },
        ])
      );

      const report = analyzeBundle(ipa);
      const finding = report.audit.findings.find(
        (f) => f.ruleId === 'duplication/duplicate-assets-car-and-loose'
      );
      expect(finding).toBeDefined();
      expect(finding!.files.map((f) => f.path).sort()).toEqual([
        'Frameworks/ThirdPartySDK.framework/close@2x.png',
        'PlugIns/SampleWidget.appex/spark@2x.png',
        'SDKResources.bundle/badge@2x.png',
        'images/HeroBanner@2x.png',
      ]);
    });
  });

  describe('Fix 2: Assets.car thinning estimator retains single-scale 1x bitmaps', () => {
    it('classifies single-scale 1x bitmaps without @2x/@3x siblings as universal with zero thinning savings', () => {
      const car = buildDetailedAssetsCar([
        { name: 'SingleScalePhoto', scale: 1, idiom: 0, width: 400, height: 300, payloadSize: 80_000 },
        { name: 'SinglePhoneSplash', scale: 1, idiom: 1, width: 320, height: 480, payloadSize: 50_000 },
      ]);

      const parsed = parseAssetsCar(car, 'Assets.car', car.length, car.length);
      expect(parsed.namedAssets).toHaveLength(2);
      for (const rendition of parsed.namedAssets) {
        expect(rendition.thinningBucket).toBe('universal');
      }

      const ipa = writeBundle(
        'thinning-single-scale-1x.ipa',
        makeBaseIosFiles([{ path: 'Payload/SampleApp.app/Assets.car', data: car, compress: false }])
      );
      const report = analyzeBundle(ipa, { fairplayEstimate: false });
      expect(report.ios?.estimatedAssetsCarThinningSavings).toEqual({
        downloadBytes: 0,
        installBytes: 0,
      });
      expect(report.audit.findings.some((f) => f.ruleId === 'assets/unused-1x-assets')).toBe(false);
    });

    it('retains universal/phone 1x bitmap when only an iPad @2x sibling exists, thinning only the iPad rendition', () => {
      const car = buildDetailedAssetsCar([
        { name: 'AdaptiveCard', scale: 1, idiom: 0, width: 300, height: 200, payloadSize: 40_000 },
        { name: 'AdaptiveCard', scale: 2, idiom: 2, width: 600, height: 400, payloadSize: 60_000 },
      ]);

      const parsed = parseAssetsCar(car, 'Assets.car', car.length, car.length);
      const oneX = parsed.namedAssets.find((r) => r.scale === 1)!;
      const padTwoX = parsed.namedAssets.find((r) => r.idiom === 'pad')!;
      expect(oneX.thinningBucket).toBe('universal');
      expect(padTwoX.thinningBucket).toBe('ipad');

      const ipa = writeBundle(
        'thinning-ipad-sibling-only.ipa',
        makeBaseIosFiles([{ path: 'Payload/SampleApp.app/Assets.car', data: car, compress: false }])
      );
      const report = analyzeBundle(ipa, { fairplayEstimate: false });
      expect(report.ios?.estimatedAssetsCarThinningSavings?.installBytes).toBe(padTwoX.size);
      expect(report.audit.findings.some((f) => f.ruleId === 'assets/unused-1x-assets')).toBe(false);
    });

    it('classifies 1x bitmap as 1x-legacy and credits thinning savings when a @2x or @3x iPhone/universal sibling exists', () => {
      const car = buildDetailedAssetsCar([
        { name: 'HeroBanner', scale: 1, idiom: 0, width: 320, height: 180, payloadSize: 50_000 },
        { name: 'HeroBanner', scale: 3, idiom: 0, width: 960, height: 540, payloadSize: 120_000 },
      ]);

      const parsed = parseAssetsCar(car, 'Assets.car', car.length, car.length);
      const oneX = parsed.namedAssets.find((r) => r.scale === 1)!;
      const threeX = parsed.namedAssets.find((r) => r.scale === 3)!;
      expect(oneX.thinningBucket).toBe('1x-legacy');
      expect(threeX.thinningBucket).toBe('iphone-3x');

      const ipa = writeBundle(
        'thinning-legacy-1x-with-3x.ipa',
        makeBaseIosFiles([{ path: 'Payload/SampleApp.app/Assets.car', data: car, compress: false }])
      );
      const report = analyzeBundle(ipa, { fairplayEstimate: false });
      expect(report.ios?.estimatedAssetsCarThinningSavings?.installBytes).toBe(oneX.size);
      expect(report.audit.findings.some((f) => f.ruleId === 'assets/unused-1x-assets')).toBe(true);
    });
  });

  describe('Fix 3: packaging/localization-bloat minimum byte/share floor', () => {
    it('does not fire when 38 tiny .lproj folders total < 100 KB and < 1% of download size', () => {
      const tinyLocales: ZipInputFile[] = Array.from({ length: 38 }, (_, i) => ({
        path: `Payload/SampleApp.app/loc${i}.lproj/Localizable.strings`,
        data: prngBuf(250, 200 + i), // ~9.5 KB total
        compress: false,
      }));
      // ~5 MB executable so 9.5 KB is ~0.19% of download size
      const ipa = writeBundle('loc-38-tiny.ipa', makeBaseIosFiles(tinyLocales, 5_000_000));
      const report = analyzeBundle(ipa, { fairplayEstimate: false });
      expect(report.ios?.localizations).toHaveLength(38);
      expect(report.audit.findings.some((f) => f.ruleId === 'packaging/localization-bloat')).toBe(false);
    });

    it('fires when >= 15 .lproj folders reach >= 100 KB even if < 1% of download size', () => {
      const heavyLocales: ZipInputFile[] = Array.from({ length: 20 }, (_, i) => ({
        path: `Payload/SampleApp.app/loc${i}.lproj/Localizable.strings`,
        data: prngBuf(6_000, 300 + i), // 120 KB total
        compress: false,
      }));
      // ~15 MB executable so 120 KB is ~0.8% (< 1%) but >= 100 KB
      const ipa = writeBundle('loc-20-over-100kb.ipa', makeBaseIosFiles(heavyLocales, 15_000_000));
      const report = analyzeBundle(ipa, { fairplayEstimate: false });
      expect(report.audit.findings.some((f) => f.ruleId === 'packaging/localization-bloat')).toBe(true);
    });

    it('fires when >= 15 .lproj folders reach >= 1% of download size even if < 100 KB', () => {
      const percentLocales: ZipInputFile[] = Array.from({ length: 16 }, (_, i) => ({
        path: `Payload/SampleApp.app/loc${i}.lproj/Localizable.strings`,
        data: prngBuf(1_000, 400 + i), // 16 KB total
        compress: false,
      }));
      // ~500 KB executable so 16 KB is ~3.1% (>= 1%)
      const ipa = writeBundle('loc-16-over-1pct.ipa', makeBaseIosFiles(percentLocales, 500_000));
      const report = analyzeBundle(ipa, { fairplayEstimate: false });
      expect(report.audit.findings.some((f) => f.ruleId === 'packaging/localization-bloat')).toBe(true);
    });

    it('respects configured thresholds.localizationMinShare overrides below 1%', () => {
      const smallShareLocales: ZipInputFile[] = Array.from({ length: 20 }, (_, i) => ({
        path: `Payload/SampleApp.app/loc${i}.lproj/Localizable.strings`,
        data: prngBuf(1_000, 500 + i), // 20 KB total (~0.5% of 4 MB)
        compress: false,
      }));
      const ipa = writeBundle('loc-custom-threshold.ipa', makeBaseIosFiles(smallShareLocales, 4_000_000));

      const defaultReport = analyzeBundle(ipa, { fairplayEstimate: false });
      expect(
        defaultReport.audit.findings.some((f) => f.ruleId === 'packaging/localization-bloat')
      ).toBe(false);

      const strictConfig = mergeConfig({ thresholds: { localizationMinShare: 0.002 } });
      const strictReport = analyzeBundle(ipa, { fairplayEstimate: false, config: strictConfig });
      expect(
        strictReport.audit.findings.some((f) => f.ruleId === 'packaging/localization-bloat')
      ).toBe(true);
    });
  });

  describe('Fix 4: assets/oversized-loose-images tailored guidance for Safari Web Extensions', () => {
    it('recommends resizing and WebP/AVIF without mentioning Assets.car when all flagged images are in a Safari Web Extension', () => {
      const ipa = writeBundle(
        'oversized-web-ext-only.ipa',
        makeBaseIosFiles([
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/manifest.json',
            data: Buffer.from('{"manifest_version":3,"name":"Sample"}', 'utf8'),
          },
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/images/onboarding-hero.png',
            data: prngBuf(180_000, 601),
            compress: false,
          },
        ])
      );

      const report = analyzeBundle(ipa);
      const finding = report.audit.findings.find(
        (f) => f.ruleId === 'assets/oversized-loose-images'
      );
      expect(finding).toBeDefined();
      expect(finding!.evidence.safariWebExtensionImageCount).toBe(1);
      expect(finding!.description).not.toMatch(/Assets\.car|Asset Catalog/i);
      expect(finding!.fix.summary).not.toMatch(/Assets\.car|\.xcassets/i);
      expect(finding!.fix.steps.join('\n')).not.toMatch(/Assets\.car|\.xcassets/i);
      expect(finding!.fix.summary).toMatch(/rendered dimensions/i);
      expect(finding!.fix.summary).toMatch(/WebP.*AVIF/i);
      expect(finding!.files[0]?.detail).toContain('Safari Web Extension');
    });

    it('mentions both Safari Web Extension WebP/AVIF guidance and native Assets.car guidance when mixed', () => {
      const ipa = writeBundle(
        'oversized-web-ext-mixed.ipa',
        makeBaseIosFiles([
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/manifest.json',
            data: Buffer.from('{"manifest_version":3,"name":"Sample"}', 'utf8'),
          },
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWebExtension.appex/images/promo.png',
            data: prngBuf(160_000, 602),
            compress: false,
          },
          {
            path: 'Payload/SampleApp.app/HeroBanner.png',
            data: prngBuf(150_000, 603),
            compress: false,
          },
        ])
      );

      const report = analyzeBundle(ipa);
      const finding = report.audit.findings.find(
        (f) => f.ruleId === 'assets/oversized-loose-images'
      );
      expect(finding).toBeDefined();
      expect(finding!.evidence.imageCount).toBe(2);
      expect(finding!.evidence.safariWebExtensionImageCount).toBe(1);
      expect(finding!.fix.summary).toMatch(/Safari Web Extension/i);
      expect(finding!.fix.summary).toMatch(/WebP\/AVIF/i);
      expect(finding!.fix.summary).toMatch(/Assets\.car/i);
      expect(finding!.fix.steps.join('\n')).toMatch(/rendered dimensions/i);
      expect(finding!.fix.steps.join('\n')).toMatch(/\.xcassets/i);
    });

    it('keeps standard native iOS Assets.car guidance for regular app and non-web-extension .appex images', () => {
      const ipa = writeBundle(
        'oversized-native-ios.ipa',
        makeBaseIosFiles([
          {
            path: 'Payload/SampleApp.app/PlugIns/SampleWidget.appex/widget-bg.png',
            data: prngBuf(140_000, 604),
            compress: false,
          },
        ])
      );

      const report = analyzeBundle(ipa);
      const finding = report.audit.findings.find(
        (f) => f.ruleId === 'assets/oversized-loose-images'
      );
      expect(finding).toBeDefined();
      expect(finding!.evidence.safariWebExtensionImageCount).toBeUndefined();
      expect(finding!.fix.summary).toMatch(/Assets\.car/i);
      expect(finding!.fix.summary).not.toMatch(/Safari Web Extension/i);
    });
  });
});
