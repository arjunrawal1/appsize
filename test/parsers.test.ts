import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { ZipReader } from '../src/archive/zip.js';
import { parseAssetsCar } from '../src/parsers/assets-car.js';
import { parseBinaryPlist, parsePlist, parseXmlPlist } from '../src/parsers/bplist.js';
import { parseDexHeader } from '../src/parsers/dex.js';
import { parseElf } from '../src/parsers/elf.js';
import { isMachOBuffer, parseMachO } from '../src/parsers/macho.js';
import {
  buildAssetsCar,
  buildBinaryPlist,
  buildDex,
  buildElf64,
  buildFatMachO,
  buildThinMachO64,
  buildZip,
} from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-parsers-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

describe('ZIP central-directory reader', () => {
  it('parses compressed and stored entries and supports selective decompression', () => {
    const zipPath = path.join(tmpDir, 'sample.zip');
    const textData = Buffer.from('hello world '.repeat(200), 'utf8');
    const rawData = Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]);
    fs.writeFileSync(
      zipPath,
      buildZip([
        { path: 'dir/text.txt', data: textData, compress: true },
        { path: 'dir/raw.bin', data: rawData, compress: false },
      ])
    );

    const reader = new ZipReader(zipPath);
    try {
      expect(reader.entries).toHaveLength(2);
      const textEntry = reader.getEntry('dir/text.txt')!;
      expect(textEntry.uncompressedSize).toBe(textData.length);
      expect(textEntry.compressedSize).toBeLessThan(textData.length);
      expect(textEntry.compressionMethod).toBe(8);
      expect(reader.readEntry('dir/text.txt').equals(textData)).toBe(true);

      const rawEntry = reader.getEntry('dir/raw.bin')!;
      expect(rawEntry.compressionMethod).toBe(0);
      expect(reader.readEntryPrefix('dir/raw.bin', 4).equals(Buffer.from([1, 2, 3, 4]))).toBe(true);
    } finally {
      reader.close();
    }
  });
});

describe('Info.plist parsers (bplist00 + XML)', () => {
  it('parses binary bplist00 dictionaries', () => {
    const buf = buildBinaryPlist({
      CFBundleDisplayName: 'MyCoolApp',
      CFBundleIdentifier: 'com.acme.coolapp',
      CFBundleShortVersionString: '3.1.4',
      MinimumOSVersion: '17.0',
      LSRequiresIPhoneOS: true,
      BuildNum: 9001,
    });
    const parsed = parseBinaryPlist(buf) as Record<string, unknown>;
    expect(parsed.CFBundleDisplayName).toBe('MyCoolApp');
    expect(parsed.CFBundleIdentifier).toBe('com.acme.coolapp');
    expect(parsed.LSRequiresIPhoneOS).toBe(true);
    expect(parsed.BuildNum).toBe(9001);
  });

  it('parses XML plists with entities, booleans, and numbers', () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>A &amp; B</string>
  <key>CFBundleIdentifier</key><string>com.ab.app</string>
  <key>UIRequiredDeviceCapabilities</key><array><string>arm64</string></array>
  <key>IsProd</key><true/>
</dict></plist>`;
    const parsed = parseXmlPlist(xml) as Record<string, unknown>;
    expect(parsed.CFBundleName).toBe('A & B');
    expect(parsed.UIRequiredDeviceCapabilities).toEqual(['arm64']);
    expect(parsed.IsProd).toBe(true);
    expect(parsePlist(Buffer.from(xml, 'utf8'))?.CFBundleIdentifier).toBe('com.ab.app');
  });
});

describe('Mach-O parser', () => {
  it('parses thin 64-bit arm64 Mach-O with Swift metadata, bitcode, and unstripped symtab', () => {
    const bin = buildThinMachO64({
      cpuType: 'arm64',
      bodySize: 64_000,
      unstripped: true,
      bitcodeSize: 32_000,
      swiftMetadataSize: 20_000,
    });
    expect(isMachOBuffer(bin)).toBe(true);
    const info = parseMachO(bin, 'DemoApp', bin.length)!;
    expect(info.isFat).toBe(false);
    expect(info.architectures).toHaveLength(1);

    const arch = info.architectures[0]!;
    expect(arch.arch).toBe('arm64');
    expect(arch.isSimulatorOrLegacy).toBe(false);
    expect(arch.isUnstripped).toBe(true);
    expect(arch.debugSymbolCount).toBeGreaterThan(0);
    expect(arch.localSymbolCount).toBeGreaterThan(0);
    expect(arch.hasBitcode).toBe(true);
    expect(arch.bitcodeSize).toBe(32_000);
    expect(arch.swiftMetadataSize).toBe(20_000);
    expect(arch.swiftSections).toEqual([
      { name: '__swift5_fieldmd', size: 10_000 },
      { name: '__swift5_reflstr', size: 10_000 },
    ]);
  });

  it('distinguishes stripped Mach-O binaries with only external symbols', () => {
    const bin = buildThinMachO64({ cpuType: 'arm64', unstripped: false });
    const info = parseMachO(bin, 'CleanApp', bin.length)!;
    expect(info.architectures[0]!.isUnstripped).toBe(false);
    expect(info.architectures[0]!.estimatedStripSavings).toBe(0);
  });

  it('parses fat universal Mach-O binaries and flags simulator/legacy slices', () => {
    const fat = buildFatMachO([
      { cpuType: 0x0100000c, data: buildThinMachO64({ cpuType: 'arm64', bodySize: 40_000 }) },
      { cpuType: 0x01000007, data: buildThinMachO64({ cpuType: 'x86_64', bodySize: 40_000 }) },
      { cpuType: 0x0000000c, cpuSubtype: 9, data: buildThinMachO64({ cpuType: 'armv7', bodySize: 20_000 }) },
    ]);
    const info = parseMachO(fat, 'FatApp', fat.length)!;
    expect(info.isFat).toBe(true);
    expect(info.architectures.map((a) => a.arch)).toEqual(['arm64', 'x86_64', 'armv7']);
    expect(info.architectures[0]!.isSimulatorOrLegacy).toBe(false);
    expect(info.architectures[0]!.size).toBeGreaterThanOrEqual(40_000);
    expect(info.architectures[1]!.isSimulatorOrLegacy).toBe(true);
    expect(info.architectures[1]!.size).toBeGreaterThanOrEqual(40_000);
    expect(info.architectures[2]!.isSimulatorOrLegacy).toBe(true);
    expect(info.architectures[2]!.size).toBeGreaterThanOrEqual(20_000);
  });
});

describe('Assets.car BOM parser', () => {
  it('parses BOMStore header, block table, and FACETKEYS/RENDITIONS trees', () => {
    const car = buildAssetsCar(['AppIcon', 'LogoLight', 'HeroBanner']);
    const info = parseAssetsCar(car, 'Assets.car', car.length, car.length);
    expect(info.bomValid).toBe(true);
    expect(info.renditionCount).toBe(3);
    expect(info.namedAssets.map((a) => a.name).sort()).toEqual(['AppIcon', 'HeroBanner', 'LogoLight']);
  });

  it('gracefully falls back on unrecognized Assets.car data', () => {
    const junk = Buffer.alloc(1024, 0x11);
    const info = parseAssetsCar(junk, 'Assets.car', 900, 1024);
    expect(info.bomValid).toBe(false);
    expect(info.compressedSize).toBe(900);
    expect(info.uncompressedSize).toBe(1024);
    expect(info.parseNote).toBeTruthy();
  });
});

describe('Android DEX & ELF parsers', () => {
  it('parses DEX header counts accurately', () => {
    const dex = buildDex({
      version: '039',
      fileSize: 65536,
      strings: 9123,
      types: 412,
      methods: 31000,
      classes: 1024,
    });
    const parsed = parseDexHeader(dex, 'classes.dex', 25000)!;
    expect(parsed.version).toBe('039');
    expect(parsed.fileSize).toBe(65536);
    expect(parsed.stringIdsSize).toBe(9123);
    expect(parsed.typeIdsSize).toBe(412);
    expect(parsed.methodIdsSize).toBe(31000);
    expect(parsed.classDefsSize).toBe(1024);
  });

  it('detects unstripped ELF .so libraries with .symtab and .debug_* sections', () => {
    const unstripped = buildElf64({ machine: 0xb7, unstripped: true, symtabSize: 20_000, debugInfoSize: 50_000 });
    const parsed = parseElf(unstripped, 'lib/arm64-v8a/libfoo.so', 40_000)!;
    expect(parsed.abi).toBe('arm64-v8a');
    expect(parsed.machine).toBe('aarch64');
    expect(parsed.isUnstripped).toBe(true);
    expect(parsed.hasSymtab).toBe(true);
    expect(parsed.hasDebugSections).toBe(true);
    expect(parsed.debugSections).toContain('.debug_info');
    expect(parsed.reclaimableBytes).toBeGreaterThanOrEqual(70_000);

    const stripped = buildElf64({ machine: 0xb7, unstripped: false });
    const clean = parseElf(stripped, 'lib/arm64-v8a/libclean.so', 10_000)!;
    expect(clean.isUnstripped).toBe(false);
    expect(clean.reclaimableBytes).toBe(0);
  });
});
