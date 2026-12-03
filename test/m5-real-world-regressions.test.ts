import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { analyzeBundle } from '../src/analyzer/inspect.js';
import { parseAssetsCar } from '../src/parsers/assets-car.js';
import { parseDex } from '../src/parsers/dex.js';
import { parseMachO } from '../src/parsers/macho.js';
import { HERMES_MAGIC, parseHermesHeader } from '../src/parsers/react-native.js';
import { buildBinaryPlist, buildZip } from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-m5-reg-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function writeTemp(name: string, buf: Buffer): string {
  const full = path.join(tmpDir, name);
  fs.writeFileSync(full, buf);
  return full;
}

function encodeUleb128(value: number): Buffer {
  const bytes: number[] = [];
  let v = value >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    bytes.push(b);
  } while (v !== 0);
  return Buffer.from(bytes);
}

/**
 * Build a minimal 64-bit Mach-O binary with LC_SYMTAB, LC_DYSYMTAB, and LC_BUILD_VERSION.
 */
function buildMachO64WithSymbols(opts: {
  platformId: number;
  symbols: Array<{ name: string; nType: number }>;
  dysymtabLocalCount?: number;
}): Buffer {
  const strParts: Buffer[] = [Buffer.from([0])];
  const strOffsets: number[] = [];
  let strCursor = 1;
  for (const sym of opts.symbols) {
    strOffsets.push(strCursor);
    const b = Buffer.from(`${sym.name}\0`, 'utf8');
    strParts.push(b);
    strCursor += b.length;
  }
  const strtab = Buffer.concat(strParts);

  const nlistBuf = Buffer.alloc(opts.symbols.length * 16);
  opts.symbols.forEach((sym, i) => {
    const off = i * 16;
    nlistBuf.writeUInt32LE(strOffsets[i]!, off);
    nlistBuf.writeUInt8(sym.nType, off + 4);
    nlistBuf.writeUInt8(1, off + 5);
  });

  const textCmd = Buffer.alloc(72);
  textCmd.writeUInt32LE(0x19, 0); // LC_SEGMENT_64
  textCmd.writeUInt32LE(72, 4);
  Buffer.from('__TEXT', 'ascii').copy(textCmd, 8);
  textCmd.writeBigUInt64LE(4096n, 32);
  textCmd.writeBigUInt64LE(4096n, 48);

  const buildVer = Buffer.alloc(24);
  buildVer.writeUInt32LE(0x32, 0); // LC_BUILD_VERSION
  buildVer.writeUInt32LE(24, 4);
  buildVer.writeUInt32LE(opts.platformId, 8);
  buildVer.writeUInt32LE(0x00100000, 12); // minos 16.0
  buildVer.writeUInt32LE(0x00110000, 16); // sdk 17.0

  const symoff = 4096;
  const stroff = symoff + nlistBuf.length;

  const symtabCmd = Buffer.alloc(24);
  symtabCmd.writeUInt32LE(0x02, 0); // LC_SYMTAB
  symtabCmd.writeUInt32LE(24, 4);
  symtabCmd.writeUInt32LE(symoff, 8);
  symtabCmd.writeUInt32LE(opts.symbols.length, 12);
  symtabCmd.writeUInt32LE(stroff, 16);
  symtabCmd.writeUInt32LE(strtab.length, 20);

  const dysymtabCmd = Buffer.alloc(80);
  dysymtabCmd.writeUInt32LE(0x0b, 0); // LC_DYSYMTAB
  dysymtabCmd.writeUInt32LE(80, 4);
  dysymtabCmd.writeUInt32LE(opts.dysymtabLocalCount ?? 0, 12);

  const cmds = Buffer.concat([textCmd, buildVer, symtabCmd, dysymtabCmd]);
  const hdr = Buffer.alloc(32);
  hdr.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64
  hdr.writeUInt32LE(0x0100000c, 4); // CPU_TYPE_ARM64
  hdr.writeUInt32LE(2, 12); // MH_EXECUTE
  hdr.writeUInt32LE(4, 16); // ncmds
  hdr.writeUInt32LE(cmds.length, 20);

  const prefix = Buffer.concat([hdr, cmds]);
  const pad = Buffer.alloc(Math.max(0, symoff - prefix.length));
  return Buffer.concat([prefix, pad, nlistBuf, strtab]);
}

/**
 * Build a real-Apple-format 184-byte ISTC Assets.car with MLEC/DWAR/RLOC/SISM chunks.
 */
function buildAppleFormatAssetsCar(
  renditions: Array<{
    facetName: string;
    csiName: string;
    identifier: number;
    scale: number;
    idiom?: number;
    width: number;
    height: number;
    pixelFormat4cc: string; // e.g. 'ARGB', 'PDF ', 'JPEG', '\0\0\0\0'
    layout: number; // 12=OnePartImage, 9=RawData, 1009=Color, 1010=MultiSized
    chunkTag: 'MLEC' | 'DWAR' | 'RLOC' | 'SISM';
    compressionType?: number; // 4=LZFSE, 11=DEEPMAP2
    payload?: Buffer;
  }>
): Buffer {
  const blocks: Buffer[] = [Buffer.alloc(0)];
  const addBlock = (b: Buffer): number => {
    blocks.push(b);
    return blocks.length - 1;
  };

  // KEYFORMAT: [Scale(13), Idiom(15), Identifier(17)]
  const keyTokens = [13, 15, 17];
  const keyFmt = Buffer.alloc(12 + keyTokens.length * 4);
  keyFmt.write('kfmt', 0, 'ascii');
  keyFmt.writeUInt32LE(keyTokens.length, 8);
  keyTokens.forEach((t, i) => keyFmt.writeUInt32LE(t, 12 + i * 4));
  const keyFmtIdx = addBlock(keyFmt);

  const makeLeaf = (entries: Array<{ keyIdx: number; valIdx: number }>): number => {
    const node = Buffer.alloc(12 + entries.length * 8);
    node.writeUInt16BE(1, 0);
    node.writeUInt16BE(entries.length, 2);
    entries.forEach((e, i) => {
      node.writeUInt32BE(e.valIdx, 12 + i * 8);
      node.writeUInt32BE(e.keyIdx, 12 + i * 8 + 4);
    });
    return addBlock(node);
  };
  const makeTree = (entries: Array<{ keyIdx: number; valIdx: number }>): number => {
    const leafIdx = makeLeaf(entries);
    const hdr = Buffer.alloc(21);
    hdr.write('tree', 0, 'ascii');
    hdr.writeUInt32BE(1, 4);
    hdr.writeUInt32BE(leafIdx, 8);
    hdr.writeUInt32BE(4096, 12);
    hdr.writeUInt32BE(entries.length, 16);
    return addBlock(hdr);
  };

  const facetSeen = new Map<string, number>();
  for (const r of renditions) {
    if (!facetSeen.has(r.facetName)) facetSeen.set(r.facetName, r.identifier);
  }
  const facetEntries = Array.from(facetSeen.entries()).map(([name, id]) => {
    const k = addBlock(Buffer.from(`${name}\0`, 'utf8'));
    const v = Buffer.alloc(10);
    v.writeUInt16LE(1, 4);
    v.writeUInt16LE(17, 6);
    v.writeUInt16LE(id, 8);
    return { keyIdx: k, valIdx: addBlock(v) };
  });
  const facetTreeIdx = makeTree(facetEntries);

  const rendEntries = renditions.map((r) => {
    const kBuf = Buffer.alloc(keyTokens.length * 2);
    kBuf.writeUInt16LE(r.scale, 0);
    kBuf.writeUInt16LE(r.idiom ?? 0, 2);
    kBuf.writeUInt16LE(r.identifier, 4);

    const payload = r.payload ?? Buffer.alloc(512, 0x42);
    let dataChunk: Buffer;
    if (r.chunkTag === 'MLEC') {
      dataChunk = Buffer.alloc(16 + payload.length);
      dataChunk.write('MLEC', 0, 'ascii');
      dataChunk.writeUInt32LE(2, 4); // flags
      dataChunk.writeUInt32LE(r.compressionType ?? 11, 8); // compressionType (11 = DEEPMAP2)
      dataChunk.writeUInt32LE(payload.length, 12);
      payload.copy(dataChunk, 16);
    } else if (r.chunkTag === 'DWAR') {
      dataChunk = Buffer.alloc(12 + payload.length);
      dataChunk.write('DWAR', 0, 'ascii');
      dataChunk.writeUInt32LE(0, 4);
      dataChunk.writeUInt32LE(payload.length, 8);
      payload.copy(dataChunk, 12);
    } else {
      dataChunk = Buffer.alloc(4 + 32);
      dataChunk.write(r.chunkTag, 0, 'ascii');
    }

    // Real Apple CoreUI 184-byte ISTC header (176 + (bmpCnt+1)*4)
    const infoLen = 16;
    const csi = Buffer.alloc(184 + infoLen);
    csi.write('ISTC', 0, 'ascii');
    csi.writeUInt32LE(1, 4);
    csi.writeUInt32LE(r.width, 12);
    csi.writeUInt32LE(r.height, 16);
    csi.writeUInt32LE(r.scale * 100, 20);
    if (r.pixelFormat4cc !== '\0\0\0\0') {
      const rev = r.pixelFormat4cc.padEnd(4, ' ').slice(0, 4).split('').reverse().join('');
      csi.write(rev, 24, 'ascii');
    }
    csi.writeUInt16LE(r.layout, 36);
    csi.writeUInt16LE(0, 38);
    Buffer.from(r.csiName, 'utf8').copy(csi, 40, 0, Math.min(r.csiName.length, 127));
    csi.writeUInt32LE(infoLen, 168);
    csi.writeUInt32LE(1, 172); // bitmapCount = 1
    csi.writeUInt32LE(0, 176);
    csi.writeUInt32LE(dataChunk.length, 180);

    const valBuf = Buffer.concat([csi, dataChunk]);
    return { keyIdx: addBlock(kBuf), valIdx: addBlock(valBuf) };
  });
  const rendTreeIdx = makeTree(rendEntries);

  let cursor = 512;
  const table: Array<{ addr: number; len: number }> = [{ addr: 0, len: 0 }];
  for (let i = 1; i < blocks.length; i++) {
    table.push({ addr: cursor, len: blocks[i]!.length });
    cursor += blocks[i]!.length;
  }
  const indexOffset = cursor;
  const indexBuf = Buffer.alloc(4 + table.length * 8);
  indexBuf.writeUInt32BE(table.length, 0);
  table.forEach((e, i) => {
    indexBuf.writeUInt32BE(e.addr, 4 + i * 8);
    indexBuf.writeUInt32BE(e.len, 4 + i * 8 + 4);
  });
  cursor += indexBuf.length;

  const varsOffset = cursor;
  const vars = [
    { name: 'KEYFORMAT', idx: keyFmtIdx },
    { name: 'FACETKEYS', idx: facetTreeIdx },
    { name: 'RENDITIONS', idx: rendTreeIdx },
  ];
  const varParts: Buffer[] = [Buffer.alloc(4)];
  varParts[0]!.writeUInt32BE(vars.length, 0);
  for (const v of vars) {
    const nb = Buffer.from(v.name, 'ascii');
    const rec = Buffer.alloc(5 + nb.length);
    rec.writeUInt32BE(v.idx, 0);
    rec.writeUInt8(nb.length, 4);
    nb.copy(rec, 5);
    varParts.push(rec);
  }
  const varsBuf = Buffer.concat(varParts);

  const bomHdr = Buffer.alloc(512);
  bomHdr.write('BOMStore', 0, 'ascii');
  bomHdr.writeUInt32BE(1, 8);
  bomHdr.writeUInt32BE(blocks.length - 1, 12);
  bomHdr.writeUInt32BE(indexOffset, 16);
  bomHdr.writeUInt32BE(indexBuf.length, 20);
  bomHdr.writeUInt32BE(varsOffset, 24);
  bomHdr.writeUInt32BE(varsBuf.length, 28);

  return Buffer.concat([bomHdr, ...blocks.slice(1), indexBuf, varsBuf]);
}

/**
 * Build a minimal valid DEX file with specified class descriptors and padded file size.
 */
function buildDexWithClasses(descriptors: string[], targetFileSize?: number): Buffer {
  const stringDataParts: Buffer[] = [];
  const stringOffsets: number[] = [];

  const headerSize = 112;
  const stringIdsOff = headerSize;
  const stringIdsLen = descriptors.length * 4;
  const typeIdsOff = stringIdsOff + stringIdsLen;
  const typeIdsLen = descriptors.length * 4;
  const classDefsOff = typeIdsOff + typeIdsLen;
  const classDefsLen = descriptors.length * 32;
  let dataOff = classDefsOff + classDefsLen;

  for (const desc of descriptors) {
    stringOffsets.push(dataOff);
    const encoded = Buffer.concat([
      encodeUleb128(desc.length),
      Buffer.from(desc, 'utf8'),
      Buffer.from([0]),
    ]);
    stringDataParts.push(encoded);
    dataOff += encoded.length;
  }

  const totalSize = Math.max(dataOff, targetFileSize ?? dataOff);
  const buf = Buffer.alloc(totalSize);
  buf.write('dex\n035\0', 0, 'ascii');
  buf.writeUInt32LE(totalSize, 32);
  buf.writeUInt32LE(headerSize, 36);
  buf.writeUInt32LE(0x12345678, 40);
  buf.writeUInt32LE(descriptors.length, 56);
  buf.writeUInt32LE(stringIdsOff, 60);
  buf.writeUInt32LE(descriptors.length, 64);
  buf.writeUInt32LE(typeIdsOff, 68);
  buf.writeUInt32LE(descriptors.length, 96);
  buf.writeUInt32LE(classDefsOff, 100);

  for (let i = 0; i < descriptors.length; i++) {
    buf.writeUInt32LE(stringOffsets[i]!, stringIdsOff + i * 4);
    buf.writeUInt32LE(i, typeIdsOff + i * 4);
    const defOff = classDefsOff + i * 32;
    buf.writeUInt32LE(i, defOff); // class_idx
    buf.writeUInt32LE(0xffffffff, defOff + 8); // superclass_idx
    buf.writeUInt32LE(0xffffffff, defOff + 16); // source_file_idx
  }

  let cursor = classDefsOff + classDefsLen;
  for (const part of stringDataParts) {
    part.copy(buf, cursor);
    cursor += part.length;
  }
  return buf;
}

describe('M5 Real-World Validation Regressions', () => {
  it('ignores Apple strip N_OPT radr://5614542 sentinel and LC_DYSYMTAB fallback on stripped Mach-O', () => {
    const stripped = buildMachO64WithSymbols({
      platformId: 2, // iOS
      symbols: [
        { name: 'radr://5614542', nType: 0x3c }, // Apple strip sentinel (N_OPT)
        { name: '__mh_execute_header', nType: 0x0f }, // external N_SECT | N_EXT
      ],
      dysymtabLocalCount: 1,
    });

    const parsed = parseMachO(stripped, 'CleanApp', stripped.length)!;
    expect(parsed).not.toBeNull();
    const slice = parsed.architectures[0]!;
    expect(slice.debugSymbolCount).toBe(0);
    expect(slice.localSymbolCount).toBe(0);
    expect(slice.externalSymbolCount).toBe(1);
    expect(slice.isUnstripped).toBe(false);
    expect(slice.estimatedStripSavings).toBe(0);
  });

  it('does not double-flag simulator-only Mach-O frameworks in binary/unstripped-macho', () => {
    const strippedMain = buildMachO64WithSymbols({
      platformId: 2,
      symbols: [{ name: 'radr://5614542', nType: 0x3c }],
      dysymtabLocalCount: 1,
    });
    const unstrippedSimFw = buildMachO64WithSymbols({
      platformId: 7, // PLATFORM_IOSSIMULATOR
      symbols: [
        { name: '_localHelper', nType: 0x0e },
        { name: '_localHelper2', nType: 0x0e },
      ],
    });

    const plist = buildBinaryPlist({
      CFBundleIdentifier: 'com.example.simtest',
      CFBundleExecutable: 'SimTest',
      CFBundleShortVersionString: '1.0',
      MinimumOSVersion: '16.0',
    });

    const ipa = writeTemp(
      'sim-only-fw.ipa',
      buildZip([
        { path: 'Payload/SimTest.app/Info.plist', data: plist },
        { path: 'Payload/SimTest.app/SimTest', data: strippedMain },
        {
          path: 'Payload/SimTest.app/Frameworks/SimKit.framework/SimKit',
          data: unstrippedSimFw,
        },
      ])
    );

    const report = analyzeBundle(ipa);
    const ids = report.audit.findings.map((f) => f.ruleId);
    expect(ids).toContain('binary/unused-macho-slices');
    expect(ids).not.toContain('binary/unstripped-macho');
  });

  it('decodes real Apple 184-byte ISTC Assets.car encodings and skips vector PDF @1x caches', () => {
    const car = buildAppleFormatAssetsCar([
      {
        facetName: 'AppIcon',
        csiName: 'icon-1024.png',
        identifier: 1,
        scale: 1,
        idiom: 1,
        width: 1024,
        height: 1024,
        pixelFormat4cc: 'ARGB',
        layout: 12,
        chunkTag: 'MLEC',
        compressionType: 4, // LZFSE
        payload: Buffer.alloc(1024, 0xaa),
      },
      {
        facetName: 'VectorLogo',
        csiName: 'logo.pdf',
        identifier: 2,
        scale: 1,
        width: 0,
        height: 0,
        pixelFormat4cc: 'PDF ',
        layout: 9,
        chunkTag: 'DWAR',
        payload: Buffer.from('%PDF-1.4\n%%EOF\n', 'ascii'),
      },
      {
        facetName: 'VectorLogo',
        csiName: 'logo.pdf',
        identifier: 2,
        scale: 1,
        width: 100,
        height: 100,
        pixelFormat4cc: 'ARGB',
        layout: 12,
        chunkTag: 'MLEC',
        compressionType: 11, // DEEPMAP2
        payload: Buffer.alloc(400, 0x11),
      },
      {
        facetName: 'VectorLogo',
        csiName: 'logo.pdf',
        identifier: 2,
        scale: 2,
        width: 200,
        height: 200,
        pixelFormat4cc: 'ARGB',
        layout: 12,
        chunkTag: 'MLEC',
        compressionType: 11,
        payload: Buffer.alloc(700, 0x22),
      },
      {
        facetName: 'BrandAccent',
        csiName: 'BrandAccent',
        identifier: 3,
        scale: 1,
        width: 0,
        height: 0,
        pixelFormat4cc: '\0\0\0\0',
        layout: 1009,
        chunkTag: 'RLOC',
      },
    ]);

    const parsed = parseAssetsCar(car, 'Assets.car', car.length, car.length);
    expect(parsed.parsedRenditionCount).toBe(5);
    const encs = new Set(parsed.namedAssets.map((a) => a.encoding));
    expect(encs.has('LZFSE')).toBe(true);
    expect(encs.has('DEEPMAP2')).toBe(true);
    expect(encs.has('PDF')).toBe(true);
    expect(encs.has('COLOR')).toBe(true);

    // Ensure VectorLogo @1x raster cache does NOT trigger assets/unused-1x-assets
    const strippedMain = buildMachO64WithSymbols({
      platformId: 2,
      symbols: [{ name: 'radr://5614542', nType: 0x3c }],
    });
    const plist = buildBinaryPlist({
      CFBundleIdentifier: 'com.example.cleanvec',
      CFBundleExecutable: 'CleanVec',
      CFBundleShortVersionString: '1.0',
      MinimumOSVersion: '16.0',
    });
    const ipa = writeTemp(
      'clean-vector-car.ipa',
      buildZip([
        { path: 'Payload/CleanVec.app/Info.plist', data: plist },
        { path: 'Payload/CleanVec.app/CleanVec', data: strippedMain },
        { path: 'Payload/CleanVec.app/Assets.car', data: car },
      ])
    );
    const report = analyzeBundle(ipa);
    expect(report.audit.findings).toHaveLength(0);
    expect(report.audit.score).toBe(100);
  });

  it('parses Hermes v98 header offset 108 and treats 36-byte empty DebugInfoHeader+SHA1 as stripped', () => {
    const fileLen = 14_771_616;
    const hbcStripped = Buffer.alloc(128);
    hbcStripped.writeBigUInt64LE(HERMES_MAGIC, 0);
    hbcStripped.writeUInt32LE(98, 8);
    hbcStripped.writeUInt32LE(fileLen, 32);
    hbcStripped.writeUInt32LE(41_345, 40); // functionCount
    hbcStripped.writeUInt32LE(1_275, 104); // functionSourceCount (v97+ offset)
    hbcStripped.writeUInt32LE(fileLen - 36, 108); // debugInfoOffset (empty 16B header + 20B SHA1)

    const parsedStripped = parseHermesHeader(hbcStripped, fileLen)!;
    expect(parsedStripped.version).toBe(98);
    expect(parsedStripped.functionCount).toBe(41_345);
    expect(parsedStripped.functionSourceCount).toBe(1_275);
    expect(parsedStripped.debugInfoOffset).toBe(fileLen - 36);
    expect(parsedStripped.debugInfoBytes).toBe(0);
    expect(parsedStripped.hasDebugInfo).toBe(false);

    // Non-empty trailing debug info in v98 should still be detected accurately
    const hbcDebug = Buffer.from(hbcStripped);
    hbcDebug.writeUInt32LE(fileLen - 250_000, 108);
    const parsedDebug = parseHermesHeader(hbcDebug, fileLen)!;
    expect(parsedDebug.debugInfoBytes).toBe(250_000);
    expect(parsedDebug.hasDebugInfo).toBe(true);
  });

  it('excludes AAB BUNDLE-METADATA/** and obfuscated META-INF/services/*.a from debug-artifacts & AAB thinned size', () => {
    const aab = writeTemp(
      'play-upload.aab',
      buildZip([
        {
          path: 'BUNDLE-METADATA/com.android.tools.build.obfuscation/proguard.map',
          data: Buffer.alloc(200_000, 0x41),
          compress: false,
        },
        {
          path: 'base/root/META-INF/services/n4.a',
          data: Buffer.from('n4.a\n', 'utf8'),
          compress: false,
        },
        {
          path: 'base/dex/classes.dex',
          data: buildDexWithClasses(['La00;', 'La01;', 'Lb02;', 'Lfz5;', 'Lot3;']),
          compress: false,
        },
      ])
    );

    const aabReport = analyzeBundle(aab);
    expect(aabReport.audit.findings.some((f) => f.ruleId === 'packaging/debug-artifacts')).toBe(
      false
    );
    // Thinned download & install must exclude the 200 KB Play-only proguard.map in BUNDLE-METADATA/
    expect(aabReport.sizes.downloadSize).toBeLessThan(10_000);
    expect(aabReport.sizes.installSize).toBeLessThan(10_000);

    const apk = writeTemp(
      'serviceloader-obf.apk',
      buildZip([
        { path: 'META-INF/services/Tf.a', data: Buffer.from('Tf.a\n', 'utf8'), compress: false },
        {
          path: 'classes.dex',
          data: buildDexWithClasses(['LA/a;', 'LA/b;', 'LA/c;', 'LA/d;', 'LA/e;']),
          compress: false,
        },
      ])
    );
    const apkReport = analyzeBundle(apk);
    expect(apkReport.audit.findings.some((f) => f.ruleId === 'packaging/debug-artifacts')).toBe(
      false
    );
  });

  it('recognizes R8 -repackageclasses default-package names, excludes j$ desugaring, and skips (default) SDK hotspot', () => {
    const r8Classes = [
      'La00;',
      'La01;',
      'Lb02;',
      'Lfz5;',
      'Lot3;',
      'Lvc0;',
      'Lpe0;',
      'Lzp;',
      'Lcom/example/KeepModel;',
    ];
    const r8Dex = buildDexWithClasses(r8Classes, 2_200_000);
    const parsedR8 = parseDex(r8Dex, 'classes.dex', 1_000_000)!;
    expect(parsedR8.likelyObfuscated).toBe(true);
    expect(parsedR8.obfuscatedClassRatio).toBeGreaterThan(0.8);

    // Ensure R8-repackaged `(default)` does NOT trigger unobfuscated-dex or heavy-third-party-sdk
    const r8Apk = writeTemp(
      'r8-repackaged.apk',
      buildZip([{ path: 'classes.dex', data: r8Dex, compress: false }])
    );
    const r8Report = analyzeBundle(r8Apk);
    expect(r8Report.audit.findings.some((f) => f.ruleId === 'binary/unobfuscated-dex')).toBe(false);
    expect(
      r8Report.audit.findings.some((f) => f.ruleId === 'dependencies/heavy-third-party-sdk')
    ).toBe(false);

    // Ensure j$.* Android Core Library Desugaring does NOT look obfuscated or mask unminified primary DEX
    const desugarDex = buildDexWithClasses(
      ['Lj$/util/a;', 'Lj$/util/b;', 'Lj$/time/c;', 'Lj$/nio/d;', 'Lj$/sun/e;'],
      64_000
    );
    const parsedDesugar = parseDex(desugarDex, 'classes2.dex', 32_000)!;
    expect(parsedDesugar.obfuscatedClassCount).toBe(0);
    expect(parsedDesugar.likelyObfuscated).toBe(false);
  });
});
