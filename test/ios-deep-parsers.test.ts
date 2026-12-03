import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { analyzeBundle } from '../src/analyzer/inspect.js';
import { runCli } from '../src/cli.js';
import { parseAssetsCar } from '../src/parsers/assets-car.js';
import { isMachOBuffer, parseMachO } from '../src/parsers/macho.js';
import { parseMobileProvision } from '../src/parsers/mobileprovision.js';
import { buildBinaryPlist, buildFatMachO, buildZip } from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-ios-deep-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function writeFixedStr(buf: Buffer, offset: number, str: string, maxLen: number): void {
  const b = Buffer.from(str, 'ascii');
  b.copy(buf, offset, 0, Math.min(b.length, maxLen));
}

function encodeUleb128(value: number): Buffer {
  const bytes: number[] = [];
  let v = value >>> 0;
  do {
    let byte = v & 0x7f;
    v >>>= 7;
    if (v !== 0) byte |= 0x80;
    bytes.push(byte);
  } while (v !== 0);
  return Buffer.from(bytes);
}

function packVersion(major: number, minor: number, patch = 0): number {
  return (((major & 0xffff) << 16) | ((minor & 0xff) << 8) | (patch & 0xff)) >>> 0;
}

interface RichCarRenditionSpec {
  facetName: string;
  csiName?: string;
  identifier: number;
  scale: number;
  idiom: number;
  appearance?: number;
  gamut?: number;
  width: number;
  height: number;
  pixelFormat4cc: string; // e.g. 'ARGB', 'GA8 ', 'PDF ', 'SVG ', 'JPEG', 'ASTC'
  chunkKind: 'MLEC' | 'DWAR' | 'RAW_FALLBACK';
  celmEncoding?: number; // 0=RAW, 3=LZVN, 4=LZFSE, 7=ASTC, 8=PALETTE_IMG, 9=HEVC
  payload?: Buffer;
  uti?: string;
  useLittleEndianTag?: boolean;
}

function buildRichAssetsCar(opts: {
  renditions: RichCarRenditionSpec[];
  appearances?: Array<{ name: string; id: number }>;
  corruptRenditions?: Buffer[];
  multiLeaf?: boolean;
}): Buffer {
  const blocks: Buffer[] = [Buffer.alloc(0)];
  const addBlock = (b: Buffer): number => {
    blocks.push(b);
    return blocks.length - 1;
  };

  // CARHEADER (436 bytes, LE 'RATC')
  const carHeader = Buffer.alloc(436);
  carHeader.write('RATC', 0, 'ascii');
  carHeader.writeUInt32LE(860, 4); // coreUiVersion
  carHeader.writeUInt32LE(17, 8); // storageVersion
  carHeader.writeUInt32LE(opts.renditions.length, 16);
  writeFixedStr(carHeader, 20, '@(#)PROGRAM:CoreThemeDefinition', 128);
  writeFixedStr(carHeader, 148, 'CoreThemeDefinition-610', 256);
  carHeader.writeUInt32LE(2, 424); // schemaVersion
  const carHeaderIdx = addBlock(carHeader);

  // EXTENDED_METADATA (1028 bytes, 'META')
  const extMeta = Buffer.alloc(1028);
  extMeta.write('META', 0, 'ascii');
  writeFixedStr(extMeta, 4, '--target-device iphone --target-device ipad', 256);
  writeFixedStr(extMeta, 260, '16.0', 256);
  writeFixedStr(extMeta, 516, 'ios', 256);
  writeFixedStr(extMeta, 772, '@(#)PROGRAM:actool  PROJECT:AssetCatalog-100', 256);
  const extMetaIdx = addBlock(extMeta);

  // KEYFORMAT: [Appearance(8), Scale(13), Idiom(15), Identifier(17), Gamut(24)]
  const keyTokens = [8, 13, 15, 17, 24];
  const keyFormat = Buffer.alloc(12 + keyTokens.length * 4);
  keyFormat.write('kfmt', 0, 'ascii');
  keyFormat.writeUInt32LE(0, 4);
  keyFormat.writeUInt32LE(keyTokens.length, 8);
  keyTokens.forEach((tok, i) => keyFormat.writeUInt32LE(tok, 12 + i * 4));
  const keyFormatIdx = addBlock(keyFormat);

  const makeLeafNode = (
    entries: Array<{ keyIdx: number; valIdx: number }>,
    forwardIdx = 0
  ): number => {
    const node = Buffer.alloc(12 + entries.length * 8);
    node.writeUInt16BE(1, 0);
    node.writeUInt16BE(entries.length, 2);
    node.writeUInt32BE(forwardIdx, 4);
    entries.forEach((e, i) => {
      node.writeUInt32BE(e.valIdx, 12 + i * 8);
      node.writeUInt32BE(e.keyIdx, 12 + i * 8 + 4);
    });
    return addBlock(node);
  };

  const makeInternalNode = (childIndices: number[]): number => {
    // Store first N-1 children in pairs + trailing child pointer
    const pairCount = Math.max(1, childIndices.length - 1);
    const node = Buffer.alloc(12 + pairCount * 8 + 4);
    node.writeUInt16BE(0, 0); // isLeaf = 0
    node.writeUInt16BE(pairCount, 2);
    for (let i = 0; i < pairCount; i++) {
      node.writeUInt32BE(childIndices[i]!, 12 + i * 8);
      node.writeUInt32BE(0, 12 + i * 8 + 4);
    }
    if (childIndices.length > pairCount) {
      node.writeUInt32BE(childIndices[pairCount]!, 12 + pairCount * 8);
    }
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

  // APPEARANCEKEYS
  const appearanceSpecs = opts.appearances ?? [
    { name: 'UIAppearanceAny', id: 0 },
    { name: 'UIAppearanceDark', id: 1 },
  ];
  const appearanceEntries = appearanceSpecs.map((a) => {
    const k = addBlock(Buffer.from(`${a.name}\0`, 'utf8'));
    const v = Buffer.alloc(2);
    v.writeUInt16LE(a.id, 0);
    return { keyIdx: k, valIdx: addBlock(v) };
  });
  const appearanceTreeIdx = makeTreeHeader(makeLeafNode(appearanceEntries), appearanceEntries.length);

  // FACETKEYS (deduplicated by facetName)
  const facetMap = new Map<string, number>();
  for (const r of opts.renditions) {
    if (!facetMap.has(r.facetName)) facetMap.set(r.facetName, r.identifier);
  }
  const facetEntries: Array<{ keyIdx: number; valIdx: number }> = [];
  for (const [name, id] of facetMap.entries()) {
    const keyIdx = addBlock(Buffer.from(`${name}\0`, 'utf8'));
    const val = Buffer.alloc(10); // hotspotX(2), hotspotY(2), attrCount(2), attrId(2), attrVal(2)
    val.writeUInt16LE(1, 4);
    val.writeUInt16LE(17, 6); // Identifier
    val.writeUInt16LE(id, 8);
    facetEntries.push({ keyIdx, valIdx: addBlock(val) });
  }
  const facetTreeIdx = makeTreeHeader(makeLeafNode(facetEntries), facetEntries.length);

  // RENDITIONS
  const renditionEntries: Array<{ keyIdx: number; valIdx: number }> = [];
  for (const r of opts.renditions) {
    const keyBuf = Buffer.alloc(keyTokens.length * 2);
    keyBuf.writeUInt16LE(r.appearance ?? 0, 0);
    keyBuf.writeUInt16LE(r.scale, 2);
    keyBuf.writeUInt16LE(r.idiom, 4);
    keyBuf.writeUInt16LE(r.identifier, 6);
    keyBuf.writeUInt16LE(r.gamut ?? 0, 8);

    // Optional TLV 1005 (UTI)
    let tlvBuf = Buffer.alloc(0);
    if (r.uti) {
      const utiBytes = Buffer.from(`${r.uti}\0`, 'utf8');
      tlvBuf = Buffer.alloc(8 + utiBytes.length);
      tlvBuf.writeUInt32LE(1005, 0);
      tlvBuf.writeUInt32LE(utiBytes.length, 4);
      utiBytes.copy(tlvBuf, 8);
    }

    const payload = r.payload ?? Buffer.alloc(1024, 0x33);
    let dataChunk: Buffer;
    if (r.chunkKind === 'MLEC') {
      dataChunk = Buffer.alloc(12 + payload.length);
      dataChunk.write('MLEC', 0, 'ascii');
      dataChunk.writeUInt16LE(0, 4);
      dataChunk.writeUInt16LE(r.celmEncoding ?? 4, 6);
      dataChunk.writeUInt32LE(payload.length, 8);
      payload.copy(dataChunk, 12);
    } else if (r.chunkKind === 'DWAR') {
      dataChunk = Buffer.alloc(12 + payload.length);
      dataChunk.write('DWAR', 0, 'ascii');
      dataChunk.writeUInt32LE(0, 4);
      dataChunk.writeUInt32LE(payload.length, 8);
      payload.copy(dataChunk, 12);
    } else {
      dataChunk = payload;
    }

    const isLE = r.useLittleEndianTag ?? true;
    const csiHeader = Buffer.alloc(180);
    csiHeader.write(isLE ? 'ISTC' : 'CTSI', 0, 'ascii');
    csiHeader.writeUInt32LE(1, 4); // version
    csiHeader.writeUInt32LE(0, 8); // flags
    csiHeader.writeUInt32LE(r.width, 12);
    csiHeader.writeUInt32LE(r.height, 16);
    csiHeader.writeUInt32LE(r.scale * 100, 20);
    const fcc = r.pixelFormat4cc.padEnd(4, ' ').slice(0, 4);
    const fccBytes = isLE ? fcc.split('').reverse().join('') : fcc;
    csiHeader.write(fccBytes, 24, 'ascii');
    csiHeader.writeUInt16LE(10, 32); // layout
    if (r.csiName !== undefined) {
      writeFixedStr(csiHeader, 36, r.csiName, 127);
    } else {
      writeFixedStr(csiHeader, 36, r.facetName, 127);
    }
    csiHeader.writeUInt32LE(tlvBuf.length, 164); // infolistLength
    csiHeader.writeUInt32LE(1, 168); // bitmapCount
    csiHeader.writeUInt32LE(0, 172);
    csiHeader.writeUInt32LE(dataChunk.length, 176);

    const valBuf = Buffer.concat([csiHeader, tlvBuf, dataChunk]);
    renditionEntries.push({ keyIdx: addBlock(keyBuf), valIdx: addBlock(valBuf) });
  }

  for (const bad of opts.corruptRenditions ?? []) {
    renditionEntries.push({ keyIdx: addBlock(Buffer.alloc(10)), valIdx: addBlock(bad) });
  }

  let renditionRootIdx: number;
  if (opts.multiLeaf && renditionEntries.length >= 2) {
    const mid = Math.floor(renditionEntries.length / 2);
    const leaf2 = makeLeafNode(renditionEntries.slice(mid), 0);
    const leaf1 = makeLeafNode(renditionEntries.slice(0, mid), leaf2);
    renditionRootIdx = makeInternalNode([leaf1, leaf2]);
  } else {
    renditionRootIdx = makeLeafNode(renditionEntries);
  }
  const renditionTreeIdx = makeTreeHeader(renditionRootIdx, renditionEntries.length);

  // Lay out BOMStore blocks
  let cursor = 512;
  const blockTableEntries: Array<{ addr: number; len: number }> = [{ addr: 0, len: 0 }];
  for (let i = 1; i < blocks.length; i++) {
    const b = blocks[i]!;
    blockTableEntries.push({ addr: cursor, len: b.length });
    cursor += b.length;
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
    { name: 'CARHEADER', idx: carHeaderIdx },
    { name: 'EXTENDED_METADATA', idx: extMetaIdx },
    { name: 'KEYFORMAT', idx: keyFormatIdx },
    { name: 'APPEARANCEKEYS', idx: appearanceTreeIdx },
    { name: 'FACETKEYS', idx: facetTreeIdx },
    { name: 'RENDITIONS', idx: renditionTreeIdx },
  ];
  const varChunks: Buffer[] = [Buffer.alloc(4)];
  varChunks[0]!.writeUInt32BE(varItems.length, 0);
  for (const v of varItems) {
    const nameBuf = Buffer.from(v.name, 'ascii');
    const rec = Buffer.alloc(5 + nameBuf.length);
    rec.writeUInt32BE(v.idx, 0);
    rec.writeUInt8(nameBuf.length, 4);
    nameBuf.copy(rec, 5);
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

interface DeepMachOOptions {
  is64Bit?: boolean;
  cpuType: number;
  cpuSubtype?: number;
  buildPlatform?: number; // LC_BUILD_VERSION platform (2=iOS, 7=iOSSimulator)
  minOs?: [number, number, number?];
  sdk?: [number, number, number?];
  legacyMinIos?: [number, number, number?];
  textFileSize?: number;
  swiftSections?: Array<{ name: string; size: number }>;
  objcSections?: Array<{ name: string; size: number }>;
  bitcodeSize?: number;
  linkedDylibs?: Array<{ path: string; cmd: number }>;
  rpaths?: string[];
  encryption?: { cryptOffset: number; cryptSize: number; cryptId: number };
  entitlementsXml?: string;
  functionStartDeltas?: number[];
  unstripped?: boolean;
  bodySize?: number;
}

function buildDeepMachO(opts: DeepMachOOptions): Buffer {
  const is64 = opts.is64Bit ?? true;
  const headerSize = is64 ? 32 : 28;
  const commands: Buffer[] = [];

  // __TEXT segment with code, const, Swift, and ObjC sections
  const textSections: Array<{ name: string; seg: string; size: number }> = [
    { name: '__text', seg: '__TEXT', size: opts.textFileSize ?? 120_000 },
    { name: '__cstring', seg: '__TEXT', size: 4_096 },
    ...(opts.swiftSections ?? []).map((s) => ({ name: s.name, seg: '__TEXT', size: s.size })),
    ...(opts.objcSections ?? [])
      .filter((s) => s.name === '__objc_methname' || s.name === '__objc_classname')
      .map((s) => ({ name: s.name, seg: '__TEXT', size: s.size })),
  ];

  const totalTextFileSize = opts.textFileSize ?? 120_000;
  if (is64) {
    const cmdBuf = Buffer.alloc(72 + textSections.length * 80);
    cmdBuf.writeUInt32LE(0x19, 0); // LC_SEGMENT_64
    cmdBuf.writeUInt32LE(cmdBuf.length, 4);
    writeFixedStr(cmdBuf, 8, '__TEXT', 16);
    cmdBuf.writeBigUInt64LE(BigInt(totalTextFileSize), 32);
    cmdBuf.writeBigUInt64LE(BigInt(totalTextFileSize), 48);
    cmdBuf.writeUInt32LE(textSections.length, 64);
    textSections.forEach((s, i) => {
      const o = 72 + i * 80;
      writeFixedStr(cmdBuf, o, s.name, 16);
      writeFixedStr(cmdBuf, o + 16, s.seg, 16);
      cmdBuf.writeBigUInt64LE(BigInt(s.size), o + 40);
    });
    commands.push(cmdBuf);
  } else {
    const cmdBuf = Buffer.alloc(56 + textSections.length * 68);
    cmdBuf.writeUInt32LE(0x01, 0); // LC_SEGMENT
    cmdBuf.writeUInt32LE(cmdBuf.length, 4);
    writeFixedStr(cmdBuf, 8, '__TEXT', 16);
    cmdBuf.writeUInt32LE(totalTextFileSize, 28);
    cmdBuf.writeUInt32LE(totalTextFileSize, 36);
    cmdBuf.writeUInt32LE(textSections.length, 48);
    textSections.forEach((s, i) => {
      const o = 56 + i * 68;
      writeFixedStr(cmdBuf, o, s.name, 16);
      writeFixedStr(cmdBuf, o + 16, s.seg, 16);
      cmdBuf.writeUInt32LE(s.size, o + 36);
    });
    commands.push(cmdBuf);
  }

  // __DATA_CONST segment for remaining ObjC metadata
  const dataObjcSecs = (opts.objcSections ?? []).filter(
    (s) => s.name !== '__objc_methname' && s.name !== '__objc_classname'
  );
  if (dataObjcSecs.length > 0 && is64) {
    const cmdBuf = Buffer.alloc(72 + dataObjcSecs.length * 80);
    cmdBuf.writeUInt32LE(0x19, 0);
    cmdBuf.writeUInt32LE(cmdBuf.length, 4);
    writeFixedStr(cmdBuf, 8, '__DATA_CONST', 16);
    const totalData = dataObjcSecs.reduce((sum, s) => sum + s.size, 0);
    cmdBuf.writeBigUInt64LE(BigInt(totalData), 32);
    cmdBuf.writeBigUInt64LE(BigInt(totalData), 48);
    cmdBuf.writeUInt32LE(dataObjcSecs.length, 64);
    dataObjcSecs.forEach((s, i) => {
      const o = 72 + i * 80;
      writeFixedStr(cmdBuf, o, s.name, 16);
      writeFixedStr(cmdBuf, o + 16, '__DATA_CONST', 16);
      cmdBuf.writeBigUInt64LE(BigInt(s.size), o + 40);
    });
    commands.push(cmdBuf);
  }

  // Optional __LLVM bitcode segment
  if (opts.bitcodeSize && opts.bitcodeSize > 0 && is64) {
    const cmdBuf = Buffer.alloc(72 + 80);
    cmdBuf.writeUInt32LE(0x19, 0);
    cmdBuf.writeUInt32LE(cmdBuf.length, 4);
    writeFixedStr(cmdBuf, 8, '__LLVM', 16);
    cmdBuf.writeBigUInt64LE(BigInt(opts.bitcodeSize), 32);
    cmdBuf.writeBigUInt64LE(BigInt(opts.bitcodeSize), 48);
    cmdBuf.writeUInt32LE(1, 64);
    writeFixedStr(cmdBuf, 72, '__bitcode', 16);
    writeFixedStr(cmdBuf, 72 + 16, '__LLVM', 16);
    cmdBuf.writeBigUInt64LE(BigInt(opts.bitcodeSize), 72 + 40);
    commands.push(cmdBuf);
  }

  // LC_BUILD_VERSION
  if (opts.buildPlatform !== undefined) {
    const bv = Buffer.alloc(24);
    bv.writeUInt32LE(0x32, 0);
    bv.writeUInt32LE(24, 4);
    bv.writeUInt32LE(opts.buildPlatform, 8);
    const [maj, min, pat] = opts.minOs ?? [16, 0, 0];
    const [smaj, smin, spat] = opts.sdk ?? [18, 2, 0];
    bv.writeUInt32LE(packVersion(maj, min, pat ?? 0), 12);
    bv.writeUInt32LE(packVersion(smaj, smin, spat ?? 0), 16);
    bv.writeUInt32LE(0, 20);
    commands.push(bv);
  }

  // Legacy LC_VERSION_MIN_IPHONEOS
  if (opts.legacyMinIos) {
    const vm = Buffer.alloc(16);
    vm.writeUInt32LE(0x25, 0);
    vm.writeUInt32LE(16, 4);
    const [maj, min, pat] = opts.legacyMinIos;
    vm.writeUInt32LE(packVersion(maj, min, pat ?? 0), 8);
    vm.writeUInt32LE(packVersion(13, 0, 0), 12);
    commands.push(vm);
  }

  // Linked dylibs
  for (const lib of opts.linkedDylibs ?? []) {
    const strBuf = Buffer.from(`${lib.path}\0`, 'utf8');
    const alignedSize = Math.ceil((24 + strBuf.length) / 8) * 8;
    const dl = Buffer.alloc(alignedSize);
    dl.writeUInt32LE(lib.cmd >>> 0, 0);
    dl.writeUInt32LE(alignedSize, 4);
    dl.writeUInt32LE(24, 8);
    strBuf.copy(dl, 24);
    commands.push(dl);
  }

  // LC_RPATH
  for (const rp of opts.rpaths ?? []) {
    const strBuf = Buffer.from(`${rp}\0`, 'utf8');
    const alignedSize = Math.ceil((12 + strBuf.length) / 8) * 8;
    const rc = Buffer.alloc(alignedSize);
    rc.writeUInt32LE(0x8000001c, 0);
    rc.writeUInt32LE(alignedSize, 4);
    rc.writeUInt32LE(12, 8);
    strBuf.copy(rc, 12);
    commands.push(rc);
  }

  // LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
  if (opts.encryption) {
    const encSize = is64 ? 24 : 20;
    const ec = Buffer.alloc(encSize);
    ec.writeUInt32LE(is64 ? 0x2c : 0x21, 0);
    ec.writeUInt32LE(encSize, 4);
    ec.writeUInt32LE(opts.encryption.cryptOffset, 8);
    ec.writeUInt32LE(opts.encryption.cryptSize, 12);
    ec.writeUInt32LE(opts.encryption.cryptId, 16);
    commands.push(ec);
  }

  // Placeholders for data-bearing commands: LC_SYMTAB, LC_FUNCTION_STARTS, LC_CODE_SIGNATURE
  const symCmdIdx = commands.length;
  const symCmd = Buffer.alloc(24);
  symCmd.writeUInt32LE(0x02, 0);
  symCmd.writeUInt32LE(24, 4);
  commands.push(symCmd);

  let fnCmdIdx = -1;
  if (opts.functionStartDeltas && opts.functionStartDeltas.length > 0) {
    fnCmdIdx = commands.length;
    const fnCmd = Buffer.alloc(16);
    fnCmd.writeUInt32LE(0x26, 0);
    fnCmd.writeUInt32LE(16, 4);
    commands.push(fnCmd);
  }

  let csCmdIdx = -1;
  if (opts.entitlementsXml) {
    csCmdIdx = commands.length;
    const csCmd = Buffer.alloc(16);
    csCmd.writeUInt32LE(0x1d, 0);
    csCmd.writeUInt32LE(16, 4);
    commands.push(csCmd);
  }

  const sizeofcmds = commands.reduce((s, c) => s + c.length, 0);
  let dataCursor = headerSize + sizeofcmds;
  const dataChunks: Buffer[] = [];

  // Symtab payload
  const symCount = opts.unstripped ? 40 : 6;
  const strSize = opts.unstripped ? 8192 : 128;
  const nlistSize = is64 ? 16 : 12;
  const nlistBuf = Buffer.alloc(symCount * nlistSize);
  for (let i = 0; i < symCount; i++) {
    nlistBuf.writeUInt32LE(i * 8, i * nlistSize);
    nlistBuf.writeUInt8(opts.unstripped ? (i % 2 === 0 ? 0x24 : 0x0e) : 0x01, i * nlistSize + 4);
  }
  const strBuf = Buffer.alloc(strSize, 0x61);
  commands[symCmdIdx]!.writeUInt32LE(dataCursor, 8);
  commands[symCmdIdx]!.writeUInt32LE(symCount, 12);
  commands[symCmdIdx]!.writeUInt32LE(dataCursor + nlistBuf.length, 16);
  commands[symCmdIdx]!.writeUInt32LE(strSize, 20);
  dataChunks.push(nlistBuf, strBuf);
  dataCursor += nlistBuf.length + strBuf.length;

  // Function starts ULEB128 payload
  if (fnCmdIdx !== -1 && opts.functionStartDeltas) {
    const fnBuf = Buffer.concat([
      ...opts.functionStartDeltas.map((d) => encodeUleb128(d)),
      Buffer.from([0x00]),
    ]);
    commands[fnCmdIdx]!.writeUInt32LE(dataCursor, 8);
    commands[fnCmdIdx]!.writeUInt32LE(fnBuf.length, 12);
    dataChunks.push(fnBuf);
    dataCursor += fnBuf.length;
  }

  // Code Signature SuperBlob with CSSLOT_ENTITLEMENTS
  if (csCmdIdx !== -1 && opts.entitlementsXml) {
    const xmlBytes = Buffer.from(opts.entitlementsXml, 'utf8');
    const entBlob = Buffer.alloc(8 + xmlBytes.length);
    entBlob.writeUInt32BE(0xfade7171, 0); // CSMAGIC_EMBEDDED_ENTITLEMENTS
    entBlob.writeUInt32BE(entBlob.length, 4);
    xmlBytes.copy(entBlob, 8);

    const superHdrLen = 12 + 8; // header(12) + 1 index entry(8)
    const superBlob = Buffer.alloc(superHdrLen + entBlob.length);
    superBlob.writeUInt32BE(0xfade0cc0, 0); // CSMAGIC_EMBEDDED_SIGNATURE
    superBlob.writeUInt32BE(superBlob.length, 4);
    superBlob.writeUInt32BE(1, 8); // count = 1
    superBlob.writeUInt32BE(5, 12); // CSSLOT_ENTITLEMENTS
    superBlob.writeUInt32BE(superHdrLen, 16);
    entBlob.copy(superBlob, superHdrLen);

    commands[csCmdIdx]!.writeUInt32LE(dataCursor, 8);
    commands[csCmdIdx]!.writeUInt32LE(superBlob.length, 12);
    dataChunks.push(superBlob);
    dataCursor += superBlob.length;
  }

  const hdr = Buffer.alloc(headerSize);
  hdr.writeUInt32LE(is64 ? 0xfeedfacf : 0xfeedface, 0);
  hdr.writeUInt32LE(opts.cpuType >>> 0, 4);
  hdr.writeUInt32LE((opts.cpuSubtype ?? 0) >>> 0, 8);
  hdr.writeUInt32LE(2, 12); // MH_EXECUTE
  hdr.writeUInt32LE(commands.length, 16);
  hdr.writeUInt32LE(sizeofcmds, 20);

  const minTotal = opts.bodySize ?? 64_000;
  const padLen = Math.max(0, minTotal - dataCursor);
  // Deterministic ~50% compressible padding (or high-entropy if encrypted)
  const pad = Buffer.alloc(padLen);
  let prng = (opts.cpuType ^ padLen ^ 0x13579bdf) >>> 0;
  const encrypted = opts.encryption && opts.encryption.cryptId !== 0;
  for (let i = 0; i < padLen; i++) {
    if (encrypted || (i & 0x1ff) < 0x100) {
      prng = (Math.imul(1664525, prng) + 1013904223) >>> 0;
      pad[i] = (prng >>> 24) & 0xff;
    } else {
      pad[i] = 0x90;
    }
  }

  return Buffer.concat([hdr, ...commands, ...dataChunks, pad]);
}

function buildFat64MachO(
  slices: Array<{ cpuType: number; cpuSubtype?: number; data: Buffer }>
): Buffer {
  const headerSize = 8 + slices.length * 32;
  const header = Buffer.alloc(headerSize);
  header.writeUInt32BE(0xcafebabf, 0); // FAT_MAGIC_64
  header.writeUInt32BE(slices.length, 4);

  let offset = 4096;
  const parts: Buffer[] = [header];
  let cursor = headerSize;

  slices.forEach((slice, idx) => {
    if (offset > cursor) {
      parts.push(Buffer.alloc(offset - cursor));
      cursor = offset;
    }
    const entryOff = 8 + idx * 32;
    header.writeUInt32BE(slice.cpuType >>> 0, entryOff);
    header.writeUInt32BE((slice.cpuSubtype ?? 0) >>> 0, entryOff + 4);
    header.writeBigUInt64BE(BigInt(offset), entryOff + 8);
    header.writeBigUInt64BE(BigInt(slice.data.length), entryOff + 16);
    header.writeUInt32BE(12, entryOff + 24);
    header.writeUInt32BE(0, entryOff + 28);

    parts.push(slice.data);
    cursor += slice.data.length;
    offset = Math.ceil(cursor / 4096) * 4096;
  });

  return Buffer.concat(parts);
}

function wrapCmsMobileProvision(plistXml: string): Buffer {
  // Realistic DER-like CMS prefix/suffix bytes surrounding the XML plist
  const prefix = Buffer.from([0x30, 0x82, 0x05, 0x00, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02]);
  const suffix = Buffer.from([0xa0, 0x82, 0x01, 0x00, 0xde, 0xad, 0xbe, 0xef]);
  return Buffer.concat([prefix, Buffer.from(plistXml, 'utf8'), suffix]);
}

function findUnderscoreKeys(obj: unknown, prefix = '', found: string[] = []): string[] {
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

describe('Deep CoreUI Assets.car parser', () => {
  it('parses CARHEADER, EXTENDED_METADATA, KEYFORMAT, FACETKEYS, APPEARANCEKEYS, and rich CTSI/ISTC renditions', () => {
    const car = buildRichAssetsCar({
      multiLeaf: true,
      renditions: [
        {
          facetName: 'HeroBanner',
          identifier: 10,
          scale: 3,
          idiom: 1, // phone
          appearance: 1, // UIAppearanceDark
          gamut: 1, // displayP3
          width: 1200,
          height: 800,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 4, // LZFSE
          payload: Buffer.alloc(60_000, 0x55),
        },
        {
          facetName: 'HeroBanner',
          identifier: 10,
          scale: 2,
          idiom: 1, // phone
          appearance: 0,
          gamut: 0,
          width: 800,
          height: 533,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 3, // LZVN
          payload: Buffer.alloc(35_000, 0x44),
        },
        {
          facetName: 'AppLogo',
          csiName: '', // test fallback to FACETKEYS Identifier mapping
          identifier: 11,
          scale: 3,
          idiom: 0, // universal
          width: 300,
          height: 300,
          pixelFormat4cc: 'GA8 ',
          chunkKind: 'MLEC',
          celmEncoding: 0, // RAW
          payload: Buffer.alloc(180_000, 0x22),
        },
        {
          facetName: 'LegacyBadge',
          identifier: 12,
          scale: 1,
          idiom: 1, // phone
          width: 64,
          height: 64,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 9, // HEVC
          payload: Buffer.alloc(4_000, 0x11),
        },
        {
          facetName: 'LegacyBadge',
          identifier: 12,
          scale: 2,
          idiom: 1, // phone sibling so 1x is genuinely 1x-legacy
          width: 128,
          height: 128,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 9, // HEVC
          payload: Buffer.alloc(8_000, 0x12),
        },
        {
          facetName: 'SingleScaleIllustration',
          identifier: 17,
          scale: 1,
          idiom: 0, // universal single-scale bitmap (no @2x/@3x sibling)
          width: 200,
          height: 200,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 4, // LZFSE
          payload: Buffer.alloc(6_000, 0x13),
        },
        {
          facetName: 'VectorIcon',
          identifier: 13,
          scale: 1,
          idiom: 0,
          width: 0,
          height: 0,
          pixelFormat4cc: 'PDF ',
          chunkKind: 'DWAR',
          uti: 'com.adobe.pdf',
          payload: Buffer.concat([Buffer.from('%PDF-1.7\n', 'ascii'), Buffer.alloc(8_000, 0x20)]),
        },
        {
          facetName: 'SvgGlyph',
          identifier: 14,
          scale: 1,
          idiom: 0,
          width: 0,
          height: 0,
          pixelFormat4cc: 'SVG ',
          chunkKind: 'DWAR',
          uti: 'public.svg-image',
          payload: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"></svg>'),
        },
        {
          facetName: 'TabletMap',
          identifier: 15,
          scale: 2,
          idiom: 2, // pad
          width: 1024,
          height: 768,
          pixelFormat4cc: 'ASTC',
          chunkKind: 'MLEC',
          celmEncoding: 7, // ASTC
          payload: Buffer.alloc(50_000, 0x77),
        },
        {
          facetName: 'PhotoCard',
          identifier: 16,
          scale: 3,
          idiom: 1,
          width: 900,
          height: 600,
          pixelFormat4cc: 'JPEG',
          chunkKind: 'DWAR',
          payload: Buffer.concat([Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(22_000, 0x88)]),
        },
      ],
    });

    const info = parseAssetsCar(car, 'Assets.car', Math.round(car.length * 0.8), car.length);
    expect(info.bomValid).toBe(true);
    expect(info.renditionCount).toBe(10);
    expect(info.parsedRenditionCount).toBe(10);
    expect(info.unparsedRenditionCount).toBe(0);
    expect(info.catalogOverheadBytes).toBeGreaterThan(0);
    expect(info.totalRenditionPayloadBytes).toBeGreaterThan(350_000);

    // Header & extended metadata
    expect(info.header?.coreUiVersion).toBe(860);
    expect(info.header?.storageVersion).toBe(17);
    expect(info.header?.schemaVersion).toBe(2);
    expect(info.header?.deploymentPlatform).toBe('ios');
    expect(info.header?.deploymentPlatformVersion).toBe('16.0');
    expect(info.header?.authoringTool).toContain('actool');

    // Individual rendition inspection
    const hero3x = info.namedAssets.find((r) => r.name === 'HeroBanner' && r.scale === 3)!;
    expect(hero3x).toBeDefined();
    expect(hero3x.idiom).toBe('phone');
    expect(hero3x.appearance).toBe('UIAppearanceDark');
    expect(hero3x.gamut).toBe('displayP3');
    expect(hero3x.width).toBe(1200);
    expect(hero3x.height).toBe(800);
    expect(hero3x.pixelFormat).toBe('ARGB');
    expect(hero3x.encoding).toBe('LZFSE');
    expect(hero3x.compressedPayloadSize).toBe(60_000);
    expect(hero3x.uncompressedPayloadSize).toBe(1200 * 800 * 4);
    expect(hero3x.thinningBucket).toBe('iphone-3x');

    const hero2x = info.namedAssets.find((r) => r.name === 'HeroBanner' && r.scale === 2)!;
    expect(hero2x.encoding).toBe('LZVN');
    expect(hero2x.thinningBucket).toBe('iphone-2x');

    // FACETKEYS Identifier fallback when CSI name is empty
    const appLogo = info.namedAssets.find((r) => r.name === 'AppLogo')!;
    expect(appLogo).toBeDefined();
    expect(appLogo.pixelFormat).toBe('GA8');
    expect(appLogo.encoding).toBe('RAW');
    expect(appLogo.uncompressedPayloadSize).toBe(300 * 300 * 2);

    const legacy = info.namedAssets.find((r) => r.name === 'LegacyBadge' && r.scale === 1)!;
    expect(legacy.encoding).toBe('HEVC');
    expect(legacy.thinningBucket).toBe('1x-legacy');

    const singleScale = info.namedAssets.find((r) => r.name === 'SingleScaleIllustration')!;
    expect(singleScale.scale).toBe(1);
    expect(singleScale.thinningBucket).toBe('universal');

    const pdf = info.namedAssets.find((r) => r.name === 'VectorIcon')!;
    expect(pdf.pixelFormat).toBe('PDF');
    expect(pdf.encoding).toBe('PDF');
    expect(pdf.thinningBucket).toBe('universal');

    const svg = info.namedAssets.find((r) => r.name === 'SvgGlyph')!;
    expect(svg.pixelFormat).toBe('SVG');
    expect(svg.encoding).toBe('SVG');

    const tablet = info.namedAssets.find((r) => r.name === 'TabletMap')!;
    expect(tablet.idiom).toBe('pad');
    expect(tablet.encoding).toBe('ASTC');
    expect(tablet.thinningBucket).toBe('ipad');

    const jpeg = info.namedAssets.find((r) => r.name === 'PhotoCard')!;
    expect(jpeg.encoding).toBe('JPEG');

    // Breakdown arrays have zero underscore keys
    expect(info.byEncoding?.some((e) => e.key === 'LZFSE')).toBe(true);
    expect(info.byScale?.some((e) => e.key === '3x')).toBe(true);
    expect(info.byIdiom?.some((e) => e.key === 'pad')).toBe(true);
    expect(findUnderscoreKeys(info)).toEqual([]);
  });

  it('gracefully skips unknown or truncated rendition records without crashing', () => {
    const car = buildRichAssetsCar({
      renditions: [
        {
          facetName: 'ValidAsset',
          identifier: 1,
          scale: 3,
          idiom: 1,
          width: 100,
          height: 100,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 8, // PALETTE_IMG
          payload: Buffer.alloc(2048, 0x10),
        },
      ],
      corruptRenditions: [
        Buffer.from('XXXX' + '0'.repeat(200), 'ascii'),
        Buffer.from('short', 'ascii'),
      ],
    });

    const info = parseAssetsCar(car, 'Assets.car', car.length, car.length);
    expect(info.bomValid).toBe(true);
    expect(info.parsedRenditionCount).toBe(1);
    expect(info.unparsedRenditionCount).toBe(2);
    expect(info.parseNote).toContain('Skipped 2 unrecognized rendition records');
    expect(info.namedAssets[0]?.name).toBe('ValidAsset');
    expect(info.namedAssets[0]?.encoding).toBe('PALETTE_IMG');
    expect(findUnderscoreKeys(info)).toEqual([]);
  });
});

describe('Deep Mach-O parser', () => {
  it('detects Apple Silicon arm64 simulator slices via LC_BUILD_VERSION and parses all deep load commands', () => {
    const entXml = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>application-identifier</key><string>TEAM9999.com.example.deep</string>
  <key>aps-environment</key><string>production</string>
  <key>com.apple.security.application-groups</key><array><string>group.com.example.deep</string></array>
  <key>get-task-allow</key><false/>
</dict></plist>`;

    const arm64Device = buildDeepMachO({
      cpuType: 0x0100000c,
      buildPlatform: 2, // PLATFORM_IOS
      minOs: [16, 4],
      sdk: [18, 2],
      textFileSize: 180_000,
      swiftSections: [
        { name: '__swift5_types', size: 12_000 },
        { name: '__swift5_reflstr', size: 24_000 },
        { name: '__swift5_fieldmd', size: 18_000 },
        { name: '__swift5_assocty', size: 4_000 },
        { name: '__swift5_proto', size: 2_000 },
        { name: '__swift5_protos', size: 1_500 },
      ],
      objcSections: [
        { name: '__objc_methname', size: 16_000 },
        { name: '__objc_classname', size: 3_000 },
        { name: '__objc_classlist', size: 4_000 },
        { name: '__objc_const', size: 22_000 },
      ],
      bitcodeSize: 30_000,
      linkedDylibs: [
        { path: '/System/Library/Frameworks/UIKit.framework/UIKit', cmd: 0x0c },
        { path: '@rpath/AnalyticsKit.framework/AnalyticsKit', cmd: 0x0c },
        { path: '@rpath/OptionalKit.framework/OptionalKit', cmd: 0x80000018 },
        { path: '@rpath/CoreReexport.framework/CoreReexport', cmd: 0x8000001f },
      ],
      rpaths: ['@executable_path/Frameworks', '@loader_path/../../Frameworks'],
      encryption: { cryptOffset: 16384, cryptSize: 163_616, cryptId: 0 },
      entitlementsXml: entXml,
      functionStartDeltas: [4096, 64, 128, 300, 1024, 512],
      unstripped: true,
      bodySize: 240_000,
    });

    const arm64Sim = buildDeepMachO({
      cpuType: 0x0100000c, // CPU_TYPE_ARM64 — Apple Silicon simulator!
      buildPlatform: 7, // PLATFORM_IOSSIMULATOR
      minOs: [16, 4],
      sdk: [18, 2],
      textFileSize: 90_000,
      bodySize: 110_000,
    });

    const fat = buildFatMachO([
      { cpuType: 0x0100000c, data: arm64Device },
      { cpuType: 0x0100000c, data: arm64Sim },
    ]);

    const parsed = parseMachO(fat, 'DeepApp', Math.round(fat.length * 0.6))!;
    expect(parsed.isFat).toBe(true);
    expect(parsed.architectures).toHaveLength(2);

    const dev = parsed.architectures[0]!;
    expect(dev.arch).toBe('arm64');
    expect(dev.platform).toBe('iOS');
    expect(dev.platformId).toBe(2);
    expect(dev.minOsVersion).toBe('16.4');
    expect(dev.sdkVersion).toBe('18.2');
    expect(dev.isSimulator).toBe(false);
    expect(dev.isSimulatorOrLegacy).toBe(false);

    // Linked libraries & rpaths
    expect(dev.linkedLibraries).toEqual([
      { path: '/System/Library/Frameworks/UIKit.framework/UIKit', kind: 'load' },
      { path: '@rpath/AnalyticsKit.framework/AnalyticsKit', kind: 'load' },
      { path: '@rpath/CoreReexport.framework/CoreReexport', kind: 'reexport' },
      { path: '@rpath/OptionalKit.framework/OptionalKit', kind: 'weak' },
    ]);
    expect(dev.rpaths).toEqual(['@executable_path/Frameworks', '@loader_path/../../Frameworks']);

    // Encryption info
    expect(dev.encryption).toEqual({
      cryptId: 0,
      cryptOffset: 16384,
      cryptSize: 163_616,
      isEncrypted: false,
    });
    expect(dev.encryptedTextBytes).toBe(163_616);

    // Code signature entitlements
    expect(dev.codeSignature?.hasEntitlements).toBe(true);
    expect(dev.codeSignature?.entitlements).toEqual([
      { key: 'application-identifier', value: 'TEAM9999.com.example.deep' },
      { key: 'aps-environment', value: 'production' },
      { key: 'com.apple.security.application-groups', value: ['group.com.example.deep'] },
      { key: 'get-task-allow', value: false },
    ]);

    // Function starts (6 ULEB128 deltas)
    expect(dev.functionCount).toBe(6);
    expect(dev.functionStartsSize).toBeGreaterThan(0);

    // Swift & ObjC metadata sections + bitcode
    expect(dev.swiftMetadataSize).toBe(61_500);
    expect(dev.swiftSections).toHaveLength(6);
    expect(dev.objcMetadataSize).toBe(45_000);
    expect(dev.objcSections).toHaveLength(4);
    expect(dev.hasBitcode).toBe(true);
    expect(dev.bitcodeSize).toBe(30_000);
    expect(dev.sectionBuckets?.codeBytes).toBe(180_000);
    expect(dev.sectionBuckets?.swiftMetadataBytes).toBe(61_500);
    expect(dev.sectionBuckets?.objcMetadataBytes).toBe(45_000);
    expect(dev.sectionBuckets?.bitcodeBytes).toBe(30_000);

    // Apple Silicon arm64 simulator slice detection!
    const sim = parsed.architectures[1]!;
    expect(sim.arch).toBe('arm64');
    expect(sim.platform).toBe('iOSSimulator');
    expect(sim.platformId).toBe(7);
    expect(sim.isSimulator).toBe(true);
    expect(sim.isSimulatorOrLegacy).toBe(true);

    expect(findUnderscoreKeys(parsed)).toEqual([]);
  });

  it('parses 32-bit thin Mach-O (LC_VERSION_MIN_IPHONEOS + LC_ENCRYPTION_INFO) and FAT_MAGIC_64', () => {
    const thin32 = buildDeepMachO({
      is64Bit: false,
      cpuType: 0x0000000c, // CPU_TYPE_ARM
      cpuSubtype: 9, // armv7
      legacyMinIos: [12, 4, 1],
      encryption: { cryptOffset: 4096, cryptSize: 32_768, cryptId: 1 },
      unstripped: true,
      bodySize: 48_000,
    });
    const parsed32 = parseMachO(thin32, 'Legacy32', 40_000)!;
    expect(parsed32.isFat).toBe(false);
    const a32 = parsed32.architectures[0]!;
    expect(a32.is64Bit).toBe(false);
    expect(a32.arch).toBe('armv7');
    expect(a32.platform).toBe('iOS');
    expect(a32.minOsVersion).toBe('12.4.1');
    expect(a32.isSimulatorOrLegacy).toBe(true);
    expect(a32.encryption?.isEncrypted).toBe(true);
    expect(a32.encryption?.cryptSize).toBe(32_768);
    expect(a32.isUnstripped).toBe(true);

    const fat64 = buildFat64MachO([
      {
        cpuType: 0x0100000c,
        cpuSubtype: 0,
        data: buildDeepMachO({ cpuType: 0x0100000c, buildPlatform: 2, bodySize: 40_000 }),
      },
      {
        cpuType: 0x0100000c,
        cpuSubtype: 2,
        data: buildDeepMachO({ cpuType: 0x0100000c, cpuSubtype: 2, buildPlatform: 2, bodySize: 40_000 }),
      },
    ]);
    const parsed64 = parseMachO(fat64, 'Universal64', 50_000)!;
    expect(parsed64.isFat).toBe(true);
    expect(parsed64.architectures.map((a) => a.arch)).toEqual(['arm64', 'arm64e']);
  });

  it('rejects Java .class files sharing 0xCAFEBABE magic', () => {
    const javaClass = Buffer.alloc(64);
    javaClass.writeUInt32BE(0xcafebabe, 0);
    javaClass.writeUInt16BE(0, 4); // minor version
    javaClass.writeUInt16BE(61, 6); // Java 17 major version (looks like nfat=61 > 32)
    expect(isMachOBuffer(javaClass)).toBe(false);
    expect(parseMachO(javaClass, 'Main.class', 64)).toBeNull();
  });
});

describe('embedded.mobileprovision parser', () => {
  it('classifies development, ad-hoc, app-store, and enterprise profiles accurately', () => {
    const devBuf = wrapCmsMobileProvision(`<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Name</key><string>iOS Team Provisioning Profile</string>
  <key>UUID</key><string>11111111-2222-3333-4444-555555555555</string>
  <key>TeamName</key><string>Acme Corp</string>
  <key>TeamIdentifier</key><array><string>ABCDE12345</string></array>
  <key>CreationDate</key><date>2026-01-01T00:00:00Z</date>
  <key>ExpirationDate</key><date>2027-01-01T00:00:00Z</date>
  <key>ProvisionedDevices</key><array><string>UDID-1</string><string>UDID-2</string></array>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>ABCDE12345.com.acme.dev</string>
    <key>get-task-allow</key><true/>
    <key>aps-environment</key><string>development</string>
  </dict>
</dict></plist>`);

    const dev = parseMobileProvision(devBuf)!;
    expect(dev.profileType).toBe('development');
    expect(dev.teamId).toBe('ABCDE12345');
    expect(dev.teamName).toBe('Acme Corp');
    expect(dev.appId).toBe('ABCDE12345.com.acme.dev');
    expect(dev.provisionedDeviceCount).toBe(2);
    expect(dev.expirationDate).toBe('2027-01-01T00:00:00.000Z');
    expect(dev.entitlements).toHaveLength(3);

    const adHocBuf = wrapCmsMobileProvision(`<plist version="1.0"><dict>
  <key>Name</key><string>AdHoc Profile</string>
  <key>TeamIdentifier</key><array><string>ABCDE12345</string></array>
  <key>ProvisionedDevices</key><array><string>UDID-1</string></array>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>ABCDE12345.com.acme.adhoc</string>
    <key>get-task-allow</key><false/>
  </dict>
</dict></plist>`);
    expect(parseMobileProvision(adHocBuf)?.profileType).toBe('ad-hoc');

    const appStoreBuf = wrapCmsMobileProvision(`<plist version="1.0"><dict>
  <key>Name</key><string>App Store Dist</string>
  <key>TeamIdentifier</key><array><string>ABCDE12345</string></array>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>ABCDE12345.com.acme.prod</string>
    <key>beta-reports-active</key><true/>
  </dict>
</dict></plist>`);
    expect(parseMobileProvision(appStoreBuf)?.profileType).toBe('app-store');

    const enterpriseBuf = wrapCmsMobileProvision(`<plist version="1.0"><dict>
  <key>Name</key><string>In-House Dist</string>
  <key>TeamIdentifier</key><array><string>ENT9999999</string></array>
  <key>ProvisionsAllDevices</key><true/>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>ENT9999999.com.acme.internal</string>
  </dict>
</dict></plist>`);
    const ent = parseMobileProvision(enterpriseBuf)!;
    expect(ent.profileType).toBe('enterprise');
    expect(ent.provisionsAllDevices).toBe(true);

    expect(parseMobileProvision(Buffer.from('not a provisioning profile'))).toBeNull();
  });
});

describe('End-to-end deep iOS analysis, thinning, and FairPlay estimation', () => {
  it('wires deep Mach-O, Assets.car thinning, mobileprovision, arm64-sim rule, and FairPlay estimation', () => {
    const infoPlist = buildBinaryPlist({
      CFBundleDisplayName: 'DeepIosApp',
      CFBundleIdentifier: 'com.example.deepios',
      CFBundleShortVersionString: '3.0.0',
      CFBundleVersion: '300',
      MinimumOSVersion: '16.0',
      CFBundleExecutable: 'DeepIosApp',
    });

    const arm64Dev = buildDeepMachO({
      cpuType: 0x0100000c,
      buildPlatform: 2,
      minOs: [16, 0],
      sdk: [18, 0],
      textFileSize: 200_000,
      encryption: { cryptOffset: 16384, cryptSize: 183_616, cryptId: 0 },
      linkedDylibs: [{ path: '@rpath/CoreKit.framework/CoreKit', cmd: 0x0c }],
      rpaths: ['@executable_path/Frameworks'],
      functionStartDeltas: [4096, 128, 256],
      unstripped: false,
      bodySize: 220_000,
    });
    const arm64Sim = buildDeepMachO({
      cpuType: 0x0100000c,
      buildPlatform: 7, // Apple Silicon simulator slice!
      minOs: [16, 0],
      textFileSize: 120_000,
      unstripped: false,
      bodySize: 140_000,
    });
    const fatBinary = buildFatMachO([
      { cpuType: 0x0100000c, data: arm64Dev },
      { cpuType: 0x0100000c, data: arm64Sim },
    ]);

    const assetsCar = buildRichAssetsCar({
      renditions: [
        {
          facetName: 'Splash',
          identifier: 1,
          scale: 3,
          idiom: 1,
          width: 1170,
          height: 2532,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 4,
          payload: Buffer.alloc(60_000, 0xaa),
        },
        {
          facetName: 'Splash',
          identifier: 1,
          scale: 2, // thinned away because @3x sibling exists
          idiom: 1,
          width: 750,
          height: 1334,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 4,
          payload: Buffer.alloc(40_000, 0xbb),
        },
        {
          facetName: 'PadBg',
          identifier: 2,
          scale: 2,
          idiom: 2, // iPad — thinned away for iPhone target
          width: 2048,
          height: 1536,
          pixelFormat4cc: 'ARGB',
          chunkKind: 'MLEC',
          celmEncoding: 4,
          payload: Buffer.alloc(50_000, 0xcc),
        },
      ],
    });

    const provision = wrapCmsMobileProvision(`<plist version="1.0"><dict>
  <key>Name</key><string>DeepIosApp Store</string>
  <key>TeamIdentifier</key><array><string>TEAM123456</string></array>
  <key>ExpirationDate</key><date>2027-06-01T00:00:00Z</date>
  <key>Entitlements</key><dict>
    <key>application-identifier</key><string>TEAM123456.com.example.deepios</string>
    <key>beta-reports-active</key><true/>
  </dict>
</dict></plist>`);

    const unencryptedIpa = path.join(tmpDir, 'deep-unencrypted.ipa');
    fs.writeFileSync(
      unencryptedIpa,
      buildZip([
        { path: 'Payload/DeepIosApp.app/Info.plist', data: infoPlist },
        { path: 'Payload/DeepIosApp.app/DeepIosApp', data: fatBinary },
        { path: 'Payload/DeepIosApp.app/Assets.car', data: assetsCar, compress: false },
        { path: 'Payload/DeepIosApp.app/embedded.mobileprovision', data: provision },
      ])
    );

    const report = analyzeBundle(unencryptedIpa);
    expect(report.complete).toBe(true);
    expect(report.ios?.provisioningProfile?.profileType).toBe('app-store');
    expect(report.ios?.provisioningProfile?.teamId).toBe('TEAM123456');
    expect(report.ios?.isEncrypted).toBe(false);
    expect(report.ios?.fairplayEstimateApplied).toBe(true);
    expect(report.sizes.fairplayOverheadBytes).toBeGreaterThan(0);
    expect(report.sizes.rawDownloadSize).toBeDefined();
    expect(report.sizes.downloadSize).toBe(
      report.sizes.rawDownloadSize! + report.sizes.fairplayOverheadBytes!
    );

    // Assets.car thinning subtracted @2x Splash + PadBg (~90 KB)
    expect(report.ios?.estimatedAssetsCarThinningSavings?.installBytes).toBeGreaterThanOrEqual(90_000);
    expect(report.ios?.estimatedAssetsCarThinningSavings?.downloadBytes).toBeGreaterThanOrEqual(90_000);

    // Apple Silicon arm64 simulator slice caught by unused-macho-slices rule!
    const sliceFinding = report.audit.findings.find(
      (f) => f.ruleId === 'binary/unused-macho-slices'
    );
    expect(sliceFinding).toBeDefined();
    expect(sliceFinding!.title).toContain('arm64-simulator');
    expect(sliceFinding!.files[0]?.detail).toContain('iOSSimulator');

    // Zero underscore keys anywhere in JSON report
    expect(findUnderscoreKeys(JSON.parse(JSON.stringify(report)))).toEqual([]);

    // CLI --no-fairplay-estimate disables FairPlay overhead
    let cliOut = '';
    const cliCode = runCli(['inspect', unencryptedIpa, '--no-fairplay-estimate', '--json'], {
      cwd: tmpDir,
      stdout: (t) => {
        cliOut += t;
      },
      stderr: () => {},
    });
    expect(cliCode).toBe(0);
    const cliReport = JSON.parse(cliOut);
    expect(cliReport.sizes.fairplayOverheadBytes).toBe(0);
    expect(cliReport.sizes.downloadSize).toBe(cliReport.sizes.rawDownloadSize);
    expect(cliReport.ios.fairplayEstimateApplied).toBe(false);

    // CLI --thin-for universal disables Mach-O and Assets.car thinning
    const universalReport = analyzeBundle(unencryptedIpa, {
      fairplayEstimate: false,
      thinFor: 'universal',
    });
    expect(universalReport.ios?.estimatedAssetsCarThinningSavings?.installBytes).toBe(0);
    expect(universalReport.sizes.installSize).toBe(universalReport.sizes.totalUncompressedSize);

    // Already-encrypted App Store binary (cryptId = 1) adds 0 FairPlay overhead
    const encryptedBin = buildDeepMachO({
      cpuType: 0x0100000c,
      buildPlatform: 2,
      textFileSize: 160_000,
      encryption: { cryptOffset: 16384, cryptSize: 143_616, cryptId: 1 },
      unstripped: false,
      bodySize: 180_000,
    });
    const encryptedIpa = path.join(tmpDir, 'deep-encrypted.ipa');
    fs.writeFileSync(
      encryptedIpa,
      buildZip([
        { path: 'Payload/DeepIosApp.app/Info.plist', data: infoPlist },
        { path: 'Payload/DeepIosApp.app/DeepIosApp', data: encryptedBin },
      ])
    );
    const encReport = analyzeBundle(encryptedIpa);
    expect(encReport.ios?.isEncrypted).toBe(true);
    expect(encReport.ios?.fairplayEstimateApplied).toBe(false);
    expect(encReport.sizes.fairplayOverheadBytes).toBe(0);
    expect(encReport.sizes.downloadSize).toBe(encReport.sizes.rawDownloadSize);
  });

  it('degrades gracefully via skippedChecks on corrupt Assets.car and mobileprovision', () => {
    const infoPlist = buildBinaryPlist({
      CFBundleDisplayName: 'CorruptCarApp',
      CFBundleIdentifier: 'com.example.corrupt',
      CFBundleExecutable: 'CorruptCarApp',
    });
    const bin = buildDeepMachO({
      cpuType: 0x0100000c,
      buildPlatform: 2,
      unstripped: false,
      bodySize: 40_000,
    });
    const badIpa = path.join(tmpDir, 'corrupt-meta.ipa');
    fs.writeFileSync(
      badIpa,
      buildZip([
        { path: 'Payload/CorruptCarApp.app/Info.plist', data: infoPlist },
        { path: 'Payload/CorruptCarApp.app/CorruptCarApp', data: bin },
        { path: 'Payload/CorruptCarApp.app/Assets.car', data: Buffer.alloc(600, 0xff) },
        { path: 'Payload/CorruptCarApp.app/embedded.mobileprovision', data: Buffer.from('garbage') },
      ])
    );

    const report = analyzeBundle(badIpa);
    expect(report.complete).toBe(false);
    expect(report.skippedChecks.some((c) => c.check === 'ios/assets-car')).toBe(true);
    expect(report.skippedChecks.some((c) => c.check === 'ios/mobileprovision')).toBe(true);
    expect(report.ios?.assetsCars[0]?.bomValid).toBe(false);
    expect(report.ios?.provisioningProfile).toBeUndefined();
  });
});
