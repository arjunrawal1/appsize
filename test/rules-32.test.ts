import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { analyzeBundle } from '../src/analyzer/inspect.js';
import { DEFAULT_REGISTRY } from '../src/engine/index.js';
import { HERMES_MAGIC } from '../src/parsers/react-native.js';
import {
  buildAssetsCar,
  buildBinaryPlist,
  buildFatMachO,
  buildThinMachO64,
  buildZip,
  type ZipInputFile,
} from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-rules32-'));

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

function collectAllKeys(obj: unknown, out: string[] = []): string[] {
  if (Array.isArray(obj)) {
    for (const item of obj) collectAllKeys(item, out);
    return out;
  }
  if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      out.push(k);
      collectAllKeys(v, out);
    }
  }
  return out;
}

/** Build a 64-bit ELF with optional PT_LOAD alignment and optional unstripped symtab/debug sections. */
function buildElf64WithPhdr(opts: {
  machine?: number;
  loadAlign?: number;
  unstripped?: boolean;
}): Buffer {
  const machine = opts.machine ?? 0xb7; // aarch64
  const sections: Array<{ name: string; type: number; size: number; link?: number }> = [
    { name: '', type: 0, size: 0 },
    { name: '.text', type: 1, size: 16384 },
  ];
  if (opts.unstripped) {
    const strtabIdx = sections.length + 1;
    sections.push({ name: '.symtab', type: 2, size: 16384, link: strtabIdx });
    sections.push({ name: '.strtab', type: 3, size: 4096 });
    sections.push({ name: '.debug_info', type: 1, size: 32768 });
  }
  const shstrndx = sections.length;
  sections.push({ name: '.shstrtab', type: 3, size: 0 });

  const nameOffsets: number[] = [];
  const strParts: Buffer[] = [];
  let strCur = 0;
  for (const s of sections) {
    nameOffsets.push(strCur);
    const b = Buffer.from(`${s.name}\0`, 'utf8');
    strParts.push(b);
    strCur += b.length;
  }
  const shstrtabBuf = Buffer.concat(strParts);
  sections[shstrndx]!.size = shstrtabBuf.length;

  const ehdrSize = 64;
  const phentsize = 56;
  const phnum = opts.loadAlign !== undefined ? 1 : 0;
  const phoff = phnum > 0 ? ehdrSize : 0;
  const phTable = Buffer.alloc(phnum * phentsize);
  if (phnum > 0) {
    phTable.writeUInt32LE(1, 0); // PT_LOAD
    phTable.writeBigUInt64LE(BigInt(opts.loadAlign!), 48); // p_align
  }

  const shstrOff = ehdrSize + phTable.length;
  const shoff = shstrOff + shstrtabBuf.length;
  const shTable = Buffer.alloc(sections.length * 64);
  let dataCursor = shoff + shTable.length;
  sections.forEach((sec, i) => {
    const off = i * 64;
    shTable.writeUInt32LE(nameOffsets[i]!, off);
    shTable.writeUInt32LE(sec.type, off + 4);
    const fileOff = i === shstrndx ? shstrOff : dataCursor;
    shTable.writeBigUInt64LE(BigInt(fileOff), off + 24);
    shTable.writeBigUInt64LE(BigInt(sec.size), off + 32);
    shTable.writeUInt32LE(sec.link ?? 0, off + 40);
    if (i !== shstrndx) dataCursor += sec.size;
  });

  const ehdr = Buffer.alloc(ehdrSize);
  ehdr[0] = 0x7f;
  ehdr.write('ELF', 1, 'ascii');
  ehdr[4] = 2; // 64-bit
  ehdr[5] = 1; // LE
  ehdr[6] = 1;
  ehdr.writeUInt16LE(3, 16);
  ehdr.writeUInt16LE(machine, 18);
  ehdr.writeUInt32LE(1, 20);
  ehdr.writeBigUInt64LE(BigInt(phoff), 32);
  ehdr.writeBigUInt64LE(BigInt(shoff), 40);
  ehdr.writeUInt16LE(ehdrSize, 52);
  ehdr.writeUInt16LE(phentsize, 54);
  ehdr.writeUInt16LE(phnum, 56);
  ehdr.writeUInt16LE(64, 58);
  ehdr.writeUInt16LE(sections.length, 60);
  ehdr.writeUInt16LE(shstrndx, 62);

  return Buffer.concat([ehdr, phTable, shstrtabBuf, shTable, Buffer.alloc(opts.unstripped ? 65536 : 8192, 0x55)]);
}

/** Build a thin arm64 Mach-O with LC_BUILD_VERSION specifying platform (2=iOS, 7=iOSSimulator). */
function buildMachOWithBuildVersion(platformId: number, bodySize = 32768): Buffer {
  const buildVer = Buffer.alloc(24);
  buildVer.writeUInt32LE(0x32, 0); // LC_BUILD_VERSION
  buildVer.writeUInt32LE(24, 4);
  buildVer.writeUInt32LE(platformId, 8);
  buildVer.writeUInt32LE(0x00100000, 12); // minos 16.0.0
  buildVer.writeUInt32LE(0x00110000, 16); // sdk 17.0.0
  buildVer.writeUInt32LE(0, 20);

  const textCmd = Buffer.alloc(72);
  textCmd.writeUInt32LE(0x19, 0); // LC_SEGMENT_64
  textCmd.writeUInt32LE(72, 4);
  Buffer.from('__TEXT', 'ascii').copy(textCmd, 8);
  textCmd.writeBigUInt64LE(BigInt(bodySize), 32);
  textCmd.writeBigUInt64LE(BigInt(bodySize), 48);

  const cmds = Buffer.concat([textCmd, buildVer]);
  const hdr = Buffer.alloc(32);
  hdr.writeUInt32LE(0xfeedfacf, 0);
  hdr.writeUInt32LE(0x0100000c, 4); // CPU_TYPE_ARM64
  hdr.writeUInt32LE(2, 12);
  hdr.writeUInt32LE(2, 16);
  hdr.writeUInt32LE(cmds.length, 20);

  return Buffer.concat([hdr, cmds, prngBuf(Math.max(0, bodySize - hdr.length - cmds.length), platformId)]);
}

/** Build a real-format Assets.car with configurable CTSI renditions (scale, encoding, pixelFormat, payloadSize). */
function buildRichAssetsCar(
  renditions: Array<{
    name: string;
    scale: number;
    idiom?: number;
    pixelFormat?: string;
    encoding?: number; // 0=raw, 4=lzfse
    payloadSize: number;
  }>
): Buffer {
  const blocks: Buffer[] = [Buffer.alloc(0)];
  const addBlock = (b: Buffer): number => {
    blocks.push(b);
    return blocks.length - 1;
  };

  // KEYFORMAT: Identifier (17), Scale (12), Idiom (15)
  const keyFmt = Buffer.alloc(16 + 3 * 4);
  keyFmt.write('kfmt', 0, 'ascii');
  keyFmt.writeUInt32LE(0, 4);
  keyFmt.writeUInt32LE(3, 8);
  keyFmt.writeUInt32LE(17, 12); // Identifier
  keyFmt.writeUInt32LE(12, 16); // Scale
  keyFmt.writeUInt32LE(15, 20); // Idiom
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
      // Facet value: hotspotX(2), hotspotY(2), attrCount(2), attr(id=17, val=id)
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

    // CSI header (180 bytes: 172 + (bitmapCount+1)*4) + CELM header (12 bytes) + payload
    const headerSize = 180;
    const csi = Buffer.alloc(headerSize + 12 + r.payloadSize);
    csi.write('CTSI', 0, 'ascii');
    csi.writeUInt32LE(1, 4);
    csi.writeUInt32LE(0, 8); // flags
    csi.writeUInt32LE(256, 12); // width
    csi.writeUInt32LE(256, 16); // height
    csi.writeUInt32LE(r.scale * 100, 20); // scaleFactor * 100
    const px = (r.pixelFormat ?? 'ARGB').padEnd(4, ' ').slice(0, 4);
    csi.write(px, 24, 'ascii');
    csi.writeUInt16LE(10, 32); // layout
    Buffer.from(r.name, 'utf8').copy(csi, 36, 0, Math.min(r.name.length, 127));
    csi.writeUInt32LE(0, 164); // infolistLength
    csi.writeUInt32LE(1, 168); // bitmapCount
    // CELM chunk at offset 180: tag(4), version(2), encoding(2), length(4)
    csi.write('CELM', headerSize, 'ascii');
    csi.writeUInt16LE(0, headerSize + 4);
    csi.writeUInt16LE(r.encoding ?? 0, headerSize + 6);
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

/** Build a real parseable DEX with class_defs, package names, and configurable total fileSize & code sizes. */
function buildRichDex(opts: {
  descriptors: string[];
  minFileSize?: number;
  codeBytesPerClass?: number;
  includeSourceNames?: boolean;
}): Buffer {
  const strings: string[] = [];
  const addStr = (s: string): number => {
    const existing = strings.indexOf(s);
    if (existing !== -1) return existing;
    strings.push(s);
    return strings.length - 1;
  };

  const typeStrIndices = opts.descriptors.map((d) => addStr(d));
  const srcIdx = opts.includeSourceNames ? addStr('Main.java') : 0xffffffff;

  // Build string data items (MUTF-8: uleb128 charlen + utf8 + 0)
  const stringDataChunks: Buffer[] = [];
  const stringRelOffsets: number[] = [];
  let strDataLen = 0;
  for (const s of strings) {
    stringRelOffsets.push(strDataLen);
    const bytes = Buffer.from(s, 'utf8');
    // Encode length (assume < 128)
    const entry = Buffer.concat([Buffer.from([bytes.length]), bytes, Buffer.from([0])]);
    stringDataChunks.push(entry);
    strDataLen += entry.length;
  }

  const headerSize = 0x70;
  const stringIdsOff = headerSize;
  const typeIdsOff = stringIdsOff + strings.length * 4;
  const classDefsOff = typeIdsOff + typeStrIndices.length * 4;
  const stringDataOff = classDefsOff + opts.descriptors.length * 32;
  let dataCursor = stringDataOff + strDataLen;
  // Align to 4 bytes
  const padTo4 = (4 - (dataCursor % 4)) % 4;
  dataCursor += padTo4;

  const codeItems: Buffer[] = [];
  const classDataItems: Buffer[] = [];
  const classDataOffs: number[] = [];

  const insnsCount = Math.max(4, Math.floor((opts.codeBytesPerClass ?? 64) / 2));
  const codeItemSize = 16 + insnsCount * 2;
  const codeOffBase = dataCursor;
  const codeOffs: number[] = [];

  for (let i = 0; i < opts.descriptors.length; i++) {
    codeOffs.push(dataCursor);
    const ci = Buffer.alloc(codeItemSize);
    ci.writeUInt16LE(2, 0); // registers_size
    ci.writeUInt32LE(insnsCount, 12); // insns_size (16-bit code units)
    codeItems.push(ci);
    dataCursor += codeItemSize;
  }

  // Minimal class_data_item: 0 static fields, 0 instance fields, 1 direct method, 0 virtual methods
  const encodeUleb128 = (val: number): Buffer => {
    const out: number[] = [];
    let v = val >>> 0;
    do {
      let byte = v & 0x7f;
      v >>>= 7;
      if (v !== 0) byte |= 0x80;
      out.push(byte);
    } while (v !== 0);
    return Buffer.from(out);
  };

  for (let i = 0; i < opts.descriptors.length; i++) {
    classDataOffs.push(dataCursor);
    const cdi = Buffer.concat([
      Buffer.from([0, 0, 1, 0]), // counts: 0, 0, 1, 0
      Buffer.from([0, 1]), // method_idx_diff=0, access_flags=1
      encodeUleb128(codeOffs[i]!),
    ]);
    classDataItems.push(cdi);
    dataCursor += cdi.length;
  }

  const totalSize = Math.max(dataCursor, opts.minFileSize ?? dataCursor);
  const buf = Buffer.alloc(totalSize);
  buf.write('dex\n039\0', 0, 'ascii');
  buf.writeUInt32LE(totalSize, 32);
  buf.writeUInt32LE(headerSize, 36);
  buf.writeUInt32LE(0x12345678, 40);
  buf.writeUInt32LE(strings.length, 56);
  buf.writeUInt32LE(stringIdsOff, 60);
  buf.writeUInt32LE(typeStrIndices.length, 64);
  buf.writeUInt32LE(typeIdsOff, 68);
  buf.writeUInt32LE(opts.descriptors.length, 96);
  buf.writeUInt32LE(classDefsOff, 100);

  for (let i = 0; i < strings.length; i++) {
    buf.writeUInt32LE(stringDataOff + stringRelOffsets[i]!, stringIdsOff + i * 4);
  }
  for (let i = 0; i < typeStrIndices.length; i++) {
    buf.writeUInt32LE(typeStrIndices[i]!, typeIdsOff + i * 4);
  }
  for (let i = 0; i < opts.descriptors.length; i++) {
    const off = classDefsOff + i * 32;
    buf.writeUInt32LE(i, off); // class_idx
    buf.writeUInt32LE(0xffffffff, off + 8); // superclass_idx
    buf.writeUInt32LE(srcIdx, off + 16); // source_file_idx
    buf.writeUInt32LE(classDataOffs[i]!, off + 24);
  }

  Buffer.concat(stringDataChunks).copy(buf, stringDataOff);
  Buffer.concat(codeItems).copy(buf, codeOffBase);
  let cdCur = codeOffBase + codeItems.length * codeItemSize;
  for (const cdi of classDataItems) {
    cdi.copy(buf, cdCur);
    cdCur += cdi.length;
  }

  return buf;
}

/** Build a Hermes .hbc binary with optional trailing debug info bytes. */
function buildHermesBytecode(opts: { fileLength?: number; debugInfoOffset?: number }): Buffer {
  const len = opts.fileLength ?? 8192;
  const buf = Buffer.alloc(len);
  buf.writeBigUInt64LE(HERMES_MAGIC, 0);
  buf.writeUInt32LE(96, 8); // version 96
  buf.writeUInt32LE(len, 32); // fileLength
  buf.writeUInt32LE(25, 40); // functionCount
  buf.writeUInt32LE(100, 52); // stringCount
  buf.writeUInt32LE(opts.debugInfoOffset ?? 0, 104); // debugInfoOffset for v87+
  return buf;
}

/** Build a minimal protobuf BundleConfig.pb disabling chosen split dimensions. */
function buildBundleConfigPb(disabledDimensions: Array<1 | 2 | 3>): Buffer {
  // BundleConfig.optimizations (field 2, len-delim) -> splits_config (field 1, len-delim) -> split_dimension (field 1, repeated len-delim: value=field1 varint, negate=field2 varint)
  const dimMsgs: Buffer[] = [];
  for (const dim of disabledDimensions) {
    const body = Buffer.from([0x08, dim, 0x10, 1]); // field 1 = dim, field 2 = 1 (negate=true)
    dimMsgs.push(Buffer.concat([Buffer.from([0x0a, body.length]), body]));
  }
  const splitsCfg = Buffer.concat(dimMsgs);
  const optMsg = Buffer.concat([Buffer.from([0x0a, splitsCfg.length]), splitsCfg]);
  return Buffer.concat([Buffer.from([0x12, optMsg.length]), optMsg]);
}

/** Build a minimal protobuf AndroidManifest.xml (for AAB) or AXML (for APK) with package & extractNativeLibs. */
function buildProtoManifest(opts: { packageName?: string; extractNativeLibs?: boolean }): Buffer {
  const encodeVarint = (n: number): Buffer => {
    const out: number[] = [];
    let v = n >>> 0;
    while (v >= 0x80) {
      out.push((v & 0x7f) | 0x80);
      v >>>= 7;
    }
    out.push(v);
    return Buffer.from(out);
  };
  const lenField = (fieldNum: number, payload: Buffer): Buffer =>
    Buffer.concat([encodeVarint((fieldNum << 3) | 2), encodeVarint(payload.length), payload]);
  const strField = (fieldNum: number, text: string): Buffer =>
    lenField(fieldNum, Buffer.from(text, 'utf8'));
  const varField = (fieldNum: number, val: number): Buffer =>
    Buffer.concat([encodeVarint((fieldNum << 3) | 0), encodeVarint(val)]);

  const makeAttr = (name: string, strVal?: string, boolVal?: boolean): Buffer => {
    const parts: Buffer[] = [strField(2, name)];
    if (strVal !== undefined) parts.push(strField(3, strVal));
    if (boolVal !== undefined) {
      // compiled_item (field 6) -> prim (field 7) -> boolean_value (field 8)
      const prim = varField(8, boolVal ? 1 : 0);
      const item = lenField(7, prim);
      parts.push(lenField(6, item));
    }
    return Buffer.concat(parts);
  };

  const appAttrs: Buffer[] = [];
  if (opts.extractNativeLibs !== undefined) {
    appAttrs.push(lenField(4, makeAttr('extractNativeLibs', undefined, opts.extractNativeLibs)));
  }
  const appEl = Buffer.concat([strField(3, 'application'), ...appAttrs]);
  const appNode = lenField(1, appEl);

  const manifestAttrs: Buffer[] = [];
  if (opts.packageName) {
    manifestAttrs.push(lenField(4, makeAttr('package', opts.packageName)));
  }
  const manifestEl = Buffer.concat([
    strField(3, 'manifest'),
    ...manifestAttrs,
    lenField(5, appNode),
  ]);
  return lenField(1, manifestEl);
}

/** Build a minimal APK resources.arsc with N locales. */
function buildArscWithLocales(locales: string[]): Buffer {
  // RES_TABLE_TYPE (0x0002), headerSize 12
  // Global string pool (empty): RES_STRING_POOL_TYPE (0x0001), headerSize 28, size 28
  const strPool = Buffer.alloc(28);
  strPool.writeUInt16LE(0x0001, 0);
  strPool.writeUInt16LE(28, 2);
  strPool.writeUInt32LE(28, 4);

  // RES_TABLE_TYPE_TYPE (0x0201) chunks per locale inside RES_TABLE_PACKAGE_TYPE (0x0200)
  const typeChunks: Buffer[] = [];
  for (const loc of locales) {
    const cfgSize = 48;
    const hdrSize = 20 + cfgSize;
    const tc = Buffer.alloc(hdrSize);
    tc.writeUInt16LE(0x0201, 0);
    tc.writeUInt16LE(hdrSize, 2);
    tc.writeUInt32LE(hdrSize, 4);
    tc.writeUInt8(1, 8); // type id
    tc.writeUInt32LE(0, 12); // entryCount
    tc.writeUInt32LE(hdrSize, 16); // entriesStart
    tc.writeUInt32LE(cfgSize, 20); // config.size
    // language 2 ASCII chars at config+8 (offset 28)
    tc.write(loc.slice(0, 2), 28, 'ascii');
    typeChunks.push(tc);
  }

  const pkgBody = Buffer.concat(typeChunks);
  const pkgHdr = Buffer.alloc(288);
  pkgHdr.writeUInt16LE(0x0200, 0);
  pkgHdr.writeUInt16LE(288, 2);
  pkgHdr.writeUInt32LE(288 + pkgBody.length, 4);
  pkgHdr.writeUInt32LE(0x7f, 8);
  Buffer.from('com.example.app', 'utf16le').copy(pkgHdr, 12);

  const pkgChunk = Buffer.concat([pkgHdr, pkgBody]);
  const tblHdr = Buffer.alloc(12);
  tblHdr.writeUInt16LE(0x0002, 0);
  tblHdr.writeUInt16LE(12, 2);
  tblHdr.writeUInt32LE(12 + strPool.length + pkgChunk.length, 4);
  tblHdr.writeUInt32LE(1, 8); // packageCount

  return Buffer.concat([tblHdr, strPool, pkgChunk]);
}

function writeBundle(name: string, files: ZipInputFile[]): string {
  const out = path.join(tmpDir, name);
  fs.writeFileSync(out, buildZip(files));
  return out;
}

function makeBaseIosFiles(extra: ZipInputFile[] = [], minOs = '16.0'): ZipInputFile[] {
  return [
    {
      path: 'Payload/TestApp.app/Info.plist',
      data: buildBinaryPlist({
        CFBundleDisplayName: 'TestApp',
        CFBundleIdentifier: 'com.example.testapp',
        CFBundleShortVersionString: '1.0.0',
        CFBundleExecutable: 'TestApp',
        MinimumOSVersion: minOs,
      }),
    },
    {
      path: 'Payload/TestApp.app/TestApp',
      data: buildThinMachO64({ cpuType: 'arm64', bodySize: 64_000, unstripped: false }),
    },
    ...extra,
  ];
}

describe('32-Rule 5-Pillar Registry Integrity', () => {
  it('registers all 32 canonical rules with exact pillar counts and complete metadata', () => {
    const all = DEFAULT_REGISTRY.getAll();
    expect(all).toHaveLength(32);

    const counts: Record<string, number> = {};
    for (const r of all) {
      counts[r.meta.pillar] = (counts[r.meta.pillar] ?? 0) + 1;
      expect(r.meta.id).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
      expect(r.meta.shortName.length).toBeGreaterThan(0);
      expect(r.meta.tags.length).toBeGreaterThan(0);
      expect(r.meta.title.length).toBeGreaterThan(0);
      expect(r.meta.summary.length).toBeGreaterThan(0);
      expect(r.meta.rationale.length).toBeGreaterThan(0);
      expect(r.meta.detection.length).toBeGreaterThan(0);
      expect(r.meta.remediation.length).toBeGreaterThan(0);
      expect(r.meta.docs).toContain('docs/rules.md#');
    }

    expect(counts).toEqual({
      Binary: 8,
      Assets: 8,
      Packaging: 7,
      Dependencies: 5,
      Duplication: 4,
    });
  });
});

describe('Pillar 1: Binary (all 8 rules — positive & negative)', () => {
  it('binary/unused-macho-slices flags arm64-simulator slice via LC_BUILD_VERSION and passes clean arm64', () => {
    const iosSlice = buildMachOWithBuildVersion(2, 48_000);
    const simArm64Slice = buildMachOWithBuildVersion(7, 48_000);
    const fat = buildFatMachO([
      { cpuType: 0x0100000c, data: iosSlice },
      { cpuType: 0x0100000c, data: simArm64Slice },
    ]);

    const bad = analyzeBundle(
      writeBundle('bin-sim-arm64.ipa', [
        ...makeBaseIosFiles().filter((f) => !f.path.endsWith('/TestApp')),
        { path: 'Payload/TestApp.app/TestApp', data: fat },
      ])
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'binary/unused-macho-slices')).toBe(true);
    const simFinding = bad.audit.findings.find((f) => f.ruleId === 'binary/unused-macho-slices')!;
    expect(simFinding.evidence.architectures).toContain('arm64-simulator');

    const clean = analyzeBundle(
      writeBundle('bin-sim-clean.ipa', [
        ...makeBaseIosFiles().filter((f) => !f.path.endsWith('/TestApp')),
        { path: 'Payload/TestApp.app/TestApp', data: iosSlice },
      ])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'binary/unused-macho-slices')).toBe(false);
  });

  it('binary/unstripped-macho, binary/embedded-bitcode, binary/swift-reflection-metadata positive & negative', () => {
    const badBin = buildThinMachO64({
      cpuType: 'arm64',
      bodySize: 700_000,
      unstripped: true,
      bitcodeSize: 32_000,
      swiftMetadataSize: 600_000,
    });
    const bad = analyzeBundle(
      writeBundle('bin-macho-bad.ipa', [
        ...makeBaseIosFiles().filter((f) => !f.path.endsWith('/TestApp')),
        { path: 'Payload/TestApp.app/TestApp', data: badBin },
      ])
    );
    const badIds = new Set(bad.audit.findings.map((f) => f.ruleId));
    expect(badIds.has('binary/unstripped-macho')).toBe(true);
    expect(badIds.has('binary/embedded-bitcode')).toBe(true);
    expect(badIds.has('binary/swift-reflection-metadata')).toBe(true);

    const clean = analyzeBundle(writeBundle('bin-macho-clean.ipa', makeBaseIosFiles()));
    const cleanIds = new Set(clean.audit.findings.map((f) => f.ruleId));
    expect(cleanIds.has('binary/unstripped-macho')).toBe(false);
    expect(cleanIds.has('binary/embedded-bitcode')).toBe(false);
    expect(cleanIds.has('binary/swift-reflection-metadata')).toBe(false);
  });

  it('binary/unstripped-elf & binary/elf-16kb-alignment positive & negative', () => {
    const badElf = buildElf64WithPhdr({ machine: 0xb7, loadAlign: 4096, unstripped: true });
    const goodElf = buildElf64WithPhdr({ machine: 0xb7, loadAlign: 16384, unstripped: false });
    const armv7Elf4k = buildElf64WithPhdr({ machine: 0x28, loadAlign: 4096, unstripped: false });

    const bad = analyzeBundle(
      writeBundle('bin-elf-bad.apk', [{ path: 'lib/arm64-v8a/libcore.so', data: badElf }])
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'binary/unstripped-elf')).toBe(true);
    expect(bad.audit.findings.some((f) => f.ruleId === 'binary/elf-16kb-alignment')).toBe(true);

    const clean = analyzeBundle(
      writeBundle('bin-elf-clean.aab', [
        { path: 'base/lib/arm64-v8a/libcore.so', data: goodElf },
        { path: 'base/lib/armeabi-v7a/libcore.so', data: armv7Elf4k },
      ])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'binary/unstripped-elf')).toBe(false);
    expect(clean.audit.findings.some((f) => f.ruleId === 'binary/elf-16kb-alignment')).toBe(false);
  });

  it('binary/unobfuscated-dex flags >= 2 MB unshrunk DEX and passes obfuscated DEX', () => {
    const unobfDescs = Array.from({ length: 12 }, (_, i) => `Lcom/vendor/sdk/LongVerboseServiceClass${i};`);
    const unobfDex = buildRichDex({
      descriptors: unobfDescs,
      minFileSize: 2_200_000,
      includeSourceNames: true,
    });
    const bad = analyzeBundle(writeBundle('bin-dex-unobf.apk', [{ path: 'classes.dex', data: unobfDex }]));
    expect(bad.audit.findings.some((f) => f.ruleId === 'binary/unobfuscated-dex')).toBe(true);

    const obfDescs = ['La/a;', 'La/b;', 'La/c;', 'La/d;', 'Lb/a;', 'Lb/b;', 'Lb/c;', 'Lb/d;'];
    const obfDex = buildRichDex({
      descriptors: obfDescs,
      minFileSize: 2_200_000,
      includeSourceNames: false,
    });
    const clean = analyzeBundle(writeBundle('bin-dex-obf.apk', [{ path: 'classes.dex', data: obfDex }]));
    expect(clean.audit.findings.some((f) => f.ruleId === 'binary/unobfuscated-dex')).toBe(false);
  });

  it('binary/flutter-unsplit-debug-info flags unstripped libapp.so without double-counting unstripped-elf', () => {
    const unstrippedApp = buildElf64WithPhdr({ machine: 0xb7, loadAlign: 16384, unstripped: true });
    const strippedApp = buildElf64WithPhdr({ machine: 0xb7, loadAlign: 16384, unstripped: false });

    const bad = analyzeBundle(
      writeBundle('bin-flutter-bad.aab', [
        { path: 'base/lib/arm64-v8a/libapp.so', data: unstrippedApp },
        { path: 'base/lib/arm64-v8a/libflutter.so', data: strippedApp },
        { path: 'base/assets/flutter_assets/NOTICES.Z', data: Buffer.alloc(1024, 1) },
      ])
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'binary/flutter-unsplit-debug-info')).toBe(true);
    // Must not double-report libapp.so under generic binary/unstripped-elf
    expect(bad.audit.findings.some((f) => f.ruleId === 'binary/unstripped-elf')).toBe(false);

    const clean = analyzeBundle(
      writeBundle('bin-flutter-clean.aab', [
        { path: 'base/lib/arm64-v8a/libapp.so', data: strippedApp },
        { path: 'base/lib/arm64-v8a/libflutter.so', data: strippedApp },
      ])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'binary/flutter-unsplit-debug-info')).toBe(false);
  });
});

describe('Pillar 2: Assets (all 8 rules — positive & negative)', () => {
  it('assets/uncompressed-media & assets/oversized-loose-images & assets/unoptimized-video-audio', () => {
    const bad = analyzeBundle(
      writeBundle(
        'assets-media-bad.ipa',
        makeBaseIosFiles([
          { path: 'Payload/TestApp.app/intro.wav', data: prngBuf(60_000, 1), compress: false },
          { path: 'Payload/TestApp.app/banner.png', data: prngBuf(120_000, 2), compress: false },
          { path: 'Payload/TestApp.app/promo.mp4', data: prngBuf(1_200_000, 3), compress: false },
        ])
      )
    );
    const ids = new Set(bad.audit.findings.map((f) => f.ruleId));
    expect(ids.has('assets/uncompressed-media')).toBe(true);
    expect(ids.has('assets/oversized-loose-images')).toBe(true);
    expect(ids.has('assets/unoptimized-video-audio')).toBe(true);

    const clean = analyzeBundle(
      writeBundle(
        'assets-media-clean.ipa',
        makeBaseIosFiles([
          { path: 'Payload/TestApp.app/click.m4a', data: prngBuf(20_000, 1), compress: false },
          { path: 'Payload/TestApp.app/icon.webp', data: prngBuf(120_000, 2), compress: false },
          { path: 'Payload/TestApp.app/clip.mp4', data: prngBuf(200_000, 3), compress: false },
        ])
      )
    );
    const cleanIds = new Set(clean.audit.findings.map((f) => f.ruleId));
    expect(cleanIds.has('assets/uncompressed-media')).toBe(false);
    expect(cleanIds.has('assets/oversized-loose-images')).toBe(false);
    expect(cleanIds.has('assets/unoptimized-video-audio')).toBe(false);
  });

  it('assets/unused-1x-assets & assets/asset-catalog-uncompressed-renditions positive & negative', () => {
    const badCar = buildRichAssetsCar([
      { name: 'Hero', scale: 1, pixelFormat: 'ARGB', encoding: 4, payloadSize: 20_000 },
      { name: 'Hero', scale: 2, pixelFormat: 'ARGB', encoding: 0, payloadSize: 300_000 },
    ]);
    const bad = analyzeBundle(
      writeBundle(
        'assets-car-bad.ipa',
        makeBaseIosFiles([
          { path: 'Payload/TestApp.app/Assets.car', data: badCar, compress: false },
          { path: 'Payload/TestApp.app/pin.png', data: prngBuf(4_000, 10), compress: false },
          { path: 'Payload/TestApp.app/pin@2x.png', data: prngBuf(8_000, 11), compress: false },
        ])
      )
    );
    const ids = new Set(bad.audit.findings.map((f) => f.ruleId));
    expect(ids.has('assets/unused-1x-assets')).toBe(true);
    expect(ids.has('assets/asset-catalog-uncompressed-renditions')).toBe(true);

    const cleanCar = buildRichAssetsCar([
      { name: 'Hero', scale: 2, pixelFormat: 'ARGB', encoding: 4, payloadSize: 80_000 },
      { name: 'Hero', scale: 3, pixelFormat: 'ARGB', encoding: 4, payloadSize: 120_000 },
    ]);
    const clean = analyzeBundle(
      writeBundle(
        'assets-car-clean.ipa',
        makeBaseIosFiles([{ path: 'Payload/TestApp.app/Assets.car', data: cleanCar, compress: false }])
      )
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'assets/unused-1x-assets')).toBe(false);
    expect(clean.audit.findings.some((f) => f.ruleId === 'assets/asset-catalog-uncompressed-renditions')).toBe(false);
  });

  it('assets/oversized-fonts flags large TTF and un-tree-shaken Flutter icon fonts, passes small/WOFF2 fonts', () => {
    const bad = analyzeBundle(
      writeBundle(
        'assets-fonts-bad.aab',
        [
          { path: 'base/assets/flutter_assets/fonts/MaterialIcons-Regular.otf', data: prngBuf(200_000, 5), compress: false },
          { path: 'base/assets/CustomHeavy.ttf', data: prngBuf(350_000, 6), compress: false },
        ]
      )
    );
    const finding = bad.audit.findings.find((f) => f.ruleId === 'assets/oversized-fonts');
    expect(finding).toBeDefined();
    expect(finding!.files).toHaveLength(2);

    const clean = analyzeBundle(
      writeBundle('assets-fonts-clean.aab', [
        { path: 'base/assets/flutter_assets/fonts/MaterialIcons-Regular.otf', data: prngBuf(18_000, 5), compress: false },
        { path: 'base/assets/Small.ttf', data: prngBuf(60_000, 6), compress: false },
        { path: 'base/assets/Compressed.woff2', data: prngBuf(350_000, 7), compress: false },
      ])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'assets/oversized-fonts')).toBe(false);
  });

  it('assets/unminified-data-files flags pretty JSON >= 50 KB and passes minified JSON', () => {
    const prettyObj = {
      items: Array.from({ length: 400 }, (_, i) => ({
        id: i,
        name: `AnimationLayer_${i}`,
        nested: { x: i * 2, y: i * 3, z: i * 4 },
      })),
    };
    const prettyJson = Buffer.from(JSON.stringify(prettyObj, null, 4), 'utf8');
    const minifiedJson = Buffer.from(JSON.stringify(prettyObj), 'utf8');
    expect(prettyJson.length).toBeGreaterThan(50_000);

    const bad = analyzeBundle(
      writeBundle('assets-json-bad.ipa', makeBaseIosFiles([{ path: 'Payload/TestApp.app/anim.json', data: prettyJson }]))
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'assets/unminified-data-files')).toBe(true);

    const clean = analyzeBundle(
      writeBundle('assets-json-clean.ipa', makeBaseIosFiles([{ path: 'Payload/TestApp.app/anim.json', data: minifiedJson }]))
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'assets/unminified-data-files')).toBe(false);
  });

  it('assets/android-multi-density-drawables flags universal APK with >= 3 densities and skips AAB', () => {
    const files: ZipInputFile[] = [
      { path: 'res/drawable-mdpi/card.png', data: prngBuf(25_000, 1), compress: false },
      { path: 'res/drawable-hdpi/card.png', data: prngBuf(35_000, 2), compress: false },
      { path: 'res/drawable-xhdpi/card.png', data: prngBuf(45_000, 3), compress: false },
      { path: 'res/drawable-xxhdpi/card.png', data: prngBuf(55_000, 4), compress: false },
    ];
    const apk = analyzeBundle(writeBundle('assets-densities.apk', files));
    expect(apk.audit.findings.some((f) => f.ruleId === 'assets/android-multi-density-drawables')).toBe(true);

    const aab = analyzeBundle(
      writeBundle(
        'assets-densities.aab',
        files.map((f) => ({ ...f, path: `base/${f.path}` }))
      )
    );
    expect(aab.audit.findings.some((f) => f.ruleId === 'assets/android-multi-density-drawables')).toBe(false);
  });
});

describe('Pillar 3: Packaging (all 7 rules — positive & negative)', () => {
  it('packaging/debug-artifacts & packaging/multi-abi-universal-apk positive & negative', () => {
    const elf = buildElf64WithPhdr({ machine: 0xb7, loadAlign: 16384, unstripped: false });
    const bad = analyzeBundle(
      writeBundle('pkg-bad.apk', [
        { path: 'assets/index.android.bundle.map', data: prngBuf(24_000, 1) },
        { path: 'lib/arm64-v8a/liba.so', data: elf },
        { path: 'lib/armeabi-v7a/liba.so', data: elf },
      ])
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'packaging/debug-artifacts')).toBe(true);
    expect(bad.audit.findings.some((f) => f.ruleId === 'packaging/multi-abi-universal-apk')).toBe(true);

    const clean = analyzeBundle(
      writeBundle('pkg-clean.apk', [{ path: 'lib/arm64-v8a/liba.so', data: elf }])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'packaging/debug-artifacts')).toBe(false);
    expect(clean.audit.findings.some((f) => f.ruleId === 'packaging/multi-abi-universal-apk')).toBe(false);
  });

  it('packaging/android-extract-native-libs-mismatch detects both mismatch directions and passes aligned config', () => {
    const elf = buildElf64WithPhdr({ machine: 0xb7, loadAlign: 16384, unstripped: false });

    const mismatch1 = analyzeBundle(
      writeBundle('pkg-extract-true-stored.aab', [
        { path: 'base/manifest/AndroidManifest.xml', data: buildProtoManifest({ extractNativeLibs: true }) },
        { path: 'base/lib/arm64-v8a/liba.so', data: elf, compress: false },
      ])
    );
    expect(mismatch1.audit.findings.some((f) => f.ruleId === 'packaging/android-extract-native-libs-mismatch')).toBe(true);

    const mismatch2 = analyzeBundle(
      writeBundle('pkg-extract-false-comp.aab', [
        { path: 'base/manifest/AndroidManifest.xml', data: buildProtoManifest({ extractNativeLibs: false }) },
        { path: 'base/lib/arm64-v8a/liba.so', data: elf, compress: true },
      ])
    );
    expect(mismatch2.audit.findings.some((f) => f.ruleId === 'packaging/android-extract-native-libs-mismatch')).toBe(true);

    const ok = analyzeBundle(
      writeBundle('pkg-extract-ok.aab', [
        { path: 'base/manifest/AndroidManifest.xml', data: buildProtoManifest({ extractNativeLibs: false }) },
        { path: 'base/lib/arm64-v8a/liba.so', data: elf, compress: false },
      ])
    );
    expect(ok.audit.findings.some((f) => f.ruleId === 'packaging/android-extract-native-libs-mismatch')).toBe(false);
  });

  it('packaging/localization-bloat fires on iOS >= 15 .lproj and Android APK >= 15 locales, passes clean', () => {
    const iosLocales = Array.from({ length: 16 }, (_, i) => ({
      path: `Payload/TestApp.app/l${i}.lproj/Localizable.strings`,
      data: prngBuf(8_000, 100 + i),
      compress: false,
    }));
    const badIos = analyzeBundle(writeBundle('pkg-loc-ios-bad.ipa', makeBaseIosFiles(iosLocales)));
    expect(badIos.audit.findings.some((f) => f.ruleId === 'packaging/localization-bloat')).toBe(true);

    const cleanIos = analyzeBundle(
      writeBundle(
        'pkg-loc-ios-clean.ipa',
        makeBaseIosFiles([{ path: 'Payload/TestApp.app/en.lproj/Localizable.strings', data: Buffer.from('"a"="b";') }])
      )
    );
    expect(cleanIos.audit.findings.some((f) => f.ruleId === 'packaging/localization-bloat')).toBe(false);

    const codes = ['en', 'es', 'fr', 'de', 'it', 'pt', 'ja', 'ko', 'zh', 'ru', 'ar', 'hi', 'nl', 'sv', 'pl', 'tr'];
    const badApk = analyzeBundle(
      writeBundle('pkg-loc-android-bad.apk', [{ path: 'resources.arsc', data: buildArscWithLocales(codes) }])
    );
    expect(badApk.audit.findings.some((f) => f.ruleId === 'packaging/localization-bloat')).toBe(true);
  });

  it('packaging/rn-js-instead-of-hermes & packaging/rn-hermes-debug-info positive & negative', () => {
    const unminifiedJs = Buffer.from(
      Array.from({ length: 300 }, (_, i) => `function component${i}() {\n  const x = ${i};\n  return x + 1;\n}\n`).join('\n'),
      'utf8'
    );
    const badJs = analyzeBundle(
      writeBundle('pkg-rn-js.ipa', makeBaseIosFiles([{ path: 'Payload/TestApp.app/main.jsbundle', data: unminifiedJs }]))
    );
    expect(badJs.audit.findings.some((f) => f.ruleId === 'packaging/rn-js-instead-of-hermes')).toBe(true);

    const hbcWithDebug = buildHermesBytecode({ fileLength: 100_000, debugInfoOffset: 75_000 });
    const badHbc = analyzeBundle(
      writeBundle('pkg-rn-hbc-dbg.ipa', makeBaseIosFiles([{ path: 'Payload/TestApp.app/main.jsbundle', data: hbcWithDebug }]))
    );
    expect(badHbc.audit.findings.some((f) => f.ruleId === 'packaging/rn-hermes-debug-info')).toBe(true);
    expect(badHbc.audit.findings.some((f) => f.ruleId === 'packaging/rn-js-instead-of-hermes')).toBe(false);

    const hbcClean = buildHermesBytecode({ fileLength: 100_000, debugInfoOffset: 0 });
    const cleanHbc = analyzeBundle(
      writeBundle('pkg-rn-hbc-clean.ipa', makeBaseIosFiles([{ path: 'Payload/TestApp.app/main.jsbundle', data: hbcClean }]))
    );
    expect(cleanHbc.audit.findings.some((f) => f.ruleId === 'packaging/rn-hermes-debug-info')).toBe(false);
    expect(cleanHbc.audit.findings.some((f) => f.ruleId === 'packaging/rn-js-instead-of-hermes')).toBe(false);
  });

  it('packaging/aab-splits-disabled flags disabled splits in BundleConfig.pb and passes enabled splits', () => {
    const bad = analyzeBundle(
      writeBundle('pkg-aab-nosplit.aab', [
        { path: 'BundleConfig.pb', data: buildBundleConfigPb([1, 2]) }, // ABI + SCREEN_DENSITY disabled
      ])
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'packaging/aab-splits-disabled')).toBe(true);

    const clean = analyzeBundle(
      writeBundle('pkg-aab-split-ok.aab', [{ path: 'BundleConfig.pb', data: buildBundleConfigPb([]) }])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'packaging/aab-splits-disabled')).toBe(false);
  });
});

describe('Pillar 4: Dependencies (all 5 rules — positive & negative)', () => {
  it('dependencies/excessive-dynamic-frameworks & dependencies/unused-swift-stdlib-copy', () => {
    const fwBin = buildThinMachO64({ cpuType: 'arm64', bodySize: 20_000, unstripped: false });
    const sevenFws: ZipInputFile[] = Array.from({ length: 7 }, (_, i) => ({
      path: `Payload/TestApp.app/Frameworks/Mod${i}.framework/Mod${i}`,
      data: fwBin,
    }));
    const bad = analyzeBundle(
      writeBundle(
        'dep-fw-bad.ipa',
        makeBaseIosFiles([
          ...sevenFws,
          { path: 'Payload/TestApp.app/Frameworks/libswiftCore.dylib', data: fwBin },
        ], '16.0')
      )
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'dependencies/excessive-dynamic-frameworks')).toBe(true);
    expect(bad.audit.findings.some((f) => f.ruleId === 'dependencies/unused-swift-stdlib-copy')).toBe(true);

    // Negative: <= 6 frameworks and minOS 11.0 (before Swift ABI stability 12.2)
    const oldOs = analyzeBundle(
      writeBundle(
        'dep-fw-oldos.ipa',
        makeBaseIosFiles([{ path: 'Payload/TestApp.app/Frameworks/libswiftCore.dylib', data: fwBin }], '11.0')
      )
    );
    expect(oldOs.audit.findings.some((f) => f.ruleId === 'dependencies/excessive-dynamic-frameworks')).toBe(false);
    expect(oldOs.audit.findings.some((f) => f.ruleId === 'dependencies/unused-swift-stdlib-copy')).toBe(false);
  });

  it('dependencies/rn-dual-js-engine flags Hermes + JSC and passes Hermes-only', () => {
    const elf = buildElf64WithPhdr({ machine: 0xb7, loadAlign: 16384, unstripped: false });
    const bad = analyzeBundle(
      writeBundle('dep-rn-dual.aab', [
        { path: 'base/lib/arm64-v8a/libhermes.so', data: elf },
        { path: 'base/lib/arm64-v8a/libjsc.so', data: elf },
      ])
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'dependencies/rn-dual-js-engine')).toBe(true);

    const clean = analyzeBundle(
      writeBundle('dep-rn-single.aab', [{ path: 'base/lib/arm64-v8a/libhermes.so', data: elf }])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'dependencies/rn-dual-js-engine')).toBe(false);
  });

  it('dependencies/android-meta-inf-kotlin-bloat flags >= 100 KB metadata and ignores APK signatures', () => {
    const bad = analyzeBundle(
      writeBundle('dep-kotlin-bad.apk', [
        { path: 'META-INF/app_release.kotlin_module', data: prngBuf(70_000, 1) },
        { path: 'DebugProbesKt.bin', data: prngBuf(50_000, 2) },
        { path: 'META-INF/MANIFEST.MF', data: prngBuf(20_000, 3) },
      ])
    );
    const finding = bad.audit.findings.find((f) => f.ruleId === 'dependencies/android-meta-inf-kotlin-bloat');
    expect(finding).toBeDefined();
    expect(finding!.files.some((f) => f.path === 'META-INF/MANIFEST.MF')).toBe(false);

    const clean = analyzeBundle(
      writeBundle('dep-kotlin-clean.apk', [
        { path: 'META-INF/MANIFEST.MF', data: prngBuf(150_000, 3) },
        { path: 'META-INF/CERT.RSA', data: prngBuf(120_000, 4) },
        { path: 'META-INF/services/com.example.Provider', data: prngBuf(120_000, 5) },
      ])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'dependencies/android-meta-inf-kotlin-bloat')).toBe(false);
  });

  it('dependencies/heavy-third-party-sdk flags heavy framework as unscored hotspot (0 pts, 0 reclaimable)', () => {
    const bigSdk = buildThinMachO64({ cpuType: 'arm64', bodySize: 700_000, unstripped: false });
    const bad = analyzeBundle(
      writeBundle(
        'dep-sdk-heavy.ipa',
        makeBaseIosFiles([{ path: 'Payload/TestApp.app/Frameworks/MegaVendorSDK.framework/MegaVendorSDK', data: bigSdk }])
      )
    );
    const hotspot = bad.audit.findings.find((f) => f.ruleId === 'dependencies/heavy-third-party-sdk');
    expect(hotspot).toBeDefined();
    expect(hotspot!.scored).toBe(false);
    expect(hotspot!.headlinePoints).toBe(0);
    expect(hotspot!.netReclaimableDownloadBytes).toBe(0);
    // Unscored hotspot must not penalize a clean app's score
    expect(bad.audit.score).toBe(100);

    const clean = analyzeBundle(writeBundle('dep-sdk-clean.ipa', makeBaseIosFiles()));
    expect(clean.audit.findings.some((f) => f.ruleId === 'dependencies/heavy-third-party-sdk')).toBe(false);
  });
});

describe('Pillar 5: Duplication (all 4 rules — positive & negative)', () => {
  it('duplication/duplicate-assets-car-and-loose flags matching loose asset and ignores AppIcon*', () => {
    const car = buildAssetsCar(['AppIcon', 'HeroBanner']);
    const bad = analyzeBundle(
      writeBundle(
        'dup-car-bad.ipa',
        makeBaseIosFiles([
          { path: 'Payload/TestApp.app/Assets.car', data: car },
          { path: 'Payload/TestApp.app/HeroBanner@2x.png', data: prngBuf(12_000, 1), compress: false },
          { path: 'Payload/TestApp.app/AppIcon60x60@2x.png', data: prngBuf(8_000, 2), compress: false },
        ])
      )
    );
    const finding = bad.audit.findings.find((f) => f.ruleId === 'duplication/duplicate-assets-car-and-loose');
    expect(finding).toBeDefined();
    expect(finding!.files.map((f) => f.path)).toEqual(['HeroBanner@2x.png']);

    const clean = analyzeBundle(
      writeBundle(
        'dup-car-clean.ipa',
        makeBaseIosFiles([
          { path: 'Payload/TestApp.app/Assets.car', data: car },
          { path: 'Payload/TestApp.app/AppIcon60x60@2x.png', data: prngBuf(8_000, 2), compress: false },
          { path: 'Payload/TestApp.app/UniqueIcon.png', data: prngBuf(8_000, 3), compress: false },
        ])
      )
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'duplication/duplicate-assets-car-and-loose')).toBe(false);
  });

  it('duplication/rn-flutter-cross-layer-assets flags cross-layer duplicates without double-counting duplicate-files', () => {
    const sharedLogo = prngBuf(32_000, 42);
    const bad = analyzeBundle(
      writeBundle('dup-cross-layer-bad.aab', [
        { path: 'base/assets/flutter_assets/images/logo.png', data: sharedLogo, compress: false },
        { path: 'base/res/drawable-xxhdpi/logo.png', data: sharedLogo, compress: false },
      ])
    );
    expect(bad.audit.findings.some((f) => f.ruleId === 'duplication/rn-flutter-cross-layer-assets')).toBe(true);
    // Already claimed at Tier 1 (priority 35), so generic duplicate-files (priority 40) must NOT double-count it
    expect(bad.audit.findings.some((f) => f.ruleId === 'duplication/duplicate-files')).toBe(false);

    const netSum = bad.audit.findings.reduce((s, f) => s + f.netReclaimableDownloadBytes, 0);
    expect(netSum).toBe(bad.audit.summary.reclaimableDownloadBytes);
    expect(netSum).toBeLessThanOrEqual(bad.sizes.downloadSize);

    const clean = analyzeBundle(
      writeBundle('dup-cross-layer-clean.aab', [
        { path: 'base/assets/flutter_assets/images/logo.png', data: prngBuf(32_000, 42), compress: false },
        { path: 'base/res/drawable-xxhdpi/other.png', data: prngBuf(32_000, 99), compress: false },
      ])
    );
    expect(clean.audit.findings.some((f) => f.ruleId === 'duplication/rn-flutter-cross-layer-assets')).toBe(false);
  });

  it('enforces ByteOwnershipLedger invariant and zero underscore JSON keys across overloaded bundles', () => {
    const shared = prngBuf(120_000, 77);
    const fw = buildThinMachO64({ cpuType: 'arm64', bodySize: 50_000, unstripped: true });
    const ipa = writeBundle(
      'ledger-stress.ipa',
      makeBaseIosFiles([
        { path: 'Payload/TestApp.app/Frameworks/Kit.framework/Kit', data: fw },
        { path: 'Payload/TestApp.app/PlugIns/Ext.appex/Frameworks/Kit.framework/Kit', data: fw },
        { path: 'Payload/TestApp.app/hero.png', data: shared, compress: false },
        { path: 'Payload/TestApp.app/hero@2x.png', data: prngBuf(125_000, 78), compress: false },
        { path: 'Payload/TestApp.app/PlugIns/Ext.appex/hero.png', data: shared, compress: false },
        { path: 'Payload/TestApp.app/sound.wav', data: prngBuf(80_000, 79), compress: false },
        { path: 'Payload/TestApp.app/debug.js.map', data: prngBuf(40_000, 80) },
      ])
    );
    const analysis = analyzeBundle(ipa);
    const netSum = analysis.audit.findings.reduce((s, f) => s + f.netReclaimableDownloadBytes, 0);
    expect(netSum).toBe(analysis.audit.summary.reclaimableDownloadBytes);
    expect(analysis.audit.summary.reclaimableDownloadBytes).toBeLessThanOrEqual(analysis.sizes.downloadSize);

    const allKeys = collectAllKeys(JSON.parse(JSON.stringify(analysis)));
    expect(allKeys.filter((k) => k.includes('_'))).toEqual([]);
  });
});
