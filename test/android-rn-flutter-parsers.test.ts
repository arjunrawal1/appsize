import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { analyzeBundle } from '../src/analyzer/inspect.js';
import { parseArsc } from '../src/parsers/arsc.js';
import { parseAxmlManifest } from '../src/parsers/axml.js';
import { parseDex } from '../src/parsers/dex.js';
import { parseElf } from '../src/parsers/elf.js';
import { parseFlutterAssetManifestBin } from '../src/parsers/flutter.js';
import {
  decodeProtobufMessage,
  parseBundleConfig,
  parseProtoManifest,
  parseProtoResourceTable,
} from '../src/parsers/protobuf.js';
import {
  analyzeJsMinification,
  HERMES_MAGIC,
  isHermesBytecode,
  parseHermesHeader,
} from '../src/parsers/react-native.js';
import { buildBinaryPlist, buildThinMachO64, buildZip } from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-m3-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// Synthetic Binary Fixture Builders (Protobuf, AXML, ARSC, DEX, ELF, HBC, SMC)
// ---------------------------------------------------------------------------

function encodeVarint(value: number | bigint): Buffer {
  let v = typeof value === 'bigint' ? value : BigInt(value >>> 0);
  const bytes: number[] = [];
  do {
    let b = Number(v & 0x7fn);
    v >>= 7n;
    if (v > 0n) b |= 0x80;
    bytes.push(b);
  } while (v > 0n);
  return Buffer.from(bytes);
}

function pbVarint(fieldNum: number, value: number | bigint): Buffer {
  return Buffer.concat([encodeVarint((fieldNum << 3) | 0), encodeVarint(value)]);
}

function pbFixed32(fieldNum: number, value: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(value >>> 0, 0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 5), b]);
}

function pbFixed64(fieldNum: number, value: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(value, 0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 1), b]);
}

function pbBytes(fieldNum: number, payload: Buffer): Buffer {
  return Buffer.concat([encodeVarint((fieldNum << 3) | 2), encodeVarint(payload.length), payload]);
}

function pbString(fieldNum: number, str: string): Buffer {
  return pbBytes(fieldNum, Buffer.from(str, 'utf8'));
}

function buildBundleConfigPb(opts: {
  bundletoolVersion?: string;
  splits?: Array<{ value: number; negate: boolean }>;
  uncompressNativeLibs?: boolean;
  uncompressDexFiles?: boolean;
  uncompressedGlobs?: string[];
}): Buffer {
  const parts: Buffer[] = [];
  if (opts.bundletoolVersion) {
    parts.push(pbBytes(1, pbString(2, opts.bundletoolVersion)));
  }

  const optParts: Buffer[] = [];
  if (opts.splits && opts.splits.length > 0) {
    const dimMsgs = opts.splits.map((s) =>
      pbBytes(1, Buffer.concat([pbVarint(1, s.value), pbVarint(2, s.negate ? 1 : 0)]))
    );
    optParts.push(pbBytes(1, Buffer.concat(dimMsgs)));
  }
  if (opts.uncompressNativeLibs !== undefined) {
    optParts.push(pbBytes(2, pbVarint(1, opts.uncompressNativeLibs ? 1 : 0)));
  }
  if (opts.uncompressDexFiles !== undefined) {
    optParts.push(pbBytes(3, pbVarint(1, opts.uncompressDexFiles ? 1 : 0)));
  }
  if (optParts.length > 0) {
    parts.push(pbBytes(2, Buffer.concat(optParts)));
  }

  if (opts.uncompressedGlobs && opts.uncompressedGlobs.length > 0) {
    parts.push(pbBytes(3, Buffer.concat(opts.uncompressedGlobs.map((g) => pbString(1, g)))));
  }
  return Buffer.concat(parts);
}

function buildProtoXmlAttribute(opts: {
  name: string;
  value?: string;
  resourceId?: number;
  intVal?: number;
  boolVal?: boolean;
}): Buffer {
  const parts: Buffer[] = [pbString(2, opts.name)];
  if (opts.value !== undefined) parts.push(pbString(3, opts.value));
  if (opts.resourceId !== undefined) parts.push(pbVarint(5, opts.resourceId));
  if (opts.intVal !== undefined) {
    // Item (field 6) -> Primitive (field 7) -> int_decimal_value (field 6)
    parts.push(pbBytes(6, pbBytes(7, pbVarint(6, opts.intVal))));
  } else if (opts.boolVal !== undefined) {
    // Item (field 6) -> Primitive (field 7) -> boolean_value (field 8)
    parts.push(pbBytes(6, pbBytes(7, pbVarint(8, opts.boolVal ? 1 : 0))));
  }
  return Buffer.concat(parts);
}

function buildProtoManifestPb(opts: {
  packageName: string;
  versionName: string;
  versionCode: number;
  minSdkVersion: number;
  targetSdkVersion: number;
  compileSdkVersion?: number;
  extractNativeLibs?: boolean;
  debuggable?: boolean;
  allowBackup?: boolean;
}): Buffer {
  const usesSdkAttrs = [
    buildProtoXmlAttribute({ name: 'minSdkVersion', resourceId: 0x0101020c, intVal: opts.minSdkVersion }),
    buildProtoXmlAttribute({ name: 'targetSdkVersion', resourceId: 0x01010270, intVal: opts.targetSdkVersion }),
  ];
  const usesSdkElem = Buffer.concat([
    pbString(3, 'uses-sdk'),
    ...usesSdkAttrs.map((a) => pbBytes(4, a)),
  ]);

  const appAttrs: Buffer[] = [];
  if (opts.extractNativeLibs !== undefined) {
    appAttrs.push(
      buildProtoXmlAttribute({
        name: 'extractNativeLibs',
        resourceId: 0x010104ea,
        boolVal: opts.extractNativeLibs,
      })
    );
  }
  if (opts.debuggable !== undefined) {
    appAttrs.push(
      buildProtoXmlAttribute({ name: 'debuggable', resourceId: 0x0101000f, boolVal: opts.debuggable })
    );
  }
  if (opts.allowBackup !== undefined) {
    appAttrs.push(
      buildProtoXmlAttribute({ name: 'allowBackup', resourceId: 0x01010280, boolVal: opts.allowBackup })
    );
  }
  const appElem = Buffer.concat([
    pbString(3, 'application'),
    ...appAttrs.map((a) => pbBytes(4, a)),
  ]);

  const manifestAttrs: Buffer[] = [
    buildProtoXmlAttribute({ name: 'package', value: opts.packageName }),
    buildProtoXmlAttribute({ name: 'versionName', resourceId: 0x0101021c, value: opts.versionName }),
    buildProtoXmlAttribute({ name: 'versionCode', resourceId: 0x0101021b, intVal: opts.versionCode }),
  ];
  if (opts.compileSdkVersion !== undefined) {
    manifestAttrs.push(
      buildProtoXmlAttribute({
        name: 'compileSdkVersion',
        resourceId: 0x01010572,
        intVal: opts.compileSdkVersion,
      })
    );
  }

  const manifestElem = Buffer.concat([
    pbString(3, 'manifest'),
    ...manifestAttrs.map((a) => pbBytes(4, a)),
    pbBytes(5, pbBytes(1, usesSdkElem)),
    pbBytes(5, pbBytes(1, appElem)),
  ]);

  return pbBytes(1, manifestElem);
}

function buildResStringPool(strings: string[], utf8 = true): Buffer {
  const offsets: number[] = [];
  const dataChunks: Buffer[] = [];
  let cursor = 0;

  for (const s of strings) {
    offsets.push(cursor);
    if (utf8) {
      const encoded = Buffer.from(s, 'utf8');
      const lenPrefix = Buffer.from([s.length, encoded.length]);
      const item = Buffer.concat([lenPrefix, encoded, Buffer.from([0])]);
      dataChunks.push(item);
      cursor += item.length;
    } else {
      const encoded = Buffer.from(s, 'utf16le');
      const lenBuf = Buffer.alloc(2);
      lenBuf.writeUInt16LE(s.length, 0);
      const item = Buffer.concat([lenBuf, encoded, Buffer.from([0, 0])]);
      dataChunks.push(item);
      cursor += item.length;
    }
  }

  let dataBuf = Buffer.concat(dataChunks);
  const pad = (4 - (dataBuf.length % 4)) % 4;
  if (pad > 0) dataBuf = Buffer.concat([dataBuf, Buffer.alloc(pad)]);

  const headerSize = 28;
  const offsetsBuf = Buffer.alloc(strings.length * 4);
  offsets.forEach((off, idx) => offsetsBuf.writeUInt32LE(off, idx * 4));
  const stringsStart = headerSize + offsetsBuf.length;
  const totalSize = stringsStart + dataBuf.length;

  const hdr = Buffer.alloc(headerSize);
  hdr.writeUInt16LE(0x0001, 0); // RES_STRING_POOL_TYPE
  hdr.writeUInt16LE(headerSize, 2);
  hdr.writeUInt32LE(totalSize, 4);
  hdr.writeUInt32LE(strings.length, 8);
  hdr.writeUInt32LE(0, 12); // styleCount
  hdr.writeUInt32LE(utf8 ? 1 << 8 : 0, 16);
  hdr.writeUInt32LE(stringsStart, 20);
  hdr.writeUInt32LE(0, 24);

  return Buffer.concat([hdr, offsetsBuf, dataBuf]);
}

function buildProtoResourcesPb(opts: {
  packageName: string;
  strings: string[];
  types: Array<{
    name: string;
    entries: Array<{ name: string; configs: Array<{ locale?: string; density?: number }> }>;
  }>;
}): Buffer {
  const spChunk = buildResStringPool(opts.strings, true);
  const sourcePoolMsg = pbBytes(1, spChunk);

  const typeMsgs = opts.types.map((t, typeIdx) => {
    const entryMsgs = t.entries.map((e, entryIdx) => {
      const cvMsgs = e.configs.map((c) => {
        const cfgParts: Buffer[] = [];
        if (c.locale) cfgParts.push(pbString(3, c.locale));
        if (c.density) cfgParts.push(pbVarint(12, c.density));
        return pbBytes(5, pbBytes(1, Buffer.concat(cfgParts)));
      });
      return pbBytes(
        3,
        Buffer.concat([pbBytes(1, pbVarint(1, entryIdx)), pbString(2, e.name), ...cvMsgs])
      );
    });
    return pbBytes(
      3,
      Buffer.concat([pbBytes(1, pbVarint(1, typeIdx + 1)), pbString(2, t.name), ...entryMsgs])
    );
  });

  const pkgMsg = Buffer.concat([
    pbBytes(1, pbVarint(1, 0x7f)),
    pbString(2, opts.packageName),
    ...typeMsgs,
  ]);

  return Buffer.concat([pbBytes(1, sourcePoolMsg), pbBytes(2, pkgMsg)]);
}

function buildAxmlManifest(opts: {
  packageName: string;
  versionName: string;
  versionCode: number;
  minSdkVersion: number;
  targetSdkVersion: number;
  compileSdkVersion?: number;
  extractNativeLibs?: boolean;
  debuggable?: boolean;
  allowBackup?: boolean;
  utf8?: boolean;
}): Buffer {
  // Put android-attributed names first so RES_XML_RESOURCE_MAP_TYPE indices align 1:1
  const strings: string[] = [
    'versionCode', // 0
    'versionName', // 1
    'minSdkVersion', // 2
    'targetSdkVersion', // 3
    'compileSdkVersion', // 4
    'extractNativeLibs', // 5
    'debuggable', // 6
    'allowBackup', // 7
    'package', // 8
    'manifest', // 9
    'uses-sdk', // 10
    'application', // 11
    opts.packageName, // 12
    opts.versionName, // 13
  ];
  const resIds = [
    0x0101021b,
    0x0101021c,
    0x0101020c,
    0x01010270,
    0x01010572,
    0x010104ea,
    0x0101000f,
    0x01010280,
  ];

  const pool = buildResStringPool(strings, opts.utf8 ?? true);

  const resMapChunk = Buffer.alloc(8 + resIds.length * 4);
  resMapChunk.writeUInt16LE(0x0180, 0);
  resMapChunk.writeUInt16LE(8, 2);
  resMapChunk.writeUInt32LE(resMapChunk.length, 4);
  resIds.forEach((id, i) => resMapChunk.writeUInt32LE(id, 8 + i * 4));

  type AxmlAttr = { nameIdx: number; rawValIdx: number; dataType: number; data: number };
  const makeStartElem = (nameIdx: number, attrs: AxmlAttr[]): Buffer => {
    const size = 16 + 20 + attrs.length * 20;
    const b = Buffer.alloc(size);
    b.writeUInt16LE(0x0102, 0); // RES_XML_START_ELEMENT_TYPE
    b.writeUInt16LE(16, 2);
    b.writeUInt32LE(size, 4);
    b.writeInt32LE(-1, 12); // comment
    // attrExt at +16
    b.writeInt32LE(-1, 16); // ns
    b.writeInt32LE(nameIdx, 20);
    b.writeUInt16LE(20, 24); // attributeStart
    b.writeUInt16LE(20, 26); // attributeSize
    b.writeUInt16LE(attrs.length, 28);
    attrs.forEach((a, i) => {
      const off = 36 + i * 20;
      b.writeInt32LE(-1, off); // ns
      b.writeInt32LE(a.nameIdx, off + 4);
      b.writeInt32LE(a.rawValIdx, off + 8);
      b.writeUInt16LE(8, off + 12); // typedValue.size
      b.writeUInt8(a.dataType, off + 15);
      b.writeUInt32LE(a.data >>> 0, off + 16);
    });
    return b;
  };

  const makeEndElem = (nameIdx: number): Buffer => {
    const b = Buffer.alloc(24);
    b.writeUInt16LE(0x0103, 0);
    b.writeUInt16LE(16, 2);
    b.writeUInt32LE(24, 4);
    b.writeInt32LE(-1, 16);
    b.writeInt32LE(nameIdx, 20);
    return b;
  };

  const manifestAttrs: AxmlAttr[] = [
    { nameIdx: 8, rawValIdx: 12, dataType: 0x03, data: 12 },
    { nameIdx: 1, rawValIdx: 13, dataType: 0x03, data: 13 },
    { nameIdx: 0, rawValIdx: -1, dataType: 0x10, data: opts.versionCode },
  ];
  if (opts.compileSdkVersion !== undefined) {
    manifestAttrs.push({ nameIdx: 4, rawValIdx: -1, dataType: 0x10, data: opts.compileSdkVersion });
  }

  const appAttrs: AxmlAttr[] = [];
  if (opts.extractNativeLibs !== undefined) {
    appAttrs.push({
      nameIdx: 5,
      rawValIdx: -1,
      dataType: 0x12,
      data: opts.extractNativeLibs ? 0xffffffff : 0,
    });
  }
  if (opts.debuggable !== undefined) {
    appAttrs.push({
      nameIdx: 6,
      rawValIdx: -1,
      dataType: 0x12,
      data: opts.debuggable ? 0xffffffff : 0,
    });
  }
  if (opts.allowBackup !== undefined) {
    appAttrs.push({
      nameIdx: 7,
      rawValIdx: -1,
      dataType: 0x12,
      data: opts.allowBackup ? 0xffffffff : 0,
    });
  }

  const body = Buffer.concat([
    pool,
    resMapChunk,
    makeStartElem(9, manifestAttrs),
    makeStartElem(10, [
      { nameIdx: 2, rawValIdx: -1, dataType: 0x10, data: opts.minSdkVersion },
      { nameIdx: 3, rawValIdx: -1, dataType: 0x10, data: opts.targetSdkVersion },
    ]),
    makeEndElem(10),
    makeStartElem(11, appAttrs),
    makeEndElem(11),
    makeEndElem(9),
  ]);

  const rootHdr = Buffer.alloc(8);
  rootHdr.writeUInt16LE(0x0003, 0); // RES_XML_TYPE
  rootHdr.writeUInt16LE(8, 2);
  rootHdr.writeUInt32LE(8 + body.length, 4);
  return Buffer.concat([rootHdr, body]);
}

function buildArscTable(opts: {
  packageName: string;
  globalStrings: string[];
  typeNames: string[];
  typeConfigs: Array<{
    typeId: number;
    lang?: string;
    region?: string;
    density?: number;
    entryOffsets: number[];
    offset16?: boolean;
    extraPayloadBytes?: number;
  }>;
}): Buffer {
  const globalPool = buildResStringPool(opts.globalStrings, true);
  const typePool = buildResStringPool(opts.typeNames, true);
  const keyPool = buildResStringPool(['app_name', 'ic_launcher', 'activity_main'], true);

  const subChunks: Buffer[] = [typePool, keyPool];

  for (const tc of opts.typeConfigs) {
    const configSize = 48;
    const typeHeaderSize = 20 + configSize; // 68
    const flags = tc.offset16 ? 0x02 : 0x00;
    const offsetTable = Buffer.alloc(tc.entryOffsets.length * (tc.offset16 ? 2 : 4));
    tc.entryOffsets.forEach((off, i) => {
      if (tc.offset16) offsetTable.writeUInt16LE(off & 0xffff, i * 2);
      else offsetTable.writeUInt32LE(off >>> 0, i * 4);
    });
    const payload = Buffer.alloc(tc.extraPayloadBytes ?? 32, 0x11);
    const entriesStart = typeHeaderSize + offsetTable.length;
    const chunkSize = entriesStart + payload.length;

    const hdr = Buffer.alloc(typeHeaderSize);
    hdr.writeUInt16LE(0x0201, 0); // RES_TABLE_TYPE_TYPE
    hdr.writeUInt16LE(typeHeaderSize, 2);
    hdr.writeUInt32LE(chunkSize, 4);
    hdr.writeUInt8(tc.typeId, 8);
    hdr.writeUInt8(flags, 9);
    hdr.writeUInt32LE(tc.entryOffsets.length, 12);
    hdr.writeUInt32LE(entriesStart, 16);

    // ResTable_config at +20
    hdr.writeUInt32LE(configSize, 20);
    if (tc.lang && tc.lang.length === 2) {
      hdr[28] = tc.lang.charCodeAt(0);
      hdr[29] = tc.lang.charCodeAt(1);
    } else if (tc.lang && tc.lang.length === 3) {
      const c0 = tc.lang.charCodeAt(0) - 0x61;
      const c1 = tc.lang.charCodeAt(1) - 0x61;
      const c2 = tc.lang.charCodeAt(2) - 0x61;
      hdr[28] = 0x80 | (c2 << 2) | (c1 >> 3);
      hdr[29] = ((c1 & 0x07) << 5) | c0;
    }
    if (tc.region && tc.region.length === 2) {
      hdr[30] = tc.region.charCodeAt(0);
      hdr[31] = tc.region.charCodeAt(1);
    }
    if (tc.density) {
      hdr.writeUInt16LE(tc.density, 34);
    }

    subChunks.push(Buffer.concat([hdr, offsetTable, payload]));
  }

  const pkgHeaderSize = 288;
  const pkgBody = Buffer.concat(subChunks);
  const pkgHdr = Buffer.alloc(pkgHeaderSize);
  pkgHdr.writeUInt16LE(0x0200, 0); // RES_TABLE_PACKAGE_TYPE
  pkgHdr.writeUInt16LE(pkgHeaderSize, 2);
  pkgHdr.writeUInt32LE(pkgHeaderSize + pkgBody.length, 4);
  pkgHdr.writeUInt32LE(0x7f, 8);
  Buffer.from(opts.packageName, 'utf16le').copy(pkgHdr, 12);
  pkgHdr.writeUInt32LE(pkgHeaderSize, 268); // typeStrings
  pkgHdr.writeUInt32LE(opts.typeNames.length, 272);
  pkgHdr.writeUInt32LE(pkgHeaderSize + typePool.length, 276); // keyStrings
  pkgHdr.writeUInt32LE(3, 280);

  const pkgChunk = Buffer.concat([pkgHdr, pkgBody]);
  const rootHdr = Buffer.alloc(12);
  rootHdr.writeUInt16LE(0x0002, 0); // RES_TABLE_TYPE
  rootHdr.writeUInt16LE(12, 2);
  rootHdr.writeUInt32LE(12 + globalPool.length + pkgChunk.length, 4);
  rootHdr.writeUInt32LE(1, 8); // packageCount

  return Buffer.concat([rootHdr, globalPool, pkgChunk]);
}

function encodeUleb128(v: number): Buffer {
  return encodeVarint(v);
}

interface SyntheticDexClassSpec {
  descriptor: string;
  sourceFile?: string;
  fieldCount: number;
  methods: Array<{ insnsUnits: number; hasDebugInfo?: boolean }>;
}

function buildFullDex(classes: SyntheticDexClassSpec[]): Buffer {
  // Collect strings: descriptors + source files
  const strings: string[] = [];
  const strIndex = new Map<string, number>();
  const intern = (s: string): number => {
    const existing = strIndex.get(s);
    if (existing !== undefined) return existing;
    const idx = strings.length;
    strings.push(s);
    strIndex.set(s, idx);
    return idx;
  };

  const typeIndices: number[] = [];
  const sourceFileIndices: number[] = [];
  for (const cls of classes) {
    const descStrIdx = intern(cls.descriptor);
    typeIndices.push(descStrIdx);
    sourceFileIndices.push(cls.sourceFile ? intern(cls.sourceFile) : 0xffffffff);
  }

  const headerSize = 112;
  const stringIdsOff = headerSize;
  const stringIdsLen = strings.length * 4;
  const typeIdsOff = stringIdsOff + stringIdsLen;
  const typeIdsLen = typeIndices.length * 4;
  const classDefsOff = typeIdsOff + typeIdsLen;
  const classDefsLen = classes.length * 32;
  const dataOff = classDefsOff + classDefsLen;

  const dataChunks: Buffer[] = [];
  let dataCursor = dataOff;

  const pushData = (b: Buffer): number => {
    const off = dataCursor;
    dataChunks.push(b);
    dataCursor += b.length;
    return off;
  };
  const align4 = (): void => {
    const pad = (4 - (dataCursor % 4)) % 4;
    if (pad > 0) pushData(Buffer.alloc(pad));
  };

  // String data items
  const stringDataOffsets: number[] = [];
  for (const s of strings) {
    const utf8 = Buffer.from(s, 'utf8');
    const item = Buffer.concat([encodeUleb128(s.length), utf8, Buffer.from([0])]);
    stringDataOffsets.push(pushData(item));
  }

  // Debug info stubs & code items + class_data_items
  const classDataOffsets: number[] = [];
  let totalFields = 0;
  let totalMethods = 0;

  for (const cls of classes) {
    totalFields += cls.fieldCount;
    totalMethods += cls.methods.length;

    const codeOffsets: number[] = [];
    for (const m of cls.methods) {
      let debugOff = 0;
      if (m.hasDebugInfo) {
        debugOff = pushData(Buffer.from([0x01, 0x00, 0x00])); // minimal debug_info_item
      }
      align4();
      const insnsBytes = m.insnsUnits * 2;
      const codeItem = Buffer.alloc(16 + insnsBytes);
      codeItem.writeUInt16LE(2, 0); // registers_size
      codeItem.writeUInt16LE(1, 2); // ins_size
      codeItem.writeUInt16LE(0, 4); // outs_size
      codeItem.writeUInt16LE(0, 6); // tries_size
      codeItem.writeUInt32LE(debugOff, 8);
      codeItem.writeUInt32LE(m.insnsUnits, 12);
      codeOffsets.push(pushData(codeItem));
    }

    const cdParts: Buffer[] = [
      encodeUleb128(0), // static_fields_size
      encodeUleb128(cls.fieldCount), // instance_fields_size
      encodeUleb128(cls.methods.length), // direct_methods_size
      encodeUleb128(0), // virtual_methods_size
    ];
    for (let f = 0; f < cls.fieldCount; f++) {
      cdParts.push(encodeUleb128(f === 0 ? 0 : 1), encodeUleb128(0x0002));
    }
    codeOffsets.forEach((cOff, idx) => {
      cdParts.push(encodeUleb128(idx === 0 ? 0 : 1), encodeUleb128(0x0001), encodeUleb128(cOff));
    });
    classDataOffsets.push(pushData(Buffer.concat(cdParts)));
  }

  const totalSize = dataCursor;
  const header = Buffer.alloc(headerSize);
  header.write('dex\n039\0', 0, 'ascii');
  header.writeUInt32LE(totalSize, 32);
  header.writeUInt32LE(0x70, 36);
  header.writeUInt32LE(0x12345678, 40);
  header.writeUInt32LE(strings.length, 56);
  header.writeUInt32LE(stringIdsOff, 60);
  header.writeUInt32LE(typeIndices.length, 64);
  header.writeUInt32LE(typeIdsOff, 68);
  header.writeUInt32LE(totalFields, 80);
  header.writeUInt32LE(totalMethods, 88);
  header.writeUInt32LE(classes.length, 96);
  header.writeUInt32LE(classDefsOff, 100);
  header.writeUInt32LE(totalSize - dataOff, 104);
  header.writeUInt32LE(dataOff, 108);

  const stringIdsBuf = Buffer.alloc(stringIdsLen);
  stringDataOffsets.forEach((off, i) => stringIdsBuf.writeUInt32LE(off, i * 4));

  const typeIdsBuf = Buffer.alloc(typeIdsLen);
  typeIndices.forEach((sIdx, i) => typeIdsBuf.writeUInt32LE(sIdx, i * 4));

  const classDefsBuf = Buffer.alloc(classDefsLen);
  classes.forEach((_, i) => {
    const off = i * 32;
    classDefsBuf.writeUInt32LE(i, off); // class_idx
    classDefsBuf.writeUInt32LE(0x0001, off + 4); // access_flags
    classDefsBuf.writeUInt32LE(0xffffffff, off + 8); // superclass_idx
    classDefsBuf.writeUInt32LE(sourceFileIndices[i]!, off + 16);
    classDefsBuf.writeUInt32LE(classDataOffsets[i]!, off + 24);
  });

  return Buffer.concat([header, stringIdsBuf, typeIdsBuf, classDefsBuf, ...dataChunks]);
}

function buildRichElf64(opts: {
  machine?: number;
  loadAligns?: number[];
  soname?: string;
  neededLibs?: string[];
  unstripped?: boolean;
  textSize?: number;
  rodataSize?: number;
  dataSize?: number;
}): Buffer {
  const machine = opts.machine ?? 0xb7; // aarch64
  const loadAligns = opts.loadAligns ?? [16384];

  // Build .dynstr
  const dynstrParts: Buffer[] = [Buffer.from('\0')];
  let dynstrCur = 1;
  const addDynStr = (s: string): number => {
    const off = dynstrCur;
    const b = Buffer.from(`${s}\0`, 'utf8');
    dynstrParts.push(b);
    dynstrCur += b.length;
    return off;
  };

  const dynEntries: Array<{ tag: number; val: number }> = [];
  if (opts.soname) {
    dynEntries.push({ tag: 14, val: addDynStr(opts.soname) }); // DT_SONAME
  }
  for (const lib of opts.neededLibs ?? []) {
    dynEntries.push({ tag: 1, val: addDynStr(lib) }); // DT_NEEDED
  }
  dynEntries.push({ tag: 0, val: 0 }); // DT_NULL

  const dynstrBuf = Buffer.concat(dynstrParts);
  const dynamicBuf = Buffer.alloc(dynEntries.length * 16);
  dynEntries.forEach((e, i) => {
    dynamicBuf.writeBigUInt64LE(BigInt(e.tag), i * 16);
    dynamicBuf.writeBigUInt64LE(BigInt(e.val), i * 16 + 8);
  });

  interface SecSpec {
    name: string;
    type: number;
    data: Buffer;
    link?: number;
  }

  const sections: SecSpec[] = [
    { name: '', type: 0, data: Buffer.alloc(0) },
    { name: '.text', type: 1, data: Buffer.alloc(opts.textSize ?? 4096, 0x90) },
    { name: '.rodata', type: 1, data: Buffer.alloc(opts.rodataSize ?? 1024, 0x41) },
    { name: '.data', type: 1, data: Buffer.alloc(opts.dataSize ?? 512, 0x22) },
  ];

  const dynstrIdx = sections.length;
  sections.push({ name: '.dynstr', type: 3, data: dynstrBuf });
  sections.push({ name: '.dynamic', type: 6, data: dynamicBuf, link: dynstrIdx });

  if (opts.unstripped) {
    const strtabIdx = sections.length + 1;
    sections.push({ name: '.symtab', type: 2, data: Buffer.alloc(16384, 0x01), link: strtabIdx });
    sections.push({ name: '.strtab', type: 3, data: Buffer.alloc(4096, 0x02) });
    sections.push({ name: '.debug_info', type: 1, data: Buffer.alloc(32768, 0x03) });
    sections.push({ name: '.debug_line', type: 1, data: Buffer.alloc(8192, 0x04) });
  }

  const shstrndx = sections.length;
  sections.push({ name: '.shstrtab', type: 3, data: Buffer.alloc(0) });

  const nameOffsets: number[] = [];
  const shstrParts: Buffer[] = [];
  let shstrCur = 0;
  for (const s of sections) {
    nameOffsets.push(shstrCur);
    const b = Buffer.from(`${s.name}\0`, 'utf8');
    shstrParts.push(b);
    shstrCur += b.length;
  }
  sections[shstrndx]!.data = Buffer.concat(shstrParts);

  const ehdrSize = 64;
  const phentsize = 56;
  const phoff = ehdrSize;
  const phTable = Buffer.alloc(loadAligns.length * phentsize);
  loadAligns.forEach((align, idx) => {
    const off = idx * phentsize;
    phTable.writeUInt32LE(1, off); // PT_LOAD
    phTable.writeUInt32LE(5, off + 4); // PF_R | PF_X
    phTable.writeBigUInt64LE(BigInt(align), off + 48); // p_align
  });

  const dataStart = phoff + phTable.length;
  const sectionOffsets: number[] = [];
  const dataParts: Buffer[] = [];
  let cursor = dataStart;
  for (const s of sections) {
    sectionOffsets.push(cursor);
    dataParts.push(s.data);
    cursor += s.data.length;
  }

  const shoff = cursor;
  const shTable = Buffer.alloc(sections.length * 64);
  sections.forEach((s, i) => {
    const off = i * 64;
    shTable.writeUInt32LE(nameOffsets[i]!, off);
    shTable.writeUInt32LE(s.type, off + 4);
    shTable.writeBigUInt64LE(BigInt(sectionOffsets[i]!), off + 24);
    shTable.writeBigUInt64LE(BigInt(s.data.length), off + 32);
    shTable.writeUInt32LE(s.link ?? 0, off + 40);
  });

  const ehdr = Buffer.alloc(ehdrSize);
  ehdr[0] = 0x7f;
  ehdr.write('ELF', 1, 'ascii');
  ehdr[4] = 2; // 64-bit
  ehdr[5] = 1; // little-endian
  ehdr[6] = 1;
  ehdr.writeUInt16LE(3, 16); // ET_DYN
  ehdr.writeUInt16LE(machine, 18);
  ehdr.writeUInt32LE(1, 20);
  ehdr.writeBigUInt64LE(BigInt(phoff), 32);
  ehdr.writeBigUInt64LE(BigInt(shoff), 40);
  ehdr.writeUInt16LE(ehdrSize, 52);
  ehdr.writeUInt16LE(phentsize, 54);
  ehdr.writeUInt16LE(loadAligns.length, 56);
  ehdr.writeUInt16LE(64, 58);
  ehdr.writeUInt16LE(sections.length, 60);
  ehdr.writeUInt16LE(shstrndx, 62);

  return Buffer.concat([ehdr, phTable, ...dataParts, shTable]);
}

function buildHermesBytecode(opts: {
  version?: number;
  fileLength?: number;
  functionCount?: number;
  stringCount?: number;
  stringStorageSize?: number;
  regExpCount?: number;
  cjsModuleCount?: number;
  debugInfoOffset?: number;
}): Buffer {
  const version = opts.version ?? 96;
  const fileLength = opts.fileLength ?? 200_000;
  const buf = Buffer.alloc(Math.max(128, Math.min(fileLength, 2048)));
  buf.writeBigUInt64LE(HERMES_MAGIC, 0);
  buf.writeUInt32LE(version, 8);
  buf.writeUInt32LE(fileLength, 32);
  buf.writeUInt32LE(0, 36); // globalCodeIndex
  buf.writeUInt32LE(opts.functionCount ?? 1420, 40);
  buf.writeUInt32LE(12, 44); // stringKindCount
  buf.writeUInt32LE(500, 48); // identifierCount
  buf.writeUInt32LE(opts.stringCount ?? 8500, 52);
  buf.writeUInt32LE(4, 56); // overflowStringCount
  buf.writeUInt32LE(opts.stringStorageSize ?? 64_000, 60);

  if (version >= 87) {
    buf.writeUInt32LE(2, 64); // bigIntCount
    buf.writeUInt32LE(32, 68); // bigIntStorageSize
    buf.writeUInt32LE(opts.regExpCount ?? 25, 72);
    buf.writeUInt32LE(1024, 76);
    buf.writeUInt32LE(4096, 80); // arrayBufferSize
    buf.writeUInt32LE(2048, 84); // objKeyBufferSize
    buf.writeUInt32LE(8192, 88); // objValueBufferSize
    buf.writeUInt32LE(0, 92); // segmentID
    buf.writeUInt32LE(opts.cjsModuleCount ?? 310, 96);
    buf.writeUInt32LE(10, 100); // functionSourceCount
    buf.writeUInt32LE(opts.debugInfoOffset ?? 0, 104);
  } else if (version >= 84) {
    buf.writeUInt32LE(opts.regExpCount ?? 25, 64);
    buf.writeUInt32LE(1024, 68);
    buf.writeUInt32LE(4096, 72);
    buf.writeUInt32LE(2048, 76);
    buf.writeUInt32LE(8192, 80);
    buf.writeUInt32LE(0, 84);
    buf.writeUInt32LE(opts.cjsModuleCount ?? 310, 88);
    buf.writeUInt32LE(10, 92);
    buf.writeUInt32LE(opts.debugInfoOffset ?? 0, 96);
  }
  return buf;
}

function buildFlutterAssetManifestBin(assets: string[]): Buffer {
  // StandardMessageCodec Map (0x0d) mapping assetKey -> List([assetKey])
  const chunks: Buffer[] = [Buffer.from([0x0d, assets.length])];
  for (const key of assets) {
    const b = Buffer.from(key, 'utf8');
    chunks.push(Buffer.from([0x07, b.length]), b);
    chunks.push(Buffer.from([0x0c, 1, 0x07, b.length]), b);
  }
  return Buffer.concat(chunks);
}

function collectAllKeys(obj: unknown, prefix = '', out: string[] = []): string[] {
  if (Array.isArray(obj)) {
    obj.forEach((v, i) => collectAllKeys(v, `${prefix}[${i}]`, out));
    return out;
  }
  if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      const full = prefix ? `${prefix}.${k}` : k;
      out.push(full);
      collectAllKeys(v, full, out);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// 1. Pure-TS Protobuf Decoder + AAB Parsers
// ---------------------------------------------------------------------------

describe('Pure-TS Protobuf Decoder & AAB Parsers', () => {
  it('decodes varint, fixed32, fixed64, length-delimited, and repeated fields', () => {
    const msg = Buffer.concat([
      pbVarint(1, 150),
      pbFixed32(2, 0xdeadbeef),
      pbFixed64(3, 0x0102030405060708n),
      pbString(4, 'alpha'),
      pbString(4, 'beta'),
    ]);
    const fields = decodeProtobufMessage(msg);
    expect(fields).toHaveLength(5);
    expect(fields[0]?.varint).toBe(150n);
    expect(fields[1]?.fixed32).toBe(0xdeadbeef);
    expect(fields[2]?.fixed64).toBe(0x0102030405060708n);
    expect(fields[3]?.bytes?.toString('utf8')).toBe('alpha');
    expect(fields[4]?.bytes?.toString('utf8')).toBe('beta');
  });

  it('throws cleanly on truncated protobuf buffers', () => {
    const truncated = Buffer.from([0x0a, 0x20, 0x41, 0x42]); // length 32, only 2 bytes present
    expect(() => decodeProtobufMessage(truncated)).toThrow();
  });

  it('parses AAB BundleConfig.pb split dimensions, bundletool version, and uncompressed globs', () => {
    const pb = buildBundleConfigPb({
      bundletoolVersion: '1.17.1',
      splits: [
        { value: 1, negate: false }, // ABI enabled
        { value: 2, negate: true }, // SCREEN_DENSITY disabled
        { value: 3, negate: false }, // LANGUAGE enabled
      ],
      uncompressNativeLibs: true,
      uncompressDexFiles: false,
      uncompressedGlobs: ['**/*.tflite', 'assets/models/**'],
    });
    const cfg = parseBundleConfig(pb)!;
    expect(cfg.bundletoolVersion).toBe('1.17.1');
    expect(cfg.abiSplitEnabled).toBe(true);
    expect(cfg.densitySplitEnabled).toBe(false);
    expect(cfg.languageSplitEnabled).toBe(true);
    expect(cfg.uncompressNativeLibraries).toBe(true);
    expect(cfg.uncompressDexFiles).toBe(false);
    expect(cfg.uncompressedGlobs).toEqual(['**/*.tflite', 'assets/models/**']);
  });

  it('parses AAB protobuf AndroidManifest.xml (XmlNode)', () => {
    const pb = buildProtoManifestPb({
      packageName: 'com.acme.mobile',
      versionName: '4.2.0',
      versionCode: 40200,
      minSdkVersion: 24,
      targetSdkVersion: 35,
      compileSdkVersion: 35,
      extractNativeLibs: false,
      debuggable: false,
      allowBackup: true,
    });
    const manifest = parseProtoManifest(pb)!;
    expect(manifest).toEqual({
      packageName: 'com.acme.mobile',
      versionName: '4.2.0',
      versionCode: 40200,
      minSdkVersion: 24,
      targetSdkVersion: 35,
      compileSdkVersion: 35,
      extractNativeLibs: false,
      debuggable: false,
      allowBackup: true,
    });
  });

  it('parses AAB base/resources.pb (ResourceTable) types, locales, and density buckets', () => {
    const pb = buildProtoResourcesPb({
      packageName: 'com.acme.mobile',
      strings: ['res/drawable/bg.png', 'res/layout/main.xml', 'Hello'],
      types: [
        {
          name: 'drawable',
          entries: [
            { name: 'bg', configs: [{ density: 160 }, { density: 480 }, { density: 640 }] },
            { name: 'ic_badge', configs: [{ density: 65535 }] },
          ],
        },
        {
          name: 'string',
          entries: [
            { name: 'app_name', configs: [{ locale: 'en' }, { locale: 'es' }, { locale: 'fr_CA' }] },
          ],
        },
      ],
    });
    const table = parseProtoResourceTable(pb)!;
    expect(table.format).toBe('proto');
    expect(table.packageNames).toEqual(['com.acme.mobile']);
    expect(table.stringCount).toBe(3);
    expect(table.stringPoolSize).toBeGreaterThan(0);
    expect(table.totalEntries).toBe(3);
    expect(table.locales).toEqual(['en', 'es', 'fr-CA']);
    expect(table.densities).toEqual(['mdpi', 'nodpi', 'xxhdpi', 'xxxhdpi']);
    expect(table.types.map((t) => t.type).sort()).toEqual(['drawable', 'string']);
  });
});

// ---------------------------------------------------------------------------
// 2. APK Binary XML (AXML) & resources.arsc Parsers
// ---------------------------------------------------------------------------

describe('APK AXML & resources.arsc Parsers', () => {
  it('decodes APK binary AXML manifest with UTF-8 string pool', () => {
    const axml = buildAxmlManifest({
      packageName: 'com.example.wallet',
      versionName: '2.9.1',
      versionCode: 291,
      minSdkVersion: 23,
      targetSdkVersion: 35,
      compileSdkVersion: 35,
      extractNativeLibs: true,
      debuggable: false,
      allowBackup: false,
      utf8: true,
    });
    const manifest = parseAxmlManifest(axml)!;
    expect(manifest).toEqual({
      packageName: 'com.example.wallet',
      versionName: '2.9.1',
      versionCode: 291,
      minSdkVersion: 23,
      targetSdkVersion: 35,
      compileSdkVersion: 35,
      extractNativeLibs: true,
      debuggable: false,
      allowBackup: false,
    });
  });

  it('decodes APK binary AXML manifest with UTF-16LE string pool', () => {
    const axml = buildAxmlManifest({
      packageName: 'com.example.utf16',
      versionName: '1.0.0',
      versionCode: 1,
      minSdkVersion: 21,
      targetSdkVersion: 34,
      extractNativeLibs: false,
      debuggable: true,
      allowBackup: true,
      utf8: false,
    });
    const manifest = parseAxmlManifest(axml)!;
    expect(manifest.packageName).toBe('com.example.utf16');
    expect(manifest.extractNativeLibs).toBe(false);
    expect(manifest.debuggable).toBe(true);
    expect(manifest.allowBackup).toBe(true);
  });

  it('parses APK resources.arsc packages, types, locales (including BCP-47 3-letter), and densities', () => {
    const arsc = buildArscTable({
      packageName: 'com.example.wallet',
      globalStrings: ['Hello', 'World', 'res/drawable-xxhdpi/hero.png'],
      typeNames: ['drawable', 'mipmap', 'layout', 'string'],
      typeConfigs: [
        {
          typeId: 1, // drawable
          density: 480, // xxhdpi
          entryOffsets: [0, 16, 0xffffffff, 32], // 3 present entries, 1 NO_ENTRY
          extraPayloadBytes: 256,
        },
        {
          typeId: 1, // drawable
          density: 640, // xxxhdpi
          entryOffsets: [0, 8],
          offset16: true,
          extraPayloadBytes: 128,
        },
        {
          typeId: 4, // string
          lang: 'en',
          region: 'US',
          entryOffsets: [0, 12],
          extraPayloadBytes: 64,
        },
        {
          typeId: 4, // string
          lang: 'fil', // packed 3-letter BCP-47 Filipino
          entryOffsets: [0],
          extraPayloadBytes: 32,
        },
      ],
    });
    const table = parseArsc(arsc)!;
    expect(table.format).toBe('arsc');
    expect(table.packageCount).toBe(1);
    expect(table.packageNames).toEqual(['com.example.wallet']);
    expect(table.stringCount).toBe(3);
    expect(table.totalEntries).toBe(8);
    expect(table.locales).toEqual(['en-US', 'fil']);
    expect(table.densities).toEqual(['xxhdpi', 'xxxhdpi']);

    const drawable = table.types.find((t) => t.type === 'drawable')!;
    expect(drawable.entryCount).toBe(5);
    expect(drawable.configCount).toBe(2);
    expect(drawable.bytes).toBeGreaterThan(384);

    const strType = table.types.find((t) => t.type === 'string')!;
    expect(strType.entryCount).toBe(3);
    expect(strType.configCount).toBe(2);
  });

  it('returns null gracefully on invalid AXML and ARSC buffers', () => {
    expect(parseAxmlManifest(Buffer.from('not-axml'))).toBeNull();
    expect(parseArsc(Buffer.from('not-arsc'))).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 3. Full DEX Package & Class Attribution + R8/ProGuard Detection
// ---------------------------------------------------------------------------

describe('Full DEX Package & Class Attribution Parser', () => {
  it('attributes DEX bytecode sizes by Java/Kotlin package prefix and class', () => {
    const dex = buildFullDex([
      {
        descriptor: 'Lcom/google/firebase/analytics/FirebaseAnalytics;',
        sourceFile: 'FirebaseAnalytics.java',
        fieldCount: 4,
        methods: [
          { insnsUnits: 120, hasDebugInfo: true },
          { insnsUnits: 80, hasDebugInfo: true },
        ],
      },
      {
        descriptor: 'Lcom/google/firebase/messaging/FirebaseMessaging;',
        sourceFile: 'FirebaseMessaging.java',
        fieldCount: 2,
        methods: [{ insnsUnits: 100, hasDebugInfo: true }],
      },
      {
        descriptor: 'Landroidx/compose/ui/LayoutNode;',
        sourceFile: 'LayoutNode.kt',
        fieldCount: 6,
        methods: [{ insnsUnits: 250, hasDebugInfo: true }],
      },
      {
        descriptor: 'Lkotlin/collections/MapsKt;',
        sourceFile: 'Maps.kt',
        fieldCount: 0,
        methods: [{ insnsUnits: 40, hasDebugInfo: false }],
      },
      {
        descriptor: 'Lcom/example/app/MainActivity;',
        sourceFile: 'MainActivity.kt',
        fieldCount: 3,
        methods: [{ insnsUnits: 30, hasDebugInfo: true }],
      },
    ]);

    const parsed = parseDex(dex, 'classes.dex', 4096)!;
    expect(parsed.version).toBe('039');
    expect(parsed.classDefsSize).toBe(5);
    expect(parsed.debugInfoItemCount).toBe(5);
    expect(parsed.codeBytes).toBeGreaterThan(1200);
    expect(parsed.likelyObfuscated).toBe(false);
    expect(parsed.obfuscatedClassRatio).toBe(0);

    const pkgs = parsed.packages!;
    const firebase = pkgs.find((p) => p.packageName === 'com.google.firebase')!;
    expect(firebase.classCount).toBe(2);
    expect(firebase.methodCount).toBe(3);
    expect(firebase.codeBytes).toBe(16 + 240 + 16 + 160 + 16 + 200);

    const compose = pkgs.find((p) => p.packageName === 'androidx.compose')!;
    expect(compose.classCount).toBe(1);
    expect(compose.codeBytes).toBe(16 + 500);

    expect(pkgs[0]?.packageName).toBe('com.google.firebase');
    expect(pkgs.some((p) => p.packageName === 'kotlin.collections')).toBe(true);
    expect(parsed.topClasses?.[0]?.className).toBe('androidx.compose.ui.LayoutNode');
    expect(parsed.topClasses?.[1]?.className).toBe('com.google.firebase.analytics.FirebaseAnalytics');
  });

  it('detects R8/ProGuard obfuscated DEX class names', () => {
    const dex = buildFullDex([
      { descriptor: 'La/a;', fieldCount: 1, methods: [{ insnsUnits: 20 }] },
      { descriptor: 'La/b;', fieldCount: 1, methods: [{ insnsUnits: 20 }] },
      { descriptor: 'Lb/c;', fieldCount: 1, methods: [{ insnsUnits: 20 }] },
      { descriptor: 'Lcom/example/a;', fieldCount: 1, methods: [{ insnsUnits: 20 }] },
      { descriptor: 'Lcom/example/b0;', fieldCount: 1, methods: [{ insnsUnits: 20 }] },
      { descriptor: 'Lcom/example/MainActivity;', fieldCount: 1, methods: [{ insnsUnits: 20 }] },
    ]);

    const parsed = parseDex(dex, 'classes.dex', 1024)!;
    expect(parsed.obfuscatedClassCount).toBe(5);
    expect(parsed.obfuscatedClassRatio).toBeGreaterThan(0.8);
    expect(parsed.likelyObfuscated).toBe(true);
    expect(parsed.debugInfoItemCount).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// 4. Upgraded ELF .so Parser (16 KB PT_LOAD Alignment & DT_NEEDED / DT_SONAME)
// ---------------------------------------------------------------------------

describe('Upgraded ELF .so Parser', () => {
  it('verifies 16 KB PT_LOAD alignment and parses DT_NEEDED / DT_SONAME and section breakdown', () => {
    const elf16k = buildRichElf64({
      machine: 0xb7,
      loadAligns: [16384, 65536],
      soname: 'librender.so',
      neededLibs: ['libc.so', 'libm.so', 'liblog.so', 'libandroid.so'],
      unstripped: false,
      textSize: 8192,
      rodataSize: 2048,
      dataSize: 1024,
    });

    const parsed = parseElf(elf16k, 'lib/arm64-v8a/librender.so', 6000)!;
    expect(parsed.minLoadAlign).toBe(16384);
    expect(parsed.is16KbAligned).toBe(true);
    expect(parsed.soname).toBe('librender.so');
    expect(parsed.neededLibs).toEqual(['libc.so', 'libm.so', 'liblog.so', 'libandroid.so']);
    expect(parsed.textSize).toBe(8192);
    expect(parsed.rodataSize).toBe(2048);
    expect(parsed.dataSize).toBe(1024);
    expect(parsed.isUnstripped).toBe(false);
  });

  it('flags 4 KB aligned PT_LOAD segments (including mixed 16 KB + 4 KB segments)', () => {
    const elf4k = buildRichElf64({
      machine: 0xb7,
      loadAligns: [16384, 4096],
      soname: 'liblegacy.so',
      neededLibs: ['libc.so'],
      unstripped: true,
    });

    const parsed = parseElf(elf4k, 'lib/arm64-v8a/liblegacy.so', 20_000)!;
    expect(parsed.minLoadAlign).toBe(4096);
    expect(parsed.is16KbAligned).toBe(false);
    expect(parsed.isUnstripped).toBe(true);
    expect(parsed.debugSections).toEqual(['.debug_info', '.debug_line']);
    expect(parsed.reclaimableBytes).toBeGreaterThanOrEqual(61_440);
  });
});

// ---------------------------------------------------------------------------
// 5. React Native / Expo & Hermes .hbc Analyzer
// ---------------------------------------------------------------------------

describe('React Native / Expo & Hermes .hbc Parser', () => {
  it('parses Hermes v96 header with trailing debug info and stripped v84 header', () => {
    const hbcDebug = buildHermesBytecode({
      version: 96,
      fileLength: 500_000,
      functionCount: 3200,
      stringCount: 15_000,
      stringStorageSize: 180_000,
      cjsModuleCount: 412,
      debugInfoOffset: 420_000,
    });
    expect(isHermesBytecode(hbcDebug)).toBe(true);
    const parsedDebug = parseHermesHeader(hbcDebug)!;
    expect(parsedDebug.version).toBe(96);
    expect(parsedDebug.functionCount).toBe(3200);
    expect(parsedDebug.stringCount).toBe(15_000);
    expect(parsedDebug.stringStorageSize).toBe(180_000);
    expect(parsedDebug.cjsModuleCount).toBe(412);
    expect(parsedDebug.debugInfoOffset).toBe(420_000);
    expect(parsedDebug.debugInfoBytes).toBe(80_000);
    expect(parsedDebug.hasDebugInfo).toBe(true);

    const hbcStripped = buildHermesBytecode({
      version: 84,
      fileLength: 300_000,
      debugInfoOffset: 0,
    });
    const parsedStripped = parseHermesHeader(hbcStripped)!;
    expect(parsedStripped.version).toBe(84);
    expect(parsedStripped.debugInfoBytes).toBe(0);
    expect(parsedStripped.hasDebugInfo).toBe(false);
  });

  it('distinguishes minified vs unminified JS bundles', () => {
    const unminified = Buffer.from(
      `function renderScreen(props) {\n    const title = props.title;\n    if (title) {\n        return title.toUpperCase();\n    }\n    return "Default";\n}\n//# sourceMappingURL=index.android.bundle.map\n`.repeat(
        40
      ),
      'utf8'
    );
    const minified = Buffer.from(
      `!function(e){var t={};function n(r){if(t[r])return t[r].exports;var o=t[r]={i:r,l:!1,exports:{}};return e[r].call(o.exports,o,o.exports,n),o.l=!0,o.exports}}([function(e,t){t.a=42}]);`.repeat(
        20
      ),
      'utf8'
    );

    const unminStats = analyzeJsMinification(unminified);
    expect(unminStats.isMinified).toBe(false);
    expect(unminStats.hasSourceMappingUrl).toBe(true);

    const minStats = analyzeJsMinification(minified);
    expect(minStats.isMinified).toBe(true);
    expect(minStats.hasSourceMappingUrl).toBe(false);
  });

  it('detects Expo + Hermes .hbc + dual JS engines + sourcemaps in an Android APK', () => {
    const apkPath = path.join(tmpDir, 'rn-expo.apk');
    const hbc = buildHermesBytecode({
      version: 96,
      fileLength: 240_000,
      debugInfoOffset: 190_000,
    });
    const fullHbc = Buffer.concat([hbc, Buffer.alloc(240_000 - hbc.length, 0x33)]);

    fs.writeFileSync(
      apkPath,
      buildZip([
        {
          path: 'AndroidManifest.xml',
          data: buildAxmlManifest({
            packageName: 'com.acme.rnapp',
            versionName: '1.5.0',
            versionCode: 150,
            minSdkVersion: 24,
            targetSdkVersion: 35,
            extractNativeLibs: false,
          }),
        },
        {
          path: 'resources.arsc',
          data: buildArscTable({
            packageName: 'com.acme.rnapp',
            globalStrings: ['RNApp'],
            typeNames: ['string'],
            typeConfigs: [{ typeId: 1, lang: 'en', entryOffsets: [0] }],
          }),
        },
        {
          path: 'classes.dex',
          data: buildFullDex([
            {
              descriptor: 'Lcom/facebook/react/ReactApplication;',
              fieldCount: 1,
              methods: [{ insnsUnits: 30 }],
            },
          ]),
        },
        {
          path: 'assets/index.android.bundle',
          data: fullHbc,
          compress: true,
        },
        {
          path: 'assets/index.android.bundle.hbc.map',
          data: Buffer.from('{"version":3,"sources":["index.js"]}'),
          compress: true,
        },
        {
          path: 'lib/arm64-v8a/libhermes.so',
          data: buildRichElf64({ loadAligns: [16384], soname: 'libhermes.so', neededLibs: ['libc.so'] }),
          compress: false,
        },
        {
          path: 'lib/arm64-v8a/libjsc.so',
          data: buildRichElf64({ loadAligns: [4096], soname: 'libjsc.so', neededLibs: ['libc.so'] }),
          compress: false,
        },
        {
          path: 'lib/arm64-v8a/libexpo-modules-core.so',
          data: buildRichElf64({ loadAligns: [16384], soname: 'libexpo-modules-core.so' }),
          compress: false,
        },
      ])
    );

    const analysis = analyzeBundle(apkPath);
    expect(analysis.complete).toBe(true);
    expect(analysis.android?.manifest?.packageName).toBe('com.acme.rnapp');
    expect(analysis.android?.nativeLibPackaging?.status).toBe('ok');
    expect(analysis.android?.nativeLibPackaging?.unaligned16KbCount).toBe(1);

    const rn = analysis.reactNative!;
    expect(rn).toBeDefined();
    expect(rn.detected).toBe(true);
    expect(rn.isExpo).toBe(true);
    expect(rn.jsEngines).toEqual(['hermes', 'jsc']);
    expect(rn.hasDualJsEngines).toBe(true);
    expect(rn.bundles).toHaveLength(1);
    expect(rn.bundles[0]?.kind).toBe('hermes');
    expect(rn.bundles[0]?.hermes?.debugInfoBytes).toBe(50_000);
    expect(rn.totalHermesDebugInfoBytes).toBe(50_000);
    expect(rn.sourcemaps).toHaveLength(1);
    expect(rn.jsBundleSharePercent).toBeGreaterThan(0);

    // Zero underscore keys anywhere in JSON
    const underscoreKeys = collectAllKeys(JSON.parse(JSON.stringify(analysis))).filter((k) =>
      k.includes('_')
    );
    expect(underscoreKeys).toEqual([]);
  });

  it('detects unminified JS bundle on iOS (.ipa) via generic entry analysis', () => {
    const ipaPath = path.join(tmpDir, 'rn-ios.ipa');
    const unminifiedJs = Buffer.from(
      `function App() {\n    const message = "Hello RN";\n    return message;\n}\n//# sourceMappingURL=main.jsbundle.map\n`.repeat(
        100
      ),
      'utf8'
    );

    fs.writeFileSync(
      ipaPath,
      buildZip([
        {
          path: 'Payload/RNApp.app/Info.plist',
          data: buildBinaryPlist({
            CFBundleDisplayName: 'RNApp',
            CFBundleIdentifier: 'com.acme.rnios',
            CFBundleShortVersionString: '1.0.0',
            CFBundleExecutable: 'RNApp',
          }),
        },
        {
          path: 'Payload/RNApp.app/RNApp',
          data: buildThinMachO64({ cpuType: 'arm64', bodySize: 40_000, unstripped: false }),
        },
        { path: 'Payload/RNApp.app/main.jsbundle', data: unminifiedJs },
      ])
    );

    const analysis = analyzeBundle(ipaPath);
    expect(analysis.platform).toBe('ios');
    expect(analysis.reactNative?.detected).toBe(true);
    expect(analysis.reactNative?.isExpo).toBe(false);
    expect(analysis.reactNative?.bundles[0]?.kind).toBe('js');
    expect(analysis.reactNative?.bundles[0]?.isMinified).toBe(false);
    expect(analysis.reactNative?.bundles[0]?.hasSourceMappingUrl).toBe(true);
    expect(analysis.flutter).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 6. Flutter Analyzer (Android APK + iOS IPA + AssetManifest.bin)
// ---------------------------------------------------------------------------

describe('Flutter Bundle Analyzer', () => {
  it('decodes StandardMessageCodec AssetManifest.bin keys', () => {
    const bin = buildFlutterAssetManifestBin([
      'assets/images/logo.png',
      'fonts/MaterialIcons-Regular.otf',
      'shaders/ink_sparkle.frag',
    ]);
    expect(parseFlutterAssetManifestBin(bin)).toEqual([
      'assets/images/logo.png',
      'fonts/MaterialIcons-Regular.otf',
      'shaders/ink_sparkle.frag',
    ]);
  });

  it('analyzes Flutter Android APK (flutter_assets, non-tree-shaken MaterialIcons, unsplit libapp.so)', () => {
    const apkPath = path.join(tmpDir, 'flutter-app.apk');
    const assetManifest = JSON.stringify({
      'assets/hero.png': ['assets/hero.png'],
      'fonts/MaterialIcons-Regular.otf': ['fonts/MaterialIcons-Regular.otf'],
      'shaders/ink_sparkle.frag': ['shaders/ink_sparkle.frag'],
    });
    const fontManifest = JSON.stringify([
      { family: 'MaterialIcons', fonts: [{ asset: 'fonts/MaterialIcons-Regular.otf' }] },
      { family: 'Inter', fonts: [{ asset: 'fonts/Inter-Regular.ttf' }] },
    ]);

    fs.writeFileSync(
      apkPath,
      buildZip([
        {
          path: 'AndroidManifest.xml',
          data: buildAxmlManifest({
            packageName: 'com.acme.flutterapp',
            versionName: '3.0.0',
            versionCode: 300,
            minSdkVersion: 24,
            targetSdkVersion: 35,
            extractNativeLibs: true,
          }),
        },
        {
          path: 'resources.arsc',
          data: buildArscTable({
            packageName: 'com.acme.flutterapp',
            globalStrings: ['FlutterApp'],
            typeNames: ['string'],
            typeConfigs: [{ typeId: 1, lang: 'en', entryOffsets: [0] }],
          }),
        },
        {
          path: 'classes.dex',
          data: buildFullDex([
            {
              descriptor: 'Lio/flutter/embedding/android/FlutterActivity;',
              fieldCount: 2,
              methods: [{ insnsUnits: 50 }],
            },
          ]),
        },
        {
          path: 'lib/arm64-v8a/libapp.so',
          data: buildRichElf64({ loadAligns: [16384], unstripped: true, soname: 'libapp.so' }),
          compress: false, // triggers extractNativeLibs=true uncompressed mismatch!
        },
        {
          path: 'lib/arm64-v8a/libflutter.so',
          data: buildRichElf64({ loadAligns: [16384], unstripped: false, soname: 'libflutter.so' }),
          compress: false,
        },
        { path: 'assets/flutter_assets/AssetManifest.json', data: Buffer.from(assetManifest) },
        { path: 'assets/flutter_assets/FontManifest.json', data: Buffer.from(fontManifest) },
        { path: 'assets/flutter_assets/NOTICES.Z', data: Buffer.alloc(12_000, 0x5a) },
        { path: 'assets/flutter_assets/shaders/ink_sparkle.frag', data: Buffer.alloc(4096, 0x10) },
        { path: 'assets/flutter_assets/assets/hero.png', data: Buffer.alloc(60_000, 0x77), compress: false },
        {
          path: 'assets/flutter_assets/fonts/MaterialIcons-Regular.otf',
          data: Buffer.alloc(210_000, 0x44),
        },
        {
          // Tree-shaken small CupertinoIcons (< 150 KB) should NOT be flagged
          path: 'assets/flutter_assets/fonts/CupertinoIcons.ttf',
          data: Buffer.alloc(18_000, 0x45),
        },
      ])
    );

    const analysis = analyzeBundle(apkPath);
    expect(analysis.complete).toBe(true);
    expect(analysis.android?.nativeLibPackaging?.status).toBe('uncompressed-with-extract-true');
    expect(analysis.android?.dexPackages?.[0]?.packageName).toBe('io.flutter.embedding');

    const fl = analysis.flutter!;
    expect(fl).toBeDefined();
    expect(fl.detected).toBe(true);
    expect(fl.manifestAssetCount).toBe(3);
    expect(fl.manifestFontFamilies).toEqual(['Inter', 'MaterialIcons']);
    expect(fl.noticesUncompressedBytes).toBe(12_000);
    expect(fl.shaderCount).toBe(1);
    expect(fl.shaderBytes).toBe(4096);
    expect(fl.nonTreeShakenIconFonts).toHaveLength(1);
    expect(fl.nonTreeShakenIconFonts[0]?.fontName).toBe('MaterialIcons-Regular.otf');
    expect(fl.hasUnsplitDebugInfo).toBe(true);
    expect(fl.unsplitDebugInfoBytes).toBeGreaterThan(0);
    expect(fl.unsplitDebugBinaries[0]?.path).toBe('lib/arm64-v8a/libapp.so');
    expect(fl.assetBreakdown.map((b) => b.category).sort()).toEqual([
      'fonts',
      'images',
      'manifests',
      'shaders',
    ]);

    const underscoreKeys = collectAllKeys(JSON.parse(JSON.stringify(analysis))).filter((k) =>
      k.includes('_')
    );
    expect(underscoreKeys).toEqual([]);
  });

  it('analyzes Flutter iOS IPA with AssetManifest.bin and unstripped App.framework/App', () => {
    const ipaPath = path.join(tmpDir, 'flutter-ios.ipa');
    const manifestBin = buildFlutterAssetManifestBin(['assets/a.png', 'assets/b.png']);

    fs.writeFileSync(
      ipaPath,
      buildZip([
        {
          path: 'Payload/Runner.app/Info.plist',
          data: buildBinaryPlist({
            CFBundleDisplayName: 'Runner',
            CFBundleIdentifier: 'com.acme.runner',
            CFBundleShortVersionString: '1.0.0',
            CFBundleExecutable: 'Runner',
          }),
        },
        {
          path: 'Payload/Runner.app/Runner',
          data: buildThinMachO64({ cpuType: 'arm64', bodySize: 40_000, unstripped: false }),
        },
        {
          path: 'Payload/Runner.app/Frameworks/App.framework/App',
          data: buildThinMachO64({ cpuType: 'arm64', bodySize: 80_000, unstripped: true }),
        },
        {
          path: 'Payload/Runner.app/Frameworks/Flutter.framework/Flutter',
          data: buildThinMachO64({ cpuType: 'arm64', bodySize: 100_000, unstripped: false }),
        },
        {
          path: 'Payload/Runner.app/Frameworks/App.framework/flutter_assets/AssetManifest.bin',
          data: manifestBin,
        },
        {
          path: 'Payload/Runner.app/Frameworks/App.framework/flutter_assets/fonts/CupertinoIcons.ttf',
          data: Buffer.alloc(260_000, 0x21),
        },
      ])
    );

    const analysis = analyzeBundle(ipaPath);
    expect(analysis.platform).toBe('ios');
    const fl = analysis.flutter!;
    expect(fl).toBeDefined();
    expect(fl.manifestAssetCount).toBe(2);
    expect(fl.nonTreeShakenIconFonts).toHaveLength(1);
    expect(fl.nonTreeShakenIconFonts[0]?.fontName).toBe('CupertinoIcons.ttf');
    expect(fl.hasUnsplitDebugInfo).toBe(true);
    expect(fl.unsplitDebugBinaries[0]?.path).toBe('Frameworks/App.framework/App');
    expect(analysis.reactNative).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 7. End-to-End AAB Integration + Graceful Degradation on Corrupt Inputs
// ---------------------------------------------------------------------------

describe('End-to-End AAB Integration & Graceful Degradation', () => {
  it('parses full AAB with BundleConfig.pb, proto manifest, resources.pb, DEX packages, and respects disabled ABI splits', () => {
    const aabPath = path.join(tmpDir, 'full-release.aab');
    const arm64Elf = buildRichElf64({ loadAligns: [16384], soname: 'libcore.so', neededLibs: ['libc.so'] });
    const x86Elf = buildRichElf64({ machine: 0x3e, loadAligns: [16384], soname: 'libcore.so' });

    fs.writeFileSync(
      aabPath,
      buildZip([
        {
          path: 'BundleConfig.pb',
          data: buildBundleConfigPb({
            bundletoolVersion: '1.16.0',
            splits: [
              { value: 1, negate: true }, // ABI split explicitly disabled!
              { value: 2, negate: false },
            ],
            uncompressedGlobs: ['**/*.tflite'],
          }),
        },
        {
          path: 'base/manifest/AndroidManifest.xml',
          data: buildProtoManifestPb({
            packageName: 'com.acme.bundleapp',
            versionName: '5.1.0',
            versionCode: 510,
            minSdkVersion: 26,
            targetSdkVersion: 35,
            extractNativeLibs: false,
          }),
        },
        {
          path: 'base/resources.pb',
          data: buildProtoResourcesPb({
            packageName: 'com.acme.bundleapp',
            strings: ['res/drawable/hero.webp'],
            types: [
              {
                name: 'drawable',
                entries: [{ name: 'hero', configs: [{ density: 480 }] }],
              },
            ],
          }),
        },
        {
          path: 'base/dex/classes.dex',
          data: buildFullDex([
            {
              descriptor: 'Lcom/acme/bundleapp/HomeScreen;',
              sourceFile: 'HomeScreen.kt',
              fieldCount: 2,
              methods: [{ insnsUnits: 90, hasDebugInfo: true }],
            },
          ]),
        },
        { path: 'base/lib/arm64-v8a/libcore.so', data: arm64Elf, compress: false },
        { path: 'base/lib/x86_64/libcore.so', data: x86Elf, compress: false },
      ])
    );

    const analysis = analyzeBundle(aabPath);
    expect(analysis.complete).toBe(true);
    expect(analysis.skippedChecks).toEqual([]);
    expect(analysis.android?.bundleConfig?.abiSplitEnabled).toBe(false);
    expect(analysis.android?.manifest?.packageName).toBe('com.acme.bundleapp');
    expect(analysis.android?.resourceTable?.format).toBe('proto');
    expect(analysis.android?.resourceTable?.densities).toEqual(['xxhdpi']);
    expect(analysis.android?.dexPackages?.[0]?.packageName).toBe('com.acme.bundleapp');
    // Since ABI split is disabled in BundleConfig.pb, downloadSize equals totalCompressedSize
    expect(analysis.sizes.downloadSize).toBe(analysis.sizes.totalCompressedSize);

    const underscoreKeys = collectAllKeys(JSON.parse(JSON.stringify(analysis))).filter((k) =>
      k.includes('_')
    );
    expect(underscoreKeys).toEqual([]);
  });

  it('degrades gracefully into skippedChecks without crashing on corrupt Android binary tables', () => {
    const corruptAab = path.join(tmpDir, 'corrupt.aab');
    fs.writeFileSync(
      corruptAab,
      buildZip([
        { path: 'BundleConfig.pb', data: Buffer.from([0x0a, 0xff, 0xff]) }, // truncated protobuf
        { path: 'base/manifest/AndroidManifest.xml', data: Buffer.from('not-protobuf') },
        { path: 'base/resources.pb', data: Buffer.from([0xff, 0xff, 0xff]) },
        { path: 'base/dex/classes.dex', data: Buffer.from('corrupt-dex') },
        { path: 'base/lib/arm64-v8a/libbad.so', data: Buffer.from('not-elf') },
      ])
    );

    const analysis = analyzeBundle(corruptAab);
    expect(analysis.ok).toBe(true);
    expect(analysis.complete).toBe(false);
    const checks = new Set(analysis.skippedChecks.map((s) => s.check));
    expect(checks.has('android-bundle-config')).toBe(true);
    expect(checks.has('android-manifest')).toBe(true);
    expect(checks.has('android-resources')).toBe(true);
    expect(checks.has('android-dex')).toBe(true);
    expect(checks.has('android-elf')).toBe(true);
  });

  it('flags compressed .so with extractNativeLibs=false and validates all reports against report.schema.json', () => {
    const apkPath = path.join(tmpDir, 'compressed-extract-false.apk');
    fs.writeFileSync(
      apkPath,
      buildZip([
        {
          path: 'AndroidManifest.xml',
          data: buildAxmlManifest({
            packageName: 'com.acme.mismatch',
            versionName: '1.0.0',
            versionCode: 1,
            minSdkVersion: 24,
            targetSdkVersion: 35,
            extractNativeLibs: false,
          }),
        },
        {
          path: 'lib/arm64-v8a/libcore.so',
          data: buildRichElf64({ loadAligns: [16384], soname: 'libcore.so' }),
          compress: true, // compressed + extractNativeLibs=false -> mismatch!
        },
      ])
    );

    const analysis = analyzeBundle(apkPath);
    expect(analysis.android?.nativeLibPackaging?.status).toBe('compressed-with-extract-false');
    expect(analysis.android?.nativeLibPackaging?.compressedCount).toBe(1);
    expect(analysis.android?.nativeLibs[0]?.isUncompressedInArchive).toBe(false);

    // Validate full serialized JSON reports against schemas/report.schema.json
    const schemaPath = path.resolve(process.cwd(), 'schemas/report.schema.json');
    const reportSchema = JSON.parse(fs.readFileSync(schemaPath, 'utf8')) as Record<string, unknown>;
    expect(reportSchema.$schema).toBe('https://json-schema.org/draft/2020-12/schema');

    const resolveRef = (root: Record<string, unknown>, ref: string): Record<string, unknown> => {
      let cur: unknown = root;
      for (const part of ref.slice(2).split('/')) {
        cur = (cur as Record<string, unknown>)[part];
      }
      return cur as Record<string, unknown>;
    };

    const checkType = (val: unknown, t: string): boolean => {
      if (t === 'null') return val === null;
      if (t === 'boolean') return typeof val === 'boolean';
      if (t === 'string') return typeof val === 'string';
      if (t === 'number') return typeof val === 'number' && Number.isFinite(val);
      if (t === 'integer') return typeof val === 'number' && Number.isInteger(val);
      if (t === 'array') return Array.isArray(val);
      if (t === 'object') return val !== null && typeof val === 'object' && !Array.isArray(val);
      return false;
    };

    const validate = (
      root: Record<string, unknown>,
      schema: Record<string, unknown>,
      val: unknown,
      loc = '$'
    ): string[] => {
      const errs: string[] = [];
      if (typeof schema.$ref === 'string') {
        return validate(root, resolveRef(root, schema.$ref), val, loc);
      }
      if (schema.type !== undefined) {
        const types = Array.isArray(schema.type) ? (schema.type as string[]) : [schema.type as string];
        if (!types.some((t) => checkType(val, t))) {
          errs.push(`${loc}: bad type`);
          return errs;
        }
      }
      if (schema.const !== undefined && val !== schema.const) {
        errs.push(`${loc}: const mismatch`);
      }
      if (Array.isArray(schema.enum) && !schema.enum.includes(val)) {
        errs.push(`${loc}: enum mismatch (${String(val)})`);
      }
      if (Array.isArray(val) && schema.items && typeof schema.items === 'object') {
        val.forEach((item, idx) =>
          errs.push(...validate(root, schema.items as Record<string, unknown>, item, `${loc}[${idx}]`))
        );
      }
      if (val && typeof val === 'object' && !Array.isArray(val)) {
        if (Array.isArray(schema.required)) {
          for (const req of schema.required as string[]) {
            if (!(req in val)) errs.push(`${loc}: missing required "${req}"`);
          }
        }
        const props = (schema.properties ?? {}) as Record<string, Record<string, unknown>>;
        for (const [k, v] of Object.entries(val)) {
          if (k in props) {
            errs.push(...validate(root, props[k]!, v, `${loc}.${k}`));
          } else if (schema.additionalProperties === false) {
            errs.push(`${loc}: unexpected property "${k}"`);
          }
        }
      }
      return errs;
    };

    for (const bundleFile of ['full-release.aab', 'rn-expo.apk', 'flutter-app.apk', 'flutter-ios.ipa']) {
      const fullPath = path.join(tmpDir, bundleFile);
      const report = JSON.parse(JSON.stringify(analyzeBundle(fullPath)));
      const errors = validate(reportSchema, reportSchema, report);
      expect(errors, `${bundleFile} schema errors`).toEqual([]);
      const underscoreKeys = collectAllKeys(report).filter((k) => k.includes('_'));
      expect(underscoreKeys, `${bundleFile} underscore keys`).toEqual([]);
    }
  });
});
