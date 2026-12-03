import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';

// Standard CRC-32 table for valid ZIP generation
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[n] = c >>> 0;
}

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export interface ZipInputFile {
  path: string;
  data: Buffer;
  compress?: boolean;
}

export function buildZip(files: ZipInputFile[]): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(file.path, 'utf8');
    const shouldCompress = file.compress ?? true;
    const compressed = shouldCompress ? zlib.deflateRawSync(file.data) : file.data;
    const method = shouldCompress ? 8 : 0;
    const crc = crc32(file.data);

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(file.data.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);

    localChunks.push(lfh, nameBuf, compressed);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(file.data.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(0, 38);
    cdh.writeUInt32LE(offset, 42);

    centralChunks.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compressed.length;
  }

  const centralDir = Buffer.concat(centralChunks);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDir, eocd]);
}

function encodeBplistLength(typeNibble: number, len: number): Buffer {
  if (len < 15) {
    return Buffer.from([(typeNibble << 4) | len]);
  }
  if (len < 256) {
    return Buffer.from([(typeNibble << 4) | 0x0f, 0x10, len]);
  }
  const b = Buffer.alloc(4);
  b[0] = (typeNibble << 4) | 0x0f;
  b[1] = 0x11;
  b.writeUInt16BE(len, 2);
  return b;
}

export function buildBinaryPlist(dict: Record<string, string | number | boolean>): Buffer {
  const entries = Object.entries(dict);
  // Object 0 = root dict, followed by all keys, then all values
  const objects: Buffer[] = [];
  const count = entries.length;

  // Placeholder for object 0 (dict)
  const dictHeader = encodeBplistLength(0xd, count);
  const dictRefs = Buffer.alloc(count * 2);
  for (let i = 0; i < count; i++) {
    dictRefs[i] = 1 + i; // key ref
    dictRefs[count + i] = 1 + count + i; // value ref
  }
  objects.push(Buffer.concat([dictHeader, dictRefs]));

  for (const [k] of entries) {
    const strBuf = Buffer.from(k, 'latin1');
    objects.push(Buffer.concat([encodeBplistLength(0x5, strBuf.length), strBuf]));
  }
  for (const [, v] of entries) {
    if (typeof v === 'string') {
      const strBuf = Buffer.from(v, 'latin1');
      objects.push(Buffer.concat([encodeBplistLength(0x5, strBuf.length), strBuf]));
    } else if (typeof v === 'boolean') {
      objects.push(Buffer.from([v ? 0x09 : 0x08]));
    } else {
      const b = Buffer.alloc(5);
      b[0] = 0x12; // 4-byte int
      b.writeUInt32BE(v, 1);
      objects.push(b);
    }
  }

  const header = Buffer.from('bplist00', 'ascii');
  const offsets: number[] = [];
  let cursor = header.length;
  for (const obj of objects) {
    offsets.push(cursor);
    cursor += obj.length;
  }

  const offsetTableOffset = cursor;
  const offsetIntSize = cursor < 256 ? 1 : 2;
  const offsetTable = Buffer.alloc(objects.length * offsetIntSize);
  for (let i = 0; i < offsets.length; i++) {
    if (offsetIntSize === 1) offsetTable.writeUInt8(offsets[i]!, i);
    else offsetTable.writeUInt16BE(offsets[i]!, i * 2);
  }

  const trailer = Buffer.alloc(32);
  trailer.writeUInt8(offsetIntSize, 6);
  trailer.writeUInt8(1, 7); // objectRefSize = 1
  trailer.writeBigUInt64BE(BigInt(objects.length), 8);
  trailer.writeBigUInt64BE(0n, 16); // topObject = 0
  trailer.writeBigUInt64BE(BigInt(offsetTableOffset), 24);

  return Buffer.concat([header, ...objects, offsetTable, trailer]);
}

function writeFixedStr(buf: Buffer, offset: number, str: string, maxLen: number): void {
  const b = Buffer.from(str, 'ascii');
  b.copy(buf, offset, 0, Math.min(b.length, maxLen));
}

export interface MachOBuildOptions {
  cpuType?: 'arm64' | 'x86_64' | 'armv7';
  bodySize?: number;
  unstripped?: boolean;
  bitcodeSize?: number;
  swiftMetadataSize?: number;
}

export function buildThinMachO64(opts: MachOBuildOptions = {}): Buffer {
  const cpuMap = {
    arm64: 0x0100000c,
    x86_64: 0x01000007,
    armv7: 0x0000000c,
  };
  const cpuType = cpuMap[opts.cpuType ?? 'arm64'];
  const cpuSubtype = opts.cpuType === 'armv7' ? 9 : 0;

  const commands: Buffer[] = [];

  // __TEXT segment with optional Swift metadata sections
  const textSections: Array<{ name: string; seg: string; size: number }> = [
    { name: '__text', seg: '__TEXT', size: opts.bodySize ?? 65536 },
  ];
  if (opts.swiftMetadataSize && opts.swiftMetadataSize > 0) {
    const half = Math.floor(opts.swiftMetadataSize / 2);
    textSections.push({ name: '__swift5_reflstr', seg: '__TEXT', size: half });
    textSections.push({ name: '__swift5_fieldmd', seg: '__TEXT', size: opts.swiftMetadataSize - half });
  }

  const textCmdSize = 72 + textSections.length * 80;
  const textCmd = Buffer.alloc(textCmdSize);
  textCmd.writeUInt32LE(0x19, 0); // LC_SEGMENT_64
  textCmd.writeUInt32LE(textCmdSize, 4);
  writeFixedStr(textCmd, 8, '__TEXT', 16);
  textCmd.writeBigUInt64LE(BigInt(opts.bodySize ?? 65536), 32);
  textCmd.writeBigUInt64LE(BigInt(opts.bodySize ?? 65536), 48);
  textCmd.writeUInt32LE(textSections.length, 64);
  textSections.forEach((sec, idx) => {
    const off = 72 + idx * 80;
    writeFixedStr(textCmd, off, sec.name, 16);
    writeFixedStr(textCmd, off + 16, sec.seg, 16);
    textCmd.writeBigUInt64LE(BigInt(sec.size), off + 40);
  });
  commands.push(textCmd);

  // __DATA segment
  const dataCmd = Buffer.alloc(72);
  dataCmd.writeUInt32LE(0x19, 0);
  dataCmd.writeUInt32LE(72, 4);
  writeFixedStr(dataCmd, 8, '__DATA', 16);
  dataCmd.writeBigUInt64LE(16384n, 32);
  dataCmd.writeBigUInt64LE(16384n, 48);
  commands.push(dataCmd);

  // Optional __LLVM bitcode segment
  if (opts.bitcodeSize && opts.bitcodeSize > 0) {
    const llvmCmd = Buffer.alloc(72 + 80);
    llvmCmd.writeUInt32LE(0x19, 0);
    llvmCmd.writeUInt32LE(72 + 80, 4);
    writeFixedStr(llvmCmd, 8, '__LLVM', 16);
    llvmCmd.writeBigUInt64LE(BigInt(opts.bitcodeSize), 32);
    llvmCmd.writeBigUInt64LE(BigInt(opts.bitcodeSize), 48);
    llvmCmd.writeUInt32LE(1, 64);
    writeFixedStr(llvmCmd, 72, '__bitcode', 16);
    writeFixedStr(llvmCmd, 72 + 16, '__LLVM', 16);
    llvmCmd.writeBigUInt64LE(BigInt(opts.bitcodeSize), 72 + 40);
    commands.push(llvmCmd);
  }

  // LC_SYMTAB
  const symCount = opts.unstripped ? 120 : 12;
  const strSize = opts.unstripped ? 32768 : 512;
  const symCmd = Buffer.alloc(24);
  symCmd.writeUInt32LE(0x02, 0); // LC_SYMTAB
  symCmd.writeUInt32LE(24, 4);
  commands.push(symCmd);

  const cmdBlob = Buffer.concat(commands);
  const symOffset = 32 + cmdBlob.length;
  const nlistBlob = Buffer.alloc(symCount * 16);
  for (let i = 0; i < symCount; i++) {
    const off = i * 16;
    nlistBlob.writeUInt32LE(i * 16, off);
    if (opts.unstripped) {
      // Mix of N_STAB debug symbols (0x24) and local N_SECT symbols (0x0e)
      nlistBlob.writeUInt8(i % 2 === 0 ? 0x24 : 0x0e, off + 4);
    } else {
      // External dynamic symbols only (N_EXT | N_UNDF = 0x01)
      nlistBlob.writeUInt8(0x01, off + 4);
    }
  }
  const strOffset = symOffset + nlistBlob.length;
  const strBlob = Buffer.alloc(strSize, 0x41);

  // Patch LC_SYMTAB offsets inside cmdBlob
  const symCmdPos = cmdBlob.length - 24;
  cmdBlob.writeUInt32LE(symOffset, symCmdPos + 8);
  cmdBlob.writeUInt32LE(symCount, symCmdPos + 12);
  cmdBlob.writeUInt32LE(strOffset, symCmdPos + 16);
  cmdBlob.writeUInt32LE(strSize, symCmdPos + 20);

  const header = Buffer.alloc(32);
  header.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64
  header.writeUInt32LE(cpuType, 4);
  header.writeUInt32LE(cpuSubtype, 8);
  header.writeUInt32LE(2, 12); // MH_EXECUTE
  header.writeUInt32LE(commands.length, 16);
  header.writeUInt32LE(cmdBlob.length, 20);

  const minTotal = Math.max(
    header.length + cmdBlob.length + nlistBlob.length + strBlob.length,
    opts.bodySize ?? 0
  );
  const padLen = Math.max(
    0,
    minTotal - (header.length + cmdBlob.length + nlistBlob.length + strBlob.length)
  );
  // Realistic ~50% compressible deterministic machine-code-like payload (instead of 99.8% compressible constant bytes)
  const padding = Buffer.alloc(padLen);
  let prng = (cpuType ^ padLen ^ 0x9e3779b9) >>> 0;
  for (let i = 0; i < padLen; i++) {
    if ((i & 0x1ff) < 0x100) {
      prng = (Math.imul(1664525, prng) + 1013904223) >>> 0;
      padding[i] = (prng >>> 24) & 0xff;
    } else {
      padding[i] = 0x90;
    }
  }

  return Buffer.concat([header, cmdBlob, nlistBlob, strBlob, padding]);
}

export function buildFatMachO(
  slices: Array<{ cpuType: number; cpuSubtype?: number; data: Buffer }>
): Buffer {
  const headerSize = 8 + slices.length * 20;
  const header = Buffer.alloc(headerSize);
  header.writeUInt32BE(0xcafebabe, 0); // FAT_MAGIC
  header.writeUInt32BE(slices.length, 4);

  let offset = Math.ceil(headerSize / 4096) * 4096;
  const parts: Buffer[] = [header];
  let cursor = headerSize;

  slices.forEach((slice, idx) => {
    if (offset > cursor) {
      parts.push(Buffer.alloc(offset - cursor));
      cursor = offset;
    }
    const entryOff = 8 + idx * 20;
    header.writeUInt32BE(slice.cpuType, entryOff);
    header.writeUInt32BE(slice.cpuSubtype ?? 0, entryOff + 4);
    header.writeUInt32BE(offset, entryOff + 8);
    header.writeUInt32BE(slice.data.length, entryOff + 12);
    header.writeUInt32BE(12, entryOff + 16);

    parts.push(slice.data);
    cursor += slice.data.length;
    offset = Math.ceil(cursor / 4096) * 4096;
  });

  return Buffer.concat(parts);
}

export function buildAssetsCar(assetNames: string[]): Buffer {
  // Block 0 is null; blocks 1..N hold tree header, leaf node, keys, values
  const blocks: Buffer[] = [Buffer.alloc(0)];
  const addBlock = (b: Buffer): number => {
    blocks.push(b);
    return blocks.length - 1;
  };

  // Build FACETKEYS leaf entries
  const facetEntries: Array<{ keyIdx: number; valIdx: number }> = [];
  const renditionEntries: Array<{ keyIdx: number; valIdx: number }> = [];

  for (const name of assetNames) {
    const keyIdx = addBlock(Buffer.from(`${name}\0`, 'utf8'));
    const valIdx = addBlock(Buffer.alloc(16, 1));
    facetEntries.push({ keyIdx, valIdx });

    const csi = Buffer.alloc(512);
    csi.write('CTSI', 0, 'ascii');
    Buffer.from(name, 'utf8').copy(csi, 36, 0, Math.min(name.length, 127));
    const rKeyIdx = addBlock(Buffer.alloc(8, 2));
    const rValIdx = addBlock(csi);
    renditionEntries.push({ keyIdx: rKeyIdx, valIdx: rValIdx });
  }

  const makeLeafNode = (entries: Array<{ keyIdx: number; valIdx: number }>): number => {
    const node = Buffer.alloc(12 + entries.length * 8);
    node.writeUInt16BE(1, 0); // isLeaf = 1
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

  const facetTreeIdx = makeTreeHeader(makeLeafNode(facetEntries), assetNames.length);
  const renditionTreeIdx = makeTreeHeader(makeLeafNode(renditionEntries), assetNames.length);

  // Lay out data blocks starting at offset 512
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
  blockTableEntries.forEach((entry, i) => {
    indexTable.writeUInt32BE(entry.addr, 4 + i * 8);
    indexTable.writeUInt32BE(entry.len, 4 + i * 8 + 4);
  });
  cursor += indexTable.length;

  const varsOffset = cursor;
  const varItems = [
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

export function buildDex(opts: {
  version?: string;
  fileSize?: number;
  strings?: number;
  types?: number;
  protos?: number;
  fields?: number;
  methods?: number;
  classes?: number;
}): Buffer {
  const size = Math.max(112, opts.fileSize ?? 8192);
  const buf = Buffer.alloc(size);
  buf.write(`dex\n${opts.version ?? '039'}\0`, 0, 'ascii');
  buf.writeUInt32LE(size, 32);
  buf.writeUInt32LE(0x70, 36);
  buf.writeUInt32LE(0x12345678, 40);
  buf.writeUInt32LE(opts.strings ?? 1200, 56);
  buf.writeUInt32LE(opts.types ?? 320, 64);
  buf.writeUInt32LE(opts.protos ?? 410, 72);
  buf.writeUInt32LE(opts.fields ?? 650, 80);
  buf.writeUInt32LE(opts.methods ?? 2450, 88);
  buf.writeUInt32LE(opts.classes ?? 180, 96);
  return buf;
}

export function buildElf64(opts: {
  machine?: number;
  unstripped?: boolean;
  debugInfoSize?: number;
  symtabSize?: number;
}): Buffer {
  const machine = opts.machine ?? 0xb7; // aarch64
  const sections: Array<{ name: string; type: number; size: number; link?: number }> = [
    { name: '', type: 0, size: 0 },
    { name: '.text', type: 1, size: 16384 },
  ];

  if (opts.unstripped) {
    const strtabIdx = sections.length + 1;
    sections.push({ name: '.symtab', type: 2, size: opts.symtabSize ?? 24576, link: strtabIdx });
    sections.push({ name: '.strtab', type: 3, size: 8192 });
    sections.push({ name: '.debug_info', type: 1, size: opts.debugInfoSize ?? 65536 });
    sections.push({ name: '.debug_line', type: 1, size: 16384 });
  }
  const shstrndx = sections.length;
  sections.push({ name: '.shstrtab', type: 3, size: 0 });

  // Build .shstrtab bytes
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
  const shstrOff = ehdrSize;
  const shoff = shstrOff + shstrtabBuf.length;
  const shTable = Buffer.alloc(sections.length * 64);

  let fakeDataOffset = shoff + shTable.length;
  sections.forEach((sec, i) => {
    const off = i * 64;
    shTable.writeUInt32LE(nameOffsets[i]!, off);
    shTable.writeUInt32LE(sec.type, off + 4);
    const fileOff = i === shstrndx ? shstrOff : fakeDataOffset;
    shTable.writeBigUInt64LE(BigInt(fileOff), off + 24);
    shTable.writeBigUInt64LE(BigInt(sec.size), off + 32);
    shTable.writeUInt32LE(sec.link ?? 0, off + 40);
    if (i !== shstrndx) fakeDataOffset += sec.size;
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
  ehdr.writeBigUInt64LE(BigInt(shoff), 40);
  ehdr.writeUInt16LE(ehdrSize, 52);
  ehdr.writeUInt16LE(64, 58); // e_shentsize
  ehdr.writeUInt16LE(sections.length, 60);
  ehdr.writeUInt16LE(shstrndx, 62);

  const payloadPadding = Buffer.alloc(
    opts.unstripped ? 120_000 : 16_384,
    0xab
  );

  return Buffer.concat([ehdr, shstrtabBuf, shTable, payloadPadding]);
}

function pseudoRandomBuffer(size: number, seed: number): Buffer {
  const buf = Buffer.allocUnsafe(size);
  let x = seed >>> 0;
  for (let i = 0; i < size; i++) {
    x = (Math.imul(1664525, x) + 1013904223) >>> 0;
    buf[i] = (x >>> 24) & 0xff;
  }
  return buf;
}

export function createSyntheticIpa(
  outFile: string,
  options: { bloated?: boolean; extraAssetBytes?: number } = {}
): string {
  const bloated = options.bloated ?? true;

  const infoPlist = buildBinaryPlist({
    CFBundleDisplayName: 'DemoApp',
    CFBundleIdentifier: 'com.example.demoapp',
    CFBundleShortVersionString: '2.4.0',
    CFBundleVersion: '142',
    MinimumOSVersion: '16.0',
    CFBundleExecutable: 'DemoApp',
  });

  const arm64Slice = buildThinMachO64({
    cpuType: 'arm64',
    bodySize: bloated ? 700_000 : 120_000,
    unstripped: bloated,
    bitcodeSize: bloated ? 40_000 : 0,
    swiftMetadataSize: bloated ? 600_000 : 12_000,
  });

  const mainBinary = bloated
    ? buildFatMachO([
        { cpuType: 0x0100000c, data: arm64Slice },
        {
          cpuType: 0x01000007,
          data: buildThinMachO64({ cpuType: 'x86_64', bodySize: 110_000 }),
        },
      ])
    : arm64Slice;

  const fwBinary = buildThinMachO64({ cpuType: 'arm64', bodySize: 40_000, unstripped: false });
  const extBinary = buildThinMachO64({ cpuType: 'arm64', bodySize: 30_000, unstripped: false });
  const assetsCar = buildAssetsCar(['AppIcon', 'HeroIllustration', 'OnboardingBg']);
  const sharedPhoto = pseudoRandomBuffer(140_000, 42);
  const icon2x = pseudoRandomBuffer(8_000, 77);
  const icon1x = pseudoRandomBuffer(4_000, 78);

  const files: ZipInputFile[] = [
    { path: 'Payload/DemoApp.app/Info.plist', data: infoPlist },
    { path: 'Payload/DemoApp.app/DemoApp', data: mainBinary },
    { path: 'Payload/DemoApp.app/Assets.car', data: assetsCar },
    { path: 'Payload/DemoApp.app/Frameworks/SharedKit.framework/SharedKit', data: fwBinary },
    { path: 'Payload/DemoApp.app/PlugIns/Widget.appex/Widget', data: extBinary },
    {
      path: 'Payload/DemoApp.app/PlugIns/Widget.appex/Info.plist',
      data: buildBinaryPlist({ CFBundleIdentifier: 'com.example.demoapp.widget' }),
    },
    { path: 'Payload/DemoApp.app/en.lproj/Localizable.strings', data: Buffer.from('"ok" = "OK";') },
    { path: 'Payload/DemoApp.app/_CodeSignature/CodeResources', data: Buffer.from('<plist/>') },
  ];

  if (bloated) {
    files.push(
      // Oversized loose PNG + duplicate in extension
      { path: 'Payload/DemoApp.app/hero-banner.png', data: sharedPhoto, compress: false },
      { path: 'Payload/DemoApp.app/PlugIns/Widget.appex/hero-banner.png', data: sharedPhoto, compress: false },
      // Duplicate embedded framework in extension
      { path: 'Payload/DemoApp.app/PlugIns/Widget.appex/Frameworks/SharedKit.framework/SharedKit', data: fwBinary },
      // Legacy @1x + @2x
      { path: 'Payload/DemoApp.app/badge.png', data: icon1x, compress: false },
      { path: 'Payload/DemoApp.app/badge@2x.png', data: icon2x, compress: false },
      // Uncompressed WAV audio
      { path: 'Payload/DemoApp.app/chime.wav', data: pseudoRandomBuffer(90_000, 99), compress: false },
      // Accidentally bundled debug artifact
      { path: 'Payload/DemoApp.app/bundle.js.map', data: pseudoRandomBuffer(35_000, 123) }
    );
  }

  if (options.extraAssetBytes && options.extraAssetBytes > 0) {
    files.push({
      path: 'Payload/DemoApp.app/new-feature-video.mp4',
      data: pseudoRandomBuffer(options.extraAssetBytes, 999),
      compress: false,
    });
  }

  fs.writeFileSync(outFile, buildZip(files));
  return outFile;
}

export function createSyntheticXcarchive(archiveDir: string): string {
  const appDir = path.join(archiveDir, 'Products', 'Applications', 'DemoApp.app');
  const dsymDir = path.join(archiveDir, 'dSYMs', 'DemoApp.app.dSYM', 'Contents', 'Resources', 'DWARF');
  fs.mkdirSync(appDir, { recursive: true });
  fs.mkdirSync(dsymDir, { recursive: true });

  fs.writeFileSync(
    path.join(appDir, 'Info.plist'),
    `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleDisplayName</key><string>ArchiveApp</string>
  <key>CFBundleIdentifier</key><string>com.example.archive</string>
  <key>CFBundleShortVersionString</key><string>1.0.0</string>
  <key>CFBundleExecutable</key><string>ArchiveApp</string>
</dict></plist>`
  );
  fs.writeFileSync(
    path.join(appDir, 'ArchiveApp'),
    buildThinMachO64({ cpuType: 'arm64', bodySize: 50_000, unstripped: false })
  );
  // Sibling dSYM outside Products/Applications/*.app should NOT trigger debug-artifacts rule
  fs.writeFileSync(path.join(dsymDir, 'ArchiveApp'), pseudoRandomBuffer(80_000, 5));
  return archiveDir;
}

export function createSyntheticAndroid(
  outFile: string,
  format: 'apk' | 'aab',
  options: { unstripped?: boolean; multiAbi?: boolean; extraBytes?: number } = {}
): string {
  const prefix = format === 'aab' ? 'base/' : '';
  const dexPrefix = format === 'aab' ? 'base/dex/' : '';
  const manifestPath = format === 'aab' ? 'base/manifest/AndroidManifest.xml' : 'AndroidManifest.xml';
  const resTablePath = format === 'aab' ? 'base/resources.pb' : 'resources.arsc';

  const arm64So = buildElf64({ machine: 0xb7, unstripped: options.unstripped ?? true });
  const armv7So = buildElf64({ machine: 0x28, unstripped: false });
  const x86So = buildElf64({ machine: 0x3e, unstripped: false });

  const files: ZipInputFile[] = [
    { path: manifestPath, data: Buffer.from('<manifest/>') },
    { path: `${dexPrefix}classes.dex`, data: buildDex({ methods: 45_000, strings: 18_000, classes: 2_100, fileSize: 48_000 }) },
    { path: `${dexPrefix}classes2.dex`, data: buildDex({ methods: 12_000, strings: 5_000, classes: 620, fileSize: 22_000 }) },
    { path: `${prefix}lib/arm64-v8a/libengine.so`, data: arm64So },
    { path: `${prefix}res/drawable-xxhdpi/splash.png`, data: pseudoRandomBuffer(130_000, 301), compress: false },
    { path: `${prefix}assets/config.json`, data: Buffer.from('{"env":"prod"}') },
    { path: resTablePath, data: pseudoRandomBuffer(16_000, 302) },
    { path: `${format === 'aab' ? 'base/root/' : ''}kotlin/kotlin.kotlin_builtins`, data: Buffer.alloc(4096, 0x20) },
    { path: 'META-INF/MANIFEST.MF', data: Buffer.from('Manifest-Version: 1.0\n') },
  ];

  if (format === 'aab') {
    files.push({ path: 'BundleConfig.pb', data: Buffer.from('bundle-config') });
  }

  if (options.multiAbi ?? true) {
    files.push(
      { path: `${prefix}lib/armeabi-v7a/libengine.so`, data: armv7So },
      { path: `${prefix}lib/x86_64/libengine.so`, data: x86So }
    );
  }

  if (options.extraBytes && options.extraBytes > 0) {
    files.push({
      path: `${prefix}assets/ml-weights.bin`,
      data: pseudoRandomBuffer(options.extraBytes, 888),
      compress: false,
    });
  }

  fs.writeFileSync(outFile, buildZip(files));
  return outFile;
}
