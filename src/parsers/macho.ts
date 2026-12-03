import type {
  MachOArchInfo,
  MachOBinaryInfo,
  MachOSectionInfo,
  MachOSegmentInfo,
  MachOSwiftSectionInfo,
} from '../types.js';

const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;
const MH_MAGIC = 0xfeedface;
const MH_CIGAM = 0xcefaedfe;
const MH_MAGIC_64 = 0xfeedfacf;
const MH_CIGAM_64 = 0xcffaedfe;

const LC_SEGMENT = 0x01;
const LC_SYMTAB = 0x02;
const LC_SEGMENT_64 = 0x19;

const CPU_TYPE_I386 = 0x00000007;
const CPU_TYPE_X86_64 = 0x01000007;
const CPU_TYPE_ARM = 0x0000000c;
const CPU_TYPE_ARM64 = 0x0100000c;
const CPU_TYPE_ARM64_32 = 0x0200000c;

const SWIFT_METADATA_SECTIONS = new Set([
  '__swift5_types',
  '__swift5_reflstr',
  '__swift5_fieldmd',
  '__swift5_assocty',
  '__swift5_proto',
  '__swift5_protos',
  '__swift5_capture',
  '__swift5_typeref',
  '__swift5_builtin',
]);

function readNullTerminated(buf: Buffer, offset: number, maxLen: number): string {
  const end = Math.min(buf.length, offset + maxLen);
  let len = 0;
  while (offset + len < end && buf[offset + len] !== 0) {
    len++;
  }
  return buf.subarray(offset, offset + len).toString('utf8');
}

function cpuTypeToArch(cpuType: number, cpuSubtype: number): { arch: string; isSimulatorOrLegacy: boolean } {
  const subtype = cpuSubtype & 0x00ffffff;
  switch (cpuType) {
    case CPU_TYPE_ARM64:
      if (subtype === 2) return { arch: 'arm64e', isSimulatorOrLegacy: false };
      return { arch: 'arm64', isSimulatorOrLegacy: false };
    case CPU_TYPE_ARM64_32:
      return { arch: 'arm64_32', isSimulatorOrLegacy: false };
    case CPU_TYPE_X86_64:
      return { arch: 'x86_64', isSimulatorOrLegacy: true };
    case CPU_TYPE_I386:
      return { arch: 'i386', isSimulatorOrLegacy: true };
    case CPU_TYPE_ARM: {
      if (subtype === 9) return { arch: 'armv7', isSimulatorOrLegacy: true };
      if (subtype === 11) return { arch: 'armv7s', isSimulatorOrLegacy: true };
      if (subtype === 12) return { arch: 'armv7k', isSimulatorOrLegacy: true };
      return { arch: 'armv7', isSimulatorOrLegacy: true };
    }
    default:
      return { arch: `cpu_0x${(cpuType >>> 0).toString(16)}`, isSimulatorOrLegacy: false };
  }
}

export function isMachOBuffer(buf: Buffer): boolean {
  if (buf.length < 28) return false;
  const beMagic = buf.readUInt32BE(0);
  if (beMagic === FAT_MAGIC || beMagic === FAT_MAGIC_64) {
    const nfat = buf.readUInt32BE(4);
    if (nfat === 0 || nfat > 32) return false;
    const entrySize = beMagic === FAT_MAGIC_64 ? 32 : 20;
    if (8 + nfat * entrySize > buf.length) return false;
    // Verify first slice points to a valid Mach-O header (avoids Java .class 0xCAFEBABE false positives)
    const firstOffset =
      beMagic === FAT_MAGIC_64 ? Number(buf.readBigUInt64BE(8 + 8)) : buf.readUInt32BE(8 + 8);
    if (firstOffset + 4 > buf.length) return false;
    const sliceMagic = buf.readUInt32LE(firstOffset);
    return (
      sliceMagic === MH_MAGIC_64 ||
      sliceMagic === MH_CIGAM_64 ||
      sliceMagic === MH_MAGIC ||
      sliceMagic === MH_CIGAM
    );
  }
  const leMagic = buf.readUInt32LE(0);
  return (
    leMagic === MH_MAGIC_64 ||
    leMagic === MH_CIGAM_64 ||
    leMagic === MH_MAGIC ||
    leMagic === MH_CIGAM
  );
}

function parseThinSlice(buf: Buffer, sliceOffset: number, sliceSize: number): MachOArchInfo | null {
  if (sliceOffset + 28 > buf.length) return null;
  const leMagic = buf.readUInt32LE(sliceOffset);

  let is64Bit: boolean;
  let littleEndian: boolean;
  if (leMagic === MH_MAGIC_64) {
    is64Bit = true;
    littleEndian = true;
  } else if (leMagic === MH_CIGAM_64) {
    is64Bit = true;
    littleEndian = false;
  } else if (leMagic === MH_MAGIC) {
    is64Bit = false;
    littleEndian = true;
  } else if (leMagic === MH_CIGAM) {
    is64Bit = false;
    littleEndian = false;
  } else {
    return null;
  }

  const headerSize = is64Bit ? 32 : 28;
  if (sliceOffset + headerSize > buf.length) return null;

  const readU32 = (off: number): number =>
    littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
  const readU64 = (off: number): number =>
    littleEndian ? Number(buf.readBigUInt64LE(off)) : Number(buf.readBigUInt64BE(off));

  const cpuType = readU32(sliceOffset + 4);
  const cpuSubtype = readU32(sliceOffset + 8);
  const ncmds = readU32(sliceOffset + 16);
  const sizeofcmds = readU32(sliceOffset + 20);
  const { arch, isSimulatorOrLegacy } = cpuTypeToArch(cpuType, cpuSubtype);

  const segments: MachOSegmentInfo[] = [];
  const swiftSectionMap = new Map<string, number>();
  let swiftMetadataSize = 0;
  let hasBitcode = false;
  let bitcodeSize = 0;

  let hasSymtab = false;
  let symbolCount = 0;
  let localSymbolCount = 0;
  let debugSymbolCount = 0;
  let stringTableSize = 0;
  let isUnstripped = false;
  let estimatedStripSavings = 0;

  let cursor = sliceOffset + headerSize;
  const cmdsEnd = Math.min(buf.length, sliceOffset + headerSize + sizeofcmds);

  for (let i = 0; i < ncmds && cursor + 8 <= cmdsEnd; i++) {
    const cmd = readU32(cursor);
    const cmdsize = readU32(cursor + 4);
    if (cmdsize < 8 || cursor + cmdsize > buf.length) break;

    if (cmd === LC_SEGMENT_64 && cmdsize >= 72) {
      const segname = readNullTerminated(buf, cursor + 8, 16);
      const vmSize = readU64(cursor + 32);
      const fileSize = readU64(cursor + 48);
      const nsects = readU32(cursor + 64);

      const sections: MachOSectionInfo[] = [];
      let secOff = cursor + 72;
      for (let s = 0; s < nsects && secOff + 80 <= cursor + cmdsize; s++) {
        const sectname = readNullTerminated(buf, secOff, 16);
        const secSeg = readNullTerminated(buf, secOff + 16, 16);
        const secSize = readU64(secOff + 40);
        sections.push({ name: sectname, segment: secSeg, size: secSize });

        if (SWIFT_METADATA_SECTIONS.has(sectname)) {
          swiftSectionMap.set(sectname, (swiftSectionMap.get(sectname) ?? 0) + secSize);
          swiftMetadataSize += secSize;
        }
        if (secSeg === '__LLVM' || sectname === '__bitcode' || sectname === '__bundle') {
          hasBitcode = true;
          bitcodeSize += secSize;
        }
        secOff += 80;
      }

      if (segname === '__LLVM') {
        hasBitcode = true;
        if (bitcodeSize === 0) bitcodeSize = fileSize;
      }

      segments.push({ name: segname, vmSize, fileSize, sections });
    } else if (cmd === LC_SEGMENT && cmdsize >= 56) {
      const segname = readNullTerminated(buf, cursor + 8, 16);
      const vmSize = readU32(cursor + 28);
      const fileSize = readU32(cursor + 36);
      const nsects = readU32(cursor + 48);

      const sections: MachOSectionInfo[] = [];
      let secOff = cursor + 56;
      for (let s = 0; s < nsects && secOff + 68 <= cursor + cmdsize; s++) {
        const sectname = readNullTerminated(buf, secOff, 16);
        const secSeg = readNullTerminated(buf, secOff + 16, 16);
        const secSize = readU32(secOff + 36);
        sections.push({ name: sectname, segment: secSeg, size: secSize });

        if (SWIFT_METADATA_SECTIONS.has(sectname)) {
          swiftSectionMap.set(sectname, (swiftSectionMap.get(sectname) ?? 0) + secSize);
          swiftMetadataSize += secSize;
        }
        if (secSeg === '__LLVM' || sectname === '__bitcode' || sectname === '__bundle') {
          hasBitcode = true;
          bitcodeSize += secSize;
        }
        secOff += 68;
      }

      if (segname === '__LLVM') {
        hasBitcode = true;
        if (bitcodeSize === 0) bitcodeSize = fileSize;
      }

      segments.push({ name: segname, vmSize, fileSize, sections });
    } else if (cmd === LC_SYMTAB && cmdsize >= 24) {
      hasSymtab = true;
      const symoff = readU32(cursor + 8);
      const nsyms = readU32(cursor + 12);
      const strsize = readU32(cursor + 20);
      symbolCount = nsyms;
      stringTableSize = strsize;

      const nlistSize = is64Bit ? 16 : 12;
      const symAbsStart = sliceOffset + symoff;
      const symAbsEnd = symAbsStart + nsyms * nlistSize;

      if (nsyms > 0 && symoff > 0 && symAbsEnd <= Math.min(buf.length, sliceOffset + sliceSize)) {
        for (let s = 0; s < nsyms; s++) {
          const nType = buf.readUInt8(symAbsStart + s * nlistSize + 4);
          if ((nType & 0xe0) !== 0) {
            debugSymbolCount++;
          } else if ((nType & 0x01) === 0 && (nType & 0x0e) === 0x0e) {
            localSymbolCount++;
          }
        }
        const strippableCount = localSymbolCount + debugSymbolCount;
        if (strippableCount > 0) {
          isUnstripped = true;
          const ratio = strippableCount / Math.max(1, nsyms);
          estimatedStripSavings = Math.round(strippableCount * nlistSize + strsize * ratio);
        }
      } else if (nsyms >= 50 || strsize >= 4096) {
        // Fallback for truncated headers where nlist body is not fully present
        isUnstripped = true;
        estimatedStripSavings = Math.min(sliceSize, nsyms * nlistSize + strsize);
      }
    }

    cursor += cmdsize;
  }

  const swiftSections: MachOSwiftSectionInfo[] = Array.from(swiftSectionMap.entries())
    .map(([name, size]) => ({ name, size }))
    .sort((a, b) => b.size - a.size || a.name.localeCompare(b.name));

  return {
    arch,
    cpuType,
    cpuSubtype,
    offset: sliceOffset,
    size: sliceSize,
    is64Bit,
    isSimulatorOrLegacy,
    segments,
    hasSymtab,
    symbolCount,
    localSymbolCount,
    debugSymbolCount,
    stringTableSize,
    isUnstripped,
    estimatedStripSavings,
    hasBitcode,
    bitcodeSize,
    swiftMetadataSize,
    swiftSections,
  };
}

export function parseMachO(
  buf: Buffer,
  filePath: string,
  compressedSize: number
): MachOBinaryInfo | null {
  if (!isMachOBuffer(buf)) return null;

  const beMagic = buf.readUInt32BE(0);
  if (beMagic === FAT_MAGIC || beMagic === FAT_MAGIC_64) {
    const isFat64 = beMagic === FAT_MAGIC_64;
    const nfat = buf.readUInt32BE(4);
    const architectures: MachOArchInfo[] = [];

    for (let i = 0; i < nfat; i++) {
      const entryOff = 8 + i * (isFat64 ? 32 : 20);
      if (entryOff + (isFat64 ? 32 : 20) > buf.length) break;
      const offset = isFat64
        ? Number(buf.readBigUInt64BE(entryOff + 8))
        : buf.readUInt32BE(entryOff + 8);
      const size = isFat64
        ? Number(buf.readBigUInt64BE(entryOff + 16))
        : buf.readUInt32BE(entryOff + 12);

      const parsed = parseThinSlice(buf, offset, size);
      if (parsed) {
        architectures.push(parsed);
      }
    }

    if (architectures.length === 0) return null;

    return {
      path: filePath,
      isFat: true,
      totalSize: buf.length,
      compressedSize,
      architectures,
    };
  }

  const thin = parseThinSlice(buf, 0, buf.length);
  if (!thin) return null;

  return {
    path: filePath,
    isFat: false,
    totalSize: buf.length,
    compressedSize,
    architectures: [thin],
  };
}
