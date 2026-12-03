import type {
  IosEntitlementEntry,
  MachOArchInfo,
  MachOBinaryInfo,
  MachOCodeSignatureInfo,
  MachOEncryptionInfo,
  MachOLinkedLibrary,
  MachOLinkedLibraryKind,
  MachOObjCSectionInfo,
  MachOSectionBuckets,
  MachOSectionInfo,
  MachOSegmentInfo,
  MachOSwiftSectionInfo,
} from '../types.js';
import { parsePlist } from './bplist.js';
import { extractEntitlementEntries } from './mobileprovision.js';

const FAT_MAGIC = 0xcafebabe;
const FAT_MAGIC_64 = 0xcafebabf;
const MH_MAGIC = 0xfeedface;
const MH_CIGAM = 0xcefaedfe;
const MH_MAGIC_64 = 0xfeedfacf;
const MH_CIGAM_64 = 0xcffaedfe;

// Mach-O Load Commands
const LC_SEGMENT = 0x01;
const LC_SYMTAB = 0x02;
const LC_DYSYMTAB = 0x0b;
const LC_LOAD_DYLIB = 0x0c;
const LC_LOAD_WEAK_DYLIB = 0x80000018;
const LC_SEGMENT_64 = 0x19;
const LC_RPATH = 0x8000001c;
const LC_CODE_SIGNATURE = 0x1d;
const LC_REEXPORT_DYLIB = 0x8000001f;
const LC_LAZY_LOAD_DYLIB = 0x20;
const LC_ENCRYPTION_INFO = 0x21;
const LC_VERSION_MIN_MACOSX = 0x24;
const LC_VERSION_MIN_IPHONEOS = 0x25;
const LC_FUNCTION_STARTS = 0x26;
const LC_ENCRYPTION_INFO_64 = 0x2c;
const LC_VERSION_MIN_TVOS = 0x2f;
const LC_VERSION_MIN_WATCHOS = 0x30;
const LC_BUILD_VERSION = 0x32;

// Code Signature SuperBlob constants (Big-Endian)
const CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0;
const CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xfade7171;
const CSSLOT_ENTITLEMENTS = 5;

const CPU_TYPE_I386 = 0x00000007;
const CPU_TYPE_X86_64 = 0x01000007;
const CPU_TYPE_ARM = 0x0000000c;
const CPU_TYPE_ARM64 = 0x0100000c;
const CPU_TYPE_ARM64_32 = 0x0200000c;

const PLATFORM_NAMES: Record<number, string> = {
  1: 'macOS',
  2: 'iOS',
  3: 'tvOS',
  4: 'watchOS',
  5: 'bridgeOS',
  6: 'macCatalyst',
  7: 'iOSSimulator',
  8: 'tvOSSimulator',
  9: 'watchOSSimulator',
  10: 'driverKit',
  11: 'visionOS',
  12: 'visionOSSimulator',
};

const SIMULATOR_PLATFORM_IDS = new Set([7, 8, 9, 12]);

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

const OBJC_METADATA_SECTIONS = new Set([
  '__objc_methname',
  '__objc_classname',
  '__objc_methtype',
  '__objc_classlist',
  '__objc_nlclslist',
  '__objc_catlist',
  '__objc_nlcatlist',
  '__objc_protolist',
  '__objc_const',
  '__objc_data',
  '__objc_classrefs',
  '__objc_superrefs',
  '__objc_selrefs',
  '__objc_ivar',
  '__objc_protorefs',
  '__objc_imageinfo',
]);

const CODE_SECTIONS = new Set(['__text', '__stubs', '__stub_helper', '__init_stubs', '__gcc_except_tab']);
const CONST_CSTRING_SECTIONS = new Set(['__const', '__cstring', '__ustring', '__cfstring', '__unwind_info', '__eh_frame']);

function readNullTerminated(buf: Buffer, offset: number, maxLen: number): string {
  if (offset < 0 || offset >= buf.length || maxLen <= 0) return '';
  const end = Math.min(buf.length, offset + maxLen);
  let len = 0;
  while (offset + len < end && buf[offset + len] !== 0) {
    len++;
  }
  return buf.subarray(offset, offset + len).toString('utf8');
}

function formatPackedVersion(v: number): string {
  const major = (v >>> 16) & 0xffff;
  const minor = (v >>> 8) & 0xff;
  const patch = v & 0xff;
  return patch > 0 ? `${major}.${minor}.${patch}` : `${major}.${minor}`;
}

function cpuTypeToArch(
  cpuType: number,
  cpuSubtype: number
): { arch: string; isLegacyCpu: boolean; isX86Cpu: boolean } {
  const subtype = cpuSubtype & 0x00ffffff;
  switch (cpuType) {
    case CPU_TYPE_ARM64:
      if (subtype === 2) return { arch: 'arm64e', isLegacyCpu: false, isX86Cpu: false };
      return { arch: 'arm64', isLegacyCpu: false, isX86Cpu: false };
    case CPU_TYPE_ARM64_32:
      return { arch: 'arm64_32', isLegacyCpu: false, isX86Cpu: false };
    case CPU_TYPE_X86_64:
      return { arch: 'x86_64', isLegacyCpu: false, isX86Cpu: true };
    case CPU_TYPE_I386:
      return { arch: 'i386', isLegacyCpu: true, isX86Cpu: true };
    case CPU_TYPE_ARM: {
      if (subtype === 9) return { arch: 'armv7', isLegacyCpu: true, isX86Cpu: false };
      if (subtype === 11) return { arch: 'armv7s', isLegacyCpu: true, isX86Cpu: false };
      if (subtype === 12) return { arch: 'armv7k', isLegacyCpu: true, isX86Cpu: false };
      return { arch: 'armv7', isLegacyCpu: true, isX86Cpu: false };
    }
    default:
      return { arch: `cpu0x${(cpuType >>> 0).toString(16)}`, isLegacyCpu: false, isX86Cpu: false };
  }
}

function parseCodeSignatureSuperBlob(
  buf: Buffer,
  sliceOffset: number,
  sliceSize: number,
  dataOff: number,
  dataSize: number
): MachOCodeSignatureInfo {
  const result: MachOCodeSignatureInfo = {
    offset: dataOff,
    size: dataSize,
    hasEntitlements: false,
    entitlements: [],
  };

  const sigStart = sliceOffset + dataOff;
  const sigLimit = Math.min(buf.length, sliceOffset + sliceSize, sigStart + dataSize);
  if (dataOff === 0 || dataSize < 12 || sigStart + 12 > sigLimit) {
    return result;
  }

  const superMagic = buf.readUInt32BE(sigStart);
  if (superMagic !== CSMAGIC_EMBEDDED_SIGNATURE) {
    return result;
  }

  const blobCount = buf.readUInt32BE(sigStart + 8);
  const maxBlobs = Math.min(blobCount, 256);

  for (let i = 0; i < maxBlobs; i++) {
    const idxOff = sigStart + 12 + i * 8;
    if (idxOff + 8 > sigLimit) break;

    const slotType = buf.readUInt32BE(idxOff);
    const blobRelOff = buf.readUInt32BE(idxOff + 4);
    const blobAbs = sigStart + blobRelOff;
    if (blobAbs + 8 > sigLimit) continue;

    const blobMagic = buf.readUInt32BE(blobAbs);
    const blobLen = buf.readUInt32BE(blobAbs + 4);
    if (blobLen < 8 || blobAbs + blobLen > sigLimit) continue;

    if (slotType === CSSLOT_ENTITLEMENTS || blobMagic === CSMAGIC_EMBEDDED_ENTITLEMENTS) {
      const payload = buf.subarray(blobAbs + 8, blobAbs + blobLen);
      const parsed = parsePlist(payload);
      if (parsed) {
        const entries: IosEntitlementEntry[] = extractEntitlementEntries(parsed);
        result.hasEntitlements = true;
        result.entitlements = entries;
        break;
      }
    }
  }

  return result;
}

function countFunctionStartsUleb128(
  buf: Buffer,
  sliceOffset: number,
  sliceSize: number,
  dataOff: number,
  dataSize: number
): number {
  const start = sliceOffset + dataOff;
  const end = Math.min(buf.length, sliceOffset + sliceSize, start + dataSize);
  if (dataOff === 0 || dataSize === 0 || start >= end) return 0;

  let cursor = start;
  let count = 0;

  while (cursor < end) {
    let value = 0;
    let shift = 0;
    let bytesRead = 0;
    let terminated = false;

    while (cursor < end && bytesRead < 10) {
      const byte = buf[cursor++]!;
      bytesRead += 1;
      if (shift < 53) {
        value += (byte & 0x7f) * 2 ** shift;
      }
      shift += 7;
      if ((byte & 0x80) === 0) {
        terminated = true;
        break;
      }
    }

    if (!terminated || value === 0) {
      break;
    }
    count += 1;
  }

  return count;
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
  const fileType = readU32(sliceOffset + 12);
  const ncmds = readU32(sliceOffset + 16);
  const sizeofcmds = readU32(sliceOffset + 20);
  const { arch, isLegacyCpu, isX86Cpu } = cpuTypeToArch(cpuType, cpuSubtype);

  const segments: MachOSegmentInfo[] = [];
  const swiftSectionMap = new Map<string, number>();
  const objcSectionMap = new Map<string, number>();
  let swiftMetadataSize = 0;
  let objcMetadataSize = 0;
  let hasBitcode = false;
  let bitcodeSize = 0;

  const sectionBuckets: MachOSectionBuckets = {
    codeBytes: 0,
    constAndCStringBytes: 0,
    swiftMetadataBytes: 0,
    objcMetadataBytes: 0,
    linkeditBytes: 0,
    bitcodeBytes: 0,
    otherBytes: 0,
  };

  let textSegmentFileSize = 0;

  let hasSymtab = false;
  let nlistParsed = false;
  let symbolCount = 0;
  let localSymbolCount = 0;
  let debugSymbolCount = 0;
  let externalSymbolCount = 0;
  let stringTableSize = 0;
  let isUnstripped = false;
  let estimatedStripSavings = 0;
  let dysymtabLocalCount: number | undefined;
  let dysymtabExtCount: number | undefined;

  let platformId: number | undefined;
  let platform: string | undefined;
  let minOsVersion: string | undefined;
  let sdkVersion: string | undefined;

  const linkedLibraries: MachOLinkedLibrary[] = [];
  const linkedLibSeen = new Set<string>();
  const rpaths: string[] = [];
  const rpathSeen = new Set<string>();

  let encryption: MachOEncryptionInfo | undefined;
  let codeSignature: MachOCodeSignatureInfo | undefined;
  let functionCount = 0;
  let functionStartsSize = 0;

  const recordSection = (segname: string, sectname: string, secSeg: string, secSize: number): void => {
    if (SWIFT_METADATA_SECTIONS.has(sectname)) {
      swiftSectionMap.set(sectname, (swiftSectionMap.get(sectname) ?? 0) + secSize);
      swiftMetadataSize += secSize;
      sectionBuckets.swiftMetadataBytes += secSize;
    } else if (OBJC_METADATA_SECTIONS.has(sectname)) {
      objcSectionMap.set(sectname, (objcSectionMap.get(sectname) ?? 0) + secSize);
      objcMetadataSize += secSize;
      sectionBuckets.objcMetadataBytes += secSize;
    } else if (secSeg === '__LLVM' || segname === '__LLVM' || sectname === '__bitcode' || sectname === '__bundle') {
      hasBitcode = true;
      bitcodeSize += secSize;
      sectionBuckets.bitcodeBytes += secSize;
    } else if (CODE_SECTIONS.has(sectname) && (secSeg === '__TEXT' || segname === '__TEXT')) {
      sectionBuckets.codeBytes += secSize;
    } else if (CONST_CSTRING_SECTIONS.has(sectname)) {
      sectionBuckets.constAndCStringBytes += secSize;
    } else {
      sectionBuckets.otherBytes += secSize;
    }
  };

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

      if (segname === '__TEXT') textSegmentFileSize += fileSize;
      if (segname === '__LINKEDIT') sectionBuckets.linkeditBytes += fileSize;

      const sections: MachOSectionInfo[] = [];
      let secOff = cursor + 72;
      for (let s = 0; s < nsects && secOff + 80 <= cursor + cmdsize; s++) {
        const sectname = readNullTerminated(buf, secOff, 16);
        const secSeg = readNullTerminated(buf, secOff + 16, 16);
        const secSize = readU64(secOff + 40);
        sections.push({ name: sectname, segment: secSeg, size: secSize });
        recordSection(segname, sectname, secSeg, secSize);
        secOff += 80;
      }

      if (segname === '__LLVM') {
        hasBitcode = true;
        if (bitcodeSize === 0) {
          bitcodeSize = fileSize;
          sectionBuckets.bitcodeBytes += fileSize;
        }
      } else if (nsects === 0 && segname !== '__LINKEDIT' && segname !== '__PAGEZERO') {
        sectionBuckets.otherBytes += fileSize;
      }

      segments.push({ name: segname, vmSize, fileSize, sections });
    } else if (cmd === LC_SEGMENT && cmdsize >= 56) {
      const segname = readNullTerminated(buf, cursor + 8, 16);
      const vmSize = readU32(cursor + 28);
      const fileSize = readU32(cursor + 36);
      const nsects = readU32(cursor + 48);

      if (segname === '__TEXT') textSegmentFileSize += fileSize;
      if (segname === '__LINKEDIT') sectionBuckets.linkeditBytes += fileSize;

      const sections: MachOSectionInfo[] = [];
      let secOff = cursor + 56;
      for (let s = 0; s < nsects && secOff + 68 <= cursor + cmdsize; s++) {
        const sectname = readNullTerminated(buf, secOff, 16);
        const secSeg = readNullTerminated(buf, secOff + 16, 16);
        const secSize = readU32(secOff + 36);
        sections.push({ name: sectname, segment: secSeg, size: secSize });
        recordSection(segname, sectname, secSeg, secSize);
        secOff += 68;
      }

      if (segname === '__LLVM') {
        hasBitcode = true;
        if (bitcodeSize === 0) {
          bitcodeSize = fileSize;
          sectionBuckets.bitcodeBytes += fileSize;
        }
      } else if (nsects === 0 && segname !== '__LINKEDIT' && segname !== '__PAGEZERO') {
        sectionBuckets.otherBytes += fileSize;
      }

      segments.push({ name: segname, vmSize, fileSize, sections });
    } else if (cmd === LC_SYMTAB && cmdsize >= 24) {
      hasSymtab = true;
      const symoff = readU32(cursor + 8);
      const nsyms = readU32(cursor + 12);
      const stroff = readU32(cursor + 16);
      const strsize = readU32(cursor + 20);
      symbolCount = nsyms;
      stringTableSize = strsize;

      const nlistSize = is64Bit ? 16 : 12;
      const symAbsStart = sliceOffset + symoff;
      const symAbsEnd = symAbsStart + nsyms * nlistSize;
      const strAbsStart = sliceOffset + stroff;
      const sliceEnd = Math.min(buf.length, sliceOffset + sliceSize);

      if (nsyms > 0 && symoff > 0 && symAbsEnd <= sliceEnd) {
        nlistParsed = true;
        for (let s = 0; s < nsyms; s++) {
          const entryOff = symAbsStart + s * nlistSize;
          const nType = buf.readUInt8(entryOff + 4);
          if ((nType & 0xe0) !== 0) {
            // Apple's `strip` tool leaves a single N_OPT (0x3c) sentinel named `radr://5614542`
            // in every stripped Mach-O binary; do not treat it as unstripped debug info.
            if (nType === 0x3c && stroff > 0) {
              const nStrx = readU32(entryOff);
              if (nStrx > 0 && nStrx < strsize && strAbsStart + nStrx < sliceEnd) {
                const symName = readNullTerminated(buf, strAbsStart + nStrx, 32);
                if (symName.startsWith('radr://')) {
                  continue;
                }
              }
            }
            debugSymbolCount++;
          } else if ((nType & 0x01) !== 0) {
            externalSymbolCount++;
          } else if ((nType & 0x0e) === 0x0e) {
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
        isUnstripped = true;
        estimatedStripSavings = Math.min(sliceSize, nsyms * nlistSize + strsize);
      }
    } else if (cmd === LC_DYSYMTAB && cmdsize >= 80) {
      dysymtabLocalCount = readU32(cursor + 12);
      dysymtabExtCount = readU32(cursor + 20) + readU32(cursor + 28);
    } else if (cmd === LC_BUILD_VERSION && cmdsize >= 24) {
      platformId = readU32(cursor + 8);
      platform = PLATFORM_NAMES[platformId] ?? `platform${platformId}`;
      minOsVersion = formatPackedVersion(readU32(cursor + 12));
      sdkVersion = formatPackedVersion(readU32(cursor + 16));
    } else if (
      (cmd === LC_VERSION_MIN_IPHONEOS ||
        cmd === LC_VERSION_MIN_MACOSX ||
        cmd === LC_VERSION_MIN_TVOS ||
        cmd === LC_VERSION_MIN_WATCHOS) &&
      cmdsize >= 16
    ) {
      if (platform === undefined) {
        if (cmd === LC_VERSION_MIN_IPHONEOS) {
          platformId = isX86Cpu ? 7 : 2;
          platform = isX86Cpu ? 'iOSSimulator' : 'iOS';
        } else if (cmd === LC_VERSION_MIN_MACOSX) {
          platformId = 1;
          platform = 'macOS';
        } else if (cmd === LC_VERSION_MIN_TVOS) {
          platformId = isX86Cpu ? 8 : 3;
          platform = isX86Cpu ? 'tvOSSimulator' : 'tvOS';
        } else if (cmd === LC_VERSION_MIN_WATCHOS) {
          platformId = isX86Cpu ? 9 : 4;
          platform = isX86Cpu ? 'watchOSSimulator' : 'watchOS';
        }
      }
      if (minOsVersion === undefined) {
        minOsVersion = formatPackedVersion(readU32(cursor + 8));
      }
      if (sdkVersion === undefined) {
        sdkVersion = formatPackedVersion(readU32(cursor + 12));
      }
    } else if (
      (cmd === LC_LOAD_DYLIB ||
        cmd === LC_LOAD_WEAK_DYLIB ||
        cmd === LC_REEXPORT_DYLIB ||
        cmd === LC_LAZY_LOAD_DYLIB) &&
      cmdsize >= 24
    ) {
      const nameOffset = readU32(cursor + 8);
      if (nameOffset >= 24 && nameOffset < cmdsize) {
        const libPath = readNullTerminated(buf, cursor + nameOffset, cmdsize - nameOffset);
        if (libPath) {
          const kind: MachOLinkedLibraryKind =
            cmd === LC_LOAD_WEAK_DYLIB
              ? 'weak'
              : cmd === LC_REEXPORT_DYLIB
                ? 'reexport'
                : cmd === LC_LAZY_LOAD_DYLIB
                  ? 'lazy'
                  : 'load';
          const dedupKey = `${kind}:${libPath}`;
          if (!linkedLibSeen.has(dedupKey)) {
            linkedLibSeen.add(dedupKey);
            linkedLibraries.push({ path: libPath, kind });
          }
        }
      }
    } else if (cmd === LC_RPATH && cmdsize >= 12) {
      const pathOffset = readU32(cursor + 8);
      if (pathOffset >= 12 && pathOffset < cmdsize) {
        const rp = readNullTerminated(buf, cursor + pathOffset, cmdsize - pathOffset);
        if (rp && !rpathSeen.has(rp)) {
          rpathSeen.add(rp);
          rpaths.push(rp);
        }
      }
    } else if (
      (cmd === LC_ENCRYPTION_INFO && cmdsize >= 20) ||
      (cmd === LC_ENCRYPTION_INFO_64 && cmdsize >= 24)
    ) {
      const cryptOffset = readU32(cursor + 8);
      const cryptSize = readU32(cursor + 12);
      const cryptId = readU32(cursor + 16);
      encryption = {
        cryptId,
        cryptOffset,
        cryptSize,
        isEncrypted: cryptId !== 0,
      };
    } else if (cmd === LC_CODE_SIGNATURE && cmdsize >= 16) {
      const dataOff = readU32(cursor + 8);
      const dataSize = readU32(cursor + 12);
      codeSignature = parseCodeSignatureSuperBlob(buf, sliceOffset, sliceSize, dataOff, dataSize);
    } else if (cmd === LC_FUNCTION_STARTS && cmdsize >= 16) {
      const dataOff = readU32(cursor + 8);
      const dataSize = readU32(cursor + 12);
      functionStartsSize = dataSize;
      functionCount = countFunctionStartsUleb128(buf, sliceOffset, sliceSize, dataOff, dataSize);
    }

    cursor += cmdsize;
  }

  // Fallback symbol counts from LC_DYSYMTAB only if nlist body was not readable
  if (!nlistParsed && localSymbolCount === 0 && dysymtabLocalCount !== undefined && dysymtabLocalCount > 0) {
    localSymbolCount = dysymtabLocalCount;
  }
  if (!nlistParsed && externalSymbolCount === 0 && dysymtabExtCount !== undefined && dysymtabExtCount > 0) {
    externalSymbolCount = dysymtabExtCount;
  }

  const isSimulator =
    isX86Cpu || (platformId !== undefined && SIMULATOR_PLATFORM_IDS.has(platformId));
  const isSimulatorOrLegacy = isSimulator || isLegacyCpu;

  // Compute exact encryptable/encrypted __TEXT bytes
  const encryptedTextBytes =
    encryption && encryption.cryptSize > 0
      ? Math.min(sliceSize, encryption.cryptSize)
      : textSegmentFileSize > 4096
        ? Math.min(sliceSize, textSegmentFileSize - 4096)
        : Math.min(sliceSize, textSegmentFileSize);

  const swiftSections: MachOSwiftSectionInfo[] = Array.from(swiftSectionMap.entries())
    .map(([name, size]) => ({ name, size }))
    .sort((a, b) => b.size - a.size || a.name.localeCompare(b.name));

  const objcSections: MachOObjCSectionInfo[] = Array.from(objcSectionMap.entries())
    .map(([name, size]) => ({ name, size }))
    .sort((a, b) => b.size - a.size || a.name.localeCompare(b.name));

  linkedLibraries.sort((a, b) =>
    a.path < b.path ? -1 : a.path > b.path ? 1 : a.kind < b.kind ? -1 : a.kind > b.kind ? 1 : 0
  );
  rpaths.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  return {
    arch,
    cpuType,
    cpuSubtype,
    fileType,
    offset: sliceOffset,
    size: sliceSize,
    is64Bit,
    ...(platform !== undefined ? { platform } : {}),
    ...(platformId !== undefined ? { platformId } : {}),
    ...(minOsVersion !== undefined ? { minOsVersion } : {}),
    ...(sdkVersion !== undefined ? { sdkVersion } : {}),
    isSimulator,
    isSimulatorOrLegacy,
    segments,
    hasSymtab,
    symbolCount,
    localSymbolCount,
    debugSymbolCount,
    externalSymbolCount,
    stringTableSize,
    isUnstripped,
    estimatedStripSavings,
    hasBitcode,
    bitcodeSize,
    swiftMetadataSize,
    swiftSections,
    objcMetadataSize,
    objcSections,
    sectionBuckets,
    linkedLibraries,
    rpaths,
    ...(encryption ? { encryption } : {}),
    encryptedTextBytes,
    ...(codeSignature ? { codeSignature } : {}),
    functionCount,
    functionStartsSize,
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
