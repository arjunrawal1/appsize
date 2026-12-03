import type { ElfBinaryInfo } from '../types.js';

const SHT_SYMTAB = 2;
const SHT_STRTAB = 3;
const SHT_DYNAMIC = 6;
const SHT_DYNSYM = 11;

const PT_LOAD = 1;

const DT_NULL = 0;
const DT_NEEDED = 1;
const DT_SONAME = 14;

const PAGE_SIZE_16KB = 16384;

function machineToName(machine: number): string {
  switch (machine) {
    case 0x03:
      return 'x86';
    case 0x28:
      return 'arm';
    case 0x3e:
      return 'x86_64';
    case 0xb7:
      return 'aarch64';
    case 0xf3:
      return 'riscv';
    default:
      return `machine_0x${machine.toString(16)}`;
  }
}

function readCString(buf: Buffer, offset: number): string {
  if (offset < 0 || offset >= buf.length) return '';
  let end = offset;
  while (end < buf.length && buf[end] !== 0) {
    end++;
  }
  return buf.subarray(offset, end).toString('utf8');
}

export function extractAbiFromPath(filePath: string): string {
  const match = filePath.match(/(?:^|\/)lib\/([^/]+)\/[^/]+\.so$/);
  return match?.[1] ?? 'unknown';
}

export function parseElf(
  buf: Buffer,
  filePath: string,
  compressedSize: number
): ElfBinaryInfo | null {
  if (buf.length < 52) return null;
  if (buf[0] !== 0x7f || buf[1] !== 0x45 || buf[2] !== 0x4c || buf[3] !== 0x46) {
    return null;
  }

  const eiClass = buf.readUInt8(4);
  const eiData = buf.readUInt8(5);
  if ((eiClass !== 1 && eiClass !== 2) || (eiData !== 1 && eiData !== 2)) {
    return null;
  }

  const is64Bit = eiClass === 2;
  const littleEndian = eiData === 1;
  if (is64Bit && buf.length < 64) return null;

  const readU16 = (off: number): number =>
    littleEndian ? buf.readUInt16LE(off) : buf.readUInt16BE(off);
  const readU32 = (off: number): number =>
    littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
  const readU64 = (off: number): number =>
    littleEndian ? Number(buf.readBigUInt64LE(off)) : Number(buf.readBigUInt64BE(off));

  const machine = machineToName(readU16(18));

  // Program header table (for PT_LOAD 16 KB page-alignment check)
  const phoff = is64Bit ? readU64(32) : readU32(28);
  const phentsize = is64Bit ? readU16(54) : readU16(42);
  const phnum = is64Bit ? readU16(56) : readU16(44);

  let minLoadAlign: number | undefined;
  let is16KbAligned: boolean | undefined;

  if (phoff > 0 && phnum > 0 && phentsize >= (is64Bit ? 56 : 32)) {
    const phEnd = phoff + phnum * phentsize;
    if (phEnd <= buf.length) {
      let minAlign = Number.POSITIVE_INFINITY;
      let loadCount = 0;
      for (let i = 0; i < phnum; i++) {
        const off = phoff + i * phentsize;
        const pType = readU32(off);
        if (pType !== PT_LOAD) continue;
        const pAlign = is64Bit ? readU64(off + 48) : readU32(off + 28);
        loadCount++;
        if (pAlign < minAlign) {
          minAlign = pAlign;
        }
      }
      if (loadCount > 0 && Number.isFinite(minAlign)) {
        minLoadAlign = minAlign;
        is16KbAligned = minAlign >= PAGE_SIZE_16KB && minAlign % PAGE_SIZE_16KB === 0;
      }
    }
  }

  // Section header table (.symtab, .debug_*, .dynamic, .dynstr, .text/.rodata/.data)
  const shoff = is64Bit ? readU64(40) : readU32(32);
  const shentsize = is64Bit ? readU16(58) : readU16(46);
  const shnum = is64Bit ? readU16(60) : readU16(48);
  const shstrndx = is64Bit ? readU16(62) : readU16(50);

  let hasSymtab = false;
  let symtabSize = 0;
  let hasDebugSections = false;
  let debugSize = 0;
  const debugSections: string[] = [];
  let reclaimableBytes = 0;
  let soname: string | undefined;
  const neededLibs: string[] = [];
  let textSize = 0;
  let rodataSize = 0;
  let dataSize = 0;
  let dynsymSize = 0;
  let dynstrSize = 0;

  if (shoff > 0 && shnum > 0 && shentsize >= (is64Bit ? 64 : 40)) {
    const tableEnd = shoff + shnum * shentsize;
    if (tableEnd <= buf.length) {
      let shstrtab: Buffer = Buffer.alloc(0);
      if (shstrndx < shnum) {
        const strHdrOff = shoff + shstrndx * shentsize;
        const strFileOff = is64Bit ? readU64(strHdrOff + 24) : readU32(strHdrOff + 16);
        const strSize = is64Bit ? readU64(strHdrOff + 32) : readU32(strHdrOff + 20);
        if (strFileOff + strSize <= buf.length) {
          shstrtab = buf.subarray(strFileOff, strFileOff + strSize);
        }
      }

      const linkedStrtabIndices = new Set<number>();
      interface RawSec {
        index: number;
        name: string;
        type: number;
        offset: number;
        size: number;
        link: number;
      }
      const sections: RawSec[] = [];

      for (let i = 0; i < shnum; i++) {
        const off = shoff + i * shentsize;
        const shName = readU32(off);
        const shType = readU32(off + 4);
        const shOffset = is64Bit ? readU64(off + 24) : readU32(off + 16);
        const shSize = is64Bit ? readU64(off + 32) : readU32(off + 20);
        const shLink = is64Bit ? readU32(off + 40) : readU32(off + 24);
        const name = shstrtab.length > 0 ? readCString(shstrtab, shName) : '';
        sections.push({ index: i, name, type: shType, offset: shOffset, size: shSize, link: shLink });
      }

      for (const sec of sections) {
        if (sec.type === SHT_SYMTAB || sec.name === '.symtab') {
          hasSymtab = true;
          symtabSize += sec.size;
          reclaimableBytes += sec.size;
          if (sec.link > 0 && sec.link < sections.length) {
            linkedStrtabIndices.add(sec.link);
          }
        } else if (sec.name.startsWith('.debug_') || sec.name.startsWith('.zdebug_')) {
          hasDebugSections = true;
          debugSize += sec.size;
          reclaimableBytes += sec.size;
          debugSections.push(sec.name);
        } else if (sec.name === '.text') {
          textSize += sec.size;
        } else if (sec.name === '.rodata') {
          rodataSize += sec.size;
        } else if (sec.name === '.data' || sec.name === '.data.rel.ro') {
          dataSize += sec.size;
        } else if (sec.type === SHT_DYNSYM || sec.name === '.dynsym') {
          dynsymSize += sec.size;
        } else if (sec.name === '.dynstr') {
          dynstrSize += sec.size;
        }
      }

      for (const idx of linkedStrtabIndices) {
        const strSec = sections[idx];
        if (strSec && strSec.type === SHT_STRTAB && strSec.name !== '.dynstr') {
          symtabSize += strSec.size;
          reclaimableBytes += strSec.size;
        }
      }

      // Parse .dynamic + linked .dynstr for DT_NEEDED and DT_SONAME
      const dynamicSec = sections.find((s) => s.type === SHT_DYNAMIC || s.name === '.dynamic');
      if (
        dynamicSec &&
        dynamicSec.size > 0 &&
        dynamicSec.offset + dynamicSec.size <= buf.length
      ) {
        const dynstrSec =
          (dynamicSec.link > 0 && dynamicSec.link < sections.length
            ? sections[dynamicSec.link]
            : undefined) ?? sections.find((s) => s.name === '.dynstr');

        if (
          dynstrSec &&
          dynstrSec.size > 0 &&
          dynstrSec.offset + dynstrSec.size <= buf.length
        ) {
          const dynstr = buf.subarray(dynstrSec.offset, dynstrSec.offset + dynstrSec.size);
          const entrySize = is64Bit ? 16 : 8;
          const entryCount = Math.floor(dynamicSec.size / entrySize);
          const seenNeeded = new Set<string>();

          for (let i = 0; i < entryCount; i++) {
            const eOff = dynamicSec.offset + i * entrySize;
            const dTag = is64Bit ? readU64(eOff) : readU32(eOff);
            const dVal = is64Bit ? readU64(eOff + 8) : readU32(eOff + 4);
            if (dTag === DT_NULL) break;

            if (dTag === DT_NEEDED) {
              const lib = readCString(dynstr, dVal);
              if (lib && !seenNeeded.has(lib)) {
                seenNeeded.add(lib);
                neededLibs.push(lib);
              }
            } else if (dTag === DT_SONAME) {
              const name = readCString(dynstr, dVal);
              if (name) {
                soname = name;
              }
            }
          }
        }
      }
    }
  }

  return {
    path: filePath,
    abi: extractAbiFromPath(filePath),
    is64Bit,
    endianness: littleEndian ? 'little' : 'big',
    machine,
    fileSize: buf.length,
    compressedSize,
    hasSymtab,
    symtabSize,
    hasDebugSections,
    debugSize,
    debugSections: debugSections.sort((a, b) => a.localeCompare(b)),
    isUnstripped: hasSymtab || hasDebugSections,
    reclaimableBytes,
    ...(minLoadAlign !== undefined ? { minLoadAlign } : {}),
    ...(is16KbAligned !== undefined ? { is16KbAligned } : {}),
    ...(soname ? { soname } : {}),
    ...(neededLibs.length > 0 ? { neededLibs } : {}),
    ...(textSize > 0 ? { textSize } : {}),
    ...(rodataSize > 0 ? { rodataSize } : {}),
    ...(dataSize > 0 ? { dataSize } : {}),
    ...(dynsymSize > 0 ? { dynsymSize } : {}),
    ...(dynstrSize > 0 ? { dynstrSize } : {}),
  };
}
