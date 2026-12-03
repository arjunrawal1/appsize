import type { ElfBinaryInfo } from '../types.js';

const SHT_SYMTAB = 2;
const SHT_STRTAB = 3;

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
        size: number;
        link: number;
      }
      const sections: RawSec[] = [];

      for (let i = 0; i < shnum; i++) {
        const off = shoff + i * shentsize;
        const shName = readU32(off);
        const shType = readU32(off + 4);
        const shSize = is64Bit ? readU64(off + 32) : readU32(off + 20);
        const shLink = is64Bit ? readU32(off + 40) : readU32(off + 24);
        const name = shstrtab.length > 0 ? readCString(shstrtab, shName) : '';
        sections.push({ index: i, name, type: shType, size: shSize, link: shLink });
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
        }
      }

      for (const idx of linkedStrtabIndices) {
        const strSec = sections[idx];
        if (strSec && strSec.type === SHT_STRTAB && strSec.name !== '.dynstr') {
          symtabSize += strSec.size;
          reclaimableBytes += strSec.size;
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
    debugSections,
    isUnstripped: hasSymtab || hasDebugSections,
    reclaimableBytes,
  };
}
