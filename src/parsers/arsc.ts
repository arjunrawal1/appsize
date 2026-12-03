import type { AndroidResourceTableInfo, AndroidResourceTypeBreakdown } from '../types.js';
import { parseResStringPool, RES_STRING_POOL_TYPE, RES_TABLE_TYPE } from './axml.js';
import { densityToBucketName } from './protobuf.js';

const RES_TABLE_PACKAGE_TYPE = 0x0200;
const RES_TABLE_TYPE_TYPE = 0x0201;
const RES_TABLE_TYPE_SPEC_TYPE = 0x0202;

const FLAG_SPARSE = 0x01;
const FLAG_OFFSET16 = 0x02;

function readUtf16NullTerminated(buf: Buffer, offset: number, maxBytes: number): string {
  const endLimit = Math.min(buf.length, offset + maxBytes);
  let end = offset;
  while (end + 1 < endLimit) {
    if (buf[end] === 0 && buf[end + 1] === 0) break;
    end += 2;
  }
  return buf.subarray(offset, end).toString('utf16le');
}

function decodePackedLanguage(b0: number, b1: number): string {
  if (b0 === 0 && b1 === 0) return '';
  if ((b0 & 0x80) !== 0) {
    // BCP-47 3-letter language packed into 2 bytes
    const first = ((b1 & 0x1f) + 0x61);
    const second = (((b1 & 0xe0) >> 5) | ((b0 & 0x03) << 3)) + 0x61;
    const third = ((b0 & 0x7c) >> 2) + 0x61;
    return String.fromCharCode(first, second, third);
  }
  if (b0 >= 0x20 && b0 < 0x7f && b1 >= 0x20 && b1 < 0x7f) {
    return String.fromCharCode(b0, b1);
  }
  return '';
}

function decodeRegion(b0: number, b1: number): string {
  if (b0 === 0 && b1 === 0) return '';
  if ((b0 & 0x80) !== 0) {
    // 3-digit UN M.49 numeric region code packed into 2 bytes
    const first = (b1 & 0x1f) + 0x30;
    const second = (((b1 & 0xe0) >> 5) | ((b0 & 0x03) << 3)) + 0x30;
    const third = ((b0 & 0x7c) >> 2) + 0x30;
    return String.fromCharCode(first, second, third);
  }
  if (b0 >= 0x20 && b0 < 0x7f && b1 >= 0x20 && b1 < 0x7f) {
    return String.fromCharCode(b0, b1);
  }
  return '';
}

function decodeConfigLocaleAndDensity(
  buf: Buffer,
  configOffset: number,
  chunkEnd: number
): { locale: string | null; density: string | null } {
  if (configOffset + 8 > chunkEnd) return { locale: null, density: null };
  const configSize = buf.readUInt32LE(configOffset);
  const effectiveEnd = Math.min(chunkEnd, configOffset + configSize);

  let locale: string | null = null;
  if (configSize >= 12 && configOffset + 12 <= effectiveEnd) {
    const lang = decodePackedLanguage(buf[configOffset + 8]!, buf[configOffset + 9]!);
    const region = decodeRegion(buf[configOffset + 10]!, buf[configOffset + 11]!);
    if (lang) {
      locale = region ? `${lang}-${region}` : lang;
    }
  }

  let density: string | null = null;
  if (configSize >= 16 && configOffset + 16 <= effectiveEnd) {
    const densityVal = buf.readUInt16LE(configOffset + 14);
    density = densityToBucketName(densityVal);
  }

  return { locale, density };
}

/**
 * Parses APK `resources.arsc` (`RES_TABLE_TYPE` 0x0002).
 * Extracts string pool stats, package names, resource type entry counts & byte breakdown,
 * plus supported locale and screen-density configurations.
 */
export function parseArsc(buf: Buffer): AndroidResourceTableInfo | null {
  if (buf.length < 12) return null;
  const rootType = buf.readUInt16LE(0);
  const rootHeaderSize = buf.readUInt16LE(2);
  const rootSize = buf.readUInt32LE(4);
  if (rootType !== RES_TABLE_TYPE || rootHeaderSize < 12 || rootSize > buf.length) {
    return null;
  }

  const declaredPackageCount = buf.readUInt32LE(8);
  let stringPoolSize = 0;
  let stringCount = 0;
  const packageNames: string[] = [];
  const typeMap = new Map<string, AndroidResourceTypeBreakdown>();
  const localeSet = new Set<string>();
  const densitySet = new Set<string>();
  let totalEntries = 0;

  let cursor = rootHeaderSize;
  const limit = Math.min(buf.length, rootSize);

  while (cursor + 8 <= limit) {
    const chunkType = buf.readUInt16LE(cursor);
    const headerSize = buf.readUInt16LE(cursor + 2);
    const chunkSize = buf.readUInt32LE(cursor + 4);
    if (chunkSize < 8 || cursor + chunkSize > limit) {
      break;
    }

    if (chunkType === RES_STRING_POOL_TYPE) {
      const pool = parseResStringPool(buf, cursor);
      if (pool) {
        stringPoolSize = pool.size;
        stringCount = pool.stringCount;
      }
    } else if (chunkType === RES_TABLE_PACKAGE_TYPE) {
      const pkgEnd = cursor + chunkSize;
      if (headerSize >= 284 && cursor + 284 <= pkgEnd) {
        const pkgName = readUtf16NullTerminated(buf, cursor + 12, 256);
        if (pkgName) {
          packageNames.push(pkgName);
        }

        const typeStringsRel = buf.readUInt32LE(cursor + 268);
        let typeNames: string[] = [];
        if (typeStringsRel > 0 && cursor + typeStringsRel < pkgEnd) {
          const typePool = parseResStringPool(buf, cursor + typeStringsRel);
          if (typePool) {
            typeNames = typePool.strings;
          }
        }

        // Walk child chunks inside the package
        let sub = cursor + headerSize;
        while (sub + 8 <= pkgEnd) {
          const subType = buf.readUInt16LE(sub);
          const subHeaderSize = buf.readUInt16LE(sub + 2);
          const subSize = buf.readUInt32LE(sub + 4);
          if (subSize < 8 || sub + subSize > pkgEnd) {
            break;
          }

          if (subType === RES_TABLE_TYPE_SPEC_TYPE && sub + 16 <= sub + subSize) {
            const typeId = buf.readUInt8(sub + 8);
            const typeName =
              typeId > 0 && typeId - 1 < typeNames.length ? typeNames[typeId - 1]! : `type${typeId}`;
            const bucket = typeMap.get(typeName) ?? {
              type: typeName,
              entryCount: 0,
              configCount: 0,
              bytes: 0,
            };
            bucket.bytes += subSize;
            typeMap.set(typeName, bucket);
          } else if (subType === RES_TABLE_TYPE_TYPE && sub + 20 <= sub + subSize) {
            const typeId = buf.readUInt8(sub + 8);
            const flags = buf.readUInt8(sub + 9);
            const entryCount = buf.readUInt32LE(sub + 12);
            const typeName =
              typeId > 0 && typeId - 1 < typeNames.length ? typeNames[typeId - 1]! : `type${typeId}`;

            const { locale, density } = decodeConfigLocaleAndDensity(buf, sub + 20, sub + subSize);
            if (locale) localeSet.add(locale);
            if (density) densitySet.add(density);

            // Count present (non-NO_ENTRY) entries in this config chunk
            let presentEntries = 0;
            const offsetsStart = sub + subHeaderSize;
            const chunkEnd = sub + subSize;
            if ((flags & FLAG_SPARSE) !== 0) {
              // Sparse entries are 4 bytes each (uint16 idx, uint16 offset/4)
              presentEntries = Math.min(entryCount, Math.floor((chunkEnd - offsetsStart) / 4));
            } else if ((flags & FLAG_OFFSET16) !== 0) {
              for (let i = 0; i < entryCount && offsetsStart + i * 2 + 2 <= chunkEnd; i++) {
                if (buf.readUInt16LE(offsetsStart + i * 2) !== 0xffff) {
                  presentEntries++;
                }
              }
            } else {
              for (let i = 0; i < entryCount && offsetsStart + i * 4 + 4 <= chunkEnd; i++) {
                if (buf.readUInt32LE(offsetsStart + i * 4) !== 0xffffffff) {
                  presentEntries++;
                }
              }
            }

            const bucket = typeMap.get(typeName) ?? {
              type: typeName,
              entryCount: 0,
              configCount: 0,
              bytes: 0,
            };
            bucket.entryCount += presentEntries;
            bucket.configCount += 1;
            bucket.bytes += subSize;
            totalEntries += presentEntries;
            typeMap.set(typeName, bucket);
          }

          sub += subSize;
        }
      }
    }

    cursor += chunkSize;
  }

  const types = Array.from(typeMap.values()).sort(
    (a, b) => b.bytes - a.bytes || a.type.localeCompare(b.type)
  );

  return {
    format: 'arsc',
    packageCount: packageNames.length || declaredPackageCount,
    packageNames: packageNames.sort((a, b) => a.localeCompare(b)),
    stringPoolSize,
    stringCount,
    totalEntries,
    types,
    locales: Array.from(localeSet).sort((a, b) => a.localeCompare(b)),
    densities: Array.from(densitySet).sort((a, b) => a.localeCompare(b)),
  };
}
