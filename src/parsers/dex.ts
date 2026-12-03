import type {
  DexClassAttribution,
  DexFileInfo,
  DexPackageAttribution,
} from '../types.js';

const NO_INDEX = 0xffffffff;
const MAX_PACKAGES_PER_DEX = 100;
const MAX_TOP_CLASSES_PER_DEX = 50;

const COMMON_REVERSE_DNS_TLDS = new Set([
  'com',
  'org',
  'io',
  'net',
  'dev',
  'app',
  'edu',
  'gov',
  'co',
  'me',
  'ai',
  'gg',
  'tv',
  'uk',
  'de',
  'fr',
  'jp',
  'cn',
  'in',
  'au',
  'ca',
  'br',
  'ru',
  'kr',
  'nl',
  'se',
  'ch',
]);

interface UlebResult {
  value: number;
  nextOffset: number;
}

function readUleb128(buf: Buffer, offset: number): UlebResult | null {
  let result = 0;
  let shift = 0;
  let cursor = offset;

  while (cursor < buf.length && shift < 35) {
    const byte = buf[cursor++]!;
    result |= (byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result >>> 0, nextOffset: cursor };
    }
    shift += 7;
  }
  return null;
}

function descriptorToClassName(descriptor: string): string {
  if (descriptor.startsWith('L') && descriptor.endsWith(';')) {
    return descriptor.slice(1, -1).replace(/\//g, '.');
  }
  return descriptor.replace(/\//g, '.');
}

export function extractPackagePrefix(className: string): string {
  const lastDot = className.lastIndexOf('.');
  if (lastDot <= 0) {
    return '(default)';
  }
  const pkg = className.slice(0, lastDot);
  const parts = pkg.split('.').filter(Boolean);
  if (parts.length === 0) return '(default)';
  if (parts.length >= 3 && COMMON_REVERSE_DNS_TLDS.has(parts[0]!.toLowerCase())) {
    return parts.slice(0, 3).join('.');
  }
  if (parts.length >= 2) {
    return parts.slice(0, 2).join('.');
  }
  return parts[0]!;
}

function isObfuscatedClassName(className: string): { eligible: boolean; obfuscated: boolean } {
  const lastDot = className.lastIndexOf('.');
  const simpleFull = lastDot >= 0 ? className.slice(lastDot + 1) : className;
  const outerName = simpleFull.split('$')[0] ?? simpleFull;

  // Exclude Android R / BuildConfig generated classes and Core Library Desugaring (`j$.*`)
  if (outerName === 'R' || outerName === 'BuildConfig' || outerName.length === 0) {
    return { eligible: false, obfuscated: false };
  }
  if (lastDot > 0) {
    const firstPkg = className.slice(0, className.indexOf('.'));
    if (firstPkg === 'j$') {
      return { eligible: false, obfuscated: false };
    }
  }

  // Short 1-2 character class names (e.g. a, b, a0, C1) strongly indicate R8/ProGuard renaming
  if (outerName.length <= 2) {
    return { eligible: true, obfuscated: true };
  }

  // R8 `-repackageclasses ''` moves obfuscated classes into the default (root) package using
  // 2-4 char lowercase/alphanumeric names once class counts exceed ~2,700 (e.g. `a00`, `fz5`, `ot3`)
  if (
    lastDot < 0 &&
    ((outerName.length <= 4 && /^[a-z][a-z0-9]{1,3}$/.test(outerName)) ||
      /^[a-zA-Z]{1,2}\d+$/.test(outerName))
  ) {
    return { eligible: true, obfuscated: true };
  }

  // Single-character or R8-repackaged root package (e.g. `a.b.Foo`, `p000.Foo`, `X.0a`)
  if (lastDot > 0) {
    const firstPkg = className.slice(0, className.indexOf('.'));
    if (
      firstPkg.length === 1 ||
      (firstPkg.length === 2 && !COMMON_REVERSE_DNS_TLDS.has(firstPkg.toLowerCase())) ||
      /^p\d{3}$/.test(firstPkg)
    ) {
      return { eligible: true, obfuscated: true };
    }
  }

  return { eligible: true, obfuscated: false };
}

export function parseDexHeader(
  buf: Buffer,
  filePath: string,
  compressedSize: number
): DexFileInfo | null {
  if (buf.length < 112) return null;
  if (
    buf[0] !== 0x64 || // 'd'
    buf[1] !== 0x65 || // 'e'
    buf[2] !== 0x78 || // 'x'
    buf[3] !== 0x0a || // '\n'
    buf[7] !== 0x00
  ) {
    return null;
  }

  const endianTag = buf.readUInt32LE(40);
  const bigEndian = endianTag === 0x78563412;
  const readU32 = (off: number): number =>
    bigEndian ? buf.readUInt32BE(off) : buf.readUInt32LE(off);

  const version = buf.subarray(4, 7).toString('ascii');
  const fileSize = readU32(32);
  const stringIdsSize = readU32(56);
  const typeIdsSize = readU32(64);
  const protoIdsSize = readU32(72);
  const fieldIdsSize = readU32(80);
  const methodIdsSize = readU32(88);
  const classDefsSize = readU32(96);

  return {
    path: filePath,
    version,
    fileSize: fileSize || buf.length,
    compressedSize,
    stringIdsSize,
    typeIdsSize,
    protoIdsSize,
    fieldIdsSize,
    methodIdsSize,
    classDefsSize,
  };
}

/**
 * Full DEX parser decoding `string_ids`, `type_ids`, `class_defs`, `class_data_item`,
 * and `code_item` tables for package/class byte attribution and R8/ProGuard obfuscation detection.
 * Gracefully degrades to header-only metadata when given truncated buffers or header-only fixtures.
 */
export function parseDex(
  buf: Buffer,
  filePath: string,
  compressedSize: number
): DexFileInfo | null {
  const header = parseDexHeader(buf, filePath, compressedSize);
  if (!header) return null;

  const endianTag = buf.readUInt32LE(40);
  const bigEndian = endianTag === 0x78563412;
  const readU16 = (off: number): number =>
    bigEndian ? buf.readUInt16BE(off) : buf.readUInt16LE(off);
  const readU32 = (off: number): number =>
    bigEndian ? buf.readUInt32BE(off) : buf.readUInt32LE(off);

  const stringIdsSize = readU32(56);
  const stringIdsOff = readU32(60);
  const typeIdsSize = readU32(64);
  const typeIdsOff = readU32(68);
  const classDefsSize = readU32(96);
  const classDefsOff = readU32(100);

  // Verify table bounds before walking full DEX tables
  if (
    stringIdsSize === 0 ||
    typeIdsSize === 0 ||
    classDefsSize === 0 ||
    stringIdsOff === 0 ||
    typeIdsOff === 0 ||
    classDefsOff === 0 ||
    stringIdsOff + stringIdsSize * 4 > buf.length ||
    typeIdsOff + typeIdsSize * 4 > buf.length ||
    classDefsOff + classDefsSize * 32 > buf.length
  ) {
    return header;
  }

  const stringCache = new Map<number, string>();
  const getString = (idx: number): string => {
    if (idx === NO_INDEX || idx >= stringIdsSize) return '';
    const cached = stringCache.get(idx);
    if (cached !== undefined) return cached;

    const strDataOff = readU32(stringIdsOff + idx * 4);
    if (strDataOff === 0 || strDataOff >= buf.length) {
      stringCache.set(idx, '');
      return '';
    }
    const lenRes = readUleb128(buf, strDataOff);
    if (!lenRes) {
      stringCache.set(idx, '');
      return '';
    }
    let end = lenRes.nextOffset;
    while (end < buf.length && buf[end] !== 0) {
      end++;
    }
    const str = buf.subarray(lenRes.nextOffset, end).toString('utf8');
    stringCache.set(idx, str);
    return str;
  };

  const getTypeDescriptor = (typeIdx: number): string => {
    if (typeIdx === NO_INDEX || typeIdx >= typeIdsSize) return '';
    const descIdx = readU32(typeIdsOff + typeIdx * 4);
    return getString(descIdx);
  };

  const packageMap = new Map<string, DexPackageAttribution>();
  const classAttributions: DexClassAttribution[] = [];
  const seenDebugInfoOffsets = new Set<number>();
  const seenCodeOffsets = new Set<number>();

  let totalCodeBytes = 0;
  let eligibleClasses = 0;
  let obfuscatedClasses = 0;
  let namedSourceFileCount = 0;

  for (let i = 0; i < classDefsSize; i++) {
    const defOff = classDefsOff + i * 32;
    const classIdx = readU32(defOff);
    const sourceFileIdx = readU32(defOff + 16);
    const classDataOff = readU32(defOff + 24);

    const descriptor = getTypeDescriptor(classIdx);
    const className = descriptorToClassName(descriptor || `UnknownClass${i}`);
    const packageName = extractPackagePrefix(className);

    const obf = isObfuscatedClassName(className);
    if (obf.eligible) {
      eligibleClasses++;
      if (obf.obfuscated) obfuscatedClasses++;
    }

    if (sourceFileIdx !== NO_INDEX) {
      const sf = getString(sourceFileIdx);
      if (sf && sf !== 'SourceFile') {
        namedSourceFileCount++;
      }
    }

    let fieldCount = 0;
    let methodCount = 0;
    let classCodeBytes = 0;
    let classDataBytes = 0;

    if (classDataOff > 0 && classDataOff < buf.length) {
      let cur = classDataOff;
      const staticFields = readUleb128(buf, cur);
      const instanceFields = staticFields ? readUleb128(buf, staticFields.nextOffset) : null;
      const directMethods = instanceFields ? readUleb128(buf, instanceFields.nextOffset) : null;
      const virtualMethods = directMethods ? readUleb128(buf, directMethods.nextOffset) : null;

      if (staticFields && instanceFields && directMethods && virtualMethods) {
        cur = virtualMethods.nextOffset;
        const totalFields = staticFields.value + instanceFields.value;
        const totalMethods = directMethods.value + virtualMethods.value;
        fieldCount = totalFields;
        methodCount = totalMethods;

        // Skip encoded_field entries (field_idx_diff, access_flags)
        let ok = true;
        for (let f = 0; f < totalFields; f++) {
          const r1 = readUleb128(buf, cur);
          const r2 = r1 ? readUleb128(buf, r1.nextOffset) : null;
          if (!r2) {
            ok = false;
            break;
          }
          cur = r2.nextOffset;
        }

        // Parse encoded_method entries (method_idx_diff, access_flags, code_off)
        if (ok) {
          for (let m = 0; m < totalMethods; m++) {
            const r1 = readUleb128(buf, cur);
            const r2 = r1 ? readUleb128(buf, r1.nextOffset) : null;
            const r3 = r2 ? readUleb128(buf, r2.nextOffset) : null;
            if (!r3) break;
            cur = r3.nextOffset;

            const codeOff = r3.value;
            if (codeOff > 0 && codeOff + 16 <= buf.length && !seenCodeOffsets.has(codeOff)) {
              seenCodeOffsets.add(codeOff);
              const triesSize = readU16(codeOff + 6);
              const debugInfoOff = readU32(codeOff + 8);
              const insnsSize = readU32(codeOff + 12);
              const insnsBytes = insnsSize * 2;

              if (debugInfoOff > 0 && debugInfoOff < buf.length) {
                seenDebugInfoOffsets.add(debugInfoOff);
              }

              if (codeOff + 16 + insnsBytes <= buf.length) {
                const triesPad = triesSize > 0 && (insnsSize & 1) === 1 ? 2 : 0;
                const triesBytes = triesSize * 8;
                const itemSize = Math.min(
                  buf.length - codeOff,
                  16 + insnsBytes + triesPad + triesBytes
                );
                classCodeBytes += itemSize;
              }
            }
          }
        }
        classDataBytes = Math.max(0, cur - classDataOff);
      }
    }

    totalCodeBytes += classCodeBytes;
    // Attribute class_def_item (32) + class_data_item + code_items + field/method ID entries (8 each)
    const estimatedBytes = 32 + classDataBytes + classCodeBytes + fieldCount * 8 + methodCount * 8;

    const pkg = packageMap.get(packageName) ?? {
      packageName,
      classCount: 0,
      methodCount: 0,
      fieldCount: 0,
      codeBytes: 0,
      estimatedBytes: 0,
    };
    pkg.classCount += 1;
    pkg.methodCount += methodCount;
    pkg.fieldCount += fieldCount;
    pkg.codeBytes += classCodeBytes;
    pkg.estimatedBytes += estimatedBytes;
    packageMap.set(packageName, pkg);

    classAttributions.push({
      className,
      packageName,
      methodCount,
      fieldCount,
      codeBytes: classCodeBytes,
      estimatedBytes,
    });
  }

  const packages = Array.from(packageMap.values())
    .sort((a, b) => b.estimatedBytes - a.estimatedBytes || a.packageName.localeCompare(b.packageName))
    .slice(0, MAX_PACKAGES_PER_DEX);

  const topClasses = classAttributions
    .sort((a, b) => b.estimatedBytes - a.estimatedBytes || a.className.localeCompare(b.className))
    .slice(0, MAX_TOP_CLASSES_PER_DEX);

  const obfuscatedClassRatio =
    eligibleClasses > 0 ? Number((obfuscatedClasses / eligibleClasses).toFixed(4)) : 0;
  const likelyObfuscated =
    eligibleClasses >= 5 &&
    (obfuscatedClassRatio >= 0.25 ||
      (namedSourceFileCount === 0 && obfuscatedClassRatio >= 0.15));

  return {
    ...header,
    codeBytes: totalCodeBytes,
    debugInfoItemCount: seenDebugInfoOffsets.size,
    obfuscatedClassCount: obfuscatedClasses,
    obfuscatedClassRatio,
    likelyObfuscated,
    packages,
    topClasses,
  };
}

/**
 * Aggregates package-level DEX attributions across multiple `.dex` files.
 */
export function aggregateDexPackages(
  dexFiles: DexFileInfo[],
  maxPackages = 100
): DexPackageAttribution[] {
  const map = new Map<string, DexPackageAttribution>();
  for (const dex of dexFiles) {
    if (!dex.packages) continue;
    for (const pkg of dex.packages) {
      const existing = map.get(pkg.packageName) ?? {
        packageName: pkg.packageName,
        classCount: 0,
        methodCount: 0,
        fieldCount: 0,
        codeBytes: 0,
        estimatedBytes: 0,
      };
      existing.classCount += pkg.classCount;
      existing.methodCount += pkg.methodCount;
      existing.fieldCount += pkg.fieldCount;
      existing.codeBytes += pkg.codeBytes;
      existing.estimatedBytes += pkg.estimatedBytes;
      map.set(pkg.packageName, existing);
    }
  }
  return Array.from(map.values())
    .sort((a, b) => b.estimatedBytes - a.estimatedBytes || a.packageName.localeCompare(b.packageName))
    .slice(0, maxPackages);
}
