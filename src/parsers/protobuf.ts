import type {
  AndroidBundleConfigInfo,
  AndroidManifestInfo,
  AndroidResourceTableInfo,
  AndroidResourceTypeBreakdown,
  AndroidSplitDimensionInfo,
  AndroidSplitDimensionType,
} from '../types.js';

export const WIRE_VARINT = 0;
export const WIRE_FIXED64 = 1;
export const WIRE_LENGTH_DELIMITED = 2;
export const WIRE_START_GROUP = 3;
export const WIRE_END_GROUP = 4;
export const WIRE_FIXED32 = 5;

export interface ProtobufField {
  fieldNumber: number;
  wireType: number;
  varint?: bigint;
  bytes?: Buffer;
  fixed32?: number;
  fixed64?: bigint;
}

export interface VarintResult {
  value: bigint;
  nextOffset: number;
}

export function readVarint(buf: Buffer, offset: number): VarintResult {
  let result = 0n;
  let shift = 0n;
  let cursor = offset;

  while (cursor < buf.length) {
    const byte = buf[cursor++]!;
    result |= BigInt(byte & 0x7f) << shift;
    if ((byte & 0x80) === 0) {
      return { value: result, nextOffset: cursor };
    }
    shift += 7n;
    if (shift > 63n) {
      throw new Error(`Malformed protobuf varint at offset ${offset}`);
    }
  }

  throw new Error(`Truncated protobuf varint at offset ${offset}`);
}

export function toInt32(value: bigint): number {
  const low = Number(value & 0xffffffffn);
  return low >= 0x80000000 ? low - 0x100000000 : low;
}

export function toUInt32(value: bigint): number {
  return Number(value & 0xffffffffn);
}

export function decodeProtobufMessage(buf: Buffer): ProtobufField[] {
  const fields: ProtobufField[] = [];
  let cursor = 0;

  while (cursor < buf.length) {
    const tag = readVarint(buf, cursor);
    cursor = tag.nextOffset;

    const fieldNumber = Number(tag.value >> 3n);
    const wireType = Number(tag.value & 0x7n);

    if (fieldNumber <= 0) {
      throw new Error(`Invalid protobuf field number ${fieldNumber} at offset ${cursor}`);
    }

    switch (wireType) {
      case WIRE_VARINT: {
        const val = readVarint(buf, cursor);
        cursor = val.nextOffset;
        fields.push({ fieldNumber, wireType, varint: val.value });
        break;
      }
      case WIRE_FIXED64: {
        if (cursor + 8 > buf.length) {
          throw new Error(`Truncated protobuf fixed64 at offset ${cursor}`);
        }
        const fixed64 = buf.readBigUInt64LE(cursor);
        cursor += 8;
        fields.push({ fieldNumber, wireType, fixed64 });
        break;
      }
      case WIRE_LENGTH_DELIMITED: {
        const lenRes = readVarint(buf, cursor);
        cursor = lenRes.nextOffset;
        const len = Number(lenRes.value);
        if (!Number.isSafeInteger(len) || len < 0 || cursor + len > buf.length) {
          throw new Error(`Truncated protobuf length-delimited field (${len} bytes) at offset ${cursor}`);
        }
        const slice = buf.subarray(cursor, cursor + len);
        cursor += len;
        fields.push({ fieldNumber, wireType, bytes: slice });
        break;
      }
      case WIRE_FIXED32: {
        if (cursor + 4 > buf.length) {
          throw new Error(`Truncated protobuf fixed32 at offset ${cursor}`);
        }
        const fixed32 = buf.readUInt32LE(cursor);
        cursor += 4;
        fields.push({ fieldNumber, wireType, fixed32 });
        break;
      }
      case WIRE_START_GROUP: {
        cursor = skipGroup(buf, cursor, fieldNumber);
        break;
      }
      case WIRE_END_GROUP: {
        throw new Error(`Unexpected protobuf end-group tag for field ${fieldNumber}`);
      }
      default:
        throw new Error(`Invalid protobuf wire type ${wireType} at offset ${cursor}`);
    }
  }

  return fields;
}

function skipGroup(buf: Buffer, offset: number, groupFieldNumber: number): number {
  let cursor = offset;
  while (cursor < buf.length) {
    const tag = readVarint(buf, cursor);
    cursor = tag.nextOffset;
    const fieldNumber = Number(tag.value >> 3n);
    const wireType = Number(tag.value & 0x7n);
    if (wireType === WIRE_END_GROUP) {
      if (fieldNumber !== groupFieldNumber) {
        throw new Error(`Mismatched protobuf end-group tag ${fieldNumber} (expected ${groupFieldNumber})`);
      }
      return cursor;
    }
    switch (wireType) {
      case WIRE_VARINT:
        cursor = readVarint(buf, cursor).nextOffset;
        break;
      case WIRE_FIXED64:
        if (cursor + 8 > buf.length) throw new Error('Truncated fixed64 in group');
        cursor += 8;
        break;
      case WIRE_LENGTH_DELIMITED: {
        const len = readVarint(buf, cursor);
        cursor = len.nextOffset + Number(len.value);
        if (cursor > buf.length) throw new Error('Truncated length-delimited in group');
        break;
      }
      case WIRE_FIXED32:
        if (cursor + 4 > buf.length) throw new Error('Truncated fixed32 in group');
        cursor += 4;
        break;
      case WIRE_START_GROUP:
        cursor = skipGroup(buf, cursor, fieldNumber);
        break;
      default:
        throw new Error(`Invalid wire type ${wireType} in group`);
    }
  }
  throw new Error(`Unterminated protobuf group ${groupFieldNumber}`);
}

export function getStringField(fields: ProtobufField[], fieldNumber: number): string | undefined {
  for (let i = fields.length - 1; i >= 0; i--) {
    const f = fields[i]!;
    if (f.fieldNumber === fieldNumber && f.bytes) {
      return f.bytes.toString('utf8');
    }
  }
  return undefined;
}

export function getAllStringFields(fields: ProtobufField[], fieldNumber: number): string[] {
  const out: string[] = [];
  for (const f of fields) {
    if (f.fieldNumber === fieldNumber && f.bytes) {
      out.push(f.bytes.toString('utf8'));
    }
  }
  return out;
}

export function getVarintField(fields: ProtobufField[], fieldNumber: number): bigint | undefined {
  for (let i = fields.length - 1; i >= 0; i--) {
    const f = fields[i]!;
    if (f.fieldNumber === fieldNumber && f.varint !== undefined) {
      return f.varint;
    }
  }
  return undefined;
}

export function getBoolField(fields: ProtobufField[], fieldNumber: number): boolean | undefined {
  const v = getVarintField(fields, fieldNumber);
  return v !== undefined ? v !== 0n : undefined;
}

export function getMessageField(fields: ProtobufField[], fieldNumber: number): ProtobufField[] | undefined {
  for (let i = fields.length - 1; i >= 0; i--) {
    const f = fields[i]!;
    if (f.fieldNumber === fieldNumber && f.bytes) {
      return decodeProtobufMessage(f.bytes);
    }
  }
  return undefined;
}

export function getRepeatedMessageFields(fields: ProtobufField[], fieldNumber: number): ProtobufField[][] {
  const out: ProtobufField[][] = [];
  for (const f of fields) {
    if (f.fieldNumber === fieldNumber && f.bytes) {
      out.push(decodeProtobufMessage(f.bytes));
    }
  }
  return out;
}

const SPLIT_DIMENSION_MAP: Record<number, AndroidSplitDimensionType> = {
  0: 'UNSPECIFIED',
  1: 'ABI',
  2: 'SCREEN_DENSITY',
  3: 'LANGUAGE',
  4: 'TEXTURE_COMPRESSION_FORMAT',
  5: 'DEVICE_TIER',
  6: 'COUNTRY_SET',
};

/**
 * Decodes Android App Bundle `BundleConfig.pb` (`android.bundle.BundleConfig`).
 */
export function parseBundleConfig(buf: Buffer): AndroidBundleConfigInfo | null {
  if (buf.length === 0) return null;
  const root = decodeProtobufMessage(buf);
  if (root.length === 0) return null;

  // Validate that at least one recognized BundleConfig top-level field exists
  const knownTopFields = new Set([1, 2, 3, 4, 5, 6, 7]);
  if (!root.some((f) => knownTopFields.has(f.fieldNumber))) {
    return null;
  }

  let bundletoolVersion: string | undefined;
  const bundletoolFields = getMessageField(root, 1);
  if (bundletoolFields) {
    bundletoolVersion = getStringField(bundletoolFields, 2);
  }

  const splitDimensions: AndroidSplitDimensionInfo[] = [];
  let uncompressNativeLibraries: boolean | undefined;
  let uncompressDexFiles: boolean | undefined;

  const optimizationsFields = getMessageField(root, 2);
  if (optimizationsFields) {
    const splitsConfigFields = getMessageField(optimizationsFields, 1);
    if (splitsConfigFields) {
      for (const dimFields of getRepeatedMessageFields(splitsConfigFields, 1)) {
        const rawVal = Number(getVarintField(dimFields, 1) ?? 0n);
        const dimension = SPLIT_DIMENSION_MAP[rawVal] ?? 'UNSPECIFIED';
        const negate = getBoolField(dimFields, 2) ?? false;
        splitDimensions.push({ dimension, negate });
      }
    }

    const uncompNativeFields = getMessageField(optimizationsFields, 2);
    if (uncompNativeFields) {
      uncompressNativeLibraries = getBoolField(uncompNativeFields, 1) ?? false;
    }

    const uncompDexFields = getMessageField(optimizationsFields, 3);
    if (uncompDexFields) {
      uncompressDexFiles = getBoolField(uncompDexFields, 1) ?? false;
    }
  }

  let uncompressedGlobs: string[] = [];
  const compressionFields = getMessageField(root, 3);
  if (compressionFields) {
    uncompressedGlobs = getAllStringFields(compressionFields, 1);
  }

  const abiSplitEnabled = !splitDimensions.some((d) => d.dimension === 'ABI' && d.negate);
  const densitySplitEnabled = !splitDimensions.some((d) => d.dimension === 'SCREEN_DENSITY' && d.negate);
  const languageSplitEnabled = !splitDimensions.some((d) => d.dimension === 'LANGUAGE' && d.negate);

  return {
    bundletoolVersion,
    splitDimensions,
    abiSplitEnabled,
    densitySplitEnabled,
    languageSplitEnabled,
    uncompressNativeLibraries,
    uncompressDexFiles,
    uncompressedGlobs,
  };
}

// Standard Android android:* attribute resource IDs
const ATTR_ID_DEBUGGABLE = 0x0101000f;
const ATTR_ID_MIN_SDK = 0x0101020c;
const ATTR_ID_VERSION_CODE = 0x0101021b;
const ATTR_ID_VERSION_NAME = 0x0101021c;
const ATTR_ID_TARGET_SDK = 0x01010270;
const ATTR_ID_ALLOW_BACKUP = 0x01010280;
const ATTR_ID_EXTRACT_NATIVE_LIBS = 0x010104ea;
const ATTR_ID_COMPILE_SDK = 0x01010572;

interface DecodedAttrValue {
  str?: string;
  int?: number;
  bool?: boolean;
}

function decodeProtoXmlAttrValue(attrFields: ProtobufField[]): DecodedAttrValue {
  const result: DecodedAttrValue = {};
  const rawValue = getStringField(attrFields, 3);
  if (rawValue !== undefined && rawValue.length > 0) {
    result.str = rawValue;
  }

  const itemFields = getMessageField(attrFields, 6);
  if (itemFields) {
    // Item.str (field 2 -> String.value field 1)
    const strMsg = getMessageField(itemFields, 2);
    if (strMsg) {
      const v = getStringField(strMsg, 1);
      if (v !== undefined) result.str = v;
    }
    // Item.raw_str (field 3 -> RawString.value field 1)
    const rawStrMsg = getMessageField(itemFields, 3);
    if (rawStrMsg) {
      const v = getStringField(rawStrMsg, 1);
      if (v !== undefined) result.str = v;
    }
    // Item.prim (field 7 -> Primitive)
    const primMsg = getMessageField(itemFields, 7);
    if (primMsg) {
      const intDec = getVarintField(primMsg, 6);
      if (intDec !== undefined) {
        result.int = toInt32(intDec);
      }
      const intHex = getVarintField(primMsg, 7);
      if (intHex !== undefined) {
        result.int = toUInt32(intHex);
      }
      const boolVal = getBoolField(primMsg, 8);
      if (boolVal !== undefined) {
        result.bool = boolVal;
      }
    }
  }

  if (result.int === undefined && result.str !== undefined) {
    const parsed = Number.parseInt(result.str, 10);
    if (Number.isFinite(parsed) && String(parsed) === result.str.trim()) {
      result.int = parsed;
    }
  }
  if (result.bool === undefined && result.str !== undefined) {
    const lower = result.str.trim().toLowerCase();
    if (lower === 'true') result.bool = true;
    else if (lower === 'false') result.bool = false;
  }

  return result;
}

/**
 * Decodes AAB protobuf `base/manifest/AndroidManifest.xml` (`aapt.pb.XmlNode`).
 */
export function parseProtoManifest(buf: Buffer): AndroidManifestInfo | null {
  if (buf.length === 0) return null;
  const rootNode = decodeProtobufMessage(buf);
  const rootElem = getMessageField(rootNode, 1);
  if (!rootElem) return null;

  const rootName = getStringField(rootElem, 3);
  if (rootName !== 'manifest') return null;

  const manifest: AndroidManifestInfo = {};

  const visitElement = (elemFields: ProtobufField[]): void => {
    const name = getStringField(elemFields, 3) ?? '';
    const attrs = getRepeatedMessageFields(elemFields, 4);

    for (const attr of attrs) {
      const attrName = getStringField(attr, 2) ?? '';
      const resId = Number(getVarintField(attr, 5) ?? 0n);
      const val = decodeProtoXmlAttrValue(attr);

      if (name === 'manifest') {
        if (attrName === 'package' && val.str) {
          manifest.packageName = val.str;
        } else if (attrName === 'split' && val.str) {
          manifest.split = val.str;
        } else if ((attrName === 'versionName' || resId === ATTR_ID_VERSION_NAME) && val.str !== undefined) {
          manifest.versionName = val.str;
        } else if ((attrName === 'versionCode' || resId === ATTR_ID_VERSION_CODE) && val.int !== undefined) {
          manifest.versionCode = val.int;
        } else if (
          (attrName === 'compileSdkVersion' || resId === ATTR_ID_COMPILE_SDK) &&
          val.int !== undefined
        ) {
          manifest.compileSdkVersion = val.int;
        }
      } else if (name === 'uses-sdk') {
        if ((attrName === 'minSdkVersion' || resId === ATTR_ID_MIN_SDK) && val.int !== undefined) {
          manifest.minSdkVersion = val.int;
        } else if (
          (attrName === 'targetSdkVersion' || resId === ATTR_ID_TARGET_SDK) &&
          val.int !== undefined
        ) {
          manifest.targetSdkVersion = val.int;
        }
      } else if (name === 'application') {
        if (
          (attrName === 'extractNativeLibs' || resId === ATTR_ID_EXTRACT_NATIVE_LIBS) &&
          val.bool !== undefined
        ) {
          manifest.extractNativeLibs = val.bool;
        } else if ((attrName === 'debuggable' || resId === ATTR_ID_DEBUGGABLE) && val.bool !== undefined) {
          manifest.debuggable = val.bool;
        } else if ((attrName === 'allowBackup' || resId === ATTR_ID_ALLOW_BACKUP) && val.bool !== undefined) {
          manifest.allowBackup = val.bool;
        }
      }
    }

    for (const childNode of getRepeatedMessageFields(elemFields, 5)) {
      const childElem = getMessageField(childNode, 1);
      if (childElem) {
        visitElement(childElem);
      }
    }
  };

  visitElement(rootElem);
  return manifest;
}

export function densityToBucketName(density: number): string | null {
  if (density === 0) return null;
  if (density === 65534) return 'anydpi';
  if (density === 65535) return 'nodpi';
  if (density <= 120) return 'ldpi';
  if (density <= 160) return 'mdpi';
  if (density <= 213) return 'tvdpi';
  if (density <= 240) return 'hdpi';
  if (density <= 320) return 'xhdpi';
  if (density <= 480) return 'xxhdpi';
  return 'xxxhdpi';
}

export function normalizeLocaleTag(locale: string): string {
  return locale.trim().replace(/_/g, '-').replace(/-r([A-Z]{2})\b/, '-$1');
}

/**
 * Decodes AAB `base/resources.pb` (`aapt.pb.ResourceTable`).
 */
export function parseProtoResourceTable(buf: Buffer): AndroidResourceTableInfo | null {
  if (buf.length === 0) return null;
  const root = decodeProtobufMessage(buf);
  if (root.length === 0) return null;

  let stringPoolSize = 0;
  let stringCount = 0;

  const sourcePoolField = root.find((f) => f.fieldNumber === 1 && f.bytes);
  if (sourcePoolField?.bytes) {
    const spFields = decodeProtobufMessage(sourcePoolField.bytes);
    const spData = spFields.find((f) => f.fieldNumber === 1 && f.bytes)?.bytes;
    if (spData) {
      stringPoolSize = spData.length;
      // AAPT StringPool data starts with ResStringPool_header if standard (>= 28 bytes)
      if (spData.length >= 28 && spData.readUInt16LE(0) === 0x0001) {
        stringCount = spData.readUInt32LE(8);
      }
    }
  }

  const packageFieldEntries = root.filter((f) => f.fieldNumber === 2 && f.bytes);
  if (packageFieldEntries.length === 0 && stringPoolSize === 0) {
    return null;
  }

  const packageNames: string[] = [];
  const typeMap = new Map<string, AndroidResourceTypeBreakdown>();
  const localeSet = new Set<string>();
  const densitySet = new Set<string>();
  let totalEntries = 0;

  for (const pkgField of packageFieldEntries) {
    const pkgFields = decodeProtobufMessage(pkgField.bytes!);
    const pkgName = getStringField(pkgFields, 2);
    if (pkgName) {
      packageNames.push(pkgName);
    }

    const typeFieldEntries = pkgFields.filter((f) => f.fieldNumber === 3 && f.bytes);
    for (const typeField of typeFieldEntries) {
      const typeBuf = typeField.bytes!;
      const typeFields = decodeProtobufMessage(typeBuf);
      const typeName = getStringField(typeFields, 2) || 'unknown';

      const bucket = typeMap.get(typeName) ?? {
        type: typeName,
        entryCount: 0,
        configCount: 0,
        bytes: 0,
      };
      bucket.bytes += typeBuf.length;

      const typeConfigs = new Set<string>();
      const entryFieldEntries = typeFields.filter((f) => f.fieldNumber === 3 && f.bytes);
      bucket.entryCount += entryFieldEntries.length;
      totalEntries += entryFieldEntries.length;

      for (const entryField of entryFieldEntries) {
        const entryFields = decodeProtobufMessage(entryField.bytes!);
        const configValues = entryFields.filter((f) => f.fieldNumber === 5 && f.bytes);
        for (const cvField of configValues) {
          const cvFields = decodeProtobufMessage(cvField.bytes!);
          const cfgField = cvFields.find((f) => f.fieldNumber === 1 && f.bytes);
          if (cfgField?.bytes) {
            const cfgKey = cfgField.bytes.toString('hex');
            typeConfigs.add(cfgKey);

            const cfgFields = decodeProtobufMessage(cfgField.bytes);
            const rawLocale = getStringField(cfgFields, 3);
            if (rawLocale && rawLocale.trim().length > 0) {
              localeSet.add(normalizeLocaleTag(rawLocale));
            }
            const density = Number(getVarintField(cfgFields, 12) ?? 0n);
            const bucketName = densityToBucketName(density);
            if (bucketName) {
              densitySet.add(bucketName);
            }
          } else {
            typeConfigs.add('default');
          }
        }
      }

      bucket.configCount += Math.max(1, typeConfigs.size);
      typeMap.set(typeName, bucket);
    }
  }

  const types = Array.from(typeMap.values()).sort(
    (a, b) => b.bytes - a.bytes || a.type.localeCompare(b.type)
  );

  return {
    format: 'proto',
    packageCount: packageFieldEntries.length,
    packageNames: packageNames.sort((a, b) => a.localeCompare(b)),
    stringPoolSize,
    stringCount,
    totalEntries,
    types,
    locales: Array.from(localeSet).sort((a, b) => a.localeCompare(b)),
    densities: Array.from(densitySet).sort((a, b) => a.localeCompare(b)),
  };
}
