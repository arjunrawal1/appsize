import type { AndroidManifestInfo } from '../types.js';

export const RES_STRING_POOL_TYPE = 0x0001;
export const RES_TABLE_TYPE = 0x0002;
export const RES_XML_TYPE = 0x0003;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const RES_XML_END_ELEMENT_TYPE = 0x0103;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;

const UTF8_FLAG = 1 << 8;

const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

const ATTR_ID_DEBUGGABLE = 0x0101000f;
const ATTR_ID_MIN_SDK = 0x0101020c;
const ATTR_ID_VERSION_CODE = 0x0101021b;
const ATTR_ID_VERSION_NAME = 0x0101021c;
const ATTR_ID_TARGET_SDK = 0x01010270;
const ATTR_ID_ALLOW_BACKUP = 0x01010280;
const ATTR_ID_EXTRACT_NATIVE_LIBS = 0x010104ea;
const ATTR_ID_COMPILE_SDK = 0x01010572;

export interface ParsedResStringPool {
  strings: string[];
  stringCount: number;
  size: number;
}

/**
 * Decodes an Android `RES_STRING_POOL_TYPE` (0x0001) chunk used by both AXML and `resources.arsc`.
 */
export function parseResStringPool(buf: Buffer, chunkOffset: number): ParsedResStringPool | null {
  if (chunkOffset < 0 || chunkOffset + 28 > buf.length) return null;
  const type = buf.readUInt16LE(chunkOffset);
  if (type !== RES_STRING_POOL_TYPE) return null;

  const headerSize = buf.readUInt16LE(chunkOffset + 2);
  const chunkSize = buf.readUInt32LE(chunkOffset + 4);
  if (headerSize < 28 || chunkSize < headerSize || chunkOffset + chunkSize > buf.length) {
    return null;
  }

  const stringCount = buf.readUInt32LE(chunkOffset + 8);
  const flags = buf.readUInt32LE(chunkOffset + 16);
  const stringsStart = buf.readUInt32LE(chunkOffset + 20);
  const isUtf8 = (flags & UTF8_FLAG) !== 0;

  const offsetsBase = chunkOffset + headerSize;
  const dataBase = chunkOffset + stringsStart;
  const chunkEnd = chunkOffset + chunkSize;

  if (offsetsBase + stringCount * 4 > chunkEnd || dataBase > chunkEnd) {
    return null;
  }

  const strings: string[] = new Array<string>(stringCount);
  for (let i = 0; i < stringCount; i++) {
    const relOff = buf.readUInt32LE(offsetsBase + i * 4);
    let pos = dataBase + relOff;
    if (pos >= chunkEnd) {
      strings[i] = '';
      continue;
    }

    if (isUtf8) {
      // Skip UTF-16 character length (1 or 2 bytes)
      if (pos >= chunkEnd) {
        strings[i] = '';
        continue;
      }
      const firstCharLen = buf[pos++]!;
      if ((firstCharLen & 0x80) !== 0 && pos < chunkEnd) {
        pos++;
      }

      // Read UTF-8 byte length (1 or 2 bytes)
      if (pos >= chunkEnd) {
        strings[i] = '';
        continue;
      }
      let byteLen = buf[pos++]!;
      if ((byteLen & 0x80) !== 0) {
        if (pos >= chunkEnd) {
          strings[i] = '';
          continue;
        }
        byteLen = ((byteLen & 0x7f) << 8) | buf[pos++]!;
      }

      const end = Math.min(chunkEnd, pos + byteLen);
      strings[i] = buf.subarray(pos, end).toString('utf8');
    } else {
      if (pos + 2 > chunkEnd) {
        strings[i] = '';
        continue;
      }
      let charLen = buf.readUInt16LE(pos);
      pos += 2;
      if ((charLen & 0x8000) !== 0) {
        if (pos + 2 > chunkEnd) {
          strings[i] = '';
          continue;
        }
        charLen = ((charLen & 0x7fff) << 16) | buf.readUInt16LE(pos);
        pos += 2;
      }

      const byteLen = charLen * 2;
      const end = Math.min(chunkEnd, pos + byteLen);
      strings[i] = buf.subarray(pos, end).toString('utf16le');
    }
  }

  return { strings, stringCount, size: chunkSize };
}

/**
 * Decodes APK binary `AndroidManifest.xml` (`RES_XML_TYPE` / AXML format).
 */
export function parseAxmlManifest(buf: Buffer): AndroidManifestInfo | null {
  if (buf.length < 8) return null;
  const rootType = buf.readUInt16LE(0);
  const rootHeaderSize = buf.readUInt16LE(2);
  const rootSize = buf.readUInt32LE(4);
  if (rootType !== RES_XML_TYPE || rootHeaderSize < 8 || rootSize > buf.length) {
    return null;
  }

  let stringPool: string[] = [];
  let resourceIds: number[] = [];
  const manifest: AndroidManifestInfo = {};
  const elementStack: string[] = [];
  let sawManifestElement = false;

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
        stringPool = pool.strings;
      }
    } else if (chunkType === RES_XML_RESOURCE_MAP_TYPE) {
      const count = Math.floor((chunkSize - headerSize) / 4);
      resourceIds = new Array<number>(count);
      for (let i = 0; i < count; i++) {
        resourceIds[i] = buf.readUInt32LE(cursor + headerSize + i * 4);
      }
    } else if (chunkType === RES_XML_START_ELEMENT_TYPE) {
      const extOff = cursor + headerSize;
      if (extOff + 20 <= cursor + chunkSize) {
        const nameIdx = buf.readInt32LE(extOff + 4);
        const attrStart = buf.readUInt16LE(extOff + 8);
        const attrSize = buf.readUInt16LE(extOff + 10);
        const attrCount = buf.readUInt16LE(extOff + 12);
        const elemName = nameIdx >= 0 && nameIdx < stringPool.length ? stringPool[nameIdx]! : '';
        elementStack.push(elemName);
        if (elemName === 'manifest') {
          sawManifestElement = true;
        }

        const attrsBase = extOff + attrStart;
        if (attrSize >= 20) {
          for (let i = 0; i < attrCount; i++) {
            const aOff = attrsBase + i * attrSize;
            if (aOff + 20 > cursor + chunkSize) break;

            const attrNameIdx = buf.readInt32LE(aOff + 4);
            const rawValIdx = buf.readInt32LE(aOff + 8);
            const dataType = buf.readUInt8(aOff + 15);
            const data = buf.readUInt32LE(aOff + 16);

            const attrName =
              attrNameIdx >= 0 && attrNameIdx < stringPool.length ? stringPool[attrNameIdx]! : '';
            const resId =
              attrNameIdx >= 0 && attrNameIdx < resourceIds.length ? resourceIds[attrNameIdx]! : 0;

            let strVal: string | undefined;
            let intVal: number | undefined;
            let boolVal: boolean | undefined;

            if (rawValIdx >= 0 && rawValIdx < stringPool.length) {
              strVal = stringPool[rawValIdx];
            }

            if (dataType === TYPE_STRING) {
              if (data < stringPool.length) {
                strVal = stringPool[data];
              }
            } else if (dataType === TYPE_INT_DEC) {
              intVal = data >= 0x80000000 ? data - 0x100000000 : data;
            } else if (dataType === TYPE_INT_HEX) {
              intVal = data;
            } else if (dataType === TYPE_INT_BOOLEAN) {
              boolVal = data !== 0;
            }

            if (intVal === undefined && strVal !== undefined) {
              const parsed = Number.parseInt(strVal, 10);
              if (Number.isFinite(parsed) && String(parsed) === strVal.trim()) {
                intVal = parsed;
              }
            }
            if (boolVal === undefined && strVal !== undefined) {
              const lower = strVal.trim().toLowerCase();
              if (lower === 'true') boolVal = true;
              else if (lower === 'false') boolVal = false;
            }

            if (elemName === 'manifest') {
              if (attrName === 'package' && strVal) {
                manifest.packageName = strVal;
              } else if (attrName === 'split' && strVal) {
                manifest.split = strVal;
              } else if (
                (attrName === 'versionName' || resId === ATTR_ID_VERSION_NAME) &&
                strVal !== undefined
              ) {
                manifest.versionName = strVal;
              } else if (
                (attrName === 'versionCode' || resId === ATTR_ID_VERSION_CODE) &&
                intVal !== undefined
              ) {
                manifest.versionCode = intVal;
              } else if (
                (attrName === 'compileSdkVersion' || resId === ATTR_ID_COMPILE_SDK) &&
                intVal !== undefined
              ) {
                manifest.compileSdkVersion = intVal;
              }
            } else if (elemName === 'uses-sdk') {
              if (
                (attrName === 'minSdkVersion' || resId === ATTR_ID_MIN_SDK) &&
                intVal !== undefined
              ) {
                manifest.minSdkVersion = intVal;
              } else if (
                (attrName === 'targetSdkVersion' || resId === ATTR_ID_TARGET_SDK) &&
                intVal !== undefined
              ) {
                manifest.targetSdkVersion = intVal;
              }
            } else if (elemName === 'application') {
              if (
                (attrName === 'extractNativeLibs' || resId === ATTR_ID_EXTRACT_NATIVE_LIBS) &&
                boolVal !== undefined
              ) {
                manifest.extractNativeLibs = boolVal;
              } else if (
                (attrName === 'debuggable' || resId === ATTR_ID_DEBUGGABLE) &&
                boolVal !== undefined
              ) {
                manifest.debuggable = boolVal;
              } else if (
                (attrName === 'allowBackup' || resId === ATTR_ID_ALLOW_BACKUP) &&
                boolVal !== undefined
              ) {
                manifest.allowBackup = boolVal;
              }
            }
          }
        }
      }
    } else if (chunkType === RES_XML_END_ELEMENT_TYPE) {
      elementStack.pop();
    }

    cursor += chunkSize;
  }

  return sawManifestElement ? manifest : null;
}
