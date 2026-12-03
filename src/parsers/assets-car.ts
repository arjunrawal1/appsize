import type {
  AssetsCarBreakdownEntry,
  AssetsCarHeaderInfo,
  AssetsCarIdiom,
  AssetsCarInfo,
  AssetsCarRendition,
  AssetsCarThinningBucket,
} from '../types.js';

const BOM_MAGIC = 'BOMStore';
const TREE_MAGIC = 'tree';

// CoreUI KEYFORMAT attribute IDs
const ATTR_APPEARANCE = 8;
const ATTR_SCALE = 13;
const ATTR_IDIOM = 15;
const ATTR_IDENTIFIER = 17;
const ATTR_GAMUT = 24;

// CoreUI TLV types
const TLV_UTI = 1005;

const KNOWN_FOURCC = new Set([
  'ARGB',
  'GA8 ',
  'RGB5',
  'RGBW',
  'GA16',
  'R16F',
  'PDF ',
  'SVG ',
  'JPEG',
  'HEIF',
  'HEVC',
  'ASTC',
  'DATA',
  'RAW ',
  'PNG ',
]);

interface BomBlock {
  address: number;
  length: number;
}

function readBlock(buf: Buffer, blocks: BomBlock[], index: number): Buffer | null {
  if (index <= 0 || index >= blocks.length) return null;
  const block = blocks[index]!;
  if (block.length === 0 || block.address + block.length > buf.length) return null;
  return buf.subarray(block.address, block.address + block.length);
}

function walkBomTree(
  buf: Buffer,
  blocks: BomBlock[],
  treeBlockIndex: number,
  onLeaf: (keyBuf: Buffer, valBuf: Buffer) => void
): number {
  const treeHeader = readBlock(buf, blocks, treeBlockIndex);
  if (!treeHeader || treeHeader.length < 20) return 0;
  if (treeHeader.subarray(0, 4).toString('ascii') !== TREE_MAGIC) return 0;

  const rootBlockIndex = treeHeader.readUInt32BE(8);
  const pathCount = treeHeader.readUInt32BE(16);

  const visited = new Set<number>();
  const stack: number[] = [rootBlockIndex];

  while (stack.length > 0) {
    const nodeIdx = stack.pop()!;
    if (nodeIdx <= 0 || visited.has(nodeIdx)) continue;
    visited.add(nodeIdx);

    const node = readBlock(buf, blocks, nodeIdx);
    if (!node || node.length < 12) continue;

    const isLeaf = node.readUInt16BE(0);
    const count = node.readUInt16BE(2);
    const forward = node.readUInt32BE(4);

    if (isLeaf === 1 && forward > 0 && !visited.has(forward)) {
      stack.push(forward);
    }

    let cursor = 12;
    for (let i = 0; i < count && cursor + 8 <= node.length; i++) {
      const valueIndex = node.readUInt32BE(cursor);
      const keyIndex = node.readUInt32BE(cursor + 4);
      cursor += 8;

      if (isLeaf === 1) {
        const keyBuf = readBlock(buf, blocks, keyIndex);
        const valBuf = readBlock(buf, blocks, valueIndex);
        if (keyBuf && valBuf) {
          onLeaf(keyBuf, valBuf);
        }
      } else {
        stack.push(valueIndex);
      }
    }

    // Apple BOM B-tree internal nodes can carry a trailing child block pointer after `count` pairs
    if (isLeaf === 0 && cursor + 4 <= node.length) {
      const trailingChild = node.readUInt32BE(cursor);
      if (trailingChild > 0 && trailingChild < blocks.length && !visited.has(trailingChild)) {
        const candidate = readBlock(buf, blocks, trailingChild);
        if (candidate && candidate.length >= 12) {
          const childIsLeaf = candidate.readUInt16BE(0);
          if (childIsLeaf === 0 || childIsLeaf === 1) {
            stack.push(trailingChild);
          }
        }
      }
    }
  }

  return pathCount;
}

function readNullTerminatedAscii(buf: Buffer, offset: number, maxLen: number): string | undefined {
  if (offset >= buf.length) return undefined;
  const slice = buf.subarray(offset, Math.min(buf.length, offset + maxLen));
  const nul = slice.indexOf(0);
  const raw = nul >= 0 ? slice.subarray(0, nul) : slice;
  const text = raw.toString('utf8').trim();
  if (!text) return undefined;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return undefined;
  }
  return text;
}

function sanitizeAssetName(raw: Buffer): string | null {
  const nul = raw.indexOf(0);
  const slice = nul >= 0 ? raw.subarray(0, nul) : raw;
  const text = slice.toString('utf8').trim();
  if (!text || text.length > 256) return null;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }
  return text;
}

function decodeIdiom(id: number | undefined): AssetsCarIdiom {
  switch (id) {
    case undefined:
    case 0:
      return 'universal';
    case 1:
      return 'phone';
    case 2:
      return 'pad';
    case 3:
      return 'tv';
    case 4:
      return 'car';
    case 5:
      return 'watch';
    case 6:
      return 'marketing';
    case 7:
      return 'mac';
    default:
      return 'unknown';
  }
}

function decodeGamut(id: number | undefined): string | undefined {
  if (id === undefined) return undefined;
  if (id === 0) return 'sRGB';
  if (id === 1) return 'displayP3';
  return undefined;
}

function decodePixelFormat(raw: Buffer, isLittleEndianTag: boolean): string {
  if (raw.length < 4) return 'UNKNOWN';
  const b0 = raw[0]!;
  const b1 = raw[1]!;
  const b2 = raw[2]!;
  const b3 = raw[3]!;
  if (b0 === 0 && b1 === 0 && b2 === 0 && b3 === 0) return 'UNKNOWN';

  const forward = Buffer.from([b0, b1, b2, b3]).toString('ascii');
  const reversed = Buffer.from([b3, b2, b1, b0]).toString('ascii');

  const preferred = isLittleEndianTag ? reversed : forward;
  const alternate = isLittleEndianTag ? forward : reversed;

  if (KNOWN_FOURCC.has(preferred)) return preferred.trim();
  if (KNOWN_FOURCC.has(alternate)) return alternate.trim();

  const isPrintable = (s: string): boolean => {
    for (let i = 0; i < s.length; i++) {
      const code = s.charCodeAt(i);
      if (code < 0x20 || code > 0x7e) return false;
    }
    return s.trim().length > 0;
  };

  if (isPrintable(preferred)) return preferred.trim();
  if (isPrintable(alternate)) return alternate.trim();
  return 'UNKNOWN';
}

function decodeCelmEncoding(code: number): string {
  switch (code) {
    case 0:
      return 'RAW';
    case 1:
      return 'RLE';
    case 2:
      return 'ZIP';
    case 3:
      return 'LZVN';
    case 4:
      return 'LZFSE';
    case 5:
      return 'JPEG_LZFSE';
    case 6:
      return 'BLURRED';
    case 7:
      return 'ASTC';
    case 8:
      return 'PALETTE_IMG';
    case 9:
      return 'HEVC';
    case 10:
      return 'DEEPMAP';
    case 11:
      return 'DEEPMAP2';
    case 12:
      return 'DXTC';
    default:
      return `ENC_${code}`;
  }
}

function bytesPerPixelForFormat(pixelFormat: string): number {
  switch (pixelFormat) {
    case 'GA8':
    case 'RGB5':
    case 'R16F':
      return 2;
    case 'GA16':
    case 'ARGB':
    case 'JPEG':
    case 'HEIF':
    case 'HEVC':
    case 'ASTC':
    case 'RAW':
    case 'PNG':
      return 4;
    case 'RGBW':
      return 8;
    default:
      return 0;
  }
}

function detectRawPayloadEncoding(payload: Buffer, pixelFormat: string, uti?: string): string {
  if (payload.length >= 4) {
    if (payload.subarray(0, 4).toString('ascii') === '%PDF') return 'PDF';
    if (payload[0] === 0xff && payload[1] === 0xd8) return 'JPEG';
    if (payload[0] === 0x89 && payload[1] === 0x50 && payload[2] === 0x4e && payload[3] === 0x47) {
      return 'PNG';
    }
  }
  if (payload.length >= 12 && payload.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = payload.subarray(8, 12).toString('ascii').toLowerCase();
    if (brand.startsWith('hei') || brand.startsWith('mif') || brand.startsWith('hev')) {
      return 'HEVC';
    }
  }
  if (payload.length >= 4) {
    const prefix = payload.subarray(0, Math.min(payload.length, 64)).toString('utf8').trimStart();
    if (prefix.startsWith('<svg') || prefix.startsWith('<?xml')) {
      if (prefix.includes('<svg') || uti?.includes('svg') || pixelFormat === 'SVG') {
        return 'SVG';
      }
    }
  }
  if (uti) {
    const lowerUti = uti.toLowerCase();
    if (lowerUti.includes('pdf')) return 'PDF';
    if (lowerUti.includes('svg')) return 'SVG';
    if (lowerUti.includes('heic') || lowerUti.includes('heif')) return 'HEVC';
    if (lowerUti.includes('jpeg') || lowerUti.includes('jpg')) return 'JPEG';
  }
  if (pixelFormat !== 'UNKNOWN') return pixelFormat;
  return 'RAW';
}

function computeThinningBucket(
  scale: number,
  idiom: AssetsCarIdiom,
  width: number,
  height: number,
  pixelFormat: string,
  encoding: string,
  name?: string
): AssetsCarThinningBucket {
  if (idiom === 'pad') return 'ipad';
  if (idiom === 'watch') return 'watch';
  if (idiom === 'tv') return 'tv';
  if (idiom === 'mac') return 'mac';

  const isVectorOrData =
    pixelFormat === 'PDF' ||
    pixelFormat === 'SVG' ||
    pixelFormat === 'DATA' ||
    encoding === 'PDF' ||
    encoding === 'SVG' ||
    encoding === 'COLOR' ||
    encoding === 'MULTISIZED';

  if (isVectorOrData) {
    return 'universal';
  }

  // Scale-specific bitmaps/JPEGs/HEIFs thin by scale even when JPEG/HEIF headers report 0x0 dimensions
  if (scale === 2) return 'iphone-2x';
  if (scale >= 3) return 'iphone-3x';

  if (width === 0 && height === 0) {
    return 'universal';
  }

  // Single-scale 1024x1024 AppIcon / marketing icons are not legacy @1x bitmap slots
  if (scale === 1 && name && /^appicon/i.test(name) && width >= 1024 && height >= 1024) {
    return 'universal';
  }

  if (scale === 1) return '1x-legacy';
  return 'universal';
}

function parseCarHeader(
  carHeaderBuf: Buffer | null,
  extMetaBuf: Buffer | null
): AssetsCarHeaderInfo | undefined {
  let header: AssetsCarHeaderInfo | undefined;

  if (carHeaderBuf && carHeaderBuf.length >= 20) {
    const tag = carHeaderBuf.subarray(0, 4).toString('ascii');
    if (tag === 'RATC' || tag === 'CTAR') {
      const coreUiVersion = carHeaderBuf.readUInt32LE(4);
      const storageVersion = carHeaderBuf.readUInt32LE(8);
      const renditionCount = carHeaderBuf.readUInt32LE(16);
      const mainVersionString =
        carHeaderBuf.length >= 148 ? readNullTerminatedAscii(carHeaderBuf, 20, 128) : undefined;
      const versionString =
        carHeaderBuf.length >= 404 ? readNullTerminatedAscii(carHeaderBuf, 148, 256) : undefined;
      const schemaVersion = carHeaderBuf.length >= 428 ? carHeaderBuf.readUInt32LE(424) : 0;

      header = {
        coreUiVersion,
        storageVersion,
        schemaVersion,
        renditionCount,
        ...(mainVersionString ? { mainVersionString } : {}),
        ...(versionString ? { versionString } : {}),
      };
    }
  }

  if (extMetaBuf && extMetaBuf.length >= 260) {
    const tag = extMetaBuf.subarray(0, 4).toString('ascii');
    if (tag === 'META' || tag === 'ATEM') {
      const thinningArguments = readNullTerminatedAscii(extMetaBuf, 4, 256);
      const deploymentPlatformVersion =
        extMetaBuf.length >= 516 ? readNullTerminatedAscii(extMetaBuf, 260, 256) : undefined;
      const deploymentPlatform =
        extMetaBuf.length >= 772 ? readNullTerminatedAscii(extMetaBuf, 516, 256) : undefined;
      const authoringTool =
        extMetaBuf.length >= 1028 ? readNullTerminatedAscii(extMetaBuf, 772, 256) : undefined;

      header = header ?? {
        coreUiVersion: 0,
        storageVersion: 0,
        schemaVersion: 0,
        renditionCount: 0,
      };
      if (thinningArguments) header.thinningArguments = thinningArguments;
      if (deploymentPlatformVersion) header.deploymentPlatformVersion = deploymentPlatformVersion;
      if (deploymentPlatform) header.deploymentPlatform = deploymentPlatform;
      if (authoringTool) header.authoringTool = authoringTool;
    }
  }

  return header;
}

function parseKeyFormat(buf: Buffer | null): number[] {
  if (!buf || buf.length < 12) return [];
  const tag = buf.subarray(0, 4).toString('ascii');
  if (tag !== 'kfmt' && tag !== 'tmfk') return [];
  const tokenCount = buf.readUInt32LE(8);
  const tokens: number[] = [];
  for (let i = 0; i < tokenCount && 12 + (i + 1) * 4 <= buf.length; i++) {
    tokens.push(buf.readUInt32LE(12 + i * 4));
  }
  return tokens;
}

function decodeRenditionKey(keyBuf: Buffer, keyFormat: number[]): Map<number, number> {
  const attrs = new Map<number, number>();
  if (keyFormat.length === 0) return attrs;
  const maxPairs = Math.min(keyFormat.length, Math.floor(keyBuf.length / 2));
  for (let i = 0; i < maxPairs; i++) {
    const token = keyFormat[i]!;
    const value = keyBuf.readUInt16LE(i * 2);
    attrs.set(token, value);
  }
  return attrs;
}

function addBreakdown(
  map: Map<string, { count: number; bytes: number }>,
  key: string,
  bytes: number
): void {
  const existing = map.get(key) ?? { count: 0, bytes: 0 };
  existing.count += 1;
  existing.bytes += bytes;
  map.set(key, existing);
}

function sortBreakdown(
  map: Map<string, { count: number; bytes: number }>
): AssetsCarBreakdownEntry[] {
  return Array.from(map.entries())
    .map(([key, v]) => ({ key, count: v.count, bytes: v.bytes }))
    .sort((a, b) => b.bytes - a.bytes || b.count - a.count || a.key.localeCompare(b.key));
}

export function parseAssetsCar(
  buf: Buffer,
  filePath: string,
  compressedSize: number,
  uncompressedSize: number
): AssetsCarInfo {
  const fallback = (note: string): AssetsCarInfo => ({
    path: filePath,
    compressedSize,
    uncompressedSize,
    bomValid: false,
    blockCount: 0,
    renditionCount: 0,
    namedAssets: [],
    parseNote: note,
  });

  if (buf.length < 512) {
    return fallback('Assets.car smaller than 512-byte BOM header');
  }
  if (buf.subarray(0, 8).toString('ascii') !== BOM_MAGIC) {
    return fallback('Unrecognized Assets.car header (missing BOMStore magic)');
  }

  const numberOfBlocks = buf.readUInt32BE(12);
  const indexOffset = buf.readUInt32BE(16);
  const varsOffset = buf.readUInt32BE(24);

  if (indexOffset + 4 > buf.length) {
    return fallback('BOM block index offset out of bounds');
  }

  const tableCount = buf.readUInt32BE(indexOffset);
  const blocks: BomBlock[] = [];
  let blockCursor = indexOffset + 4;
  for (let i = 0; i < tableCount && blockCursor + 8 <= buf.length; i++) {
    const address = buf.readUInt32BE(blockCursor);
    const length = buf.readUInt32BE(blockCursor + 4);
    blocks.push({ address, length });
    blockCursor += 8;
  }

  const variables = new Map<string, number>();
  if (varsOffset > 0 && varsOffset + 4 <= buf.length) {
    const varCount = buf.readUInt32BE(varsOffset);
    let vCursor = varsOffset + 4;
    for (let i = 0; i < varCount && vCursor + 5 <= buf.length; i++) {
      const blockIndex = buf.readUInt32BE(vCursor);
      const nameLen = buf.readUInt8(vCursor + 4);
      vCursor += 5;
      if (vCursor + nameLen > buf.length) break;
      const name = buf.subarray(vCursor, vCursor + nameLen).toString('ascii');
      variables.set(name, blockIndex);
      vCursor += nameLen;
    }
  }

  const carHeaderIdx = variables.get('CARHEADER');
  const extMetaIdx = variables.get('EXTENDED_METADATA');
  const header = parseCarHeader(
    carHeaderIdx !== undefined ? readBlock(buf, blocks, carHeaderIdx) : null,
    extMetaIdx !== undefined ? readBlock(buf, blocks, extMetaIdx) : null
  );

  const keyFormatIdx = variables.get('KEYFORMAT');
  const keyFormat = parseKeyFormat(
    keyFormatIdx !== undefined ? readBlock(buf, blocks, keyFormatIdx) : null
  );

  // Parse APPEARANCEKEYS (name -> uint16 ID)
  const appearanceIdToName = new Map<number, string>();
  const appearanceIdx = variables.get('APPEARANCEKEYS');
  if (appearanceIdx !== undefined) {
    walkBomTree(buf, blocks, appearanceIdx, (keyBuf, valBuf) => {
      const appName = sanitizeAssetName(keyBuf);
      if (appName && valBuf.length >= 2) {
        const appId = valBuf.readUInt16LE(0);
        appearanceIdToName.set(appId, appName);
      }
    });
  }

  // Parse FACETKEYS (name -> attribute list containing Identifier)
  const facetNames = new Set<string>();
  const identifierToFacetName = new Map<number, string>();
  const facetKeysIdx = variables.get('FACETKEYS');
  if (facetKeysIdx !== undefined) {
    walkBomTree(buf, blocks, facetKeysIdx, (keyBuf, valBuf) => {
      const name = sanitizeAssetName(keyBuf);
      if (!name) return;
      facetNames.add(name);

      // renditionkeyvalue: hotspotX (u16), hotspotY (u16), attrCount (u16), then (attrId: u16, attrVal: u16)[]
      if (valBuf.length >= 6) {
        const attrCount = valBuf.readUInt16LE(4);
        let pos = 6;
        for (let i = 0; i < attrCount && pos + 4 <= valBuf.length; i++) {
          const attrId = valBuf.readUInt16LE(pos);
          const attrVal = valBuf.readUInt16LE(pos + 2);
          pos += 4;
          if (attrId === ATTR_IDENTIFIER) {
            identifierToFacetName.set(attrVal, name);
          }
        }
      }
    });
  }

  const renditions: AssetsCarRendition[] = [];
  const seenFacetNames = new Set<string>();
  const byPixelFormat = new Map<string, { count: number; bytes: number }>();
  const byEncoding = new Map<string, { count: number; bytes: number }>();
  const byScale = new Map<string, { count: number; bytes: number }>();
  const byIdiom = new Map<string, { count: number; bytes: number }>();

  let treeRenditionCount = 0;
  let parsedRenditionCount = 0;
  let unparsedRenditionCount = 0;
  let totalRenditionBytes = 0;
  let totalRenditionPayloadBytes = 0;

  const renditionsIdx = variables.get('RENDITIONS');
  if (renditionsIdx !== undefined) {
    let fallbackIndex = 0;
    treeRenditionCount = walkBomTree(buf, blocks, renditionsIdx, (keyBuf, valBuf) => {
      fallbackIndex += 1;
      totalRenditionBytes += valBuf.length;

      if (valBuf.length < 164) {
        unparsedRenditionCount += 1;
        return;
      }

      const tag = valBuf.subarray(0, 4).toString('ascii');
      if (tag !== 'CTSI' && tag !== 'ISTC') {
        unparsedRenditionCount += 1;
        return;
      }

      parsedRenditionCount += 1;
      const isLittleEndianTag = tag === 'ISTC';
      const keyAttrs = decodeRenditionKey(keyBuf, keyFormat);

      const width = valBuf.readUInt32LE(12);
      const height = valBuf.readUInt32LE(16);
      const rawScaleFactor = valBuf.readUInt32LE(20);
      const pixelFormat = decodePixelFormat(valBuf.subarray(24, 28), isLittleEndianTag);

      // Detect real Apple CoreUI csiheader (184+ bytes: modtime@32, layout@36, name@40..168,
      // infolistLength@168, bitmapCount@172, bitmapList@176) vs compact 180-byte synthetic layout
      const CHUNK_TAGS = new Set([
        'MLEC',
        'CELM',
        'DWAR',
        'RAWD',
        'KCLC',
        'CLCK',
        'RLOC',
        'COLR',
        'SISM',
        'MSIS',
      ]);
      const isStandardAppleCsi = (() => {
        if (valBuf.length < 184) return false;
        const stdInfoLen = valBuf.readUInt32LE(168);
        const stdBmpCnt = valBuf.readUInt32LE(172);
        if (stdBmpCnt < 1 || stdBmpCnt > 1024) return false;
        const stdDataOff = 176 + (stdBmpCnt + 1) * 4 + stdInfoLen;
        if (stdDataOff + 4 > valBuf.length) return false;
        const stdTag = valBuf.subarray(stdDataOff, stdDataOff + 4).toString('ascii');
        return CHUNK_TAGS.has(stdTag);
      })();

      const layout = isStandardAppleCsi ? valBuf.readUInt16LE(36) : valBuf.readUInt16LE(32);
      const csiName = isStandardAppleCsi
        ? sanitizeAssetName(valBuf.subarray(40, 168))
        : sanitizeAssetName(valBuf.subarray(36, 164));
      const keyIdentifier = keyAttrs.get(ATTR_IDENTIFIER);
      const facetName =
        keyIdentifier !== undefined ? identifierToFacetName.get(keyIdentifier) : undefined;
      // Prefer FACETKEYS asset name (matching assetutil `Name`) when both exist so sibling
      // renditions (e.g., HeroBanner@1x/@2x/@3x or VectorLogo) group under the same asset name
      const name = facetName ?? csiName ?? `rendition-${fallbackIndex}`;
      seenFacetNames.add(name);
      if (facetName) seenFacetNames.add(facetName);
      if (csiName) seenFacetNames.add(csiName);

      // Scale resolution: CSI scaleFactor (usually 100/200/300) > KEYFORMAT Scale > default 1
      let scale = 1;
      if (rawScaleFactor >= 100) {
        scale = Math.max(1, Math.round(rawScaleFactor / 100));
      } else if (rawScaleFactor >= 1 && rawScaleFactor <= 10) {
        scale = rawScaleFactor;
      } else {
        const keyScale = keyAttrs.get(ATTR_SCALE);
        if (keyScale !== undefined && keyScale >= 1 && keyScale <= 10) {
          scale = keyScale;
        }
      }

      const idiom = decodeIdiom(keyAttrs.get(ATTR_IDIOM));
      const appearanceId = keyAttrs.get(ATTR_APPEARANCE);
      const appearance =
        appearanceId !== undefined ? appearanceIdToName.get(appearanceId) : undefined;
      const gamut = decodeGamut(keyAttrs.get(ATTR_GAMUT));

      // Parse TLV list and payload chunk (MLEC/CELM, DWAR/RAWD, RLOC/COLR, SISM/MSIS, KCLC/CLCK)
      let uti: string | undefined;
      let encoding = 'UNKNOWN';
      let compressedPayloadSize = Math.max(0, valBuf.length - (isStandardAppleCsi ? 176 : 164));

      if (valBuf.length >= 172) {
        const infolistLength = isStandardAppleCsi
          ? valBuf.readUInt32LE(168)
          : valBuf.readUInt32LE(164);
        const bitmapCount = isStandardAppleCsi
          ? valBuf.readUInt32LE(172)
          : valBuf.readUInt32LE(168);

        let tlvStart = isStandardAppleCsi ? 176 : 172;
        if (
          bitmapCount > 0 &&
          bitmapCount <= 1024 &&
          tlvStart + (bitmapCount + 1) * 4 <= valBuf.length
        ) {
          tlvStart = tlvStart + (bitmapCount + 1) * 4;
        }

        const tlvEnd = Math.min(valBuf.length, tlvStart + infolistLength);
        let tlvCursor = tlvStart;
        while (tlvCursor + 8 <= tlvEnd) {
          const tlvType = valBuf.readUInt32LE(tlvCursor);
          const tlvLen = valBuf.readUInt32LE(tlvCursor + 4);
          if (tlvCursor + 8 + tlvLen > tlvEnd) break;
          if (tlvType === TLV_UTI && tlvLen > 0) {
            uti = readNullTerminatedAscii(valBuf, tlvCursor + 8, tlvLen);
          }
          tlvCursor += 8 + tlvLen;
        }

        const dataStart = tlvEnd;
        const remaining = Math.max(0, valBuf.length - dataStart);
        const locateChunk = (start: number): { offset: number; tag: string } | null => {
          const candidates = [start, start - 4, start + 4];
          for (const off of candidates) {
            if (off < 164 || off + 4 > valBuf.length) continue;
            const t = valBuf.subarray(off, off + 4).toString('ascii');
            if (CHUNK_TAGS.has(t)) {
              return { offset: off, tag: t };
            }
          }
          return null;
        };

        const foundChunk = locateChunk(dataStart);
        if (foundChunk) {
          const chunkOff = foundChunk.offset;
          const chunkTag = foundChunk.tag;
          const chunkRemaining = Math.max(0, valBuf.length - chunkOff);
          if (chunkTag === 'MLEC' || chunkTag === 'CELM') {
            if (isStandardAppleCsi && chunkRemaining >= 16) {
              // Apple CoreUI csibitmap: tag(4), flags(u32), compressionType(u32), lengthOrChunkCount(u32)
              const encCode = valBuf.readUInt32LE(chunkOff + 8);
              const declaredLen = valBuf.readUInt32LE(chunkOff + 12);
              encoding = decodeCelmEncoding(encCode);
              compressedPayloadSize =
                declaredLen > 0 && chunkOff + 16 + declaredLen === valBuf.length
                  ? declaredLen
                  : Math.max(0, chunkRemaining - 16);
            } else if (chunkRemaining >= 12) {
              const encCode = valBuf.readUInt16LE(chunkOff + 6);
              const declaredLen = valBuf.readUInt32LE(chunkOff + 8);
              encoding = decodeCelmEncoding(encCode);
              compressedPayloadSize =
                declaredLen > 0 && chunkOff + 12 + declaredLen <= valBuf.length
                  ? declaredLen
                  : Math.max(0, chunkRemaining - 12);
            }
          } else if (chunkTag === 'DWAR' || chunkTag === 'RAWD') {
            const declaredLen = chunkRemaining >= 12 ? valBuf.readUInt32LE(chunkOff + 8) : 0;
            const payloadLen =
              declaredLen > 0 && chunkOff + 12 + declaredLen <= valBuf.length
                ? declaredLen
                : Math.max(0, chunkRemaining - 12);
            compressedPayloadSize = payloadLen;
            encoding = detectRawPayloadEncoding(
              valBuf.subarray(chunkOff + 12, chunkOff + 12 + payloadLen),
              pixelFormat,
              uti
            );
          } else if (chunkTag === 'SISM' || chunkTag === 'MSIS') {
            encoding = 'MULTISIZED';
            compressedPayloadSize = Math.max(0, chunkRemaining - 4);
          } else {
            encoding = 'COLOR';
            compressedPayloadSize = Math.max(0, chunkRemaining - 4);
          }
        } else if (remaining > 0) {
          compressedPayloadSize = remaining;
          encoding = detectRawPayloadEncoding(
            valBuf.subarray(dataStart, Math.min(valBuf.length, dataStart + 64)),
            pixelFormat,
            uti
          );
        } else {
          compressedPayloadSize = 0;
          encoding = pixelFormat !== 'UNKNOWN' ? pixelFormat : 'UNKNOWN';
        }
      } else if (pixelFormat !== 'UNKNOWN') {
        encoding = pixelFormat;
      }

      const bpp = bytesPerPixelForFormat(pixelFormat);
      const uncompressedPayloadSize =
        width > 0 && height > 0 && bpp > 0 ? width * height * bpp : compressedPayloadSize;

      const thinningBucket = computeThinningBucket(
        scale,
        idiom,
        width,
        height,
        pixelFormat,
        encoding,
        name
      );

      totalRenditionPayloadBytes += compressedPayloadSize;

      const rendition: AssetsCarRendition = {
        name,
        size: valBuf.length,
        compressedPayloadSize,
        uncompressedPayloadSize,
        scale,
        idiom,
        ...(appearance ? { appearance } : {}),
        ...(gamut ? { gamut } : {}),
        width,
        height,
        pixelFormat,
        encoding,
        layout,
        thinningBucket,
      };

      renditions.push(rendition);
      addBreakdown(byPixelFormat, pixelFormat, valBuf.length);
      addBreakdown(byEncoding, encoding, valBuf.length);
      addBreakdown(byScale, `${scale}x`, valBuf.length);
      addBreakdown(byIdiom, idiom, valBuf.length);
    });
  }

  // Apple App Thinning retains single-scale 1x bitmaps when no @2x/@3x iPhone/universal
  // sibling exists in the same Assets.car; only classify 1x as 1x-legacy when a Retina sibling exists.
  const retinaPhoneOrUniversalNames = new Set<string>();
  for (const r of renditions) {
    if ((r.scale ?? 0) >= 2 && (r.idiom === 'universal' || r.idiom === 'phone')) {
      retinaPhoneOrUniversalNames.add(r.name);
    }
  }
  for (const r of renditions) {
    if (r.thinningBucket === '1x-legacy' && !retinaPhoneOrUniversalNames.has(r.name)) {
      r.thinningBucket = 'universal';
    }
  }

  // Include facet names that were not represented in RENDITIONS (e.g. minimal/fallback catalogs)
  for (const name of facetNames) {
    if (!seenFacetNames.has(name)) {
      renditions.push({ name });
    }
  }

  renditions.sort(
    (a, b) =>
      (b.size ?? 0) - (a.size ?? 0) ||
      a.name.localeCompare(b.name) ||
      (a.scale ?? 0) - (b.scale ?? 0) ||
      (a.idiom ?? '').localeCompare(b.idiom ?? '') ||
      (a.appearance ?? '').localeCompare(b.appearance ?? '')
  );

  let renditionCount = treeRenditionCount;
  if (renditionCount === 0 && parsedRenditionCount + unparsedRenditionCount > 0) {
    renditionCount = parsedRenditionCount + unparsedRenditionCount;
  }
  if (renditionCount === 0 && header && header.renditionCount > 0) {
    renditionCount = header.renditionCount;
  }
  if (renditionCount === 0 && renditions.length > 0) {
    renditionCount = renditions.length;
  }

  const catalogOverheadBytes = Math.max(0, uncompressedSize - totalRenditionBytes);

  let parseNote: string | undefined;
  if (renditions.length === 0 && unparsedRenditionCount === 0) {
    parseNote = 'Valid BOMStore container; CoreUI rendition table not expanded for this variant';
  } else if (unparsedRenditionCount > 0) {
    parseNote = `Skipped ${unparsedRenditionCount} unrecognized rendition record${unparsedRenditionCount === 1 ? '' : 's'}`;
  }

  return {
    path: filePath,
    compressedSize,
    uncompressedSize,
    bomValid: true,
    blockCount: numberOfBlocks || blocks.length,
    renditionCount,
    parsedRenditionCount,
    unparsedRenditionCount,
    totalRenditionPayloadBytes,
    catalogOverheadBytes,
    ...(header ? { header } : {}),
    namedAssets: renditions.slice(0, 200),
    byPixelFormat: sortBreakdown(byPixelFormat),
    byEncoding: sortBreakdown(byEncoding),
    byScale: sortBreakdown(byScale),
    byIdiom: sortBreakdown(byIdiom),
    ...(parseNote ? { parseNote } : {}),
  };
}
