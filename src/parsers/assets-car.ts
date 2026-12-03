import type { AssetsCarInfo, AssetsCarRendition } from '../types.js';

const BOM_MAGIC = 'BOMStore';
const TREE_MAGIC = 'tree';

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
    if (visited.has(nodeIdx)) continue;
    visited.add(nodeIdx);

    const node = readBlock(buf, blocks, nodeIdx);
    if (!node || node.length < 12) continue;

    const isLeaf = node.readUInt16BE(0);
    const count = node.readUInt16BE(2);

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
  }

  return pathCount;
}

function sanitizeAssetName(raw: Buffer): string | null {
  const nul = raw.indexOf(0);
  const slice = nul >= 0 ? raw.subarray(0, nul) : raw;
  const text = slice.toString('utf8').trim();
  if (!text || text.length > 256) return null;
  // Filter out binary non-printable strings
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }
  return text;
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

  const assetMap = new Map<string, AssetsCarRendition>();
  let renditionCount = 0;

  const facetKeysIdx = variables.get('FACETKEYS');
  if (facetKeysIdx !== undefined) {
    walkBomTree(buf, blocks, facetKeysIdx, (keyBuf) => {
      const name = sanitizeAssetName(keyBuf);
      if (name && !assetMap.has(name)) {
        assetMap.set(name, { name });
      }
    });
  }

  const renditionsIdx = variables.get('RENDITIONS');
  if (renditionsIdx !== undefined) {
    renditionCount = walkBomTree(buf, blocks, renditionsIdx, (_keyBuf, valBuf) => {
      // CoreUI CSI rendition header starts with 'CTSI' (or LE 'ISTC'); name sits at offset 36 (128 bytes)
      if (valBuf.length >= 164) {
        const tag = valBuf.subarray(0, 4).toString('ascii');
        if (tag === 'CTSI' || tag === 'ISTC') {
          const name = sanitizeAssetName(valBuf.subarray(36, 164));
          if (name) {
            const existing = assetMap.get(name);
            assetMap.set(name, {
              name,
              size: (existing?.size ?? 0) + valBuf.length,
            });
          }
        }
      }
    });
  }

  const namedAssets = Array.from(assetMap.values()).sort(
    (a, b) => (b.size ?? 0) - (a.size ?? 0) || a.name.localeCompare(b.name)
  );

  if (renditionCount === 0 && namedAssets.length > 0) {
    renditionCount = namedAssets.length;
  }

  return {
    path: filePath,
    compressedSize,
    uncompressedSize,
    bomValid: true,
    blockCount: numberOfBlocks || blocks.length,
    renditionCount,
    namedAssets: namedAssets.slice(0, 200),
    parseNote:
      namedAssets.length === 0
        ? 'Valid BOMStore container; CoreUI rendition table not expanded for this variant'
        : undefined,
  };
}
