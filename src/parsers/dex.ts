import type { DexFileInfo } from '../types.js';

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

  const version = buf.subarray(4, 7).toString('ascii');
  const fileSize = buf.readUInt32LE(32);
  const stringIdsSize = buf.readUInt32LE(56);
  const typeIdsSize = buf.readUInt32LE(64);
  const protoIdsSize = buf.readUInt32LE(72);
  const fieldIdsSize = buf.readUInt32LE(80);
  const methodIdsSize = buf.readUInt32LE(88);
  const classDefsSize = buf.readUInt32LE(96);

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
