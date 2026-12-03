import crypto from 'node:crypto';
import fs from 'node:fs';
import zlib from 'node:zlib';

const EOCD_SIG = 0x06054b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const ZIP64_EOCD_SIG = 0x06064b50;
const CENTRAL_DIR_SIG = 0x02014b50;
const LOCAL_HEADER_SIG = 0x04034b50;

const FLAG_UTF8 = 0x0800;
const EXTRA_ZIP64 = 0x0001;
const EXTRA_INFOZIP_UNICODE_PATH = 0x7075;

const STREAM_CHUNK_BYTES = 64 * 1024;
const PREFIX_CHUNK_BYTES = 8 * 1024;

export class UnsupportedCompressionMethodError extends Error {
  public readonly compressionMethod: number;
  public readonly entryPath: string;

  constructor(compressionMethod: number, entryPath: string) {
    super(`Unsupported ZIP compression method ${compressionMethod} for "${entryPath}"`);
    this.name = 'UnsupportedCompressionMethodError';
    this.compressionMethod = compressionMethod;
    this.entryPath = entryPath;
  }
}

export function isSupportedCompressionMethod(method: number): boolean {
  return method === 0 || method === 8;
}

export interface ZipEntry {
  path: string;
  compressedSize: number;
  uncompressedSize: number;
  compressionMethod: number;
  crc32: number;
  localHeaderOffset: number;
  flags: number;
  isUtf8: boolean;
  isDirectory: boolean;
}

interface SyncInflateRaw {
  _processChunk?: (chunk: Buffer, flushFlag: number) => Buffer;
  close: () => void;
}

function decodeZipFileName(nameBuf: Buffer, flags: number, unicodePathOverride?: string): string {
  if (unicodePathOverride) {
    return unicodePathOverride;
  }
  if ((flags & FLAG_UTF8) !== 0) {
    return nameBuf.toString('utf8');
  }
  // If pure ASCII, utf8 and latin1 are identical
  let isAscii = true;
  for (let i = 0; i < nameBuf.length; i++) {
    if (nameBuf[i]! >= 0x80) {
      isAscii = false;
      break;
    }
  }
  if (isAscii) {
    return nameBuf.toString('utf8');
  }
  // Check whether bytes form valid UTF-8 (common with tools that omit bit 11); otherwise latin1
  const asUtf8 = nameBuf.toString('utf8');
  if (Buffer.from(asUtf8, 'utf8').equals(nameBuf)) {
    return asUtf8;
  }
  return nameBuf.toString('latin1');
}

export class ZipReader {
  private fd: number | null = null;
  public readonly filePath: string;
  public readonly fileSize: number;
  public readonly entries: ZipEntry[] = [];
  private readonly entryMap = new Map<string, ZipEntry>();

  constructor(filePath: string) {
    this.filePath = filePath;
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      throw new Error(`Expected a ZIP archive file at "${filePath}"`);
    }
    this.fileSize = stat.size;
    this.fd = fs.openSync(filePath, 'r');
    try {
      this.parseCentralDirectory();
    } catch (err) {
      this.close();
      throw err;
    }
  }

  public close(): void {
    if (this.fd !== null) {
      try {
        fs.closeSync(this.fd);
      } catch {
        // ignore close errors
      }
      this.fd = null;
    }
  }

  public getEntry(entryPath: string): ZipEntry | undefined {
    return this.entryMap.get(entryPath);
  }

  public getUnsupportedCompressionEntries(): ZipEntry[] {
    return this.entries.filter((e) => !e.isDirectory && !isSupportedCompressionMethod(e.compressionMethod));
  }

  private readSlice(offset: number, length: number): Buffer {
    if (this.fd === null) {
      throw new Error('ZipReader is closed');
    }
    if (length <= 0) {
      return Buffer.alloc(0);
    }
    if (offset < 0 || offset + length > this.fileSize) {
      throw new Error(
        `ZIP read out of bounds: offset=${offset}, length=${length}, fileSize=${this.fileSize}`
      );
    }
    const buf = Buffer.allocUnsafe(length);
    let totalRead = 0;
    while (totalRead < length) {
      const n = fs.readSync(this.fd, buf, totalRead, length - totalRead, offset + totalRead);
      if (n <= 0) {
        throw new Error(`Unexpected EOF while reading ZIP at offset ${offset + totalRead}`);
      }
      totalRead += n;
    }
    return buf;
  }

  private parseCentralDirectory(): void {
    if (this.fileSize < 22) {
      throw new Error(`File "${this.filePath}" is too small to be a valid ZIP archive`);
    }

    const maxTail = Math.min(this.fileSize, 65557);
    const tailOffset = this.fileSize - maxTail;
    const tail = this.readSlice(tailOffset, maxTail);

    let eocdPos = -1;
    for (let i = tail.length - 22; i >= 0; i--) {
      if (tail.readUInt32LE(i) === EOCD_SIG) {
        const commentLen = tail.readUInt16LE(i + 20);
        if (i + 22 + commentLen === tail.length) {
          eocdPos = i;
          break;
        }
      }
    }

    if (eocdPos === -1) {
      throw new Error(`Invalid ZIP archive: End of Central Directory not found in "${this.filePath}"`);
    }

    const eocdAbsOffset = tailOffset + eocdPos;
    const diskNumber = tail.readUInt16LE(eocdPos + 4);
    let totalEntries = tail.readUInt16LE(eocdPos + 10);
    let cdSize = tail.readUInt32LE(eocdPos + 12);
    let cdOffset = tail.readUInt32LE(eocdPos + 16);

    // Handle ZIP64 EOCD if sentinel values are present or locator precedes EOCD
    if (
      (diskNumber === 0xffff ||
        totalEntries === 0xffff ||
        cdSize === 0xffffffff ||
        cdOffset === 0xffffffff) &&
      eocdAbsOffset >= 20
    ) {
      const locator = this.readSlice(eocdAbsOffset - 20, 20);
      if (locator.readUInt32LE(0) === ZIP64_LOCATOR_SIG) {
        const zip64EocdOffset = Number(locator.readBigUInt64LE(8));
        if (zip64EocdOffset >= 0 && zip64EocdOffset + 56 <= this.fileSize) {
          const z64 = this.readSlice(zip64EocdOffset, 56);
          if (z64.readUInt32LE(0) === ZIP64_EOCD_SIG) {
            totalEntries = Number(z64.readBigUInt64LE(32));
            cdSize = Number(z64.readBigUInt64LE(40));
            cdOffset = Number(z64.readBigUInt64LE(48));
          }
        }
      }
    }

    if (cdOffset < 0 || cdSize < 0 || cdOffset + cdSize > this.fileSize) {
      throw new Error(
        `Corrupt ZIP archive: Central Directory extends past EOF (offset=${cdOffset}, size=${cdSize})`
      );
    }

    const cdBuf = this.readSlice(cdOffset, cdSize);
    let cursor = 0;

    while (cursor + 46 <= cdBuf.length) {
      const sig = cdBuf.readUInt32LE(cursor);
      if (sig !== CENTRAL_DIR_SIG) {
        break;
      }

      const flags = cdBuf.readUInt16LE(cursor + 8);
      const compressionMethod = cdBuf.readUInt16LE(cursor + 10);
      const crc32 = cdBuf.readUInt32LE(cursor + 16);
      let compressedSize = cdBuf.readUInt32LE(cursor + 20);
      let uncompressedSize = cdBuf.readUInt32LE(cursor + 24);
      const fileNameLen = cdBuf.readUInt16LE(cursor + 28);
      const extraLen = cdBuf.readUInt16LE(cursor + 30);
      const commentLen = cdBuf.readUInt16LE(cursor + 32);
      const diskStart = cdBuf.readUInt16LE(cursor + 34);
      let localHeaderOffset = cdBuf.readUInt32LE(cursor + 42);

      const headerEnd = cursor + 46 + fileNameLen + extraLen + commentLen;
      if (headerEnd > cdBuf.length) {
        break;
      }

      const nameBuf = cdBuf.subarray(cursor + 46, cursor + 46 + fileNameLen);
      let unicodePathOverride: string | undefined;

      if (extraLen > 0) {
        const extraStart = cursor + 46 + fileNameLen;
        const extraEnd = extraStart + extraLen;
        let ex = extraStart;
        while (ex + 4 <= extraEnd) {
          const headerId = cdBuf.readUInt16LE(ex);
          const dataSize = cdBuf.readUInt16LE(ex + 2);
          if (ex + 4 + dataSize > extraEnd) break;

          if (headerId === EXTRA_ZIP64) {
            let fieldOff = ex + 4;
            const fieldEnd = fieldOff + dataSize;
            if (uncompressedSize === 0xffffffff && fieldOff + 8 <= fieldEnd) {
              uncompressedSize = Number(cdBuf.readBigUInt64LE(fieldOff));
              fieldOff += 8;
            }
            if (compressedSize === 0xffffffff && fieldOff + 8 <= fieldEnd) {
              compressedSize = Number(cdBuf.readBigUInt64LE(fieldOff));
              fieldOff += 8;
            }
            if (localHeaderOffset === 0xffffffff && fieldOff + 8 <= fieldEnd) {
              localHeaderOffset = Number(cdBuf.readBigUInt64LE(fieldOff));
              fieldOff += 8;
            }
            if (diskStart === 0xffff && fieldOff + 4 <= fieldEnd) {
              // skip disk start number
              fieldOff += 4;
            }
          } else if (headerId === EXTRA_INFOZIP_UNICODE_PATH && dataSize > 5) {
            const version = cdBuf.readUInt8(ex + 4);
            if (version === 1) {
              unicodePathOverride = cdBuf.subarray(ex + 9, ex + 4 + dataSize).toString('utf8');
            }
          }
          ex += 4 + dataSize;
        }
      }

      const isUtf8 = (flags & FLAG_UTF8) !== 0 || unicodePathOverride !== undefined;
      const rawPath = decodeZipFileName(nameBuf, flags, unicodePathOverride);
      const normalizedPath = rawPath.replace(/\\/g, '/').replace(/^\/+/, '');
      const isDirectory = normalizedPath.endsWith('/');

      const entry: ZipEntry = {
        path: normalizedPath,
        compressedSize,
        uncompressedSize,
        compressionMethod,
        crc32,
        localHeaderOffset,
        flags,
        isUtf8,
        isDirectory,
      };

      this.entries.push(entry);
      if (!isDirectory) {
        this.entryMap.set(normalizedPath, entry);
      }

      cursor = headerEnd;
      if (this.entries.length >= totalEntries && totalEntries > 0 && cursor >= cdBuf.length) {
        break;
      }
    }
  }

  private getDataOffset(entry: ZipEntry): number {
    const lfh = this.readSlice(entry.localHeaderOffset, 30);
    if (lfh.readUInt32LE(0) !== LOCAL_HEADER_SIG) {
      throw new Error(`Invalid local file header for "${entry.path}"`);
    }
    const fnameLen = lfh.readUInt16LE(26);
    const extraLen = lfh.readUInt16LE(28);
    return entry.localHeaderOffset + 30 + fnameLen + extraLen;
  }

  public readEntry(entryOrPath: ZipEntry | string): Buffer {
    const entry = typeof entryOrPath === 'string' ? this.entryMap.get(entryOrPath) : entryOrPath;
    if (!entry) {
      throw new Error(`ZIP entry not found: ${String(entryOrPath)}`);
    }
    if (entry.isDirectory || entry.uncompressedSize === 0) {
      return Buffer.alloc(0);
    }

    const dataOffset = this.getDataOffset(entry);
    const raw = this.readSlice(dataOffset, entry.compressedSize);

    if (entry.compressionMethod === 0) {
      return raw;
    }
    if (entry.compressionMethod === 8) {
      return zlib.inflateRawSync(raw);
    }
    throw new UnsupportedCompressionMethodError(entry.compressionMethod, entry.path);
  }

  /**
   * Reads at most `maxBytes` of an entry using partial chunked streaming inflate for deflated entries
   * so magic-byte checks never decompress large files into memory.
   */
  public readEntryPrefix(entryOrPath: ZipEntry | string, maxBytes: number): Buffer {
    const entry = typeof entryOrPath === 'string' ? this.entryMap.get(entryOrPath) : entryOrPath;
    if (!entry) {
      throw new Error(`ZIP entry not found: ${String(entryOrPath)}`);
    }
    if (entry.isDirectory || entry.uncompressedSize === 0 || maxBytes <= 0) {
      return Buffer.alloc(0);
    }

    const dataOffset = this.getDataOffset(entry);

    if (entry.compressionMethod === 0) {
      return this.readSlice(dataOffset, Math.min(entry.compressedSize, maxBytes));
    }

    if (entry.compressionMethod !== 8) {
      throw new UnsupportedCompressionMethodError(entry.compressionMethod, entry.path);
    }

    // Small compressed entries can be inflated directly without chunking overhead
    if (entry.compressedSize <= PREFIX_CHUNK_BYTES * 2 && entry.uncompressedSize <= maxBytes * 4) {
      const full = this.readEntry(entry);
      return full.length <= maxBytes ? full : full.subarray(0, maxBytes);
    }

    const inf = zlib.createInflateRaw() as unknown as SyncInflateRaw;
    if (typeof inf._processChunk !== 'function') {
      inf.close();
      const full = this.readEntry(entry);
      return full.length <= maxBytes ? full : full.subarray(0, maxBytes);
    }

    const chunks: Buffer[] = [];
    let total = 0;
    let remaining = entry.compressedSize;
    let cursor = dataOffset;

    try {
      while (remaining > 0 && total < maxBytes) {
        const toRead = Math.min(remaining, PREFIX_CHUNK_BYTES);
        const compressedChunk = this.readSlice(cursor, toRead);
        cursor += toRead;
        remaining -= toRead;

        const out = inf._processChunk(compressedChunk, zlib.constants.Z_SYNC_FLUSH);
        if (out && out.length > 0) {
          chunks.push(out);
          total += out.length;
        }
      }
    } finally {
      inf.close();
    }

    if (chunks.length === 0) {
      return Buffer.alloc(0);
    }
    const combined = chunks.length === 1 ? chunks[0]! : Buffer.concat(chunks, total);
    return combined.length <= maxBytes ? combined : combined.subarray(0, maxBytes);
  }

  /**
   * Computes SHA-256 of an entry using bounded-memory chunked reads/inflation
   * so hashing large files does not spike peak RSS.
   */
  public hashEntry(entryOrPath: ZipEntry | string): string {
    const entry = typeof entryOrPath === 'string' ? this.entryMap.get(entryOrPath) : entryOrPath;
    if (!entry) {
      throw new Error(`ZIP entry not found: ${String(entryOrPath)}`);
    }
    const hash = crypto.createHash('sha256');
    if (entry.isDirectory || entry.uncompressedSize === 0) {
      return hash.digest('hex');
    }

    const dataOffset = this.getDataOffset(entry);

    if (entry.compressionMethod === 0) {
      let remaining = entry.compressedSize;
      let cursor = dataOffset;
      while (remaining > 0) {
        const toRead = Math.min(remaining, STREAM_CHUNK_BYTES);
        hash.update(this.readSlice(cursor, toRead));
        cursor += toRead;
        remaining -= toRead;
      }
      return hash.digest('hex');
    }

    if (entry.compressionMethod !== 8) {
      throw new UnsupportedCompressionMethodError(entry.compressionMethod, entry.path);
    }

    if (entry.uncompressedSize <= 4 * 1024 * 1024) {
      return hash.update(this.readEntry(entry)).digest('hex');
    }

    const inf = zlib.createInflateRaw() as unknown as SyncInflateRaw;
    if (typeof inf._processChunk !== 'function') {
      inf.close();
      return hash.update(this.readEntry(entry)).digest('hex');
    }

    let remaining = entry.compressedSize;
    let cursor = dataOffset;
    try {
      while (remaining > 0) {
        const toRead = Math.min(remaining, STREAM_CHUNK_BYTES);
        const chunk = this.readSlice(cursor, toRead);
        cursor += toRead;
        remaining -= toRead;
        const flush = remaining === 0 ? zlib.constants.Z_FINISH : zlib.constants.Z_SYNC_FLUSH;
        const out = inf._processChunk(chunk, flush);
        if (out && out.length > 0) {
          hash.update(out);
        }
      }
    } finally {
      inf.close();
    }

    return hash.digest('hex');
  }
}
