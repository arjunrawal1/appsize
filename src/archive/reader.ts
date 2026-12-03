import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { ZipReader } from './zip.js';

export interface BundleEntry {
  path: string;
  compressedSize: number;
  uncompressedSize: number;
  compressionMethod: number;
  isDirectory: boolean;
}

export interface BundleReader {
  readonly kind: 'zip' | 'directory';
  readonly sourcePath: string;
  readonly archiveFileSize: number;
  readonly entries: BundleEntry[];
  hasEntry(entryPath: string): boolean;
  getEntry(entryPath: string): BundleEntry | undefined;
  readBuffer(entryPath: string): Buffer;
  readHeader(entryPath: string, maxBytes: number): Buffer;
  hashEntry(entryPath: string): string;
  close(): void;
}

const EXACT_DEFLATE_LIMIT_BYTES = 4 * 1024 * 1024; // 4 MB
const SAMPLE_WINDOW_BYTES = 256 * 1024; // 256 KB per window (start + middle + end)
const STREAM_HASH_CHUNK_BYTES = 1024 * 1024; // 1 MB chunks for streaming SHA-256

class ZipBundleReader implements BundleReader {
  public readonly kind = 'zip' as const;
  public readonly sourcePath: string;
  public readonly archiveFileSize: number;
  public readonly entries: BundleEntry[];
  private readonly zip: ZipReader;
  private readonly byPath = new Map<string, BundleEntry>();
  private readonly hashCache = new Map<string, string>();

  constructor(sourcePath: string) {
    this.sourcePath = sourcePath;
    this.zip = new ZipReader(sourcePath);
    this.archiveFileSize = this.zip.fileSize;
    this.entries = this.zip.entries
      .filter((e) => !e.isDirectory)
      .map((e) => ({
        path: e.path,
        compressedSize: e.compressedSize,
        uncompressedSize: e.uncompressedSize,
        compressionMethod: e.compressionMethod,
        isDirectory: false,
      }));
    for (const entry of this.entries) {
      this.byPath.set(entry.path, entry);
    }
  }

  public hasEntry(entryPath: string): boolean {
    return this.byPath.has(entryPath);
  }

  public getEntry(entryPath: string): BundleEntry | undefined {
    return this.byPath.get(entryPath);
  }

  public readBuffer(entryPath: string): Buffer {
    return this.zip.readEntry(entryPath);
  }

  public readHeader(entryPath: string, maxBytes: number): Buffer {
    return this.zip.readEntryPrefix(entryPath, maxBytes);
  }

  public hashEntry(entryPath: string): string {
    const cached = this.hashCache.get(entryPath);
    if (cached) return cached;
    const digest = this.zip.hashEntry(entryPath);
    this.hashCache.set(entryPath, digest);
    return digest;
  }

  public close(): void {
    this.zip.close();
  }
}

const ALREADY_COMPRESSED_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.heic',
  '.heif',
  '.gif',
  '.mp4',
  '.m4v',
  '.mov',
  '.mp3',
  '.m4a',
  '.aac',
  '.ogg',
  '.opus',
  '.zip',
  '.gz',
  '.br',
  '.zst',
  '.woff2',
]);

/**
 * Estimates deflated download size for directory-based bundles (.xcarchive / .app):
 * - Skips already-compressed media extensions.
 * - Uses exact deflateRawSync up to 4 MB.
 * - Uses multi-window sampled deflate (start + middle + end 256 KB windows) above 4 MB
 *   to keep wall-clock latency and peak RSS tightly bounded.
 */
export function estimateDirectoryDeflateSize(filePath: string, fileSize: number): number {
  if (fileSize === 0) return 0;
  const ext = path.extname(filePath).toLowerCase();
  if (ALREADY_COMPRESSED_EXTS.has(ext)) {
    return fileSize;
  }
  if (fileSize <= EXACT_DEFLATE_LIMIT_BYTES) {
    const data = fs.readFileSync(filePath);
    const deflated = zlib.deflateRawSync(data, { level: 6 });
    return Math.min(deflated.length, fileSize);
  }

  const fd = fs.openSync(filePath, 'r');
  try {
    const offsets = [
      0,
      Math.max(0, Math.floor((fileSize - SAMPLE_WINDOW_BYTES) / 2)),
      Math.max(0, fileSize - SAMPLE_WINDOW_BYTES),
    ];
    const windowBuf = Buffer.allocUnsafe(SAMPLE_WINDOW_BYTES);
    let totalRaw = 0;
    let totalDeflated = 0;

    for (const off of offsets) {
      const toRead = Math.min(SAMPLE_WINDOW_BYTES, fileSize - off);
      if (toRead <= 0) continue;
      let readSoFar = 0;
      while (readSoFar < toRead) {
        const n = fs.readSync(fd, windowBuf, readSoFar, toRead - readSoFar, off + readSoFar);
        if (n <= 0) break;
        readSoFar += n;
      }
      if (readSoFar > 0) {
        const deflated = zlib.deflateRawSync(windowBuf.subarray(0, readSoFar), { level: 6 });
        totalRaw += readSoFar;
        totalDeflated += Math.min(deflated.length, readSoFar);
      }
    }

    const ratio = totalRaw > 0 ? Math.min(1, totalDeflated / totalRaw) : 1;
    return Math.round(fileSize * ratio);
  } finally {
    fs.closeSync(fd);
  }
}

function streamHashFile(absPath: string, fileSize: number): string {
  const hash = crypto.createHash('sha256');
  if (fileSize === 0) {
    return hash.digest('hex');
  }
  if (fileSize <= STREAM_HASH_CHUNK_BYTES) {
    return hash.update(fs.readFileSync(absPath)).digest('hex');
  }
  const fd = fs.openSync(absPath, 'r');
  const chunk = Buffer.allocUnsafe(STREAM_HASH_CHUNK_BYTES);
  try {
    let offset = 0;
    while (offset < fileSize) {
      const n = fs.readSync(fd, chunk, 0, Math.min(STREAM_HASH_CHUNK_BYTES, fileSize - offset), offset);
      if (n <= 0) break;
      hash.update(n === chunk.length ? chunk : chunk.subarray(0, n));
      offset += n;
    }
  } finally {
    fs.closeSync(fd);
  }
  return hash.digest('hex');
}

class DirectoryBundleReader implements BundleReader {
  public readonly kind = 'directory' as const;
  public readonly sourcePath: string;
  public readonly archiveFileSize: number;
  public readonly entries: BundleEntry[] = [];
  private readonly byPath = new Map<string, BundleEntry>();
  private readonly absPathMap = new Map<string, string>();
  private readonly hashCache = new Map<string, string>();

  constructor(sourcePath: string) {
    this.sourcePath = sourcePath;
    let totalSize = 0;

    const walk = (dir: string, relPrefix: string): void => {
      const dirents = fs.readdirSync(dir, { withFileTypes: true });
      dirents.sort((a, b) => a.name.localeCompare(b.name));
      for (const dirent of dirents) {
        const abs = path.join(dir, dirent.name);
        const rel = relPrefix ? `${relPrefix}/${dirent.name}` : dirent.name;
        if (dirent.isDirectory()) {
          walk(abs, rel);
        } else if (dirent.isFile()) {
          const stat = fs.statSync(abs);
          const compressed = estimateDirectoryDeflateSize(abs, stat.size);
          totalSize += stat.size;
          const entry: BundleEntry = {
            path: rel,
            compressedSize: compressed,
            uncompressedSize: stat.size,
            compressionMethod: -1,
            isDirectory: false,
          };
          this.entries.push(entry);
          this.byPath.set(rel, entry);
          this.absPathMap.set(rel, abs);
        }
      }
    };

    walk(sourcePath, '');
    this.archiveFileSize = totalSize;
  }

  public hasEntry(entryPath: string): boolean {
    return this.byPath.has(entryPath);
  }

  public getEntry(entryPath: string): BundleEntry | undefined {
    return this.byPath.get(entryPath);
  }

  public readBuffer(entryPath: string): Buffer {
    const abs = this.absPathMap.get(entryPath);
    if (!abs) {
      throw new Error(`Bundle entry not found: ${entryPath}`);
    }
    return fs.readFileSync(abs);
  }

  public readHeader(entryPath: string, maxBytes: number): Buffer {
    const abs = this.absPathMap.get(entryPath);
    if (!abs) {
      throw new Error(`Bundle entry not found: ${entryPath}`);
    }
    const entry = this.byPath.get(entryPath)!;
    const toRead = Math.min(entry.uncompressedSize, maxBytes);
    if (toRead <= 0) return Buffer.alloc(0);
    const buf = Buffer.allocUnsafe(toRead);
    const fd = fs.openSync(abs, 'r');
    try {
      const n = fs.readSync(fd, buf, 0, toRead, 0);
      return n === toRead ? buf : buf.subarray(0, n);
    } finally {
      fs.closeSync(fd);
    }
  }

  public hashEntry(entryPath: string): string {
    const cached = this.hashCache.get(entryPath);
    if (cached) return cached;
    const abs = this.absPathMap.get(entryPath);
    if (!abs) {
      throw new Error(`Bundle entry not found: ${entryPath}`);
    }
    const entry = this.byPath.get(entryPath)!;
    const digest = streamHashFile(abs, entry.uncompressedSize);
    this.hashCache.set(entryPath, digest);
    return digest;
  }

  public close(): void {
    // No persistent descriptors for directory reader
  }
}

export function openBundleReader(targetPath: string): BundleReader {
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Path does not exist: "${targetPath}"`);
  }
  const stat = fs.statSync(resolved);
  if (stat.isDirectory()) {
    return new DirectoryBundleReader(resolved);
  }
  if (stat.isFile()) {
    return new ZipBundleReader(resolved);
  }
  throw new Error(`Unsupported file system entry at "${targetPath}"`);
}
