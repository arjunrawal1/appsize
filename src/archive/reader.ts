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
    const data = this.readBuffer(entryPath);
    const digest = crypto.createHash('sha256').update(data).digest('hex');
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

function estimateDeflateSize(filePath: string, fileSize: number): number {
  if (fileSize === 0) return 0;
  const ext = path.extname(filePath).toLowerCase();
  if (ALREADY_COMPRESSED_EXTS.has(ext)) {
    return fileSize;
  }
  // Exact deflate for files up to 8 MB; sample-based estimate for huge files to stay fast.
  if (fileSize <= 8 * 1024 * 1024) {
    const data = fs.readFileSync(filePath);
    const deflated = zlib.deflateRawSync(data, { level: 6 });
    return Math.min(deflated.length, fileSize);
  }
  const sampleSize = 512 * 1024;
  const fd = fs.openSync(filePath, 'r');
  try {
    const sample = Buffer.allocUnsafe(sampleSize);
    const bytesRead = fs.readSync(fd, sample, 0, sampleSize, 0);
    const deflated = zlib.deflateRawSync(sample.subarray(0, bytesRead), { level: 6 });
    const ratio = Math.min(1, deflated.length / Math.max(1, bytesRead));
    return Math.round(fileSize * ratio);
  } finally {
    fs.closeSync(fd);
  }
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
          const compressed = estimateDeflateSize(abs, stat.size);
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
    const data = this.readBuffer(entryPath);
    const digest = crypto.createHash('sha256').update(data).digest('hex');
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
