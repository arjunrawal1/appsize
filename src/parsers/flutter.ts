import path from 'node:path';
import type { BundleReader } from '../archive/reader.js';
import type {
  ElfBinaryInfo,
  FileEntryReport,
  FlutterAssetBucketSummary,
  FlutterIconFontInfo,
  FlutterMetadata,
  FlutterUnsplitDebugBinary,
  MachOBinaryInfo,
  SkippedCheck,
} from '../types.js';

const IMAGE_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.gif',
  '.bmp',
  '.svg',
  '.avif',
  '.heic',
  '.heif',
]);

const FONT_EXTS = new Set(['.ttf', '.otf', '.woff', '.woff2', '.ttc']);
const SHADER_EXTS = new Set(['.frag', '.iplr', '.sksl', '.spv']);

// Full un-tree-shaken MaterialIcons (~1.6 MB) / CupertinoIcons (~250 KB) exceed 150 KB;
// tree-shaken builds are typically 5-40 KB.
const ICON_FONT_UNSHAKEN_MIN_BYTES = 150 * 1024;
const KNOWN_ICON_FONT_NAMES = new Set([
  'materialicons-regular.otf',
  'materialicons-regular.ttf',
  'cupertinoicons.ttf',
  'cupertinoicons.otf',
]);

function isFlutterAppBinary(lowerPath: string): boolean {
  return (
    /(?:^|\/)lib\/[^/]+\/libapp\.so$/.test(lowerPath) ||
    /(?:^|\/)frameworks\/app\.framework\/app$/.test(lowerPath)
  );
}

function isFlutterEngineBinary(lowerPath: string): boolean {
  return (
    /(?:^|\/)lib\/[^/]+\/libflutter\.so$/.test(lowerPath) ||
    /(?:^|\/)frameworks\/flutter\.framework\/flutter$/.test(lowerPath)
  );
}

function isFlutterAssetPath(lowerPath: string): boolean {
  return /(?:^|\/)flutter_assets\//.test(lowerPath);
}

function classifyFlutterAsset(
  lowerPath: string
): 'images' | 'fonts' | 'shaders' | 'manifests' | 'other' {
  const base = path.posix.basename(lowerPath);
  const ext = path.posix.extname(lowerPath);

  if (
    base === 'assetmanifest.json' ||
    base === 'assetmanifest.bin' ||
    base === 'assetmanifest.smcbin' ||
    base === 'fontmanifest.json' ||
    base === 'notices' ||
    base === 'notices.z'
  ) {
    return 'manifests';
  }
  if (FONT_EXTS.has(ext) || /(?:^|\/)flutter_assets\/fonts\//.test(lowerPath)) {
    return 'fonts';
  }
  if (SHADER_EXTS.has(ext) || /(?:^|\/)flutter_assets\/shaders\//.test(lowerPath)) {
    return 'shaders';
  }
  if (IMAGE_EXTS.has(ext)) {
    return 'images';
  }
  return 'other';
}

interface SmcCursor {
  buf: Buffer;
  offset: number;
}

function smcReadSize(cur: SmcCursor): number | null {
  if (cur.offset >= cur.buf.length) return null;
  const first = cur.buf[cur.offset++]!;
  if (first < 254) return first;
  if (first === 254) {
    if (cur.offset + 2 > cur.buf.length) return null;
    const val = cur.buf.readUInt16LE(cur.offset);
    cur.offset += 2;
    return val;
  }
  if (cur.offset + 4 > cur.buf.length) return null;
  const val = cur.buf.readUInt32LE(cur.offset);
  cur.offset += 4;
  return val;
}

function smcAlign(cur: SmcCursor, alignment: number): void {
  const rem = cur.offset % alignment;
  if (rem !== 0) {
    cur.offset += alignment - rem;
  }
}

function smcReadValue(cur: SmcCursor, depth = 0): unknown {
  if (depth > 8 || cur.offset >= cur.buf.length) return undefined;
  const tag = cur.buf[cur.offset++]!;
  switch (tag) {
    case 0: // null
      return null;
    case 1: // true
      return true;
    case 2: // false
      return false;
    case 3: {
      // int32
      if (cur.offset + 4 > cur.buf.length) return undefined;
      const v = cur.buf.readInt32LE(cur.offset);
      cur.offset += 4;
      return v;
    }
    case 4: {
      // int64
      if (cur.offset + 8 > cur.buf.length) return undefined;
      const v = Number(cur.buf.readBigInt64LE(cur.offset));
      cur.offset += 8;
      return v;
    }
    case 6: {
      // float64
      smcAlign(cur, 8);
      if (cur.offset + 8 > cur.buf.length) return undefined;
      const v = cur.buf.readDoubleLE(cur.offset);
      cur.offset += 8;
      return v;
    }
    case 7: {
      // UTF-8 string
      const len = smcReadSize(cur);
      if (len === null || cur.offset + len > cur.buf.length) return undefined;
      const s = cur.buf.subarray(cur.offset, cur.offset + len).toString('utf8');
      cur.offset += len;
      return s;
    }
    case 8: {
      // Uint8List
      const len = smcReadSize(cur);
      if (len === null || cur.offset + len > cur.buf.length) return undefined;
      cur.offset += len;
      return null;
    }
    case 9:
    case 14: {
      // Int32List / Float32List
      const len = smcReadSize(cur);
      if (len === null) return undefined;
      smcAlign(cur, 4);
      if (cur.offset + len * 4 > cur.buf.length) return undefined;
      cur.offset += len * 4;
      return null;
    }
    case 10:
    case 11: {
      // Int64List / Float64List
      const len = smcReadSize(cur);
      if (len === null) return undefined;
      smcAlign(cur, 8);
      if (cur.offset + len * 8 > cur.buf.length) return undefined;
      cur.offset += len * 8;
      return null;
    }
    case 12: {
      // List
      const len = smcReadSize(cur);
      if (len === null) return undefined;
      const arr: unknown[] = [];
      for (let i = 0; i < len && cur.offset < cur.buf.length; i++) {
        arr.push(smcReadValue(cur, depth + 1));
      }
      return arr;
    }
    case 13: {
      // Map
      const len = smcReadSize(cur);
      if (len === null) return undefined;
      const map = new Map<unknown, unknown>();
      for (let i = 0; i < len && cur.offset < cur.buf.length; i++) {
        const k = smcReadValue(cur, depth + 1);
        const v = smcReadValue(cur, depth + 1);
        map.set(k, v);
      }
      return map;
    }
    default:
      return undefined;
  }
}

/**
 * Decodes top-level asset keys from Flutter's `AssetManifest.bin` (StandardMessageCodec).
 */
export function parseFlutterAssetManifestBin(buf: Buffer): string[] {
  const decoded = smcReadValue({ buf, offset: 0 });
  if (!(decoded instanceof Map)) return [];
  const keys: string[] = [];
  for (const key of decoded.keys()) {
    if (typeof key === 'string') {
      keys.push(key);
    }
  }
  return keys.sort((a, b) => a.localeCompare(b));
}

/**
 * Detects and analyzes Flutter artifacts across both iOS and Android bundles.
 * Returns `undefined` when no Flutter signals are present.
 */
export function analyzeFlutterBundle(
  reader: BundleReader,
  files: FileEntryReport[],
  entryPathMap: Map<string, string>,
  totalDownloadBytes: number,
  options: {
    nativeLibs?: ElfBinaryInfo[];
    iosBinaries?: MachOBinaryInfo[];
    skippedChecks?: SkippedCheck[];
  } = {}
): FlutterMetadata | undefined {
  let hasAppBinary = false;
  let hasEngineBinary = false;
  let hasFlutterAssets = false;

  let appSnapshotDownloadBytes = 0;
  let appSnapshotInstallBytes = 0;
  let engineDownloadBytes = 0;
  let engineInstallBytes = 0;
  let flutterAssetsDownloadBytes = 0;
  let flutterAssetsInstallBytes = 0;
  let flutterAssetsFileCount = 0;

  let noticesCompressedBytes = 0;
  let noticesUncompressedBytes = 0;
  let shaderCount = 0;
  let shaderBytes = 0;

  const bucketMap = new Map<
    'images' | 'fonts' | 'shaders' | 'manifests' | 'other',
    FlutterAssetBucketSummary
  >();
  const nonTreeShakenIconFonts: FlutterIconFontInfo[] = [];

  let assetManifestJsonEntry: string | undefined;
  let assetManifestBinEntry: string | undefined;
  let fontManifestJsonEntry: string | undefined;

  for (const file of files) {
    const lower = file.path.toLowerCase();

    if (isFlutterAppBinary(lower)) {
      hasAppBinary = true;
      appSnapshotDownloadBytes += file.compressedSize;
      appSnapshotInstallBytes += file.uncompressedSize;
    } else if (isFlutterEngineBinary(lower)) {
      hasEngineBinary = true;
      engineDownloadBytes += file.compressedSize;
      engineInstallBytes += file.uncompressedSize;
    }

    if (isFlutterAssetPath(lower)) {
      hasFlutterAssets = true;
      flutterAssetsDownloadBytes += file.compressedSize;
      flutterAssetsInstallBytes += file.uncompressedSize;
      flutterAssetsFileCount += 1;

      const cat = classifyFlutterAsset(lower);
      const bucket = bucketMap.get(cat) ?? {
        category: cat,
        fileCount: 0,
        compressedSize: 0,
        uncompressedSize: 0,
      };
      bucket.fileCount += 1;
      bucket.compressedSize += file.compressedSize;
      bucket.uncompressedSize += file.uncompressedSize;
      bucketMap.set(cat, bucket);

      const base = path.posix.basename(lower);
      if (base === 'notices' || base === 'notices.z') {
        noticesCompressedBytes += file.compressedSize;
        noticesUncompressedBytes += file.uncompressedSize;
      } else if (base === 'assetmanifest.json') {
        assetManifestJsonEntry = entryPathMap.get(file.path) ?? file.path;
      } else if (base === 'assetmanifest.bin' || base === 'assetmanifest.smcbin') {
        assetManifestBinEntry = entryPathMap.get(file.path) ?? file.path;
      } else if (base === 'fontmanifest.json') {
        fontManifestJsonEntry = entryPathMap.get(file.path) ?? file.path;
      }

      if (cat === 'shaders') {
        shaderCount += 1;
        shaderBytes += file.uncompressedSize;
      }

      if (KNOWN_ICON_FONT_NAMES.has(base) && file.uncompressedSize >= ICON_FONT_UNSHAKEN_MIN_BYTES) {
        nonTreeShakenIconFonts.push({
          path: file.path,
          fontName: path.posix.basename(file.path),
          compressedSize: file.compressedSize,
          uncompressedSize: file.uncompressedSize,
        });
      }
    }
  }

  if (!hasAppBinary && !hasEngineBinary && !hasFlutterAssets) {
    return undefined;
  }

  let manifestAssetCount = 0;
  if (assetManifestJsonEntry) {
    try {
      const raw = reader.readBuffer(assetManifestJsonEntry).toString('utf8');
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        manifestAssetCount = Object.keys(parsed).length;
      }
    } catch (err) {
      options.skippedChecks?.push({
        check: 'flutter-asset-manifest',
        path: assetManifestJsonEntry,
        reason: err instanceof Error ? err.message : 'Invalid AssetManifest.json',
      });
    }
  } else if (assetManifestBinEntry) {
    try {
      const keys = parseFlutterAssetManifestBin(reader.readBuffer(assetManifestBinEntry));
      manifestAssetCount = keys.length;
    } catch (err) {
      options.skippedChecks?.push({
        check: 'flutter-asset-manifest',
        path: assetManifestBinEntry,
        reason: err instanceof Error ? err.message : 'Invalid AssetManifest.bin',
      });
    }
  }

  const manifestFontFamilies: string[] = [];
  if (fontManifestJsonEntry) {
    try {
      const raw = reader.readBuffer(fontManifestJsonEntry).toString('utf8');
      const parsed = JSON.parse(raw) as unknown;
      if (Array.isArray(parsed)) {
        const seen = new Set<string>();
        for (const item of parsed) {
          if (item && typeof item === 'object' && typeof (item as { family?: unknown }).family === 'string') {
            const family = (item as { family: string }).family;
            if (!seen.has(family)) {
              seen.add(family);
              manifestFontFamilies.push(family);
            }
          }
        }
      }
    } catch (err) {
      options.skippedChecks?.push({
        check: 'flutter-font-manifest',
        path: fontManifestJsonEntry,
        reason: err instanceof Error ? err.message : 'Invalid FontManifest.json',
      });
    }
  }

  // Detect unsplit debug symbols (`--split-debug-info` missing) in libapp.so / App.framework/App
  const unsplitDebugBinaries: FlutterUnsplitDebugBinary[] = [];
  let unsplitDebugInfoBytes = 0;

  if (options.nativeLibs) {
    for (const lib of options.nativeLibs) {
      if (!isFlutterAppBinary(lib.path.toLowerCase())) continue;
      if ((lib.hasDebugSections || lib.hasSymtab) && lib.reclaimableBytes > 0) {
        const detail = [
          lib.hasSymtab ? '.symtab' : '',
          lib.debugSections.length > 0 ? lib.debugSections.slice(0, 3).join(', ') : '',
        ]
          .filter(Boolean)
          .join(' + ');
        unsplitDebugBinaries.push({
          path: lib.path,
          debugBytes: lib.reclaimableBytes,
          detail: detail || 'unsplit DWARF/symbols',
        });
        unsplitDebugInfoBytes += lib.reclaimableBytes;
      }
    }
  }

  if (options.iosBinaries) {
    for (const bin of options.iosBinaries) {
      if (!isFlutterAppBinary(bin.path.toLowerCase())) continue;
      const surviving = bin.architectures.filter((a) => !a.isSimulatorOrLegacy);
      const inspected = surviving.length > 0 ? surviving : bin.architectures.slice(0, 1);
      const savings = inspected.reduce(
        (sum, a) => sum + (a.isUnstripped ? a.estimatedStripSavings : 0),
        0
      );
      if (savings > 0) {
        unsplitDebugBinaries.push({
          path: bin.path,
          debugBytes: savings,
          detail: 'unstripped LC_SYMTAB / debug symbols',
        });
        unsplitDebugInfoBytes += savings;
      }
    }
  }

  const assetBreakdown = Array.from(bucketMap.values()).sort(
    (a, b) => b.compressedSize - a.compressedSize || a.category.localeCompare(b.category)
  );
  nonTreeShakenIconFonts.sort(
    (a, b) => b.uncompressedSize - a.uncompressedSize || a.path.localeCompare(b.path)
  );
  unsplitDebugBinaries.sort(
    (a, b) => b.debugBytes - a.debugBytes || a.path.localeCompare(b.path)
  );
  manifestFontFamilies.sort((a, b) => a.localeCompare(b));

  const totalFlutterDownload =
    appSnapshotDownloadBytes + engineDownloadBytes + flutterAssetsDownloadBytes;
  const flutterSharePercent =
    totalDownloadBytes > 0
      ? Number(((totalFlutterDownload / totalDownloadBytes) * 100).toFixed(2))
      : 0;

  return {
    detected: true,
    appSnapshotDownloadBytes,
    appSnapshotInstallBytes,
    engineDownloadBytes,
    engineInstallBytes,
    flutterAssetsDownloadBytes,
    flutterAssetsInstallBytes,
    flutterAssetsFileCount,
    assetBreakdown,
    manifestAssetCount,
    manifestFontFamilies,
    noticesCompressedBytes,
    noticesUncompressedBytes,
    shaderCount,
    shaderBytes,
    nonTreeShakenIconFonts,
    hasUnsplitDebugInfo: unsplitDebugBinaries.length > 0,
    unsplitDebugInfoBytes,
    unsplitDebugBinaries,
    flutterSharePercent,
  };
}
