import path from 'node:path';
import type { BundleEntry, BundleReader } from '../archive/reader.js';
import type {
  AssetsCarInfo,
  BundleFormat,
  FileCategory,
  FileEntryReport,
  IosExtensionInfo,
  IosFrameworkInfo,
  IosLocalizationInfo,
  IosMetadata,
  MachOBinaryInfo,
} from '../types.js';
import { parseAssetsCar } from './assets-car.js';
import { parsePlist } from './bplist.js';
import { isMachOBuffer, parseMachO } from './macho.js';

const ASSET_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.heic',
  '.heif',
  '.gif',
  '.bmp',
  '.tiff',
  '.tif',
  '.svg',
  '.pdf',
  '.mp4',
  '.m4v',
  '.mov',
  '.mp3',
  '.m4a',
  '.aac',
  '.wav',
  '.aif',
  '.aiff',
  '.caf',
  '.ogg',
  '.opus',
  '.ttf',
  '.otf',
  '.ttc',
  '.woff',
  '.woff2',
  '.car',
  '.scn',
  '.usdz',
  '.dae',
  '.lottie',
]);

const DEBUG_EXTS = new Set(['.map', '.bc', '.a', '.pdb', '.swiftmodule', '.swiftdoc', '.swiftinterface']);

const RESOURCE_EXTS = new Set([
  '.plist',
  '.json',
  '.xml',
  '.yaml',
  '.yml',
  '.nib',
  '.storyboardc',
  '.strings',
  '.stringsdict',
  '.xcstrings',
  '.mlmodelc',
  '.momd',
  '.mom',
  '.sqlite',
  '.db',
  '.realm',
  '.html',
  '.css',
  '.js',
  '.txt',
  '.md',
  '.csv',
  '.bin',
  '.dat',
  '.metallib',
  '.pem',
  '.cer',
  '.der',
]);

function detectAppRootPrefix(reader: BundleReader, format: BundleFormat): string {
  if (format === 'app') {
    return '';
  }
  if (format === 'xcarchive') {
    for (const entry of reader.entries) {
      const m = entry.path.match(/^(Products\/Applications\/[^/]+\.app)\//);
      if (m?.[1]) return `${m[1]}/`;
    }
  }
  for (const entry of reader.entries) {
    const m = entry.path.match(/^(Payload\/[^/]+\.app)\//);
    if (m?.[1]) return `${m[1]}/`;
  }
  for (const entry of reader.entries) {
    const m = entry.path.match(/^([^/]+\.app)\//);
    if (m?.[1]) return `${m[1]}/`;
  }
  return '';
}

function classifyIosEntry(
  relPath: string,
  executableName: string | undefined,
  machoPaths: Set<string>
): FileCategory {
  const lower = relPath.toLowerCase();
  const ext = path.extname(lower);

  if (
    lower.includes('.dsym/') ||
    lower.endsWith('.dsym') ||
    DEBUG_EXTS.has(ext) ||
    lower.endsWith('.js.map')
  ) {
    return 'debug';
  }

  if (
    lower.startsWith('_codesignature/') ||
    lower.includes('/_codesignature/') ||
    lower === 'embedded.mobileprovision' ||
    lower.endsWith('/embedded.mobileprovision') ||
    lower.startsWith('sc_info/') ||
    lower.includes('/sc_info/') ||
    lower === 'pkginfo' ||
    lower.endsWith('/pkginfo')
  ) {
    return 'metadata';
  }

  if (lower.startsWith('plugins/') || lower.includes('.appex/')) {
    return 'extensions';
  }

  if (
    lower.startsWith('frameworks/') ||
    lower.includes('.framework/') ||
    ext === '.dylib'
  ) {
    return 'frameworks';
  }

  if (
    relPath === executableName ||
    (!relPath.includes('/') && machoPaths.has(relPath))
  ) {
    return 'executable';
  }

  if (lower.includes('.lproj/')) {
    return 'localization';
  }

  if (path.basename(lower) === 'assets.car' || ASSET_EXTS.has(ext)) {
    return 'assets';
  }

  if (RESOURCE_EXTS.has(ext) || lower.includes('.storyboardc/') || lower.includes('.mlmodelc/')) {
    return 'resources';
  }

  if (machoPaths.has(relPath)) {
    return 'executable';
  }

  return 'other';
}

function isMachOCandidate(relPath: string, entry: BundleEntry, executableName?: string): boolean {
  if (entry.uncompressedSize < 28) return false;
  if (relPath === executableName) return true;
  const lower = relPath.toLowerCase();
  if (lower.endsWith('.dylib')) return true;

  // Framework main binary: Frameworks/Foo.framework/Foo
  const fwMatch = relPath.match(/([^/]+)\.framework\/([^/]+)$/);
  if (fwMatch && fwMatch[1] === fwMatch[2]) return true;

  // Extension binary inside PlugIns/Widget.appex/<name> (no extension)
  if (lower.includes('.appex/')) {
    const base = path.basename(relPath);
    if (!base.includes('.') && !lower.includes('_codesignature')) return true;
  }

  // Top-level extensionless file in the .app
  if (!relPath.includes('/') && !relPath.includes('.')) return true;

  return false;
}

export interface ParsedIosBundle {
  files: FileEntryReport[];
  ios: IosMetadata;
  entryPathMap: Map<string, string>; // reported path -> reader entry path
  totalCompressed: number;
  totalUncompressed: number;
}

export function parseIosBundle(reader: BundleReader, format: BundleFormat): ParsedIosBundle {
  const appPrefix = detectAppRootPrefix(reader, format);

  // For .xcarchive, scope analysis to the shipped .app inside Products/Applications/
  // so sibling dSYMs/ and BCSymbolMaps/ are not treated as shipped app bloat.
  const scopedEntries: Array<{ entry: BundleEntry; relPath: string }> = [];
  for (const entry of reader.entries) {
    if (appPrefix) {
      if (format === 'xcarchive') {
        if (!entry.path.startsWith(appPrefix)) continue;
        scopedEntries.push({ entry, relPath: entry.path.slice(appPrefix.length) });
      } else {
        // For .ipa, include app contents cleanly with relPath relative to .app; also keep top-level non-app entries if any
        if (entry.path.startsWith(appPrefix)) {
          scopedEntries.push({ entry, relPath: entry.path.slice(appPrefix.length) });
        } else if (
          !entry.path.startsWith('__MACOSX/') &&
          !entry.path.startsWith('Symbols/') &&
          !entry.path.startsWith('BCSymbolMaps/')
        ) {
          scopedEntries.push({ entry, relPath: entry.path });
        }
      }
    } else {
      if (!entry.path.startsWith('__MACOSX/')) {
        scopedEntries.push({ entry, relPath: entry.path });
      }
    }
  }

  // Parse root Info.plist
  let appName: string | undefined;
  let bundleId: string | undefined;
  let version: string | undefined;
  let buildNumber: string | undefined;
  let minOsVersion: string | undefined;
  let executableName: string | undefined;

  const infoPlistEntry = scopedEntries.find((e) => e.relPath === 'Info.plist');
  if (infoPlistEntry) {
    const plistBuf = reader.readBuffer(infoPlistEntry.entry.path);
    const plist = parsePlist(plistBuf);
    if (plist) {
      const str = (k: string): string | undefined =>
        typeof plist[k] === 'string' ? (plist[k] as string) : undefined;
      appName = str('CFBundleDisplayName') ?? str('CFBundleName');
      bundleId = str('CFBundleIdentifier');
      version = str('CFBundleShortVersionString');
      buildNumber = str('CFBundleVersion');
      minOsVersion = str('MinimumOSVersion');
      executableName = str('CFBundleExecutable');
    }
  }

  const binaries: MachOBinaryInfo[] = [];
  const machoPaths = new Set<string>();
  const assetsCars: AssetsCarInfo[] = [];

  for (const { entry, relPath } of scopedEntries) {
    if (path.basename(relPath).toLowerCase() === 'assets.car') {
      try {
        const buf = reader.readBuffer(entry.path);
        assetsCars.push(parseAssetsCar(buf, relPath, entry.compressedSize, entry.uncompressedSize));
      } catch {
        assetsCars.push({
          path: relPath,
          compressedSize: entry.compressedSize,
          uncompressedSize: entry.uncompressedSize,
          bomValid: false,
          blockCount: 0,
          renditionCount: 0,
          namedAssets: [],
          parseNote: 'Failed to read Assets.car contents',
        });
      }
      continue;
    }

    if (isMachOCandidate(relPath, entry, executableName)) {
      try {
        const header = reader.readHeader(entry.path, 64);
        if (header.length >= 28) {
          const beMagic = header.readUInt32BE(0);
          const leMagic = header.readUInt32LE(0);
          const looksMachO =
            beMagic === 0xcafebabe ||
            beMagic === 0xcafebabf ||
            leMagic === 0xfeedfacf ||
            leMagic === 0xcffaedfe ||
            leMagic === 0xfeedface ||
            leMagic === 0xcefaedfe;

          if (looksMachO) {
            const fullBuf = reader.readBuffer(entry.path);
            if (isMachOBuffer(fullBuf)) {
              const parsed = parseMachO(fullBuf, relPath, entry.compressedSize);
              if (parsed) {
                binaries.push(parsed);
                machoPaths.add(relPath);
              }
            }
          }
        }
      } catch {
        // Ignore unreadable binary candidates
      }
    }
  }

  const files: FileEntryReport[] = [];
  const entryPathMap = new Map<string, string>();

  const frameworkMap = new Map<string, IosFrameworkInfo>();
  const extensionMap = new Map<string, IosExtensionInfo>();
  const localeMap = new Map<string, IosLocalizationInfo>();

  let totalCompressed = 0;
  let totalUncompressed = 0;

  for (const { entry, relPath } of scopedEntries) {
    const category = classifyIosEntry(relPath, executableName, machoPaths);
    totalCompressed += entry.compressedSize;
    totalUncompressed += entry.uncompressedSize;

    files.push({
      path: relPath,
      compressedSize: entry.compressedSize,
      uncompressedSize: entry.uncompressedSize,
      category,
    });
    entryPathMap.set(relPath, entry.path);

    // Aggregate frameworks
    const fwMatch = relPath.match(/^((?:.*?\/)?Frameworks\/([^/]+(?:\.framework|\.dylib)))(?:\/|$)/);
    if (fwMatch) {
      const fwPath = fwMatch[1]!;
      const fwName = fwMatch[2]!;
      const existing = frameworkMap.get(fwPath) ?? {
        name: fwName,
        path: fwPath,
        compressedSize: 0,
        uncompressedSize: 0,
      };
      existing.compressedSize += entry.compressedSize;
      existing.uncompressedSize += entry.uncompressedSize;
      frameworkMap.set(fwPath, existing);
    }

    // Aggregate extensions
    const extMatch = relPath.match(/^(PlugIns\/([^/]+\.appex))(?:\/|$)/);
    if (extMatch) {
      const extPath = extMatch[1]!;
      const extName = extMatch[2]!;
      const existing = extensionMap.get(extPath) ?? {
        name: extName,
        path: extPath,
        compressedSize: 0,
        uncompressedSize: 0,
      };
      existing.compressedSize += entry.compressedSize;
      existing.uncompressedSize += entry.uncompressedSize;
      if (relPath === `${extPath}/Info.plist`) {
        try {
          const extPlist = parsePlist(reader.readBuffer(entry.path));
          if (extPlist && typeof extPlist['CFBundleIdentifier'] === 'string') {
            existing.bundleId = extPlist['CFBundleIdentifier'];
          }
        } catch {
          // ignore
        }
      }
      extensionMap.set(extPath, existing);
    }

    // Aggregate localizations
    const locMatch = relPath.match(/(?:^|\/)([^/]+)\.lproj\//);
    if (locMatch) {
      const locale = locMatch[1]!;
      const existing = localeMap.get(locale) ?? {
        locale,
        compressedSize: 0,
        uncompressedSize: 0,
        fileCount: 0,
      };
      existing.compressedSize += entry.compressedSize;
      existing.uncompressedSize += entry.uncompressedSize;
      existing.fileCount += 1;
      localeMap.set(locale, existing);
    }
  }

  // Estimate thinned arm64 download and install sizes by subtracting non-arm64 slices from fat binaries
  let nonArm64InstallBytes = 0;
  let nonArm64DownloadBytes = 0;

  for (const bin of binaries) {
    if (!bin.isFat || bin.architectures.length <= 1) continue;
    const arm64Slice = bin.architectures.find((a) => a.arch === 'arm64' || a.arch === 'arm64e');
    if (!arm64Slice) continue;

    const nonArm64Size = Math.max(0, bin.totalSize - arm64Slice.size);
    const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
    nonArm64InstallBytes += nonArm64Size;
    nonArm64DownloadBytes += Math.round(nonArm64Size * ratio);
  }

  const estimatedArm64DownloadSize = Math.max(0, totalCompressed - nonArm64DownloadBytes);
  const estimatedArm64InstallSize = Math.max(0, totalUncompressed - nonArm64InstallBytes);

  const ios: IosMetadata = {
    appName,
    bundleId,
    version,
    buildNumber,
    minOsVersion,
    executableName,
    appBundlePath: appPrefix ? appPrefix.replace(/\/$/, '') : path.basename(reader.sourcePath),
    binaries: binaries.sort((a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)),
    frameworks: Array.from(frameworkMap.values()).sort(
      (a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)
    ),
    extensions: Array.from(extensionMap.values()).sort(
      (a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)
    ),
    assetsCars: assetsCars
      .map((car) => ({
        ...car,
        namedAssets: [...car.namedAssets].sort((a, b) => a.name.localeCompare(b.name)),
      }))
      .sort((a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)),
    localizations: Array.from(localeMap.values()).sort(
      (a, b) => b.compressedSize - a.compressedSize || a.locale.localeCompare(b.locale)
    ),
    estimatedArm64DownloadSize,
    estimatedArm64InstallSize,
  };

  return {
    files,
    ios,
    entryPathMap,
    totalCompressed,
    totalUncompressed,
  };
}
