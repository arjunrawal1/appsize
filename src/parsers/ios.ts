import path from 'node:path';
import type { BundleEntry, BundleReader } from '../archive/reader.js';
import type {
  AssetsCarInfo,
  BundleFormat,
  FileCategory,
  FileEntryReport,
  IosAssetsCarThinningSavings,
  IosExtensionInfo,
  IosFrameworkInfo,
  IosLocalizationInfo,
  IosMetadata,
  MachOArchInfo,
  MachOBinaryInfo,
  ProvisioningProfileInfo,
  SkippedCheck,
} from '../types.js';
import { parseAssetsCar } from './assets-car.js';
import { parsePlist } from './bplist.js';
import { isMachOBuffer, parseMachO } from './macho.js';
import { parseMobileProvision } from './mobileprovision.js';

const FAIRPLAY_ENCRYPTED_DEFLATE_RATIO = 0.97;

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

function selectTargetSlice(bin: MachOBinaryInfo, thinFor: string): MachOArchInfo | undefined {
  const nonSim = bin.architectures.filter((a) => !a.isSimulatorOrLegacy);
  if (thinFor === 'arm64e') {
    return (
      nonSim.find((a) => a.arch === 'arm64e') ??
      nonSim.find((a) => a.arch === 'arm64') ??
      nonSim[0]
    );
  }
  return (
    nonSim.find((a) => a.arch === 'arm64') ??
    nonSim.find((a) => a.arch === 'arm64e') ??
    nonSim[0]
  );
}

function estimateAssetsCarThinning(
  assetsCars: AssetsCarInfo[],
  thinFor: string
): IosAssetsCarThinningSavings {
  if (thinFor === 'universal') {
    return { downloadBytes: 0, installBytes: 0 };
  }

  let totalInstall = 0;
  let totalDownload = 0;

  for (const car of assetsCars) {
    if (!car.bomValid || car.namedAssets.length === 0) continue;

    // Track assets that already provide a @3x iPhone/universal rendition so @2x can be thinned
    const assetsWith3x = new Set<string>();
    for (const r of car.namedAssets) {
      if (r.thinningBucket === 'iphone-3x') {
        assetsWith3x.add(r.name);
      }
    }

    let carThinnedInstall = 0;
    for (const r of car.namedAssets) {
      const sz = r.size ?? 0;
      if (sz <= 0 || !r.thinningBucket) continue;

      const shouldThin =
        r.thinningBucket === '1x-legacy' ||
        r.thinningBucket === 'ipad' ||
        r.thinningBucket === 'watch' ||
        r.thinningBucket === 'tv' ||
        r.thinningBucket === 'mac' ||
        (r.thinningBucket === 'iphone-2x' && assetsWith3x.has(r.name));

      if (shouldThin) {
        carThinnedInstall += sz;
      }
    }

    if (carThinnedInstall > 0) {
      const clampedInstall = Math.min(car.uncompressedSize, carThinnedInstall);
      const ratio = car.uncompressedSize > 0 ? car.compressedSize / car.uncompressedSize : 1;
      const clampedDownload = Math.min(car.compressedSize, Math.round(clampedInstall * ratio));
      totalInstall += clampedInstall;
      totalDownload += clampedDownload;
    }
  }

  return {
    downloadBytes: totalDownload,
    installBytes: totalInstall,
  };
}

export interface ParseIosBundleOptions {
  fairplayEstimate?: boolean;
  thinFor?: string;
  skippedChecks?: SkippedCheck[];
}

export interface ParsedIosBundle {
  files: FileEntryReport[];
  ios: IosMetadata;
  entryPathMap: Map<string, string>; // reported path -> reader entry path
  totalCompressed: number;
  totalUncompressed: number;
}

export function parseIosBundle(
  reader: BundleReader,
  format: BundleFormat,
  options: ParseIosBundleOptions = {}
): ParsedIosBundle {
  const fairplayEstimate = options.fairplayEstimate ?? true;
  const thinFor = (options.thinFor ?? 'arm64').toLowerCase();
  const skippedChecks = options.skippedChecks;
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
    try {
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
    } catch (err) {
      skippedChecks?.push({
        check: 'ios/info-plist',
        path: infoPlistEntry.relPath,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // Parse embedded.mobileprovision if present
  let provisioningProfile: ProvisioningProfileInfo | undefined;
  const provEntry = scopedEntries.find(
    (e) => e.relPath.toLowerCase() === 'embedded.mobileprovision'
  );
  if (provEntry) {
    try {
      const provBuf = reader.readBuffer(provEntry.entry.path);
      const parsedProv = parseMobileProvision(provBuf, provEntry.relPath);
      if (parsedProv) {
        provisioningProfile = parsedProv;
      } else {
        skippedChecks?.push({
          check: 'ios/mobileprovision',
          path: provEntry.relPath,
          reason: 'Could not extract XML plist from embedded.mobileprovision',
        });
      }
    } catch (err) {
      skippedChecks?.push({
        check: 'ios/mobileprovision',
        path: provEntry.relPath,
        reason: err instanceof Error ? err.message : String(err),
      });
    }
  }

  const binaries: MachOBinaryInfo[] = [];
  const machoPaths = new Set<string>();
  const assetsCars: AssetsCarInfo[] = [];

  for (const { entry, relPath } of scopedEntries) {
    if (path.basename(relPath).toLowerCase() === 'assets.car') {
      try {
        const buf = reader.readBuffer(entry.path);
        const carInfo = parseAssetsCar(buf, relPath, entry.compressedSize, entry.uncompressedSize);
        assetsCars.push(carInfo);
        if (!carInfo.bomValid) {
          skippedChecks?.push({
            check: 'ios/assets-car',
            path: relPath,
            reason: carInfo.parseNote ?? 'Invalid Assets.car container',
          });
        } else if ((carInfo.unparsedRenditionCount ?? 0) > 0) {
          skippedChecks?.push({
            check: 'ios/assets-car',
            path: relPath,
            reason:
              carInfo.parseNote ??
              `Skipped ${carInfo.unparsedRenditionCount} unrecognized rendition record(s)`,
          });
        }
      } catch (err) {
        const reason = err instanceof Error ? err.message : 'Failed to read Assets.car contents';
        assetsCars.push({
          path: relPath,
          compressedSize: entry.compressedSize,
          uncompressedSize: entry.uncompressedSize,
          bomValid: false,
          blockCount: 0,
          renditionCount: 0,
          namedAssets: [],
          parseNote: reason,
        });
        skippedChecks?.push({
          check: 'ios/assets-car',
          path: relPath,
          reason,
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
              } else {
                skippedChecks?.push({
                  check: 'ios/macho',
                  path: relPath,
                  reason: 'Recognized Mach-O magic but failed to decode slices',
                });
              }
            }
          }
        }
      } catch (err) {
        skippedChecks?.push({
          check: 'ios/macho',
          path: relPath,
          reason: err instanceof Error ? err.message : String(err),
        });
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
          // ignore unreadable extension Info.plist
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

  // 1. Estimate thinned Mach-O slice removal (subtracting non-target / simulator slices)
  let nonArm64InstallBytes = 0;
  let nonArm64DownloadBytes = 0;

  if (thinFor !== 'universal') {
    for (const bin of binaries) {
      if (!bin.isFat || bin.architectures.length <= 1) continue;
      const targetSlice = selectTargetSlice(bin, thinFor);
      if (!targetSlice) continue;

      const nonArm64Size = Math.max(0, bin.totalSize - targetSlice.size);
      const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
      nonArm64InstallBytes += nonArm64Size;
      nonArm64DownloadBytes += Math.round(nonArm64Size * ratio);
    }
  }

  // 2. Estimate Assets.car scale/idiom thinning savings
  const estimatedAssetsCarThinningSavings = estimateAssetsCarThinning(assetsCars, thinFor);

  // 3. Estimate FairPlay __TEXT encryption overhead for unencrypted iOS builds
  let isEncrypted = false;
  let fairplayOverheadBytes = 0;

  for (const bin of binaries) {
    const survivingSlices =
      thinFor === 'universal'
        ? bin.architectures
        : (() => {
            const target = selectTargetSlice(bin, thinFor);
            return target ? [target] : bin.architectures.slice(0, 1);
          })();

    const currentRatio = bin.totalSize > 0 ? Math.min(1, bin.compressedSize / bin.totalSize) : 1;

    for (const slice of survivingSlices) {
      if (slice.encryption?.isEncrypted) {
        isEncrypted = true;
        continue;
      }
      if (!fairplayEstimate) continue;

      const encryptableText = slice.encryptedTextBytes ?? 0;
      if (encryptableText > 0 && currentRatio < FAIRPLAY_ENCRYPTED_DEFLATE_RATIO) {
        fairplayOverheadBytes += Math.round(
          encryptableText * (FAIRPLAY_ENCRYPTED_DEFLATE_RATIO - currentRatio)
        );
      }
    }
  }

  const estimatedRawArm64DownloadSize = Math.max(
    0,
    totalCompressed - nonArm64DownloadBytes - estimatedAssetsCarThinningSavings.downloadBytes
  );
  const estimatedArm64DownloadSize = estimatedRawArm64DownloadSize + fairplayOverheadBytes;
  const estimatedArm64InstallSize = Math.max(
    0,
    totalUncompressed - nonArm64InstallBytes - estimatedAssetsCarThinningSavings.installBytes
  );
  const fairplayEstimateApplied = fairplayEstimate && fairplayOverheadBytes > 0;

  const ios: IosMetadata = {
    ...(appName !== undefined ? { appName } : {}),
    ...(bundleId !== undefined ? { bundleId } : {}),
    ...(version !== undefined ? { version } : {}),
    ...(buildNumber !== undefined ? { buildNumber } : {}),
    ...(minOsVersion !== undefined ? { minOsVersion } : {}),
    ...(executableName !== undefined ? { executableName } : {}),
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
        namedAssets: [...car.namedAssets].sort(
          (a, b) =>
            (b.size ?? 0) - (a.size ?? 0) ||
            a.name.localeCompare(b.name) ||
            (a.scale ?? 0) - (b.scale ?? 0) ||
            (a.idiom ?? '').localeCompare(b.idiom ?? '') ||
            (a.appearance ?? '').localeCompare(b.appearance ?? '')
        ),
      }))
      .sort((a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)),
    localizations: Array.from(localeMap.values()).sort(
      (a, b) => b.compressedSize - a.compressedSize || a.locale.localeCompare(b.locale)
    ),
    ...(provisioningProfile ? { provisioningProfile } : {}),
    isEncrypted,
    fairplayEstimateApplied,
    fairplayOverheadBytes,
    estimatedRawArm64DownloadSize,
    estimatedAssetsCarThinningSavings,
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
