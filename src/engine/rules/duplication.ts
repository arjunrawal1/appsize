import path from 'node:path';
import { UnsupportedCompressionMethodError } from '../../archive/zip.js';
import type { FileEntryReport, FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';
import { findSafariWebExtensionContainers, getIosBundleContainer } from './ios-bundle-helpers.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';

const LOOSE_ASSET_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.heic',
  '.heif',
  '.pdf',
  '.svg',
  '.ttf',
  '.otf',
]);

function normalizeLooseAssetBaseName(filePath: string): string {
  const base = path.posix.basename(filePath);
  const ext = path.posix.extname(base);
  const withoutExt = base.slice(0, base.length - ext.length);
  return withoutExt
    .replace(/~(?:iphone|ipad)$/i, '')
    .replace(/@[123]x$/i, '')
    .toLowerCase();
}

function isSystemGeneratedLooseIcon(normalizedName: string): boolean {
  // Xcode/actool intentionally emits loose AppIcon*.png and LaunchImage*.png outside Assets.car
  return normalizedName.startsWith('appicon') || normalizedName.startsWith('launchimage');
}

function isFrameworkLayerAsset(filePath: string, hasFlutter: boolean, hasRn: boolean): boolean {
  const lower = filePath.toLowerCase();
  if (hasFlutter && /(?:^|\/)flutter_assets\//.test(lower)) {
    return true;
  }
  if (hasRn && (lower.startsWith('assets/') || /^[^/]+\/assets\//.test(lower))) {
    // Exclude the main JS/Hermes bundles themselves
    if (lower.endsWith('.bundle') || lower.endsWith('.jsbundle') || lower.endsWith('.hbc')) {
      return false;
    }
    return true;
  }
  return false;
}

function isNativeLayerAsset(filePath: string, platform: 'ios' | 'android'): boolean {
  const lower = filePath.toLowerCase();
  if (platform === 'android') {
    return lower.startsWith('res/') || /^[^/]+\/res\//.test(lower);
  }
  // iOS native layer: loose files outside flutter_assets/, assets/, Frameworks/, PlugIns/, _CodeSignature/
  return (
    !/(?:^|\/)flutter_assets\//.test(lower) &&
    !lower.startsWith('assets/') &&
    !lower.startsWith('frameworks/') &&
    !lower.startsWith('plugins/') &&
    !lower.startsWith('_codesignature/')
  );
}

export const duplicateFrameworksInExtensionsRule: Rule = {
  meta: {
    id: 'duplication/duplicate-frameworks-in-extensions',
    shortName: 'duplicate-frameworks-in-extensions',
    aliases: ['duplicate-frameworks'],
    pillar: 'Duplication',
    tier: 1,
    tierPriority: 20,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'duplication', 'frameworks', 'extensions'],
    title: 'Frameworks duplicated inside app extensions',
    summary: 'Same .framework embedded in both Frameworks/ and PlugIns/*.appex/Frameworks/.',
    rationale:
      'Copying shared dynamic frameworks into both the host app and app extensions multiplies binary size unnecessarily because extensions can load shared frameworks from the parent app via @rpath.',
    detection:
      'Groups embedded frameworks by name across Frameworks/ and PlugIns/*.appex/Frameworks/ and claims redundant extension copies.',
    remediation:
      'Link extensions with @rpath pointing to ../../Frameworks and set "Do Not Embed" on shared frameworks in app extension targets.',
    fixKind: 'deduplication',
    docs: `${DOCS_BASE}#duplicationduplicate-frameworks-in-extensions`,
  },
  run(ctx) {
    if (!ctx.ios || ctx.ios.frameworks.length < 2) return null;

    const byName = new Map<string, typeof ctx.ios.frameworks>();
    for (const fw of ctx.ios.frameworks) {
      const list = byName.get(fw.name) ?? [];
      list.push(fw);
      byName.set(fw.name, list);
    }

    const duplicateFwPrefixes: string[] = [];
    const duplicateFwNames = new Set<string>();

    for (const group of byName.values()) {
      if (group.length < 2) continue;
      const sorted = [...group].sort(
        (a, b) => a.path.length - b.path.length || a.path.localeCompare(b.path)
      );
      for (let i = 1; i < sorted.length; i++) {
        const dup = sorted[i]!;
        if (ctx.isFileIgnored(dup.path)) continue;
        duplicateFwPrefixes.push(dup.path);
        duplicateFwNames.add(dup.name);
      }
    }

    if (duplicateFwPrefixes.length === 0) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const matchedPrefix = duplicateFwPrefixes.find(
        (prefix) => file.path === prefix || file.path.startsWith(`${prefix}/`)
      );
      if (!matchedPrefix) continue;

      files.push({
        path: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
        detail: `duplicate of ${matchedPrefix.split('/').pop()}`,
      });
      claims.push({
        filePath: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
      });
    }

    if (files.length === 0) return null;

    const sortedNames = Array.from(duplicateFwNames).sort();
    return {
      title: `${duplicateFwPrefixes.length} framework${duplicateFwPrefixes.length === 1 ? '' : 's'} duplicated inside app extensions`,
      description:
        'Embedded frameworks are copied into both the host app (`Frameworks/`) and one or more `.appex` extensions (`PlugIns/*.appex/Frameworks/`).',
      evidence: {
        duplicateFrameworkCount: duplicateFwPrefixes.length,
        frameworkNames: sortedNames,
      },
      fix: {
        kind: 'deduplication',
        summary:
          'Link extensions with `@rpath` pointing to `../../Frameworks` and set "Do Not Embed" on shared frameworks in app extension targets.',
        steps: [
          'In each `.appex` target Build Settings, add `@executable_path/../../Frameworks` to `LD_RUNPATH_SEARCH_PATHS`.',
          'Under General -> Frameworks and Libraries for the extension target, switch shared frameworks to "Do Not Embed".',
          'Keep the framework embedded once in the host app target.',
        ],
      },
      files,
      claims,
    };
  },
};

export const rnFlutterCrossLayerAssetsRule: Rule = {
  meta: {
    id: 'duplication/rn-flutter-cross-layer-assets',
    shortName: 'rn-flutter-cross-layer-assets',
    pillar: 'Duplication',
    tier: 1,
    tierPriority: 35,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['duplication', 'flutter', 'react-native', 'assets', 'sha256'],
    title: 'Cross-layer duplicate assets between RN/Flutter and native bundle',
    summary: 'Byte-identical assets duplicated between flutter_assets/ or RN assets/ and native res/.app.',
    rationale:
      'Cross-platform apps often bundle the same images or fonts in both the Flutter/React Native asset bundle and the native Android `res/` or iOS `.app` layer, doubling their footprint.',
    detection:
      'When Flutter or React Native is detected, lazily hashes size-matching files across framework-layer (`flutter_assets/` or `assets/`) and native-layer (`res/` or `.app` root) paths and flags SHA-256 identical pairs.',
    remediation:
      'Keep each shared asset in a single layer (load via Flutter/RN asset bridge or native resource) instead of bundling identical copies in both.',
    fixKind: 'deduplication',
    docs: `${DOCS_BASE}#duplicationrn-flutter-cross-layer-assets`,
  },
  run(ctx) {
    const hasFlutter = Boolean(ctx.flutter?.detected);
    const hasRn = Boolean(ctx.reactNative?.detected);
    if (!hasFlutter && !hasRn) return null;

    const minBytes = ctx.config.thresholds.duplicateMinBytes;
    const fwBySize = new Map<number, FileEntryReport[]>();
    const nativeBySize = new Map<number, FileEntryReport[]>();

    for (const file of ctx.files) {
      if (file.uncompressedSize < minBytes) continue;
      if (ctx.isFileIgnored(file.path) || ctx.ledger.isWholeFileClaimed(file.path)) continue;

      if (isFrameworkLayerAsset(file.path, hasFlutter, hasRn)) {
        const list = fwBySize.get(file.uncompressedSize) ?? [];
        list.push(file);
        fwBySize.set(file.uncompressedSize, list);
      } else if (isNativeLayerAsset(file.path, ctx.platform)) {
        const list = nativeBySize.get(file.uncompressedSize) ?? [];
        list.push(file);
        nativeBySize.set(file.uncompressedSize, list);
      }
    }

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    const pairs: Array<{ frameworkPath: string; nativePath: string }> = [];

    for (const [size, fwList] of fwBySize.entries()) {
      const natList = nativeBySize.get(size);
      if (!natList || natList.length === 0) continue;

      const natByHash = new Map<string, FileEntryReport[]>();
      for (const nf of natList) {
        const readerPath = ctx.entryPathMap.get(nf.path);
        if (!readerPath) continue;
        try {
          const digest = nf.sha256 ?? ctx.reader.hashEntry(readerPath);
          nf.sha256 = digest;
          const arr = natByHash.get(digest) ?? [];
          arr.push(nf);
          natByHash.set(digest, arr);
        } catch (err) {
          if (err instanceof UnsupportedCompressionMethodError) {
            ctx.addSkippedCheck({
              check: 'duplication/rn-flutter-cross-layer-assets',
              path: nf.path,
              reason: err.message,
            });
          }
        }
      }

      for (const ff of fwList) {
        const readerPath = ctx.entryPathMap.get(ff.path);
        if (!readerPath) continue;
        let digest: string;
        try {
          digest = ff.sha256 ?? ctx.reader.hashEntry(readerPath);
          ff.sha256 = digest;
        } catch (err) {
          if (err instanceof UnsupportedCompressionMethodError) {
            ctx.addSkippedCheck({
              check: 'duplication/rn-flutter-cross-layer-assets',
              path: ff.path,
              reason: err.message,
            });
          }
          continue;
        }
        const matches = natByHash.get(digest);
        if (!matches || matches.length === 0) continue;

        const canonicalNative = [...matches].sort((a, b) => a.path.localeCompare(b.path))[0]!;
        if (ctx.ledger.isWholeFileClaimed(ff.path)) continue;

        pairs.push({ frameworkPath: ff.path, nativePath: canonicalNative.path });
        files.push({
          path: ff.path,
          downloadBytes: ff.compressedSize,
          installBytes: ff.uncompressedSize,
          detail: `identical to native ${canonicalNative.path}`,
        });
        claims.push({
          filePath: ff.path,
          downloadBytes: ff.compressedSize,
          installBytes: ff.uncompressedSize,
        });
      }
    }

    if (files.length === 0) return null;

    const frameworkName = hasFlutter && hasRn ? 'Flutter/React Native' : hasFlutter ? 'Flutter' : 'React Native';
    return {
      title: `${files.length} asset${files.length === 1 ? '' : 's'} duplicated between ${frameworkName} and native bundle`,
      description:
        `Byte-identical assets are bundled in both the ${frameworkName} asset directory and native platform resources.`,
      evidence: {
        duplicateCount: files.length,
        framework: frameworkName,
        samplePairs: pairs.slice(0, 10),
      },
      fix: {
        kind: 'deduplication',
        summary:
          `Remove redundant copies so each shared asset lives in either ${frameworkName} assets or native resources, not both.`,
        steps: [
          'Inspect each duplicated asset pair with `appsize why duplication/rn-flutter-cross-layer-assets <bundle>`.',
          hasFlutter
            ? 'Remove duplicate assets from `pubspec.yaml` `flutter.assets` if already served natively, or load native splash/icons from a single source.'
            : 'Remove duplicate static assets copied into both Metro `assets/` and native Xcode Copy Bundle Resources / Android `res/`.',
        ],
      },
      files,
      claims,
    };
  },
};

export const duplicateFilesRule: Rule = {
  meta: {
    id: 'duplication/duplicate-files',
    shortName: 'duplicate-files',
    pillar: 'Duplication',
    tier: 1,
    tierPriority: 40,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['duplication', 'assets', 'sha256'],
    title: 'Byte-identical duplicate files detected by SHA-256',
    summary: 'Identical files (>= 1 KB) bundled multiple times across the archive.',
    rationale:
      'Byte-identical files copied into multiple directories (such as host app and extensions or duplicated asset folders) directly waste both download and install bytes.',
    detection:
      'Groups files with identical uncompressed size >= thresholds.duplicateMinBytes (default 1 KB), lazily hashes candidate groups via SHA-256, and claims redundant copies.',
    remediation:
      'Deduplicate shared assets into a single shared resource bundle or remove redundant packaging steps.',
    fixKind: 'deduplication',
    docs: `${DOCS_BASE}#duplicationduplicate-files`,
  },
  run(ctx) {
    const minBytes = ctx.config.thresholds.duplicateMinBytes;
    const bySize = new Map<number, FileEntryReport[]>();

    for (const file of ctx.files) {
      if (file.uncompressedSize < minBytes) continue;
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;
      const list = bySize.get(file.uncompressedSize) ?? [];
      list.push(file);
      bySize.set(file.uncompressedSize, list);
    }

    const byHash = new Map<string, FileEntryReport[]>();
    for (const candidates of bySize.values()) {
      if (candidates.length < 2) continue;
      for (const file of candidates) {
        const readerPath = ctx.entryPathMap.get(file.path);
        if (!readerPath) continue;
        try {
          const digest = file.sha256 ?? ctx.reader.hashEntry(readerPath);
          file.sha256 = digest;
          const group = byHash.get(digest) ?? [];
          group.push(file);
          byHash.set(digest, group);
        } catch (err) {
          if (err instanceof UnsupportedCompressionMethodError) {
            ctx.addSkippedCheck({
              check: 'duplication/duplicate-files',
              path: file.path,
              reason: err.message,
            });
          }
        }
      }
    }

    let duplicateGroupCount = 0;
    let totalWastedDownload = 0;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    const sortedHashes = Array.from(byHash.keys()).sort();
    for (const digest of sortedHashes) {
      const group = byHash.get(digest)!;
      if (group.length < 2) continue;

      const sorted = [...group].sort((a, b) => a.path.localeCompare(b.path));
      const canonical = sorted[0]!;
      let groupAdded = false;

      for (let i = 1; i < sorted.length; i++) {
        const dup = sorted[i]!;
        // Skip files already removed at Tier 1 (e.g. duplicate-frameworks-in-extensions or cross-layer)
        if (ctx.ledger.isWholeFileClaimed(dup.path)) continue;

        groupAdded = true;
        totalWastedDownload += dup.compressedSize;
        files.push({
          path: dup.path,
          downloadBytes: dup.compressedSize,
          installBytes: dup.uncompressedSize,
          detail: `identical to ${canonical.path}`,
        });
        claims.push({
          filePath: dup.path,
          downloadBytes: dup.compressedSize,
          installBytes: dup.uncompressedSize,
        });
      }

      if (groupAdded) {
        duplicateGroupCount += 1;
      }
    }

    if (files.length === 0 || duplicateGroupCount === 0) return null;

    return {
      severityOverride: totalWastedDownload >= 512 * 1024 ? 'error' : 'warn',
      title: `${files.length} duplicate file${files.length === 1 ? '' : 's'} across ${duplicateGroupCount} SHA-256 group${duplicateGroupCount === 1 ? '' : 's'}`,
      description:
        'Identical files are bundled multiple times (often shared assets or libraries copied into both the main app and extensions/modules).',
      evidence: {
        duplicateFileCount: files.length,
        duplicateGroupCount,
        minBytes,
      },
      fix: {
        kind: 'deduplication',
        summary:
          'Deduplicate shared assets into a single shared resource bundle/framework or remove redundant Copy Bundle Resources build phases.',
        steps: [
          'Inspect each duplicate group using `appsize why duplication/duplicate-files <bundle>`.',
          'Keep a single canonical copy in a shared framework or resource bundle and load it by reference from secondary targets.',
        ],
      },
      files,
      claims,
    };
  },
};

export const duplicateAssetsCarAndLooseRule: Rule = {
  meta: {
    id: 'duplication/duplicate-assets-car-and-loose',
    shortName: 'duplicate-assets-car-and-loose',
    pillar: 'Duplication',
    tier: 1,
    tierPriority: 45,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'duplication', 'assets', 'assets-car'],
    title: 'Loose image/font files duplicate compiled Assets.car assets',
    summary: 'Loose image/font file duplicating a named asset already compiled into Assets.car.',
    rationale:
      'Including an image or font in both `.xcassets` (compiled into `Assets.car`) and Copy Bundle Resources ships two copies of the same asset inside the app.',
    detection:
      'Matches normalized basenames of loose image/font files against named renditions inside the same bundle container\'s `Assets.car` (excluding Xcode-generated `AppIcon*`/`LaunchImage*` files and Safari Web Extension `.appex` containers with `manifest.json`).',
    remediation:
      'Remove the loose duplicate file from Copy Bundle Resources and load it from the Asset Catalog via `UIImage(named:)` / `Image(...)`.',
    fixKind: 'deduplication',
    docs: `${DOCS_BASE}#duplicationduplicate-assets-car-and-loose`,
  },
  run(ctx) {
    if (!ctx.ios || ctx.ios.assetsCars.length === 0) return null;

    const carAssetsByContainer = new Map<string, Map<string, string>>(); // container -> (normalized name -> car path)
    for (const car of ctx.ios.assetsCars) {
      if (!car.bomValid) continue;
      const container = getIosBundleContainer(car.path);
      let containerMap = carAssetsByContainer.get(container);
      for (const r of car.namedAssets) {
        const norm = r.name.trim().toLowerCase();
        if (!norm || isSystemGeneratedLooseIcon(norm)) continue;
        if (!containerMap) {
          containerMap = new Map<string, string>();
          carAssetsByContainer.set(container, containerMap);
        }
        if (!containerMap.has(norm)) {
          containerMap.set(norm, car.path);
        }
      }
    }

    if (carAssetsByContainer.size === 0) return null;

    const safariWebExtensions = findSafariWebExtensionContainers(ctx.files);
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    const matchedNames = new Set<string>();

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path) || ctx.ledger.isWholeFileClaimed(file.path)) continue;
      const ext = path.extname(file.path.toLowerCase());
      if (!LOOSE_ASSET_EXTS.has(ext)) continue;

      const container = getIosBundleContainer(file.path);
      if (safariWebExtensions.has(container)) continue;

      const carAssetNames = carAssetsByContainer.get(container);
      if (!carAssetNames) continue;

      const normName = normalizeLooseAssetBaseName(file.path);
      if (!normName || isSystemGeneratedLooseIcon(normName)) continue;

      const carPath = carAssetNames.get(normName);
      if (!carPath) continue;

      matchedNames.add(normName);
      files.push({
        path: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
        detail: `also compiled into ${carPath}`,
      });
      claims.push({
        filePath: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `${files.length} loose file${files.length === 1 ? '' : 's'} duplicate compiled Assets.car assets`,
      description:
        'Loose image or font files share the exact asset name of renditions already compiled into `Assets.car`, indicating the same asset is packaged twice.',
      evidence: {
        duplicateCount: files.length,
        assetNames: Array.from(matchedNames).sort(),
      },
      fix: {
        kind: 'deduplication',
        summary:
          'Remove the loose duplicate files from Copy Bundle Resources and reference them exclusively via `Assets.car`.',
        steps: [
          'Open Build Phases -> Copy Bundle Resources in Xcode and remove loose files already present in `.xcassets`.',
          'Ensure code loads these assets via `UIImage(named:)` / SwiftUI `Image(...)` rather than `Bundle.main.path(forResource:)`.',
        ],
      },
      files,
      claims,
    };
  },
};

export const DUPLICATION_RULES: Rule[] = [
  duplicateFrameworksInExtensionsRule,
  rnFlutterCrossLayerAssetsRule,
  duplicateFilesRule,
  duplicateAssetsCarAndLooseRule,
];
