import path from 'node:path';
import type { BundleReader } from '../archive/reader.js';
import type {
  AndroidAbiInfo,
  AndroidBucketSize,
  AndroidBundleConfigInfo,
  AndroidManifestInfo,
  AndroidMetadata,
  AndroidNativeLibPackagingInfo,
  AndroidResourceTableInfo,
  DexFileInfo,
  ElfBinaryInfo,
  FileCategory,
  FileEntryReport,
  NativeLibPackagingStatus,
  SkippedCheck,
} from '../types.js';
import { parseArsc } from './arsc.js';
import { parseAxmlManifest } from './axml.js';
import { aggregateDexPackages, parseDex } from './dex.js';
import { extractAbiFromPath, parseElf } from './elf.js';
import {
  parseBundleConfig,
  parseProtoManifest,
  parseProtoResourceTable,
} from './protobuf.js';

const DEBUG_EXTS = new Set(['.map', '.bc', '.a', '.pdb', '.dwp', '.dwo']);
const ALIGNMENT_64BIT_ABIS = new Set(['arm64-v8a', 'x86_64']);

function classifyAndroidEntry(entryPath: string): FileCategory {
  const lower = entryPath.toLowerCase();
  const ext = path.extname(lower);

  // Play Console upload metadata in AABs (e.g., proguard.map, native debug symbols, baseline profiles)
  // is stripped by Google Play and never delivered to user devices.
  if (lower.startsWith('bundle-metadata/')) {
    return 'metadata';
  }
  // R8-obfuscated Java ServiceLoader descriptors (e.g., META-INF/services/n4.a) are not static archives.
  if (
    lower.startsWith('meta-inf/services/') ||
    /^[^/]+\/root\/meta-inf\/services\//.test(lower)
  ) {
    return 'metadata';
  }

  if (DEBUG_EXTS.has(ext) || lower.endsWith('.js.map') || lower.endsWith('.hbc.map')) {
    return 'debug';
  }
  if (lower.endsWith('.dex') || /^[^/]+\/dex\/.*\.dex$/.test(lower)) {
    return 'executable';
  }
  if (lower.endsWith('.so') || /(?:^|\/)lib\/[^/]+\//.test(lower)) {
    return 'frameworks';
  }
  if (
    lower.startsWith('res/') ||
    /^[^/]+\/res\//.test(lower) ||
    lower.startsWith('assets/') ||
    /^[^/]+\/assets\//.test(lower) ||
    lower === 'resources.arsc' ||
    /^[^/]+\/resources\.pb$/.test(lower)
  ) {
    return 'assets';
  }
  if (
    lower.startsWith('meta-inf/') ||
    lower.startsWith('kotlin/') ||
    /^[^/]+\/root\/kotlin\//.test(lower) ||
    lower === 'androidmanifest.xml' ||
    /^[^/]+\/manifest\/androidmanifest\.xml$/.test(lower) ||
    lower === 'bundleconfig.pb'
  ) {
    return 'metadata';
  }
  if (ext === '.properties' || ext === '.json' || ext === '.xml' || ext === '.proto') {
    return 'resources';
  }
  return 'other';
}

export interface ParsedAndroidBundle {
  files: FileEntryReport[];
  android: AndroidMetadata;
  entryPathMap: Map<string, string>;
  totalCompressed: number;
  totalUncompressed: number;
}

export function parseAndroidBundle(
  reader: BundleReader,
  format: 'aab' | 'apk',
  skippedChecks?: SkippedCheck[]
): ParsedAndroidBundle {
  const files: FileEntryReport[] = [];
  const entryPathMap = new Map<string, string>();
  const dexFiles: DexFileInfo[] = [];
  const nativeLibs: ElfBinaryInfo[] = [];
  const abiMap = new Map<string, AndroidAbiInfo>();

  const res: AndroidBucketSize = { compressed: 0, uncompressed: 0, fileCount: 0 };
  const assets: AndroidBucketSize = { compressed: 0, uncompressed: 0, fileCount: 0 };
  const resourcesArsc = { compressed: 0, uncompressed: 0 };
  const kotlin: AndroidBucketSize = { compressed: 0, uncompressed: 0, fileCount: 0 };
  const metaInf: AndroidBucketSize = { compressed: 0, uncompressed: 0, fileCount: 0 };

  let manifest: AndroidManifestInfo | undefined;
  let bundleConfig: AndroidBundleConfigInfo | undefined;
  let resourceTable: AndroidResourceTableInfo | undefined;

  let uncompressedSoCount = 0;
  let compressedSoCount = 0;
  let uncompressedSoBytes = 0;
  let compressedSoBytes = 0;
  let unaligned16KbCount = 0;

  let totalCompressed = 0;
  let totalUncompressed = 0;
  let bundleMetadataCompressed = 0;
  let bundleMetadataUncompressed = 0;

  for (const entry of reader.entries) {
    const p = entry.path;
    const lower = p.toLowerCase();
    const category = classifyAndroidEntry(p);

    totalCompressed += entry.compressedSize;
    totalUncompressed += entry.uncompressedSize;
    if (format === 'aab' && lower.startsWith('bundle-metadata/')) {
      bundleMetadataCompressed += entry.compressedSize;
      bundleMetadataUncompressed += entry.uncompressedSize;
    }

    files.push({
      path: p,
      compressedSize: entry.compressedSize,
      uncompressedSize: entry.uncompressedSize,
      category,
    });
    entryPathMap.set(p, p);

    if (lower.endsWith('.dex')) {
      try {
        const buf = reader.readBuffer(p);
        const dex = parseDex(buf, p, entry.compressedSize);
        if (dex) {
          dexFiles.push(dex);
        } else {
          skippedChecks?.push({
            check: 'android-dex',
            path: p,
            reason: 'Unrecognized or truncated DEX header',
          });
        }
      } catch (err) {
        skippedChecks?.push({
          check: 'android-dex',
          path: p,
          reason: err instanceof Error ? err.message : 'Unable to parse DEX file',
        });
      }
    } else if (lower.endsWith('.so')) {
      const abi = extractAbiFromPath(p);
      const abiEntry = abiMap.get(abi) ?? {
        abi,
        compressedSize: 0,
        uncompressedSize: 0,
        libCount: 0,
      };
      abiEntry.compressedSize += entry.compressedSize;
      abiEntry.uncompressedSize += entry.uncompressedSize;
      abiEntry.libCount += 1;
      abiMap.set(abi, abiEntry);

      const isStoredUncompressed = entry.compressionMethod === 0;
      if (isStoredUncompressed) {
        uncompressedSoCount += 1;
        uncompressedSoBytes += entry.uncompressedSize;
      } else if (entry.compressionMethod > 0) {
        compressedSoCount += 1;
        compressedSoBytes += entry.compressedSize;
      }

      try {
        const buf = reader.readBuffer(p);
        const elf = parseElf(buf, p, entry.compressedSize);
        if (elf) {
          if (entry.compressionMethod >= 0) {
            elf.compressionMethod = entry.compressionMethod;
            elf.isUncompressedInArchive = isStoredUncompressed;
          }
          if (ALIGNMENT_64BIT_ABIS.has(abi) && elf.is16KbAligned === false) {
            unaligned16KbCount += 1;
          }
          nativeLibs.push(elf);
        } else {
          skippedChecks?.push({
            check: 'android-elf',
            path: p,
            reason: 'Unrecognized or truncated ELF binary',
          });
        }
      } catch (err) {
        skippedChecks?.push({
          check: 'android-elf',
          path: p,
          reason: err instanceof Error ? err.message : 'Unable to parse ELF binary',
        });
      }
    } else if (format === 'aab' && lower === 'bundleconfig.pb') {
      try {
        const parsedCfg = parseBundleConfig(reader.readBuffer(p));
        if (parsedCfg) {
          bundleConfig = parsedCfg;
        } else {
          skippedChecks?.push({
            check: 'android-bundle-config',
            path: p,
            reason: 'Unrecognized BundleConfig.pb format',
          });
        }
      } catch (err) {
        skippedChecks?.push({
          check: 'android-bundle-config',
          path: p,
          reason: err instanceof Error ? err.message : 'Unable to decode BundleConfig.pb',
        });
      }
    } else if (
      (format === 'apk' && lower === 'androidmanifest.xml') ||
      (format === 'aab' && lower === 'base/manifest/androidmanifest.xml')
    ) {
      try {
        const buf = reader.readBuffer(p);
        const parsedManifest = format === 'aab' ? parseProtoManifest(buf) : parseAxmlManifest(buf);
        if (parsedManifest) {
          manifest = parsedManifest;
        } else {
          skippedChecks?.push({
            check: 'android-manifest',
            path: p,
            reason: `Unrecognized ${format === 'aab' ? 'protobuf' : 'AXML'} AndroidManifest.xml`,
          });
        }
      } catch (err) {
        skippedChecks?.push({
          check: 'android-manifest',
          path: p,
          reason: err instanceof Error ? err.message : 'Unable to decode AndroidManifest.xml',
        });
      }
    } else if (
      (format === 'apk' && lower === 'resources.arsc') ||
      (format === 'aab' && lower === 'base/resources.pb')
    ) {
      try {
        const buf = reader.readBuffer(p);
        const parsedTable = format === 'aab' ? parseProtoResourceTable(buf) : parseArsc(buf);
        if (parsedTable) {
          resourceTable = parsedTable;
        } else {
          skippedChecks?.push({
            check: 'android-resources',
            path: p,
            reason: `Unrecognized ${format === 'aab' ? 'resources.pb' : 'resources.arsc'} format`,
          });
        }
      } catch (err) {
        skippedChecks?.push({
          check: 'android-resources',
          path: p,
          reason: err instanceof Error ? err.message : 'Unable to decode resource table',
        });
      }
    }

    if (lower.startsWith('res/') || /^[^/]+\/res\//.test(lower)) {
      res.compressed += entry.compressedSize;
      res.uncompressed += entry.uncompressedSize;
      res.fileCount += 1;
    } else if (lower.startsWith('assets/') || /^[^/]+\/assets\//.test(lower)) {
      assets.compressed += entry.compressedSize;
      assets.uncompressed += entry.uncompressedSize;
      assets.fileCount += 1;
    } else if (lower === 'resources.arsc' || /^[^/]+\/resources\.pb$/.test(lower)) {
      resourcesArsc.compressed += entry.compressedSize;
      resourcesArsc.uncompressed += entry.uncompressedSize;
    } else if (lower.startsWith('kotlin/') || /^[^/]+\/root\/kotlin\//.test(lower)) {
      kotlin.compressed += entry.compressedSize;
      kotlin.uncompressed += entry.uncompressedSize;
      kotlin.fileCount += 1;
    } else if (lower.startsWith('meta-inf/')) {
      metaInf.compressed += entry.compressedSize;
      metaInf.uncompressed += entry.uncompressedSize;
      metaInf.fileCount += 1;
    }
  }

  const abis = Array.from(abiMap.values()).sort(
    (a, b) => b.compressedSize - a.compressedSize || a.abi.localeCompare(b.abi)
  );

  // Pick primary ABI (prefer arm64-v8a if present, otherwise largest ABI)
  const primaryAbiInfo = abis.find((a) => a.abi === 'arm64-v8a') ?? abis[0];
  let nonPrimaryAbiCompressed = 0;
  let nonPrimaryAbiUncompressed = 0;
  if (primaryAbiInfo && abis.length > 1) {
    for (const abi of abis) {
      if (abi.abi !== primaryAbiInfo.abi) {
        nonPrimaryAbiCompressed += abi.compressedSize;
        nonPrimaryAbiUncompressed += abi.uncompressedSize;
      }
    }
  }

  // For AAB, Google Play strips BUNDLE-METADATA/** (upload-only metadata such as proguard.map)
  // and splits APKs per ABI automatically unless BundleConfig disables ABI splits;
  // for APK, every user downloads all ABIs.
  const canSplitAbi = format === 'aab' && bundleConfig?.abiSplitEnabled !== false;
  const userDownloadBase =
    format === 'aab' ? Math.max(0, totalCompressed - bundleMetadataCompressed) : totalCompressed;
  const userInstallBase =
    format === 'aab' ? Math.max(0, totalUncompressed - bundleMetadataUncompressed) : totalUncompressed;
  const estimatedPrimaryAbiDownloadSize = canSplitAbi
    ? Math.max(0, userDownloadBase - nonPrimaryAbiCompressed)
    : userDownloadBase;
  const estimatedPrimaryAbiInstallSize = canSplitAbi
    ? Math.max(0, userInstallBase - nonPrimaryAbiUncompressed)
    : userInstallBase;

  const sortedDexFiles = dexFiles.sort(
    (a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)
  );
  const dexPackages = aggregateDexPackages(sortedDexFiles);

  let nativeLibPackaging: AndroidNativeLibPackagingInfo | undefined;
  if (nativeLibs.length > 0 || manifest?.extractNativeLibs !== undefined) {
    let status: NativeLibPackagingStatus = 'unknown';
    if (manifest?.extractNativeLibs === true && uncompressedSoCount > 0) {
      status = 'uncompressed-with-extract-true';
    } else if (manifest?.extractNativeLibs === false && compressedSoCount > 0) {
      status = 'compressed-with-extract-false';
    } else if (manifest?.extractNativeLibs !== undefined) {
      status = 'ok';
    }
    nativeLibPackaging = {
      ...(manifest?.extractNativeLibs !== undefined
        ? { extractNativeLibs: manifest.extractNativeLibs }
        : {}),
      uncompressedCount: uncompressedSoCount,
      compressedCount: compressedSoCount,
      uncompressedBytes: uncompressedSoBytes,
      compressedBytes: compressedSoBytes,
      unaligned16KbCount,
      status,
    };
  }

  const android: AndroidMetadata = {
    format,
    ...(manifest ? { manifest } : {}),
    ...(bundleConfig ? { bundleConfig } : {}),
    ...(resourceTable ? { resourceTable } : {}),
    dexFiles: sortedDexFiles,
    ...(dexPackages.length > 0 ? { dexPackages } : {}),
    totalDexMethods: sortedDexFiles.reduce((acc, d) => acc + d.methodIdsSize, 0),
    totalDexStrings: sortedDexFiles.reduce((acc, d) => acc + d.stringIdsSize, 0),
    totalDexTypes: sortedDexFiles.reduce((acc, d) => acc + d.typeIdsSize, 0),
    totalDexClasses: sortedDexFiles.reduce((acc, d) => acc + d.classDefsSize, 0),
    multidexCount: sortedDexFiles.length,
    nativeLibs: nativeLibs.sort(
      (a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)
    ),
    ...(nativeLibPackaging ? { nativeLibPackaging } : {}),
    abis,
    res,
    assets,
    resourcesArsc,
    kotlin,
    metaInf,
    estimatedPrimaryAbiDownloadSize,
    estimatedPrimaryAbiInstallSize,
    primaryAbi: primaryAbiInfo?.abi,
  };

  return {
    files,
    android,
    entryPathMap,
    totalCompressed,
    totalUncompressed,
  };
}
