import path from 'node:path';
import type { BundleReader } from '../archive/reader.js';
import type {
  AndroidAbiInfo,
  AndroidBucketSize,
  AndroidMetadata,
  DexFileInfo,
  ElfBinaryInfo,
  FileCategory,
  FileEntryReport,
} from '../types.js';
import { parseDexHeader } from './dex.js';
import { extractAbiFromPath, parseElf } from './elf.js';

const DEBUG_EXTS = new Set(['.map', '.bc', '.a', '.pdb', '.dwp', '.dwo']);

function classifyAndroidEntry(entryPath: string): FileCategory {
  const lower = entryPath.toLowerCase();
  const ext = path.extname(lower);

  if (DEBUG_EXTS.has(ext) || lower.endsWith('.js.map')) {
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
  format: 'aab' | 'apk'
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

  let totalCompressed = 0;
  let totalUncompressed = 0;

  for (const entry of reader.entries) {
    const p = entry.path;
    const lower = p.toLowerCase();
    const category = classifyAndroidEntry(p);

    totalCompressed += entry.compressedSize;
    totalUncompressed += entry.uncompressedSize;

    files.push({
      path: p,
      compressedSize: entry.compressedSize,
      uncompressedSize: entry.uncompressedSize,
      category,
    });
    entryPathMap.set(p, p);

    if (lower.endsWith('.dex')) {
      try {
        const hdr = reader.readHeader(p, 112);
        const dex = parseDexHeader(hdr, p, entry.compressedSize);
        if (dex) {
          dexFiles.push(dex);
        }
      } catch {
        // Ignore malformed dex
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

      try {
        const buf = reader.readBuffer(p);
        const elf = parseElf(buf, p, entry.compressedSize);
        if (elf) {
          nativeLibs.push(elf);
        }
      } catch {
        // Ignore unreadable .so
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

  // For AAB, Google Play splits APKs per ABI automatically; for APK, every user downloads all ABIs.
  const estimatedPrimaryAbiDownloadSize =
    format === 'aab'
      ? Math.max(0, totalCompressed - nonPrimaryAbiCompressed)
      : totalCompressed;
  const estimatedPrimaryAbiInstallSize =
    format === 'aab'
      ? Math.max(0, totalUncompressed - nonPrimaryAbiUncompressed)
      : totalUncompressed;

  const android: AndroidMetadata = {
    format,
    dexFiles: dexFiles.sort((a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)),
    totalDexMethods: dexFiles.reduce((acc, d) => acc + d.methodIdsSize, 0),
    totalDexStrings: dexFiles.reduce((acc, d) => acc + d.stringIdsSize, 0),
    totalDexTypes: dexFiles.reduce((acc, d) => acc + d.typeIdsSize, 0),
    totalDexClasses: dexFiles.reduce((acc, d) => acc + d.classDefsSize, 0),
    multidexCount: dexFiles.length,
    nativeLibs: nativeLibs.sort((a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path)),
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
