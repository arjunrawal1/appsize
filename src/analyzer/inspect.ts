import fs from 'node:fs';
import path from 'node:path';
import { openBundleReader, type BundleReader } from '../archive/reader.js';
import { parseAndroidBundle } from '../parsers/android.js';
import { parseIosBundle } from '../parsers/ios.js';
import {
  TOOL_VERSION,
  type BundleAnalysis,
  type BundleFormat,
  type Platform,
} from '../types.js';
import { runAudit } from './audit.js';
import { summarizeCategories } from './categories.js';

function detectFormat(targetPath: string, reader: BundleReader): { platform: Platform; format: BundleFormat } {
  const lower = targetPath.toLowerCase().replace(/\/+$/, '');
  if (lower.endsWith('.ipa')) return { platform: 'ios', format: 'ipa' };
  if (lower.endsWith('.xcarchive')) return { platform: 'ios', format: 'xcarchive' };
  if (lower.endsWith('.app')) return { platform: 'ios', format: 'app' };
  if (lower.endsWith('.aab')) return { platform: 'android', format: 'aab' };
  if (lower.endsWith('.apk')) return { platform: 'android', format: 'apk' };

  // Content-based fallback detection for generic .zip or directories
  const paths = reader.entries.map((e) => e.path);
  if (paths.some((p) => p.startsWith('Products/Applications/') && p.includes('.app/'))) {
    return { platform: 'ios', format: 'xcarchive' };
  }
  if (paths.some((p) => p.startsWith('Payload/') && p.includes('.app/'))) {
    return { platform: 'ios', format: 'ipa' };
  }
  if (paths.some((p) => p === 'BundleConfig.pb' || /^base\/dex\/.*\.dex$/.test(p))) {
    return { platform: 'android', format: 'aab' };
  }
  if (paths.some((p) => p === 'AndroidManifest.xml' || p === 'classes.dex')) {
    return { platform: 'android', format: 'apk' };
  }
  if (paths.some((p) => p === 'Info.plist')) {
    return { platform: 'ios', format: 'app' };
  }

  throw new Error(
    `Unable to detect mobile bundle format for "${targetPath}". Supported formats: .ipa, .xcarchive, .app, .aab, .apk`
  );
}

export function analyzeBundle(targetPath: string): BundleAnalysis {
  const resolved = path.resolve(targetPath);
  const reader = openBundleReader(resolved);

  try {
    const { platform, format } = detectFormat(resolved, reader);

    if (platform === 'ios') {
      const parsed = parseIosBundle(reader, format);
      const downloadSize = parsed.ios.estimatedArm64DownloadSize;
      const installSize = parsed.ios.estimatedArm64InstallSize;

      const audit = runAudit({
        platform,
        format,
        reader,
        files: parsed.files,
        entryPathMap: parsed.entryPathMap,
        downloadSize,
        installSize,
        ios: parsed.ios,
      });

      const categories = summarizeCategories(
        parsed.files,
        parsed.totalCompressed,
        parsed.totalUncompressed
      );

      const sortedFiles = [...parsed.files].sort(
        (a, b) => b.compressedSize - a.compressedSize || b.uncompressedSize - a.uncompressedSize
      );

      return {
        schemaVersion: '1.0',
        toolVersion: TOOL_VERSION,
        analyzedAt: new Date().toISOString(),
        inputPath: resolved,
        fileName: path.basename(resolved),
        platform,
        format,
        sizes: {
          archiveSize: reader.archiveFileSize,
          downloadSize,
          installSize,
          totalCompressedSize: parsed.totalCompressed,
          totalUncompressedSize: parsed.totalUncompressed,
        },
        fileCount: parsed.files.length,
        categories,
        files: sortedFiles,
        ios: parsed.ios,
        audit,
      };
    }

    const parsed = parseAndroidBundle(reader, format as 'aab' | 'apk');
    const downloadSize = parsed.android.estimatedPrimaryAbiDownloadSize;
    const installSize = parsed.android.estimatedPrimaryAbiInstallSize;

    const audit = runAudit({
      platform,
      format,
      reader,
      files: parsed.files,
      entryPathMap: parsed.entryPathMap,
      downloadSize,
      installSize,
      android: parsed.android,
    });

    const categories = summarizeCategories(
      parsed.files,
      parsed.totalCompressed,
      parsed.totalUncompressed
    );

    const sortedFiles = [...parsed.files].sort(
      (a, b) => b.compressedSize - a.compressedSize || b.uncompressedSize - a.uncompressedSize
    );

    return {
      schemaVersion: '1.0',
      toolVersion: TOOL_VERSION,
      analyzedAt: new Date().toISOString(),
      inputPath: resolved,
      fileName: path.basename(resolved),
      platform,
      format,
      sizes: {
        archiveSize: reader.archiveFileSize,
        downloadSize,
        installSize,
        totalCompressedSize: parsed.totalCompressed,
        totalUncompressedSize: parsed.totalUncompressed,
      },
      fileCount: parsed.files.length,
      categories,
      files: sortedFiles,
      android: parsed.android,
      audit,
    };
  } finally {
    reader.close();
  }
}

export function isSavedAnalysisJson(filePath: string): boolean {
  return filePath.toLowerCase().endsWith('.json');
}

export function loadAnalysisJson(filePath: string): BundleAnalysis {
  const resolved = path.resolve(filePath);
  const raw = fs.readFileSync(resolved, 'utf8');
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    throw new Error(`Failed to parse JSON snapshot "${filePath}": ${(err as Error).message}`);
  }
  const obj = parsed as Partial<BundleAnalysis> | null;
  if (
    !obj ||
    typeof obj !== 'object' ||
    !obj.sizes ||
    !Array.isArray(obj.files) ||
    !Array.isArray(obj.categories) ||
    !obj.audit
  ) {
    throw new Error(
      `"${filePath}" is not a valid appsize JSON snapshot (expected output of \`appsize inspect --json\`)`
    );
  }
  return obj as BundleAnalysis;
}

export function loadAnalysisOrBundle(targetPath: string): BundleAnalysis {
  if (isSavedAnalysisJson(targetPath)) {
    return loadAnalysisJson(targetPath);
  }
  return analyzeBundle(targetPath);
}
