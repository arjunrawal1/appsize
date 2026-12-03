import fs from 'node:fs';
import path from 'node:path';
import { openBundleReader, type BundleReader } from '../archive/reader.js';
import type { Pillar, ResolvedAppsizeConfig } from '../config/types.js';
import type { RuleRegistry } from '../engine/registry.js';
import { parseAndroidBundle } from '../parsers/android.js';
import { analyzeFlutterBundle } from '../parsers/flutter.js';
import { parseIosBundle } from '../parsers/ios.js';
import { analyzeReactNativeBundle } from '../parsers/react-native.js';
import {
  SCHEMA_VERSION,
  TOOL_VERSION,
  type BundleAnalysis,
  type BundleFormat,
  type Platform,
  type SkippedCheck,
} from '../types.js';
import { runAudit } from './audit.js';
import { summarizeCategories } from './categories.js';

export interface AnalyzeBundleOptions {
  config?: ResolvedAppsizeConfig;
  registry?: RuleRegistry;
  categoriesFilter?: readonly Pillar[];
  noWarnings?: boolean;
  includeAccepted?: boolean;
  fairplayEstimate?: boolean;
  thinFor?: string;
  now?: Date;
}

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

function sortSkippedChecks(checks: SkippedCheck[]): SkippedCheck[] {
  return [...checks].sort(
    (a, b) =>
      a.check.localeCompare(b.check) ||
      (a.path ?? '').localeCompare(b.path ?? '') ||
      a.reason.localeCompare(b.reason)
  );
}

export function analyzeBundle(
  targetPath: string,
  options: AnalyzeBundleOptions = {}
): BundleAnalysis {
  const startedAt = performance.now();
  const resolved = path.resolve(targetPath);
  const reader = openBundleReader(resolved);
  const skippedChecks: SkippedCheck[] = [];

  try {
    const { platform, format } = detectFormat(resolved, reader);

    if (platform === 'ios') {
      const fairplayEstimate = options.fairplayEstimate ?? options.config?.fairplayEstimate ?? true;
      const parsed = parseIosBundle(reader, format, {
        fairplayEstimate,
        thinFor: options.thinFor,
        skippedChecks,
      });
      const downloadSize = parsed.ios.estimatedArm64DownloadSize;
      const rawDownloadSize = parsed.ios.estimatedRawArm64DownloadSize ?? downloadSize;
      const fairplayOverheadBytes = parsed.ios.fairplayOverheadBytes ?? 0;
      const installSize = parsed.ios.estimatedArm64InstallSize;

      const reactNative = analyzeReactNativeBundle(
        reader,
        parsed.files,
        parsed.entryPathMap,
        downloadSize,
        skippedChecks
      );
      const flutter = analyzeFlutterBundle(
        reader,
        parsed.files,
        parsed.entryPathMap,
        downloadSize,
        { iosBinaries: parsed.ios.binaries, skippedChecks }
      );

      const audit = runAudit({
        platform,
        format,
        reader,
        files: parsed.files,
        entryPathMap: parsed.entryPathMap,
        downloadSize,
        installSize,
        ios: parsed.ios,
        reactNative,
        flutter,
        config: options.config,
        registry: options.registry,
        categoriesFilter: options.categoriesFilter,
        noWarnings: options.noWarnings,
        includeAccepted: options.includeAccepted,
        skippedChecks,
        now: options.now,
      });

      const categories = summarizeCategories(
        parsed.files,
        parsed.totalCompressed,
        parsed.totalUncompressed
      );

      const sortedFiles = [...parsed.files].sort(
        (a, b) =>
          b.compressedSize - a.compressedSize ||
          b.uncompressedSize - a.uncompressedSize ||
          a.path.localeCompare(b.path)
      );

      const sortedSkipped = sortSkippedChecks(skippedChecks);
      const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));

      return {
        schemaVersion: SCHEMA_VERSION,
        ok: true,
        command: 'inspect',
        toolVersion: TOOL_VERSION,
        complete: sortedSkipped.length === 0,
        skippedChecks: sortedSkipped,
        elapsedMilliseconds,
        error: null,
        inputPath: resolved,
        fileName: path.basename(resolved),
        platform,
        format,
        sizes: {
          archiveSize: reader.archiveFileSize,
          downloadSize,
          rawDownloadSize,
          fairplayOverheadBytes,
          installSize,
          totalCompressedSize: parsed.totalCompressed,
          totalUncompressedSize: parsed.totalUncompressed,
        },
        fileCount: parsed.files.length,
        categories,
        files: sortedFiles,
        ios: parsed.ios,
        ...(reactNative ? { reactNative } : {}),
        ...(flutter ? { flutter } : {}),
        audit,
      };
    }

    const parsed = parseAndroidBundle(reader, format as 'aab' | 'apk', skippedChecks);
    const downloadSize = parsed.android.estimatedPrimaryAbiDownloadSize;
    const installSize = parsed.android.estimatedPrimaryAbiInstallSize;

    const reactNative = analyzeReactNativeBundle(
      reader,
      parsed.files,
      parsed.entryPathMap,
      downloadSize,
      skippedChecks
    );
    const flutter = analyzeFlutterBundle(
      reader,
      parsed.files,
      parsed.entryPathMap,
      downloadSize,
      { nativeLibs: parsed.android.nativeLibs, skippedChecks }
    );

    const audit = runAudit({
      platform,
      format,
      reader,
      files: parsed.files,
      entryPathMap: parsed.entryPathMap,
      downloadSize,
      installSize,
      android: parsed.android,
      reactNative,
      flutter,
      config: options.config,
      registry: options.registry,
      categoriesFilter: options.categoriesFilter,
      noWarnings: options.noWarnings,
      includeAccepted: options.includeAccepted,
      skippedChecks,
      now: options.now,
    });

    const categories = summarizeCategories(
      parsed.files,
      parsed.totalCompressed,
      parsed.totalUncompressed
    );

    const sortedFiles = [...parsed.files].sort(
      (a, b) =>
        b.compressedSize - a.compressedSize ||
        b.uncompressedSize - a.uncompressedSize ||
        a.path.localeCompare(b.path)
    );

    const sortedSkipped = sortSkippedChecks(skippedChecks);
    const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));

    return {
      schemaVersion: SCHEMA_VERSION,
      ok: true,
      command: 'inspect',
      toolVersion: TOOL_VERSION,
      complete: sortedSkipped.length === 0,
      skippedChecks: sortedSkipped,
      elapsedMilliseconds,
      error: null,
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
      ...(reactNative ? { reactNative } : {}),
      ...(flutter ? { flutter } : {}),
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
    obj.schemaVersion !== SCHEMA_VERSION ||
    !obj.sizes ||
    !Array.isArray(obj.files) ||
    !Array.isArray(obj.categories) ||
    !obj.audit
  ) {
    throw new Error(
      `"${filePath}" is not a valid appsize schemaVersion 1 JSON snapshot (expected output of \`appsize inspect --json\`)`
    );
  }
  return obj as BundleAnalysis;
}

export function loadAnalysisOrBundle(
  targetPath: string,
  options: AnalyzeBundleOptions = {}
): BundleAnalysis {
  if (isSavedAnalysisJson(targetPath)) {
    return loadAnalysisJson(targetPath);
  }
  return analyzeBundle(targetPath, options);
}
