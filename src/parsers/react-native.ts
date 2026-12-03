import type { BundleReader } from '../archive/reader.js';
import type {
  FileEntryReport,
  HermesBytecodeInfo,
  JsEngineKind,
  ReactNativeBundleFileInfo,
  ReactNativeMetadata,
  ReactNativeSourcemapInfo,
  SkippedCheck,
} from '../types.js';

export const HERMES_MAGIC = 0x1f1903c103bc1fc6n;

export function isHermesBytecode(buf: Buffer): boolean {
  return buf.length >= 8 && buf.readBigUInt64LE(0) === HERMES_MAGIC;
}

/**
 * Parses a Hermes `.hbc` bytecode binary header (supports Hermes bytecode v74–v96+).
 */
export function parseHermesHeader(
  buf: Buffer,
  actualFileLength?: number
): HermesBytecodeInfo | null {
  if (!isHermesBytecode(buf) || buf.length < 96) {
    return null;
  }

  const version = buf.readUInt32LE(8);
  const headerFileLength = buf.readUInt32LE(32);
  const effectiveFileLength =
    headerFileLength > 0 ? headerFileLength : (actualFileLength ?? buf.length);
  const globalCodeIndex = buf.readUInt32LE(36);
  const functionCount = buf.readUInt32LE(40);
  const stringKindCount = buf.readUInt32LE(44);
  const identifierCount = buf.readUInt32LE(48);
  const stringCount = buf.readUInt32LE(52);
  const overflowStringCount = buf.readUInt32LE(56);
  const stringStorageSize = buf.readUInt32LE(60);

  let bigIntCount = 0;
  let bigIntStorageSize = 0;
  let regExpCount = 0;
  let regExpStorageSize = 0;
  let arrayBufferSize = 0;
  let objKeyBufferSize = 0;
  let objValueBufferSize = 0;
  let cjsModuleCount = 0;
  let functionSourceCount = 0;
  let debugInfoOffset = 0;

  if (version >= 97 && buf.length >= 112) {
    // Hermes v97+ added numStringSwitchImm at offset 92, shifting segmentID..debugInfoOffset by +4 bytes
    bigIntCount = buf.readUInt32LE(64);
    bigIntStorageSize = buf.readUInt32LE(68);
    regExpCount = buf.readUInt32LE(72);
    regExpStorageSize = buf.readUInt32LE(76);
    arrayBufferSize = buf.readUInt32LE(80);
    objKeyBufferSize = buf.readUInt32LE(84);
    objValueBufferSize = buf.readUInt32LE(88);
    // offset 92 is numStringSwitchImm; offset 96 is segmentID
    cjsModuleCount = buf.readUInt32LE(100);
    functionSourceCount = buf.readUInt32LE(104);
    debugInfoOffset = buf.readUInt32LE(108);
  } else if (version >= 87 && buf.length >= 108) {
    bigIntCount = buf.readUInt32LE(64);
    bigIntStorageSize = buf.readUInt32LE(68);
    regExpCount = buf.readUInt32LE(72);
    regExpStorageSize = buf.readUInt32LE(76);
    arrayBufferSize = buf.readUInt32LE(80);
    objKeyBufferSize = buf.readUInt32LE(84);
    objValueBufferSize = buf.readUInt32LE(88);
    // offset 92 is segmentID
    cjsModuleCount = buf.readUInt32LE(96);
    functionSourceCount = buf.readUInt32LE(100);
    debugInfoOffset = buf.readUInt32LE(104);
  } else if (version >= 84 && buf.length >= 100) {
    regExpCount = buf.readUInt32LE(64);
    regExpStorageSize = buf.readUInt32LE(68);
    arrayBufferSize = buf.readUInt32LE(72);
    objKeyBufferSize = buf.readUInt32LE(76);
    objValueBufferSize = buf.readUInt32LE(80);
    // offset 84 is segmentID
    cjsModuleCount = buf.readUInt32LE(88);
    functionSourceCount = buf.readUInt32LE(92);
    debugInfoOffset = buf.readUInt32LE(96);
  } else {
    regExpCount = buf.readUInt32LE(64);
    regExpStorageSize = buf.readUInt32LE(68);
    arrayBufferSize = buf.readUInt32LE(72);
    objKeyBufferSize = buf.readUInt32LE(76);
    objValueBufferSize = buf.readUInt32LE(80);
    // offset 84 is cjsModuleOffset
    cjsModuleCount = buf.readUInt32LE(88);
    debugInfoOffset = buf.readUInt32LE(92);
  }

  // Stripped release Hermes .hbc files still contain an empty 16-byte DebugInfoHeader
  // (all zeros) plus the mandatory 20-byte SHA-1 file footer (36 bytes total).
  const trailingBytes =
    debugInfoOffset > 0 && debugInfoOffset < effectiveFileLength
      ? effectiveFileLength - debugInfoOffset
      : 0;
  const debugInfoBytes = trailingBytes > 36 ? trailingBytes : 0;

  return {
    version,
    fileLength: effectiveFileLength,
    globalCodeIndex,
    functionCount,
    stringKindCount,
    identifierCount,
    stringCount,
    overflowStringCount,
    stringStorageSize,
    bigIntCount,
    bigIntStorageSize,
    regExpCount,
    regExpStorageSize,
    arrayBufferSize,
    objKeyBufferSize,
    objValueBufferSize,
    cjsModuleCount,
    functionSourceCount,
    debugInfoOffset,
    debugInfoBytes,
    hasDebugInfo: debugInfoBytes > 0,
  };
}

export interface JsMinificationStats {
  isMinified: boolean;
  whitespaceRatio: number;
  averageLineLength: number;
  hasSourceMappingUrl: boolean;
}

export function analyzeJsMinification(sample: Buffer): JsMinificationStats {
  const text = sample.toString('utf8');
  if (text.length === 0) {
    return {
      isMinified: true,
      whitespaceRatio: 0,
      averageLineLength: 0,
      hasSourceMappingUrl: false,
    };
  }

  let whitespaceCount = 0;
  let newlineCount = 0;
  let indentedLines = 0;
  let atLineStart = true;

  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code === 10) {
      newlineCount++;
      whitespaceCount++;
      atLineStart = true;
    } else if (code === 13) {
      whitespaceCount++;
    } else if (code === 32 || code === 9) {
      whitespaceCount++;
      if (atLineStart) {
        if (code === 9 || (i + 1 < text.length && text.charCodeAt(i + 1) === 32)) {
          indentedLines++;
        }
        atLineStart = false;
      }
    } else {
      atLineStart = false;
    }
  }

  const lineCount = newlineCount + 1;
  const averageLineLength = Number((text.length / lineCount).toFixed(1));
  const whitespaceRatio = Number((whitespaceCount / text.length).toFixed(4));
  const indentedLineRatio = indentedLines / lineCount;
  const hasSourceMappingUrl = /\/\/[#@]\s*sourceMappingURL=/.test(text);

  // Minified bundles have very long lines and low indentation/whitespace ratios.
  const isUnminified =
    (averageLineLength < 140 && indentedLineRatio >= 0.25) ||
    (averageLineLength < 120 && whitespaceRatio >= 0.16) ||
    whitespaceRatio >= 0.24;

  return {
    isMinified: !isUnminified,
    whitespaceRatio,
    averageLineLength,
    hasSourceMappingUrl,
  };
}

function isJsBundlePath(lowerPath: string): boolean {
  if (
    lowerPath.endsWith('.js.map') ||
    lowerPath.endsWith('.hbc.map') ||
    lowerPath.endsWith('.bundle.map') ||
    lowerPath.endsWith('.map')
  ) {
    return false;
  }
  return (
    /(?:^|\/)main\.jsbundle$/.test(lowerPath) ||
    /(?:^|\/)[^/]+\.jsbundle$/.test(lowerPath) ||
    /(?:^|\/)assets\/index\.android\.bundle$/.test(lowerPath) ||
    /(?:^|\/)assets\/[^/]+\.bundle$/.test(lowerPath) ||
    /(?:^|\/)[^/]+\.hbc$/.test(lowerPath)
  );
}

function isSourcemapPath(lowerPath: string): boolean {
  return (
    lowerPath.endsWith('.js.map') ||
    lowerPath.endsWith('.hbc.map') ||
    lowerPath.endsWith('.bundle.map')
  );
}

function isHermesNativeLib(lowerPath: string): boolean {
  return (
    /(?:^|\/)libhermes(?:vm|_executor|tooling)?\.so$/.test(lowerPath) ||
    /(?:^|\/)hermes(?:vm)?\.framework\//.test(lowerPath)
  );
}

function isJscNativeLib(lowerPath: string): boolean {
  return (
    /(?:^|\/)libjsc(?:executor|tooling)?\.so$/.test(lowerPath) ||
    /(?:^|\/)frameworks\/(?:jsc|javascriptcore)\.framework\//.test(lowerPath)
  );
}

function isV8NativeLib(lowerPath: string): boolean {
  return /(?:^|\/)libv8(?:android|executor)?\.so$/.test(lowerPath);
}

function isReactNativeCoreMarker(lowerPath: string): boolean {
  return (
    /(?:^|\/)libreactnative(?:jni)?\.so$/.test(lowerPath) ||
    /(?:^|\/)libreact_nativemodule_core\.so$/.test(lowerPath) ||
    /(?:^|\/)react(?:nativedependencies)?\.framework\//.test(lowerPath)
  );
}

function isExpoMarker(lowerPath: string): boolean {
  return (
    /(?:^|\/)libexpo-modules-core\.so$/.test(lowerPath) ||
    /(?:^|\/)expomodulescore\.framework\//.test(lowerPath) ||
    /(?:^|\/)exconstants\.bundle\//.test(lowerPath) ||
    /(?:^|\/)expo(?:updates)?\.framework\//.test(lowerPath) ||
    /(?:^|\/)app\.manifest$/.test(lowerPath) ||
    /(?:^|\/)assets\/app\.config$/.test(lowerPath)
  );
}

/**
 * Detects and analyzes React Native / Expo artifacts across both iOS and Android bundles.
 * Returns `undefined` when no React Native / Expo signals are present.
 */
export function analyzeReactNativeBundle(
  reader: BundleReader,
  files: FileEntryReport[],
  entryPathMap: Map<string, string>,
  totalDownloadBytes: number,
  skippedChecks?: SkippedCheck[]
): ReactNativeMetadata | undefined {
  const engineSet = new Set<JsEngineKind>();
  const bundleFiles: FileEntryReport[] = [];
  const sourcemaps: ReactNativeSourcemapInfo[] = [];

  let hasCoreMarker = false;
  let isExpo = false;

  for (const file of files) {
    const lower = file.path.toLowerCase();

    if (isHermesNativeLib(lower)) {
      engineSet.add('hermes');
    } else if (isJscNativeLib(lower)) {
      engineSet.add('jsc');
    } else if (isV8NativeLib(lower)) {
      engineSet.add('v8');
    }

    if (isReactNativeCoreMarker(lower)) {
      hasCoreMarker = true;
    }
    if (isExpoMarker(lower)) {
      isExpo = true;
    }

    if (isJsBundlePath(lower)) {
      bundleFiles.push(file);
    } else if (isSourcemapPath(lower)) {
      sourcemaps.push({
        path: file.path,
        compressedSize: file.compressedSize,
        uncompressedSize: file.uncompressedSize,
      });
    }
  }

  // Only treat as React Native / Expo if concrete RN/Expo/Hermes bundle signals exist
  const detected =
    bundleFiles.length > 0 ||
    hasCoreMarker ||
    isExpo ||
    engineSet.has('hermes');

  if (!detected) {
    return undefined;
  }

  const bundles: ReactNativeBundleFileInfo[] = [];
  let totalJsBundleDownloadBytes = 0;
  let totalJsBundleInstallBytes = 0;
  let totalHermesDownloadBytes = 0;
  let totalHermesInstallBytes = 0;
  let totalHermesDebugInfoBytes = 0;

  for (const file of bundleFiles) {
    const entryPath = entryPathMap.get(file.path) ?? file.path;
    try {
      const headerBuf = reader.readHeader(entryPath, 128);
      if (isHermesBytecode(headerBuf)) {
        engineSet.add('hermes');
        const hermes = parseHermesHeader(headerBuf, file.uncompressedSize);
        totalJsBundleDownloadBytes += file.compressedSize;
        totalJsBundleInstallBytes += file.uncompressedSize;
        totalHermesDownloadBytes += file.compressedSize;
        totalHermesInstallBytes += file.uncompressedSize;
        if (hermes) {
          totalHermesDebugInfoBytes += hermes.debugInfoBytes;
        }
        bundles.push({
          path: file.path,
          kind: 'hermes',
          compressedSize: file.compressedSize,
          uncompressedSize: file.uncompressedSize,
          ...(hermes ? { hermes } : {}),
        });
      } else {
        const sampleBuf = reader.readHeader(entryPath, 65_536);
        const stats = analyzeJsMinification(sampleBuf);
        totalJsBundleDownloadBytes += file.compressedSize;
        totalJsBundleInstallBytes += file.uncompressedSize;
        bundles.push({
          path: file.path,
          kind: 'js',
          compressedSize: file.compressedSize,
          uncompressedSize: file.uncompressedSize,
          isMinified: stats.isMinified,
          whitespaceRatio: stats.whitespaceRatio,
          averageLineLength: stats.averageLineLength,
          hasSourceMappingUrl: stats.hasSourceMappingUrl,
        });
      }
    } catch (err) {
      skippedChecks?.push({
        check: 'react-native-bundle',
        path: file.path,
        reason: err instanceof Error ? err.message : 'Unable to read JS/Hermes bundle',
      });
    }
  }

  bundles.sort((a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path));
  sourcemaps.sort((a, b) => b.compressedSize - a.compressedSize || a.path.localeCompare(b.path));

  const jsEngines = Array.from(engineSet).sort((a, b) => a.localeCompare(b));
  const jsBundleSharePercent =
    totalDownloadBytes > 0
      ? Number(((totalJsBundleDownloadBytes / totalDownloadBytes) * 100).toFixed(2))
      : 0;

  return {
    detected: true,
    isExpo,
    jsEngines,
    hasDualJsEngines: jsEngines.length > 1,
    bundles,
    sourcemaps,
    totalJsBundleDownloadBytes,
    totalJsBundleInstallBytes,
    totalHermesDownloadBytes,
    totalHermesInstallBytes,
    totalHermesDebugInfoBytes,
    jsBundleSharePercent,
  };
}
