import path from 'node:path';
import type { BundleReader } from '../archive/reader.js';
import type {
  AndroidMetadata,
  AuditFinding,
  AuditReport,
  AuditSeverity,
  BundleFormat,
  FileEntryReport,
  HealthGrade,
  IosMetadata,
  Platform,
} from '../types.js';

export interface AuditContext {
  platform: Platform;
  format: BundleFormat;
  reader: BundleReader;
  files: FileEntryReport[];
  entryPathMap: Map<string, string>;
  downloadSize: number;
  installSize: number;
  ios?: IosMetadata;
  android?: AndroidMetadata;
}

const SEVERITY_ORDER: Record<AuditSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const SEVERITY_PENALTY: Record<AuditSeverity, number> = {
  critical: 18,
  high: 11,
  medium: 6,
  low: 2,
  info: 0,
};

function computeGrade(score: number): HealthGrade {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

function detectDuplicateFiles(ctx: AuditContext): AuditFinding | null {
  const MIN_DUPLICATE_BYTES = 1024;
  const bySize = new Map<number, FileEntryReport[]>();

  for (const file of ctx.files) {
    if (file.uncompressedSize < MIN_DUPLICATE_BYTES) continue;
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
        const digest = ctx.reader.hashEntry(readerPath);
        file.sha256 = digest;
        const group = byHash.get(digest) ?? [];
        group.push(file);
        byHash.set(digest, group);
      } catch {
        // Ignore unreadable entries
      }
    }
  }

  let wastedCompressed = 0;
  let wastedUncompressed = 0;
  let duplicateGroupCount = 0;
  const affectedFiles: Array<{ path: string; size: number }> = [];

  for (const group of byHash.values()) {
    if (group.length < 2) continue;
    duplicateGroupCount += 1;
    const sorted = [...group].sort((a, b) => a.path.localeCompare(b.path));
    for (let i = 1; i < sorted.length; i++) {
      const dup = sorted[i]!;
      wastedCompressed += dup.compressedSize;
      wastedUncompressed += dup.uncompressedSize;
      affectedFiles.push({ path: dup.path, size: dup.compressedSize });
    }
  }

  if (duplicateGroupCount === 0 || wastedCompressed === 0) return null;

  affectedFiles.sort((a, b) => b.size - a.size);
  const severity: AuditSeverity =
    wastedCompressed >= 512 * 1024 ? 'high' : wastedCompressed >= 64 * 1024 ? 'medium' : 'low';

  return {
    id: 'duplicate-files',
    rule: 'duplicate-files',
    severity,
    title: `${affectedFiles.length} duplicate file${affectedFiles.length === 1 ? '' : 's'} across ${duplicateGroupCount} SHA-256 group${duplicateGroupCount === 1 ? '' : 's'}`,
    description:
      'Identical files are bundled multiple times (often shared assets or libraries copied into both the main app and extensions/modules).',
    reclaimableBytes: wastedCompressed,
    reclaimableInstallBytes: wastedUncompressed,
    recommendation:
      'Deduplicate shared assets into a single shared resource bundle/framework or remove redundant Copy Bundle Resources build phases.',
    files: affectedFiles.slice(0, 20),
  };
}

function detectUnusedMachOSlices(ctx: AuditContext): AuditFinding | null {
  if (!ctx.ios) return null;

  let reclaimDownload = 0;
  let reclaimInstall = 0;
  const badSlices: Array<{ path: string; size: number }> = [];
  const archNames = new Set<string>();

  for (const bin of ctx.ios.binaries) {
    const unused = bin.architectures.filter((a) => a.isSimulatorOrLegacy);
    if (unused.length === 0) continue;
    const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
    for (const slice of unused) {
      archNames.add(slice.arch);
      const dl = Math.round(slice.size * ratio);
      reclaimDownload += dl;
      reclaimInstall += slice.size;
      badSlices.push({ path: `${bin.path} [${slice.arch}]`, size: dl });
    }
  }

  if (badSlices.length === 0) return null;

  badSlices.sort((a, b) => b.size - a.size);
  return {
    id: 'unused-macho-slices',
    rule: 'unused-macho-slices',
    severity: 'critical',
    title: `Unused simulator/legacy Mach-O slices (${Array.from(archNames).join(', ')})`,
    description:
      'Fat Mach-O binaries contain simulator (x86_64/i386) or legacy 32-bit (armv7) slices that cannot run on modern arm64 iOS devices and can trigger App Store rejection.',
    reclaimableBytes: reclaimDownload,
    reclaimableInstallBytes: reclaimInstall,
    recommendation:
      'Strip unused slices with `lipo -remove <arch>` or distribute third-party SDKs as XCFrameworks so Xcode only embeds arm64 device slices.',
    files: badSlices.slice(0, 20),
  };
}

function detectUnstrippedMachO(ctx: AuditContext): AuditFinding | null {
  if (!ctx.ios) return null;

  let reclaimDownload = 0;
  let reclaimInstall = 0;
  const affected: Array<{ path: string; size: number }> = [];

  for (const bin of ctx.ios.binaries) {
    const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
    let binSavings = 0;
    for (const arch of bin.architectures) {
      if (arch.isUnstripped && arch.estimatedStripSavings > 0) {
        binSavings += arch.estimatedStripSavings;
      }
    }
    if (binSavings > 0) {
      const clampedInstall = Math.min(bin.totalSize, binSavings);
      const dl = Math.min(bin.compressedSize, Math.round(clampedInstall * ratio));
      reclaimDownload += dl;
      reclaimInstall += clampedInstall;
      affected.push({ path: bin.path, size: dl });
    }
  }

  if (affected.length === 0) return null;

  affected.sort((a, b) => b.size - a.size);
  return {
    id: 'unstripped-macho',
    rule: 'unstripped-macho',
    severity: reclaimDownload >= 256 * 1024 ? 'high' : 'medium',
    title: `${affected.length} unstripped Mach-O binar${affected.length === 1 ? 'y' : 'ies'} (local/debug symbols in LC_SYMTAB)`,
    description:
      'Local or debug symbol table entries are still embedded inside shipped Mach-O binaries instead of being externalized to dSYM archives.',
    reclaimableBytes: reclaimDownload,
    reclaimableInstallBytes: reclaimInstall,
    recommendation:
      'Enable `STRIP_INSTALLED_PRODUCT = YES`, `DEPLOYMENT_POSTPROCESSING = YES`, `STRIP_STYLE = non-global`, and `DEBUG_INFORMATION_FORMAT = dwarf-with-dsym` in Release builds.',
    files: affected.slice(0, 20),
  };
}

function detectEmbeddedBitcode(ctx: AuditContext): AuditFinding | null {
  if (!ctx.ios) return null;

  let reclaimDownload = 0;
  let reclaimInstall = 0;
  const affected: Array<{ path: string; size: number }> = [];

  for (const bin of ctx.ios.binaries) {
    const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
    const bitcode = bin.architectures.reduce((sum, a) => sum + (a.hasBitcode ? a.bitcodeSize : 0), 0);
    if (bitcode > 0) {
      const clampedInstall = Math.min(bin.totalSize, bitcode);
      const dl = Math.min(bin.compressedSize, Math.round(clampedInstall * ratio));
      reclaimDownload += dl;
      reclaimInstall += clampedInstall;
      affected.push({ path: bin.path, size: dl });
    }
  }

  if (affected.length === 0) return null;

  return {
    id: 'embedded-bitcode',
    rule: 'embedded-bitcode',
    severity: 'high',
    title: `Deprecated __LLVM bitcode embedded in ${affected.length} Mach-O binar${affected.length === 1 ? 'y' : 'ies'}`,
    description:
      'Apple deprecated bitcode in Xcode 14 and rejects bitcode submissions in newer SDKs. Embedded __LLVM sections significantly inflate binary size.',
    reclaimableBytes: reclaimDownload,
    reclaimableInstallBytes: reclaimInstall,
    recommendation:
      'Set `ENABLE_BITCODE = NO` and strip bitcode from prebuilt vendor frameworks using `xcrun bitcode_strip <binary> -r -o <binary>`.',
    files: affected.slice(0, 20),
  };
}

function detectSwiftReflectionMetadata(ctx: AuditContext): AuditFinding | null {
  if (!ctx.ios) return null;

  const THRESHOLD = 512 * 1024;
  let totalSwiftMeta = 0;
  let totalSwiftMetaDownload = 0;
  const affected: Array<{ path: string; size: number }> = [];

  for (const bin of ctx.ios.binaries) {
    const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
    // Count arm64 slice if fat, else first slice
    const slice =
      bin.architectures.find((a) => a.arch === 'arm64' || a.arch === 'arm64e') ??
      bin.architectures[0];
    if (slice && slice.swiftMetadataSize >= 64 * 1024) {
      const clampedInstall = Math.min(slice.size, slice.swiftMetadataSize);
      totalSwiftMeta += clampedInstall;
      const dl = Math.min(bin.compressedSize, Math.round(clampedInstall * ratio));
      totalSwiftMetaDownload += dl;
      affected.push({ path: bin.path, size: dl });
    }
  }

  if (totalSwiftMeta < THRESHOLD) return null;

  return {
    id: 'swift-reflection-metadata',
    rule: 'swift-reflection-metadata',
    severity: 'low',
    title: 'Large Swift reflection metadata (__swift5_reflstr / __swift5_fieldmd)',
    description:
      'Swift emits reflection metadata tables for every struct/class/enum field name unless disabled, increasing __TEXT binary size.',
    reclaimableBytes: Math.round(totalSwiftMetaDownload * 0.5),
    reclaimableInstallBytes: Math.round(totalSwiftMeta * 0.5),
    recommendation:
      'If your app does not rely on Swift `Mirror` reflection, set `SWIFT_REFLECTION_METADATA_LEVEL = none` (or `-Xfrontend -disable-reflection-metadata`) in Release builds.',
    files: affected.slice(0, 10),
  };
}

function detectDuplicateFrameworks(ctx: AuditContext): AuditFinding | null {
  if (!ctx.ios || ctx.ios.frameworks.length < 2) return null;

  const byName = new Map<string, typeof ctx.ios.frameworks>();
  for (const fw of ctx.ios.frameworks) {
    const list = byName.get(fw.name) ?? [];
    list.push(fw);
    byName.set(fw.name, list);
  }

  let reclaimDownload = 0;
  let reclaimInstall = 0;
  const affected: Array<{ path: string; size: number }> = [];

  for (const group of byName.values()) {
    if (group.length < 2) continue;
    // Keep main Frameworks/ copy, flag extension duplicates
    const sorted = [...group].sort((a, b) => a.path.length - b.path.length);
    for (let i = 1; i < sorted.length; i++) {
      const dup = sorted[i]!;
      reclaimDownload += dup.compressedSize;
      reclaimInstall += dup.uncompressedSize;
      affected.push({ path: dup.path, size: dup.compressedSize });
    }
  }

  if (affected.length === 0) return null;

  affected.sort((a, b) => b.size - a.size);
  return {
    id: 'duplicate-frameworks',
    rule: 'duplicate-frameworks',
    severity: 'high',
    title: `${affected.length} framework${affected.length === 1 ? '' : 's'} duplicated inside app extensions`,
    description:
      'Embedded frameworks are copied into both the host app (`Frameworks/`) and one or more `.appex` extensions (`PlugIns/*.appex/Frameworks/`).',
    reclaimableBytes: reclaimDownload,
    reclaimableInstallBytes: reclaimInstall,
    recommendation:
      'Link extensions with `@rpath` pointing to `../../Frameworks` and set "Do Not Embed" on shared frameworks in app extension targets.',
    files: affected.slice(0, 20),
  };
}

function detectMultiAbiApk(ctx: AuditContext): AuditFinding | null {
  if (!ctx.android || ctx.android.format !== 'apk' || ctx.android.abis.length <= 1) {
    return null;
  }

  const primary = ctx.android.abis.find((a) => a.abi === 'arm64-v8a') ?? ctx.android.abis[0]!;
  let extraDownload = 0;
  let extraInstall = 0;
  const affected: Array<{ path: string; size: number }> = [];

  for (const abi of ctx.android.abis) {
    if (abi.abi === primary.abi) continue;
    extraDownload += abi.compressedSize;
    extraInstall += abi.uncompressedSize;
    affected.push({ path: `lib/${abi.abi}/ (${abi.libCount} libs)`, size: abi.compressedSize });
  }

  if (extraDownload === 0) return null;

  return {
    id: 'multi-abi-universal-apk',
    rule: 'multi-abi-universal-apk',
    severity: 'high',
    title: `Universal APK ships ${ctx.android.abis.length} native ABIs (${ctx.android.abis.map((a) => a.abi).join(', ')})`,
    description:
      'Shipping a universal APK forces every user to download native `.so` binaries for architectures their device cannot execute.',
    reclaimableBytes: extraDownload,
    reclaimableInstallBytes: extraInstall,
    recommendation:
      'Publish an Android App Bundle (`.aab`) so Google Play delivers per-ABI split APKs, or enable `splits.abi` in `build.gradle` for direct APK distribution.',
    files: affected,
  };
}

function detectUnstrippedElf(ctx: AuditContext): AuditFinding | null {
  if (!ctx.android) return null;

  const unstripped = ctx.android.nativeLibs.filter((lib) => lib.isUnstripped && lib.reclaimableBytes > 0);
  if (unstripped.length === 0) return null;

  let reclaimDownload = 0;
  let reclaimInstall = 0;
  const affected: Array<{ path: string; size: number }> = [];

  for (const lib of unstripped) {
    const ratio = lib.fileSize > 0 ? lib.compressedSize / lib.fileSize : 1;
    const dl = Math.round(lib.reclaimableBytes * ratio);
    reclaimDownload += dl;
    reclaimInstall += lib.reclaimableBytes;
    const details = [
      lib.hasSymtab ? '.symtab' : '',
      lib.debugSections.length > 0 ? lib.debugSections.slice(0, 3).join(',') : '',
    ]
      .filter(Boolean)
      .join(' + ');
    affected.push({ path: `${lib.path} (${details})`, size: dl });
  }

  affected.sort((a, b) => b.size - a.size);
  return {
    id: 'unstripped-elf',
    rule: 'unstripped-elf',
    severity: reclaimDownload >= 256 * 1024 ? 'critical' : 'high',
    title: `${unstripped.length} unstripped native .so ELF librar${unstripped.length === 1 ? 'y' : 'ies'}`,
    description:
      'Native Android `.so` libraries contain `.symtab` or DWARF `.debug_*` sections that bloat download and install size without affecting runtime behavior.',
    reclaimableBytes: reclaimDownload,
    reclaimableInstallBytes: reclaimInstall,
    recommendation:
      'Strip native libraries in release builds (ensure `packaging.jniLibs.keepDebugSymbols` is not keeping release symbols and strip prebuilt `.so` files with `llvm-strip --strip-unneeded`).',
    files: affected.slice(0, 20),
  };
}

function detectDebugArtifacts(ctx: AuditContext): AuditFinding | null {
  const debugFiles = ctx.files.filter((f) => f.category === 'debug');
  if (debugFiles.length === 0) return null;

  const reclaimDownload = debugFiles.reduce((s, f) => s + f.compressedSize, 0);
  const reclaimInstall = debugFiles.reduce((s, f) => s + f.uncompressedSize, 0);
  const sorted = [...debugFiles].sort((a, b) => b.compressedSize - a.compressedSize);

  return {
    id: 'debug-artifacts',
    rule: 'debug-artifacts',
    severity: 'critical',
    title: `${debugFiles.length} debug/build artifact${debugFiles.length === 1 ? '' : 's'} bundled in release artifact`,
    description:
      'Files such as `.dSYM`, source maps (`.map`), LLVM bitcode (`.bc`), or static archives (`.a`) were packaged into the final mobile app bundle.',
    reclaimableBytes: reclaimDownload,
    reclaimableInstallBytes: reclaimInstall,
    recommendation:
      'Exclude `.dSYM`, `.map`, `.bc`, and `.a` files from the app packaging phase and upload symbols/source maps separately to your crash reporting service.',
    files: sorted.slice(0, 20).map((f) => ({ path: f.path, size: f.compressedSize })),
  };
}

function detectOversizedMediaAnd1x(ctx: AuditContext): AuditFinding[] {
  const findings: AuditFinding[] = [];
  const IMAGE_THRESHOLD = 100 * 1024;
  const AUDIO_THRESHOLD = 50 * 1024;

  const oversizedImages: Array<{ path: string; size: number; savingsDownload: number; savingsInstall: number }> = [];
  const uncompressedMedia: Array<{ path: string; size: number; savingsDownload: number; savingsInstall: number }> = [];
  const oneXAssets: Array<{ path: string; size: number; install: number }> = [];

  const filePathSet = new Set(ctx.files.map((f) => f.path));

  for (const file of ctx.files) {
    const lower = file.path.toLowerCase();
    const ext = path.extname(lower);

    if ((ext === '.png' || ext === '.jpg' || ext === '.jpeg') && file.uncompressedSize >= IMAGE_THRESHOLD) {
      const savingsRatio = ext === '.png' ? 0.55 : 0.35;
      oversizedImages.push({
        path: file.path,
        size: file.compressedSize,
        savingsDownload: Math.round(file.compressedSize * savingsRatio),
        savingsInstall: Math.round(file.uncompressedSize * savingsRatio),
      });
    }

    if ((ext === '.wav' || ext === '.aif' || ext === '.aiff' || ext === '.bmp') && file.uncompressedSize >= AUDIO_THRESHOLD) {
      const savingsRatio = ext === '.bmp' ? 0.8 : 0.85;
      uncompressedMedia.push({
        path: file.path,
        size: file.compressedSize,
        savingsDownload: Math.round(file.compressedSize * savingsRatio),
        savingsInstall: Math.round(file.uncompressedSize * savingsRatio),
      });
    }

    // Detect legacy @1x iOS assets when @2x or @3x exists alongside
    if (ctx.platform === 'ios' && (ext === '.png' || ext === '.jpg' || ext === '.jpeg')) {
      const baseNoExt = file.path.slice(0, -ext.length);
      if (!baseNoExt.endsWith('@2x') && !baseNoExt.endsWith('@3x')) {
        const has2x = filePathSet.has(`${baseNoExt}@2x${ext}`);
        const has3x = filePathSet.has(`${baseNoExt}@3x${ext}`);
        if (has2x || has3x) {
          oneXAssets.push({
            path: file.path,
            size: file.compressedSize,
            install: file.uncompressedSize,
          });
        }
      }
    }
  }

  if (oversizedImages.length > 0) {
    oversizedImages.sort((a, b) => b.size - a.size);
    const reclaimDownload = oversizedImages.reduce((s, f) => s + f.savingsDownload, 0);
    const reclaimInstall = oversizedImages.reduce((s, f) => s + f.savingsInstall, 0);
    findings.push({
      id: 'oversized-images',
      rule: 'oversized-images',
      severity: reclaimDownload >= 500 * 1024 ? 'high' : 'medium',
      title: `${oversizedImages.length} oversized loose PNG/JPEG image${oversizedImages.length === 1 ? '' : 's'} (>= 100 KB)`,
      description:
        'Large loose PNG/JPEG assets bypass modern lossy/lossless image codecs and asset catalog compression.',
      reclaimableBytes: reclaimDownload,
      reclaimableInstallBytes: reclaimInstall,
      recommendation:
        ctx.platform === 'ios'
          ? 'Move images into Asset Catalogs (`Assets.car`) with HEIF/lossy compression or convert large photos to HEIC/WebP.'
          : 'Convert large PNG/JPEG drawables to lossy/lossless WebP (`cwebp` or Android Studio Convert to WebP).',
      files: oversizedImages.slice(0, 20).map((f) => ({ path: f.path, size: f.size })),
    });
  }

  if (uncompressedMedia.length > 0) {
    uncompressedMedia.sort((a, b) => b.size - a.size);
    const reclaimDownload = uncompressedMedia.reduce((s, f) => s + f.savingsDownload, 0);
    const reclaimInstall = uncompressedMedia.reduce((s, f) => s + f.savingsInstall, 0);
    findings.push({
      id: 'uncompressed-media',
      rule: 'uncompressed-media',
      severity: 'high',
      title: `${uncompressedMedia.length} uncompressed WAV/AIFF/BMP media file${uncompressedMedia.length === 1 ? '' : 's'}`,
      description:
        'Uncompressed PCM audio (WAV/AIFF) or BMP bitmaps take 5x–10x more space than perceptually transparent compressed formats.',
      reclaimableBytes: reclaimDownload,
      reclaimableInstallBytes: reclaimInstall,
      recommendation:
        'Transcode WAV/AIFF audio to AAC (`.m4a`) or Opus (`.ogg`) at 96–128 kbps, and convert BMP images to WebP/PNG.',
      files: uncompressedMedia.slice(0, 20).map((f) => ({ path: f.path, size: f.size })),
    });
  }

  if (oneXAssets.length > 0) {
    oneXAssets.sort((a, b) => b.size - a.size);
    const reclaimDownload = oneXAssets.reduce((s, f) => s + f.size, 0);
    const reclaimInstall = oneXAssets.reduce((s, f) => s + f.install, 0);
    findings.push({
      id: 'unused-1x-assets',
      rule: 'unused-1x-assets',
      severity: 'low',
      title: `${oneXAssets.length} legacy @1x image asset${oneXAssets.length === 1 ? '' : 's'} with @2x/@3x siblings`,
      description:
        'Modern iOS devices are all Retina (@2x/@3x); shipping loose @1x image variants wastes bundle space.',
      reclaimableBytes: reclaimDownload,
      reclaimableInstallBytes: reclaimInstall,
      recommendation:
        'Remove unused @1x variants or move assets into an Asset Catalog (`Assets.car`) so App Thinning delivers only the target device scale.',
      files: oneXAssets.slice(0, 20).map((f) => ({ path: f.path, size: f.size })),
    });
  }

  return findings;
}

function detectLocalizationBloat(ctx: AuditContext): AuditFinding | null {
  if (!ctx.ios || ctx.ios.localizations.length === 0) return null;

  const totalLocDownload = ctx.ios.localizations.reduce((s, l) => s + l.compressedSize, 0);
  const totalLocInstall = ctx.ios.localizations.reduce((s, l) => s + l.uncompressedSize, 0);
  const ratio = totalLocDownload / Math.max(1, ctx.downloadSize);

  if (ctx.ios.localizations.length < 15 && (totalLocDownload < 512 * 1024 || ratio < 0.05)) {
    return null;
  }

  // Estimate ~40% reclaimable from trimming unused SDK localizations or deduplicating localized media
  const reclaimDownload = Math.round(totalLocDownload * 0.4);
  const reclaimInstall = Math.round(totalLocInstall * 0.4);

  return {
    id: 'localization-bloat',
    rule: 'localization-bloat',
    severity: ratio >= 0.1 ? 'medium' : 'low',
    title: `Localization bloat (${ctx.ios.localizations.length} .lproj bundles totaling ${(ratio * 100).toFixed(1)}% of download)`,
    description:
      'Many `.lproj` localization directories (often pulled in transitively by third-party SDKs) or large localized resources are bundled.',
    reclaimableBytes: reclaimDownload,
    reclaimableInstallBytes: reclaimInstall,
    recommendation:
      'Audit supported locales in `CFBundleLocalizations`, prune unused third-party SDK `.lproj` folders during build, and avoid duplicating large images/storyboards per locale.',
    files: ctx.ios.localizations.slice(0, 15).map((l) => ({
      path: `${l.locale}.lproj (${l.fileCount} files)`,
      size: l.compressedSize,
    })),
  };
}

export function runAudit(ctx: AuditContext): AuditReport {
  const findings: AuditFinding[] = [];

  const maybeAdd = (f: AuditFinding | null): void => {
    if (f) findings.push(f);
  };

  maybeAdd(detectUnusedMachOSlices(ctx));
  maybeAdd(detectDebugArtifacts(ctx));
  maybeAdd(detectMultiAbiApk(ctx));
  maybeAdd(detectUnstrippedMachO(ctx));
  maybeAdd(detectEmbeddedBitcode(ctx));
  maybeAdd(detectUnstrippedElf(ctx));
  maybeAdd(detectDuplicateFrameworks(ctx));
  maybeAdd(detectDuplicateFiles(ctx));
  for (const mediaFinding of detectOversizedMediaAnd1x(ctx)) {
    findings.push(mediaFinding);
  }
  maybeAdd(detectLocalizationBloat(ctx));
  maybeAdd(detectSwiftReflectionMetadata(ctx));

  // Rank findings by severity first, then reclaimable bytes
  findings.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      b.reclaimableBytes - a.reclaimableBytes
  );

  // Cap total reclaimable at actual bundle size (findings can occasionally overlap slightly)
  const rawReclaimDownload = findings.reduce((s, f) => s + f.reclaimableBytes, 0);
  const rawReclaimInstall = findings.reduce((s, f) => s + f.reclaimableInstallBytes, 0);
  const totalReclaimableBytes = Math.min(ctx.downloadSize, rawReclaimDownload);
  const totalReclaimableInstallBytes = Math.min(ctx.installSize, rawReclaimInstall);

  // Compute 0–100 Size Health Score
  const reclaimRatio = totalReclaimableBytes / Math.max(1, ctx.downloadSize);
  const ratioPenalty = Math.min(45, Math.round(reclaimRatio * 100));
  const findingPenalty = Math.min(
    55,
    findings.reduce((sum, f) => sum + SEVERITY_PENALTY[f.severity], 0)
  );
  const score = Math.max(0, Math.min(100, 100 - ratioPenalty - findingPenalty));

  return {
    score,
    grade: computeGrade(score),
    totalReclaimableBytes,
    totalReclaimableInstallBytes,
    findings,
  };
}
