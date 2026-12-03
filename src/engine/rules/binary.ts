import type { FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';

export const unusedMachOSlicesRule: Rule = {
  meta: {
    id: 'binary/unused-macho-slices',
    shortName: 'unused-macho-slices',
    pillar: 'Binary',
    tier: 2,
    tierPriority: 10,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'macho', 'slices', 'binary'],
    title: 'Unused simulator or legacy Mach-O slices',
    summary: 'Simulator (x86_64, i386) or legacy 32-bit (armv7*) Mach-O slices shipped in iOS bundle.',
    rationale:
      'Fat Mach-O binaries containing simulator or 32-bit legacy slices cannot run on modern 64-bit iOS devices, inflate universal archives, and can trigger App Store submission failures.',
    detection:
      'Parses FAT/FAT64 Mach-O headers and flags any slice whose CPU architecture is simulator or legacy 32-bit.',
    remediation:
      'Distribute vendor SDKs as XCFrameworks or strip unused slices with `lipo -remove <arch>` during archive build phases.',
    docs: `${DOCS_BASE}#binaryunused-macho-slices`,
  },
  run(ctx) {
    if (!ctx.ios) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    const archNames = new Set<string>();

    for (const bin of ctx.ios.binaries) {
      if (ctx.isFileIgnored(bin.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(bin.path)) continue;

      const unused = bin.architectures.filter((a) => a.isSimulatorOrLegacy);
      if (unused.length === 0) continue;

      const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
      for (const slice of unused) {
        const label =
          slice.isSimulator && (slice.arch === 'arm64' || slice.arch === 'arm64e')
            ? `${slice.arch}-simulator`
            : slice.arch;
        archNames.add(label);
        const dl = Math.round(slice.size * ratio);
        files.push({
          path: bin.path,
          downloadBytes: dl,
          installBytes: slice.size,
          detail: slice.platform ? `slice: ${slice.arch} (${slice.platform})` : `slice: ${slice.arch}`,
        });
        claims.push({
          filePath: bin.path,
          region: `slice:${label}:${slice.offset}`,
          downloadBytes: dl,
          installBytes: slice.size,
        });
      }
    }

    if (files.length === 0) return null;

    const sortedArches = Array.from(archNames).sort();
    return {
      title: `Unused simulator/legacy Mach-O slices (${sortedArches.join(', ')})`,
      description:
        'Fat Mach-O binaries contain simulator (x86_64/i386) or legacy 32-bit (armv7) slices that cannot run on modern arm64 iOS devices and can trigger App Store rejection.',
      evidence: {
        architectures: sortedArches,
        sliceCount: files.length,
      },
      fix: {
        kind: 'build-setting',
        summary:
          'Strip unused slices with `lipo -remove <arch>` or adopt XCFrameworks so Xcode embeds only arm64 device slices.',
        steps: [
          'Prefer XCFrameworks for third-party vendor SDKs so Xcode automatically selects the arm64 device slice.',
          'For legacy fat frameworks, add a Release Run Script build phase stripping simulator/legacy architectures with `lipo -remove <arch>`.',
          'Verify surviving slices with `lipo -info` or re-run `appsize inspect`.',
        ],
      },
      files,
      claims,
    };
  },
};

export const unstrippedMachORule: Rule = {
  meta: {
    id: 'binary/unstripped-macho',
    shortName: 'unstripped-macho',
    pillar: 'Binary',
    tier: 3,
    tierPriority: 20,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'macho', 'symbols', 'binary'],
    title: 'Unstripped Mach-O binaries',
    summary: 'Local or STAB debug symbols retained in LC_SYMTAB on surviving arm64 slices.',
    rationale:
      'Local and debug symbol table entries embedded inside shipped Mach-O binaries bloat download and install size while offering no runtime benefit when crash symbolication uses dSYM archives.',
    detection:
      'Inspects LC_SYMTAB nlist/nlist_64 entries on surviving device slices to count N_STAB debug symbols and local N_SECT symbols and estimate strippable symbol/string table bytes.',
    remediation:
      'Enable STRIP_INSTALLED_PRODUCT = YES, DEPLOYMENT_POSTPROCESSING = YES, STRIP_STYLE = non-global, and DEBUG_INFORMATION_FORMAT = dwarf-with-dsym in Release builds.',
    docs: `${DOCS_BASE}#binaryunstripped-macho`,
  },
  run(ctx) {
    if (!ctx.ios) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    let totalDebugSymbols = 0;
    let totalLocalSymbols = 0;

    for (const bin of ctx.ios.binaries) {
      if (ctx.isFileIgnored(bin.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(bin.path)) continue;

      const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
      const surviving = bin.architectures.filter((a) => !a.isSimulatorOrLegacy);
      const inspected = surviving.length > 0 ? surviving : bin.architectures.slice(0, 1);

      let binSavings = 0;
      let binLocal = 0;
      let binDebug = 0;
      for (const arch of inspected) {
        if (arch.isUnstripped && arch.estimatedStripSavings > 0) {
          binSavings += arch.estimatedStripSavings;
          binLocal += arch.localSymbolCount;
          binDebug += arch.debugSymbolCount;
        }
      }

      if (binSavings > 0) {
        const clampedInstall = Math.min(bin.totalSize, binSavings);
        const dl = Math.min(bin.compressedSize, Math.round(clampedInstall * ratio));
        totalLocalSymbols += binLocal;
        totalDebugSymbols += binDebug;
        files.push({
          path: bin.path,
          downloadBytes: dl,
          installBytes: clampedInstall,
          detail: `${binLocal} local, ${binDebug} debug symbols`,
        });
        claims.push({
          filePath: bin.path,
          region: 'macho:LC_SYMTAB',
          downloadBytes: dl,
          installBytes: clampedInstall,
        });
      }
    }

    if (files.length === 0) return null;

    return {
      title: `${files.length} unstripped Mach-O binar${files.length === 1 ? 'y' : 'ies'} (local/debug symbols in LC_SYMTAB)`,
      description:
        'Local or debug symbol table entries are still embedded inside shipped Mach-O binaries instead of being externalized to dSYM archives.',
      evidence: {
        binaryCount: files.length,
        localSymbolCount: totalLocalSymbols,
        debugSymbolCount: totalDebugSymbols,
      },
      fix: {
        kind: 'build-setting',
        summary:
          'Enable `STRIP_INSTALLED_PRODUCT = YES`, `DEPLOYMENT_POSTPROCESSING = YES`, `STRIP_STYLE = non-global`, and `DEBUG_INFORMATION_FORMAT = dwarf-with-dsym` in Release builds.',
        steps: [
          'Set `DEBUG_INFORMATION_FORMAT = dwarf-with-dsym` in your Release xcconfig so crash symbols live in dSYMs.',
          'Set `DEPLOYMENT_POSTPROCESSING = YES`, `STRIP_INSTALLED_PRODUCT = YES`, and `STRIP_STYLE = non-global`.',
          'For third-party dynamic frameworks, strip local symbols with `strip -x <binary>` after archiving.',
        ],
      },
      files,
      claims,
    };
  },
};

export const embeddedBitcodeRule: Rule = {
  meta: {
    id: 'binary/embedded-bitcode',
    shortName: 'embedded-bitcode',
    pillar: 'Binary',
    tier: 3,
    tierPriority: 10,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'macho', 'bitcode', 'binary'],
    title: 'Deprecated __LLVM bitcode embedded in Mach-O binaries',
    summary: 'Deprecated __LLVM bitcode segment embedded in Mach-O binaries.',
    rationale:
      'Apple deprecated bitcode in Xcode 14 and rejects bitcode submissions in newer SDKs. Embedded __LLVM sections significantly inflate binary size.',
    detection:
      'Checks Mach-O LC_SEGMENT / LC_SEGMENT_64 commands for __LLVM segments or __bitcode/__bundle sections on surviving slices.',
    remediation:
      'Set ENABLE_BITCODE = NO and strip bitcode from prebuilt vendor frameworks with `xcrun bitcode_strip <binary> -r -o <binary>`.',
    docs: `${DOCS_BASE}#binaryembedded-bitcode`,
  },
  run(ctx) {
    if (!ctx.ios) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const bin of ctx.ios.binaries) {
      if (ctx.isFileIgnored(bin.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(bin.path)) continue;

      const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
      const surviving = bin.architectures.filter((a) => !a.isSimulatorOrLegacy);
      const inspected = surviving.length > 0 ? surviving : bin.architectures.slice(0, 1);

      const bitcode = inspected.reduce((sum, a) => sum + (a.hasBitcode ? a.bitcodeSize : 0), 0);
      if (bitcode > 0) {
        const clampedInstall = Math.min(bin.totalSize, bitcode);
        const dl = Math.min(bin.compressedSize, Math.round(clampedInstall * ratio));
        files.push({
          path: bin.path,
          downloadBytes: dl,
          installBytes: clampedInstall,
          detail: '__LLVM segment',
        });
        claims.push({
          filePath: bin.path,
          region: 'macho:__LLVM',
          downloadBytes: dl,
          installBytes: clampedInstall,
        });
      }
    }

    if (files.length === 0) return null;

    return {
      title: `Deprecated __LLVM bitcode embedded in ${files.length} Mach-O binar${files.length === 1 ? 'y' : 'ies'}`,
      description:
        'Apple deprecated bitcode in Xcode 14 and rejects bitcode submissions in newer SDKs. Embedded __LLVM sections significantly inflate binary size.',
      evidence: {
        binaryCount: files.length,
      },
      fix: {
        kind: 'build-setting',
        summary:
          'Set `ENABLE_BITCODE = NO` and strip bitcode from prebuilt vendor frameworks using `xcrun bitcode_strip <binary> -r -o <binary>`.',
        steps: [
          'Set `ENABLE_BITCODE = NO` in your project and target build settings.',
          'For precompiled vendor frameworks containing bitcode, run `xcrun bitcode_strip <framework-binary> -r -o <framework-binary>`.',
        ],
      },
      files,
      claims,
    };
  },
};

export const swiftReflectionMetadataRule: Rule = {
  meta: {
    id: 'binary/swift-reflection-metadata',
    shortName: 'swift-reflection-metadata',
    pillar: 'Binary',
    tier: 3,
    tierPriority: 30,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'macho', 'swift', 'binary'],
    title: 'Large Swift reflection metadata',
    summary: 'Large __swift5_reflstr / __swift5_fieldmd reflection tables in Mach-O binaries.',
    rationale:
      'Swift emits reflection metadata tables for every struct, class, and enum field name unless configured otherwise, increasing __TEXT binary size.',
    detection:
      'Sums __swift5_* metadata sections across surviving arm64 slices and triggers when total size meets or exceeds thresholds.swiftMetadataBytes (default 512 KB).',
    remediation:
      'Set SWIFT_REFLECTION_METADATA_LEVEL = none (or -Xfrontend -disable-reflection-metadata) in Release builds if Mirror reflection is unused.',
    docs: `${DOCS_BASE}#binaryswift-reflection-metadata`,
  },
  run(ctx) {
    if (!ctx.ios) return null;

    const threshold = ctx.config.thresholds.swiftMetadataBytes;
    let totalSwiftMeta = 0;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const bin of ctx.ios.binaries) {
      if (ctx.isFileIgnored(bin.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(bin.path)) continue;

      const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
      const slice =
        bin.architectures.find((a) => !a.isSimulatorOrLegacy && (a.arch === 'arm64' || a.arch === 'arm64e')) ??
        bin.architectures.find((a) => !a.isSimulatorOrLegacy) ??
        bin.architectures[0];

      if (slice && slice.swiftMetadataSize >= 64 * 1024) {
        const clampedInstall = Math.min(slice.size, slice.swiftMetadataSize);
        totalSwiftMeta += clampedInstall;
        const reclaimIn = Math.round(clampedInstall * 0.5);
        const reclaimDl = Math.min(bin.compressedSize, Math.round(reclaimIn * ratio));
        files.push({
          path: bin.path,
          downloadBytes: reclaimDl,
          installBytes: reclaimIn,
          detail: `swift metadata: ${clampedInstall} B`,
        });
        claims.push({
          filePath: bin.path,
          region: 'macho:__swift5',
          downloadBytes: reclaimDl,
          installBytes: reclaimIn,
        });
      }
    }

    if (totalSwiftMeta < threshold || files.length === 0) return null;

    return {
      title: 'Large Swift reflection metadata (__swift5_reflstr / __swift5_fieldmd)',
      description:
        'Swift emits reflection metadata tables for every struct/class/enum field name unless disabled, increasing __TEXT binary size.',
      evidence: {
        totalSwiftMetadataBytes: totalSwiftMeta,
        thresholdBytes: threshold,
        binaryCount: files.length,
      },
      fix: {
        kind: 'build-setting',
        summary:
          'Set `SWIFT_REFLECTION_METADATA_LEVEL = none` (or `-Xfrontend -disable-reflection-metadata`) in Release builds if Swift `Mirror` reflection is not required.',
        steps: [
          'Audit whether your app or dependencies rely on Swift `Mirror` introspection at runtime.',
          'Set `SWIFT_REFLECTION_METADATA_LEVEL = without-names` or `none` in Release build settings.',
          'Verify runtime serialization and SwiftUI previews/tests after disabling reflection names.',
        ],
      },
      files,
      claims,
    };
  },
};

export const unstrippedElfRule: Rule = {
  meta: {
    id: 'binary/unstripped-elf',
    shortName: 'unstripped-elf',
    pillar: 'Binary',
    tier: 3,
    tierPriority: 15,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['android'],
    tags: ['android', 'elf', 'symbols', 'binary'],
    title: 'Unstripped native .so ELF libraries',
    summary: '.symtab or DWARF .debug_* / .zdebug_* sections retained in Android native .so files.',
    rationale:
      'Native Android .so libraries containing .symtab or DWARF debug sections bloat both download and install size without affecting runtime execution.',
    detection:
      'Parses 32/64-bit ELF section headers across native .so files and measures .symtab, .strtab, and .debug_*/.zdebug_* section sizes.',
    remediation:
      'Strip native libraries in release builds with `llvm-strip --strip-unneeded` and avoid keeping debug symbols in `packaging.jniLibs.keepDebugSymbols`.',
    docs: `${DOCS_BASE}#binaryunstripped-elf`,
  },
  run(ctx) {
    if (!ctx.android) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    let debugSectionCount = 0;

    for (const lib of ctx.android.nativeLibs) {
      if (ctx.isFileIgnored(lib.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(lib.path)) continue;
      if (!lib.isUnstripped || lib.reclaimableBytes <= 0) continue;

      const ratio = lib.fileSize > 0 ? lib.compressedSize / lib.fileSize : 1;
      const dl = Math.min(lib.compressedSize, Math.round(lib.reclaimableBytes * ratio));
      const details = [
        lib.hasSymtab ? '.symtab' : '',
        lib.debugSections.length > 0 ? lib.debugSections.slice(0, 3).join(',') : '',
      ]
        .filter(Boolean)
        .join(' + ');

      debugSectionCount += lib.debugSections.length;
      files.push({
        path: lib.path,
        downloadBytes: dl,
        installBytes: lib.reclaimableBytes,
        detail: details || 'unstripped symbols',
      });
      claims.push({
        filePath: lib.path,
        region: 'elf:symtab+debug',
        downloadBytes: dl,
        installBytes: lib.reclaimableBytes,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `${files.length} unstripped native .so ELF librar${files.length === 1 ? 'y' : 'ies'}`,
      description:
        'Native Android `.so` libraries contain `.symtab` or DWARF `.debug_*` sections that bloat download and install size without affecting runtime behavior.',
      evidence: {
        libraryCount: files.length,
        debugSectionCount,
      },
      fix: {
        kind: 'build-setting',
        summary:
          'Strip native libraries in release builds (remove `packaging.jniLibs.keepDebugSymbols` overrides and run `llvm-strip --strip-unneeded` on prebuilt `.so` files).',
        steps: [
          'Check `build.gradle` / `build.gradle.kts` for `packaging.jniLibs.keepDebugSymbols` keeping release `.so` symbols.',
          'Configure `android.defaultConfig.ndk.debugSymbolLevel = "FULL"` so Google Play receives separate symbol bundles while shipping stripped `.so` binaries.',
          'Strip any prebuilt vendor `.so` binaries with `llvm-strip --strip-unneeded`.',
        ],
      },
      files,
      claims,
    };
  },
};

export const BINARY_RULES: Rule[] = [
  unusedMachOSlicesRule,
  unstrippedMachORule,
  embeddedBitcodeRule,
  swiftReflectionMetadataRule,
  unstrippedElfRule,
];
