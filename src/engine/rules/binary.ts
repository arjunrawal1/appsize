import type { FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';
const ALIGNMENT_64BIT_ABIS = new Set(['arm64-v8a', 'x86_64']);
const UNOBFUSCATED_DEX_MIN_BYTES = 2 * 1024 * 1024; // 2 MB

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
    summary: 'Simulator (x86_64, i386, arm64 simulator) or legacy 32-bit (armv7*) Mach-O slices shipped in iOS bundle.',
    rationale:
      'Fat Mach-O binaries containing simulator or 32-bit legacy slices cannot run on modern 64-bit iOS devices, inflate universal archives, and can trigger App Store submission failures.',
    detection:
      'Parses FAT/FAT64 Mach-O headers and LC_BUILD_VERSION load commands to flag any simulator (including Apple Silicon arm64 simulator) or legacy 32-bit slice.',
    remediation:
      'Distribute vendor SDKs as XCFrameworks or strip unused slices with `lipo -remove <arch>` during archive build phases.',
    fixKind: 'build-setting',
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
        'Fat Mach-O binaries contain simulator (x86_64/i386/arm64-simulator) or legacy 32-bit (armv7) slices that cannot run on modern arm64 iOS devices and can trigger App Store rejection.',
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
    fixKind: 'build-setting',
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
      if (surviving.length === 0) continue;

      const bitcode = surviving.reduce((sum, a) => sum + (a.hasBitcode ? a.bitcodeSize : 0), 0);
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

export const flutterUnsplitDebugInfoRule: Rule = {
  meta: {
    id: 'binary/flutter-unsplit-debug-info',
    shortName: 'flutter-unsplit-debug-info',
    pillar: 'Binary',
    tier: 3,
    tierPriority: 12,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['flutter', 'binary', 'debug', 'symbols'],
    title: 'Flutter AOT binary retains unsplit debug symbols',
    summary: 'DWARF/symbol data retained in App.framework/App or libapp.so (missing --split-debug-info).',
    rationale:
      'Building a Flutter release without `--split-debug-info` leaves DWARF debug tables and symbol info inside `App.framework/App` or `libapp.so`, increasing download and install size without benefiting end users.',
    detection:
      'Checks detected Flutter AOT binaries (`App.framework/App` on iOS, `lib/*/libapp.so` on Android) for embedded DWARF `.debug_*` or symbol table sections.',
    remediation:
      'Build release artifacts with `flutter build ipa --obfuscate --split-debug-info=build/symbols` or `flutter build appbundle --obfuscate --split-debug-info=build/symbols`.',
    fixKind: 'build-setting',
    docs: `${DOCS_BASE}#binaryflutter-unsplit-debug-info`,
  },
  run(ctx) {
    if (!ctx.flutter?.hasUnsplitDebugInfo || ctx.flutter.unsplitDebugBinaries.length === 0) {
      return null;
    }

    const fileMap = new Map(ctx.files.map((f) => [f.path, f]));
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const bin of ctx.flutter.unsplitDebugBinaries) {
      if (ctx.isFileIgnored(bin.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(bin.path)) continue;

      const entry = fileMap.get(bin.path);
      const totalInstall = entry?.uncompressedSize ?? bin.debugBytes;
      const totalDownload = entry?.compressedSize ?? bin.debugBytes;
      const ratio = totalInstall > 0 ? totalDownload / totalInstall : 1;
      const clampedInstall = Math.min(totalInstall, bin.debugBytes);
      const dl = Math.min(totalDownload, Math.round(clampedInstall * ratio));
      const region = bin.path.toLowerCase().endsWith('.so') ? 'elf:symtab+debug' : 'macho:LC_SYMTAB';

      files.push({
        path: bin.path,
        downloadBytes: dl,
        installBytes: clampedInstall,
        detail: bin.detail,
      });
      claims.push({
        filePath: bin.path,
        region,
        downloadBytes: dl,
        installBytes: clampedInstall,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `Flutter AOT binary ships unsplit debug symbols (${files.length} binar${files.length === 1 ? 'y' : 'ies'})`,
      description:
        'Flutter AOT snapshot binaries (`App.framework/App` or `libapp.so`) contain embedded debug/symbol sections because `--split-debug-info` was not enabled.',
      evidence: {
        binaryCount: files.length,
        totalDebugBytes: ctx.flutter.unsplitDebugInfoBytes,
      },
      fix: {
        kind: 'build-setting',
        summary:
          'Pass `--split-debug-info=<dir>` (and optionally `--obfuscate`) to `flutter build` so debug symbols are externalized for crash symbolication.',
        steps: [
          'Update your release build command to include `--split-debug-info=build/app/outputs/symbols`.',
          'Optionally add `--obfuscate` to further shrink Dart symbol names.',
          'Archive the generated `.symbols` files in CI for `flutter symbolize` crash decoding.',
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
    fixKind: 'build-setting',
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
      if (ctx.ledger.isRegionClaimed(lib.path, 'elf:symtab+debug')) continue;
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
    fixKind: 'build-setting',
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
      if (ctx.ledger.isRegionClaimed(bin.path, 'macho:LC_SYMTAB')) continue;

      const ratio = bin.totalSize > 0 ? bin.compressedSize / bin.totalSize : 1;
      const surviving = bin.architectures.filter((a) => !a.isSimulatorOrLegacy);
      if (surviving.length === 0) continue;

      let binSavings = 0;
      let binLocal = 0;
      let binDebug = 0;
      for (const arch of surviving) {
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
    fixKind: 'build-setting',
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
        bin.architectures.find((a) => !a.isSimulatorOrLegacy);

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

export const elf16KbAlignmentRule: Rule = {
  meta: {
    id: 'binary/elf-16kb-alignment',
    shortName: 'elf-16kb-alignment',
    pillar: 'Binary',
    tier: 3,
    tierPriority: 35,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: true,
    platforms: ['android'],
    tags: ['android', 'elf', 'alignment', 'binary', '16kb'],
    title: 'Native 64-bit .so libraries lack 16 KB ELF page alignment',
    summary: 'arm64-v8a / x86_64 .so has PT_LOAD p_align < 16384 (Android 15+ requirement).',
    rationale:
      'Android 15+ and Google Play require 64-bit native `.so` libraries (`arm64-v8a`, `x86_64`) to align `PT_LOAD` program segments on 16 KB (16384-byte) boundaries; unaligned libraries fail to load on 16 KB page-size devices.',
    detection:
      'Inspects ELF64 program headers (`PT_LOAD`) across `arm64-v8a` and `x86_64` `.so` libraries and flags any binary where `minLoadAlign < 16384` or is not a multiple of 16384.',
    remediation:
      'Upgrade to Android NDK r28+ (default 16 KB alignment) or pass `-Wl,-z,max-page-size=16384` to the linker and upgrade prebuilt third-party SDKs.',
    fixKind: 'build-setting',
    docs: `${DOCS_BASE}#binaryelf-16kb-alignment`,
  },
  run(ctx) {
    if (!ctx.android) return null;

    const files: FindingFile[] = [];
    const abis = new Set<string>();

    for (const lib of ctx.android.nativeLibs) {
      if (ctx.isFileIgnored(lib.path)) continue;
      if (!ALIGNMENT_64BIT_ABIS.has(lib.abi)) continue;
      if (lib.is16KbAligned !== false) continue;

      abis.add(lib.abi);
      files.push({
        path: lib.path,
        downloadBytes: lib.compressedSize,
        installBytes: lib.fileSize,
        detail: `PT_LOAD p_align=${lib.minLoadAlign ?? 'unknown'} (< 16384)`,
      });
    }

    if (files.length === 0) return null;

    const sortedAbis = Array.from(abis).sort();
    return {
      title: `${files.length} 64-bit .so librar${files.length === 1 ? 'y lacks' : 'ies lack'} 16 KB ELF PT_LOAD alignment`,
      description:
        'One or more 64-bit Android native libraries (`arm64-v8a` / `x86_64`) have `PT_LOAD` segments aligned below 16 KB, violating Android 15+ and Google Play 16 KB page-size compatibility requirements.',
      evidence: {
        unalignedCount: files.length,
        abis: sortedAbis,
        requiredAlignBytes: 16384,
      },
      fix: {
        kind: 'build-setting',
        summary:
          'Rebuild native libraries with Android NDK r28+ or add `-Wl,-z,max-page-size=16384` linker flags, and update prebuilt third-party `.so` dependencies.',
        steps: [
          'Upgrade Android Gradle Plugin (8.5.1+) and Android NDK to r28+ where 16 KB alignment is enabled by default.',
          'For NDK r27 or custom CMake/ndk-build scripts, pass `-Wl,-z,max-page-size=16384` in linker flags.',
          'Update any third-party AAR/SDK dependencies shipping unaligned `.so` binaries and verify with `appsize inspect`.',
        ],
      },
      files,
      claims: [],
    };
  },
};

export const unobfuscatedDexRule: Rule = {
  meta: {
    id: 'binary/unobfuscated-dex',
    shortName: 'unobfuscated-dex',
    pillar: 'Binary',
    tier: 4,
    tierPriority: 30,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: true,
    structural: false,
    platforms: ['android'],
    tags: ['android', 'dex', 'r8', 'binary'],
    title: 'Large DEX bytecode appears unshrunk/unobfuscated (R8 disabled)',
    summary: 'Large release DEX (>= 2 MB) appears unshrunk/unobfuscated (R8/ProGuard disabled).',
    rationale:
      'Shipping release Android DEX files without R8 code shrinking leaves unused library classes, methods, and verbose internal identifiers in the bundle.',
    detection:
      'Sums parsed DEX file sizes and inspects class-name obfuscation ratio across `class_defs`; triggers when total DEX size >= 2 MB and `likelyObfuscated === false`.',
    remediation:
      'Enable `isMinifyEnabled = true` and `isShrinkResources = true` in your Android release buildType.',
    fixKind: 'build-setting',
    docs: `${DOCS_BASE}#binaryunobfuscated-dex`,
  },
  run(ctx) {
    if (!ctx.android || ctx.android.dexFiles.length === 0) return null;

    const eligibleDex = ctx.android.dexFiles.filter(
      (d) =>
        !ctx.isFileIgnored(d.path) &&
        !ctx.ledger.isWholeFileClaimed(d.path) &&
        d.likelyObfuscated !== undefined &&
        (d.packages?.length ?? 0) > 0
    );
    if (eligibleDex.length === 0) return null;

    const totalUncompressed = eligibleDex.reduce((s, d) => s + d.fileSize, 0);
    if (totalUncompressed < UNOBFUSCATED_DEX_MIN_BYTES) return null;

    const totalClasses = eligibleDex.reduce((s, d) => s + d.classDefsSize, 0);
    const totalObfuscated = eligibleDex.reduce((s, d) => s + (d.obfuscatedClassCount ?? 0), 0);
    const avgRatio = totalClasses > 0 ? Number((totalObfuscated / totalClasses).toFixed(4)) : 0;

    // Require overall weighted obfuscation across DEX files to be low (prevents small
    // secondary DEX files from either masking an unshrunk primary DEX or false-positiving)
    if (avgRatio >= 0.2) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    for (const dex of eligibleDex) {
      const dl = Math.round(dex.compressedSize * 0.25);
      const inst = Math.round(dex.fileSize * 0.25);
      files.push({
        path: dex.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: `${dex.classDefsSize} classes, ${Math.round((dex.obfuscatedClassRatio ?? 0) * 100)}% obfuscated`,
      });
      claims.push({
        filePath: dex.path,
        region: 'transform:dex-r8-shrink',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    return {
      title: `Large DEX bytecode (${eligibleDex.length} file${eligibleDex.length === 1 ? '' : 's'}) appears unshrunk/unobfuscated`,
      description:
        'Release DEX files exceed 2 MB and show almost no short obfuscated class names, indicating R8/ProGuard shrinking may be disabled.',
      evidence: {
        dexFileCount: eligibleDex.length,
        totalDexBytes: totalUncompressed,
        totalClasses,
        obfuscatedClassRatio: avgRatio,
      },
      fix: {
        kind: 'build-setting',
        summary:
          'Enable R8 code shrinking (`isMinifyEnabled = true`, `isShrinkResources = true`) in your Android release `buildTypes.release` configuration.',
        steps: [
          'In `app/build.gradle.kts`, set `isMinifyEnabled = true` and `isShrinkResources = true` under `buildTypes { release { ... } }`.',
          'Use `getDefaultProguardFile("proguard-android-optimize.txt")` and keep rules only for reflection-accessed models.',
          'Upload the generated `mapping.txt` to Google Play / crash reporting for stack-trace deobfuscation.',
        ],
      },
      files,
      claims,
    };
  },
};

export const BINARY_RULES: Rule[] = [
  unusedMachOSlicesRule,
  embeddedBitcodeRule,
  flutterUnsplitDebugInfoRule,
  unstrippedElfRule,
  unstrippedMachORule,
  swiftReflectionMetadataRule,
  elf16KbAlignmentRule,
  unobfuscatedDexRule,
];
