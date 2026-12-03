import type { FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';
const PLAIN_JS_MIN_BYTES = 500 * 1024; // 500 KB
const LOCALIZATION_FLOOR_BYTES = 100 * 1024; // 100 KB
const LOCALIZATION_FLOOR_SHARE = 0.01; // 1% of bundle download size

export const debugArtifactsRule: Rule = {
  meta: {
    id: 'packaging/debug-artifacts',
    shortName: 'debug-artifacts',
    pillar: 'Packaging',
    tier: 1,
    tierPriority: 10,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['packaging', 'debug', 'sourcemaps', 'symbols'],
    title: 'Debug or build artifacts bundled in release artifact',
    summary: '.dSYM, .js.map, .hbc.map, .bc, .a, .pdb, .swiftmodule/.swiftdoc/.swiftinterface in release bundle.',
    rationale:
      'Debug symbols, JavaScript source maps, bitcode, static archives, and Swift module files are build-time artifacts that should never ship inside production mobile bundles.',
    detection:
      'Flags all files classified into the debug category within the shipped app payload (sibling dSYMs outside .xcarchive .app bundles are excluded).',
    remediation:
      'Exclude .dSYM, .map, .bc, .a, and .swiftmodule files from bundle copy phases and upload symbols/source maps separately to crash reporting.',
    fixKind: 'packaging',
    docs: `${DOCS_BASE}#packagingdebug-artifacts`,
  },
  run(ctx) {
    const debugFiles = ctx.files.filter(
      (f) => f.category === 'debug' && !ctx.isFileIgnored(f.path) && !ctx.ledger.isWholeFileClaimed(f.path)
    );
    if (debugFiles.length === 0) return null;

    const files: FindingFile[] = debugFiles.map((f) => ({
      path: f.path,
      downloadBytes: f.compressedSize,
      installBytes: f.uncompressedSize,
    }));
    const claims: ByteClaimRequest[] = debugFiles.map((f) => ({
      filePath: f.path,
      downloadBytes: f.compressedSize,
      installBytes: f.uncompressedSize,
    }));

    return {
      title: `${debugFiles.length} debug/build artifact${debugFiles.length === 1 ? '' : 's'} bundled in release artifact`,
      description:
        'Files such as `.dSYM`, source maps (`.map`), LLVM bitcode (`.bc`), or static archives (`.a`) were packaged into the final mobile app bundle.',
      evidence: {
        artifactCount: debugFiles.length,
      },
      fix: {
        kind: 'packaging',
        summary:
          'Exclude `.dSYM`, `.map`, `.bc`, and `.a` files from the app packaging phase and upload symbols/source maps separately to your crash reporting service.',
        steps: [
          'Remove `.dSYM`, `.map`, `.bc`, `.a`, and `.swiftmodule` files from Copy Bundle Resources or Android `assets/`.',
          'Upload source maps and symbol archives directly from CI to your crash reporting tool instead of shipping them to users.',
        ],
      },
      files,
      claims,
    };
  },
};

export const multiAbiUniversalApkRule: Rule = {
  meta: {
    id: 'packaging/multi-abi-universal-apk',
    shortName: 'multi-abi-universal-apk',
    pillar: 'Packaging',
    tier: 1,
    tierPriority: 30,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['android'],
    tags: ['android', 'packaging', 'abi', 'apk'],
    title: 'Universal APK bundles multiple native ABIs',
    summary: 'Universal APK shipping multiple native ABIs instead of AAB or per-ABI splits.',
    rationale:
      'Shipping a universal APK forces every user to download native .so libraries for CPU architectures their device cannot execute.',
    detection:
      'Triggers on .apk bundles containing more than one ABI directory under lib/ and claims all non-primary ABI .so libraries.',
    remediation:
      'Publish an Android App Bundle (.aab) so Google Play delivers per-ABI splits, or enable `splits.abi` in Gradle.',
    fixKind: 'packaging',
    docs: `${DOCS_BASE}#packagingmulti-abi-universal-apk`,
  },
  run(ctx) {
    if (!ctx.android || ctx.android.format !== 'apk' || ctx.android.abis.length <= 1) {
      return null;
    }

    const primary = ctx.android.abis.find((a) => a.abi === 'arm64-v8a') ?? ctx.android.abis[0]!;
    const nonPrimaryAbis = new Set(
      ctx.android.abis.filter((a) => a.abi !== primary.abi).map((a) => a.abi)
    );

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;
      const match = file.path.match(/(?:^|\/)lib\/([^/]+)\//);
      const abi = match?.[1];
      if (!abi || !nonPrimaryAbis.has(abi)) continue;

      files.push({
        path: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
        detail: `non-primary ABI: ${abi}`,
      });
      claims.push({
        filePath: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
      });
    }

    if (files.length === 0) return null;

    const abiNames = ctx.android.abis.map((a) => a.abi).sort();
    return {
      title: `Universal APK ships ${ctx.android.abis.length} native ABIs (${abiNames.join(', ')})`,
      description:
        'Shipping a universal APK forces every user to download native `.so` binaries for architectures their device cannot execute.',
      evidence: {
        primaryAbi: primary.abi,
        abis: abiNames,
        nonPrimaryFileCount: files.length,
      },
      fix: {
        kind: 'packaging',
        summary:
          'Publish an Android App Bundle (`.aab`) so Google Play delivers per-ABI split APKs, or enable `splits.abi` in `build.gradle` for direct APK distribution.',
        steps: [
          'Build release artifacts with `./gradlew bundleRelease` to produce an `.aab`.',
          'For sideloaded or non-Play distribution, configure `android.splits.abi { enable = true; universalApk = false }` in Gradle.',
        ],
      },
      files,
      claims,
    };
  },
};

export const rnHermesDebugInfoRule: Rule = {
  meta: {
    id: 'packaging/rn-hermes-debug-info',
    shortName: 'rn-hermes-debug-info',
    pillar: 'Packaging',
    tier: 3,
    tierPriority: 25,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['react-native', 'hermes', 'packaging', 'debug'],
    title: 'Hermes bytecode (.hbc) includes embedded debug info',
    summary: 'Hermes .hbc bytecode includes non-empty trailing debug info table (debugInfoOffset > 0).',
    rationale:
      'Hermes bytecode compiled without stripping debug tables carries source locations and stack-frame metadata at the tail of the `.hbc` file, inflating bundle size.',
    detection:
      'Parses Hermes `.hbc` headers across detected React Native bundles and flags bundles with `debugInfoOffset > 0` and `debugInfoBytes > 0`.',
    remediation:
      'Pass `-O` and strip debug info (avoid `-g`) during `hermesc` compilation, and upload external `.hbc.map` source maps separately.',
    fixKind: 'packaging',
    docs: `${DOCS_BASE}#packagingrn-hermes-debug-info`,
  },
  run(ctx) {
    if (!ctx.reactNative) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    let totalDebugBytes = 0;

    for (const bundle of ctx.reactNative.bundles) {
      if (bundle.kind !== 'hermes' || !bundle.hermes?.hasDebugInfo || bundle.hermes.debugInfoBytes <= 0) {
        continue;
      }
      if (ctx.isFileIgnored(bundle.path) || ctx.ledger.isWholeFileClaimed(bundle.path)) {
        continue;
      }

      const ratio = bundle.uncompressedSize > 0 ? bundle.compressedSize / bundle.uncompressedSize : 1;
      const inst = Math.min(bundle.uncompressedSize, bundle.hermes.debugInfoBytes);
      const dl = Math.min(bundle.compressedSize, Math.round(inst * ratio));
      totalDebugBytes += inst;

      files.push({
        path: bundle.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: `Hermes v${bundle.hermes.version}, debugInfoOffset=${bundle.hermes.debugInfoOffset}`,
      });
      claims.push({
        filePath: bundle.path,
        region: 'hermes:debug-info',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `Hermes bytecode ships embedded debug info (${files.length} bundle${files.length === 1 ? '' : 's'})`,
      description:
        'One or more Hermes `.hbc` bytecode bundles include a non-empty trailing debug info table instead of relying on externalized source maps.',
      evidence: {
        bundleCount: files.length,
        totalDebugInfoBytes: totalDebugBytes,
      },
      fix: {
        kind: 'packaging',
        summary:
          'Compile release Hermes bytecode with `hermesc -O -output-source-map` (without `-g`) and upload the separate source map to crash reporting.',
        steps: [
          'Inspect `hermesFlags` in `app/build.gradle` (Android) or Podfile/Xcode React Native build scripts (iOS) to remove `-g` / debug flags.',
          'Use `-O -output-source-map` so crash symbolication uses externalized source maps rather than inline `.hbc` debug info.',
        ],
      },
      files,
      claims,
    };
  },
};

export const androidExtractNativeLibsMismatchRule: Rule = {
  meta: {
    id: 'packaging/android-extract-native-libs-mismatch',
    shortName: 'android-extract-native-libs-mismatch',
    pillar: 'Packaging',
    tier: 4,
    tierPriority: 15,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: true,
    platforms: ['android'],
    tags: ['android', 'packaging', 'elf', 'native-libs'],
    title: 'Android extractNativeLibs setting mismatches .so compression',
    summary: 'Uncompressed .so paired with extractNativeLibs=true (double install size) or compressed .so with extractNativeLibs=false.',
    rationale:
      'Storing `.so` files uncompressed while `extractNativeLibs="true"` wastes both download compression and disk install space (Android extracts a duplicate copy on disk). Conversely, storing `.so` compressed while `extractNativeLibs="false"` prevents direct mmap loading.',
    detection:
      'Cross-checks `AndroidManifest.xml` `android:extractNativeLibs` against the actual ZIP compression method (`0` = stored, `8` = deflated) of `.so` files.',
    remediation:
      'Align `packaging.jniLibs.useLegacyPackaging` with `android:extractNativeLibs` (prefer `useLegacyPackaging = false` + `extractNativeLibs="false"` on modern Android).',
    fixKind: 'packaging',
    docs: `${DOCS_BASE}#packagingandroid-extract-native-libs-mismatch`,
  },
  run(ctx) {
    const pkg = ctx.android?.nativeLibPackaging;
    if (!ctx.android || !pkg) return null;
    if (
      pkg.status !== 'uncompressed-with-extract-true' &&
      pkg.status !== 'compressed-with-extract-false'
    ) {
      return null;
    }

    const isUncompTrue = pkg.status === 'uncompressed-with-extract-true';
    const matchingLibs = ctx.android.nativeLibs.filter((lib) => {
      if (ctx.isFileIgnored(lib.path)) return false;
      return isUncompTrue ? lib.isUncompressedInArchive === true : lib.isUncompressedInArchive === false;
    });
    if (matchingLibs.length === 0) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const lib of matchingLibs) {
      if (isUncompTrue) {
        // Switching extractNativeLibs to false avoids extracting a duplicate copy on device install
        files.push({
          path: lib.path,
          downloadBytes: 0,
          installBytes: lib.fileSize,
          detail: 'stored uncompressed (method 0) with extractNativeLibs=true',
        });
        if (!ctx.ledger.isWholeFileClaimed(lib.path)) {
          claims.push({
            filePath: lib.path,
            region: 'packaging:extract-native-libs',
            downloadBytes: 0,
            installBytes: lib.fileSize,
          });
        }
      } else {
        files.push({
          path: lib.path,
          downloadBytes: lib.compressedSize,
          installBytes: lib.fileSize,
          detail: 'compressed (method 8) with extractNativeLibs=false',
        });
      }
    }

    return {
      title: isUncompTrue
        ? `Uncompressed .so libraries paired with extractNativeLibs="true" (${matchingLibs.length} lib${matchingLibs.length === 1 ? '' : 's'})`
        : `Compressed .so libraries paired with extractNativeLibs="false" (${matchingLibs.length} lib${matchingLibs.length === 1 ? '' : 's'})`,
      description: isUncompTrue
        ? 'Native `.so` libraries are stored uncompressed in the archive while `android:extractNativeLibs="true"`, forfeiting ZIP download compression AND forcing Android to extract a duplicate copy on disk.'
        : 'Native `.so` libraries are ZIP-compressed while `android:extractNativeLibs="false"`, preventing Android from memory-mapping libraries directly from the APK.',
      evidence: {
        status: pkg.status,
        extractNativeLibs: pkg.extractNativeLibs ?? null,
        uncompressedCount: pkg.uncompressedCount,
        compressedCount: pkg.compressedCount,
      },
      fix: {
        kind: 'packaging',
        summary: isUncompTrue
          ? 'Set `android:extractNativeLibs="false"` and `packaging.jniLibs.useLegacyPackaging = false` (or enable compression if targeting API < 23).'
          : 'Set `packaging.jniLibs.useLegacyPackaging = false` so AGP stores `.so` libraries page-aligned and uncompressed when `extractNativeLibs="false"`.',
        steps: [
          'Check `android:extractNativeLibs` in `AndroidManifest.xml` and merged library manifests.',
          'Set `android { packaging { jniLibs { useLegacyPackaging = false } } }` in Gradle for Android 6.0+ direct mmap loading (zero duplicate extracted disk copy).',
          'If you explicitly want compressed `.so` downloads over install size, set `useLegacyPackaging = true` and `extractNativeLibs="true"`.',
        ],
      },
      files,
      claims,
    };
  },
};

export const rnJsInsteadOfHermesRule: Rule = {
  meta: {
    id: 'packaging/rn-js-instead-of-hermes',
    shortName: 'rn-js-instead-of-hermes',
    pillar: 'Packaging',
    tier: 4,
    tierPriority: 30,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['react-native', 'hermes', 'javascript', 'packaging'],
    title: 'Plain or unminified JavaScript bundle shipped instead of Hermes bytecode',
    summary: 'Large plain JS bundle (>= 500 KB) shipped instead of Hermes .hbc bytecode, or unminified JS.',
    rationale:
      'Shipping plain text (or unminified) JavaScript bundles instead of precompiled Hermes `.hbc` bytecode increases install footprint, startup parse time, and memory usage.',
    detection:
      'Inspects detected React Native JS bundles (`main.jsbundle`, `assets/index.android.bundle`, etc.) and flags plain JS bundles that are unminified or >= 500 KB.',
    remediation:
      'Enable Hermes in React Native / Expo release builds and ensure Metro minification is enabled.',
    fixKind: 'packaging',
    docs: `${DOCS_BASE}#packagingrn-js-instead-of-hermes`,
  },
  run(ctx) {
    if (!ctx.reactNative) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    let unminifiedCount = 0;

    for (const bundle of ctx.reactNative.bundles) {
      if (bundle.kind !== 'js') continue;
      if (ctx.isFileIgnored(bundle.path) || ctx.ledger.isWholeFileClaimed(bundle.path)) continue;

      const isUnminified = bundle.isMinified === false;
      if (!isUnminified && bundle.uncompressedSize < PLAIN_JS_MIN_BYTES) continue;

      if (isUnminified) unminifiedCount += 1;
      const dlRatio = isUnminified ? 0.5 : 0.25;
      const inRatio = isUnminified ? 0.55 : 0.3;
      const dl = Math.round(bundle.compressedSize * dlRatio);
      const inst = Math.round(bundle.uncompressedSize * inRatio);

      files.push({
        path: bundle.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: isUnminified
          ? `unminified plain JS (avg line ${bundle.averageLineLength ?? 0} chars)`
          : 'plain JS bundle (not Hermes .hbc)',
      });
      claims.push({
        filePath: bundle.path,
        region: 'transform:rn-hermes',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    if (files.length === 0) return null;

    return {
      title:
        unminifiedCount > 0
          ? `Unminified plain JavaScript bundle shipped (${files.length} bundle${files.length === 1 ? '' : 's'})`
          : `Plain JavaScript bundle shipped instead of Hermes .hbc (${files.length} bundle${files.length === 1 ? '' : 's'})`,
      description:
        unminifiedCount > 0
          ? 'A React Native JavaScript bundle appears unminified and was not precompiled to Hermes `.hbc` bytecode.'
          : 'A large plain-text JavaScript bundle is shipped instead of precompiled Hermes `.hbc` bytecode.',
      evidence: {
        plainJsBundleCount: files.length,
        unminifiedCount,
        isExpo: ctx.reactNative.isExpo,
      },
      fix: {
        kind: 'packaging',
        summary:
          'Enable Hermes bytecode compilation (`hermesEnabled=true` / `jsEngine: "hermes"`) and ensure production Metro minification (`--dev false --minify true`).',
        steps: [
          'Android: set `hermesEnabled=true` in `android/gradle.properties`.',
          'iOS: set `:hermes_enabled => true` in `ios/Podfile` and run `pod install`.',
          'Expo: confirm `"jsEngine": "hermes"` in `app.json` / `app.config.js` and build with production mode.',
        ],
      },
      files,
      claims,
    };
  },
};

export const localizationBloatRule: Rule = {
  meta: {
    id: 'packaging/localization-bloat',
    shortName: 'localization-bloat',
    pillar: 'Packaging',
    tier: 4,
    tierPriority: 40,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['ios', 'android', 'packaging', 'localization'],
    title: 'Localization bloat across bundled locales',
    summary: 'Excessive .lproj locales (>= 15 with >= 100 KB or >= 1% of download, or >= 5% and >= 512 KB) or unpruned Android resource locales.',
    rationale:
      'Transitive third-party SDKs frequently bundle dozens of unused localization resources, inflating both iOS `.lproj` bundles and Android `resources.arsc`.',
    detection:
      'On iOS aggregates `.lproj` files and fires when either (a) locale count >= thresholds.localizationMinCount AND total `.lproj` download bytes >= 100 KB or >= min(1%, thresholds.localizationMinShare) of bundle download size, or (b) total `.lproj` download bytes >= 512 KB AND >= thresholds.localizationMinShare of bundle download size. On Android APKs (or AABs with language splits disabled), flags `resourceTable.locales.length >= thresholds.localizationMinCount`.',
    remediation:
      'Audit supported locales (`CFBundleLocalizations` on iOS; `androidResources.localeFilters` / `resConfigs` on Android) and prune unused SDK locales.',
    fixKind: 'packaging',
    docs: `${DOCS_BASE}#packaginglocalization-bloat`,
  },
  run(ctx) {
    const minCount = ctx.config.thresholds.localizationMinCount;
    const minShare = ctx.config.thresholds.localizationMinShare;

    if (ctx.ios && ctx.ios.localizations.length > 0) {
      const locFiles = ctx.files.filter(
        (f) =>
          f.category === 'localization' &&
          !ctx.isFileIgnored(f.path) &&
          !ctx.ledger.isWholeFileClaimed(f.path)
      );
      if (locFiles.length === 0) return null;

      const totalLocDownload = locFiles.reduce((s, f) => s + f.compressedSize, 0);
      const ratio = totalLocDownload / Math.max(1, ctx.downloadSize);
      const shareFloor = Math.min(LOCALIZATION_FLOOR_SHARE, minShare);
      const meetsCountCondition =
        ctx.ios.localizations.length >= minCount &&
        (totalLocDownload >= LOCALIZATION_FLOOR_BYTES || ratio >= shareFloor);
      const meetsShareCondition = totalLocDownload >= 512 * 1024 && ratio >= minShare;

      if (!meetsCountCondition && !meetsShareCondition) {
        return null;
      }

      const files: FindingFile[] = [];
      const claims: ByteClaimRequest[] = [];

      for (const file of locFiles) {
        const dl = Math.round(file.compressedSize * 0.4);
        const inst = Math.round(file.uncompressedSize * 0.4);
        files.push({
          path: file.path,
          downloadBytes: dl,
          installBytes: inst,
        });
        claims.push({
          filePath: file.path,
          region: 'transform:localization-trim',
          downloadBytes: dl,
          installBytes: inst,
        });
      }

      return {
        title: `Localization bloat (${ctx.ios.localizations.length} .lproj bundles totaling ${(ratio * 100).toFixed(1)}% of download)`,
        description:
          'Many `.lproj` localization directories (often pulled in transitively by third-party SDKs) or large localized resources are bundled.',
        evidence: {
          localeCount: ctx.ios.localizations.length,
          totalLocalizationDownloadBytes: totalLocDownload,
          downloadSharePercent: Number((ratio * 100).toFixed(2)),
        },
        fix: {
          kind: 'packaging',
          summary:
            'Audit supported locales in `CFBundleLocalizations`, prune unused third-party SDK `.lproj` folders during build, and avoid duplicating large images/storyboards per locale.',
          steps: [
            'Verify `CFBundleLocalizations` matches only the languages your product actively supports.',
            'Prune extraneous `.lproj` directories pulled in by third-party SDK frameworks during post-build packaging.',
            'Move language-independent images and assets out of `.lproj` folders.',
          ],
        },
        files,
        claims,
      };
    }

    if (ctx.android && ctx.android.resourceTable) {
      const canLanguageSplit =
        ctx.android.format === 'aab' && ctx.android.bundleConfig?.languageSplitEnabled !== false;
      if (canLanguageSplit) return null;

      const locales = ctx.android.resourceTable.locales;
      if (locales.length < minCount) return null;

      const resEntry = ctx.files.find(
        (f) => f.path === 'resources.arsc' || f.path === 'base/resources.pb'
      );
      if (!resEntry || ctx.isFileIgnored(resEntry.path) || ctx.ledger.isWholeFileClaimed(resEntry.path)) {
        return null;
      }

      const dl = Math.round(resEntry.compressedSize * 0.2);
      const inst = Math.round(resEntry.uncompressedSize * 0.2);

      return {
        title: `Unpruned Android resource locales (${locales.length} locales in ${resEntry.path})`,
        description:
          'Transitive AndroidX and Play Services libraries bundle dozens of unused language translations into `resources.arsc` when `localeFilters` / `resConfigs` are not configured.',
        evidence: {
          localeCount: locales.length,
          sampleLocales: locales.slice(0, 12),
          resourceTablePath: resEntry.path,
        },
        fix: {
          kind: 'packaging',
          summary:
            'Restrict packaged Android translations using `android.androidResources.localeFilters` (or `defaultConfig.resourceConfigurations`) to your app’s supported languages.',
          steps: [
            'Add `android { androidResources { localeFilters += listOf("en", "es", ...) } }` in `app/build.gradle.kts`.',
            'If shipping `.aab`, ensure `bundle.language.enableSplit = true` so Google Play delivers only the user’s device language.',
          ],
        },
        files: [
          {
            path: resEntry.path,
            downloadBytes: dl,
            installBytes: inst,
            detail: `${locales.length} locales`,
          },
        ],
        claims: [
          {
            filePath: resEntry.path,
            region: 'transform:android-resconfigs',
            downloadBytes: dl,
            installBytes: inst,
          },
        ],
      };
    }

    return null;
  },
};

export const aabSplitsDisabledRule: Rule = {
  meta: {
    id: 'packaging/aab-splits-disabled',
    shortName: 'aab-splits-disabled',
    pillar: 'Packaging',
    tier: 4,
    tierPriority: 50,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: true,
    platforms: ['android'],
    tags: ['android', 'aab', 'splits', 'packaging'],
    title: 'Android App Bundle (AAB) disables dynamic splits in BundleConfig.pb',
    summary: 'BundleConfig.pb disables ABI, screen density, or language splits.',
    rationale:
      'Disabling ABI, screen density, or language splits inside an Android App Bundle negates Google Play’s automatic per-device thinning and forces users to download assets for all configurations.',
    detection:
      'Parses `BundleConfig.pb` split dimensions and flags when any of `ABI`, `SCREEN_DENSITY`, or `LANGUAGE` splits is explicitly disabled (`negate: true`).',
    remediation:
      'Re-enable `enableSplit = true` under `android.bundle { abi { ... } density { ... } language { ... } }` in Gradle.',
    fixKind: 'packaging',
    docs: `${DOCS_BASE}#packagingaab-splits-disabled`,
  },
  run(ctx) {
    if (!ctx.android || ctx.android.format !== 'aab' || !ctx.android.bundleConfig) {
      return null;
    }

    const cfg = ctx.android.bundleConfig;
    const disabled: string[] = [];
    if (!cfg.abiSplitEnabled) disabled.push('ABI');
    if (!cfg.densitySplitEnabled) disabled.push('SCREEN_DENSITY');
    if (!cfg.languageSplitEnabled) disabled.push('LANGUAGE');

    if (disabled.length === 0) return null;

    const cfgFile = ctx.files.find((f) => f.path.toLowerCase() === 'bundleconfig.pb');
    if (cfgFile && ctx.isFileIgnored(cfgFile.path)) return null;

    return {
      title: `AAB disables ${disabled.join(', ')} split${disabled.length === 1 ? '' : 's'} in BundleConfig.pb`,
      description:
        'Your Android App Bundle disables one or more Play Store split dimensions, preventing Google Play from thinning native ABIs, densities, or locales per user device.',
      evidence: {
        disabledDimensions: disabled,
        abiSplitEnabled: cfg.abiSplitEnabled,
        densitySplitEnabled: cfg.densitySplitEnabled,
        languageSplitEnabled: cfg.languageSplitEnabled,
      },
      fix: {
        kind: 'packaging',
        summary:
          'Set `enableSplit = true` for `abi`, `density`, and `language` under `android.bundle` in `app/build.gradle.kts`.',
        steps: [
          'Inspect `android { bundle { abi / density / language } }` in `app/build.gradle.kts`.',
          'Remove `enableSplit = false` unless specifically required (e.g., in-app language picker with Play Core SplitInstallManager).',
        ],
      },
      files: [
        {
          path: cfgFile?.path ?? 'BundleConfig.pb',
          downloadBytes: cfgFile?.compressedSize ?? 0,
          installBytes: cfgFile?.uncompressedSize ?? 0,
          detail: `disabled: ${disabled.join(', ')}`,
        },
      ],
      claims: [],
    };
  },
};

export const PACKAGING_RULES: Rule[] = [
  debugArtifactsRule,
  multiAbiUniversalApkRule,
  rnHermesDebugInfoRule,
  androidExtractNativeLibsMismatchRule,
  rnJsInsteadOfHermesRule,
  localizationBloatRule,
  aabSplitsDisabledRule,
];
