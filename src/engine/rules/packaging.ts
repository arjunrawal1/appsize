import type { FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';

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
    platforms: ['ios'],
    tags: ['ios', 'packaging', 'localization'],
    title: 'Localization bloat across .lproj bundles',
    summary: 'Excessive .lproj locales (>= 15 or >= 5% of download size) bundled in app.',
    rationale:
      'Transitive third-party SDKs frequently bundle dozens of unused .lproj localization directories or duplicate large localized media across locales.',
    detection:
      'Aggregates .lproj localization files and triggers when locale count >= thresholds.localizationMinCount (default 15) or share >= thresholds.localizationMinShare (default 5%) with >= 512 KB total.',
    remediation:
      'Audit CFBundleLocalizations, prune unused third-party SDK .lproj folders during build, and avoid duplicating large images/storyboards per locale.',
    docs: `${DOCS_BASE}#packaginglocalization-bloat`,
  },
  run(ctx) {
    if (!ctx.ios || ctx.ios.localizations.length === 0) return null;

    const locFiles = ctx.files.filter(
      (f) =>
        f.category === 'localization' &&
        !ctx.isFileIgnored(f.path) &&
        !ctx.ledger.isWholeFileClaimed(f.path)
    );
    if (locFiles.length === 0) return null;

    const totalLocDownload = locFiles.reduce((s, f) => s + f.compressedSize, 0);
    const ratio = totalLocDownload / Math.max(1, ctx.downloadSize);
    const minCount = ctx.config.thresholds.localizationMinCount;
    const minShare = ctx.config.thresholds.localizationMinShare;

    if (ctx.ios.localizations.length < minCount && (totalLocDownload < 512 * 1024 || ratio < minShare)) {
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
  },
};

export const PACKAGING_RULES: Rule[] = [
  debugArtifactsRule,
  multiAbiUniversalApkRule,
  localizationBloatRule,
];
