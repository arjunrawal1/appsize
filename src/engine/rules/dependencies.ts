import type { FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';
const KOTLIN_META_INF_MIN_BYTES = 100 * 1024; // 100 KB
const HEAVY_SDK_MIN_BYTES = 256 * 1024; // 256 KB floor to avoid noise on tiny test apps

const FIRST_PARTY_DEX_PREFIXES = [
  'java.',
  'javax.',
  'android.',
  'kotlin.',
  'kotlinx.',
  'dalvik.',
  'sun.',
  'org.w3c.',
  'org.xml.',
  'org.json.',
];

function parseMinOsTuple(ver: string | undefined): [number, number] | null {
  if (!ver) return null;
  const m = ver.trim().match(/^(\d+)(?:\.(\d+))?/);
  if (!m?.[1]) return null;
  return [Number.parseInt(m[1], 10), m[2] ? Number.parseInt(m[2], 10) : 0];
}

function isAtLeastVersion(ver: [number, number] | null, major: number, minor: number): boolean {
  if (!ver) return false;
  return ver[0] > major || (ver[0] === major && ver[1] >= minor);
}

function isAndroidMetaInfKotlinBloatPath(lowerPath: string): boolean {
  // Never touch APK signing or ServiceLoader metadata
  if (
    lowerPath === 'meta-inf/manifest.mf' ||
    /^meta-inf\/[^/]+\.(?:sf|rsa|dsa|ec)$/.test(lowerPath) ||
    lowerPath.startsWith('meta-inf/services/')
  ) {
    return false;
  }

  return (
    /^meta-inf\/.*\.kotlin_module$/.test(lowerPath) ||
    /(?:^|\/)kotlin\/.*\.kotlin_builtins$/.test(lowerPath) ||
    /(?:^|\/)debugprobeskt\.bin$/.test(lowerPath) ||
    /^meta-inf\/(?:license|notice|al2\.0|lgpl2\.1|dependencies)(?:\.[^/]+)?$/.test(lowerPath) ||
    /^meta-inf\/[^/]+\.version$/.test(lowerPath)
  );
}

function isJscOrV8NativePath(lowerPath: string): boolean {
  return (
    /(?:^|\/)libjsc(?:executor|tooling)?\.so$/.test(lowerPath) ||
    /(?:^|\/)frameworks\/(?:jsc|javascriptcore)\.framework\//.test(lowerPath) ||
    /(?:^|\/)libv8(?:android|executor)?\.so$/.test(lowerPath)
  );
}

export const unusedSwiftStdlibCopyRule: Rule = {
  meta: {
    id: 'dependencies/unused-swift-stdlib-copy',
    shortName: 'unused-swift-stdlib-copy',
    pillar: 'Dependencies',
    tier: 1,
    tierPriority: 15,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'swift', 'dependencies', 'frameworks'],
    title: 'Bundled libswift*.dylib despite MinimumOSVersion >= 12.2',
    summary: 'Bundled libswift*.dylib in Frameworks/ despite MinimumOSVersion >= 12.2.',
    rationale:
      'Since iOS 12.2, the Swift standard libraries are shipped inside the OS dyld shared cache. Embedding `libswift*.dylib` copies in `Frameworks/` adds megabytes of redundant binaries.',
    detection:
      'Checks `Info.plist` `MinimumOSVersion >= 12.2` and flags any `libswift*.dylib` file embedded in `Frameworks/`.',
    remediation:
      'Set `ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES = NO` (and raise deployment targets of all embedded frameworks/pods to iOS 12.2+).',
    fixKind: 'dependency',
    docs: `${DOCS_BASE}#dependenciesunused-swift-stdlib-copy`,
  },
  run(ctx) {
    if (!ctx.ios) return null;
    const minOs = parseMinOsTuple(ctx.ios.minOsVersion);
    if (!isAtLeastVersion(minOs, 12, 2)) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;
      if (!/(?:^|\/)Frameworks\/libswift[^/]+\.dylib$/i.test(file.path)) continue;

      files.push({
        path: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
        detail: `minOS ${ctx.ios.minOsVersion} provides Swift ABI`,
      });
      claims.push({
        filePath: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `${files.length} redundant libswift*.dylib cop${files.length === 1 ? 'y' : 'ies'} bundled on iOS ${ctx.ios.minOsVersion}`,
      description:
        'Swift standard libraries are built into iOS 12.2+; shipping `libswift*.dylib` copies inside `Frameworks/` wastes significant download and install size.',
      evidence: {
        dylibCount: files.length,
        minOsVersion: ctx.ios.minOsVersion,
      },
      fix: {
        kind: 'dependency',
        summary:
          'Set `ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES = NO` and align every pod/framework deployment target to iOS 12.2 or higher.',
        steps: [
          'Verify all CocoaPods / SPM targets and embedded frameworks have `IPHONEOS_DEPLOYMENT_TARGET >= 12.2`.',
          'Set `ALWAYS_EMBED_SWIFT_STANDARD_LIBRARIES = NO` on targets that do not require legacy Swift runtime back-deployment.',
        ],
      },
      files,
      claims,
    };
  },
};

export const rnDualJsEngineRule: Rule = {
  meta: {
    id: 'dependencies/rn-dual-js-engine',
    shortName: 'rn-dual-js-engine',
    pillar: 'Dependencies',
    tier: 1,
    tierPriority: 25,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['react-native', 'hermes', 'jsc', 'dependencies'],
    title: 'Dual JavaScript engines (Hermes + JSC) bundled together',
    summary: 'Both Hermes and JavaScriptCore (JSC) native binaries bundled in the same artifact.',
    rationale:
      'React Native apps execute on only one JS engine at runtime; shipping both Hermes and JavaScriptCore/V8 native libraries wastes several megabytes per ABI.',
    detection:
      'Triggers when detected React Native JS engines include more than one runtime (e.g., both `hermes` and `jsc`), claiming the secondary engine’s native libraries.',
    remediation:
      'Remove the unused JS engine dependency (`jsc-android` / `JavaScriptCore` / `libjsc.so`) and exclude transitive JSC artifacts in Gradle or Podfile.',
    fixKind: 'dependency',
    docs: `${DOCS_BASE}#dependenciesrn-dual-js-engine`,
  },
  run(ctx) {
    if (!ctx.reactNative || !ctx.reactNative.hasDualJsEngines) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;
      if (!isJscOrV8NativePath(file.path.toLowerCase())) continue;

      files.push({
        path: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
        detail: 'redundant secondary JS engine',
      });
      claims.push({
        filePath: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `Multiple JS engines bundled (${ctx.reactNative.jsEngines.join(' + ')})`,
      description:
        'Both Hermes and a secondary JavaScript engine (JSC/V8) are packaged inside the same mobile bundle even though only one runtime is active.',
      evidence: {
        jsEngines: ctx.reactNative.jsEngines,
        redundantFileCount: files.length,
      },
      fix: {
        kind: 'dependency',
        summary:
          'Remove the unused JS engine (`jsc-android` / `JavaScriptCore`) from Gradle/Podfile dependencies so only Hermes ships.',
        steps: [
          'Android: exclude `org.webkit:android-jsc` and `com.facebook.react:jsc-android` when `hermesEnabled=true`.',
          'iOS: ensure `:hermes_enabled => true` in Podfile and remove any manual `JavaScriptCore` framework embedding.',
        ],
      },
      files,
      claims,
    };
  },
};

export const androidMetaInfKotlinBloatRule: Rule = {
  meta: {
    id: 'dependencies/android-meta-inf-kotlin-bloat',
    shortName: 'android-meta-inf-kotlin-bloat',
    pillar: 'Dependencies',
    tier: 1,
    tierPriority: 55,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['android'],
    tags: ['android', 'kotlin', 'meta-inf', 'dependencies'],
    title: 'Unstripped Kotlin metadata and META-INF license/version bloat',
    summary: 'Unstripped META-INF/*.kotlin_module, kotlin/**/*.kotlin_builtins, DebugProbesKt.bin, or license files (>= 100 KB).',
    rationale:
      'Kotlin compiler metadata, coroutines debug probes (`DebugProbesKt.bin`), and library `.version`/license files under `META-INF/` are unnecessary at runtime unless Kotlin reflection is used.',
    detection:
      'Collects `META-INF/*.kotlin_module`, `kotlin/**/*.kotlin_builtins`, `DebugProbesKt.bin`, `META-INF/*.version`, and license/notice files (preserving signing & `META-INF/services/*`) and triggers when total uncompressed size >= 100 KB.',
    remediation:
      'Exclude unnecessary metadata via `android.packaging.resources.excludes` in `app/build.gradle.kts`.',
    fixKind: 'dependency',
    docs: `${DOCS_BASE}#dependenciesandroid-meta-inf-kotlin-bloat`,
  },
  run(ctx) {
    if (!ctx.android) return null;

    const matched = ctx.files.filter(
      (f) =>
        !ctx.isFileIgnored(f.path) &&
        !ctx.ledger.isWholeFileClaimed(f.path) &&
        isAndroidMetaInfKotlinBloatPath(f.path.toLowerCase())
    );
    if (matched.length === 0) return null;

    const totalUncompressed = matched.reduce((s, f) => s + f.uncompressedSize, 0);
    if (totalUncompressed < KOTLIN_META_INF_MIN_BYTES) return null;

    const files: FindingFile[] = matched.map((f) => ({
      path: f.path,
      downloadBytes: f.compressedSize,
      installBytes: f.uncompressedSize,
    }));
    const claims: ByteClaimRequest[] = matched.map((f) => ({
      filePath: f.path,
      downloadBytes: f.compressedSize,
      installBytes: f.uncompressedSize,
    }));

    return {
      title: `${matched.length} unstripped Kotlin/META-INF metadata file${matched.length === 1 ? '' : 's'}`,
      description:
        'Build-time Kotlin metadata (`*.kotlin_module`, `*.kotlin_builtins`), `DebugProbesKt.bin`, and redundant `META-INF/` version/license files exceed 100 KB.',
      evidence: {
        fileCount: matched.length,
        totalUncompressedBytes: totalUncompressed,
        thresholdBytes: KOTLIN_META_INF_MIN_BYTES,
      },
      fix: {
        kind: 'dependency',
        summary:
          'Add `packaging.resources.excludes` rules in Gradle to strip `DebugProbesKt.bin`, `META-INF/*.version`, and unused Kotlin metadata.',
        steps: [
          'Add `resources.excludes += setOf("DebugProbesKt.bin", "META-INF/*.version", "META-INF/AL2.0", "META-INF/LGPL2.1")` in `app/build.gradle.kts`.',
          'If you do not use `kotlin-reflect` at runtime, also exclude `"**/*.kotlin_builtins"` and `"META-INF/*.kotlin_module"`.',
        ],
      },
      files,
      claims,
    };
  },
};

export const excessiveDynamicFrameworksRule: Rule = {
  meta: {
    id: 'dependencies/excessive-dynamic-frameworks',
    shortName: 'excessive-dynamic-frameworks',
    pillar: 'Dependencies',
    tier: 4,
    tierPriority: 55,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: true,
    structural: true,
    platforms: ['ios'],
    tags: ['ios', 'frameworks', 'dependencies', 'launch-time'],
    title: 'Excessive embedded dynamic frameworks',
    summary: 'More than 6 embedded dynamic .framework/.dylib binaries (size + dyld launch overhead).',
    rationale:
      'Every dynamic framework adds separate Mach-O headers, linkedit tables, page-alignment padding, and dyld pre-main launch overhead.',
    detection:
      'Counts unique embedded dynamic frameworks/dylibs in host app `Frameworks/` (excluding `libswift*.dylib` and extension duplicates) and triggers when count > thresholds.maxDynamicFrameworks (default 6).',
    remediation:
      'Link internal modules and CocoaPods/SPM libraries statically (`use_frameworks! :linkage => :static`) or enable Mergeable Libraries in Xcode 15+.',
    fixKind: 'dependency',
    docs: `${DOCS_BASE}#dependenciesexcessive-dynamic-frameworks`,
  },
  run(ctx) {
    if (!ctx.ios) return null;
    const maxFrameworks = ctx.config.thresholds.maxDynamicFrameworks;

    const hostFrameworks = ctx.ios.frameworks.filter(
      (fw) =>
        !fw.path.includes('.appex/') &&
        !/^libswift.*\.dylib$/i.test(fw.name) &&
        !ctx.isFileIgnored(fw.path)
    );

    if (hostFrameworks.length <= maxFrameworks) return null;

    const files: FindingFile[] = hostFrameworks.map((fw) => ({
      path: fw.path,
      downloadBytes: fw.compressedSize,
      installBytes: fw.uncompressedSize,
      detail: fw.name,
    }));

    return {
      title: `${hostFrameworks.length} embedded dynamic frameworks (threshold: ${maxFrameworks})`,
      description:
        'Shipping many embedded dynamic `.framework`/`.dylib` binaries increases Mach-O overhead (duplicate `__LINKEDIT`/page padding) and slows dyld app launch.',
      evidence: {
        frameworkCount: hostFrameworks.length,
        threshold: maxFrameworks,
        frameworks: hostFrameworks.map((f) => f.name),
      },
      fix: {
        kind: 'dependency',
        summary:
          'Convert internal and third-party dynamic frameworks to static linkage (`use_frameworks! :linkage => :static`) or enable Xcode Mergeable Libraries (`MERGED_BINARY_TYPE = automatic`).',
        steps: [
          'In CocoaPods, switch to `use_frameworks! :linkage => :static` where dependencies support static linking.',
          'In Xcode 15+, enable Mergeable Libraries (`MERGEABLE_LIBRARY = YES` on frameworks, `MERGED_BINARY_TYPE = automatic` on the app target).',
        ],
      },
      files,
      claims: [],
    };
  },
};

export const heavyThirdPartySdkRule: Rule = {
  meta: {
    id: 'dependencies/heavy-third-party-sdk',
    shortName: 'heavy-third-party-sdk',
    pillar: 'Dependencies',
    tier: 4,
    tierPriority: 60,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: false,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['dependencies', 'sdk', 'hotspot'],
    title: 'Heavy third-party SDK size hotspot',
    summary: 'Top third-party .framework or DEX package consuming >= 15% of download size (unscored attribution hotspot).',
    rationale:
      'A single third-party SDK consuming a large fraction of total download size is often the highest-leverage architectural review target, even when not mechanically auto-fixable.',
    detection:
      'Identifies third-party iOS frameworks or Android DEX package prefixes consuming >= thresholds.heavySdkMinShare (default 15%) of download size (with >= 256 KB floor). Unscored attribution hotspot.',
    remediation:
      'Audit whether all sub-modules of this SDK are needed, check for lighter modular subspecs/artifacts, or evaluate deferring initialization/feature modules.',
    fixKind: 'info',
    docs: `${DOCS_BASE}#dependenciesheavy-third-party-sdk`,
  },
  run(ctx) {
    const minShare = ctx.config.thresholds.heavySdkMinShare;
    const denom = Math.max(1, ctx.downloadSize);

    if (ctx.ios && ctx.ios.frameworks.length > 0) {
      const heavy = ctx.ios.frameworks.filter((fw) => {
        if (fw.path.includes('.appex/')) return false;
        if (/^libswift.*\.dylib$/i.test(fw.name)) return false;
        if (ctx.isFileIgnored(fw.path)) return false;
        return fw.compressedSize >= HEAVY_SDK_MIN_BYTES && fw.compressedSize / denom >= minShare;
      });
      if (heavy.length === 0) return null;

      const top = heavy[0]!;
      const sharePct = Number(((top.compressedSize / denom) * 100).toFixed(1));
      return {
        title: `Heavy SDK hotspot: ${top.name} (${sharePct}% of download)`,
        description:
          'One or more embedded frameworks account for a large share of total thinned download size. This is an unscored attribution hotspot to guide dependency review.',
        evidence: {
          hotspotCount: heavy.length,
          topSdk: top.name,
          topSdkSharePercent: sharePct,
          thresholdSharePercent: Number((minShare * 100).toFixed(1)),
        },
        fix: {
          kind: 'info',
          summary:
            'Audit whether all subspecs/features of the flagged framework are required, or replace with a lighter modular SDK.',
          steps: [
            'Check your Podfile / Package.swift for unused subspecs or umbrella SDK imports.',
            'Inspect internal contents of the framework using `appsize inspect <bundle> --html` to locate large embedded resources or slices.',
          ],
        },
        files: heavy.map((fw) => ({
          path: fw.path,
          downloadBytes: fw.compressedSize,
          installBytes: fw.uncompressedSize,
          detail: `${((fw.compressedSize / denom) * 100).toFixed(1)}% of download`,
        })),
        claims: [],
      };
    }

    if (ctx.android && ctx.android.dexPackages && ctx.android.dexPackages.length > 0) {
      const appPkg = ctx.android.manifest?.packageName;
      const appPrefix = appPkg ? appPkg.split('.').slice(0, 2).join('.') + '.' : undefined;
      const totalDexUncomp = ctx.android.dexFiles.reduce((s, d) => s + d.fileSize, 0);
      const totalDexComp = ctx.android.dexFiles.reduce((s, d) => s + d.compressedSize, 0);
      const dexRatio = totalDexUncomp > 0 ? totalDexComp / totalDexUncomp : 0.45;

      const heavy = ctx.android.dexPackages.filter((pkg) => {
        // Skip R8-repackaged default/obfuscated root packages that cannot be attributed to a named third-party SDK
        if (pkg.packageName === '(default)') return false;
        if (!pkg.packageName.includes('.') && (pkg.packageName.length <= 3 || /^p\d{3}$/.test(pkg.packageName))) {
          return false;
        }
        const p = `${pkg.packageName}.`;
        if (FIRST_PARTY_DEX_PREFIXES.some((pre) => p.startsWith(pre))) return false;
        if (appPrefix && p.startsWith(appPrefix)) return false;
        const estComp = Math.round(pkg.estimatedBytes * dexRatio);
        return pkg.estimatedBytes >= HEAVY_SDK_MIN_BYTES && estComp / denom >= minShare;
      });
      if (heavy.length === 0) return null;

      const top = heavy[0]!;
      const topComp = Math.round(top.estimatedBytes * dexRatio);
      const sharePct = Number(((topComp / denom) * 100).toFixed(1));
      return {
        title: `Heavy DEX SDK hotspot: ${top.packageName} (~${sharePct}% of download)`,
        description:
          'A third-party DEX package consumes a large proportion of total Android download size. This is an unscored attribution hotspot to guide dependency pruning.',
        evidence: {
          hotspotCount: heavy.length,
          topPackage: top.packageName,
          topPackageSharePercent: sharePct,
          thresholdSharePercent: Number((minShare * 100).toFixed(1)),
        },
        fix: {
          kind: 'info',
          summary:
            'Audit Gradle dependencies pulling in this package (`./gradlew :app:dependencies`), enable R8 shrinking, or switch to a narrower modular artifact.',
          steps: [
            `Trace which Gradle dependency introduces \`${top.packageName}\` with \`./gradlew :app:dependencyInsight\`.`,
            'Verify R8 shrinking is enabled and no broad `-keep` ProGuard rules retain unused classes from this package.',
          ],
        },
        files: heavy.slice(0, 10).map((pkg) => ({
          path: `dex:${pkg.packageName}`,
          downloadBytes: Math.round(pkg.estimatedBytes * dexRatio),
          installBytes: pkg.estimatedBytes,
          detail: `${pkg.classCount} classes, ${pkg.methodCount} methods`,
        })),
        claims: [],
      };
    }

    return null;
  },
};

export const DEPENDENCIES_RULES: Rule[] = [
  unusedSwiftStdlibCopyRule,
  rnDualJsEngineRule,
  androidMetaInfKotlinBloatRule,
  excessiveDynamicFrameworksRule,
  heavyThirdPartySdkRule,
];
