---
name: appsize
description: Inspect iOS (.ipa, .xcarchive, .app) and Android (.aab, .apk) mobile bundle sizes, audit optimization opportunities, generate interactive HTML treemaps, and diagnose or fix PR size regressions using the appsize CLI.
---

# appsize — Coding Agent Skill

Use `appsize` whenever you need to inspect a mobile app bundle, investigate an iOS/Android app size regression, enforce a CI size budget, or optimize binary/asset bloat without requiring Xcode or the Android SDK.

## Quick Commands

### 1. Inspect a bundle and get actionable findings
```bash
npx appsize inspect path/to/App.ipa
npx appsize inspect path/to/App.xcarchive --html treemap.html
npx appsize inspect path/to/app-release.aab --json > base-appsize.json
```

### 2. Diff two builds (bundles, JSON snapshots, or mixed)
```bash
npx appsize diff base-appsize.json build/App.ipa --max-increase 500KB
npx appsize diff main.aab pr.aab --markdown --html diff-treemap.html
```

### 3. Bootstrap GitHub Actions CI gating
```bash
npx appsize init-ci
```

## Workflow for Fixing Size Regressions

1. **Run structured inspection** with `--json` (or `diff --json`) to read exact file-level deltas and ranked audit findings:
   ```bash
   npx appsize inspect <bundle> --json
   ```
2. **Prioritize findings by severity and `reclaimableBytes`**:
   - `unused-macho-slices`: Remove simulator (`x86_64`/`i386`) or legacy (`armv7`) slices via XCFrameworks or `lipo -remove`.
   - `debug-artifacts`: Exclude `.dSYM`, `.js.map`, `.bc`, and static `.a` archives from bundle copy phases.
   - `unstripped-macho`: Set `STRIP_INSTALLED_PRODUCT = YES`, `DEPLOYMENT_POSTPROCESSING = YES`, `STRIP_STYLE = non-global`, `DEBUG_INFORMATION_FORMAT = dwarf-with-dsym`.
   - `embedded-bitcode`: Set `ENABLE_BITCODE = NO` and run `xcrun bitcode_strip <bin> -r -o <bin>` on vendor binaries.
   - `unstripped-elf`: Ensure release `.so` libs are stripped (`llvm-strip --strip-unneeded`) and not preserved by `jniLibs.keepDebugSymbols`.
   - `multi-abi-universal-apk`: Switch release distribution to `.aab` (Play App Signing) or configure `splits.abi` in Gradle.
   - `duplicate-frameworks`: Change extension targets to "Do Not Embed" for shared frameworks and resolve via `@rpath` (`../../Frameworks`).
   - `duplicate-files`: Deduplicate identical assets flagged by SHA-256 into a shared resource bundle.
   - `oversized-images` / `uncompressed-media` / `unused-1x-assets`: Move iOS images into `Assets.car` or convert loose PNG/JPEG to HEIC/WebP; transcode WAV/AIFF to AAC/Opus; remove `@1x` variants.
3. **Verify the fix** by re-building and running `npx appsize diff before.json <new-bundle>` to confirm download/install savings and improved Health Score.
