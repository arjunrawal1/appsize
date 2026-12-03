# Changelog

All notable changes to `appsize` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.2] - 2026-12-03

### Changed
- **npm Package Name (`appsize-cli`):** Published the npm package as `appsize-cli` while keeping the `appsize` CLI executable (`bin.appsize`), `arjunrawal1/appsize@v1` GitHub Action, and `appsize.config.json` config names intact.
- **Package Manifest Normalization:** Normalized `bin.appsize` (`dist/cli.js`) and `repository.url` (`git+https://github.com/arjunrawal1/appsize.git`) for clean npm publishing with zero manifest warnings, and updated `resolveSkillSourcePath()` to match `appsize-cli`.

## [1.0.1] - 2026-12-03

### Fixed
- **Container-Scoped `Assets.car` Deduplication (`duplication/duplicate-assets-car-and-loose`):** Scoped loose-file vs `Assets.car` asset name matching to the same bundle container (main `.app` root, `Frameworks/*.framework`, `PlugIns/*.appex`, or `*.bundle`) and skipped loose web assets inside Safari Web Extension `.appex` containers (detected via `manifest.json`) to eliminate cross-bundle false positives.
- **Single-Scale `1x` `Assets.car` Thinning Accuracy (`estimatedAssetsCarThinningSavings`):** Retained single-scale `1x` bitmaps as `universal` when no `@2x`/`@3x` iPhone/universal sibling exists in the same `Assets.car`, matching Apple App Thinning behavior instead of over-subtracting them as `1x-legacy`.
- **Minimum Size/Share Floor for `packaging/localization-bloat`:** Required total `.lproj` download size of at least `100 KB` or `1%` of bundle download size (respecting configured `localizationMinShare` overrides) before firing on high locale counts, eliminating zero-impact warnings from tiny third-party SDK `.lproj` directories.
- **Safari Web Extension Fix Guidance (`assets/oversized-loose-images`):** Tailored remediation instructions when flagged loose PNG/JPEG images reside inside a Safari Web Extension `.appex` (`manifest.json`) to recommend resizing to rendered dimensions and converting to WebP/AVIF instead of moving them into `Assets.car` (with combined guidance when mixed with native app loose images).

## [1.0.0] - 2026-12-03

### Added
- **Strict JSON Contracts & Schemas:** Migrated JSON output to integer `schemaVersion: 1` with 100% `camelCase` keys and checked-in Draft 2020-12 JSON Schemas (`schemas/report.schema.json`, `schemas/diff.schema.json`, `schemas/appsize.config.schema.json`).
- **Configuration System (`appsize.config.json`):** Pure-TS JSONC config loader (`appsize.config.jsonc`, `appsize.config.json`, `.appsizerc.json`) supporting global/category/platform budgets, pillar & rule severity overrides, glob ignores, path overrides, thresholds, and expiring `ignore.findings` suppressions.
- **Deep iOS Binary Parsing (Zero Native Deps):**
  - Full `BOMStore` / CoreUI `Assets.car` rendition decoder (184-byte Apple `ISTC` headers, `CARHEADER`, `KEYFORMAT`, `FACETKEYS`, `APPEARANCEKEYS`, `LZFSE`/`DEEPMAP2`/`JPEG`/`HEIF`/`PDF`/`COLOR`/`MULTISIZED` encoding detection, `@1x`/`@2x`/`@3x` thinning buckets).
  - Deep Mach-O thin/FAT/FAT64 parser (`LC_BUILD_VERSION` Apple Silicon `arm64`-simulator slice detection, `LC_LOAD_DYLIB`/`LC_RPATH`, `LC_ENCRYPTION_INFO_64`, `LC_CODE_SIGNATURE` entitlements, `LC_DYSYMTAB`, `LC_FUNCTION_STARTS`, Swift/ObjC sections, and Apple `strip` `N_OPT` sentinel handling).
  - `embedded.mobileprovision` XML plist extraction and App Store FairPlay `__TEXT` encryption overhead estimation (`--fairplay-estimate`).
- **Deep Android, React Native / Expo & Flutter Parsing:**
  - Pure-TS protobuf wire reader for `.aab` `BundleConfig.pb`, protobuf `AndroidManifest.xml`, and `resources.pb`, plus APK binary XML (`AXML`) and `resources.arsc` parsers.
  - Full DEX (035–041) parser with package-prefix size attribution and R8/ProGuard obfuscation detection (including `-repackageclasses ''` and `j$` desugaring handling).
  - 32/64-bit ELF parser checking Android 15+ 16 KB `PT_LOAD` page alignment (`p_align >= 16384`), `.symtab`/`.debug_*` symbols, `DT_NEEDED` libraries, and `extractNativeLibs` compression alignment.
  - React Native / Expo Hermes `.hbc` parser (v84–v98+, trailing debug-info table detection), JS bundle minification analyzer, sourcemap detection, and dual JS engine detection.
  - Flutter `App.framework`/`libapp.so` DWARF debug-info detection, `flutter_assets/` manifests, `NOTICES.Z`, shader accounting, and icon font tree-shaking detection.
- **5-Pillar, 32-Rule Diagnostic Engine & Calibrated 0–100 Scorer:**
  - Complete 32-rule catalog across `Binary`, `Assets`, `Packaging`, `Dependencies`, and `Duplication` backed by a 4-tier non-double-counting `ByteOwnershipLedger`.
  - Calibrated local 0–100 Size Health Score (`Good`/`Fair`/`Poor`), anti-gaming `acceptedPoints`, and top-3 fix score projection.
- **Rename-Aware Diff Engine, Sticky PR Action & Deep Virtual-Node HTML Treemap:**
  - SHA-256 rename/move file pairing (`renamedFiles`), `Assets.car` rendition diffs, framework/extension diffs, DEX package diffs, and ABI diffs.
  - Zero-CDN interactive HTML treemaps in `inspect` and diverging delta-colored `diff` modes with drill-down into `Assets.car`, Mach-O segments, and Android DEX packages.
  - Turnkey composite GitHub Action (`action.yml`) with `baseline-strategy: artifact | cache | file`, `save-baseline-artifact`, multi-platform `comment-id`, `$GITHUB_STEP_SUMMARY`, and HTML artifact upload.
- **Expanded CLI & Coding Agent Integration:**
  - Added `appsize <path>` shorthand, `appsize why`, `appsize rules [list|explain|set|enable|disable|category|ignore-tag|unignore-tag]`, `appsize install-skill`, `--score`, `--json-out`, `--json-compact`, `--category`, `--verbose`, `--quiet`, `--fail-on`, `--min-score`, `--warning-exit-code`, and coding-agent environment detection.
  - Auto-generated `docs/rules.md` (`scripts/generate-rule-docs.mjs --check`) and GitHub Release / Marketplace / npm provenance automation (`.github/workflows/release.yml`).

### Fixed
- Hardened parsers and rules against 11 real-world iOS, Android, Flutter, and React Native release bundles to achieve `0.00%` native-tool discrepancy and `0%` false positives (`0` wrong findings).
- Excluded `.aab` `BUNDLE-METADATA/**` (such as Play Console `proguard.map`) and R8-obfuscated `META-INF/services/*` entries from thinned size and debug artifact findings.

## [0.1.0] - 2026-12-03

### Added
- Initial release of `appsize` with zero-dependency ZIP/ZIP64 and `.xcarchive`/`.app` directory reader, initial Mach-O / `Assets.car` / DEX / ELF parsers, 12 baseline audit checks, diff engine, terminal/Markdown/HTML treemap reporters, and GitHub Action scaffolding.
