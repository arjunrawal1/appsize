# appsize

**Local-first, offline mobile app bundle size analyzer, 5-pillar diagnostic engine, zero-CDN interactive HTML treemap, and GitHub PR size-diff CLI** for **iOS** (`.ipa`, `.xcarchive`, `.app`), **Android** (`.aab`, `.apk`), **React Native / Expo**, and **Flutter**.

Built in pure TypeScript on Node.js `>= 20` with **zero runtime dependencies**, **zero native addons**, and **zero telemetry** — runs identically on Linux CI runners and macOS laptops without Xcode, `actool`, `otool`, `bundletool`, or the Android SDK.

---

## Quickstart

```bash
# Run directly with npx (or install globally: `npm install -g appsize-cli`, which provides the `appsize` command)
npx appsize-cli MyApp.ipa
npx appsize-cli inspect MyApp.xcarchive --html treemap.html
npx appsize-cli inspect app-release.aab --json --json-out base-appsize.json

# Print just the 0–100 Size Health Score
npx appsize-cli inspect MyApp.ipa --score

# Deep-dive a finding (by rank, rule ID, fingerprint prefix, or file path)
npx appsize-cli why 1 MyApp.ipa
npx appsize-cli why binary/unstripped-macho MyApp.ipa

# Diff two builds (bundles, saved schemaVersion 1 JSON snapshots, or a mix)
npx appsize-cli diff base-appsize.json MyApp-pr.ipa --max-increase 500KB --min-score 80
npx appsize-cli diff main.aab pr.aab --markdown --html diff-treemap.html

# Inspect or configure rules in appsize.config.json
npx appsize-cli rules list
npx appsize-cli rules explain elf-16kb-alignment

# Scaffold a turnkey GitHub Actions PR size-gate workflow
npx appsize-cli init-ci --platform both --baseline artifact

# Install the coding-agent skill (Cursor, Claude Code, Codex, OpenCode)
npx appsize-cli install-skill
```

---

## Terminal Output

```text
✔ Inspected ShopApp-pr.ipa (iOS · 19 files · com.example.shopapp 3.4.0 (418) · minOS 16.0) in 0.04s
────────────────────────────────────────────────────────────────────────────
  Thinned Download (arm64)       8.72 MB    Raw Archive             9.86 MB
    └ raw thinned: 8.67 MB + FairPlay __TEXT est.: +47.7 KB
  Thinned Install (arm64)        8.88 MB    Size Health Score  72 / 100 Fair
  Reclaimable Savings            3.44 MB (3.52 MB install)
  Binary 44 · Assets 74 · Packaging 90 · Dependencies 100 · Duplication 62
  Top 3 fixes bring the score to 88 (reclaiming 2.04 MB download / 2.10 MB install).

Category Breakdown
  Category                      Download     Install   Share  Distribution
  Executables & Code             4.37 MB     4.58 MB   44.4%  ███████░░░░░░░░░
  Frameworks & Native Libs       2.32 MB     2.32 MB   23.5%  ████░░░░░░░░░░░░
  Assets & Media                 1.63 MB     1.63 MB   16.5%  ███░░░░░░░░░░░░░
  App Extensions & Plugins       1.30 MB     1.30 MB   13.2%  ██░░░░░░░░░░░░░░
  Debug Artifacts               161.2 KB    161.1 KB    1.6%  ░░░░░░░░░░░░░░░░
  Resources & Config             85.0 KB    118.7 KB    0.8%  ░░░░░░░░░░░░░░░░
  Localization                     192 B     26.6 KB    0.0%  ░░░░░░░░░░░░░░░░

Findings (9 shown of 9: 5 error, 4 warning)
  1. ✖ Unused simulator/legacy Mach-O slices (x86_64) binary/unused-macho-slices (-9.7 pts)
     Save 1.18 MB download / 1.24 MB install
     • ShopApp 1.18 MB (slice: x86_64)
     Fix: Strip unused slices with `lipo -remove <arch>` or adopt XCFrameworks so Xcode embeds only arm64 device slices.
  2. ✖ 1 framework duplicated inside app extensions duplication/duplicate-frameworks-in-extensions (-3.2 pts)
     Save 556.3 KB download / 556.6 KB install
     • PlugIns/OrderWidget.appex/Frameworks/AnalyticsKit.framework/AnalyticsKit 556.3 KB (duplicate of AnalyticsKit.framework)
     Fix: Link extensions with `@rpath` pointing to `../../Frameworks` and set "Do Not Embed" on shared frameworks in app extension targets.
  3. ⚠ 2 oversized loose PNG/JPEG images (>= 100 KB) assets/oversized-loose-images (-3.0 pts)
     Save 322.3 KB download / 322.3 KB install
     • Assets/onboarding-hero.png 225.6 KB (PNG (55% est. savings))
     • Assets/product-placeholder.png 96.7 KB (PNG (55% est. savings))
     Fix: Move images into Asset Catalogs (`Assets.car`) with HEIF/lossy compression or convert large photos to HEIC/WebP.
```

---

## Interactive Zero-CDN HTML Treemaps

Every `--html` report is a **single self-contained HTML file** with inline CSS and JavaScript and zero external requests — open it offline or straight from a GitHub Actions artifact download. Click inside `Assets.car`, Mach-O binaries, or Android `.dex` files to drill into virtual rendition, segment/Swift metadata, and Java/Kotlin package sub-nodes, or click any finding in the sidebar to highlight affected tiles.

### Inspect Mode (`appsize inspect MyApp.ipa --html report.html`)

![appsize interactive inspect HTML treemap](docs/assets/treemap-inspect.png)

### Diff Mode (`appsize diff main.ipa pr.ipa --html diff.html`)

![appsize interactive diff HTML treemap](docs/assets/treemap-diff.png)

---

## Key Capabilities

- **100% Offline, Zero Telemetry & Zero Runtime Dependencies:** Binaries never leave your machine or CI runner. Every parser, scorer, schema, and HTML treemap runs locally on Node.js standard library modules alone (`node:fs`, `node:path`, `node:zlib`, `node:crypto`).
- **Deep iOS Binary Parsing (no Xcode needed):**
  - Full `BOMStore` / CoreUI `Assets.car` rendition decoder (`CARHEADER`, `KEYFORMAT`, `FACETKEYS`, `APPEARANCEKEYS`, 184-byte `ISTC` headers, `LZFSE`/`DEEPMAP2`/`JPEG`/`HEIF`/`PDF`/`COLOR`/`MULTISIZED` encodings, `@1x`/`@2x`/`@3x` thinning buckets).
  - Deep 32/64-bit thin & FAT/FAT64 Mach-O parser: `LC_BUILD_VERSION` (including Apple Silicon `arm64` iOS Simulator slice detection), `LC_SYMTAB`/`LC_DYSYMTAB`, `LC_LOAD_DYLIB`/`LC_RPATH`, `LC_ENCRYPTION_INFO_64`, `LC_CODE_SIGNATURE` entitlements, `LC_FUNCTION_STARTS`, Swift (`__swift5_*`) & ObjC sections, and deprecated `__LLVM` bitcode.
  - Binary (`bplist00`) & XML `Info.plist` + `embedded.mobileprovision` parser, plus App Store `arm64` thinning and FairPlay `__TEXT` encryption overhead estimation.
- **Deep Android Binary Parsing (no Android SDK needed):**
  - Pure-TS protobuf wire decoder for `.aab` `BundleConfig.pb` (ABI/density/language splits), protobuf `AndroidManifest.xml`, and `resources.pb`, plus APK binary XML (`AXML`) and `resources.arsc` parsers.
  - Full DEX (035–041) table parser with Java/Kotlin package-prefix size attribution and R8/ProGuard obfuscation detection.
  - 32/64-bit ELF parser verifying Android 15+ **16 KB `PT_LOAD` page alignment (`p_align >= 16384`)**, `.symtab`/`.debug_*` symbols, `DT_NEEDED` libraries, and ZIP compression vs `extractNativeLibs` alignment.
- **React Native / Expo & Flutter Awareness:**
  - Hermes `.hbc` bytecode parser (v84–v98+, function/string counts, trailing debug-info table detection), plain JS minification analysis, sourcemap detection, and dual JS engine (Hermes + JSC) detection.
  - Flutter `App.framework`/`libapp.so` DWARF debug-info detection (`--split-debug-info`), `flutter_assets/` manifests, `NOTICES.Z`, shaders, icon font tree-shaking checks, and cross-layer duplicate asset detection.
- **5 Pillars, 32 Rules & Calibrated 0–100 Size Health Score:**
  - Rules organized across **Binary (0.25)**, **Assets (0.25)**, **Packaging (0.20)**, **Dependencies (0.15)**, and **Duplication (0.15)** — see the full auto-generated [Rule Reference (`docs/rules.md`)](docs/rules.md).
  - 4-tier non-double-counting `ByteOwnershipLedger` guarantees `sum(netReclaimableDownloadBytes) === reclaimableDownloadBytes <= downloadSize`.
  - Anti-gaming `acceptedPoints` tracking and automatic **"Top 3 fixes bring the score from X to Y"** projection.
- **Rename-Aware Diff Engine & Draft 2020-12 JSON Contracts:**
  - Pairs renamed/moved files via SHA-256 (`renamedFiles`) and computes structural deltas across `Assets.car` renditions, iOS frameworks/extensions, Android DEX packages, and native ABIs.
  - Strictly deterministic integer `schemaVersion: 1` camelCase JSON validated against checked-in Draft 2020-12 schemas (`schemas/report.schema.json`, `schemas/diff.schema.json`, `schemas/appsize.config.schema.json`).

---

## Real-World Validation & Benchmarks

Validated against **11 real compiled release bundles** across Xcode Swift 6 iOS (`.xcarchive`/`.ipa`), open-source Android (`.apk`/`.aab`), Flutter, and React Native / Hermes:

| Metric | Result |
| :--- | :--- |
| Native-tool cross-check (`assetutil`, `otool`, `size`, `lipo`, `codesign`, ELF/DEX/ZIP) | **`0.00%` discrepancy** across all verified fields |
| False-positive rate across 11 real-world bundles (36 findings triaged) | **`0.0%` (`0` wrong findings)**; clean release iOS `.ipa` scores **`100 / 100 Good`** |
| ~45 MB Flutter `.apk` (`inspect --json`) | **0.22s** wall-clock · **112 MB** peak RSS |
| ~204 MB React Native / Hermes `.apk` (168 `.so` libs, `inspect --json`) | **0.57s** wall-clock · **197 MB** peak RSS |
| Saved JSON snapshot diff (`diff base.json head.json`) | **0.08s** wall-clock · **53 MB** peak RSS |

---

## GitHub Action Quickstart

Drop the built-in composite action into your workflow for turnkey baseline snapshotting on `main`, sticky PR comments (`<!-- appsize-pr-comment -->` or per-platform `comment-id`), HTML treemap artifacts, and budget gating:

```yaml
name: App Size Check

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions:
  contents: read
  actions: read
  pull-requests: write

jobs:
  appsize:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # Build or download your .ipa, .xcarchive, .aab, or .apk here

      - name: Save baseline snapshot on main
        if: github.event_name == 'push'
        uses: arjunrawal1/appsize@v1
        with:
          head: build/app-release.aab
          baseline-strategy: artifact
          baseline-artifact-name: appsize-baseline-android
          save-baseline-artifact: true

      - name: Diff against main & comment on PR
        if: github.event_name == 'pull_request'
        uses: arjunrawal1/appsize@v1
        with:
          head: build/app-release.aab
          baseline-strategy: artifact
          baseline-artifact-name: appsize-baseline-android
          max-increase: 500KB
          max-size: 40MB
          min-score: 80
          fail-on: error
          html-report: appsize-diff.html
          upload-html-artifact: true
          comment: true
          comment-id: android
```

Run `npx appsize-cli init-ci --platform both --baseline artifact` to generate a ready-to-use multi-platform workflow automatically.

---

## Configuration (`appsize.config.json`)

`appsize` discovers `appsize.config.jsonc`, `appsize.config.json`, or `.appsizerc.json` walking upward from your working directory (comments and trailing commas supported):

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/arjunrawal1/appsize/main/schemas/appsize.config.schema.json",
  "failOn": "error",
  "budgets": {
    "maxDownloadSize": "45MB",
    "maxInstallSize": "110MB",
    "maxIncrease": "500KB",
    "maxIncreasePercent": 3,
    "minScore": 80,
    "categories": {
      "assets": { "maxDownloadSize": "12MB", "maxIncrease": "250KB" }
    }
  },
  "pillars": {
    "Binary": "error",
    "Assets": "warn",
    "Packaging": "error",
    "Dependencies": "warn",
    "Duplication": "error"
  },
  "rules": {
    "binary/swift-reflection-metadata": "off",
    "assets/oversized-loose-images": "error"
  },
  "ignore": {
    "paths": ["Frameworks/LegacySDK.framework/**"],
    "tags": ["fonts"],
    "findings": [
      {
        "id": "binary/swift-reflection-metadata",
        "reason": "Mirror reflection required by analytics serializer",
        "expires": "2027-06-01"
      }
    ]
  }
}
```

---

## Coding Agent Skill (`appsize install-skill`)

`appsize` ships with a built-in [`SKILL.md`](SKILL.md) teaching coding agents the full `inspect --json` -> `why <id>` -> fix -> `diff before.json after.ipa` loop, and automatically emits a compact guidance header when running inside coding agent environments.

Install the skill into your project or global agent directory:

```bash
# Auto-detect installed coding agents (defaults to Cursor)
npx appsize-cli install-skill

# Install for specific or all supported agents (cursor, claude, codex, opencode)
npx appsize-cli install-skill --target all --project
npx appsize-cli install-skill --target cursor,claude --global

# Preview paths without writing files, or overwrite an existing copy
npx appsize-cli install-skill --target all --dry-run
npx appsize-cli install-skill --target cursor --force
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `appsize inspect <path>` / `appsize <path>` | Analyze an `.ipa`, `.xcarchive`, `.app`, `.aab`, or `.apk` |
| `appsize diff <base> <head>` | Compare two bundles, two `--json` snapshots, or a mix of both |
| `appsize why <target> <bundle>` | Deep-dive a finding (by 1-based rank, rule ID, fingerprint prefix) or file path |
| `appsize rules list\|explain\|set\|enable\|disable\|category\|ignore-tag\|unignore-tag` | Inspect or edit rule configuration in `appsize.config.json` |
| `appsize init-ci` | Scaffold `.github/workflows/appsize.yml` (`--platform`, `--baseline`) |
| `appsize install-skill` | Install `SKILL.md` for Cursor, Claude Code, Codex, or OpenCode |

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success: analysis/diff completed, all budgets passed, no blocking findings |
| `1` | Gate failure: size/score/category budget breached or blocking finding triggered (`--fail-on`) |
| `2` | Execution error: invalid arguments, malformed config, missing/corrupt bundle, or `--score` omitted |
| `<code>` | Custom `--warning-exit-code <code>` when warnings exist without exit-1 failures |

---

## Documentation & Contributing

- [Complete Rule Reference (32 Rules across 5 Pillars)](docs/rules.md)
- [Changelog](CHANGELOG.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Coding Agent Skill (`SKILL.md`)](SKILL.md)

## License

[MIT](LICENSE)
