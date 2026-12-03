# appsize

Open-source mobile app bundle size analyzer, optimization auditor, interactive HTML treemap generator, and GitHub PR size-diff CLI for **iOS** (`.ipa`, `.xcarchive`, `.app`) and **Android** (`.aab`, `.apk`).

Pure TypeScript & Node.js (>= 20) with **zero native dependencies** and **zero runtime dependencies** — runs identically on macOS and Linux CI runners without Xcode or the Android SDK.

## Quickstart

```bash
# Inspect an iOS or Android bundle
npx appsize inspect MyApp.ipa
npx appsize inspect MyApp.xcarchive --html treemap.html
npx appsize inspect app-release.aab --json > base.json

# Diff two builds (bundles, JSON snapshots, or a mix of both)
npx appsize diff base.json MyApp-pr.ipa --max-increase 500KB --markdown

# Scaffold a GitHub Actions PR size-gate workflow
npx appsize init-ci
```

## Terminal Output Preview

```text
appsize inspect — DemoApp (DemoApp.ipa)
────────────────────────────────────────────────────────────────────────────
Platform: IOS (ipa)  •  Files: 42  •  Bundle ID: com.example.demo  •  Version: 2.4.0 (142)  •  Min iOS: 16.0

  Est. Download (arm64)       18.42 MB    Archive Size          26.15 MB
  Est. Install (arm64)        41.10 MB    Health Score          64/100 (Grade D)
  Reclaimable Savings          9.84 MB (14.20 MB install)

Category Breakdown
  Category                      Download     Install   Share  Distribution
  Executables & Code             7.80 MB    18.40 MB   42.3%  ███████░░░░░░░░░
  Frameworks & Native Libs       5.20 MB    12.10 MB   28.2%  █████░░░░░░░░░░░
  Assets & Media                 3.95 MB     7.60 MB   21.4%  ███░░░░░░░░░░░░░
  App Extensions & Plugins       1.12 MB     2.30 MB    6.1%  █░░░░░░░░░░░░░░░

Optimization Audit (4 findings)
  [CRITICAL] Unused simulator/legacy Mach-O slices (x86_64) (save ~7.73 MB)
             Fix: Strip unused slices with `lipo -remove <arch>` or distribute SDKs as XCFrameworks.
  [HIGH]     2 duplicate files across 2 SHA-256 groups (save ~1.24 MB)
             Fix: Deduplicate shared assets into a single shared resource bundle/framework.
```

## Features

- **Zero-dependency Archive Reader**: Fast ZIP/ZIP64 central-directory parser with selective entry decompression plus recursive `.xcarchive` and `.app` directory inspection.
- **Deep iOS Analysis (no Xcode needed)**:
  - Binary (`bplist00`) & XML `Info.plist` parser.
  - Pure-TS Mach-O parser for thin 32/64-bit and fat universal binaries: detects unused simulator (`x86_64`/`i386`) and legacy (`armv7`) slices, inspects `__TEXT`/`__DATA`/`__LINKEDIT` segments, flags unstripped `LC_SYMTAB` symbol tables, measures Swift reflection metadata (`__swift5_types`, `__swift5_reflstr`, `__swift5_fieldmd`, `__swift5_assocty`), and detects deprecated `__LLVM` bitcode.
  - Apple BOM / CoreUI `Assets.car` parser reporting catalog size, block/rendition counts, and named assets with safe fallback on unfamiliar CoreUI variants.
  - Embedded `.framework` and `.appex` extension breakdown + thinned arm64 download & install size estimation.
- **Deep Android Analysis (no Android SDK needed)**:
  - `.aab` and `.apk` structure breakdown (`res/`, `assets/`, `resources.arsc`, `kotlin/`, `META-INF/`).
  - Pure-TS DEX header parser (version, file size, method/string/type/class counts, multidex count).
  - Pure-TS ELF 32/64-bit section parser across all native ABIs (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`) detecting unstripped `.symtab` and `.debug_*` DWARF sections.
- **Optimization Auditor & 0–100 Health Score**:
  - SHA-256 duplicate file detection across the entire bundle (including `.app` + `.appex` duplicates).
  - Unused Mach-O slices, multi-ABI universal APK bloat, unstripped Mach-O & ELF binaries, embedded bitcode, accidentally bundled debug artifacts (`.dSYM`, `.map`, `.bc`, `*.a`), oversized loose PNG/JPEG, uncompressed WAV/AIFF/BMP, legacy `@1x` assets, duplicate frameworks across extensions, and localization bloat.
- **Flexible Diff Engine & CI Budget Gate**:
  - Diff two bundles, two `--json` snapshots, or a saved baseline JSON against a freshly built bundle.
  - Enforce `--max-increase <size>` (bytes like `500KB`/`2MB` or percent like `5%`) and `--max-size <size>` with exit code `1` on breach.
- **Interactive HTML Treemap**:
  - Self-contained single HTML file with zero external CDN requests, squarified zoomable treemap, breadcrumbs, search, Download/Install toggle, category filtering, and optimization sidebar.

## GitHub Action

Add automated PR size-diff comments and CI budget enforcement with the built-in composite action:

```yaml
name: App Size Check
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  appsize:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: arjunrawal1/appsize@main
        with:
          base: base-appsize.json
          head: build/app-release.aab
          max-increase: 500KB
          max-size: 50MB
          html-report: appsize-diff.html
          upload-html-artifact: true
          comment: true
```

The action posts and updates a single sticky PR comment (`<!-- appsize-pr-comment -->`) with summary deltas, category breakdowns, top changed files, and collapsible optimization tips, and fails the check if any budget threshold is exceeded.

## CLI Reference

| Command | Description |
| :--- | :--- |
| `appsize inspect <path>` | Analyze an `.ipa`, `.xcarchive`, `.app`, `.aab`, or `.apk` |
| `appsize diff <base> <head>` | Compare two bundles, two `--json` snapshots, or a mix of both |
| `appsize init-ci` | Generate `.github/workflows/appsize.yml` |

### Flags

- `--json` — Emit structured JSON to stdout.
- `--markdown` — Emit GitHub PR Markdown with sticky comment marker (for `diff`).
- `--html [path]` — Write a self-contained interactive HTML treemap.
- `--top <n>` — Number of top files to display (default: `10`).
- `--max-increase <size>` — Fail with exit code `1` if download size increases by more than `<size>` (e.g. `500KB`, `2MB`, `5%`).
- `--max-size <size>` — Fail with exit code `1` if download size exceeds `<size>` (e.g. `50MB`).
- `--no-color` — Disable ANSI color codes.

## Supported Formats

| Platform | Formats | Notes |
| :--- | :--- | :--- |
| iOS | `.ipa`, `.xcarchive`, `.app` | Estimates thinned `arm64` download & install size; scopes `.xcarchive` to `Products/Applications/*.app` |
| Android | `.aab`, `.apk` | Estimates per-ABI split size for `.aab`; flags multi-ABI bloat on universal `.apk` |
| Snapshots | `.json` | Produced by `appsize inspect --json`, usable as `<base>` or `<head>` in `appsize diff` |

## Architecture

```text
src/
├── archive/
│   ├── zip.ts          # Zero-dep ZIP & ZIP64 central-directory reader + selective inflate
│   └── reader.ts       # Unified reader for ZIP archives and .xcarchive/.app directories
├── parsers/
│   ├── bplist.ts       # Binary (bplist00) & XML Info.plist parser
│   ├── macho.ts        # Pure-TS Mach-O thin 32/64 & fat universal parser
│   ├── assets-car.ts   # Apple BOMStore / CoreUI Assets.car parser
│   ├── ios.ts          # iOS bundle classifier, frameworks/extensions, arm64 thinning estimator
│   ├── dex.ts          # Android DEX header parser
│   ├── elf.ts          # Pure-TS 32/64-bit ELF section parser (.symtab & .debug_*)
│   └── android.ts      # AAB/APK classifier, ABI breakdown & download/install estimator
├── analyzer/
│   ├── inspect.ts      # Bundle auto-detection & orchestration
│   ├── audit.ts        # Optimization rules & 0–100 Health Score engine
│   ├── categories.ts   # Category size aggregation
│   └── diff.ts         # Bundle/snapshot diff engine & budget evaluator
├── reporters/
│   ├── format.ts       # Byte formatting, size-limit parser, ANSI colors
│   ├── terminal.ts     # Colorized terminal output for inspect & diff
│   ├── markdown.ts     # Sticky GitHub PR Markdown comment generator
│   └── html.ts         # Self-contained squarified interactive HTML treemap
├── cli.ts              # CLI entrypoint
└── index.ts            # Programmatic TypeScript API
```

## Development

```bash
npm install
npm run typecheck
npm run build
npm test
```

## License

[MIT](./LICENSE)
