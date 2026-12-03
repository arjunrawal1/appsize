---
name: appsize
description: Inspect iOS (.ipa, .xcarchive, .app) and Android (.aab, .apk) mobile bundle sizes (including React Native/Expo and Flutter), audit 32 rules across 5 pillars, compute 0-100 Size Health Scores, generate zero-CDN HTML treemaps, and diagnose or gate PR size regressions using the offline appsize CLI.
---

# appsize — Coding Agent Skill

Use `appsize` whenever you need to inspect a mobile app bundle, investigate an iOS/Android/React Native/Flutter size regression, enforce a CI size budget, or optimize binary, asset, packaging, dependency, or duplication bloat.

**Core guarantees:**
- **100% offline & zero telemetry:** Never makes network requests, never uploads binaries, and computes every metric and score locally.
- **Zero native dependencies & zero runtime npm dependencies:** Runs identically on Linux CI runners and macOS developer laptops without Xcode, `actool`, `otool`, `bundletool`, or the Android SDK.
- **Deterministic Draft 2020-12 JSON contracts:** Every `--json` output uses integer `schemaVersion: 1`, 100% `camelCase` keys, and conforms to `schemas/report.schema.json`, `schemas/diff.schema.json`, and `schemas/appsize.config.schema.json`.

## Command Reference

### 1. Inspect a bundle (`inspect` or shorthand `appsize <path>`)
```bash
npx appsize-cli MyApp.ipa
npx appsize-cli inspect MyApp.xcarchive --verbose
npx appsize-cli inspect app-release.aab --json --json-out base-appsize.json
npx appsize-cli inspect MyApp.ipa --score
npx appsize-cli inspect MyApp.ipa --html treemap.html
npx appsize-cli inspect MyApp.ipa --category Binary,Assets --no-warnings
```

Key flags:
- `--config <path>` — Explicit `appsize.config.json` / `.jsonc` / `.appsizerc.json` (default: walk upward from cwd).
- `--score` — Print only the numeric `0–100` headline Size Health Score (exits `2` if score is omitted due to `--category` or `--no-warnings`).
- `--json`, `--json-out <path>`, `--json-compact` — Emit versioned `schemaVersion: 1` camelCase JSON.
- `--html [out]` — Write a zero-CDN interactive HTML treemap with deep virtual nodes (`Assets.car` renditions, Mach-O segments/Swift metadata, Android DEX packages).
- `--top <n>`, `--verbose`, `--quiet`, `--include-accepted`, `--thin-for <arch>`, `--fairplay-estimate` / `--no-fairplay-estimate`.

### 2. Diff two builds (`diff`)
Accepts any combination of `.ipa`, `.xcarchive`, `.app`, `.aab`, `.apk`, and saved `schemaVersion: 1` JSON snapshots. Automatically pairs renamed/moved files by SHA-256 hash (`renamedFiles`).

```bash
npx appsize-cli diff base-appsize.json build/MyApp.ipa --max-increase 500KB --min-score 80
npx appsize-cli diff main.aab pr.aab --markdown --comment-id android --html diff-treemap.html
npx appsize-cli diff base.json head.apk --json --fail-on error
```

Key diff & gating flags:
- `--markdown` / `--md` and `--comment-id <tag>` — Sticky GitHub PR comment Markdown (`<!-- appsize-pr-comment:<tag> -->`).
- `--max-size <size>`, `--max-install-size <size>` — Absolute download/install budgets (e.g. `50MB`, `110MB`).
- `--max-increase <size|%>`, `--max-install-increase <size|%>` — Delta budgets (e.g. `500KB`, `2MB`, `5%`).
- `--min-score <0-100>` — Minimum Size Health Score gate.
- `--fail-on <error|warning|none>` (alias `--blocking`) and `--warning-exit-code <code>`.
- `--no-renames` — Disable SHA-256 rename/move pairing.

### 3. Deep-dive a finding or file (`why`)
Resolve a finding by 1-based rank, rule ID (full or short name), fingerprint prefix, or bundle file path:

```bash
npx appsize-cli why 1 MyApp.ipa
npx appsize-cli why binary/unstripped-macho MyApp.ipa --json
npx appsize-cli why unstripped-elf app-release.apk
npx appsize-cli why Payload/MyApp.app/Assets.car MyApp.ipa
```

Prints exact evidence, byte & headline score impact, affected files, step-by-step fix instructions, and rule documentation link.

### 4. Inspect and configure rules (`rules`)
```bash
npx appsize-cli rules list
npx appsize-cli rules list --category Binary --platform ios --json
npx appsize-cli rules list --tag flutter
npx appsize-cli rules explain elf-16kb-alignment
npx appsize-cli rules set assets/oversized-loose-images error
npx appsize-cli rules disable binary/swift-reflection-metadata
npx appsize-cli rules enable binary/swift-reflection-metadata --severity warn
npx appsize-cli rules category Duplication error
npx appsize-cli rules ignore-tag fonts
npx appsize-cli rules unignore-tag fonts
```

### 5. Bootstrap CI and install coding agent skills (`init-ci`, `install-skill`)
```bash
npx appsize-cli init-ci --platform both --baseline artifact
npx appsize-cli install-skill --target all --project --dry-run
npx appsize-cli install-skill --target cursor --global
```

## 5 Pillars & 32 Rules

Every reclaimable byte is tracked in a 4-tier non-double-counting `ByteOwnershipLedger` so `sum(netReclaimableDownloadBytes) === audit.summary.reclaimableDownloadBytes <= sizes.downloadSize`.

| Pillar | Weight | Rules (32 total) |
| :--- | :---: | :--- |
| **Binary** | 0.25 | `binary/unused-macho-slices`, `binary/unstripped-macho`, `binary/embedded-bitcode`, `binary/swift-reflection-metadata`, `binary/unstripped-elf`, `binary/elf-16kb-alignment`, `binary/unobfuscated-dex`, `binary/flutter-unsplit-debug-info` |
| **Assets** | 0.25 | `assets/uncompressed-media`, `assets/oversized-loose-images`, `assets/unused-1x-assets`, `assets/asset-catalog-uncompressed-renditions`, `assets/unoptimized-video-audio`, `assets/oversized-fonts`, `assets/unminified-data-files`, `assets/android-multi-density-drawables` |
| **Packaging** | 0.20 | `packaging/debug-artifacts`, `packaging/multi-abi-universal-apk`, `packaging/android-extract-native-libs-mismatch`, `packaging/localization-bloat`, `packaging/rn-js-instead-of-hermes`, `packaging/rn-hermes-debug-info`, `packaging/aab-splits-disabled` |
| **Dependencies** | 0.15 | `dependencies/excessive-dynamic-frameworks`, `dependencies/unused-swift-stdlib-copy`, `dependencies/rn-dual-js-engine`, `dependencies/android-meta-inf-kotlin-bloat`, `dependencies/heavy-third-party-sdk` (unscored hotspot) |
| **Duplication** | 0.15 | `duplication/duplicate-frameworks-in-extensions`, `duplication/duplicate-files`, `duplication/duplicate-assets-car-and-loose`, `duplication/rn-flutter-cross-layer-assets` |

See `docs/rules.md` for complete rule rationale, detection mechanics, and remediation guidance.

## Configuration (`appsize.config.json`)

`appsize` discovers `appsize.config.jsonc`, `appsize.config.json`, or `.appsizerc.json` walking upward from `cwd` (comments and trailing commas supported):

```jsonc
{
  "$schema": "https://raw.githubusercontent.com/arjunrawal1/appsize/main/schemas/appsize.config.schema.json",
  "failOn": "error",
  "budgets": {
    "maxDownloadSize": "45MB",
    "maxIncrease": "500KB",
    "minScore": 80,
    "categories": {
      "assets": { "maxDownloadSize": "12MB" }
    }
  },
  "pillars": { "Binary": "error", "Assets": "warn" },
  "rules": { "binary/swift-reflection-metadata": "off" },
  "ignore": {
    "paths": ["Frameworks/LegacySDK.framework/**"],
    "tags": ["fonts"],
    "findings": [
      {
        "id": "binary/swift-reflection-metadata",
        "reason": "Mirror reflection required for analytics serializer",
        "expires": "2027-06-01"
      }
    ]
  }
}
```

Note: findings suppressed in `ignore.findings` are still accounted for in `audit.acceptedPoints` so ignoring issues cannot silently inflate the headline score.

## Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success: analysis/diff completed, all budgets passed, no blocking findings. |
| `1` | Gate failure: size/score/category budget breached or blocking finding triggered (`--fail-on`). |
| `2` | Execution error: invalid arguments, malformed config, missing/corrupt bundle, or `--score` omitted (returns JSON error envelope when `--json` is passed). |
| `<code>` | Custom `--warning-exit-code <code>` when warnings exist without exit-1 failures. |

## Recommended Agent Optimization Loop

1. **Snapshot baseline & inspect structured findings:**
   ```bash
   npx appsize-cli inspect <bundle> --json --json-out before.json
   ```
   Read `audit.score`, `audit.projected` (top-3 fix simulation), and `audit.findings` (already sorted worst-first by `headlinePoints` and `netReclaimableDownloadBytes`).
2. **Deep-dive top findings before editing build settings or assets:**
   ```bash
   npx appsize-cli why 1 <bundle> --json
   ```
   Follow `finding.fix.steps` and inspect `finding.evidence` and `finding.files`.
3. **Apply minimal, high-impact fixes** in Xcode build settings, Gradle/R8/bundletool config, Hermes/Flutter build flags, or asset pipelines.
4. **Rebuild and verify exact savings:**
   ```bash
   npx appsize-cli diff before.json <rebuilt-bundle> --json
   ```
   Confirm `deltas.downloadSize < 0`, resolved findings in `resolvedFindings`, zero unintended `newFindings`, and improved `headAnalysis.audit.score`.
