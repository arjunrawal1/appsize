# Contributing to `appsize`

Thank you for your interest in contributing to `appsize`!

## Core Design Principles

1. **100% Offline & Zero Telemetry:** `appsize` must never make network requests during analysis, diffing, or rendering, and generated HTML treemaps must never reference external CDNs.
2. **Zero Runtime Dependencies & Zero Native Addons:** `package.json` `dependencies` must remain empty. All archive, binary, plist, protobuf, Mach-O, CoreUI, DEX, ELF, Hermes, and Flutter parsers are implemented in pure TypeScript using Node.js `>= 20` standard library modules.
3. **0% False-Positive Bar:** False positives are treated as correctness bugs. Every rule must include deterministic positive and negative unit tests and degrade gracefully via `skippedChecks` on unfamiliar or truncated binary inputs.
4. **Strict Deterministic JSON Contracts:** Every `--json` output must use integer `schemaVersion: 1`, 100% `camelCase` keys, deterministic array ordering, and conform to the Draft 2020-12 JSON Schemas in `schemas/`.

## Development Setup

Requirements: Node.js `>= 20` and npm.

```bash
git clone https://github.com/arjunrawal1/appsize.git
cd appsize
npm ci
```

### Common Commands

```bash
# Type-check with TypeScript
npm run typecheck

# Build ESM library + CLI bundle into dist/
npm run build

# Run the full Vitest unit & integration suite
npm test

# Regenerate or verify docs/rules.md from RuleRegistry
npm run docs:rules
npm run docs:rules:check

# Run end-to-end CLI smoke tests (determinism, schemas, exit codes, ledger invariants)
bash scripts/smoke-test.sh

# Run repository hygiene checks (zero runtime deps, zero network calls, schema checks)
bash scripts/hygiene-check.sh
```

## Adding or Modifying Rules

1. Add or update the rule definition under `src/engine/rules/` (`binary.ts`, `assets.ts`, `packaging.ts`, `dependencies.ts`, or `duplication.ts`).
2. Populate complete `RuleMetadata` (`id`, `shortName`, `pillar`, `tier`, `tierPriority`, `defaultSeverity`, `confidence`, `scored`, `structural`, `platforms`, `tags`, `title`, `summary`, `rationale`, `detection`, `remediation`, `fixKind`, `docs`).
3. Claim every reclaimable byte through `ByteOwnershipLedger` at the appropriate tier (`1`: whole-file removal, `2`: whole-slice removal, `3`: disjoint binary region, `4`: compression/re-encoding) so bytes are never double-counted.
4. Add both positive and negative test cases in `test/rules-32.test.ts` (or a dedicated test file).
5. Rebuild and regenerate rule docs so CI's freshness check passes:
   ```bash
   npm run build && npm run docs:rules
   ```

## Pull Request Checklist

Before opening a pull request, verify all checks pass locally:

```bash
npm run typecheck
npm run build
npm test
npm run docs:rules:check
bash scripts/smoke-test.sh
bash scripts/hygiene-check.sh
```

## License

By contributing to `appsize`, you agree that your contributions will be licensed under the [MIT License](LICENSE).
