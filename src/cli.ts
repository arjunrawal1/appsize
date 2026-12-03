#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {
  diffAnalyses,
  evaluateInspectBudget,
  resolveEffectiveBudgets,
} from './analyzer/diff.js';
import { analyzeBundle, loadAnalysisOrBundle } from './analyzer/inspect.js';
import {
  addIgnoredTagInConfig,
  disableRuleInConfig,
  enableRuleInConfig,
  loadConfig,
  normalizePillarName,
  PILLARS,
  removeIgnoredTagInConfig,
  resolveRuleSeverity,
  setPillarSeverityInConfig,
  setRuleSeverityInConfig,
  type FailOnLevel,
  type FindingSeverity,
  type Pillar,
  type RuleSeverity,
} from './config/index.js';
import { DEFAULT_REGISTRY } from './engine/index.js';
import { parseSizeLimit } from './reporters/format.js';
import { renderDiffHtml, renderInspectHtml } from './reporters/html.js';
import { renderDiffMarkdown } from './reporters/markdown.js';
import {
  renderDiffTerminal,
  renderInspectTerminal,
  renderRuleExplainTerminal,
  renderRulesListTerminal,
  renderWhyFileTerminal,
  renderWhyFindingTerminal,
  type RuleListRow,
} from './reporters/terminal.js';
import {
  installSkill,
  normalizeSkillTarget,
  SKILL_TARGETS,
  type SkillScope,
  type SkillTarget,
} from './skill/install.js';
import {
  SCHEMA_VERSION,
  TOOL_VERSION,
  type BundleAnalysis,
  type Finding,
  type JsonEnvelope,
  type Platform,
  type SizeBudgetOptions,
} from './types.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd?: string;
  env?: NodeJS.ProcessEnv;
}

const DEFAULT_IO: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
};

class CliError extends Error {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

function serializeJson(data: unknown, compact: boolean): string {
  return compact ? `${JSON.stringify(data)}\n` : `${JSON.stringify(data, null, 2)}\n`;
}

function writeJsonOut(filePath: string, data: unknown, compact: boolean, cwd: string): string {
  const resolved = path.resolve(cwd, filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, serializeJson(data, compact), 'utf8');
  return resolved;
}

function printHelp(io: CliIo): void {
  io.stdout(`appsize v${TOOL_VERSION} — Local-first mobile app bundle size analyzer, auditor & PR diff CLI

Usage:
  appsize inspect <path> [options]
  appsize <path> [options]                    Shorthand for \`appsize inspect <path>\`
  appsize diff <base> <head> [options]
  appsize why <target> <bundle> [options]     Deep-dive on finding (rank, ID, fingerprint, or file path)
  appsize rules [list|explain|set|enable|disable|category|ignore-tag|unignore-tag]
  appsize init-ci [options]
  appsize install-skill [options]

Supported Formats:
  iOS:      .ipa, .xcarchive, .app
  Android:  .aab, .apk
  Diff:     Any combination of bundle files and saved schemaVersion 1 \`--json\` snapshots

Inspect & Shared Options:
  --config <path>                Explicit path to appsize.config.json(c) / .appsizerc.json
  --score                        Print only numeric 0-100 headline score (exits 2 if omitted)
  --json                         Emit schemaVersion 1 camelCase JSON to stdout
  --json-out <path>              Write JSON output to a file
  --json-compact                 Emit single-line minified JSON
  --html [out]                   Write interactive HTML treemap (default: appsize-report.html)
  --category <pillar>            Filter to pillar(s): Binary, Assets, Packaging, Dependencies, Duplication
  --top <n>                      Number of largest / top-changed files to show (default: 10)
  --verbose                      Show all findings, full file lists, fix steps, and IDs
  -q, --quiet                    Suppress non-essential output
  --no-warnings                  Hide warning findings (omits headline score)
  --include-accepted             Include findings accepted via ignore.findings
  --max-size <size>              Fail (exit 1) if thinned download size exceeds limit (e.g. 50MB)
  --max-install-size <size>      Fail (exit 1) if thinned install size exceeds limit
  --min-score <0-100>            Fail (exit 1) if Size Health Score is below threshold
  --fail-on <error|warning|none> Minimum finding severity that fails with exit 1 (alias: --blocking)
  --warning-exit-code <code>     Custom exit code when warnings exist without blocking errors
  --thin-for <arch>              Target device arch for thinning (arm64, arm64e, universal)
  --fairplay-estimate            Model App Store FairPlay __TEXT encryption (default: enabled)
  --no-fairplay-estimate         Disable FairPlay __TEXT encryption overhead modeling
  --no-color / --color           Force ANSI styling off or on

Diff Options:
  --markdown, --md               Emit GitHub PR Markdown report with sticky comment marker
  --comment-id <tag>             Customize sticky marker (<!-- appsize-pr-comment:<tag> -->)
  --max-increase <size|%>        Fail (exit 1) if download delta exceeds bytes or percent
  --max-install-increase <s|%>   Fail (exit 1) if install delta exceeds bytes or percent
  --no-renames                   Disable SHA-256 rename/move pairing in diff

Init-CI Options:
  appsize init-ci [--platform ios|android|both] [--baseline artifact|cache|file] [--output <path>] [--force]

Install-Skill Options:
  appsize install-skill [--target cursor|claude|codex|opencode|all] [--project|--global] [--dry-run] [--force] [--json]

Rules Subcommands:
  appsize rules list [--category <p>] [--tag <t>] [--platform ios|android] [--configured] [--json]
  appsize rules explain <rule> [--json]
  appsize rules set <rule> <off|warn|error>
  appsize rules enable <rule> [--severity warn|error]
  appsize rules disable <rule>
  appsize rules category <pillar> <off|warn|error>
  appsize rules ignore-tag <tag>
  appsize rules unignore-tag <tag>

General:
  -h, --help                     Show this help message
  -v, --version                  Show version number
`);
}

type InitCiPlatform = 'ios' | 'android' | 'both';
type InitCiBaseline = 'artifact' | 'cache' | 'file';

function generatePlatformJobYaml(
  platform: 'ios' | 'android',
  baseline: InitCiBaseline,
  includeCommentId: boolean
): string {
  const isIos = platform === 'ios';
  const jobName = includeCommentId ? `appsize-${platform}` : 'appsize';
  const headPath = isIos ? 'build/MyApp.ipa' : 'build/app-release.aab';
  const baseFile = isIos ? 'base-ios-appsize.json' : 'base-android-appsize.json';
  const artifactName = includeCommentId ? `appsize-baseline-${platform}` : 'appsize-baseline';
  const htmlFile = includeCommentId ? `appsize-diff-${platform}.html` : 'appsize-diff.html';
  const treemapArtifact = includeCommentId ? `appsize-treemap-${platform}` : 'appsize-treemap';
  const commentIdLine = includeCommentId ? `\n          comment-id: ${platform}` : '';

  const baselineLines =
    baseline === 'file'
      ? `          base: ${baseFile}\n          baseline-strategy: file`
      : `          baseline-strategy: ${baseline}\n          baseline-artifact-name: ${artifactName}`;

  const saveStep =
    baseline === 'file'
      ? ''
      : `
      - name: Save ${platform.toUpperCase()} baseline snapshot on main
        if: github.event_name == 'push'
        uses: arjunrawal1/appsize@main
        with:
          head: ${headPath}
          baseline-strategy: ${baseline}
          baseline-artifact-name: ${artifactName}
          save-baseline-artifact: true
`;

  return `  ${jobName}:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      # Replace the placeholder step below with your ${isIos ? 'iOS (.ipa/.xcarchive)' : 'Android (.aab/.apk)'}
      # build or artifact download step producing ${headPath}.
      - name: Build or download ${platform.toUpperCase()} bundle
        run: echo "Ensure ${headPath} is built or downloaded before running appsize"${saveStep}
      - name: Compare ${platform.toUpperCase()} bundle size and comment on PR
        if: github.event_name == 'pull_request'
        uses: arjunrawal1/appsize@main
        with:
${baselineLines}
          head: ${headPath}
          max-increase: 500KB
          # max-size: ${isIos ? '50MB' : '35MB'}
          # min-score: 75
          # fail-on: error
          html-report: ${htmlFile}
          upload-html-artifact: true
          artifact-name: ${treemapArtifact}
          comment: true${commentIdLine}
`;
}

function generateWorkflowYaml(
  platform: InitCiPlatform = 'android',
  baseline: InitCiBaseline = 'artifact'
): string {
  const pushTrigger =
    baseline === 'file'
      ? ''
      : `  push:
    branches: [main]
`;
  const actionsPerm = baseline === 'artifact' ? '  actions: read\n' : '';

  const jobs =
    platform === 'both'
      ? `${generatePlatformJobYaml('ios', baseline, true)}\n${generatePlatformJobYaml('android', baseline, true)}`
      : generatePlatformJobYaml(platform, baseline, false);

  return `name: App Size Check

on:
${pushTrigger}  pull_request:
    branches: [main]

permissions:
  contents: read
${actionsPerm}  pull-requests: write

jobs:
${jobs}`;
}

function parseOptionalValue(
  args: string[],
  index: number,
  defaultValue: string
): { value: string; consumed: number } {
  const next = args[index + 1];
  if (next !== undefined && !next.startsWith('-')) {
    return { value: next, consumed: 1 };
  }
  return { value: defaultValue, consumed: 0 };
}

function parseRequiredValue(args: string[], index: number, flagName: string): string {
  const next = args[index + 1];
  if (next === undefined || next.startsWith('-')) {
    throw new CliError('INVALID_ARGUMENTS', `Missing value for ${flagName}`);
  }
  return next;
}

function parseFailOn(value: string): FailOnLevel {
  const lower = value.trim().toLowerCase();
  if (lower === 'none' || lower === 'error' || lower === 'warning') {
    return lower;
  }
  if (lower === 'warn') return 'warning';
  throw new CliError(
    'INVALID_ARGUMENTS',
    `Invalid value "${value}" for --fail-on (expected "error", "warning", or "none")`
  );
}

function parseRuleSeverityArg(value: string): RuleSeverity {
  const lower = value.trim().toLowerCase();
  if (lower === 'off' || lower === 'warn' || lower === 'error') {
    return lower;
  }
  throw new CliError(
    'INVALID_ARGUMENTS',
    `Invalid severity "${value}" (expected "off", "warn", or "error")`
  );
}

function parseFindingSeverityArg(value: string): FindingSeverity {
  const lower = value.trim().toLowerCase();
  if (lower === 'warn' || lower === 'error') {
    return lower;
  }
  throw new CliError(
    'INVALID_ARGUMENTS',
    `Invalid severity "${value}" (expected "warn" or "error")`
  );
}

function parseCategoriesValue(raw: string, out: Pillar[]): void {
  const parts = raw.split(',').map((s) => s.trim()).filter(Boolean);
  if (parts.length === 0) {
    throw new CliError('INVALID_ARGUMENTS', '--category requires at least one pillar name');
  }
  for (const part of parts) {
    const pillar = normalizePillarName(part);
    if (!pillar) {
      throw new CliError(
        'INVALID_ARGUMENTS',
        `Unknown pillar "${part}". Valid pillars: ${PILLARS.join(', ')}`
      );
    }
    if (!out.includes(pillar)) {
      out.push(pillar);
    }
  }
}

function parseBudgetFlags(opts: {
  maxSizeStr?: string;
  maxInstallSizeStr?: string;
  maxIncreaseStr?: string;
  maxInstallIncreaseStr?: string;
  minScore?: number;
  failOn?: FailOnLevel;
}): SizeBudgetOptions {
  const budgets: SizeBudgetOptions = {};
  if (opts.maxSizeStr) {
    const parsed = parseSizeLimit(opts.maxSizeStr);
    if (parsed.kind !== 'bytes') {
      throw new CliError('INVALID_ARGUMENTS', '--max-size expects a byte size (e.g. 50MB), not a percentage');
    }
    budgets.maxSizeBytes = parsed.value;
  }
  if (opts.maxInstallSizeStr) {
    const parsed = parseSizeLimit(opts.maxInstallSizeStr);
    if (parsed.kind !== 'bytes') {
      throw new CliError(
        'INVALID_ARGUMENTS',
        '--max-install-size expects a byte size (e.g. 100MB), not a percentage'
      );
    }
    budgets.maxInstallSizeBytes = parsed.value;
  }
  if (opts.maxIncreaseStr) {
    const parsed = parseSizeLimit(opts.maxIncreaseStr);
    if (parsed.kind === 'bytes') {
      budgets.maxIncreaseBytes = parsed.value;
    } else {
      budgets.maxIncreasePercent = parsed.value;
    }
  }
  if (opts.maxInstallIncreaseStr) {
    const parsed = parseSizeLimit(opts.maxInstallIncreaseStr);
    if (parsed.kind === 'bytes') {
      budgets.maxInstallIncreaseBytes = parsed.value;
    } else {
      budgets.maxInstallIncreasePercent = parsed.value;
    }
  }
  if (opts.minScore !== undefined) {
    budgets.minScore = opts.minScore;
  }
  if (opts.failOn !== undefined) {
    budgets.failOn = opts.failOn;
  }
  return budgets;
}

function parseIntRange(raw: string, flag: string, min: number, max: number): number {
  if (!/^-?\d+$/.test(raw.trim())) {
    throw new CliError('INVALID_ARGUMENTS', `${flag} must be an integer between ${min} and ${max}`);
  }
  const val = Number.parseInt(raw, 10);
  if (!Number.isInteger(val) || val < min || val > max) {
    throw new CliError('INVALID_ARGUMENTS', `${flag} must be an integer between ${min} and ${max}`);
  }
  return val;
}

function computeExitCode(
  budgetPassed: boolean,
  warningCount: number,
  warningExitCode?: number
): number {
  if (!budgetPassed) return 1;
  if (warningExitCode !== undefined && warningCount > 0) {
    return warningExitCode;
  }
  return 0;
}

function runInspectCommand(args: string[], io: CliIo): number {
  const cwd = io.cwd ?? process.cwd();
  const positionals: string[] = [];
  let configPath: string | undefined;
  let scoreOnly = false;
  let json = false;
  let jsonOut: string | undefined;
  let jsonCompact = false;
  let htmlPath: string | undefined;
  let top: number | undefined;
  let verbose: boolean | undefined;
  let quiet = false;
  let noWarnings = false;
  let includeAccepted: boolean | undefined;
  let color: boolean | undefined;
  let maxSizeStr: string | undefined;
  let maxInstallSizeStr: string | undefined;
  let minScore: number | undefined;
  let failOn: FailOnLevel | undefined;
  let warningExitCode: number | undefined;
  let fairplayEstimate: boolean | undefined;
  let thinFor: string | undefined;
  const categories: Pillar[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--json') {
      json = true;
    } else if (arg === '--json-compact') {
      jsonCompact = true;
    } else if (arg === '--json-out') {
      jsonOut = parseRequiredValue(args, i, '--json-out');
      i += 1;
    } else if (arg.startsWith('--json-out=')) {
      jsonOut = arg.slice('--json-out='.length);
    } else if (arg === '--score') {
      scoreOnly = true;
    } else if (arg === '--config') {
      configPath = parseRequiredValue(args, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      configPath = arg.slice('--config='.length);
    } else if (arg === '--category') {
      parseCategoriesValue(parseRequiredValue(args, i, '--category'), categories);
      i += 1;
    } else if (arg.startsWith('--category=')) {
      parseCategoriesValue(arg.slice('--category='.length), categories);
    } else if (arg === '--verbose') {
      verbose = true;
    } else if (arg === '--quiet' || arg === '-q') {
      quiet = true;
    } else if (arg === '--no-warnings') {
      noWarnings = true;
    } else if (arg === '--include-accepted') {
      includeAccepted = true;
    } else if (arg === '--no-color') {
      color = false;
    } else if (arg === '--color') {
      color = true;
    } else if (arg === '--fairplay-estimate') {
      fairplayEstimate = true;
    } else if (arg === '--no-fairplay-estimate') {
      fairplayEstimate = false;
    } else if (arg === '--thin-for') {
      thinFor = parseRequiredValue(args, i, '--thin-for');
      i += 1;
    } else if (arg.startsWith('--thin-for=')) {
      thinFor = arg.slice('--thin-for='.length);
    } else if (arg === '--html') {
      const { value, consumed } = parseOptionalValue(args, i, 'appsize-report.html');
      htmlPath = value;
      i += consumed;
    } else if (arg.startsWith('--html=')) {
      htmlPath = arg.slice('--html='.length) || 'appsize-report.html';
    } else if (arg === '--top') {
      top = parseIntRange(parseRequiredValue(args, i, '--top'), '--top', 1, 10_000);
      i += 1;
    } else if (arg.startsWith('--top=')) {
      top = parseIntRange(arg.slice('--top='.length), '--top', 1, 10_000);
    } else if (arg === '--max-size') {
      maxSizeStr = parseRequiredValue(args, i, '--max-size');
      i += 1;
    } else if (arg.startsWith('--max-size=')) {
      maxSizeStr = arg.slice('--max-size='.length);
    } else if (arg === '--max-install-size') {
      maxInstallSizeStr = parseRequiredValue(args, i, '--max-install-size');
      i += 1;
    } else if (arg.startsWith('--max-install-size=')) {
      maxInstallSizeStr = arg.slice('--max-install-size='.length);
    } else if (arg === '--min-score') {
      minScore = parseIntRange(parseRequiredValue(args, i, '--min-score'), '--min-score', 0, 100);
      i += 1;
    } else if (arg.startsWith('--min-score=')) {
      minScore = parseIntRange(arg.slice('--min-score='.length), '--min-score', 0, 100);
    } else if (arg === '--fail-on') {
      failOn = parseFailOn(parseRequiredValue(args, i, '--fail-on'));
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      failOn = parseFailOn(arg.slice('--fail-on='.length));
    } else if (arg === '--blocking') {
      const { value, consumed } = parseOptionalValue(args, i, 'error');
      failOn = parseFailOn(value);
      i += consumed;
    } else if (arg.startsWith('--blocking=')) {
      failOn = parseFailOn(arg.slice('--blocking='.length));
    } else if (arg === '--warning-exit-code') {
      warningExitCode = parseIntRange(
        parseRequiredValue(args, i, '--warning-exit-code'),
        '--warning-exit-code',
        1,
        255
      );
      i += 1;
    } else if (arg.startsWith('--warning-exit-code=')) {
      warningExitCode = parseIntRange(
        arg.slice('--warning-exit-code='.length),
        '--warning-exit-code',
        1,
        255
      );
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else if (arg.startsWith('-')) {
      throw new CliError('INVALID_ARGUMENTS', `Unknown option for inspect: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length !== 1) {
    throw new CliError(
      'INVALID_ARGUMENTS',
      'Usage: appsize inspect <path> [--json] [--score] [--html [out]] [--config <path>]'
    );
  }

  const config = loadConfig({ configPath, cwd });
  const targetBundle = path.resolve(cwd, positionals[0]!);
  const analysis = analyzeBundle(targetBundle, {
    config,
    categoriesFilter: categories.length > 0 ? categories : undefined,
    noWarnings: noWarnings || !config.warnings,
    includeAccepted: includeAccepted ?? config.surfaces.cli.includeAccepted,
    fairplayEstimate,
    thinFor,
  });

  const cliBudgetOverrides = parseBudgetFlags({
    maxSizeStr,
    maxInstallSizeStr,
    minScore,
    failOn,
  });
  const effectiveBudgets = resolveEffectiveBudgets(analysis.platform, config, cliBudgetOverrides);
  const hasActiveBudget =
    effectiveBudgets.maxSizeBytes !== undefined ||
    effectiveBudgets.maxInstallSizeBytes !== undefined ||
    effectiveBudgets.minScore !== undefined ||
    (effectiveBudgets.categoryBudgets !== undefined &&
      Object.keys(effectiveBudgets.categoryBudgets).length > 0) ||
    (effectiveBudgets.failOn !== undefined && effectiveBudgets.failOn !== 'none');

  const budgetEval = hasActiveBudget
    ? evaluateInspectBudget(analysis, effectiveBudgets)
    : undefined;
  if (budgetEval) {
    analysis.budget = budgetEval;
  }

  const emitJsonToStdout = json || (jsonCompact && !jsonOut);

  if (jsonOut) {
    writeJsonOut(jsonOut, analysis, jsonCompact, cwd);
  }

  if (htmlPath) {
    const resolvedHtml = path.resolve(cwd, htmlPath);
    fs.mkdirSync(path.dirname(resolvedHtml), { recursive: true });
    fs.writeFileSync(resolvedHtml, renderInspectHtml(analysis), 'utf8');
    if (emitJsonToStdout || scoreOnly) {
      io.stderr(`Wrote HTML treemap to ${resolvedHtml}\n`);
    } else if (!quiet) {
      io.stdout(`Wrote interactive HTML treemap to ${resolvedHtml}\n`);
    }
  }

  if (scoreOnly) {
    if (analysis.audit.score === null) {
      throw new CliError(
        'SCORE_OMITTED',
        analysis.audit.scoreOmittedReason ?? 'Headline score was omitted.'
      );
    }
    io.stdout(`${analysis.audit.score}\n`);
    return computeExitCode(
      budgetEval ? budgetEval.passed : true,
      analysis.audit.summary.warningCount,
      warningExitCode
    );
  }

  if (emitJsonToStdout) {
    io.stdout(serializeJson(analysis, jsonCompact));
  } else {
    io.stdout(
      renderInspectTerminal(analysis, {
        color,
        top: top ?? config.top,
        verbose: verbose ?? config.verbose,
        quiet,
        maxFindings: config.surfaces.cli.maxFindings,
        budget: budgetEval,
        env: io.env,
      })
    );
  }

  return computeExitCode(
    budgetEval ? budgetEval.passed : true,
    analysis.audit.summary.warningCount,
    warningExitCode
  );
}

function runDiffCommand(args: string[], io: CliIo): number {
  const cwd = io.cwd ?? process.cwd();
  const positionals: string[] = [];
  let configPath: string | undefined;
  let json = false;
  let jsonOut: string | undefined;
  let jsonCompact = false;
  let markdown = false;
  let commentId: string | undefined;
  let htmlPath: string | undefined;
  let top: number | undefined;
  let quiet = false;
  let noWarnings = false;
  let includeAccepted: boolean | undefined;
  let maxIncreaseStr: string | undefined;
  let maxInstallIncreaseStr: string | undefined;
  let maxSizeStr: string | undefined;
  let maxInstallSizeStr: string | undefined;
  let minScore: number | undefined;
  let failOn: FailOnLevel | undefined;
  let warningExitCode: number | undefined;
  let fairplayEstimate: boolean | undefined;
  let thinFor: string | undefined;
  let noRenames = false;
  let color: boolean | undefined;
  const categories: Pillar[] = [];

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--json') {
      json = true;
    } else if (arg === '--json-compact') {
      jsonCompact = true;
    } else if (arg === '--json-out') {
      jsonOut = parseRequiredValue(args, i, '--json-out');
      i += 1;
    } else if (arg.startsWith('--json-out=')) {
      jsonOut = arg.slice('--json-out='.length);
    } else if (arg === '--markdown' || arg === '--md') {
      markdown = true;
    } else if (arg === '--comment-id') {
      commentId = parseRequiredValue(args, i, '--comment-id');
      i += 1;
    } else if (arg.startsWith('--comment-id=')) {
      commentId = arg.slice('--comment-id='.length);
    } else if (arg === '--config') {
      configPath = parseRequiredValue(args, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      configPath = arg.slice('--config='.length);
    } else if (arg === '--category') {
      parseCategoriesValue(parseRequiredValue(args, i, '--category'), categories);
      i += 1;
    } else if (arg.startsWith('--category=')) {
      parseCategoriesValue(arg.slice('--category='.length), categories);
    } else if (arg === '--quiet' || arg === '-q') {
      quiet = true;
    } else if (arg === '--no-warnings') {
      noWarnings = true;
    } else if (arg === '--no-renames') {
      noRenames = true;
    } else if (arg === '--include-accepted') {
      includeAccepted = true;
    } else if (arg === '--no-color') {
      color = false;
    } else if (arg === '--color') {
      color = true;
    } else if (arg === '--fairplay-estimate') {
      fairplayEstimate = true;
    } else if (arg === '--no-fairplay-estimate') {
      fairplayEstimate = false;
    } else if (arg === '--thin-for') {
      thinFor = parseRequiredValue(args, i, '--thin-for');
      i += 1;
    } else if (arg.startsWith('--thin-for=')) {
      thinFor = arg.slice('--thin-for='.length);
    } else if (arg === '--html') {
      const { value, consumed } = parseOptionalValue(args, i, 'appsize-diff.html');
      htmlPath = value;
      i += consumed;
    } else if (arg.startsWith('--html=')) {
      htmlPath = arg.slice('--html='.length) || 'appsize-diff.html';
    } else if (arg === '--top') {
      top = parseIntRange(parseRequiredValue(args, i, '--top'), '--top', 1, 10_000);
      i += 1;
    } else if (arg.startsWith('--top=')) {
      top = parseIntRange(arg.slice('--top='.length), '--top', 1, 10_000);
    } else if (arg === '--max-increase') {
      maxIncreaseStr = parseRequiredValue(args, i, '--max-increase');
      i += 1;
    } else if (arg.startsWith('--max-increase=')) {
      maxIncreaseStr = arg.slice('--max-increase='.length);
    } else if (arg === '--max-install-increase') {
      maxInstallIncreaseStr = parseRequiredValue(args, i, '--max-install-increase');
      i += 1;
    } else if (arg.startsWith('--max-install-increase=')) {
      maxInstallIncreaseStr = arg.slice('--max-install-increase='.length);
    } else if (arg === '--max-size') {
      maxSizeStr = parseRequiredValue(args, i, '--max-size');
      i += 1;
    } else if (arg.startsWith('--max-size=')) {
      maxSizeStr = arg.slice('--max-size='.length);
    } else if (arg === '--max-install-size') {
      maxInstallSizeStr = parseRequiredValue(args, i, '--max-install-size');
      i += 1;
    } else if (arg.startsWith('--max-install-size=')) {
      maxInstallSizeStr = arg.slice('--max-install-size='.length);
    } else if (arg === '--min-score') {
      minScore = parseIntRange(parseRequiredValue(args, i, '--min-score'), '--min-score', 0, 100);
      i += 1;
    } else if (arg.startsWith('--min-score=')) {
      minScore = parseIntRange(arg.slice('--min-score='.length), '--min-score', 0, 100);
    } else if (arg === '--fail-on') {
      failOn = parseFailOn(parseRequiredValue(args, i, '--fail-on'));
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      failOn = parseFailOn(arg.slice('--fail-on='.length));
    } else if (arg === '--blocking') {
      const { value, consumed } = parseOptionalValue(args, i, 'error');
      failOn = parseFailOn(value);
      i += consumed;
    } else if (arg.startsWith('--blocking=')) {
      failOn = parseFailOn(arg.slice('--blocking='.length));
    } else if (arg === '--warning-exit-code') {
      warningExitCode = parseIntRange(
        parseRequiredValue(args, i, '--warning-exit-code'),
        '--warning-exit-code',
        1,
        255
      );
      i += 1;
    } else if (arg.startsWith('--warning-exit-code=')) {
      warningExitCode = parseIntRange(
        arg.slice('--warning-exit-code='.length),
        '--warning-exit-code',
        1,
        255
      );
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else if (arg.startsWith('-')) {
      throw new CliError('INVALID_ARGUMENTS', `Unknown option for diff: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length !== 2) {
    throw new CliError(
      'INVALID_ARGUMENTS',
      'Usage: appsize diff <base> <head> [--json] [--markdown] [--html [out]] [--max-increase <size>] [--max-size <size>]'
    );
  }

  const config = loadConfig({ configPath, cwd });
  const analyzeOpts = {
    config,
    categoriesFilter: categories.length > 0 ? categories : undefined,
    noWarnings: noWarnings || !config.warnings,
    includeAccepted: includeAccepted ?? config.surfaces.cli.includeAccepted,
    fairplayEstimate,
    thinFor,
  };

  const base = loadAnalysisOrBundle(path.resolve(cwd, positionals[0]!), analyzeOpts);
  const head = loadAnalysisOrBundle(path.resolve(cwd, positionals[1]!), analyzeOpts);

  const cliBudgetOverrides = parseBudgetFlags({
    maxSizeStr,
    maxInstallSizeStr,
    maxIncreaseStr,
    maxInstallIncreaseStr,
    minScore,
    failOn,
  });
  const effectiveBudgets = resolveEffectiveBudgets(head.platform, config, cliBudgetOverrides);
  const diff = diffAnalyses(base, head, effectiveBudgets, { detectRenames: !noRenames });

  const emitJsonToStdout = json || (jsonCompact && !jsonOut);

  if (jsonOut) {
    writeJsonOut(jsonOut, diff, jsonCompact, cwd);
  }

  if (htmlPath) {
    const resolvedHtml = path.resolve(cwd, htmlPath);
    fs.mkdirSync(path.dirname(resolvedHtml), { recursive: true });
    fs.writeFileSync(resolvedHtml, renderDiffHtml(diff), 'utf8');
    if (emitJsonToStdout || markdown) {
      io.stderr(`Wrote diff HTML treemap to ${resolvedHtml}\n`);
    } else if (!quiet) {
      io.stdout(`Wrote interactive diff HTML treemap to ${resolvedHtml}\n`);
    }
  }

  if (emitJsonToStdout) {
    io.stdout(serializeJson(diff, jsonCompact));
  } else if (markdown) {
    io.stdout(`${renderDiffMarkdown(diff, top ?? config.top, commentId)}\n`);
  } else {
    io.stdout(
      renderDiffTerminal(diff, {
        color,
        top: top ?? config.top,
        quiet,
        env: io.env,
      })
    );
  }

  return computeExitCode(
    diff.budget.passed,
    diff.headAnalysis.audit.summary.warningCount,
    warningExitCode
  );
}

function resolveWhyTarget(
  target: string,
  analysis: BundleAnalysis
):
  | { kind: 'finding'; finding: Finding; rank: number }
  | { kind: 'file'; file: BundleAnalysis['files'][number]; relatedFindings: Finding[] }
  | null {
  const findings = analysis.audit.findings;

  // 1. 1-based rank integer
  if (/^\d+$/.test(target)) {
    const rank = Number.parseInt(target, 10);
    if (rank >= 1 && rank <= findings.length) {
      return { kind: 'finding', finding: findings[rank - 1]!, rank };
    }
  }

  // 2. Exact id, ruleId, or short rule name / alias
  const lower = target.toLowerCase();
  const resolvedRule = DEFAULT_REGISTRY.resolve(target);
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i]!;
    if (
      f.id.toLowerCase() === lower ||
      f.ruleId.toLowerCase() === lower ||
      (resolvedRule && f.ruleId === resolvedRule.meta.id)
    ) {
      return { kind: 'finding', finding: f, rank: i + 1 };
    }
  }

  // 3. Fingerprint prefix (>= 4 hex chars)
  if (target.length >= 4) {
    const fpMatchIdx = findings.findIndex((f) => f.fingerprint.toLowerCase().startsWith(lower));
    if (fpMatchIdx !== -1) {
      return { kind: 'finding', finding: findings[fpMatchIdx]!, rank: fpMatchIdx + 1 };
    }
  }

  // 4. Bundle file path (exact or suffix match)
  const normTarget = target.replace(/\\/g, '/').replace(/^\.\//, '');
  const matchedFile =
    analysis.files.find((f) => f.path === normTarget) ??
    analysis.files.find((f) => f.path.endsWith(`/${normTarget}`) || f.path.toLowerCase() === normTarget.toLowerCase());

  if (matchedFile) {
    const relatedFindings = findings.filter((f) =>
      f.files.some((ff) => ff.path === matchedFile.path)
    );
    return { kind: 'file', file: matchedFile, relatedFindings };
  }

  return null;
}

function runWhyCommand(args: string[], io: CliIo): number {
  const startedAt = performance.now();
  const cwd = io.cwd ?? process.cwd();
  const positionals: string[] = [];
  let configPath: string | undefined;
  let json = false;
  let jsonOut: string | undefined;
  let jsonCompact = false;
  let includeAccepted = false;
  let color: boolean | undefined;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--json') {
      json = true;
    } else if (arg === '--json-compact') {
      jsonCompact = true;
    } else if (arg === '--json-out') {
      jsonOut = parseRequiredValue(args, i, '--json-out');
      i += 1;
    } else if (arg.startsWith('--json-out=')) {
      jsonOut = arg.slice('--json-out='.length);
    } else if (arg === '--config') {
      configPath = parseRequiredValue(args, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      configPath = arg.slice('--config='.length);
    } else if (arg === '--include-accepted') {
      includeAccepted = true;
    } else if (arg === '--no-color') {
      color = false;
    } else if (arg === '--color') {
      color = true;
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else if (arg.startsWith('-')) {
      throw new CliError('INVALID_ARGUMENTS', `Unknown option for why: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length !== 2) {
    throw new CliError(
      'INVALID_ARGUMENTS',
      'Usage: appsize why <rank|id|fingerprint|path> <bundle> [--json] [--config <path>]'
    );
  }

  const [target, bundleArg] = positionals as [string, string];
  const config = loadConfig({ configPath, cwd });
  const analysis = loadAnalysisOrBundle(path.resolve(cwd, bundleArg), {
    config,
    includeAccepted,
  });

  const resolved = resolveWhyTarget(target, analysis);
  if (!resolved) {
    throw new CliError(
      'TARGET_NOT_FOUND',
      `Could not find finding or file matching "${target}" in "${analysis.fileName}"`
    );
  }

  const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
  const payload: JsonEnvelope & Record<string, unknown> = {
    schemaVersion: SCHEMA_VERSION,
    ok: true,
    command: 'why',
    toolVersion: TOOL_VERSION,
    complete: analysis.complete,
    skippedChecks: analysis.skippedChecks,
    elapsedMilliseconds,
    error: null,
    target,
    bundle: analysis.fileName,
    matchKind: resolved.kind,
    ...(resolved.kind === 'finding'
      ? { rank: resolved.rank, finding: resolved.finding }
      : { file: resolved.file, relatedFindings: resolved.relatedFindings }),
  };

  const emitJsonToStdout = json || (jsonCompact && !jsonOut);
  if (jsonOut) {
    writeJsonOut(jsonOut, payload, jsonCompact, cwd);
  }

  if (emitJsonToStdout) {
    io.stdout(serializeJson(payload, jsonCompact));
  } else if (resolved.kind === 'finding') {
    io.stdout(renderWhyFindingTerminal(resolved.finding, resolved.rank, { color, env: io.env }));
  } else {
    io.stdout(
      renderWhyFileTerminal(resolved.file, analysis, resolved.relatedFindings, {
        color,
        env: io.env,
      })
    );
  }

  return 0;
}

function runRulesCommand(args: string[], io: CliIo): number {
  const startedAt = performance.now();
  const cwd = io.cwd ?? process.cwd();
  const sub = args[0] && !args[0].startsWith('-') ? args[0] : 'list';
  const rest = args[0] && !args[0].startsWith('-') ? args.slice(1) : args;

  let configPath: string | undefined;
  let json = false;
  let jsonOut: string | undefined;
  let jsonCompact = false;
  let color: boolean | undefined;
  let tagFilter: string | undefined;
  let platformFilter: Platform | undefined;
  let configuredOnly = false;
  let severityFlag: FindingSeverity | undefined;
  const categories: Pillar[] = [];
  const positionals: string[] = [];

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (arg === '--json') {
      json = true;
    } else if (arg === '--json-compact') {
      jsonCompact = true;
    } else if (arg === '--json-out') {
      jsonOut = parseRequiredValue(rest, i, '--json-out');
      i += 1;
    } else if (arg.startsWith('--json-out=')) {
      jsonOut = arg.slice('--json-out='.length);
    } else if (arg === '--config') {
      configPath = parseRequiredValue(rest, i, '--config');
      i += 1;
    } else if (arg.startsWith('--config=')) {
      configPath = arg.slice('--config='.length);
    } else if (arg === '--category') {
      parseCategoriesValue(parseRequiredValue(rest, i, '--category'), categories);
      i += 1;
    } else if (arg.startsWith('--category=')) {
      parseCategoriesValue(arg.slice('--category='.length), categories);
    } else if (arg === '--tag') {
      tagFilter = parseRequiredValue(rest, i, '--tag');
      i += 1;
    } else if (arg.startsWith('--tag=')) {
      tagFilter = arg.slice('--tag='.length);
    } else if (arg === '--platform') {
      const p = parseRequiredValue(rest, i, '--platform').toLowerCase();
      if (p !== 'ios' && p !== 'android') {
        throw new CliError('INVALID_ARGUMENTS', '--platform must be "ios" or "android"');
      }
      platformFilter = p;
      i += 1;
    } else if (arg.startsWith('--platform=')) {
      const p = arg.slice('--platform='.length).toLowerCase();
      if (p !== 'ios' && p !== 'android') {
        throw new CliError('INVALID_ARGUMENTS', '--platform must be "ios" or "android"');
      }
      platformFilter = p;
    } else if (arg === '--configured') {
      configuredOnly = true;
    } else if (arg === '--severity') {
      severityFlag = parseFindingSeverityArg(parseRequiredValue(rest, i, '--severity'));
      i += 1;
    } else if (arg.startsWith('--severity=')) {
      severityFlag = parseFindingSeverityArg(arg.slice('--severity='.length));
    } else if (arg === '--no-color') {
      color = false;
    } else if (arg === '--color') {
      color = true;
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else if (arg.startsWith('-')) {
      throw new CliError('INVALID_ARGUMENTS', `Unknown option for rules ${sub}: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  const emitJsonToStdout = json || (jsonCompact && !jsonOut);

  const emitPayload = (payload: JsonEnvelope & Record<string, unknown>, terminalText: string): number => {
    if (jsonOut) {
      writeJsonOut(jsonOut, payload, jsonCompact, cwd);
    }
    if (emitJsonToStdout) {
      io.stdout(serializeJson(payload, jsonCompact));
    } else {
      io.stdout(terminalText);
    }
    return 0;
  };

  if (sub === 'list') {
    const config = loadConfig({ configPath, cwd });
    const filtered = DEFAULT_REGISTRY.filter({
      categories: categories.length > 0 ? categories : undefined,
      tag: tagFilter,
      platform: platformFilter,
    });

    const rows: RuleListRow[] = filtered
      .map((rule) => {
        const effectiveSeverity = resolveRuleSeverity(
          rule.meta.id,
          rule.meta.shortName,
          rule.meta.aliases,
          rule.meta.pillar,
          rule.meta.defaultSeverity,
          rule.meta.tags,
          config
        );
        const configured =
          config.rules[rule.meta.id] !== undefined ||
          config.rules[rule.meta.shortName] !== undefined ||
          config.pillars[rule.meta.pillar] !== undefined ||
          config.ignore.rules.includes(rule.meta.id) ||
          rule.meta.tags.some((t) => config.ignore.tags.includes(t));
        return { rule, effectiveSeverity, configured };
      })
      .filter((row) => !configuredOnly || row.configured);

    const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
    const payload: JsonEnvelope & Record<string, unknown> = {
      schemaVersion: SCHEMA_VERSION,
      ok: true,
      command: 'rules',
      toolVersion: TOOL_VERSION,
      complete: true,
      skippedChecks: [],
      elapsedMilliseconds,
      error: null,
      subcommand: 'list',
      configPath: config.configPath ?? null,
      rules: rows.map((r) => ({
        id: r.rule.meta.id,
        shortName: r.rule.meta.shortName,
        pillar: r.rule.meta.pillar,
        defaultSeverity: r.rule.meta.defaultSeverity,
        effectiveSeverity: r.effectiveSeverity,
        configured: r.configured,
        confidence: r.rule.meta.confidence,
        scored: r.rule.meta.scored,
        structural: r.rule.meta.structural,
        tier: r.rule.meta.tier,
        platforms: [...r.rule.meta.platforms],
        tags: [...r.rule.meta.tags],
        title: r.rule.meta.title,
        summary: r.rule.meta.summary,
        fixKind: r.rule.meta.fixKind,
        docs: r.rule.meta.docs,
      })),
    };
    return emitPayload(payload, renderRulesListTerminal(rows, { color, env: io.env }));
  }

  if (sub === 'explain') {
    if (positionals.length !== 1) {
      throw new CliError('INVALID_ARGUMENTS', 'Usage: appsize rules explain <rule> [--json]');
    }
    const rule = DEFAULT_REGISTRY.resolve(positionals[0]!);
    if (!rule) {
      throw new CliError('UNKNOWN_RULE', `Unknown rule "${positionals[0]}"`);
    }
    const config = loadConfig({ configPath, cwd });
    const effectiveSeverity = resolveRuleSeverity(
      rule.meta.id,
      rule.meta.shortName,
      rule.meta.aliases,
      rule.meta.pillar,
      rule.meta.defaultSeverity,
      rule.meta.tags,
      config
    );
    const pillarOverride = config.pillars[rule.meta.pillar];
    const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
    const payload: JsonEnvelope & Record<string, unknown> = {
      schemaVersion: SCHEMA_VERSION,
      ok: true,
      command: 'rules',
      toolVersion: TOOL_VERSION,
      complete: true,
      skippedChecks: [],
      elapsedMilliseconds,
      error: null,
      subcommand: 'explain',
      rule: {
        id: rule.meta.id,
        shortName: rule.meta.shortName,
        pillar: rule.meta.pillar,
        defaultSeverity: rule.meta.defaultSeverity,
        effectiveSeverity,
        pillarOverride: pillarOverride ?? null,
        confidence: rule.meta.confidence,
        scored: rule.meta.scored,
        structural: rule.meta.structural,
        tier: rule.meta.tier,
        platforms: [...rule.meta.platforms],
        tags: [...rule.meta.tags],
        title: rule.meta.title,
        summary: rule.meta.summary,
        rationale: rule.meta.rationale,
        detection: rule.meta.detection,
        remediation: rule.meta.remediation,
        fixKind: rule.meta.fixKind,
        docs: rule.meta.docs,
      },
    };
    return emitPayload(
      payload,
      renderRuleExplainTerminal(rule, effectiveSeverity, pillarOverride, { color, env: io.env })
    );
  }

  if (sub === 'set') {
    if (positionals.length !== 2) {
      throw new CliError('INVALID_ARGUMENTS', 'Usage: appsize rules set <rule> <off|warn|error>');
    }
    const rule = DEFAULT_REGISTRY.resolve(positionals[0]!);
    if (!rule) {
      throw new CliError('UNKNOWN_RULE', `Unknown rule "${positionals[0]}"`);
    }
    const sev = parseRuleSeverityArg(positionals[1]!);
    const edit = setRuleSeverityInConfig(rule.meta.id, sev, { configPath, cwd });
    const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
    return emitPayload(
      {
        schemaVersion: SCHEMA_VERSION,
        ok: true,
        command: 'rules',
        toolVersion: TOOL_VERSION,
        complete: true,
        skippedChecks: [],
        elapsedMilliseconds,
        error: null,
        subcommand: 'set',
        ruleId: rule.meta.id,
        severity: sev,
        configPath: edit.configPath,
        created: edit.created,
      },
      `Set rule ${rule.meta.id} = ${sev} in ${edit.configPath}\n`
    );
  }

  if (sub === 'enable') {
    if (positionals.length !== 1) {
      throw new CliError('INVALID_ARGUMENTS', 'Usage: appsize rules enable <rule> [--severity warn|error]');
    }
    const rule = DEFAULT_REGISTRY.resolve(positionals[0]!);
    if (!rule) {
      throw new CliError('UNKNOWN_RULE', `Unknown rule "${positionals[0]}"`);
    }
    const sev = severityFlag ?? rule.meta.defaultSeverity;
    const edit = enableRuleInConfig(rule.meta.id, sev, { configPath, cwd });
    const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
    return emitPayload(
      {
        schemaVersion: SCHEMA_VERSION,
        ok: true,
        command: 'rules',
        toolVersion: TOOL_VERSION,
        complete: true,
        skippedChecks: [],
        elapsedMilliseconds,
        error: null,
        subcommand: 'enable',
        ruleId: rule.meta.id,
        severity: sev,
        configPath: edit.configPath,
        created: edit.created,
      },
      `Enabled rule ${rule.meta.id} (${sev}) in ${edit.configPath}\n`
    );
  }

  if (sub === 'disable') {
    if (positionals.length !== 1) {
      throw new CliError('INVALID_ARGUMENTS', 'Usage: appsize rules disable <rule>');
    }
    const rule = DEFAULT_REGISTRY.resolve(positionals[0]!);
    if (!rule) {
      throw new CliError('UNKNOWN_RULE', `Unknown rule "${positionals[0]}"`);
    }
    const edit = disableRuleInConfig(rule.meta.id, { configPath, cwd });
    const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
    return emitPayload(
      {
        schemaVersion: SCHEMA_VERSION,
        ok: true,
        command: 'rules',
        toolVersion: TOOL_VERSION,
        complete: true,
        skippedChecks: [],
        elapsedMilliseconds,
        error: null,
        subcommand: 'disable',
        ruleId: rule.meta.id,
        severity: 'off',
        configPath: edit.configPath,
        created: edit.created,
      },
      `Disabled rule ${rule.meta.id} in ${edit.configPath}\n`
    );
  }

  if (sub === 'category') {
    if (positionals.length !== 2) {
      throw new CliError(
        'INVALID_ARGUMENTS',
        'Usage: appsize rules category <pillar> <off|warn|error>'
      );
    }
    const pillar = normalizePillarName(positionals[0]!);
    if (!pillar) {
      throw new CliError(
        'INVALID_ARGUMENTS',
        `Unknown pillar "${positionals[0]}". Valid pillars: ${PILLARS.join(', ')}`
      );
    }
    const sev = parseRuleSeverityArg(positionals[1]!);
    const edit = setPillarSeverityInConfig(pillar, sev, { configPath, cwd });
    const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
    return emitPayload(
      {
        schemaVersion: SCHEMA_VERSION,
        ok: true,
        command: 'rules',
        toolVersion: TOOL_VERSION,
        complete: true,
        skippedChecks: [],
        elapsedMilliseconds,
        error: null,
        subcommand: 'category',
        pillar,
        severity: sev,
        configPath: edit.configPath,
        created: edit.created,
      },
      `Set pillar ${pillar} = ${sev} in ${edit.configPath}\n`
    );
  }

  if (sub === 'ignore-tag' || sub === 'unignore-tag') {
    if (positionals.length !== 1) {
      throw new CliError('INVALID_ARGUMENTS', `Usage: appsize rules ${sub} <tag>`);
    }
    const tag = positionals[0]!.trim();
    if (!tag) {
      throw new CliError('INVALID_ARGUMENTS', 'Tag must be non-empty');
    }
    const edit =
      sub === 'ignore-tag'
        ? addIgnoredTagInConfig(tag, { configPath, cwd })
        : removeIgnoredTagInConfig(tag, { configPath, cwd });
    const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
    return emitPayload(
      {
        schemaVersion: SCHEMA_VERSION,
        ok: true,
        command: 'rules',
        toolVersion: TOOL_VERSION,
        complete: true,
        skippedChecks: [],
        elapsedMilliseconds,
        error: null,
        subcommand: sub,
        tag,
        configPath: edit.configPath,
        created: edit.created,
      },
      `${sub === 'ignore-tag' ? 'Added' : 'Removed'} ignored tag "${tag}" in ${edit.configPath}\n`
    );
  }

  throw new CliError(
    'INVALID_ARGUMENTS',
    `Unknown rules subcommand "${sub}". Expected: list, explain, set, enable, disable, category, ignore-tag, or unignore-tag`
  );
}

function runInitCiCommand(args: string[], io: CliIo): number {
  let outputPath = '.github/workflows/appsize.yml';
  let platform: InitCiPlatform = 'android';
  let baseline: InitCiBaseline = 'artifact';
  let force = false;

  const parsePlatform = (raw: string): InitCiPlatform => {
    const lower = raw.trim().toLowerCase();
    if (lower === 'ios' || lower === 'android' || lower === 'both') return lower;
    throw new CliError('INVALID_ARGUMENTS', `--platform must be "ios", "android", or "both" (got "${raw}")`);
  };
  const parseBaseline = (raw: string): InitCiBaseline => {
    const lower = raw.trim().toLowerCase();
    if (lower === 'artifact' || lower === 'cache' || lower === 'file') return lower;
    throw new CliError('INVALID_ARGUMENTS', `--baseline must be "artifact", "cache", or "file" (got "${raw}")`);
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--force' || arg === '-f') {
      force = true;
    } else if (arg === '--output' || arg === '-o') {
      outputPath = parseRequiredValue(args, i, arg);
      i += 1;
    } else if (arg.startsWith('--output=')) {
      outputPath = arg.slice('--output='.length);
    } else if (arg === '--platform') {
      platform = parsePlatform(parseRequiredValue(args, i, '--platform'));
      i += 1;
    } else if (arg.startsWith('--platform=')) {
      platform = parsePlatform(arg.slice('--platform='.length));
    } else if (arg === '--baseline') {
      baseline = parseBaseline(parseRequiredValue(args, i, '--baseline'));
      i += 1;
    } else if (arg.startsWith('--baseline=')) {
      baseline = parseBaseline(arg.slice('--baseline='.length));
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else {
      throw new CliError('INVALID_ARGUMENTS', `Unknown option for init-ci: ${arg}`);
    }
  }

  const resolved = path.resolve(io.cwd ?? process.cwd(), outputPath);
  if (fs.existsSync(resolved) && !force) {
    throw new CliError(
      'FILE_EXISTS',
      `Workflow file already exists at "${resolved}". Pass --force to overwrite.`
    );
  }

  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, generateWorkflowYaml(platform, baseline), 'utf8');
  io.stdout(`Created GitHub Actions workflow (${platform}, baseline: ${baseline}) at ${resolved}\n`);
  return 0;
}

function parseSkillTargetsValue(raw: string, out: SkillTarget[]): void {
  const parts = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  if (parts.length === 0) {
    throw new CliError(
      'INVALID_ARGUMENTS',
      `--target requires one of: ${SKILL_TARGETS.join(', ')}, or all`
    );
  }
  for (const part of parts) {
    const normalized = normalizeSkillTarget(part);
    if (!normalized) {
      throw new CliError(
        'INVALID_ARGUMENTS',
        `Unknown skill target "${part}". Valid targets: ${SKILL_TARGETS.join(', ')}, all`
      );
    }
    if (normalized === 'all') {
      for (const t of SKILL_TARGETS) {
        if (!out.includes(t)) out.push(t);
      }
    } else if (!out.includes(normalized)) {
      out.push(normalized);
    }
  }
}

function runInstallSkillCommand(args: string[], io: CliIo): number {
  const startedAt = performance.now();
  const cwd = io.cwd ?? process.cwd();
  const homeDir = io.env?.HOME || io.env?.USERPROFILE || undefined;
  const targets: SkillTarget[] = [];
  let scope: SkillScope | undefined;
  let dryRun = false;
  let force = false;
  let json = false;
  let jsonOut: string | undefined;
  let jsonCompact = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--target' || arg === '-t') {
      parseSkillTargetsValue(parseRequiredValue(args, i, arg), targets);
      i += 1;
    } else if (arg.startsWith('--target=')) {
      parseSkillTargetsValue(arg.slice('--target='.length), targets);
    } else if (arg === '--global' || arg === '-g') {
      if (scope === 'project') {
        throw new CliError('INVALID_ARGUMENTS', 'Cannot combine --global and --project');
      }
      scope = 'global';
    } else if (arg === '--project') {
      if (scope === 'global') {
        throw new CliError('INVALID_ARGUMENTS', 'Cannot combine --global and --project');
      }
      scope = 'project';
    } else if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--force' || arg === '-f') {
      force = true;
    } else if (arg === '--json') {
      json = true;
    } else if (arg === '--json-compact') {
      jsonCompact = true;
    } else if (arg === '--json-out') {
      jsonOut = parseRequiredValue(args, i, '--json-out');
      i += 1;
    } else if (arg.startsWith('--json-out=')) {
      jsonOut = arg.slice('--json-out='.length);
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else {
      throw new CliError('INVALID_ARGUMENTS', `Unknown option for install-skill: ${arg}`);
    }
  }

  const resolvedScope: SkillScope = scope ?? 'project';
  const result = installSkill({
    targets: targets.length > 0 ? targets : undefined,
    scope: resolvedScope,
    cwd,
    homeDir,
    dryRun,
    force,
  });

  const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));
  const payload: JsonEnvelope & Record<string, unknown> = {
    schemaVersion: SCHEMA_VERSION,
    ok: true,
    command: 'install-skill',
    toolVersion: TOOL_VERSION,
    complete: true,
    skippedChecks: [],
    elapsedMilliseconds,
    error: null,
    scope: result.scope,
    dryRun: result.dryRun,
    force: result.force,
    autoDetected: result.autoDetected,
    sourcePath: result.sourcePath,
    targets: result.targets,
    results: result.results,
  };

  const emitJsonToStdout = json || (jsonCompact && !jsonOut);
  if (jsonOut) {
    writeJsonOut(jsonOut, payload, jsonCompact, cwd);
  }

  if (emitJsonToStdout) {
    io.stdout(serializeJson(payload, jsonCompact));
  } else {
    const modeLabel = result.dryRun ? 'Dry run — ' : '';
    const detectLabel = result.autoDetected ? ' (auto-detected)' : '';
    io.stdout(
      `${modeLabel}appsize SKILL.md (${result.scope}${detectLabel})\n`
    );
    for (const entry of result.results) {
      const reason = entry.reason ? ` (${entry.reason})` : '';
      io.stdout(`  [${entry.status}] ${entry.target}: ${entry.destinationPath}${reason}\n`);
    }
  }

  return 0;
}

const KNOWN_COMMANDS = new Set(['inspect', 'diff', 'why', 'rules', 'init-ci', 'install-skill']);

export function runCli(argv: string[], io: CliIo = DEFAULT_IO): number {
  const startedAt = performance.now();
  const wantsJsonError = argv.includes('--json') || argv.includes('--json-compact');
  const compactError = argv.includes('--json-compact');
  const cwd = io.cwd ?? process.cwd();

  let detectedCommand = 'cli';
  if (argv[0] && KNOWN_COMMANDS.has(argv[0])) {
    detectedCommand = argv[0];
  } else if (argv[0] && !argv[0].startsWith('-')) {
    const candidatePath = path.resolve(cwd, argv[0]);
    if (fs.existsSync(candidatePath)) {
      detectedCommand = 'inspect';
    }
  }

  try {
    if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help') {
      printHelp(io);
      return 0;
    }
    if (argv[0] === '-v' || argv[0] === '--version') {
      io.stdout(`${TOOL_VERSION}\n`);
      return 0;
    }

    const first = argv[0]!;
    const rest = argv.slice(1);

    switch (first) {
      case 'inspect':
        return runInspectCommand(rest, io);
      case 'diff':
        return runDiffCommand(rest, io);
      case 'why':
        return runWhyCommand(rest, io);
      case 'rules':
        return runRulesCommand(rest, io);
      case 'init-ci':
        return runInitCiCommand(rest, io);
      case 'install-skill':
        return runInstallSkillCommand(rest, io);
      default: {
        // Shorthand: `appsize <path> [options]` -> `appsize inspect <path> [options]`
        if (!first.startsWith('-')) {
          const candidatePath = path.resolve(cwd, first);
          if (fs.existsSync(candidatePath)) {
            return runInspectCommand(argv, io);
          }
        }
        throw new CliError(
          'UNKNOWN_COMMAND',
          `Unknown command: "${first}". Run \`appsize --help\` for usage.`
        );
      }
    }
  } catch (err) {
    const code = err instanceof CliError ? err.code : 'EXECUTION_ERROR';
    const message = err instanceof Error ? err.message : String(err);
    if (wantsJsonError) {
      const errorEnvelope: JsonEnvelope = {
        schemaVersion: SCHEMA_VERSION,
        ok: false,
        command: detectedCommand,
        toolVersion: TOOL_VERSION,
        complete: false,
        skippedChecks: [],
        elapsedMilliseconds: Math.max(0, Math.round(performance.now() - startedAt)),
        error: { code, message },
      };
      io.stdout(serializeJson(errorEnvelope, compactError));
    } else {
      io.stderr(`error: ${message}\n`);
    }
    return 2;
  }
}

// Execute when invoked as CLI entrypoint
const isDirectRun =
  process.argv[1] !== undefined &&
  (process.argv[1].endsWith('/cli.js') ||
    process.argv[1].endsWith('\\cli.js') ||
    process.argv[1].endsWith('/appsize') ||
    process.argv[1].endsWith('/cli.ts'));

if (isDirectRun) {
  const code = runCli(process.argv.slice(2));
  process.exit(code);
}
