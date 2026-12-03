import fs from 'node:fs';
import path from 'node:path';
import { diffAnalyses, evaluateInspectBudget } from './analyzer/diff.js';
import { analyzeBundle, loadAnalysisOrBundle } from './analyzer/inspect.js';
import { parseSizeLimit } from './reporters/format.js';
import { renderDiffHtml, renderInspectHtml } from './reporters/html.js';
import { renderDiffMarkdown } from './reporters/markdown.js';
import { renderDiffTerminal, renderInspectTerminal } from './reporters/terminal.js';
import { TOOL_VERSION, type SizeBudgetOptions } from './types.js';

export interface CliIo {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  cwd?: string;
}

const DEFAULT_IO: CliIo = {
  stdout: (text) => process.stdout.write(text),
  stderr: (text) => process.stderr.write(text),
};

function printHelp(io: CliIo): void {
  io.stdout(`appsize v${TOOL_VERSION} — Mobile app bundle size analyzer, optimizer & PR diff CLI

Usage:
  appsize inspect <path> [options]
  appsize diff <base> <head> [options]
  appsize init-ci [options]

Supported Formats:
  iOS:      .ipa, .xcarchive, .app
  Android:  .aab, .apk
  Diff:     Any combination of bundle files and saved \`--json\` snapshots

Inspect Options:
  --json                 Output structured JSON analysis to stdout
  --html [out]           Write interactive HTML treemap (default: appsize-report.html)
  --top <n>              Number of largest files to display (default: 10)
  --max-size <size>      Fail with exit code 1 if download size exceeds limit (e.g. 50MB)
  --no-color             Disable ANSI color output

Diff Options:
  --json                 Output structured JSON diff to stdout
  --markdown             Output GitHub PR Markdown comment to stdout
  --html [out]           Write interactive diff HTML treemap (default: appsize-diff.html)
  --top <n>              Number of top changed files to display (default: 10)
  --max-increase <size>  Fail with exit code 1 if download increase exceeds limit (e.g. 500KB, 2MB, 5%)
  --max-size <size>      Fail with exit code 1 if head download size exceeds limit (e.g. 50MB)
  --no-color             Disable ANSI color output

Init-CI Options:
  --output <path>        Workflow path (default: .github/workflows/appsize.yml)
  --force                Overwrite existing workflow file

General:
  -h, --help             Show this help message
  -v, --version          Show version number
`);
}

function generateWorkflowYaml(): string {
  return `name: App Size Check

on:
  pull_request:
    branches: [main]

permissions:
  contents: read
  pull-requests: write

jobs:
  appsize:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      # Replace the placeholder step below with your iOS (.ipa/.xcarchive)
      # or Android (.aab/.apk) build / artifact download steps.
      # Tip: Save a baseline snapshot on main with:
      #   npx appsize inspect build/app-release.aab --json > base-appsize.json
      - name: Compare bundle size and comment on PR
        uses: arjunrawal1/appsize@main
        with:
          base: base-appsize.json
          head: build/app-release.aab
          max-increase: 500KB
          # max-size: 50MB
          html-report: appsize-diff.html
          upload-html-artifact: true
          comment: true
`;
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
    throw new Error(`Missing value for ${flagName}`);
  }
  return next;
}

function parseBudgetFlags(maxSizeStr?: string, maxIncreaseStr?: string): SizeBudgetOptions {
  const budgets: SizeBudgetOptions = {};
  if (maxSizeStr) {
    const parsed = parseSizeLimit(maxSizeStr);
    if (parsed.kind !== 'bytes') {
      throw new Error(`--max-size expects a byte size (e.g. 50MB), not a percentage`);
    }
    budgets.maxSizeBytes = parsed.value;
  }
  if (maxIncreaseStr) {
    const parsed = parseSizeLimit(maxIncreaseStr);
    if (parsed.kind === 'bytes') {
      budgets.maxIncreaseBytes = parsed.value;
    } else {
      budgets.maxIncreasePercent = parsed.value;
    }
  }
  return budgets;
}

function runInspectCommand(args: string[], io: CliIo): number {
  const positionals: string[] = [];
  let json = false;
  let htmlPath: string | undefined;
  let top = 10;
  let maxSizeStr: string | undefined;
  let noColor = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--json') {
      json = true;
    } else if (arg === '--no-color') {
      noColor = true;
    } else if (arg === '--html') {
      const { value, consumed } = parseOptionalValue(args, i, 'appsize-report.html');
      htmlPath = value;
      i += consumed;
    } else if (arg.startsWith('--html=')) {
      htmlPath = arg.slice('--html='.length) || 'appsize-report.html';
    } else if (arg === '--top') {
      top = Number.parseInt(parseRequiredValue(args, i, '--top'), 10);
      if (!Number.isFinite(top) || top < 1) throw new Error('--top must be a positive integer');
      i += 1;
    } else if (arg.startsWith('--top=')) {
      top = Number.parseInt(arg.slice('--top='.length), 10);
      if (!Number.isFinite(top) || top < 1) throw new Error('--top must be a positive integer');
    } else if (arg === '--max-size') {
      maxSizeStr = parseRequiredValue(args, i, '--max-size');
      i += 1;
    } else if (arg.startsWith('--max-size=')) {
      maxSizeStr = arg.slice('--max-size='.length);
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option for inspect: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length !== 1) {
    throw new Error('Usage: appsize inspect <path> [--json] [--html [out]] [--top <n>] [--max-size <size>]');
  }

  const budgets = parseBudgetFlags(maxSizeStr);
  const analysis = analyzeBundle(positionals[0]!);
  const budgetEval =
    budgets.maxSizeBytes !== undefined ? evaluateInspectBudget(analysis, budgets) : undefined;

  if (htmlPath) {
    const resolvedHtml = path.resolve(io.cwd ?? process.cwd(), htmlPath);
    fs.mkdirSync(path.dirname(resolvedHtml), { recursive: true });
    fs.writeFileSync(resolvedHtml, renderInspectHtml(analysis), 'utf8');
    if (json) {
      io.stderr(`Wrote HTML treemap to ${resolvedHtml}\n`);
    } else {
      io.stdout(`Wrote interactive HTML treemap to ${resolvedHtml}\n`);
    }
  }

  if (json) {
    io.stdout(`${JSON.stringify(analysis, null, 2)}\n`);
  } else {
    io.stdout(
      renderInspectTerminal(analysis, {
        color: noColor ? false : undefined,
        top,
        budget: budgetEval,
      })
    );
  }

  return budgetEval && !budgetEval.passed ? 1 : 0;
}

function runDiffCommand(args: string[], io: CliIo): number {
  const positionals: string[] = [];
  let json = false;
  let markdown = false;
  let htmlPath: string | undefined;
  let top = 10;
  let maxIncreaseStr: string | undefined;
  let maxSizeStr: string | undefined;
  let noColor = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--json') {
      json = true;
    } else if (arg === '--markdown' || arg === '--md') {
      markdown = true;
    } else if (arg === '--no-color') {
      noColor = true;
    } else if (arg === '--html') {
      const { value, consumed } = parseOptionalValue(args, i, 'appsize-diff.html');
      htmlPath = value;
      i += consumed;
    } else if (arg.startsWith('--html=')) {
      htmlPath = arg.slice('--html='.length) || 'appsize-diff.html';
    } else if (arg === '--top') {
      top = Number.parseInt(parseRequiredValue(args, i, '--top'), 10);
      if (!Number.isFinite(top) || top < 1) throw new Error('--top must be a positive integer');
      i += 1;
    } else if (arg.startsWith('--top=')) {
      top = Number.parseInt(arg.slice('--top='.length), 10);
      if (!Number.isFinite(top) || top < 1) throw new Error('--top must be a positive integer');
    } else if (arg === '--max-increase') {
      maxIncreaseStr = parseRequiredValue(args, i, '--max-increase');
      i += 1;
    } else if (arg.startsWith('--max-increase=')) {
      maxIncreaseStr = arg.slice('--max-increase='.length);
    } else if (arg === '--max-size') {
      maxSizeStr = parseRequiredValue(args, i, '--max-size');
      i += 1;
    } else if (arg.startsWith('--max-size=')) {
      maxSizeStr = arg.slice('--max-size='.length);
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option for diff: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }

  if (positionals.length !== 2) {
    throw new Error(
      'Usage: appsize diff <base> <head> [--json] [--markdown] [--html [out]] [--max-increase <size>] [--max-size <size>]'
    );
  }

  const budgets = parseBudgetFlags(maxSizeStr, maxIncreaseStr);
  const base = loadAnalysisOrBundle(positionals[0]!);
  const head = loadAnalysisOrBundle(positionals[1]!);
  const diff = diffAnalyses(base, head, budgets);

  if (htmlPath) {
    const resolvedHtml = path.resolve(io.cwd ?? process.cwd(), htmlPath);
    fs.mkdirSync(path.dirname(resolvedHtml), { recursive: true });
    fs.writeFileSync(resolvedHtml, renderDiffHtml(diff), 'utf8');
    if (json || markdown) {
      io.stderr(`Wrote diff HTML treemap to ${resolvedHtml}\n`);
    } else {
      io.stdout(`Wrote interactive diff HTML treemap to ${resolvedHtml}\n`);
    }
  }

  if (json) {
    // Omit duplicate full headAnalysis files blob from compact JSON diff? Keep full object for programmatic users.
    io.stdout(`${JSON.stringify(diff, null, 2)}\n`);
  } else if (markdown) {
    io.stdout(`${renderDiffMarkdown(diff, top)}\n`);
  } else {
    io.stdout(
      renderDiffTerminal(diff, {
        color: noColor ? false : undefined,
        top,
      })
    );
  }

  return diff.budget.passed ? 0 : 1;
}

function runInitCiCommand(args: string[], io: CliIo): number {
  let outputPath = '.github/workflows/appsize.yml';
  let force = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === '--force' || arg === '-f') {
      force = true;
    } else if (arg === '--output' || arg === '-o') {
      outputPath = parseRequiredValue(args, i, arg);
      i += 1;
    } else if (arg.startsWith('--output=')) {
      outputPath = arg.slice('--output='.length);
    } else if (arg === '-h' || arg === '--help') {
      printHelp(io);
      return 0;
    } else {
      throw new Error(`Unknown option for init-ci: ${arg}`);
    }
  }

  const resolved = path.resolve(io.cwd ?? process.cwd(), outputPath);
  if (fs.existsSync(resolved) && !force) {
    throw new Error(`Workflow file already exists at "${resolved}". Pass --force to overwrite.`);
  }

  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, generateWorkflowYaml(), 'utf8');
  io.stdout(`Created GitHub Actions workflow at ${resolved}\n`);
  return 0;
}

export function runCli(argv: string[], io: CliIo = DEFAULT_IO): number {
  try {
    if (argv.length === 0 || argv[0] === '-h' || argv[0] === '--help') {
      printHelp(io);
      return 0;
    }
    if (argv[0] === '-v' || argv[0] === '--version') {
      io.stdout(`${TOOL_VERSION}\n`);
      return 0;
    }

    const command = argv[0];
    const rest = argv.slice(1);

    switch (command) {
      case 'inspect':
        return runInspectCommand(rest, io);
      case 'diff':
        return runDiffCommand(rest, io);
      case 'init-ci':
        return runInitCiCommand(rest, io);
      default:
        io.stderr(`Unknown command: "${command}"\nRun \`appsize --help\` for usage.\n`);
        return 2;
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    io.stderr(`Error: ${msg}\n`);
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
