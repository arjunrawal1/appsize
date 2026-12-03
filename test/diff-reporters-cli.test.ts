import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { diffAnalyses } from '../src/analyzer/diff.js';
import { analyzeBundle, loadAnalysisOrBundle } from '../src/analyzer/inspect.js';
import { runCli } from '../src/cli.js';
import { parseSizeLimit } from '../src/reporters/format.js';
import { renderDiffHtml, renderInspectHtml } from '../src/reporters/html.js';
import { renderDiffMarkdown, STICKY_COMMENT_MARKER } from '../src/reporters/markdown.js';
import { createSyntheticAndroid, createSyntheticIpa } from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-diff-cli-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function captureCli(args: string[], cwd = tmpDir): { code: number; stdout: string; stderr: string } {
  let stdout = '';
  let stderr = '';
  const code = runCli(args, {
    cwd,
    stdout: (t) => {
      stdout += t;
    },
    stderr: (t) => {
      stderr += t;
    },
  });
  return { code, stdout, stderr };
}

describe('Size limit parsing & diff engine', () => {
  it('parses byte and percentage limits', () => {
    expect(parseSizeLimit('500KB')).toEqual({ kind: 'bytes', value: 500 * 1024 });
    expect(parseSizeLimit('2MB')).toEqual({ kind: 'bytes', value: 2 * 1024 * 1024 });
    expect(parseSizeLimit('5%')).toEqual({ kind: 'percent', value: 5 });
    expect(() => parseSizeLimit('bogus')).toThrow();
  });

  it('diffs bundle-vs-bundle and JSON-snapshot-vs-bundle identically', () => {
    const baseIpa = createSyntheticIpa(path.join(tmpDir, 'base.ipa'), { bloated: false });
    const headIpa = createSyntheticIpa(path.join(tmpDir, 'head.ipa'), {
      bloated: false,
      extraAssetBytes: 300_000,
    });

    const baseAnalysis = analyzeBundle(baseIpa);
    const snapshotPath = path.join(tmpDir, 'base.json');
    fs.writeFileSync(snapshotPath, JSON.stringify(baseAnalysis, null, 2));

    const diffFromBundles = diffAnalyses(loadAnalysisOrBundle(baseIpa), loadAnalysisOrBundle(headIpa));
    const diffFromMix = diffAnalyses(loadAnalysisOrBundle(snapshotPath), loadAnalysisOrBundle(headIpa));

    expect(diffFromMix.deltas.downloadSize).toBe(diffFromBundles.deltas.downloadSize);
    expect(diffFromMix.deltas.downloadSize).toBeGreaterThanOrEqual(290_000);
    expect(diffFromMix.addedFiles.some((f) => f.path === 'new-feature-video.mp4')).toBe(true);
  });

  it('renders sticky PR Markdown comment and self-contained HTML treemap', () => {
    const baseApk = createSyntheticAndroid(path.join(tmpDir, 'base.apk'), 'apk', {
      unstripped: false,
      multiAbi: false,
    });
    const headApk = createSyntheticAndroid(path.join(tmpDir, 'head.apk'), 'apk', {
      unstripped: true,
      multiAbi: true,
      extraBytes: 250_000,
    });

    const diff = diffAnalyses(analyzeBundle(baseApk), analyzeBundle(headApk), {
      maxIncreaseBytes: 100_000,
    });
    expect(diff.budget.passed).toBe(false);
    expect(diff.newFindings.some((f) => f.ruleId === 'binary/unstripped-elf')).toBe(true);

    const md = renderDiffMarkdown(diff);
    expect(md).toContain(STICKY_COMMENT_MARKER);
    expect(md).toContain('Size Budget Exceeded');
    expect(md).toContain('<details><summary>Optimization Tips');
    expect(md).toContain('assets/ml-weights.bin');

    const inspectHtml = renderInspectHtml(diff.headAnalysis);
    const diffHtml = renderDiffHtml(diff);
    for (const html of [inspectHtml, diffHtml]) {
      expect(html).toContain('<!DOCTYPE html>');
      expect(html).toContain('function squarify(');
      expect(html).not.toMatch(/https?:\/\/(cdn|unpkg|jsdelivr|fonts\.googleapis)/i);
    }
  });
});

describe('CLI commands & exit codes', () => {
  it('supports inspect --json, --html, and --max-size budget failure exit code 1', () => {
    const ipa = createSyntheticIpa(path.join(tmpDir, 'cli.ipa'), { bloated: false });
    const htmlOut = path.join(tmpDir, 'out', 'treemap.html');

    const ok = captureCli(['inspect', ipa, '--json', '--html', htmlOut]);
    expect(ok.code).toBe(0);
    expect(fs.existsSync(htmlOut)).toBe(true);
    const parsed = JSON.parse(ok.stdout);
    expect(parsed.platform).toBe('ios');

    const fail = captureCli(['inspect', ipa, '--max-size', '1KB', '--no-color']);
    expect(fail.code).toBe(1);
    expect(fail.stdout).toContain('Size budget check failed');
  });

  it('supports diff with --max-increase bytes and percentage budgets and --markdown', () => {
    const base = createSyntheticIpa(path.join(tmpDir, 'd-base.ipa'), { bloated: false });
    const head = createSyntheticIpa(path.join(tmpDir, 'd-head.ipa'), {
      bloated: false,
      extraAssetBytes: 200_000,
    });

    const pass = captureCli(['diff', base, head, '--max-increase', '1MB', '--markdown']);
    expect(pass.code).toBe(0);
    expect(pass.stdout).toContain(STICKY_COMMENT_MARKER);

    const failBytes = captureCli(['diff', base, head, '--max-increase', '50KB', '--markdown']);
    expect(failBytes.code).toBe(1);
    expect(failBytes.stdout).toContain('Size Budget Exceeded');

    const failPct = captureCli(['diff', base, head, '--max-increase', '5%', '--no-color']);
    expect(failPct.code).toBe(1);
    expect(failPct.stdout).toContain('exceeds --max-increase limit of +5%');
  });

  it('generates .github/workflows/appsize.yml via init-ci and returns exit code 2 on bad args', () => {
    const wfDir = path.join(tmpDir, 'repo-init');
    fs.mkdirSync(wfDir, { recursive: true });
    const res = captureCli(['init-ci'], wfDir);
    expect(res.code).toBe(0);
    const wfPath = path.join(wfDir, '.github', 'workflows', 'appsize.yml');
    expect(fs.existsSync(wfPath)).toBe(true);
    expect(fs.readFileSync(wfPath, 'utf8')).toContain('arjunrawal1/appsize@main');

    const bad = captureCli(['unknown-cmd']);
    expect(bad.code).toBe(2);
  });

  it('flags newly added offending files under pre-existing rules and ignores pure renames', () => {
    const baseIpa = createSyntheticIpa(path.join(tmpDir, 'perfile-base.ipa'), { bloated: true });
    const base = analyzeBundle(baseIpa);
    const existingFinding = base.audit.findings.find((f) => f.files.length > 0);
    expect(existingFinding).toBeDefined();
    const origFile = existingFinding!.files[0]!;

    // Case 1: PR adds a brand-new offending file under an already-firing rule
    const headAdded = structuredClone(base);
    const headFindingAdded = headAdded.audit.findings.find((f) => f.id === existingFinding!.id)!;
    headFindingAdded.files.push({
      path: 'Assets/new-pr-hero.png',
      downloadBytes: 180_000,
      installBytes: 180_000,
      detail: 'PNG',
    });
    headFindingAdded.netReclaimableDownloadBytes += 180_000;
    headFindingAdded.netReclaimableInstallBytes += 180_000;

    const diffAdded = diffAnalyses(base, headAdded);
    const regression = diffAdded.newFindings.find((f) => f.id === existingFinding!.id);
    expect(regression).toBeDefined();
    expect(regression!.title).toContain('(+1 new file)');
    expect(regression!.files.map((f) => f.path)).toEqual(['Assets/new-pr-hero.png']);
    expect(regression!.netReclaimableDownloadBytes).toBe(180_000);

    const md = renderDiffMarkdown(diffAdded);
    expect(md).toContain('### New Regressions Introduced (1)');
    expect(md).toContain('`Assets/new-pr-hero.png`');

    // Case 2: PR only renames an existing offending file (same SHA-256)
    const headRenamed = structuredClone(base);
    const renamedEntry = headRenamed.files.find((f) => f.path === origFile.path);
    if (renamedEntry) {
      renamedEntry.path = 'Assets/renamed-existing.png';
      const headFindingRenamed = headRenamed.audit.findings.find(
        (f) => f.id === existingFinding!.id
      )!;
      headFindingRenamed.files[0]!.path = 'Assets/renamed-existing.png';

      const diffRenamed = diffAnalyses(base, headRenamed);
      expect(diffRenamed.newFindings.some((f) => f.id === existingFinding!.id)).toBe(false);
    }
  });
});
