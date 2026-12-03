import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import { createSyntheticIpa } from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-cli-v1-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function captureCli(
  args: string[],
  opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {}
): { code: number; stdout: string; stderr: string } {
  let stdout = '';
  let stderr = '';
  const code = runCli(args, {
    cwd: opts.cwd ?? tmpDir,
    env: opts.env ?? {},
    stdout: (t) => {
      stdout += t;
    },
    stderr: (t) => {
      stderr += t;
    },
  });
  return { code, stdout, stderr };
}

describe('Expanded v1.0 CLI surface', () => {
  const bloatedIpa = createSyntheticIpa(path.join(tmpDir, 'bloated.ipa'), { bloated: true });
  const cleanIpa = createSyntheticIpa(path.join(tmpDir, 'clean.ipa'), { bloated: false });

  it('supports `appsize <path>` shorthand for inspect and deterministic JSON output', () => {
    const r1 = captureCli([bloatedIpa, '--json']);
    const r2 = captureCli(['inspect', bloatedIpa, '--json']);

    expect(r1.code).toBe(0);
    expect(r2.code).toBe(0);

    const p1 = JSON.parse(r1.stdout);
    const p2 = JSON.parse(r2.stdout);
    expect(p1.schemaVersion).toBe(1);
    expect(p1.ok).toBe(true);
    expect(p1.command).toBe('inspect');
    p1.elapsedMilliseconds = 0;
    p2.elapsedMilliseconds = 0;
    expect(JSON.stringify(p1)).toBe(JSON.stringify(p2));
  });

  it('supports --score, --category omission (exit 2), --json-out, and --json-compact', () => {
    const scoreOk = captureCli(['inspect', cleanIpa, '--score']);
    expect(scoreOk.code).toBe(0);
    expect(Number.parseInt(scoreOk.stdout.trim(), 10)).toBe(100);

    const scoreOmitted = captureCli(['inspect', bloatedIpa, '--category', 'Binary', '--score']);
    expect(scoreOmitted.code).toBe(2);
    expect(scoreOmitted.stderr).toContain('Score omitted');

    const jsonOutPath = path.join(tmpDir, 'report.compact.json');
    const compactOut = captureCli([
      'inspect',
      cleanIpa,
      '--json-out',
      jsonOutPath,
      '--json-compact',
      '--quiet',
    ]);
    expect(compactOut.code).toBe(0);
    const written = fs.readFileSync(jsonOutPath, 'utf8').trim();
    expect(written.includes('\n')).toBe(false);
    expect(JSON.parse(written).schemaVersion).toBe(1);
  });

  it('supports `appsize why` by rank, rule ID, fingerprint prefix, and file path', () => {
    const byRank = captureCli(['why', '1', bloatedIpa, '--no-color']);
    expect(byRank.code).toBe(0);
    expect(byRank.stdout).toContain('Recommended Fix');

    const byRuleJson = captureCli(['why', 'unstripped-macho', bloatedIpa, '--json']);
    expect(byRuleJson.code).toBe(0);
    const parsed = JSON.parse(byRuleJson.stdout);
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.command).toBe('why');
    expect(parsed.matchKind).toBe('finding');
    expect(parsed.finding.ruleId).toBe('binary/unstripped-macho');

    const byFp = captureCli(['why', parsed.finding.fingerprint.slice(0, 6), bloatedIpa, '--json']);
    expect(byFp.code).toBe(0);
    expect(JSON.parse(byFp.stdout).finding.id).toBe(parsed.finding.id);

    const byPath = captureCli(['why', 'bundle.js.map', bloatedIpa, '--no-color']);
    expect(byPath.code).toBe(0);
    expect(byPath.stdout).toContain('File Breakdown — bundle.js.map');

    const missing = captureCli(['why', 'nonexistent-target-xyz', bloatedIpa, '--json']);
    expect(missing.code).toBe(2);
    const errObj = JSON.parse(missing.stdout);
    expect(errObj.ok).toBe(false);
    expect(errObj.error.code).toBe('TARGET_NOT_FOUND');
  });

  it('supports `appsize rules` list, explain, and config mutations', () => {
    const workDir = path.join(tmpDir, 'rules-work');
    fs.mkdirSync(workDir, { recursive: true });

    const listRes = captureCli(['rules', 'list', '--platform', 'ios', '--json'], { cwd: workDir });
    expect(listRes.code).toBe(0);
    const listJson = JSON.parse(listRes.stdout);
    expect(listJson.rules.length).toBeGreaterThan(0);
    expect(listJson.rules.every((r: { platforms: string[] }) => r.platforms.includes('ios'))).toBe(true);

    const explainRes = captureCli(['rules', 'explain', 'unstripped-macho', '--json'], { cwd: workDir });
    expect(explainRes.code).toBe(0);
    expect(JSON.parse(explainRes.stdout).rule.id).toBe('binary/unstripped-macho');

    expect(captureCli(['rules', 'disable', 'swift-reflection-metadata'], { cwd: workDir }).code).toBe(0);
    expect(captureCli(['rules', 'enable', 'swift-reflection-metadata', '--severity', 'error'], { cwd: workDir }).code).toBe(0);
    expect(captureCli(['rules', 'set', 'assets/oversized-loose-images', 'off'], { cwd: workDir }).code).toBe(0);
    expect(captureCli(['rules', 'category', 'Duplication', 'error'], { cwd: workDir }).code).toBe(0);
    expect(captureCli(['rules', 'ignore-tag', 'audio'], { cwd: workDir }).code).toBe(0);
    expect(captureCli(['rules', 'unignore-tag', 'audio'], { cwd: workDir }).code).toBe(0);

    const cfgOnly = captureCli(['rules', 'list', '--configured', '--json'], { cwd: workDir });
    expect(cfgOnly.code).toBe(0);
    expect(JSON.parse(cfgOnly.stdout).rules.length).toBeGreaterThanOrEqual(2);
  });

  it('enforces --fail-on, --min-score, --warning-exit-code, and coding-agent env detection', () => {
    const failErr = captureCli(['inspect', bloatedIpa, '--fail-on', 'error', '--no-color']);
    expect(failErr.code).toBe(1);

    const failBlocking = captureCli(['inspect', bloatedIpa, '--blocking', 'error', '--no-color']);
    expect(failBlocking.code).toBe(1);

    const failMinScore = captureCli(['inspect', bloatedIpa, '--min-score', '95', '--no-color']);
    expect(failMinScore.code).toBe(1);

    // Disable all error rules via config so only warnings remain, then verify --warning-exit-code
    const warnCfgDir = path.join(tmpDir, 'warn-exit');
    fs.mkdirSync(warnCfgDir, { recursive: true });
    fs.writeFileSync(
      path.join(warnCfgDir, 'appsize.config.json'),
      JSON.stringify({
        pillars: {
          Binary: 'warn',
          Assets: 'warn',
          Packaging: 'warn',
          Duplication: 'warn',
        },
      })
    );
    const warnCode = captureCli(
      ['inspect', bloatedIpa, '--warning-exit-code', '42', '--quiet'],
      { cwd: warnCfgDir }
    );
    expect(warnCode.code).toBe(42);

    // Coding agent auto-detection header
    const withAgent = captureCli(['inspect', bloatedIpa, '--no-color'], {
      env: { CURSOR_AGENT: '1' },
    });
    expect(withAgent.code).toBe(0);
    expect(withAgent.stdout).toContain('Agent guidance:');

    const withoutAgent = captureCli(['inspect', bloatedIpa, '--no-color'], {
      env: {},
    });
    expect(withoutAgent.code).toBe(0);
    expect(withoutAgent.stdout).not.toContain('Agent guidance:');
  });

  it('supports --comment-id on diff --markdown and JSON error envelopes on exit 2', () => {
    const md = captureCli(['diff', cleanIpa, bloatedIpa, '--markdown', '--comment-id', 'ios-app']);
    expect(md.code).toBe(0);
    expect(md.stdout).toContain('<!-- appsize-pr-comment:ios-app -->');

    const badJson = captureCli(['inspect', '/does/not/exist.ipa', '--json']);
    expect(badJson.code).toBe(2);
    const errPayload = JSON.parse(badJson.stdout);
    expect(errPayload.schemaVersion).toBe(1);
    expect(errPayload.ok).toBe(false);
    expect(errPayload.error.message).toBeTruthy();
  });
});
