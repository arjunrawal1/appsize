import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { runCli } from '../src/cli.js';
import {
  detectSkillTargets,
  resolveSkillTargetPath,
  SKILL_TARGETS,
} from '../src/skill/install.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-install-skill-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function captureCli(
  args: string[],
  opts: { cwd: string; homeDir: string }
): { code: number; stdout: string; stderr: string } {
  let stdout = '';
  let stderr = '';
  const code = runCli(args, {
    cwd: opts.cwd,
    env: { HOME: opts.homeDir },
    stdout: (t) => {
      stdout += t;
    },
    stderr: (t) => {
      stderr += t;
    },
  });
  return { code, stdout, stderr };
}

function makeSandbox(name: string): { cwd: string; homeDir: string } {
  const base = path.join(tmpDir, name);
  const cwd = path.join(base, 'project');
  const homeDir = path.join(base, 'home');
  fs.mkdirSync(cwd, { recursive: true });
  fs.mkdirSync(homeDir, { recursive: true });
  return { cwd, homeDir };
}

describe('appsize install-skill', () => {
  it('resolves project and global paths accurately for all 4 targets', () => {
    const { cwd, homeDir } = makeSandbox('paths');

    expect(resolveSkillTargetPath('cursor', 'project', cwd, homeDir)).toBe(
      path.join(cwd, '.cursor', 'skills', 'appsize', 'SKILL.md')
    );
    expect(resolveSkillTargetPath('claude', 'project', cwd, homeDir)).toBe(
      path.join(cwd, '.claude', 'skills', 'appsize', 'SKILL.md')
    );
    expect(resolveSkillTargetPath('codex', 'project', cwd, homeDir)).toBe(
      path.join(cwd, '.codex', 'skills', 'appsize', 'SKILL.md')
    );
    expect(resolveSkillTargetPath('opencode', 'project', cwd, homeDir)).toBe(
      path.join(cwd, '.opencode', 'skills', 'appsize', 'SKILL.md')
    );

    expect(resolveSkillTargetPath('cursor', 'global', cwd, homeDir)).toBe(
      path.join(homeDir, '.cursor', 'skills', 'appsize', 'SKILL.md')
    );
    expect(resolveSkillTargetPath('claude', 'global', cwd, homeDir)).toBe(
      path.join(homeDir, '.claude', 'skills', 'appsize', 'SKILL.md')
    );
    expect(resolveSkillTargetPath('codex', 'global', cwd, homeDir)).toBe(
      path.join(homeDir, '.codex', 'skills', 'appsize', 'SKILL.md')
    );
    expect(resolveSkillTargetPath('opencode', 'global', cwd, homeDir)).toBe(
      path.join(homeDir, '.config', 'opencode', 'skills', 'appsize', 'SKILL.md')
    );
  });

  it('supports --dry-run without creating directories or files', () => {
    const env = makeSandbox('dry-run');
    const res = captureCli(['install-skill', '--target', 'all', '--project', '--dry-run', '--json'], env);

    expect(res.code).toBe(0);
    const parsed = JSON.parse(res.stdout);
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.ok).toBe(true);
    expect(parsed.command).toBe('install-skill');
    expect(parsed.scope).toBe('project');
    expect(parsed.dryRun).toBe(true);
    expect(parsed.targets).toEqual([...SKILL_TARGETS]);
    expect(parsed.results).toHaveLength(4);
    for (const entry of parsed.results) {
      expect(entry.status).toBe('would-install');
      expect(fs.existsSync(entry.destinationPath)).toBe(false);
    }
  });

  it('installs to all 4 targets in project and global scopes and copies SKILL.md faithfully', () => {
    const env = makeSandbox('install-all');

    const projRes = captureCli(['install-skill', '--target', 'all', '--project'], env);
    expect(projRes.code).toBe(0);
    expect(projRes.stdout).toContain('[installed] cursor:');
    expect(projRes.stdout).toContain('[installed] claude:');
    expect(projRes.stdout).toContain('[installed] codex:');
    expect(projRes.stdout).toContain('[installed] opencode:');

    for (const target of SKILL_TARGETS) {
      const dest = resolveSkillTargetPath(target, 'project', env.cwd, env.homeDir);
      expect(fs.existsSync(dest)).toBe(true);
      const content = fs.readFileSync(dest, 'utf8');
      expect(content).toContain('name: appsize');
      expect(content).toContain('appsize-cli why');
      expect(content).toContain('appsize.config.json');
    }

    const globalRes = captureCli(['install-skill', '--target', 'all', '--global', '--json'], env);
    expect(globalRes.code).toBe(0);
    const parsed = JSON.parse(globalRes.stdout);
    expect(parsed.scope).toBe('global');
    expect(parsed.results.every((r: { status: string }) => r.status === 'installed')).toBe(true);

    for (const target of SKILL_TARGETS) {
      const dest = resolveSkillTargetPath(target, 'global', env.cwd, env.homeDir);
      expect(fs.existsSync(dest)).toBe(true);
    }
  });

  it('skips modified existing files unless --force is passed and reports unchanged when identical', () => {
    const env = makeSandbox('overwrite-vs-skip');
    const dest = resolveSkillTargetPath('cursor', 'project', env.cwd, env.homeDir);

    // First install
    const first = captureCli(['install-skill', '--target', 'cursor', '--json'], env);
    expect(first.code).toBe(0);
    expect(JSON.parse(first.stdout).results[0].status).toBe('installed');

    // Second install without edits -> unchanged
    const second = captureCli(['install-skill', '--target', 'cursor', '--json'], env);
    expect(second.code).toBe(0);
    expect(JSON.parse(second.stdout).results[0].status).toBe('unchanged');

    // Modify existing file -> skipped without --force
    fs.writeFileSync(dest, '# custom local skill\n', 'utf8');
    const skipped = captureCli(['install-skill', '--target', 'cursor', '--json'], env);
    expect(skipped.code).toBe(0);
    const skippedEntry = JSON.parse(skipped.stdout).results[0];
    expect(skippedEntry.status).toBe('skipped');
    expect(skippedEntry.reason).toContain('--force');
    expect(fs.readFileSync(dest, 'utf8')).toBe('# custom local skill\n');

    // Dry-run with --force -> would-overwrite without touching file
    const dryForce = captureCli(['install-skill', '--target', 'cursor', '--force', '--dry-run', '--json'], env);
    expect(dryForce.code).toBe(0);
    expect(JSON.parse(dryForce.stdout).results[0].status).toBe('would-overwrite');
    expect(fs.readFileSync(dest, 'utf8')).toBe('# custom local skill\n');

    // Overwrite with --force
    const forced = captureCli(['install-skill', '--target', 'cursor', '--force', '--json'], env);
    expect(forced.code).toBe(0);
    expect(JSON.parse(forced.stdout).results[0].status).toBe('overwritten');
    expect(fs.readFileSync(dest, 'utf8')).toContain('name: appsize');
  });

  it('auto-detects installed agent directories and falls back to cursor when none exist', () => {
    const emptyEnv = makeSandbox('detect-empty');
    expect(detectSkillTargets('project', emptyEnv.cwd, emptyEnv.homeDir)).toEqual(['cursor']);

    const detectedEnv = makeSandbox('detect-existing');
    fs.mkdirSync(path.join(detectedEnv.cwd, '.claude'), { recursive: true });
    fs.mkdirSync(path.join(detectedEnv.cwd, '.codex'), { recursive: true });

    const res = captureCli(['install-skill', '--dry-run', '--json'], detectedEnv);
    expect(res.code).toBe(0);
    const parsed = JSON.parse(res.stdout);
    expect(parsed.autoDetected).toBe(true);
    expect(parsed.targets).toEqual(['claude', 'codex']);
  });

  it('returns exit code 2 on conflicting or invalid flags', () => {
    const env = makeSandbox('errors');

    const conflict = captureCli(['install-skill', '--global', '--project', '--json'], env);
    expect(conflict.code).toBe(2);
    expect(JSON.parse(conflict.stdout).error.code).toBe('INVALID_ARGUMENTS');

    const badTarget = captureCli(['install-skill', '--target', 'unknown-tool', '--json'], env);
    expect(badTarget.code).toBe(2);
    expect(JSON.parse(badTarget.stdout).error.code).toBe('INVALID_ARGUMENTS');
  });
});
