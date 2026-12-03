import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const SKILL_TARGETS = ['cursor', 'claude', 'codex', 'opencode'] as const;
export type SkillTarget = (typeof SKILL_TARGETS)[number];
export type SkillScope = 'project' | 'global';

export type SkillInstallStatus =
  | 'installed'
  | 'overwritten'
  | 'skipped'
  | 'unchanged'
  | 'would-install'
  | 'would-overwrite';

export interface SkillInstallEntry {
  target: SkillTarget;
  destinationPath: string;
  status: SkillInstallStatus;
  reason?: string;
}

export interface SkillInstallOptions {
  targets?: readonly SkillTarget[];
  scope?: SkillScope;
  cwd?: string;
  homeDir?: string;
  dryRun?: boolean;
  force?: boolean;
  sourcePath?: string;
}

export interface SkillInstallResult {
  scope: SkillScope;
  dryRun: boolean;
  force: boolean;
  sourcePath: string;
  autoDetected: boolean;
  targets: SkillTarget[];
  results: SkillInstallEntry[];
}

export function normalizeSkillTarget(raw: string): SkillTarget | 'all' | null {
  const lower = raw.trim().toLowerCase();
  if (lower === 'all') return 'all';
  if (lower === 'cursor' || lower === 'claude' || lower === 'codex' || lower === 'opencode') {
    return lower;
  }
  if (lower === 'claude-code') return 'claude';
  return null;
}

export function resolveSkillSourcePath(): string {
  const startDir = path.dirname(fileURLToPath(import.meta.url));
  let cur = startDir;
  for (let depth = 0; depth < 5; depth++) {
    const candidate = path.join(cur, 'SKILL.md');
    const pkgCandidate = path.join(cur, 'package.json');
    if (fs.existsSync(candidate) && fs.existsSync(pkgCandidate)) {
      try {
        const pkg = JSON.parse(fs.readFileSync(pkgCandidate, 'utf8')) as { name?: string };
        if (pkg.name === 'appsize-cli' || pkg.name === 'appsize') {
          return candidate;
        }
      } catch {
        // continue checking parent directories
      }
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }

  // Fallback: look for any SKILL.md walking upward
  cur = startDir;
  for (let depth = 0; depth < 5; depth++) {
    const candidate = path.join(cur, 'SKILL.md');
    if (fs.existsSync(candidate)) {
      return candidate;
    }
    const parent = path.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }

  throw new Error('Could not locate bundled SKILL.md in the appsize installation directory.');
}

export function resolveSkillTargetPath(
  target: SkillTarget,
  scope: SkillScope,
  cwd: string,
  homeDir: string
): string {
  if (scope === 'global') {
    switch (target) {
      case 'cursor':
        return path.join(homeDir, '.cursor', 'skills', 'appsize', 'SKILL.md');
      case 'claude':
        return path.join(homeDir, '.claude', 'skills', 'appsize', 'SKILL.md');
      case 'codex':
        return path.join(homeDir, '.codex', 'skills', 'appsize', 'SKILL.md');
      case 'opencode':
        return path.join(homeDir, '.config', 'opencode', 'skills', 'appsize', 'SKILL.md');
    }
  }

  switch (target) {
    case 'cursor':
      return path.join(cwd, '.cursor', 'skills', 'appsize', 'SKILL.md');
    case 'claude':
      return path.join(cwd, '.claude', 'skills', 'appsize', 'SKILL.md');
    case 'codex':
      return path.join(cwd, '.codex', 'skills', 'appsize', 'SKILL.md');
    case 'opencode':
      return path.join(cwd, '.opencode', 'skills', 'appsize', 'SKILL.md');
  }
}

function getDetectionDirs(target: SkillTarget, scope: SkillScope, cwd: string, homeDir: string): string[] {
  if (scope === 'global') {
    switch (target) {
      case 'cursor':
        return [path.join(homeDir, '.cursor')];
      case 'claude':
        return [path.join(homeDir, '.claude')];
      case 'codex':
        return [path.join(homeDir, '.codex')];
      case 'opencode':
        return [path.join(homeDir, '.config', 'opencode'), path.join(homeDir, '.opencode')];
    }
  }

  switch (target) {
    case 'cursor':
      return [path.join(cwd, '.cursor')];
    case 'claude':
      return [path.join(cwd, '.claude')];
    case 'codex':
      return [path.join(cwd, '.codex')];
    case 'opencode':
      return [path.join(cwd, '.opencode')];
  }
}

export function detectSkillTargets(scope: SkillScope, cwd: string, homeDir: string): SkillTarget[] {
  const direct = SKILL_TARGETS.filter((t) =>
    getDetectionDirs(t, scope, cwd, homeDir).some((dir) => fs.existsSync(dir))
  );
  if (direct.length > 0) {
    return direct;
  }

  if (scope === 'project') {
    const fromGlobal = SKILL_TARGETS.filter((t) =>
      getDetectionDirs(t, 'global', cwd, homeDir).some((dir) => fs.existsSync(dir))
    );
    if (fromGlobal.length > 0) {
      return fromGlobal;
    }
  }

  return ['cursor'];
}

export function installSkill(options: SkillInstallOptions = {}): SkillInstallResult {
  const scope: SkillScope = options.scope ?? 'project';
  const cwd = options.cwd ?? process.cwd();
  const homeDir = options.homeDir ?? os.homedir();
  const dryRun = options.dryRun ?? false;
  const force = options.force ?? false;
  const sourcePath = options.sourcePath ?? resolveSkillSourcePath();

  const content = fs.readFileSync(sourcePath, 'utf8');

  const autoDetected = !options.targets || options.targets.length === 0;
  const requested = autoDetected
    ? detectSkillTargets(scope, cwd, homeDir)
    : SKILL_TARGETS.filter((t) => options.targets!.includes(t));

  const results: SkillInstallEntry[] = [];

  for (const target of requested) {
    const destinationPath = resolveSkillTargetPath(target, scope, cwd, homeDir);
    const exists = fs.existsSync(destinationPath);

    if (exists) {
      let existingContent: string | null = null;
      try {
        existingContent = fs.readFileSync(destinationPath, 'utf8');
      } catch {
        existingContent = null;
      }

      if (existingContent === content) {
        results.push({
          target,
          destinationPath,
          status: 'unchanged',
          reason: 'already up to date',
        });
        continue;
      }

      if (!force) {
        results.push({
          target,
          destinationPath,
          status: 'skipped',
          reason: 'already exists (pass --force to overwrite)',
        });
        continue;
      }

      if (dryRun) {
        results.push({
          target,
          destinationPath,
          status: 'would-overwrite',
        });
        continue;
      }

      fs.mkdirSync(path.dirname(destinationPath), { recursive: true });
      fs.writeFileSync(destinationPath, content, 'utf8');
      results.push({
        target,
        destinationPath,
        status: 'overwritten',
      });
      continue;
    }

    if (dryRun) {
      results.push({
        target,
        destinationPath,
        status: 'would-install',
      });
      continue;
    }

    fs.mkdirSync(path.dirname(destinationPath), { recursive: true });
    fs.writeFileSync(destinationPath, content, 'utf8');
    results.push({
      target,
      destinationPath,
      status: 'installed',
    });
  }

  return {
    scope,
    dryRun,
    force,
    sourcePath,
    autoDetected,
    targets: requested,
    results,
  };
}
