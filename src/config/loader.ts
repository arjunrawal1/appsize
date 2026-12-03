import fs from 'node:fs';
import path from 'node:path';
import { parseSizeLimit } from '../reporters/format.js';
import type { FileCategory, Platform } from '../types.js';
import { matchAnyGlob } from './glob.js';
import { parseJsonc } from './jsonc.js';
import {
  DEFAULT_CONFIG,
  DEFAULT_THRESHOLDS,
  PILLARS,
  type AppsizeConfig,
  type BudgetsConfig,
  type CategoryBudgetConfig,
  type FailOnLevel,
  type FindingSeverity,
  type IgnoreFindingEntry,
  type IgnoreOverride,
  type Pillar,
  type PlatformBudgetConfig,
  type ResolvedAppsizeConfig,
  type RuleSeverity,
  type ThresholdsConfig,
} from './types.js';

export const CONFIG_FILENAMES = [
  'appsize.config.jsonc',
  'appsize.config.json',
  '.appsizerc.json',
] as const;

const VALID_SEVERITIES = new Set<RuleSeverity>(['off', 'warn', 'error']);
const VALID_FAIL_ON = new Set<FailOnLevel>(['none', 'error', 'warning']);
const VALID_PILLARS = new Set<string>(PILLARS);
const VALID_PLATFORMS = new Set<string>(['ios', 'android']);
const VALID_CATEGORIES = new Set<string>([
  'executable',
  'frameworks',
  'extensions',
  'assets',
  'localization',
  'resources',
  'metadata',
  'debug',
  'other',
]);
const VALID_STRATEGIES = new Set<string>(['artifact', 'cache', 'file']);
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;

function assertPlainObject(val: unknown, label: string): Record<string, unknown> {
  if (!val || typeof val !== 'object' || Array.isArray(val)) {
    throw new Error(`Invalid config: "${label}" must be an object`);
  }
  return val as Record<string, unknown>;
}

function assertSeverity(val: unknown, label: string): RuleSeverity {
  if (typeof val !== 'string' || !VALID_SEVERITIES.has(val as RuleSeverity)) {
    throw new Error(`Invalid config: "${label}" must be one of "off", "warn", or "error"`);
  }
  return val as RuleSeverity;
}

export function parseBudgetBytes(val: string | number, label: string): number {
  if (typeof val === 'number') {
    if (!Number.isFinite(val) || val < 0) {
      throw new Error(`Invalid config: "${label}" must be a non-negative number or size string`);
    }
    return Math.round(val);
  }
  if (typeof val === 'string') {
    const parsed = parseSizeLimit(val);
    if (parsed.kind !== 'bytes') {
      throw new Error(`Invalid config: "${label}" must be a byte size (e.g. "50MB"), not a percentage`);
    }
    return parsed.value;
  }
  throw new Error(`Invalid config: "${label}" must be a number or size string`);
}

export function parseBudgetIncrease(
  val: string | number,
  label: string
): { kind: 'bytes' | 'percent'; value: number } {
  if (typeof val === 'number') {
    if (!Number.isFinite(val) || val < 0) {
      throw new Error(`Invalid config: "${label}" must be a non-negative number or size string`);
    }
    return { kind: 'bytes', value: Math.round(val) };
  }
  if (typeof val === 'string') {
    return parseSizeLimit(val);
  }
  throw new Error(`Invalid config: "${label}" must be a number or size/percentage string`);
}

function validateBudgetFields(
  obj: Record<string, unknown>,
  prefix: string,
  allowMinScore: boolean
): void {
  if (obj.maxDownloadSize !== undefined) {
    parseBudgetBytes(obj.maxDownloadSize as string | number, `${prefix}.maxDownloadSize`);
  }
  if (obj.maxInstallSize !== undefined) {
    parseBudgetBytes(obj.maxInstallSize as string | number, `${prefix}.maxInstallSize`);
  }
  if (obj.maxIncrease !== undefined) {
    parseBudgetIncrease(obj.maxIncrease as string | number, `${prefix}.maxIncrease`);
  }
  if (obj.maxInstallIncrease !== undefined) {
    parseBudgetIncrease(obj.maxInstallIncrease as string | number, `${prefix}.maxInstallIncrease`);
  }
  if (obj.maxIncreasePercent !== undefined) {
    if (
      typeof obj.maxIncreasePercent !== 'number' ||
      !Number.isFinite(obj.maxIncreasePercent) ||
      obj.maxIncreasePercent < 0
    ) {
      throw new Error(`Invalid config: "${prefix}.maxIncreasePercent" must be a non-negative number`);
    }
  }
  if (allowMinScore && obj.minScore !== undefined) {
    if (
      typeof obj.minScore !== 'number' ||
      !Number.isFinite(obj.minScore) ||
      obj.minScore < 0 ||
      obj.minScore > 100
    ) {
      throw new Error(`Invalid config: "${prefix}.minScore" must be a number between 0 and 100`);
    }
  }
}

export function normalizePillarName(input: string): Pillar | undefined {
  const lower = input.trim().toLowerCase();
  for (const pillar of PILLARS) {
    if (pillar.toLowerCase() === lower) return pillar;
  }
  return undefined;
}

export function validateConfig(raw: unknown): AppsizeConfig {
  const obj = assertPlainObject(raw, 'root');
  const validated: AppsizeConfig = {};

  if (obj.$schema !== undefined) {
    if (typeof obj.$schema !== 'string') {
      throw new Error('Invalid config: "$schema" must be a string');
    }
    validated.$schema = obj.$schema;
  }

  if (obj.failOn !== undefined) {
    if (typeof obj.failOn !== 'string' || !VALID_FAIL_ON.has(obj.failOn as FailOnLevel)) {
      throw new Error('Invalid config: "failOn" must be one of "none", "error", or "warning"');
    }
    validated.failOn = obj.failOn as FailOnLevel;
  }

  if (obj.warnings !== undefined) {
    if (typeof obj.warnings !== 'boolean') {
      throw new Error('Invalid config: "warnings" must be a boolean');
    }
    validated.warnings = obj.warnings;
  }

  if (obj.verbose !== undefined) {
    if (typeof obj.verbose !== 'boolean') {
      throw new Error('Invalid config: "verbose" must be a boolean');
    }
    validated.verbose = obj.verbose;
  }

  if (obj.top !== undefined) {
    if (typeof obj.top !== 'number' || !Number.isInteger(obj.top) || obj.top < 1) {
      throw new Error('Invalid config: "top" must be a positive integer');
    }
    validated.top = obj.top;
  }

  if (obj.fairplayEstimate !== undefined) {
    if (typeof obj.fairplayEstimate !== 'boolean') {
      throw new Error('Invalid config: "fairplayEstimate" must be a boolean');
    }
    validated.fairplayEstimate = obj.fairplayEstimate;
  }

  if (obj.budgets !== undefined) {
    const bObj = assertPlainObject(obj.budgets, 'budgets');
    validateBudgetFields(bObj, 'budgets', true);
    const budgets: BudgetsConfig = {
      maxDownloadSize: bObj.maxDownloadSize as string | number | undefined,
      maxInstallSize: bObj.maxInstallSize as string | number | undefined,
      maxIncrease: bObj.maxIncrease as string | number | undefined,
      maxIncreasePercent: bObj.maxIncreasePercent as number | undefined,
      maxInstallIncrease: bObj.maxInstallIncrease as string | number | undefined,
      minScore: bObj.minScore as number | undefined,
    };

    if (bObj.categories !== undefined) {
      const catObj = assertPlainObject(bObj.categories, 'budgets.categories');
      const cats: Partial<Record<FileCategory, CategoryBudgetConfig>> = {};
      for (const [k, v] of Object.entries(catObj)) {
        if (!VALID_CATEGORIES.has(k)) {
          throw new Error(`Invalid config: unknown category "${k}" in budgets.categories`);
        }
        const cv = assertPlainObject(v, `budgets.categories.${k}`);
        validateBudgetFields(cv, `budgets.categories.${k}`, false);
        cats[k as FileCategory] = cv as CategoryBudgetConfig;
      }
      budgets.categories = cats;
    }

    if (bObj.platforms !== undefined) {
      const platObj = assertPlainObject(bObj.platforms, 'budgets.platforms');
      const plats: Partial<Record<Platform, PlatformBudgetConfig>> = {};
      for (const [k, v] of Object.entries(platObj)) {
        if (!VALID_PLATFORMS.has(k)) {
          throw new Error(`Invalid config: unknown platform "${k}" in budgets.platforms`);
        }
        const pv = assertPlainObject(v, `budgets.platforms.${k}`);
        validateBudgetFields(pv, `budgets.platforms.${k}`, true);
        plats[k as Platform] = pv as PlatformBudgetConfig;
      }
      budgets.platforms = plats;
    }

    validated.budgets = budgets;
  }

  if (obj.pillars !== undefined) {
    const pObj = assertPlainObject(obj.pillars, 'pillars');
    const pillars: Partial<Record<Pillar, RuleSeverity>> = {};
    for (const [k, v] of Object.entries(pObj)) {
      if (!VALID_PILLARS.has(k)) {
        throw new Error(
          `Invalid config: unknown pillar "${k}" in pillars (expected one of ${PILLARS.join(', ')})`
        );
      }
      pillars[k as Pillar] = assertSeverity(v, `pillars.${k}`);
    }
    validated.pillars = pillars;
  }

  if (obj.rules !== undefined) {
    const rObj = assertPlainObject(obj.rules, 'rules');
    const rules: Record<string, RuleSeverity> = {};
    for (const [k, v] of Object.entries(rObj)) {
      rules[k] = assertSeverity(v, `rules.${k}`);
    }
    validated.rules = rules;
  }

  if (obj.ignore !== undefined) {
    const iObj = assertPlainObject(obj.ignore, 'ignore');
    validated.ignore = {};

    if (iObj.rules !== undefined) {
      if (!Array.isArray(iObj.rules) || !iObj.rules.every((x) => typeof x === 'string')) {
        throw new Error('Invalid config: "ignore.rules" must be an array of strings');
      }
      validated.ignore.rules = iObj.rules;
    }

    if (iObj.paths !== undefined) {
      if (!Array.isArray(iObj.paths) || !iObj.paths.every((x) => typeof x === 'string')) {
        throw new Error('Invalid config: "ignore.paths" must be an array of strings');
      }
      validated.ignore.paths = iObj.paths;
    }

    if (iObj.tags !== undefined) {
      if (!Array.isArray(iObj.tags) || !iObj.tags.every((x) => typeof x === 'string')) {
        throw new Error('Invalid config: "ignore.tags" must be an array of strings');
      }
      validated.ignore.tags = iObj.tags;
    }

    if (iObj.overrides !== undefined) {
      if (!Array.isArray(iObj.overrides)) {
        throw new Error('Invalid config: "ignore.overrides" must be an array');
      }
      const overrides: IgnoreOverride[] = [];
      for (let idx = 0; idx < iObj.overrides.length; idx++) {
        const entry = assertPlainObject(iObj.overrides[idx], `ignore.overrides[${idx}]`);
        if (
          !Array.isArray(entry.paths) ||
          entry.paths.length === 0 ||
          !entry.paths.every((x) => typeof x === 'string')
        ) {
          throw new Error(
            `Invalid config: "ignore.overrides[${idx}].paths" must be a non-empty array of strings`
          );
        }
        const rulesObj = assertPlainObject(entry.rules, `ignore.overrides[${idx}].rules`);
        const rulesMap: Record<string, RuleSeverity> = {};
        for (const [rk, rv] of Object.entries(rulesObj)) {
          rulesMap[rk] = assertSeverity(rv, `ignore.overrides[${idx}].rules.${rk}`);
        }
        overrides.push({ paths: entry.paths, rules: rulesMap });
      }
      validated.ignore.overrides = overrides;
    }

    if (iObj.findings !== undefined) {
      if (!Array.isArray(iObj.findings)) {
        throw new Error('Invalid config: "ignore.findings" must be an array');
      }
      const findings: IgnoreFindingEntry[] = [];
      for (let idx = 0; idx < iObj.findings.length; idx++) {
        const entry = assertPlainObject(iObj.findings[idx], `ignore.findings[${idx}]`);
        if (typeof entry.id !== 'string' || entry.id.trim().length === 0) {
          throw new Error(`Invalid config: "ignore.findings[${idx}].id" must be a non-empty string`);
        }
        if (typeof entry.reason !== 'string' || entry.reason.trim().length === 0) {
          throw new Error(
            `Invalid config: "ignore.findings[${idx}].reason" must be a non-empty string`
          );
        }
        if (entry.expires !== undefined) {
          if (typeof entry.expires !== 'string' || !ISO_DATE_RE.test(entry.expires)) {
            throw new Error(
              `Invalid config: "ignore.findings[${idx}].expires" must be an ISO date string (YYYY-MM-DD)`
            );
          }
        }
        findings.push({
          id: entry.id,
          reason: entry.reason,
          ...(entry.expires !== undefined ? { expires: entry.expires } : {}),
        });
      }
      validated.ignore.findings = findings;
    }
  }

  if (obj.thresholds !== undefined) {
    const tObj = assertPlainObject(obj.thresholds, 'thresholds');
    const thresholds: Partial<ThresholdsConfig> = {};
    const validKeys = new Set(Object.keys(DEFAULT_THRESHOLDS));
    for (const [k, v] of Object.entries(tObj)) {
      if (!validKeys.has(k)) {
        throw new Error(`Invalid config: unknown threshold "${k}" in thresholds`);
      }
      if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) {
        throw new Error(`Invalid config: "thresholds.${k}" must be a non-negative number`);
      }
      (thresholds as Record<string, number>)[k] = v;
    }
    validated.thresholds = thresholds;
  }

  if (obj.baseline !== undefined) {
    const blObj = assertPlainObject(obj.baseline, 'baseline');
    validated.baseline = {};
    if (blObj.strategy !== undefined) {
      if (typeof blObj.strategy !== 'string' || !VALID_STRATEGIES.has(blObj.strategy)) {
        throw new Error('Invalid config: "baseline.strategy" must be "artifact", "cache", or "file"');
      }
      validated.baseline.strategy = blObj.strategy as 'artifact' | 'cache' | 'file';
    }
    if (blObj.artifactName !== undefined) {
      if (typeof blObj.artifactName !== 'string') {
        throw new Error('Invalid config: "baseline.artifactName" must be a string');
      }
      validated.baseline.artifactName = blObj.artifactName;
    }
    if (blObj.path !== undefined) {
      if (typeof blObj.path !== 'string') {
        throw new Error('Invalid config: "baseline.path" must be a string');
      }
      validated.baseline.path = blObj.path;
    }
  }

  if (obj.surfaces !== undefined) {
    const sObj = assertPlainObject(obj.surfaces, 'surfaces');
    validated.surfaces = {};
    for (const surfaceKey of ['cli', 'prComment'] as const) {
      if (sObj[surfaceKey] !== undefined) {
        const sub = assertPlainObject(sObj[surfaceKey], `surfaces.${surfaceKey}`);
        const out: { maxFindings?: number; showWarnings?: boolean; includeAccepted?: boolean } = {};
        if (sub.maxFindings !== undefined) {
          if (
            typeof sub.maxFindings !== 'number' ||
            !Number.isInteger(sub.maxFindings) ||
            sub.maxFindings < 0
          ) {
            throw new Error(
              `Invalid config: "surfaces.${surfaceKey}.maxFindings" must be a non-negative integer`
            );
          }
          out.maxFindings = sub.maxFindings;
        }
        if (sub.showWarnings !== undefined) {
          if (typeof sub.showWarnings !== 'boolean') {
            throw new Error(
              `Invalid config: "surfaces.${surfaceKey}.showWarnings" must be a boolean`
            );
          }
          out.showWarnings = sub.showWarnings;
        }
        if (sub.includeAccepted !== undefined) {
          if (typeof sub.includeAccepted !== 'boolean') {
            throw new Error(
              `Invalid config: "surfaces.${surfaceKey}.includeAccepted" must be a boolean`
            );
          }
          out.includeAccepted = sub.includeAccepted;
        }
        validated.surfaces[surfaceKey] = out;
      }
    }
    if (sObj.ciFailure !== undefined) {
      const ci = assertPlainObject(sObj.ciFailure, 'surfaces.ciFailure');
      if (ci.failOn !== undefined) {
        if (typeof ci.failOn !== 'string' || !VALID_FAIL_ON.has(ci.failOn as FailOnLevel)) {
          throw new Error(
            'Invalid config: "surfaces.ciFailure.failOn" must be "none", "error", or "warning"'
          );
        }
        validated.surfaces.ciFailure = { failOn: ci.failOn as FailOnLevel };
      }
    }
  }

  return validated;
}

export function discoverConfigPath(startDir: string = process.cwd()): string | undefined {
  let current = path.resolve(startDir);

  while (true) {
    for (const filename of CONFIG_FILENAMES) {
      const candidate = path.join(current, filename);
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return candidate;
      }
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return undefined;
    }
    current = parent;
  }
}

export function mergeConfig(raw: AppsizeConfig, configPath?: string): ResolvedAppsizeConfig {
  return {
    configPath,
    failOn: raw.failOn ?? DEFAULT_CONFIG.failOn,
    warnings: raw.warnings ?? DEFAULT_CONFIG.warnings,
    verbose: raw.verbose ?? DEFAULT_CONFIG.verbose,
    top: raw.top ?? DEFAULT_CONFIG.top,
    fairplayEstimate: raw.fairplayEstimate ?? DEFAULT_CONFIG.fairplayEstimate,
    budgets: raw.budgets ? { ...raw.budgets } : {},
    pillars: raw.pillars ? { ...raw.pillars } : {},
    rules: raw.rules ? { ...raw.rules } : {},
    ignore: {
      rules: raw.ignore?.rules ? [...raw.ignore.rules] : [],
      paths: raw.ignore?.paths ? [...raw.ignore.paths] : [],
      tags: raw.ignore?.tags ? [...raw.ignore.tags] : [],
      overrides: raw.ignore?.overrides ? raw.ignore.overrides.map((o) => ({ paths: [...o.paths], rules: { ...o.rules } })) : [],
      findings: raw.ignore?.findings ? raw.ignore.findings.map((f) => ({ ...f })) : [],
    },
    thresholds: {
      ...DEFAULT_THRESHOLDS,
      ...(raw.thresholds ?? {}),
    },
    baseline: {
      ...DEFAULT_CONFIG.baseline,
      ...(raw.baseline ?? {}),
    },
    surfaces: {
      cli: {
        ...DEFAULT_CONFIG.surfaces.cli,
        ...(raw.surfaces?.cli ?? {}),
      },
      prComment: {
        ...DEFAULT_CONFIG.surfaces.prComment,
        ...(raw.surfaces?.prComment ?? {}),
      },
      ciFailure: {
        ...DEFAULT_CONFIG.surfaces.ciFailure,
        ...(raw.surfaces?.ciFailure ?? {}),
      },
    },
  };
}

export function loadConfig(options: { configPath?: string; cwd?: string } = {}): ResolvedAppsizeConfig {
  const cwd = options.cwd ?? process.cwd();
  let resolvedPath: string | undefined;

  if (options.configPath) {
    resolvedPath = path.resolve(cwd, options.configPath);
    if (!fs.existsSync(resolvedPath)) {
      throw new Error(`Config file not found: "${resolvedPath}"`);
    }
  } else {
    resolvedPath = discoverConfigPath(cwd);
  }

  if (!resolvedPath) {
    return mergeConfig({});
  }

  const rawText = fs.readFileSync(resolvedPath, 'utf8');
  const parsed = parseJsonc(rawText, resolvedPath);
  const validated = validateConfig(parsed);
  return mergeConfig(validated, resolvedPath);
}

export function isIgnoreFindingExpired(entry: IgnoreFindingEntry, now: Date = new Date()): boolean {
  if (!entry.expires) return false;
  const todayIso = now.toISOString().slice(0, 10);
  return entry.expires < todayIso;
}

export function resolveRuleSeverity(
  ruleId: string,
  shortName: string,
  aliases: readonly string[] | undefined,
  pillar: Pillar,
  defaultSeverity: FindingSeverity,
  tags: readonly string[],
  config: ResolvedAppsizeConfig
): RuleSeverity {
  const candidates = [ruleId, shortName, ...(aliases ?? [])];

  if (config.ignore.rules.some((r) => candidates.includes(r))) {
    return 'off';
  }
  if (tags.some((t) => config.ignore.tags.includes(t))) {
    return 'off';
  }
  for (const key of candidates) {
    const explicit = config.rules[key];
    if (explicit !== undefined) {
      return explicit;
    }
  }
  const pillarSetting = config.pillars[pillar];
  if (pillarSetting !== undefined) {
    return pillarSetting;
  }
  return defaultSeverity;
}

export function isPathIgnoredForRule(
  filePath: string,
  ruleId: string,
  shortName: string,
  aliases: readonly string[] | undefined,
  config: ResolvedAppsizeConfig
): boolean {
  if (matchAnyGlob(filePath, config.ignore.paths)) {
    return true;
  }
  const candidates = [ruleId, shortName, ...(aliases ?? [])];
  for (const override of config.ignore.overrides) {
    if (!matchAnyGlob(filePath, override.paths)) continue;
    for (const key of candidates) {
      if (override.rules[key] === 'off') {
        return true;
      }
    }
  }
  return false;
}
