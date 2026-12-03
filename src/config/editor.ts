import fs from 'node:fs';
import path from 'node:path';
import { parseJsonc } from './jsonc.js';
import { discoverConfigPath, validateConfig } from './loader.js';
import type { AppsizeConfig, FindingSeverity, Pillar, RuleSeverity } from './types.js';

export const DEFAULT_SCHEMA_URL =
  'https://raw.githubusercontent.com/arjunrawal1/appsize/main/schemas/appsize.config.schema.json';

export interface ConfigEditOptions {
  configPath?: string;
  cwd?: string;
}

export interface ConfigEditResult {
  configPath: string;
  created: boolean;
  config: AppsizeConfig;
}

function readOrInitConfig(opts: ConfigEditOptions): {
  targetPath: string;
  created: boolean;
  config: AppsizeConfig;
} {
  const cwd = opts.cwd ?? process.cwd();
  const explicit = opts.configPath ? path.resolve(cwd, opts.configPath) : undefined;
  const existing = explicit ?? discoverConfigPath(cwd);

  if (existing && fs.existsSync(existing)) {
    const raw = fs.readFileSync(existing, 'utf8');
    const parsed = parseJsonc(raw, existing);
    const validated = validateConfig(parsed);
    return { targetPath: existing, created: false, config: validated };
  }

  const targetPath = explicit ?? path.resolve(cwd, 'appsize.config.json');
  return {
    targetPath,
    created: true,
    config: {
      $schema: DEFAULT_SCHEMA_URL,
    },
  };
}

function writeConfig(targetPath: string, config: AppsizeConfig): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const serialized = `${JSON.stringify(config, null, 2)}\n`;
  fs.writeFileSync(targetPath, serialized, 'utf8');
}

export function setRuleSeverityInConfig(
  ruleId: string,
  severity: RuleSeverity,
  opts: ConfigEditOptions = {}
): ConfigEditResult {
  const { targetPath, created, config } = readOrInitConfig(opts);
  config.rules = { ...(config.rules ?? {}), [ruleId]: severity };
  if (severity !== 'off' && config.ignore?.rules) {
    config.ignore.rules = config.ignore.rules.filter((r) => r !== ruleId);
  }
  writeConfig(targetPath, config);
  return { configPath: targetPath, created, config };
}

export function enableRuleInConfig(
  ruleId: string,
  severity: FindingSeverity,
  opts: ConfigEditOptions = {}
): ConfigEditResult {
  return setRuleSeverityInConfig(ruleId, severity, opts);
}

export function disableRuleInConfig(
  ruleId: string,
  opts: ConfigEditOptions = {}
): ConfigEditResult {
  return setRuleSeverityInConfig(ruleId, 'off', opts);
}

export function setPillarSeverityInConfig(
  pillar: Pillar,
  severity: RuleSeverity,
  opts: ConfigEditOptions = {}
): ConfigEditResult {
  const { targetPath, created, config } = readOrInitConfig(opts);
  config.pillars = { ...(config.pillars ?? {}), [pillar]: severity };
  writeConfig(targetPath, config);
  return { configPath: targetPath, created, config };
}

export function addIgnoredTagInConfig(
  tag: string,
  opts: ConfigEditOptions = {}
): ConfigEditResult {
  const { targetPath, created, config } = readOrInitConfig(opts);
  const existing = new Set(config.ignore?.tags ?? []);
  existing.add(tag);
  config.ignore = {
    ...(config.ignore ?? {}),
    tags: Array.from(existing).sort(),
  };
  writeConfig(targetPath, config);
  return { configPath: targetPath, created, config };
}

export function removeIgnoredTagInConfig(
  tag: string,
  opts: ConfigEditOptions = {}
): ConfigEditResult {
  const { targetPath, created, config } = readOrInitConfig(opts);
  const filtered = (config.ignore?.tags ?? []).filter((t) => t !== tag);
  config.ignore = {
    ...(config.ignore ?? {}),
    tags: filtered,
  };
  writeConfig(targetPath, config);
  return { configPath: targetPath, created, config };
}
