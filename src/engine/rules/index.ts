import { RuleRegistry } from '../registry.js';
import type { Rule } from '../types.js';
import { ASSETS_RULES } from './assets.js';
import { BINARY_RULES } from './binary.js';
import { DEPENDENCIES_RULES } from './dependencies.js';
import { DUPLICATION_RULES } from './duplication.js';
import { PACKAGING_RULES } from './packaging.js';

export const BUILTIN_RULES: Rule[] = [
  ...BINARY_RULES,
  ...ASSETS_RULES,
  ...PACKAGING_RULES,
  ...DEPENDENCIES_RULES,
  ...DUPLICATION_RULES,
];

export function createDefaultRegistry(): RuleRegistry {
  const registry = new RuleRegistry();
  for (const rule of BUILTIN_RULES) {
    registry.register(rule);
  }
  return registry;
}

export const DEFAULT_REGISTRY = createDefaultRegistry();

export {
  ASSETS_RULES,
  BINARY_RULES,
  DEPENDENCIES_RULES,
  DUPLICATION_RULES,
  PACKAGING_RULES,
};
