import { PILLARS, type Pillar } from '../config/types.js';
import type { Platform } from '../types.js';
import type { Rule } from './types.js';

const PILLAR_ORDER = new Map<Pillar, number>(PILLARS.map((p, i) => [p, i]));

export class RuleRegistry {
  private readonly rules = new Map<string, Rule>();
  private readonly aliasIndex = new Map<string, string>();

  public register(rule: Rule): void {
    const id = rule.meta.id;
    if (this.rules.has(id)) {
      throw new Error(`Duplicate rule registration: "${id}"`);
    }
    this.rules.set(id, rule);
    this.aliasIndex.set(id.toLowerCase(), id);
    this.aliasIndex.set(rule.meta.shortName.toLowerCase(), id);
    for (const alias of rule.meta.aliases ?? []) {
      this.aliasIndex.set(alias.toLowerCase(), id);
    }
  }

  public get(id: string): Rule | undefined {
    return this.rules.get(id);
  }

  public resolve(nameOrId: string): Rule | undefined {
    const canonical = this.aliasIndex.get(nameOrId.trim().toLowerCase());
    if (!canonical) return undefined;
    return this.rules.get(canonical);
  }

  public getAll(): Rule[] {
    return Array.from(this.rules.values()).sort(
      (a, b) =>
        (PILLAR_ORDER.get(a.meta.pillar) ?? 99) - (PILLAR_ORDER.get(b.meta.pillar) ?? 99) ||
        a.meta.id.localeCompare(b.meta.id)
    );
  }

  public getExecutionOrder(): Rule[] {
    return Array.from(this.rules.values()).sort(
      (a, b) =>
        a.meta.tier - b.meta.tier ||
        a.meta.tierPriority - b.meta.tierPriority ||
        a.meta.id.localeCompare(b.meta.id)
    );
  }

  public filter(opts: {
    categories?: readonly Pillar[];
    tag?: string;
    platform?: Platform;
  }): Rule[] {
    const catSet = opts.categories && opts.categories.length > 0 ? new Set(opts.categories) : null;
    const tagLower = opts.tag?.trim().toLowerCase();

    return this.getAll().filter((rule) => {
      if (catSet && !catSet.has(rule.meta.pillar)) return false;
      if (opts.platform && !rule.meta.platforms.includes(opts.platform)) return false;
      if (tagLower && !rule.meta.tags.some((t) => t.toLowerCase() === tagLower)) return false;
      return true;
    });
  }
}
