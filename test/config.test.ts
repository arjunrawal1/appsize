import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import {
  addIgnoredTagInConfig,
  disableRuleInConfig,
  discoverConfigPath,
  enableRuleInConfig,
  isIgnoreFindingExpired,
  isPathIgnoredForRule,
  loadConfig,
  matchGlob,
  parseJsonc,
  removeIgnoredTagInConfig,
  resolveRuleSeverity,
  setPillarSeverityInConfig,
  setRuleSeverityInConfig,
} from '../src/config/index.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-config-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

describe('JSONC parser & glob matcher', () => {
  it('parses line comments, block comments, trailing commas, and preserves URLs inside strings', () => {
    const raw = `{
      // Line comment
      "$schema": "https://raw.githubusercontent.com/arjunrawal1/appsize/main/schemas/appsize.config.schema.json",
      /* Multi-line
         block comment */
      "failOn": "error",
      "budgets": {
        "maxDownloadSize": "45MB",
        "minScore": 75,
      },
      "ignore": {
        "paths": ["Frameworks/Legacy.framework/**",],
      },
    }`;
    const parsed = parseJsonc(raw) as Record<string, unknown>;
    expect(parsed.failOn).toBe('error');
    expect(parsed.$schema).toContain('https://raw.githubusercontent.com/');
  });

  it('rejects unterminated block comments and malformed JSON', () => {
    expect(() => parseJsonc('{ /* unclosed')).toThrow(/Malformed JSONC/);
    expect(() => parseJsonc('{ "failOn": }')).toThrow(/Malformed JSONC/);
  });

  it('matches glob patterns including **, *, ?, and {a,b}', () => {
    expect(matchGlob('Frameworks/LegacySDK.framework/LegacySDK', 'Frameworks/LegacySDK.framework/**')).toBe(true);
    expect(matchGlob('PlugIns/Share.appex/Frameworks/Foo.framework/Foo', 'PlugIns/**/*.framework/**')).toBe(true);
    expect(matchGlob('assets/hero.png', 'assets/*.{png,jpg}')).toBe(true);
    expect(matchGlob('assets/hero.webp', 'assets/*.{png,jpg}')).toBe(false);
    expect(matchGlob('a/b/c.txt', 'a/?/c.txt')).toBe(true);
  });
});

describe('Config discovery, validation & precedence', () => {
  it('discovers configs walking up from nested cwd with priority jsonc > json > .appsizerc.json', () => {
    const root = path.join(tmpDir, 'walk');
    const nested = path.join(root, 'packages', 'mobile', 'ios');
    fs.mkdirSync(nested, { recursive: true });

    fs.writeFileSync(path.join(root, '.appsizerc.json'), '{"top": 5}');
    expect(discoverConfigPath(nested)).toBe(path.join(root, '.appsizerc.json'));

    fs.writeFileSync(path.join(root, 'appsize.config.json'), '{"top": 8}');
    expect(discoverConfigPath(nested)).toBe(path.join(root, 'appsize.config.json'));

    fs.writeFileSync(path.join(root, 'appsize.config.jsonc'), '// preferred\n{"top": 12,}');
    expect(discoverConfigPath(nested)).toBe(path.join(root, 'appsize.config.jsonc'));

    const loaded = loadConfig({ cwd: nested });
    expect(loaded.top).toBe(12);
    expect(loaded.configPath).toBe(path.join(root, 'appsize.config.jsonc'));
  });

  it('rejects invalid config files with clear errors', () => {
    const badPath = path.join(tmpDir, 'bad.config.json');
    fs.writeFileSync(badPath, JSON.stringify({ failOn: 'invalid-level' }));
    expect(() => loadConfig({ configPath: badPath })).toThrow(/failOn/);

    const badPillar = path.join(tmpDir, 'bad-pillar.json');
    fs.writeFileSync(badPillar, JSON.stringify({ pillars: { UnknownPillar: 'error' } }));
    expect(() => loadConfig({ configPath: badPillar })).toThrow(/UnknownPillar/);

    const badExpiry = path.join(tmpDir, 'bad-expiry.json');
    fs.writeFileSync(
      badExpiry,
      JSON.stringify({ ignore: { findings: [{ id: 'binary/unstripped-macho', reason: 'test', expires: '06-01-2027' }] } })
    );
    expect(() => loadConfig({ configPath: badExpiry })).toThrow(/YYYY-MM-DD/);
  });

  it('enforces rule/pillar/tag/path override precedence and expiration dates', () => {
    const cfgPath = path.join(tmpDir, 'prec.config.jsonc');
    fs.writeFileSync(
      cfgPath,
      `{
        "pillars": { "Assets": "error" },
        "rules": { "assets/unused-1x-assets": "off" },
        "ignore": {
          "tags": ["localization"],
          "paths": ["Frameworks/Legacy.framework/**"],
          "overrides": [
            {
              "paths": ["PlugIns/Widget.appex/**"],
              "rules": { "duplication/duplicate-files": "off" }
            }
          ],
          "findings": [
            { "id": "binary/swift-reflection-metadata", "reason": "Mirror used", "expires": "2028-01-01" },
            { "id": "packaging/debug-artifacts", "reason": "temp", "expires": "2020-01-01" }
          ]
        }
      }`
    );

    const cfg = loadConfig({ configPath: cfgPath });
    expect(
      resolveRuleSeverity('assets/oversized-loose-images', 'oversized-loose-images', undefined, 'Assets', 'warn', ['assets'], cfg)
    ).toBe('error');
    expect(
      resolveRuleSeverity('assets/unused-1x-assets', 'unused-1x-assets', undefined, 'Assets', 'warn', ['assets'], cfg)
    ).toBe('off');
    expect(
      resolveRuleSeverity('packaging/localization-bloat', 'localization-bloat', undefined, 'Packaging', 'warn', ['localization'], cfg)
    ).toBe('off');

    expect(isPathIgnoredForRule('Frameworks/Legacy.framework/Legacy', 'binary/unstripped-macho', 'unstripped-macho', undefined, cfg)).toBe(true);
    expect(isPathIgnoredForRule('PlugIns/Widget.appex/hero.png', 'duplication/duplicate-files', 'duplicate-files', undefined, cfg)).toBe(true);
    expect(isPathIgnoredForRule('PlugIns/Widget.appex/hero.png', 'assets/oversized-loose-images', 'oversized-loose-images', undefined, cfg)).toBe(false);

    const now = new Date('2026-12-03T12:00:00Z');
    expect(isIgnoreFindingExpired(cfg.ignore.findings[0]!, now)).toBe(false);
    expect(isIgnoreFindingExpired(cfg.ignore.findings[1]!, now)).toBe(true);
  });

  it('edits config cleanly via set/enable/disable/category/ignore-tag/unignore-tag', () => {
    const editDir = path.join(tmpDir, 'editor');
    fs.mkdirSync(editDir, { recursive: true });

    const r1 = disableRuleInConfig('binary/swift-reflection-metadata', { cwd: editDir });
    expect(r1.created).toBe(true);
    expect(r1.config.rules?.['binary/swift-reflection-metadata']).toBe('off');

    enableRuleInConfig('binary/swift-reflection-metadata', 'warn', { cwd: editDir });
    setRuleSeverityInConfig('assets/oversized-loose-images', 'error', { cwd: editDir });
    setPillarSeverityInConfig('Duplication', 'error', { cwd: editDir });
    addIgnoredTagInConfig('fonts', { cwd: editDir });
    addIgnoredTagInConfig('audio', { cwd: editDir });
    removeIgnoredTagInConfig('fonts', { cwd: editDir });

    const reloaded = loadConfig({ cwd: editDir });
    expect(reloaded.rules['binary/swift-reflection-metadata']).toBe('warn');
    expect(reloaded.rules['assets/oversized-loose-images']).toBe('error');
    expect(reloaded.pillars.Duplication).toBe('error');
    expect(reloaded.ignore.tags).toEqual(['audio']);
  });
});
