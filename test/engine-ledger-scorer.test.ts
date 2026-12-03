import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { analyzeBundle } from '../src/analyzer/inspect.js';
import { loadConfig } from '../src/config/index.js';
import {
  ByteOwnershipLedger,
  computeHealthScore,
  DEFAULT_REGISTRY,
} from '../src/engine/index.js';
import type { FileEntryReport, Finding } from '../src/types.js';
import { createSyntheticIpa } from './helpers/fixtures.js';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'appsize-engine-'));

afterAll(() => {
  fs.rmSync(tmpDir, { recursive: true, force: true });
});

function collectAllKeys(obj: unknown, prefix = '', out: string[] = []): string[] {
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) {
      collectAllKeys(obj[i], `${prefix}[${i}]`, out);
    }
    return out;
  }
  if (obj && typeof obj === 'object') {
    for (const [k, v] of Object.entries(obj)) {
      const full = prefix ? `${prefix}.${k}` : k;
      out.push(k);
      collectAllKeys(v, full, out);
    }
  }
  return out;
}

describe('4-tier ByteOwnershipLedger', () => {
  it('prevents lower tiers from double-counting files claimed at Tier 1', () => {
    const files: FileEntryReport[] = [
      { path: 'PlugIns/Widget.appex/hero.png', compressedSize: 100_000, uncompressedSize: 100_000, category: 'extensions' },
      { path: 'hero.png', compressedSize: 100_000, uncompressedSize: 100_000, category: 'assets' },
    ];
    const ledger = new ByteOwnershipLedger(files, 200_000, 200_000);

    // Tier 1 removes duplicate copy in extension
    const t1 = ledger.claim('duplication/duplicate-files', 1, [
      { filePath: 'PlugIns/Widget.appex/hero.png', downloadBytes: 100_000, installBytes: 100_000 },
    ]);
    expect(t1.netDownloadBytes).toBe(100_000);
    expect(ledger.isWholeFileClaimed('PlugIns/Widget.appex/hero.png')).toBe(true);

    // Tier 4 tries to claim compression savings on BOTH copies
    const t4 = ledger.claim('assets/oversized-loose-images', 4, [
      { filePath: 'PlugIns/Widget.appex/hero.png', region: 'transform:img', downloadBytes: 55_000, installBytes: 55_000 },
      { filePath: 'hero.png', region: 'transform:img', downloadBytes: 55_000, installBytes: 55_000 },
    ]);
    expect(t4.grossDownloadBytes).toBe(110_000);
    expect(t4.netDownloadBytes).toBe(55_000);
    expect(ledger.totalClaimedDownloadBytes).toBe(155_000);
    expect(ledger.totalClaimedDownloadBytes).toBeLessThanOrEqual(200_000);
  });

  it('allows disjoint Tier 3 regions on the same binary without double-counting the same region', () => {
    const files: FileEntryReport[] = [
      { path: 'DemoApp', compressedSize: 100_000, uncompressedSize: 200_000, category: 'executable' },
    ];
    const ledger = new ByteOwnershipLedger(files, 100_000, 200_000);

    const llvm = ledger.claim('binary/embedded-bitcode', 3, [
      { filePath: 'DemoApp', region: 'macho:__LLVM', downloadBytes: 30_000, installBytes: 60_000 },
    ]);
    const symtab = ledger.claim('binary/unstripped-macho', 3, [
      { filePath: 'DemoApp', region: 'macho:LC_SYMTAB', downloadBytes: 25_000, installBytes: 50_000 },
    ]);
    const dupSymtab = ledger.claim('binary/unstripped-macho', 3, [
      { filePath: 'DemoApp', region: 'macho:LC_SYMTAB', downloadBytes: 25_000, installBytes: 50_000 },
    ]);

    expect(llvm.netDownloadBytes).toBe(30_000);
    expect(symtab.netDownloadBytes).toBe(25_000);
    expect(dupSymtab.netDownloadBytes).toBe(0);
    expect(ledger.totalClaimedDownloadBytes).toBe(55_000);
  });
});

describe('RuleRegistry & Calibrated Scorer', () => {
  it('resolves rules by full ID, short name, and legacy alias', () => {
    expect(DEFAULT_REGISTRY.resolve('binary/unstripped-macho')?.meta.id).toBe('binary/unstripped-macho');
    expect(DEFAULT_REGISTRY.resolve('unstripped-macho')?.meta.id).toBe('binary/unstripped-macho');
    expect(DEFAULT_REGISTRY.resolve('oversized-images')?.meta.id).toBe('assets/oversized-loose-images');
    expect(DEFAULT_REGISTRY.resolve('duplicate-frameworks')?.meta.id).toBe(
      'duplication/duplicate-frameworks-in-extensions'
    );
    expect(DEFAULT_REGISTRY.getAll().length).toBeGreaterThanOrEqual(13);
  });

  it('tracks acceptedPoints anti-gaming and computes top-3 fix projection', () => {
    const makeFinding = (
      id: string,
      pillar: Finding['pillar'],
      netDl: number,
      accepted = false
    ): Finding => ({
      id,
      ruleId: id,
      fingerprint: 'abcdef123456',
      pillar,
      severity: 'error',
      confidence: 'high',
      scored: true,
      structural: false,
      title: id,
      description: id,
      grossReclaimableDownloadBytes: netDl,
      grossReclaimableInstallBytes: netDl,
      netReclaimableDownloadBytes: netDl,
      netReclaimableInstallBytes: netDl,
      headlinePoints: 0,
      evidence: {},
      fix: { kind: 'packaging', summary: 'fix', steps: ['step'] },
      docs: 'https://example.com',
      tags: [],
      files: [],
      ...(accepted ? { accepted: true, acceptedReason: 'acknowledged' } : {}),
    });

    const f1 = makeFinding('binary/unstripped-macho', 'Binary', 500_000, true);
    const f2 = makeFinding('packaging/debug-artifacts', 'Packaging', 400_000, false);

    const res = computeHealthScore({
      allFindings: [f1, f2],
      downloadSize: 2_000_000,
      scoreOmittedReason: null,
    });

    expect(res.score).not.toBeNull();
    expect(res.acceptedPoints).toBeGreaterThan(0);
    expect(res.projected).not.toBeNull();
    expect(res.projected!.after).toEqual(['packaging/debug-artifacts']);
    expect(res.projected!.value).toBeGreaterThan(res.score!);
  });

  it('emits schemaVersion 1 JSON with zero underscore keys and time-bounded ignore.findings', () => {
    const ipa = createSyntheticIpa(path.join(tmpDir, 'bloated.ipa'), { bloated: true });
    const cfgPath = path.join(tmpDir, 'appsize.config.json');
    fs.writeFileSync(
      cfgPath,
      JSON.stringify({
        ignore: {
          findings: [
            {
              id: 'binary/swift-reflection-metadata',
              reason: 'Needed for Mirror serializer',
              expires: '2029-01-01',
            },
            {
              id: 'packaging/debug-artifacts',
              reason: 'Old temporary exception',
              expires: '2021-01-01',
            },
          ],
        },
      })
    );

    const config = loadConfig({ configPath: cfgPath });
    const report = analyzeBundle(ipa, {
      config,
      now: new Date('2026-12-03T12:00:00Z'),
    });

    expect(report.schemaVersion).toBe(1);
    expect(report.ok).toBe(true);
    expect(report.command).toBe('inspect');
    expect(report.complete).toBe(true);
    expect(report.error).toBeNull();

    // Accepted finding is excluded from default findings, tracked in acceptedFindings, and holds acceptedPoints
    expect(report.audit.findings.some((f) => f.ruleId === 'binary/swift-reflection-metadata')).toBe(false);
    expect(report.audit.acceptedFindings.some((f) => f.ruleId === 'binary/swift-reflection-metadata')).toBe(true);
    expect(report.audit.acceptedPoints).toBeGreaterThan(0);

    // Expired ignore is NOT accepted and appears in expiredIgnores
    expect(report.audit.findings.some((f) => f.ruleId === 'packaging/debug-artifacts')).toBe(true);
    expect(report.audit.expiredIgnores).toHaveLength(1);
    expect(report.audit.expiredIgnores[0]!.id).toBe('packaging/debug-artifacts');

    // Zero underscore keys anywhere in serialized JSON
    const parsed = JSON.parse(JSON.stringify(report));
    const underscoreKeys = collectAllKeys(parsed).filter((k) => k.includes('_'));
    expect(underscoreKeys).toEqual([]);
  });
});
