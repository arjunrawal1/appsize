import {
  parseBudgetBytes,
  parseBudgetIncrease,
  type ResolvedAppsizeConfig,
} from '../config/index.js';
import { sortFindingsDeterministically } from '../engine/runner.js';
import { formatBytes, formatSignedBytes } from '../reporters/format.js';
import {
  CATEGORY_LABELS,
  SCHEMA_VERSION,
  TOOL_VERSION,
  type BudgetEvaluation,
  type BudgetViolation,
  type BundleAnalysis,
  type BundleDiff,
  type CategoryDiff,
  type FileCategory,
  type FileDiffEntry,
  type Platform,
  type SizeBudgetOptions,
  type SkippedCheck,
} from '../types.js';

function pctChange(base: number, delta: number): number {
  if (base === 0) return delta === 0 ? 0 : 100;
  return Number(((delta / base) * 100).toFixed(2));
}

export function resolveEffectiveBudgets(
  platform: Platform,
  config: ResolvedAppsizeConfig | undefined,
  cliOverrides: SizeBudgetOptions = {}
): SizeBudgetOptions {
  const result: SizeBudgetOptions = {};
  const b = config?.budgets;
  const plat = b?.platforms?.[platform];

  const maxDl = plat?.maxDownloadSize ?? b?.maxDownloadSize;
  if (maxDl !== undefined) {
    result.maxSizeBytes = parseBudgetBytes(maxDl, 'budgets.maxDownloadSize');
  }

  const maxIn = plat?.maxInstallSize ?? b?.maxInstallSize;
  if (maxIn !== undefined) {
    result.maxInstallSizeBytes = parseBudgetBytes(maxIn, 'budgets.maxInstallSize');
  }

  const maxInc = plat?.maxIncrease ?? b?.maxIncrease;
  if (maxInc !== undefined) {
    const parsed = parseBudgetIncrease(maxInc, 'budgets.maxIncrease');
    if (parsed.kind === 'bytes') {
      result.maxIncreaseBytes = parsed.value;
    } else {
      result.maxIncreasePercent = parsed.value;
    }
  }

  const maxIncPct = plat?.maxIncreasePercent ?? b?.maxIncreasePercent;
  if (maxIncPct !== undefined) {
    result.maxIncreasePercent = maxIncPct;
  }

  const maxInInc = plat?.maxInstallIncrease ?? b?.maxInstallIncrease;
  if (maxInInc !== undefined) {
    const parsed = parseBudgetIncrease(maxInInc, 'budgets.maxInstallIncrease');
    if (parsed.kind === 'bytes') {
      result.maxInstallIncreaseBytes = parsed.value;
    } else {
      result.maxInstallIncreasePercent = parsed.value;
    }
  }

  const minScore = plat?.minScore ?? b?.minScore;
  if (minScore !== undefined) {
    result.minScore = minScore;
  }

  if (b?.categories) {
    result.categoryBudgets = b.categories;
  }

  if (config?.failOn) {
    result.failOn = config.failOn;
  }

  // Apply explicit CLI overrides
  if (cliOverrides.maxSizeBytes !== undefined) result.maxSizeBytes = cliOverrides.maxSizeBytes;
  if (cliOverrides.maxInstallSizeBytes !== undefined) {
    result.maxInstallSizeBytes = cliOverrides.maxInstallSizeBytes;
  }
  if (cliOverrides.maxIncreaseBytes !== undefined) {
    result.maxIncreaseBytes = cliOverrides.maxIncreaseBytes;
  }
  if (cliOverrides.maxIncreasePercent !== undefined) {
    result.maxIncreasePercent = cliOverrides.maxIncreasePercent;
  }
  if (cliOverrides.maxInstallIncreaseBytes !== undefined) {
    result.maxInstallIncreaseBytes = cliOverrides.maxInstallIncreaseBytes;
  }
  if (cliOverrides.maxInstallIncreasePercent !== undefined) {
    result.maxInstallIncreasePercent = cliOverrides.maxInstallIncreasePercent;
  }
  if (cliOverrides.minScore !== undefined) result.minScore = cliOverrides.minScore;
  if (cliOverrides.failOn !== undefined) result.failOn = cliOverrides.failOn;
  if (cliOverrides.categoryBudgets !== undefined) {
    result.categoryBudgets = cliOverrides.categoryBudgets;
  }

  return result;
}

function evaluateCommonGates(
  analysis: BundleAnalysis,
  budgets: SizeBudgetOptions | undefined,
  violations: BudgetViolation[]
): void {
  if (!budgets) return;

  if (budgets.maxSizeBytes !== undefined && analysis.sizes.downloadSize > budgets.maxSizeBytes) {
    violations.push({
      rule: 'max-size',
      limit: budgets.maxSizeBytes,
      actual: analysis.sizes.downloadSize,
      message: `Download size ${formatBytes(analysis.sizes.downloadSize)} exceeds --max-size limit of ${formatBytes(budgets.maxSizeBytes)}`,
    });
  }

  if (
    budgets.maxInstallSizeBytes !== undefined &&
    analysis.sizes.installSize > budgets.maxInstallSizeBytes
  ) {
    violations.push({
      rule: 'max-install-size',
      limit: budgets.maxInstallSizeBytes,
      actual: analysis.sizes.installSize,
      message: `Install size ${formatBytes(analysis.sizes.installSize)} exceeds --max-install-size limit of ${formatBytes(budgets.maxInstallSizeBytes)}`,
    });
  }

  if (budgets.minScore !== undefined) {
    if (analysis.audit.score === null) {
      violations.push({
        rule: 'min-score',
        limit: budgets.minScore,
        actual: 0,
        message: `Cannot satisfy --min-score ${budgets.minScore} because headline score was omitted`,
      });
    } else if (analysis.audit.score < budgets.minScore) {
      violations.push({
        rule: 'min-score',
        limit: budgets.minScore,
        actual: analysis.audit.score,
        message: `Size Health Score ${analysis.audit.score}/100 is below --min-score threshold of ${budgets.minScore}`,
      });
    }
  }

  if (budgets.categoryBudgets) {
    const catMap = new Map(analysis.categories.map((c) => [c.category, c]));
    const sortedCats = Object.keys(budgets.categoryBudgets).sort() as FileCategory[];
    for (const cat of sortedCats) {
      const catBudget = budgets.categoryBudgets[cat];
      if (!catBudget) continue;
      const actual = catMap.get(cat);
      const actualDl = actual?.compressedSize ?? 0;
      const actualIn = actual?.uncompressedSize ?? 0;

      if (catBudget.maxDownloadSize !== undefined) {
        const limit = parseBudgetBytes(catBudget.maxDownloadSize, `budgets.categories.${cat}.maxDownloadSize`);
        if (actualDl > limit) {
          violations.push({
            rule: 'category-max-size',
            scope: cat,
            limit,
            actual: actualDl,
            message: `Category "${cat}" download size ${formatBytes(actualDl)} exceeds limit of ${formatBytes(limit)}`,
          });
        }
      }

      if (catBudget.maxInstallSize !== undefined) {
        const limit = parseBudgetBytes(catBudget.maxInstallSize, `budgets.categories.${cat}.maxInstallSize`);
        if (actualIn > limit) {
          violations.push({
            rule: 'category-max-install-size',
            scope: cat,
            limit,
            actual: actualIn,
            message: `Category "${cat}" install size ${formatBytes(actualIn)} exceeds limit of ${formatBytes(limit)}`,
          });
        }
      }
    }
  }

  if (budgets.failOn && budgets.failOn !== 'none') {
    const activeErrors = analysis.audit.summary.errorCount;
    const activeWarnings = analysis.audit.summary.warningCount;
    if (budgets.failOn === 'error' && activeErrors > 0) {
      violations.push({
        rule: 'fail-on',
        limit: 0,
        actual: activeErrors,
        message: `Found ${activeErrors} blocking error finding${activeErrors === 1 ? '' : 's'} (--fail-on error)`,
      });
    } else if (budgets.failOn === 'warning' && activeErrors + activeWarnings > 0) {
      const total = activeErrors + activeWarnings;
      violations.push({
        rule: 'fail-on',
        limit: 0,
        actual: total,
        message: `Found ${total} blocking finding${total === 1 ? '' : 's'} (${activeErrors} error, ${activeWarnings} warning) (--fail-on warning)`,
      });
    }
  }
}

export function evaluateInspectBudget(
  analysis: BundleAnalysis,
  budgets?: SizeBudgetOptions
): BudgetEvaluation {
  const violations: BudgetViolation[] = [];
  evaluateCommonGates(analysis, budgets, violations);
  return {
    passed: violations.length === 0,
    violations,
  };
}

export function diffAnalyses(
  base: BundleAnalysis,
  head: BundleAnalysis,
  budgets?: SizeBudgetOptions
): BundleDiff {
  const startedAt = performance.now();

  const archiveDelta = head.sizes.archiveSize - base.sizes.archiveSize;
  const downloadDelta = head.sizes.downloadSize - base.sizes.downloadSize;
  const installDelta = head.sizes.installSize - base.sizes.installSize;
  const uncompressedDelta = head.sizes.totalUncompressedSize - base.sizes.totalUncompressedSize;
  const fileCountDelta = head.fileCount - base.fileCount;
  const healthDelta =
    head.audit.score !== null && base.audit.score !== null
      ? head.audit.score - base.audit.score
      : null;

  const downloadDeltaPercent = pctChange(base.sizes.downloadSize, downloadDelta);
  const installDeltaPercent = pctChange(base.sizes.installSize, installDelta);

  // Category deltas
  const baseCatMap = new Map(base.categories.map((c) => [c.category, c]));
  const headCatMap = new Map(head.categories.map((c) => [c.category, c]));
  const allCats = new Set<FileCategory>([...baseCatMap.keys(), ...headCatMap.keys()]);

  const categories: CategoryDiff[] = Array.from(allCats)
    .map((cat) => {
      const b = baseCatMap.get(cat);
      const h = headCatMap.get(cat);
      const baseDl = b?.compressedSize ?? 0;
      const headDl = h?.compressedSize ?? 0;
      const dlDelta = headDl - baseDl;
      const baseIn = b?.uncompressedSize ?? 0;
      const headIn = h?.uncompressedSize ?? 0;
      return {
        category: cat,
        label: CATEGORY_LABELS[cat],
        baseDownload: baseDl,
        headDownload: headDl,
        downloadDelta: dlDelta,
        downloadDeltaPercent: pctChange(baseDl, dlDelta),
        baseInstall: baseIn,
        headInstall: headIn,
        installDelta: headIn - baseIn,
      };
    })
    .sort(
      (a, b) =>
        Math.abs(b.downloadDelta) - Math.abs(a.downloadDelta) ||
        b.headDownload - a.headDownload ||
        a.category.localeCompare(b.category)
    );

  // File-level deltas
  const baseFiles = new Map(base.files.map((f) => [f.path, f]));
  const headFiles = new Map(head.files.map((f) => [f.path, f]));

  const addedFiles: FileDiffEntry[] = [];
  const removedFiles: FileDiffEntry[] = [];
  const grownFiles: FileDiffEntry[] = [];
  const shrunkFiles: FileDiffEntry[] = [];

  for (const [filePath, hf] of headFiles.entries()) {
    const bf = baseFiles.get(filePath);
    if (!bf) {
      addedFiles.push({
        path: filePath,
        category: hf.category,
        status: 'added',
        baseCompressed: 0,
        headCompressed: hf.compressedSize,
        compressedDelta: hf.compressedSize,
        baseUncompressed: 0,
        headUncompressed: hf.uncompressedSize,
        uncompressedDelta: hf.uncompressedSize,
      });
    } else {
      const cDelta = hf.compressedSize - bf.compressedSize;
      const uDelta = hf.uncompressedSize - bf.uncompressedSize;
      if (cDelta > 0 || (cDelta === 0 && uDelta > 0)) {
        grownFiles.push({
          path: filePath,
          category: hf.category,
          status: 'grown',
          baseCompressed: bf.compressedSize,
          headCompressed: hf.compressedSize,
          compressedDelta: cDelta,
          baseUncompressed: bf.uncompressedSize,
          headUncompressed: hf.uncompressedSize,
          uncompressedDelta: uDelta,
        });
      } else if (cDelta < 0 || (cDelta === 0 && uDelta < 0)) {
        shrunkFiles.push({
          path: filePath,
          category: hf.category,
          status: 'shrunk',
          baseCompressed: bf.compressedSize,
          headCompressed: hf.compressedSize,
          compressedDelta: cDelta,
          baseUncompressed: bf.uncompressedSize,
          headUncompressed: hf.uncompressedSize,
          uncompressedDelta: uDelta,
        });
      }
    }
  }

  for (const [filePath, bf] of baseFiles.entries()) {
    if (!headFiles.has(filePath)) {
      removedFiles.push({
        path: filePath,
        category: bf.category,
        status: 'removed',
        baseCompressed: bf.compressedSize,
        headCompressed: 0,
        compressedDelta: -bf.compressedSize,
        baseUncompressed: bf.uncompressedSize,
        headUncompressed: 0,
        uncompressedDelta: -bf.uncompressedSize,
      });
    }
  }

  addedFiles.sort(
    (a, b) =>
      b.compressedDelta - a.compressedDelta ||
      b.uncompressedDelta - a.uncompressedDelta ||
      a.path.localeCompare(b.path)
  );
  removedFiles.sort(
    (a, b) =>
      a.compressedDelta - b.compressedDelta ||
      a.uncompressedDelta - b.uncompressedDelta ||
      a.path.localeCompare(b.path)
  );
  grownFiles.sort(
    (a, b) =>
      b.compressedDelta - a.compressedDelta ||
      b.uncompressedDelta - a.uncompressedDelta ||
      a.path.localeCompare(b.path)
  );
  shrunkFiles.sort(
    (a, b) =>
      a.compressedDelta - b.compressedDelta ||
      a.uncompressedDelta - b.uncompressedDelta ||
      a.path.localeCompare(b.path)
  );

  // Audit finding changes keyed by stable id
  const baseIds = new Set(base.audit.findings.map((f) => f.id));
  const headIds = new Set(head.audit.findings.map((f) => f.id));
  const newFindings = sortFindingsDeterministically(
    head.audit.findings.filter((f) => !baseIds.has(f.id))
  );
  const resolvedFindings = sortFindingsDeterministically(
    base.audit.findings.filter((f) => !headIds.has(f.id))
  );

  // Budget evaluation
  const violations: BudgetViolation[] = [];
  evaluateCommonGates(head, budgets, violations);

  if (budgets?.maxIncreaseBytes !== undefined && downloadDelta > budgets.maxIncreaseBytes) {
    violations.push({
      rule: 'max-increase-bytes',
      limit: budgets.maxIncreaseBytes,
      actual: downloadDelta,
      message: `Download size increase ${formatSignedBytes(downloadDelta)} exceeds --max-increase limit of +${formatBytes(budgets.maxIncreaseBytes)}`,
    });
  }
  if (
    budgets?.maxIncreasePercent !== undefined &&
    downloadDeltaPercent > budgets.maxIncreasePercent
  ) {
    violations.push({
      rule: 'max-increase-percent',
      limit: budgets.maxIncreasePercent,
      actual: downloadDeltaPercent,
      message: `Download size increase +${downloadDeltaPercent.toFixed(2)}% exceeds --max-increase limit of +${budgets.maxIncreasePercent}%`,
    });
  }
  if (
    budgets?.maxInstallIncreaseBytes !== undefined &&
    installDelta > budgets.maxInstallIncreaseBytes
  ) {
    violations.push({
      rule: 'max-install-increase-bytes',
      limit: budgets.maxInstallIncreaseBytes,
      actual: installDelta,
      message: `Install size increase ${formatSignedBytes(installDelta)} exceeds --max-install-increase limit of +${formatBytes(budgets.maxInstallIncreaseBytes)}`,
    });
  }
  if (
    budgets?.maxInstallIncreasePercent !== undefined &&
    installDeltaPercent > budgets.maxInstallIncreasePercent
  ) {
    violations.push({
      rule: 'max-install-increase-percent',
      limit: budgets.maxInstallIncreasePercent,
      actual: installDeltaPercent,
      message: `Install size increase +${installDeltaPercent.toFixed(2)}% exceeds --max-install-increase limit of +${budgets.maxInstallIncreasePercent}%`,
    });
  }

  // Per-category increase budgets
  if (budgets?.categoryBudgets) {
    const catDiffMap = new Map(categories.map((c) => [c.category, c]));
    const sortedCats = Object.keys(budgets.categoryBudgets).sort() as FileCategory[];
    for (const cat of sortedCats) {
      const cb = budgets.categoryBudgets[cat];
      const diffEntry = catDiffMap.get(cat);
      if (!cb || !diffEntry) continue;

      if (cb.maxIncrease !== undefined) {
        const parsed = parseBudgetIncrease(cb.maxIncrease, `budgets.categories.${cat}.maxIncrease`);
        if (parsed.kind === 'bytes' && diffEntry.downloadDelta > parsed.value) {
          violations.push({
            rule: 'category-max-increase',
            scope: cat,
            limit: parsed.value,
            actual: diffEntry.downloadDelta,
            message: `Category "${cat}" download increase ${formatSignedBytes(diffEntry.downloadDelta)} exceeds limit of +${formatBytes(parsed.value)}`,
          });
        } else if (parsed.kind === 'percent' && diffEntry.downloadDeltaPercent > parsed.value) {
          violations.push({
            rule: 'category-max-increase-percent',
            scope: cat,
            limit: parsed.value,
            actual: diffEntry.downloadDeltaPercent,
            message: `Category "${cat}" download increase +${diffEntry.downloadDeltaPercent.toFixed(2)}% exceeds limit of +${parsed.value}%`,
          });
        }
      }
      if (cb.maxIncreasePercent !== undefined && diffEntry.downloadDeltaPercent > cb.maxIncreasePercent) {
        violations.push({
          rule: 'category-max-increase-percent',
          scope: cat,
          limit: cb.maxIncreasePercent,
          actual: diffEntry.downloadDeltaPercent,
          message: `Category "${cat}" download increase +${diffEntry.downloadDeltaPercent.toFixed(2)}% exceeds limit of +${cb.maxIncreasePercent}%`,
        });
      }
    }
  }

  const combinedSkipped: SkippedCheck[] = [...base.skippedChecks, ...head.skippedChecks].sort(
    (a, b) =>
      a.check.localeCompare(b.check) ||
      (a.path ?? '').localeCompare(b.path ?? '') ||
      a.reason.localeCompare(b.reason)
  );
  const elapsedMilliseconds = Math.max(0, Math.round(performance.now() - startedAt));

  return {
    schemaVersion: SCHEMA_VERSION,
    ok: true,
    command: 'diff',
    toolVersion: TOOL_VERSION,
    complete: base.complete && head.complete,
    skippedChecks: combinedSkipped,
    elapsedMilliseconds,
    error: null,
    base: {
      fileName: base.fileName,
      inputPath: base.inputPath,
      platform: base.platform,
      format: base.format,
      sizes: base.sizes,
      fileCount: base.fileCount,
      healthScore: base.audit.score,
      healthBand: base.audit.band,
      healthGrade: base.audit.grade,
    },
    head: {
      fileName: head.fileName,
      inputPath: head.inputPath,
      platform: head.platform,
      format: head.format,
      sizes: head.sizes,
      fileCount: head.fileCount,
      healthScore: head.audit.score,
      healthBand: head.audit.band,
      healthGrade: head.audit.grade,
    },
    deltas: {
      archiveSize: archiveDelta,
      archiveSizePercent: pctChange(base.sizes.archiveSize, archiveDelta),
      downloadSize: downloadDelta,
      downloadSizePercent: downloadDeltaPercent,
      installSize: installDelta,
      installSizePercent: installDeltaPercent,
      totalUncompressedSize: uncompressedDelta,
      totalUncompressedSizePercent: pctChange(base.sizes.totalUncompressedSize, uncompressedDelta),
      fileCount: fileCountDelta,
      healthScore: healthDelta,
    },
    categories,
    addedFiles,
    removedFiles,
    grownFiles,
    shrunkFiles,
    renamedFiles: [],
    newFindings,
    resolvedFindings,
    headAnalysis: head,
    budget: {
      passed: violations.length === 0,
      violations,
    },
  };
}
