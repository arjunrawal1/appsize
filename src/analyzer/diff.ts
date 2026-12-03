import { formatBytes, formatSignedBytes } from '../reporters/format.js';
import {
  CATEGORY_LABELS,
  type BudgetEvaluation,
  type BudgetViolation,
  type BundleAnalysis,
  type BundleDiff,
  type CategoryDiff,
  type FileCategory,
  type FileDiffEntry,
  type SizeBudgetOptions,
} from '../types.js';

function pctChange(base: number, delta: number): number {
  if (base === 0) return delta === 0 ? 0 : 100;
  return Number(((delta / base) * 100).toFixed(2));
}

export function evaluateInspectBudget(
  analysis: BundleAnalysis,
  budgets?: SizeBudgetOptions
): BudgetEvaluation {
  const violations: BudgetViolation[] = [];
  if (budgets?.maxSizeBytes !== undefined && analysis.sizes.downloadSize > budgets.maxSizeBytes) {
    violations.push({
      rule: 'max-size',
      limit: budgets.maxSizeBytes,
      actual: analysis.sizes.downloadSize,
      message: `Download size ${formatBytes(analysis.sizes.downloadSize)} exceeds --max-size budget of ${formatBytes(budgets.maxSizeBytes)}`,
    });
  }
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
  const archiveDelta = head.sizes.archiveSize - base.sizes.archiveSize;
  const downloadDelta = head.sizes.downloadSize - base.sizes.downloadSize;
  const installDelta = head.sizes.installSize - base.sizes.installSize;
  const uncompressedDelta = head.sizes.totalUncompressedSize - base.sizes.totalUncompressedSize;
  const fileCountDelta = head.fileCount - base.fileCount;
  const healthDelta = head.audit.score - base.audit.score;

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
    .sort((a, b) => Math.abs(b.downloadDelta) - Math.abs(a.downloadDelta) || b.headDownload - a.headDownload);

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

  addedFiles.sort((a, b) => b.compressedDelta - a.compressedDelta || b.uncompressedDelta - a.uncompressedDelta);
  removedFiles.sort((a, b) => a.compressedDelta - b.compressedDelta || a.uncompressedDelta - b.uncompressedDelta);
  grownFiles.sort((a, b) => b.compressedDelta - a.compressedDelta || b.uncompressedDelta - a.uncompressedDelta);
  shrunkFiles.sort((a, b) => a.compressedDelta - b.compressedDelta || a.uncompressedDelta - b.uncompressedDelta);

  // Audit finding changes
  const baseRuleIds = new Set(base.audit.findings.map((f) => f.rule));
  const headRuleIds = new Set(head.audit.findings.map((f) => f.rule));
  const newFindings = head.audit.findings.filter((f) => !baseRuleIds.has(f.rule));
  const resolvedFindings = base.audit.findings.filter((f) => !headRuleIds.has(f.rule));

  // Budget evaluation
  const violations: BudgetViolation[] = [];
  if (budgets?.maxSizeBytes !== undefined && head.sizes.downloadSize > budgets.maxSizeBytes) {
    violations.push({
      rule: 'max-size',
      limit: budgets.maxSizeBytes,
      actual: head.sizes.downloadSize,
      message: `Download size ${formatBytes(head.sizes.downloadSize)} exceeds --max-size limit of ${formatBytes(budgets.maxSizeBytes)}`,
    });
  }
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

  return {
    base: {
      fileName: base.fileName,
      inputPath: base.inputPath,
      platform: base.platform,
      format: base.format,
      sizes: base.sizes,
      fileCount: base.fileCount,
      healthScore: base.audit.score,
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
    newFindings,
    resolvedFindings,
    headAnalysis: head,
    budget: {
      passed: violations.length === 0,
      violations,
    },
  };
}
