import fs from 'node:fs';
import { openBundleReader, type BundleReader } from '../archive/reader.js';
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
  type AbiDiffEntry,
  type AssetsCarDiffEntry,
  type BudgetEvaluation,
  type BudgetViolation,
  type BundleAnalysis,
  type BundleDiff,
  type CategoryDiff,
  type DexPackageDiffEntry,
  type FileCategory,
  type FileDiffEntry,
  type FileEntryReport,
  type Finding,
  type FrameworkDiffEntry,
  type Platform,
  type RenamedFileDiffEntry,
  type SizeBudgetOptions,
  type SkippedCheck,
} from '../types.js';

export interface DiffOptions {
  detectRenames?: boolean;
}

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

function tryOpenLazyReader(analysis: BundleAnalysis): BundleReader | null {
  if (!analysis.inputPath || analysis.inputPath.toLowerCase().endsWith('.json')) {
    return null;
  }
  if (!fs.existsSync(analysis.inputPath)) {
    return null;
  }
  try {
    return openBundleReader(analysis.inputPath);
  } catch {
    return null;
  }
}

function resolveReaderEntryHash(
  reader: BundleReader,
  analysis: BundleAnalysis,
  relPath: string
): string | undefined {
  const candidates = [relPath];
  if (analysis.ios?.appBundlePath) {
    const prefix = analysis.ios.appBundlePath.replace(/\/+$/, '');
    candidates.unshift(`${prefix}/${relPath}`);
  }
  for (const candidate of candidates) {
    if (reader.hasEntry(candidate)) {
      try {
        return reader.hashEntry(candidate);
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

function pairRenamedFiles(
  base: BundleAnalysis,
  head: BundleAnalysis,
  baseFiles: Map<string, FileEntryReport>,
  headFiles: Map<string, FileEntryReport>,
  removedFiles: FileDiffEntry[],
  addedFiles: FileDiffEntry[]
): RenamedFileDiffEntry[] {
  if (removedFiles.length === 0 || addedFiles.length === 0) {
    return [];
  }

  const removedBySize = new Map<number, FileDiffEntry[]>();
  for (const r of removedFiles) {
    if (r.baseUncompressed <= 0) continue;
    const arr = removedBySize.get(r.baseUncompressed) ?? [];
    arr.push(r);
    removedBySize.set(r.baseUncompressed, arr);
  }

  const addedBySize = new Map<number, FileDiffEntry[]>();
  for (const a of addedFiles) {
    if (a.headUncompressed <= 0) continue;
    if (!removedBySize.has(a.headUncompressed)) continue;
    const arr = addedBySize.get(a.headUncompressed) ?? [];
    arr.push(a);
    addedBySize.set(a.headUncompressed, arr);
  }

  if (addedBySize.size === 0) {
    return [];
  }

  const readers: { base: BundleReader | null; head: BundleReader | null } = {
    base: null,
    head: null,
  };
  let baseReaderTried = false;
  let headReaderTried = false;

  const getHash = (
    side: 'base' | 'head',
    filePath: string
  ): string | undefined => {
    const entry = side === 'base' ? baseFiles.get(filePath) : headFiles.get(filePath);
    if (entry?.sha256) return entry.sha256;

    if (side === 'base') {
      if (!baseReaderTried) {
        baseReaderTried = true;
        readers.base = tryOpenLazyReader(base);
      }
      if (!readers.base) return undefined;
      const digest = resolveReaderEntryHash(readers.base, base, filePath);
      if (digest && entry) entry.sha256 = digest;
      return digest;
    }

    if (!headReaderTried) {
      headReaderTried = true;
      readers.head = tryOpenLazyReader(head);
    }
    if (!readers.head) return undefined;
    const digest = resolveReaderEntryHash(readers.head, head, filePath);
    if (digest && entry) entry.sha256 = digest;
    return digest;
  };

  const renamed: RenamedFileDiffEntry[] = [];
  const pairedRemoved = new Set<string>();
  const pairedAdded = new Set<string>();

  try {
    const candidateSizes = Array.from(addedBySize.keys()).sort((a, b) => b - a);
    for (const size of candidateSizes) {
      const remGroup = [...(removedBySize.get(size) ?? [])].sort((a, b) =>
        a.path.localeCompare(b.path)
      );
      const addGroup = [...(addedBySize.get(size) ?? [])].sort((a, b) =>
        a.path.localeCompare(b.path)
      );

      const remByHash = new Map<string, FileDiffEntry[]>();
      for (const rem of remGroup) {
        const digest = getHash('base', rem.path);
        if (!digest) continue;
        const arr = remByHash.get(digest) ?? [];
        arr.push(rem);
        remByHash.set(digest, arr);
      }

      if (remByHash.size === 0) continue;

      for (const add of addGroup) {
        const digest = getHash('head', add.path);
        if (!digest) continue;
        const queue = remByHash.get(digest);
        if (!queue || queue.length === 0) continue;

        const match = queue.shift()!;
        pairedRemoved.add(match.path);
        pairedAdded.add(add.path);
        renamed.push({
          fromPath: match.path,
          toPath: add.path,
          category: add.category,
          sha256: digest,
          compressedSize: add.headCompressed,
          uncompressedSize: add.headUncompressed,
        });
      }
    }
  } finally {
    readers.base?.close();
    readers.head?.close();
  }

  if (renamed.length > 0) {
    for (let i = removedFiles.length - 1; i >= 0; i--) {
      if (pairedRemoved.has(removedFiles[i]!.path)) {
        removedFiles.splice(i, 1);
      }
    }
    for (let i = addedFiles.length - 1; i >= 0; i--) {
      if (pairedAdded.has(addedFiles[i]!.path)) {
        addedFiles.splice(i, 1);
      }
    }
  }

  renamed.sort(
    (a, b) =>
      b.compressedSize - a.compressedSize ||
      b.uncompressedSize - a.uncompressedSize ||
      a.fromPath.localeCompare(b.fromPath) ||
      a.toPath.localeCompare(b.toPath)
  );
  return renamed;
}

function diffAssetsCars(base: BundleAnalysis, head: BundleAnalysis): AssetsCarDiffEntry[] {
  const baseCars = base.ios?.assetsCars ?? [];
  const headCars = head.ios?.assetsCars ?? [];
  if (baseCars.length === 0 && headCars.length === 0) return [];

  interface RenditionSlot {
    catalogPath: string;
    name: string;
    scale?: number;
    idiom?: string;
    appearance?: string;
    bytes: number;
    detail?: string;
  }

  const indexRenditions = (cars: typeof baseCars): Map<string, RenditionSlot> => {
    const map = new Map<string, RenditionSlot>();
    for (const car of cars) {
      if (!car.bomValid) continue;
      for (const r of car.namedAssets) {
        const key = `${car.path}::${r.name}::${r.scale ?? 1}::${r.idiom ?? 'universal'}::${r.appearance ?? 'any'}`;
        const existing = map.get(key);
        const bytes = r.size ?? 0;
        const detailParts = [r.pixelFormat?.trim(), r.encoding].filter(Boolean);
        if (existing) {
          existing.bytes += bytes;
        } else {
          map.set(key, {
            catalogPath: car.path,
            name: r.name,
            ...(r.scale !== undefined ? { scale: r.scale } : {}),
            ...(r.idiom !== undefined ? { idiom: r.idiom } : {}),
            ...(r.appearance !== undefined ? { appearance: r.appearance } : {}),
            bytes,
            ...(detailParts.length > 0 ? { detail: detailParts.join('/') } : {}),
          });
        }
      }
    }
    return map;
  };

  const baseMap = indexRenditions(baseCars);
  const headMap = indexRenditions(headCars);
  const allKeys = new Set<string>([...baseMap.keys(), ...headMap.keys()]);
  const out: AssetsCarDiffEntry[] = [];

  for (const key of allKeys) {
    const b = baseMap.get(key);
    const h = headMap.get(key);
    const baseBytes = b?.bytes ?? 0;
    const headBytes = h?.bytes ?? 0;
    const delta = headBytes - baseBytes;
    if (b && h && delta === 0) continue;

    const ref = h ?? b!;
    const status: AssetsCarDiffEntry['status'] = !b
      ? 'added'
      : !h
        ? 'removed'
        : delta > 0
          ? 'grown'
          : 'shrunk';

    out.push({
      catalogPath: ref.catalogPath,
      name: ref.name,
      ...(ref.scale !== undefined ? { scale: ref.scale } : {}),
      ...(ref.idiom !== undefined ? { idiom: ref.idiom } : {}),
      ...(ref.appearance !== undefined ? { appearance: ref.appearance } : {}),
      status,
      baseBytes,
      headBytes,
      deltaBytes: delta,
      ...(ref.detail ? { detail: ref.detail } : {}),
    });
  }

  return out
    .sort(
      (a, b) =>
        Math.abs(b.deltaBytes) - Math.abs(a.deltaBytes) ||
        a.catalogPath.localeCompare(b.catalogPath) ||
        a.name.localeCompare(b.name) ||
        (a.scale ?? 0) - (b.scale ?? 0)
    )
    .slice(0, 100);
}

function diffNamedBundles(
  baseList: ReadonlyArray<{ name: string; path: string; compressedSize: number; uncompressedSize: number }>,
  headList: ReadonlyArray<{ name: string; path: string; compressedSize: number; uncompressedSize: number }>
): FrameworkDiffEntry[] {
  if (baseList.length === 0 && headList.length === 0) return [];

  const baseMap = new Map(baseList.map((f) => [f.path, f]));
  const headMap = new Map(headList.map((f) => [f.path, f]));
  const allPaths = new Set<string>([...baseMap.keys(), ...headMap.keys()]);
  const out: FrameworkDiffEntry[] = [];

  for (const p of allPaths) {
    const b = baseMap.get(p);
    const h = headMap.get(p);
    const baseDl = b?.compressedSize ?? 0;
    const headDl = h?.compressedSize ?? 0;
    const dlDelta = headDl - baseDl;
    const baseIn = b?.uncompressedSize ?? 0;
    const headIn = h?.uncompressedSize ?? 0;
    const inDelta = headIn - baseIn;

    if (b && h && dlDelta === 0 && inDelta === 0) continue;

    const ref = h ?? b!;
    const status: FrameworkDiffEntry['status'] = !b
      ? 'added'
      : !h
        ? 'removed'
        : dlDelta > 0 || (dlDelta === 0 && inDelta > 0)
          ? 'grown'
          : 'shrunk';

    out.push({
      name: ref.name,
      path: ref.path,
      status,
      baseDownload: baseDl,
      headDownload: headDl,
      downloadDelta: dlDelta,
      baseInstall: baseIn,
      headInstall: headIn,
      installDelta: inDelta,
    });
  }

  return out.sort(
    (a, b) =>
      Math.abs(b.downloadDelta) - Math.abs(a.downloadDelta) ||
      Math.abs(b.installDelta) - Math.abs(a.installDelta) ||
      a.path.localeCompare(b.path)
  );
}

function diffDexPackages(base: BundleAnalysis, head: BundleAnalysis): DexPackageDiffEntry[] {
  const basePkgs = base.android?.dexPackages ?? [];
  const headPkgs = head.android?.dexPackages ?? [];
  if (basePkgs.length === 0 && headPkgs.length === 0) return [];

  const baseMap = new Map(basePkgs.map((p) => [p.packageName, p]));
  const headMap = new Map(headPkgs.map((p) => [p.packageName, p]));
  const allNames = new Set<string>([...baseMap.keys(), ...headMap.keys()]);
  const out: DexPackageDiffEntry[] = [];

  for (const pkgName of allNames) {
    const b = baseMap.get(pkgName);
    const h = headMap.get(pkgName);
    const baseBytes = b?.estimatedBytes ?? 0;
    const headBytes = h?.estimatedBytes ?? 0;
    const deltaBytes = headBytes - baseBytes;
    const baseMethods = b?.methodCount ?? 0;
    const headMethods = h?.methodCount ?? 0;
    const methodDelta = headMethods - baseMethods;

    if (b && h && deltaBytes === 0 && methodDelta === 0) continue;

    const status: DexPackageDiffEntry['status'] = !b
      ? 'added'
      : !h
        ? 'removed'
        : deltaBytes > 0 || (deltaBytes === 0 && methodDelta > 0)
          ? 'grown'
          : 'shrunk';

    out.push({
      packageName: pkgName,
      status,
      baseBytes,
      headBytes,
      deltaBytes,
      baseMethodCount: baseMethods,
      headMethodCount: headMethods,
      methodCountDelta: methodDelta,
    });
  }

  return out
    .sort(
      (a, b) =>
        Math.abs(b.deltaBytes) - Math.abs(a.deltaBytes) ||
        a.packageName.localeCompare(b.packageName)
    )
    .slice(0, 100);
}

function diffAbis(base: BundleAnalysis, head: BundleAnalysis): AbiDiffEntry[] {
  const baseAbis = base.android?.abis ?? [];
  const headAbis = head.android?.abis ?? [];
  if (baseAbis.length === 0 && headAbis.length === 0) return [];

  const baseMap = new Map(baseAbis.map((a) => [a.abi, a]));
  const headMap = new Map(headAbis.map((a) => [a.abi, a]));
  const allAbis = new Set<string>([...baseMap.keys(), ...headMap.keys()]);
  const out: AbiDiffEntry[] = [];

  for (const abi of allAbis) {
    const b = baseMap.get(abi);
    const h = headMap.get(abi);
    const baseDl = b?.compressedSize ?? 0;
    const headDl = h?.compressedSize ?? 0;
    const dlDelta = headDl - baseDl;
    const baseIn = b?.uncompressedSize ?? 0;
    const headIn = h?.uncompressedSize ?? 0;
    const inDelta = headIn - baseIn;

    if (b && h && dlDelta === 0 && inDelta === 0 && b.libCount === h.libCount) continue;

    const status: AbiDiffEntry['status'] = !b
      ? 'added'
      : !h
        ? 'removed'
        : dlDelta > 0 || (dlDelta === 0 && inDelta > 0)
          ? 'grown'
          : 'shrunk';

    out.push({
      abi,
      status,
      baseDownload: baseDl,
      headDownload: headDl,
      downloadDelta: dlDelta,
      baseInstall: baseIn,
      headInstall: headIn,
      installDelta: inDelta,
      baseLibCount: b?.libCount ?? 0,
      headLibCount: h?.libCount ?? 0,
    });
  }

  return out.sort(
    (a, b) =>
      Math.abs(b.downloadDelta) - Math.abs(a.downloadDelta) ||
      a.abi.localeCompare(b.abi)
  );
}

export function diffAnalyses(
  base: BundleAnalysis,
  head: BundleAnalysis,
  budgets?: SizeBudgetOptions,
  options: DiffOptions = {}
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

  // SHA-256 rename/move pairing (removes matched pairs from addedFiles/removedFiles)
  const renamedFiles =
    options.detectRenames === false
      ? []
      : pairRenamedFiles(base, head, baseFiles, headFiles, removedFiles, addedFiles);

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

  // Deep structural diffs
  const assetsCarDiff = diffAssetsCars(base, head);
  const frameworkDiff = diffNamedBundles(base.ios?.frameworks ?? [], head.ios?.frameworks ?? []);
  const extensionDiff = diffNamedBundles(base.ios?.extensions ?? [], head.ios?.extensions ?? []);
  const dexPackageDiff = diffDexPackages(base, head);
  const abiDiff = diffAbis(base, head);

  // Audit finding changes: brand-new rules plus new offending files added under pre-existing rules
  const baseById = new Map(base.audit.findings.map((f) => [f.id, f]));
  const headIds = new Set(head.audit.findings.map((f) => f.id));
  const renamedToOldPath = new Map(renamedFiles.map((r) => [r.toPath, r.fromPath]));
  const rawNewFindings: Finding[] = [];

  for (const headFinding of head.audit.findings) {
    const baseFinding = baseById.get(headFinding.id);
    if (!baseFinding) {
      rawNewFindings.push(headFinding);
      continue;
    }
    if (headFinding.files.length === 0) continue;

    const basePaths = new Set(baseFinding.files.map((f) => f.path));
    const addedOffendingFiles = headFinding.files.filter((file) => {
      const oldPath = renamedToOldPath.get(file.path);
      return !basePaths.has(file.path) && !(oldPath !== undefined && basePaths.has(oldPath));
    });
    if (addedOffendingFiles.length === 0) continue;

    const addedDl = addedOffendingFiles.reduce((sum, f) => sum + f.downloadBytes, 0);
    const addedInst = addedOffendingFiles.reduce((sum, f) => sum + f.installBytes, 0);
    rawNewFindings.push({
      ...headFinding,
      title: `${headFinding.title} (+${addedOffendingFiles.length} new file${addedOffendingFiles.length === 1 ? '' : 's'})`,
      files: addedOffendingFiles,
      grossReclaimableDownloadBytes: addedDl,
      grossReclaimableInstallBytes: addedInst,
      netReclaimableDownloadBytes:
        headFinding.netReclaimableDownloadBytes > 0
          ? Math.min(addedDl, headFinding.netReclaimableDownloadBytes)
          : 0,
      netReclaimableInstallBytes:
        headFinding.netReclaimableInstallBytes > 0
          ? Math.min(addedInst, headFinding.netReclaimableInstallBytes)
          : 0,
      headlinePoints: Math.max(
        0,
        Number((headFinding.headlinePoints - baseFinding.headlinePoints).toFixed(2))
      ),
    });
  }

  const newFindings = sortFindingsDeterministically(rawNewFindings);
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
    renamedFiles,
    assetsCarDiff,
    frameworkDiff,
    extensionDiff,
    dexPackageDiff,
    abiDiff,
    newFindings,
    resolvedFindings,
    headAnalysis: head,
    budget: {
      passed: violations.length === 0,
      violations,
    },
  };
}
