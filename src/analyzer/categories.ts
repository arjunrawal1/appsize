import {
  CATEGORY_LABELS,
  type CategorySummary,
  type FileCategory,
  type FileEntryReport,
} from '../types.js';

export function summarizeCategories(
  files: FileEntryReport[],
  totalDownloadBase: number,
  totalInstallBase: number
): CategorySummary[] {
  const map = new Map<FileCategory, { compressed: number; uncompressed: number; count: number }>();

  for (const file of files) {
    const cur = map.get(file.category) ?? { compressed: 0, uncompressed: 0, count: 0 };
    cur.compressed += file.compressedSize;
    cur.uncompressed += file.uncompressedSize;
    cur.count += 1;
    map.set(file.category, cur);
  }

  const downloadDenom = Math.max(1, totalDownloadBase);
  const installDenom = Math.max(1, totalInstallBase);

  return Array.from(map.entries())
    .map(([category, stats]) => ({
      category,
      label: CATEGORY_LABELS[category],
      compressedSize: stats.compressed,
      uncompressedSize: stats.uncompressed,
      fileCount: stats.count,
      percentOfDownload: Number(((stats.compressed / downloadDenom) * 100).toFixed(2)),
      percentOfInstall: Number(((stats.uncompressed / installDenom) * 100).toFixed(2)),
    }))
    .sort(
      (a, b) =>
        b.compressedSize - a.compressedSize ||
        b.uncompressedSize - a.uncompressedSize ||
        a.category.localeCompare(b.category)
    );
}
