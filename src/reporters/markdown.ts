import type { BundleDiff, FileDiffEntry } from '../types.js';
import { formatBytes, formatSignedBytes, formatSignedPercent } from './format.js';

export const STICKY_COMMENT_MARKER = '<!-- appsize-pr-comment -->';

export function getStickyCommentMarker(commentId?: string): string {
  if (!commentId) return STICKY_COMMENT_MARKER;
  return `<!-- appsize-pr-comment:${commentId} -->`;
}

function deltaIndicator(bytes: number): string {
  if (bytes > 0) return '🔺';
  if (bytes < 0) return '🟢';
  return '➖';
}

function escapeMd(text: string): string {
  return text.replace(/\|/g, '\\|').replace(/`/g, '\\`');
}

function renderFileTable(items: FileDiffEntry[], limit: number): string[] {
  const rows: string[] = [
    '| File | Category | Base | Head | Delta |',
    '| :--- | :--- | ---: | ---: | ---: |',
  ];
  for (const item of items.slice(0, limit)) {
    rows.push(
      `| \`${escapeMd(item.path)}\` | ${item.category} | ${formatBytes(item.baseCompressed)} | ${formatBytes(item.headCompressed)} | **${formatSignedBytes(item.compressedDelta)}** |`
    );
  }
  return rows;
}

export function renderDiffMarkdown(diff: BundleDiff, topN = 10, commentId?: string): string {
  const lines: string[] = [getStickyCommentMarker(commentId)];

  const statusBadge = diff.budget.passed
    ? 'Passed'
    : `Failed (${diff.budget.violations.length} budget breach${diff.budget.violations.length === 1 ? '' : 'es'})`;

  lines.push(`## appsize Report — ${diff.head.platform.toUpperCase()} (${diff.head.format})`);
  lines.push('');

  if (!diff.budget.passed) {
    lines.push('> **Size Budget Exceeded**');
    for (const v of diff.budget.violations) {
      lines.push(`> - ${v.message}`);
    }
    lines.push('');
  }

  const baseScoreStr =
    diff.base.healthScore !== null
      ? `${diff.base.healthScore}/100 (${diff.base.healthBand ?? diff.base.healthGrade ?? ''})`
      : 'Omitted';
  const headScoreStr =
    diff.head.healthScore !== null
      ? `**${diff.head.healthScore}/100 (${diff.head.healthBand ?? diff.head.healthGrade ?? ''})**`
      : 'Omitted';
  const deltaScoreStr =
    diff.deltas.healthScore !== null
      ? `${diff.deltas.healthScore >= 0 ? '+' : ''}${diff.deltas.healthScore} pts`
      : '—';

  lines.push('| Metric | Base | Head | Delta |');
  lines.push('| :--- | ---: | ---: | ---: |');
  lines.push(
    `| **Download Size** | ${formatBytes(diff.base.sizes.downloadSize)} | **${formatBytes(diff.head.sizes.downloadSize)}** | ${deltaIndicator(diff.deltas.downloadSize)} **${formatSignedBytes(diff.deltas.downloadSize)}** (${formatSignedPercent(diff.deltas.downloadSizePercent)}) |`
  );
  lines.push(
    `| **Install Size** | ${formatBytes(diff.base.sizes.installSize)} | **${formatBytes(diff.head.sizes.installSize)}** | ${deltaIndicator(diff.deltas.installSize)} ${formatSignedBytes(diff.deltas.installSize)} (${formatSignedPercent(diff.deltas.installSizePercent)}) |`
  );
  lines.push(
    `| **Archive Size** | ${formatBytes(diff.base.sizes.archiveSize)} | ${formatBytes(diff.head.sizes.archiveSize)} | ${formatSignedBytes(diff.deltas.archiveSize)} (${formatSignedPercent(diff.deltas.archiveSizePercent)}) |`
  );
  lines.push(`| **Health Score** | ${baseScoreStr} | ${headScoreStr} | ${deltaScoreStr} |`);
  lines.push(`| **Budget Status** | — | — | **${statusBadge}** |`);

  const nonZeroCats = diff.categories.filter((c) => c.baseDownload > 0 || c.headDownload > 0);
  if (nonZeroCats.length > 0) {
    lines.push('');
    lines.push('### Category Breakdown');
    lines.push('');
    lines.push('| Category | Base | Head | Delta |');
    lines.push('| :--- | ---: | ---: | ---: |');
    for (const cat of nonZeroCats) {
      lines.push(
        `| ${cat.label} | ${formatBytes(cat.baseDownload)} | ${formatBytes(cat.headDownload)} | ${formatSignedBytes(cat.downloadDelta)} (${formatSignedPercent(cat.downloadDeltaPercent)}) |`
      );
    }
  }

  const topChanged: FileDiffEntry[] = [
    ...diff.addedFiles,
    ...diff.grownFiles,
    ...diff.shrunkFiles,
    ...diff.removedFiles,
  ].sort(
    (a, b) =>
      Math.abs(b.compressedDelta) - Math.abs(a.compressedDelta) || a.path.localeCompare(b.path)
  );

  if (topChanged.length > 0) {
    lines.push('');
    lines.push(
      `### Top Changed Files (showing ${Math.min(topN, topChanged.length)} of ${topChanged.length})`
    );
    lines.push('');
    lines.push(...renderFileTable(topChanged, topN));
  }

  const findings = diff.headAnalysis.audit.findings;
  if (findings.length > 0 || diff.newFindings.length > 0) {
    lines.push('');
    lines.push(
      `<details><summary>Optimization Tips — ${findings.length} finding${findings.length === 1 ? '' : 's'} (reclaimable: ~${formatBytes(diff.headAnalysis.audit.summary.reclaimableDownloadBytes)})</summary>`
    );
    lines.push('');
    if (diff.newFindings.length > 0) {
      lines.push('#### New Regressions Introduced in This PR');
      for (const f of diff.newFindings) {
        lines.push(
          `- **[${f.severity.toUpperCase()}] ${f.title}** (\`${f.ruleId}\`, ~${formatBytes(f.netReclaimableDownloadBytes)} reclaimable) — ${f.fix.summary}`
        );
      }
      lines.push('');
    }
    lines.push('#### All Active Recommendations');
    for (const f of findings) {
      lines.push(
        `- **[${f.severity.toUpperCase()}] ${f.title}** (\`${f.ruleId}\`, ~${formatBytes(f.netReclaimableDownloadBytes)} download / ~${formatBytes(f.netReclaimableInstallBytes)} install)`
      );
      lines.push(`  - *Fix:* ${f.fix.summary}`);
    }
    lines.push('');
    lines.push('</details>');
  }

  lines.push('');
  lines.push('<sub>Generated by <a href="https://github.com/arjunrawal1/appsize">appsize</a></sub>');
  return lines.join('\n');
}
