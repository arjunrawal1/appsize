import type { BundleDiff, FileDiffEntry } from '../types.js';
import { formatBytes, formatSignedBytes, formatSignedPercent } from './format.js';

export const STICKY_COMMENT_MARKER = '<!-- appsize-pr-comment -->';

export function getStickyCommentMarker(commentId?: string): string {
  if (!commentId) return STICKY_COMMENT_MARKER;
  return `<!-- appsize-pr-comment:${commentId} -->`;
}

export interface MarkdownRenderOptions {
  top?: number;
  commentId?: string;
  artifactName?: string;
  maxFindings?: number;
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

export function renderDiffMarkdown(
  diff: BundleDiff,
  topNOrOptions: number | MarkdownRenderOptions = 10,
  commentIdArg?: string
): string {
  const opts: MarkdownRenderOptions =
    typeof topNOrOptions === 'number'
      ? { top: topNOrOptions, commentId: commentIdArg }
      : topNOrOptions;

  const topN = opts.top ?? 10;
  const commentId = opts.commentId;
  const maxFindings = opts.maxFindings ?? 10;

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

  const reclaimDl = diff.headAnalysis.audit.summary.reclaimableDownloadBytes;
  const reclaimIn = diff.headAnalysis.audit.summary.reclaimableInstallBytes;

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
  lines.push(
    `| **Reclaimable Savings** | — | ${formatBytes(reclaimDl)} dl / ${formatBytes(reclaimIn)} inst | — |`
  );
  lines.push(`| **Budget Status** | — | — | **${statusBadge}** |`);

  if (diff.newFindings.length > 0) {
    lines.push('');
    lines.push(`### New Regressions Introduced (${diff.newFindings.length})`);
    lines.push('');
    for (const f of diff.newFindings.slice(0, maxFindings)) {
      const filePreview =
        f.files.length > 0
          ? `: ${f.files
              .slice(0, 3)
              .map((file) => `\`${escapeMd(file.path)}\``)
              .join(', ')}${f.files.length > 3 ? ` +${f.files.length - 3} more` : ''}`
          : '';
      lines.push(
        `- **[${f.severity.toUpperCase()}] ${f.title}** (\`${f.ruleId}\`, ~${formatBytes(f.netReclaimableDownloadBytes)} download reclaimable${filePreview}) — ${f.fix.summary}`
      );
    }
  }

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

  if (diff.renamedFiles.length > 0) {
    lines.push('');
    lines.push(
      `### Renamed / Moved Files (${diff.renamedFiles.length} identical by SHA-256)`
    );
    lines.push('');
    lines.push('| From | To | Size |');
    lines.push('| :--- | :--- | ---: |');
    for (const r of diff.renamedFiles.slice(0, topN)) {
      lines.push(
        `| \`${escapeMd(r.fromPath)}\` | \`${escapeMd(r.toPath)}\` | ${formatBytes(r.compressedSize)} |`
      );
    }
  }

  if (diff.assetsCarDiff.length > 0) {
    lines.push('');
    lines.push(
      `### Top Changed Assets.car Renditions (showing ${Math.min(topN, diff.assetsCarDiff.length)} of ${diff.assetsCarDiff.length})`
    );
    lines.push('');
    lines.push('| Asset | Status | Base | Head | Delta |');
    lines.push('| :--- | :--- | ---: | ---: | ---: |');
    for (const r of diff.assetsCarDiff.slice(0, topN)) {
      const label = `${r.name}${r.scale ? `@${r.scale}x` : ''}`;
      lines.push(
        `| \`${escapeMd(label)}\` | ${r.status} | ${formatBytes(r.baseBytes)} | ${formatBytes(r.headBytes)} | **${formatSignedBytes(r.deltaBytes)}** |`
      );
    }
  }

  if (diff.frameworkDiff.length > 0) {
    lines.push('');
    lines.push(`### Framework Changes (${diff.frameworkDiff.length})`);
    lines.push('');
    lines.push('| Framework | Status | Base | Head | Delta |');
    lines.push('| :--- | :--- | ---: | ---: | ---: |');
    for (const fw of diff.frameworkDiff.slice(0, topN)) {
      lines.push(
        `| \`${escapeMd(fw.path)}\` | ${fw.status} | ${formatBytes(fw.baseDownload)} | ${formatBytes(fw.headDownload)} | **${formatSignedBytes(fw.downloadDelta)}** |`
      );
    }
  }

  if (diff.dexPackageDiff.length > 0) {
    lines.push('');
    lines.push(
      `### Top Changed DEX Packages (showing ${Math.min(topN, diff.dexPackageDiff.length)} of ${diff.dexPackageDiff.length})`
    );
    lines.push('');
    lines.push('| Package | Status | Methods Delta | Base | Head | Delta |');
    lines.push('| :--- | :--- | ---: | ---: | ---: | ---: |');
    for (const pkg of diff.dexPackageDiff.slice(0, topN)) {
      const mDelta = `${pkg.methodCountDelta >= 0 ? '+' : ''}${pkg.methodCountDelta}`;
      lines.push(
        `| \`${escapeMd(pkg.packageName)}\` | ${pkg.status} | ${mDelta} | ${formatBytes(pkg.baseBytes)} | ${formatBytes(pkg.headBytes)} | **${formatSignedBytes(pkg.deltaBytes)}** |`
      );
    }
  }

  if (diff.abiDiff.length > 0) {
    lines.push('');
    lines.push('### Native ABI Changes');
    lines.push('');
    lines.push('| ABI | Status | Libs | Base | Head | Delta |');
    lines.push('| :--- | :--- | ---: | ---: | ---: | ---: |');
    for (const abi of diff.abiDiff) {
      lines.push(
        `| \`${escapeMd(abi.abi)}\` | ${abi.status} | ${abi.baseLibCount} → ${abi.headLibCount} | ${formatBytes(abi.baseDownload)} | ${formatBytes(abi.headDownload)} | **${formatSignedBytes(abi.downloadDelta)}** |`
      );
    }
  }

  const findings = diff.headAnalysis.audit.findings;
  if (findings.length > 0 || diff.newFindings.length > 0 || diff.resolvedFindings.length > 0) {
    lines.push('');
    lines.push(
      `<details><summary>Optimization Tips — ${findings.length} active finding${findings.length === 1 ? '' : 's'} (reclaimable: ~${formatBytes(reclaimDl)})</summary>`
    );
    lines.push('');
    if (diff.resolvedFindings.length > 0) {
      lines.push(`#### Resolved Findings (${diff.resolvedFindings.length})`);
      for (const f of diff.resolvedFindings) {
        lines.push(`- ~~${f.title}~~ (\`${f.ruleId}\`)`);
      }
      lines.push('');
    }
    if (findings.length > 0) {
      lines.push('#### All Active Recommendations');
      for (const f of findings.slice(0, maxFindings)) {
        lines.push(
          `- **[${f.severity.toUpperCase()}] ${f.title}** (\`${f.ruleId}\`, ~${formatBytes(f.netReclaimableDownloadBytes)} download / ~${formatBytes(f.netReclaimableInstallBytes)} install)`
        );
        lines.push(`  - *Fix:* ${f.fix.summary}`);
      }
      if (findings.length > maxFindings) {
        lines.push(`- *… and ${findings.length - maxFindings} more finding(s).*`);
      }
    }
    lines.push('');
    lines.push('</details>');
  }

  if (opts.artifactName) {
    lines.push('');
    lines.push(
      `Interactive HTML treemap uploaded as workflow artifact \`${escapeMd(opts.artifactName)}\`.`
    );
  }

  lines.push('');
  lines.push('<sub>Generated by <a href="https://github.com/arjunrawal1/appsize">appsize</a></sub>');
  return lines.join('\n');
}
