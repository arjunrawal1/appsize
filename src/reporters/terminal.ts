import type {
  AuditSeverity,
  BudgetEvaluation,
  BundleAnalysis,
  BundleDiff,
  FileDiffEntry,
} from '../types.js';
import {
  createColorizer,
  formatBytes,
  formatSignedBytes,
  formatSignedPercent,
  type Colorizer,
} from './format.js';

export interface TerminalReportOptions {
  color?: boolean;
  top?: number;
  budget?: BudgetEvaluation;
}

function padRight(str: string, width: number): string {
  return str.length >= width ? str : str + ' '.repeat(width - str.length);
}

function padLeft(str: string, width: number): string {
  return str.length >= width ? str : ' '.repeat(width - str.length) + str;
}

function truncatePath(p: string, maxLen: number): string {
  if (p.length <= maxLen) return p;
  return '...' + p.slice(p.length - maxLen + 3);
}

function severityTag(sev: AuditSeverity, c: Colorizer): string {
  switch (sev) {
    case 'critical':
      return c.red(c.bold('[CRITICAL]'));
    case 'high':
      return c.red('[HIGH]    ');
    case 'medium':
      return c.yellow('[MEDIUM]  ');
    case 'low':
      return c.cyan('[LOW]     ');
    case 'info':
      return c.gray('[INFO]    ');
  }
}

function renderBar(pct: number, width: number, c: Colorizer): string {
  const filled = Math.max(0, Math.min(width, Math.round((pct / 100) * width)));
  return c.cyan('█'.repeat(filled)) + c.gray('░'.repeat(width - filled));
}

function formatScoreBadge(score: number, grade: string, c: Colorizer): string {
  const label = `${score}/100 (Grade ${grade})`;
  if (score >= 85) return c.green(c.bold(label));
  if (score >= 65) return c.yellow(c.bold(label));
  return c.red(c.bold(label));
}

function colorDelta(bytes: number, text: string, c: Colorizer): string {
  if (bytes > 0) return c.red(text);
  if (bytes < 0) return c.green(text);
  return c.gray(text);
}

export function renderInspectTerminal(
  analysis: BundleAnalysis,
  options: TerminalReportOptions = {}
): string {
  const useColor = options.color ?? (Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);
  const c = createColorizer(useColor);
  const topN = options.top ?? 10;
  const lines: string[] = [];

  const title = analysis.ios?.appName
    ? `${analysis.ios.appName} (${analysis.fileName})`
    : analysis.fileName;

  lines.push('');
  lines.push(c.bold(`appsize inspect — ${title}`));
  lines.push(c.gray('─'.repeat(76)));

  const metaParts: string[] = [
    `Platform: ${analysis.platform.toUpperCase()} (${analysis.format})`,
    `Files: ${analysis.fileCount.toLocaleString()}`,
  ];
  if (analysis.ios?.bundleId) metaParts.push(`Bundle ID: ${analysis.ios.bundleId}`);
  if (analysis.ios?.version) {
    const ver = analysis.ios.buildNumber
      ? `${analysis.ios.version} (${analysis.ios.buildNumber})`
      : analysis.ios.version;
    metaParts.push(`Version: ${ver}`);
  }
  if (analysis.ios?.minOsVersion) metaParts.push(`Min iOS: ${analysis.ios.minOsVersion}`);
  if (analysis.android?.primaryAbi) metaParts.push(`Primary ABI: ${analysis.android.primaryAbi}`);
  lines.push(c.dim(metaParts.join('  •  ')));
  lines.push('');

  // Key metrics
  const dlLabel =
    analysis.platform === 'ios'
      ? 'Est. Download (arm64)'
      : analysis.format === 'aab'
        ? `Est. Download (${analysis.android?.primaryAbi ?? 'split'})`
        : 'Download (APK)';
  const inLabel =
    analysis.platform === 'ios' ? 'Est. Install (arm64)' : 'Est. Install';

  lines.push(
    `  ${padRight(dlLabel, 24)} ${c.bold(padLeft(formatBytes(analysis.sizes.downloadSize), 12))}` +
      `    ${padRight('Archive Size', 18)} ${padLeft(formatBytes(analysis.sizes.archiveSize), 12)}`
  );
  lines.push(
    `  ${padRight(inLabel, 24)} ${c.bold(padLeft(formatBytes(analysis.sizes.installSize), 12))}` +
      `    ${padRight('Health Score', 18)} ${formatScoreBadge(analysis.audit.score, analysis.audit.grade, c)}`
  );
  if (analysis.audit.totalReclaimableBytes > 0) {
    lines.push(
      `  ${padRight('Reclaimable Savings', 24)} ${c.green(
        c.bold(padLeft(formatBytes(analysis.audit.totalReclaimableBytes), 12))
      )}` +
        c.dim(` (${formatBytes(analysis.audit.totalReclaimableInstallBytes)} install)`)
    );
  }

  // Category breakdown
  lines.push('');
  lines.push(c.bold('Category Breakdown'));
  lines.push(
    c.dim(
      `  ${padRight('Category', 26)} ${padLeft('Download', 11)} ${padLeft('Install', 11)} ${padLeft('Share', 7)}  Distribution`
    )
  );
  for (const cat of analysis.categories) {
    lines.push(
      `  ${padRight(cat.label, 26)} ${padLeft(formatBytes(cat.compressedSize), 11)} ${padLeft(
        formatBytes(cat.uncompressedSize),
        11
      )} ${padLeft(`${cat.percentOfDownload.toFixed(1)}%`, 7)}  ${renderBar(cat.percentOfDownload, 16, c)}`
    );
  }

  // Platform specifics
  if (analysis.ios) {
    const { binaries, frameworks, extensions, assetsCars } = analysis.ios;
    if (binaries.length > 0) {
      lines.push('');
      lines.push(c.bold('Mach-O Binaries'));
      for (const bin of binaries.slice(0, 8)) {
        const archList = bin.architectures
          .map((a) => (a.isSimulatorOrLegacy ? c.red(a.arch) : a.arch))
          .join(', ');
        const flags: string[] = [];
        if (bin.architectures.some((a) => a.isUnstripped)) flags.push(c.yellow('unstripped'));
        if (bin.architectures.some((a) => a.hasBitcode)) flags.push(c.red('bitcode'));
        const swiftBytes = bin.architectures[0]?.swiftMetadataSize ?? 0;
        if (swiftBytes > 0) flags.push(`swift-meta: ${formatBytes(swiftBytes)}`);
        lines.push(
          `  ${padRight(truncatePath(bin.path, 38), 38)} ${padLeft(formatBytes(bin.compressedSize), 10)}  [${archList}]${flags.length ? `  ${flags.join(', ')}` : ''}`
        );
      }
    }
    if (assetsCars.length > 0) {
      lines.push('');
      lines.push(c.bold('Asset Catalogs (Assets.car)'));
      for (const car of assetsCars.slice(0, 5)) {
        const detail = car.bomValid
          ? `${car.blockCount} blocks, ${car.renditionCount} renditions${car.namedAssets.length ? `, ${car.namedAssets.length} named assets` : ''}`
          : car.parseNote ?? 'unparsed';
        lines.push(
          `  ${padRight(truncatePath(car.path, 38), 38)} ${padLeft(formatBytes(car.compressedSize), 10)}  ${c.dim(detail)}`
        );
      }
    }
    if (frameworks.length > 0 || extensions.length > 0) {
      lines.push('');
      lines.push(
        c.dim(
          `  Embedded: ${frameworks.length} framework(s), ${extensions.length} app extension(s), ${analysis.ios.localizations.length} locale(s)`
        )
      );
    }
  }

  if (analysis.android) {
    const a = analysis.android;
    lines.push('');
    lines.push(c.bold('Android Structure'));
    lines.push(
      `  DEX Bytecode: ${a.multidexCount} file(s), ${a.totalDexMethods.toLocaleString()} methods, ${a.totalDexStrings.toLocaleString()} strings, ${a.totalDexClasses.toLocaleString()} classes`
    );
    if (a.abis.length > 0) {
      const abiSummary = a.abis
        .map((abi) => `${abi.abi}: ${formatBytes(abi.compressedSize)} (${abi.libCount})`)
        .join('  |  ');
      lines.push(`  Native ABIs:  ${abiSummary}`);
    }
    lines.push(
      `  Buckets:      res/ ${formatBytes(a.res.compressed)}  •  assets/ ${formatBytes(a.assets.compressed)}  •  resources.arsc ${formatBytes(a.resourcesArsc.compressed)}  •  kotlin/ ${formatBytes(a.kotlin.compressed)}  •  META-INF/ ${formatBytes(a.metaInf.compressed)}`
    );
  }

  // Top files
  const topFiles = analysis.files.slice(0, topN);
  if (topFiles.length > 0) {
    lines.push('');
    lines.push(c.bold(`Top ${topFiles.length} Largest Files`));
    lines.push(c.dim(`  ${padRight('Path', 48)} ${padLeft('Download', 11)} ${padLeft('Install', 11)}`));
    for (const f of topFiles) {
      lines.push(
        `  ${padRight(truncatePath(f.path, 48), 48)} ${padLeft(formatBytes(f.compressedSize), 11)} ${padLeft(formatBytes(f.uncompressedSize), 11)}`
      );
    }
  }

  // Audit findings
  lines.push('');
  lines.push(c.bold(`Optimization Audit (${analysis.audit.findings.length} finding${analysis.audit.findings.length === 1 ? '' : 's'})`));
  if (analysis.audit.findings.length === 0) {
    lines.push(`  ${c.green('✓ No bundle size issues detected.')}`);
  } else {
    for (const f of analysis.audit.findings) {
      lines.push(
        `  ${severityTag(f.severity, c)} ${c.bold(f.title)} ${c.green(`(save ~${formatBytes(f.reclaimableBytes)})`)}`
      );
      lines.push(`             ${c.dim('Fix:')} ${f.recommendation}`);
    }
  }

  if (options.budget) {
    lines.push('');
    if (options.budget.passed) {
      lines.push(c.green(c.bold('✓ Size budget check passed.')));
    } else {
      lines.push(c.red(c.bold('✗ Size budget check failed:')));
      for (const v of options.budget.violations) {
        lines.push(`  ${c.red('•')} ${v.message}`);
      }
    }
  }

  lines.push('');
  return lines.join('\n');
}

export function renderDiffTerminal(
  diff: BundleDiff,
  options: TerminalReportOptions = {}
): string {
  const useColor = options.color ?? (Boolean(process.stdout.isTTY) && !process.env.NO_COLOR);
  const c = createColorizer(useColor);
  const topN = options.top ?? 10;
  const lines: string[] = [];

  lines.push('');
  lines.push(c.bold(`appsize diff — ${diff.base.fileName} → ${diff.head.fileName}`));
  lines.push(c.gray('─'.repeat(76)));

  const row = (label: string, baseVal: number, headVal: number, delta: number, pct: number): string => {
    const deltaStr = `${formatSignedBytes(delta)} (${formatSignedPercent(pct)})`;
    return `  ${padRight(label, 22)} ${padLeft(formatBytes(baseVal), 11)}  →  ${padLeft(
      formatBytes(headVal),
      11
    )}   ${colorDelta(delta, deltaStr, c)}`;
  };

  lines.push(
    row(
      'Download Size',
      diff.base.sizes.downloadSize,
      diff.head.sizes.downloadSize,
      diff.deltas.downloadSize,
      diff.deltas.downloadSizePercent
    )
  );
  lines.push(
    row(
      'Install Size',
      diff.base.sizes.installSize,
      diff.head.sizes.installSize,
      diff.deltas.installSize,
      diff.deltas.installSizePercent
    )
  );
  lines.push(
    row(
      'Archive Size',
      diff.base.sizes.archiveSize,
      diff.head.sizes.archiveSize,
      diff.deltas.archiveSize,
      diff.deltas.archiveSizePercent
    )
  );
  lines.push(
    `  ${padRight('Health Score', 22)} ${padLeft(`${diff.base.healthScore}/100`, 11)}  →  ${padLeft(
      `${diff.head.healthScore}/100`,
      11
    )}   ${colorDelta(-diff.deltas.healthScore, `${diff.deltas.healthScore >= 0 ? '+' : ''}${diff.deltas.healthScore} pts`, c)}`
  );

  // Category deltas
  lines.push('');
  lines.push(c.bold('Category Deltas'));
  lines.push(
    c.dim(
      `  ${padRight('Category', 26)} ${padLeft('Base', 11)} ${padLeft('Head', 11)} ${padLeft('Delta', 12)}`
    )
  );
  for (const cat of diff.categories) {
    if (cat.baseDownload === 0 && cat.headDownload === 0) continue;
    lines.push(
      `  ${padRight(cat.label, 26)} ${padLeft(formatBytes(cat.baseDownload), 11)} ${padLeft(
        formatBytes(cat.headDownload),
        11
      )} ${colorDelta(cat.downloadDelta, padLeft(formatSignedBytes(cat.downloadDelta), 12), c)}`
    );
  }

  // Top file changes
  const renderChanges = (title: string, items: FileDiffEntry[]): void => {
    if (items.length === 0) return;
    lines.push('');
    lines.push(c.bold(`${title} (top ${Math.min(items.length, topN)} of ${items.length})`));
    for (const item of items.slice(0, topN)) {
      lines.push(
        `  ${padRight(truncatePath(item.path, 52), 52)} ${colorDelta(
          item.compressedDelta,
          padLeft(formatSignedBytes(item.compressedDelta), 12),
          c
        )}`
      );
    }
  };

  renderChanges('Added Files', diff.addedFiles);
  renderChanges('Grown Files', diff.grownFiles);
  renderChanges('Shrunk Files', diff.shrunkFiles);
  renderChanges('Removed Files', diff.removedFiles);

  if (diff.newFindings.length > 0) {
    lines.push('');
    lines.push(c.bold(`New Optimization Warnings (${diff.newFindings.length})`));
    for (const f of diff.newFindings) {
      lines.push(
        `  ${severityTag(f.severity, c)} ${f.title} ${c.green(`(save ~${formatBytes(f.reclaimableBytes)})`)}`
      );
    }
  }

  if (diff.resolvedFindings.length > 0) {
    lines.push('');
    lines.push(c.green(c.bold(`Resolved Warnings (${diff.resolvedFindings.length})`)));
    for (const f of diff.resolvedFindings) {
      lines.push(`  ${c.green('✓')} ${f.title}`);
    }
  }

  lines.push('');
  if (diff.budget.passed) {
    lines.push(c.green(c.bold('✓ Size budget check passed.')));
  } else {
    lines.push(c.red(c.bold('✗ Size budget check failed:')));
    for (const v of diff.budget.violations) {
      lines.push(`  ${c.red('•')} ${v.message}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}
