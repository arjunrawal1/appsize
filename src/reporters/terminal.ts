import type { FindingSeverity, Pillar, RuleSeverity } from '../config/types.js';
import type { Rule } from '../engine/types.js';
import type {
  BudgetEvaluation,
  BundleAnalysis,
  BundleDiff,
  FileDiffEntry,
  FileEntryReport,
  Finding,
  ScoreBand,
} from '../types.js';
import {
  createColorizer,
  formatBytes,
  formatSignedBytes,
  formatSignedPercent,
  type Colorizer,
} from './format.js';

export const CODING_AGENT_ENV_VARS = [
  'CURSOR_AGENT',
  'CLAUDECODE',
  'CODEX_CI',
  'AIDER',
  'WINDSURF_AGENT',
] as const;

export function detectCodingAgentEnv(env: NodeJS.ProcessEnv = process.env): string | undefined {
  for (const key of CODING_AGENT_ENV_VARS) {
    const val = env[key];
    if (val !== undefined && val !== '' && val !== '0' && val !== 'false') {
      return key;
    }
  }
  return undefined;
}

export interface TerminalReportOptions {
  color?: boolean;
  top?: number;
  verbose?: boolean;
  quiet?: boolean;
  maxFindings?: number;
  budget?: BudgetEvaluation;
  env?: NodeJS.ProcessEnv;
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

function severitySymbol(sev: FindingSeverity, c: Colorizer): string {
  return sev === 'error' ? c.red(c.bold('✖')) : c.yellow('⚠');
}

function severityLabel(sev: FindingSeverity, c: Colorizer): string {
  return sev === 'error' ? c.red(c.bold('error')) : c.yellow('warn');
}

function renderBar(pct: number, width: number, c: Colorizer): string {
  const filled = Math.max(0, Math.min(width, Math.round((pct / 100) * width)));
  return c.cyan('█'.repeat(filled)) + c.gray('░'.repeat(width - filled));
}

function formatScoreBand(score: number, band: ScoreBand, c: Colorizer): string {
  const label = `${score} / 100 ${band}`;
  if (score >= 90) return c.green(c.bold(label));
  if (score >= 70) return c.yellow(c.bold(label));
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
  const env = options.env ?? process.env;
  const useColor = options.color ?? (Boolean(process.stdout.isTTY) && !env.NO_COLOR);
  const c = createColorizer(useColor);
  const topN = options.top ?? 10;
  const verbose = options.verbose ?? false;
  const quiet = options.quiet ?? false;
  const maxFindings = verbose ? analysis.audit.findings.length : (options.maxFindings ?? 3);

  if (quiet) {
    const scoreText =
      analysis.audit.score !== null && analysis.audit.band !== null
        ? `${analysis.audit.score}/100 ${analysis.audit.band}`
        : 'score omitted';
    const summaryLine =
      `${analysis.fileName}: download ${formatBytes(analysis.sizes.downloadSize)}, ` +
      `install ${formatBytes(analysis.sizes.installSize)}, ` +
      `${scoreText}, ` +
      `${analysis.audit.summary.errorCount} error(s), ${analysis.audit.summary.warningCount} warning(s), ` +
      `reclaimable ${formatBytes(analysis.audit.summary.reclaimableDownloadBytes)}`;
    const lines = [summaryLine];
    if (options.budget && !options.budget.passed) {
      lines.push(c.red('Size budget check failed:'));
      for (const v of options.budget.violations) {
        lines.push(`  • ${v.message}`);
      }
    }
    return `${lines.join('\n')}\n`;
  }

  const lines: string[] = [];

  // 1. Coding-Agent Guidance Header (auto-detected)
  if (detectCodingAgentEnv(env)) {
    lines.push(
      c.dim(
        'Agent guidance: prioritize highest-impact findings by netReclaimableDownloadBytes; run `appsize why <id> <bundle>` for evidence and `appsize inspect <bundle> --json` for structured data.'
      )
    );
  }

  // 2. Scan Confirmation Line
  const metaParts: string[] = [
    analysis.platform === 'ios' ? 'iOS' : 'Android',
    `${analysis.fileCount.toLocaleString()} files`,
  ];
  if (analysis.ios?.bundleId) {
    const ver = analysis.ios.version
      ? analysis.ios.buildNumber
        ? `${analysis.ios.version} (${analysis.ios.buildNumber})`
        : analysis.ios.version
      : undefined;
    metaParts.push(ver ? `${analysis.ios.bundleId} ${ver}` : analysis.ios.bundleId);
  }
  if (analysis.ios?.minOsVersion) metaParts.push(`minOS ${analysis.ios.minOsVersion}`);
  if (analysis.android?.manifest?.packageName) {
    const m = analysis.android.manifest;
    const pkg = m.packageName!;
    const ver = m.versionName
      ? m.versionCode !== undefined
        ? `${m.versionName} (${m.versionCode})`
        : m.versionName
      : undefined;
    metaParts.push(ver ? `${pkg} ${ver}` : pkg);
  }
  if (analysis.android?.manifest?.minSdkVersion !== undefined) {
    metaParts.push(`minSDK ${analysis.android.manifest.minSdkVersion}`);
  }
  if (analysis.android?.primaryAbi) metaParts.push(`ABI ${analysis.android.primaryAbi}`);
  const elapsedSec = (analysis.elapsedMilliseconds / 1000).toFixed(2);
  lines.push(
    `${c.green('✔')} ${c.bold(`Inspected ${analysis.fileName}`)} ${c.dim(`(${metaParts.join(' · ')}) in ${elapsedSec}s`)}`
  );
  lines.push(c.gray('─'.repeat(76)));

  // 3. Headline Size & Score Block
  const dlLabel =
    analysis.platform === 'ios'
      ? 'Thinned Download (arm64)'
      : analysis.format === 'aab'
        ? `Thinned Download (${analysis.android?.primaryAbi ?? 'split'})`
        : 'Download (APK)';
  const inLabel = analysis.platform === 'ios' ? 'Thinned Install (arm64)' : 'Thinned Install';

  const scoreValue =
    analysis.audit.score !== null && analysis.audit.band !== null
      ? formatScoreBand(analysis.audit.score, analysis.audit.band, c)
      : c.dim('Omitted');

  lines.push(
    `  ${padRight(dlLabel, 25)} ${c.bold(padLeft(formatBytes(analysis.sizes.downloadSize), 12))}` +
      `    ${padRight('Raw Archive', 18)} ${padLeft(formatBytes(analysis.sizes.archiveSize), 12)}`
  );
  if (
    analysis.sizes.fairplayOverheadBytes &&
    analysis.sizes.fairplayOverheadBytes > 0 &&
    analysis.sizes.rawDownloadSize !== undefined
  ) {
    lines.push(
      `  ${c.dim(
        `  └ raw thinned: ${formatBytes(analysis.sizes.rawDownloadSize)} + FairPlay __TEXT est.: +${formatBytes(analysis.sizes.fairplayOverheadBytes)}`
      )}`
    );
  }
  lines.push(
    `  ${padRight(inLabel, 25)} ${c.bold(padLeft(formatBytes(analysis.sizes.installSize), 12))}` +
      `    ${padRight('Size Health Score', 18)} ${scoreValue}`
  );
  if (analysis.audit.summary.reclaimableDownloadBytes > 0) {
    lines.push(
      `  ${padRight('Reclaimable Savings', 25)} ${c.green(
        c.bold(padLeft(formatBytes(analysis.audit.summary.reclaimableDownloadBytes), 12))
      )}` + c.dim(` (${formatBytes(analysis.audit.summary.reclaimableInstallBytes)} install)`)
    );
  }

  if (analysis.audit.scoreOmittedReason) {
    lines.push(`  ${c.dim(analysis.audit.scoreOmittedReason)}`);
  } else {
    const pillarLine = analysis.audit.pillars
      .map((p) => `${p.pillar} ${p.score}`)
      .join(' · ');
    lines.push(`  ${c.dim(pillarLine)}`);

    if (analysis.audit.projected && analysis.audit.projected.after.length > 0) {
      const n = analysis.audit.projected.after.length;
      lines.push(
        `  ${c.cyan(
          `Top ${n} fix${n === 1 ? '' : 'es'} bring the score to ${analysis.audit.projected.value} ` +
            `(reclaiming ${formatBytes(analysis.audit.projected.reclaimableDownloadBytes)} download / ${formatBytes(analysis.audit.projected.reclaimableInstallBytes)} install).`
        )}`
      );
    }
    if (analysis.audit.acceptedPoints > 0) {
      lines.push(
        `  ${c.dim(`Accepted findings hold ${analysis.audit.acceptedPoints.toFixed(1)} headline pts.`)}`
      );
    }
  }

  // 4. Category Breakdown Table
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

  // 5. Platform & Framework Highlights
  if (analysis.ios) {
    const { binaries, frameworks, extensions, assetsCars, provisioningProfile } = analysis.ios;
    if (binaries.length > 0) {
      lines.push('');
      lines.push(c.bold('Mach-O Binaries'));
      for (const bin of binaries.slice(0, 8)) {
        const archList = bin.architectures
          .map((a) => {
            const label =
              a.isSimulator && (a.arch === 'arm64' || a.arch === 'arm64e')
                ? `${a.arch}-sim`
                : a.arch;
            return a.isSimulatorOrLegacy ? c.red(label) : label;
          })
          .join(', ');
        const flags: string[] = [];
        if (bin.architectures.some((a) => a.isUnstripped)) flags.push(c.yellow('unstripped'));
        if (bin.architectures.some((a) => a.hasBitcode)) flags.push(c.red('bitcode'));
        if (bin.architectures.some((a) => a.encryption?.isEncrypted)) flags.push(c.dim('encrypted'));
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
          : (car.parseNote ?? 'unparsed');
        lines.push(
          `  ${padRight(truncatePath(car.path, 38), 38)} ${padLeft(formatBytes(car.compressedSize), 10)}  ${c.dim(detail)}`
        );
      }
    }
    if (frameworks.length > 0 || extensions.length > 0 || provisioningProfile) {
      lines.push('');
      const extraParts = [
        `${frameworks.length} framework(s)`,
        `${extensions.length} app extension(s)`,
        `${analysis.ios.localizations.length} locale(s)`,
      ];
      if (provisioningProfile) {
        extraParts.push(`profile: ${provisioningProfile.profileType}`);
      }
      lines.push(c.dim(`  Embedded: ${extraParts.join(', ')}`));
    }
  }

  if (analysis.android) {
    const a = analysis.android;
    lines.push('');
    lines.push(c.bold('Android Structure'));
    lines.push(
      `  DEX Bytecode: ${a.multidexCount} file(s), ${a.totalDexMethods.toLocaleString()} methods, ${a.totalDexStrings.toLocaleString()} strings, ${a.totalDexClasses.toLocaleString()} classes`
    );
    if (a.dexPackages && a.dexPackages.length > 0) {
      const topPkgs = a.dexPackages
        .slice(0, 3)
        .map((p) => `${p.packageName} (${formatBytes(p.estimatedBytes)})`)
        .join(', ');
      lines.push(`  Top DEX Pkgs: ${c.dim(topPkgs)}`);
    }
    if (a.abis.length > 0) {
      const abiSummary = a.abis
        .map((abi) => `${abi.abi}: ${formatBytes(abi.compressedSize)} (${abi.libCount})`)
        .join('  |  ');
      lines.push(`  Native ABIs:  ${abiSummary}`);
    }
    if (a.nativeLibPackaging) {
      const nlp = a.nativeLibPackaging;
      const parts: string[] = [];
      if (nlp.extractNativeLibs !== undefined) {
        parts.push(`extractNativeLibs=${String(nlp.extractNativeLibs)}`);
      }
      parts.push(`${nlp.uncompressedCount} stored / ${nlp.compressedCount} compressed`);
      if (nlp.unaligned16KbCount > 0) {
        parts.push(c.red(`${nlp.unaligned16KbCount} unaligned (< 16 KB)`));
      }
      lines.push(`  Native Libs:  ${parts.join(' · ')}`);
    }
    if (a.bundleConfig) {
      const bc = a.bundleConfig;
      lines.push(
        `  AAB Splits:   ABI=${bc.abiSplitEnabled ? 'on' : c.yellow('off')} · Density=${bc.densitySplitEnabled ? 'on' : c.yellow('off')} · Language=${bc.languageSplitEnabled ? 'on' : c.yellow('off')}`
      );
    }
    lines.push(
      `  Buckets:      res/ ${formatBytes(a.res.compressed)}  •  assets/ ${formatBytes(a.assets.compressed)}  •  resources.arsc ${formatBytes(a.resourcesArsc.compressed)}  •  kotlin/ ${formatBytes(a.kotlin.compressed)}  •  META-INF/ ${formatBytes(a.metaInf.compressed)}`
    );
  }

  if (analysis.reactNative?.detected) {
    const rn = analysis.reactNative;
    lines.push('');
    lines.push(c.bold(rn.isExpo ? 'React Native / Expo Runtime' : 'React Native Runtime'));
    const engines = rn.jsEngines.length > 0 ? rn.jsEngines.join(', ') : 'none detected';
    lines.push(
      `  JS Engine(s): ${rn.hasDualJsEngines ? c.red(engines) : engines}  ·  JS/HBC Share: ${rn.jsBundleSharePercent.toFixed(1)}% (${formatBytes(rn.totalJsBundleDownloadBytes)} dl)`
    );
    if (rn.bundles.length > 0) {
      const bSummary = rn.bundles
        .slice(0, 3)
        .map((b) =>
          b.kind === 'hermes'
            ? `${b.path} (Hermes v${b.hermes?.version ?? '?'}${b.hermes?.hasDebugInfo ? `, debug ${formatBytes(b.hermes.debugInfoBytes)}` : ''})`
            : `${b.path} (${b.isMinified === false ? 'unminified JS' : 'plain JS'})`
        )
        .join(', ');
      lines.push(`  Bundles:      ${bSummary}`);
    }
    if (rn.sourcemaps.length > 0) {
      lines.push(`  Sourcemaps:   ${c.red(`${rn.sourcemaps.length} bundled sourcemap file(s)`)}`);
    }
  }

  if (analysis.flutter?.detected) {
    const fl = analysis.flutter;
    lines.push('');
    lines.push(c.bold('Flutter Runtime'));
    lines.push(
      `  Footprint:    App Snapshot ${formatBytes(fl.appSnapshotDownloadBytes)} · Engine ${formatBytes(fl.engineDownloadBytes)} · flutter_assets ${formatBytes(fl.flutterAssetsDownloadBytes)} (${fl.flutterSharePercent.toFixed(1)}% of download)`
    );
    const flNotes: string[] = [
      `${fl.flutterAssetsFileCount} asset file(s)`,
      `NOTICES.Z ${formatBytes(fl.noticesCompressedBytes)}`,
    ];
    if (fl.shaderCount > 0) flNotes.push(`${fl.shaderCount} shader(s) (${formatBytes(fl.shaderBytes)})`);
    if (fl.nonTreeShakenIconFonts.length > 0) {
      flNotes.push(c.yellow(`${fl.nonTreeShakenIconFonts.length} un-tree-shaken icon font(s)`));
    }
    if (fl.hasUnsplitDebugInfo) {
      flNotes.push(c.yellow(`unsplit debug info ${formatBytes(fl.unsplitDebugInfoBytes)}`));
    }
    lines.push(`  Details:      ${flNotes.join(' · ')}`);
  }

  // 6. Top Largest Files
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

  // 7. Issue Tally & Ranked Findings
  const findings = analysis.audit.findings;
  const shown = findings.slice(0, maxFindings);
  lines.push('');
  lines.push(
    c.bold(
      `Findings (${findings.length} shown of ${analysis.audit.summary.totalFindings}: ` +
        `${analysis.audit.summary.errorCount} error, ${analysis.audit.summary.warningCount} warning` +
        `${analysis.audit.summary.acceptedFindings > 0 ? `, ${analysis.audit.summary.acceptedFindings} accepted` : ''})`
    )
  );

  if (findings.length === 0) {
    lines.push(`  ${c.green('✔ No bundle size issues detected.')}`);
  } else {
    const fileLimit = verbose ? 10 : 3;
    shown.forEach((f, idx) => {
      const rank = idx + 1;
      const acceptedTag = f.accepted ? ` ${c.dim('[accepted]')}` : '';
      const ptsTag = f.headlinePoints > 0 ? c.dim(` (-${f.headlinePoints.toFixed(1)} pts)`) : '';
      lines.push(
        `  ${rank}. ${severitySymbol(f.severity, c)} ${c.bold(f.title)}${acceptedTag} ${c.dim(f.ruleId)}${ptsTag}`
      );
      lines.push(
        `     ${c.green(`Save ${formatBytes(f.netReclaimableDownloadBytes)} download / ${formatBytes(f.netReclaimableInstallBytes)} install`)}`
      );
      if (verbose) {
        lines.push(`     ${c.dim(`ID: ${f.id}  ·  Fingerprint: ${f.fingerprint}  ·  Confidence: ${f.confidence}`)}`);
        lines.push(`     ${f.description}`);
      }
      if (f.files.length > 0) {
        for (const file of f.files.slice(0, fileLimit)) {
          const detail = file.detail ? c.dim(` (${file.detail})`) : '';
          lines.push(`     ${c.dim('•')} ${file.path} ${c.dim(formatBytes(file.downloadBytes))}${detail}`);
        }
        if (f.files.length > fileLimit) {
          lines.push(`     ${c.dim(`… and ${f.files.length - fileLimit} more`)}`);
        }
      }
      lines.push(`     ${c.dim('Fix:')} ${f.fix.summary}`);
      if (verbose && f.fix.steps.length > 0) {
        f.fix.steps.forEach((step, sIdx) => {
          lines.push(`       ${c.dim(`${sIdx + 1}.`)} ${step}`);
        });
      }
    });

    if (findings.length > shown.length) {
      lines.push(
        c.dim(
          `  … ${findings.length - shown.length} more finding(s) hidden. Re-run with --verbose to see all.`
        )
      );
    }
  }

  if (analysis.audit.expiredIgnores.length > 0) {
    lines.push('');
    lines.push(c.yellow(c.bold(`Expired Ignores (${analysis.audit.expiredIgnores.length})`)));
    for (const exp of analysis.audit.expiredIgnores) {
      lines.push(`  ${c.yellow('⚠')} ${exp.id} expired on ${exp.expires} — renew or fix (${exp.reason})`);
    }
  }

  // 8. Skipped Checks (only if complete === false)
  if (!analysis.complete && analysis.skippedChecks.length > 0) {
    lines.push('');
    lines.push(c.yellow(c.bold(`Skipped Checks (${analysis.skippedChecks.length})`)));
    for (const sc of analysis.skippedChecks) {
      const target = sc.path ? ` (${sc.path})` : '';
      lines.push(`  ${c.yellow('•')} ${sc.check}${target}: ${sc.reason}`);
    }
  }

  if (options.budget) {
    lines.push('');
    if (options.budget.passed) {
      lines.push(c.green(c.bold('✔ Size budget check passed.')));
    } else {
      lines.push(c.red(c.bold('✖ Size budget check failed:')));
      for (const v of options.budget.violations) {
        lines.push(`  ${c.red('•')} ${v.message}`);
      }
    }
  }

  // 9. Footer & Next Commands
  lines.push('');
  lines.push(
    c.dim(
      `Next: appsize inspect ${analysis.fileName} --verbose  ·  appsize why 1 ${analysis.fileName}  ·  appsize inspect ${analysis.fileName} --html report.html  ·  appsize rules list`
    )
  );
  lines.push('');
  return lines.join('\n');
}

export function renderDiffTerminal(
  diff: BundleDiff,
  options: TerminalReportOptions = {}
): string {
  const env = options.env ?? process.env;
  const useColor = options.color ?? (Boolean(process.stdout.isTTY) && !env.NO_COLOR);
  const c = createColorizer(useColor);
  const topN = options.top ?? 10;
  const quiet = options.quiet ?? false;

  if (quiet) {
    const line =
      `diff ${diff.base.fileName} → ${diff.head.fileName}: ` +
      `download ${formatSignedBytes(diff.deltas.downloadSize)} (${formatSignedPercent(diff.deltas.downloadSizePercent)}), ` +
      `install ${formatSignedBytes(diff.deltas.installSize)} (${formatSignedPercent(diff.deltas.installSizePercent)}), ` +
      `budget ${diff.budget.passed ? 'passed' : 'failed'}`;
    const out = [line];
    if (!diff.budget.passed) {
      for (const v of diff.budget.violations) {
        out.push(`  • ${v.message}`);
      }
    }
    return `${out.join('\n')}\n`;
  }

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

  const baseScoreStr = diff.base.healthScore !== null ? `${diff.base.healthScore}/100` : 'n/a';
  const headScoreStr = diff.head.healthScore !== null ? `${diff.head.healthScore}/100` : 'n/a';
  const deltaScoreStr =
    diff.deltas.healthScore !== null
      ? colorDelta(
          -diff.deltas.healthScore,
          `${diff.deltas.healthScore >= 0 ? '+' : ''}${diff.deltas.healthScore} pts`,
          c
        )
      : c.dim('n/a');
  lines.push(
    `  ${padRight('Health Score', 22)} ${padLeft(baseScoreStr, 11)}  →  ${padLeft(headScoreStr, 11)}   ${deltaScoreStr}`
  );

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

  if (diff.renamedFiles.length > 0) {
    lines.push('');
    lines.push(c.bold(`Renamed / Moved Files (${diff.renamedFiles.length} matched by SHA-256)`));
    for (const r of diff.renamedFiles.slice(0, topN)) {
      lines.push(
        `  ${truncatePath(r.fromPath, 30)} → ${truncatePath(r.toPath, 30)} ${c.dim(`(${formatBytes(r.compressedSize)})`)}`
      );
    }
  }

  if (diff.assetsCarDiff.length > 0) {
    lines.push('');
    lines.push(c.bold(`Assets.car Rendition Deltas (top ${Math.min(diff.assetsCarDiff.length, topN)})`));
    for (const r of diff.assetsCarDiff.slice(0, topN)) {
      const label = `${r.name}${r.scale ? `@${r.scale}x` : ''}`;
      lines.push(
        `  ${padRight(truncatePath(label, 52), 52)} ${colorDelta(
          r.deltaBytes,
          padLeft(formatSignedBytes(r.deltaBytes), 12),
          c
        )} ${c.dim(`[${r.status}]`)}`
      );
    }
  }

  if (diff.dexPackageDiff.length > 0) {
    lines.push('');
    lines.push(c.bold(`DEX Package Deltas (top ${Math.min(diff.dexPackageDiff.length, topN)})`));
    for (const pkg of diff.dexPackageDiff.slice(0, topN)) {
      lines.push(
        `  ${padRight(truncatePath(pkg.packageName, 52), 52)} ${colorDelta(
          pkg.deltaBytes,
          padLeft(formatSignedBytes(pkg.deltaBytes), 12),
          c
        )} ${c.dim(`[${pkg.status}]`)}`
      );
    }
  }

  if (diff.newFindings.length > 0) {
    lines.push('');
    lines.push(c.bold(`New Findings (${diff.newFindings.length})`));
    for (const f of diff.newFindings) {
      lines.push(
        `  ${severitySymbol(f.severity, c)} ${f.title} ${c.dim(f.ruleId)} ${c.green(`(save ~${formatBytes(f.netReclaimableDownloadBytes)})`)}`
      );
    }
  }

  if (diff.resolvedFindings.length > 0) {
    lines.push('');
    lines.push(c.green(c.bold(`Resolved Findings (${diff.resolvedFindings.length})`)));
    for (const f of diff.resolvedFindings) {
      lines.push(`  ${c.green('✔')} ${f.title} ${c.dim(f.ruleId)}`);
    }
  }

  lines.push('');
  if (diff.budget.passed) {
    lines.push(c.green(c.bold('✔ Size budget check passed.')));
  } else {
    lines.push(c.red(c.bold('✖ Size budget check failed:')));
    for (const v of diff.budget.violations) {
      lines.push(`  ${c.red('•')} ${v.message}`);
    }
  }

  lines.push('');
  return lines.join('\n');
}

export function renderWhyFindingTerminal(
  finding: Finding,
  rank: number | undefined,
  options: { color?: boolean; env?: NodeJS.ProcessEnv } = {}
): string {
  const env = options.env ?? process.env;
  const useColor = options.color ?? (Boolean(process.stdout.isTTY) && !env.NO_COLOR);
  const c = createColorizer(useColor);
  const lines: string[] = [];

  lines.push('');
  lines.push(
    `${severitySymbol(finding.severity, c)} ${c.bold(finding.title)}${finding.accepted ? ` ${c.dim('[accepted]')}` : ''}`
  );
  lines.push(c.gray('─'.repeat(76)));
  lines.push(
    `  Rule:        ${c.cyan(finding.ruleId)}  (${finding.pillar} · ${severityLabel(finding.severity, c)} · confidence: ${finding.confidence})`
  );
  lines.push(
    `  Identity:    ID=${finding.id} · Fingerprint=${finding.fingerprint}${rank !== undefined ? ` · Rank=#${rank}` : ''}`
  );
  lines.push(`  Impact:      -${finding.headlinePoints.toFixed(1)} headline pts`);
  lines.push(
    `  Reclaimable: ${c.green(formatBytes(finding.netReclaimableDownloadBytes))} download / ${c.green(formatBytes(finding.netReclaimableInstallBytes))} install (net)`
  );
  if (
    finding.grossReclaimableDownloadBytes !== finding.netReclaimableDownloadBytes ||
    finding.grossReclaimableInstallBytes !== finding.netReclaimableInstallBytes
  ) {
    lines.push(
      `               ${c.dim(`${formatBytes(finding.grossReclaimableDownloadBytes)} download / ${formatBytes(finding.grossReclaimableInstallBytes)} install (gross before higher-tier ownership)`)}`
    );
  }
  if (finding.accepted && finding.acceptedReason) {
    lines.push(
      `  Accepted:    ${finding.acceptedReason}${finding.acceptedExpires ? ` (expires ${finding.acceptedExpires})` : ''}`
    );
  }

  lines.push('');
  lines.push(c.bold('Why It Matters'));
  lines.push(`  ${finding.description}`);

  const evidenceEntries = Object.entries(finding.evidence);
  if (evidenceEntries.length > 0) {
    lines.push('');
    lines.push(c.bold('Evidence'));
    for (const [k, v] of evidenceEntries) {
      const rendered = Array.isArray(v)
        ? v.map((item) => (typeof item === 'object' && item !== null ? JSON.stringify(item) : String(item))).join(', ')
        : typeof v === 'object' && v !== null
          ? JSON.stringify(v)
          : String(v);
      lines.push(`  ${padRight(k, 30)} ${rendered}`);
    }
  }

  if (finding.files.length > 0) {
    lines.push('');
    lines.push(c.bold(`Affected Files (${finding.files.length})`));
    for (const file of finding.files.slice(0, 25)) {
      const detail = file.detail ? c.dim(`  [${file.detail}]`) : '';
      lines.push(
        `  ${padRight(truncatePath(file.path, 48), 48)} ${padLeft(formatBytes(file.downloadBytes), 10)} dl / ${padLeft(formatBytes(file.installBytes), 10)} inst${detail}`
      );
    }
    if (finding.files.length > 25) {
      lines.push(c.dim(`  … and ${finding.files.length - 25} more files`));
    }
  }

  lines.push('');
  lines.push(c.bold(`Recommended Fix (${finding.fix.kind})`));
  lines.push(`  ${finding.fix.summary}`);
  if (finding.fix.steps.length > 0) {
    lines.push('');
    finding.fix.steps.forEach((step, idx) => {
      lines.push(`  ${idx + 1}. ${step}`);
    });
  }

  lines.push('');
  lines.push(`  ${c.dim('Docs:')} ${finding.docs}`);
  lines.push('');
  return lines.join('\n');
}

export function renderWhyFileTerminal(
  file: FileEntryReport,
  analysis: BundleAnalysis,
  relatedFindings: Finding[],
  options: { color?: boolean; env?: NodeJS.ProcessEnv } = {}
): string {
  const env = options.env ?? process.env;
  const useColor = options.color ?? (Boolean(process.stdout.isTTY) && !env.NO_COLOR);
  const c = createColorizer(useColor);
  const lines: string[] = [];
  const dlShare = (file.compressedSize / Math.max(1, analysis.sizes.totalCompressedSize)) * 100;
  const inShare = (file.uncompressedSize / Math.max(1, analysis.sizes.totalUncompressedSize)) * 100;

  lines.push('');
  lines.push(c.bold(`File Breakdown — ${file.path}`));
  lines.push(c.gray('─'.repeat(76)));
  lines.push(`  Category:    ${file.category}`);
  lines.push(`  Download:    ${formatBytes(file.compressedSize)} (${dlShare.toFixed(2)}% of compressed bundle)`);
  lines.push(`  Install:     ${formatBytes(file.uncompressedSize)} (${inShare.toFixed(2)}% of uncompressed bundle)`);
  if (file.sha256) {
    lines.push(`  SHA-256:     ${file.sha256}`);
  }

  lines.push('');
  if (relatedFindings.length === 0) {
    lines.push(`  ${c.green('✔ No optimization findings flag this file.')}`);
  } else {
    lines.push(c.bold(`Related Findings (${relatedFindings.length})`));
    for (const f of relatedFindings) {
      lines.push(
        `  ${severitySymbol(f.severity, c)} ${c.bold(f.title)} ${c.dim(f.ruleId)} (save ${formatBytes(f.netReclaimableDownloadBytes)} dl)`
      );
      lines.push(`     ${c.dim('Fix:')} ${f.fix.summary}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export interface RuleListRow {
  rule: Rule;
  effectiveSeverity: RuleSeverity;
  configured: boolean;
}

export function renderRulesListTerminal(
  rows: RuleListRow[],
  options: { color?: boolean; env?: NodeJS.ProcessEnv } = {}
): string {
  const env = options.env ?? process.env;
  const useColor = options.color ?? (Boolean(process.stdout.isTTY) && !env.NO_COLOR);
  const c = createColorizer(useColor);
  const lines: string[] = [];

  lines.push('');
  lines.push(c.bold(`Registered Rules (${rows.length})`));
  lines.push(
    c.dim(
      `  ${padRight('Rule ID', 44)} ${padRight('Pillar', 13)} ${padRight('Default', 8)} ${padRight('Effective', 10)} ${padRight('Conf', 7)} Platforms`
    )
  );
  lines.push(c.gray('─'.repeat(96)));

  for (const row of rows) {
    const effColor =
      row.effectiveSeverity === 'off'
        ? c.gray(padRight('off', 10))
        : row.effectiveSeverity === 'error'
          ? c.red(padRight('error', 10))
          : c.yellow(padRight('warn', 10));
    const marker = row.configured ? c.cyan('*') : ' ';
    lines.push(
      ` ${marker}${padRight(row.rule.meta.id, 44)} ${padRight(row.rule.meta.pillar, 13)} ${padRight(row.rule.meta.defaultSeverity, 8)} ${effColor} ${padRight(row.rule.meta.confidence, 7)} ${row.rule.meta.platforms.join(', ')}`
    );
  }
  lines.push('');
  lines.push(c.dim('Use `appsize rules explain <rule>` for rationale, detection, and remediation.'));
  lines.push('');
  return lines.join('\n');
}

export function renderRuleExplainTerminal(
  rule: Rule,
  effectiveSeverity: RuleSeverity,
  pillarOverride: RuleSeverity | undefined,
  options: { color?: boolean; env?: NodeJS.ProcessEnv } = {}
): string {
  const env = options.env ?? process.env;
  const useColor = options.color ?? (Boolean(process.stdout.isTTY) && !env.NO_COLOR);
  const c = createColorizer(useColor);
  const m = rule.meta;
  const lines: string[] = [];

  lines.push('');
  lines.push(c.bold(`${m.id} — ${m.title}`));
  lines.push(c.gray('─'.repeat(76)));
  lines.push(`  Pillar:            ${m.pillar as Pillar}`);
  lines.push(`  Default Severity:  ${m.defaultSeverity}`);
  lines.push(
    `  Effective State:   ${effectiveSeverity}${pillarOverride ? c.dim(` (pillar override: ${pillarOverride})`) : ''}`
  );
  lines.push(`  Confidence:        ${m.confidence}  (scored: ${m.scored ? 'yes' : 'no'}, tier: ${m.tier})`);
  lines.push(`  Platforms:         ${m.platforms.join(', ')}`);
  lines.push(`  Tags:              ${m.tags.join(', ')}`);
  lines.push('');
  lines.push(c.bold('Summary'));
  lines.push(`  ${m.summary}`);
  lines.push('');
  lines.push(c.bold('Rationale'));
  lines.push(`  ${m.rationale}`);
  lines.push('');
  lines.push(c.bold('Detection Mechanics'));
  lines.push(`  ${m.detection}`);
  lines.push('');
  lines.push(c.bold('Remediation'));
  lines.push(`  ${m.remediation}`);
  lines.push('');
  lines.push(`  ${c.dim('Docs:')} ${m.docs}`);
  lines.push('');
  return lines.join('\n');
}
