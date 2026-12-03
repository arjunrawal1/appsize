import type {
  AssetsCarInfo,
  BundleAnalysis,
  BundleDiff,
  DexFileInfo,
  FileEntryReport,
  MachOBinaryInfo,
  PillarScore,
  ScoreProjection,
} from '../types.js';

function safeJsonForScript(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

interface HtmlTreeFileItem {
  path: string;
  containerPath: string;
  category: string;
  compressedSize: number;
  uncompressedSize: number;
  delta?: number;
  installDelta?: number;
  status?: string;
  virtual?: boolean;
  virtualKind?: 'assets-car' | 'macho' | 'dex';
  detail?: string;
}

interface HtmlFindingItem {
  id: string;
  ruleId: string;
  pillar: string;
  severity: string;
  title: string;
  headlinePoints: number;
  reclaimableBytes: number;
  reclaimableInstallBytes: number;
  recommendation: string;
  isNew?: boolean;
  files: Array<{ path: string; size: number }>;
}

interface HtmlTreemapPayload {
  mode: 'inspect' | 'diff';
  title: string;
  subtitle: string;
  platform: string;
  format: string;
  sizes: {
    downloadSize: number;
    installSize: number;
    archiveSize: number;
    downloadDelta?: number;
    installDelta?: number;
  };
  healthScore: number | null;
  healthBand: string;
  healthScoreDelta?: number | null;
  pillars: PillarScore[];
  projected: ScoreProjection | null;
  reclaimableBytes: number;
  reclaimableInstallBytes: number;
  renamedCount: number;
  findings: HtmlFindingItem[];
  categories: BundleAnalysis['categories'];
  files: HtmlTreeFileItem[];
}

function buildAssetsCarVirtualChildren(
  file: FileEntryReport,
  car: AssetsCarInfo,
  fileDelta?: number,
  fileInstallDelta?: number,
  renditionDeltaMap?: Map<string, { delta: number; status: string }>
): HtmlTreeFileItem[] | null {
  if (!car.bomValid || car.namedAssets.length === 0) return null;

  const sized = car.namedAssets.filter((r) => (r.size ?? 0) > 0);
  if (sized.length === 0) return null;

  // Group renditions by readable key (keeping top 120 + remainder)
  const sorted = [...sized].sort((a, b) => (b.size ?? 0) - (a.size ?? 0) || a.name.localeCompare(b.name));
  const top = sorted.slice(0, 120);
  const restBytes = sorted.slice(120).reduce((s, r) => s + (r.size ?? 0), 0);

  const totalRenditionBytes = top.reduce((s, r) => s + (r.size ?? 0), 0) + restBytes;
  const overheadBytes = Math.max(0, file.uncompressedSize - totalRenditionBytes);
  const scaleDenom = Math.max(1, totalRenditionBytes + overheadBytes);

  const out: HtmlTreeFileItem[] = [];
  const usedNames = new Map<string, number>();
  let attributedDl = 0;
  let attributedIn = 0;
  let attributedDelta = 0;

  for (const r of top) {
    const rawSize = r.size ?? 0;
    const share = rawSize / scaleDenom;
    const dl = Math.round(file.compressedSize * share);
    const inst = Math.round(file.uncompressedSize * share);
    attributedDl += dl;
    attributedIn += inst;

    const scaleSuffix = r.scale && r.scale > 0 ? `@${r.scale}x` : '';
    const extraSuffix =
      r.appearance && r.appearance !== 'UIAppearanceAny' ? ` (${r.appearance})` : '';
    const baseLabel = `${r.name}${scaleSuffix}${extraSuffix}`.replace(/\//g, '_');
    const seenCount = usedNames.get(baseLabel) ?? 0;
    usedNames.set(baseLabel, seenCount + 1);
    const uniqueLabel = seenCount === 0 ? baseLabel : `${baseLabel} #${seenCount + 1}`;

    const diffKey = `${car.path}::${r.name}::${r.scale ?? 1}::${r.idiom ?? 'universal'}::${r.appearance ?? 'any'}`;
    const rDiff = renditionDeltaMap?.get(diffKey);
    const nodeDelta = rDiff ? rDiff.delta : fileDelta !== undefined ? Math.round(fileDelta * share) : undefined;
    if (rDiff) attributedDelta += rDiff.delta;

    const detailParts = [
      r.width && r.height ? `${r.width}x${r.height}` : undefined,
      r.pixelFormat?.trim(),
      r.encoding,
    ].filter(Boolean);

    out.push({
      path: `${file.path}/${uniqueLabel}`,
      containerPath: file.path,
      category: file.category,
      compressedSize: dl,
      uncompressedSize: inst,
      ...(nodeDelta !== undefined ? { delta: nodeDelta, installDelta: nodeDelta } : {}),
      ...(rDiff ? { status: rDiff.status } : {}),
      virtual: true,
      virtualKind: 'assets-car',
      ...(detailParts.length > 0 ? { detail: detailParts.join(' · ') } : {}),
    });
  }

  const remDl = Math.max(0, file.compressedSize - attributedDl);
  const remIn = Math.max(0, file.uncompressedSize - attributedIn);
  if (remDl > 0 || remIn > 0) {
    const remDelta =
      fileDelta !== undefined ? fileDelta - attributedDelta : undefined;
    out.push({
      path: `${file.path}/(catalog metadata & other renditions)`,
      containerPath: file.path,
      category: file.category,
      compressedSize: remDl,
      uncompressedSize: remIn,
      ...(remDelta !== undefined ? { delta: remDelta, installDelta: fileInstallDelta !== undefined ? Math.round(fileInstallDelta * (remIn / Math.max(1, file.uncompressedSize))) : remDelta } : {}),
      virtual: true,
      virtualKind: 'assets-car',
    });
  }

  return out;
}

function buildMachOVirtualChildren(
  file: FileEntryReport,
  bin: MachOBinaryInfo,
  fileDelta?: number,
  fileInstallDelta?: number
): HtmlTreeFileItem[] | null {
  if (bin.architectures.length === 0) return null;

  const slice =
    bin.architectures.find((a) => !a.isSimulatorOrLegacy && (a.arch === 'arm64' || a.arch === 'arm64e')) ??
    bin.architectures[0]!;

  const buckets: Array<{ label: string; bytes: number; detail?: string }> = [];
  if (slice.sectionBuckets) {
    const b = slice.sectionBuckets;
    if (b.codeBytes > 0) buckets.push({ label: '__TEXT / Code (__text)', bytes: b.codeBytes });
    if (b.constAndCStringBytes > 0) buckets.push({ label: '__TEXT / Const & CStrings', bytes: b.constAndCStringBytes });
    if (b.swiftMetadataBytes > 0) buckets.push({ label: '__TEXT / Swift Metadata (__swift5)', bytes: b.swiftMetadataBytes });
    if (b.objcMetadataBytes > 0) buckets.push({ label: '__TEXT / ObjC Metadata (__objc)', bytes: b.objcMetadataBytes });
    if (b.linkeditBytes > 0) buckets.push({ label: '__LINKEDIT (Symbols & Sig)', bytes: b.linkeditBytes });
    if (b.bitcodeBytes > 0) buckets.push({ label: '__LLVM (Bitcode)', bytes: b.bitcodeBytes });
    if (b.otherBytes > 0) buckets.push({ label: '__DATA & Other Segments', bytes: b.otherBytes });
  } else {
    for (const seg of slice.segments) {
      if (seg.fileSize > 0) {
        buckets.push({ label: seg.name, bytes: seg.fileSize });
      }
    }
  }

  // If fat binary, add a dedicated virtual slice entry for non-target slices
  const otherSlicesBytes = bin.isFat
    ? bin.architectures.filter((a) => a !== slice).reduce((s, a) => s + a.size, 0)
    : 0;
  if (otherSlicesBytes > 0) {
    const otherLabels = bin.architectures
      .filter((a) => a !== slice)
      .map((a) => (a.isSimulator ? `${a.arch}-sim` : a.arch))
      .join(', ');
    buckets.push({
      label: `Other Mach-O Slices (${otherLabels})`,
      bytes: otherSlicesBytes,
    });
  }

  if (buckets.length === 0) return null;

  const totalBucketBytes = Math.max(1, buckets.reduce((s, b) => s + b.bytes, 0));
  const out: HtmlTreeFileItem[] = [];
  let usedDl = 0;
  let usedIn = 0;

  buckets.forEach((bucket, idx) => {
    const isLast = idx === buckets.length - 1;
    const share = bucket.bytes / totalBucketBytes;
    const dl = isLast ? Math.max(0, file.compressedSize - usedDl) : Math.round(file.compressedSize * share);
    const inst = isLast ? Math.max(0, file.uncompressedSize - usedIn) : Math.round(file.uncompressedSize * share);
    usedDl += dl;
    usedIn += inst;

    out.push({
      path: `${file.path}/${bucket.label}`,
      containerPath: file.path,
      category: file.category,
      compressedSize: dl,
      uncompressedSize: inst,
      ...(fileDelta !== undefined ? { delta: Math.round(fileDelta * share) } : {}),
      ...(fileInstallDelta !== undefined ? { installDelta: Math.round(fileInstallDelta * share) } : {}),
      virtual: true,
      virtualKind: 'macho',
      detail: `Mach-O ${slice.arch}`,
    });
  });

  return out;
}

function buildDexVirtualChildren(
  file: FileEntryReport,
  dex: DexFileInfo,
  fileDelta?: number,
  fileInstallDelta?: number,
  dexPkgDeltaMap?: Map<string, { delta: number; status: string }>
): HtmlTreeFileItem[] | null {
  if (!dex.packages || dex.packages.length === 0) return null;

  const topPkgs = dex.packages.slice(0, 40);
  const totalAttrBytes = topPkgs.reduce((s, p) => s + p.estimatedBytes, 0);
  const denom = Math.max(totalAttrBytes, file.uncompressedSize, 1);

  const out: HtmlTreeFileItem[] = [];
  let usedDl = 0;
  let usedIn = 0;

  for (const pkg of topPkgs) {
    const share = pkg.estimatedBytes / denom;
    const dl = Math.round(file.compressedSize * share);
    const inst = Math.round(file.uncompressedSize * share);
    usedDl += dl;
    usedIn += inst;

    const pDiff = dexPkgDeltaMap?.get(pkg.packageName);
    const ratio = file.uncompressedSize > 0 ? file.compressedSize / file.uncompressedSize : 1;
    const nodeDelta = pDiff
      ? Math.round(pDiff.delta * ratio)
      : fileDelta !== undefined
        ? Math.round(fileDelta * share)
        : undefined;

    out.push({
      path: `${file.path}/${pkg.packageName}`,
      containerPath: file.path,
      category: file.category,
      compressedSize: dl,
      uncompressedSize: inst,
      ...(nodeDelta !== undefined ? { delta: nodeDelta } : {}),
      ...(pDiff
        ? { installDelta: pDiff.delta, status: pDiff.status }
        : fileInstallDelta !== undefined
          ? { installDelta: Math.round(fileInstallDelta * share) }
          : {}),
      virtual: true,
      virtualKind: 'dex',
      detail: `${pkg.classCount} classes · ${pkg.methodCount} methods`,
    });
  }

  const remDl = Math.max(0, file.compressedSize - usedDl);
  const remIn = Math.max(0, file.uncompressedSize - usedIn);
  if (remDl > 0 || remIn > 0) {
    const remShare = remIn / Math.max(1, file.uncompressedSize);
    out.push({
      path: `${file.path}/(other packages & DEX string/type tables)`,
      containerPath: file.path,
      category: file.category,
      compressedSize: remDl,
      uncompressedSize: remIn,
      ...(fileDelta !== undefined ? { delta: Math.round(fileDelta * remShare) } : {}),
      ...(fileInstallDelta !== undefined ? { installDelta: Math.round(fileInstallDelta * remShare) } : {}),
      virtual: true,
      virtualKind: 'dex',
    });
  }

  return out;
}

function expandFilesWithVirtualNodes(
  analysis: BundleAnalysis,
  diff?: BundleDiff
): HtmlTreeFileItem[] {
  const carMap = new Map((analysis.ios?.assetsCars ?? []).map((c) => [c.path, c]));
  const machoMap = new Map((analysis.ios?.binaries ?? []).map((b) => [b.path, b]));
  const dexMap = new Map((analysis.android?.dexFiles ?? []).map((d) => [d.path, d]));

  const deltaMap = new Map<string, { delta: number; installDelta: number; status: string }>();
  const renditionDeltaMap = new Map<string, { delta: number; status: string }>();
  const dexPkgDeltaMap = new Map<string, { delta: number; status: string }>();

  if (diff) {
    for (const item of [...diff.addedFiles, ...diff.grownFiles, ...diff.shrunkFiles]) {
      deltaMap.set(item.path, {
        delta: item.compressedDelta,
        installDelta: item.uncompressedDelta,
        status: item.status,
      });
    }
    for (const r of diff.assetsCarDiff) {
      const key = `${r.catalogPath}::${r.name}::${r.scale ?? 1}::${r.idiom ?? 'universal'}::${r.appearance ?? 'any'}`;
      renditionDeltaMap.set(key, { delta: r.deltaBytes, status: r.status });
    }
    for (const p of diff.dexPackageDiff) {
      dexPkgDeltaMap.set(p.packageName, { delta: p.deltaBytes, status: p.status });
    }
  }

  const expanded: HtmlTreeFileItem[] = [];

  for (const file of analysis.files) {
    const change = deltaMap.get(file.path);
    const fileDelta = diff ? (change?.delta ?? 0) : undefined;
    const fileInstallDelta = diff ? (change?.installDelta ?? 0) : undefined;
    const status = diff ? (change?.status ?? 'unchanged') : undefined;

    const car = carMap.get(file.path);
    if (car) {
      const children = buildAssetsCarVirtualChildren(
        file,
        car,
        fileDelta,
        fileInstallDelta,
        diff ? renditionDeltaMap : undefined
      );
      if (children) {
        expanded.push(...children);
        continue;
      }
    }

    const macho = machoMap.get(file.path);
    if (macho) {
      const children = buildMachOVirtualChildren(file, macho, fileDelta, fileInstallDelta);
      if (children) {
        expanded.push(...children);
        continue;
      }
    }

    const dex = dexMap.get(file.path);
    if (dex) {
      const children = buildDexVirtualChildren(
        file,
        dex,
        fileDelta,
        fileInstallDelta,
        diff ? dexPkgDeltaMap : undefined
      );
      if (children) {
        expanded.push(...children);
        continue;
      }
    }

    expanded.push({
      path: file.path,
      containerPath: file.path,
      category: file.category,
      compressedSize: file.compressedSize,
      uncompressedSize: file.uncompressedSize,
      ...(fileDelta !== undefined ? { delta: fileDelta } : {}),
      ...(fileInstallDelta !== undefined ? { installDelta: fileInstallDelta } : {}),
      ...(status ? { status } : {}),
    });
  }

  // In diff mode, include removed files so "Changed Only" displays shrinkage accurately
  if (diff) {
    for (const rem of diff.removedFiles) {
      expanded.push({
        path: rem.path,
        containerPath: rem.path,
        category: rem.category,
        compressedSize: 0,
        uncompressedSize: 0,
        delta: rem.compressedDelta,
        installDelta: rem.uncompressedDelta,
        status: 'removed',
      });
    }
  }

  return expanded;
}

function buildInspectPayload(analysis: BundleAnalysis): HtmlTreemapPayload {
  const title = analysis.ios?.appName
    ? `${analysis.ios.appName} — ${analysis.fileName}`
    : analysis.android?.manifest?.packageName
      ? `${analysis.android.manifest.packageName} — ${analysis.fileName}`
      : analysis.fileName;
  const parts = [
    `${analysis.platform.toUpperCase()} (${analysis.format})`,
    `${analysis.fileCount.toLocaleString()} files`,
  ];
  if (analysis.ios?.bundleId) parts.push(analysis.ios.bundleId);
  if (analysis.ios?.version) parts.push(`v${analysis.ios.version}`);
  if (analysis.android?.primaryAbi) parts.push(analysis.android.primaryAbi);
  if (analysis.reactNative?.detected) parts.push(analysis.reactNative.isExpo ? 'Expo / RN' : 'React Native');
  if (analysis.flutter?.detected) parts.push('Flutter');

  return {
    mode: 'inspect',
    title,
    subtitle: parts.join(' • '),
    platform: analysis.platform,
    format: analysis.format,
    sizes: {
      downloadSize: analysis.sizes.downloadSize,
      installSize: analysis.sizes.installSize,
      archiveSize: analysis.sizes.archiveSize,
    },
    healthScore: analysis.audit.score,
    healthBand: analysis.audit.band ?? 'Omitted',
    pillars: analysis.audit.pillars,
    projected: analysis.audit.projected,
    reclaimableBytes: analysis.audit.summary.reclaimableDownloadBytes,
    reclaimableInstallBytes: analysis.audit.summary.reclaimableInstallBytes,
    renamedCount: 0,
    findings: analysis.audit.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      pillar: f.pillar,
      severity: f.severity,
      title: f.title,
      headlinePoints: f.headlinePoints,
      reclaimableBytes: f.netReclaimableDownloadBytes,
      reclaimableInstallBytes: f.netReclaimableInstallBytes,
      recommendation: f.fix.summary,
      files: f.files.map((x) => ({ path: x.path, size: x.downloadBytes })),
    })),
    categories: analysis.categories,
    files: expandFilesWithVirtualNodes(analysis),
  };
}

function buildDiffPayload(diff: BundleDiff): HtmlTreemapPayload {
  const newIds = new Set(diff.newFindings.map((f) => f.id));

  return {
    mode: 'diff',
    title: `${diff.base.fileName} → ${diff.head.fileName}`,
    subtitle: `${diff.head.platform.toUpperCase()} (${diff.head.format}) • Delta Treemap`,
    platform: diff.head.platform,
    format: diff.head.format,
    sizes: {
      downloadSize: diff.head.sizes.downloadSize,
      installSize: diff.head.sizes.installSize,
      archiveSize: diff.head.sizes.archiveSize,
      downloadDelta: diff.deltas.downloadSize,
      installDelta: diff.deltas.installSize,
    },
    healthScore: diff.head.healthScore,
    healthBand: diff.head.healthBand ?? 'Omitted',
    healthScoreDelta: diff.deltas.healthScore,
    pillars: diff.headAnalysis.audit.pillars,
    projected: diff.headAnalysis.audit.projected,
    reclaimableBytes: diff.headAnalysis.audit.summary.reclaimableDownloadBytes,
    reclaimableInstallBytes: diff.headAnalysis.audit.summary.reclaimableInstallBytes,
    renamedCount: diff.renamedFiles.length,
    findings: diff.headAnalysis.audit.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      pillar: f.pillar,
      severity: f.severity,
      title: f.title,
      headlinePoints: f.headlinePoints,
      reclaimableBytes: f.netReclaimableDownloadBytes,
      reclaimableInstallBytes: f.netReclaimableInstallBytes,
      recommendation: f.fix.summary,
      isNew: newIds.has(f.id),
      files: f.files.map((x) => ({ path: x.path, size: x.downloadBytes })),
    })),
    categories: diff.headAnalysis.categories,
    files: expandFilesWithVirtualNodes(diff.headAnalysis, diff),
  };
}

function renderHtmlShell(payload: HtmlTreemapPayload): string {
  const serialized = safeJsonForScript(payload);

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>appsize — ${payload.title.replace(/</g, '&lt;').replace(/>/g, '&gt;')}</title>
<style>
  :root {
    --bg: #0b1020;
    --surface: #11182c;
    --surface-2: #18223d;
    --border: #263354;
    --text: #e6edf7;
    --muted: #93a4c3;
    --accent: #38bdf8;
    --green: #34d399;
    --yellow: #fbbf24;
    --red: #f87171;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    font-family: ui-sans-serif, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    height: 100vh;
    display: flex;
    flex-direction: column;
    overflow: hidden;
  }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding: 12px 20px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    flex-shrink: 0;
  }
  .brand { display: flex; align-items: baseline; gap: 10px; min-width: 0; }
  .logo {
    font-weight: 800;
    font-size: 16px;
    letter-spacing: -0.02em;
    color: var(--accent);
  }
  .title { font-weight: 600; font-size: 15px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .subtitle { color: var(--muted); font-size: 12px; white-space: nowrap; }
  .metrics { display: flex; gap: 18px; align-items: center; flex-shrink: 0; }
  .metric { display: flex; flex-direction: column; align-items: flex-end; }
  .metric-label { font-size: 10px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
  .metric-value { font-size: 15px; font-weight: 700; font-variant-numeric: tabular-nums; }
  .delta-pos { color: var(--red); font-size: 12px; margin-left: 4px; }
  .delta-neg { color: var(--green); font-size: 12px; margin-left: 4px; }
  .pill {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    font-size: 11px;
    padding: 3px 8px;
    border-radius: 999px;
    background: rgba(56, 189, 248, 0.14);
    border: 1px solid rgba(56, 189, 248, 0.4);
    color: #bae6fd;
  }
  .pill button {
    background: transparent;
    border: none;
    color: #fff;
    cursor: pointer;
    font-weight: 700;
    margin-left: 2px;
  }

  .toolbar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    padding: 8px 20px;
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    flex-wrap: wrap;
    flex-shrink: 0;
  }
  .breadcrumbs { display: flex; align-items: center; gap: 4px; font-size: 13px; flex-wrap: wrap; }
  .crumb {
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 4px 9px;
    border-radius: 6px;
    cursor: pointer;
    font-size: 12px;
  }
  .crumb:hover { border-color: var(--accent); color: var(--accent); }
  .crumb-sep { color: var(--muted); font-size: 12px; }
  .controls { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
  .search {
    background: var(--bg);
    border: 1px solid var(--border);
    color: var(--text);
    padding: 5px 10px;
    border-radius: 6px;
    font-size: 12px;
    width: 220px;
    outline: none;
  }
  .search:focus { border-color: var(--accent); }
  .seg {
    display: inline-flex;
    background: var(--bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
  }
  .seg button {
    background: transparent;
    border: none;
    color: var(--muted);
    padding: 5px 10px;
    font-size: 12px;
    cursor: pointer;
  }
  .seg button.active { background: var(--accent); color: #041225; font-weight: 600; }

  .main { display: flex; flex: 1; min-height: 0; }
  .canvas-col { flex: 1; display: flex; flex-direction: column; min-width: 0; position: relative; }
  .legend {
    display: flex;
    gap: 8px;
    padding: 8px 16px;
    background: var(--bg);
    border-bottom: 1px solid var(--border);
    overflow-x: auto;
    flex-shrink: 0;
    align-items: center;
  }
  .chip {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    padding: 3px 8px;
    border-radius: 999px;
    background: var(--surface);
    border: 1px solid var(--border);
    font-size: 11px;
    color: var(--text);
    cursor: pointer;
    white-space: nowrap;
  }
  .chip.dim { opacity: 0.4; }
  .dot { width: 8px; height: 8px; border-radius: 50%; flex-shrink: 0; }

  #treemap {
    flex: 1;
    position: relative;
    overflow: hidden;
    background: #070b16;
  }
  .node {
    position: absolute;
    overflow: hidden;
    border: 1px solid rgba(7, 11, 22, 0.78);
    border-radius: 3px;
    padding: 4px 6px;
    cursor: pointer;
    transition: filter 0.1s ease, opacity 0.12s ease;
    user-select: none;
  }
  .node:hover { filter: brightness(1.18); z-index: 3; border-color: #ffffff; }
  .node.highlighted {
    z-index: 4;
    border: 2px solid #fde047;
    box-shadow: inset 0 0 0 1px rgba(253, 224, 71, 0.75);
  }
  .node.dimmed { opacity: 0.22; }
  .node-name {
    font-size: 11px;
    font-weight: 600;
    color: #fff;
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.75);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .node-size {
    font-size: 10px;
    color: rgba(255, 255, 255, 0.88);
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.75);
    font-variant-numeric: tabular-nums;
  }
  .vbadge {
    display: inline-block;
    font-size: 9px;
    padding: 0 4px;
    border-radius: 3px;
    background: rgba(15, 23, 42, 0.55);
    color: #bae6fd;
    margin-left: 4px;
    vertical-align: middle;
  }

  .sidebar {
    width: 360px;
    flex-shrink: 0;
    background: var(--surface);
    border-left: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    overflow-y: auto;
    padding: 16px;
    gap: 12px;
  }
  .score-card {
    display: flex;
    flex-direction: column;
    gap: 10px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
  }
  .score-top { display: flex; align-items: center; gap: 14px; }
  .score-ring { position: relative; width: 64px; height: 64px; flex-shrink: 0; }
  .score-ring svg { transform: rotate(-90deg); }
  .score-val {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    font-size: 17px;
    font-weight: 800;
  }
  .score-meta h3 { font-size: 13px; margin-bottom: 3px; }
  .score-meta p { font-size: 12px; color: var(--muted); line-height: 1.4; }
  .savings { color: var(--green); font-weight: 700; }
  .pillars-row {
    display: flex;
    flex-wrap: wrap;
    gap: 5px;
  }
  .pillar-badge {
    font-size: 10px;
    padding: 2px 6px;
    border-radius: 4px;
    background: rgba(11, 16, 32, 0.65);
    border: 1px solid var(--border);
    color: var(--text);
    font-variant-numeric: tabular-nums;
  }
  .proj-banner {
    font-size: 11px;
    line-height: 1.4;
    padding: 7px 9px;
    border-radius: 6px;
    background: rgba(56, 189, 248, 0.1);
    border: 1px solid rgba(56, 189, 248, 0.3);
    color: #bae6fd;
  }

  .sidebar h4 {
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
  }
  .finding {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    display: flex;
    flex-direction: column;
    gap: 6px;
    cursor: pointer;
    transition: border-color 0.12s ease, background 0.12s ease;
  }
  .finding:hover { border-color: var(--accent); }
  .finding.active {
    border-color: #fde047;
    background: rgba(253, 224, 71, 0.08);
  }
  .finding-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
  .finding-badges { display: flex; align-items: center; gap: 5px; }
  .sev {
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    padding: 2px 6px;
    border-radius: 4px;
  }
  .sev-error { background: rgba(248, 113, 113, 0.2); color: #fca5a5; }
  .sev-warn { background: rgba(251, 191, 36, 0.2); color: #fde68a; }
  .badge-new { background: rgba(239, 68, 68, 0.25); color: #fecaca; font-size: 9px; font-weight: 700; padding: 2px 5px; border-radius: 4px; text-transform: uppercase; }
  .finding-title { font-size: 12px; font-weight: 600; line-height: 1.35; }
  .finding-rec { font-size: 11px; color: var(--muted); line-height: 1.45; }
  .finding-files {
    margin-top: 2px;
    padding-top: 6px;
    border-top: 1px solid rgba(255, 255, 255, 0.06);
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 10px;
    color: var(--muted);
    display: flex;
    flex-direction: column;
    gap: 2px;
    word-break: break-all;
  }

  #tooltip {
    position: fixed;
    pointer-events: none;
    background: rgba(11, 16, 32, 0.96);
    border: 1px solid var(--accent);
    border-radius: 8px;
    padding: 8px 11px;
    font-size: 12px;
    color: var(--text);
    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.5);
    z-index: 100;
    max-width: 440px;
    display: none;
  }
  .tt-path { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; word-break: break-all; margin-bottom: 4px; color: var(--accent); }
  .tt-row { display: flex; justify-content: space-between; gap: 16px; font-variant-numeric: tabular-nums; }
  .tt-label { color: var(--muted); }
  .empty-state {
    position: absolute;
    inset: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    color: var(--muted);
    font-size: 14px;
  }

  @media (max-width: 960px) {
    .main { flex-direction: column; overflow-y: auto; }
    .sidebar { width: 100%; border-left: none; border-top: 1px solid var(--border); }
    #treemap { min-height: 420px; }
  }
</style>
</head>
<body>
  <header>
    <div class="brand">
      <span class="logo">appsize</span>
      <span class="title" id="hdr-title"></span>
      <span class="subtitle" id="hdr-sub"></span>
    </div>
    <div class="metrics" id="hdr-metrics"></div>
  </header>

  <div class="toolbar">
    <div class="breadcrumbs" id="breadcrumbs"></div>
    <div class="controls">
      <div id="highlight-pill"></div>
      <div class="seg" id="diff-scope-toggle" style="display:none">
        <button data-scope="all" class="active">Full Bundle</button>
        <button data-scope="changed">Changed Only</button>
      </div>
      <input class="search" id="search" type="text" placeholder="Filter paths, Assets.car, DEX pkg..." />
      <div class="seg" id="metric-toggle">
        <button data-metric="compressedSize" class="active">Download</button>
        <button data-metric="uncompressedSize">Install</button>
      </div>
    </div>
  </div>

  <div class="main">
    <div class="canvas-col">
      <div class="legend" id="legend"></div>
      <div id="treemap"></div>
    </div>
    <aside class="sidebar" id="sidebar"></aside>
  </div>
  <div id="tooltip"></div>

<script>
const DATA = ${serialized};

const CAT_COLORS = {
  executable: '#3b82f6',
  frameworks: '#8b5cf6',
  extensions: '#ec4899',
  assets: '#10b981',
  localization: '#f59e0b',
  resources: '#06b6d4',
  metadata: '#64748b',
  debug: '#ef4444',
  other: '#475569',
};

const CAT_LABELS = {
  executable: 'Executables & Code',
  frameworks: 'Frameworks & Libs',
  extensions: 'App Extensions',
  assets: 'Assets & Media',
  localization: 'Localization',
  resources: 'Resources',
  metadata: 'Metadata',
  debug: 'Debug Artifacts',
  other: 'Other',
};

function fmtBytes(n) {
  const abs = Math.abs(n);
  const sign = n < 0 ? '-' : '';
  if (abs < 1024) return sign + Math.round(abs) + ' B';
  if (abs < 1024 * 1024) return sign + (abs / 1024).toFixed(1) + ' KB';
  if (abs < 1024 * 1024 * 1024) return sign + (abs / (1024 * 1024)).toFixed(2) + ' MB';
  return sign + (abs / (1024 * 1024 * 1024)).toFixed(2) + ' GB';
}

function fmtSigned(n) {
  if (!n) return '0 B';
  return (n > 0 ? '+' : '-') + fmtBytes(Math.abs(n));
}

function esc(s) {
  return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

let metric = 'compressedSize';
let query = '';
let activeCat = null;
let currentPath = [];
let diffScope = 'all';
let activeFindingId = null;

function getHighlightedPathSet() {
  if (!activeFindingId) return null;
  const f = DATA.findings.find((item) => item.id === activeFindingId);
  if (!f || !f.files || !f.files.length) return null;
  const set = new Set();
  for (const ff of f.files) {
    set.add(ff.path);
  }
  return set;
}

function nodeMatchesHighlight(node, hlSet) {
  if (!hlSet) return false;
  if (hlSet.has(node.fullPath) || (node.containerPath && hlSet.has(node.containerPath))) {
    return true;
  }
  const prefix = node.fullPath + '/';
  for (const p of hlSet) {
    if (p.startsWith(prefix) || node.fullPath.startsWith(p + '/')) {
      return true;
    }
  }
  return false;
}

function nodeValue(node) {
  if (DATA.mode === 'diff' && diffScope === 'changed') {
    const d = metric === 'uncompressedSize' ? (node.installDelta || 0) : (node.delta || 0);
    return Math.abs(d);
  }
  return Math.max(0, node[metric] || 0);
}

function buildTree(files) {
  const root = {
    name: 'Root',
    fullPath: '',
    containerPath: '',
    isDir: true,
    children: new Map(),
    compressedSize: 0,
    uncompressedSize: 0,
    delta: 0,
    installDelta: 0,
    absDelta: 0,
    absInstallDelta: 0,
    category: 'other',
    hasVirtualChildren: false,
  };
  const q = query.trim().toLowerCase();

  for (const f of files) {
    if (activeCat && f.category !== activeCat) continue;
    if (q && !f.path.toLowerCase().includes(q) && !(f.detail && f.detail.toLowerCase().includes(q))) continue;
    const fDelta = f.delta || 0;
    const fInDelta = f.installDelta !== undefined ? f.installDelta : fDelta;
    if (DATA.mode === 'diff' && diffScope === 'changed' && fDelta === 0 && fInDelta === 0) continue;
    if (DATA.mode === 'diff' && diffScope === 'all' && f.status === 'removed') continue;

    const parts = f.path.split('/').filter(Boolean);
    let node = root;
    node.compressedSize += f.compressedSize;
    node.uncompressedSize += f.uncompressedSize;
    node.delta += fDelta;
    node.installDelta += fInDelta;
    node.absDelta += Math.abs(fDelta);
    node.absInstallDelta += Math.abs(fInDelta);

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      const isLast = i === parts.length - 1;
      const key = isLast ? 'f:' + part : 'd:' + part;
      let child = node.children.get(key);
      if (!child) {
        child = {
          name: part,
          fullPath: parts.slice(0, i + 1).join('/'),
          containerPath: f.containerPath || parts.slice(0, i + 1).join('/'),
          isDir: !isLast,
          children: new Map(),
          compressedSize: 0,
          uncompressedSize: 0,
          delta: 0,
          installDelta: 0,
          absDelta: 0,
          absInstallDelta: 0,
          category: f.category,
          catTotals: {},
          status: f.status || 'unchanged',
          virtual: Boolean(f.virtual),
          virtualKind: f.virtualKind || null,
          hasVirtualChildren: false,
          detail: isLast ? (f.detail || '') : '',
        };
        node.children.set(key, child);
      }
      if (!isLast && f.virtual && f.containerPath === child.fullPath) {
        child.hasVirtualChildren = true;
        child.virtualKind = f.virtualKind || child.virtualKind;
      }
      child.compressedSize += f.compressedSize;
      child.uncompressedSize += f.uncompressedSize;
      child.delta += fDelta;
      child.installDelta += fInDelta;
      child.absDelta += Math.abs(fDelta);
      child.absInstallDelta += Math.abs(fInDelta);
      const weight = DATA.mode === 'diff' && diffScope === 'changed' ? Math.abs(fDelta) : f[metric];
      child.catTotals[f.category] = (child.catTotals[f.category] || 0) + weight;
      node = child;
    }
  }

  function assignDominantCat(n) {
    if (!n.isDir) return;
    let best = 'other', bestVal = -1;
    for (const [k, v] of Object.entries(n.catTotals || {})) {
      if (v > bestVal) { bestVal = v; best = k; }
    }
    n.category = best;
    for (const ch of n.children.values()) assignDominantCat(ch);
  }
  assignDominantCat(root);
  return root;
}

function squarify(items, x, y, w, h) {
  const results = [];
  const valid = items.filter((d) => d.value > 0).sort((a, b) => b.value - a.value);
  const total = valid.reduce((s, d) => s + d.value, 0);
  if (total <= 0 || w <= 0 || h <= 0) return results;

  const areaScale = (w * h) / total;
  const scaled = valid.map((d) => ({ ...d, area: d.value * areaScale }));

  function worst(row, side) {
    if (!row.length || side <= 0) return Infinity;
    let sum = 0, max = 0, min = Infinity;
    for (const r of row) {
      sum += r.area;
      if (r.area > max) max = r.area;
      if (r.area < min) min = r.area;
    }
    const s2 = sum * sum;
    const w2 = side * side;
    return Math.max((w2 * max) / s2, s2 / (w2 * Math.max(min, 1e-9)));
  }

  let rx = x, ry = y, rw = w, rh = h;
  let row = [];

  function layoutRow(r) {
    const sum = r.reduce((s, d) => s + d.area, 0);
    if (rw >= rh) {
      const colW = rh > 0 ? sum / rh : 0;
      let cy = ry;
      for (const item of r) {
        const ih = colW > 0 ? item.area / colW : 0;
        results.push({ item, x: rx, y: cy, w: colW, h: ih });
        cy += ih;
      }
      rx += colW;
      rw -= colW;
    } else {
      const rowH = rw > 0 ? sum / rw : 0;
      let cx = rx;
      for (const item of r) {
        const iw = rowH > 0 ? item.area / rowH : 0;
        results.push({ item, x: cx, y: ry, w: iw, h: rowH });
        cx += iw;
      }
      ry += rowH;
      rh -= rowH;
    }
  }

  for (const item of scaled) {
    const side = Math.min(rw, rh);
    if (!row.length || worst([...row, item], side) <= worst(row, side)) {
      row.push(item);
    } else {
      layoutRow(row);
      row = [item];
    }
  }
  if (row.length) layoutRow(row);
  return results;
}

function getNodeAtPath(root, pathParts) {
  let node = root;
  for (const seg of pathParts) {
    const next = node.children.get('d:' + seg);
    if (!next) break;
    node = next;
  }
  return node;
}

function colorForNode(node, maxAbsDelta) {
  if (DATA.mode === 'diff') {
    const d = metric === 'uncompressedSize' ? (node.installDelta || 0) : (node.delta || 0);
    if (d === 0) return '#334155';
    const intensity = Math.min(1, Math.sqrt(Math.abs(d) / Math.max(1, maxAbsDelta)));
    if (d > 0) {
      const l = Math.round(52 - intensity * 18);
      return 'hsl(0, 74%, ' + l + '%)';
    }
    const l = Math.round(46 - intensity * 14);
    return 'hsl(156, 72%, ' + l + '%)';
  }
  return CAT_COLORS[node.category] || CAT_COLORS.other;
}

function renderHighlightPill() {
  const host = document.getElementById('highlight-pill');
  if (!activeFindingId) {
    host.innerHTML = '';
    return;
  }
  const f = DATA.findings.find((x) => x.id === activeFindingId);
  if (!f) {
    host.innerHTML = '';
    return;
  }
  host.innerHTML =
    '<span class="pill">Highlight: ' + esc(f.ruleId) + ' <button id="clear-hl" title="Clear highlight">×</button></span>';
  document.getElementById('clear-hl').onclick = () => {
    activeFindingId = null;
    updateFindingSelection();
    render();
  };
}

function updateFindingSelection() {
  document.querySelectorAll('.finding[data-fid]').forEach((el) => {
    el.classList.toggle('active', el.dataset.fid === activeFindingId);
  });
  renderHighlightPill();
}

function render() {
  const root = buildTree(DATA.files);
  const current = getNodeAtPath(root, currentPath);
  const hlSet = getHighlightedPathSet();

  const bc = document.getElementById('breadcrumbs');
  bc.innerHTML = '';
  const rootBtn = document.createElement('button');
  rootBtn.className = 'crumb';
  const rootVal = DATA.mode === 'diff' && diffScope === 'changed'
    ? (metric === 'uncompressedSize' ? root.absInstallDelta : root.absDelta)
    : root[metric];
  rootBtn.textContent = 'Root (' + fmtBytes(rootVal) + ')';
  rootBtn.onclick = () => { currentPath = []; render(); };
  bc.appendChild(rootBtn);

  let walk = root;
  currentPath.forEach((seg, idx) => {
    const sep = document.createElement('span');
    sep.className = 'crumb-sep';
    sep.textContent = '/';
    bc.appendChild(sep);

    walk = walk.children.get('d:' + seg) || walk;
    const btn = document.createElement('button');
    btn.className = 'crumb';
    const wVal = DATA.mode === 'diff' && diffScope === 'changed'
      ? (metric === 'uncompressedSize' ? walk.absInstallDelta : walk.absDelta)
      : walk[metric];
    btn.textContent = seg + ' (' + fmtBytes(wVal) + ')';
    btn.onclick = () => { currentPath = currentPath.slice(0, idx + 1); render(); };
    bc.appendChild(btn);
  });

  const container = document.getElementById('treemap');
  container.innerHTML = '';
  const rect = container.getBoundingClientRect();
  const children = Array.from(current.children.values()).map((node) => ({
    node,
    value: nodeValue(node),
  }));

  if (!children.length || children.every((c) => c.value === 0)) {
    container.innerHTML = '<div class="empty-state">No files match the current filter.</div>';
    return;
  }

  let maxAbsDelta = 1;
  if (DATA.mode === 'diff') {
    for (const c of children) {
      const d = metric === 'uncompressedSize' ? (c.node.installDelta || 0) : (c.node.delta || 0);
      if (Math.abs(d) > maxAbsDelta) maxAbsDelta = Math.abs(d);
    }
  }

  const boxes = squarify(children, 0, 0, rect.width, rect.height);
  const totalVal = Math.max(1, children.reduce((s, c) => s + c.value, 0));
  const tooltip = document.getElementById('tooltip');

  for (const box of boxes) {
    if (box.w < 2 || box.h < 2) continue;
    const n = box.item.node;
    const el = document.createElement('div');
    let cls = 'node';
    if (hlSet) {
      cls += nodeMatchesHighlight(n, hlSet) ? ' highlighted' : ' dimmed';
    }
    el.className = cls;
    el.style.left = box.x + 'px';
    el.style.top = box.y + 'px';
    el.style.width = box.w + 'px';
    el.style.height = box.h + 'px';
    el.style.background = colorForNode(n, maxAbsDelta);

    if (box.w > 46 && box.h > 22) {
      const label = n.isDir ? (n.hasVirtualChildren ? n.name : n.name + '/') : n.name;
      const vbadge = n.hasVirtualChildren ? '<span class="vbadge">drill</span>' : '';
      const activeDelta = metric === 'uncompressedSize' ? (n.installDelta || 0) : (n.delta || 0);
      const sizeStr = DATA.mode === 'diff' && diffScope === 'changed'
        ? fmtSigned(activeDelta)
        : fmtBytes(n[metric]) + (DATA.mode === 'diff' && activeDelta ? ' (' + fmtSigned(activeDelta) + ')' : '');
      el.innerHTML = '<div class="node-name">' + esc(label) + vbadge + '</div>' +
        (box.h > 36 ? '<div class="node-size">' + sizeStr + '</div>' : '');
    }

    el.addEventListener('mousemove', (ev) => {
      const pct = ((box.item.value / totalVal) * 100).toFixed(1);
      const activeDelta = metric === 'uncompressedSize' ? (n.installDelta || 0) : (n.delta || 0);
      tooltip.style.display = 'block';
      tooltip.innerHTML =
        '<div class="tt-path">' + esc(n.fullPath + (n.isDir && !n.hasVirtualChildren ? '/' : '')) + '</div>' +
        '<div class="tt-row"><span class="tt-label">Download</span><span>' + fmtBytes(n.compressedSize) + '</span></div>' +
        '<div class="tt-row"><span class="tt-label">Install</span><span>' + fmtBytes(n.uncompressedSize) + '</span></div>' +
        '<div class="tt-row"><span class="tt-label">Share of view</span><span>' + pct + '%</span></div>' +
        '<div class="tt-row"><span class="tt-label">Category</span><span>' + esc(CAT_LABELS[n.category] || n.category) + '</span></div>' +
        (n.detail ? '<div class="tt-row"><span class="tt-label">Detail</span><span>' + esc(n.detail) + '</span></div>' : '') +
        (DATA.mode === 'diff' ? '<div class="tt-row"><span class="tt-label">Delta</span><span>' + fmtSigned(activeDelta) + '</span></div>' : '') +
        (n.isDir ? '<div style="margin-top:4px;color:#93a4c3;font-size:10px">' + (n.hasVirtualChildren ? 'Click to inspect internal sub-nodes' : 'Click to zoom in') + '</div>' : '');
      const tx = Math.min(window.innerWidth - 380, ev.clientX + 14);
      const ty = Math.min(window.innerHeight - 170, ev.clientY + 14);
      tooltip.style.left = Math.max(8, tx) + 'px';
      tooltip.style.top = Math.max(8, ty) + 'px';
    });
    el.addEventListener('mouseleave', () => { tooltip.style.display = 'none'; });

    if (n.isDir) {
      el.addEventListener('click', () => {
        tooltip.style.display = 'none';
        currentPath = [...currentPath, n.name];
        render();
      });
    }
    container.appendChild(el);
  }
}

function initStatic() {
  document.getElementById('hdr-title').textContent = DATA.title;
  document.getElementById('hdr-sub').textContent = DATA.subtitle;

  const dlDelta = DATA.sizes.downloadDelta
    ? '<span class="' + (DATA.sizes.downloadDelta > 0 ? 'delta-pos' : 'delta-neg') + '">' + fmtSigned(DATA.sizes.downloadDelta) + '</span>'
    : '';
  const inDelta = DATA.sizes.installDelta
    ? '<span class="' + (DATA.sizes.installDelta > 0 ? 'delta-pos' : 'delta-neg') + '">' + fmtSigned(DATA.sizes.installDelta) + '</span>'
    : '';
  const renamedMetric = DATA.mode === 'diff' && DATA.renamedCount > 0
    ? '<div class="metric"><span class="metric-label">Renamed</span><span class="metric-value">' + DATA.renamedCount + '</span></div>'
    : '';

  document.getElementById('hdr-metrics').innerHTML =
    '<div class="metric"><span class="metric-label">Download</span><span class="metric-value">' + fmtBytes(DATA.sizes.downloadSize) + dlDelta + '</span></div>' +
    '<div class="metric"><span class="metric-label">Install</span><span class="metric-value">' + fmtBytes(DATA.sizes.installSize) + inDelta + '</span></div>' +
    '<div class="metric"><span class="metric-label">Archive</span><span class="metric-value">' + fmtBytes(DATA.sizes.archiveSize) + '</span></div>' +
    renamedMetric;

  if (DATA.mode === 'diff') {
    const scopeEl = document.getElementById('diff-scope-toggle');
    scopeEl.style.display = 'inline-flex';
    scopeEl.querySelectorAll('button').forEach((btn) => {
      btn.addEventListener('click', () => {
        diffScope = btn.dataset.scope;
        scopeEl.querySelectorAll('button').forEach((b) => b.classList.toggle('active', b === btn));
        currentPath = [];
        render();
      });
    });
  }

  const legend = document.getElementById('legend');
  legend.innerHTML = '';
  if (DATA.mode === 'diff') {
    legend.innerHTML =
      '<span class="chip" style="cursor:default"><span class="dot" style="background:#dc2626"></span>Growth (+)</span>' +
      '<span class="chip" style="cursor:default"><span class="dot" style="background:#059669"></span>Shrinkage (-)</span>' +
      '<span class="chip" style="cursor:default"><span class="dot" style="background:#334155"></span>Unchanged</span>';
  }
  for (const cat of DATA.categories) {
    const chip = document.createElement('button');
    chip.className = 'chip';
    chip.dataset.cat = cat.category;
    chip.innerHTML = '<span class="dot" style="background:' + (CAT_COLORS[cat.category] || '#64748b') + '"></span>' +
      esc(cat.label) + ' <strong>' + fmtBytes(cat.compressedSize) + '</strong>';
    chip.onclick = () => {
      activeCat = activeCat === cat.category ? null : cat.category;
      currentPath = [];
      for (const el of legend.querySelectorAll('.chip[data-cat]')) {
        el.classList.toggle('dim', Boolean(activeCat && el.dataset.cat !== activeCat));
      }
      render();
    };
    legend.appendChild(chip);
  }

  const sb = document.getElementById('sidebar');
  const scoreVal = DATA.healthScore !== null ? DATA.healthScore : 0;
  const ringColor = DATA.healthScore === null ? '#64748b' : scoreVal >= 90 ? '#34d399' : scoreVal >= 70 ? '#fbbf24' : '#f87171';
  const circ = 2 * Math.PI * 26;
  const dash = (scoreVal / 100) * circ;
  const scoreLabel = DATA.healthScore !== null ? String(DATA.healthScore) : '—';
  const scoreDeltaBadge = DATA.mode === 'diff' && DATA.healthScoreDelta !== null && DATA.healthScoreDelta !== undefined && DATA.healthScoreDelta !== 0
    ? ' (' + (DATA.healthScoreDelta > 0 ? '+' : '') + DATA.healthScoreDelta + ' pts)'
    : '';

  const pillarBadges = (DATA.pillars || [])
    .map((p) => '<span class="pillar-badge">' + esc(p.pillar) + ' <strong>' + p.score + '</strong></span>')
    .join('');

  const projBanner = DATA.projected && DATA.projected.after && DATA.projected.after.length > 0
    ? '<div class="proj-banner">Top ' + DATA.projected.after.length + ' fix' + (DATA.projected.after.length === 1 ? '' : 'es') +
      ' bring score to <strong>' + DATA.projected.value + '</strong> (save ' + fmtBytes(DATA.projected.reclaimableDownloadBytes) + ' dl / ' +
      fmtBytes(DATA.projected.reclaimableInstallBytes) + ' inst).</div>'
    : '';

  let html = '<div class="score-card">' +
    '<div class="score-top">' +
      '<div class="score-ring">' +
        '<svg width="64" height="64"><circle cx="32" cy="32" r="26" fill="none" stroke="#263354" stroke-width="6"/>' +
        '<circle cx="32" cy="32" r="26" fill="none" stroke="' + ringColor + '" stroke-width="6" stroke-linecap="round" stroke-dasharray="' + dash.toFixed(1) + ' ' + circ.toFixed(1) + '"/></svg>' +
        '<div class="score-val" style="color:' + ringColor + '">' + scoreLabel + '</div>' +
      '</div>' +
      '<div class="score-meta">' +
        '<h3>Size Health Score (' + esc(DATA.healthBand) + ')' + esc(scoreDeltaBadge) + '</h3>' +
        '<p>Reclaimable: <span class="savings">' + fmtBytes(DATA.reclaimableBytes) + '</span> download (' + fmtBytes(DATA.reclaimableInstallBytes) + ' install)</p>' +
      '</div>' +
    '</div>' +
    (pillarBadges ? '<div class="pillars-row">' + pillarBadges + '</div>' : '') +
    projBanner +
  '</div>';

  html += '<h4>Audit Findings (' + DATA.findings.length + ') — click to highlight</h4>';
  if (!DATA.findings.length) {
    html += '<div class="finding"><div class="finding-title" style="color:#34d399">No size issues detected.</div></div>';
  } else {
    const orderedFindings = DATA.mode === 'diff'
      ? [...DATA.findings].sort((a, b) => (b.isNew ? 1 : 0) - (a.isNew ? 1 : 0))
      : DATA.findings;
    for (const f of orderedFindings) {
      const topFiles = (f.files || []).slice(0, 4).map((x) => '<div>' + esc(x.path) + ' (' + fmtBytes(x.size) + ')</div>').join('');
      const newBadge = f.isNew ? '<span class="badge-new">NEW</span>' : '';
      const pts = f.headlinePoints > 0 ? ' · -' + f.headlinePoints.toFixed(1) + ' pts' : '';
      html += '<div class="finding" data-fid="' + esc(f.id) + '">' +
        '<div class="finding-head"><span class="finding-badges"><span class="sev sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span>' + newBadge + '</span><span class="savings">-' + fmtBytes(f.reclaimableBytes) + pts + '</span></div>' +
        '<div class="finding-title">' + esc(f.title) + '</div>' +
        '<div class="finding-rec">' + esc(f.recommendation) + '</div>' +
        (topFiles ? '<div class="finding-files">' + topFiles + '</div>' : '') +
      '</div>';
    }
  }
  sb.innerHTML = html;

  sb.querySelectorAll('.finding[data-fid]').forEach((card) => {
    card.addEventListener('click', () => {
      const fid = card.dataset.fid;
      activeFindingId = activeFindingId === fid ? null : fid;
      updateFindingSelection();
      render();
    });
  });

  document.getElementById('search').addEventListener('input', (e) => {
    query = e.target.value;
    currentPath = [];
    render();
  });

  document.querySelectorAll('#metric-toggle button').forEach((btn) => {
    btn.addEventListener('click', () => {
      metric = btn.dataset.metric;
      document.querySelectorAll('#metric-toggle button').forEach((b) => b.classList.toggle('active', b === btn));
      render();
    });
  });

  window.addEventListener('resize', render);
}

initStatic();
render();
</script>
</body>
</html>
`;
}

export function renderInspectHtml(analysis: BundleAnalysis): string {
  return renderHtmlShell(buildInspectPayload(analysis));
}

export function renderDiffHtml(diff: BundleDiff): string {
  return renderHtmlShell(buildDiffPayload(diff));
}
