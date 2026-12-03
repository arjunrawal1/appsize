import type { BundleAnalysis, BundleDiff } from '../types.js';

function safeJsonForScript(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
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
  healthScore: number;
  healthGrade: string;
  reclaimableBytes: number;
  reclaimableInstallBytes: number;
  findings: Array<{
    id: string;
    ruleId: string;
    severity: string;
    title: string;
    reclaimableBytes: number;
    recommendation: string;
    files: Array<{ path: string; size: number }>;
  }>;
  categories: BundleAnalysis['categories'];
  files: Array<{
    path: string;
    category: string;
    compressedSize: number;
    uncompressedSize: number;
    delta?: number;
    status?: string;
  }>;
}

function buildInspectPayload(analysis: BundleAnalysis): HtmlTreemapPayload {
  const title = analysis.ios?.appName
    ? `${analysis.ios.appName} — ${analysis.fileName}`
    : analysis.fileName;
  const parts = [`${analysis.platform.toUpperCase()} (${analysis.format})`, `${analysis.fileCount.toLocaleString()} files`];
  if (analysis.ios?.bundleId) parts.push(analysis.ios.bundleId);
  if (analysis.ios?.version) parts.push(`v${analysis.ios.version}`);
  if (analysis.android?.primaryAbi) parts.push(analysis.android.primaryAbi);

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
    healthScore: analysis.audit.score ?? 0,
    healthGrade: analysis.audit.band ?? analysis.audit.grade ?? 'N/A',
    reclaimableBytes: analysis.audit.summary.reclaimableDownloadBytes,
    reclaimableInstallBytes: analysis.audit.summary.reclaimableInstallBytes,
    findings: analysis.audit.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      severity: f.severity,
      title: f.title,
      reclaimableBytes: f.netReclaimableDownloadBytes,
      recommendation: f.fix.summary,
      files: f.files.map((x) => ({ path: x.path, size: x.downloadBytes })),
    })),
    categories: analysis.categories,
    files: analysis.files.map((f) => ({
      path: f.path,
      category: f.category,
      compressedSize: f.compressedSize,
      uncompressedSize: f.uncompressedSize,
    })),
  };
}

function buildDiffPayload(diff: BundleDiff): HtmlTreemapPayload {
  const deltaMap = new Map<string, { delta: number; status: string }>();
  for (const item of [...diff.addedFiles, ...diff.grownFiles, ...diff.shrunkFiles]) {
    deltaMap.set(item.path, { delta: item.compressedDelta, status: item.status });
  }

  return {
    mode: 'diff',
    title: `${diff.base.fileName} → ${diff.head.fileName}`,
    subtitle: `${diff.head.platform.toUpperCase()} (${diff.head.format}) • Diff Treemap`,
    platform: diff.head.platform,
    format: diff.head.format,
    sizes: {
      downloadSize: diff.head.sizes.downloadSize,
      installSize: diff.head.sizes.installSize,
      archiveSize: diff.head.sizes.archiveSize,
      downloadDelta: diff.deltas.downloadSize,
      installDelta: diff.deltas.installSize,
    },
    healthScore: diff.head.healthScore ?? 0,
    healthGrade: diff.head.healthBand ?? diff.head.healthGrade ?? 'N/A',
    reclaimableBytes: diff.headAnalysis.audit.summary.reclaimableDownloadBytes,
    reclaimableInstallBytes: diff.headAnalysis.audit.summary.reclaimableInstallBytes,
    findings: diff.headAnalysis.audit.findings.map((f) => ({
      id: f.id,
      ruleId: f.ruleId,
      severity: f.severity,
      title: f.title,
      reclaimableBytes: f.netReclaimableDownloadBytes,
      recommendation: f.fix.summary,
      files: f.files.map((x) => ({ path: x.path, size: x.downloadBytes })),
    })),
    categories: diff.headAnalysis.categories,
    files: diff.headAnalysis.files.map((f) => {
      const change = deltaMap.get(f.path);
      return {
        path: f.path,
        category: f.category,
        compressedSize: f.compressedSize,
        uncompressedSize: f.uncompressedSize,
        delta: change?.delta ?? 0,
        status: change?.status ?? 'unchanged',
      };
    }),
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
  .controls { display: flex; align-items: center; gap: 8px; }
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
    border: 1px solid rgba(7, 11, 22, 0.75);
    border-radius: 3px;
    padding: 4px 6px;
    cursor: pointer;
    transition: filter 0.1s ease;
    user-select: none;
  }
  .node:hover { filter: brightness(1.18); z-index: 2; border-color: #ffffff; }
  .node-name {
    font-size: 11px;
    font-weight: 600;
    color: #fff;
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.65);
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .node-size {
    font-size: 10px;
    color: rgba(255, 255, 255, 0.85);
    text-shadow: 0 1px 2px rgba(0, 0, 0, 0.65);
    font-variant-numeric: tabular-nums;
  }

  .sidebar {
    width: 340px;
    flex-shrink: 0;
    background: var(--surface);
    border-left: 1px solid var(--border);
    display: flex;
    flex-direction: column;
    overflow-y: auto;
    padding: 16px;
    gap: 14px;
  }
  .score-card {
    display: flex;
    align-items: center;
    gap: 14px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
  }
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
  }
  .finding-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
  .sev {
    font-size: 10px;
    font-weight: 700;
    text-transform: uppercase;
    padding: 2px 6px;
    border-radius: 4px;
  }
  .sev-error { background: rgba(248, 113, 113, 0.2); color: #fca5a5; }
  .sev-warn { background: rgba(251, 191, 36, 0.2); color: #fde68a; }
  .sev-critical { background: rgba(248, 113, 113, 0.2); color: #fca5a5; }
  .sev-high { background: rgba(251, 146, 60, 0.2); color: #fdba74; }
  .sev-medium { background: rgba(251, 191, 36, 0.2); color: #fde68a; }
  .sev-low { background: rgba(56, 189, 248, 0.2); color: #7dd3fc; }
  .sev-info { background: rgba(148, 163, 184, 0.2); color: #cbd5e1; }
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
    max-width: 420px;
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
      <input class="search" id="search" type="text" placeholder="Filter paths (e.g. Frameworks, .png)..." />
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

function buildTree(files) {
  const root = { name: 'Root', fullPath: '', isDir: true, children: new Map(), compressedSize: 0, uncompressedSize: 0, delta: 0, category: 'other' };
  const q = query.trim().toLowerCase();

  for (const f of files) {
    if (activeCat && f.category !== activeCat) continue;
    if (q && !f.path.toLowerCase().includes(q)) continue;
    const parts = f.path.split('/').filter(Boolean);
    let node = root;
    node.compressedSize += f.compressedSize;
    node.uncompressedSize += f.uncompressedSize;
    node.delta += (f.delta || 0);

    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      const isLast = i === parts.length - 1;
      const key = isLast ? 'f:' + part : 'd:' + part;
      let child = node.children.get(key);
      if (!child) {
        child = {
          name: part,
          fullPath: parts.slice(0, i + 1).join('/'),
          isDir: !isLast,
          children: new Map(),
          compressedSize: 0,
          uncompressedSize: 0,
          delta: 0,
          category: f.category,
          catTotals: {},
          status: f.status || 'unchanged',
        };
        node.children.set(key, child);
      }
      child.compressedSize += f.compressedSize;
      child.uncompressedSize += f.uncompressedSize;
      child.delta += (f.delta || 0);
      child.catTotals[f.category] = (child.catTotals[f.category] || 0) + f[metric];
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

function colorForNode(node) {
  if (DATA.mode === 'diff' && node.delta) {
    if (node.delta > 0) return '#dc2626';
    if (node.delta < 0) return '#059669';
  }
  return CAT_COLORS[node.category] || CAT_COLORS.other;
}

function render() {
  const root = buildTree(DATA.files);
  const current = getNodeAtPath(root, currentPath);

  // Breadcrumbs
  const bc = document.getElementById('breadcrumbs');
  bc.innerHTML = '';
  const rootBtn = document.createElement('button');
  rootBtn.className = 'crumb';
  rootBtn.textContent = 'Root (' + fmtBytes(root[metric]) + ')';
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
    btn.textContent = seg + ' (' + fmtBytes(walk[metric]) + ')';
    btn.onclick = () => { currentPath = currentPath.slice(0, idx + 1); render(); };
    bc.appendChild(btn);
  });

  // Treemap
  const container = document.getElementById('treemap');
  container.innerHTML = '';
  const rect = container.getBoundingClientRect();
  const children = Array.from(current.children.values()).map((node) => ({
    node,
    value: Math.max(0, node[metric]),
  }));

  if (!children.length || children.every((c) => c.value === 0)) {
    container.innerHTML = '<div class="empty-state">No files match the current filter.</div>';
    return;
  }

  const boxes = squarify(children, 0, 0, rect.width, rect.height);
  const totalVal = Math.max(1, current[metric]);
  const tooltip = document.getElementById('tooltip');

  for (const box of boxes) {
    if (box.w < 2 || box.h < 2) continue;
    const n = box.item.node;
    const el = document.createElement('div');
    el.className = 'node';
    el.style.left = box.x + 'px';
    el.style.top = box.y + 'px';
    el.style.width = box.w + 'px';
    el.style.height = box.h + 'px';
    el.style.background = colorForNode(n);

    if (box.w > 46 && box.h > 22) {
      const label = n.isDir ? n.name + '/' : n.name;
      el.innerHTML = '<div class="node-name">' + esc(label) + '</div>' +
        (box.h > 36 ? '<div class="node-size">' + fmtBytes(n[metric]) + (DATA.mode === 'diff' && n.delta ? ' (' + fmtSigned(n.delta) + ')' : '') + '</div>' : '');
    }

    el.addEventListener('mousemove', (ev) => {
      const pct = ((n[metric] / totalVal) * 100).toFixed(1);
      tooltip.style.display = 'block';
      tooltip.innerHTML =
        '<div class="tt-path">' + esc(n.fullPath + (n.isDir ? '/' : '')) + '</div>' +
        '<div class="tt-row"><span class="tt-label">Download</span><span>' + fmtBytes(n.compressedSize) + '</span></div>' +
        '<div class="tt-row"><span class="tt-label">Install</span><span>' + fmtBytes(n.uncompressedSize) + '</span></div>' +
        '<div class="tt-row"><span class="tt-label">Share of view</span><span>' + pct + '%</span></div>' +
        '<div class="tt-row"><span class="tt-label">Category</span><span>' + esc(CAT_LABELS[n.category] || n.category) + '</span></div>' +
        (DATA.mode === 'diff' ? '<div class="tt-row"><span class="tt-label">Delta</span><span>' + fmtSigned(n.delta || 0) + '</span></div>' : '') +
        (n.isDir ? '<div style="margin-top:4px;color:#93a4c3;font-size:10px">Click to zoom in</div>' : '');
      const tx = Math.min(window.innerWidth - 360, ev.clientX + 14);
      const ty = Math.min(window.innerHeight - 160, ev.clientY + 14);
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

  document.getElementById('hdr-metrics').innerHTML =
    '<div class="metric"><span class="metric-label">Download</span><span class="metric-value">' + fmtBytes(DATA.sizes.downloadSize) + dlDelta + '</span></div>' +
    '<div class="metric"><span class="metric-label">Install</span><span class="metric-value">' + fmtBytes(DATA.sizes.installSize) + inDelta + '</span></div>' +
    '<div class="metric"><span class="metric-label">Archive</span><span class="metric-value">' + fmtBytes(DATA.sizes.archiveSize) + '</span></div>';

  // Legend
  const legend = document.getElementById('legend');
  legend.innerHTML = '';
  for (const cat of DATA.categories) {
    const chip = document.createElement('button');
    chip.className = 'chip';
    chip.dataset.cat = cat.category;
    chip.innerHTML = '<span class="dot" style="background:' + (CAT_COLORS[cat.category] || '#64748b') + '"></span>' +
      esc(cat.label) + ' <strong>' + fmtBytes(cat.compressedSize) + '</strong>';
    chip.onclick = () => {
      activeCat = activeCat === cat.category ? null : cat.category;
      currentPath = [];
      for (const el of legend.querySelectorAll('.chip')) {
        el.classList.toggle('dim', Boolean(activeCat && el.dataset.cat !== activeCat));
      }
      render();
    };
    legend.appendChild(chip);
  }

  // Sidebar
  const sb = document.getElementById('sidebar');
  const ringColor = DATA.healthScore >= 85 ? '#34d399' : DATA.healthScore >= 65 ? '#fbbf24' : '#f87171';
  const circ = 2 * Math.PI * 26;
  const dash = (DATA.healthScore / 100) * circ;

  let html = '<div class="score-card">' +
    '<div class="score-ring">' +
      '<svg width="64" height="64"><circle cx="32" cy="32" r="26" fill="none" stroke="#263354" stroke-width="6"/>' +
      '<circle cx="32" cy="32" r="26" fill="none" stroke="' + ringColor + '" stroke-width="6" stroke-linecap="round" stroke-dasharray="' + dash.toFixed(1) + ' ' + circ.toFixed(1) + '"/></svg>' +
      '<div class="score-val" style="color:' + ringColor + '">' + DATA.healthScore + '</div>' +
    '</div>' +
    '<div class="score-meta">' +
      '<h3>Size Health Score (Grade ' + esc(DATA.healthGrade) + ')</h3>' +
      '<p>Reclaimable: <span class="savings">' + fmtBytes(DATA.reclaimableBytes) + '</span> download (' + fmtBytes(DATA.reclaimableInstallBytes) + ' install)</p>' +
    '</div></div>';

  html += '<h4>Optimization Findings (' + DATA.findings.length + ')</h4>';
  if (!DATA.findings.length) {
    html += '<div class="finding"><div class="finding-title" style="color:#34d399">No size issues detected.</div></div>';
  } else {
    for (const f of DATA.findings) {
      const topFiles = (f.files || []).slice(0, 4).map((x) => '<div>' + esc(x.path) + ' (' + fmtBytes(x.size) + ')</div>').join('');
      html += '<div class="finding">' +
        '<div class="finding-head"><span class="sev sev-' + esc(f.severity) + '">' + esc(f.severity) + '</span><span class="savings">-' + fmtBytes(f.reclaimableBytes) + '</span></div>' +
        '<div class="finding-title">' + esc(f.title) + '</div>' +
        '<div class="finding-rec">' + esc(f.recommendation) + '</div>' +
        (topFiles ? '<div class="finding-files">' + topFiles + '</div>' : '') +
      '</div>';
    }
  }
  sb.innerHTML = html;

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
