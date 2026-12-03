export { openBundleReader, type BundleEntry, type BundleReader } from './archive/reader.js';
export { ZipReader, type ZipEntry } from './archive/zip.js';

export { parseAssetsCar } from './parsers/assets-car.js';
export { parseBinaryPlist, parsePlist, parseXmlPlist, type PlistValue } from './parsers/bplist.js';
export { parseDexHeader } from './parsers/dex.js';
export { extractAbiFromPath, parseElf } from './parsers/elf.js';
export { isMachOBuffer, parseMachO } from './parsers/macho.js';
export { parseAndroidBundle, type ParsedAndroidBundle } from './parsers/android.js';
export { parseIosBundle, type ParsedIosBundle } from './parsers/ios.js';

export { runAudit, type AuditContext } from './analyzer/audit.js';
export { summarizeCategories } from './analyzer/categories.js';
export { diffAnalyses, evaluateInspectBudget } from './analyzer/diff.js';
export {
  analyzeBundle,
  isSavedAnalysisJson,
  loadAnalysisJson,
  loadAnalysisOrBundle,
} from './analyzer/inspect.js';

export {
  createColorizer,
  formatBytes,
  formatSignedBytes,
  formatSignedPercent,
  parseSizeLimit,
  type ParsedSizeLimit,
} from './reporters/format.js';
export { renderDiffHtml, renderInspectHtml } from './reporters/html.js';
export { renderDiffMarkdown, STICKY_COMMENT_MARKER } from './reporters/markdown.js';
export {
  renderDiffTerminal,
  renderInspectTerminal,
  type TerminalReportOptions,
} from './reporters/terminal.js';

export * from './types.js';
