export { openBundleReader, type BundleEntry, type BundleReader } from './archive/reader.js';
export { ZipReader, type ZipEntry } from './archive/zip.js';

export * from './config/index.js';
export * from './engine/index.js';

export { parseAssetsCar } from './parsers/assets-car.js';
export { parseBinaryPlist, parsePlist, parseXmlPlist, type PlistValue } from './parsers/bplist.js';
export { parseDexHeader } from './parsers/dex.js';
export { extractAbiFromPath, parseElf } from './parsers/elf.js';
export { isMachOBuffer, parseMachO } from './parsers/macho.js';
export {
  extractEntitlementEntries,
  extractMobileProvisionXml,
  parseMobileProvision,
} from './parsers/mobileprovision.js';
export { parseAndroidBundle, type ParsedAndroidBundle } from './parsers/android.js';
export {
  parseIosBundle,
  type ParsedIosBundle,
  type ParseIosBundleOptions,
} from './parsers/ios.js';

export { runAudit, type AuditContext } from './analyzer/audit.js';
export { summarizeCategories } from './analyzer/categories.js';
export { diffAnalyses, evaluateInspectBudget, resolveEffectiveBudgets } from './analyzer/diff.js';
export {
  analyzeBundle,
  isSavedAnalysisJson,
  loadAnalysisJson,
  loadAnalysisOrBundle,
  type AnalyzeBundleOptions,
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
export {
  getStickyCommentMarker,
  renderDiffMarkdown,
  STICKY_COMMENT_MARKER,
} from './reporters/markdown.js';
export {
  CODING_AGENT_ENV_VARS,
  detectCodingAgentEnv,
  renderDiffTerminal,
  renderInspectTerminal,
  renderRuleExplainTerminal,
  renderRulesListTerminal,
  renderWhyFileTerminal,
  renderWhyFindingTerminal,
  type RuleListRow,
  type TerminalReportOptions,
} from './reporters/terminal.js';

export * from './types.js';
