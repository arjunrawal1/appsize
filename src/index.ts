export {
  estimateDirectoryDeflateSize,
  openBundleReader,
  type BundleEntry,
  type BundleReader,
} from './archive/reader.js';
export {
  isSupportedCompressionMethod,
  UnsupportedCompressionMethodError,
  ZipReader,
  type ZipEntry,
} from './archive/zip.js';

export * from './config/index.js';
export * from './engine/index.js';

export { parseArsc } from './parsers/arsc.js';
export { parseAssetsCar } from './parsers/assets-car.js';
export { parseAxmlManifest, parseResStringPool, type ParsedResStringPool } from './parsers/axml.js';
export { parseBinaryPlist, parsePlist, parseXmlPlist, type PlistValue } from './parsers/bplist.js';
export { aggregateDexPackages, extractPackagePrefix, parseDex, parseDexHeader } from './parsers/dex.js';
export { extractAbiFromPath, parseElf } from './parsers/elf.js';
export { analyzeFlutterBundle, parseFlutterAssetManifestBin } from './parsers/flutter.js';
export { isMachOBuffer, parseMachO } from './parsers/macho.js';
export {
  extractEntitlementEntries,
  extractMobileProvisionXml,
  parseMobileProvision,
} from './parsers/mobileprovision.js';
export {
  decodeProtobufMessage,
  parseBundleConfig,
  parseProtoManifest,
  parseProtoResourceTable,
  readVarint,
  type ProtobufField,
} from './parsers/protobuf.js';
export {
  analyzeJsMinification,
  analyzeReactNativeBundle,
  HERMES_MAGIC,
  isHermesBytecode,
  parseHermesHeader,
  type JsMinificationStats,
} from './parsers/react-native.js';
export { parseAndroidBundle, type ParsedAndroidBundle } from './parsers/android.js';
export {
  parseIosBundle,
  type ParsedIosBundle,
  type ParseIosBundleOptions,
} from './parsers/ios.js';

export { runAudit, type AuditContext } from './analyzer/audit.js';
export { summarizeCategories } from './analyzer/categories.js';
export {
  diffAnalyses,
  evaluateInspectBudget,
  resolveEffectiveBudgets,
  type DiffOptions,
} from './analyzer/diff.js';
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
  type MarkdownRenderOptions,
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

export {
  detectSkillTargets,
  installSkill,
  normalizeSkillTarget,
  resolveSkillSourcePath,
  resolveSkillTargetPath,
  SKILL_TARGETS,
  type SkillInstallEntry,
  type SkillInstallOptions,
  type SkillInstallResult,
  type SkillInstallStatus,
  type SkillScope,
  type SkillTarget,
} from './skill/install.js';

export * from './types.js';
