import type {
  CategoryBudgetConfig,
  FailOnLevel,
  FindingSeverity,
  Pillar,
} from './config/types.js';

export const SCHEMA_VERSION = 1 as const;
export const TOOL_VERSION = '1.0.0';

export type Platform = 'ios' | 'android';
export type BundleFormat = 'ipa' | 'xcarchive' | 'app' | 'aab' | 'apk';

export type FileCategory =
  | 'executable'
  | 'frameworks'
  | 'extensions'
  | 'assets'
  | 'localization'
  | 'resources'
  | 'metadata'
  | 'debug'
  | 'other';

export const CATEGORY_LABELS: Record<FileCategory, string> = {
  executable: 'Executables & Code',
  frameworks: 'Frameworks & Native Libs',
  extensions: 'App Extensions & Plugins',
  assets: 'Assets & Media',
  localization: 'Localization',
  resources: 'Resources & Config',
  metadata: 'Metadata & Signatures',
  debug: 'Debug Artifacts',
  other: 'Other',
};

export interface SkippedCheck {
  check: string;
  path?: string;
  reason: string;
}

export interface JsonError {
  code: string;
  message: string;
}

export interface JsonEnvelope {
  schemaVersion: 1;
  ok: boolean;
  command: string;
  toolVersion: string;
  complete: boolean;
  skippedChecks: SkippedCheck[];
  elapsedMilliseconds: number;
  error: JsonError | null;
}

export interface FileEntryReport {
  path: string;
  compressedSize: number;
  uncompressedSize: number;
  category: FileCategory;
  sha256?: string;
}

export interface CategorySummary {
  category: FileCategory;
  label: string;
  compressedSize: number;
  uncompressedSize: number;
  fileCount: number;
  percentOfDownload: number;
  percentOfInstall: number;
}

export interface MachOSectionInfo {
  name: string;
  segment: string;
  size: number;
}

export interface MachOSwiftSectionInfo {
  name: string;
  size: number;
}

export interface MachOObjCSectionInfo {
  name: string;
  size: number;
}

export interface MachOSegmentInfo {
  name: string;
  vmSize: number;
  fileSize: number;
  sections: MachOSectionInfo[];
}

export type MachOLinkedLibraryKind = 'load' | 'weak' | 'reexport' | 'lazy';

export interface MachOLinkedLibrary {
  path: string;
  kind: MachOLinkedLibraryKind;
}

export interface MachOEncryptionInfo {
  cryptId: number;
  cryptOffset: number;
  cryptSize: number;
  isEncrypted: boolean;
}

export type IosEntitlementValue = string | number | boolean | string[];

export interface IosEntitlementEntry {
  key: string;
  value: IosEntitlementValue;
}

export interface MachOCodeSignatureInfo {
  offset: number;
  size: number;
  hasEntitlements: boolean;
  entitlements: IosEntitlementEntry[];
}

export interface MachOSectionBuckets {
  codeBytes: number;
  constAndCStringBytes: number;
  swiftMetadataBytes: number;
  objcMetadataBytes: number;
  linkeditBytes: number;
  bitcodeBytes: number;
  otherBytes: number;
}

export interface MachOArchInfo {
  arch: string;
  cpuType: number;
  cpuSubtype: number;
  fileType?: number;
  offset: number;
  size: number;
  is64Bit: boolean;
  platform?: string;
  platformId?: number;
  minOsVersion?: string;
  sdkVersion?: string;
  isSimulator?: boolean;
  isSimulatorOrLegacy: boolean;
  segments: MachOSegmentInfo[];
  hasSymtab: boolean;
  symbolCount: number;
  localSymbolCount: number;
  debugSymbolCount: number;
  externalSymbolCount?: number;
  stringTableSize: number;
  isUnstripped: boolean;
  estimatedStripSavings: number;
  hasBitcode: boolean;
  bitcodeSize: number;
  swiftMetadataSize: number;
  swiftSections: MachOSwiftSectionInfo[];
  objcMetadataSize?: number;
  objcSections?: MachOObjCSectionInfo[];
  sectionBuckets?: MachOSectionBuckets;
  linkedLibraries?: MachOLinkedLibrary[];
  rpaths?: string[];
  encryption?: MachOEncryptionInfo;
  encryptedTextBytes?: number;
  codeSignature?: MachOCodeSignatureInfo;
  functionCount?: number;
  functionStartsSize?: number;
}

export interface MachOBinaryInfo {
  path: string;
  isFat: boolean;
  totalSize: number;
  compressedSize: number;
  architectures: MachOArchInfo[];
}

export type AssetsCarIdiom =
  | 'universal'
  | 'phone'
  | 'pad'
  | 'tv'
  | 'car'
  | 'watch'
  | 'marketing'
  | 'mac'
  | 'unknown';

export type AssetsCarThinningBucket =
  | 'universal'
  | 'iphone-2x'
  | 'iphone-3x'
  | 'ipad'
  | 'watch'
  | 'tv'
  | 'mac'
  | '1x-legacy';

export interface AssetsCarRendition {
  name: string;
  size?: number;
  compressedPayloadSize?: number;
  uncompressedPayloadSize?: number;
  scale?: number;
  idiom?: AssetsCarIdiom;
  appearance?: string;
  gamut?: string;
  width?: number;
  height?: number;
  pixelFormat?: string;
  encoding?: string;
  layout?: number;
  thinningBucket?: AssetsCarThinningBucket;
}

export interface AssetsCarBreakdownEntry {
  key: string;
  count: number;
  bytes: number;
}

export interface AssetsCarHeaderInfo {
  coreUiVersion: number;
  storageVersion: number;
  schemaVersion: number;
  renditionCount: number;
  mainVersionString?: string;
  versionString?: string;
  authoringTool?: string;
  deploymentPlatform?: string;
  deploymentPlatformVersion?: string;
  thinningArguments?: string;
}

export interface AssetsCarInfo {
  path: string;
  compressedSize: number;
  uncompressedSize: number;
  bomValid: boolean;
  blockCount: number;
  renditionCount: number;
  parsedRenditionCount?: number;
  unparsedRenditionCount?: number;
  totalRenditionPayloadBytes?: number;
  catalogOverheadBytes?: number;
  header?: AssetsCarHeaderInfo;
  namedAssets: AssetsCarRendition[];
  byPixelFormat?: AssetsCarBreakdownEntry[];
  byEncoding?: AssetsCarBreakdownEntry[];
  byScale?: AssetsCarBreakdownEntry[];
  byIdiom?: AssetsCarBreakdownEntry[];
  parseNote?: string;
}

export type ProvisioningProfileType =
  | 'development'
  | 'ad-hoc'
  | 'app-store'
  | 'enterprise'
  | 'unknown';

export interface ProvisioningProfileInfo {
  path: string;
  name?: string;
  uuid?: string;
  profileType: ProvisioningProfileType;
  teamId?: string;
  teamName?: string;
  appId?: string;
  appIdName?: string;
  creationDate?: string;
  expirationDate?: string;
  provisionsAllDevices: boolean;
  provisionedDeviceCount: number;
  entitlements: IosEntitlementEntry[];
}

export interface IosFrameworkInfo {
  name: string;
  path: string;
  compressedSize: number;
  uncompressedSize: number;
}

export interface IosExtensionInfo {
  name: string;
  path: string;
  compressedSize: number;
  uncompressedSize: number;
  bundleId?: string;
}

export interface IosLocalizationInfo {
  locale: string;
  compressedSize: number;
  uncompressedSize: number;
  fileCount: number;
}

export interface IosAssetsCarThinningSavings {
  downloadBytes: number;
  installBytes: number;
}

export interface IosMetadata {
  appName?: string;
  bundleId?: string;
  version?: string;
  buildNumber?: string;
  minOsVersion?: string;
  executableName?: string;
  appBundlePath: string;
  binaries: MachOBinaryInfo[];
  frameworks: IosFrameworkInfo[];
  extensions: IosExtensionInfo[];
  assetsCars: AssetsCarInfo[];
  localizations: IosLocalizationInfo[];
  provisioningProfile?: ProvisioningProfileInfo;
  isEncrypted?: boolean;
  fairplayEstimateApplied?: boolean;
  fairplayOverheadBytes?: number;
  estimatedRawArm64DownloadSize?: number;
  estimatedAssetsCarThinningSavings?: IosAssetsCarThinningSavings;
  estimatedArm64DownloadSize: number;
  estimatedArm64InstallSize: number;
}

export interface DexPackageAttribution {
  packageName: string;
  classCount: number;
  methodCount: number;
  fieldCount: number;
  codeBytes: number;
  estimatedBytes: number;
}

export interface DexClassAttribution {
  className: string;
  packageName: string;
  methodCount: number;
  fieldCount: number;
  codeBytes: number;
  estimatedBytes: number;
}

export interface DexFileInfo {
  path: string;
  version: string;
  fileSize: number;
  compressedSize: number;
  stringIdsSize: number;
  typeIdsSize: number;
  protoIdsSize: number;
  fieldIdsSize: number;
  methodIdsSize: number;
  classDefsSize: number;
  codeBytes?: number;
  debugInfoItemCount?: number;
  obfuscatedClassCount?: number;
  obfuscatedClassRatio?: number;
  likelyObfuscated?: boolean;
  packages?: DexPackageAttribution[];
  topClasses?: DexClassAttribution[];
}

export interface ElfBinaryInfo {
  path: string;
  abi: string;
  is64Bit: boolean;
  endianness: 'little' | 'big';
  machine: string;
  fileSize: number;
  compressedSize: number;
  hasSymtab: boolean;
  symtabSize: number;
  hasDebugSections: boolean;
  debugSize: number;
  debugSections: string[];
  isUnstripped: boolean;
  reclaimableBytes: number;
  minLoadAlign?: number;
  is16KbAligned?: boolean;
  soname?: string;
  neededLibs?: string[];
  textSize?: number;
  rodataSize?: number;
  dataSize?: number;
  dynsymSize?: number;
  dynstrSize?: number;
  compressionMethod?: number;
  isUncompressedInArchive?: boolean;
}

export interface AndroidManifestInfo {
  packageName?: string;
  versionName?: string;
  versionCode?: number;
  minSdkVersion?: number;
  targetSdkVersion?: number;
  compileSdkVersion?: number;
  extractNativeLibs?: boolean;
  debuggable?: boolean;
  allowBackup?: boolean;
  split?: string;
}

export type AndroidSplitDimensionType =
  | 'ABI'
  | 'SCREEN_DENSITY'
  | 'LANGUAGE'
  | 'TEXTURE_COMPRESSION_FORMAT'
  | 'DEVICE_TIER'
  | 'COUNTRY_SET'
  | 'UNSPECIFIED';

export interface AndroidSplitDimensionInfo {
  dimension: AndroidSplitDimensionType;
  negate: boolean;
}

export interface AndroidBundleConfigInfo {
  bundletoolVersion?: string;
  splitDimensions: AndroidSplitDimensionInfo[];
  abiSplitEnabled: boolean;
  densitySplitEnabled: boolean;
  languageSplitEnabled: boolean;
  uncompressNativeLibraries?: boolean;
  uncompressDexFiles?: boolean;
  uncompressedGlobs: string[];
}

export interface AndroidResourceTypeBreakdown {
  type: string;
  entryCount: number;
  configCount: number;
  bytes: number;
}

export interface AndroidResourceTableInfo {
  format: 'arsc' | 'proto';
  packageCount: number;
  packageNames: string[];
  stringPoolSize: number;
  stringCount: number;
  totalEntries: number;
  types: AndroidResourceTypeBreakdown[];
  locales: string[];
  densities: string[];
}

export type NativeLibPackagingStatus =
  | 'ok'
  | 'uncompressed-with-extract-true'
  | 'compressed-with-extract-false'
  | 'unknown';

export interface AndroidNativeLibPackagingInfo {
  extractNativeLibs?: boolean;
  uncompressedCount: number;
  compressedCount: number;
  uncompressedBytes: number;
  compressedBytes: number;
  unaligned16KbCount: number;
  status: NativeLibPackagingStatus;
}

export interface AndroidAbiInfo {
  abi: string;
  compressedSize: number;
  uncompressedSize: number;
  libCount: number;
}

export interface AndroidBucketSize {
  compressed: number;
  uncompressed: number;
  fileCount: number;
}

export interface AndroidMetadata {
  format: 'aab' | 'apk';
  manifest?: AndroidManifestInfo;
  bundleConfig?: AndroidBundleConfigInfo;
  resourceTable?: AndroidResourceTableInfo;
  dexFiles: DexFileInfo[];
  dexPackages?: DexPackageAttribution[];
  totalDexMethods: number;
  totalDexStrings: number;
  totalDexTypes: number;
  totalDexClasses: number;
  multidexCount: number;
  nativeLibs: ElfBinaryInfo[];
  nativeLibPackaging?: AndroidNativeLibPackagingInfo;
  abis: AndroidAbiInfo[];
  res: AndroidBucketSize;
  assets: AndroidBucketSize;
  resourcesArsc: { compressed: number; uncompressed: number };
  kotlin: AndroidBucketSize;
  metaInf: AndroidBucketSize;
  estimatedPrimaryAbiDownloadSize: number;
  estimatedPrimaryAbiInstallSize: number;
  primaryAbi?: string;
}

export type JsEngineKind = 'hermes' | 'jsc' | 'v8';

export interface HermesBytecodeInfo {
  version: number;
  fileLength: number;
  globalCodeIndex: number;
  functionCount: number;
  stringKindCount: number;
  identifierCount: number;
  stringCount: number;
  overflowStringCount: number;
  stringStorageSize: number;
  bigIntCount: number;
  bigIntStorageSize: number;
  regExpCount: number;
  regExpStorageSize: number;
  arrayBufferSize: number;
  objKeyBufferSize: number;
  objValueBufferSize: number;
  cjsModuleCount: number;
  functionSourceCount: number;
  debugInfoOffset: number;
  debugInfoBytes: number;
  hasDebugInfo: boolean;
}

export interface ReactNativeBundleFileInfo {
  path: string;
  kind: 'hermes' | 'js';
  compressedSize: number;
  uncompressedSize: number;
  hermes?: HermesBytecodeInfo;
  isMinified?: boolean;
  whitespaceRatio?: number;
  averageLineLength?: number;
  hasSourceMappingUrl?: boolean;
}

export interface ReactNativeSourcemapInfo {
  path: string;
  compressedSize: number;
  uncompressedSize: number;
}

export interface ReactNativeMetadata {
  detected: true;
  isExpo: boolean;
  jsEngines: JsEngineKind[];
  hasDualJsEngines: boolean;
  bundles: ReactNativeBundleFileInfo[];
  sourcemaps: ReactNativeSourcemapInfo[];
  totalJsBundleDownloadBytes: number;
  totalJsBundleInstallBytes: number;
  totalHermesDownloadBytes: number;
  totalHermesInstallBytes: number;
  totalHermesDebugInfoBytes: number;
  jsBundleSharePercent: number;
}

export interface FlutterAssetBucketSummary {
  category: 'images' | 'fonts' | 'shaders' | 'manifests' | 'other';
  fileCount: number;
  compressedSize: number;
  uncompressedSize: number;
}

export interface FlutterIconFontInfo {
  path: string;
  fontName: string;
  compressedSize: number;
  uncompressedSize: number;
}

export interface FlutterUnsplitDebugBinary {
  path: string;
  debugBytes: number;
  detail: string;
}

export interface FlutterMetadata {
  detected: true;
  appSnapshotDownloadBytes: number;
  appSnapshotInstallBytes: number;
  engineDownloadBytes: number;
  engineInstallBytes: number;
  flutterAssetsDownloadBytes: number;
  flutterAssetsInstallBytes: number;
  flutterAssetsFileCount: number;
  assetBreakdown: FlutterAssetBucketSummary[];
  manifestAssetCount: number;
  manifestFontFamilies: string[];
  noticesCompressedBytes: number;
  noticesUncompressedBytes: number;
  shaderCount: number;
  shaderBytes: number;
  nonTreeShakenIconFonts: FlutterIconFontInfo[];
  hasUnsplitDebugInfo: boolean;
  unsplitDebugInfoBytes: number;
  unsplitDebugBinaries: FlutterUnsplitDebugBinary[];
  flutterSharePercent: number;
}

export type Confidence = 'high' | 'medium' | 'low';

export type FixKind =
  | 'build-setting'
  | 'asset-optimization'
  | 'packaging'
  | 'dependency'
  | 'deduplication'
  | 'info';

export interface FindingFix {
  kind: FixKind;
  summary: string;
  steps: string[];
}

export interface FindingFile {
  path: string;
  downloadBytes: number;
  installBytes: number;
  detail?: string;
}

export interface Finding {
  id: string;
  ruleId: string;
  fingerprint: string;
  pillar: Pillar;
  severity: FindingSeverity;
  confidence: Confidence;
  scored: boolean;
  structural: boolean;
  title: string;
  description: string;
  grossReclaimableDownloadBytes: number;
  grossReclaimableInstallBytes: number;
  netReclaimableDownloadBytes: number;
  netReclaimableInstallBytes: number;
  headlinePoints: number;
  evidence: Record<string, unknown>;
  fix: FindingFix;
  docs: string;
  tags: string[];
  files: FindingFile[];
  accepted?: boolean;
  acceptedReason?: string;
  acceptedExpires?: string;
}

export type ScoreBand = 'Good' | 'Fair' | 'Poor';
export type HealthGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface PillarScore {
  pillar: Pillar;
  weight: number;
  score: number;
  bytePenalty: number;
  structuralPenalty: number;
  findingCount: number;
  reclaimableDownloadBytes: number;
  reclaimableInstallBytes: number;
}

export interface ScoreProjection {
  value: number;
  band: ScoreBand;
  after: string[];
  reclaimableDownloadBytes: number;
  reclaimableInstallBytes: number;
}

export interface ExpiredIgnoreNotice {
  id: string;
  reason: string;
  expires: string;
}

export interface AuditSummary {
  totalFindings: number;
  activeFindings: number;
  acceptedFindings: number;
  errorCount: number;
  warningCount: number;
  reclaimableDownloadBytes: number;
  reclaimableInstallBytes: number;
  grossReclaimableDownloadBytes: number;
  grossReclaimableInstallBytes: number;
}

export interface AuditReport {
  score: number | null;
  band: ScoreBand | null;
  grade: HealthGrade | null;
  scoreOmittedReason: string | null;
  acceptedPoints: number;
  projected: ScoreProjection | null;
  pillars: PillarScore[];
  summary: AuditSummary;
  totalReclaimableBytes: number;
  totalReclaimableInstallBytes: number;
  findings: Finding[];
  acceptedFindings: Finding[];
  expiredIgnores: ExpiredIgnoreNotice[];
}

export interface BundleSizes {
  archiveSize: number;
  downloadSize: number;
  rawDownloadSize?: number;
  fairplayOverheadBytes?: number;
  installSize: number;
  totalCompressedSize: number;
  totalUncompressedSize: number;
}

export interface BundleAnalysis extends JsonEnvelope {
  schemaVersion: 1;
  ok: true;
  command: 'inspect';
  error: null;
  inputPath: string;
  fileName: string;
  platform: Platform;
  format: BundleFormat;
  sizes: BundleSizes;
  fileCount: number;
  categories: CategorySummary[];
  files: FileEntryReport[];
  ios?: IosMetadata;
  android?: AndroidMetadata;
  reactNative?: ReactNativeMetadata;
  flutter?: FlutterMetadata;
  audit: AuditReport;
  budget?: BudgetEvaluation;
}

export interface SizeBudgetOptions {
  maxSizeBytes?: number;
  maxInstallSizeBytes?: number;
  maxIncreaseBytes?: number;
  maxIncreasePercent?: number;
  maxInstallIncreaseBytes?: number;
  maxInstallIncreasePercent?: number;
  minScore?: number;
  failOn?: FailOnLevel;
  categoryBudgets?: Partial<Record<FileCategory, CategoryBudgetConfig>>;
}

export type BudgetViolationRule =
  | 'max-size'
  | 'max-install-size'
  | 'max-increase-bytes'
  | 'max-increase-percent'
  | 'max-install-increase-bytes'
  | 'max-install-increase-percent'
  | 'min-score'
  | 'category-max-size'
  | 'category-max-install-size'
  | 'category-max-increase'
  | 'category-max-increase-percent'
  | 'fail-on';

export interface BudgetViolation {
  rule: BudgetViolationRule;
  message: string;
  limit: number;
  actual: number;
  scope?: string;
}

export interface BudgetEvaluation {
  passed: boolean;
  violations: BudgetViolation[];
}

export interface CategoryDiff {
  category: FileCategory;
  label: string;
  baseDownload: number;
  headDownload: number;
  downloadDelta: number;
  downloadDeltaPercent: number;
  baseInstall: number;
  headInstall: number;
  installDelta: number;
}

export interface FileDiffEntry {
  path: string;
  category: FileCategory;
  status: 'added' | 'removed' | 'grown' | 'shrunk';
  baseCompressed: number;
  headCompressed: number;
  compressedDelta: number;
  baseUncompressed: number;
  headUncompressed: number;
  uncompressedDelta: number;
}

export interface RenamedFileDiffEntry {
  fromPath: string;
  toPath: string;
  category: FileCategory;
  sha256: string;
  compressedSize: number;
  uncompressedSize: number;
}

export interface AssetsCarDiffEntry {
  catalogPath: string;
  name: string;
  scale?: number;
  idiom?: string;
  appearance?: string;
  status: 'added' | 'removed' | 'grown' | 'shrunk';
  baseBytes: number;
  headBytes: number;
  deltaBytes: number;
  detail?: string;
}

export interface FrameworkDiffEntry {
  name: string;
  path: string;
  status: 'added' | 'removed' | 'grown' | 'shrunk';
  baseDownload: number;
  headDownload: number;
  downloadDelta: number;
  baseInstall: number;
  headInstall: number;
  installDelta: number;
}

export interface DexPackageDiffEntry {
  packageName: string;
  status: 'added' | 'removed' | 'grown' | 'shrunk';
  baseBytes: number;
  headBytes: number;
  deltaBytes: number;
  baseMethodCount: number;
  headMethodCount: number;
  methodCountDelta: number;
}

export interface AbiDiffEntry {
  abi: string;
  status: 'added' | 'removed' | 'grown' | 'shrunk';
  baseDownload: number;
  headDownload: number;
  downloadDelta: number;
  baseInstall: number;
  headInstall: number;
  installDelta: number;
  baseLibCount: number;
  headLibCount: number;
}

export interface DiffBundleSummary {
  fileName: string;
  inputPath: string;
  platform: Platform;
  format: BundleFormat;
  sizes: BundleSizes;
  fileCount: number;
  healthScore: number | null;
  healthBand: ScoreBand | null;
  healthGrade: HealthGrade | null;
}

export interface BundleDiff extends JsonEnvelope {
  schemaVersion: 1;
  ok: true;
  command: 'diff';
  error: null;
  base: DiffBundleSummary;
  head: DiffBundleSummary;
  deltas: {
    archiveSize: number;
    archiveSizePercent: number;
    downloadSize: number;
    downloadSizePercent: number;
    installSize: number;
    installSizePercent: number;
    totalUncompressedSize: number;
    totalUncompressedSizePercent: number;
    fileCount: number;
    healthScore: number | null;
  };
  categories: CategoryDiff[];
  addedFiles: FileDiffEntry[];
  removedFiles: FileDiffEntry[];
  grownFiles: FileDiffEntry[];
  shrunkFiles: FileDiffEntry[];
  renamedFiles: RenamedFileDiffEntry[];
  assetsCarDiff: AssetsCarDiffEntry[];
  frameworkDiff: FrameworkDiffEntry[];
  extensionDiff: FrameworkDiffEntry[];
  dexPackageDiff: DexPackageDiffEntry[];
  abiDiff: AbiDiffEntry[];
  newFindings: Finding[];
  resolvedFindings: Finding[];
  headAnalysis: BundleAnalysis;
  budget: BudgetEvaluation;
}
