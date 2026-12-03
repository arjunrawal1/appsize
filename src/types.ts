export const TOOL_VERSION = '0.1.0';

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

export interface MachOSegmentInfo {
  name: string;
  vmSize: number;
  fileSize: number;
  sections: MachOSectionInfo[];
}

export interface MachOArchInfo {
  arch: string;
  cpuType: number;
  cpuSubtype: number;
  offset: number;
  size: number;
  is64Bit: boolean;
  isSimulatorOrLegacy: boolean;
  segments: MachOSegmentInfo[];
  hasSymtab: boolean;
  symbolCount: number;
  localSymbolCount: number;
  debugSymbolCount: number;
  stringTableSize: number;
  isUnstripped: boolean;
  estimatedStripSavings: number;
  hasBitcode: boolean;
  bitcodeSize: number;
  swiftMetadataSize: number;
  swiftSections: Record<string, number>;
}

export interface MachOBinaryInfo {
  path: string;
  isFat: boolean;
  totalSize: number;
  compressedSize: number;
  architectures: MachOArchInfo[];
}

export interface AssetsCarRendition {
  name: string;
  size?: number;
}

export interface AssetsCarInfo {
  path: string;
  compressedSize: number;
  uncompressedSize: number;
  bomValid: boolean;
  blockCount: number;
  renditionCount: number;
  namedAssets: AssetsCarRendition[];
  parseNote?: string;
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
  estimatedArm64DownloadSize: number;
  estimatedArm64InstallSize: number;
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
  dexFiles: DexFileInfo[];
  totalDexMethods: number;
  totalDexStrings: number;
  totalDexTypes: number;
  totalDexClasses: number;
  multidexCount: number;
  nativeLibs: ElfBinaryInfo[];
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

export type AuditSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface AuditFindingFile {
  path: string;
  size: number;
}

export interface AuditFinding {
  id: string;
  rule: string;
  severity: AuditSeverity;
  title: string;
  description: string;
  reclaimableBytes: number;
  reclaimableInstallBytes: number;
  recommendation: string;
  files: AuditFindingFile[];
}

export type HealthGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface AuditReport {
  score: number;
  grade: HealthGrade;
  totalReclaimableBytes: number;
  totalReclaimableInstallBytes: number;
  findings: AuditFinding[];
}

export interface BundleSizes {
  archiveSize: number;
  downloadSize: number;
  installSize: number;
  totalCompressedSize: number;
  totalUncompressedSize: number;
}

export interface BundleAnalysis {
  schemaVersion: '1.0';
  toolVersion: string;
  analyzedAt: string;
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
  audit: AuditReport;
}

export interface SizeBudgetOptions {
  maxSizeBytes?: number;
  maxIncreaseBytes?: number;
  maxIncreasePercent?: number;
}

export interface BudgetViolation {
  rule: 'max-size' | 'max-increase-bytes' | 'max-increase-percent';
  message: string;
  limit: number;
  actual: number;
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

export interface BundleDiff {
  base: {
    fileName: string;
    inputPath: string;
    platform: Platform;
    format: BundleFormat;
    sizes: BundleSizes;
    fileCount: number;
    healthScore: number;
    healthGrade: HealthGrade;
  };
  head: {
    fileName: string;
    inputPath: string;
    platform: Platform;
    format: BundleFormat;
    sizes: BundleSizes;
    fileCount: number;
    healthScore: number;
    healthGrade: HealthGrade;
  };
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
    healthScore: number;
  };
  categories: CategoryDiff[];
  addedFiles: FileDiffEntry[];
  removedFiles: FileDiffEntry[];
  grownFiles: FileDiffEntry[];
  shrunkFiles: FileDiffEntry[];
  newFindings: AuditFinding[];
  resolvedFindings: AuditFinding[];
  headAnalysis: BundleAnalysis;
  budget: BudgetEvaluation;
}
