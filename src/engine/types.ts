import type { BundleReader } from '../archive/reader.js';
import type {
  FindingSeverity,
  Pillar,
  ResolvedAppsizeConfig,
} from '../config/types.js';
import type {
  AndroidMetadata,
  BundleFormat,
  Confidence,
  FileEntryReport,
  FindingFile,
  FindingFix,
  FixKind,
  FlutterMetadata,
  IosMetadata,
  Platform,
  ReactNativeMetadata,
  SkippedCheck,
} from '../types.js';
import type { ByteOwnershipLedger } from './ledger.js';

export const PILLAR_WEIGHTS: Record<Pillar, number> = {
  Binary: 0.25,
  Assets: 0.25,
  Packaging: 0.2,
  Dependencies: 0.15,
  Duplication: 0.15,
};

/**
 * 4-tier claim priority for non-double-counted byte ownership:
 * 1: Whole-file removal
 * 2: Whole-slice removal (e.g. Mach-O non-arm64 slices)
 * 3: Disjoint binary regions (e.g. __LLVM, LC_SYMTAB, __swift5_*, ELF .symtab/.debug_*)
 * 4: Compression / re-encoding transforms
 */
export type ClaimTier = 1 | 2 | 3 | 4;

export interface ByteClaimRequest {
  filePath: string;
  region?: string;
  downloadBytes: number;
  installBytes: number;
}

export interface RuleMetadata {
  id: string;
  shortName: string;
  aliases?: string[];
  pillar: Pillar;
  tier: ClaimTier;
  tierPriority: number;
  defaultSeverity: FindingSeverity;
  confidence: Confidence;
  scored: boolean;
  structural: boolean;
  platforms: readonly Platform[];
  tags: readonly string[];
  title: string;
  summary: string;
  rationale: string;
  detection: string;
  remediation: string;
  fixKind: FixKind;
  docs: string;
}

export interface RuleCandidate {
  /** Optional suffix to scope finding ID (default finding ID is rule.id) */
  idSuffix?: string;
  /** Optional severity override when config did not explicitly pin severity */
  severityOverride?: FindingSeverity;
  title: string;
  description: string;
  evidence: Record<string, unknown>;
  fix: FindingFix;
  files: FindingFile[];
  claims: ByteClaimRequest[];
}

export interface RuleExecutionContext {
  platform: Platform;
  format: BundleFormat;
  reader: BundleReader;
  files: FileEntryReport[];
  entryPathMap: Map<string, string>;
  downloadSize: number;
  installSize: number;
  ios?: IosMetadata;
  android?: AndroidMetadata;
  reactNative?: ReactNativeMetadata;
  flutter?: FlutterMetadata;
  config: ResolvedAppsizeConfig;
  ledger: ByteOwnershipLedger;
  isFileIgnored: (filePath: string) => boolean;
  addSkippedCheck: (check: SkippedCheck) => void;
}

export interface Rule {
  meta: RuleMetadata;
  run: (ctx: RuleExecutionContext) => RuleCandidate | RuleCandidate[] | null;
}
