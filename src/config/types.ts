import type { FileCategory, Platform } from '../types.js';

export const PILLARS = [
  'Binary',
  'Assets',
  'Packaging',
  'Dependencies',
  'Duplication',
] as const;

export type Pillar = (typeof PILLARS)[number];

export type RuleSeverity = 'off' | 'warn' | 'error';
export type FindingSeverity = 'warn' | 'error';
export type FailOnLevel = 'none' | 'error' | 'warning';
export type BaselineStrategy = 'artifact' | 'cache' | 'file';

export interface CategoryBudgetConfig {
  maxDownloadSize?: string | number;
  maxInstallSize?: string | number;
  maxIncrease?: string | number;
  maxIncreasePercent?: number;
}

export interface PlatformBudgetConfig {
  maxDownloadSize?: string | number;
  maxInstallSize?: string | number;
  maxIncrease?: string | number;
  maxIncreasePercent?: number;
  maxInstallIncrease?: string | number;
  minScore?: number;
}

export interface BudgetsConfig {
  maxDownloadSize?: string | number;
  maxInstallSize?: string | number;
  maxIncrease?: string | number;
  maxIncreasePercent?: number;
  maxInstallIncrease?: string | number;
  minScore?: number;
  categories?: Partial<Record<FileCategory, CategoryBudgetConfig>>;
  platforms?: Partial<Record<Platform, PlatformBudgetConfig>>;
}

export interface IgnoreOverride {
  paths: string[];
  rules: Record<string, RuleSeverity>;
}

export interface IgnoreFindingEntry {
  id: string;
  reason: string;
  expires?: string;
}

export interface IgnoreConfig {
  rules?: string[];
  paths?: string[];
  tags?: string[];
  overrides?: IgnoreOverride[];
  findings?: IgnoreFindingEntry[];
}

export interface ThresholdsConfig {
  oversizedImageBytes: number;
  uncompressedMediaBytes: number;
  oversizedFontBytes: number;
  unminifiedDataBytes: number;
  duplicateMinBytes: number;
  swiftMetadataBytes: number;
  maxDynamicFrameworks: number;
  localizationMinCount: number;
  localizationMinShare: number;
  heavySdkMinShare: number;
  largeMediaBytes: number;
  uncompressedRenditionBytes: number;
}

export interface BaselineConfig {
  strategy: BaselineStrategy;
  artifactName: string;
  path: string;
}

export interface SurfaceDisplayConfig {
  maxFindings: number;
  showWarnings: boolean;
  includeAccepted: boolean;
}

export interface SurfacesConfig {
  cli: SurfaceDisplayConfig;
  prComment: SurfaceDisplayConfig;
  ciFailure: {
    failOn: FailOnLevel;
  };
}

export interface AppsizeConfig {
  $schema?: string;
  failOn?: FailOnLevel;
  warnings?: boolean;
  verbose?: boolean;
  top?: number;
  fairplayEstimate?: boolean;
  budgets?: BudgetsConfig;
  pillars?: Partial<Record<Pillar, RuleSeverity>>;
  rules?: Record<string, RuleSeverity>;
  ignore?: IgnoreConfig;
  thresholds?: Partial<ThresholdsConfig>;
  baseline?: Partial<BaselineConfig>;
  surfaces?: {
    cli?: Partial<SurfaceDisplayConfig>;
    prComment?: Partial<SurfaceDisplayConfig>;
    ciFailure?: {
      failOn?: FailOnLevel;
    };
  };
}

export interface ResolvedAppsizeConfig {
  configPath?: string;
  failOn: FailOnLevel;
  warnings: boolean;
  verbose: boolean;
  top: number;
  fairplayEstimate: boolean;
  budgets: BudgetsConfig;
  pillars: Partial<Record<Pillar, RuleSeverity>>;
  rules: Record<string, RuleSeverity>;
  ignore: {
    rules: string[];
    paths: string[];
    tags: string[];
    overrides: IgnoreOverride[];
    findings: IgnoreFindingEntry[];
  };
  thresholds: ThresholdsConfig;
  baseline: BaselineConfig;
  surfaces: SurfacesConfig;
}

export const DEFAULT_THRESHOLDS: ThresholdsConfig = {
  oversizedImageBytes: 102_400,
  uncompressedMediaBytes: 51_200,
  oversizedFontBytes: 307_200,
  unminifiedDataBytes: 51_200,
  duplicateMinBytes: 1_024,
  swiftMetadataBytes: 524_288,
  maxDynamicFrameworks: 6,
  localizationMinCount: 15,
  localizationMinShare: 0.05,
  heavySdkMinShare: 0.15,
  largeMediaBytes: 1_048_576,
  uncompressedRenditionBytes: 262_144,
};

export const DEFAULT_CONFIG: ResolvedAppsizeConfig = {
  failOn: 'none',
  warnings: true,
  verbose: false,
  top: 10,
  fairplayEstimate: true,
  budgets: {},
  pillars: {},
  rules: {},
  ignore: {
    rules: [],
    paths: [],
    tags: [],
    overrides: [],
    findings: [],
  },
  thresholds: { ...DEFAULT_THRESHOLDS },
  baseline: {
    strategy: 'artifact',
    artifactName: 'appsize-baseline',
    path: 'appsize-baseline.json',
  },
  surfaces: {
    cli: {
      maxFindings: 3,
      showWarnings: true,
      includeAccepted: false,
    },
    prComment: {
      maxFindings: 10,
      showWarnings: true,
      includeAccepted: false,
    },
    ciFailure: {
      failOn: 'error',
    },
  },
};
