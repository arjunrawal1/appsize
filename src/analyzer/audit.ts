import type { BundleReader } from '../archive/reader.js';
import type { Pillar, ResolvedAppsizeConfig } from '../config/types.js';
import { DEFAULT_REGISTRY, runRuleEngine, type RuleRegistry } from '../engine/index.js';
import type {
  AndroidMetadata,
  AuditReport,
  BundleFormat,
  FileEntryReport,
  FlutterMetadata,
  IosMetadata,
  Platform,
  ReactNativeMetadata,
  SkippedCheck,
} from '../types.js';

export interface AuditContext {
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
  config?: ResolvedAppsizeConfig;
  registry?: RuleRegistry;
  categoriesFilter?: readonly Pillar[];
  noWarnings?: boolean;
  includeAccepted?: boolean;
  skippedChecks?: SkippedCheck[];
  now?: Date;
}

export function runAudit(ctx: AuditContext): AuditReport {
  return runRuleEngine({
    platform: ctx.platform,
    format: ctx.format,
    reader: ctx.reader,
    files: ctx.files,
    entryPathMap: ctx.entryPathMap,
    downloadSize: ctx.downloadSize,
    installSize: ctx.installSize,
    ios: ctx.ios,
    android: ctx.android,
    reactNative: ctx.reactNative,
    flutter: ctx.flutter,
    config: ctx.config,
    registry: ctx.registry ?? DEFAULT_REGISTRY,
    categoriesFilter: ctx.categoriesFilter,
    noWarnings: ctx.noWarnings,
    includeAccepted: ctx.includeAccepted,
    skippedChecks: ctx.skippedChecks,
    now: ctx.now,
  });
}
