import crypto from 'node:crypto';
import type { BundleReader } from '../archive/reader.js';
import {
  DEFAULT_CONFIG,
  isIgnoreFindingExpired,
  isPathIgnoredForRule,
  resolveRuleSeverity,
  type FindingSeverity,
  type Pillar,
  type ResolvedAppsizeConfig,
} from '../config/index.js';
import type {
  AndroidMetadata,
  AuditReport,
  BundleFormat,
  ExpiredIgnoreNotice,
  FileEntryReport,
  Finding,
  FlutterMetadata,
  IosMetadata,
  Platform,
  ReactNativeMetadata,
  SkippedCheck,
} from '../types.js';
import { ByteOwnershipLedger } from './ledger.js';
import type { RuleRegistry } from './registry.js';
import { computeHealthScore } from './scorer.js';
import type { RuleCandidate } from './types.js';

export interface EngineRunInput {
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
  registry: RuleRegistry;
  categoriesFilter?: readonly Pillar[];
  noWarnings?: boolean;
  includeAccepted?: boolean;
  skippedChecks?: SkippedCheck[];
  now?: Date;
}

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  error: 2,
  warn: 1,
};

function computeFingerprint(ruleId: string, files: readonly { path: string }[]): string {
  const sortedPaths = files.map((f) => f.path).sort();
  return crypto
    .createHash('sha256')
    .update(`${ruleId}\n${sortedPaths.join('\n')}`)
    .digest('hex')
    .slice(0, 12);
}

export function sortFindingsDeterministically(findings: Finding[]): Finding[] {
  return [...findings].sort(
    (a, b) =>
      b.headlinePoints - a.headlinePoints ||
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      b.netReclaimableDownloadBytes - a.netReclaimableDownloadBytes ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.id.localeCompare(b.id)
  );
}

export function runRuleEngine(input: EngineRunInput): AuditReport {
  const config = input.config ?? DEFAULT_CONFIG;
  const now = input.now ?? new Date();
  const categorySet =
    input.categoriesFilter && input.categoriesFilter.length > 0
      ? new Set<Pillar>(input.categoriesFilter)
      : null;

  const hideWarnings = input.noWarnings ?? !config.warnings;
  const includeAccepted = input.includeAccepted ?? config.surfaces.cli.includeAccepted;

  const ledger = new ByteOwnershipLedger(input.files, input.downloadSize, input.installSize);
  const allFindings: Finding[] = [];
  const expiredIgnoresMap = new Map<string, ExpiredIgnoreNotice>();

  const skippedChecks = input.skippedChecks ?? [];
  const addSkippedCheck = (check: SkippedCheck): void => {
    skippedChecks.push(check);
  };

  for (const rule of input.registry.getExecutionOrder()) {
    if (!rule.meta.platforms.includes(input.platform)) continue;
    if (categorySet && !categorySet.has(rule.meta.pillar)) continue;

    const configuredSeverity = resolveRuleSeverity(
      rule.meta.id,
      rule.meta.shortName,
      rule.meta.aliases,
      rule.meta.pillar,
      rule.meta.defaultSeverity,
      rule.meta.tags,
      config
    );
    if (configuredSeverity === 'off') continue;

    const hasExplicitSeverity =
      config.rules[rule.meta.id] !== undefined ||
      config.rules[rule.meta.shortName] !== undefined ||
      (rule.meta.aliases?.some((a) => config.rules[a] !== undefined) ?? false) ||
      config.pillars[rule.meta.pillar] !== undefined;

    const isFileIgnored = (filePath: string): boolean =>
      isPathIgnoredForRule(
        filePath,
        rule.meta.id,
        rule.meta.shortName,
        rule.meta.aliases,
        config
      );

    let rawResult: RuleCandidate | RuleCandidate[] | null = null;
    try {
      rawResult = rule.run({
        platform: input.platform,
        format: input.format,
        reader: input.reader,
        files: input.files,
        entryPathMap: input.entryPathMap,
        downloadSize: input.downloadSize,
        installSize: input.installSize,
        ios: input.ios,
        android: input.android,
        reactNative: input.reactNative,
        flutter: input.flutter,
        config,
        ledger,
        isFileIgnored,
        addSkippedCheck,
      });
    } catch (err) {
      addSkippedCheck({
        check: rule.meta.id,
        reason: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    if (!rawResult) continue;
    const candidates = Array.isArray(rawResult) ? rawResult : [rawResult];

    for (const candidate of candidates) {
      const grant = ledger.claim(rule.meta.id, rule.meta.tier, candidate.claims);
      const id = candidate.idSuffix ? `${rule.meta.id}::${candidate.idSuffix}` : rule.meta.id;
      const sortedFiles = [...candidate.files].sort(
        (a, b) => b.downloadBytes - a.downloadBytes || a.path.localeCompare(b.path)
      );
      const fingerprint = computeFingerprint(rule.meta.id, sortedFiles);

      const effectiveSeverity: FindingSeverity = hasExplicitSeverity
        ? configuredSeverity
        : (candidate.severityOverride ?? configuredSeverity);

      const finding: Finding = {
        id,
        ruleId: rule.meta.id,
        fingerprint,
        pillar: rule.meta.pillar,
        severity: effectiveSeverity,
        confidence: rule.meta.confidence,
        scored: rule.meta.scored,
        structural: rule.meta.structural,
        title: candidate.title,
        description: candidate.description,
        grossReclaimableDownloadBytes: grant.grossDownloadBytes,
        grossReclaimableInstallBytes: grant.grossInstallBytes,
        netReclaimableDownloadBytes: grant.netDownloadBytes,
        netReclaimableInstallBytes: grant.netInstallBytes,
        headlinePoints: 0,
        evidence: candidate.evidence,
        fix: candidate.fix,
        docs: rule.meta.docs,
        tags: [...rule.meta.tags],
        files: sortedFiles.slice(0, 50),
      };

      // Check time-bounded ignore.findings
      const matchedIgnore = config.ignore.findings.find(
        (entry) =>
          entry.id === finding.id ||
          entry.id === finding.ruleId ||
          entry.id === finding.fingerprint ||
          (entry.id.length >= 4 && finding.fingerprint.startsWith(entry.id))
      );

      if (matchedIgnore) {
        if (isIgnoreFindingExpired(matchedIgnore, now)) {
          if (matchedIgnore.expires) {
            expiredIgnoresMap.set(matchedIgnore.id, {
              id: matchedIgnore.id,
              reason: matchedIgnore.reason,
              expires: matchedIgnore.expires,
            });
          }
        } else {
          finding.accepted = true;
          finding.acceptedReason = matchedIgnore.reason;
          if (matchedIgnore.expires) {
            finding.acceptedExpires = matchedIgnore.expires;
          }
        }
      }

      allFindings.push(finding);
    }
  }

  let scoreOmittedReason: string | null = null;
  if (categorySet) {
    scoreOmittedReason = `Score omitted because --category filter (${Array.from(categorySet).join(', ')}) evaluated a partial rule set.`;
  } else if (hideWarnings) {
    scoreOmittedReason = 'Score omitted because warnings were excluded (--no-warnings).';
  }

  const scoreResult = computeHealthScore({
    allFindings,
    downloadSize: input.downloadSize,
    scoreOmittedReason,
  });

  for (const f of allFindings) {
    f.headlinePoints = scoreResult.headlinePointsById.get(f.id) ?? 0;
  }

  const sortedAll = sortFindingsDeterministically(allFindings);
  const acceptedAll = sortedAll.filter((f) => Boolean(f.accepted));
  const activeAll = sortedAll.filter((f) => !f.accepted);

  const visibleFindings = (includeAccepted ? sortedAll : activeAll).filter(
    (f) => !hideWarnings || f.severity === 'error'
  );

  // Summary reflects exact non-double-counted totals across emitted findings
  const reclaimableDownloadBytes = visibleFindings.reduce((s, f) => s + f.netReclaimableDownloadBytes, 0);
  const reclaimableInstallBytes = visibleFindings.reduce((s, f) => s + f.netReclaimableInstallBytes, 0);
  const grossReclaimableDownloadBytes = visibleFindings.reduce(
    (s, f) => s + f.grossReclaimableDownloadBytes,
    0
  );
  const grossReclaimableInstallBytes = visibleFindings.reduce(
    (s, f) => s + f.grossReclaimableInstallBytes,
    0
  );

  const errorCount = activeAll.filter((f) => f.severity === 'error').length;
  const warningCount = activeAll.filter((f) => f.severity === 'warn').length;

  const expiredIgnores = Array.from(expiredIgnoresMap.values()).sort((a, b) =>
    a.id.localeCompare(b.id)
  );

  return {
    score: scoreResult.score,
    band: scoreResult.band,
    grade: scoreResult.grade,
    scoreOmittedReason: scoreResult.scoreOmittedReason,
    acceptedPoints: scoreResult.acceptedPoints,
    projected: scoreResult.projected,
    pillars: scoreResult.pillars,
    summary: {
      totalFindings: sortedAll.length,
      activeFindings: activeAll.length,
      acceptedFindings: acceptedAll.length,
      errorCount,
      warningCount,
      reclaimableDownloadBytes,
      reclaimableInstallBytes,
      grossReclaimableDownloadBytes,
      grossReclaimableInstallBytes,
    },
    totalReclaimableBytes: reclaimableDownloadBytes,
    totalReclaimableInstallBytes: reclaimableInstallBytes,
    findings: visibleFindings,
    acceptedFindings: acceptedAll,
    expiredIgnores,
  };
}
