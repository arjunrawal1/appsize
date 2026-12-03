import { PILLARS, type Pillar } from '../config/types.js';
import type {
  Confidence,
  Finding,
  HealthGrade,
  PillarScore,
  ScoreBand,
  ScoreProjection,
} from '../types.js';
import { PILLAR_WEIGHTS } from './types.js';

const EFFECTIVE_DOWNLOAD_FLOOR = 1_048_576; // 1 MiB

function confidenceFactor(confidence: Confidence, scored: boolean): number {
  if (!scored) return 0;
  switch (confidence) {
    case 'high':
      return 1.0;
    case 'medium':
      return 0.5;
    case 'low':
      return 0.0;
  }
}

export function scoreToBand(score: number): ScoreBand {
  if (score >= 90) return 'Good';
  if (score >= 70) return 'Fair';
  return 'Poor';
}

export function scoreToGrade(score: number): HealthGrade {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

function clamp(val: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, val));
}

function round1(val: number): number {
  return Math.round(val * 10) / 10;
}

interface PillarEval {
  pillar: Pillar;
  weight: number;
  exactScore: number;
  score: number;
  bytePenalty: number;
  structuralPenalty: number;
  findingCount: number;
  reclaimableDownloadBytes: number;
  reclaimableInstallBytes: number;
}

function evaluatePillars(
  findings: readonly Finding[],
  downloadSize: number
): { pillars: PillarEval[]; headlineExact: number; headlineScore: number } {
  const denom = Math.max(downloadSize, EFFECTIVE_DOWNLOAD_FLOOR);
  const byPillar = new Map<Pillar, Finding[]>();
  for (const pillar of PILLARS) {
    byPillar.set(pillar, []);
  }
  for (const finding of findings) {
    byPillar.get(finding.pillar)?.push(finding);
  }

  const totalWeight = PILLARS.reduce((sum, p) => sum + PILLAR_WEIGHTS[p], 0);
  const pillars: PillarEval[] = [];
  let headlineExact = 0;

  for (const pillar of PILLARS) {
    const pFindings = byPillar.get(pillar) ?? [];
    const normalizedWeight = PILLAR_WEIGHTS[pillar] / totalWeight;

    let weightedWasteBytes = 0;
    let rawStructPenalty = 0;
    let reclaimDl = 0;
    let reclaimIn = 0;

    for (const f of pFindings) {
      reclaimDl += f.netReclaimableDownloadBytes;
      reclaimIn += f.netReclaimableInstallBytes;

      const c = confidenceFactor(f.confidence, f.scored);
      if (c <= 0) continue;

      weightedWasteBytes += f.netReclaimableDownloadBytes * c;

      if (f.structural) {
        const base = f.severity === 'error' ? 18.0 : 8.0;
        const cap = f.severity === 'error' ? 24.0 : 14.0;
        rawStructPenalty += Math.min(cap, base * c);
      } else if (f.severity === 'error') {
        rawStructPenalty += 3.0 * c;
      }
    }

    const weightedWasteShare = weightedWasteBytes / denom;
    const bytePenalty = Math.min(80.0, 100.0 * (1 - Math.exp(-4.0 * weightedWasteShare)));
    const structuralPenalty = Math.min(35.0, rawStructPenalty);
    const exactScore = clamp(100.0 - bytePenalty - structuralPenalty, 0, 100);
    const roundedScore = clamp(Math.round(exactScore), 0, 100);

    headlineExact += normalizedWeight * exactScore;

    pillars.push({
      pillar,
      weight: Number(normalizedWeight.toFixed(2)),
      exactScore,
      score: roundedScore,
      bytePenalty: round1(bytePenalty),
      structuralPenalty: round1(structuralPenalty),
      findingCount: pFindings.length,
      reclaimableDownloadBytes: reclaimDl,
      reclaimableInstallBytes: reclaimIn,
    });
  }

  const headlineScore = clamp(Math.round(headlineExact), 0, 100);
  return { pillars, headlineExact, headlineScore };
}

export interface ScoreComputationResult {
  score: number | null;
  band: ScoreBand | null;
  grade: HealthGrade | null;
  scoreOmittedReason: string | null;
  acceptedPoints: number;
  projected: ScoreProjection | null;
  pillars: PillarScore[];
  headlinePointsById: Map<string, number>;
}

/**
 * Calibrated local 0-100 Size Health Scorer per appsize v1.0 specification.
 * - Includes accepted findings in the base score so suppressions cannot game the score.
 * - Tracks `acceptedPoints` = delta if accepted findings were removed.
 * - Computes marginal `headlinePoints` per finding and top-3 fix `projected` simulation.
 */
export function computeHealthScore(opts: {
  allFindings: readonly Finding[];
  downloadSize: number;
  scoreOmittedReason: string | null;
}): ScoreComputationResult {
  const { allFindings, downloadSize, scoreOmittedReason } = opts;

  const baseEval = evaluatePillars(allFindings, downloadSize);
  const headlinePointsById = new Map<string, number>();

  for (const finding of allFindings) {
    const withoutThis = allFindings.filter((f) => f.id !== finding.id);
    const evalWithout = evaluatePillars(withoutThis, downloadSize);
    const marginal = Math.max(0, round1(evalWithout.headlineExact - baseEval.headlineExact));
    headlinePointsById.set(finding.id, marginal);
  }

  const pillars: PillarScore[] = baseEval.pillars.map((p) => ({
    pillar: p.pillar,
    weight: p.weight,
    score: p.score,
    bytePenalty: p.bytePenalty,
    structuralPenalty: p.structuralPenalty,
    findingCount: p.findingCount,
    reclaimableDownloadBytes: p.reclaimableDownloadBytes,
    reclaimableInstallBytes: p.reclaimableInstallBytes,
  }));

  if (scoreOmittedReason !== null) {
    return {
      score: null,
      band: null,
      grade: null,
      scoreOmittedReason,
      acceptedPoints: 0,
      projected: null,
      pillars,
      headlinePointsById,
    };
  }

  // Anti-gaming: compute points held by accepted findings
  const nonAccepted = allFindings.filter((f) => !f.accepted);
  const evalWithoutAccepted = evaluatePillars(nonAccepted, downloadSize);
  const acceptedPoints =
    nonAccepted.length < allFindings.length
      ? Math.max(0, round1(evalWithoutAccepted.headlineExact - baseEval.headlineExact))
      : 0;

  // Top-3 fix projection among active (non-accepted) scored findings
  const activeScored = nonAccepted
    .filter((f) => f.scored && confidenceFactor(f.confidence, f.scored) > 0)
    .sort(
      (a, b) =>
        (headlinePointsById.get(b.id) ?? 0) - (headlinePointsById.get(a.id) ?? 0) ||
        b.netReclaimableDownloadBytes - a.netReclaimableDownloadBytes ||
        a.ruleId.localeCompare(b.ruleId) ||
        a.id.localeCompare(b.id)
    );

  const top3 = activeScored.slice(0, 3);
  let projected: ScoreProjection | null = null;
  if (top3.length > 0) {
    const top3Ids = new Set(top3.map((f) => f.id));
    const afterTop3 = allFindings.filter((f) => !top3Ids.has(f.id));
    const projEval = evaluatePillars(afterTop3, downloadSize);
    projected = {
      value: projEval.headlineScore,
      band: scoreToBand(projEval.headlineScore),
      after: top3.map((f) => f.id),
      reclaimableDownloadBytes: top3.reduce((s, f) => s + f.netReclaimableDownloadBytes, 0),
      reclaimableInstallBytes: top3.reduce((s, f) => s + f.netReclaimableInstallBytes, 0),
    };
  }

  return {
    score: baseEval.headlineScore,
    band: scoreToBand(baseEval.headlineScore),
    grade: scoreToGrade(baseEval.headlineScore),
    scoreOmittedReason: null,
    acceptedPoints,
    projected,
    pillars,
    headlinePointsById,
  };
}
