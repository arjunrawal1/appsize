import type { FileEntryReport } from '../types.js';
import type { ByteClaimRequest, ClaimTier } from './types.js';

interface FileBudgetState {
  totalDownload: number;
  totalInstall: number;
  remainingDownload: number;
  remainingInstall: number;
  wholeFileClaimed: boolean;
  claimedByRule?: string;
  claimedRegions: Set<string>;
}

export interface ClaimGrant {
  grossDownloadBytes: number;
  grossInstallBytes: number;
  netDownloadBytes: number;
  netInstallBytes: number;
}

/**
 * 4-tier non-double-counted byte ownership ledger.
 *
 * Guarantees:
 * - Tier 1 (whole-file) removes the file's entire remaining capacity so no lower tier
 *   or subsequent Tier 1 rule can claim bytes from it.
 * - Tier 2 (whole-slice) claims named architecture slices without overlapping Tier 1.
 * - Tier 3 (binary-region) claims disjoint named regions within surviving slices.
 * - Tier 4 (compression-transform) claims only remaining unclaimed bytes of a file.
 * - Across the entire bundle, sum(netDownloadBytes) <= bundleDownloadSize and
 *   sum(netInstallBytes) <= bundleInstallSize.
 */
export class ByteOwnershipLedger {
  private readonly files = new Map<string, FileBudgetState>();
  private readonly bundleDownloadCap: number;
  private readonly bundleInstallCap: number;
  private totalNetDownload = 0;
  private totalNetInstall = 0;

  constructor(
    fileEntries: readonly FileEntryReport[],
    bundleDownloadSize: number,
    bundleInstallSize: number
  ) {
    this.bundleDownloadCap = Math.max(0, Math.round(bundleDownloadSize));
    this.bundleInstallCap = Math.max(0, Math.round(bundleInstallSize));

    for (const file of fileEntries) {
      this.files.set(file.path, {
        totalDownload: Math.max(0, Math.round(file.compressedSize)),
        totalInstall: Math.max(0, Math.round(file.uncompressedSize)),
        remainingDownload: Math.max(0, Math.round(file.compressedSize)),
        remainingInstall: Math.max(0, Math.round(file.uncompressedSize)),
        wholeFileClaimed: false,
        claimedRegions: new Set<string>(),
      });
    }
  }

  public isWholeFileClaimed(filePath: string): boolean {
    return this.files.get(filePath)?.wholeFileClaimed ?? false;
  }

  public isRegionClaimed(filePath: string, region: string): boolean {
    const state = this.files.get(filePath);
    if (!state) return false;
    return state.wholeFileClaimed || state.claimedRegions.has(region);
  }

  public getRemaining(filePath: string): { downloadBytes: number; installBytes: number } {
    const state = this.files.get(filePath);
    if (!state) {
      return { downloadBytes: 0, installBytes: 0 };
    }
    return {
      downloadBytes: state.remainingDownload,
      installBytes: state.remainingInstall,
    };
  }

  public get totalClaimedDownloadBytes(): number {
    return this.totalNetDownload;
  }

  public get totalClaimedInstallBytes(): number {
    return this.totalNetInstall;
  }

  public claim(ruleId: string, tier: ClaimTier, requests: readonly ByteClaimRequest[]): ClaimGrant {
    let grossDownload = 0;
    let grossInstall = 0;
    let netDownload = 0;
    let netInstall = 0;

    for (const req of requests) {
      const reqDl = Math.max(0, Math.round(req.downloadBytes));
      const reqIn = Math.max(0, Math.round(req.installBytes));
      grossDownload += reqDl;
      grossInstall += reqIn;

      const state = this.ensureFileState(req.filePath, reqDl, reqIn);
      if (state.wholeFileClaimed) {
        continue;
      }

      const isWholeFileClaim = tier === 1 && (!req.region || req.region === '__whole_file__');
      const regionKey = req.region ?? (isWholeFileClaim ? '__whole_file__' : `tier${tier}:${ruleId}`);
      if (!isWholeFileClaim && (tier === 1 || tier === 2 || tier === 3)) {
        if (state.claimedRegions.has(regionKey)) {
          continue;
        }
      }

      const bundleRemDl = Math.max(0, this.bundleDownloadCap - this.totalNetDownload);
      const bundleRemIn = Math.max(0, this.bundleInstallCap - this.totalNetInstall);

      const fileAvailDl = isWholeFileClaim
        ? state.remainingDownload
        : Math.min(reqDl, state.remainingDownload);
      const fileAvailIn = isWholeFileClaim
        ? state.remainingInstall
        : Math.min(reqIn, state.remainingInstall);

      const creditDl = Math.min(fileAvailDl, bundleRemDl);
      const creditIn = Math.min(fileAvailIn, bundleRemIn);

      if (isWholeFileClaim) {
        state.wholeFileClaimed = true;
        state.claimedByRule = ruleId;
        state.remainingDownload = 0;
        state.remainingInstall = 0;
      } else {
        state.claimedRegions.add(regionKey);
        state.remainingDownload = Math.max(0, state.remainingDownload - fileAvailDl);
        state.remainingInstall = Math.max(0, state.remainingInstall - fileAvailIn);
      }

      this.totalNetDownload += creditDl;
      this.totalNetInstall += creditIn;
      netDownload += creditDl;
      netInstall += creditIn;
    }

    return {
      grossDownloadBytes: grossDownload,
      grossInstallBytes: grossInstall,
      netDownloadBytes: netDownload,
      netInstallBytes: netInstall,
    };
  }

  private ensureFileState(filePath: string, fallbackDl: number, fallbackIn: number): FileBudgetState {
    const existing = this.files.get(filePath);
    if (existing) return existing;

    const synthetic: FileBudgetState = {
      totalDownload: fallbackDl,
      totalInstall: fallbackIn,
      remainingDownload: fallbackDl,
      remainingInstall: fallbackIn,
      wholeFileClaimed: false,
      claimedRegions: new Set<string>(),
    };
    this.files.set(filePath, synthetic);
    return synthetic;
  }
}
