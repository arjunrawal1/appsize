import path from 'node:path';
import type { FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';

export const unused1xAssetsRule: Rule = {
  meta: {
    id: 'assets/unused-1x-assets',
    shortName: 'unused-1x-assets',
    pillar: 'Assets',
    tier: 1,
    tierPriority: 50,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'assets', 'images', 'scales'],
    title: 'Legacy @1x image assets',
    summary: 'Legacy @1x loose image assets shipped alongside @2x or @3x siblings.',
    rationale:
      'All modern iOS devices use @2x or @3x Retina displays; shipping loose @1x image variants wastes bundle space.',
    detection:
      'Detects loose PNG/JPEG files without @2x/@3x suffixes that have a sibling @2x or @3x file in the same directory.',
    remediation:
      'Remove unused @1x variants or move images into an Asset Catalog (Assets.car) so App Thinning delivers only the target scale.',
    docs: `${DOCS_BASE}#assetsunused-1x-assets`,
  },
  run(ctx) {
    if (ctx.platform !== 'ios') return null;

    const filePathSet = new Set(ctx.files.map((f) => f.path));
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const lower = file.path.toLowerCase();
      const ext = path.extname(lower);
      if (ext !== '.png' && ext !== '.jpg' && ext !== '.jpeg') continue;

      const baseNoExt = file.path.slice(0, -ext.length);
      if (baseNoExt.endsWith('@2x') || baseNoExt.endsWith('@3x')) continue;

      const has2x = filePathSet.has(`${baseNoExt}@2x${ext}`);
      const has3x = filePathSet.has(`${baseNoExt}@3x${ext}`);
      if (!has2x && !has3x) continue;

      files.push({
        path: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
        detail: has2x && has3x ? 'has @2x and @3x siblings' : has2x ? 'has @2x sibling' : 'has @3x sibling',
      });
      claims.push({
        filePath: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `${files.length} legacy @1x image asset${files.length === 1 ? '' : 's'} with @2x/@3x siblings`,
      description:
        'Modern iOS devices are all Retina (@2x/@3x); shipping loose @1x image variants wastes bundle space.',
      evidence: {
        assetCount: files.length,
      },
      fix: {
        kind: 'asset-optimization',
        summary:
          'Remove unused @1x variants or move assets into an Asset Catalog (`Assets.car`) so App Thinning delivers only the target device scale.',
        steps: [
          'Delete legacy @1x image files that already ship @2x or @3x variants.',
          'Migrate loose images into `.xcassets` so App Thinning strips non-target scales automatically.',
        ],
      },
      files,
      claims,
    };
  },
};

export const uncompressedMediaRule: Rule = {
  meta: {
    id: 'assets/uncompressed-media',
    shortName: 'uncompressed-media',
    pillar: 'Assets',
    tier: 4,
    tierPriority: 10,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['assets', 'media', 'audio', 'images'],
    title: 'Uncompressed WAV/AIFF/BMP/TIFF media files',
    summary: 'Uncompressed WAV, AIFF, BMP, or TIFF files (>= 50 KB) bundled in app.',
    rationale:
      'Uncompressed PCM audio (WAV/AIFF) and raw BMP/TIFF bitmaps take 5x–10x more space than perceptually transparent compressed codecs.',
    detection:
      'Flags .wav, .aif, .aiff, .bmp, .tif, and .tiff files with uncompressed size >= thresholds.uncompressedMediaBytes (default 50 KB).',
    remediation:
      'Transcode WAV/AIFF audio to AAC (.m4a) or Opus (.ogg) at 96–128 kbps, and convert BMP/TIFF images to WebP, HEIC, or optimized PNG.',
    docs: `${DOCS_BASE}#assetsuncompressed-media`,
  },
  run(ctx) {
    const threshold = ctx.config.thresholds.uncompressedMediaBytes;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const ext = path.extname(file.path.toLowerCase());
      if (
        ext !== '.wav' &&
        ext !== '.aif' &&
        ext !== '.aiff' &&
        ext !== '.bmp' &&
        ext !== '.tif' &&
        ext !== '.tiff'
      ) {
        continue;
      }
      if (file.uncompressedSize < threshold) continue;

      const savingsRatio = ext === '.bmp' || ext === '.tif' || ext === '.tiff' ? 0.8 : 0.85;
      const dl = Math.round(file.compressedSize * savingsRatio);
      const inst = Math.round(file.uncompressedSize * savingsRatio);

      files.push({
        path: file.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: `${ext.slice(1).toUpperCase()} (${Math.round(savingsRatio * 100)}% est. savings)`,
      });
      claims.push({
        filePath: file.path,
        region: 'transform:uncompressed-media',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `${files.length} uncompressed WAV/AIFF/BMP/TIFF media file${files.length === 1 ? '' : 's'}`,
      description:
        'Uncompressed PCM audio (WAV/AIFF) or raw BMP/TIFF bitmaps take 5x–10x more space than perceptually transparent compressed formats.',
      evidence: {
        fileCount: files.length,
        thresholdBytes: threshold,
      },
      fix: {
        kind: 'asset-optimization',
        summary:
          'Transcode WAV/AIFF audio to AAC (`.m4a`) or Opus (`.ogg`) at 96–128 kbps, and convert BMP/TIFF images to WebP/HEIC/PNG.',
        steps: [
          'Convert WAV/AIFF audio files with `ffmpeg -i input.wav -c:a aac -b:a 128k output.m4a` (iOS/Android) or Opus (`.ogg`).',
          'Convert BMP/TIFF images to WebP (`cwebp`) or HEIC/optimized PNG.',
        ],
      },
      files,
      claims,
    };
  },
};

export const oversizedLooseImagesRule: Rule = {
  meta: {
    id: 'assets/oversized-loose-images',
    shortName: 'oversized-loose-images',
    aliases: ['oversized-images'],
    pillar: 'Assets',
    tier: 4,
    tierPriority: 20,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['assets', 'images'],
    title: 'Oversized loose PNG/JPEG images',
    summary: 'Loose PNG/JPEG images (>= 100 KB) bypassing Assets.car, HEIC, or WebP compression.',
    rationale:
      'Large loose PNG and JPEG assets bypass modern lossy/lossless codecs (HEIC/WebP) and Asset Catalog compression/thinning.',
    detection:
      'Flags loose .png, .jpg, and .jpeg files whose uncompressed size is >= thresholds.oversizedImageBytes (default 100 KB).',
    remediation:
      'Move iOS images into Assets.car with HEIF/lossy compression or convert large photos to HEIC/WebP; on Android convert drawables to WebP.',
    docs: `${DOCS_BASE}#assetsoversized-loose-images`,
  },
  run(ctx) {
    const threshold = ctx.config.thresholds.oversizedImageBytes;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const ext = path.extname(file.path.toLowerCase());
      if (ext !== '.png' && ext !== '.jpg' && ext !== '.jpeg') continue;
      if (file.uncompressedSize < threshold) continue;

      const savingsRatio = ext === '.png' ? 0.55 : 0.35;
      const dl = Math.round(file.compressedSize * savingsRatio);
      const inst = Math.round(file.uncompressedSize * savingsRatio);

      files.push({
        path: file.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: `${ext.slice(1).toUpperCase()} (${Math.round(savingsRatio * 100)}% est. savings)`,
      });
      claims.push({
        filePath: file.path,
        region: 'transform:oversized-image',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    if (files.length === 0) return null;

    const isIos = ctx.platform === 'ios';
    return {
      title: `${files.length} oversized loose PNG/JPEG image${files.length === 1 ? '' : 's'} (>= ${Math.round(threshold / 1024)} KB)`,
      description:
        'Large loose PNG/JPEG assets bypass modern lossy/lossless image codecs and asset catalog compression.',
      evidence: {
        imageCount: files.length,
        thresholdBytes: threshold,
      },
      fix: {
        kind: 'asset-optimization',
        summary: isIos
          ? 'Move images into Asset Catalogs (`Assets.car`) with HEIF/lossy compression or convert large photos to HEIC/WebP.'
          : 'Convert large PNG/JPEG drawables to lossy/lossless WebP (`cwebp` or Android Studio Convert to WebP).',
        steps: isIos
          ? [
              'Move loose PNG/JPEG assets into `.xcassets` so `actool` compiles and thins them per device scale.',
              'Convert large photographic assets to HEIC or lossy WebP and verify visual quality.',
            ]
          : [
              'Convert large PNG/JPEG drawables to WebP using `cwebp -q 82` or Android Studio "Convert to WebP".',
              'Use VectorDrawable XML for flat icons and simple illustrations.',
            ],
      },
      files,
      claims,
    };
  },
};

export const ASSETS_RULES: Rule[] = [
  unused1xAssetsRule,
  uncompressedMediaRule,
  oversizedLooseImagesRule,
];
