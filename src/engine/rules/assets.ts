import path from 'node:path';
import { UnsupportedCompressionMethodError } from '../../archive/zip.js';
import type { FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';
import { findSafariWebExtensionContainers, getIosBundleContainer } from './ios-bundle-helpers.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';

const VIDEO_EXTS = new Set(['.mp4', '.mov', '.m4v', '.avi', '.mkv', '.webm']);
const COMPRESSED_AUDIO_EXTS = new Set(['.mp3', '.m4a', '.aac', '.flac', '.ogg', '.opus', '.caf']);
const FONT_EXTS = new Set(['.ttf', '.otf', '.ttc', '.woff']);
const DATA_EXTS = new Set(['.json', '.lottie', '.geojson', '.xml']);
const DENSITY_BUCKETS = new Set(['ldpi', 'mdpi', 'hdpi', 'xhdpi', 'xxhdpi', 'xxxhdpi']);

function parseMajorVersion(ver: string | undefined): number | null {
  if (!ver) return null;
  const m = ver.trim().match(/^(\d+)/);
  return m?.[1] ? Number.parseInt(m[1], 10) : null;
}

/**
 * Estimates removable whitespace ratio in JSON/Lottie/GeoJSON/XML text buffers.
 * Returns null if the buffer appears binary (e.g., Android AXML or bplist).
 */
function measureRemovableWhitespaceRatio(sample: Buffer): number | null {
  if (sample.length === 0) return null;
  const checkLen = Math.min(sample.length, 512);
  for (let i = 0; i < checkLen; i++) {
    if (sample[i] === 0) return null;
  }

  const text = sample.toString('utf8');
  const trimmedStart = text.trimStart();
  const isJsonLike = trimmedStart.startsWith('{') || trimmedStart.startsWith('[');
  const isXmlLike = trimmedStart.startsWith('<');
  if (!isJsonLike && !isXmlLike) return null;

  let removable = 0;
  if (isJsonLike) {
    let inString = false;
    let escaped = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text.charCodeAt(i);
      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (ch === 92) {
          escaped = true;
        } else if (ch === 34) {
          inString = false;
        }
      } else if (ch === 34) {
        inString = true;
      } else if (ch === 32 || ch === 9 || ch === 10 || ch === 13) {
        removable += 1;
      }
    }
  } else {
    // XML: count newlines, tabs, and runs of 2+ spaces outside text content
    let inTag = false;
    let prevWasSpace = false;
    for (let i = 0; i < text.length; i++) {
      const ch = text.charCodeAt(i);
      if (ch === 60) {
        inTag = true;
        prevWasSpace = false;
      } else if (ch === 62) {
        inTag = false;
        prevWasSpace = false;
      } else if (ch === 10 || ch === 13 || ch === 9) {
        removable += 1;
        prevWasSpace = true;
      } else if (ch === 32) {
        if (prevWasSpace || !inTag) {
          removable += 1;
        }
        prevWasSpace = true;
      } else {
        prevWasSpace = false;
      }
    }
  }

  return removable / text.length;
}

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
    summary: 'Legacy @1x loose images with @2x/@3x siblings or @1x Assets.car renditions on minOS >= 13.0.',
    rationale:
      'All iOS devices running iOS 13+ use @2x or @3x Retina displays; shipping @1x bitmap variants wastes bundle space.',
    detection:
      'Detects loose PNG/JPEG files with @2x/@3x siblings and @1x Assets.car bitmap renditions paired with @2x/@3x siblings when MinimumOSVersion >= 13.0.',
    remediation:
      'Remove unused @1x variants or switch Asset Catalog image sets to single-scale vectors / @2x+@3x only.',
    fixKind: 'asset-optimization',
    docs: `${DOCS_BASE}#assetsunused-1x-assets`,
  },
  run(ctx) {
    if (ctx.platform !== 'ios') return null;

    const filePathSet = new Set(ctx.files.map((f) => f.path));
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    let looseCount = 0;
    let carRenditionCount = 0;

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

      looseCount += 1;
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

    // Also inspect Assets.car for @1x legacy bitmap renditions on minOS >= 13.0
    const minOsMajor = parseMajorVersion(ctx.ios?.minOsVersion);
    if (ctx.ios && minOsMajor !== null && minOsMajor >= 13) {
      for (const car of ctx.ios.assetsCars) {
        if (!car.bomValid || ctx.isFileIgnored(car.path) || ctx.ledger.isWholeFileClaimed(car.path)) {
          continue;
        }
        const retinaAssetNames = new Set<string>();
        const vectorAssetNames = new Set<string>();
        for (const r of car.namedAssets) {
          if ((r.scale ?? 0) >= 2) {
            retinaAssetNames.add(r.name);
          }
          if (
            r.pixelFormat === 'PDF' ||
            r.pixelFormat === 'SVG' ||
            r.encoding === 'PDF' ||
            r.encoding === 'SVG'
          ) {
            vectorAssetNames.add(r.name);
          }
        }
        let carLegacyInstall = 0;
        let carLegacyCount = 0;
        for (const r of car.namedAssets) {
          // Skip @1x raster caches auto-generated by actool for single-scale PDF/SVG vector assets
          if (vectorAssetNames.has(r.name)) continue;
          if (r.thinningBucket === '1x-legacy' && r.scale === 1 && retinaAssetNames.has(r.name)) {
            const sz = r.size ?? 0;
            if (sz > 0) {
              carLegacyInstall += sz;
              carLegacyCount += 1;
            }
          }
        }
        if (carLegacyCount > 0 && carLegacyInstall > 0) {
          const ratio = car.uncompressedSize > 0 ? car.compressedSize / car.uncompressedSize : 1;
          const clampedInstall = Math.min(car.uncompressedSize, carLegacyInstall);
          const dl = Math.min(car.compressedSize, Math.round(clampedInstall * ratio));
          carRenditionCount += carLegacyCount;
          files.push({
            path: car.path,
            downloadBytes: dl,
            installBytes: clampedInstall,
            detail: `${carLegacyCount} legacy @1x rendition(s) in Assets.car`,
          });
          claims.push({
            filePath: car.path,
            region: 'car:1x-legacy',
            downloadBytes: dl,
            installBytes: clampedInstall,
          });
        }
      }
    }

    if (files.length === 0) return null;

    const totalAssets = looseCount + carRenditionCount;
    return {
      title: `${totalAssets} legacy @1x image asset${totalAssets === 1 ? '' : 's'} with @2x/@3x siblings`,
      description:
        'Modern iOS devices are all Retina (@2x/@3x); shipping @1x bitmap image variants wastes bundle space.',
      evidence: {
        looseAssetCount: looseCount,
        assetsCarRenditionCount: carRenditionCount,
        minOsVersion: ctx.ios?.minOsVersion ?? 'unknown',
      },
      fix: {
        kind: 'asset-optimization',
        summary:
          'Remove unused @1x variants from loose files and `.xcassets` image sets so only @2x/@3x (or single-scale vectors) are compiled.',
        steps: [
          'Delete legacy @1x loose image files that already ship @2x or @3x variants.',
          'Remove 1x slots from `.xcassets` imagesets when targeting iOS 13+.',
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
    fixKind: 'asset-optimization',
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
      'Move native iOS images into Assets.car with HEIF/lossy compression or convert large photos to HEIC/WebP; for Safari Web Extension images, resize to rendered dimensions and convert to WebP/AVIF; on Android convert drawables to WebP.',
    fixKind: 'asset-optimization',
    docs: `${DOCS_BASE}#assetsoversized-loose-images`,
  },
  run(ctx) {
    const threshold = ctx.config.thresholds.oversizedImageBytes;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    const isIos = ctx.platform === 'ios';
    const safariWebExtensions = isIos
      ? findSafariWebExtensionContainers(ctx.files)
      : new Set<string>();
    let webExtensionImageCount = 0;
    let regularImageCount = 0;

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const ext = path.extname(file.path.toLowerCase());
      if (ext !== '.png' && ext !== '.jpg' && ext !== '.jpeg') continue;
      if (file.uncompressedSize < threshold) continue;

      const savingsRatio = ext === '.png' ? 0.55 : 0.35;
      const dl = Math.round(file.compressedSize * savingsRatio);
      const inst = Math.round(file.uncompressedSize * savingsRatio);
      const inWebExt = isIos && safariWebExtensions.has(getIosBundleContainer(file.path));
      if (inWebExt) {
        webExtensionImageCount += 1;
      } else {
        regularImageCount += 1;
      }

      files.push({
        path: file.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: `${ext.slice(1).toUpperCase()}${inWebExt ? ', Safari Web Extension' : ''} (${Math.round(savingsRatio * 100)}% est. savings)`,
      });
      claims.push({
        filePath: file.path,
        region: 'transform:oversized-image',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    if (files.length === 0) return null;

    const allWebExt = isIos && webExtensionImageCount > 0 && regularImageCount === 0;
    const mixedWebExt = isIos && webExtensionImageCount > 0 && regularImageCount > 0;

    let description: string;
    let fixSummary: string;
    let fixSteps: string[];

    if (allWebExt) {
      description =
        'Large loose PNG/JPEG images inside a Safari Web Extension bypass modern web image codecs (WebP/AVIF) or ship at larger dimensions than rendered.';
      fixSummary =
        'Resize Safari Web Extension images to their actual rendered dimensions and convert PNG/JPEG files to WebP or AVIF.';
      fixSteps = [
        'Resize each oversized Safari Web Extension image to its actual rendered pixel dimensions (accounting for 2x/3x display density where needed).',
        'Convert large PNG/JPEG web extension images to WebP (`cwebp -q 82`) or AVIF and update references in extension HTML/CSS/JS/manifest.',
      ];
    } else if (mixedWebExt) {
      description =
        'Large loose PNG/JPEG assets bypass modern lossy/lossless codecs (HEIC/WebP/AVIF) and, for native app bundles, Asset Catalog compression.';
      fixSummary =
        'For Safari Web Extension images, resize to actual rendered dimensions and convert to WebP/AVIF (web extensions cannot serve `Assets.car` to web pages); for native app images, move into Asset Catalogs (`Assets.car`) with HEIF/lossy compression or convert to HEIC/WebP.';
      fixSteps = [
        'For Safari Web Extension images (inside `.appex` with `manifest.json`), resize to actual rendered dimensions and convert to WebP (`cwebp -q 82`) or AVIF rather than moving them into `.xcassets`.',
        'For native app loose PNG/JPEG assets, move them into `.xcassets` so `actool` compiles and thins them per device scale, or convert large photographic assets to HEIC/WebP.',
      ];
    } else if (isIos) {
      description =
        'Large loose PNG/JPEG assets bypass modern lossy/lossless image codecs and asset catalog compression.';
      fixSummary =
        'Move images into Asset Catalogs (`Assets.car`) with HEIF/lossy compression or convert large photos to HEIC/WebP.';
      fixSteps = [
        'Move loose PNG/JPEG assets into `.xcassets` so `actool` compiles and thins them per device scale.',
        'Convert large photographic assets to HEIC or lossy WebP and verify visual quality.',
      ];
    } else {
      description =
        'Large loose PNG/JPEG assets bypass modern lossy/lossless image codecs and asset catalog compression.';
      fixSummary =
        'Convert large PNG/JPEG drawables to lossy/lossless WebP (`cwebp` or Android Studio Convert to WebP).';
      fixSteps = [
        'Convert large PNG/JPEG drawables to WebP using `cwebp -q 82` or Android Studio "Convert to WebP".',
        'Use VectorDrawable XML for flat icons and simple illustrations.',
      ];
    }

    return {
      title: `${files.length} oversized loose PNG/JPEG image${files.length === 1 ? '' : 's'} (>= ${Math.round(threshold / 1024)} KB)`,
      description,
      evidence: {
        imageCount: files.length,
        thresholdBytes: threshold,
        ...(webExtensionImageCount > 0
          ? { safariWebExtensionImageCount: webExtensionImageCount }
          : {}),
      },
      fix: {
        kind: 'asset-optimization',
        summary: fixSummary,
        steps: fixSteps,
      },
      files,
      claims,
    };
  },
};

export const assetCatalogUncompressedRenditionsRule: Rule = {
  meta: {
    id: 'assets/asset-catalog-uncompressed-renditions',
    shortName: 'asset-catalog-uncompressed-renditions',
    pillar: 'Assets',
    tier: 4,
    tierPriority: 25,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'assets', 'assets-car', 'images'],
    title: 'Uncompressed bitmaps or oversized PDFs inside Assets.car',
    summary: 'Large raw/uncompressed RGBA bitmaps or oversized PDFs inside Assets.car (>= 250 KB).',
    rationale:
      'Asset Catalog renditions stored as raw/RLE bitmaps or large embedded vector PDFs consume disproportionate space in Assets.car compared to LZFSE/lossy HEIF encodings.',
    detection:
      'Inspects decoded CTSI renditions inside Assets.car and flags renditions >= thresholds.uncompressedRenditionBytes (default 256 KB) using raw/rle encoding or PDF pixel format.',
    remediation:
      'Enable Lossy or GPU Best Compression in the Asset Catalog image set attributes, or convert large photographic images to HEIF/JPEG.',
    fixKind: 'asset-optimization',
    docs: `${DOCS_BASE}#assetsasset-catalog-uncompressed-renditions`,
  },
  run(ctx) {
    if (!ctx.ios || ctx.ios.assetsCars.length === 0) return null;

    const threshold = ctx.config.thresholds.uncompressedRenditionBytes;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    const flaggedNames: string[] = [];

    for (const car of ctx.ios.assetsCars) {
      if (!car.bomValid || ctx.isFileIgnored(car.path) || ctx.ledger.isWholeFileClaimed(car.path)) {
        continue;
      }

      const ratio = car.uncompressedSize > 0 ? car.compressedSize / car.uncompressedSize : 1;
      let carSavingsInstall = 0;
      let carFlaggedCount = 0;

      for (const r of car.namedAssets) {
        const sz = r.size ?? 0;
        if (sz < threshold) continue;
        const enc = r.encoding?.trim().toLowerCase();
        const isRaw = enc === 'raw' || enc === 'rle';
        const isOversizedPdf = r.pixelFormat?.trim().toUpperCase() === 'PDF';
        if (!isRaw && !isOversizedPdf) continue;

        carFlaggedCount += 1;
        carSavingsInstall += Math.round(sz * 0.5);
        flaggedNames.push(
          `${r.name}${r.scale ? `@${r.scale}x` : ''} (${isOversizedPdf ? 'PDF' : r.encoding})`
        );
      }

      if (carFlaggedCount > 0 && carSavingsInstall > 0) {
        const clampedInstall = Math.min(car.uncompressedSize, carSavingsInstall);
        const dl = Math.min(car.compressedSize, Math.round(clampedInstall * ratio));
        files.push({
          path: car.path,
          downloadBytes: dl,
          installBytes: clampedInstall,
          detail: `${carFlaggedCount} large raw/PDF rendition(s): ${flaggedNames.slice(0, 3).join(', ')}`,
        });
        claims.push({
          filePath: car.path,
          region: 'car:uncompressed-renditions',
          downloadBytes: dl,
          installBytes: clampedInstall,
        });
      }
    }

    if (files.length === 0) return null;

    return {
      title: `${flaggedNames.length} oversized raw/PDF rendition${flaggedNames.length === 1 ? '' : 's'} in Assets.car`,
      description:
        'Large raw/RLE uncompressed RGBA bitmaps or heavy embedded PDFs inside `Assets.car` inflate catalog size significantly.',
      evidence: {
        renditionCount: flaggedNames.length,
        thresholdBytes: threshold,
        sampleRenditions: flaggedNames.slice(0, 10),
      },
      fix: {
        kind: 'asset-optimization',
        summary:
          'Configure Asset Catalog image sets to use Lossy/HEIF or Automatic compression, and rasterize complex oversized vector PDFs.',
        steps: [
          'In Xcode Asset Catalog inspector, set Compression to "Lossy" or "GPU Optimal" on large photographic assets.',
          'Disable "Preserve Vector Data" on complex multi-path PDFs that only render at fixed sizes.',
        ],
      },
      files,
      claims,
    };
  },
};

export const unoptimizedVideoAudioRule: Rule = {
  meta: {
    id: 'assets/unoptimized-video-audio',
    shortName: 'unoptimized-video-audio',
    pillar: 'Assets',
    tier: 4,
    tierPriority: 30,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['assets', 'media', 'video', 'audio'],
    title: 'Large bundled video/audio media assets',
    summary: 'Large bundled video/audio assets (>= 1 MB) candidates for on-demand delivery or HEVC/Opus.',
    rationale:
      'Bundling multi-megabyte video or audio clips inside the main app binary forces every user to download them on install even if rarely viewed.',
    detection:
      'Flags compressed video/audio files (.mp4, .mov, .m4v, .mp3, .m4a, .aac, .flac, .ogg, .opus, .caf) with uncompressed size >= thresholds.largeMediaBytes (default 1 MB).',
    remediation:
      'Re-encode video with HEVC/H.265 (or AV1) at target mobile resolution, use Opus/AAC-HE for audio, or move clips to On-Demand Resources / Play Asset Delivery / CDN.',
    fixKind: 'asset-optimization',
    docs: `${DOCS_BASE}#assetsunoptimized-video-audio`,
  },
  run(ctx) {
    const threshold = ctx.config.thresholds.largeMediaBytes;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const ext = path.extname(file.path.toLowerCase());
      const isVideo = VIDEO_EXTS.has(ext);
      const isAudio = COMPRESSED_AUDIO_EXTS.has(ext);
      if (!isVideo && !isAudio) continue;
      if (file.uncompressedSize < threshold) continue;

      const savingsRatio = isVideo ? 0.35 : 0.3;
      const dl = Math.round(file.compressedSize * savingsRatio);
      const inst = Math.round(file.uncompressedSize * savingsRatio);

      files.push({
        path: file.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: `${isVideo ? 'video' : 'audio'} (${ext.slice(1).toUpperCase()})`,
      });
      claims.push({
        filePath: file.path,
        region: 'transform:large-media',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    if (files.length === 0) return null;

    const isIos = ctx.platform === 'ios';
    return {
      title: `${files.length} large bundled video/audio asset${files.length === 1 ? '' : 's'} (>= ${Math.round(threshold / (1024 * 1024))} MB)`,
      description:
        'Large video or audio files shipped directly inside the app bundle significantly increase initial download and install size.',
      evidence: {
        mediaFileCount: files.length,
        thresholdBytes: threshold,
      },
      fix: {
        kind: 'asset-optimization',
        summary: isIos
          ? 'Re-encode video with HEVC (`libx265`, CRF 28) at mobile resolution or offload clips via Apple On-Demand Resources / CDN.'
          : 'Re-encode video with HEVC/AV1 or audio with Opus, or deliver large clips via Play Asset Delivery / CDN.',
        steps: [
          'Re-encode bundled videos to HEVC/H.265 at 720p/1080p max with `ffmpeg -c:v libx265 -crf 28 -movflags +faststart`.',
          'For onboarding or feature clips not needed offline at first launch, load remotely or via On-Demand Resources / Play Asset Delivery.',
        ],
      },
      files,
      claims,
    };
  },
};

export const oversizedFontsRule: Rule = {
  meta: {
    id: 'assets/oversized-fonts',
    shortName: 'oversized-fonts',
    pillar: 'Assets',
    tier: 4,
    tierPriority: 35,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['assets', 'fonts', 'flutter'],
    title: 'Oversized fonts or un-tree-shaken Flutter icon fonts',
    summary: 'Large font files (>= 300 KB) or un-tree-shaken Flutter icon fonts (MaterialIcons/CupertinoIcons).',
    rationale:
      'Full multilingual font families and un-tree-shaken icon fonts ship thousands of unused glyphs in the app bundle.',
    detection:
      'Flags un-tree-shaken Flutter MaterialIcons/CupertinoIcons (>= 150 KB) and any .ttf/.otf/.ttc/.woff font file >= thresholds.oversizedFontBytes (default 300 KB).',
    remediation:
      'Subset fonts to required Unicode ranges with `pyftsubset`, adopt variable fonts, and ensure Flutter builds use `--tree-shake-icons` (do not pass `--no-tree-shake-icons`).',
    fixKind: 'asset-optimization',
    docs: `${DOCS_BASE}#assetsoversized-fonts`,
  },
  run(ctx) {
    const threshold = ctx.config.thresholds.oversizedFontBytes;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    const seenPaths = new Set<string>();
    let flutterIconFontCount = 0;

    if (ctx.flutter && ctx.flutter.nonTreeShakenIconFonts.length > 0) {
      for (const iconFont of ctx.flutter.nonTreeShakenIconFonts) {
        if (ctx.isFileIgnored(iconFont.path)) continue;
        if (ctx.ledger.isWholeFileClaimed(iconFont.path)) continue;
        seenPaths.add(iconFont.path);
        flutterIconFontCount += 1;
        const dl = Math.round(iconFont.compressedSize * 0.85);
        const inst = Math.round(iconFont.uncompressedSize * 0.85);
        files.push({
          path: iconFont.path,
          downloadBytes: dl,
          installBytes: inst,
          detail: `un-tree-shaken Flutter icon font (${iconFont.fontName})`,
        });
        claims.push({
          filePath: iconFont.path,
          region: 'transform:font-subset',
          downloadBytes: dl,
          installBytes: inst,
        });
      }
    }

    for (const file of ctx.files) {
      if (seenPaths.has(file.path)) continue;
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const ext = path.extname(file.path.toLowerCase());
      if (!FONT_EXTS.has(ext)) continue;
      if (file.uncompressedSize < threshold) continue;

      const dl = Math.round(file.compressedSize * 0.5);
      const inst = Math.round(file.uncompressedSize * 0.5);
      files.push({
        path: file.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: `${ext.slice(1).toUpperCase()} font (>= ${Math.round(threshold / 1024)} KB)`,
      });
      claims.push({
        filePath: file.path,
        region: 'transform:font-subset',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    if (files.length === 0) return null;

    return {
      title:
        flutterIconFontCount > 0 && files.length === flutterIconFontCount
          ? `${flutterIconFontCount} un-tree-shaken Flutter icon font${flutterIconFontCount === 1 ? '' : 's'}`
          : `${files.length} oversized font file${files.length === 1 ? '' : 's'}`,
      description:
        flutterIconFontCount > 0
          ? 'Un-tree-shaken Flutter icon fonts (MaterialIcons/CupertinoIcons) or oversized font binaries ship thousands of unused glyphs.'
          : 'Large bundled font files include unused Unicode ranges or multiple static weight files that can be subset or consolidated.',
      evidence: {
        fontCount: files.length,
        flutterIconFontCount,
        thresholdBytes: threshold,
      },
      fix: {
        kind: 'asset-optimization',
        summary:
          flutterIconFontCount > 0
            ? 'Enable icon font tree-shaking (`--tree-shake-icons`, remove `--no-tree-shake-icons`) in Flutter release builds and subset custom fonts with `pyftsubset`.'
            : 'Subset custom fonts to required Unicode glyphs using `fonttools` (`pyftsubset`) or replace multiple static weights with a single variable font.',
        steps: [
          ...(flutterIconFontCount > 0
            ? [
                'Remove `--no-tree-shake-icons` from your `flutter build` command and avoid non-constant `IconData(...)` constructors.',
              ]
            : []),
          'Run `pyftsubset Font.ttf --unicodes="U+0020-007E,U+00A0-00FF"` to strip unused glyph ranges.',
          'Consolidate multiple static font weight files (Regular, Medium, Bold) into a variable font where supported.',
        ],
      },
      files,
      claims,
    };
  },
};

export const unminifiedDataFilesRule: Rule = {
  meta: {
    id: 'assets/unminified-data-files',
    shortName: 'unminified-data-files',
    pillar: 'Assets',
    tier: 4,
    tierPriority: 40,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['assets', 'json', 'lottie', 'xml', 'data'],
    title: 'Pretty-printed JSON/Lottie/GeoJSON/XML data files',
    summary: 'Pretty-printed JSON, Lottie JSON, GeoJSON, or XML (>= 50 KB with >= 20% removable whitespace).',
    rationale:
      'Pretty-printed JSON, Lottie animation specs, GeoJSON, and text XML files waste disk install space and inflate download size due to indentation and newlines.',
    detection:
      'Samples up to 64 KB of text .json, .lottie, .geojson, and .xml files >= thresholds.unminifiedDataBytes (default 50 KB) and flags files with >= 20% removable whitespace.',
    remediation:
      'Minify JSON/Lottie/GeoJSON/XML files during build (e.g. `jq -c .`) or switch Lottie JSON animations to `.lottie` compressed dotLottie format.',
    fixKind: 'asset-optimization',
    docs: `${DOCS_BASE}#assetsunminified-data-files`,
  },
  run(ctx) {
    const threshold = ctx.config.thresholds.unminifiedDataBytes;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;
      if (file.uncompressedSize < threshold) continue;

      const lower = file.path.toLowerCase();
      const ext = path.extname(lower);
      if (!DATA_EXTS.has(ext)) continue;
      // Skip compiled Android binary XML (AndroidManifest.xml, res/*.xml)
      if (ctx.platform === 'android' && ext === '.xml' && (lower.endsWith('androidmanifest.xml') || lower.includes('/res/') || lower.startsWith('res/'))) {
        continue;
      }

      const readerPath = ctx.entryPathMap.get(file.path);
      if (!readerPath) continue;

      let sample: Buffer;
      try {
        sample = ctx.reader.readHeader(readerPath, 65_536);
      } catch (err) {
        if (err instanceof UnsupportedCompressionMethodError) {
          ctx.addSkippedCheck({
            check: 'assets/unminified-data-files',
            path: file.path,
            reason: err.message,
          });
        }
        continue;
      }

      const wsRatio = measureRemovableWhitespaceRatio(sample);
      if (wsRatio === null || wsRatio < 0.2) continue;

      const inst = Math.round(file.uncompressedSize * wsRatio);
      // Deflate already compresses repeated spaces well, so estimate conservative download savings
      const dl = Math.min(file.compressedSize, Math.round(file.compressedSize * Math.min(wsRatio * 0.65, 0.35)));

      files.push({
        path: file.path,
        downloadBytes: dl,
        installBytes: inst,
        detail: `${Math.round(wsRatio * 100)}% removable whitespace`,
      });
      claims.push({
        filePath: file.path,
        region: 'transform:minify-data',
        downloadBytes: dl,
        installBytes: inst,
      });
    }

    if (files.length === 0) return null;

    return {
      title: `${files.length} unminified JSON/Lottie/XML data file${files.length === 1 ? '' : 's'}`,
      description:
        'Bundled JSON, Lottie, GeoJSON, or XML files contain >= 20% removable pretty-print indentation and whitespace.',
      evidence: {
        fileCount: files.length,
        thresholdBytes: threshold,
      },
      fix: {
        kind: 'asset-optimization',
        summary:
          'Minify JSON/Lottie/GeoJSON/XML files in CI (`jq -c .`) or adopt dotLottie (`.lottie`) for Lottie animations.',
        steps: [
          'Run `jq -c . input.json > output.json` (or an automated build step) to strip pretty-printing from bundled JSON/GeoJSON/Lottie assets.',
          'Consider compressing large Lottie animations into `.lottie` archives.',
        ],
      },
      files,
      claims,
    };
  },
};

export const androidMultiDensityDrawablesRule: Rule = {
  meta: {
    id: 'assets/android-multi-density-drawables',
    shortName: 'android-multi-density-drawables',
    pillar: 'Assets',
    tier: 4,
    tierPriority: 45,
    defaultSeverity: 'warn',
    confidence: 'medium',
    scored: true,
    structural: false,
    platforms: ['android'],
    tags: ['android', 'assets', 'drawables', 'densities', 'apk'],
    title: 'Universal APK ships multiple bitmap density buckets',
    summary: 'Universal APK shipping multiple bitmap density buckets (mdpi..xxxhdpi).',
    rationale:
      'Universal APKs bundle raster drawables for every screen density (`mdpi`, `hdpi`, `xhdpi`, `xxhdpi`, `xxxhdpi`), even though each device only uses one density bucket.',
    detection:
      'On Android `.apk` bundles, groups bitmap drawables/mipmaps by density qualifier and flags when >= 3 density buckets exist with >= 50 KB of non-primary density bitmaps.',
    remediation:
      'Publish an Android App Bundle (`.aab`) with density splits enabled, replace flat raster icons with VectorDrawable XML, or configure `splits.density` in Gradle.',
    fixKind: 'asset-optimization',
    docs: `${DOCS_BASE}#assetsandroid-multi-density-drawables`,
  },
  run(ctx) {
    if (!ctx.android || ctx.android.format !== 'apk') return null;

    const bucketFiles = new Map<string, typeof ctx.files>();
    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const m = file.path.match(/^res\/(?:drawable|mipmap)-([a-z0-9-]+)\/[^/]+\.(?:png|jpe?g|webp|gif)$/i);
      if (!m?.[1]) continue;
      const qualifierParts = m[1].toLowerCase().split('-');
      const density = qualifierParts.find((part) => DENSITY_BUCKETS.has(part));
      if (!density) continue;

      const list = bucketFiles.get(density) ?? [];
      list.push(file);
      bucketFiles.set(density, list);
    }

    if (bucketFiles.size < 3) return null;

    // Keep xxhdpi (or largest bucket) as the primary target density
    const bucketTotals = Array.from(bucketFiles.entries()).map(([density, list]) => ({
      density,
      list,
      compressed: list.reduce((s, f) => s + f.compressedSize, 0),
    }));
    bucketTotals.sort((a, b) => b.compressed - a.compressed || a.density.localeCompare(b.density));
    const primaryDensity = bucketFiles.has('xxhdpi') ? 'xxhdpi' : bucketTotals[0]!.density;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];
    let nonPrimaryDownload = 0;

    for (const bucket of bucketTotals) {
      if (bucket.density === primaryDensity) continue;
      for (const file of bucket.list) {
        nonPrimaryDownload += file.compressedSize;
        files.push({
          path: file.path,
          downloadBytes: file.compressedSize,
          installBytes: file.uncompressedSize,
          detail: `non-primary density: ${bucket.density}`,
        });
        claims.push({
          filePath: file.path,
          region: 'transform:density-splits',
          downloadBytes: file.compressedSize,
          installBytes: file.uncompressedSize,
        });
      }
    }

    if (nonPrimaryDownload < 50 * 1024 || files.length === 0) return null;

    const densities = Array.from(bucketFiles.keys()).sort();
    return {
      title: `Universal APK ships ${densities.length} bitmap density buckets (${densities.join(', ')})`,
      description:
        'Shipping a universal APK bundles raster drawables for every screen density instead of delivering only the target device density.',
      evidence: {
        densityCount: densities.length,
        densities,
        primaryDensity,
        nonPrimaryFileCount: files.length,
      },
      fix: {
        kind: 'asset-optimization',
        summary:
          'Publish an Android App Bundle (`.aab`) so Google Play delivers per-density splits, or convert flat PNG icons to VectorDrawable XML.',
        steps: [
          'Ship `.aab` builds (`./gradlew bundleRelease`) with `bundle.density.enableSplit = true` (default).',
          'Replace multi-density UI icons with a single `VectorDrawable` XML or single `drawable-nodpi` WebP where appropriate.',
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
  assetCatalogUncompressedRenditionsRule,
  unoptimizedVideoAudioRule,
  oversizedFontsRule,
  unminifiedDataFilesRule,
  androidMultiDensityDrawablesRule,
];
