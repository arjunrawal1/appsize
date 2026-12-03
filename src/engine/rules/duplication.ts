import type { FileEntryReport, FindingFile } from '../../types.js';
import type { ByteClaimRequest, Rule } from '../types.js';

const DOCS_BASE = 'https://github.com/arjunrawal1/appsize/blob/main/docs/rules.md';

export const duplicateFrameworksInExtensionsRule: Rule = {
  meta: {
    id: 'duplication/duplicate-frameworks-in-extensions',
    shortName: 'duplicate-frameworks-in-extensions',
    aliases: ['duplicate-frameworks'],
    pillar: 'Duplication',
    tier: 1,
    tierPriority: 20,
    defaultSeverity: 'error',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios'],
    tags: ['ios', 'duplication', 'frameworks', 'extensions'],
    title: 'Frameworks duplicated inside app extensions',
    summary: 'Same .framework embedded in both Frameworks/ and PlugIns/*.appex/Frameworks/.',
    rationale:
      'Copying shared dynamic frameworks into both the host app and app extensions multiplies binary size unnecessarily because extensions can load shared frameworks from the parent app via @rpath.',
    detection:
      'Groups embedded frameworks by name across Frameworks/ and PlugIns/*.appex/Frameworks/ and claims redundant extension copies.',
    remediation:
      'Link extensions with @rpath pointing to ../../Frameworks and set "Do Not Embed" on shared frameworks in app extension targets.',
    docs: `${DOCS_BASE}#duplicationduplicate-frameworks-in-extensions`,
  },
  run(ctx) {
    if (!ctx.ios || ctx.ios.frameworks.length < 2) return null;

    const byName = new Map<string, typeof ctx.ios.frameworks>();
    for (const fw of ctx.ios.frameworks) {
      const list = byName.get(fw.name) ?? [];
      list.push(fw);
      byName.set(fw.name, list);
    }

    const duplicateFwPrefixes: string[] = [];
    const duplicateFwNames = new Set<string>();

    for (const group of byName.values()) {
      if (group.length < 2) continue;
      const sorted = [...group].sort(
        (a, b) => a.path.length - b.path.length || a.path.localeCompare(b.path)
      );
      for (let i = 1; i < sorted.length; i++) {
        const dup = sorted[i]!;
        if (ctx.isFileIgnored(dup.path)) continue;
        duplicateFwPrefixes.push(dup.path);
        duplicateFwNames.add(dup.name);
      }
    }

    if (duplicateFwPrefixes.length === 0) return null;

    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    for (const file of ctx.files) {
      if (ctx.isFileIgnored(file.path)) continue;
      if (ctx.ledger.isWholeFileClaimed(file.path)) continue;

      const matchedPrefix = duplicateFwPrefixes.find(
        (prefix) => file.path === prefix || file.path.startsWith(`${prefix}/`)
      );
      if (!matchedPrefix) continue;

      files.push({
        path: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
        detail: `duplicate of ${matchedPrefix.split('/').pop()}`,
      });
      claims.push({
        filePath: file.path,
        downloadBytes: file.compressedSize,
        installBytes: file.uncompressedSize,
      });
    }

    if (files.length === 0) return null;

    const sortedNames = Array.from(duplicateFwNames).sort();
    return {
      title: `${duplicateFwPrefixes.length} framework${duplicateFwPrefixes.length === 1 ? '' : 's'} duplicated inside app extensions`,
      description:
        'Embedded frameworks are copied into both the host app (`Frameworks/`) and one or more `.appex` extensions (`PlugIns/*.appex/Frameworks/`).',
      evidence: {
        duplicateFrameworkCount: duplicateFwPrefixes.length,
        frameworkNames: sortedNames,
      },
      fix: {
        kind: 'deduplication',
        summary:
          'Link extensions with `@rpath` pointing to `../../Frameworks` and set "Do Not Embed" on shared frameworks in app extension targets.',
        steps: [
          'In each `.appex` target Build Settings, add `@executable_path/../../Frameworks` to `LD_RUNPATH_SEARCH_PATHS`.',
          'Under General -> Frameworks and Libraries for the extension target, switch shared frameworks to "Do Not Embed".',
          'Keep the framework embedded once in the host app target.',
        ],
      },
      files,
      claims,
    };
  },
};

export const duplicateFilesRule: Rule = {
  meta: {
    id: 'duplication/duplicate-files',
    shortName: 'duplicate-files',
    pillar: 'Duplication',
    tier: 1,
    tierPriority: 40,
    defaultSeverity: 'warn',
    confidence: 'high',
    scored: true,
    structural: false,
    platforms: ['ios', 'android'],
    tags: ['duplication', 'assets', 'sha256'],
    title: 'Byte-identical duplicate files detected by SHA-256',
    summary: 'Identical files (>= 1 KB) bundled multiple times across the archive.',
    rationale:
      'Byte-identical files copied into multiple directories (such as host app and extensions or duplicated asset folders) directly waste both download and install bytes.',
    detection:
      'Groups files with identical uncompressed size >= thresholds.duplicateMinBytes (default 1 KB), lazily hashes candidate groups via SHA-256, and claims redundant copies.',
    remediation:
      'Deduplicate shared assets into a single shared resource bundle or remove redundant packaging steps.',
    docs: `${DOCS_BASE}#duplicationduplicate-files`,
  },
  run(ctx) {
    const minBytes = ctx.config.thresholds.duplicateMinBytes;
    const bySize = new Map<number, FileEntryReport[]>();

    for (const file of ctx.files) {
      if (file.uncompressedSize < minBytes) continue;
      if (ctx.isFileIgnored(file.path)) continue;
      const list = bySize.get(file.uncompressedSize) ?? [];
      list.push(file);
      bySize.set(file.uncompressedSize, list);
    }

    const byHash = new Map<string, FileEntryReport[]>();
    for (const candidates of bySize.values()) {
      if (candidates.length < 2) continue;
      for (const file of candidates) {
        const readerPath = ctx.entryPathMap.get(file.path);
        if (!readerPath) continue;
        try {
          const digest = file.sha256 ?? ctx.reader.hashEntry(readerPath);
          file.sha256 = digest;
          const group = byHash.get(digest) ?? [];
          group.push(file);
          byHash.set(digest, group);
        } catch {
          // Ignore unreadable entries
        }
      }
    }

    let duplicateGroupCount = 0;
    let totalWastedDownload = 0;
    const files: FindingFile[] = [];
    const claims: ByteClaimRequest[] = [];

    const sortedHashes = Array.from(byHash.keys()).sort();
    for (const digest of sortedHashes) {
      const group = byHash.get(digest)!;
      if (group.length < 2) continue;

      const sorted = [...group].sort((a, b) => a.path.localeCompare(b.path));
      const canonical = sorted[0]!;
      let groupAdded = false;

      for (let i = 1; i < sorted.length; i++) {
        const dup = sorted[i]!;
        // Skip files already removed at Tier 1 (e.g. duplicate-frameworks-in-extensions)
        if (ctx.ledger.isWholeFileClaimed(dup.path)) continue;

        groupAdded = true;
        totalWastedDownload += dup.compressedSize;
        files.push({
          path: dup.path,
          downloadBytes: dup.compressedSize,
          installBytes: dup.uncompressedSize,
          detail: `identical to ${canonical.path}`,
        });
        claims.push({
          filePath: dup.path,
          downloadBytes: dup.compressedSize,
          installBytes: dup.uncompressedSize,
        });
      }

      if (groupAdded) {
        duplicateGroupCount += 1;
      }
    }

    if (files.length === 0 || duplicateGroupCount === 0) return null;

    return {
      severityOverride: totalWastedDownload >= 512 * 1024 ? 'error' : 'warn',
      title: `${files.length} duplicate file${files.length === 1 ? '' : 's'} across ${duplicateGroupCount} SHA-256 group${duplicateGroupCount === 1 ? '' : 's'}`,
      description:
        'Identical files are bundled multiple times (often shared assets or libraries copied into both the main app and extensions/modules).',
      evidence: {
        duplicateFileCount: files.length,
        duplicateGroupCount,
        minBytes,
      },
      fix: {
        kind: 'deduplication',
        summary:
          'Deduplicate shared assets into a single shared resource bundle/framework or remove redundant Copy Bundle Resources build phases.',
        steps: [
          'Inspect each duplicate group using `appsize why duplication/duplicate-files <bundle>`.',
          'Keep a single canonical copy in a shared framework or resource bundle and load it by reference from secondary targets.',
        ],
      },
      files,
      claims,
    };
  },
};

export const DUPLICATION_RULES: Rule[] = [
  duplicateFrameworksInExtensionsRule,
  duplicateFilesRule,
];
