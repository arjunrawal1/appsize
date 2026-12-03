import path from 'node:path';

const IOS_BUNDLE_CONTAINER_EXTS = ['.framework', '.appex', '.bundle', '.app'];

/**
 * Returns the innermost iOS bundle container path (e.g. `Frameworks/Foo.framework`,
 * `PlugIns/Ext.appex`, `Resources.bundle`, or `""` for the main `.app` root).
 */
export function getIosBundleContainer(filePath: string): string {
  const parts = filePath.split('/');
  for (let i = parts.length - 2; i >= 0; i--) {
    const seg = parts[i]!.toLowerCase();
    if (IOS_BUNDLE_CONTAINER_EXTS.some((ext) => seg.endsWith(ext))) {
      return parts.slice(0, i + 1).join('/');
    }
  }
  return '';
}

/**
 * Finds Safari Web Extension `.appex` containers by detecting a `manifest.json`
 * residing directly within an `.appex` bundle container.
 */
export function findSafariWebExtensionContainers(
  files: ReadonlyArray<{ path: string }>
): Set<string> {
  const containers = new Set<string>();
  for (const file of files) {
    if (path.posix.basename(file.path).toLowerCase() !== 'manifest.json') continue;
    const container = getIosBundleContainer(file.path);
    if (container && container.toLowerCase().endsWith('.appex')) {
      containers.add(container);
    }
  }
  return containers;
}
