/**
 * Lightweight zero-dependency glob matcher for bundle paths.
 * Supports `*`, `**`, `?`, character classes `[abc]`, and `{a,b}` alternatives.
 */

function normalizePath(p: string): string {
  return p.replace(/\\/g, '/').replace(/^\.\//, '').replace(/^\/+/, '');
}

function escapeRegexChar(ch: string): string {
  return ch.replace(/[.+^$|()\\]/g, '\\$&');
}

export function globToRegExp(pattern: string): RegExp {
  const norm = normalizePath(pattern);
  let regex = '^';
  let i = 0;

  while (i < norm.length) {
    const ch = norm[i]!;

    if (ch === '*') {
      if (norm[i + 1] === '*') {
        // Handle `**/` matching zero or more directories
        if (norm[i + 2] === '/') {
          regex += '(?:.*/)?';
          i += 3;
          continue;
        }
        regex += '.*';
        i += 2;
        continue;
      }
      regex += '[^/]*';
      i += 1;
      continue;
    }

    if (ch === '?') {
      regex += '[^/]';
      i += 1;
      continue;
    }

    if (ch === '[') {
      const close = norm.indexOf(']', i + 1);
      if (close !== -1) {
        let content = norm.slice(i + 1, close);
        if (content.startsWith('!')) {
          content = `^${content.slice(1)}`;
        }
        regex += `[${content}]`;
        i = close + 1;
        continue;
      }
    }

    if (ch === '{') {
      const close = norm.indexOf('}', i + 1);
      if (close !== -1) {
        const parts = norm
          .slice(i + 1, close)
          .split(',')
          .map((part) =>
            part
              .split('')
              .map((c) => (c === '*' ? '[^/]*' : c === '?' ? '[^/]' : escapeRegexChar(c)))
              .join('')
          );
        regex += `(?:${parts.join('|')})`;
        i = close + 1;
        continue;
      }
    }

    regex += escapeRegexChar(ch);
    i += 1;
  }

  regex += '$';
  return new RegExp(regex);
}

export function matchGlob(filePath: string, pattern: string): boolean {
  const normalized = normalizePath(filePath);
  const re = globToRegExp(pattern);
  return re.test(normalized);
}

export function matchAnyGlob(filePath: string, patterns: readonly string[]): boolean {
  if (patterns.length === 0) return false;
  const normalized = normalizePath(filePath);
  for (const pattern of patterns) {
    if (globToRegExp(pattern).test(normalized)) {
      return true;
    }
  }
  return false;
}
