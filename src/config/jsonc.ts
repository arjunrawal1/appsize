export interface JsoncParseResult {
  value: unknown;
}

/**
 * Pure-TypeScript JSONC parser supporting // line comments, block comments,
 * and trailing commas before } or ].
 */
export function stripJsonc(input: string): string {
  const out: string[] = [];
  const len = input.length;
  let i = 0;

  while (i < len) {
    const ch = input[i]!;

    // String literal
    if (ch === '"') {
      out.push(ch);
      i += 1;
      while (i < len) {
        const s = input[i]!;
        out.push(s);
        if (s === '\\' && i + 1 < len) {
          out.push(input[i + 1]!);
          i += 2;
          continue;
        }
        i += 1;
        if (s === '"') break;
      }
      continue;
    }

    // Single-line comment
    if (ch === '/' && input[i + 1] === '/') {
      i += 2;
      while (i < len && input[i] !== '\n' && input[i] !== '\r') {
        i += 1;
      }
      continue;
    }

    // Multi-line block comment
    if (ch === '/' && input[i + 1] === '*') {
      i += 2;
      let closed = false;
      while (i < len) {
        if (input[i] === '*' && input[i + 1] === '/') {
          i += 2;
          closed = true;
          break;
        }
        if (input[i] === '\n') {
          out.push('\n');
        }
        i += 1;
      }
      if (!closed) {
        throw new SyntaxError('Unterminated block comment in JSONC');
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }

  // Strip trailing commas before ] or } outside strings
  const noComments = out.join('');
  const cleaned: string[] = [];
  const nLen = noComments.length;
  let j = 0;

  while (j < nLen) {
    const ch = noComments[j]!;
    if (ch === '"') {
      cleaned.push(ch);
      j += 1;
      while (j < nLen) {
        const s = noComments[j]!;
        cleaned.push(s);
        if (s === '\\' && j + 1 < nLen) {
          cleaned.push(noComments[j + 1]!);
          j += 2;
          continue;
        }
        j += 1;
        if (s === '"') break;
      }
      continue;
    }

    if (ch === ',') {
      let k = j + 1;
      while (k < nLen && /\s/.test(noComments[k]!)) {
        k += 1;
      }
      if (k < nLen && (noComments[k] === '}' || noComments[k] === ']')) {
        j += 1;
        continue;
      }
    }

    cleaned.push(ch);
    j += 1;
  }

  return cleaned.join('');
}

export function parseJsonc(input: string, filePath?: string): unknown {
  try {
    const stripped = stripJsonc(input);
    return JSON.parse(stripped);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const label = filePath ? ` in "${filePath}"` : '';
    throw new Error(`Malformed JSONC config${label}: ${msg}`);
  }
}
