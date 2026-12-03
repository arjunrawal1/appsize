export function formatBytes(bytes: number): string {
  const abs = Math.abs(bytes);
  const sign = bytes < 0 ? '-' : '';
  if (abs < 1024) return `${sign}${Math.round(abs)} B`;
  if (abs < 1024 * 1024) return `${sign}${(abs / 1024).toFixed(1)} KB`;
  if (abs < 1024 * 1024 * 1024) return `${sign}${(abs / (1024 * 1024)).toFixed(2)} MB`;
  return `${sign}${(abs / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export function formatSignedBytes(delta: number): string {
  if (delta === 0) return '0 B';
  const sign = delta > 0 ? '+' : '-';
  return `${sign}${formatBytes(Math.abs(delta))}`;
}

export function formatSignedPercent(pct: number): string {
  if (Math.abs(pct) < 0.005) return '0.0%';
  const sign = pct > 0 ? '+' : '';
  return `${sign}${pct.toFixed(1)}%`;
}

export interface ParsedSizeLimit {
  kind: 'bytes' | 'percent';
  value: number;
}

export function parseSizeLimit(spec: string): ParsedSizeLimit {
  const trimmed = spec.trim();
  const pctMatch = trimmed.match(/^([+-]?\d+(?:\.\d+)?)\s*%$/);
  if (pctMatch) {
    const val = Number.parseFloat(pctMatch[1]!);
    if (!Number.isFinite(val) || val < 0) {
      throw new Error(`Invalid percentage limit: "${spec}"`);
    }
    return { kind: 'percent', value: val };
  }

  const sizeMatch = trimmed.match(/^(\d+(?:\.\d+)?)\s*(b|kb|kib|mb|mib|gb|gib|k|m|g)?$/i);
  if (!sizeMatch) {
    throw new Error(
      `Invalid size limit "${spec}". Examples: 500KB, 2MB, 1.5GB, 1024B, or 5%`
    );
  }

  const num = Number.parseFloat(sizeMatch[1]!);
  const unit = (sizeMatch[2] ?? 'b').toLowerCase();
  const multipliers: Record<string, number> = {
    b: 1,
    k: 1024,
    kb: 1024,
    kib: 1024,
    m: 1024 * 1024,
    mb: 1024 * 1024,
    mib: 1024 * 1024,
    g: 1024 * 1024 * 1024,
    gb: 1024 * 1024 * 1024,
    gib: 1024 * 1024 * 1024,
  };
  const mult = multipliers[unit];
  if (mult === undefined || !Number.isFinite(num) || num < 0) {
    throw new Error(`Invalid size limit: "${spec}"`);
  }
  return { kind: 'bytes', value: Math.round(num * mult) };
}

export interface Colorizer {
  bold: (s: string) => string;
  dim: (s: string) => string;
  red: (s: string) => string;
  green: (s: string) => string;
  yellow: (s: string) => string;
  blue: (s: string) => string;
  cyan: (s: string) => string;
  magenta: (s: string) => string;
  gray: (s: string) => string;
}

export function createColorizer(enabled: boolean): Colorizer {
  if (!enabled) {
    const id = (s: string) => s;
    return {
      bold: id,
      dim: id,
      red: id,
      green: id,
      yellow: id,
      blue: id,
      cyan: id,
      magenta: id,
      gray: id,
    };
  }
  const wrap = (code: string) => (s: string) => `\x1b[${code}m${s}\x1b[0m`;
  return {
    bold: wrap('1'),
    dim: wrap('2'),
    red: wrap('31'),
    green: wrap('32'),
    yellow: wrap('33'),
    blue: wrap('34'),
    cyan: wrap('36'),
    magenta: wrap('35'),
    gray: wrap('90'),
  };
}
