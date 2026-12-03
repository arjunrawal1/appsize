export type PlistValue =
  | string
  | number
  | boolean
  | Date
  | Buffer
  | null
  | PlistValue[]
  | { [key: string]: PlistValue };

const APPLE_EPOCH_MS = Date.UTC(2001, 0, 1, 0, 0, 0);

function readUIntBE(buf: Buffer, offset: number, size: number): number {
  if (offset < 0 || offset + size > buf.length) {
    throw new Error(`bplist read out of bounds at offset ${offset} (size ${size})`);
  }
  if (size === 1) return buf.readUInt8(offset);
  if (size === 2) return buf.readUInt16BE(offset);
  if (size === 4) return buf.readUInt32BE(offset);
  if (size === 8) return Number(buf.readBigUInt64BE(offset));
  let val = 0;
  for (let i = 0; i < size; i++) {
    val = val * 256 + buf[offset + i]!;
  }
  return val;
}

function decodeUtf16BE(buf: Buffer): string {
  const swapped = Buffer.allocUnsafe(buf.length);
  for (let i = 0; i + 1 < buf.length; i += 2) {
    swapped[i] = buf[i + 1]!;
    swapped[i + 1] = buf[i]!;
  }
  return swapped.toString('utf16le');
}

export function parseBinaryPlist(buffer: Buffer): PlistValue {
  if (buffer.length < 40) {
    throw new Error('Buffer too small to be a binary plist');
  }
  const magic = buffer.subarray(0, 6).toString('ascii');
  if (magic !== 'bplist') {
    throw new Error(`Invalid binary plist magic: "${magic}"`);
  }

  const trailerOffset = buffer.length - 32;
  const offsetIntSize = buffer.readUInt8(trailerOffset + 6);
  const objectRefSize = buffer.readUInt8(trailerOffset + 7);
  const numObjects = Number(buffer.readBigUInt64BE(trailerOffset + 8));
  const topObject = Number(buffer.readBigUInt64BE(trailerOffset + 16));
  const offsetTableOffset = Number(buffer.readBigUInt64BE(trailerOffset + 24));

  if (
    offsetIntSize < 1 ||
    offsetIntSize > 8 ||
    objectRefSize < 1 ||
    objectRefSize > 8 ||
    numObjects <= 0 ||
    topObject >= numObjects ||
    offsetTableOffset + numObjects * offsetIntSize > trailerOffset
  ) {
    throw new Error('Corrupt binary plist trailer');
  }

  const offsets: number[] = new Array<number>(numObjects);
  for (let i = 0; i < numObjects; i++) {
    offsets[i] = readUIntBE(buffer, offsetTableOffset + i * offsetIntSize, offsetIntSize);
  }

  const parseLength = (info: number, offset: number): { length: number; nextOffset: number } => {
    if (info !== 0x0f) {
      return { length: info, nextOffset: offset };
    }
    const intMarker = buffer.readUInt8(offset);
    if ((intMarker >> 4) !== 0x1) {
      throw new Error(`Expected integer marker for extended bplist length at ${offset}`);
    }
    const byteCount = 1 << (intMarker & 0x0f);
    const length = readUIntBE(buffer, offset + 1, byteCount);
    return { length, nextOffset: offset + 1 + byteCount };
  };

  const visited = new Set<number>();

  const parseObject = (index: number, depth: number): PlistValue => {
    if (depth > 64) {
      throw new Error('Binary plist nesting too deep');
    }
    if (index < 0 || index >= numObjects) {
      throw new Error(`Binary plist object index out of range: ${index}`);
    }
    if (visited.has(index)) {
      return null;
    }

    const objOffset = offsets[index]!;
    if (objOffset >= offsetTableOffset) {
      throw new Error(`Binary plist object offset out of range: ${objOffset}`);
    }

    const marker = buffer.readUInt8(objOffset);
    const type = marker >> 4;
    const info = marker & 0x0f;

    switch (type) {
      case 0x0: {
        if (info === 0x00) return null;
        if (info === 0x08) return false;
        if (info === 0x09) return true;
        return null;
      }
      case 0x1: {
        const byteCount = 1 << info;
        if (byteCount === 8) {
          return Number(buffer.readBigInt64BE(objOffset + 1));
        }
        return readUIntBE(buffer, objOffset + 1, byteCount);
      }
      case 0x2: {
        const byteCount = 1 << info;
        if (byteCount === 4) return buffer.readFloatBE(objOffset + 1);
        if (byteCount === 8) return buffer.readDoubleBE(objOffset + 1);
        return 0;
      }
      case 0x3: {
        const secs = buffer.readDoubleBE(objOffset + 1);
        return new Date(APPLE_EPOCH_MS + secs * 1000);
      }
      case 0x4: {
        const { length, nextOffset } = parseLength(info, objOffset + 1);
        return Buffer.from(buffer.subarray(nextOffset, nextOffset + length));
      }
      case 0x5: {
        const { length, nextOffset } = parseLength(info, objOffset + 1);
        return buffer.subarray(nextOffset, nextOffset + length).toString('latin1');
      }
      case 0x6: {
        const { length, nextOffset } = parseLength(info, objOffset + 1);
        return decodeUtf16BE(buffer.subarray(nextOffset, nextOffset + length * 2));
      }
      case 0x8: {
        return readUIntBE(buffer, objOffset + 1, info + 1);
      }
      case 0xa:
      case 0xc: {
        visited.add(index);
        try {
          const { length, nextOffset } = parseLength(info, objOffset + 1);
          const arr: PlistValue[] = [];
          for (let i = 0; i < length; i++) {
            const ref = readUIntBE(buffer, nextOffset + i * objectRefSize, objectRefSize);
            arr.push(parseObject(ref, depth + 1));
          }
          return arr;
        } finally {
          visited.delete(index);
        }
      }
      case 0xd: {
        visited.add(index);
        try {
          const { length, nextOffset } = parseLength(info, objOffset + 1);
          const dict: { [key: string]: PlistValue } = {};
          const valuesStart = nextOffset + length * objectRefSize;
          for (let i = 0; i < length; i++) {
            const keyRef = readUIntBE(buffer, nextOffset + i * objectRefSize, objectRefSize);
            const valRef = readUIntBE(buffer, valuesStart + i * objectRefSize, objectRefSize);
            const key = String(parseObject(keyRef, depth + 1) ?? '');
            dict[key] = parseObject(valRef, depth + 1);
          }
          return dict;
        } finally {
          visited.delete(index);
        }
      }
      default:
        return null;
    }
  };

  return parseObject(topObject, 0);
}

function decodeXmlEntities(text: string): string {
  return text
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex: string) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec: string) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&amp;/g, '&');
}

interface XmlToken {
  kind: 'open' | 'close' | 'self' | 'text';
  name?: string;
  value?: string;
}

function tokenizeXmlPlist(xml: string): XmlToken[] {
  const cleaned = xml
    .replace(/<\?[\s\S]*?\?>/g, '')
    .replace(/<!DOCTYPE[\s\S]*?>/gi, '')
    .replace(/<!--[\s\S]*?-->/g, '');

  const tokens: XmlToken[] = [];
  const regex = /<(\/?)([A-Za-z0-9_:-]+)(?:\s[^>]*)?(\/?)>|([^<]+)/g;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(cleaned)) !== null) {
    if (match[4] !== undefined) {
      tokens.push({ kind: 'text', value: match[4] });
    } else {
      const isClose = match[1] === '/';
      const name = match[2]!;
      const isSelf = match[3] === '/';
      if (isClose) {
        tokens.push({ kind: 'close', name });
      } else if (isSelf) {
        tokens.push({ kind: 'self', name });
      } else {
        tokens.push({ kind: 'open', name });
      }
    }
  }
  return tokens;
}

export function parseXmlPlist(xml: string): PlistValue {
  const tokens = tokenizeXmlPlist(xml);
  let pos = 0;

  const skipWhitespaceText = (): void => {
    while (pos < tokens.length && tokens[pos]!.kind === 'text' && !tokens[pos]!.value?.trim()) {
      pos++;
    }
  };

  const readTextUntilClose = (tagName: string): string => {
    let text = '';
    while (pos < tokens.length) {
      const tok = tokens[pos]!;
      pos++;
      if (tok.kind === 'close' && tok.name === tagName) {
        return decodeXmlEntities(text);
      }
      if (tok.kind === 'text' && tok.value !== undefined) {
        text += tok.value;
      }
    }
    return decodeXmlEntities(text);
  };

  const parseValue = (): PlistValue => {
    skipWhitespaceText();
    if (pos >= tokens.length) return null;
    const tok = tokens[pos]!;
    pos++;

    if (tok.kind === 'self') {
      if (tok.name === 'true') return true;
      if (tok.name === 'false') return false;
      if (tok.name === 'string') return '';
      if (tok.name === 'dict') return {};
      if (tok.name === 'array') return [];
      return null;
    }

    if (tok.kind !== 'open') {
      return null;
    }

    switch (tok.name) {
      case 'plist':
        return parseValue();
      case 'string':
        return readTextUntilClose('string');
      case 'integer': {
        const raw = readTextUntilClose('integer').trim();
        return Number.parseInt(raw, 10);
      }
      case 'real': {
        const raw = readTextUntilClose('real').trim();
        return Number.parseFloat(raw);
      }
      case 'date': {
        const raw = readTextUntilClose('date').trim();
        return new Date(raw);
      }
      case 'data': {
        const raw = readTextUntilClose('data').replace(/\s+/g, '');
        return Buffer.from(raw, 'base64');
      }
      case 'true':
        readTextUntilClose('true');
        return true;
      case 'false':
        readTextUntilClose('false');
        return false;
      case 'array': {
        const arr: PlistValue[] = [];
        while (pos < tokens.length) {
          skipWhitespaceText();
          if (pos >= tokens.length) break;
          if (tokens[pos]!.kind === 'close' && tokens[pos]!.name === 'array') {
            pos++;
            break;
          }
          arr.push(parseValue());
        }
        return arr;
      }
      case 'dict': {
        const dict: { [key: string]: PlistValue } = {};
        while (pos < tokens.length) {
          skipWhitespaceText();
          if (pos >= tokens.length) break;
          const next = tokens[pos]!;
          if (next.kind === 'close' && next.name === 'dict') {
            pos++;
            break;
          }
          if (next.kind === 'open' && next.name === 'key') {
            pos++;
            const key = readTextUntilClose('key');
            dict[key] = parseValue();
          } else {
            pos++;
          }
        }
        return dict;
      }
      default:
        return null;
    }
  };

  return parseValue();
}

export function parsePlist(buffer: Buffer): Record<string, PlistValue> | null {
  try {
    if (buffer.length >= 8 && buffer.subarray(0, 6).toString('ascii') === 'bplist') {
      const parsed = parseBinaryPlist(buffer);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) && !Buffer.isBuffer(parsed) && !(parsed instanceof Date)
        ? (parsed as Record<string, PlistValue>)
        : null;
    }
    const text = buffer.toString('utf8');
    if (text.includes('<plist') || text.includes('<dict')) {
      const parsed = parseXmlPlist(text);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) && !Buffer.isBuffer(parsed) && !(parsed instanceof Date)
        ? (parsed as Record<string, PlistValue>)
        : null;
    }
    return null;
  } catch {
    return null;
  }
}
