export type EncodedFieldEncoding = 'hex' | 'base64' | 'base64url';
export interface EncodedFieldInspection {
  readonly encoding: EncodedFieldEncoding;
  readonly bytes: number;
}

const reserved = new Set(['__proto__', 'constructor', 'prototype']);
const decoder = new TextDecoder('utf-8', { fatal: true });

/** Bound containers before parsing. JSON.parse alone would erase duplicate keys.
 * Skip entire string tokens, including escaped quotes and braces in values. */
function uniqueRootField(text: string, field: string): boolean {
  let depth = 0, count = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '{' || c === '[') {
      if (++depth > 32) return false;
    } else if (c === '}' || c === ']') {
      if (--depth < 0) return false;
    } else if (c === '"') {
      const start = i;
      while (++i < text.length && text[i] !== '"') if (text[i] === '\\') i++;
      let end = i + 1;
      while (/\s/.test(text[end] ?? '')) end++;
      if (text[end] !== ':') continue;
      const key: string = JSON.parse(text.slice(start, i + 1));
      if (key === '__proto__' || (depth === 1 && reserved.has(key))) return false;
      if (depth === 1 && key === field && ++count > 1) return false;
    }
  }
  return depth === 0 && count === 1;
}

/** Return only the encoding and byte count of a unique, canonical, readable string. */
export function inspectEncodedField(text: string, field: string, format: string): EncodedFieldInspection | undefined {
  if (typeof text !== 'string' || text.length > 65536 || typeof field !== 'string' ||
      !field || field.length > 128 || typeof format !== 'string') return;
  const encoding = format.toLowerCase();
  if (encoding !== 'hex' && encoding !== 'base64' && encoding !== 'base64url') return;
  try {
    if (!uniqueRootField(text, field)) return;
    const value: unknown = JSON.parse(text)[field];
    if (typeof value !== 'string' || !value || value.length > 16384) return;
    // Buffer accepts misplaced padding, discarded bits and mixed alphabets.
    // Round-trip to the exact spelling permitted for each encoding.
    const data = Buffer.from(value, encoding);
    let canonical = data.toString(encoding);
    if (encoding === 'base64url' && value.endsWith('=')) canonical = canonical.padEnd(Math.ceil(canonical.length / 4) * 4, '=');
    if (canonical !== (encoding === 'hex' ? value.toLowerCase() : value)) return;
    const decoded = decoder.decode(data);
    if (decoded.trim() && !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(decoded)) return { encoding, bytes: data.length };
  } catch {
    // Invalid JSON, escapes or UTF-8 do not establish provenance.
  }
}
