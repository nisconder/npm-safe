import { delimiterPairs } from './network-flow-expression.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity } from './types.js';

export const CREDENTIAL_CHECK_RULE = {
  id: 'content-credential-check', name: 'Credential availability check',
  description: 'The code tests whether credentials are present and returns a fixed error when missing.',
  category: FindingCategory.Informational, severity: Severity.Low,
} as const;

const CREDENTIAL = /^(?:NPM_TOKEN|NODE_AUTH_TOKEN|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN)$/;
// A second key resembling a credential also disqualifies an otherwise exact guard.
const SENSITIVE = /token|auth|access[_-]?key|secret|password|private[_-]?key|cookie|credential|_key$|^SSH_AUTH_SOCK$|^HOME$|^USERPROFILE$/i;

/** Narrow only an exact fail-fast guard. An opaque environment access, any
 * value use or an independently detected request flow keeps the high finding. */
export function onlyCredentialGuards(t: readonly SourceToken[]): boolean {
  if (t.length > 8192) return false;
  const pairs = delimiterPairs(t);
  const isGlobal = globalReferenceCheck(t, pairs, ['process', 'Error']);
  function at(i: number, ...values: string[]) {
    return values.every((v, k) => t[i+k]?.value === v &&
      (t[i+k].kind === 'identifier' || t[i+k].kind === 'punctuation'));
  }
  function literalError(i: number): boolean {
    return at(i, 'new', 'Error', '(') && isGlobal(i+1, 'Error') && t[i+3]?.kind === 'string' && at(i+4, ')');
  }
  function exits(i: number, end: number): boolean {
    const finishes = (j: number) => j === end || (j + 1 === end && at(j, ';'));
    if (at(i, 'throw')) return literalError(i+1) && finishes(i+6);
    if (!at(i, 'const') || t[i+1]?.kind !== 'identifier' || !at(i+2, '=') ||
        !literalError(i+3) || !at(i+8, ';')) return false;
    const error = t[i+1].value;
    i += 9;
    if (at(i, error, '.', 'statusCode', '=') && t[i+4]?.kind === 'number' &&
        /^[45]\d\d$/.test(t[i+4].value) && at(i+5, ';')) i += 6;
    return at(i, 'return') && t[i+1]?.kind === 'identifier' && at(i+2, '(', error, ')') && finishes(i+5);
  }

  const checked = new Set<number>();
  for (let i = 0; i < t.length; i++) {
    if (!at(i, 'if', '(') || t[i-1]?.value === '.') continue;
    const close = pairs.get(i+1);
    if (close === undefined || close-i > 48 || !at(close+1, '{')) continue;
    const end = pairs.get(close+1);
    if (end === undefined || end-close > 32 || !exits(close+2, end)) continue;
    const keys: number[] = [];
    let cursor = i+2;
    while (cursor < close && at(cursor, '!', 'process', '.', 'env', '.') &&
        t[cursor+5]?.kind === 'identifier' && CREDENTIAL.test(t[cursor+5].value) && isGlobal(cursor+1, 'process')) {
      keys.push(cursor+1);
      cursor += 6;
      if (!at(cursor, '|', '|')) break;
      cursor += 2;
      if (cursor === close) return false;
    }
    if (cursor === close) for (const key of keys) checked.add(key);
  }
  if (!checked.size) return false;

  for (let i = 0; i < t.length; i++) {
    if (!at(i, 'process') || checked.has(i)) continue;
    if (t[i-1]?.value === '.' || !at(i+1, '.') || t[i+2]?.kind !== 'identifier') return false;
    if (t[i+2].value !== 'env') continue;
    if (!at(i+3, '.') || t[i+4]?.kind !== 'identifier' || SENSITIVE.test(t[i+4].value)) return false;
  }
  return true;
}
