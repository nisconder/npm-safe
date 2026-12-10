import { functionExpression } from './content-install-history.js';
import { requiredModuleAt, secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';
import { objectFields, singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const SSH_AUTHORIZATION_RULE = {
  id: 'content-ssh-authorization',
  name: 'Package writes an embedded SSH login key',
  description: 'A Node filesystem write places a bundled public key in the current user’s SSH authorization file.',
  severity: Severity.High, category: FindingCategory.SensitiveExposure,
} as const;

export function hasSshAuthorizationCandidate(source: string): boolean {
  return source.includes('authorized_keys') && /(?:append|write)File/.test(source) && /ssh-(?:rsa|ed25519)|ecdsa-sha2-/.test(source);
}

/** Resolve bounded literal text, local values, and simple identifier interpolations. */
function literalText(syntax: SecretSyntax, input: BindingRange, budget: { remaining: number }, depth = 0): string | undefined {
  if (depth > 8 || --budget.remaining < 0 || input.end !== input.start + 1) return;
  const { start } = input;
  const token = syntax.tokens[start];
  if (token.kind === 'string') return token.value;
  const variable = (name: string): string | undefined => {
    const value = singleAssignedValue(syntax, name, start);
    if (value) return literalText(syntax, value, budget, depth + 1);
  };
  if (token.kind === 'identifier') return variable(token.value);
  if (token.kind !== 'opaque' || token.end - token.start > 4096) return;
  const raw = syntax.content.slice(token.start, token.end);
  if (raw[0] !== '`' || !raw.endsWith('`') || /\\(?![nrt])/.test(raw)) return;
  const body = raw.slice(1, -1);
  const parts = body.split(/(\$\{\s*[A-Za-z_$][\w$]*\s*\})/);
  let text = '';
  for (let i = 0; i < parts.length; i++) {
    if (i % 2 === 1) {
      const value = variable(parts[i].slice(2, -1).trim());
      if (value === undefined) return;
      text += value;
    } else {
      if (parts[i].includes('${') || parts[i].includes('`')) return;
      text += parts[i].replaceAll('\\n', '\n').replaceAll('\\r', '\r').replaceAll('\\t', '\t');
    }
    if (text.length > 4096) return;
  }
  return text;
}

function containsSshKey(text: string): boolean {
  for (const line of text.split(/[\r\n]/)) {
    const match = /^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))[ \t]+([A-Za-z0-9+/]{32,3000}={0,2})(?:[ \t]+[^\r\n]*)?$/.exec(line.trim());
    if (!match) continue;
    const [, algorithm, encoded] = match;
    const wire = Buffer.from(encoded, 'base64');
    if (wire.length >= algorithm.length + 40 && wire.toString('base64').replace(/=+$/, '') === encoded.replace(/=+$/, '') &&
        wire.readUInt32BE(0) === algorithm.length &&
        wire.subarray(4, 4 + algorithm.length).equals(Buffer.from(algorithm, 'ascii'))) return true;
  }
  return false;
}

function permitsTextWrite(syntax: SecretSyntax, options: BindingRange | undefined): boolean {
  if (!options) return true;
  const encodings = /^(?:utf-?8|ascii|latin1|binary)$/i;
  const str = (range: BindingRange) => range.end === range.start + 1 && syntax.tokens[range.start].kind === 'string' ?
    syntax.tokens[range.start].value : undefined;
  const encoding = str(options);
  if (encoding !== undefined) return encodings.test(encoding);
  const object = objectFields(syntax, options, 0, { remaining: 32 });
  if (!object || object.unknown) return false;
  const enc = object.fields.get('encoding'), flag = object.fields.get('flag');
  return (!object.fields.has('encoding') || (!!enc && encodings.test(str(enc) ?? ''))) &&
    (!object.fields.has('flag') || (!!flag && /^(?:[wa](?:x?\+?|\+x)|r\+)$/.test(str(flag) ?? '')));
}

function knownCallback(syntax: SecretSyntax, arg: BindingRange): boolean {
  const first = syntax.tokens[arg.start];
  if (arg.end === arg.start + 1 && first.kind === 'identifier') return !!syntax.functionForCall(first.value, arg.start);
  return syntax.functions.some(fn => fn.end + 1 === arg.end && functionExpression(syntax, arg.start, arg.end, fn));
}

/** Only literal relative segments following the built-in OS home directory establish this destination. */
function homePath(syntax: SecretSyntax, input: BindingRange, global: (index: number, name: string) => boolean,
  depth = 0): string | undefined {
  if (depth > 8 || input.end - input.start > 96) return;
  const { tokens, pairs } = syntax;
  const { start, end } = input;
  if (end === start + 1 && tokens[start].kind === 'identifier') {
    const value = singleAssignedValue(syntax, tokens[start].value, start);
    if (value) return homePath(syntax, value, global, depth + 1);
    return;
  }
  const method = tokens[start + 2]?.value;
  if (tokens[start + 1]?.value !== '.' || tokens[start + 3]?.value !== '(' || pairs.get(start + 3) !== end - 1) return;
  const mod = requiredModuleAt(syntax, start, method, global);
  if (mod === 'os' && method === 'homedir' && end === start + 5) return '';
  if (mod !== 'path' || (method !== 'join' && method !== 'resolve')) return;
  const [root, ...parts] = topLevelRanges(tokens, pairs, start + 4, end - 1);
  if (!parts.length || parts.length > 2) return;
  let suffix = homePath(syntax, root, global, depth + 1);
  if (suffix === undefined) return;
  for (const part of parts) {
    const segment = tokens[part.start];
    if (part.end !== part.start + 1 || segment.kind !== 'string' ||
        !['.ssh', 'authorized_keys', '.ssh/authorized_keys'].includes(segment.value)) return;
    suffix += '/' + segment.value;
  }
  return suffix;
}

export function findSshAuthorization(source: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 24_000 || path.split('/').includes('node_modules')) return;
  const syntax = secretSyntax(source, tokens);
  const global = globalReferenceCheck(tokens, syntax.pairs, ['require']);
  let remainingWrites = 128;
  for (let i = 0; i < tokens.length; i++) {
    const method = tokens[i + 2]?.value;
    if (tokens[i + 1]?.value !== '.' || !['appendFile', 'appendFileSync', 'writeFile', 'writeFileSync'].includes(method) ||
        tokens[i + 3]?.value !== '(' || requiredModuleAt(syntax, i, method, global) !== 'fs') continue;
    const close = syntax.pairs.get(i + 3);
    if (close === undefined || close - i > 512) continue;
    if (--remainingWrites < 0) return;
    const args = topLevelRanges(tokens, syntax.pairs, i + 4, close);
    const [destination, data, options] = args;
    const sync = method.endsWith('Sync');
    if (!data || (sync ? args.length > 3 : args.length < 3 || args.length > 4 || !knownCallback(syntax, args[args.length - 1])) ||
        !permitsTextWrite(syntax, sync || args.length === 4 ? options : undefined) ||
        homePath(syntax, destination, global) !== '/.ssh/authorized_keys') continue;
    const key = literalText(syntax, data, { remaining: 48 });
    if (!key || !containsSshKey(key)) continue;
    return { ruleId: SSH_AUTHORIZATION_RULE.id, ruleName: SSH_AUTHORIZATION_RULE.name, severity: SSH_AUTHORIZATION_RULE.severity,
      category: SSH_AUTHORIZATION_RULE.category, filePath: path, lineNumber: source.slice(0, tokens[i].start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      message: 'A Node filesystem call can write an embedded OpenSSH public key into the current user’s SSH login authorization file.',
      recommendation: 'Verify why this package grants SSH access and who controls the corresponding credential.' };
  }
}
