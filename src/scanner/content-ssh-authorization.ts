import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { inspect, type Inspection, type Range, type Tokens } from './source-inspection.js';
import { objectFields } from './secret-flow-value.js';

export const SSH_AUTHORIZATION_RULE = rule('ssh-authorization', 'Package writes an embedded SSH login key',
  Level.High, Kind.SensitiveExposure,
  'A Node filesystem write places a bundled public key in the current user’s SSH authorization file.');

export const hasSshAuthorizationCandidate = candidate('authorized_keys', /(?:append|write)File/, /ssh-(?:rsa|ed25519)|ecdsa-sha2-/);

function literalText(s: Inspection, input: Range, budget: { remaining: number }, depth = 0): string | undefined {
  const { start, end } = input, t = s.tokens[start];
  if (depth > 8 || --budget.remaining < 0 || end !== start + 1) return;
  const variable = (name: string) => {
    const r = s.init(start, name);
    if (r) return literalText(s, r, budget, depth + 1);
  };
  if (t.kind === 'identifier') return variable(t.value);
  if (t.kind !== 'opaque' || t.end - t.start > 4096) return s.str(start);
  const raw = s.content.slice(t.start, t.end);
  if (raw[0] !== '`' || !raw.endsWith('`') || /\\(?![nrt])/.test(raw)) return;
  const parts = raw.slice(1, -1).split(/(\$\{\s*[A-Za-z_$][\w$]*\s*\})/);
  let text = '';
  for (const [i, part] of parts.entries()) {
    const value = i % 2 ? variable(part.slice(2, -1).trim()) : /\$\{|`/.test(part) ? undefined
      : part.replaceAll('\\n', '\n').replaceAll('\\r', '\r').replaceAll('\\t', '\t');
    if (value === undefined || text.length + value.length > 4096) return;
    text += value;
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

function permitsTextWrite(s: Inspection, options?: Range) {
  if (!options) return true;
  const encoding = /^(?:utf-?8|ascii|latin1|binary)$/i, label = s.one(options);
  if (label !== undefined) return encoding.test(label);
  const obj = objectFields(s, options, 0, { remaining: 32 });
  if (!obj || obj.unknown) return false;
  const accepts = (key: string, re: RegExp) => !obj.fields.has(key) || re.test(s.one(obj.fields.get(key)) ?? '');
  return accepts('encoding', encoding) && accepts('flag', /^(?:[wa](?:x?\+?|\+x)|r\+)$/);
}

/** Only built-in home directory calls and literal relative segments establish a destination. */
function homePath(s: Inspection, r?: Range, depth = 0): string | undefined {
  if (!r || depth > 8 || r.end - r.start > 96) return;
  const { start: i, end } = r;
  if (end === i + 1 && s.id(i)) return homePath(s, s.init(i), depth + 1);
  if (!s.member(i) || s.pairs.get(i + 3) !== end - 1) return;
  const api = s.moduleAt(i), method = s.v(i + 2);
  if (api === 'os' && method === 'homedir' && end === i + 5) return '';
  if (api !== 'path' || !['join', 'resolve'].includes(method)) return;
  const [root, ...parts] = s.args(i + 3);
  if (!parts.length || parts.length > 2) return;
  const base = homePath(s, root, depth + 1), suffix = parts.map(s.one);
  if (base !== undefined && suffix.every(p => ['.ssh', 'authorized_keys', '.ssh/authorized_keys'].includes(p ?? '')))
    return [base, ...suffix].join('/');
}

export function findSshAuthorization(source: string, path: string, tokens: Tokens): ScanFinding | undefined {
  if (tokens.length > 24_000 || path.split('/').includes('node_modules')) return;
  const s = inspect(source, tokens);
  const callback = ({ start, end }: Range) => end === start + 1 && s.id(start)
    ? s.functionForCall(s.v(start), start) : s.callback({ start, end });
  let budget = 128;
  for (const i of s.calls('appendFile', 'appendFileSync', 'writeFile', 'writeFileSync')) {
    const close = s.pairs.get(i + 3);
    if (close === undefined || close - i > 512 || s.moduleAt(i) !== 'fs') continue;
    if (--budget < 0) return;
    const args = s.args(i + 3), [dest, data, options] = args, sync = s.v(i + 2).endsWith('Sync');
    if (!data || (sync ? args.length > 3 : args.length < 3 || args.length > 4 || !callback(args.at(-1)!)) ||
        !permitsTextWrite(s, sync || args.length === 4 ? options : undefined) || homePath(s, dest) !== '/.ssh/authorized_keys') continue;
    const key = literalText(s, data, { remaining: 48 });
    if (key && containsSshKey(key)) return violation(SSH_AUTHORIZATION_RULE,
      'A Node filesystem call can write an embedded OpenSSH public key into the current user’s SSH login authorization file.',
      'Verify why this package grants SSH access and who controls the corresponding credential.',
      { filePath: path, lineNumber: s.line(i) });
  }
}
