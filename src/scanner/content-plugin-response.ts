import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { inspect, type Inspection, type Tokens } from './source-inspection.js';
import { functionExpression } from './startup-control-flow.js';
import { HostField, responseHostFields } from './host-identity-values.js';
import type { SecretFunction } from './secret-flow-syntax.js';

export const PLUGIN_HOST_RESPONSE_RULE = rule('plugin-host-response', 'Pre-session plugin route discloses host identity',
  Level.High, Kind.SensitiveExposure,
  'An Etherpad server hook registers a route that returns the server hostname, operating-system account and local directory before built-in authentication.');

export const hasPluginResponseCandidate = candidate('exports', 'hostname', 'userInfo', /cwd|homedir/, 'get', /\b(?:send|json)\b/);

export interface PluginResponseEvidence { readonly exportName: string; readonly finding: ScanFinding }

/** A plugin declaration binds the exported name later. Reject indirect or replaced exports. */
function exported(s: Inspection): Map<number, string> {
  const { tokens: t, id, v, global } = s, names = new Map<string, SecretFunction | undefined>();
  for (let i = 0; i < t.length; i++) {
    if (id(i) !== 'exports' || (v(i - 1) === '.' ? v(i - 2) !== 'module' || !global(i - 2, 'module') : !global(i, 'exports'))) continue;
    const key = id(i + 2);
    if (!key || v(i + 1) !== '.' || v(i + 3) !== '=' || s.owner(i) !== undefined || names.size > 32) return new Map();
    const fn = !names.has(key) && s.functions.find(f => f.start > i + 3 && f.start - i < 100 && functionExpression(s, i + 4, f.end + 1, f));
    names.set(key, undefined);
    if (!fn) continue;
    const next = t[fn.end + 1];
    if (!next || next.value === ';' || id(fn.end + 1) && /[\r\n]/.test(s.content.slice(t[fn.end].end, next.start))) names.set(key, fn);
  }
  return new Map([...names].flatMap(([name, fn]) => fn ? [[fn.id, name] as const] : []));
}

function app(s: Inspection, hook: SecretFunction, at: number) {
  const { v, is, pairs } = s, name = s.id(at);
  if (!name || v(at - 1) === '.' || s.mutated(name, at, 'get')) return;
  const context = (i: number) => s.parameter(i, hook.id, 1) && !s.mutated(v(i), i, 'app');
  if (is(at + 1, '.', 'app') && context(at)) return at + 3;
  const r = s.init(at), b = s.bound(at);
  if (r && r.end === r.start + 3 && is(r.start + 1, '.', 'app') && context(r.start)) return at + 1;
  if (!b || b.scope !== hook.scope || b.values.length || !hook.blockedParameters.includes(name)) return;
  const close = hook.start - (v(hook.start - 1) === ')' ? 1 : 3);
  for (let open = close - 1; open >= Math.max(0, close - 72); open--) {
    if (v(open) !== '(' || pairs.get(open) !== close) continue;
    const arg = s.args(open)[1];
    if (!arg || !is(arg.start, '{', 'app') || pairs.get(arg.start) !== arg.end - 1) return;
    if (arg.end === arg.start + 3 && name === 'app' || arg.end === arg.start + 5 && is(arg.start + 2, ':', name)) return at + 1;
    return;
  }
}

/** Require a straight-line response with no preceding credential check or custom call. */
function direct(s: Inspection, fn: SecretFunction) {
  const { v, pairs } = s, [request, response] = fn.parameters;
  if (!response || fn.end - fn.start > 800) return;
  for (let i = fn.start + 1; i < fn.end; i++) {
    const word = v(i), prev = v(i - 1);
    if (['if', 'throw', 'switch', 'try', 'for', 'while', '?', '&', '|', 'await', 'function', 'new'].includes(word) ||
        word === 'return' && v(i + 1) !== response || word === request && prev !== '.') return;
    if (word === '(') {
      const at = i - 3;
      if (at < 0 || v(i - 2) !== '.' || !(s.moduleAt(at) === 'os' &&
          ['hostname', 'userInfo', 'homedir', 'platform', 'type', 'arch', 'release'].includes(prev) ||
          v(at) === 'process' && s.global(at, 'process') && prev === 'cwd')) return;
    }
    if (word !== response || prev === '.' || v(i + 1) !== '.') continue;
    if (!s.parameter(i, fn.id, 1) || s.mutated(response, i)) return;
    const typed = s.is(i + 2, 'type', '(') && s.str(i + 4) !== undefined && pairs.get(i + 3) === i + 5;
    const dot = i + (typed ? 6 : 1), args = s.args(dot + 2);
    if (v(dot) === '.' && ['send', 'json'].includes(v(dot + 1)) && args.length === 1 &&
        responseHostFields(s, args[0]) === (HostField.Hostname | HostField.Account | HostField.Directory)) return i;
    return;
  }
}

export function findPluginHostResponses(text: string, path: string, tokens: Tokens): PluginResponseEvidence[] {
  if (tokens.length > 12_000 || path.split('/').includes('node_modules')) return [];
  const s = inspect(text, tokens, ['exports', 'module', 'require', 'process', 'JSON'], true);
  const names = exported(s), findings: PluginResponseEvidence[] = [];
  for (let i = 0; names.size && i < tokens.length && findings.length < 16; i++) {
    if (!s.is(i - 1, '.', 'get', '(')) continue;
    const owner = s.owner(i), name = owner === undefined ? undefined : names.get(owner);
    if (!name || owner === undefined) continue;
    const hook = s.functions[owner], at = i - (s.is(i - 3, '.', 'app') ? 4 : 2);
    if (at < 0 || app(s, hook, at) !== i - 1 || tokens.slice(hook.start + 1, at).some(t =>
        ['if', 'switch', 'for', 'while', 'return', 'throw', '?', '&', '|', 'use'].includes(t.value))) continue;
    const args = s.args(i + 1);
    if (args.length !== 2 || !s.one(args[0])?.startsWith('/')) continue;
    const handler = s.handler(args[1]), sink = handler && direct(s, handler);
    if (sink !== undefined) findings.push({ exportName: name, finding: violation(PLUGIN_HOST_RESPONSE_RULE,
      'A declared Etherpad pre-session route can return the server hostname, operating-system account and local directory before built-in authentication.',
      'Verify why clients need this information and which access controls protect the route.',
      { filePath: path, lineNumber: s.line(sink), hostDisclosure:
        { channel: 'pre-session-response', fields: ['hostname', 'os-account', 'local-directory'] } }) });
  }
  return findings;
}
