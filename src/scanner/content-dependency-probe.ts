import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { inspect, type Inspection, type Range, type Tokens } from './source-inspection.js';
import { posix } from 'node:path';
import { startupOwners } from './startup-control-flow.js';
import { objectFields } from './secret-flow-value.js';

export const DEPENDENCY_PROBE_RULE = rule('dependency-probe', 'Package startup sends a dependency-confusion probe',
  Level.High, Kind.SuspiciousDep,
  'A package entry reaches an HTTP POST to a named host using a relative manifest’s package name in an explicit dependency-confusion route.');

const probePrefix = /^\/(?:[\w.~-]+\/)*(?:depconf|dep[-_]confusion|dependency[-_]?confusion)\/$/i;
type ManifestScope = 'package' | 'ancestor';

export const hasDependencyProbeCandidate = candidate('package.json', 'request', 'end', /\/(?:depconf|dep[-_]confusion|dependency[-_]?confusion)\//i);

function manifestRoute(s: Inspection, path: string, { start: i, end }: Range): ManifestScope | undefined {
  const { v, id, is } = s;
  function source(r: Range | undefined, depth: number): ManifestScope | undefined {
    if (!r || depth > 6) return;
    const { start: at, end } = r, spec = s.str(at + 2);
    if (end === at + 1 && id(at)) return s.mutated(v(at), at, 'name') ? undefined : source(s.init(at), depth + 1);
    if (end !== at + 4 || !is(at, 'require', '(') || !s.global(at, 'require') || s.pairs.get(at + 1) !== end - 1 ||
        !spec || !/^(?:\.\.?\/)+package\.json$/.test(spec)) return;
    const target = posix.join(posix.dirname(path), spec);
    if (target === path.split('/')[0] + '/package.json') return 'package';
    if (/^(?:\.\.\/)*package\.json$/.test(target)) return 'ancestor';
  }
  function field(name: string, at: number, member: boolean, depth = 0): ManifestScope | undefined {
    const r = s.init(at, name);
    if (depth > 6 || !r) return;
    if (member) return s.mutated(name, at, 'name') ? undefined : source(r, depth);
    const { start, end } = r;
    if (end === start + 1 && id(start)) return field(v(start), start, false, depth + 1);
    if (is(end - 2, '.', 'name')) return source({ start, end: end - 2 }, depth);
  }
  const t = s.tokens[i];
  if (end === i + 1 && t.kind === 'opaque' && t.end - t.start <= 256) {
    const m = /^`([^\x60$\\]+)\$\{\s*([\w$]+)(\.name)?\s*\}(\/?)`$/.exec(s.content.slice(t.start, t.end));
    if (m && probePrefix.test(m[1])) return field(m[2], i, !!m[3]);
    return;
  }
  if (!probePrefix.test(s.str(i) ?? '') || v(i + 1) !== '+' || !id(i + 2)) return;
  const member = is(i + 3, '.', 'name'), tail = i + (member ? 5 : 3);
  if (end === tail || end === tail + 2 && v(tail) === '+' && s.str(tail + 1) === '/') return field(v(i + 2), i + 2, member);
}

export function findDependencyProbe(text: string, path: string, tokens: Tokens): ScanFinding | undefined {
  if (tokens.length > 12_000) return;
  const s = inspect(text, tokens), request = (i: number) => s.member(i, 'request') && ['http', 'https'].includes(s.moduleAt(i) ?? '');
  let reached: Set<number | undefined> | undefined;
  for (const i of s.calls('end')) {
    const r = s.init(i);
    if (!r || s.mutated(s.v(i), i, 'end') || !request(r.start) || s.pairs.get(r.start + 3) !== r.end - 1 ||
        s.owner(r.start) !== s.owner(i)) continue;
    const obj = objectFields(s, s.args(r.start + 3)[0], 0, { remaining: 256 });
    if (!obj || obj.unknown || ['agent', 'socketPath', 'lookup', 'createConnection'].some(key => obj.fields.has(key))) continue;
    const f = obj.fields, host = s.one(f.get(f.has('hostname') ? 'hostname' : 'host')), route = f.get('path');
    if (s.one(f.get('method'))?.toUpperCase() !== 'POST' || !host || !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(host) ||
        /\.(?:localhost|local|internal)$/i.test(host) || !route) continue;
    const scope = manifestRoute(s, path, route);
    if (scope && (reached ??= startupOwners(s, request)).has(s.owner(i))) return violation(DEPENDENCY_PROBE_RULE,
      scope === 'package' ? 'The package startup path can submit its own manifest name to a named network host on a dependency-confusion probe route.' :
        'The startup probe attempts to send a package name from above the published package root. It depends on that external package.json being present at runtime.',
      'Review the destination and the reason for sending this package identifier during startup.',
      { filePath: path, lineNumber: s.line(r.start), dependencyProbe: { manifestScope: scope } });
  }
}
