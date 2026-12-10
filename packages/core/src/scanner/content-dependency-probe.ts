import { posix } from 'node:path';
import { startupOwners } from './content-install-history.js';
import { requiredModuleAt, secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';
import { objectFields, singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const DEPENDENCY_PROBE_RULE = {
  id: 'content-dependency-probe',
  name: 'Package startup sends a dependency-confusion probe',
  description: 'A package entry reaches an HTTP POST to a named host using a relative manifest’s package name in an explicit dependency-confusion route.',
  severity: Severity.High, category: FindingCategory.SuspiciousDep,
} as const;

const probePrefix = /^\/(?:[\w.~-]+\/)*(?:depconf|dep[-_]confusion|dependency[-_]?confusion)\/$/i;
type ManifestScope = 'package' | 'ancestor';

export function hasDependencyProbeCandidate(source: string): boolean {
  return source.includes('package.json') && source.includes('request') && source.includes('end') &&
    /\/(?:depconf|dep[-_]confusion|dependency[-_]?confusion)\//i.test(source);
}

function manifestRoute(syntax: SecretSyntax, path: string, route: BindingRange,
  global: (index: number, name: string) => boolean): ManifestScope | undefined {
  const { tokens, pairs, content } = syntax;
  const manifest = path.split('/')[0] + '/package.json';

  function manifestImport(range: BindingRange | undefined, depth: number): ManifestScope | undefined {
    if (!range || depth > 6) return;
    const { start, end } = range;
    if (end === start + 1 && tokens[start].kind === 'identifier') {
      const name = tokens[start].value;
      if (!syntax.mutated(name, start, 'name')) return manifestImport(singleAssignedValue(syntax, name, start), depth + 1);
      return;
    }
    const spec = tokens[start + 2];
    if (end !== start + 4 || tokens[start].value !== 'require' || !global(start, 'require') ||
        tokens[start + 1].value !== '(' || pairs.get(start + 1) !== end - 1 || spec?.kind !== 'string' ||
        !/^(?:\.\.?\/)+package\.json$/.test(spec.value)) return;
    const target = posix.join(posix.dirname(path), spec.value);
    if (target === manifest) return 'package';
    if (/^(?:\.\.\/)*package\.json$/.test(target)) return 'ancestor';
  }

  function manifestName(name: string, at: number, member: boolean, depth = 0): ManifestScope | undefined {
    if (depth > 6) return;
    const value = singleAssignedValue(syntax, name, at);
    if (!value) return;
    if (member) return syntax.mutated(name, at, 'name') ? undefined : manifestImport(value, depth);
    const { start, end } = value;
    if (end === start + 1 && tokens[start].kind === 'identifier') return manifestName(tokens[start].value, start, false, depth + 1);
    if (tokens[end - 2]?.value === '.' && tokens[end - 1]?.value === 'name') return manifestImport({ start, end: end - 2 }, depth);
  }

  // Accept only a literal path prefix followed by one manifest field. Interpolations are never evaluated.
  const { start, end } = route;
  const first = tokens[start];
  if (end === start + 1 && first.kind === 'opaque' && first.end - first.start <= 256) {
    const match = /^`([^\x60$\\]+)\$\{\s*([\w$]+)(\.name)?\s*\}(\/?)`$/.exec(content.slice(first.start, first.end));
    if (match && probePrefix.test(match[1])) return manifestName(match[2], start, !!match[3]);
    return;
  }
  if (first.kind !== 'string' || !probePrefix.test(first.value) || tokens[start + 1]?.value !== '+' ||
      tokens[start + 2]?.kind !== 'identifier') return;
  const member = tokens[start + 3]?.value === '.' && tokens[start + 4]?.value === 'name';
  const tail = start + (member ? 5 : 3);
  if (end === tail || (end === tail + 2 && tokens[tail].value === '+' && tokens[tail + 1].kind === 'string' &&
    tokens[tail + 1].value === '/')) return manifestName(tokens[start + 2].value, start + 2, member);
}

export function findDependencyProbe(source: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 12_000) return;
  const syntax = secretSyntax(source, tokens);
  const global = globalReferenceCheck(tokens, syntax.pairs, ['require']);
  const request = (at: number) => tokens[at + 1]?.value === '.' && tokens[at + 2]?.value === 'request' &&
    tokens[at + 3]?.value === '(' && ['http', 'https'].includes(requiredModuleAt(syntax, at, 'request', global) ?? '');
  let reached: Set<number | undefined> | undefined;
  for (let i = 0; i < tokens.length; i++) {
    const receiver = tokens[i];
    if (receiver.kind !== 'identifier' || tokens[i - 1]?.value === '.' || tokens[i + 1]?.value !== '.' ||
        tokens[i + 2]?.value !== 'end' || tokens[i + 3]?.value !== '(' || syntax.mutated(receiver.value, i, 'end')) continue;
    const value = singleAssignedValue(syntax, receiver.value, i);
    if (!value || !request(value.start) || syntax.pairs.get(value.start + 3) !== value.end - 1 ||
        syntax.owner(value.start) !== syntax.owner(i)) continue;
    const [options] = topLevelRanges(tokens, syntax.pairs, value.start + 4, value.end - 1);
    const object = objectFields(syntax, options, 0, { remaining: 256 });
    if (!object || object.unknown || ['agent', 'socketPath', 'lookup', 'createConnection'].some(key => object.fields.has(key))) continue;
    const literal = (key: string): string | undefined => {
      const field = object.fields.get(key);
      if (field && field.end === field.start + 1 && tokens[field.start].kind === 'string') return tokens[field.start].value;
    };
    const host = literal(object.fields.has('hostname') ? 'hostname' : 'host');
    const route = object.fields.get('path');
    if (literal('method')?.toUpperCase() !== 'POST' || !host || !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(host) ||
        /\.(?:localhost|local|internal)$/i.test(host) || !route) continue;
    const scope = manifestRoute(syntax, path, route, global);
    if (!scope) continue;
    reached ??= startupOwners(syntax, request);
    if (!reached.has(syntax.owner(i))) continue;
    return { ruleId: DEPENDENCY_PROBE_RULE.id, ruleName: DEPENDENCY_PROBE_RULE.name, severity: DEPENDENCY_PROBE_RULE.severity,
      category: DEPENDENCY_PROBE_RULE.category, filePath: path, lineNumber: source.slice(0, tokens[value.start].start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      dependencyProbe: { manifestScope: scope },
      message: scope === 'package' ? 'The package startup path can submit its own manifest name to a named network host on a dependency-confusion probe route.' :
        'The startup probe attempts to send a package name from above the published package root. It depends on that external package.json being present at runtime.',
      recommendation: 'Review the destination and the reason for sending this package identifier during startup.' };
  }
}
