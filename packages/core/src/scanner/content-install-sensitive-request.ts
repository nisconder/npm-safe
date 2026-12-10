import { startupOwners } from './content-install-history.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import { requiredModuleAt, secretSyntax } from './secret-flow-syntax.js';
import { assignedValue, objectFields } from './secret-flow-value.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const INSTALL_SENSITIVE_REQUEST_RULE = {
  id: 'content-install-sensitive-request',
  name: 'Install hook sends sensitive system data',
  description: 'An npm lifecycle entry passes the environment or multiple system identifiers into a Node HTTP request body.',
  severity: Severity.High,
  category: FindingCategory.SensitiveExposure,
} as const;
export const LOAD_SENSITIVE_REQUEST_RULE = {
  id: 'content-load-sensitive-request',
  name: 'Package load sends sensitive system data',
  description: 'The root CommonJS entry passes the environment or multiple system identifiers into a Node HTTP request body during load.',
  severity: Severity.High,
  category: FindingCategory.SensitiveExposure,
} as const;

const ENVIRONMENT = 1;
const MAX_VALUE_STEPS = 4096;
const HOST_FIELDS = new Map([
  ['hostname', 2], ['userInfo', 4], ['homedir', 8], ['networkInterfaces', 16],
]);
const ACCOUNT_PROPERTIES = new Set(['username', 'homedir', 'uid', 'gid', 'shell']);
const TEXT_ENCODINGS = /^(?:utf-?8|base64(?:url)?|hex)$/i;
type ValueShape = 'any' | 'text' | 'request-body';

export function hasSensitiveRequestCandidate(source: string): boolean {
  if (!source.includes('request') || !/\b(?:write|end)\b/.test(source)) return false;
  if (source.includes('process') && source.includes('env')) return true;
  return [...HOST_FIELDS.keys()].filter(name => source.includes(name)).length >= 2;
}

/** Follow local values into a request that is reachable from the script entry. */
export function findSensitiveRequest(
  source: string,
  tokens: readonly SourceToken[],
): number | undefined {
  if (tokens.length > 8192) return;
  const syntax = secretSyntax(source, tokens);
  const { pairs } = syntax;
  const global = globalReferenceCheck(tokens, pairs, ['require', 'process', 'JSON', 'Buffer']);

  const moduleAt = (at: number, method: string) => requiredModuleAt(syntax, at, method, global);

  function builtinRequest(at: number): boolean {
    if (tokens[at + 1]?.value !== '.' || tokens[at + 2]?.value !== 'request' ||
        tokens[at + 3]?.value !== '(') return false;
    const module = moduleAt(at, 'request');
    return module === 'https' || module === 'http';
  }

  const budget = { remaining: MAX_VALUE_STEPS };
  function bodyValue(range: BindingRange | undefined, depth = 0, shape: ValueShape = 'any'): number {
    if (--budget.remaining < 0 || !range || depth > 12 ||
        range.end <= range.start || range.end - range.start > 512) return 0;
    const { end } = range;
    const start = tokens[range.start].value === 'new' ? range.start + 1 : range.start;
    const first = tokens[start];
    if (!first || start >= end || (start !== range.start && first.value !== 'Buffer')) return 0;
    const next = (part: BindingRange | undefined, valueShape: ValueShape = 'any') => bodyValue(part, depth + 1, valueShape);
    if (first.kind === 'identifier' && first.value === 'process' && global(start, 'process') && end === start + 3 &&
        tokens[start + 1]?.value === '.' && tokens[start + 2]?.value === 'env') return shape === 'any' ? ENVIRONMENT : 0;
    if (first.value === '{' && pairs.get(start) === end - 1) {
      if (shape !== 'any') return 0;
      return [...(objectFields(syntax, { start, end }, 0, budget)?.fields.values() ?? [])]
        .reduce((flags, part) => flags | next(part), 0);
    }
    if (first.value === '[' && pairs.get(start) === end - 1) {
      if (shape !== 'any') return 0;
      return topLevelRanges(tokens, pairs, start + 1, end - 1)
        .reduce((flags, part) => flags | next(part), 0);
    }
    if (first.kind !== 'identifier') return 0;
    if (end === start + 1 && !syntax.mutated(first.value, start) &&
        syntax.binding(first.value, start)?.values.length === 1) {
      return next(assignedValue(syntax, first.value, start), shape);
    }
    const name = tokens[start + 1]?.value === '.' ? tokens[start + 2]?.value : undefined;
    const open = start + (name ? 3 : 1);
    const close = pairs.get(open);
    if (tokens[open]?.value !== '(' || close === undefined || close >= end) return 0;
    const fields = topLevelRanges(tokens, pairs, open + 1, close).filter(arg => arg.start < arg.end);
    const host = name && moduleAt(start, name) === 'os' ? HOST_FIELDS.get(name) : undefined;
    if (host && !fields.length) {
      const accountField = name === 'userInfo' && end === close + 3 && tokens[close + 1].value === '.' &&
        ACCOUNT_PROPERTIES.has(tokens[close + 2].value);
      const hostScalar = name === 'hostname' || name === 'homedir';
      return accountField || (end === close + 1 && (shape === 'any' || hostScalar)) ? host : 0;
    }
    const buffer = first.value === 'Buffer' && global(start, 'Buffer') && (!name || name === 'from');
    if (buffer) {
      const inputEncoding = fields[1];
      if (inputEncoding && !(inputEncoding.end === inputEncoding.start + 1 &&
          tokens[inputEncoding.start].kind === 'string' && /^utf-?8$/i.test(tokens[inputEncoding.start].value))) return 0;
      if (end === close + 1) return shape === 'text' ? 0 : next(fields[0], 'text');
      const encoding = tokens[close + 4];
      if (tokens[close + 1]?.value === '.' && tokens[close + 2]?.value === 'toString' &&
          tokens[close + 3]?.value === '(' && pairs.get(close + 3) === end - 1 &&
          (end === close + 5 || (end === close + 6 && encoding?.kind === 'string' && TEXT_ENCODINGS.test(encoding.value)))) {
        return next(fields[0], 'text');
      }
      return 0;
    }
    if (name !== 'stringify' || end !== close + 1) return 0;
    const replacer = fields[1];
    if (first.value === 'JSON' && global(start, 'JSON') &&
        (!replacer || (replacer.end === replacer.start + 1 && tokens[replacer.start].value === 'null'))) {
      return next(fields[0]);
    }
    if (moduleAt(start, name) === 'querystring' && fields.length === 1) {
      // The native form encoder drops non-primitive object property values.
      return [...(objectFields(syntax, fields[0], 0, budget)?.fields.values() ?? [])]
        .reduce((flags, part) => flags | next(part, 'text'), 0);
    }
    return 0;
  }

  let reachable: Set<number | undefined> | undefined;
  for (let i = 0; i < tokens.length; i++) {
    const receiver = tokens[i];
    const method = tokens[i + 2]?.value;
    if (receiver.kind !== 'identifier' || tokens[i - 1]?.value === '.' ||
        tokens[i + 1]?.value !== '.' || (method !== 'write' && method !== 'end') ||
        tokens[i + 3]?.value !== '(' || syntax.mutated(receiver.value, i, method)) continue;
    const assigned = assignedValue(syntax, receiver.value, i);
    const binding = syntax.binding(receiver.value, i);
    if (!assigned || binding?.values.length !== 1 || !builtinRequest(assigned.start) ||
        pairs.get(assigned.start + 3) !== assigned.end - 1) continue;
    const close = pairs.get(i + 3);
    if (close === undefined || close - i > 512) continue;
    const [body] = topLevelRanges(tokens, pairs, i + 4, close);
    const value = bodyValue(body, 0, 'request-body');
    if (budget.remaining < 0) return;
    if (!(value & ENVIRONMENT) && (value & (value - 1)) === 0) continue;
    reachable ??= startupOwners(syntax, builtinRequest);
    if (!reachable.has(syntax.owner(i))) continue;
    return source.slice(0, receiver.start).split(/\r?\n/).length;
  }
}

export function sensitiveRequestFinding(path: string, line: number, installation: boolean): ScanFinding {
  const rule = installation ? INSTALL_SENSITIVE_REQUEST_RULE : LOAD_SENSITIVE_REQUEST_RULE;
  const entry = installation ? 'A direct npm install hook' : 'The package root CommonJS entry during load';
  return {
    ruleId: rule.id, ruleName: rule.name, severity: rule.severity, category: rule.category,
    filePath: path, lineNumber: line,
    message: entry + ' supplies the environment or multiple host identifiers as an HTTP request body.',
    recommendation: 'Review the data, request destination and reason for automatic transmission.',
  };
}
