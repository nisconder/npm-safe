import { functionExpression, startupOwners } from './content-install-history.js';
import { HostField, hostObject, hostReferenceCheck, unreadValue, type GlobalCheck } from './host-identity-values.js';
import { executablePositions } from './startup-control-flow.js';
import { requiredModuleAt, secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';
import { singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const STARTUP_HOST_QUERY_RULE = {
  id: 'content-startup-host-query', name: 'Package startup sends host identity in a URL query',
  description: 'A startup entry serializes the hostname and local account or directory into query parameters sent to a fixed HTTP(S) host.',
  severity: Severity.High, category: FindingCategory.SensitiveExposure,
} as const;

export function hasHostQueryCandidate(source: string): boolean {
  return source.includes('URLSearchParams') && source.includes('hostname') && (source.includes('userInfo') ||
    source.includes('cwd') || source.includes('homedir')) && (source.includes('get') || source.includes('fetch'));
}

function formFields(syntax: SecretSyntax, range: BindingRange, global: GlobalCheck): number {
  const { tokens, pairs } = syntax;
  let { start, end } = range;
  if (end - start < 5 || tokens[end - 4]?.value !== '.' || tokens[end - 3]?.value !== 'toString' ||
      tokens[end - 2]?.value !== '(' || pairs.get(end - 2) !== end - 1) return 0;
  end -= 4;
  if (end === start + 1 && tokens[start].kind === 'identifier') {
    const assigned = unreadValue(syntax, start);
    if (!assigned) return 0;
    ({ start, end } = assigned);
  }
  if (tokens[start]?.value !== 'new' || tokens[start + 1]?.value !== 'URLSearchParams' || !global(start + 1, 'URLSearchParams') ||
      tokens[start + 2]?.value !== '(' || pairs.get(start + 2) !== end - 1) return 0;
  const args = topLevelRanges(tokens, pairs, start + 3, end - 1);
  return args.length === 1 ? hostObject(syntax, args[0], global) : 0;
}

/** Resolve the literal URL and the form fields separately, so fragments and unused values cannot count. */
function queryFields(syntax: SecretSyntax, url: BindingRange, global: GlobalCheck, protocol?: string): number {
  const { tokens, pairs } = syntax;
  const chunks: Array<string | number> = [];
  let steps = 128, characters = 0;
  function collect({ start, end }: BindingRange, depth: number): boolean {
    if (--steps < 0 || depth > 14 || start >= end || end - start > 512 || chunks.length > 32) return false;
    for (let i = start; i < end; i++) {
      const close = pairs.get(i);
      if (close !== undefined && close < end) { i = close; continue; }
      if (tokens[i].value === '+' && tokens[i].kind === 'punctuation') {
        return collect({ start, end: i }, depth + 1) && collect({ start: i + 1, end }, depth + 1);
      }
    }
    if (end === start + 1 && tokens[start].kind === 'string') {
      characters += tokens[start].value.length;
      chunks.push(tokens[start].value); return characters <= 4096;
    }
    if (end === start + 1 && tokens[start].kind === 'identifier') {
      const assigned = singleAssignedValue(syntax, tokens[start].value, start);
      return !!assigned && collect(assigned, depth + 1);
    }
    const fields = formFields(syntax, { start, end }, global);
    if (!fields) return false;
    chunks.push(fields); return true;
  }
  if (!collect(url, 0)) return 0;
  const index = chunks.findIndex(v => typeof v === 'number');
  if (index < 1 || chunks.slice(index + 1).some(v => typeof v !== 'string' || !v.startsWith('&'))) return 0;
  const prefix = chunks.slice(0, index).join('');
  if (!/^https?:\/\//i.test(prefix) || !prefix.includes('?') || !/[?&]$/.test(prefix) || /[#\\\s]/.test(prefix)) return 0;
  try {
    const target = new URL(prefix);
    if (protocol && target.protocol !== protocol + ':' || target.username || target.password ||
        !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/i.test(target.hostname) || /\.(?:local|localhost|internal)$/i.test(target.hostname)) return 0;
  } catch { return 0; }
  return chunks[index] as number;
}

/** Empty options and a literal timeout leave the destination and request construction intact. */
function timeoutOnlyOptions(syntax: SecretSyntax, { start, end }: BindingRange): boolean {
  const { tokens, pairs } = syntax;
  if (tokens[start]?.value !== '{' || pairs.get(start) !== end - 1) return false;
  if (end === start + 2) return true;
  const key = tokens[start + 1], value = tokens[start + 3];
  const valueEnd = tokens[end - 2]?.value === ',' ? end - 2 : end - 1;
  return valueEnd === start + 4 && (key.kind === 'identifier' || key.kind === 'string') && key.value === 'timeout' &&
    tokens[start + 2].value === ':' && value.kind === 'number' && /^\d+$/.test(value.value) &&
    Number(value.value) <= 2_147_483_647;
}

function supportedGetArguments(syntax: SecretSyntax, args: readonly BindingRange[]): boolean {
  if (args.length > 3) return false;
  const [, second, third] = args;
  if (!second) return true;
  const options = timeoutOnlyOptions(syntax, second);
  if (third && !options) return false;
  const callback = options ? third : second;
  return !callback || syntax.functions.some(fn => functionExpression(syntax, callback.start, callback.end, fn));
}

export function findStartupHostQuery(source: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 12_000) return;
  const syntax = secretSyntax(source, tokens);
  const global = hostReferenceCheck(syntax, ['require','process','URLSearchParams','fetch']);
  let reachable: Set<number | undefined> | undefined;
  let canExecute: ((index: number) => boolean) | undefined;
  let remaining = 96;
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].kind !== 'identifier' || tokens[i - 1]?.value === '.') continue;
    const fetch = tokens[i].value === 'fetch' && global(i, 'fetch') && tokens[i + 1]?.value === '(';
    if (!fetch && !(tokens[i + 1]?.value === '.' && tokens[i + 2]?.value === 'get' && tokens[i + 3]?.value === '(')) continue;
    const protocol = fetch ? undefined : requiredModuleAt(syntax, i, 'get', global);
    if (!fetch && protocol !== 'http' && protocol !== 'https') continue;
    const open = i + (fetch ? 1 : 3), close = syntax.pairs.get(open);
    if (close === undefined || close - open > 600 || --remaining < 0) continue;
    const args = topLevelRanges(tokens, syntax.pairs, open + 1, close);
    if (args.length > 1 && args[args.length - 1].start === close) args.pop();
    if (fetch ? args.length !== 1 : !supportedGetArguments(syntax, args)) continue;
    const fields = queryFields(syntax, args[0], global, protocol);
    if (!(fields & HostField.Hostname) || !(fields & (HostField.Account | HostField.Directory))) continue;
    canExecute ??= executablePositions(syntax);
    reachable ??= startupOwners(syntax, () => false, canExecute);
    if (!canExecute(i) || !reachable.has(syntax.owner(i))) continue;
    const evidence: Array<'hostname' | 'os-account' | 'local-directory'> = ['hostname'];
    if (fields & HostField.Account) evidence.push('os-account');
    if (fields & HostField.Directory) evidence.push('local-directory');
    return { ruleId: STARTUP_HOST_QUERY_RULE.id, ruleName: STARTUP_HOST_QUERY_RULE.name, severity: STARTUP_HOST_QUERY_RULE.severity,
      category: STARTUP_HOST_QUERY_RULE.category, filePath: path, lineNumber: source.slice(0, tokens[i].start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      hostDisclosure: { channel: 'url-query', fields: evidence },
      message: `A package startup entry can send ${evidence.join(', ')} in a URL query to a fixed HTTP(S) destination.`,
      recommendation: 'Review why the destination receives these host identifiers during package startup.' };
  }
}
