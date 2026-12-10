import { functionExpression } from './content-install-history.js';
import { HostField, hostReferenceCheck, responseHostFields, type GlobalCheck } from './host-identity-values.js';
import { requiredModuleAt, secretSyntax, type SecretFunction, type SecretSyntax } from './secret-flow-syntax.js';
import { singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges } from './source-binding-patterns.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const PLUGIN_HOST_RESPONSE_RULE = {
  id: 'content-plugin-host-response', name: 'Pre-session plugin route discloses host identity',
  description: 'An Etherpad server hook registers a route that returns the server hostname, operating-system account and local directory before built-in authentication.',
  severity: Severity.High, category: FindingCategory.SensitiveExposure,
} as const;

export function hasPluginResponseCandidate(source: string): boolean {
  return source.includes('exports') && source.includes('hostname') && source.includes('userInfo') &&
    (source.includes('cwd') || source.includes('homedir')) && source.includes('get') && /\b(?:send|json)\b/.test(source);
}

export interface PluginResponseEvidence { readonly exportName: string; readonly finding: ScanFinding }

/** Ignore indirect/replaced exports. A plugin declaration will bind the actual exported name later. */
function exportedFunctions(syntax: SecretSyntax, global: GlobalCheck): Map<number, string> {
  const { tokens } = syntax;
  const names = new Map<string, SecretFunction | undefined>();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].kind !== 'identifier' || tokens[i].value !== 'exports') continue;
    const member = tokens[i - 1]?.value === '.';
    if (member ? tokens[i - 2]?.value !== 'module' || !global(i - 2, 'module') : !global(i, 'exports')) continue;
    const key = tokens[i + 2];
    if (tokens[i + 1]?.value !== '.' || key?.kind !== 'identifier' || tokens[i + 3]?.value !== '=' ||
        syntax.owner(i) !== undefined || names.size > 32) return new Map();
    if (names.has(key.value)) { names.set(key.value, undefined); continue; }
    const fn = syntax.functions.find(f => f.start > i + 3 && f.start - i < 100 && functionExpression(syntax, i + 4, f.end + 1, f));
    names.set(key.value, undefined);
    if (!fn) continue;
    const next = tokens[fn.end + 1];
    if (!next || next.value === ';' || next.kind === 'identifier' && /[\r\n]/.test(syntax.content.slice(tokens[fn.end].end, next.start))) names.set(key.value, fn);
  }
  return new Map([...names].flatMap(([name, fn]) => fn ? [[fn.id, name] as const] : []));
}

function usesHookApp(syntax: SecretSyntax, hook: SecretFunction, at: number): number | undefined {
  const { tokens, pairs } = syntax;
  const variable = tokens[at];
  if (variable.kind !== 'identifier' || tokens[at - 1]?.value === '.' || syntax.mutated(variable.value, at, 'get')) return;
  const context = (i: number) => {
    const binding = syntax.binding(tokens[i].value, i);
    return binding?.parameter?.functionId === hook.id && binding.parameter.position === 1 && !binding.values.length &&
      !syntax.mutated(tokens[i].value, i, 'app');
  };
  if (tokens[at + 1]?.value === '.' && tokens[at + 2]?.value === 'app' && context(at)) return at + 3;
  const value = singleAssignedValue(syntax, variable.value, at);
  if (value && value.end === value.start + 3 && tokens[value.start + 1]?.value === '.' && tokens[value.start + 2].value === 'app' && context(value.start)) return at + 1;
  const binding = syntax.binding(variable.value, at);
  if (!binding || binding.scope !== hook.scope || binding.values.length || !hook.blockedParameters.includes(variable.value)) return;
  // A simple second parameter written as {app} or {app: localName}.
  const close = tokens[hook.start - 1]?.value === ')' ? hook.start - 1 : hook.start - 3;
  for (let open = close - 1; open >= Math.max(0, close - 72); open--) {
    if (pairs.get(open) !== close || tokens[open].value !== '(') continue;
    const arg = topLevelRanges(tokens, pairs, open + 1, close)[1];
    if (!arg || tokens[arg.start].value !== '{' || pairs.get(arg.start) !== arg.end - 1 || tokens[arg.start + 1]?.value !== 'app') return;
    if (arg.end === arg.start + 3 && variable.value === 'app' || arg.end === arg.start + 5 &&
        tokens[arg.start + 2].value === ':' && tokens[arg.start + 3].value === variable.value) return at + 1;
    return;
  }
}

/** Only a straight-line response with no preceding credential check or custom call is evidence. */
function directResponse(syntax: SecretSyntax, handler: SecretFunction, global: GlobalCheck): number | undefined {
  const { tokens, pairs } = syntax;
  const response = handler.parameters[1];
  if (!response || handler.end - handler.start > 800) return;
  for (let i = handler.start + 1; i < handler.end; i++) {
    const t = tokens[i];
    if (['if','throw','switch','try','for','while','?','&','|','await','function','new'].includes(t.value)) return;
    if (t.value === 'return' && tokens[i + 1]?.value !== response) return;
    if (t.value === handler.parameters[0] && tokens[i - 1]?.value !== '.') return;
    if (t.value === '(') {
      const method = tokens[i - 1]?.value;
      const receiver = i - 3;
      const harmless = receiver >= 0 && tokens[i - 2]?.value === '.' &&
        (requiredModuleAt(syntax, receiver, method, global) === 'os' && ['hostname','userInfo','homedir','platform','type','arch','release'].includes(method) ||
         tokens[receiver].value === 'process' && global(receiver, 'process') && method === 'cwd');
      if (!harmless) return;
    }
    if (t.value !== response || tokens[i - 1]?.value === '.' || tokens[i + 1]?.value !== '.') continue;
    const binding = syntax.binding(response, i);
    if (binding?.parameter?.functionId !== handler.id || binding.parameter.position !== 1 || binding.values.length || syntax.mutated(response, i)) return;
    let dot = i + 1;
    if (tokens[dot + 1]?.value === 'type' && tokens[dot + 2]?.value === '(' && tokens[dot + 3]?.kind === 'string' &&
        pairs.get(dot + 2) === dot + 4) dot += 5;
    const close = pairs.get(dot + 2);
    if (tokens[dot]?.value !== '.' || !['send','json'].includes(tokens[dot + 1]?.value) || close === undefined) return;
    const args = topLevelRanges(tokens, pairs, dot + 3, close);
    if (args.length === 1 && responseHostFields(syntax, args[0], global) === (HostField.Hostname | HostField.Account | HostField.Directory)) return i;
    return;
  }
}

/** Match a literal GET registration on the application supplied to the exported server hook. */
export function findPluginHostResponses(source: string, path: string, tokens: readonly SourceToken[]): PluginResponseEvidence[] {
  if (tokens.length > 12_000 || path.split('/').includes('node_modules')) return [];
  const syntax = secretSyntax(source, tokens);
  const global = hostReferenceCheck(syntax, ['exports','module','require','process','JSON']);
  const exported = exportedFunctions(syntax, global);
  if (!exported.size) return [];
  const findings: PluginResponseEvidence[] = [];
  const ends = new Map(syntax.functions.map(fn => [fn.end, fn]));
  for (let i = 0; i < tokens.length && findings.length < 16; i++) {
    if (tokens[i].value !== 'get' || tokens[i - 1]?.value !== '.' || tokens[i + 1]?.value !== '(') continue;
    const owner = syntax.owner(i), name = owner === undefined ? undefined : exported.get(owner);
    const hook = owner === undefined ? undefined : syntax.functions[owner];
    if (!name || !hook) continue;
    const at = tokens[i - 2]?.value === 'app' && tokens[i - 3]?.value === '.' ? i - 4 : i - 2;
    if (at < 0 || usesHookApp(syntax, hook, at) !== i - 1) continue;
    if (tokens.slice(hook.start + 1, at).some(t => ['if','switch','for','while','return','throw','?','&','|','use'].includes(t.value))) continue;
    const close = syntax.pairs.get(i + 1);
    if (close === undefined) continue;
    const args = topLevelRanges(tokens, syntax.pairs, i + 2, close);
    if (args.length !== 2 || args[0].end !== args[0].start + 1 || tokens[args[0].start].kind !== 'string' ||
        !tokens[args[0].start].value.startsWith('/')) continue;
    const handler = ends.get(args[1].end - 1);
    if (!handler || !functionExpression(syntax, args[1].start, args[1].end, handler)) continue;
    const sink = directResponse(syntax, handler, global);
    if (sink === undefined) continue;
    findings.push({ exportName: name, finding: { ruleId: PLUGIN_HOST_RESPONSE_RULE.id, ruleName: PLUGIN_HOST_RESPONSE_RULE.name,
      severity: PLUGIN_HOST_RESPONSE_RULE.severity, category: PLUGIN_HOST_RESPONSE_RULE.category, filePath: path,
      hostDisclosure: { channel: 'pre-session-response', fields: ['hostname','os-account','local-directory'] },
      lineNumber: source.slice(0, tokens[sink].start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      message: 'A declared Etherpad pre-session route can return the server hostname, operating-system account and local directory before built-in authentication.',
      recommendation: 'Verify why clients need this information and which access controls protect the route.' } });
  }
  return findings;
}
