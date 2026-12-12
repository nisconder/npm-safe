import { functionExpression, startupOwners } from './content-install-history.js';
import { findProcessCommand, type ProcessCommandCall } from './content-network-signals.js';
import { hostReferenceCheck, type GlobalCheck } from './host-identity-values.js';
import { requiredModuleAt, secretSyntax, type SecretSyntax } from './secret-flow-syntax.js';
import { singleAssignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import type { SourceToken } from './source-tokens.js';
import { executablePositions } from './startup-control-flow.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const SCHEDULED_PUBLICATION_RULE = {
  id: 'content-scheduled-publication', name: 'Scheduled publication after changing a package name',
  description: 'A startup timer reaches a generated name, a manifest write and a publication attempt in the same routine.',
  severity: Severity.High, category: FindingCategory.InstallScript,
} as const;

export function hasScheduledPublicationCandidate(content: string): boolean {
  return content.includes('package.json') && content.includes('writeFileSync') && content.includes('child_process') &&
    content.includes('publish') && (content.includes('setTimeout') || content.includes('setInterval'));
}

type Enabled = (index: number) => boolean;
const manifest = (t?: SourceToken) => t?.kind === 'string' && /^(?:\.\/)?package\.json$/.test(t.value);

/** Extend the ordinary startup graph only for verified, standalone global timer
 * registrations. A named callback must be defined in the registering scope. */
function schedules(s: SecretSyntax, global: GlobalCheck, enabled: Enabled): Map<number, number | undefined> {
  const { tokens: t, pairs } = s;
  const byEnd = new Map(s.functions.map(f => [f.end, f]));
  const handlers = new Map<number, number | undefined>();
  const duplicate = new Set<number>();
  let budget = 64;
  for (let i = 0; i < t.length; i++) {
    if (t[i].kind !== 'identifier' || !['setTimeout','setInterval'].includes(t[i].value) ||
        ![undefined, ';', '{', '}'].includes(t[i-1]?.value) || t[i+1]?.value !== '(' || !enabled(i) || !global(i, t[i].value)) continue;
    const close = pairs.get(i+1);
    if (close === undefined || close-i > 2048 || --budget < 0) continue;
    const args = topLevelRanges(t, pairs, i+2, close);
    if (args.length !== 2 || args[1].end !== args[1].start+1 || t[args[1].start].kind !== 'number' ||
        !/^\d{1,9}$/.test(t[args[1].start].value)) continue;
    const first = args[0];
    const value = first.end === first.start+1 && t[first.start].kind === 'identifier'
      ? singleAssignedValue(s, t[first.start].value, first.start) : first;
    if (!value || !enabled(value.start) || s.owner(value.start) !== s.owner(i)) continue;
    const fn = byEnd.get(value.end-1);
    if (!fn || !functionExpression(s, value.start, value.end, fn)) continue;
    const params = t[fn.start-1]?.value === '>' ? fn.start-4 : fn.start-2;
    if (t[params]?.value !== '(' || pairs.get(params) !== params+1) continue;
    if (handlers.has(fn.id)) duplicate.add(fn.id);
    handlers.set(fn.id, s.owner(i));
  }
  for (const id of duplicate) handlers.delete(id);
  return handlers;
}

/** Accept a local manifest import or JSON.parse of the result of a bound file read. */
function manifestSource(s: SecretSyntax, value: BindingRange, global: GlobalCheck, enabled: Enabled): boolean {
  const { start: i, end } = value;
  const { tokens: t, pairs } = s;
  if (!enabled(i)) return false;
  if (t[i]?.value === 'require' && global(i, 'require') && t[i+1]?.value === '(' && pairs.get(i+1) === i+3 &&
      end === i+4 && manifest(t[i+2]) && t[i+2].value.startsWith('./')) return true;
  if (t[i]?.value !== 'JSON' || !global(i, 'JSON') || t[i+1]?.value !== '.' || t[i+2]?.value !== 'parse' ||
      t[i+3]?.value !== '(' || pairs.get(i+3) !== i+5 || end !== i+6 || t[i+4]?.kind !== 'identifier') return false;
  const raw = singleAssignedValue(s, t[i+4].value, i+4);
  if (!raw || s.owner(raw.start) !== s.owner(i) || !enabled(raw.start)) return false;
  const j = raw.start;
  return t[j+1]?.value === '.' && t[j+2]?.value === 'readFileSync' && t[j+3]?.value === '(' &&
    pairs.get(j+3) === j+5 && raw.end === j+6 && manifest(t[j+4]) && requiredModuleAt(s, j, 'readFileSync', global) === 'fs';
}

/** A generated label is a single local call result, optionally with a literal affix.
 * Only this shape is read from an opaque template. Never interpolate or evaluate it. */
function generatedName(s: SecretSyntax, i: number, enabled: Enabled): boolean {
  const { tokens: t, pairs } = s;
  const label = t[i];
  if (!label || t[i+1]?.value !== ';') return false;
  const name = label.kind === 'identifier' ? label.value : label.kind === 'opaque' && label.end-label.start <= 128
    ? /^`[\w.-]*\$\{([a-zA-Z_$][\w$]*)\}[\w.-]*`$/.exec(s.content.slice(label.start, label.end))?.[1] : undefined;
  if (!name) return false;
  const init = singleAssignedValue(s, name, i);
  return !!init && s.owner(init.start) === s.owner(i) && enabled(init.start) && t[init.start]?.kind === 'identifier' &&
    t[init.start+1]?.value === '(' && pairs.get(init.start+1) === init.end-1;
}

/** Require the same final object in the write, with no intervening uses,
 * replacement, filtered serialization or additional manifest writes. */
function renamedManifest(s: SecretSyntax, at: number, global: GlobalCheck, enabled: Enabled): boolean {
  const { tokens: t, pairs } = s;
  const owner = s.owner(at);
  for (let i = at-1; i >= Math.max(0, at-256); i--) {
    if (t[i].value !== 'writeFileSync' || t[i-1]?.value !== '.' || t[i+1]?.value !== '(' ||
        s.owner(i) !== owner || !manifest(t[i+2])) continue;
    const close = pairs.get(i+1);
    if (close === undefined || close >= at || !enabled(i-2) || requiredModuleAt(s, i-2, 'writeFileSync', global) !== 'fs' ||
        t[i+3]?.value !== ',' || t[i+4]?.value !== 'JSON' || !global(i+4, 'JSON') || t[i+5]?.value !== '.' ||
        t[i+6]?.value !== 'stringify' || t[i+7]?.value !== '(' || pairs.get(i+7) !== close-1) return false;
    const fields = topLevelRanges(t, pairs, i+8, close-1);
    const [object, filter, indent] = fields;
    if (object.end !== object.start+1 || t[object.start]?.kind !== 'identifier' || fields.length > 3 ||
        (filter && (filter.end !== filter.start+1 || t[filter.start].kind !== 'identifier' || t[filter.start].value !== 'null')) ||
        (indent && (indent.end !== indent.start+1 || t[indent.start].kind !== 'number'))) return false;
    const name = t[object.start].value;
    const init = singleAssignedValue(s, name, object.start);
    if (!init || init.end >= i-2 || i-init.start > 256 || s.owner(init.start) !== owner ||
        !manifestSource(s, init, global, enabled)) return false;
    let renamed = false;
    for (let j = init.end; j < i-2; j++) {
      if (t[j].kind !== 'identifier' || t[j].value !== name || t[j-1]?.value === '.') continue;
      if (s.owner(j) !== owner || !enabled(j) || t[j-1]?.value !== ';' || t[j+1]?.value !== '.' ||
          t[j+3]?.value !== '=' || t[j+5]?.value !== ';') return false;
      if (t[j+2]?.value === 'version' && ['identifier','string'].includes(t[j+4]?.kind)) continue;
      if (t[j+2]?.value !== 'name' || renamed || !generatedName(s, j+4, enabled)) return false;
      renamed = true;
    }
    return renamed;
  }
  return false;
}

function publication(s: SecretSyntax, call: ProcessCommandCall): boolean {
  const { tokens: t, pairs } = s;
  const [command, option] = call.args;
  if (!['exec','execSync'].includes(call.method) || call.args.length > 2 ||
      command.end !== command.start+1 || t[command.start].kind !== 'string' ||
      !/^npm[ \t]+publish(?:[ \t]+--access(?:[ \t]+|=)public)?$/.test(t[command.start].value)) return false;
  if (!option) return true;
  if (call.method === 'exec') return s.functions.some(fn => functionExpression(s, option.start, option.end, fn));
  const p = option.start;
  return option.end === p+5 && t[p].value === '{' && pairs.get(p) === p+4 && t[p+1].value === 'stdio' &&
    t[p+2].value === ':' && t[p+3].kind === 'string' && ['inherit','ignore','pipe'].includes(t[p+3].value);
}

export function findScheduledPublication(source: string, path: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 12000 || tokens.some((t, i) => t.kind === 'identifier' && tokens[i+1]?.value === '.' &&
      ((t.value === 'process' && ['argv','chdir'].includes(tokens[i+2]?.value)) ||
       (t.value === 'require' && tokens[i+2]?.value === 'main')))) return;
  const s = secretSyntax(source, tokens);
  const enabled = executablePositions(s);
  const global = hostReferenceCheck(s, ['require','JSON','setInterval','setTimeout']);
  const timers = schedules(s, global, enabled);
  if (!timers.size) return;
  const direct = startupOwners(s, () => false, enabled);
  const reachable = startupOwners(s, () => false, enabled, timers);
  let budget = 32;
  return findProcessCommand<ScanFinding>(source, tokens, call => {
    const at = call.firstToken;
    if (--budget < 0 || !enabled(at) || direct.has(s.owner(at)) || !reachable.has(s.owner(at)) ||
        !publication(s, call) || !renamedManifest(s, at, global, enabled)) return;
    const rule = SCHEDULED_PUBLICATION_RULE;
    return { ruleId: rule.id, ruleName: rule.name, severity: rule.severity, category: rule.category, filePath: path,
      lineNumber: source.slice(0, call.start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      message: 'Startup schedules a routine that writes a generated package name to package.json and attempts publication.',
      recommendation: 'Review the scheduled manifest change and whether publication is authorized in the working directory.' };
  });
}
