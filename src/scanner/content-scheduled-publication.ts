import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { inspect, type Inspection, type Range, type Tokens } from './source-inspection.js';
import { startupOwners } from './startup-control-flow.js';
import { findProcessCommand, type ProcessCommandCall } from './content-network-signals.js';
import { randomizedName } from './behavior/publication.js';

export const SCHEDULED_PUBLICATION_RULE = rule('scheduled-publication', 'Scheduled publication after changing a package name',
  Level.High, Kind.InstallScript,
  'A startup timer reaches a generated name, a manifest write and a publication attempt in the same routine.');

export const hasScheduledPublicationCandidate = candidate('package.json', 'writeFileSync', 'child_process', 'publish', /setTimeout|setInterval/);

/** Extend the startup graph only through a unique, standalone timer registration. */
function schedules(s: Inspection) {
  const { v, id, pairs, owner, enabled } = s, handlers = new Map<number, number | undefined>(), duplicates = new Set<number>();
  let budget = 64;
  for (let i = 0; i < s.tokens.length; i++) {
    if (!['setTimeout', 'setInterval'].includes(id(i) ?? '') || i && ![';', '{', '}'].includes(v(i - 1)) ||
        v(i + 1) !== '(' || !enabled(i) || !s.global(i, v(i))) continue;
    const close = pairs.get(i + 1);
    if (close === undefined || close - i > 2048 || --budget < 0) continue;
    const [cb, delay, extra] = s.args(i + 1);
    if (extra || !delay || delay.end !== delay.start + 1 || s.tokens[delay.start].kind !== 'number' ||
        !/^\d{1,9}$/.test(v(delay.start))) continue;
    const r = cb.end === cb.start + 1 && id(cb.start) ? s.init(cb.start) : cb;
    const fn = r && enabled(r.start) && owner(r.start) === owner(i) && s.handler(r);
    if (!fn) continue;
    const open = fn.start - (v(fn.start - 1) === '>' ? 4 : 2);
    if (v(open) !== '(' || pairs.get(open) !== open + 1) continue;
    if (handlers.has(fn.id)) duplicates.add(fn.id);
    handlers.set(fn.id, owner(i));
  }
  for (const key of duplicates) handlers.delete(key);
  return handlers;
}

const manifest = (s: Inspection, i: number) => /^(?:\.\/)?package\.json$/.test(s.str(i) ?? '');
function manifestSource(s: Inspection, { start: i, end }: Range) {
  const { is, pairs, global, enabled, owner } = s;
  if (!enabled(i)) return false;
  if (is(i, 'require', '(') && global(i, 'require') && pairs.get(i + 1) === i + 3 && end === i + 4 &&
      s.str(i + 2) === './package.json') return true;
  if (!is(i, 'JSON', '.', 'parse', '(') || !global(i, 'JSON') || pairs.get(i + 3) !== i + 5 || end !== i + 6 || !s.id(i + 4)) return false;
  const raw = s.init(i + 4);
  if (!raw || owner(raw.start) !== owner(i) || !enabled(raw.start)) return false;
  const j = raw.start;
  return s.member(j, 'readFileSync') && pairs.get(j + 3) === j + 5 && raw.end === j + 6 && manifest(s, j + 4) && s.moduleAt(j) === 'fs';
}

type NameSource = false | 'computed' | 'randomized';
function generatedName(s: Inspection, i: number): NameSource {
  const label = s.tokens[i];
  const name = label.kind === 'identifier' ? label.value : label.kind === 'opaque' && label.end - label.start <= 128
    ? /^`[\w.-]*\$\{([a-zA-Z_$][\w$]*)\}[\w.-]*`$/.exec(s.content.slice(label.start, label.end))?.[1] : undefined;
  const r = name && s.init(i, name);
  if (!r || s.owner(r.start) !== s.owner(i) || !s.enabled(r.start) || !s.id(r.start) ||
      s.v(r.start + 1) !== '(' || s.pairs.get(r.start + 1) !== r.end - 1) return false;
  return randomizedName(s, r.start, s.global) ? 'randomized' : 'computed';
}

/** Require the same final object, no intervening uses or filtered serialization. */
function renamedManifest(s: Inspection, at: number): NameSource {
  const { v, id, is, enabled, pairs, owner } = s, scope = owner(at);
  for (let i = at - 1; i >= Math.max(0, at - 256); i--) {
    if (!is(i - 1, '.', 'writeFileSync', '(') || owner(i) !== scope || !manifest(s, i + 2)) continue;
    const close = pairs.get(i + 1);
    if (close === undefined || close >= at || !enabled(i - 2) || s.moduleAt(i - 2) !== 'fs' ||
        !is(i + 3, ',', 'JSON', '.', 'stringify', '(') || !s.global(i + 4, 'JSON') || pairs.get(i + 7) !== close - 1) return false;
    const [obj, filter, indent, extra] = s.args(i + 7), name = id(obj.start);
    if (!name || obj.end !== obj.start + 1 || extra || filter && (filter.end !== filter.start + 1 || id(filter.start) !== 'null') ||
        indent && (indent.end !== indent.start + 1 || s.tokens[indent.start].kind !== 'number')) return false;
    const r = s.init(obj.start);
    if (!r || r.end >= i - 2 || i - r.start > 256 || owner(r.start) !== scope || !manifestSource(s, r)) return false;
    let renamed: NameSource = false;
    for (let j = r.end; j < i - 2; j++) {
      if (id(j) !== name || v(j - 1) === '.') continue;
      if (owner(j) !== scope || !enabled(j) || !is(j - 1, ';', name, '.') || v(j + 3) !== '=' || v(j + 5) !== ';') return false;
      if (v(j + 2) === 'version' && ['identifier', 'string'].includes(s.tokens[j + 4].kind)) continue;
      if (v(j + 2) !== 'name' || renamed) return false;
      renamed = generatedName(s, j + 4);
      if (!renamed) return false;
    }
    return renamed;
  }
  return false;
}

function publication(s: Inspection, { method, args: [cmd, opt, extra] }: ProcessCommandCall) {
  if (!['exec', 'execSync'].includes(method) || extra ||
      !/^npm[ \t]+publish(?:[ \t]+--access(?:[ \t]+|=)public)?$/.test(s.one(cmd) ?? '')) return false;
  if (!opt) return true;
  if (method === 'exec') return !!s.callback(opt);
  const i = opt.start;
  return opt.end === i + 5 && s.is(i, '{', 'stdio', ':') && s.pairs.get(i) === i + 4 &&
    ['inherit', 'ignore', 'pipe'].includes(s.str(i + 3) ?? '');
}

export function findScheduledPublication(text: string, path: string, tokens: Tokens): ScanFinding | undefined {
  if (tokens.length > 12000 || tokens.some((t, i) => t.kind === 'identifier' && tokens[i + 1]?.value === '.' &&
      (t.value === 'process' && ['argv', 'chdir'].includes(tokens[i + 2]?.value) ||
       t.value === 'require' && tokens[i + 2]?.value === 'main'))) return;
  const s = inspect(text, tokens, ['require', 'JSON', 'Math', 'setInterval', 'setTimeout'], true), timers = schedules(s);
  if (!timers.size) return;
  const reached = startupOwners(s, () => false, s.enabled, timers);
  let budget = 32;
  return findProcessCommand(text, tokens, call => {
    const at = call.firstToken;
    if (--budget < 0 || !s.enabled(at) || s.startup(at) || !reached.has(s.owner(at)) || !publication(s, call)) return;
    const name = renamedManifest(s, at);
    if (name) return violation(SCHEDULED_PUBLICATION_RULE,
      'Startup schedules a routine that writes a generated package name to package.json and attempts publication.',
      'Review the scheduled manifest change and whether publication is authorized in the working directory.',
      { filePath: path, lineNumber: s.line(at), ...(name === 'randomized' &&
        { publication: { nameSource: 'randomized', activation: 'startup' } as const }) });
  });
}
