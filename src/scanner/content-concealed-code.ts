import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { concealedConstants } from './concealed-string-table.js';
import { globalReferenceCheck } from './source-bindings.js';
import { view } from './source-binding-patterns.js';
import { methods, processModule } from './network-flow-expression.js';
import { JAVASCRIPT_FILE } from './content-process-signals.js';
import { lineAt, tokenizeSource, type Tokens } from './source-tokens.js';

interface ModuleBinding { module: string; method?: string; concealed: boolean; declaration: number }
export const CONCEALED_LAUNCHER_RULE = rule('concealed-process-import', 'Process launcher imported through a concealed module name',
  Level.High, Kind.CodeObfuscation,
  'An indexed string table resolves the module supplying a destructured Node process launcher to child_process.');

/** Necessary conditions for the supported rotated literal-table shape. */
export function hasConcealedCodeCandidate(content: string): boolean {
  return content.includes('require') && content.includes('function') &&
    (/[+\\]/.test(content) || (content.includes('push') && content.includes('shift')));
}

/** Recover imports as data. Reassigned aliases and shadowed parameters cannot establish a connection. */
export function scanConcealedContent(content: string, filePath: string, input?: Tokens,
    resolved?: ReturnType<typeof concealedConstants>): ScanFinding[] {
  if (!JAVASCRIPT_FILE.test(filePath) || !hasConcealedCodeCandidate(content)) return [];
  const t = input ?? tokenizeSource(content), { pairs, value, recovered } = resolved ?? concealedConstants(t, content);
  if (!recovered) return [];
  const { id, v, is, ranges } = view(t, pairs), global = globalReferenceCheck(t, pairs);
  const bindings = new Map<string, ModuleBinding>();
  const detail = (i: number, end = t[i].start + 240) => ({ filePath,
    lineNumber: lineAt(content, t[i].start), codeSnippet: content.slice(t[i].start, end).slice(0, 240) });
  function property(i: number) {
    if (v(i) === '.' && id(i + 1)) return { name: v(i + 1), next: i + 2, concealed: false };
    const close = pairs.get(i);
    if (v(i) !== '[' || close === undefined) return;
    const name = value(i + 1, close);
    if (typeof name === 'string') return { name, next: close + 1, concealed: close - i > 2 || !!t[i + 1].concealed };
  }
  let launcher: ScanFinding | undefined, candidates = 0, budget = 1_000_000;
  for (let i = 0; i < t.length; i++) {
    if (id(i) !== 'const') continue;
    let stop = i + 1;
    for (; stop < t.length && v(stop) !== ';'; stop = (pairs.get(stop) ?? stop) + 1) if (--budget <= 0) return [];
    for (const { start, end } of ranges(i + 1, stop)) {
      const pattern = v(start) === '{' ? pairs.get(start) : undefined, loader = (pattern ?? start) + 2;
      if (!is(loader - 1, '=', 'require', '(') || !global(loader, 'require')) continue;
      const close = pairs.get(loader + 1);
      if (close === undefined) continue;
      if (pattern !== undefined) {
        if (close !== end - 1 || close - loader > 128 || !t.slice(loader + 2, close).some((token, n) =>
            token.kind === 'identifier' && v(loader + 3 + n) === '(')) continue;
        const mod = value(loader + 2, close);
        if (typeof mod !== 'string' || !processModule.test(mod)) continue;
        const method = ranges(start + 1, pattern).find(({ start: k, end: b }) =>
          methods.has(v(k)) && (b === k + 1 || b === k + 3 && v(k + 1) === ':' && id(k + 2)));
        if (method) launcher ??= violation(CONCEALED_LAUNCHER_RULE,
          `A recovered string table conceals the module supplying child_process.${v(method.start)} in ${filePath}.`,
          'Review the concealed import and how the package uses the process launcher.', detail(loader, t[close].end));
        continue;
      }
      const name = id(start);
      if (!name) continue;
      const module = value(loader + 2, close), method = property(close + 1);
      if (typeof module !== 'string' || (method?.next ?? close + 1) !== end) continue;
      if (++candidates > 64) return [];
      bindings.set(name, { module, method: method?.name,
        declaration: start, concealed: close - loader > 3 || !!t[loader + 2].concealed || !!method?.concealed });
    }
  }
  // Keep memory proportional to the candidate limit, including on large generated sources.
  for (let i = 0; i < t.length && bindings.size; i++) {
    const name = id(i), close = pairs.get(i);
    if (name && bindings.get(name)?.declaration !== i &&
        (['const', 'let', 'var', 'function', 'class'].includes(v(i - 1)) || v(i + 1) === '=')) bindings.delete(name);
    if (v(i) !== '(' || close === undefined || close - i > 128 || ['if', 'while', 'for', 'switch', 'with'].includes(v(i - 1)) ||
        !(v(close + 1) === '{' || is(close + 1, '=', '>'))) continue;
    for (let j = i + 1; j < close; j++) if (id(j)) bindings.delete(v(j));
  }
  let execution: { i: number; name: string } | undefined, fileRead: string | undefined, network: string | undefined;
  for (let i = 0; i < t.length; i++) {
    const b = bindings.get(id(i) ?? '');
    if (!b || i === b.declaration || ['.', '?'].includes(v(i - 1))) continue;
    const m = b.method ? { name: b.method, next: i + 1, concealed: b.concealed } : property(i + 1);
    if (!m || v(m.next) !== '(') continue;
    if (processModule.test(b.module) && methods.has(m.name) && (b.concealed || m.concealed)) execution ??= { i, name: m.name };
    if (/^(?:node:)?fs$/.test(b.module) && ['readFile', 'readFileSync', 'createReadStream'].includes(m.name)) fileRead ??= 'fs.' + m.name;
    if (['request', 'http', 'https', 'axios', 'node:http', 'node:https'].includes(b.module) &&
        ['post', 'put', 'request', 'get'].includes(m.name)) network ??= b.module + '.' + m.name;
  }
  if (!execution || !fileRead || !network) return launcher ? [launcher] : [];
  return [{ ruleId: 'content-concealed-capabilities', ruleName: 'Concealed process, file and network capabilities',
    severity: Level.High, category: Kind.CodeObfuscation, ...detail(execution.i),
    message: `A statically resolved string table conceals child_process.${execution.name} alongside ${fileRead} and ${network} calls in ${filePath}.`,
    recommendation: 'Review the concealed command, file access and network destinations before installation; this signal does not prove malicious execution.',
  }];
}
