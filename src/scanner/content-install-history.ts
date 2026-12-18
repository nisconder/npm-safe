import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { secretSyntax } from './secret-flow-syntax.js';
import { startupOwners } from './startup-control-flow.js';
export { startupOwners, functionExpression } from './startup-control-flow.js';
import { globalReferenceCheck } from './source-bindings.js';
import { lineAt, type Tokens } from './source-tokens.js';

export const INSTALL_HISTORY_RULE = rule('install-shell-history', 'Install hook reads interactive shell history',
  Level.High, Kind.SensitiveExposure,
  'An npm lifecycle entry reaches a filesystem read of a shell history file under the current user home.');

const HISTORY = /^(?:\.(?:bash|zsh|sh)_history|\.local\/share\/fish\/fish_history|(?:AppData\/Roaming\/Microsoft\/Windows\/PowerShell|\.local\/share\/powershell)\/PSReadLine\/ConsoleHost_history\.txt)$/i;

export const hasInstallHistoryCandidate = candidate('homedir', 'readFile', /_history/i);

export function findInstallHistory(source: string, path: string, tokens: Tokens): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const s = secretSyntax(source, tokens), { v, id, pairs, owner } = s, global = globalReferenceCheck(tokens, pairs, ['require']);
  let reached: ReturnType<typeof startupOwners> | undefined;
  function constant(i: number, before: number) {
    const b = s.binding(v(i), i);
    if (!b || b.parameter || b.values.length !== 1) return;
    const value = b.values[0];
    if (value.at < before && v(value.at - 1) === 'const') return value;
  }
  function builtin(i: number, module: string, ...methods: string[]) {
    if (!id(i) || v(i + 1) !== '.' || !methods.includes(v(i + 2)) || v(i + 3) !== '(' || s.mutated(v(i), i, v(i + 2))) return false;
    const init = constant(i, i);
    return !!init && init.end === init.start + 4 && s.is(init.start, 'require', '(') && global(init.start, 'require') &&
      s.str(init.start + 2)?.replace(/^node:/, '') === module && v(init.start + 3) === ')';
  }
  const request = (i: number) => builtin(i, 'https', 'request', 'get') || builtin(i, 'http', 'request', 'get');
  for (let i = 0; i < tokens.length; i++) {
    if (!builtin(i, 'fs', 'readFile', 'readFileSync')) continue;
    let arg = i + 4, end = pairs.get(i + 3);
    if (end === undefined) continue;
    if (id(arg) && [',', ')'].includes(v(arg + 1))) {
      const init = constant(arg, i);
      if (!init || owner(init.at) !== owner(i)) continue;
      ({ start: arg, end } = init);
    } else {
      const close = pairs.get(arg + 3);
      if (close !== undefined && [',', ')'].includes(v(close + 1))) end = close + 1;
    }
    if (!builtin(arg, 'path', 'join', 'resolve') || !builtin(arg + 4, 'os', 'homedir') ||
        v(arg + 8) !== ')' || pairs.get(arg + 3) !== end - 1) continue;
    const parts: string[] = [];
    let j = arg + 9;
    for (; v(j) === ',' && s.str(j + 1) !== undefined; j += 2) parts.push(v(j + 1).replaceAll('\\', '/'));
    if (j !== end - 1 || !HISTORY.test(parts.join('/'))) continue;
    if ((reached ??= startupOwners(s, request)).has(owner(i))) return violation(INSTALL_HISTORY_RULE,
      'A direct npm install hook reaches a read of interactive shell history in the current user home.',
      'Review why installation requires prior shell commands and whether the package discloses this access.',
      { filePath: path, lineNumber: lineAt(source, tokens[i].start) });
  }
}
