import type { concealedConstants } from './concealed-string-table.js';
import type { SourceToken } from './source-tokens.js';

const METHODS = new Set([
  'request','get','write','end','hostname','homedir','userInfo','username','uid',
  'cwd','networkInterfaces','stringify','toString','forEach',
]);
const MODULES = /^(?:node:)?(?:http|https|os|querystring)$/;

/** Share an already verified string-table result with the ordinary host-flow rules.
 * This is a bounded token view. It never reconstructs or executes a program,
 * and each replacement retains its original source offsets. */
export function hostFlowTokens(tokens: readonly SourceToken[], constants: ReturnType<typeof concealedConstants>):
    readonly SourceToken[] | undefined {
  if (!constants.recovered || tokens.length > 8192) return;
  const { pairs, value } = constants;
  const view: SourceToken[] = [];
  let changed = false, budget = 192;
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    const previous = tokens[i-1];
    const close = pairs.get(i);
    const direct = token.kind === 'punctuation' && token.value === '(' && previous?.kind === 'identifier' &&
      previous.value === 'require' && tokens[i-2]?.value !== '.';
    const property = token.kind === 'punctuation' && token.value === '[' &&
      (previous?.kind === 'identifier' || previous?.value === ')');
    if (property && close === i+2 && tokens[i+1].kind === 'string' && METHODS.has(tokens[i+1].value)) {
      view.push({ ...token, value: '.' }, { ...tokens[i+1], kind: 'identifier', end: tokens[close].end });
      changed = true;
      i = close;
      continue;
    }
    if ((direct || property) && close !== undefined && close-i <= 40 && close > i+2 &&
        tokens[i+1]?.kind === 'identifier' && tokens[i+2]?.value === '(' && pairs.get(i+2) === close-1) {
      if (--budget < 0) return;
      const name = value(i+1, close);
      if (typeof name === 'string' && direct && MODULES.test(name)) {
        view.push(token, { kind: 'string', value: name, start: tokens[i+1].start, end: tokens[close-1].end, concealed: true }, tokens[close]);
        changed = true;
        i = close;
        continue;
      }
      if (typeof name === 'string' && property && METHODS.has(name)) {
        view.push({ ...token, value: '.' }, { kind: 'identifier', value: name, start: tokens[i+1].start,
          end: tokens[close].end, concealed: true });
        changed = true;
        i = close;
        continue;
      }
    }
    view.push(token);
  }
  return changed ? view : undefined;
}
