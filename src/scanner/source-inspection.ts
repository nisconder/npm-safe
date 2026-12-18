import { requiredModuleAt, secretSyntax } from './secret-flow-syntax.js';
import { assignedValue, singleAssignedValue } from './secret-flow-value.js';
import { globalReferenceCheck } from './source-bindings.js';
import { executablePositions, functionExpression, startupOwners } from './startup-control-flow.js';
import { lineAt, type Tokens } from './source-tokens.js';
import type { BindingRange } from './source-binding-patterns.js';

export type { Tokens, BindingRange as Range };
export type Inspection = ReturnType<typeof inspect>;

/** Bind lookups to one file. A rule chooses its globals and whether a write disqualifies the built-in. */
export function inspect(text: string, tokens: Tokens, names = ['require'], checkWrites = false) {
  const s = secretSyntax(text, tokens), { v, pairs, ranges } = s;
  const global = globalReferenceCheck(tokens, pairs, names, checkWrites);
  const moduleAt = (i: number, method = v(i + 2)) => requiredModuleAt(s, i, method, global);
  const init = (i: number, name = v(i)) => singleAssignedValue(s, name, i);
  const assigned = (i: number, name = v(i)) => assignedValue(s, name, i);
  const bound = (i: number) => s.binding(v(i), i);
  const parameter = (i: number, owner: number, position = 0) => {
    const b = bound(i);
    return b?.parameter?.functionId === owner && b.parameter.position === position && !b.values.length;
  };
  function resolve(r?: BindingRange) {
    for (let n = 0; r && n < 8; n++) {
      if (r.end !== r.start + 1 || !s.id(r.start)) return r;
      if (bound(r.start)?.values.length !== 1) return;
      r = assigned(r.start);
    }
  }
  const enabled = (i: number) => executablePositions(s)(i);
  const args = (open: number, close = pairs.get(open)) => close === undefined ? [] : ranges(open + 1, close);
  const callback = (r: BindingRange) => s.functions.find(fn => functionExpression(s, r.start, r.end, fn));
  const functions = new Map(s.functions.map(fn => [fn.end, fn]));
  const handler = (arg: BindingRange) => {
    const fn = functions.get(arg.end - 1);
    if (fn && functionExpression(s, arg.start, arg.end, fn)) return fn;
  };
  const after = (i: number) => v(i) === ';' ? i + 1 : i;
  const one = (r?: BindingRange) => r && r.end === r.start + 1 ? s.str(r.start) : undefined;
  const line = (i: number, all = true) => lineAt(text, tokens[i].start, all);
  let reachable: ReturnType<typeof startupOwners> | undefined;
  const startup = (i: number) => enabled(i) && (reachable ??= startupOwners(s, () => false, enabled)).has(s.owner(i));
  return { ...s, global, moduleAt, init, assigned, bound, enabled, args, callback, line, startup, parameter,
    functionsByEnd: functions, handler, after, one, resolve };
}
