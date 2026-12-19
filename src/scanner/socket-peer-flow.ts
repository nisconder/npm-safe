import { parse, type Program } from 'acorn';
import type { Inspection, Range } from './source-inspection.js';
import { hasWrapperConflict } from './small-commonjs.js';

/** Only direct statements in the program, a named function and its callback
 * may supply evidence. In particular, an assignment in a condition or a call
 * behind a short circuit is not an unconditional write or invocation. */
function directPositions(source: string) {
  const direct = new Set<number>();
  if (source.length > 96 * 1024) return direct;
  function collect(body: Program['body'], depth: number) {
    for (const node of body) {
      if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') break;
      if (node.type === 'FunctionDeclaration' && !depth && node.id && !node.generator) {
        direct.add(node.id.start);
        collect(node.body.body, 1);
      }
      if (node.type === 'VariableDeclaration') for (const d of node.declarations) {
        if (d.id.type !== 'Identifier') continue;
        direct.add(d.id.start);
        if (d.init) direct.add(d.init.start);
      }
      if (node.type !== 'ExpressionStatement') continue;
      const x = node.expression;
      if (x.type === 'AssignmentExpression' && x.operator === '=' && x.left.type === 'Identifier') direct.add(x.right.start);
      if (x.type !== 'CallExpression') continue;
      const callee = x.callee;
      if (callee.type === 'MemberExpression' && callee.object.type === 'Identifier' && callee.object.name === 'process' &&
          !callee.computed && callee.property.type === 'Identifier' && ['exit', 'abort'].includes(callee.property.name)) break;
      direct.add(x.start);
      const cb = x.arguments.at(-1);
      if (depth === 1 && (cb?.type === 'FunctionExpression' || cb?.type === 'ArrowFunctionExpression') &&
          !cb.generator && cb.body.type === 'BlockStatement') collect(cb.body.body, 2);
    }
  }
  let left = 8192;
  try {
    const { body } = parse(source, { ecmaVersion: 'latest', sourceType: 'commonjs',
      onToken() { if (--left < 0) throw new RangeError(); } });
    if (!hasWrapperConflict(body)) collect(body, 0);
  } catch { direct.clear(); }
  return direct;
}

/** A single top-level invocation supplies both arguments of a two-parameter
 * wrapper. No merging of arguments from different call sites or callbacks. */
export function forwardedPeers(s: Inspection, remotePeer: (port: string, host?: string) => boolean) {
  const { tokens, id, owner } = s;
  let direct: Set<number> | undefined, budget = 16;
  const statement = (i: number) => s.enabled(i) && (direct ??= directPositions(s.content)).has(tokens[i].start);
  return (socket: number, connect: number, args: Range[]) => {
    const parent = owner(connect);
    if (parent === undefined || owner(socket) !== parent || args.length !== 3 || --budget < 0) return;
    const fn = s.functions[parent], cb = s.handler(args[2]);
    if (!fn?.key || fn.parentScope !== 0 || !cb || fn.parameters.length !== 2 ||
        fn.start !== fn.nameIndex + 6 || !statement(fn.nameIndex) || !statement(socket) || !statement(connect)) return;
    const positions = args.slice(0, 2).map(({ start, end }) => {
      const p = s.bound(start)?.parameter;
      if (end === start + 1 && id(start) && p && s.parameter(start, parent, p.position)) return p.position;
    });
    const [port, host] = positions;
    if (port === undefined || host === undefined || port === host) return;
    const masked = new Set(['arguments', 'eval', ...fn.parameters]);
    for (let i = fn.start; i < connect; i++) if (masked.has(s.v(i))) return;
    let call: number | undefined;
    for (let i = 0; i < tokens.length; i++) {
      if (id(i) !== fn.key || i === fn.nameIndex || owner(i) !== undefined || s.v(i + 1) !== '(' ||
          !statement(i) || s.functionForCall(fn.key, i) !== fn) continue;
      if (call !== undefined) return;
      call = i;
    }
    if (call === undefined || call < fn.end) return;
    // A replacement after the function declaration but before the invocation
    // is not visible at the textual use inside the function.
    const wire = s.init(socket + 1);
    if (!wire || !statement(wire.start) || s.mutated(s.v(socket + 1), call, 'Socket')) return;
    for (const i of s.calls('connect')) if (i !== connect && s.init(i)?.start === socket) return;
    const supplied = s.args(call + 1);
    if (supplied.length !== 2) return;
    const literal = ({ start, end }: Range) => {
      if (end !== start + 1) return;
      if (!id(start)) return tokens[start];
      const value = s.init(start), binding = s.bound(start);
      if (!value || value.end !== value.start + 1 || !statement(value.start) || binding?.scope !== 0) return;
      // Reject other reads and writes, including prefix updates and destructuring.
      // The function's parameter list precedes its lexical body scope.
      for (let i = 0; i < tokens.length; i++) {
        if (id(i) !== id(start) || i === start || i === value.start - 2 || i > fn.nameIndex && i < fn.start ||
            s.bound(i) !== binding) continue;
        if (!statement(i) || ![',', ';'].includes(s.v(i + 1))) return;
      }
      return tokens[value.start];
    };
    const n = literal(supplied[port]), h = literal(supplied[host]);
    if (!n || !['number', 'string'].includes(n.kind) || h?.kind !== 'string' || !remotePeer(n.value, h.value)) return;
    // Inspect this callback once (the enclosing connect call is capped at 512
    // tokens). A terminal operation can separate otherwise matching pipe calls.
    // Key by initializer and channel, so closing a different stream has no effect.
    const closed = new Map<string, number>(), outputs = new Map<number, Set<string>>();
    for (let j = cb.start; j < cb.end; j++) {
      if (!id(j) || s.v(j + 1) !== '.') continue;
      const channel = ['stdin', 'stdout', 'stderr'].includes(s.v(j + 2)) ? s.v(j + 2) : '';
      const method = channel ? j + 4 : j + 2;
      if (s.v(method - 1) !== '.' || s.v(method + 1) !== '(' ||
          !['pipe', 'end', 'destroy', 'destroySoon', 'resetAndDestroy'].includes(s.v(method)) ||
          owner(j) !== cb.id || !statement(j)) continue;
      const binding = s.init(j)?.start;
      if (binding === undefined) continue;
      if (s.v(method) === 'pipe') {
        if (!channel || channel === 'stdin' || s.init(j + 6)?.start !== socket) continue;
        if (!outputs.has(binding)) outputs.set(binding, new Set());
        outputs.get(binding)!.add(channel);
      } else if (!closed.has(binding + channel)) closed.set(binding + channel, j);
    }
    const open = (binding: number, channel: string, at: number) => at < (closed.get(binding + channel) ?? Infinity);
    const invocation = call;
    return (i: number, launch = false) => {
      if (owner(i) !== cb.id || !statement(i)) return false;
      if (!launch) {
        if (!closed.size) return true;
        const input = s.v(i + 2) === 'pipe', task = s.init(input ? i + 4 : i)?.start;
        if (task === undefined || !open(socket, '', i) || !open(task, 'stdin', i)) return false;
        return input ? [...outputs.get(task) ?? []].some(key => open(task, key, i)) : open(task, s.v(i + 2), i);
      }
      const job = s.init(i);
      if (!job || !statement(job.start) || s.mutated(s.v(i), invocation, 'spawn')) return false;
      // The command resolver checks the process module and shell name. Only
      // default pipe settings are modeled on this additional path.
      const launchArgs = s.args(s.member(i, 'spawn') ? i + 3 : i + 1);
      return !!s.one(launchArgs[0]) && (launchArgs.length === 1 ||
        launchArgs.length === 2 && s.v(launchArgs[1].start) === '[' && s.pairs.get(launchArgs[1].start) === launchArgs[1].end - 1);
    };
  };
}
