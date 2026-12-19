import type { CallExpression, Expression, ForOfStatement, Node } from 'acorn';
import { keyOf } from './modules.js';
import { at, type Programs } from './program.js';
import { transfer } from './transport.js';
import type { ChunkTransfer, Location, StartupFlow } from './types.js';
import { bool, empty, fields, keyOfValue, literal, numeric, property, type Scope, type Value } from './values.js';

/** Match only the syntax of global, gapless, nonempty string partitions.
 * Never construct or run a package regular expression. An individual item
 * does not inherit any of the complete input's origins. */
export function partition(input: Value, call: CallExpression, split: Location): Value {
  const [arg] = call.arguments;
  if (!input.stringData || !input.inputs || call.arguments.length !== 1 ||
      arg.type !== 'Literal' || !('regex' in arg) || !arg.regex) return empty;
  const { pattern, flags } = arg.regex;
  if (!/^[gsu]+$/.test(flags) || !flags.includes('g') || pattern.length > 24) return empty;
  const unit = ['[\\s\\S]', '[\\S\\s]', '[^]', ...(flags.includes('s') ? ['.'] : [])].find(u => pattern.startsWith(u));
  if (!unit || !/^\{1,[1-9]\d{0,5}\}$/.test(pattern.slice(unit.length))) return empty;
  return { chunks: { valid: true, inputs: input.inputs, split } };
}

type Encoding = ChunkTransfer['encoding'];
type Proof = Pick<StartupFlow, 'inputs' | 'sink' | 'destination' | 'chunks'>;
type Frame = { scope: Scope; path: readonly string[]; depth: number };
type Sent = { client: ChunkTransfer['client']; sink: Location; encoding: Encoding };

/** One symbolic iteration suffices only when every part follows the same
 * straight-line code. No calls to package code, branches, escapes, partial
 * reads, changing destinations or request handles from outside the loop. */
export function chunkTransfer(loop: ForOfStatement, source: Value, f: Frame, programs: Programs): Proof | undefined {
  const { chunks } = source, { left, body } = loop;
  if (!chunks?.valid || loop.await || left.type !== 'VariableDeclaration' || left.kind !== 'const' ||
      left.declarations.length !== 1 || left.declarations[0].id.type !== 'Identifier') return;
  const statements = body.type === 'BlockStatement' ? body.body : [body];
  if (statements.length > 24) return;
  const part: Value = {}, request: Value = {};
  const lengths = new Map<Value, Value>();
  let sizedBody: Value | undefined;
  const names = new Map<string, Value | undefined>([[left.declarations[0].id.name, part]]);
  // Reserve block bindings first, so early reads cannot resolve to an outer builtin.
  for (const statement of statements) {
    if (statement.type === 'ExpressionStatement') continue;
    if (statement.type !== 'VariableDeclaration' || statement.kind !== 'const') return;
    for (const { id } of statement.declarations) {
      if (id.type !== 'Identifier' || names.size >= 32 || names.has(id.name)) return;
      names.set(id.name, undefined);
    }
  }
  const payloads = new Map<Value, Encoding>([[part,'text']]);
  let sent: Sent | undefined, client: Sent['client'] | undefined, closed = false;
  const loc = (n: Node) => at(f.path, n);
  const scalar = (v: Value) => keyOfValue(v) !== undefined;

  function call(n: CallExpression, target: Value, args: Value[]): Value | undefined {
    const [first, second] = args, name = target.symbol;
    if (name === 'JSON.stringify' || name === 'querystring.stringify' || name === 'querystring.encode') {
      const props = fields(first);
      if (args.length !== 1 || !props || props.has('toJSON')) return;
      const values = [...props.values()];
      if (!values.includes(part) || values.some(v => v !== part && !scalar(v))) return;
      const result: Value = {};
      payloads.set(result, name === 'JSON.stringify' ? 'json' : 'form');
      return result;
    }
    if (name === 'fetch' || name === 'http.request' || name === 'https.request') {
      if (client || closed) return;
      const route = transfer(target, args, loc(n)), options = fields(first?.text ? second : first);
      if (route?.destination !== 'external' || !route.client || !options) return;
      for (const [key, value] of options) {
        if (key === 'body') continue;
        if (key === 'headers') {
          const headers = fields(value);
          if (!headers) return;
          for (const [name, v] of headers) {
            if (/^content-length$/i.test(name)) {
              if (sizedBody || !(sizedBody = lengths.get(v))) return;
            } else if (!scalar(v) || /^transfer-encoding$/i.test(name)) return;
          }
        } else if (!scalar(value)) return;
      }
      client = route.client;
      if (client !== 'fetch') return request;
      const body = options.get('body') ?? empty, encoding = payloads.get(body);
      if (!encoding || sizedBody && sizedBody !== body) return;
      sent = { client, encoding, sink: loc(n) };
      closed = true;
      return empty;
    }
    if (!client || target.bound !== request || closed) return;
    if ((name === 'on' || name === 'once') && args.length === 2 && first.text === 'error' && second.closure) return request;
    if (name !== 'write' && name !== 'end') return;
    if (args.length) {
      const encoding = payloads.get(first);
      if (sent || !encoding || sizedBody && sizedBody !== first || args.length !== 1 && !(args.length === 2 && /^utf-?8$/i.test(second.text ?? ''))) return;
      sent = { client, encoding, sink: loc(n) };
    } else if (name !== 'end' || !sent) return;
    if (name === 'end') closed = true;
    return empty;
  }

  function read(n: Expression, depth: number): Value | undefined {
    programs.step(depth);
    const child = (v: Expression) => read(v, depth + 1);
    switch (n.type) {
      case 'Identifier': return names.has(n.name) ? names.get(n.name) : f.scope.lookup(n.name);
      case 'Literal':
        if (typeof n.value === 'string') return literal(n.value);
        if (typeof n.value === 'number') return numeric(n.value);
        if (typeof n.value === 'boolean') return bool(n.value);
        if (n.value === null) return { nil: 'null', truth: false };
        return;
      case 'TemplateLiteral': {
        let result = '';
        for (const [i, q] of n.quasis.entries()) {
          if (q.value.cooked == null) return;
          result += q.value.cooked;
          if (i < n.expressions.length) {
            const v = child(n.expressions[i]);
            if (!v || !scalar(v)) return;
            result += keyOfValue(v);
          }
          if (result.length > 2048) return;
        }
        return literal(result);
      }
      case 'ObjectExpression': {
        const properties = new Map<string, Value>();
        if (n.properties.length > 32) return;
        for (const item of n.properties) {
          if (item.type !== 'Property' || item.kind !== 'init' || item.method || item.computed) return;
          const key = keyOf(item.key), value = child(item.value);
          if (key === undefined || key === '__proto__' || !value) return;
          properties.set(key, value);
        }
        return { properties, truth: true, shape: { complete: true } };
      }
      case 'ArrowFunctionExpression': case 'FunctionExpression':
        return { closure: { node: n, scope: f.scope, path: f.path } };
      case 'MemberExpression': {
        if (n.computed || n.optional || n.object.type === 'Super') return;
        const obj = child(n.object), key = keyOf(n.property);
        if (!obj || key === undefined) return;
        // Percent-encoded form bodies are ASCII. A character count on an
        // arbitrary string need not be the UTF-8 byte count.
        if (key === 'length' && payloads.get(obj) === 'form') {
          const length = {};
          lengths.set(length, obj);
          return length;
        }
        if (obj === request) return { symbol: key, bound: request };
        if (!obj.namespace && !/^(?:JSON|querystring|http|https)$/.test(obj.symbol ?? '')) return;
        return property(obj, key, loc(n));
      }
      case 'CallExpression': {
        if (n.optional || n.callee.type === 'Super' || n.arguments.length > 3) return;
        const target = child(n.callee), args: Value[] = [];
        if (!target || target.bound === request && n.callee.type !== 'MemberExpression') return;
        for (const arg of n.arguments) {
          if (arg.type === 'SpreadElement') return;
          const value = child(arg);
          if (!value) return;
          args.push(value);
        }
        return call(n, target, args);
      }
    }
  }

  for (const statement of statements) {
    if (statement.type === 'ExpressionStatement') {
      if (statement.expression.type !== 'CallExpression' || !read(statement.expression, f.depth + 1)) return;
    } else if (statement.type === 'VariableDeclaration') for (const { id, init } of statement.declarations) {
      if (id.type !== 'Identifier' || !init) return;
      const value = read(init, f.depth + 1);
      if (!value) return;
      names.set(id.name, value);
    }
  }
  if (!sent || !closed) return;
  return { inputs: chunks.inputs, destination: 'external', sink: { ...sent.sink, kind: 'http' },
    chunks: { split: chunks.split, loop: loc(loop), encoding: sent.encoding, client: sent.client } };
}
