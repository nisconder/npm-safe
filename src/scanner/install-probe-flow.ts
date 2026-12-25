import type { AnyNode, FunctionDeclaration, Statement } from 'acorn';
import { isBuiltin } from 'node:module';
import { keyOf } from './behavior/modules.js';
import { externalHost } from './content-startup-host-disclosure.js';
import { smallProgram, identifier as id, fixedString as text, memberBase, call, expression,
  declaration, required, properties } from './small-commonjs.js';

const primitives = new Set(['require','process','Buffer','JSON','URL','Promise','global','globalThis','eval']);
const method = (n: AnyNode | null | undefined, object: string, name: string) =>
  id(memberBase(call(n)?.callee, name)) === object;
const single = (n: AnyNode | null | undefined) => {
  const args = call(n)?.arguments;
  if (args?.length === 1) return args[0];
};
const callback = (n?: AnyNode) => n?.type === 'ArrowFunctionExpression' || n?.type === 'FunctionExpression';

function endpoint(n: AnyNode) {
  const url = text(n);
  if (!url || url.length > 1024 || !/^https:\/\/[a-z0-9.-]+(?::\d{1,5})?(?:\/[!-~]*)?$/i.test(url)) return false;
  try {
    const u = new URL(url);
    return externalHost(u.hostname) && !u.hash && !u.username && !u.password && u.port !== '0';
  } catch { return false; }
}

function options(arg: AnyNode, dest: string, bytes: string, constants: Set<string>) {
  const fields = properties(arg);
  if (!fields || [...fields.keys()].some(k => !['method','hostname','port','headers','timeout','path'].includes(k)) ||
      text(fields.get('method')) !== 'POST' || id(memberBase(fields.get('hostname'), 'hostname')) !== dest) return false;
  const port = fields.get('port'), path = fields.get('path'), timeout = fields.get('timeout');
  if (port?.type !== 'LogicalExpression' || port.operator !== '||' || id(memberBase(port.left, 'port')) !== dest ||
      port.right.type !== 'Literal' || port.right.value !== 443) return false;
  if (timeout && !constants.has(id(timeout) ?? '')) return false;
  if (path && id(memberBase(path, 'pathname')) !== dest &&
      !(path.type === 'BinaryExpression' && path.operator === '+' && id(memberBase(path.left, 'pathname')) === dest &&
        path.right.type === 'LogicalExpression' && path.right.operator === '||' &&
        id(memberBase(path.right.left, 'search')) === dest && text(path.right.right) === '')) return false;
  if (!fields.has('headers')) return true;
  const headers = properties(fields.get('headers'));
  if (!headers) return false;
  const seen = new Set<string>();
  for (const [key, value] of headers) {
    const lower = key.toLowerCase();
    if (seen.has(lower)) return false;
    seen.add(lower);
    if (lower === 'content-length' && id(memberBase(value, 'length')) === bytes) continue;
    if (lower === 'content-type' && text(value) === 'application/json') continue;
    return false;
  }
  return true;
}

/** Prove a single serializer, URL, request, body and completion, on the same
 * synchronous path inside the executor. Do not combine independent callbacks. */
function sender(fn: FunctionDeclaration, client: string, constants: Set<string>) {
  if (fn.generator || fn.params.length !== 2 || fn.body.body.length !== 1) return;
  const [dest, payload] = fn.params.map(id), [statement] = fn.body.body;
  const promise = statement.type === 'ReturnStatement' && statement.argument;
  if (!promise || promise.type !== 'NewExpression' || id(promise.callee) !== 'Promise' || promise.arguments.length !== 1) return;
  const [executor] = promise.arguments;
  if (executor.type !== 'ArrowFunctionExpression' || executor.async || executor.params.length !== 1 ||
      executor.body.type !== 'BlockStatement') return;
  const [first, ...rest] = executor.body.body;
  const body = first?.type === 'TryStatement' && !rest.length ? first.block.body : executor.body.body;
  if (body.length < 5 || body.length > 9) return;
  const [pack, parse, initiate] = body.map(n => n.type === 'VariableDeclaration' && n.kind === 'const' ? declaration(n) : undefined);
  const [bytes, route, req] = [pack, parse, initiate].map(d => id(d?.id)), done = id(executor.params[0]);
  const names = [dest, payload, bytes, route, req, done];
  if (!dest || !payload || !bytes || !route || !req || !done || new Set(names).size !== names.length ||
      names.some(n => n && (primitives.has(n) || n === client || constants.has(n)))) return;
  const json = single(pack?.init), url = parse?.init, request = call(initiate?.init);
  if (!method(pack?.init, 'Buffer', 'from') || !method(json, 'JSON', 'stringify') || id(single(json)) !== payload ||
      url?.type !== 'NewExpression' || id(url.callee) !== 'URL' || url.arguments.length !== 1 || id(url.arguments[0]) !== dest ||
      !request || !method(request, client, 'request') || request.arguments.length < 1 || request.arguments.length > 2 ||
      request.arguments[1] && !callback(request.arguments[1]) || !options(request.arguments[0], route, bytes, constants)) return;
  for (const listener of body.slice(3,-2)) {
    const registration = call(expression(listener));
    if (!registration || !method(registration, req, 'on') || registration.arguments.length !== 2) return;
    const [event, handler] = registration.arguments;
    if (!['error','timeout'].includes(text(event) ?? '') || id(handler) !== done && !callback(handler)) return;
  }
  const write = call(expression(body.at(-2))), end = call(expression(body.at(-1)));
  if (write && end && method(write, req, 'write') && id(single(write)) === bytes &&
      method(end, req, 'end') && !end.arguments.length) return request.loc?.start.line;
}

type Origins = Map<string, string>;
type AliasMap = Map<string, Origins>;

/** Follow literal object spreads only. Duplicates, getters and toJSON
 * invalidate evidence instead of inheriting overwritten identifiers. */
function origins(n: AnyNode, known: AliasMap) {
  if (n.type === 'Identifier') return known.get(n.name);
  if (n.type !== 'ObjectExpression') return;
  const fields: Origins = new Map();
  for (const p of n.properties) {
    if (p.type === 'SpreadElement') {
      const base = known.get(id(p.argument) ?? '');
      if (!base) return;
      for (const [key, kind] of base) {
        if (fields.has(key)) return;
        fields.set(key, kind);
      }
      continue;
    }
    const key = keyOf(p.key);
    if (p.computed || p.method || p.kind !== 'init' || !key || fields.has(key) || ['toJSON','__proto__'].includes(key)) return;
    const c = call(p.value);
    const identity = ['platform', 'arch', 'version'].find(kind => id(memberBase(p.value, kind)) === 'process');
    fields.set(key, c && !c.arguments.length && method(c, 'process', 'cwd') ? 'cwd' : identity ?? '');
  }
  if ([...fields.values()].some(Boolean)) return fields;
}

// A const object remains mutable. It may be spread into additional reports,
// but an escape to an unmodeled function could erase its fields or set toJSON.
function contained(rows: Statement[], known: AliasMap, argument: AnyNode) {
  const stack: object[] = [...rows];
  let budget = 4096;
  while (stack.length) {
    if (--budget < 0) return false;
    const n = stack.pop()! as AnyNode;
    if (n.type === 'Identifier' && known.has(n.name) && n !== argument) return false;
    if (n.type === 'ObjectExpression') {
      for (const p of n.properties) if (p.type !== 'SpreadElement' || !id(p.argument)) stack.push(p);
      continue;
    }
    for (const [key, value] of Object.entries(n)) {
      if (!value || typeof value !== 'object' || key === 'loc') continue;
      if (key === 'id' && n.type === 'VariableDeclarator' ||
          key === 'key' && n.type === 'Property' && !n.computed ||
          key === 'property' && n.type === 'MemberExpression' && !n.computed) continue;
      stack.push(value);
    }
  }
  return true;
}

function externalPost(rows: Statement[], targets: Map<string,number>, urls: Set<string>, known: AliasMap,
    parent?: Statement[]): number | undefined {
  for (const row of rows) {
    if (row.type === 'TryStatement') {
      if (parent) continue;
      const hit = externalPost(row.block.body, targets, urls, new Map(known), rows);
      if (hit) return hit;
      continue;
    }
    if (row.type === 'VariableDeclaration' && row.kind === 'const') {
      const item = declaration(row), name = id(item?.id);
      if (!name || !item?.init || known.has(name)) return;
      const fields = origins(item.init, known);
      if (fields) known.set(name, fields);
      continue;
    }
    const e = expression(row);
    if (!e) return;
    const invoke = call(e.type === 'AwaitExpression' ? e.argument : e);
    if (!invoke) return;
    const target = targets.get(id(invoke.callee) ?? '');
    if (!target || invoke.arguments.length !== 2) continue;
    const [dest, message] = invoke.arguments;
    if (!urls.has(id(dest) ?? '') && !endpoint(dest)) continue;
    const kinds = new Set(origins(message, known)?.values());
    kinds.delete('');
    if (kinds.has('cwd') && kinds.size >= 3 && contained(parent ?? rows, known, message)) return target;
  }
}

/** Decline aliases, intervening mutations and early exits rather than
 * pretending the declaring function is itself a proof of activation. */
function stable(nodes: AnyNode[], reserved: Set<string>, client: string, entry: boolean) {
  const stack: object[] = [...nodes], names = new Set(reserved);
  let budget = 8192;
  while (stack.length) {
    if (--budget < 0) return false;
    const n = stack.pop()! as AnyNode;
    // Permit direct API reads, but not aliases, global overrides, or passing
    // mutable builtin objects to helpers that could replace their methods.
    if (n.type === 'Identifier' && (primitives.has(n.name) || n.name === client)) return false;
    if (n.type === 'Literal' && typeof n.value === 'bigint') return false;
    if (entry && (n.type === 'ReturnStatement' || n.type === 'ThrowStatement')) return false;
    if (n.type === 'WithStatement' || n.type === 'ClassDeclaration' || n.type === 'ObjectPattern' ||
        n.type === 'ArrayPattern' || n.type === 'RestElement' || n.type === 'AssignmentPattern' && !id(n.left)) return false;
    if (n.type === 'VariableDeclarator' || n.type === 'CatchClause') {
      const name = id(n.type === 'CatchClause' ? n.param : n.id);
      if (name && (reserved.has(name) || entry && names.has(name) && n.type === 'VariableDeclarator')) return false;
      if (entry && name && n.type === 'VariableDeclarator') names.add(name);
    }
    if (n.type === 'FunctionDeclaration' || n.type === 'FunctionExpression' || n.type === 'ArrowFunctionExpression') {
      if (n.id && reserved.has(n.id.name) || n.params.some(p =>
        reserved.has(id(p.type === 'AssignmentPattern' ? p.left : p) ?? ''))) return false;
    }
    if (n.type === 'AssignmentExpression' || n.type === 'UpdateExpression' || n.type === 'UnaryExpression' && n.operator === 'delete') {
      const lhs = n.type === 'AssignmentExpression' ? n.left : n.argument;
      if (entry || reserved.has(id(lhs) ?? '') || lhs.type === 'MemberExpression' && reserved.has(id(lhs.object) ?? '')) return false;
    }
    if (n.type === 'CallExpression' && (id(n.callee) === 'eval' || id(n.callee) === 'require' || id(n.callee) === 'BigInt' ||
        method(n,'process','exit') || method(n,'process','abort') || method(n,'Object','assign') ||
        method(n,'Object','defineProperty') || method(n,'Object','setPrototypeOf'))) return false;
    for (const [k,v] of Object.entries(n)) {
      if (k === 'loc' || !v || typeof v !== 'object') continue;
      if (k === 'property' && n.type === 'MemberExpression' && !n.computed ||
          k === 'key' && n.type === 'Property' && !n.computed) continue;
      if (k === 'callee' && n.type === 'NewExpression' && ['URL','Promise'].includes(id(n.callee) ?? '')) continue;
      if (k === 'object' && n.type === 'MemberExpression' && !n.computed && !n.optional) {
        const base = id(n.object);
        if (base === client && id(n.property) === 'request' ||
            base && ['process','JSON','Buffer','Promise'].includes(base)) continue;
      }
      stack.push(v);
    }
  }
  return true;
}

export function probeTransfer(source: string, limit?: number): number | undefined {
  const body = smallProgram(source, limit, 3072);
  if (!body?.length || body.length > 48) return;
  const invoke = call(expression(body.pop())), runner = invoke?.callee;
  if (!invoke || invoke.arguments.length || runner?.type !== 'ArrowFunctionExpression' ||
      runner.params.length || runner.body.type !== 'BlockStatement') return;

  const urls = new Set<string>(), bindings = new Set(primitives), constants = new Set<string>();
  const helpers = new Map<string, FunctionDeclaration>();
  let client: string | undefined;
  for (const n of body) {
    if (n.type === 'ExpressionStatement' && n.directive === 'use strict') continue;
    if (n.type === 'FunctionDeclaration' && n.id) {
      if (bindings.has(n.id.name)) return;
      bindings.add(n.id.name);
      helpers.set(n.id.name, n);
      continue;
    }
    if (n.type !== 'VariableDeclaration' || n.kind !== 'const') return;
    const d = declaration(n);
    if (!d?.init) return;
    const name = id(d.id), spec = required(d.init);
    if (spec) {
      if (!isBuiltin(spec)) return;
      const names = d.id.type === 'ObjectPattern' ? d.id.properties.map(p =>
        p.type === 'Property' && !p.computed ? id(p.value) : undefined) : [name];
      for (const key of names) {
        if (!key || bindings.has(key)) return;
        bindings.add(key);
      }
      if (spec === 'https' && name) client = name;
    } else {
      if (!name || bindings.has(name)) return;
      bindings.add(name);
      if (endpoint(d.init)) urls.add(name);
      else if (d.init.type === 'Literal' && typeof d.init.value === 'number' && d.init.value > 0) constants.add(name);
      else if (d.init.type !== 'Literal' && !(d.init.type === 'BinaryExpression' &&
          d.init.left.type === 'Literal' && d.init.right.type === 'Literal')) return;
    }
  }
  if (!client || !urls.size || !helpers.size || !stable([...helpers.values()].map(f=>f.body), bindings, client, false) ||
      !stable(runner.body.body, bindings, client, true)) return;
  const targets = new Map<string,number>();
  for (const [name,f] of helpers) {
    const line = sender(f, client, constants);
    if (line) targets.set(name,line);
  }
  if (targets.size) return externalPost(runner.body.body, targets, urls, new Map());
}
