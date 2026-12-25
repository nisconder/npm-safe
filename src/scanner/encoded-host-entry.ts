import type { FunctionDeclaration, Program } from 'acorn';
import { isIP } from 'node:net';
import { externalHost } from './content-startup-host-disclosure.js';
import { call, decl, expr, id, member, required, ret, str, type N } from './encoded-host-syntax.js';

export type HostRoute = {
  specifier: string; method: string; scheme: string; extra: boolean; line: number; field: 'hostname' | 'local-directory';
};
type Sender = Omit<HostRoute, 'field'>;
const predefined = ['Buffer', 'Object', 'require', 'module', 'exports', 'console', 'Promise', 'JSON'];
const number = (n: N) => n?.type === 'Literal' && typeof n.value === 'number' && Number.isFinite(n.value);
const method = (n: N, name: string) => {
  const m = member(call(n)?.callee);
  return m && id(m.property) === name ? id(m.object) : undefined;
};

// Accept a single, transparent Buffer conversion. The encoder must return the
// same input, with neither a fallback nor a mutation between the two operations.
function encodes(fn: FunctionDeclaration) {
  const input = id(fn.params[0]), body = fn.body.body;
  if (!input || fn.async || fn.generator || fn.params.length !== 1 || input === 'Buffer' || body.length > 2) return false;
  const output = call(ret(body.at(-1))), conversion = member(output?.callee);
  if (!conversion || id(conversion.property) !== 'toString' || output?.arguments.length !== 1 ||
      str(output.arguments[0]) !== 'hex') return false;
  const binding = body.length === 2 ? decl(body[0]) : undefined;
  if (body.length === 2 && (!binding || !id(binding.id) || id(binding.id) === 'Buffer' || id(binding.id) === input ||
      id(binding.id) !== id(conversion.object))) return false;
  const from = call(binding ? binding.init : conversion.object);
  return !!from && method(from, 'from') === 'Buffer' && id(from.arguments[0]) === input &&
    (from.arguments.length === 1 || from.arguments.length === 2 && /^utf-?8$/i.test(str(from.arguments[1]) ?? ''));
}

// A neighboring interface enumeration may feed another call. It can never
// substantiate this finding. Reject assignments, unrelated calls and control flow.
function pureEnumeration(n: N, os: string, names = new Set<string>(), depth = 0): boolean {
  if (!n || depth > 32) return false;
  const pure = (arg: N) => pureEnumeration(arg, os, names, depth + 1);
  switch (n.type) {
    case 'Identifier': return names.has(n.name);
    case 'Literal': return true;
    case 'ArrayExpression': return n.elements.every(pure);
    case 'BlockStatement': {
      for (const row of n.body.slice(0, -1)) {
        const d = decl(row), key = id(d?.id);
        if (!key || key === os || predefined.includes(key) || names.has(key) || !pure(d?.init)) return false;
        names.add(key);
      }
      return pure(ret(n.body.at(-1)));
    }
    case 'ArrowFunctionExpression': {
      const local = new Set(names);
      for (const p of n.params) {
        const key = id(p);
        if (!key || key === os || predefined.includes(key)) return false;
        local.add(key);
      }
      return !n.async && pureEnumeration(n.body, os, local, depth + 1);
    }
    case 'LogicalExpression': return pure(n.left) && pure(n.right);
    case 'BinaryExpression': return ['==', '===', '!=', '!=='].includes(n.operator) && pure(n.left) && pure(n.right);
    case 'UnaryExpression': return n.operator === '!' && pure(n.argument);
    case 'MemberExpression': return pure(n.object) && (!n.computed || pure(n.property));
    case 'CallExpression': {
      const m = member(n.callee);
      if (!m || !n.arguments.every(pure)) return false;
      if (method(n, 'networkInterfaces') === os) return !n.arguments.length;
      if (method(n, 'keys') === 'Object') return n.arguments.length === 1;
      return ['reduce', 'concat', 'filter', 'map'].includes(id(m.property) ?? '') && pure(m.object);
    }
    default: return false;
  }
}

function hostUrl(n: N, input: string, strings: Map<string, string>) {
  let suffix = '';
  while (n?.type === 'BinaryExpression' && n.operator === '+' && suffix.length < 254) {
    const value = str(n.right) ?? strings.get(id(n.right) ?? '');
    if (value === undefined) break;
    suffix = value + suffix;
    n = n.left;
  }
  if (n?.type !== 'BinaryExpression' || n.operator !== '+' || id(n.right) !== input || !suffix.startsWith('.')) return;
  const scheme = str(n.left), host = suffix.slice(1);
  if ((scheme === 'https://' || scheme === 'http://') && host.length < 250 && !isIP(host) &&
      externalHost(host) && !/(?:^|\.)(?:example|invalid|test|example\.(?:org|net|com))$/i.test(host)) return scheme.slice(0, -2);
}

function sender(fn: FunctionDeclaration, clients: Map<string, string>, globals: Map<string, string>, names: Set<string>): Sender | undefined {
  const input = id(fn.params[0]), body = fn.body.body;
  if (!input || fn.params.length !== 1 || fn.generator || names.has(input)) return;
  const strings = new Map(globals), urls = new Map<string, string>(), numbers = new Set<string>(), local = new Set([input]);
  for (const [index, row] of body.entries()) {
    const d = decl(row), name = id(d?.id);
    if (d && (!name || names.has(name) || local.has(name))) return;
    const value = d ? d.init : expr(row) ?? ret(row);
    if (name) {
      local.add(name);
      if (number(value)) { numbers.add(name); continue; }
      const s = str(value);
      if (s !== undefined) { strings.set(name, s); continue; }
      const scheme = hostUrl(value, input, strings);
      if (scheme) { urls.set(name, scheme); continue; }
    }
    const awaited = value?.type === 'AwaitExpression';
    const send = call(awaited ? value.argument : value), m = member(send?.callee);
    const specifier = clients.get(id(m?.object) ?? ''), method = id(m?.property);
    if (!send || !specifier || !method || send.arguments.length > 2) return;
    const [url, size] = send.arguments, scheme = urls.get(id(url) ?? '') ?? hostUrl(url, input, strings);
    if (!scheme || size && !number(size) && !numbers.has(id(size) ?? '')) return;
    // An optional expression after await cannot preempt the current synchronous call.
    if (index !== body.length - 1 && (!awaited || index !== body.length - 2 || !expr(body[index + 1]))) return;
    return { specifier, method, scheme, extra: !!size, line: send.loc?.start.line ?? 1 };
  }
}

/** Walk only straight-line, single-assignment top-level bindings. Calls can
 * consume an earlier binding, never a later declaration or an arbitrary alias. */
export function hostRoutes(body: Program['body']): HostRoute[] {
  if (body.length > 64) return [];
  const names = new Set(predefined), functions = new Map<string, FunctionDeclaration>(), strings = new Map<string, string>();
  const modules = new Map<string, string>(), clients = new Map<string, string>(), values = new Map<string, HostRoute['field']>();
  const other = new Set<string>(), helpers = new Set<string>(), encoders = new Set<string>(), routes: HostRoute[] = [];
  let os: string | undefined, target: string | undefined, proof: Sender | undefined;
  for (const row of body) {
    const invocation = call(expr(row));
    if (invocation) {
      const name = id(invocation.callee), argument = id(invocation.arguments[0]);
      if (!name || !argument || invocation.arguments.length !== 1 || target && target !== name) return [];
      const fn = functions.get(name);
      if (!fn || !(proof ??= sender(fn, clients, strings, names))) return [];
      target = name;
      const field = values.get(argument);
      // All accepted calls name the same sender. One witnessed invocation is
      // sufficient and avoids re-parsing the same adapter for duplicate calls.
      if (field) {
        if (!routes.length) routes.push({ ...proof, field });
      } else if (!other.has(argument)) return [];
      continue;
    }
    const d = decl(row), name = id(row.type === 'FunctionDeclaration' ? row.id : d?.id);
    if (target || !name || names.has(name)) return [];
    names.add(name);
    if (row.type === 'FunctionDeclaration') {
      functions.set(name, row);
      if (encodes(row)) encoders.add(name);
      continue;
    }
    const value = d?.init, spec = required(value);
    if (!value) return [];
    if (spec === 'os' || spec === 'node:os') { os = name; continue; }
    if (spec?.startsWith('./') || spec?.startsWith('../')) { modules.set(name, spec); continue; }
    if (value.type === 'NewExpression' && !value.arguments.length) {
      const request = modules.get(id(value.callee) ?? '');
      if (!request) return [];
      clients.set(name, request);
      continue;
    }
    const literal = str(value);
    if (literal !== undefined) { strings.set(name, literal); continue; }
    if (value.type === 'ArrowFunctionExpression' && os && value.body.type === 'BlockStatement' &&
        method(decl(value.body.body[0])?.init, 'networkInterfaces') === os && pureEnumeration(value, os)) {
      helpers.add(name);
      continue;
    }
    const init = call(value), fn = id(init?.callee);
    if (!os || !init || !fn || init.arguments.length !== 1) return [];
    if (helpers.has(fn) && str(init.arguments[0])) { other.add(name); continue; }
    if (!encoders.has(fn)) return [];
    const source = call(init.arguments[0]);
    if (!source || source.arguments.length) return [];
    if (method(source, 'hostname') === os) values.set(name, 'hostname');
    else if (method(source, 'homedir') === os) values.set(name, 'local-directory');
    else return [];
  }
  return routes;
}
