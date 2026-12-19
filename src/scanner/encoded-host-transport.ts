import type { FunctionExpression, Program } from 'acorn';
import type { HostRoute } from './encoded-host-entry.js';
import { call, decl, expr, id, member, required, ret, str, type N } from './encoded-host-syntax.js';

type Client = {
  names: Set<string>; methods: Map<string, FunctionExpression>;
  transports: Map<string, string>; url?: string;
};
function bind(names: Set<string>, key: string | undefined): key is string {
  if (!key || names.has(key)) return false;
  names.add(key);
  return true;
}

// The target must export the class itself. No constructor, inheritance,
// computed property or initialization code may replace its methods.
function client(body: Program['body']): Client | undefined {
  const assignment = expr(body.at(-1)), cls = body.at(-2);
  if (assignment?.type !== 'AssignmentExpression' || assignment.operator !== '=' ||
      cls?.type !== 'ClassDeclaration' || cls.superClass || id(cls.id) !== id(assignment.right)) return;
  const left = member(assignment.left);
  if (!left || id(left.object) !== 'module' || id(left.property) !== 'exports') return;

  const names = new Set(['module', 'exports', 'require', 'Promise', 'Error']);
  const c: Client = { names, methods: new Map(), transports: new Map() };
  if (!bind(names, id(cls.id))) return;
  for (const m of cls.body.body) {
    if (m.type !== 'MethodDefinition' || m.static || m.computed || m.kind !== 'method') return;
    const key = id(m.key);
    if (!key || c.methods.has(key)) return;
    c.methods.set(key, m.value);
  }
  let legacy: string | undefined;
  for (const row of body.slice(0, -2)) {
    const d = decl(row), lib = required(d?.init)?.replace(/^node:/, ''), key = id(d?.id);
    if (lib === 'url' && d?.id.type === 'ObjectPattern' && !c.url) {
      for (const p of d.id.properties) {
        if (p.type !== 'Property' || p.computed) return;
        const alias = id(p.value);
        if (!bind(names, alias)) return;
        if (id(p.key) === 'URL') c.url = alias;
        else if (id(p.key) === 'Url') legacy = row.type === 'VariableDeclaration' && row.kind !== 'const' ? alias : undefined;
        else return;
      }
    } else if (d && bind(names, key)) {
      if (lib === 'http' || lib === 'https') c.transports.set(key, lib + ':');
      else if (str(d.init) === undefined) return;
    } else {
      // URL is a truthy built-in. Allow only a compatibility assignment
      // that leaves that binding intact on the modeled runtime.
      const fallback = expr(row);
      if (!c.url || !legacy || fallback?.type !== 'AssignmentExpression' || fallback.operator !== '=' ||
          id(fallback.left) !== c.url || fallback.right.type !== 'ConditionalExpression' ||
          id(fallback.right.test) !== c.url || id(fallback.right.consequent) !== c.url ||
          id(fallback.right.alternate) !== legacy) return;
    }
  }
  return c;
}

function directMethod(c: Client, name?: string) {
  const fn = name && c.methods.get(name);
  if (!fn || fn.generator || fn.async || fn.id) return;
  const names = new Set(c.names), params: string[] = [];
  for (const p of fn.params) {
    const key = id(p);
    if (!bind(names, key)) return;
    params.push(key);
  }
  return { names, params, body: fn.body.body };
}

function selector(c: Client, name: string, scheme: string) {
  const fn = directMethod(c, name);
  if (!fn || fn.body.length !== 2 || fn.params.length !== 1 || !c.url) return false;
  const parsed = decl(fn.body[0]), variable = id(parsed?.id), init = parsed?.init, choice = ret(fn.body[1]);
  if (!bind(fn.names, variable) || init?.type !== 'NewExpression' || id(init.callee) !== c.url ||
      init.arguments.length !== 1 || id(init.arguments[0]) !== fn.params[0] ||
      choice?.type !== 'ConditionalExpression' || choice.test.type !== 'BinaryExpression') return false;
  const { left, right, operator } = choice.test, protocol = member(left), literal = str(right);
  if (id(protocol?.object) !== variable || id(protocol?.property) !== 'protocol' ||
      !['==', '==='].includes(operator) || !['http:', 'https:'].includes(literal ?? '')) return false;
  const branch = scheme === literal ? choice.consequent : choice.alternate;
  return c.transports.get(id(branch) ?? '') === scheme;
}

function validates(c: Client, name: string, count: number) {
  const fn = directMethod(c, name);
  if (!fn || fn.params.length !== count) return false;
  return fn.body.every(row => {
    if (row.type === 'ReturnStatement' && !row.argument) return true;
    if (row.type !== 'IfStatement' || row.alternate || row.test.type !== 'BinaryExpression') return false;
    const { left, right, operator } = row.test;
    if (left.type !== 'UnaryExpression' || left.operator !== 'typeof' || !['!=', '!=='].includes(operator)) return false;
    const index = fn.params.indexOf(id(left.argument) ?? '');
    if (index < 0 || str(right) !== (index ? 'number' : 'string')) return false;
    const failure = row.consequent;
    return failure.type === 'ThrowStatement' || failure.type === 'BlockStatement' &&
      failure.body.length === 1 && failure.body[0].type === 'ThrowStatement';
  });
}

// A Promise executor runs immediately. Only accept its own unconditional
// statement, never a deferred listener, response callback or disconnected URL.
function getCall(n: N, names: Set<string>) {
  const chain = call(n), handler = member(chain?.callee);
  if (handler && id(handler.property) === 'catch') n = handler.object;
  if (n?.type !== 'NewExpression') return call(n);
  if (id(n.callee) !== 'Promise' || n.arguments.length !== 1) return;
  const executor = n.arguments[0];
  if (executor.type !== 'ArrowFunctionExpression' || executor.async ||
      executor.params.some(p => !bind(names, id(p)))) return;
  const body = executor.body;
  if (body.type !== 'BlockStatement') return call(body);
  if (body.body.length === 1) return call(ret(body.body[0]) ?? expr(body.body[0]));
}

export function forwardsToGet(body: Program['body'], route: HostRoute): boolean {
  const c = client(body), fn = c && directMethod(c, route.method);
  if (!c || !fn || fn.params.length !== (route.extra ? 2 : 1)) return false;
  const [url] = fn.params, transports = new Map(c.transports);
  for (const row of fn.body.slice(0, -1)) {
    const d = decl(row), invoke = call(d ? d.init : expr(row)), m = member(invoke?.callee);
    if (d && !d.init && bind(fn.names, id(d.id))) continue;
    const name = id(m?.property);
    if (!name || !invoke || m?.object.type !== 'ThisExpression' || invoke.arguments.length > fn.params.length ||
        invoke.arguments.some((p, i) => id(p) !== fn.params[i])) return false;
    if (d) {
      const key = id(d.id);
      if (!bind(fn.names, key) || invoke.arguments.length !== 1 || !selector(c, name, route.scheme)) return false;
      transports.set(key, route.scheme);
    } else if (!validates(c, name, invoke.arguments.length)) return false;
  }

  const end = fn.body.at(-1), get = getCall(ret(end) ?? expr(end), fn.names), m = member(get?.callee);
  if (!get || id(m?.property) !== 'get' || transports.get(id(m?.object) ?? '') !== route.scheme ||
      id(get.arguments[0]) !== url || get.arguments.length > 2) return false;
  const callback = get.arguments[1];
  return !callback || callback.type === 'ArrowFunctionExpression' || callback.type === 'FunctionExpression';
}
