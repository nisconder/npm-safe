import type { AnyNode, CallExpression, FunctionExpression, Statement } from 'acorn';
import type { Entry } from './behavior/modules.js';
import { smallProgram, identifier as id, fixedString as str, expression as expr,
  memberBase, call, required, declaration as decl, properties } from './small-commonjs.js';

type Node = AnyNode | undefined | null;
type Imports = { exec: string; path: string; platform: string };
const member = (v: Node) => v?.type === 'MemberExpression' && !v.computed && !v.optional ? v : undefined;
const own = (v: Node) => member(v)?.object.type === 'ThisExpression' ? id(member(v)?.property) : undefined;
const globals = ['require', '__dirname', 'setTimeout', 'setInterval', 'console', 'Promise', 'JSON'];

function bindings(prefix: Entry[]): Imports | undefined {
  const symbols = new Set(globals), aliases = new Map<string,string>();
  for (const row of prefix) {
    const d = decl(row), library = required(d?.init);
    if (!d || row.type !== 'VariableDeclaration' || row.kind !== 'const' || !library ||
        !['http','https','os','path','fs','child_process'].includes(library)) return;
    if (d.id.type === 'Identifier') {
      if (symbols.has(d.id.name)) return;
      symbols.add(d.id.name);
      aliases.set(library, d.id.name);
    } else if (d.id.type === 'ObjectPattern') {
      for (const p of d.id.properties) {
        if (p.type !== 'Property' || p.computed) return;
        const key = id(p.key), name = id(p.value);
        if (!key || !name || symbols.has(name)) return;
        symbols.add(name);
        aliases.set(library + '.' + key, name);
      }
    } else return;
  }
  const exec = aliases.get('child_process.exec'), path = aliases.get('path'), platform = aliases.get('os.platform');
  if (exec && path && platform) return { exec, path, platform };
}

// Reject rebound imports and replaced methods. Traverse only parsed AST nodes.
function stable(root: AnyNode, names: Set<string>, methods: Map<string,FunctionExpression>) {
  const stack: object[] = [root];
  let budget = 8192;
  while (stack.length) {
    if (--budget < 0) return false;
    const node = stack.pop()! as AnyNode;
    if (node.type === 'VariableDeclarator' || node.type === 'FunctionDeclaration' || node.type === 'FunctionExpression' ||
        node.type === 'ArrowFunctionExpression' || node.type === 'ClassDeclaration' || node.type === 'CatchClause') {
      const bindings = 'params' in node ? [...node.params, node.id] : node.type === 'CatchClause' ? [node.param] : [node.id];
      for (const n of bindings) {
        if (!n) continue;
        if (n.type === 'ArrayPattern') {
          if (n.elements.some(e => !id(e) || names.has(id(e)!))) return false;
        } else if (n.type !== 'Identifier' || names.has(n.name)) return false;
      }
    }
    if (node.type === 'AssignmentExpression' || node.type === 'UpdateExpression' ||
        node.type === 'UnaryExpression' && node.operator === 'delete') {
      const target = node.type === 'AssignmentExpression' ? node.left : node.argument;
      if (target.type === 'Identifier' ? names.has(target.name) : !own(target) || methods.has(own(target)!)) return false;
    }
    if (node.type === 'CallExpression' &&
        (['eval','Function'].includes(id(node.callee) ?? '') || id(member(node.callee)?.object) === 'Object')) return false;
    for (const [key, v] of Object.entries(node)) if (key !== 'loc' && v && typeof v === 'object') stack.push(v);
  }
  return true;
}

type Paths = Map<string, string>;
function localFile(n: Node, pathModule: string, paths: Paths) {
  const join = call(n);
  if (!join || id(memberBase(join.callee, 'join')) !== pathModule || join.arguments.length < 2) return;
  const [base, ...tail] = join.arguments;
  const prefix = paths.get(id(base) ?? '');
  if (prefix === undefined) return;
  const parts = tail.map(str);
  if (!parts.every(s => s && /^(?:[\w-]+\/)*[\w-]+(?:\.py)?$/.test(s))) return;
  return (prefix ? prefix + '/' : '') + parts.join('/');
}

function launch(exec: CallExpression, bindings: Imports, paths: Paths, host: string, port: string) {
  if (id(exec.callee) !== bindings.exec || exec.arguments.length > 2) return;
  const [command, options] = exec.arguments;
  if (command?.type !== 'TemplateLiteral' || command.expressions.length !== 3 ||
      id(command.expressions[1]) !== host || id(command.expressions[2]) !== port) return;
  const file = paths.get(id(command.expressions[0]) ?? '');
  if (!file?.endsWith('.py')) return;
  const [prefix, fileEnd, peerEnd, portEnd] = command.quasis.map(q => q.value.cooked ?? '\n');
  const interpreter = /^(?:\/(?:usr\/)?bin\/)?python3?[ \t]+(["']?)$/.exec(prefix);
  if (!interpreter) return;
  let quote = interpreter[1];
  for (const separator of [fileEnd, peerEnd]) {
    if (!separator.startsWith(quote)) return;
    const next = /^[ \t]+(["']?)$/.exec(separator.slice(quote.length));
    if (!next) return;
    quote = next[1];
  }
  if (!portEnd.startsWith(quote) ||
      !/^(?:[ \t]+1?>[ \t]*\/dev\/null(?:[ \t]+2>&1)?)?[ \t]*&?[ \t]*$/.test(portEnd.slice(quote.length))) return;
  if (options) {
    const fields = properties(options);
    if (!fields) return;
    for (const [k,v] of fields) {
      if (k === 'stdio' && str(v) === 'ignore' || ['detached','windowsHide'].includes(k) && v.type === 'Literal' && v.value === true) continue;
      return;
    }
  }
  return { path: file, line: exec.loc?.start.line ?? 1 };
}

function launcher(fn: FunctionExpression, imports: Imports) {
  const [host, port] = fn.params.map(id);
  if (!host || !port || host === port || fn.params.length !== 2) return;
  const paths: Paths = new Map([['__dirname','']]);
  let platform: string | undefined;
  const stack = [...fn.body.body].reverse();
  while (stack.length) {
    const row = stack.pop()!, d = decl(row), key = id(d?.id);
    if (d && key && row.type === 'VariableDeclaration' && row.kind === 'const') {
      const value = call(d.init), path = localFile(value, imports.path, paths);
      if (path) paths.set(key, path);
      else if (value && id(value.callee) === imports.platform && !value.arguments.length) platform = key;
      else return;
    } else if (row.type === 'TryStatement' && !row.finalizer) {
      stack.push(...row.block.body.slice().reverse());
    } else if (row.type === 'IfStatement') {
      const t = row.test;
      if (!platform || t.type !== 'BinaryExpression' || id(t.left) !== platform || str(t.right) !== 'win32') return;
      const unix = t.operator === '===' || t.operator === '==' ? row.alternate :
        t.operator === '!==' || t.operator === '!=' ? row.consequent : undefined;
      if (unix?.type !== 'BlockStatement') return;
      stack.push(...unix.body.slice().reverse());
    } else {
      const action = call(expr(row));
      if (!action) return;
      if (id(memberBase(action.callee,'log')) === 'console') continue;
      return launch(action, imports, paths, host, port);
    }
  }
}

function condition(test: Node, depth = 0): boolean {
  if (!test || depth > 8) return false;
  if (id(test) || own(test)) return true;
  if (test.type === 'UnaryExpression' && test.operator === '!') return condition(test.argument, depth + 1);
  if (test.type === 'LogicalExpression') return ['&&','||'].includes(test.operator) &&
    condition(test.left, depth + 1) && condition(test.right, depth + 1);
  return test.type === 'BinaryExpression' && ['===','!==','==','!='].includes(test.operator) &&
    (!!id(test.left) || !!own(test.left)) && (str(test.right) !== undefined || !!id(test.right) && id(test.left) !== id(test.right));
}

// Follow only same-instance calls in real method bodies and timer callbacks.
// Do not enter a catch, an uncalled closure or an arbitrary callback.
function* calls(rows: Statement[], depth = 0): Generator<CallExpression> {
  if (depth > 10) return;
  for (const row of rows) {
    if (row.type === 'VariableDeclaration') continue;
    if (row.type === 'TryStatement' && !row.finalizer) {
      yield* calls(row.block.body, depth + 1);
      continue;
    }
    if (row.type === 'IfStatement') {
      if (!condition(row.test)) return;
      if (row.consequent.type === 'BlockStatement') yield* calls(row.consequent.body, depth + 1);
      continue;
    }
    const action = expr(row);
    if (action?.type === 'AssignmentExpression' && own(action.left)) continue;
    const c = call(action);
    if (!c) return;
    if (own(c.callee)) yield c;
    else if (['setTimeout','setInterval'].includes(id(c.callee) ?? '') && c.arguments.length === 2) {
      const fn = c.arguments[0];
      if (fn.type === 'ArrowFunctionExpression' && fn.body.type === 'BlockStatement' && !fn.params.length)
        yield* calls(fn.body.body, depth + 1);
    } else if (id(memberBase(c.callee, 'log')) !== 'console') return;
  }
}

export function companionLaunch(text: string, limit?: number): { path: string; line: number } | undefined {
  const body = smallProgram(text, limit, 2048);
  if (!body || body.length < 4 || body.length > 24) return;
  if (body[0].type === 'ExpressionStatement' && body[0].directive === 'use strict') body.shift();
  const start = call(expr(body.pop())), callee = member(start?.callee), type = body.pop();
  if (!start || start.arguments.length || !callee || callee.object.type !== 'NewExpression' ||
      callee.object.arguments.length || type?.type !== 'ClassDeclaration' || !type.id || type.superClass ||
      id(callee.object.callee) !== type.id.name) return;
  const imports = bindings(body);
  if (!imports) return;
  const methods = new Map<string, FunctionExpression>();
  for (const item of type.body.body) {
    if (item.type !== 'MethodDefinition' || item.static || item.computed || item.value.generator ||
        !['method','constructor'].includes(item.kind)) return;
    const key = id(item.key);
    if (!key || methods.has(key)) return;
    if (item.kind === 'constructor' && (item.value.params.length || item.value.body.body.some(row => {
      const action = expr(row);
      if (action?.type === 'AssignmentExpression' && own(action.left) && action.operator === '=')
        return action.right.type !== 'Literal' && action.right.type !== 'BinaryExpression';
      return id(memberBase(call(action)?.callee, 'log')) !== 'console';
    }))) return;
    methods.set(key, item.value);
  }
  if (!stable(type, new Set([...globals,...Object.values(imports)]), methods)) return;
  const todo = [id(callee.property)], seen = new Set<string>();
  for (const key of todo) {
    if (!key || seen.has(key) || seen.size >= 8) continue;
    seen.add(key);
    const method = methods.get(key);
    if (!method || method.params.length) continue;
    for (const c of calls(method.body.body)) {
      const name = own(c.callee), next = name && methods.get(name);
      if (!next || name === 'constructor') continue;
      if (!c.arguments.length) { todo.push(name); continue; }
      const [host, port] = c.arguments.map(member);
      if (c.arguments.length === 2 && host && port && id(host.object) && id(host.object) === id(port.object) &&
          id(host.property) === 'host' && id(port.property) === 'port') {
        const found = launcher(next, imports);
        if (found) return found;
      }
    }
  }
}
