import type { AnyNode, CallExpression, Function as FunctionNode, Pattern } from 'acorn';
import { isBuiltin } from 'node:module';
import { posix } from 'node:path';
import type { Entry } from './behavior/modules.js';
import { call, declaration, expression, fixedString, identifier as id, memberBase,
  properties, required, smallProgram } from './small-commonjs.js';

type Scope = Map<string, Value>;
type Value = 'path' | 'join' | 'child_process' | 'spawn' | 'unused' | 'pending' | 'unassigned'
  | { text: string } | { relative: string } | { fn: FunctionNode; home: Scope };
type Launch = { target: string; line: number };
const reserved = new Set(['require', 'process', 'module', 'exports', '__dirname', '__filename', 'eval', 'arguments']);

function bind(scope: Scope, name: string | undefined, value: Value) {
  if (!name || reserved.has(name) || scope.has(name)) return false;
  scope.set(name, value);
  return true;
}

// Collect lexical bindings before reading an initializer. An outer value
// cannot establish a proof if the same name is in a temporal dead zone.
function reserve(scope: Scope, pattern: Pattern) {
  if (pattern.type === 'Identifier') return bind(scope, pattern.name, 'pending');
  return pattern.type === 'ObjectPattern' && pattern.properties.every(p =>
    p.type === 'Property' && !p.computed && bind(scope, id(p.value), 'pending'));
}

function builtin(node: AnyNode | undefined, scope: Scope, method: 'spawn' | 'join') {
  if (scope.get(id(node) ?? '') === method) return true;
  const base = memberBase(node, method), lib = method === 'spawn' ? 'child_process' : 'path';
  return required(base) === lib || scope.get(id(base) ?? '') === lib;
}

function constantString(node: AnyNode | null, scope: Scope) {
  const v = scope.get(id(node) ?? '');
  return typeof v === 'object' && 'text' in v ? v.text : fixedString(node);
}

// Retain only non-escaping, literal path components. A cwd, home directory
// or arbitrary string cannot stand in for the current CommonJS directory.
function joined(site: CallExpression, scope: Scope): Value | undefined {
  const [root, ...parts] = site.arguments, base = scope.get(id(root) ?? '');
  if (!parts.length || parts.length > 8 || !builtin(site.callee, scope, 'join')) return;
  const prefix = id(root) === '__dirname' ? '' : typeof base === 'object' && 'relative' in base ? base.relative + '/' : undefined;
  if (prefix === undefined) return;
  const suffix: string[] = [];
  for (const part of parts) {
    const item = constantString(part, scope)?.replace(/^\.\//, '');
    if (!item || item.length > 512 || item.split('/').some(x => !/^[\w.-]+$/.test(x) ||
      x.endsWith('.') || x.toLowerCase() === 'node_modules')) return;
    suffix.push(item);
  }
  const relative = prefix + suffix.join('/');
  if (relative.length <= 512) return { relative };
}

function read(n: AnyNode, scope: Scope): Value | undefined {
  const name = id(n), value = name && scope.get(name);
  if (value && value !== 'pending' && value !== 'unassigned') return value;
  const text = fixedString(n);
  if (text !== undefined) return { text };
  if (n.type === 'Literal') return 'unused';
  if (n.type === 'ArrowFunctionExpression' || n.type === 'FunctionExpression' && !n.id) return { fn: n, home: scope };
  const lib = required(n);
  if (lib === 'path' || lib === 'child_process') return lib;
  if (lib && isBuiltin(fixedString(call(n)?.arguments[0]) ?? '')) return 'unused';
  if (builtin(n, scope, 'spawn')) return 'spawn';
  if (builtin(n, scope, 'join')) return 'join';
  const site = call(n);
  if (site) return joined(site, scope);
}

function initialize(pattern: Pattern, value: Value, scope: Scope) {
  if (pattern.type === 'Identifier') return scope.set(pattern.name, value);
  if (pattern.type !== 'ObjectPattern' || pattern.properties.length !== 1) return;
  const item = pattern.properties[0];
  if (item.type !== 'Property' || item.computed || !id(item.value)) return;
  const name = id(item.key);
  if (name === 'spawn' && value === 'child_process' || name === 'join' && value === 'path')
    return scope.set(id(item.value)!, name);
}

function literalArgument(node: AnyNode | null) {
  const text = fixedString(node);
  return text !== undefined && !text.includes('\0');
}

function launch(site: CallExpression, scope: Scope, file: string): Launch | undefined {
  const [exe, args, options] = site.arguments;
  if (site.arguments.length !== 3 || !builtin(site.callee, scope, 'spawn') ||
      id(memberBase(exe, 'execPath')) !== 'process' || args.type !== 'ArrayExpression' ||
      !args.elements[0] || args.elements.length > 8 || !args.elements.slice(1).every(literalArgument)) return;
  const worker = read(args.elements[0], scope);
  if (typeof worker !== 'object' || !('relative' in worker) || !/\.[cm]?js$/.test(worker.relative)) return;
  const fields = properties(options), yes = (key: string) => {
    const n = fields?.get(key);
    return n?.type === 'Literal' && n.value === true;
  };
  if (!fields || !yes('detached') || fixedString(fields.get('stdio')) !== 'ignore' ||
      fields.size !== 2 && !(fields.size === 3 && yes('windowsHide'))) return;
  return { target: posix.join(posix.dirname(file), worker.relative), line: site.loc!.start.line };
}

function unref(row?: Entry) {
  const site = call(expression(row));
  if (site && !site.arguments.length) return memberBase(site.callee, 'unref');
}

// Block functions in sloppy CommonJS and var declarations can hoist
// through an unvisited branch. Check the whole current function scope,
// including statements after the release, without entering nested functions.
function ambiguousHoists(rows: readonly Entry[]): boolean {
  const pending = [...rows];
  for (let i = 0; i < pending.length; i++) {
    const n = pending[i];
    switch (n.type) {
      case 'VariableDeclaration': if (n.kind === 'var') return true; break;
      case 'FunctionDeclaration': if (i >= rows.length) return true; break;
      case 'BlockStatement': pending.push(...n.body); break;
      case 'IfStatement':
        pending.push(n.consequent);
        if (n.alternate) pending.push(n.alternate);
        break;
      case 'ForInStatement': case 'ForOfStatement':
        if (n.left.type === 'VariableDeclaration') pending.push(n.left);
        pending.push(n.body);
        break;
      case 'ForStatement':
        if (n.init?.type === 'VariableDeclaration') pending.push(n.init);
        pending.push(n.body);
        break;
      case 'WithStatement': case 'WhileStatement': case 'DoWhileStatement': case 'LabeledStatement':
        pending.push(n.body);
        break;
      case 'SwitchStatement':
        for (const arm of n.cases) pending.push(...arm.consequent);
        break;
      case 'TryStatement':
        pending.push(n.block);
        if (n.handler) pending.push(n.handler.body);
        if (n.finalizer) pending.push(n.finalizer);
    }
  }
  return false;
}

/** Follow only the synchronous prefix and direct calls with known arguments.
 * Stop at the first unsupported operation. Do not transfer effects from
 * unknown callbacks, alternative branches, catch handlers or later code. */
function follow(rows: readonly Entry[], scope: Scope, file: string, depth: number): Launch | undefined {
  if (depth > 6 || rows.length > 128 || ambiguousHoists(rows)) return;
  for (const row of rows) {
    if (row.type === 'ClassDeclaration') return;
    if (row.type === 'FunctionDeclaration' && !bind(scope, id(row.id), { fn: row, home: scope })) return;
    if (row.type === 'VariableDeclaration' && row.declarations.some(d => !reserve(scope, d.id))) return;
  }
  for (const [i, row] of rows.entries()) {
    if (row.type === 'FunctionDeclaration' || row.type === 'EmptyStatement' ||
        row.type === 'ExpressionStatement' && row.directive === 'use strict') continue;
    if (row.type === 'IfStatement') {
      const { test, consequent } = row;
      // Only a known initial null or undefined binding proves first use.
      if (test.type !== 'UnaryExpression' || test.operator !== '!' ||
          scope.get(id(test.argument) ?? '') !== 'unassigned' || consequent.type !== 'BlockStatement') return;
      return follow(consequent.body, new Map(scope), file, depth + 1);
    }
    if (row.type === 'TryStatement' || row.type === 'BlockStatement')
      return follow(row.type === 'TryStatement' ? row.block.body : row.body, new Map(scope), file, depth + 1);
    const decl = declaration(row), expr = expression(row), receiver = id(unref(rows[i + 1]));
    if (decl && row.type === 'VariableDeclaration') {
      if (row.kind !== 'let' && row.kind !== 'const') return;
      const name = id(decl.id);
      if (row.kind === 'let' && name && (!decl.init || decl.init.type === 'Literal' && decl.init.value === null)) {
        scope.set(name, 'unassigned');
        continue;
      }
      if (!decl.init) return;
      const site = call(decl.init);
      if (site && name && name === receiver) return launch(site, scope, file);
      if (row.kind !== 'const') return;
      const value = read(decl.init, scope);
      if (!value || !initialize(decl.id, value, scope)) return;
      continue;
    }
    if (expr?.type === 'AssignmentExpression' && expr.operator === '=' && receiver && id(expr.left) === receiver &&
        scope.get(receiver) === 'unassigned') {
      const site = call(expr.right);
      return site && launch(site, scope, file);
    }
    const direct = call(unref(row));
    if (direct) return launch(direct, scope, file);
    const site = call(expr);
    if (!site) return;
    const value = read(site.callee, scope);
    if (typeof value !== 'object' || !('fn' in value)) return;
    const { fn, home } = value, local = new Map(home);
    if (fn.generator || fn.body.type !== 'BlockStatement' || fn.params.length !== site.arguments.length || fn.params.length > 4) return;
    for (const [j, param] of fn.params.entries()) {
      const input = read(site.arguments[j], scope);
      if (typeof input !== 'object' || 'fn' in input || !bind(local, id(param), input)) return;
    }
    return follow(fn.body.body, local, file, depth + 1);
  }
}

export function joinedInstallWorker(source: string, file: string, limit?: number) {
  const body = smallProgram(source, limit, 4096);
  if (body) return follow(body, new Map(), file, 0);
}
