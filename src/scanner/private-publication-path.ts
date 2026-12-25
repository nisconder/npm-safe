import type { AnyNode, CallExpression, FunctionDeclaration, Statement } from 'acorn';
import type { Entry } from './behavior/modules.js';
import { call, declaration, expression, fixedString, identifier as id, memberBase, properties, required } from './small-commonjs.js';

export interface Publisher {
  entry: string;
  fs: string;
  exec: string;
  functions: Map<string, FunctionDeclaration>;
  imports: Map<string, string>;
  protected: Set<string>;
}

const integer = (node?: AnyNode | null) => node?.type === 'Literal' && typeof node.value === 'number' &&
  Number.isSafeInteger(node.value) && node.value >= 0 && node.value <= 2_147_483_647;

export function directCall(row?: Entry) {
  const invoke = call(expression(row));
  return invoke && !invoke.arguments.length ? id(invoke.callee) : undefined;
}

/** Only a named import supplied with dictionaries from the same module. */
export function generatedName(n: AnyNode | null | undefined, imports: Publisher['imports']) {
  const c = call(n), fn = id(c?.callee), source = fn && imports.get(fn);
  if (!source || !c || c.arguments.length !== 1) return false;
  const opts = properties(c.arguments[0]), dictionaries = opts?.get('dictionaries');
  return opts && [...opts].every(([key, value]) => key === 'dictionaries' || key === 'length' && integer(value)) &&
    dictionaries?.type === 'ArrayExpression' && dictionaries.elements.length >= 2 &&
    dictionaries.elements.every(item => id(item) !== fn && imports.get(id(item) ?? '') === source);
}

// A final top-level invocation is required. Reject unknown initializers,
// command-line dispatch, parameter defaults and later changes to any binding.
export function publisher(body: Entry[]): Publisher | undefined {
  const entry = directCall(body.at(-1));
  if (!entry || body.length > 32) return;
  const seen = new Set(['module', 'exports', 'require', 'process', 'JSON', 'Math', 'console',
    'setInterval', 'setTimeout', 'clearInterval', 'clearTimeout', 'eval', 'arguments']);
  const functions = new Map<string, FunctionDeclaration>(), imports = new Map<string, string>();
  let fs: string | undefined, exec: string | undefined;
  function reserve(key?: string): key is string {
    if (!key || seen.has(key)) return false;
    seen.add(key);
    return true;
  }
  for (const row of body.slice(0, -1)) {
    if (row.type === 'ExpressionStatement' && row.directive === 'use strict') continue;
    if (row.type === 'FunctionDeclaration') {
      const name = id(row.id);
      if (!reserve(name) || row.params.length || row.generator || row.async) return;
      functions.set(name, row);
      continue;
    }
    const decl = declaration(row);
    if (!decl || row.type !== 'VariableDeclaration' || row.kind === 'var') return;
    const source = required(decl.init);
    if (decl.id.type === 'ObjectPattern' && source && /^(?:@[\w-]+\/)?[\w-]+$/.test(source)) {
      for (const item of decl.id.properties) {
        if (item.type !== 'Property' || item.computed || !id(item.key)) return;
        const name = id(item.value);
        if (!reserve(name)) return;
        if (source === 'child_process') {
          if (exec || id(item.key) !== 'exec') return;
          exec = name;
        } else imports.set(name, source);
      }
      continue;
    }
    const name = id(decl.id);
    if (!reserve(name)) return;
    if (source === 'fs' && !fs) fs = name;
    else if (!integer(decl.init) && !generatedName(decl.init, imports)) return;
  }
  if (fs && exec && functions.has(entry)) return { fs, exec, functions, entry, imports, protected: seen };
}

type Decorations = Map<string, 'frames' | 'index' | 'timer' | 'value'>;
function progress(c: CallExpression, known: Decorations): boolean {
  const [arg] = c.arguments;
  if (c.arguments.length !== 1) return false;
  if (id(c.callee) === 'clearInterval') return known.get(id(arg) ?? '') === 'timer';
  if (id(memberBase(c.callee, 'log')) === 'console')
    return fixedString(arg) !== undefined || arg.type === 'TemplateLiteral' &&
      arg.expressions.every(item => known.has(id(item) ?? ''));
  return id(memberBase(memberBase(c.callee, 'write'), 'stdout')) === 'process' && fixedString(arg) !== undefined;
}

// Do not discard arbitrary intervals. Recognize only frame display and
// increment of its private index, with no other effects or invocations.
function spinner(c: CallExpression, known: Decorations): boolean {
  const [fn, delay] = c.arguments;
  const rows = timerBody(fn);
  if (c.arguments.length !== 2 || !integer(delay) || rows?.length !== 2) return false;
  const [draw, next] = rows;
  const output = call(expression(draw)), update = expression(next);
  if (!output || output.arguments.length !== 1 ||
      id(memberBase(memberBase(output.callee, 'write'), 'stdout')) !== 'process' ||
      update?.type !== 'AssignmentExpression' || update.operator !== '=') return false;
  const arg = output.arguments[0], read = arg.type === 'BinaryExpression' && arg.operator === '+' &&
    fixedString(arg.left) !== undefined ? arg.right : arg;
  if (read.type !== 'MemberExpression' || !read.computed || read.optional) return false;
  const array = id(read.object), index = id(read.property), mod = update.right;
  return !!array && !!index && known.get(array) === 'frames' && known.get(index) === 'index' &&
    id(update.left) === index && mod.type === 'BinaryExpression' && mod.operator === '%' &&
    id(memberBase(mod.right, 'length')) === array && mod.left.type === 'BinaryExpression' &&
    mod.left.operator === '+' && id(mod.left.left) === index && integer(mod.left.right);
}

function timerBody(n?: AnyNode) {
  if ((n?.type === 'ArrowFunctionExpression' || n?.type === 'FunctionExpression' && !n.id) &&
      !n.params.length && !n.async && !n.generator && n.body.type === 'BlockStatement') return n.body.body;
}

/** Follow only a terminal timeout with a fixed delay. Preserve all other
 * actions in evaluation order so the caller can check consecutive effects. */
export function steps(rows: Statement[], ctx: Publisher, depth = 0, inherited: Decorations = new Map()): Statement[] | undefined {
  if (depth > 4 || rows.length > 32) return;
  const known = new Map(inherited), actions: Statement[] = [];
  // A local lexical binding hides an outer progress variable from the start
  // of the callback. Restore it only once its initializer has been checked.
  for (const row of rows) {
    const name = id(declaration(row)?.id);
    if (name) known.delete(name);
  }
  for (const row of rows) {
    if (row.type === 'VariableDeclaration') {
      const d = declaration(row), name = id(d?.id);
      if (!d || !name || row.kind === 'var' || ctx.protected.has(name)) return;
      const interval = call(d.init);
      if (integer(d.init)) { known.set(name, row.kind === 'let' ? 'index' : 'value'); continue; }
      if (d.init?.type === 'ArrayExpression' && d.init.elements.every(v => fixedString(v) !== undefined)) {
        known.set(name, 'frames');
        continue;
      }
      if (interval && id(interval.callee) === 'setInterval') {
        if (!spinner(interval, known)) return;
        known.set(name, 'timer');
        continue;
      }
      known.set(name, 'value');
    }
    const c = call(expression(row));
    if (c && progress(c, known)) continue;
    if (c && id(c.callee) === 'setTimeout') {
      const [fn, delay] = c.arguments;
      const scheduled = timerBody(fn);
      if (row !== rows.at(-1) || c.arguments.length !== 2 || !integer(delay) || !scheduled) return;
      const nested = steps(scheduled, ctx, depth + 1, known);
      // Never build a read/write proof across a callback boundary. After
      // an effect only a final call of an unshadowed function can be linked.
      if (!nested || actions.length && (nested.length !== 1 || !directCall(nested[0]))) return;
      actions.push(...nested);
    } else actions.push(row);
  }
  return actions;
}
