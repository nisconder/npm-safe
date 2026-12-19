import type { AnyNode, Identifier } from 'acorn';
import { call, expression, identifier, smallProgram } from './small-commonjs.js';
import type { Tokens } from './source-tokens.js';

const reserved = new Set(['require', 'module', 'exports', '__dirname', '__filename',
  'arguments', 'eval', 'parseInt', 'undefined', 'NaN', 'Infinity']);

// A writable alias must be initialized before any other statement in the
// module or its synchronous initializer. Reject even a nested declaration
// with the same name. Return declaration offsets only, never table values.
export function readonlyLookupAliases(content: string, tokens: Tokens): ReadonlySet<number> | undefined {
  if (!content || !tokens.length || tokens.length > 8192) return;
  const body = smallProgram(content, tokens.length, 8192);
  if (!body?.length || body.at(-1)!.end > tokens.at(-1)!.end) return;
  const aliases = new Map<string, { id: Identifier; end: number }>();
  let target: string | undefined;
  function alias(row: AnyNode, end: number) {
    if (row.type !== 'VariableDeclaration' || row.kind !== 'var') return false;
    const { id, init } = row.declarations[0], name = identifier(init);
    if (id.type !== 'Identifier' || !name || reserved.has(name) || reserved.has(id.name) ||
        aliases.has(id.name) || id.name === name || target && target !== name) return false;
    target = name;
    aliases.set(id.name, { id, end });
    return true;
  }
  const outer = body[0];
  let next = 0;
  if (outer.type === 'VariableDeclaration' && outer.kind === 'var') {
    if (outer.declarations.length !== 1 || !alias(outer, content.length)) return;
    next++;
  }
  const invocation = call(expression(body[next])), fn = invocation?.callee;
  if (!invocation || invocation.arguments.length !== 2 || fn?.type !== 'FunctionExpression' ||
      fn.id || fn.async || fn.generator || fn.params.length !== 2 || fn.params.some(p => !identifier(p)) ||
      identifier(fn.params[0]) === identifier(fn.params[1])) return;
  const first = fn.body.body[0];
  if (first?.type === 'VariableDeclaration' && first.kind === 'var' && !alias(first, fn.end)) return;
  if (!target) return;
  const factory = invocation.arguments[0];
  if (factory.type !== 'Identifier' || reserved.has(factory.name) || aliases.has(factory.name) || factory.name === target) return;
  const declarations = new Map(body.flatMap(row => row.type === 'FunctionDeclaration' && !row.async && !row.generator
    ? [[row.id.name, row] as const] : []));
  const source = declarations.get(target), table = declarations.get(factory.name);
  if (!source || !table) return;

  // Walk the full AST, including computed keys, shorthand patterns, templates
  // and closures. The allowlist excludes all kinds of assignment to an alias.
  const stack: { n: AnyNode; parent?: AnyNode }[] = body.map(n => ({ n }));
  let remaining = 8192;
  while (stack.length) {
    if (--remaining < 0) return;
    const { n, parent } = stack.pop()!;
    if (n.type === 'WithStatement') return;
    if (n.type === 'Identifier') {
      const entry = aliases.get(n.name);
      const direct = parent?.type === 'CallExpression' && parent.callee === n && !parent.optional ? parent : undefined;
      const copy = parent?.type === 'VariableDeclarator' && parent.init === n && parent.id.type === 'Identifier';
      if (n.name === 'eval' || (n.name === 'require' || n.name === 'parseInt') && !direct) return;
      if (entry && n !== entry.id) {
        if (n.start <= entry.id.start || n.end > entry.end) return;
        if (!copy && !(direct && direct.arguments.length === 1 && direct.arguments[0].type === 'Literal' &&
            Number.isSafeInteger(direct.arguments[0].value))) return;
      }
      if (n.name === target || n.name === factory.name) {
        const owner = n.name === target ? source : table;
        const inside = owner.start < n.start && owner.end > n.end;
        const self = inside && parent?.type === 'AssignmentExpression' && parent.left === n &&
          parent.operator === '=' && parent.right.type === 'FunctionExpression';
        if (n !== owner.id && n !== factory && !self &&
            !(n.name === target ? copy || direct : direct && (inside || n.start > source.start && n.end < source.end))) return;
      }
      continue;
    }
    for (const [key, value] of Object.entries(n)) {
      if (key === 'loc') continue;
      for (const child of Array.isArray(value) ? value : [value])
        if (child && typeof child.type === 'string') stack.push({ n: child, parent: n });
    }
  }
  return new Set([...aliases.values()].map(a => a.id.start));
}
