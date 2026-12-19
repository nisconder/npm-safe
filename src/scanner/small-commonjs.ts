import { parse, type AnyNode, type CallExpression, type Expression, type FunctionExpression, type ArrowFunctionExpression, type Pattern } from 'acorn';
import { keyOf, type Entry } from './behavior/modules.js';
import { boundedSourceLimit } from './source-tokens.js';

// Acorn parses the source without Node's enclosing CommonJS function. A
// top-level lexical binding cannot redeclare one of its five parameters.
const wrapperParameters = new Set(['exports', 'require', 'module', '__filename', '__dirname']);
function bindsWrapper(p: Pattern | null): boolean {
  switch (p?.type) {
    case 'Identifier': return wrapperParameters.has(p.name);
    case 'AssignmentPattern': return bindsWrapper(p.left);
    case 'RestElement': return bindsWrapper(p.argument);
    case 'ArrayPattern': return p.elements.some(bindsWrapper);
    case 'ObjectPattern': return p.properties.some(v => bindsWrapper(v.type === 'Property' ? v.value : v));
    default: return false;
  }
}

export function hasWrapperConflict(body: readonly Entry[]): boolean {
  return body.some(row => row.type === 'ClassDeclaration' && bindsWrapper(row.id) ||
    row.type === 'VariableDeclaration' && row.kind !== 'var' && row.declarations.some(d => bindsWrapper(d.id)));
}

/** Restricted shape helpers for detectors that need to prove a complete, small program.
 * In particular, count tokens inside template expressions as well as the outer lexemes. */
export function smallProgram(text: string, limit?: number, ceiling = 1024, maxChars = 16384): Entry[] | undefined {
  if (text.length > Math.min(maxChars, 32768)) return;
  let left = boundedSourceLimit(limit, ceiling);
  try {
    const body = parse(text, { sourceType: 'commonjs', ecmaVersion: 'latest', locations: true,
      onToken(t) { if (t.type.label !== 'eof' && --left < 0) throw new RangeError(); } }).body;
    if (!hasWrapperConflict(body)) return body;
  } catch { return; }
}

export const identifier = (n?: AnyNode | null) => n?.type === 'Identifier' ? n.name : undefined;
export function fixedString(n?: AnyNode | null): string | undefined {
  if (n?.type === 'Literal' && typeof n.value === 'string') return n.value;
  if (n?.type === 'TemplateLiteral' && !n.expressions.length) return n.quasis[0]?.value.cooked ?? undefined;
}

export function memberBase(n: AnyNode | null | undefined, name: string) {
  if (n?.type === 'MemberExpression' && !n.computed && !n.optional && identifier(n.property) === name) return n.object;
}
export function call(n?: AnyNode | null): CallExpression | undefined {
  return n?.type === 'CallExpression' && !n.optional ? n : undefined;
}
export function expression(n?: AnyNode) { return n?.type === 'ExpressionStatement' ? n.expression : undefined; }
export function declaration(n?: AnyNode) {
  if (n?.type === 'VariableDeclaration' && n.declarations.length === 1) return n.declarations[0];
}
export function required(n?: AnyNode | null) {
  const c = call(n);
  if (c && identifier(c.callee) === 'require' && c.arguments.length === 1)
    return fixedString(c.arguments[0])?.replace(/^node:/, '');
}

export function properties(n?: AnyNode | null) {
  if (n?.type !== 'ObjectExpression') return;
  const fields = new Map<string, Expression>();
  for (const p of n.properties) {
    if (p.type !== 'Property' || p.kind !== 'init' || p.computed) return;
    const key = keyOf(p.key);
    if (!key || key === '__proto__' || fields.has(key)) return;
    fields.set(key, p.value);
  }
  return fields;
}

// Require a single, final export of plain functions. No getters, spread, key
// replacement, computed members or destructuring/defaults with side effects.
export function exportedFunctions(n?: Entry) {
  const expr = expression(n);
  if (expr?.type !== 'AssignmentExpression' || expr.operator !== '=' ||
      identifier(memberBase(expr.left, 'exports')) !== 'module') return;
  const fields = properties(expr.right);
  if (!fields || fields.size > 32) return;
  const functions: (FunctionExpression | ArrowFunctionExpression)[] = [];
  for (const v of fields.values()) {
    if ((v.type !== 'FunctionExpression' && v.type !== 'ArrowFunctionExpression') ||
        v.async || v.generator || v.type === 'FunctionExpression' && v.id ||
        v.params.some(p => p.type !== 'Identifier')) return;
    functions.push(v);
  }
  return functions;
}
