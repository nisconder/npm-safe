import type { AnyNode, Expression, MemberExpression } from 'acorn';
import type { Scope, Value } from './values.js';

// Only a nonempty source can carry text. A constant used in its place
// (for example, a presence flag) does not carry any part of that source.
export function fieldValue(v: Value): boolean {
  return !v.symbol && !v.properties && !v.overrides && !v.fileText && !v.responseText &&
    !!(v.inputs?.length || v.identityText || v.truncated || v.fragment);
}

/** Only follow a copy of the tested binding. Never execute an unknown
 * right-hand side or let a sibling field complete the tested flow. */
export function preservesField(v: Value, node: Expression, scope: Scope,
  env: (n:MemberExpression)=>Value['envRead'], depth=0): boolean {
  if (depth > 6 || !fieldValue(v)) return false;
  const same = (x: AnyNode) => {
    if (x.type === 'Identifier') return scope.lookup(x.name) === v;
    if (x.type !== 'MemberExpression' || !v.envRead) return false;
    const slot = env(x);
    return slot?.owner === v.envRead.owner && slot.key === v.envRead.key;
  };
  if (same(node)) return true;
  const copy = (x: Expression) => preservesField(v,x,scope,env,depth+1);
  if (node.type === 'TemplateLiteral') return node.expressions.length === 1 && copy(node.expressions[0]);
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    if (node.left.type === 'Literal' && typeof node.left.value === 'string') return copy(node.right);
    return node.right.type === 'Literal' && typeof node.right.value === 'string' &&
      node.left.type !== 'PrivateIdentifier' && copy(node.left);
  }
  if (node.type !== 'CallExpression' || node.optional) return false;
  const fn = node.callee;
  if (fn.type === 'Identifier' && node.arguments.length === 1 && same(node.arguments[0]))
    return /^(?:String|encodeURI|encodeURIComponent)$/.test(scope.lookup(fn.name).symbol ?? '');
  return fn.type === 'MemberExpression' && !node.arguments.length && same(fn.object) &&
    !fn.computed && fn.property.type === 'Identifier' &&
    /^(?:trim|trimStart|trimEnd|toLowerCase|toUpperCase)$/.test(fn.property.name);
}
