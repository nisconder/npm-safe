import type { AnyNode } from 'acorn';
import type { Programs } from './program.js';

type Visit = (node: AnyNode) => void;

function isNode(value: unknown): value is AnyNode {
  return typeof value === 'object' && value !== null && 'type' in value && typeof value.type === 'string';
}

/** Walk one lexical scope in Acorn field order. Hoisting and uncertain writes
 * share this traversal, including the step charged at each scope boundary. */
export function visitScope(node: AnyNode, depth: number, programs: Programs, visit: Visit): void {
  programs.step(depth);
  switch (node.type) {
    case 'FunctionDeclaration': case 'FunctionExpression': case 'ArrowFunctionExpression':
    case 'ClassDeclaration': case 'ClassExpression':
      return;
  }
  visit(node);
  const next = depth + 1;
  switch (node.type) {
    case 'Identifier': case 'Literal': case 'ThisExpression': case 'PrivateIdentifier': case 'Super':
      return;
    case 'ExpressionStatement': case 'ChainExpression':
      return visitScope(node.expression, next, programs, visit);
    case 'MemberExpression':
      visitScope(node.object, next, programs, visit);
      return visitScope(node.property, next, programs, visit);
    case 'AssignmentExpression': case 'BinaryExpression': case 'LogicalExpression': case 'AssignmentPattern':
      visitScope(node.left, next, programs, visit);
      return visitScope(node.right, next, programs, visit);
    case 'UnaryExpression': case 'UpdateExpression': case 'AwaitExpression': case 'SpreadElement': case 'RestElement':
      return visitScope(node.argument, next, programs, visit);
    case 'CallExpression': case 'NewExpression':
      visitScope(node.callee, next, programs, visit);
      for (const arg of node.arguments) visitScope(arg, next, programs, visit);
      return;
    case 'BlockStatement':
      for (const item of node.body) visitScope(item, next, programs, visit);
      return;
    case 'VariableDeclaration':
      for (const item of node.declarations) visitScope(item, next, programs, visit);
      return;
    case 'VariableDeclarator':
      visitScope(node.id, next, programs, visit);
      if (node.init) visitScope(node.init, next, programs, visit);
      return;
    case 'Property':
      visitScope(node.key, next, programs, visit);
      return visitScope(node.value, next, programs, visit);
    case 'ObjectPattern': case 'ObjectExpression':
      for (const item of node.properties) visitScope(item, next, programs, visit);
      return;
    case 'ArrayPattern': case 'ArrayExpression':
      for (const item of node.elements) if (item) visitScope(item, next, programs, visit);
      return;
    case 'IfStatement': case 'ConditionalExpression':
      visitScope(node.test, next, programs, visit);
      visitScope(node.consequent, next, programs, visit);
      if (node.alternate) visitScope(node.alternate, next, programs, visit);
      return;
  }
  // Keep generic coverage for less frequent and newly supported syntax.
  for (const child of Object.values(node)) {
    if (Array.isArray(child)) {
      for (const item of child) if (isNode(item)) visitScope(item, next, programs, visit);
    } else if (isNode(child)) visitScope(child, next, programs, visit);
  }
}
