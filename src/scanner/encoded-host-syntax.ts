import type { AnyNode } from 'acorn';
import { boundedSourceLimit } from './source-tokens.js';
import { smallProgram } from './small-commonjs.js';

export type N = AnyNode | null | undefined;
export const id = (n: N) => n?.type === 'Identifier' ? n.name : undefined;
export const str = (n: N) => n?.type === 'Literal' && typeof n.value === 'string' ? n.value : undefined;
export const call = (n: N) => n?.type === 'CallExpression' && !n.optional ? n : undefined;
export const member = (n: N) => n?.type === 'MemberExpression' && !n.computed && !n.optional ? n : undefined;
export const expr = (n: N) => n?.type === 'ExpressionStatement' ? n.expression : undefined;
export const ret = (n: N) => n?.type === 'ReturnStatement' ? n.argument : undefined;
export const decl = (n: N) => n?.type === 'VariableDeclaration' && n.declarations.length === 1 ? n.declarations[0] : undefined;

export function required(n: N) {
  const c = call(n);
  return c && id(c.callee) === 'require' && c.arguments.length === 1 ? str(c.arguments[0]) : undefined;
}

export function statements(source: string, limit?: number) {
  // Preserve the existing EOF-inclusive limit for both sides of the link.
  const body = smallProgram(source, boundedSourceLimit(limit, 2048) - 1, 2047);
  if (body) return str(expr(body[0])) === 'use strict' ? body.slice(1) : body;
}
