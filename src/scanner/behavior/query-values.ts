import type { Expression } from 'acorn';
import type { Location, Origin } from './types.js';
import type { Scope, Value } from './values.js';

export interface ResolverList { valid: boolean }
type Identity = { readonly origin: Origin; readonly line?: boolean };
export type QueryPart = string | Identity | { readonly list: ResolverList };

/** Keep interpolation boundaries intact. Only host and account names from
 * resolved OS operations may contribute evidence. Resolver addresses may
 * occupy a label, but never count towards the identity threshold. */
export function identity(kind: 'hostname' | 'account', loc: Location, line = false): Value {
  const origin = { kind, ...loc };
  return { inputs: [origin], queryParts: [{ origin, line }] };
}

export function joinParts(values: readonly Value[]): readonly QueryPart[] | undefined {
  if (!values.some(v => v.queryParts)) return;
  const parts: QueryPart[] = [];
  let length = 0;
  for (const value of values) {
    const next = value.queryParts ?? (value.text === undefined ? undefined : [value.text]);
    if (!next) return;
    for (const part of next) {
      if (typeof part === 'string') {
        if (!part) continue;
        length += part.length;
        if (length > 2048 || part.includes('\0')) return;
        const last = parts.at(-1);
        if (typeof last === 'string') {
          parts[parts.length - 1] = last + part;
          continue;
        }
      }
      if (parts.length >= 32) return;
      parts.push(part);
    }
  }
  return parts;
}

export function singleIdentity(value?: Value): Identity | undefined {
  const parts = value?.queryParts;
  const part = parts?.length === 1 ? parts[0] : undefined;
  if (part && typeof part !== 'string' && 'origin' in part) return part;
}

/** Querying a command's stdout requires removing its trailing line break. */
export function normalizedIdentity(value: Value | undefined, stripEnd: boolean): Value | undefined {
  const input = singleIdentity(value);
  if (input) return { inputs: [input.origin], queryParts: [stripEnd ? { origin: input.origin } : input] };
}

/** Recognize a narrow set of separator normalizations by syntax. Never run
 * a regular expression supplied by a package or assume arbitrary rewrites
 * preserve the original label. */
export function normalizedLabel(callee: Value, args: Value[], call: Extract<Expression, {type:'CallExpression'}>): Value | undefined {
  const input = singleIdentity(callee.bound);
  const first = call.arguments[0];
  if (!input || input.line || args.length !== 2 || first.type !== 'Literal' ||
      !('regex' in first) || first.regex?.flags !== 'g' || !['-', ''].includes(args[1].text ?? '?')) return;
  if (!['\\.', '\\s', '\\s+', '[._]', '[^a-zA-Z0-9-]', '[^a-zA-Z0-9]', '[^\\w-]'].includes(first.regex.pattern)) return;
  return { inputs: [input.origin], queryParts: [input] };
}

/** Keep a field identity for a later prefix review only. The syntax must
 * preserve ASCII letters and digits. Never execute package regexes. */
export function maskedIdentity(callee: Value, args: Value[], call: Extract<Expression, {type:'CallExpression'}>): Value | undefined {
  const origin = callee.bound?.identityText ?? singleIdentity(callee.bound)?.origin;
  const first = call.arguments[0];
  if (!origin || args.length !== 2 || first?.type !== 'Literal' || !('regex' in first) ||
      !first.regex || !['g','gi','ig'].includes(first.regex.flags) ||
      !['','-','_','.'].includes(args[1].text ?? '?')) return;
  if (!/^\[\^(?:A-Za-z|a-zA-Z)0-9[._]{0,2}-?\]\+?$/.test(first.regex.pattern)) return;
  return { stringData:true, identityText:origin };
}

/** Only an unmodified getServers() result may supply a resolver prefix.
 * Both alternatives must be constrained. Never use the scanner's own DNS. */
export function resolverChoice(node: Extract<Expression, {type:'ConditionalExpression'}>, scope: Scope): Value | undefined {
  const { test, consequent, alternate } = node;
  if (test.type !== 'BinaryExpression' || test.operator !== '>' ||
      test.right.type !== 'Literal' || test.right.value !== 0 ||
      test.left.type !== 'MemberExpression' || test.left.computed ||
      test.left.object.type !== 'Identifier' || test.left.property.type !== 'Identifier' ||
      test.left.property.name !== 'length' || consequent.type !== 'MemberExpression' ||
      !consequent.computed || consequent.object.type !== 'Identifier' ||
      consequent.object.name !== test.left.object.name || consequent.property.type !== 'Literal' ||
      consequent.property.value !== 0 || alternate.type !== 'Literal' || typeof alternate.value !== 'string' ||
      !/^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}$/.test(alternate.value)) return;
  const list = scope.lookup(consequent.object.name).resolvers;
  if (list?.valid) return { queryParts: [{ list }] };
}
