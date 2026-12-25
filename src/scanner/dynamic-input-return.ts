import type { AnyNode, CallExpression, FunctionDeclaration } from 'acorn';
import { smallProgram, identifier as id, fixedString as text, call, expression, declaration,
  memberBase, required } from './small-commonjs.js';
import type { Tokens } from './source-tokens.js';

const utf8 = /^utf-?8$/i;
const globals = new Set(['require', 'module', 'exports', '__dirname', '__filename']);
const reserved = new Set([...globals, 'eval', 'Function', 'Buffer', 'arguments']);

/** Verify only the lexical envelope. Replace a single newline-free quoted token
 * with an empty string before parsing so the embedded text never enters the AST.
 * Its original opening offset must match the actual argument node. */
function envelope(source: string, tokens: Tokens) {
  const long = tokens.filter(t => (t.kind === 'string' || t.kind === 'opaque') && t.end - t.start >= 130);
  if (long.length !== 1) return;
  const { start, end } = long[0];
  if (end - start > 512 * 1024 || !['"', "'"].includes(source[start]) || source[end - 1] !== source[start]) return;
  const value = source.slice(start + 1, end - 1);
  const base64 = value.length % 4 === 0 && /^[a-z0-9+/]+={0,2}$/i.test(value);
  const hex = value.length % 2 === 0 && /^[a-f0-9]+$/i.test(value);
  if (base64 || hex) return { start, base64, hex, compact: source.slice(0, start + 1) + source.slice(end - 1) };
}

function method(n: AnyNode | null | undefined, receiver: string, key: string) {
  const c = call(n);
  return c && id(memberBase(c.callee, key)) === receiver ? c.arguments : undefined;
}

function resultOf(fn: FunctionDeclaration, client: string, input: string, hex: boolean, base64: boolean) {
  const names = fn.params.map(id);
  if (fn.async || fn.generator || names.some(n => !n || reserved.has(n) || n === client || n === fn.id.name) ||
      new Set(names).size !== names.length) return false;
  const locals = new Set(names);
  function bind(name: string | undefined) {
    if (!name || locals.has(name) || name === client || name === fn.id.name || reserved.has(name)) return false;
    locals.add(name);
    return true;
  }
  const known = (v: AnyNode) => locals.has(id(v)) || text(v) !== undefined ||
    v.type === 'Literal' && typeof v.value === 'number' && Number.isSafeInteger(v.value);
  const simple = (v: AnyNode) => {
    const args = method(v, 'Buffer', 'from');
    return known(v) || !!args && args.length === 2 && known(args[0]) && /^(?:hex|base64)$/i.test(text(args[1]) ?? '');
  };
  const body = fn.body.body;
  if (body.length !== 4 && body.length !== 5) return false;
  // One optional, pure setup call. An arbitrary method could mutate the
  // parameters, replace the sink or bypass the return entirely.
  let prepared: string | undefined;
  if (body.length === 5) {
    const setup = declaration(body[0]);
    const first = method(setup?.init, client, 'pbkdf2Sync');
    const args = first ?? method(setup?.init, client, 'scryptSync');
    prepared = id(setup?.id);
    if (!args || args.length !== (first ? 5 : 3) || !args.every(simple) || !bind(prepared)) return false;
  }
  const [instance, start, finish, result] = body.slice(-4);
  const create = declaration(instance), receiver = id(create?.id);
  const args = method(create?.init, client, 'createDecipheriv');
  if (!args || args.length !== 3 || !text(args[0]) || !args.every(simple) ||
      prepared && id(args[1]) !== prepared || !receiver || !bind(receiver)) return false;
  const target = declaration(start), output = id(target?.id);
  const update = method(target?.init, receiver, 'update'), join = expression(finish);
  if (!output || !bind(output) || start.type !== 'VariableDeclaration' || start.kind === 'const' ||
      !update || update.length !== 3 || id(update[0]) !== input || !utf8.test(text(update[2]) ?? '') ||
      join?.type !== 'AssignmentExpression' || join.operator !== '+=' || id(join.left) !== output ||
      result.type !== 'ReturnStatement' || id(result.argument) !== output) return false;
  const tail = method(join.right, receiver, 'final'), format = text(update[1])?.toLowerCase();
  return tail?.length === 1 && utf8.test(text(tail[0]) ?? '') && (format === 'base64' && base64 || format === 'hex' && hex);
}

function sinkOf(invoke: CallExpression, value: string) {
  if (id(invoke.callee) === 'eval' && invoke.arguments.length === 1 && id(invoke.arguments[0]) === value) return 'eval';
  const create = invoke.callee;
  if (create.type !== 'NewExpression' || id(create.callee) !== 'Function' ||
      id(create.arguments.at(-1)) !== value || create.arguments.length > 6) return;
  const parameters = create.arguments.slice(0, -1);
  if (invoke.arguments.length !== parameters.length || new Set(parameters.map(text)).size !== parameters.length ||
      !parameters.every((p, i) => {
    const name = text(p);
    return !!name && globals.has(name) && id(invoke.arguments[i]) === name;
  })) return;
  return 'Function';
}

/** A complete, straight-line CommonJS program. No conditional branch, later
 * hoisted binding, mutation or call to an unknown wrapper is accepted. */
export function returnedInput(source: string, path: string, tokens: Tokens, limit?: number) {
  if (tokens.length > 512 || source.length > 528 * 1024 || !/\.(?:cjs|js)$/.test(path) || !source.includes('createDecipheriv') ||
      !source.includes('return') || !source.includes('final') ||
      /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|demos?|docs?|node_modules)\/|\.(?:spec|test)\.[cm]?js$/i.test(path)) return;
  const block = envelope(source, tokens);
  if (!block) return;
  const body = smallProgram(block.compact, limit, 512);
  if (body?.[0]?.type === 'ExpressionStatement' && body[0].directive === 'use strict') body.shift();
  if (body?.length !== 4) return;
  const [lib, fn, assign, execute] = body;
  const module = declaration(lib), client = id(module?.id), binding = declaration(assign), output = id(binding?.id);
  if (!client || required(module?.init) !== 'crypto' || fn.type !== 'FunctionDeclaration' ||
      !output || ![client, fn.id.name, output].every(n => !reserved.has(n)) ||
      new Set([client, fn.id.name, output]).size !== 3) return;
  const pass = call(binding?.init), invoke = call(expression(execute));
  if (!pass || id(pass.callee) !== fn.id.name || fn.params.length > 8 || pass.arguments.length !== fn.params.length ||
      pass.arguments.some(v => text(v) === undefined) || !invoke) return;
  const index = pass.arguments.findIndex(v => v.start === block.start && text(v) === '');
  const input = id(fn.params[index]), sink = sinkOf(invoke, output);
  if (input && sink && resultOf(fn, client, input, block.hex, block.base64))
    return { lineNumber: invoke.loc?.start.line ?? 1, sink } as const;
}
