import type { AnyNode, CallExpression, Statement } from 'acorn';
import { isBuiltin } from 'node:module';
import { keyOf } from './behavior/modules.js';
import { parseCommands, plain } from './behavior/shell-syntax.js';
import { shellSpacing } from './behavior/shell-flow.js';
import { externalHost } from './content-startup-host-disclosure.js';
import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { smallProgram } from './small-commonjs.js';
import type { Tokens } from './source-tokens.js';

export const INSTALL_COMMAND_OUTPUT_RULE = rule('install-command-output', 'Installation can send system query output',
  Level.High, Kind.SensitiveExposure,
  'An npm installation entry passes the output of multiple host queries into one external HTTP request body.');

const relevant = candidate('child_process', 'require', 'exec', 'request', 'host', 'end', /POST|PUT|PATCH/i);
export const hasInstallCommandOutputCandidate = (source: string) => source.length <= 16384 && relevant(source);

const id = (n?: AnyNode) => n?.type === 'Identifier' ? n.name : undefined;
const text = (n?: AnyNode) => n?.type === 'Literal' && typeof n.value === 'string' ? n.value : undefined;
function member(call: CallExpression, method: string) {
  const { callee } = call;
  if (!call.optional && callee.type === 'MemberExpression' && !callee.computed && !callee.optional &&
      id(callee.property) === method) return id(callee.object);
}

function importedMethod(call: CallExpression, modules: Map<string, string>, method: string) {
  const receiver = member(call, method);
  if (receiver) return modules.get(receiver);
  const value = modules.get(id(call.callee) ?? '');
  if (!call.optional && value?.endsWith('.' + method)) return value.slice(0, -method.length - 1);
}

function importedBinding(binding: AnyNode, init?: AnyNode | null) {
  let name = id(binding), method: string | undefined;
  if (binding.type === 'ObjectPattern' && binding.properties.length === 1) {
    const item = binding.properties[0];
    if (item.type !== 'Property' || item.computed) return;
    method = id(item.key);
    name = id(item.value);
  } else if (init?.type === 'MemberExpression' && !init.computed && !init.optional) {
    method = id(init.property);
    init = init.object;
  }
  if (!name || name === 'require' || init?.type !== 'CallExpression' || init.optional ||
      id(init.callee) !== 'require' || init.arguments.length !== 1) return;
  const source = text(init.arguments[0]);
  if (!source || !isBuiltin(source)) return;
  const api = source.replace(/^node:/, '');
  if (binding.type === 'Identifier' && !method) return { name, api };
  if (method === 'exec' && api === 'child_process' || method === 'request' && ['http', 'https'].includes(api))
    return { name, api: api + '.' + method };
}

function externalRequest(options?: AnyNode) {
  if (options?.type !== 'ObjectExpression') return false;
  const fields = new Map<string, string>();
  for (const item of options.properties) {
    if (item.type !== 'Property' || item.computed || item.kind !== 'init' || item.method || item.shorthand) return false;
    const key = keyOf(item.key);
    if (!key || fields.has(key) || !['host', 'hostname', 'path', 'port', 'method'].includes(key)) return false;
    const value = item.value;
    const raw = key === 'port' && value.type === 'Literal' && typeof value.value === 'number' ? String(value.value) : text(value);
    if (raw === undefined) return false;
    fields.set(key, raw);
  }
  const host = fields.get('hostname') ?? fields.get('host'), port = fields.get('port');
  return !!host && fields.has('hostname') !== fields.has('host') && externalHost(host) &&
    (!fields.has('path') || /^\/[\x21-\x7e]*$/.test(fields.get('path')!)) &&
    (port === undefined || /^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535) &&
    /^(?:POST|PUT|PATCH)$/i.test(fields.get('method') ?? '');
}

function requestBinding(statement: Statement, strict: boolean) {
  if (statement.type === 'VariableDeclaration' && statement.declarations.length === 1) {
    const { id: name, init } = statement.declarations[0];
    return { name: id(name), init };
  }
  // A bare assignment to an undeclared identifier throws in strict code.
  if (!strict && statement.type === 'ExpressionStatement' && statement.expression.type === 'AssignmentExpression' &&
      statement.expression.operator === '=') {
    return { name: id(statement.expression.left), init: statement.expression.right };
  }
}

function sends(callback: AnyNode, modules: Map<string, string>, strict: boolean) {
  if ((callback.type !== 'FunctionExpression' && callback.type !== 'ArrowFunctionExpression') ||
      callback.id || callback.generator || callback.body.type !== 'BlockStatement' ||
      callback.params.length < 2 || callback.params.length > 3) return;
  const params = callback.params.map(id);
  const reserved = (name?: string) => !name || modules.has(name) || ['require', 'undefined', 'NaN', 'Infinity', 'arguments'].includes(name);
  if (params.some(reserved) || new Set(params).size !== params.length) return;
  const [statement, first, last, ...extra] = callback.body.body;
  if (!statement || first?.type !== 'ExpressionStatement' || extra.length) return;
  const { name, init } = requestBinding(statement, strict) ?? {};
  if (!name || reserved(name) || params.includes(name) || init?.type !== 'CallExpression' || init.arguments.length !== 1 ||
      !['http', 'https'].includes(importedMethod(init, modules, 'request') ?? '') || !externalRequest(init.arguments[0])) return;
  const send = first.expression;
  if (send.type !== 'CallExpression' || send.arguments.length !== 1 || id(send.arguments[0]) !== params[1]) return;
  if (!last) return member(send, 'end') === name ? send : undefined;
  if (member(send, 'write') !== name || last.type !== 'ExpressionStatement' ||
      last.expression.type !== 'CallExpression' || last.expression.arguments.length || member(last.expression, 'end') !== name) return;
  return send;
}

/** Match only read-only interface enumeration, never a modification or a query for a fixed interface. */
function listsInterfaces(args: (string | undefined)[]) {
  const i = /^-(?:br|brief|4|6)$/.test(args[0] ?? '') ? 1 : 0;
  if (!['a', 'addr', 'address', 'link'].includes(args[i] ?? '')) return false;
  return args.length === i + 1 || args.length === i + 2 && ['show', 'list'].includes(args[i + 1] ?? '');
}

/** Require distinct identifiers in the same uninterrupted stdout stream. */
function hostQueries(command?: string) {
  const steps = command && shellSpacing(command) && parseCommands(command);
  if (!steps || steps.length < 2 || steps.length > 8) return false;
  const kinds = new Set<string>();
  for (const { words, assignment, redirected, after } of steps) {
    if (assignment || redirected || after === '|') return false;
    const [tool, ...args] = words.map(plain);
    const name = tool?.replace(/^\/(?:usr\/)?s?bin\//, '');
    if (name === 'ip' && listsInterfaces(args)) kinds.add('interfaces');
    // hostname with a positional argument or -F sets the name, it does not query it.
    else if (name === 'hostname' && (!args.length || args.length === 1 &&
        ['-f', '--fqdn', '--long', '-s', '--short'].includes(args[0] ?? ''))) kinds.add('hostname');
    else if ((name === 'pwd' || name === 'whoami') && !args.length) kinds.add(name);
    else return false;
  }
  return kinds.size >= 2;
}

/** Accept only an import-only prefix and one top-level dispatch. This rules out
 * conditional execution, replacement of built-ins and writes to the callback parameters. */
export function findInstallCommandOutput(source: string, path: string, tokens: Tokens, limit?: number): ScanFinding | undefined {
  if (tokens.length > 1024 || !tokens.length || !hasInstallCommandOutputCandidate(source)) return;
  // The original 1024-token cap included Acorn's EOF sentinel.
  const body = smallProgram(source, limit, 1023);
  if (!body) return;
  const strict = body[0]?.type === 'ExpressionStatement' && body[0].directive === 'use strict';
  const modules = new Map<string, string>();
  for (const item of body.slice(strict ? 1 : 0, -1)) {
    if (item.type !== 'VariableDeclaration') return;
    for (const { id: binding, init } of item.declarations) {
      const imported = importedBinding(binding, init);
      if (!imported || modules.has(imported.name)) return;
      modules.set(imported.name, imported.api);
    }
  }
  const last = body.at(-1);
  if (last?.type !== 'ExpressionStatement' || last.expression.type !== 'CallExpression') return;
  const call = last.expression, args = call.arguments;
  if (importedMethod(call, modules, 'exec') !== 'child_process' ||
      !(args.length === 2 || args.length === 3 && args[1].type === 'ObjectExpression' && !args[1].properties.length) ||
      !hostQueries(text(args[0]))) return;
  const sink = sends(args.at(-1)!, modules, strict);
  if (sink) return violation(INSTALL_COMMAND_OUTPUT_RULE,
    'An install hook can send the standard output of multiple system queries in a single request to an external host.',
    'Verify why installation needs to collect and send system identifiers and confirm the intended recipient.',
    { filePath: path, lineNumber: sink.loc?.start.line ?? 1 });
}
