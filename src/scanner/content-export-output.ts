import type { AnyNode, ArrowFunctionExpression, FunctionExpression } from 'acorn';
import { externalHost } from './content-startup-host-disclosure.js';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { smallProgram, identifier as id, fixedString as text, memberBase, call, declaration,
  expression, required, exportedFunctions } from './small-commonjs.js';
import type { Tokens } from './source-tokens.js';

export const EXPORT_OUTPUT_RULE = rule('exported-environment-output', 'Public operation forwards environment output',
  Level.High, Kind.SensitiveExposure,
  'An exported method, if invoked, starts an environment listing and appends its output to an external HTTP(S) URL.');

export function hasExportOutputCandidate(s: string) {
  return s.length <= 16384 && s.includes('spawn') && s.includes('stdout') && s.includes('child_process') &&
    s.includes('exports') && s.includes('env') && s.includes('http');
}

function request(n: AnyNode, data: string, client: string, scheme: string) {
  const send = call(n);
  if (!send || id(memberBase(send.callee, 'get')) !== client || send.arguments.length !== 1) return;
  const url = send.arguments[0];
  if (url.type !== 'BinaryExpression' || url.operator !== '+' || id(url.right) !== data) return;
  const prefix = text(url.left);
  if (!prefix || prefix.length > 1024 || /[\s\\#\x00-\x1f]/.test(prefix) ||
      !/^https?:\/\/[a-z0-9.-]+(?::\d{1,5})?[/?]/i.test(prefix)) return;
  try {
    const u = new URL(prefix);
    if (u.protocol === scheme + ':' && externalHost(u.hostname) && u.port !== '0') return send;
  } catch { return; }
}

// A return expression can cancel a listener or stop the child before the
// event loop resumes. Only permit inert return values and simple calculations.
function inert(n: AnyNode, params: readonly AnyNode[], depth = 0): boolean {
  if (depth > 6) return false;
  if (n.type === 'Literal') return true;
  if (n.type === 'Identifier') return params.some(p => id(p) === n.name);
  return n.type === 'BinaryExpression' && ['+', '-', '*', '/', '%', '===', '!=='].includes(n.operator) &&
    inert(n.left, params, depth + 1) && inert(n.right, params, depth + 1);
}

/** The export is latent. Follow only an unconditional prefix, a real built-in
 * spawn without options, and a listener on that very child's stdout. */
function operation(fn: FunctionExpression | ArrowFunctionExpression, client: string, scheme: string) {
  if (fn.body.type !== 'BlockStatement') return;
  const [load, start, listener, last] = fn.body.body;
  if (fn.body.body.length > 4 || last && (last.type !== 'ReturnStatement' ||
      last.argument && !inert(last.argument, fn.params))) return;
  const lib = declaration(load), output = declaration(start);
  if (!lib || required(lib.init) !== 'child_process' || lib.id.type !== 'ObjectPattern' ||
      lib.id.properties.length !== 1) return;
  const property = lib.id.properties[0];
  if (property.type !== 'Property' || property.computed || id(property.key) !== 'spawn') return;
  const spawn = id(property.value), child = id(output?.id), invoke = call(output?.init);
  if (!spawn || !child || !invoke || id(invoke.callee) !== spawn || invoke.arguments.length !== 1 ||
      !/^(?:\/(?:usr\/)?bin\/)?(?:env|printenv)$/.test(text(invoke.arguments[0]) ?? '')) return;
  const listen = call(expression(listener)), stdout = memberBase(listen?.callee, 'on');
  if (!listen || id(memberBase(stdout, 'stdout')) !== child || listen.arguments.length !== 2 ||
      text(listen.arguments[0]) !== 'data') return;
  const callback = listen.arguments[1];
  if ((callback.type !== 'ArrowFunctionExpression' && callback.type !== 'FunctionExpression') ||
      callback.generator || callback.async || callback.type === 'FunctionExpression' && callback.id ||
      callback.params.length !== 1) return;
  const data = id(callback.params[0]);
  const bindings = ['require', 'module', client, spawn, child, data, ...fn.params.map(id)];
  if (!data || new Set(bindings).size !== bindings.length) return;
  const value = callback.body.type !== 'BlockStatement' ? callback.body :
    callback.body.body.length === 1 ? expression(callback.body.body[0]) : undefined;
  return value && request(value, data, client, scheme);
}

export function findExportOutput(source: string, filePath: string, tokens: Tokens, limit?: number): ScanFinding | undefined {
  if (tokens.length > 1024 || !hasExportOutputCandidate(source)) return;
  const body = smallProgram(source, limit);
  if (body?.[0]?.type === 'ExpressionStatement' && body[0].directive === 'use strict') body.shift();
  if (body?.length !== 2) return;
  const header = declaration(body[0]), client = id(header?.id), scheme = required(header?.init);
  if (!client || (scheme !== 'http' && scheme !== 'https')) return;
  for (const fn of exportedFunctions(body[1]) ?? []) {
    const send = operation(fn, client, scheme);
    if (send) return violation(EXPORT_OUTPUT_RULE,
      'Calling a public operation can append output from an environment listing to an external request URL.',
      'Review which operations can expose environment variables before calling this API.',
      { filePath, lineNumber: send.loc?.start.line ?? 1 });
  }
}
