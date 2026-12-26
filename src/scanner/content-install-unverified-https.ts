import type { AnyNode } from 'acorn';
import { posix } from 'node:path';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { externalHost } from './content-startup-host-disclosure.js';
import { call, declaration, expression, fixedString as text, identifier as id, memberBase,
  properties, required, smallProgram } from './small-commonjs.js';

export const INSTALL_UNVERIFIED_HTTPS_RULE = rule('install-unverified-https',
  'Installation disables HTTPS certificate checks and sets a different Host header',
  Level.High, Kind.InstallScript,
  'A direct install script disables HTTPS certificate verification and sets a Host header that differs from the request’s destination hostname.');

const excluded = /(?:^|[/.])(?:__tests__|tests?|specs?|fixtures?|examples?|demos?|docs?|samples?|node_modules)[/.]/i;
const command = /^[ \t]*node[ \t]+(?:\.\/)?((?:[\w-]+\/)*[\w][\w.-]*\.c?js)(?:[ \t]*\|\|[ \t]*(?:true|exit[ \t]+0))?[ \t]*$/;

/** This recognizes a leading, unconditional Node invocation without preloads or additional arguments. */
export function httpsInstallEntry(script: string, root: string): string | undefined {
  if (script.length > 512 || /[^\x20-\x7e\t]/.test(script)) return;
  const path = command.exec(script)?.[1];
  if (path && !path.startsWith('-') && !excluded.test(path)) return posix.join(root, path);
}

const nonPublic = /(?:^|\.)(?:invalid|test|example|example\.(?:com|net|org)|arpa|private|onion|alt)$/i;
function dnsName(value: string | undefined): string | undefined {
  if (!value || /[^A-Za-z0-9.-]/.test(value)) return;
  const name = value.replace(/\.$/, '').toLowerCase();
  if (/[a-z]$/.test(name) && externalHost(name) && !nonPublic.test(name)) return name;
}

function authority(input: AnyNode | undefined): string | undefined {
  const headers = properties(input);
  if (!headers || headers.size > 32) return;
  const seen = new Set<string>();
  let hostname: string | undefined;
  for (const [key, value] of headers) {
    const lower = key.toLowerCase(), literal = text(value);
    if (!/^[-!#$%&'*+.^_\x60|~\da-z]+$/i.test(key) || seen.has(lower) ||
        literal === undefined || /[^\x20-\x7e]/.test(literal)) return;
    seen.add(lower);
    if (lower !== 'host') continue;
    const match = /^([^:]+)(?::([1-9]\d{0,4}))?$/.exec(literal);
    if (!match || match[2] && Number(match[2]) > 65535) return;
    hostname = dnsName(match[1]);
  }
  return hostname;
}

// Allow only fixed request options. A custom agent, lookup function, socket path or
// spread could override the connection or its authentication settings.
const allowed = new Set(['host', 'hostname', 'method', 'port', 'path', 'headers', 'rejectUnauthorized']);
function mismatchedHost(input: AnyNode | null | undefined): boolean {
  const fields = properties(input);
  if (!fields || fields.has('host') === fields.has('hostname') || [...fields.keys()].some(key => !allowed.has(key))) return false;
  const verify = fields.get('rejectUnauthorized'), port = fields.get('port');
  if (verify?.type !== 'Literal' || verify.value !== false) return false;
  if (port && (port.type !== 'Literal' || typeof port.value !== 'number' && typeof port.value !== 'string' ||
      !/^[1-9]\d{0,4}$/.test(String(port.value)) || Number(port.value) > 65535)) return false;
  if (fields.has('method') && !/^(?:GET|HEAD|POST|PUT|PATCH|OPTIONS|DELETE)$/i.test(text(fields.get('method')) ?? '')) return false;
  if (fields.has('path') && !/^\/[!-~]*$/.test(text(fields.get('path')) ?? '')) return false;
  const destination = dnsName(text(fields.get('hostname') ?? fields.get('host')));
  const host = authority(fields.get('headers'));
  return !!destination && !!host && destination !== host;
}

function callback(node: AnyNode) {
  return (node.type === 'ArrowFunctionExpression' || node.type === 'FunctionExpression') &&
    !node.generator && node.params.every(p => p.type === 'Identifier');
}
function binding(node: AnyNode | undefined) {
  const d = node?.type === 'VariableDeclaration' && node.kind === 'const' ? declaration(node) : undefined;
  const name = id(d?.id);
  if (name && name !== 'require' && d?.init) return { name, init: d.init };
}

const events = new Set(['error', 'response', 'close', 'finish', 'socket', 'timeout', 'abort']);

/** Follow a closed path to request.end() or get(), which ends its own request.
 * Callback bodies are never used to establish the finding. */
function requestLine(source: string, limit?: number): number | undefined {
  const body = smallProgram(source, limit);
  if (!body?.length) return;
  if (body[0].type === 'ExpressionStatement' && body[0].directive === 'use strict') body.shift();
  const last = body.at(-1);
  if (last?.type === 'TryStatement') {
    if (!last.handler || last.finalizer || last.handler.param && !id(last.handler.param) ||
        last.handler.body.body.some(s => s.type !== 'ExpressionStatement') || !last.block.body.length) return;
    body.pop();
    body.push(...last.block.body);
  }
  const client = binding(body.shift());
  if (!client || required(client.init) !== 'https') return;
  const first = binding(body[0]), options = first?.init.type === 'ObjectExpression' ? first : undefined;
  if (options) body.shift();
  const row = body.shift(), handle = binding(row);
  if (options?.name === client.name || handle && (handle.name === client.name || handle.name === options?.name)) return;
  const request = call(handle?.init ?? expression(row));
  if (!request || request.arguments.length < 1 ||
      request.arguments.length > 2 || request.arguments[1] && !callback(request.arguments[1])) return;
  const [input] = request.arguments;
  if (options && id(input) !== options.name || !mismatchedHost(options?.init ?? input)) return;
  if (id(memberBase(request.callee, 'request')) === client.name) {
    const end = call(expression(body.pop()));
    if (!handle || !end || id(memberBase(end.callee, 'end')) !== handle.name || end.arguments.length) return;
  } else if (id(memberBase(request.callee, 'get')) !== client.name) return;
  if (body.length > 4) return;
  for (const row of body) {
    const listener = call(expression(row));
    if (!handle || !listener || !['on', 'once'].some(method => id(memberBase(listener.callee, method)) === handle.name) ||
        listener.arguments.length !== 2 || !events.has(text(listener.arguments[0]) ?? '') || !callback(listener.arguments[1])) return;
  }
  return request.loc?.start.line;
}

export function findUnverifiedHttps(source: string, filePath: string, limit?: number): ScanFinding | undefined {
  const lineNumber = requestLine(source, limit);
  if (lineNumber) return violation(INSTALL_UNVERIFIED_HTTPS_RULE, INSTALL_UNVERIFIED_HTTPS_RULE.description,
    'Verify the purpose of both hostnames and restore certificate verification before installation.',
    { filePath, lineNumber, startupPath: [filePath] });
}
