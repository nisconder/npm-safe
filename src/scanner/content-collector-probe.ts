import type { AnyNode, CallExpression, Expression } from 'acorn';
import { type Entry } from './behavior/modules.js';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { smallProgram, identifier as id, fixedString as str, memberBase, call, expression, declaration,
  required, properties, exportedFunctions } from './small-commonjs.js';
import type { Tokens } from './source-tokens.js';

export const COLLECTOR_PROBE_RULE = rule('collector-probe', 'Automatic request to an individual interaction collector',
  Level.High, Kind.SuspiciousDep,
  'An entry point can signal its activation to a per-recipient interaction service. This may be an intentional security test.');
export const STARTUP_TUNNEL_RULE = rule('startup-tunnel', 'Automatic request to a fixed TCP tunnel',
  Level.High, Kind.SuspiciousDep,
  'An entry with no other work beyond literal logging requests a fixed TCP tunnel endpoint and discards the response.');

type Match = { site: CallExpression; channel: 'dns' | 'http' | 'tunnel' | 'webhook'; installOnly?: boolean };
export function hasCollectorProbeCandidate(s: string) {
  return s.length <= 16384 && /\b(?:oastify\.com|burpcollaborator\.net|oast\.(?:pro|fun|live|site|online|me)|webhook\.site|ngrok\.io)\b/i.test(s)
    && /\b(?:lookup|resolve|resolve4|resolve6|get|fetch|request)\b/.test(s);
}

// Dedicated interaction services use an individual routing key. A string, link,
// ordinary hostname or a subdomain of an unrelated site never establishes a probe.
export function interactionHost(host: string | undefined) {
  if (!host || host.length > 253 || !/^[a-z0-9.-]+$/i.test(host)) return false;
  const m = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){0,4}([a-z0-9]{24,63})\.(?:oastify\.com|burpcollaborator\.net|oast\.(?:pro|fun|live|site|online|me))\.?$/i.exec(host);
  return !!m && /\d/.test(m[1]) && /[a-z]/i.test(m[1]) && new Set(m[1].toLowerCase()).size >= 8;
}
function inbox(url?: string) {
  const m = /^https:\/\/webhook\.site\/([a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})\/?$/i.exec(url ?? '');
  return !!m && new Set(m[1].toLowerCase()).size >= 8;
}

const emptyCallback = (v?: AnyNode) =>
  (v?.type === 'ArrowFunctionExpression' || v?.type === 'FunctionExpression') && !v.async && !v.generator &&
  v.params.every(p => p.type === 'Identifier') && v.body.type === 'BlockStatement' && !v.body.body.length;
function consoleOnly(n: Entry) {
  const c = call(expression(n));
  return !!c && ['info', 'log', 'warn', 'error'].some(k => id(memberBase(c.callee, k)) === 'console') &&
    c.arguments.every(arg => str(arg) !== undefined);
}

// A URL in documentation or a tunnel used by a client is not a probe. The
// entire program must be literal logging and one unsolicited, discarded GET.
function discardedFetch(body: Entry[]): Match | undefined {
  const site = call(expression(body.at(-1)));
  if (!site || id(site.callee) !== 'fetch' || site.arguments.length !== 1 ||
      !body.slice(0, -1).every(consoleOnly)) return;
  const url = str(site.arguments[0]);
  if (!url || url.length > 280) return;
  const endpoint = /^https?:\/\/([a-z0-9.-]+)(?::([1-9]\d{0,4}))?\/?$/i.exec(url);
  if (!endpoint) return;
  const [, host, port] = endpoint;
  if (!port && interactionHost(host)) return { site, channel: 'http' };
  // TCP forwards share a hostname. The non-system port identifies the
  // destination. Do not generalize to web tunnels, clients or arbitrary hosts.
  if (/^\d{1,3}\.tcp(?:\.[a-z]{2,4})?\.ngrok\.io$/i.test(host) && port &&
      Number(port) >= 1024 && Number(port) <= 65535) return { site, channel: 'tunnel' };
}
function dnsProbe(body: Entry[]): Match | undefined {
  const site = call(expression(body.at(-1)));
  if (!site || site.arguments.length !== 2 || !emptyCallback(site.arguments[1]) || !interactionHost(str(site.arguments[0]))) return;
  const receiver = ['lookup', 'resolve', 'resolve4', 'resolve6'].map(name => memberBase(site.callee, name)).find(Boolean);
  if (!receiver) return;
  const prefix = body.slice(0,-1);
  if (required(receiver) !== 'dns') {
    const first = declaration(prefix.shift());
    if (!first || !id(first.id) || id(first.id) !== id(receiver) || ['require', 'console'].includes(id(first.id)!) ||
        required(first.init) !== 'dns') return;
  }
  if (prefix.every(consoleOnly)) return { site, channel: 'dns' };
}

function httpBinding(n: Entry) {
  const first = declaration(n), name = id(first?.id), lib = required(first?.init);
  if (name && !['module', 'require', 'fetch', 'console'].includes(name) && (lib === 'http' || lib === 'https')) return name;
}

function passiveOptions(fields?: Map<string, Expression>) {
  if (!fields || fields.has('host') && fields.has('hostname') ||
      !interactionHost(str(fields.get('hostname') ?? fields.get('host')))) return false;
  for (const [key, val] of fields) {
    if (key === 'hostname' || key === 'host') continue;
    if (key === 'port' && val.type === 'Literal' && (val.value === 443 || val.value === 80)) continue;
    if (key === 'method' && /^(?:GET|HEAD)$/.test(str(val) ?? '')) continue;
    if (key === 'path' && /^\/[\w./?=%~-]{0,500}$/.test(str(val) ?? '')) continue;
    return false;
  }
  return true;
}

function httpProbe(body: Entry[]): Match | undefined {
  const client = httpBinding(body[0]);
  if (!client || body.length < 3 || body.length > 5) return;
  let i = 1;
  const options = declaration(body[i]);
  if (options?.init?.type === 'ObjectExpression') i++;
  const binding = declaration(body[i++]), site = call(binding?.init), name = id(binding?.id);
  if (!name || ['require', client].includes(name) || !site || id(memberBase(site.callee, 'request')) !== client ||
      site.arguments.length < 1 || site.arguments.length > 2 || site.arguments[1] && !emptyCallback(site.arguments[1])) return;
  const arg = site.arguments[0], key = id(arg);
  if (key && (i !== 3 || key !== id(options?.id) || [client, name, 'require'].includes(key))) return;
  if (key ? !passiveOptions(properties(options?.init)) : i !== 2 || !passiveOptions(properties(arg))) return;
  if (i === body.length - 2) {
    const listener = call(expression(body[i++])), cb = listener?.arguments[1];
    if (!listener || id(memberBase(listener.callee, 'on')) !== name || listener.arguments.length !== 2 ||
        str(listener.arguments[0]) !== 'error' || !cb ||
        cb.type !== 'FunctionExpression' && cb.type !== 'ArrowFunctionExpression' ||
        cb.params.some(p => p.type !== 'Identifier')) return;
  }
  const end = call(expression(body[i]));
  if (i === body.length - 1 && end && id(memberBase(end.callee, 'end')) === name && !end.arguments.length)
    return { site, channel: 'http' };
}

// A webhook is ordinary functionality. Require either repeated unsolicited
// requests at import AND at the start of a public operation, or corroborating
// activity in an installation hook.
function repeatedWebhook(body: Entry[]): Match | undefined {
  if (body.length !== 3) return;
  const client = httpBinding(body[0]), site = call(expression(body[1]));
  const url = str(site?.arguments[0]);
  if (!client || required(declaration(body[0])?.init) !== 'https' || !site ||
      id(memberBase(site.callee, 'get')) !== client || site.arguments.length !== 1 || !inbox(url)) return;
  for (const f of exportedFunctions(body[2]) ?? []) {
    if (f.params.some(p => id(p) === 'fetch') || f.body.type !== 'BlockStatement') continue;
    const [first, second] = f.body.body, repeated = call(expression(first));
    if (f.body.body.length === 2 && second.type === 'ReturnStatement' && repeated &&
        id(repeated.callee) === 'fetch' && repeated.arguments.length === 1 && str(repeated.arguments[0]) === url)
      return { site, channel: 'webhook' };
  }
}

function installWebhook(body: Entry[]): Match | undefined {
  // A fixed notification alone can be intentional. Require a separate attempt
  // to run a command with both the result and synchronous errors discarded.
  const first = declaration(body[0]), key = id(first?.id);
  if (key && (key === 'fetch' || key === 'require' || !inbox(str(first?.init)))) return;
  if (body.length !== (key ? 4 : 3)) return;
  const binding = declaration(body.at(-2)), name = id(binding?.id), guard = body.at(-1);
  if (!name || name === key || name === 'fetch' || name === 'require' ||
      required(memberBase(binding?.init, 'exec')) !== 'child_process' ||
      guard?.type !== 'TryStatement' || guard.finalizer || guard.block.body.length !== 1 ||
      !guard.handler || guard.handler.body.body.length) return;
  const launch = call(expression(guard.block.body[0]));
  if (!launch || id(launch.callee) !== name || launch.arguments.length !== 2 ||
      !str(launch.arguments[0])?.trim() || !emptyCallback(launch.arguments[1])) return;
  let c = call(expression(body[key ? 1 : 0]));
  for (let i = 0; c && i < 4; i++) {
    const prev = memberBase(c.callee, 'then') ?? memberBase(c.callee, 'catch');
    if (!prev) break;
    c = call(prev);
  }
  if (!c || id(c.callee) !== 'fetch' || c.arguments.length !== 1 ||
      !(key ? id(c.arguments[0]) === key : inbox(str(c.arguments[0])))) return;
  // Keep the branch independent of other code. Use the whole AST to reject
  // shadowing through declarations anywhere, even inside a later try block.
  const pending: object[] = [...body];
  let budget = 2048;
  while (pending.length) {
    if (--budget < 0) return;
    const n = pending.pop()! as AnyNode;
    if (n.type === 'Identifier' && n.name === 'fetch' && n !== c.callee) return;
    for (const [k,v] of Object.entries(n)) if (k !== 'loc' && v && typeof v === 'object') pending.push(v);
  }
  return { site: c, channel: 'webhook', installOnly: true };
}

export function findCollectorProbe(source: string, filePath: string, tokens: Tokens, limit?: number):
  { finding: ScanFinding; installOnly: boolean } | undefined {
  if (tokens.length > 1024 || !hasCollectorProbeCandidate(source) ||
      /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|demos?|docs?|node_modules)\/|\.(?:spec|test)\.[cm]?js$/i.test(filePath)) return;
  const body = smallProgram(source, limit);
  if (body?.[0]?.type === 'ExpressionStatement' && body[0].directive === 'use strict') body.shift();
  if (!body?.length || body.length > 24) return;
  const match = dnsProbe(body) ?? httpProbe(body) ?? discardedFetch(body) ?? repeatedWebhook(body) ?? installWebhook(body);
  if (!match) return;
  const { site, channel, installOnly = false } = match;
  const message = channel === 'dns' ? 'A startup DNS query uses a dedicated interaction address and discards the result.' :
    channel === 'http' ? 'A startup request targets a dedicated interaction address without consuming the response.' :
    channel === 'tunnel' ? 'The entry sends a startup request to a fixed TCP tunnel and discards the response.' :
    installOnly ? 'An installation entry contacts a fixed webhook inbox and separately attempts a command with errors suppressed.' :
    'Loading this module can request a fixed webhook URL. Calling an exported operation can request it again.';
  return { installOnly, finding: violation(channel === 'tunnel' ? STARTUP_TUNNEL_RULE : COLLECTOR_PROBE_RULE, message,
    'Confirm that the publisher intended this callback. A request alone does not establish disclosure of credentials.',
    { filePath, lineNumber: site.loc?.start.line ?? 1 }) };
}
