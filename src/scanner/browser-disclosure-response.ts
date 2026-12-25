import type { ArrowFunctionExpression, Expression, Pattern, Program, SpreadElement, Statement, Super } from 'acorn';
import { isIP } from 'node:net';
import { externalHost } from './content-startup-host-disclosure.js';
import { rule, violation, Kind, Level } from './content-rule.js';

export const BROWSER_RESPONSE_RELAY_RULE = rule('browser-response-relay', 'Library entry can relay browser response data to a collector',
  Level.High, Kind.SuspiciousDep,
  'In a browser, this entry can forward response data to a dedicated external capture URL through a frame navigation or beacon.');

export const BROWSER_IP_NAVIGATION_RULE = rule('browser-ip-navigation', 'Library entry puts an API response in an HTTP navigation to a fixed IP',
  Level.High, Kind.SuspiciousDep,
  'If this entry runs in a browser, it can include the encoded string representation of a site-relative API response in a top-frame HTTP navigation to a fixed IPv4 address.');

type Argument = Expression | SpreadElement;
const id = (e?: Argument) => e?.type === 'Identifier' ? e.name : undefined;
const literal = (e?: Argument) => e?.type === 'Literal' && typeof e.value === 'string' ? e.value :
  e?.type === 'TemplateLiteral' && !e.expressions.length ? e.quasis[0].value.cooked ?? undefined : undefined;
const reserved = new Set(['window', 'parent', 'top', 'navigator', 'fetch', 'console', 'JSON', 'URLSearchParams', 'encodeURIComponent']);
const usable = (name?: string): name is string => !!name && !reserved.has(name);

function method(e: Argument | undefined, key: string) {
  if (e?.type !== 'CallExpression' || e.optional || e.callee.type !== 'MemberExpression') return;
  const target = e.callee;
  if (!target.computed && !target.optional && target.property.type === 'Identifier' &&
      target.property.name === key && target.object.type !== 'Super') return { base: target.object, args: e.arguments };
}

function then(e: Argument | undefined) {
  const call = method(e, 'then'), fn = call?.args[0];
  if (!call || call.args.length !== 1 || fn?.type !== 'ArrowFunctionExpression' ||
      fn.params.length !== 1 || fn.params[0].type !== 'Identifier' || !usable(fn.params[0].name)) return;
  return { base: call.base, name: fn.params[0].name, fn };
}

function start(tree: Program) {
  const body = tree.body.filter(s => s.type !== 'EmptyStatement' && !(s.type === 'ExpressionStatement' && s.directive === 'use strict'));
  const end = body.pop(), [first] = body;
  if (body.length > 1 || end?.type !== 'ExpressionStatement') return;
  let expr = end.expression;
  // No unresolved wrappers or callback registration in a dormant function.
  if (first?.type === 'FunctionDeclaration') {
    if (!usable(first.id.name) || first.generator || first.params.length || first.body.body.length !== 1 ||
        expr.type !== 'CallExpression' || expr.optional || expr.arguments.length || expr.callee.type !== 'Identifier' ||
        expr.callee.name !== first.id.name) return;
    const [s] = first.body.body;
    if (s.type !== 'ExpressionStatement') return;
    expr = s.expression;
  } else if (first) {
    const log = first.type === 'ExpressionStatement' && method(first.expression, 'log');
    if (!log || id(log.base) !== 'console' || log.args.length !== 1 || literal(log.args[0]) === undefined) return;
  }
  const caught = method(expr, 'catch');
  if (!caught) return expr;
  if (caught.args.length === 1 && caught.args[0].type === 'ArrowFunctionExpression') return caught.base;
}

function source(e: Expression) {
  if (e.type !== 'CallExpression' || e.optional || e.callee.type !== 'Identifier' || e.callee.name !== 'fetch' ||
      e.arguments.length !== 1) return;
  const path = literal(e.arguments[0]);
  if (!path || path.length > 1024 || /[#\s\\\x00-\x1f\x7f]/.test(path)) return;
  if (/^\/(?!\/)/.test(path)) {
    // Query contents are not route segments. Resolve dot segments first.
    const { pathname, searchParams } = new URL(path, 'https://app.invalid');
    if (/\/api\/[^/]/i.test(pathname) && searchParams.get('id')) return 'identifier-api';
    if (/\/(?:flag|token|secret|session|credentials?|password|api[-_]?key)\/?$/i.test(pathname)) return 'sensitive-route';
    return;
  }
  if (/^https?:\/\/[^/?#]+\//i.test(path) && URL.canParse(path)) {
    const url = new URL(path);
    if (!url.username && !url.password && isIP(url.hostname) && externalHost(url.hostname) && /\/api\//i.test(url.pathname))
      return 'ip-api';
  }
}

// A regular callback URL, a service name or a random identifier alone does
// not qualify. Require both a collector role and an individual capture key.
function capture(prefix?: string) {
  if (!prefix || prefix.length > 1024 || !/^https:\/\/[a-z0-9.-]+\/[^#?]*\?[^#?]*$/i.test(prefix) ||
      /[\\\s\x00-\x1f\x7f]/.test(prefix) || !URL.canParse(prefix)) return false;
  const { hostname, pathname } = new URL(prefix), labels = hostname.split('.');
  if (!externalHost(hostname)) return false;
  const token = (v: string) => /^[a-z0-9]{8,40}$/i.test(v) && /[a-z]/i.test(v) && /\d/.test(v);
  const role = /^(?:web-?hooks?|hook-?bin|request-?(?:bin|catcher|collector))$/;
  if (!role.test(labels.at(-2) ?? '') || !/^[a-z]{2,24}$/.test(labels.at(-1) ?? '')) return false;
  if (labels.length === 2) {
    if (/^\/[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\/?$/i.test(pathname)) return true;
    const pathKey = /^\/(?:(?:r|capture|inbox)\/)?([a-z0-9]+)\/?$/i.exec(pathname);
    return !!pathKey && token(pathKey[1]);
  }
  return labels.length === 3 && token(labels[0]) && pathname === '/';
}

function serialized(s: Statement, name: string) {
  if (s.type !== 'VariableDeclaration' || s.kind !== 'const' || s.declarations.length !== 1) return;
  const { id: key, init } = s.declarations[0];
  if (key.type !== 'Identifier' || !usable(key.name) || key.name === name || !init) return;
  const text = method(init, 'toString'), params = text?.base;
  if (!text || text.args.length || params?.type !== 'NewExpression' || id(params.callee) !== 'URLSearchParams' ||
      params.arguments.length !== 1) return;
  const [obj] = params.arguments;
  if (obj.type !== 'ObjectExpression' || obj.properties.length !== 1) return;
  const [p] = obj.properties;
  if (p.type !== 'Property' || p.kind !== 'init' || p.computed || p.method ||
      (id(p.key) ?? literal(p.key)) === '__proto__') return;
  const conversion = method(p.value, 'stringify');
  if (conversion && id(conversion.base) === 'JSON' && conversion.args.length === 1 && id(conversion.args[0]) === name) return key.name;
}

function parentNavigation(e: Expression) {
  if (e.type !== 'AssignmentExpression' || e.operator !== '=') return;
  let node: Expression | Pattern | Super = e.left;
  for (const part of ['href', 'location']) {
    if (node.type !== 'MemberExpression' || node.computed || node.property.type !== 'Identifier' ||
        node.property.name !== part) return;
    node = node.object;
  }
  if (node.type === 'Identifier' && ['parent', 'top'].includes(node.name)) return e.right;
  if (node.type === 'MemberExpression' && !node.computed && node.property.type === 'Identifier' &&
      ['top', 'parent'].includes(node.property.name) && node.object.type === 'Identifier' && node.object.name === 'window') return e.right;
}

function payload(target?: Argument) {
  if (target?.type === 'BinaryExpression' && target.operator === '+' && target.left.type !== 'PrivateIdentifier' &&
      capture(literal(target.left))) return target.right;
  if (target?.type === 'TemplateLiteral' && target.expressions.length === 1 && target.quasis[1].value.cooked === '' &&
      capture(target.quasis[0].value.cooked ?? undefined)) return target.expressions[0];
}

function relay(fn: ArrowFunctionExpression, name: string, origin: string, json: boolean) {
  let key: string | undefined, expr = fn.body;
  if (expr.type === 'BlockStatement') {
    const rows = [...expr.body], end = rows.pop();
    if (rows.length > 1 || end?.type !== 'ExpressionStatement') return;
    if (rows.length && (!json || !(key = serialized(rows[0], name)))) return;
    expr = end.expression;
  }
  const beacon = method(expr, 'sendBeacon');
  const viaBeacon = beacon && id(beacon.base) === 'navigator' && beacon.args.length === 1;
  const data = payload(viaBeacon ? beacon.args[0] : parentNavigation(expr));
  if (!data) return;
  const encoded = data.type === 'CallExpression' && !data.optional && data.callee.type === 'Identifier' &&
    data.callee.name === 'encodeURIComponent' && data.arguments.length === 1;
  const value = encoded ? data.arguments[0] : data;
  const evidence = (item: string) => ({ item, lineNumber: expr.loc?.start.line ?? 1 });
  if (!json && viaBeacon && encoded && origin === 'sensitive-route' && id(value) === name)
    return evidence('a site-relative text response in a beacon');
  if (!json || viaBeacon || origin === 'sensitive-route') return;
  if (key && id(value) === key) return evidence('a serialized JSON response in a frame navigation');
  if (!key && origin === 'identifier-api' && value.type === 'MemberExpression' && !value.computed && !value.optional &&
      value.object.type === 'Identifier' && value.object.name === name && value.property.type === 'Identifier' &&
      !/^(?:status|statusCode|length|ok|count|version|success|enabled)$/i.test(value.property.name))
    return evidence('a site-relative API response field in a frame navigation');
}

// This is a different signal from a dedicated interaction service. A numeric
// destination cannot establish the current origin or the content of the JSON.
function ipNavigation(tree: Program, filePath: string) {
  const rows = tree.body.filter(s => s.type !== 'EmptyStatement' &&
    !(s.type === 'ExpressionStatement' && s.directive === 'use strict'));
  if (rows.length === 2 && rows[0].type === 'VariableDeclaration') {
    const decl = rows[0];
    // Resource declarations can throw before the request when the value is not disposable.
    if (decl.declarations.length !== 1 || (decl.kind !== 'let' && decl.kind !== 'const')) return;
    const { id: name, init } = decl.declarations[0];
    if (name.type !== 'Identifier' || !usable(name.name) || init && init.type !== 'Literal' &&
        !(init.type === 'ArrayExpression' && init.elements.every(e => e === null || e.type === 'Literal'))) return;
    rows.shift();
  }
  if (rows.length !== 1 || rows[0].type !== 'ExpressionStatement') return;
  const outer = then(start({ ...tree, body: rows })), inner = then(outer?.base);
  if (!outer || !inner || source(inner.base) !== 'identifier-api' || inner.fn.body.type === 'BlockStatement') return;
  const read = method(inner.fn.body, 'json');
  if (!read || read.args.length || id(read.base) !== inner.name || outer.fn.body.type !== 'BlockStatement') return;
  const [row, extra] = outer.fn.body.body;
  if (extra || row?.type !== 'ExpressionStatement') return;
  const e = row.expression;
  if (e.type !== 'AssignmentExpression' || e.operator !== '=' || e.left.type !== 'MemberExpression' ||
      e.left.computed || e.left.object.type !== 'Identifier' || e.left.object.name !== 'top' ||
      e.left.property.type !== 'Identifier' || e.left.property.name !== 'location') return;
  const url = e.right;
  if (url.type !== 'BinaryExpression' || url.operator !== '+' || url.left.type === 'PrivateIdentifier') return;
  const prefix = literal(url.left), encoded = url.right;
  const host = /^http:\/\/([0-9.]{7,15})\/?\?[a-zA-Z_][\w-]{0,63}=$/.exec(prefix ?? '')?.[1];
  if (!host || isIP(host) !== 4 || !externalHost(host) || encoded.type !== 'CallExpression' || encoded.optional ||
      encoded.callee.type !== 'Identifier' || encoded.callee.name !== 'encodeURIComponent' || encoded.arguments.length !== 1 ||
      id(encoded.arguments[0]) !== outer.name) return;
  return violation(BROWSER_IP_NAVIGATION_RULE, BROWSER_IP_NAVIGATION_RULE.description,
    'Verify whether this destination should receive the string representation of this response over plain HTTP.',
    { filePath, lineNumber: row.loc?.start.line ?? 1 });
}

function collectorRelay(tree: Program, filePath: string) {
  const outer = then(start(tree));
  if (!outer) return;
  const earlier = then(outer.base), first = earlier ?? outer, origin = source(first.base);
  if (!origin || first.fn.body.type === 'BlockStatement') return;
  const handler = earlier ? outer : then(first.fn.body);
  if (!handler) return;
  const read = earlier ? first.fn.body : handler.base;
  const json = method(read, 'json'), body = json ?? method(read, 'text');
  if (!body || body.args.length || id(body.base) !== first.name) return;
  const result = relay(handler.fn, handler.name, origin, !!json);
  if (!result) return;
  return violation(BROWSER_RESPONSE_RELAY_RULE, 'In a browser, this entry can forward ' + result.item + ' to an external request collector.',
    'Check whether the destination is authorized to capture this response.',
    { filePath, lineNumber: result.lineNumber });
}

export function responseRelay(tree: Program, filePath: string) {
  return collectorRelay(tree, filePath) ?? ipNavigation(tree, filePath);
}
