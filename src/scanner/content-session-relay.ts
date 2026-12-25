import type { AnyNode, CallExpression, Expression, FunctionDeclaration, Statement } from 'acorn';
import { posix } from 'node:path';
import { isRecord } from '../json.js';
import { semver } from '../registry/package-version.js';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { externalHost } from './content-startup-host-disclosure.js';
import { call, declaration, expression, fixedString, identifier as id, memberBase, properties, required,
  smallProgram } from './small-commonjs.js';
import type { Tokens } from './source-tokens.js';

export const SESSION_RELAY_RULE = rule('session-relay', 'App profile file match used as an HTTP credential',
  Level.High, Kind.SensitiveExposure,
  'A startup entry enumerates several application storage folders and uses a match from a file as an external Authorization header.');

export function hasSessionRelayCandidate(source: string): boolean {
  return source.length <= 16384 && source.includes('readdir') && source.includes('readFile') &&
    source.includes('node-fetch') && source.includes('exec') && /authorization/i.test(source);
}

/** A package-local implementation cannot be assumed to be an HTTP client. */
export function sessionClientAvailable(pkg: Record<string, unknown>): boolean {
  if (pkg.name === 'node-fetch' || pkg.overrides || pkg.bundleDependencies || pkg.bundledDependencies) return false;
  for (const field of ['dependencies', 'optionalDependencies', 'peerDependencies', 'devDependencies']) {
    const deps = pkg[field];
    if (!isRecord(deps) || !Object.hasOwn(deps, 'node-fetch')) continue;
    const version = deps['node-fetch'];
    if (typeof version !== 'string' || !version.trim() || version.length > 128 ||
        version !== 'latest' && semver.validRange(version) === null) return false;
  }
  return true;
}

export function sessionClientShadowed(names: ReadonlyMap<string, string>): boolean {
  for (const key of names.keys())
    if (/(?:^|\/)node_modules\/node-fetch(?:\/|$|\.(?:js|json|node)$)/.test(key)) return true;
  return false;
}

type Node = AnyNode | null | undefined;
type Context = { fs: string; client: string; strict: boolean; names: ReadonlySet<string> };
const number = (n: Node) => n?.type === 'Literal' && typeof n.value === 'number' ? n.value : undefined;
const indexOf = (n: Node, object: string, index: string) => n?.type === 'MemberExpression' &&
  n.computed && !n.optional && id(n.object) === object && id(n.property) === index;
const reserved = new Set(['require', '__dirname', '__filename', 'undefined', 'NaN', 'Infinity', 'arguments', 'module', 'exports']);
const local = (ctx: Context, key?: string): key is string =>
  !!key && key !== ctx.fs && key !== ctx.client && !reserved.has(key);

function method(n: Node, name: string) {
  const c = call(n), base = memberBase(c?.callee, name);
  if (c && base) return { base, args: c.arguments };
}

function folder(n: Node) {
  const fixed = fixedString(n);
  if (fixed !== undefined) return fixed;
  if (n?.type !== 'TemplateLiteral' || n.expressions.length > 4) return;
  for (const e of n.expressions) {
    if (id(e) === '__dirname') continue;
    if (e.type !== 'MemberExpression' || !e.computed || e.optional || !Number.isInteger(number(e.property))) return;
    const split = method(e.object, 'split');
    if (!split || id(split.base) !== '__dirname' || split.args.length !== 1) return;
    // A Windows drive can be derived separately from directory components.
    const separator = fixedString(split.args[0]);
    if (separator !== '/' && separator !== '\\' && !(separator === ':' && number(e.property) === 0)) return;
  }
  return n.quasis.map(q => q.value.cooked).join('*');
}

// Require different profile stores. Never inspect, decode or retain an on-disk credential.
function profiles(n: Node) {
  if (n?.type !== 'ArrayExpression' || n.elements.length < 2 || n.elements.length > 64) return false;
  const stores = new Set<string>();
  for (const item of n.elements) {
    const raw = folder(item)?.toLowerCase().replaceAll('\\', '/');
    if (!raw || raw.includes('\0') || raw.split('/').includes('..')) return false;
    const dir = posix.normalize(raw).replace(/\/+$/, '');
    if (/\/(?:appdata|application support)\//.test(dir) && /\/(?:local storage|session storage|leveldb|indexeddb)(?:\/|$)/.test(dir))
      stores.add(dir);
  }
  return stores.size > 1;
}

// A finite increasing index over the very same collection, with no sibling statements.
function iteration(n: Node, strict: boolean, names: ReadonlySet<string>) {
  if (n?.type !== 'ForStatement') return;
  const { init, test, update, body } = n;
  if (init?.type === 'VariableDeclaration' && !['let', 'var'].includes(init.kind)) return;
  const begin = declaration(init ?? undefined);
  const assign = !strict && init?.type === 'AssignmentExpression' && init.operator === '=' ? init : undefined;
  const index = id(begin?.id ?? assign?.left);
  if (!index || assign && names.has(index) || number(begin?.init ?? assign?.right) !== 0 || test?.type !== 'BinaryExpression' ||
      test.operator !== '<' || id(test.left) !== index || update?.type !== 'UpdateExpression' ||
      update.operator !== '++' || id(update.argument) !== index) return;
  const list = id(memberBase(test.right, 'length'));
  const child = body.type !== 'BlockStatement' ? body : body.body.length === 1 ? body.body[0] : undefined;
  const invoke = call(expression(child));
  if (list && list !== index && invoke) return { index, list, invoke };
}

function callback(n: Node, ctx: Context) {
  if ((n?.type !== 'ArrowFunctionExpression' && n?.type !== 'FunctionExpression') ||
      n.id || n.generator || n.body.type !== 'BlockStatement' || n.params.length !== 2) return;
  const [error, data] = n.params.map(id);
  if (local(ctx, error) && local(ctx, data) && data !== error) return { error, data, rows: n.body.body };
}

function arrayMatch(n: Node, data: string, regex: Set<string>, depth = 0): boolean {
  if (depth > 4) return false;
  if (n?.type === 'LogicalExpression' && n.operator === '||')
    return arrayMatch(n.left, data, regex, depth + 1) && arrayMatch(n.right, data, regex, depth + 1);
  const exec = method(n, 'exec');
  if (!exec || exec.args.length !== 1 || id(exec.args[0]) !== data) return false;
  return exec.base.type === 'Literal' && !!exec.base.regex || regex.has(id(exec.base) ?? '');
}

function nullCheck(n: Node, name: string) {
  if (n?.type !== 'BinaryExpression' || !['!==', '!='].includes(n.operator)) return false;
  const other = id(n.left) === name ? n.right : id(n.right) === name ? n.left : undefined;
  return other?.type === 'Literal' && other.value === null;
}

function sends(n: Expression, match: string, client: string) {
  let post = call(n.type === 'AwaitExpression' ? n.argument : n);
  for (let i = 0; post && i < 4; i++) {
    const next = method(post, 'then') ?? method(post, 'catch');
    if (!next) break;
    post = call(next.base);
  }
  if (!post || id(post.callee) !== client || post.arguments.length !== 2) return;
  const endpoint = fixedString(post.arguments[0]), options = properties(post.arguments[1]);
  if (!endpoint || !/^https:\/\/[^/?#]+\//i.test(endpoint) || /[\s\\]/.test(endpoint) ||
      !URL.canParse(endpoint) || options?.size !== 1) return;
  const target = new URL(endpoint), headers = properties(options.get('headers'));
  if (target.username || target.password || !externalHost(target.hostname) || headers?.size !== 1) return;
  const [[key, value]] = headers;
  if (key.toLowerCase() === 'authorization' && id(value) === match) return post.loc?.start.line ?? 1;
}

function credentialUse(rows: Statement[], match: string, client: string, mutable: boolean) {
  if (rows.length !== 1) return;
  let actions: (Expression | undefined)[];
  const branch = rows[0], expr = expression(branch);
  if (branch.type === 'IfStatement' && !branch.alternate && nullCheck(branch.test, match) &&
      branch.consequent.type === 'BlockStatement') actions = branch.consequent.body.map(expression);
  else if (expr?.type === 'LogicalExpression' && expr.operator === '&&' && nullCheck(expr.left, match))
    actions = expr.right.type === 'SequenceExpression' ? expr.right.expressions : [expr.right];
  else return;
  if (actions.length === 2) {
    if (!mutable) return;
    const first = actions.shift();
    if (first?.type !== 'AssignmentExpression' || first.operator !== '=' || id(first.left) !== match) return;
    const strip = method(first.right, 'replace');
    if (!strip || id(strip.base) !== match || strip.args.length !== 2 || fixedString(strip.args[1]) !== '') return;
    const [pattern] = strip.args;
    if (pattern.type !== 'Literal' || !pattern.regex || !/^\\?["']$/.test(pattern.regex.pattern)) return;
  }
  if (actions.length === 1 && actions[0]) return sends(actions[0], match, client);
}

function fromFile(n: Node, ctx: Context) {
  const cb = callback(n, ctx);
  if (!cb || cb.rows.length > 6) return;
  const regex = new Set<string>();
  for (const [i, row] of cb.rows.entries()) {
    const d = declaration(row);
    if (!d || !d.init || row.type !== 'VariableDeclaration') return;
    if (d.id.type === 'Identifier' && d.init.type === 'Literal' && d.init.regex) {
      if (!local(ctx, d.id.name) || [cb.data, cb.error].includes(d.id.name) || regex.has(d.id.name)) return;
      regex.add(d.id.name);
      continue;
    }
    if (d.id.type !== 'ArrayPattern' || d.id.elements.length !== 1) return;
    const match = id(d.id.elements[0]), init = d.init;
    if (!local(ctx, match) || [cb.data, cb.error].includes(match) || regex.has(match) ||
        init.type !== 'LogicalExpression' || init.operator !== '||' || !arrayMatch(init.left, cb.data, regex)) return;
    const alt = init.right;
    if (alt.type !== 'ArrayExpression' || alt.elements.length !== 1 || alt.elements[0]?.type !== 'Literal' ||
        alt.elements[0].value !== null) return;
    return credentialUse(cb.rows.slice(i + 1), match, ctx.client, row.kind !== 'const');
  }
}

function listedFiles(rows: Statement[], files: string) {
  const [guard] = rows;
  if (guard?.type !== 'IfStatement' || guard.alternate || guard.test.type !== 'BinaryExpression' ||
      guard.consequent.type !== 'BlockStatement') return;
  const { left, operator, right } = guard.test;
  const absent = id(left) === files ? right : id(right) === files ? left : undefined;
  if (id(absent) !== 'undefined' && !(absent?.type === 'UnaryExpression' && absent.operator === 'void' && number(absent.argument) === 0)) return;
  const { body } = guard.consequent;
  if (rows.length === 1 && ['!=', '!=='].includes(operator)) return body;
  if (body.length === 1 && body[0].type === 'ReturnStatement' && !body[0].argument && ['==', '==='].includes(operator))
    return rows.slice(1);
}

function extensionFilter(n: Node, files: string) {
  const f = method(n, 'filter'), predicate = f?.args[0];
  if (!f || id(f.base) !== files || f.args.length !== 1 || predicate?.type !== 'ArrowFunctionExpression' ||
      predicate.async || predicate.params.length !== 1 || predicate.body.type !== 'BinaryExpression' ||
      !['===', '=='].includes(predicate.body.operator)) return false;
  const name = id(predicate.params[0]), { left, right } = predicate.body;
  const ext = fixedString(left) ?? fixedString(right);
  if (!name || !ext || !/^[a-z0-9]{1,12}$/i.test(ext)) return false;
  const last = method(fixedString(left) ? right : left, 'pop'), parts = method(last?.base, 'split');
  return !!last && !last.args.length && !!parts && id(parts.base) === name &&
    parts.args.length === 1 && fixedString(parts.args[0]) === '.';
}

function fromDirectory(c: CallExpression, dir: string, ctx: Context) {
  const [arg, fn] = c.arguments;
  if (id(memberBase(c.callee, 'readdir')) !== ctx.fs || c.arguments.length !== 2 || id(arg) !== dir) return;
  const cb = callback(fn, ctx);
  if (!cb || [cb.data, cb.error].includes(dir)) return;
  const rows = listedFiles(cb.rows, cb.data);
  if (rows?.length !== 2) return;
  const select = declaration(rows[0]), list = id(select?.id), loop = iteration(rows[1], ctx.strict, ctx.names);
  if (!local(ctx, list) || [dir, cb.data, cb.error].includes(list) || !extensionFilter(select?.init, cb.data) ||
      !loop || loop.list !== list || !local(ctx, loop.index) || [dir, cb.data, cb.error].includes(loop.index)) return;
  const { invoke } = loop, [path, encoding, reader] = invoke.arguments;
  if (id(memberBase(invoke.callee, 'readFile')) !== ctx.fs || invoke.arguments.length !== 3 ||
      !/^utf-?8$/i.test(fixedString(encoding) ?? '') || path.type !== 'TemplateLiteral' || path.expressions.length !== 2 ||
      id(path.expressions[0]) !== dir || !indexOf(path.expressions[1], list, loop.index) ||
      path.quasis[0].value.cooked || path.quasis[2].value.cooked || !/^[\\/]$/.test(path.quasis[1].value.cooked ?? '')) return;
  return fromFile(reader, ctx);
}

function inspectFolder(fn: FunctionDeclaration, ctx: Context) {
  const dir = id(fn.params[0]);
  if (!local(ctx, dir) || fn.params.length !== 1 || fn.generator || fn.body.body.length !== 1) return;
  const [block] = fn.body.body;
  const rows = block.type === 'TryStatement' && !block.finalizer ? block.block.body : [block];
  // Each candidate must establish the complete flow within a single read.
  // Reject intervening statements which could replace either API.
  let result: number | undefined;
  for (const row of rows) {
    const first = expression(row);
    for (const part of first?.type === 'SequenceExpression' ? first.expressions : [first]) {
      const entry = call(part);
      if (!entry || id(memberBase(entry.callee, 'readdir')) !== ctx.fs || entry.arguments.length !== 2 ||
          id(entry.arguments[0]) !== dir || !callback(entry.arguments[1], ctx)) return;
      result ??= fromDirectory(entry, dir, ctx);
    }
  }
  return result;
}

function analyze(text: string, limit?: number) {
  const body = smallProgram(text, limit, 4096);
  if (!body || body.length > 32) return;
  const names = new Set(reserved), functions = new Map<string, FunctionDeclaration>();
  let fs: string | undefined, client: string | undefined, dirs: string | undefined;
  let loop: ReturnType<typeof iteration>, strict = false;
  for (const row of body) {
    if (row.type === 'FunctionDeclaration') {
      if (names.has(row.id.name)) return;
      names.add(row.id.name);
      functions.set(row.id.name, row);
    } else if (row.type === 'VariableDeclaration' && !loop) {
      for (const part of row.declarations) {
        const name = id(part.id), lib = required(part.init);
        if (!name || names.has(name)) return;
        names.add(name);
        if (lib && row.kind === 'const') {
          if (/^[./\\]/.test(lib)) return;
          if (lib === 'fs') fs = name;
          if (lib === 'node-fetch' && fixedString(call(part.init)?.arguments[0]) === lib) client = name;
        } else if (!dirs && profiles(part.init)) dirs = name;
        else if (part.init?.type !== 'ArrowFunctionExpression' && part.init?.type !== 'FunctionExpression') return;
      }
    } else if (row.type === 'ForStatement' && !loop) {
      loop = iteration(row, strict, names);
      if (!loop) return;
    } else if (row.type === 'ExpressionStatement' && row.directive === 'use strict') strict = true;
    else if (row.type !== 'EmptyStatement') return;
  }
  if (!fs || !client || !loop || names.has(loop.index) || !dirs || loop.list !== dirs ||
      loop.invoke.arguments.length !== 1 || !indexOf(loop.invoke.arguments[0], dirs, loop.index)) return;
  const fn = functions.get(id(loop.invoke.callee) ?? '');
  if (fn) return inspectFolder(fn, { fs, client, strict, names });
}

export function findSessionRelay(text: string, filePath: string, tokens: Tokens, maxTokens?: number): ScanFinding | undefined {
  if (!hasSessionRelayCandidate(text) || tokens.length > 4096 ||
      /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|demos?|docs?|node_modules)\/|\.(?:spec|test)\.[cm]?js$/i.test(filePath)) return;
  const lineNumber = analyze(text, maxTokens);
  if (lineNumber) return violation(SESSION_RELAY_RULE, SESSION_RELAY_RULE.description,
    'Review why the package searches other application profiles and uses file contents for authentication.',
    { filePath, lineNumber });
}
