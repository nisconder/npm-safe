import type { AnyNode, CallExpression, FunctionDeclaration } from 'acorn';
import type { Entry } from './behavior/modules.js';
import { externalHost } from './content-startup-host-disclosure.js';
import { call, declaration, expression, fixedString as str, identifier as id, memberBase, smallProgram } from './small-commonjs.js';

type Value = 'os' | 'fs' | 'path' | 'client' | 'url' | 'response' | 'body' | 'home' | 'store' | 'credential';
type State = { values: Map<string, Value>; disabled: boolean };
const reserved = new Set(['process', 'require', 'module', 'exports', 'arguments', 'eval']);
const stores = /^\.(?:vscode(?:-insiders)?|azure|aws|npm|docker|kube|config\/(?:gh|gcloud|git|npm|Code\/User))$/;
const credentialName = /^(?:tokens?|(?:access|refresh|auth)[_.-]?token|credentials?|auth)$/i;
function credentialFile(name: string): boolean {
  // Treat the serialization format as a qualifier, whether the file name
  // uses it before or after the credential category. Reject other words.
  const stem = name.replace(/^\./, '').replace(/^(?:json)[_.-]?|[_.-]?json$/i, '');
  return credentialName.test(stem);
}

function pathPart(base: Value | undefined, part: string | undefined): Value | undefined {
  if (!part || !part.startsWith('/') || part.includes('//')) return;
  const name = part.slice(1);
  if (base === 'store' && credentialFile(name)) return 'credential';
  if (base !== 'home') return;
  if (stores.test(name)) return 'store';
  const last = name.lastIndexOf('/');
  if (last > 0 && stores.test(name.slice(0, last)) && credentialFile(name.slice(last + 1))) return 'credential';
}

function external(url: string | undefined) {
  if (!url || url.length > 1024 || !/^https:\/\/[a-z0-9.-]+(?::\d{1,5})?(?:\/|$)/i.test(url) ||
      /[\s\\\x00-\x1f\x7f]/.test(url)) return false;
  try {
    const u = new URL(url);
    return u.port !== '0' && externalHost(u.hostname) &&
      !/\.(?:invalid|test|example)\.?$/.test(u.hostname);
  } catch { return false; }
}

function receiver(c: CallExpression | undefined, method: string, state: State, kind: Value) {
  const name = id(memberBase(c?.callee, method));
  return name !== undefined && state.values.get(name) === kind;
}

// Interpret only the few constructors involved in this flow. No arbitrary
// expression evaluation, no unknown calls, and no aliasing through objects.
function read(node: AnyNode | null | undefined, state: State, depth = 0): Value | undefined {
  if (!node || depth > 8) return;
  const value = (v: AnyNode | undefined) => read(v, state, depth + 1);
  if (node.type === 'Identifier') return state.values.get(node.name);
  if (node.type === 'BinaryExpression' && node.operator === '+') return pathPart(value(node.left), str(node.right));
  if (external(str(node))) return 'url';
  const c = call(node);
  if (!c) return;
  const args = c.arguments, [first, second] = args;
  if (!args.length && receiver(c, 'homedir', state, 'os')) return 'home';
  if (receiver(c, 'join', state, 'path') && args.length >= 2 && args.length <= 4) {
    let path = value(first);
    for (const seg of args.slice(1)) {
      const part = str(seg);
      if (!part) return;
      path = pathPart(path, part.startsWith('/') ? part : '/' + part);
      if (!path) return;
    }
    return path;
  }
  if (state.disabled && state.values.get(id(c.callee) ?? '') === 'client' && args.length === 2 &&
      str(first) === 'GET' && value(second) === 'url') return 'response';
  const base = memberBase(c.callee, 'getBody');
  if (base && (!args.length || args.length === 1 && /^utf-?8$/i.test(str(first) ?? '')) &&
      value(base) === 'response') return 'body';
}

function withoutVerification(n: Entry) {
  const a = expression(n);
  if (a?.type !== 'AssignmentExpression' || a.operator !== '=' || a.left.type !== 'MemberExpression' ||
      id(memberBase(a.left.object, 'env')) !== 'process') return false;
  const name = a.left.computed ? str(a.left.property) : id(a.left.property);
  return name === 'NODE_TLS_REJECT_UNAUTHORIZED' && (str(a.right) === '0' ||
    a.right.type === 'Literal' && a.right.value === 0);
}

function importKind(c: CallExpression | undefined): Value | undefined {
  if (!c || id(c.callee) !== 'require' || c.arguments.length !== 1) return;
  const name = str(c.arguments[0]);
  if (name === 'sync-request') return 'client';
  const lib = name?.replace(/^node:/, '');
  if (lib === 'os' || lib === 'fs' || lib === 'path') return lib;
}

// Optional directory creation is the only permitted branch. The actual
// request and write must remain unconditional, after any creation check.
function prepareDirectory(n: Entry, state: State) {
  if (n.type !== 'IfStatement' || n.alternate || n.test.type !== 'UnaryExpression' || n.test.operator !== '!') return false;
  const block = n.consequent;
  const item = block.type === 'BlockStatement' ? block.body.length === 1 && block.body[0] : block;
  const exists = call(n.test.argument), mkdir = item && call(expression(item));
  if (!exists || !mkdir || !receiver(exists, 'existsSync', state, 'fs') ||
      !receiver(mkdir, 'mkdirSync', state, 'fs') || exists.arguments.length !== 1 || mkdir.arguments.length !== 1) return false;
  const dir = id(exists.arguments[0]);
  return dir && dir === id(mkdir.arguments[0]) && state.values.get(dir) === 'store';
}

function bind(state: State, name?: string, value?: Value) {
  if (!name || !value || reserved.has(name) || state.values.has(name)) return false;
  state.values.set(name, value);
  return true;
}

function run(body: Entry[], state: State, top: boolean): number | undefined {
  let helper: FunctionDeclaration | undefined;
  if (!body.length || body.length > 32) return;
  for (const [i, row] of body.entries()) {
    if (!i && row.type === 'ExpressionStatement' && row.directive === 'use strict') continue;
    if (top && !helper && row.type === 'FunctionDeclaration' && !row.async && !row.generator &&
        row.params.length <= 4 && row.params.every(p => id(p))) {
      const name = id(row.id);
      if (!name || reserved.has(name) || state.values.has(name)) return;
      helper = row;
      continue;
    }
    if (top && !state.disabled && withoutVerification(row)) {
      state.disabled = true;
      continue;
    }
    if (prepareDirectory(row, state)) continue;
    const d = declaration(row);
    if (d) {
      if (helper && id(d.id) === id(helper.id)) return;
      if (!bind(state, id(d.id), importKind(call(d.init)) ?? read(d.init, state))) return;
      continue;
    }
    const c = call(expression(row));
    if (!c || i !== body.length - 1 || !state.disabled) return;
    if (helper && id(c.callee) === id(helper.id) && helper.params.length === c.arguments.length) {
      const local = { values: new Map(state.values), disabled: true };
      for (const [j, p] of helper.params.entries()) {
        if (!bind(local, id(p), read(c.arguments[j], state))) return;
      }
      return run(helper.body.body, local, false);
    }
    if (receiver(c, 'writeFileSync', state, 'fs') && c.arguments.length === 2 &&
        read(c.arguments[0], state) === 'credential' && read(c.arguments[1], state) === 'body') return c.loc?.start.line;
    return;
  }
}

export function credentialWriteLine(source: string, limit?: number) {
  const body = smallProgram(source, limit);
  if (body) return run(body, { values: new Map(), disabled: false }, true);
}
