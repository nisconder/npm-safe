import type { AnyNode } from 'acorn';
import { posix } from 'node:path';
import { rule, violation, Level, Kind, type ScanFinding } from './content-rule.js';
import { call, fixedString, identifier as id, required, smallProgram } from './small-commonjs.js';
import type { Tokens } from './source-tokens.js';

export const PROFILE_TABLE_RULE = rule('profile-collector-table', 'Application profiles and a fixed webhook in one lookup table',
  Level.High, Kind.CodeObfuscation,
  'A startup file combines application storage paths, file access names and a fixed webhook in one string table alongside a three-part matching pattern. This does not prove that profile data is sent.');

export function hasProfileTableCandidate(source: string) {
  return source.length <= 32768 && source.includes('__dirname') && source.includes('require') &&
    source.includes('node-fetch') && source.includes('readdir') && source.includes('readFile') &&
    /webhooks/i.test(source) && /appdata|application support/i.test(source);
}

// This is evidence about the *contents* of one table. Do not evaluate its
// indexer, reveal its routing credential or infer a completed network flow.
function collector(n: AnyNode) {
  if (n.type !== 'ArrayExpression' || n.elements.length < 12 || n.elements.length > 512) return false;
  const words = new Set<string>(), folders = new Set<string>();
  let route = false;
  for (const e of n.elements) {
    const s = fixedString(e);
    if (s === undefined) return false;
    words.add(s);
    if (/^https:\/\/(?:[a-z]+\.)?discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/\d{15,22}\/[\w.-]{40,160}$/i.test(s)) route = true;
    const path = s.toLowerCase().replaceAll('\\', '/');
    if (path.includes('\0') || path.split('/').includes('..')) continue;
    const match = /(?:^|\/)(?:appdata|application support)\/(.+?)\/(?:local storage|session storage|leveldb|indexeddb)(?:\/|$)/
      .exec(posix.normalize(path));
    if (match) folders.add(match[1]);
  }
  return route && folders.size >= 4 && ['readdir', 'readFile', 'node-fetch', 'token', 'exec'].every(x => words.has(x));
}

export function findProfileTable(source: string, filePath: string, tokens: Tokens, limit?: number): ScanFinding | undefined {
  if (!hasProfileTableCandidate(source) || tokens.length > 6144 ||
      /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|samples?|demos?|docs?|node_modules)\/|\.(?:spec|test)\.[cm]?js$/i.test(filePath)) return;
  const body = smallProgram(source, limit, 6144, 32768);
  if (!body || body.length > 128) return;
  let table: string | undefined, line: number | undefined, fs: string | undefined;
  const clients = new Set<string>();
  for (const row of body) {
    if (row.type === 'ReturnStatement' || row.type === 'ThrowStatement') return;
    if (row.type === 'FunctionDeclaration' && !row.async && !row.generator && !row.params.length) {
      const first = row.body.body[0];
      if (first?.type === 'VariableDeclaration' && first.declarations.length === 1) {
        const value = first.declarations[0].init;
        if (value && collector(value)) {
          if (table) return;
          table = row.id.name;
          line = value.loc?.start.line;
        }
      }
    }
    if (row.type !== 'VariableDeclaration' || row.kind !== 'const') continue;
    for (const d of row.declarations) {
      const name = id(d.id), init = call(d.init);
      if (!name || !init || id(init.callee) !== 'require' || init.arguments.length !== 1) continue;
      if (required(init) === 'fs') fs = name;
      else if (call(init.arguments[0]) || required(init) === 'node-fetch') clients.add(name);
    }
  }
  if (!table || !line || !fs || !clients.size) return;
  // Corroborate the table with syntax outside it. No call graph is inferred
  // between those operations, and local substitutes cannot supply the names.
  let used = false, clientCall = false, profileBases = 0, reads = 0, token = false, budget = 8192;
  const stack: { node: AnyNode; parent?: AnyNode }[] = body.map(node => ({ node }));
  const imports = new Set(body.flatMap(row => row.type === 'VariableDeclaration' && row.kind === 'const'
    ? row.declarations.filter(d => clients.has(id(d.id) ?? '') || id(d.id) === fs).map(d => d.id) : []));
  while (stack.length) {
    if (--budget < 0) return;
    const { node, parent } = stack.pop()!;
    if (node.type === 'Identifier') {
      const receiver = parent?.type === 'MemberExpression' && parent.object === node;
      const invoked = parent?.type === 'CallExpression' && parent.callee === node;
      if (node.name === 'require' && !invoked || node.name === '__dirname' && !receiver) return;
      if (!imports.has(node) && (node.name === fs && !receiver || clients.has(node.name) && !invoked && !receiver)) return;
    }
    if (node.type === 'Literal' && 'regex' in node && node.regex) {
      const pattern = node.regex.pattern;
      if (pattern.length <= 160 && pattern.split('\\.').length === 3 &&
          (pattern.match(/\{\d{1,3}(?:,\d{0,3})?\}/g)?.length ?? 0) >= 3) token = true;
    }
    if (node.type === 'CallExpression' && !node.optional) {
      const f = node.callee;
      if (id(f) === table && !node.arguments.length) used = true;
      if (clients.has(id(f) ?? '') && node.arguments.length >= 1) clientCall = true;
      if (f.type === 'MemberExpression' && f.computed && id(f.object) === fs &&
          node.arguments.length >= 2 && call(f.property)) reads++;
    }
    if (node.type === 'MemberExpression' && id(node.object) === '__dirname') profileBases++;
    for (const [key, value] of Object.entries(node)) {
      if (key === 'loc') continue;
      for (const x of Array.isArray(value) ? value : [value])
        if (x && typeof x.type === 'string') stack.push({ node: x, parent: node });
    }
  }
  if (!(used && token && clientCall && reads >= 2 && profileBases >= 4)) return;
  return violation(PROFILE_TABLE_RULE, PROFILE_TABLE_RULE.description,
    'Inspect the indexed calls and why this package includes a fixed destination.',
    { filePath, lineNumber: line });
}
