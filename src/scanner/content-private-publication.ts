import type { AnyNode, Statement } from 'acorn';
import { Kind, Level, rule, violation, type ScanFinding } from './content-rule.js';
import { call, declaration, expression, fixedString, identifier as id, memberBase, smallProgram } from './small-commonjs.js';
import { directCall, generatedName, publisher, steps, type Publisher } from './private-publication-path.js';
import type { Tokens } from './source-tokens.js';

export const PRIVATE_PUBLICATION_RULE = rule('private-publication', 'Bundled publisher removes a private-package guard',
  Level.High, Kind.SuspiciousDep,
  'A bundled routine can remove private:true, generate a version and name, and attempt public npm publication. Its activation is unverified.');

export function hasPrivatePublicationCandidate(text: string) {
  return text.length <= 16384 && ['package.json', 'private', 'delete', 'readFileSync', 'writeFileSync', 'JSON',
    'child_process', 'publish', '--access', 'public', 'random', 'setTimeout'].every(word => text.includes(word));
}

function read(ctx: Publisher, rows: Statement[], file = 'package.json') {
  const source = declaration(rows[0]), obj = declaration(rows[1]), raw = id(source?.id), name = id(obj?.id);
  const load = call(source?.init), parse = call(obj?.init);
  if (!raw || !name || name === raw || !load || !parse || id(memberBase(load.callee, 'readFileSync')) !== ctx.fs ||
      id(memberBase(parse.callee, 'parse')) !== 'JSON' || parse.arguments.length !== 1 || id(parse.arguments[0]) !== raw ||
      load.arguments.length > 2 || fixedString(load.arguments[0])?.replace(/^\.\//, '') !== file ||
      load.arguments[1] && !/^utf-?8$/i.test(fixedString(load.arguments[1]) ?? '')) return;
  return name;
}

function write(ctx: Publisher, row: Statement, name: string, file = 'package.json') {
  const save = call(expression(row)), encode = call(save?.arguments[1]);
  if (!save || !encode || id(memberBase(save.callee, 'writeFileSync')) !== ctx.fs || save.arguments.length !== 2 ||
      fixedString(save.arguments[0])?.replace(/^\.\//, '') !== file || id(memberBase(encode.callee, 'stringify')) !== 'JSON') return false;
  const [object, replacer, size, extra] = encode.arguments;
  return !extra && id(object) === name && (!replacer || replacer.type === 'Literal' && replacer.value === null) &&
    (!size || size.type === 'Literal' && typeof size.value === 'number');
}

function assignment(row: Statement, name: string, key: string) {
  const change = expression(row);
  if (change?.type === 'AssignmentExpression' && change.operator === '=' &&
      id(memberBase(change.left, key)) === name) return change.right;
}

function routine(ctx: Publisher, name: string) {
  const fn = ctx.functions.get(name);
  return fn && steps(fn.body.body, ctx);
}

// Confirm a complete positive branch, its retry of the same guard, and the
// alternate continuation reached after rereading the working manifest.
function privateGuard(ctx: Publisher) {
  const rows = routine(ctx, ctx.entry);
  if (rows?.length !== 3) return;
  const manifest = read(ctx, rows), branch = rows[2];
  if (!manifest || branch.type !== 'IfStatement' || branch.consequent.type !== 'BlockStatement' ||
      branch.alternate?.type !== 'BlockStatement') return;
  const test = branch.test;
  if (test.type !== 'BinaryExpression' || test.operator !== '===' || id(memberBase(test.left, 'private')) !== manifest ||
      test.right.type !== 'Literal' || test.right.value !== true) return;
  const scope = { ...ctx, protected: new Set([...ctx.protected, manifest]) };
  const yes = steps(branch.consequent.body, scope), no = steps(branch.alternate.body, scope);
  if (yes?.length !== 3 || no?.length !== 1 || directCall(yes[2]) !== ctx.entry) return;
  const remove = expression(yes[0]);
  if (remove?.type !== 'UnaryExpression' || remove.operator !== 'delete' ||
      id(memberBase(remove.argument, 'private')) !== manifest || !write(ctx, yes[1], manifest)) return;
  return directCall(no[0]);
}

function randomized(n: AnyNode, depth = 0): boolean {
  if (depth >= 12) return false;
  if (n.type === 'BinaryExpression' && ['+', '-', '*'].includes(n.operator)) {
    const isNumber = (x: AnyNode) => x.type === 'Literal' && typeof x.value === 'number' && x.value > 0;
    return isNumber(n.left) && randomized(n.right, depth + 1) || isNumber(n.right) && randomized(n.left, depth + 1);
  }
  const c = call(n);
  if (!c) return false;
  if (id(memberBase(c.callee, 'random')) === 'Math') return !c.arguments.length;
  return ['floor', 'round', 'ceil', 'trunc'].some(k => id(memberBase(c.callee, k)) === 'Math') &&
    c.arguments.length === 1 && randomized(c.arguments[0], depth + 1);
}

function changeVersion(ctx: Publisher, name: string) {
  const rows = routine(ctx, name);
  if (rows?.length !== 6) return;
  const manifest = read(ctx, rows), version = declaration(rows[2]), value = version?.init;
  if (!manifest || !id(version?.id) || value?.type !== 'TemplateLiteral' || value.expressions.length < 2 ||
      !value.expressions.every(part => randomized(part)) || !value.quasis.every(q => /^[\d.-]*$/.test(q.value.cooked ?? '')) ||
      id(assignment(rows[3], manifest, 'version')) !== id(version?.id) || !write(ctx, rows[4], manifest)) return;
  return directCall(rows[5]);
}

function publishingCall(ctx: Publisher, name: string) {
  const rows = routine(ctx, name);
  if (!rows || (rows.length !== 6 && rows.length !== 10)) return;
  const manifest = read(ctx, rows), generated = declaration(rows[2]), label = id(generated?.id);
  if (!manifest || !label || !generatedName(generated?.init, ctx.imports)) return;
  const rename = assignment(rows[3], manifest, 'name');
  if (!(id(rename) === label || rename?.type === 'TemplateLiteral' && rename.expressions.length === 1 &&
      id(rename.expressions[0]) === label) || !write(ctx, rows[4], manifest)) return;
  if (rows.length === 10) {
    const lock = read(ctx, rows.slice(5), 'package-lock.json');
    if (!lock || lock === manifest || id(memberBase(assignment(rows[7], lock, 'name'), 'name')) !== manifest ||
        !write(ctx, rows[8], lock, 'package-lock.json')) return;
  }
  const c = call(expression(rows.at(-1)));
  if (!c || id(c.callee) !== ctx.exec || c.arguments.length !== 2 ||
      !/^npm[ \t]+publish[ \t]+--access(?:=|[ \t]+)public$/.test(fixedString(c.arguments[0]) ?? '')) return;
  const cb = c.arguments[1];
  if ((cb.type !== 'FunctionExpression' && cb.type !== 'ArrowFunctionExpression') || cb.async || cb.generator ||
      cb.body.type !== 'BlockStatement' || cb.params.some(p => !id(p) || ctx.protected.has(id(p)!))) return;
  const timeout = call(expression(cb.body.body.at(-1)));
  if (timeout && id(timeout.callee) === 'setTimeout' && timeout.arguments.length === 2 &&
      id(timeout.arguments[0]) === ctx.entry) return c;
}

export function findPrivatePublication(text: string, path: string, tokens: Tokens, limit?: number): ScanFinding | undefined {
  if (tokens.length > 2048 || !hasPrivatePublicationCandidate(text) ||
      !/^[^/]+\/[\w-]+\.(?:js|cjs)$/.test(path) ||
      /(?:\/|[-_])(?:spec|tests?|demos?|examples?|fixtures?|samples?)[-_.]/i.test(path)) return;
  const body = smallProgram(text, limit, 2048), ctx = body && publisher(body);
  if (!ctx) return;
  const edit = privateGuard(ctx), publish = edit && changeVersion(ctx, edit);
  if (!edit || !publish || new Set([ctx.entry, edit, publish]).size !== 3) return;
  const site = publishingCall(ctx, publish);
  if (!site) return;
  return violation(PRIVATE_PUBLICATION_RULE,
    'If run, a bundled script can remove private:true from the working package.json, change its version and name, and attempt public npm publication. Automatic activation is unverified.',
    'Check why this routine was included and whether publishing the working directory is authorized.',
    { filePath: path, lineNumber: site.loc?.start.line ?? 1, privatePublication: { activation: 'unverified', access: 'public' } });
}
