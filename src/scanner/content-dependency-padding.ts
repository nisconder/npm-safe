import { parse, type Node, type Statement, type ModuleDeclaration } from 'acorn';
import { posix } from 'node:path';
import { isUtf8 } from 'node:buffer';
import { isRecord } from '../json.js';
import { validatePackageName, validateVersion } from '../registry/validator.js';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { boundedSourceLimit } from './source-tokens.js';

export const DEPENDENCY_PADDING_RULE = rule('dependency-padding', 'Unreferenced dependencies in a placeholder package',
  Level.High, Kind.SuspiciousDep,
  'A complete, narrowly constrained archive matches a dependency-padding pattern with no corresponding runtime use.');

type Body = (Statement | ModuleDeclaration)[];
interface Script { path: string; body: Body }
type Shape = NonNullable<ScanFinding['dependencyPadding']>['shape'];
const id = (node?: Node | null): string | undefined => node?.type === 'Identifier' && 'name' in node
  && typeof node.name === 'string' ? node.name : undefined;
const str = (node?: Node | null): string | undefined => node?.type === 'Literal' && 'value' in node
  && typeof node.value === 'string' ? node.value : undefined;

function program(source: string, maxTokens?: number): Body | undefined {
  let remaining = boundedSourceLimit(maxTokens, 512);
  try {
    const { body } = parse(source, { ecmaVersion: 'latest', sourceType: 'script', locations: true,
      onToken() { if (--remaining < 0) throw new RangeError(); } });
    const first = body[0];
    return first?.type === 'ExpressionStatement' && str(first.expression) === 'use strict' ? body.slice(1) : body;
  } catch { return; }
}

// The README and the *only* executable expression must independently contain
// substantial placeholder prose. A logging call, a demo name or filler in docs is insufficient.
const lorem = new Set(('lorem ipsum dolor sit amet consectetur adipiscing elit sed eiusmod tempor incididunt labore ' +
  'dolore magna aliqua enim minim veniam quis nostrud exercitation ullamco laboris nisi aliquip commodo consequat ' +
  'duis aute irure reprehenderit voluptate velit esse cillum fugiat nulla pariatur excepteur sint occaecat cupidatat ' +
  'proident sunt culpa officia deserunt mollit anim est laborum').split(' '));
function filler(text: string, minimum: number): boolean {
  const words = text.toLowerCase().match(/[a-z]+/g) ?? [];
  return words.length >= minimum && new Set(words.filter(w => lorem.has(w))).size >= minimum / 2;
}

function logOnly(body: Body, readme: string) {
  const call = body.length === 1 && body[0].type === 'ExpressionStatement' && body[0].expression;
  return call && call.type === 'CallExpression' && call.arguments.length === 1 &&
    call.callee.type === 'MemberExpression' && !call.callee.computed && id(call.callee.object) === 'console' &&
    ['log', 'info'].includes(id(call.callee.property) ?? '') && filler(str(call.arguments[0]) ?? '', 12) &&
    /\bnpm\s+publish\b/i.test(readme) && /\blorem\s+ipsum\b/i.test(readme) && filler(readme, 28);
}

function imported(statement: Body[number]) {
  if (statement?.type !== 'VariableDeclaration' || statement.declarations.length !== 1) return;
  const { id: binding, init } = statement.declarations[0];
  if (init?.type !== 'CallExpression' || id(init.callee) !== 'require' || init.arguments.length !== 1) return;
  return { binding, source: str(init.arguments[0]) };
}

/** A single local import, two suite levels, one assertion on an argument-free call. */
function testContract(body: Body) {
  if (body.length !== 3) return;
  const assertion = imported(body[0]), subject = imported(body[1]);
  if (!assertion || !/^(?:node:)?assert(?:\/strict)?$/.test(assertion.source ?? '') ||
      !id(assertion.binding) || !subject?.source || !/^\.\.?(?:\/[\w.-]+)+$/.test(subject.source) ||
      subject.binding.type !== 'ObjectPattern' || subject.binding.properties.length !== 1) return;
  const binding = subject.binding.properties[0];
  if (binding.type !== 'Property' || binding.computed || !id(binding.key) || !id(binding.value)) return;
  let test: Body[number] = body[2];
  for (const name of ['describe', 'describe', 'it']) {
    if (test.type !== 'ExpressionStatement' || test.expression.type !== 'CallExpression' ||
        id(test.expression.callee) !== name || test.expression.arguments.length !== 2 || !str(test.expression.arguments[0])) return;
    const block = test.expression.arguments[1];
    if ((block.type !== 'FunctionExpression' && block.type !== 'ArrowFunctionExpression') || block.params.length ||
        block.body.type !== 'BlockStatement' || block.body.body.length !== 1) return;
    test = block.body.body[0];
  }
  if (test.type !== 'ExpressionStatement' || test.expression.type !== 'CallExpression') return;
  const { callee, arguments: args } = test.expression;
  if (callee.type !== 'MemberExpression' || callee.computed || id(callee.object) !== id(assertion.binding) ||
      !['equal', 'strictEqual', 'deepEqual', 'deepStrictEqual'].includes(id(callee.property) ?? '') ||
      args.length !== 2 || args[0].type !== 'CallExpression' || args[0].arguments.length ||
      id(args[0].callee) !== id(binding.value) || !str(args[1])) return;
  return { specifier: subject.source, name: id(binding.key), literal: str(args[1]) };
}

function constantOnly(body: Body, contract: NonNullable<ReturnType<typeof testContract>>) {
  if (body.length !== 2 || body[0].type !== 'FunctionDeclaration' || body[0].params.length ||
      body[0].async || body[0].generator || id(body[0].id) !== contract.name ||
      body[0].body.body.length !== 1 || body[1].type !== 'ExpressionStatement') return false;
  const value = body[0].body.body[0], write = body[1].expression;
  if (value.type !== 'ReturnStatement' || str(value.argument) !== contract.literal ||
      write.type !== 'AssignmentExpression' || write.operator !== '=' ||
      write.left.type !== 'MemberExpression' || write.left.computed || id(write.left.object) !== 'module' ||
      id(write.left.property) !== 'exports' || write.right.type !== 'ObjectExpression' || write.right.properties.length !== 1) return false;
  const property = write.right.properties[0];
  return property.type === 'Property' && !property.computed && id(property.key) === contract.name && id(property.value) === contract.name;
}

const descriptions: Record<Shape, string> = {
  'filler-log': 'The only program prints placeholder text, and the README contains matching filler prose.',
  'test-only': 'The only published program is a test. The declared entry and the implementation it tests are missing from the archive.',
  'constant-export': 'The only implementation returns the same fixed text asserted in its test, regardless of input.',
};

const scriptPath = /^(?:[\w-]+\/)*[\w-]+(?:\.(?:test|spec))?\.[cm]?js$/i;
const readmePath = /^(?:[\w-]+\/)*readme(?:\.(?:md|txt))?$/i;
const licensePath = /^(?:[\w-]+\/)*li[cs]en[cs]e(?:\.(?:md|txt))?$/i;

function allowedFile(path: string, data: Buffer): boolean {
  if (path === 'package.json' || scriptPath.test(path) || readmePath.test(path)) return true;
  // Spelling is unreliable for license files. Only tolerate recognizable MIT text,
  // never an arbitrary extensionless sibling, a shebang or an extra program.
  if (!licensePath.test(path)) return false;
  const text = data.toString('utf8').trim().replace(/\s+/g, ' ');
  return /^MIT License Copyright .{1,180} Permission is hereby granted, free of charge,/i.test(text) &&
    /the above copyright notice and this permission notice/i.test(text) &&
    /the software is provided ["']as is["']/i.test(text) && /other dealings in the software\.$/i.test(text) &&
    !/[{}#\x00-\x1f]/.test(text);
}

function classify(pkg: Record<string, unknown>, scripts: Script[], readme: string, paths: Iterable<string>):
    { shape: Shape; file: Script } | undefined {
  if (typeof pkg.main !== 'string' || pkg.main.length > 256 || !/^(?:\.\/)?(?:[\w-]+\/)*[\w-]+(?:\.[cm]?js)?$/.test(pkg.main)) return;
  const main = pkg.main.replace(/^\.\//, '');
  // CommonJS can load an exact filename before trying a .js or index fallback.
  // A file classified as documentation could itself be the module in question.
  const otherFiles = new Set([...paths].filter(p => !scriptPath.test(p)).map(p => p.toLowerCase()));
  if (otherFiles.has(main.toLowerCase())) return;
  const entry = scripts.find(s => s.path === main || s.path === main + '.js' || s.path === main + '/index.js');
  if (scripts.length === 1 && entry && !pkg.description && !pkg.author &&
      (!pkg.keywords || Array.isArray(pkg.keywords) && !pkg.keywords.length) &&
      logOnly(entry.body, readme)) return { shape: 'filler-log', file: entry };

  // Require the conjunction of registry promotion, a computation claim,
  // and a verifiably empty contract. Keywords alone have no effect.
  const keys = Array.isArray(pkg.keywords) ? pkg.keywords : [];
  if (!keys.some(k => typeof k === 'string' && /\btea\b/i.test(k)) ||
      !keys.some(k => typeof k === 'string' && /\b(?:package|manager|protocol)\b/i.test(k)) ||
      typeof pkg.description !== 'string' || !/\bfunction\b/i.test(pkg.description) ||
      !/\b(?:multiple|arrays?|lists?)\b/i.test(pkg.description)) return;
  for (const file of scripts) {
    const contract = testContract(file.body);
    if (!contract) continue;
    const specifier = posix.join(posix.dirname(file.path), contract.specifier);
    if (specifier === '..' || otherFiles.has(specifier.toLowerCase())) continue;
    if (specifier.startsWith('../')) {
      // A root-level test can be flattened during publication. Only the same
      // missing entry under the parent qualifies, never an unrelated peer.
      if (scripts.length === 1 && !entry && !readme && !pkg.devDependencies && !pkg.files &&
          /^(?:test[\w-]*|[\w-]+\.(?:test|spec))\.[cm]?js$/i.test(file.path) &&
          main.includes('/') && specifier === contract.specifier &&
          specifier.slice(3).replace(/\.js$/, '') === main.replace(/\.js$/, '') &&
          isRecord(pkg.dependencies) && Object.keys(pkg.dependencies).length > 1 &&
          isRecord(pkg.scripts) && pkg.scripts.test === 'test') return { shape: 'test-only', file };
      continue;
    }
    if (scripts.length === 1 && !entry && file.path !== 'index.js' &&
        file.path !== specifier && file.path !== specifier + '.js' &&
        file.path !== specifier + '/index.js') return { shape: 'test-only', file };
    if (entry && entry !== file && (entry.path === specifier || entry.path === specifier + '.js') &&
        constantOnly(entry.body, contract)) return { shape: 'constant-export', file: entry };
  }
}

/** Keep only a tiny complete archive. Reject other functionality, links, extra entry points and partial inputs. */
export class DependencyPaddingCheck {
  private files = new Map<string, Buffer>();
  private size = 0;
  private rejected = false;

  constructor(private readonly maxBytes: number, private readonly maxTokens?: number) {}

  observe(path: string, type: string, size: number, data: Buffer) {
    if (this.rejected) return;
    const rel = path.slice('package/'.length), member = rel.toLowerCase();
    if ((type !== '0' && type !== '\0') || !path.startsWith('package/') || path.length > 256 || size !== data.length ||
        this.files.size >= 6 || (this.size += size) > Math.min(this.maxBytes, 24576) ||
        [...this.files.keys()].some(key => {
          const prior = key.toLowerCase();
          return prior === member || prior.startsWith(member + '/') || member.startsWith(prior + '/');
        }) ||
        data.includes(0) || !isUtf8(data) || !allowedFile(rel, data)) {
      this.files.clear();
      this.rejected = true;
    } else this.files.set(rel, data);
  }

  finding(): ScanFinding | undefined {
    const manifest = this.files.get('package.json');
    if (!manifest) return;
    let pkg: unknown;
    try { pkg = JSON.parse(manifest.toString('utf8')); } catch { return; }
    if (!isRecord(pkg) || typeof pkg.name !== 'string' || !validatePackageName(pkg.name).valid ||
        typeof pkg.version !== 'string' || !validateVersion(pkg.version) || !pkg.repository ||
        !isRecord(pkg.dependencies) || !isRecord(pkg.scripts) || typeof pkg.scripts.test !== 'string' ||
        Object.keys(pkg.scripts).length !== 1 || pkg.private || (pkg.type !== undefined && pkg.type !== 'commonjs') ||
        !/^(?:test|echo ["']Error: no test specified["'] && exit 1)$/.test(pkg.scripts.test.trim()) ||
        ['bin', 'browser', 'module', 'exports', 'imports', 'types', 'typings', 'workspaces', 'directories', 'peerDependencies',
          'optionalDependencies', 'bundledDependencies', 'bundleDependencies', 'config'].some(k => Object.hasOwn(pkg, k))) return;
    const keywords = Array.isArray(pkg.keywords) ? pkg.keywords.filter(k => typeof k === 'string') : [];
    const instructional = /\b(?:(?:demo|example|tutorial|boilerplate|fixture|starter|playground|workshop|exercise)s?|learn(?:ing)?\s+(?:how\s+)?to\s+publish)\b|教程|教学|练习/i;
    if (keywords.some(k => instructional.test(k)) || typeof pkg.description === 'string' && instructional.test(pkg.description)) return;
    const deps = Object.entries(pkg.dependencies);
    if (!deps.length || deps.length > 64 || deps.some(([name, range]) => !validatePackageName(name).valid ||
        ['assert', 'test', 'mocha', 'jest', 'vitest'].includes(name) ||
        typeof range !== 'string' || !/^[~^]?\d+\.\d+\.\d+$/.test(range))) return;
    const scripts: Script[] = [];
    let readme: string | undefined, license: string | undefined;
    for (const [path, data] of this.files) {
      if (readmePath.test(path)) {
        if (readme !== undefined) return;
        readme = data.toString('utf8');
        if (/^\uFEFF?#!/.test(readme) || instructional.test(readme)) return;
      }
      if (licensePath.test(path)) {
        if (license !== undefined) return;
        license = posix.dirname(path);
      }
      if (!scriptPath.test(path)) continue;
      if (scripts.length >= 2 || data.length > 4096) return;
      const body = program(data.toString('utf8'), this.maxTokens);
      if (!body) return;
      scripts.push({ path, body });
    }
    if (license && license !== '.' && !scripts.some(file => posix.dirname(file.path) === license)) return;
    const match = classify(pkg, scripts, readme ?? '', this.files.keys());
    if (!match) return;
    const { shape, file } = match;
    return violation(DEPENDENCY_PADDING_RULE,
      descriptions[shape] + ' No published JavaScript imports the declared runtime dependencies.',
      'Check the package purpose and the added dependency tree before installing.', {
        filePath: 'package/' + file.path, lineNumber: file.body[0].loc?.start.line ?? 1,
        dependencyPadding: { shape, dependencies: deps.length },
      });
  }
}
