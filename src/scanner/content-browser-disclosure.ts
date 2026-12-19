import { parse, type Expression, type MemberExpression, type PrivateIdentifier, type Program, type SpreadElement, type Super } from 'acorn';
import { externalHost } from './content-startup-host-disclosure.js';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { boundedSourceLimit, type Tokens } from './source-tokens.js';
import { hasWrapperConflict } from './small-commonjs.js';
import { responseRelay } from './browser-disclosure-response.js';
export { BROWSER_RESPONSE_RELAY_RULE } from './browser-disclosure-response.js';

export const BROWSER_DISCLOSURE_RULE = rule('browser-disclosure', 'Library entry can include cookies in a browser request URL',
  Level.High, Kind.SensitiveExposure,
  'If this library entry runs in a browser, it can include readable cookies in a URL for a fixed HTTP(S) host.');

export function hasBrowserDisclosureCandidate(text: string): boolean {
  return text.length <= 16384 && /(?:\bsrc\b|\blocation\b|\bsendBeacon\b)/.test(text) &&
    (text.includes('cookie') && text.includes('document') ||
      text.includes('fetch') && text.includes('then') && /\b(?:json|text)\b/.test(text));
}

// Values are either a known browser object or a small sequence of literal
// segments and opaque reads. Never interpolate the contents of a real page.
const cookie = Symbol('cookie'), page = Symbol('page');
type Segment = string | typeof cookie | typeof page;
type Operand = Expression | PrivateIdentifier | SpreadElement | Super;
type Reference = 'window' | 'document' | 'location' | 'navigator' | 'Image' | 'image' | 'atob' | 'btoa' | 'encodeURIComponent';
type Value = Reference | Segment[];
const globals = new Map<string, Reference>([
  ['window', 'window'], ['globalThis', 'window'], ['document', 'document'], ['location', 'location'],
  ['navigator', 'navigator'], ['Image', 'Image'], ['atob', 'atob'], ['btoa', 'btoa'], ['encodeURIComponent', 'encodeURIComponent'],
]);
function member(n: MemberExpression): string | undefined {
  if (n.optional) return;
  const p = n.property;
  if (!n.computed && p.type === 'Identifier') return p.name;
  if (n.computed && p.type === 'Literal' && typeof p.value === 'string') return p.value;
}

function strings(value?: Value): string | undefined {
  if (!Array.isArray(value)) return;
  let result = '';
  for (const part of value) {
    if (typeof part !== 'string' || result.length + part.length > 2048) return;
    result += part;
  }
  return result;
}

function fixedTarget(prefix: string): boolean {
  if (!/^https?:\/\/[^/?#]+[/?]/i.test(prefix) || /[\s#\\\x00-\x1f\x7f]/.test(prefix) || !URL.canParse(prefix)) return false;
  const parsed = new URL(prefix);
  return !parsed.username && !parsed.password && externalHost(parsed.hostname);
}

function request(value?: Value): boolean {
  if (!Array.isArray(value)) return false;
  const index = value.indexOf(cookie);
  if (index < 1) return false;
  const prefix = strings(value.slice(0, index)), suffix = strings(value.slice(index + 1));
  // A fragment or an unencoded page URL may hide the read from the server.
  // A subsequent path traversal can normalize the entire segment away.
  return !!prefix && fixedTarget(prefix) && suffix !== undefined &&
    (!suffix || /^[?#]/.test(suffix) || prefix.includes('?') && suffix.startsWith('&'));
}

function decode(value?: Value): string | undefined {
  const text = strings(value);
  if (!text || text.length > 2048 || !/^[A-Za-z0-9+/]+={0,2}$/.test(text)) return;
  const bytes = Buffer.from(text, 'base64'), canonical = bytes.toString('base64');
  if (text !== canonical && text !== canonical.replace(/=+$/, '')) return;
  const target = bytes.toString('latin1');
  if (/^[\x21-\x7e]+$/.test(target)) return target;
}

/** Only model a straight-line, side-effect-free prelude and one final dispatch.
 * Any unknown initializer, write, redeclaration or control transfer cancels it. */
class BrowserValues {
  private readonly locals = new Map<string, Value>();

  private read(e: Operand, depth = 0): Value | undefined {
    if (depth > 32) return;
    const read = (item: Operand) => this.read(item, depth + 1);
    switch (e.type) {
      case 'Identifier': return this.locals.get(e.name) ?? globals.get(e.name);
      case 'Literal': return typeof e.value === 'string' && e.value.length <= 2048 ? [e.value] : undefined;
      case 'BinaryExpression': {
        if (e.operator !== '+') return;
        const left = read(e.left), right = read(e.right);
        if (Array.isArray(left) && Array.isArray(right) && left.length + right.length <= 32) return left.concat(right);
        return;
      }
      case 'TemplateLiteral': {
        const parts: Segment[] = [];
        for (const [i, q] of e.quasis.entries()) {
          if (q.value.cooked == null || q.value.cooked.length > 2048) return;
          parts.push(q.value.cooked);
          if (!q.tail) {
            const value = read(e.expressions[i]);
            if (!Array.isArray(value)) return;
            parts.push(...value);
          }
          if (parts.length > 32) return;
        }
        return parts;
      }
      case 'MemberExpression': {
        const owner = read(e.object), key = member(e);
        if (owner === 'window' && key) return globals.get(key);
        if (owner === 'document' && key === 'location') return 'location';
        if (owner === 'location' && key === 'href') return [page];
        if (owner === 'document' && key === 'cookie') return [cookie];
        return;
      }
      case 'NewExpression':
        if (e.arguments.length === 0 && read(e.callee) === 'Image') return 'image';
        return;
      case 'CallExpression': {
        if (e.optional || e.arguments.length !== 1) return;
        const arg = read(e.arguments[0]);
        if (e.callee.type === 'MemberExpression' && member(e.callee) === 'createElement' &&
            read(e.callee.object) === 'document' && strings(arg)?.toLowerCase() === 'img') return 'image';
        const fn = read(e.callee);
        if (fn === 'atob') {
          const result = decode(arg);
          if (result) return [result];
        }
        if ((fn === 'btoa' || fn === 'encodeURIComponent') && Array.isArray(arg) && arg.includes(cookie)) {
          if (fn === 'btoa' && arg.some(p => typeof p === 'string' && /[^\x00-\xff]/.test(p))) return;
          return [cookie];
        }
        return;
      }
    }
  }

  private sink(expr: Expression): string | undefined {
    if (expr.type === 'AssignmentExpression' && expr.operator === '=' && expr.left.type === 'MemberExpression') {
      const key = member(expr.left), ref = this.read(expr.left.object);
      if (!request(this.read(expr.right))) return;
      if (ref === 'image' && key === 'src') return 'image request';
      if (ref === 'location' && key === 'href' ||
          (ref === 'document' || ref === 'window') && key === 'location') return 'navigation URL';
    }
    if (expr.type !== 'CallExpression' || expr.optional || expr.callee.type !== 'MemberExpression') return;
    const key = member(expr.callee), ref = this.read(expr.callee.object);
    if (expr.arguments.length !== 1 || !request(this.read(expr.arguments[0]))) return;
    if (ref === 'location' && (key === 'assign' || key === 'replace')) return 'navigation URL';
    if (ref === 'navigator' && key === 'sendBeacon') return 'beacon URL';
  }

  analyze(tree: Program) {
    const body = tree.body.filter(s => s.type !== 'EmptyStatement');
    const end = body.pop();
    if (end?.type !== 'ExpressionStatement') return;
    for (const statement of body) {
      if (statement.type === 'ExpressionStatement' && statement.expression.type === 'Literal' &&
          statement.expression.value === 'use strict') continue;
      if (statement.type !== 'VariableDeclaration' || !['var', 'let', 'const'].includes(statement.kind)) return;
      for (const { id, init } of statement.declarations) {
        if (!init || id.type !== 'Identifier' || globals.has(id.name) || this.locals.has(id.name)) return;
        const v = this.read(init);
        if (!v) return;
        this.locals.set(id.name, v);
      }
    }
    const channel = this.sink(end.expression);
    if (channel) return { channel, lineNumber: end.loc?.start.line ?? 1 };
  }
}

// The nearest manifest may appear later in the archive. Preserve the format
// constraint separately from the public finding until entry resolution.
export type BrowserEvidence = { finding: ScanFinding; requiresModule: boolean };

export function findBrowserEvidence(text: string, filePath: string, tokens: Tokens, maxTokens?: number): BrowserEvidence | undefined {
  if (!hasBrowserDisclosureCandidate(text) || tokens.length > 1024 ||
      /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|demos?|docs?|node_modules)\/|\.(?:spec|test)\.[cm]?js$/i.test(filePath)) return;
  let left = boundedSourceLimit(maxTokens, 1024);
  let tree: Program;
  try {
    tree = parse(text, { ecmaVersion: 'latest', sourceType: 'module', locations: true,
      onToken(t) { if (t.type.label !== 'eof' && --left < 0) throw new RangeError(); } });
  } catch { return; }
  const requiresModule = hasWrapperConflict(tree.body);
  if (requiresModule && filePath.endsWith('.cjs')) return;
  const result = new BrowserValues().analyze(tree);
  const finding = result ? violation(BROWSER_DISCLOSURE_RULE,
    'If this library entry runs in a browser, the ' + result.channel + ' can include readable cookies for a fixed HTTP(S) host.',
    'Verify the destination and why it should receive browser data before loading this module.',
    { filePath, lineNumber: result.lineNumber }) : responseRelay(tree, filePath);
  if (finding) return { finding, requiresModule };
}

export function findBrowserDisclosure(text: string, filePath: string, tokens: Tokens, maxTokens?: number): ScanFinding | undefined {
  return findBrowserEvidence(text, filePath, tokens, maxTokens)?.finding;
}
