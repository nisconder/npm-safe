import { lineAt, tokenizeSource, type SourceToken, type Tokens } from './source-tokens.js';
import { delimiterPairs, processModule } from './network-flow-expression.js';
import { view } from './source-binding-patterns.js';
import { Kind, Level, type ScanFinding } from './content-rule.js';

export const JAVASCRIPT_FILE = /\.(?:[cm]?[jt]s|[jt]sx)$/i;
const LOADER = /(?:^|[\\/])rundll32(?:\.exe)?$/i;
const methods = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync']);

function shadowsRequire({ id, v, is }: ReturnType<typeof view>, brace: number) {
  const arrow = is(brace - 2, '=', '>'), end = brace - (arrow ? 3 : 1);
  if (arrow && id(end)) return id(end) === 'require';
  if (v(end) !== ')') return false;
  let depth = 1, open = end - 1;
  for (; open >= Math.max(0, end - 256); open--) {
    if (v(open) === ')') depth++;
    if (v(open) === '(' && --depth === 0) break;
  }
  if (depth || !arrow && v(open - 1) !== 'function' && v(open - 2) !== 'function') return false;
  for (let i = open + 1; i < end; i++) {
    if (!depth && id(i) === 'require' && ['(', ','].includes(v(i - 1)) && [')', ',', '='].includes(v(i + 1))) return true;
    if (['(', '[', '{'].includes(v(i))) depth++;
    if ([')', ']', '}'].includes(v(i))) depth--;
  }
  return false;
}

/** First argv element only; path.join(...) is allowed without evaluating it. */
function dllEntrypoint(tokens: Tokens, start: number): boolean {
  if (tokens[start]?.value !== '[') return false;
  const strings: string[] = [];
  const delimiters = ['['];
  for (let index = start + 1; index < tokens.length && index < start + 128; index++) {
    const token = tokens[index];
    if (token.start - tokens[start].start > 4096) return false;
    if (delimiters.length === 1 && [',', ']'].includes(token.value)) {
      return strings.some((value) => /\.dll(?:,[A-Za-z_?@#$][\w?@#$]*)?$/i.test(value)) &&
        strings.some((value) => /(?:\.dll|^),[A-Za-z_?@#$][\w?@#$]*/i.test(value));
    }
    if (token.kind === 'opaque' || token.kind === 'regexp') return false;
    if (token.kind === 'string') strings.push(token.value);
    if (['(', '[', '{'].includes(token.value)) delimiters.push(token.value);
    if ([')', ']', '}'].includes(token.value)) {
      const expected = { ')': '(', ']': '[', '}': '{' }[token.value];
      if (delimiters.pop() !== expected) return false;
    }
  }
  return false;
}

/** A concealed receiver, property or program must feed a literal loader and a DLL entrypoint in this block. */
export function scanProcessContent(content: string, filePath: string, input?: Tokens): ScanFinding[] {
  if (!JAVASCRIPT_FILE.test(filePath)) return [];
  const tokens = input ?? tokenizeSource(content);
  if (![LOADER, processModule].every(re => tokens.some(t => t.kind === 'string' && re.test(t.value)))) return [];
  const s = view(tokens, delimiterPairs(tokens)), { id, str, v, is } = s;
  const frame = (shadow = false) => ({ aliases: new Map<string, SourceToken>(), shadow }), scopes = [frame()];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i], scope = scopes.at(-1)!;
    if (t.kind === 'punctuation' && v(i) === '{') { scopes.push(frame(scope.shadow || shadowsRequire(s, i))); continue; }
    if (t.kind === 'punctuation' && v(i) === '}') { if (scopes.length > 1) scopes.pop(); continue; }
    if (!id(i)) continue;
    if (id(i) === 'require' && (['const', 'let', 'var', 'function', 'class'].includes(v(i - 1)) || v(i + 1) === '=')) scope.shadow = true;
    const direct = !scope.shadow && v(i - 1) !== '.' && is(i, 'require', '(') &&
      v(i + 3) === ')' && processModule.test(str(i + 2) ?? '');
    const receiver = direct ? tokens[i + 2] : scope.aliases.get(v(i));
    if (!receiver) continue;
    if (direct && v(i - 3) === 'const' && id(i - 2) && v(i - 1) === '=') {
      const next = tokens[i + 4], asi = id(i + 4) && !['in', 'instanceof'].includes(v(i + 4)) &&
        /[\n\r\u2028\u2029]/.test(content.slice(tokens[i + 3].end, next?.start));
      if (!next || [';', '}'].includes(next.value) || asi) scope.aliases.set(v(i - 2), receiver);
    }
    const j = i + (direct ? 4 : 1), dot = v(j) === '.' && id(j + 1), property = tokens[j + 1];
    if (!dot && !(v(j) === '[' && str(j + 1) !== undefined && v(j + 2) === ']')) continue;
    const open = j + (dot ? 2 : 3), command = tokens[open + 1];
    if (!methods.has(property.value) || v(open) !== '(' || v(open + 2) !== ',' || !LOADER.test(str(open + 1) ?? '') ||
        !(receiver.concealed || property.concealed || command.concealed) || !dllEntrypoint(tokens, open + 3)) continue;
    return [{
      ruleId: 'content-concealed-native-exec', ruleName: 'Concealed native-library execution',
      severity: Level.High, category: Kind.CodeObfuscation, filePath, lineNumber: lineAt(content, t.start),
      message: `Published source conceals a child-process native-loader invocation with a DLL entrypoint in ${filePath}.`,
      recommendation: 'Review the reconstructed process call and native library before installation.',
      codeSnippet: content.slice(t.start, Math.min(tokens[open + 3].end, t.start + 240)),
    }];
  }
  return [];
}
