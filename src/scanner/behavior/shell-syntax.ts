/** Parse only inert strings. A malformed or unsupported command invalidates the entire list. */
export type Piece = string | { readonly variable: string } | { readonly capture: readonly Command[] };
export interface Word {
  readonly pieces: readonly Piece[]; readonly quoted: boolean;
  readonly unquotedExpansion?: boolean; readonly pattern?: boolean;
}
export interface Command {
  readonly words: readonly Word[]; readonly assignment?: string; readonly after: '|' | '&&' | ';' | 'end';
  readonly redirected: boolean; readonly newline?: boolean;
}
export const plain = (w?: Word) => w && !w.pattern && w.pieces.every(p => typeof p === 'string') ? w.pieces.join('') : undefined;
export const variable = /^[A-Za-z_]\w{0,63}$/;
const redirect = /^(?:1?>[ \t]*\/dev\/null(?:[ \t]+2>&1)?|2>[ \t]*\/dev\/null)(?=[ \t]*(?:[;\n)]|$))/;

export function parseCommands(text: string): readonly Command[] | undefined {
  if (!text || text.length > 2048 || /[\0\r\x60]/.test(text)) return;
  let pos = 0, wordsLeft = 128, commandsLeft = 48, expansionsLeft = 48;
  const take = (pattern: RegExp) => {
    const match = pattern.exec(text.slice(pos))?.[0] ?? '';
    pos += match.length;
    return match;
  };
  function word(depth: number): Word | undefined {
    if (--wordsLeft < 0) return;
    const pieces: Piece[] = [];
    let buffer = '', double = false, quoted = false, pattern = false, unquotedExpansion = false;
    while (pos < text.length && (double || !/[\s;&|()<>]/.test(text[pos]))) {
      const c = text[pos++];
      if (c === '"' || c === '\\' || !double && c === "'") quoted = true;
      if (c === '"') double = !double;
      else if (!double && c === "'") {
        const literal = take(/^[^']*'/);
        if (!literal) return;
        buffer += literal.slice(0,-1);
      } else if (c === '\\') {
        if (pos === text.length || text[pos] === '\n') return;
        if (double && !/["$\\]/.test(text[pos])) buffer += '\\';
        buffer += text[pos++];
      } else if (c === '$') {
        if (--expansionsLeft < 0) return;
        if (!double) unquotedExpansion = true;
        if (buffer) pieces.push(buffer);
        buffer = '';
        if (take(/^\(/)) {
          const capture = list(depth + 1);
          if (!capture || text[pos++] !== ')') return;
          pieces.push({ capture });
        } else {
          const braced = take(/^\{/), name = take(/^[a-zA-Z_]\w{0,63}(?!\w)/);
          if (!name || braced && text[pos++] !== '}') return;
          pieces.push({ variable: name });
        }
      } else {
        if (!double && /[#{}]/.test(c)) return;
        if (!double && /[*?[\]~]/.test(c)) pattern = true;
        buffer += c;
      }
    }
    if (buffer) pieces.push(buffer);
    if (!double && (quoted || pieces.length)) return { pieces, quoted, pattern, unquotedExpansion };
  }
  function list(depth: number): Command[] | undefined {
    if (depth > 2) return;
    const result: Command[] = [];
    while (pos < text.length) {
      take(/^\s+/);
      if (pos === text.length || text[pos] === ')') break;
      if (--commandsLeft < 0) return;
      const assignment = take(/^[a-zA-Z_]\w{0,63}=/).slice(0,-1) || undefined;
      const words: Word[] = [];
      let redirected = false;
      while (pos < text.length) {
        if (take(redirect)) redirected = true;
        else {
          const arg = word(depth);
          if (!arg) return;
          words.push(arg);
        }
        take(/^[ \t]+/);
        if (pos === text.length || /[\n;&|)]/.test(text[pos])) break;
        if (redirected || assignment) return;
      }
      if (!words.length || assignment && words.length !== 1) return;
      const separator = take(/^(&&|[|;\n])/), newline = separator === '\n';
      const after = separator === '&&' || separator === '|' ? separator : separator ? ';' : 'end';
      if (after === 'end' && pos < text.length && text[pos] !== ')') return;
      result.push({ words, assignment, after, redirected, newline });
      if (after === 'end') break;
    }
    const end = result.at(-1)?.after;
    if (end === 'end' || end === ';') return result;
  }
  const commands = list(0);
  if (pos === text.length) return commands;
}
