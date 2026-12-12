import { expressionEnd } from './network-flow-expression.js';
import type { SecretSyntax } from './secret-flow-syntax.js';

/** Discard statically disabled branches and statements following an unconditional block exit. */
export function executablePositions(syntax: SecretSyntax): (index: number) => boolean {
  const { tokens, pairs, content } = syntax;
  const changes = new Int32Array(tokens.length + 1), blocks: number[] = [];
  function exclude(start: number, end: number | undefined) {
    if (end !== undefined && end > start) { changes[start]++; changes[end]--; }
  }
  function statementEnd(start: number): number | undefined {
    if (tokens[start]?.value === '{') return pairs.get(start);
    return expressionEnd(tokens, start, pairs, content);
  }
  for (let i = 0; i < tokens.length; i++) {
    const value = tokens[i].value;
    if (value === '}' && blocks.at(-1) === i) blocks.pop();
    if (value === '{' && pairs.has(i)) blocks.push(pairs.get(i)!);
    if (tokens[i].kind !== 'identifier' || tokens[i - 1]?.value === '.') continue;
    // A literal at the start of an expression can suppress the right operand.
    // Stop before a lower-precedence operator (false && a || b still evaluates b).
    const op = value === 'true' ? '|' : value === 'false' || value === 'null' ? '&' : undefined;
    if (op && (!i || [';', '{', '(', ',', '=', 'return'].includes(tokens[i - 1].value)) &&
        tokens[i + 1]?.value === op && tokens[i + 2]?.value === op) {
      let end = expressionEnd(tokens, i + 3, pairs, content);
      if (end !== undefined) {
        for (let j = i + 3; j < end; j++) {
          const close = pairs.get(j);
          if (close !== undefined) { j = close; continue; }
          if (tokens[j].kind === 'punctuation' && (['?', ':'].includes(tokens[j].value) ||
              (op === '&' && tokens[j].value === '|' && tokens[j + 1]?.value === '|'))) {
            end = j;
            break;
          }
        }
        exclude(i + 3, end);
      }
    }
    if (['if','while'].includes(value) && tokens[i + 1]?.value === '(' && pairs.get(i + 1) === i + 3) {
      const test = tokens[i + 2];
      const end = statementEnd(i + 4);
      if (test.kind !== 'string' && ['false','0','null'].includes(test.value)) exclude(i + 4, end);
      if (test.kind === 'identifier' && test.value === 'true' && value === 'if' && end !== undefined && tokens[end + 1]?.value === 'else') {
        exclude(end + 2, statementEnd(end + 2));
      }
    }
    if (['return','throw'].includes(value) && (!i || ['{',';'].includes(tokens[i - 1]?.value)) &&
        tokens[i + 1]?.value !== ':') {
      const asi = value === 'return' && /[\r\n\u2028\u2029]/.test(content.slice(tokens[i].end, tokens[i + 1]?.start));
      const end = asi ? i + 1 : expressionEnd(tokens, i + 1, pairs, content);
      if (end !== undefined && (asi || tokens[end]?.value !== ',')) exclude(end, blocks.at(-1) ?? tokens.length);
    }
  }
  for (let i = 1; i < changes.length; i++) changes[i] += changes[i - 1];
  return index => changes[index] === 0;
}
