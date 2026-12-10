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
    if (['if','while'].includes(value) && tokens[i + 1]?.value === '(' && pairs.get(i + 1) === i + 3) {
      const test = tokens[i + 2];
      const end = statementEnd(i + 4);
      if (test.kind !== 'string' && ['false','0','null'].includes(test.value)) exclude(i + 4, end);
      if (test.kind === 'identifier' && test.value === 'true' && value === 'if' && end !== undefined && tokens[end + 1]?.value === 'else') {
        exclude(end + 2, statementEnd(end + 2));
      }
    }
    if (['return','throw'].includes(value) && ['{',';'].includes(tokens[i - 1]?.value) && blocks.length) {
      const end = expressionEnd(tokens, i + 1, pairs, content);
      if (end !== undefined) exclude(end, blocks.at(-1));
    }
  }
  for (let i = 1; i < changes.length; i++) changes[i] += changes[i - 1];
  return index => changes[index] === 0;
}
