import { parse, type Expression } from 'acorn';
import type { GlobalCheck } from '../host-identity-values.js';
import type { SecretSyntax } from '../secret-flow-syntax.js';
import { FindingCategory, Severity, type ScanFinding } from '../types.js';

export const STANDALONE_PUBLICATION_RULE = {
  id: 'content-standalone-publication', name: 'Bundled automated publication with a randomized name',
  description: 'A standalone module schedules publication after writing a randomized package name. Its package entry path is unconfirmed.',
  severity: Severity.High, category: FindingCategory.SuspiciousDep,
} as const;

/** The existing publication proof identifies the exact generator call. Require an
 * unshadowed random value to reach its return, not simply another use of randomness. */
export function randomizedName(s: SecretSyntax, call: number, global: GlobalCheck): boolean {
  const { tokens } = s;
  const fn = s.functionForCall(tokens[call].value, call);
  if (!fn || tokens[fn.start - 2]?.value !== '(' || tokens[fn.start - 1]?.value !== ')' || tokens[fn.start].value !== '{'
      || fn.end - fn.start > 512 || s.pairs.get(call + 1) !== call + 2) return false;
  const begin = tokens[fn.start].start;
  const text = s.content.slice(begin, tokens[fn.end].end);
  if (text.length > 8192 || !text.includes('random')) return false;
  const valid = new Set<number>();
  for (let i = fn.start; i < fn.end; i++) {
    if (tokens[i].value === 'Math' && global(i, 'Math') && s.owner(i) === fn.id) valid.add(tokens[i].start - begin);
  }

  const labels = new Set<string>();
  function random(expr: Expression, depth = 0): boolean {
    if (depth > 20) return false;
    const derived = (item: Expression) => random(item, depth + 1);
    switch (expr.type) {
      case 'Identifier': return labels.has(expr.name);
      case 'TemplateLiteral': return expr.expressions.some(derived);
      case 'BinaryExpression':
        return ['+', '-', '*'].includes(expr.operator) && expr.left.type !== 'PrivateIdentifier' &&
          (derived(expr.left) || derived(expr.right));
      case 'MemberExpression':
        return expr.computed && expr.property.type !== 'PrivateIdentifier' && derived(expr.property);
      case 'CallExpression': {
        const c = expr.callee;
        if (c.type !== 'MemberExpression' || c.computed || c.object.type !== 'Identifier' ||
            c.object.name !== 'Math' || !valid.has(c.object.start) || c.property.type !== 'Identifier') return false;
        if (c.property.name === 'random') return expr.arguments.length === 0;
        return ['floor', 'ceil', 'round', 'trunc'].includes(c.property.name) && expr.arguments.length === 1 &&
          expr.arguments[0].type !== 'SpreadElement' && derived(expr.arguments[0]);
      }
      default: return false;
    }
  }
  try {
    const [block] = parse(text, { ecmaVersion: 'latest', allowReturnOutsideFunction: true }).body;
    if (block.type !== 'BlockStatement') return false;
    for (const statement of block.body) {
      if (statement.type === 'ReturnStatement') return !!statement.argument && random(statement.argument);
      if (statement.type !== 'VariableDeclaration' || statement.kind !== 'const') return false;
      for (const d of statement.declarations) {
        if (d.id.type !== 'Identifier' || !d.init) return false;
        if (random(d.init)) labels.add(d.id.name);
      }
    }
  } catch { /* No evidence from an unsupported body. */ }
  return false;
}

export function standalonePublication(finding: ScanFinding): ScanFinding {
  const rule = STANDALONE_PUBLICATION_RULE;
  return { ...finding, ruleId: rule.id, ruleName: rule.name, severity: rule.severity, category: rule.category,
    publication: { nameSource: 'randomized', activation: 'unverified' },
    message: 'A bundled module schedules a manifest rewrite with a randomized name and attempts publication if loaded. No package startup path was verified.',
    recommendation: 'Inspect the publication routine and identify whether and how this module is invoked.' };
}
