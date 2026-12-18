import type { FindingCategory, Severity, ScanFinding, ScanRule } from './types.js';

/** The same metadata backs the public catalog and the finding. Keep the literal API types. */
export function rule<I extends string, N extends string, S extends Severity, C extends FindingCategory, D extends string>(
  id: I, name: N, severity: S, category: C, description: D,
) {
  return { id: `content-${id}`, name, description, severity, category } as const;
}

type Rule = Pick<ScanRule, 'id' | 'name' | 'severity' | 'category'>;
export const classification = ({ id: ruleId, name: ruleName, severity, category }: Rule) =>
  ({ ruleId, ruleName, severity, category });
export function violation(rule: Rule, message: string, recommendation: string, detail?: Partial<ScanFinding>): ScanFinding {
  return { ...classification(rule), message, recommendation, ...detail };
}
export const candidate = (...terms: (string | RegExp)[]) => (source: string) =>
  terms.every(term => typeof term === 'string' ? source.includes(term) : term.test(source));
export { FindingCategory as Kind, Severity as Level, type ScanFinding } from './types.js';
