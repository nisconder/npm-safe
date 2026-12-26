import { isRecord } from '../json.js';
import { validatePackageName } from '../registry/validator.js';
import { rule, violation, Kind, Level } from './content-rule.js';
import { boundedSourceLimit, tokenizeSourceDetailed } from './source-tokens.js';

export const MISSING_ENTRY_RULE = rule('missing-dependency-entry', 'Missing entry with blank dependency ranges',
  Level.High, Kind.SuspiciousDep,
  'A manifest-only archive declares a missing JavaScript entry and at least three runtime dependencies, all with blank ranges.');

const fields = new Set(['name', 'version', 'main', 'description', 'license', 'dependencies']);
// A metapackage can intentionally have no implementation. Keep instructional
// packages and documented dependency collections outside this structural check.
const collection = /\b(?:meta(?:[- ]?package)?s?|aggregat(?:e|or|ion)s?|bundles?|collections?|dependency[- ]?packs?|presets?|toolkits?|starters?|plugins?)\b/i;
const teaching = /\b(?:fixtures?|examples?|tutorials?|demos?|templates?|workshops?|playgrounds?|exercises?)\b/i;
const purpose = (text: string) => collection.test(text) || teaching.test(text) ||
  /\b(?:dependencies only|only dependencies|install[s]? (?:the )?dependencies)\b|元包|依赖集合|工具包|示例|教程|练习/i.test(text);

/** Only called for a complete ordinary archive containing exactly package/package.json. */
export function missingEntry(pkg: Record<string, unknown>, source: string, limit?: number) {
  if (typeof pkg.main !== 'string' || !/^(?:\.\/)?(?:[\w-]+\/)*[\w-]+\.[cm]?js$/.test(pkg.main) ||
      !isRecord(pkg.dependencies) || Object.keys(pkg).some(k => !fields.has(k)) ||
      typeof pkg.description !== 'string' || !pkg.description.trim() || pkg.description.length > 512 ||
      typeof pkg.name !== 'string' || purpose(pkg.name.replaceAll('_', '-')) || purpose(pkg.description) ||
      pkg.license !== undefined && typeof pkg.license !== 'string') return;
  const deps = Object.entries(pkg.dependencies);
  if (deps.length < 3 || deps.length > 64 || deps.some(([name, range]) =>
    !validatePackageName(name).valid || name === pkg.name || typeof range !== 'string' || !/^[ \t]*$/.test(range))) return;

  // Every accepted property is scalar except the one dependency map. A larger
  // number of separators would mean JSON.parse silently replaced a duplicate.
  const { tokens, truncated } = tokenizeSourceDetailed(source, { maxTokens: boundedSourceLimit(limit, 512) });
  if (truncated || tokens.filter(t => t.kind === 'punctuation' && t.value === ':').length !==
      Object.keys(pkg).length + deps.length) return;
  return violation(MISSING_ENTRY_RULE,
    'Only package.json was published. The declared JavaScript entry is missing and all ' + deps.length +
      ' runtime dependencies have blank version ranges.',
    'Confirm this is an intentional dependency collection. Check the resolved versions and their install scripts.',
    { filePath: 'package/package.json' });
}
