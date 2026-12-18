import { stringEntries } from '../../json.js';
import type { ManifestContext, SourceCandidate, SourceSignals, RankedSource } from './types.js';
import type { traceSourceReferences } from './source-references.js';

const SOURCE = /\.(?:[cm]?[jt]sx?|sh|bash|zsh|fish|ps1|cmd|bat|py|rb|pl)$/i;
const README = /(?:^|\/)readme(?:\.(?:md|txt|markdown))?$/i;
const DECLARATION = /\.d\.(?:[cm]?ts|tsx)$/i;
const SIGNALS: [string, RegExp][] = [
  ['lifecycle-or-entry', /"(?:preinstall|install|postinstall|prepare|prepublish|prepublishOnly|main|module|exports|bin)"\s*:/g],
  ['network', /\b(?:fetch|https?|axios|request|Socket|WebSocket|resolveTxt|Resolver|sendBeacon|Logtail)\b/g],
  ['process', /\b(?:child_process|execSync|execFile|exec|spawn|fork|powershell|curl|wget|rundll32)\b/g],
  ['files-or-secrets', new RegExp('\\b(?:' +
    'readFileSync|readFile|createReadStream|writeFile|unlinkSync|rmdirSync|rmSync|' +
    'process\\.env|privateKey|secretKey|mnemonic|credential|NPM_TOKEN|GITHUB_TOKEN)\\b', 'g')],
  ['encoded-or-dynamic', /\b(?:eval|Function|atob|fromCharCode|parseInt|base64)\b|(?:\\x[\da-f]{2}){4,}|(?:\\u[\da-f]{4}){4,}/gi],
];
const CONTEXT_SIGNALS: [string, RegExp][] = [
  ['dynamic-execution-context', /\b(?:eval|Function)\s*\(/g],
  ['worker-context', /\bnew\s+(?:Worker|WorkerThread)\s*\(/g],
  ['worker-evaluation-option', /(?:['"]eval['"]|\beval)\s*:\s*(?:true\b|!!\s*\[\s*\]|!0\b)/g],
  ['encoded-payload-context',
    /(?:[\uFE00-\uFE0F\u{E0100}-\u{E01EF}]){8,}|(?:\\x[\da-f]{2}){32,}|(?:\\u[\da-f]{4}){32,}/giu],
  ['decoder-context', /\b(?:codePointAt|fromCodePoint|fromCharCode|atob)\s*\(/g],
  ['stream-transfer-context', /\.\s*(?:pipe|pipeTo)\s*\(/g],
];

function collectMatches(text: string, rules: readonly [string, RegExp][], includeEnd = false) {
  const kinds: string[] = [], positions = new Set<number>();
  for (const [kind, regex] of rules) {
    // Only the first and last eight matches matter. Positions are sorted after sampling.
    const picked: RegExpExecArray[] = [];
    let n = 0;
    for (const match of text.matchAll(regex)) {
      picked[n < 16 ? n : 8 + n % 8] = match;
      n++;
    }
    if (!n) continue;
    kinds.push(kind);
    for (const m of picked) {
      positions.add(m.index);
      if (includeEnd && kind === 'encoded-payload-context') positions.add(m.index + m[0].length - 1);
    }
  }
  return { kinds, positions: [...positions].sort((a, b) => a - b) };
}
export const isReadme = (path: string): boolean => README.test(path);
export const isDeclaration = (path: string): boolean => DECLARATION.test(path);
export function sourceCandidate(path: string, data: Buffer): boolean {
  if (SOURCE.test(path) || README.test(path)) return true;
  const head = data.subarray(0, 128).toString('utf8');
  return head.startsWith('#!') && /(?:node|sh|python|ruby|perl|pwsh)/i.test(head);
}
function strings(value: unknown, depth = 0): string[] {
  if (depth > 8) return [];
  if (typeof value === 'string') return [value.slice(0, 2000)];
  if (!value || typeof value !== 'object') return [];
  return Object.values(value).slice(0, 64).flatMap(child => strings(child, depth + 1)).slice(0, 128);
}
export function manifestContext(manifest: Record<string, unknown>): ManifestContext {
  const scriptRe = /^(?:preinstall|install|postinstall|prepare|prepublish|prepublishOnly|start)$/;
  const lifecycleScripts = Object.fromEntries(stringEntries(manifest.scripts)
    .filter(([k]) => scriptRe.test(k)).map(([k, v]) => [k, v.slice(0, 500)]));
  const context: ManifestContext = {
    description: typeof manifest.description === 'string' ? manifest.description.slice(0, 1000) : '',
    type: manifest.type === 'module' || manifest.type === 'commonjs' ? manifest.type : undefined,
    declaredEntryPaths: [...new Set([manifest.main, manifest.module, ...strings(manifest.exports),
      ...strings(manifest.bin)].filter((v): v is string => typeof v === 'string'))]
      .slice(0, 32).map(v => v.slice(0, 500)),
    lifecycleScripts,
    dependencyNames: [...new Set([
      ...Object.keys(manifest.dependencies ?? {}), ...Object.keys(manifest.optionalDependencies ?? {}),
    ])].sort().slice(0, 80).map(v => v.slice(0, 214)),
  };
  for (const list of [context.dependencyNames, context.declaredEntryPaths])
    while (list.length && JSON.stringify(context).length > 6000) list.pop();
  return context;
}
export function signalPositions(text: string): SourceSignals {
  const { kinds, positions } = collectMatches(text, SIGNALS);
  const { kinds: contextKinds, positions: priorityPositions } = collectMatches(text, CONTEXT_SIGNALS, true);
  if (contextKinds.includes('worker-context') && contextKinds.includes('worker-evaluation-option')) {
    contextKinds.push('dynamic-worker-context');
  }
  return { kinds, positions, contextKinds, priorityPositions };
}
export function rankSources(
  files: SourceCandidate[],
  { entryPaths, reachable, resources, possibleResources }: ReturnType<typeof traceSourceReferences>,
): RankedSource[] {
  return files.map(file => {
    const signal = signalPositions(file.text);
    const reasons: string[] = [];
    const declaration = isDeclaration(file.path);
    const structural = signal.contextKinds.some(k =>
      k === 'dynamic-execution-context' || k === 'dynamic-worker-context' || k === 'encoded-payload-context');
    let tier = declaration ? 100 : 400;
    const pick = (ok: boolean, t: number, reason: string) => ok ? (tier = t, reasons.push(reason), true) : false;
    pick(entryPaths.has(file.path), declaration ? 200 : 900, 'declared-entry-or-lifecycle') ||
      pick(resources.has(file.path) || (file.resource && reachable.has(file.path)), 850, 'runtime-file-reference') ||
      pick(possibleResources.has(file.path), 750, 'possible-runtime-file-reference') ||
      pick(reachable.has(file.path), declaration ? 100 : structural ? 800 : 600, 'relative-source-reference') ||
      (!declaration && structural && (tier = 700));
    if (declaration) reasons.push('type-declaration-context');
    if (file.resource) reasons.push('referenced-text-resource');
    if (!file.readme && signal.kinds.length) reasons.push(...signal.kinds);
    if (!file.readme && !declaration) reasons.push(...signal.contextKinds);
    if (file.readme) { tier = 0; reasons.push('documentation-context'); }
    if (file.manifest) { tier = 1000; reasons.push('archive-manifest'); }
    if (!reasons.length) reasons.push('deterministic-source-coverage');
    const priority = tier + (!file.readme && !declaration ? signal.kinds.length : 0);
    return { ...file, ...signal, declaration, priority, reasons };
  }).sort((a, b) => b.priority - a.priority || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}
