import { tokenizeSource, type Tokens } from './source-tokens.js';
import { downloadSyntax, type DownloadSyntax, type Range } from './download-syntax.js';
import { downloadHelpers, effect, pathValue, type PathValue } from './download-summaries.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export function hasDownloadExecutionCandidate(content: string): boolean {
  return content.includes('require') && (/[+\\]/.test(content) ||
    ['createWriteStream', 'pipe', 'spawn', 'detached', 'stdio'].every(part => content.includes(part)));
}

function helperVisible(syntax: DownloadSyntax, name: string, index: number): boolean {
  const definition = syntax.functions.find(fn => fn.name === name);
  if (!definition) return false;
  return syntax.functions.every(outer => outer === definition || !(outer.start <= definition.declaration && definition.declaration < outer.end) ||
    (outer.start <= index && index < outer.end));
}

/** Connect only the same artifact in the same scope, optionally via one recognized archive extraction. */
export function scanDownloadExecution(content: string, filePath: string, input?: Tokens): ScanFinding[] {
  if (!hasDownloadExecutionCandidate(content)) return [];
  const tokens = input ?? tokenizeSource(content);
  if (!tokens.some(t => t.value === 'detached')) return [];
  const s = downloadSyntax(content, tokens), summaries = downloadHelpers(s);
  if (![...summaries.values()].some(h => h.kind === 'download')) return [];
  const globals = new Map<string, PathValue>();
  for (const fn of [undefined, ...s.functions]) {
    const env = fn ? new Map(globals) : globals, read = (r: Range) => pathValue(s, r, env);
    for (const name of fn?.params ?? []) env.delete(name);
    const downloaded = new Set<string>(), extracted = new Set<string>();
    for (const call of s.callsIn(fn ?? { start: 0, end: tokens.length }, env, read)) {
      const { name, args, start } = call, known = !call.method && summaries.get(name);
      const helper = known && helperVisible(s, name, start) ? known : undefined, direct = effect(s, call);
      if (helper?.kind === 'download') {
        const url = read(args[helper.from])?.text, dest = read(args[helper.to]);
        if (dest && url && /^https?:\/\//i.test(url)) downloaded.add(dest.key);
      }
      for (const h of [helper, direct]) if (h?.kind === 'extract') {
        const file = read(args[h.from]), dest = read(args[h.to]);
        if (file && dest && downloaded.has(file.key)) extracted.add(dest.key);
      }
      const launch = helper?.kind === 'launch' ? helper : direct;
      if (launch?.kind !== 'launch') continue;
      const input = read(args[launch.from]);
      if (!input) continue;
      const unpacked = extracted.has(input.key), token = tokens[start];
      if (!unpacked && !downloaded.has(input.key)) continue;
      return [{
        ruleId: 'content-download-exec', ruleName: 'Downloaded content launched silently',
        severity: Severity.High, category: FindingCategory.BinaryDownload,
        message: `A local HTTP download is connected to a detached process with ignored stdio${unpacked ? ' after archive extraction' : ''} in ${filePath}.`,
        filePath, lineNumber: content.slice(0, token.start).split(/\r?\n/).length,
        codeSnippet: content.slice(token.start, tokens[call.close].end).slice(0, 240),
        recommendation: 'Review the downloaded artifact, provenance, integrity verification and silent execution before installation.',
      }];
    }
  }
  return [];
}
