import { functionExpression, startupOwners } from './content-install-history.js';
import { shellTokens } from './readme-shell-signals.js';
import { requiredModuleAt, secretSyntax } from './secret-flow-syntax.js';
import { assignedValue } from './secret-flow-value.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const SELF_REMOVING_TRANSFER_RULE = {
  id: 'content-install-self-removing-transfer',
  name: 'Install hook writes a transfer script and schedules its own removal',
  description: 'The installation entry writes a shell script containing an HTTP transfer command. Its npm hook then requests deletion of that same installation entry.',
  severity: Severity.High, category: FindingCategory.InstallScript,
} as const;

export function hasWrittenTransferCandidate(source: string): boolean {
  // The lexer can join or unescape literals. An escaped newline is not a word
  // boundary in raw JavaScript, even when the next word starts a shell command.
  return source.includes('writeFile') && source.includes('require') && (source.includes('\\') ||
    source.includes('+') || (/https?:/i.test(source) && /curl|wget|Invoke-WebRequest|Invoke-RestMethod/i.test(source)));
}

function remoteUrl(value: string): boolean {
  if (!/^https?:\/\/[^\s"'<>\\$`|]+$/i.test(value) || !URL.canParse(value)) return false;
  const host = new URL(value).hostname;
  return !!host && !/^(?:localhost\.?|.*\.localhost\.?|127\.[\d.]+|\[::1\]|0\.0\.0\.0)$/i.test(host);
}

function transferCommand(script: string): boolean {
  for (const line of script.split(/[\r\n]+/)) {
    // Limit the command position to a transfer program or a literal PowerShell wrapper.
    const match = /^\s*@?(?:(?:powershell|pwsh)(?:\.exe)?\s+(?:-(?:NoProfile|NonInteractive)\s+)*-Command\s+(["']?)\s*)?(curl(?:\.exe)?|wget(?:\.exe)?|Invoke-WebRequest|Invoke-RestMethod)\s+(.+?)\s*$/i.exec(line);
    if (!match) continue;
    const [, quote, program, raw] = match;
    if (quote && !raw.endsWith(quote)) continue;
    const commandArgs = quote ? raw.slice(0, -1) : raw;
    let args = shellTokens(commandArgs);
    const redirect = args.findIndex(arg => arg.operator);
    if (redirect >= 0) {
      const previous = args[redirect - 1];
      const descriptor = previous && !previous.quoted && /^[12]$/.test(previous.value) && previous.end === args[redirect].start;
      const end = descriptor ? redirect - 1 : redirect;
      const suffix = commandArgs.slice(args[end].start);
      // A final output redirection changes neither the transfer arguments nor the destination URL.
      if (!/^(?:[12]?>[ \t]*(?:nul|\/dev\/null)|[12]>&[12])(?:[ \t]+(?:[12]?>[ \t]*(?:nul|\/dev\/null)|[12]>&[12]))*$/i.test(suffix)) continue;
      args = args.slice(0, end);
    }
    if (args.some((arg, i) => arg.start === args[i - 1]?.end)) continue;
    let url = false, supported = true;
    const curl = /^curl/i.test(program), wget = /^wget/i.test(program);
    for (let i = 0; i < args.length; i++) {
      const word = args[i].value;
      if (remoteUrl(word)) { url = true; continue; }
      if ((curl && word === '--url') || (!curl && !wget && /^-Uri$/i.test(word))) {
        if (!remoteUrl(args[++i]?.value ?? '')) { supported = false; break; }
        url = true; continue;
      }
      if ((curl && /^(?:-[fsSLk]*o|--output)$/.test(word)) ||
          (wget && /^(?:-[qnv]*O|--output-document)$/.test(word)) ||
          (!curl && !wget && /^-OutFile$/i.test(word))) {
        const output = args[++i]?.value;
        if (!output || output.startsWith('-')) { supported = false; break; }
        continue;
      }
      if ((curl && /^(?:-[fsSLk]+|--(?:location|silent|show-error|fail))$/.test(word)) ||
          (wget && /^(?:-[qnv]+|--quiet)$/.test(word)) ||
          (!curl && !wget && /^-UseBasicParsing$/i.test(word))) continue;
      supported = false; break;
    }
    if (supported && url) return true;
  }
  return false;
}

/** Collect file evidence here. The archive joins it to the exact self-removing hook at EOF. */
export function findWrittenTransfer(source: string, tokens: readonly SourceToken[]): number | undefined {
  if (tokens.length > 8192) return;
  const syntax = secretSyntax(source, tokens);
  const global = globalReferenceCheck(tokens, syntax.pairs, ['require']);
  const functions = new Map(syntax.functions.map(fn => [fn.end, fn]));
  let reachable: Set<number | undefined> | undefined;
  function literal(part: BindingRange | undefined): string | undefined {
    for (let depth = 0; part && depth < 8; depth++) {
      if (part.end !== part.start + 1) return;
      const token = tokens[part.start];
      if (token.kind === 'string') return token.value;
      if (token.kind !== 'identifier' || syntax.binding(token.value, part.start)?.values.length !== 1) return;
      part = assignedValue(syntax, token.value, part.start);
    }
  }
  for (let i = 0; i < tokens.length; i++) {
    const method = tokens[i + 2]?.value;
    if (method !== 'writeFile' && method !== 'writeFileSync') continue;
    if (tokens[i + 1]?.value !== '.' || tokens[i + 3]?.value !== '(' ||
        requiredModuleAt(syntax, i, method, global) !== 'fs') continue;
    const close = syntax.pairs.get(i + 3);
    if (close === undefined) continue;
    const args = topLevelRanges(tokens, syntax.pairs, i + 4, close);
    if (method === 'writeFile') {
      const handler = args.pop();
      const fn = handler && functions.get(handler.end - 1);
      if (!handler || !fn || !functionExpression(syntax, handler.start, handler.end, fn)) continue;
    }
    if (args.length !== 2 && !(args.length === 3 && /^utf-?8$/i.test(literal(args[2]) ?? ''))) continue;
    const path = literal(args[0]);
    if (!path || !/^(?:\.\/)?[\w][\w ./-]*\.(?:sh|bash|bat|cmd|ps1)$/i.test(path)) continue;
    const script = literal(args[1]);
    if (!script || !transferCommand(script)) continue;
    reachable ??= startupOwners(syntax, () => false);
    if (reachable.has(syntax.owner(i))) return source.slice(0, tokens[i].start).split(/\r?\n/).length;
  }
}

export function selfRemovingTransferFinding(filePath: string, lineNumber: number): ScanFinding {
  const { id: ruleId, name: ruleName, severity, category } = SELF_REMOVING_TRANSFER_RULE;
  return { ruleId, ruleName, severity, category, filePath, lineNumber,
    message: 'This npm installation entry writes a shell script containing an HTTP transfer command. Its lifecycle command requests removal of the entry after Node exits successfully.',
    recommendation: 'Review the generated script, its network destination and the reason for deleting the installation source.' };
}
