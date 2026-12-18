import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { startupOwners } from './startup-control-flow.js';
import { shellTokens } from './readme-shell-signals.js';
import { inspect, type Tokens } from './source-inspection.js';

export const SELF_REMOVING_TRANSFER_RULE = rule('install-self-removing-transfer', 'Install hook writes a transfer script and schedules its own removal',
  Level.High, Kind.InstallScript,
  'The installation entry writes a shell script containing an HTTP transfer command. Its npm hook then requests deletion of that same installation entry.');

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
  lines: for (const line of script.split(/[\r\n]+/)) {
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
    const curl = /^curl/i.test(program), wget = /^wget/i.test(program);
    const address = curl ? /^--url$/ : wget ? undefined : /^-Uri$/i;
    const output = curl ? /^(?:-[fsSLk]*o|--output)$/ : wget ? /^(?:-[qnv]*O|--output-document)$/ : /^-OutFile$/i;
    const flag = curl ? /^(?:-[fsSLk]+|--(?:location|silent|show-error|fail))$/ : wget ? /^(?:-[qnv]+|--quiet)$/ : /^-UseBasicParsing$/i;
    let url = false;
    for (let i = 0; i < args.length; i++) {
      const word = args[i].value;
      if (remoteUrl(word)) url = true;
      else if (address?.test(word)) {
        if (!remoteUrl(args[++i]?.value ?? '')) continue lines;
        url = true;
      } else if (output.test(word)) {
        const file = args[++i]?.value;
        if (!file || file.startsWith('-')) continue lines;
      } else if (!flag.test(word)) continue lines;
    }
    if (url) return true;
  }
  return false;
}

/** The archive joins this evidence to the exact self-removing hook at EOF. */
export function findWrittenTransfer(source: string, tokens: Tokens): number | undefined {
  if (tokens.length > 8192) return;
  const s = inspect(source, tokens);
  let reached: Set<number | undefined> | undefined;
  for (const i of s.calls('writeFile', 'writeFileSync')) {
    if (s.moduleAt(i) !== 'fs') continue;
    const args = s.args(i + 3);
    if (!args.length || s.v(i + 2) === 'writeFile' && !s.handler(args.pop()!)) continue;
    if (args.length !== 2 && !(args.length === 3 && /^utf-?8$/i.test(s.one(s.resolve(args[2])) ?? ''))) continue;
    const path = s.one(s.resolve(args[0]));
    if (!path || !/^(?:\.\/)?[\w][\w ./-]*\.(?:sh|bash|bat|cmd|ps1)$/i.test(path)) continue;
    const script = s.one(s.resolve(args[1]));
    if (script && transferCommand(script) && (reached ??= startupOwners(s, () => false)).has(s.owner(i))) return s.line(i, false);
  }
}

export function selfRemovingTransferFinding(filePath: string, lineNumber: number): ScanFinding {
  return violation(SELF_REMOVING_TRANSFER_RULE,
    'This npm installation entry writes a shell script containing an HTTP transfer command. Its lifecycle command requests removal of the entry after Node exits successfully.',
    'Review the generated script, its network destination and the reason for deleting the installation source.',
    { filePath, lineNumber });
}
