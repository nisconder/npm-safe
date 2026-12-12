/** Shell pipelines are executable evidence only when passed to a bound process API. */
import { findProcessCommand } from './content-network-signals.js';
import { delimiterPairs } from './network-flow-expression.js';
import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { tokenizeSource, type SourceToken } from './source-tokens.js';
import { hasFileDownloadCommand, launchesDownloadedFile } from './shell-file-launch.js';
import { shellTokens } from './readme-shell-signals.js';
import { secretSyntax } from './secret-flow-syntax.js';
import { executablePositions } from './startup-control-flow.js';

export const REMOTE_SHELL_PATTERN =
  /(?:\b(?:curl|wget)\b[^\r\n]{0,400}(?:\||&&|;)\s*(?:sudo\s+)?(?:sh|bash|zsh|powershell|pwsh|cmd)\b|(?:Invoke-WebRequest|DownloadString|WebClient)[^\r\n]{0,500}(?:Invoke-Expression|\biex\b|Start-Process))/i;

/** A necessary lexical gate, including statically concealed module/command strings. */
export function hasRemoteShellCandidate(content: string): boolean {
  return REMOTE_SHELL_PATTERN.test(content) || /[+\\]/.test(content) ||
    (content.includes('curl') && content.includes('|') && content.includes('/bin/')) ||
    (content.includes('child_process') && hasFileDownloadCommand(content));
}

export interface RemoteShellExecutionSignal {
  readonly start: number;
  readonly end: number;
  readonly redact?: boolean;
}

/** A simple HTTP download must write to stdout and its sole consumer must
 * be a standard absolute shell path with no script or command argument. */
function feedsAbsoluteInterpreter(command: string): boolean {
  if (command.length > 1024 || !command.includes('/bin/') || /[\r\n$<>;&\x60\\]/.test(command)) return false;
  const words = shellTokens(command, true);
  if (words.length < 4 || words.length > 12 || words.at(-1)!.end !== command.trimEnd().length ||
      !/^(?:\/(?:usr\/)?bin\/)?curl$/.test(words[0].value)) return false;
  const shell = words.at(-1)!, pipe = words.at(-2)!, target = words.at(-3)!;
  if (!pipe.operator || pipe.value !== '|' || !/^\/(?:usr\/)?bin\/(?:sh|bash|dash|zsh)$/.test(shell.value) ||
      !words.slice(1,-3).every(w => /^-[fsSLk]+$/.test(w.value))) return false;
  if (target.operator || target.value.startsWith('-') ||
      !/^(?:https?:\/\/)?[a-z\d.-]+\.[a-z\d-]+(?::\d+)?(?:\/[^\s|]*)?$/i.test(target.value)) return false;
  try {
    const url = new URL(target.value.includes('://') ? target.value : 'https://' + target.value);
    return !!url.hostname && !url.username && !url.password;
  } catch { return false; }
}

/**
 * Bounded literal/alias command strings only. Regexes, comments and strings
 * used as data are not commands. This does not evaluate templates, arbitrary
 * expressions, dynamically loaded modules or interprocedural flows.
 */
export function findRemoteShellExecution(
  content: string,
  suppliedTokens?: readonly SourceToken[],
): RemoteShellExecutionSignal | undefined {
  const tokens = suppliedTokens ?? tokenizeSource(content);
  const pairs = delimiterPairs(tokens);
  let syntax: ReturnType<typeof secretSyntax> | undefined;
  let enabled: ReturnType<typeof executablePositions> | undefined;
  return findProcessCommand(content, tokens, ({ method, args, constant, start, end, firstToken }) => {
    const command = constant(args[0]);
    if (command === undefined) return;
    const signal = { start, end };
    const launchesRemoteContent = (text: string): boolean => REMOTE_SHELL_PATTERN.test(text) || launchesDownloadedFile(text);
    if (['exec', 'execSync'].includes(method) && launchesRemoteContent(command)) return signal;
    if (['exec', 'execSync'].includes(method) && tokens.length <= 8192 && feedsAbsoluteInterpreter(command)) {
      syntax ??= secretSyntax(content, tokens);
      enabled ??= executablePositions(syntax);
      if (enabled(firstToken) && !syntax.mutated(tokens[firstToken].value, firstToken, method)) {
        return { ...signal, redact: true };
      }
    }

    const array = args[1];
    const argv = array && tokens[array.start]?.value === '[' && pairs.get(array.start) === array.end - 1
      ? topLevelRanges(tokens, pairs, array.start + 1, array.end - 1).filter(range => range.end > range.start)
      : [];
    const shell = command.replace(/\\/g, '/').split('/').at(-1)!.toLowerCase();
    const commandFlag = (flag: string | undefined) => {
      if (flag === undefined) return false;
      if (/^(?:sh|bash|zsh|dash)(?:\.exe)?$/.test(shell)) return /^-[a-z]*c[a-z]*$/i.test(flag);
      if (/^(?:powershell|pwsh)(?:\.exe)?$/.test(shell)) return /^(?:-command|-c)$/i.test(flag);
      return /^(?:cmd)(?:\.exe)?$/.test(shell) && /^\/[ck]$/i.test(flag);
    };
    for (let index = 0; index + 1 < argv.length; index++) {
      const flag = constant(argv[index]);
      if (flag === undefined || flag === '--' || /^(?:-file|--file)$/i.test(flag)) break;
      if (commandFlag(flag)) {
        const source = constant(argv[index + 1]);
        if (source !== undefined && launchesRemoteContent(source)) return signal;
        break;
      }
      // Once a script/file is selected, subsequent argv is data for that file.
      if (/^(?:sh|bash|zsh|dash)(?:\.exe)?$/.test(shell) && !flag.startsWith('-')) break;
      if (/^(?:powershell|pwsh)(?:\.exe)?$/.test(shell)) {
        if (/^-(?:ExecutionPolicy|InputFormat|OutputFormat|WindowStyle|WorkingDirectory|Version)$/i.test(flag)) index++;
        else if (!/^-(?:NoProfile|NonInteractive|NoLogo|Sta|Mta)$/i.test(flag)) break;
      }
      if (/^cmd(?:\.exe)?$/.test(shell) && !flag.startsWith('/')) break;
    }

    // spawn/execFile execute a pipeline string only with an explicit shell.
    const options = argv.length || (array && tokens[array.start]?.value === '[') ? args[2] : args[1];
    const explicitShell = (range?: BindingRange): boolean => {
      if (!range || tokens[range.start]?.value !== '{' || pairs.get(range.start) !== range.end - 1) return false;
      let enabled = false;
      for (const property of topLevelRanges(tokens, pairs, range.start + 1, range.end - 1)) {
        let key = tokens[property.start], colon = property.start + 1;
        if (key?.value === '.') { enabled = false; continue; }
        if (key?.value === '[') {
          if (pairs.get(property.start) !== property.start + 2 || tokens[property.start + 1]?.kind !== 'string') {
            enabled = false;
            continue;
          }
          key = tokens[property.start + 1];
          colon = property.start + 3;
        }
        if (!['identifier', 'string'].includes(key?.kind) || key.value !== 'shell') continue;
        const value = tokens[colon + 1];
        enabled = tokens[colon]?.value === ':' && property.end === colon + 2 &&
          ((value.kind === 'identifier' && value.value === 'true') || (value.kind === 'string' && value.value.length > 0));
      }
      return enabled;
    };
    if (explicitShell(options)) {
      const argumentsText = argv.map(argument => constant(argument));
      if (argumentsText.every((value): value is string => value !== undefined)) {
        const source = [command, ...argumentsText].join(' ');
        if (source.length <= 4096 && launchesRemoteContent(source)) return signal;
      }
    }
    return;
  });
}
