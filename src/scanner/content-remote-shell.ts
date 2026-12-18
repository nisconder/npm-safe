/** Shell pipelines are executable evidence only when passed to a bound process API. */
import { findProcessCommand } from './content-network-signals.js';
import { delimiterPairs } from './network-flow-expression.js';
import { view, type BindingRange as Range } from './source-binding-patterns.js';
import { tokenizeSource, type Tokens } from './source-tokens.js';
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
  readonly start: number; readonly end: number; readonly redact?: boolean;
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

/** Prefer the last explicit shell option. An unknown spread or computed property invalidates it. */
function explicitShell(s: ReturnType<typeof view>, r?: Range) {
  if (!r || s.v(r.start) !== '{' || s.pairs.get(r.start) !== r.end - 1) return false;
  let enabled = false;
  for (const { start: i, end } of s.ranges(r.start + 1, r.end - 1)) {
    const computed = s.v(i) === '[';
    if (s.v(i) === '.' || computed && (s.pairs.get(i) !== i + 2 || s.str(i + 1) === undefined)) {
      enabled = false;
      continue;
    }
    if ((computed ? s.str(i + 1) : s.id(i) ?? s.str(i)) !== 'shell') continue;
    const colon = i + (computed ? 3 : 1);
    enabled = s.v(colon) === ':' && end === colon + 2 && (s.id(colon + 1) === 'true' || !!s.str(colon + 1));
  }
  return enabled;
}

function codeArgument(command: string, args: Range[], read: (arg: Range) => string | undefined) {
  const shell = command.split(/[\\/]/).at(-1)!.toLowerCase().replace(/\.exe$/, '');
  const unix = ['sh', 'bash', 'zsh', 'dash'].includes(shell), win = shell === 'cmd';
  if (!unix && !win && shell !== 'pwsh' && shell !== 'powershell') return;
  const code = unix ? /^-[a-z]*c[a-z]*$/i : win ? /^\/[ck]$/i : /^-(?:command|c)$/i;
  for (let i = 0; i + 1 < args.length; i++) {
    const flag = read(args[i]);
    if (flag === undefined || /^(?:--|--?file)$/i.test(flag)) return;
    if (code.test(flag)) return read(args[i + 1]);
    // Once a file is selected, any remaining words are script arguments.
    if (unix || win) {
      if (!flag.startsWith(unix ? '-' : '/')) return;
    } else if (/^-(?:ExecutionPolicy|InputFormat|OutputFormat|WindowStyle|WorkingDirectory|Version)$/i.test(flag)) i++;
    else if (!/^-(?:NoProfile|NonInteractive|NoLogo|Sta|Mta)$/i.test(flag)) return;
  }
}

const remote = (text: string) => REMOTE_SHELL_PATTERN.test(text) || launchesDownloadedFile(text);
export function findRemoteShellExecution(content: string, tokens: Tokens = tokenizeSource(content)): RemoteShellExecutionSignal | undefined {
  const s = view(tokens, delimiterPairs(tokens));
  return findProcessCommand<RemoteShellExecutionSignal>(content, tokens, ({ method, args, constant, start, end, firstToken: i }) => {
    const command = constant(args[0]);
    if (command === undefined) return;
    if (['exec', 'execSync'].includes(method)) {
      if (remote(command)) return { start, end };
      if (tokens.length <= 8192 && feedsAbsoluteInterpreter(command)) {
        const scope = secretSyntax(content, tokens);
        if (executablePositions(scope)(i) && !scope.mutated(s.v(i), i, method)) return { start, end, redact: true };
      }
    }
    const list = args[1], array = list && s.v(list.start) === '[';
    const argv = array && s.pairs.get(list.start) === list.end - 1
      ? s.ranges(list.start + 1, list.end - 1).filter(r => r.end > r.start) : [];
    const code = codeArgument(command, argv, constant);
    if (code && remote(code)) return { start, end };
    if (!explicitShell(s, args[array ? 2 : 1])) return;
    const words = argv.map(arg => constant(arg));
    if (words.includes(undefined)) return;
    const text = [command, ...words].join(' ');
    if (text.length <= 4096 && remote(text)) return { start, end };
  });
}
