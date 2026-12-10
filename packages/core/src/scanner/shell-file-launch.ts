import { posix } from 'node:path';
import { shellTokens, type PositionedShellToken } from './readme-shell-signals.js';

const OUTPUT_OPTION = /(?:^|\s)(?:-[fLsSkqvnc]*[oO]|--output(?:-document)?)(?=[=\s])/;
const DOWNLOADS = {
  curl: {
    shortOutput: /^-[fLsSkv]*o$/,
    longOutput: '--output',
    flags: /^-[fLsSkv]+$/,
    options: new Set(['--fail', '--fail-with-body', '--location', '--silent', '--show-error', '--insecure', '--verbose', '--no-progress-meter']),
  },
  wget: {
    shortOutput: /^-[qvnc]*O$/,
    longOutput: '--output-document',
    flags: /^-[qvnc]+$/,
    options: new Set(['--quiet', '--no-verbose', '--verbose', '--no-check-certificate', '--continue']),
  },
} as const;
const INTERPRETERS = new Set(['sh', 'bash', 'dash', 'zsh', 'node', 'python', 'python3', 'perl', 'ruby']);
const WINDOWS_EXECUTABLE = /\.(?:exe|com|cmd|bat)$/i;

export function hasFileDownloadCommand(command: string): boolean {
  return /\b(?:curl|wget)\b/.test(command) && OUTPUT_OPTION.test(command);
}

function literalPath(value?: string): string | undefined {
  if (!value || !/^[\w./-]{1,240}$/.test(value) || value.startsWith('-') || value.split('/').includes('..')) return;
  return posix.normalize(value);
}

function downloadTarget(command: string, args: readonly string[]): string | undefined {
  if (command !== 'curl' && command !== 'wget') return;
  const syntax = DOWNLOADS[command];
  let target: string | undefined;
  let urls = 0;
  let allowOptions = true;
  for (let index = 0; index < args.length; index++) {
    const value = args[index];
    if (/^https?:\/\/[^/\s\\$"'`][^\s\\$"'`]*$/i.test(value)) {
      urls++;
      continue;
    }
    if (!allowOptions) return;
    if (value === '--') { allowOptions = false; continue; }
    const equals = value.indexOf('=');
    const key = equals < 0 ? value : value.slice(0, equals);
    if (syntax.flags.test(value) || syntax.options.has(value)) continue;
    if (key !== syntax.longOutput && !syntax.shortOutput.test(key)) return;
    // Multiple outputs leave the mapping from URLs to paths ambiguous.
    if (target) return;
    target = literalPath(equals < 0 ? args[++index] : value.slice(equals + 1));
    if (!target) return;
  }
  return urls === 1 ? target : undefined;
}

/** A literal URL is written to a named file and that same file is executed. */
export function launchesDownloadedFile(commandText: string): boolean {
  if (commandText.length > 4096 || !hasFileDownloadCommand(commandText)) return false;
  const tokens = shellTokens(commandText, true);
  let downloaded: string | undefined;
  let statement: PositionedShellToken[] = [];
  for (let index = 0; index <= tokens.length; index++) {
    const token = tokens[index];
    if (token && (!token.operator || ![';', '&&', '||', '&', '|'].includes(token.value))) {
      statement.push(token);
      continue;
    }
    if (statement.length) {
      const [executable, ...args] = statement.map(part => part.value);
      const name = posix.basename(executable);
      if (statement.some((part, index) => part.operator || part.start === statement[index - 1]?.end)) downloaded = undefined;
      else {
        // cmd.exe can resolve a bare executable filename in its working directory.
        const windowsExecutable = WINDOWS_EXECUTABLE.test(executable);
        const invoked = INTERPRETERS.has(name) && args.length ? literalPath(args[0])
          : executable.includes('/') || windowsExecutable ? literalPath(executable) : undefined;
        if (downloaded && invoked && (invoked === downloaded ||
          (windowsExecutable && invoked.toLowerCase() === downloaded.toLowerCase()))) return true;
        if (!(name === 'chmod' && args.length === 2 && literalPath(args[1]) === downloaded)) {
          downloaded = downloadTarget(name, args);
        }
      }
      statement = [];
    }
    if (token && ![';', '&&'].includes(token.value)) downloaded = undefined;
  }
  return false;
}
