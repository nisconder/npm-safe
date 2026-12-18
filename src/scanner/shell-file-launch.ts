import { posix } from 'node:path';
import { shellTokens, segments } from './readme-shell-signals.js';

const OUTPUT_OPTION = /(?:^|\s)(?:-[fLsSkqvnc]*[oO]|--output(?:-document)?)(?=[=\s])/;
const DOWNLOADS = {
  curl: {
    shortOutput: /^-[fLsSkv]*o$/, longOutput: '--output', flags: /^-[fLsSkv]+$/,
    options: new Set(['--fail', '--fail-with-body', '--location', '--silent', '--show-error', '--insecure', '--verbose', '--no-progress-meter']),
  },
  wget: {
    shortOutput: /^-[qvnc]*O$/, longOutput: '--output-document', flags: /^-[qvnc]+$/,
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
  let urls = 0, allowOptions = true;
  for (let index = 0; index < args.length; index++) {
    const value = args[index];
    if (/^https?:\/\/[^/\s\\$"'`][^\s\\$"'`]*$/i.test(value)) {
      urls++;
      continue;
    }
    if (!allowOptions) return;
    if (value === '--') { allowOptions = false; continue; }
    const equals = value.indexOf('='), key = equals < 0 ? value : value.slice(0, equals);
    if (syntax.flags.test(value) || syntax.options.has(value)) continue;
    if (target || key !== syntax.longOutput && !syntax.shortOutput.test(key)) return;
    target = literalPath(equals < 0 ? args[++index] : value.slice(equals + 1));
    if (!target) return;
  }
  return urls === 1 ? target : undefined;
}

/** A literal URL is written to a named file and that same file is executed. */
export function launchesDownloadedFile(commandText: string): boolean {
  if (commandText.length > 4096 || !hasFileDownloadCommand(commandText)) return false;
  let downloaded: string | undefined;
  for (const { parts, after } of segments(shellTokens(commandText, true), [';', '&&', '||', '&', '|'])) {
    if (parts.some((p, i) => p.operator || p.start === parts[i - 1]?.end)) downloaded = undefined;
    else if (parts.length) {
      const [exe, ...args] = parts.map(p => p.value), name = posix.basename(exe), windows = WINDOWS_EXECUTABLE.test(exe);
      const target = INTERPRETERS.has(name) && args.length ? literalPath(args[0])
        : exe.includes('/') || windows ? literalPath(exe) : undefined;
      if (downloaded && target && (target === downloaded || windows && target.toLowerCase() === downloaded.toLowerCase())) return true;
      if (!(name === 'chmod' && args.length === 2 && literalPath(args[1]) === downloaded)) downloaded = downloadTarget(name, args);
    }
    if (after !== ';' && after !== '&&') downloaded = undefined;
  }
  return false;
}
