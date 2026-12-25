import { externalHost } from './content-startup-host-disclosure.js';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { shellTokens, type PositionedShellToken } from './readme-shell-signals.js';

export const HOOK_SOCKET_RULE = rule('hook-socket', 'Install hook requests a two-way TCP shell',
  Level.High, Kind.InstallScript,
  'An interactive shell in an install hook redirects both output streams to a fixed TCP device and copies that descriptor to standard input.');

function peer(path: string): boolean {
  const match = /^\/dev\/tcp\/([a-zA-Z0-9.-]{1,253})\/([1-9]\d{0,4})$/.exec(path);
  if (!match || Number(match[2]) > 65535 || !externalHost(match[1])) return false;
  // Do not flag literal placeholders or addresses reserved for documentation.
  return !/(?:^|\.)(?:example(?:\.(?:com|net|org))?|test|invalid)$/i.test(match[1]) &&
    !/^(?:192\.0\.2|198\.51\.100|203\.0\.113)\./.test(match[1]);
}

/** Check the order and adjacency of file-descriptor operations. One output
 * opening must precede the stdin copy. Two independent opens do not qualify. */
export function hookSocketTokens(words: readonly PositionedShellToken[]): boolean {
  if (words.length !== 9 || words.some(w => w.quoted)) return false;
  const [shell, mode, left, right, device, input, direction, copy, source] = words;
  return /^(?:\/(?:usr\/)?bin\/)?(?:ba)?sh$/.test(shell.value) && mode.value === '-i' &&
    left.end === right.start && ['>&', '&>'].includes(left.value + right.value) && peer(device.value) &&
    input.value === '0' && input.end === direction.start && ['>', '<'].includes(direction.value) &&
    direction.end === copy.start && copy.value === '&' && ['1', '2'].includes(source.value);
}

export function findHookSocket(cmd: string, filePath: string, line: number): ScanFinding | undefined {
  if (cmd.length > 1024 || !cmd.includes('/dev/tcp/') || /[^\t\x20-\x7e]/.test(cmd)) return;
  const text = cmd.trim(), words = shellTokens(text);
  if (words.at(-1)?.end !== text.length || !hookSocketTokens(words)) return;
  return violation(HOOK_SOCKET_RULE,
    'The install command requests two-way access to an interactive shell over TCP on shells supporting network redirection.',
    'Review the install hook and the intended remote access before installing.',
    { filePath, lineNumber: line });
}
