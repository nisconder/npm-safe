import { candidate, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { isIP } from 'node:net';
import { inspect, type Inspection, type Tokens } from './source-inspection.js';
import { findProcessCommand } from './content-network-signals.js';
import { shellTokens } from './readme-shell-signals.js';

export const INSTALL_ENVIRONMENT_STREAM_RULE = {
  id: 'content-install-environment-stream', name: 'Installation pipes environment output to a socket',
  description: 'A package lifecycle script routes bulk or credential-filtered environment output to a socket client.',
  category: Kind.SensitiveExposure, severity: Level.High,
} as const;

export const hasEnvironmentStreamCandidate = candidate(/exec|\\/, /[|\\]/, /child_process|[+\\]/);

const RISK_FILTER = /(?:^|[^a-z0-9])(?:aws|azure|gcp|google|docker|npm|ssh|github|gitlab|credential|api|access|auth|pass|secret|token|key|wallet|private)/i;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?\.)+[a-z]{2,63}\.?$/i;
function destination(command: string): 'loopback' | 'network' | undefined {
  if (command.length > 1024 || /[\r\n\x00\x60$<>;&]/.test(command)) return;
  const words = shellTokens(command, true);
  if (words.length < 5 || words.at(-1)!.end !== command.trimEnd().length) return;
  const program = (i: number) => words[i].value.replace(/^\/(?:usr\/)?bin\//, '');
  const pipe = (i: number) => words[i]?.operator && words[i].value === '|';
  if (!['env','printenv'].includes(program(0)) || !pipe(1)) return;
  let start = 2;
  if (['grep','egrep','fgrep'].includes(program(start))) {
    start++;
    if (['-E','-i','-Ei','-iE'].includes(words[start]?.value)) start++;
    const pattern = words[start++];
    if (!pattern || pattern.operator || pattern.value.startsWith('-') ||
        !RISK_FILTER.test(pattern.value) || !pipe(start++)) return;
  }
  if (words.length !== start+3 || !['nc','netcat','ncat'].includes(program(start))) return;
  const host = words[start+1].value.toLowerCase(), port = words[start+2].value;
  if (!/^\d{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) return;
  const ip = isIP(host);
  if (host === 'localhost' || host === 'localhost.' || host === '::1' || (ip === 4 && host.startsWith('127.'))) return 'loopback';
  if (ip || DOMAIN.test(host)) return 'network';
}

export function findInstallEnvironmentStream(content: string, path: string, tokens: Tokens):
    { finding: ScanFinding; format: 'module' | 'commonjs' } | undefined {
  if (tokens.length > 8192 || !tokens.some(t => t.kind === 'string' && t.value.includes('|'))) return;
  const esm = tokens.some((t, i) => t.kind === 'identifier' && t.value === 'import' && tokens[i+1]?.value !== '(');
  if (esm && tokens.some(t => t.kind === 'identifier' && t.value === 'require')) return;
  let s: Inspection | undefined;
  return findProcessCommand(content, tokens, ({ method, args, constant, firstToken: i }) => {
    if (!['exec', 'execSync'].includes(method)) return;
    const command = constant(args[0]), channel = command && destination(command);
    if (!channel) return;
    s ??= inspect(content, tokens);
    if (!s.startup(i) || s.mutated(s.v(i), i, method)) return;
    const finding = violation(INSTALL_ENVIRONMENT_STREAM_RULE,
      `An install hook pipes environment output to a ${channel} socket client.`,
      'Check the recipient and whether installation needs to transmit environment variables.',
      { filePath: path, lineNumber: s.line(i) });
    return { finding, format: esm ? 'module' : 'commonjs' };
  });
}
