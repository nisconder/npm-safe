import { isIP } from 'node:net';
import { startupOwners } from './content-install-history.js';
import { findProcessCommand } from './content-network-signals.js';
import { shellTokens } from './readme-shell-signals.js';
import { secretSyntax } from './secret-flow-syntax.js';
import type { SourceToken } from './source-tokens.js';
import { executablePositions } from './startup-control-flow.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const INSTALL_ENVIRONMENT_STREAM_RULE = {
  id: 'content-install-environment-stream',
  name: 'Installation pipes environment output to a socket',
  description: 'A package lifecycle script routes bulk or credential-filtered environment output to a socket client.',
  category: FindingCategory.SensitiveExposure, severity: Severity.High,
} as const;

export function hasEnvironmentStreamCandidate(content: string): boolean {
  if (!content.includes('exec') && !content.includes('\\')) return false;
  if (!content.includes('|') && !content.includes('\\')) return false;
  return content.includes('child_process') || /[+\\]/.test(content);
}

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

export function findInstallEnvironmentStream(content: string, path: string, tokens: readonly SourceToken[]):
    { finding: ScanFinding; format: 'module' | 'commonjs' } | undefined {
  if (tokens.length > 8192 || !tokens.some(t => t.kind === 'string' && t.value.includes('|'))) return;
  const esm = tokens.some((t, i) => t.kind === 'identifier' && t.value === 'import' && tokens[i+1]?.value !== '(');
  if (esm && tokens.some(t => t.kind === 'identifier' && t.value === 'require')) return;
  let syntax: ReturnType<typeof secretSyntax> | undefined;
  let enabled: ReturnType<typeof executablePositions> | undefined;
  let owners: ReturnType<typeof startupOwners> | undefined;
  return findProcessCommand(content, tokens, ({ method, args, constant, firstToken: i }) => {
    if (!['exec', 'execSync'].includes(method)) return;
    const command = constant(args[0]);
    const channel = command && destination(command);
    if (!channel) return;
    syntax ??= secretSyntax(content, tokens);
    enabled ??= executablePositions(syntax);
    owners ??= startupOwners(syntax, () => false, enabled);
    if (!enabled(i) || !owners.has(syntax.owner(i)) || syntax.mutated(tokens[i].value, i, method)) return;
    const rule = INSTALL_ENVIRONMENT_STREAM_RULE;
    const finding: ScanFinding = {
      ruleId: rule.id, ruleName: rule.name, severity: rule.severity, category: rule.category,
      filePath: path, lineNumber: content.slice(0, tokens[i].start).split(/\r\n|[\r\n\u2028\u2029]/).length,
      message: channel === 'loopback' ? 'An install hook pipes environment output to a loopback socket client.' :
        'An install hook pipes environment output to a network socket client.',
      recommendation: 'Check the recipient and whether installation needs to transmit environment variables.',
    };
    return { finding, format: esm ? 'module' : 'commonjs' };
  });
}
