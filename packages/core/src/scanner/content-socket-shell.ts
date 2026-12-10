import { findProcessCommand } from './content-network-signals.js';
import { topLevelRanges } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import { secretSyntax, type SecretBinding, type SecretSyntax } from './secret-flow-syntax.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const SOCKET_SHELL_RULE = {
  id: 'content-socket-shell',
  name: 'Remote socket connected to shell input and output',
  description: 'A local flow connects the same Node TCP socket to both input and output of a spawned shell.',
  severity: Severity.High,
  category: FindingCategory.SuspiciousDep,
} as const;

const SHELL = /^(?:sh|bash|dash|zsh|cmd|powershell|pwsh)(?:\.exe)?$/i;
const LOOPBACK = /^(?:localhost\.?|.*\.localhost\.?|127\.[\d.]+|0\.0\.0\.0|\[?::(?:1)?\]?)$/i;

export function hasSocketShellCandidate(source: string): boolean {
  return ['child_process', 'net', 'Socket', 'connect', 'pipe', 'stdin'].every(word => source.includes(word)) &&
    (source.includes('stdout') || source.includes('stderr'));
}

function stableLocal(syntax: SecretSyntax, index: number): SecretBinding | undefined {
  const token = syntax.tokens[index];
  if (token?.kind !== 'identifier' || ['.', '?'].includes(syntax.tokens[index - 1]?.value)) return;
  const binding = syntax.binding(token.value, index);
  if (!binding || binding.parameter || binding.values.length !== 1) return;
  const value = binding.values[0];
  if (value.at < index && syntax.visible(value.scope, index)) return binding;
}

function connectedSockets(syntax: SecretSyntax): Set<SecretBinding> {
  const { tokens, pairs } = syntax;
  const isGlobal = globalReferenceCheck(tokens, pairs, ['require']);
  const sockets = new Set<SecretBinding>();
  for (let index = 0; index < tokens.length; index++) {
    if (tokens[index + 1]?.value !== '.' || tokens[index + 2]?.value !== 'connect' ||
        tokens[index + 3]?.value !== '(') continue;
    const socket = stableLocal(syntax, index);
    if (!socket || syntax.mutated(tokens[index].value, index, 'connect')) continue;
    const { start, end } = socket.values[0];
    if (tokens[start]?.value !== 'new' || tokens[start + 2]?.value !== '.' ||
        tokens[start + 3]?.value !== 'Socket' || tokens[start + 4]?.value !== '(' ||
        pairs.get(start + 4) !== end - 1) continue;
    const network = stableLocal(syntax, start + 1);
    if (!network || syntax.mutated(tokens[start + 1].value, start + 1, 'Socket')) continue;
    const loader = network.values[0];
    const module = tokens[loader.start + 2];
    if (loader.end !== loader.start + 4 || tokens[loader.start]?.value !== 'require' ||
        !isGlobal(loader.start, 'require') || tokens[loader.start + 1]?.value !== '(' ||
        module?.kind !== 'string' || !/^(?:node:)?net$/.test(module.value) ||
        tokens[loader.start + 3]?.value !== ')') continue;

    const close = pairs.get(index + 3);
    if (close === undefined || close - index > 512) continue;
    const [port, host] = topLevelRanges(tokens, pairs, index + 4, close);
    if (!port || !host || port.end !== port.start + 1 || host.end !== host.start + 1) continue;
    const portToken = tokens[port.start];
    const hostToken = tokens[host.start];
    if (portToken.kind !== 'number' || !/^\d+$/.test(portToken.value) ||
        Number(portToken.value) < 1 || Number(portToken.value) > 65_535 ||
        hostToken.kind !== 'string' || !hostToken.value || LOOPBACK.test(hostToken.value)) continue;
    sockets.add(socket);
  }
  return sockets;
}

interface StreamLink {
  readonly socket: SecretBinding;
  readonly shell: SecretBinding;
  readonly scope: number | undefined;
}

export function findSocketShell(source: string, filePath: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const syntax = secretSyntax(source, tokens);
  const sockets = connectedSockets(syntax);
  if (!sockets.size) return;

  const shells = new Set<SecretBinding>();
  findProcessCommand(source, tokens, ({ args, method, firstToken, end, constant }) => {
    if (method !== 'spawn' || tokens[firstToken - 1]?.value !== '=') return undefined;
    const command = constant(args[0])?.split(/[\\/]/).at(-1);
    if (!command || !SHELL.test(command)) return undefined;
    const target = tokens[firstToken - 2];
    if (target?.kind !== 'identifier') return undefined;
    const shell = syntax.binding(target.value, firstToken - 2);
    if (shell && !shell.parameter && shell.values.length === 1) {
      const value = shell.values[0];
      if (value.at === firstToken - 2 && value.start === firstToken && tokens[value.end - 1]?.end === end) {
        shells.add(shell);
      }
    }
    return undefined;
  });
  if (!shells.size) return;

  const inbound: (StreamLink & { index: number })[] = [];
  const outbound: StreamLink[] = [];
  for (let index = 0; index < tokens.length; index++) {
    if (tokens[index + 1]?.value !== '.') continue;
    const receiver = stableLocal(syntax, index);
    if (!receiver) continue;
    const member = tokens[index + 2]?.value;
    const scope = syntax.owner(index);
    if (sockets.has(receiver) && member === 'pipe' && tokens[index + 3]?.value === '(' &&
        syntax.pairs.get(index + 3) === index + 7 && tokens[index + 5]?.value === '.' &&
        tokens[index + 6]?.value === 'stdin') {
      const shell = stableLocal(syntax, index + 4);
      if (shell && shells.has(shell) && !syntax.mutated(tokens[index].value, index, 'pipe') &&
          !syntax.mutated(tokens[index + 4].value, index + 4, 'stdin')) {
        inbound.push({ socket: receiver, shell, scope, index });
      }
    }
    if (shells.has(receiver) && (member === 'stdout' || member === 'stderr') &&
        tokens[index + 3]?.value === '.' && tokens[index + 4]?.value === 'pipe' &&
        tokens[index + 5]?.value === '(' && syntax.pairs.get(index + 5) === index + 7) {
      const socket = stableLocal(syntax, index + 6);
      if (socket && sockets.has(socket) && !syntax.mutated(tokens[index].value, index, member)) {
        outbound.push({ socket, shell: receiver, scope });
      }
    }
  }
  const link = inbound.find(input => outbound.some(output =>
    input.socket === output.socket && input.shell === output.shell && input.scope === output.scope));
  if (!link) return;
  return {
    ruleId: SOCKET_SHELL_RULE.id,
    ruleName: SOCKET_SHELL_RULE.name,
    severity: SOCKET_SHELL_RULE.severity,
    category: SOCKET_SHELL_RULE.category,
    filePath,
    lineNumber: source.slice(0, tokens[link.index].start).split(/\r?\n/).length,
    message: 'Published source connects a TCP socket to a spawned shell in both directions.',
    recommendation: 'Verify why the package exposes shell input and output to a network peer.',
  };
}
