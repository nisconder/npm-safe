import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { isIP } from 'node:net';
import { inspect, type Inspection, type Range, type Tokens } from './source-inspection.js';
import { domainLabel } from './behavior/transport.js';
import { findProcessCommand } from './content-network-signals.js';

export const SOCKET_SHELL_RULE = rule('socket-shell', 'Remote socket connected to shell input and output',
  Level.High, Kind.SuspiciousDep,
  'A local flow connects the same Node TCP socket to both input and output of a spawned shell.');

const SHELL = /^(?:sh|bash|dash|zsh|cmd|powershell|pwsh)(?:\.exe)?$/i;

/** Resolve only a literal or a short chain of preceding const initializers.
 * Parameters, computed values and writes do not establish a fixed peer. */
function constant(s: Inspection, range?: Range): Range | undefined {
  for (let depth=0; range && depth<=6; depth++) {
    if (range.end !== range.start + 1) return;
    if (!s.id(range.start)) return range;
    const r = s.init(range.start);
    if (!r || r.end > range.start || s.id(r.start-3) !== 'const' ||
        s.id(r.start-2) !== s.id(range.start) || s.v(r.start-1) !== '=') return;
    range = r;
  }
}

export function fixedSocketPeer(s: Inspection, args: Range[]): boolean {
  const port = constant(s,args[0]), host = s.one(constant(s,args[1]));
  if (!port || s.tokens[port.start]?.kind !== 'number' || !host || host.length > 254) return false;
  const n = s.v(port.start);
  if (!/^[1-9]\d{0,4}$/.test(n) || Number(n)>65535) return false;
  const ipv6 = isIP(host) === 6;
  if (!ipv6 && !host.replace(/\.$/,'').split('.').every(part=>domainLabel.test(part))) return false;
  // A private network peer can still be a different machine. Keep this
  // rule's loopback exclusion separate from the HTTP exposure policy.
  try {
    const name = new URL('http://'+(ipv6 ? '['+host+']' : host)).hostname.replace(/\.$/,'');
    return !/(?:^|\.)localhost$|^127\.|^0\.0\.0\.0$|^\[::(?:1|ffff:(?:7f[0-9a-f]{2}:[0-9a-f]+|0:0))?\]$/.test(name);
  } catch { return false; }
}

export const hasSocketShellCandidate = candidate('child_process', 'net', 'Socket', 'connect', 'pipe', 'stdin', /stdout|stderr/);

/** A stable initializer position uniquely identifies its binding even when the same name is shadowed. */
export function findSocketShell(source: string, filePath: string, tokens: Tokens): ScanFinding | undefined {
  if (tokens.length > 8192) return;
  const s = inspect(source, tokens), { id, v, is, pairs } = s;
  const sockets = new Set<number>(), shells = new Set<number>();
  const stable = (i: number, method?: string) => !id(i) || ['.', '?'].includes(v(i - 1)) ||
    method && s.mutated(v(i), i, method) ? undefined : s.init(i);
  for (const i of s.calls('connect')) {
    const socket = stable(i, 'connect'), close = pairs.get(i + 3);
    if (!socket || close === undefined || close - i > 512) continue;
    const { start: a, end } = socket;
    if (v(a) !== 'new' || !is(a + 2, '.', 'Socket', '(') || pairs.get(a + 4) !== end - 1) continue;
    const net = stable(a + 1, 'Socket');
    if (!net || net.end !== net.start + 4 || !is(net.start, 'require', '(') || !s.global(net.start, 'require') ||
        !/^(?:node:)?net$/.test(s.str(net.start + 2) ?? '') || v(net.start + 3) !== ')') continue;
    if (fixedSocketPeer(s,s.args(i+3))) sockets.add(a);
  }
  if (!sockets.size) return;
  findProcessCommand(source, tokens, ({ args, method, firstToken: i, end, constant }) => {
    if (method !== 'spawn' || v(i - 1) !== '=' || !id(i - 2) || !SHELL.test(constant(args[0])?.split(/[\\/]/).at(-1) ?? '')) return;
    const b = s.bound(i - 2);
    if (!b || b.parameter || b.values.length !== 1) return;
    const [r] = b.values;
    if (r.at === i - 2 && r.start === i && tokens[r.end - 1]?.end === end) shells.add(i);
  });
  if (!shells.size) return;
  const input = new Map<number, string>(), output = new Set<string>();
  for (let i = 0; i < tokens.length; i++) {
    const inbound = is(i + 1, '.', 'pipe', '(') && pairs.get(i + 3) === i + 7 && is(i + 5, '.', 'stdin');
    if (!inbound && !(v(i + 1) === '.' && ['stdout', 'stderr'].includes(v(i + 2)) &&
        is(i + 3, '.', 'pipe', '(') && pairs.get(i + 5) === i + 7)) continue;
    const socket = inbound ? stable(i, 'pipe') : stable(i + 6);
    const shell = inbound ? stable(i + 4, 'stdin') : stable(i, v(i + 2));
    if (!socket || !shell || !sockets.has(socket.start) || !shells.has(shell.start)) continue;
    const link = [socket.start, shell.start, s.owner(i)].join('/');
    if (inbound) input.set(i, link);
    else output.add(link);
  }
  for (const [i, link] of input) if (output.has(link)) return violation(SOCKET_SHELL_RULE,
    'Published source connects a TCP socket to a spawned shell in both directions.',
    'Verify why the package exposes shell input and output to a network peer.', { filePath, lineNumber: s.line(i, false) });
}
