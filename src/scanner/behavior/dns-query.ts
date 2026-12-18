import { isIPv4 } from 'node:net';
import type { Node } from 'acorn';
import type { Programs } from './program.js';
import type { QueryPart } from './query-values.js';
import { destination, domainLabel as label, posixShell } from './transport.js';
import type { DnsQuery, Origin, StartupFlow } from './types.js';
import type { Value } from './values.js';

type Client = DnsQuery['client'];
type Lookup = Readonly<{ client: Client; inputs: Origin[]; route: string }>;

// A reserved zero byte marks one entire interpolated value. Never use it in literal pieces.
function skeleton(parts: readonly QueryPart[], programs: Programs): string | undefined {
  let text = '';
  for (const part of parts) {
    if (typeof part === 'string' ? part.includes('\0') : 'origin' in part ? part.line : !part.list.valid) return;
    text += typeof part === 'string' ? part : '\0';
  }
  programs.chargeCommand(text.length);
  return text;
}

function lookup(client: Client, parts: readonly QueryPart[], query: string, server?: string): Lookup | undefined {
  if (server && (!isIPv4(server) || destination(server, true) !== 'external')) return;
  const host = query.toLowerCase().replace(/\.$/, ''), labels = host.split('.'), last = labels.lastIndexOf('\0');
  // At least two complete literal labels must follow all interpolation.
  if (host.length > 253 || last < 0 || last + 3 > labels.length ||
      !/^[a-z]{2,63}$/.test(labels.at(-1)!) ||
      labels.some(part => part !== '\0' && !label.test(part))) return;
  const suffix = labels.slice(last + 1).join('.');
  if (destination(suffix, true) !== 'external' ||
      /(?:^|\.)(?:localdomain|internal|lan|home\.arpa)$/.test(suffix)) return;
  const inputs = new Map<string, Origin>();
  for (const part of parts) if (typeof part !== 'string' && 'origin' in part && !inputs.has(part.origin.kind))
    inputs.set(part.origin.kind, part.origin);
  if (!inputs.size) return;
  return { client, inputs: [...inputs.values()], route: [client, host, server ?? ''].join('/') };
}

const tool = /^(?:\/(?:usr\/)?bin\/)?(host|nslookup)$/;
const simple = /^[ \t]*((?:\/(?:usr\/)?bin\/)?(?:host|nslookup))[ \t]+(?:"([^\s"]+)"|'([^\s']+)'|([^\s'"]+))(?:[ \t]+([\d.]+))?[ \t]*$/;
function command(value: Value, programs: Programs): Lookup | undefined {
  if (!value.queryParts) return;
  const text = skeleton(value.queryParts, programs);
  const match = text && simple.exec(text);
  if (!match) return;
  const client = tool.exec(match[1])![1] as Client;
  return lookup(client, value.queryParts, match[2] ?? match[3] ?? match[4], match[5]);
}

/** Accept only a whole dynamic query in a known API argument. Logging a name,
 * constructing a command, and invoking a different tool do not qualify. */
export function queryCall(name: string, args: Value[], programs: Programs): Lookup | 'localhost' | undefined {
  const [first, second, third] = args;
  if (first?.queryParts) {
    if (name === 'child_process.exec' || name === 'child_process.execSync')
      return args.length === 1 || name === 'child_process.exec' && args.length === 2 && second.closure
        ? command(first, programs) : undefined;
    const api = /^dns([./]promises)?\.(lookup|resolve|resolve4|resolve6|resolveTxt|resolveAny)$/.exec(name);
    if (!api) return;
    const callback = !api[1];
    if (callback && !args.at(-1)?.closure) return;
    const count = args.length - Number(callback);
    if (count !== 1 && !(count === 2 && api[2] === 'resolve' && /^(?:A|AAAA|TXT)$/.test(second.text ?? ''))) return;
    const host = skeleton(first.queryParts, programs);
    // Only OS lookup treats a complete .localhost name as local.
    if (host && api[2] === 'lookup' && host.length <= 253 && /\.localhost\.?$/i.test(host) &&
        host.replace(/\.$/, '').split('.').every(part => part === '\0' || label.test(part))) return 'localhost';
    return host ? lookup('node:dns', first.queryParts, host) : undefined;
  }
  if (!/^child_process\.(?:spawn|execFile)(?:Sync)?$/.test(name) || !first?.text ||
      !second?.sequence?.valid || second.sequence.partial || !second.properties ||
      !(args.length === 2 || name === 'child_process.execFile' && args.length === 3 && third.closure)) return;
  const a = second.properties.get('0'), b = second.properties.get('1');
  if (second.sequence.length === 2 && posixShell(first.text) &&
      a?.text === '-c' && b) return command(b, programs);
  const client = tool.exec(first.text)?.[1] as Client | undefined;
  if (!client || !a?.queryParts || (second.sequence.length !== 1 &&
      !(second.sequence.length === 2 && b?.text))) return;
  const host = skeleton(a.queryParts, programs);
  if (host) return lookup(client, a.queryParts, host, b?.text);
}

/** Pair only distinct iterations of one synchronous, concrete forEach call.
 * No matching by line number, across arrays, or across query destinations. */
export class QueryBatch {
  private readonly sites = new Map<Node, { index: number; query: Lookup; flow: StartupFlow }>();
  constructor(private readonly record: (flow: StartupFlow) => void) {}

  add(site: Node, index: number, query: Lookup, flow: StartupFlow): void {
    if (query.inputs.length !== 1 || query.route.indexOf('\0') !== query.route.lastIndexOf('\0')) return this.record(flow);
    const prior = this.sites.get(site);
    if (prior && prior.index !== index && prior.query.route === query.route &&
        prior.query.inputs[0].kind !== query.inputs[0].kind) {
      this.sites.delete(site);
      return this.record({ ...flow, inputs: [prior.query.inputs[0], query.inputs[0]],
        dns: { client: query.client, queries: 2 } });
    }
    if (prior) this.record(prior.flow);
    this.sites.set(site, { index, query, flow });
  }

  finish(): void { for (const { flow } of this.sites.values()) this.record(flow); }
}
