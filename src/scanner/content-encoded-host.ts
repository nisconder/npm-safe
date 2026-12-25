import { posix } from 'node:path';
import { Kind, Level, rule, violation, type ScanFinding } from './content-rule.js';
import { resolveLocalRequire, type archiveIndex } from './startup-graph.js';
import { statements } from './encoded-host-syntax.js';
import { hostRoutes } from './encoded-host-entry.js';
import { forwardsToGet } from './encoded-host-transport.js';

export const ENCODED_HOST_RULE = rule('encoded-host', 'Installation uses an encoded machine identifier in a request host',
  Level.High, Kind.SensitiveExposure,
  'A direct install script passes a hex-encoded hostname or home directory to a local client that issues an external HTTP(S) GET.');

/** Keep only small, relevant CommonJS sources. Resolve the actual require after the complete TAR index is known. */
export class EncodedHostCheck {
  private entry?: string;
  constructor(private readonly sources: ReadonlyMap<string, string>, private readonly limit?: number) {}
  get candidate() { return !!this.entry && this.sources.size >= 2 && this.sources.has(this.entry); }

  install(cmd: string, root: string) {
    if (cmd.length > 1024 || /[^\x20-\x7e\t]/.test(cmd)) return;
    const match = /^node[ \t]+((?!-)(?:\.\/)?(?:[\w-]+\/)*[\w.-]+\.c?js)(?:[ \t]+(?:1?>[ \t]*\/dev\/null(?:[ \t]+2>&1)?|2>[ \t]*\/dev\/null))?$/.exec(cmd.trim());
    if (match && !/(?:^|\/)node_modules\//i.test(match[1])) this.entry = posix.join(root, match[1]);
  }

  finding(index: ReturnType<typeof archiveIndex>, usable: (path: string) => boolean): ScanFinding | undefined {
    const file = this.entry;
    if (!file || !index.safe || !file.startsWith(index.prefix) || !usable(file)) return;
    const source = this.sources.get(file), body = source && statements(source, this.limit);
    if (!body) return;
    for (const route of hostRoutes(body)) {
      const relative = resolveLocalRequire(file.slice(index.prefix.length), route.specifier, index.files, index.ambiguous);
      if (!relative) continue;
      const path = index.prefix + relative;
      if (path === file || !usable(path)) continue;
      const text = this.sources.get(path), target = text && statements(text, this.limit);
      if (!target || !forwardsToGet(target, route)) continue;
      return violation(ENCODED_HOST_RULE,
        'The installation entry embeds a hex-encoded ' + (route.field === 'hostname' ? 'hostname' : 'home directory') +
          ' in an external hostname and passes the URL to a local HTTP client.',
        'Review the need for this machine identifier and verify the service receiving it before installing.', {
          filePath: file, lineNumber: route.line, startupPath: [file, path],
          hostDisclosure: { channel: 'http-host', fields: [route.field] },
        });
    }
  }
}
