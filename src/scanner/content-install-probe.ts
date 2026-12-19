import { posix } from 'node:path';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { probeTransfer } from './install-probe-flow.js';

export const INSTALL_PROBE_RULE = rule('install-probe', 'Installation can send a dependency-confusion test report',
  Level.High, Kind.SuspiciousDep,
  'An explicit dependency-confusion test has an installation entry that can report runtime metadata to an external service.');

/** Keep the manifest and its direct entry independent of TAR member order.
 * A security label, a tunnel URL or a network call in a sibling is insufficient. */
export class InstallProbeCheck {
  private entry?: string;

  constructor(private readonly sources: ReadonlyMap<string, string>, private readonly limit?: number) {}

  get candidate() { return !!this.entry && this.sources.has(this.entry); }

  install(command: string, root: string, pkg: Record<string, unknown>) {
    const desc = pkg.description;
    if (typeof desc !== 'string' || desc.length > 1024 || !/\bdependency[-\s]+confusion\b/i.test(desc) ||
        !/\b(?:test|probe|audit|demonstration)\b/i.test(desc) ||
        /\b(?:prevent|preventing|prevention|protect|protection|mitigate|mitigation|scanner|simulation|simulate|mock)\b/i.test(desc) ||
        command.length > 512 || /[^\x20-\x7e\t]/.test(command)) return;
    const match = /^node[ \t]+(?:\.\/)?((?:[\w-]+\/)*[\w][\w.-]*\.c?js)$/.exec(command.trim());
    if (match && !match[1].startsWith('-') &&
        !/(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|docs?|node_modules)\/|\.(?:test|spec)\.c?js$/i.test(match[1]))
      this.entry = posix.join(root, match[1]);
  }

  finding(owns: (path: string) => boolean): ScanFinding | undefined {
    if (!this.entry || !owns(this.entry)) return;
    const source = this.sources.get(this.entry);
    const line = source && probeTransfer(source, this.limit);
    if (line) return violation(INSTALL_PROBE_RULE, INSTALL_PROBE_RULE.description,
      'Confirm that this test and its reporting endpoint are authorized for your environment.',
      { filePath: this.entry, lineNumber: line, startupPath: [this.entry] });
  }
}
