import { posix } from 'node:path';
import { isRecord } from '../json.js';
import { semver } from '../registry/package-version.js';
import { Kind, Level, rule, violation, type ScanFinding } from './content-rule.js';
import { credentialWriteLine } from './credential-write-flow.js';

export const INSTALL_CREDENTIAL_WRITE_RULE = rule('install-credential-write',
  'Installation disables TLS verification and targets a possible credential file',
  Level.High, Kind.InstallScript,
  'An install entry sets the Node TLS verification switch to zero before writing an external HTTPS response to a file named for credentials in a user configuration directory.');

// Optional dependency setup is local to this rule. It cannot activate the
// separate startup graph or provide evidence to unrelated installation rules.
const command = /^[ \t]*(?:(npm[ \t]+(?:install|i)[ \t]+(?:--no-save[ \t]+)?sync-request(?:@[\^~]?\d+\.\d+\.\d+)?)[ \t]*&&[ \t]*)?node[ \t]+(?:\.\/)?((?:[\w-]+\/)*[\w][\w.-]*\.(?:cjs|js))[ \t]*$/;
const excluded = /(?:^|\/)(?:__tests__|tests?|fixtures?|examples?|samples?|demos?|docs?|node_modules)\/|\.(?:test|spec)\.[cm]?js$/i;
const shadow = /(?:^|\/)node_modules\/sync-request(?:\/|$|\.(?:js|json|node)$)/;

export class InstallCredentialWriteCheck {
  private entry?: string;
  constructor(private readonly sources: ReadonlyMap<string, string>, private readonly limit?: number) {}

  get candidate() { return !!this.entry && this.sources.has(this.entry); }

  install(cmd: string, root: string, pkg: Record<string, unknown>) {
    if (cmd.length > 512 || /[\r\n]/.test(cmd) || pkg.name === 'sync-request' ||
        pkg.bundleDependencies || pkg.bundledDependencies || pkg.overrides) return;
    const m = command.exec(cmd);
    if (!m || m[2].startsWith('-') || excluded.test(m[2])) return;
    if (isRecord(pkg.optionalDependencies) && Object.hasOwn(pkg.optionalDependencies, 'sync-request')) return;
    const range = isRecord(pkg.dependencies) ? pkg.dependencies['sync-request'] : undefined;
    if ((!m[1] || range !== undefined) && (typeof range !== 'string' || !range.trim() || range.length > 128 ||
        range !== 'latest' && semver.validRange(range) === null)) return;
    this.entry = posix.join(root, m[2]);
  }

  finding(ownsCommonJS: (path: string) => boolean, names?: ReadonlyMap<string, string>): ScanFinding | undefined {
    if (!this.entry || excluded.test(this.entry) || !ownsCommonJS(this.entry)) return;
    const source = this.sources.get(this.entry);
    if (!source) return;
    // The JS file itself can look convincing while a bundled package actually
    // handles the request. Include JSON and native module resolution candidates.
    if (names) for (const key of names.keys()) if (shadow.test(key)) return;
    const lineNumber = credentialWriteLine(source, this.limit);
    if (lineNumber !== undefined) return violation(INSTALL_CREDENTIAL_WRITE_RULE,
      INSTALL_CREDENTIAL_WRITE_RULE.description,
      'Check the file’s purpose, the response source and the TLS settings before installing.',
      { filePath: this.entry, lineNumber });
  }
}
