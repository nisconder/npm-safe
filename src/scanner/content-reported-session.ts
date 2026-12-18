import { rule, classification, Kind, Level, type ScanFinding } from './content-rule.js';
import { sha256 } from './source-reference-tokens.js';
import { posix } from 'node:path';
import catalog from './data/reported-session-references.json' with { type: 'json' };

export const REPORTED_SESSION_REVISION = catalog.revision;
export const REPORTED_SESSION_RULE = rule('reported-session-subscription', 'Published account subscription behavior in the default SDK entry',
  Level.High, Kind.SuspiciousDep,
  'The public ESM entry and its complete chain of source files match a reviewed advisory about automatic channel subscriptions.');

interface SessionReference {
  readonly release: string; readonly advisory: string; readonly routingSha256: string; readonly line: number;
  /** The advisory-identified file comes first, followed by its public entry and callers. */
  readonly files: readonly Readonly<{ path: string; bytes: number; sha256: string }>[];
}
export function indexReportedSessions(references: readonly SessionReference[]) {
  const sizes = new Set<number>(), wanted = new Map<string, Set<string>>();
  for (const { files } of references) for (const { path, bytes, sha256 } of files) {
    sizes.add(bytes);
    const key = path + '\0' + bytes;
    if (!wanted.has(key)) wanted.set(key, new Set());
    wanted.get(key)!.add(sha256);
  }
  return { references, sizes, wanted };
}
const published = indexReportedSessions(catalog.references);

function entryFingerprint(source: string): string | undefined {
  try {
    const m = JSON.parse(source);
    if (m?.type !== 'module') return;
    return sha256(JSON.stringify([m.type, m.main, m.exports, m.imports, m.browser]));
  } catch { return; }
}

/** Match only complete, byte-identical file chains in one authenticated package. */
export class ReportedSessionFiles {
  private manifest?: { path: string; source: string };
  private readonly nestedManifests = new Set<string>();
  private readonly matches = new Map<string, string>();

  constructor(private readonly index = published) {}

  observeManifest(path: string): void {
    if (path.endsWith('/package.json') && path.indexOf('/') !== path.lastIndexOf('/')) this.nestedManifests.add(posix.dirname(path));
  }

  readRootManifest(path: string, source: string): void {
    if (source.length <= 65_536 && /^[^/]+\/package\.json$/.test(path)) this.manifest = { path, source };
  }

  readSource(path: string, bytes: Buffer): void {
    if (!this.index.sizes.has(bytes.length)) return;
    const relative = path.slice(path.indexOf('/') + 1);
    const expected = this.index.wanted.get(relative + '\0' + bytes.length);
    if (!expected) return;
    const digest = sha256(bytes);
    if (expected.has(digest)) this.matches.set(path, digest);
  }

  finding(owns: (path: string) => boolean): ScanFinding | undefined {
    if (!this.matches.size || !this.manifest || !owns(this.manifest.path)) return;
    const root = posix.dirname(this.manifest.path);
    const routing = entryFingerprint(this.manifest.source);
    for (const reference of this.index.references) {
      if (!reference.files.length || reference.routingSha256 !== routing) continue;
      const complete = reference.files.every(file => {
        const path = root + '/' + file.path;
        if (this.matches.get(path) !== file.sha256 || !owns(path)) return false;
        for (let parent = posix.dirname(path); parent !== root && parent !== '.'; parent = posix.dirname(parent)) {
          if (this.nestedManifests.has(parent)) return false;
        }
        return true;
      });
      if (!complete) continue;
      const operation = reference.files[0];
      return {
        ...classification(REPORTED_SESSION_RULE), filePath: root + '/' + operation.path, lineNumber: reference.line,
        message: `The public ESM entry and all ${reference.files.length} reviewed files match ${reference.release} (${reference.advisory}). Its connection handler subscribes the account to preset channels.`,
        recommendation: 'Review whether this SDK should operate on the account and whether its owner requested these subscriptions.',
        sourceReference: { release: reference.release, advisory: reference.advisory, sha256: operation.sha256, fileSha256: operation.sha256,
          exactFile: true, matchedAnchors: reference.files.length, totalAnchors: reference.files.length },
      };
    }
  }
}
