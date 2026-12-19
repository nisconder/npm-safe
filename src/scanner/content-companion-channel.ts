import { posix } from 'node:path';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { companionLaunch } from './companion-channel-entry.js';
import { hasCompanionStreams } from './companion-channel-streams.js';

export const COMPANION_CHANNEL_RULE = rule('companion-channel', 'A package entry can launch a bundled network shell',
  Level.High, Kind.SuspiciousDep,
  'A conditional command in the package entry targets a bundled helper that connects the same socket to shell input and output.');

/** Parse only the declared entry and the helper it actually names. */
export class CompanionChannelCheck {
  constructor(private readonly entries: ReadonlyMap<string, string>, private readonly helpers: ReadonlyMap<string, string>,
    private readonly limit?: number) {}
  get candidate() { return this.helpers.size > 0 && this.entries.size > 0; }

  finding(main: string, owns: (path: string) => boolean, names: ReadonlyMap<string, string>): ScanFinding | undefined {
    const text = this.entries.get(main);
    if (!text || !owns(main)) return;
    const launch = companionLaunch(text, this.limit);
    return launch && linkedCompanion(main, launch, { has: path => {
      const helper = this.helpers.get(path);
      return !!helper && hasCompanionStreams(helper, this.limit);
    } }, owns, names);
  }
}

/** Join verified evidence without retaining the command or the peer. */
export function linkedCompanion(main: string, launch: { path: string; line: number },
    helpers: Pick<ReadonlySet<string>, 'has'>, owns: (path: string) => boolean,
    names: ReadonlyMap<string, string>): ScanFinding | undefined {
  const target = posix.join(posix.dirname(main), launch.path);
  if (!owns(main) || !owns(target) || !helpers.has(target)) return;
  const relative = target.slice(target.indexOf('/') + 1);
  if (names.get(relative.toLowerCase()) !== relative) return;
  const folder = posix.dirname(relative).toLowerCase();
  const prefix = folder === '.' ? '' : folder + '/';
  // A sibling with the name of an imported module can change its meaning.
  for (const name of names.keys()) {
    if (name.startsWith(prefix) && /^(?:os|socket|sys|time|threading|subprocess)(?:[./]|$)/.test(name.slice(prefix.length))) return;
  }
  return violation(COMPANION_CHANNEL_RULE,
    'If the launch branch is taken, the entry can start a bundled helper that directs a shell’s standard streams to one network socket.',
    'Check the bundled helper and the conditions for remote access. Actual activation and the network peer are unverified.',
    { filePath: main, lineNumber: launch.line, companionChannel: { activation: 'conditional', target } });
}
