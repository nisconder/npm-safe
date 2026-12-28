import { isRecord, type JsonObject } from '../json.js';
import { propertyLines } from '../project-locations.js';
import { rule, violation, Kind, Level } from './content-rule.js';
import { installPath } from './install-paths.js';
import { shellTokens, type PositionedShellToken } from './readme-shell-signals.js';
import { boundedSourceLimit } from './source-tokens.js';

export const INSTALL_ELEVATION_RULE = rule('install-elevation', 'Installation requests elevated privileges',
  Level.High, Kind.InstallScript,
  'The first installation hook requests sudo for a bundled Node script or for a bundled subpackage that also requests sudo.');

type Phase = 'preinstall' | 'install' | 'postinstall';
type Words = readonly PositionedShellToken[];
export interface Elevation {
  phase: Phase;
  manifest: string;
  target: string;
  subpackage: boolean;
  lineNumber?: number;
}

// Inspect literal commands only. A shell may concatenate adjacent quoted
// words or stop at a comment, so a matching subsequence is insufficient.
function words(raw: string, limit?: number): Words | undefined {
  if (raw.length > 1024 || !raw.includes('sudo') || /[^\x20-\x7e\t]|[$\\\x60]/.test(raw)) return;
  const command = raw.trim(), tokens = shellTokens(command, false, true);
  if (tokens.length > boundedSourceLimit(limit, 128) || tokens.at(-1)?.end !== command.length ||
      tokens.some((v, i) => i > 0 && !v.operator && !tokens[i - 1].operator &&
        !/^[ \t]+$/.test(command.slice(tokens[i - 1].end, v.start)))) return;
  return tokens;
}

function privilegedCommand(parts: Words): Words | undefined {
  if (!['sudo', '/usr/bin/sudo'].includes(parts[0]?.value)) return;
  let i = 1;
  if (['-n', '--non-interactive'].includes(parts[i]?.value)) i++;
  if (parts[i]?.value === '--user=root') i++;
  else if (parts[i]?.value === '-u' && parts[i + 1]?.value === 'root') i += 2;
  if (parts[i]?.value === '--') i++;
  const name = parts[i]?.value;
  if (name && /^(?:\/(?:usr\/)?s?bin\/)?[a-zA-Z_][\w.-]*$/.test(name)) return parts.slice(i);
}

const npmFlags = new Set(['--unsafe-perm', '--unsafe-perm=true', '--no-audit', '--no-fund']);
function bundledTarget(parts: Words): { path: string; subpackage: boolean } | undefined {
  const cd = parts[0]?.value === 'cd' && parts[2]?.operator && parts[2].value === '&&';
  const argv = privilegedCommand(cd ? parts.slice(3) : parts);
  if (!argv || argv.some(v => v.operator)) return;
  const [program, ...args] = argv.map(v => v.value);
  if (!cd && (program === 'node' || program === '/usr/bin/node') && args.length === 1) {
    const path = installPath(args[0]);
    if (path) return { path, subpackage: false };
  }
  if (program !== 'npm' && program !== '/usr/bin/npm') return;
  let folder: string | undefined;
  if (cd) folder = parts[1].value;
  else if (args[0] === '--prefix') { folder = args[1]; args.splice(0, 2); }
  else if (args[0]?.startsWith('--prefix=')) folder = args.shift()!.slice('--prefix='.length);
  if (!folder || !['install', 'i'].includes(args[0]) || args.slice(1).some(arg => !npmFlags.has(arg))) return;
  const path = installPath(folder, true);
  if (path) return { path: path + '/package.json', subpackage: true };
}

export function installationElevation(command: string, phase: Phase, manifest: string, source: string,
  pkg: JsonObject, limit?: number): Elevation | undefined {
  const tokens = words(command, limit), target = tokens && bundledTarget(tokens);
  if (!target) return;
  // A character ceiling also bounds the number of tokens needed for optional locations.
  const lineNumber = isRecord(pkg.scripts) && source.length <= boundedSourceLimit(limit, 16384)
    ? propertyLines(source, pkg)(pkg.scripts, phase) : undefined;
  return { phase, manifest, subpackage: target.subpackage,
    target: manifest.slice(0, -'package.json'.length) + target.path, lineNumber };
}

const reserved = new Set(['if', 'then', 'else', 'elif', 'fi', 'for', 'case', 'in', 'esac', 'do', 'done',
  'while', 'until', 'function', 'select', 'time', 'coproc']);
// Recognize complete literal pipelines and command lists, including bounded
// parenthesized groups. Redirects, expansions and conditionals are unsupported.
function completeList(tokens: Words): boolean {
  let depth = 0, start = true, closed = false;
  for (const token of tokens) {
    const { value } = token;
    if (!token.operator) {
      if (closed || start && (!/^(?:\/[\w.-]+\/|\/[\w.-]+\/[\w.-]+\/)?[a-zA-Z_][\w.-]*$/.test(value) ||
          reserved.has(value))) return false;
      start = false;
    } else if (value === '(') {
      if (!start || ++depth > 4) return false;
    } else if (value === ')') {
      if (start || --depth < 0) return false;
      closed = true;
    } else {
      if (start || !['|', '&&', '||', ';'].includes(value)) return false;
      start = true;
      closed = false;
    }
  }
  return !start && depth === 0;
}

// A nested install is evidence only when the published child independently
// requests privilege in its first hook. No attempt to predict shell success.
export function childRequestsElevation(source: string, limit?: number): boolean {
  let child: unknown;
  try { child = JSON.parse(source); } catch { return false; }
  if (!isRecord(child) || !isRecord(child.scripts)) return false;
  for (const phase of ['preinstall', 'install', 'postinstall']) {
    const command = child.scripts[phase];
    if (typeof command !== 'string') continue;
    const tokens = words(command, limit);
    return !!tokens && !!privilegedCommand(tokens) && completeList(tokens);
  }
  return false;
}

export function elevationFinding({ phase, manifest, target, subpackage, lineNumber }: Elevation) {
  const action = subpackage ? 'install a bundled subpackage whose first installation hook also requests sudo' :
    'run a bundled Node script';
  return violation(INSTALL_ELEVATION_RULE, 'The ' + phase + ' hook requests sudo to ' + action + '.',
    'Review the bundled target and confirm why installation requires additional privileges.',
    { filePath: manifest, lineNumber, startupPath: [manifest, target] });
}
