import { posix } from 'node:path';
import { parseCommands, plain, type Word } from './behavior/shell-syntax.js';
import { ordinaryShellVariable } from './behavior/shell-flow.js';
import { externalHost } from './content-startup-host-disclosure.js';
import { boundedSourceLimit, lineAt } from './source-tokens.js';
import { rule, violation, Level, Kind, type ScanFinding } from './content-rule.js';

export const BUILD_ENVIRONMENT_RULE = rule('build-environment', 'Build script can submit environment output',
  Level.High, Kind.SensitiveExposure,
  'The declared build command runs a bundled shell file that can send an environment listing in an external HTTP request.');
export const HOOK_DNS_RULE = rule('hook-dns-identity', 'Install command uses a local identifier in a DNS logging address',
  Level.High, Kind.SensitiveExposure,
  'A Windows-style ping command inserts a machine or user variable into a per-recipient DNS logging hostname.');
export const HOOK_OUTSIDE_RULE = rule('hook-public-script', 'Install command reads and writes outside the package',
  Level.High, Kind.InstallScript,
  'A hook references a shell script above the package root and redirects its output to the same directory tree named for web content.');

// Only the exact Windows expansion at the start of a recipient-specific name.
// A normal ping, data in a quoted message or a machine on an intranet is insufficient.
function loggingQuery(cmd: string) {
  const match = /^ping[ \t]+%(?:USERNAME|COMPUTERNAME)%\.([a-z0-9]{8,48})\.(dnslog\.pw|oast\.(?:pro|live|site|online|fun|me)|oastify\.com|burpcollaborator\.net)\.?$/i.exec(cmd);
  return !!match && externalHost(match[2]) && /[a-z]/i.test(match[1]) && /\d/.test(match[1]) &&
    new Set(match[1].toLowerCase()).size >= 5;
}

const outside = /^((?:\.\.\/){2,12}(?:public|public_html|wwwroot|htdocs)\/)((?:[a-z0-9][\w-]{0,63}\/){0,3}[a-z0-9][\w.-]{0,120})$/i;
function externalScript(cmd: string) {
  if (!cmd.includes('../')) return false;
  const m = /^pwd[ \t]*>[ \t]*\/tmp\/[\w][\w.-]*[ \t]*(?:;|&&)[ \t]*(?:sh|bash)[ \t]+([^\s>]+)[ \t]*>[ \t]*([^\s>]+)$/.exec(cmd);
  if (!m) return false;
  const input = outside.exec(m[1]), output = outside.exec(m[2]);
  if (!input || !output || input[1] !== output[1]) return false;
  // The output must be beside the script or at the root of the same
  // external tree. Two unrelated paths containing "public" do not qualify.
  return (posix.dirname(input[2]) === posix.dirname(output[2]) || !output[2].includes('/')) &&
    input[2].toLowerCase() !== output[2].toLowerCase();
}

export function findHookTransfer(cmd: string, filePath: string, lineNumber: number): ScanFinding | undefined {
  if (cmd.length > 1024 || /[^\x20-\x7e\t]/.test(cmd)) return;
  if (loggingQuery(cmd.trim())) return violation(HOOK_DNS_RULE,
    'On a Windows command shell the install hook puts a local account or machine name in a DNS logging address.',
    'Verify the need for this lookup and who receives it.', { filePath, lineNumber });
  if (externalScript(cmd.trim())) return violation(HOOK_OUTSIDE_RULE,
    HOOK_OUTSIDE_RULE.description,
    'Check the referenced files, install permissions and whether that directory is web-accessible.', { filePath, lineNumber });
}

// A single export/assignment with a real command substitution. Additional values
// may append the working directory and search path but cannot replace the source.
function environment(name: string, value: Word) {
  if (!ordinaryShellVariable(name) || value.pattern || value.pieces.length > 10) return false;
  const [first, ...rest] = value.pieces;
  if (!first || typeof first === 'string' || !('capture' in first) || first.capture.length !== 1) return false;
  const [cmd] = first.capture;
  return !cmd.assignment && !cmd.redirected && cmd.after === 'end' && cmd.words.length === 1 &&
    /^(?:\/(?:usr\/)?bin\/)?(?:env|printenv)$/.test(plain(cmd.words[0]) ?? '') &&
    rest.every(p => typeof p === 'string' ? /^[:._/-]+$/.test(p) : 'variable' in p && /^(?:PATH|PWD)$/.test(p.variable));
}

function remote(url?: string) {
  if (!url || !/^https?:\/\/[a-z0-9.-]+(?::\d{1,5})?(?:\/[^\\\s#{}[\]]*)?$/i.test(url)) return false;
  try {
    const endpoint = new URL(url);
    return externalHost(endpoint.hostname) && endpoint.port !== '0';
  } catch { return false; }
}

function transmits(text: string, maxTokens?: number) {
  if (/[^\x20-\x7e\t\n]|\\/.test(text)) return;
  // The legacy syntax is admitted only for the two literal listing commands.
  const source = text.replace(/^#!\/(?:usr\/)?bin\/(?:env[ \t]+)?(?:ba)?sh[ \t]*\n/, '\n')
    .replace(/\x60(env|printenv)\x60/g, (_, tool: string) => '$(' + tool + ')');
  const parts = parseCommands(source.trim());
  if (!parts || parts.length !== 2 || parts.some(p => p.redirected || p.after === '|')) return;
  const [bind, send] = parts;
  if (send.assignment || bind.words.length + send.words.length + 4 > boundedSourceLimit(maxTokens, 128)) return;
  let name = bind.assignment, value = bind.words[0];
  if (!name) {
    if (bind.words.length !== 2 || plain(value) !== 'export' || !/^export[ \t]+[a-zA-Z_]\w*=/.test(source.trimStart())) return;
    const [key, ...pieces] = bind.words[1].pieces;
    if (typeof key !== 'string' || !key.endsWith('=')) return;
    name = key.slice(0, -1);
    value = { ...bind.words[1], pieces };
  }
  if (!environment(name, value)) return;
  const [tool, ...args] = send.words;
  if (!/^(?:\/(?:usr\/)?bin\/)?curl$/.test(plain(tool) ?? '')) return;
  let endpoint = false, body = false, method = false;
  for (let i = 0; i < args.length; i++) {
    const word = plain(args[i]);
    if (!word) return;
    if (word === '-X' || word === '--request') {
      if (method || plain(args[++i]) !== 'POST') return;
      method = true;
    } else if (['-d', '--data', '--data-raw', '--data-binary'].includes(word)) {
      const v = args[++i], piece = v?.pieces[0];
      if (body || !v?.quoted || v.unquotedExpansion || v.pieces.length !== 1 ||
          typeof piece === 'string' || !('variable' in piece) || piece.variable !== name) return;
      body = true;
    } else if (!/^-[fsS]+$/.test(word)) {
      if (endpoint || !remote(word)) return;
      endpoint = true;
    }
  }
  if (endpoint && body) return lineAt(text, text.lastIndexOf('curl'));
}

/** Build is optional and never creates an installation or load path. Resolve
 * the declared build target only after the entire archive has been checked. */
export class BuildEnvironmentCheck {
  private build?: string;
  constructor(private readonly sources: ReadonlyMap<string, string>, private readonly limit?: number) {}

  read(scripts: Record<string, unknown>, root: string) {
    const cmd = scripts.build;
    if (typeof cmd !== 'string' || cmd.length > 512 || /[^\x20-\x7e\t]/.test(cmd) || Object.hasOwn(scripts, 'prebuild')) return;
    const m = /^(?:bash|sh)[ \t]+(?!-)(?:\.\/)?((?:[\w-]+\/)*[\w][\w.-]*\.(?:sh|bash))$/.exec(cmd.trim());
    if (m && !/(?:^|\/)(?:node_modules|tests?|fixtures?|examples?|demos?|docs?)\//i.test(m[1]))
      this.build = posix.join(root, m[1]);
  }

  finding(owns: (path: string) => boolean): ScanFinding | undefined {
    const filePath = this.build, source = filePath && this.sources.get(filePath);
    if (!filePath || !source || !owns(filePath)) return;
    const lineNumber = transmits(source, this.limit);
    if (!lineNumber) return;
    return violation(BUILD_ENVIRONMENT_RULE,
      'Running the declared build command can send the output of an environment listing to an external HTTP service.',
      'Review the build script and the intended use of environment variables before invoking it.',
      { filePath, lineNumber });
  }
}
