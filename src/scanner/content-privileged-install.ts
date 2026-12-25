import type { AnyNode } from 'acorn';
import { parseCommands, plain } from './behavior/shell-syntax.js';
import { externalHost } from './content-startup-host-disclosure.js';
import { rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { call, declaration, expression, fixedString, identifier as id, memberBase, required, smallProgram } from './small-commonjs.js';

export const PRIVILEGED_INSTALL_RULE = rule('privileged-install',
  'Library entry attempts a privileged download followed by direct execution',
  Level.High, Kind.InstallScript,
  'The same library entry is also a preinstall script. A privileged download, executable permission change and launch refer to one file without an intervening verification step.');

function sameTarget(command: string) {
  if (command.length > 1024 || /[^\x20-\x7e\t]|["'\\]/.test(command)) return false;
  // Permit only the standard sink for discarded output before a success guard.
  // The general shell parser allows these redirects at the end of a list.
  const clean = command.replace(/[ \t]+(?:1?>[ \t]*\/dev\/null(?:[ \t]+2>&1)?|2>[ \t]*\/dev\/null)(?=[ \t]*&&)/g, '');
  const parts = parseCommands(clean);
  if (!parts || parts.length !== 3 || parts.some((part,i) =>
    part.assignment || part.after !== (i === 2 ? 'end' : '&&') || part.words.some(w => !plain(w)))) return false;
  const [download, mode, run] = parts.map(part => part.words.map(w => plain(w)!));
  if (download.shift() !== 'sudo' || download.shift() !== 'wget') return false;
  let target: string | undefined, network = false;
  for (let i = 0; i < download.length; i++) {
    const word = download[i];
    if (word === '-O' && !target) {
      target = download[++i];
      if (!target || !/^(?:\.\/)?(?:[\w.-]+\/)*[\w.][\w.-]*$/.test(target) ||
          target.replace(/^\.\//, '').split('/').some(x => x === '.' || x === '..' || x.startsWith('-'))) return false;
    } else if (['-q', '--quiet', '-nv', '--no-verbose', '-L', '--relative'].includes(word)) continue;
    else if (!network && /^https?:\/\/[a-z0-9.-]+(?::\d{1,5})?\/[\w./%+-]+$/i.test(word)) {
      try { const url = new URL(word); network = externalHost(url.hostname) && url.port !== '0'; }
      catch { return false; }
    } else return false;
  }
  if (!network || !target) return false;
  const file = target.replace(/^\.\//, '');
  return mode.length === 3 && mode[0] === 'chmod' && /^(?:[au])?\+x$/.test(mode[1]) &&
    mode[2].replace(/^\.\//, '') === file && run.length === 1 && run[0] === './' + file;
}

function builtinLoader(nodes: readonly AnyNode[]) {
  const stack = [...nodes];
  let remaining = 8192;
  while (stack.length) {
    const node = stack.pop()!;
    if (--remaining < 0 || node.type === 'WithStatement' || id(node) === 'eval') return false;
    // A replacement on any object with this method name makes the identity
    // of a later method reference ambiguous, including a reused module export.
    if (node.type === 'AssignmentExpression' && node.left.type === 'MemberExpression' &&
        (id(node.left.property) === 'execSync' || fixedString(node.left.property) === 'execSync')) return false;
    for (const [key, item] of Object.entries(node)) {
      if (key === 'loc') continue;
      for (const child of Array.isArray(item) ? item : [item]) {
        if (!child || typeof child.type !== 'string') continue;
        if (id(child) === 'require' && !(node.type === 'CallExpression' && node.callee === child)) return false;
        stack.push(child);
      }
    }
  }
  return true;
}

/** The caller verifies that the complete, unambiguous package uses this
 * CommonJS module for both preinstall and the public library entry. */
export function findPrivilegedInstall(text: string, filePath: string, limit?: number): ScanFinding | undefined {
  if (text.length > 16384 || !['sudo', 'wget', 'chmod', 'child_process', 'execSync'].every(x => text.includes(x)) ||
      /\bprocess\s*\.\s*(?:arch|platform)\b|\b(?:checksum|createHash|verify)\b/.test(text)) return;
  const body = smallProgram(text, limit, 4096);
  if (!body || body.length > 128) return;
  for (let i = 0; i + 1 < body.length; i++) {
    const row = body[i];
    if (row.type === 'ThrowStatement' || row.type === 'ReturnStatement') return;
    const siteBefore = call(expression(row));
    if (siteBefore && ['exit', 'abort'].some(k => id(memberBase(siteBefore.callee, k)) === 'process')) return;
    if (row.type !== 'VariableDeclaration' || row.kind !== 'const') continue;
    const d = declaration(row), name = id(d?.id);
    if (!name || name === 'require' || required(memberBase(d?.init, 'execSync')) !== 'child_process') continue;
    const site = call(expression(body[i + 1]));
    if (!site || id(site.callee) !== name || site.arguments.length !== 1) continue;
    const input = fixedString(site.arguments[0]);
    if (input && sameTarget(input) && builtinLoader(body))
      return violation(PRIVILEGED_INSTALL_RULE, PRIVILEGED_INSTALL_RULE.description,
        'Review the purpose of the elevated operation and independently verify the downloaded artifact.',
        { filePath, lineNumber: site.loc?.start.line });
  }
}
