import { posix } from 'node:path';
import type { archiveIndex } from './startup-graph.js';

export const localScript = (name: string) => /^(?:\.\/)?[\w][\w ./-]*\.(?:js|cjs|mjs)$/.test(name) &&
  !name.split('/').some(part => part === '..' || part === 'node_modules');

const excluded = /(?:^|[/.])(?:__tests__|tests?|specs?|fixtures?|examples?|demos?|docs?|samples?|node_modules)(?:[/.]|$)/i;
export function installPath(token: string, folder = false): string | undefined {
  const relative = token.replace(/^\.\//, '');
  const path = folder ? relative.replace(/\/$/, '') : relative;
  if (path.length > 512 || excluded.test(path) || !folder && !/\.[cm]?js$/.test(path) ||
      path.split('/').some(x => !/^\w[\w.-]*$/.test(x) || x.endsWith('.'))) return;
  return path;
}

// Only a leading, foreground Node invocation. Do not treat non-ASCII whitespace
// as a shell separator, even at the beginning or end of a manifest string.
const command = /^[ \t]*(?:\/usr\/bin\/)?node[ \t]+(["']?)([\w./-]+)\1(?:[ \t]*\|\|[ \t]*(?:true|exit[ \t]+0))?[ \t]*$/;
export function directInstallEntry(script: string, root: string): string | undefined {
  if (script.length > 512 || /[^\x20-\x7e\t]/.test(script)) return;
  const token = command.exec(script)?.[2], path = token && installPath(token);
  if (path && !path.endsWith('.mjs')) return posix.join(root, path);
}

export function platformAlias(name: string): boolean { return /[. ](?:\/|$)|:/.test(name); }

/** The caller has established regular file ownership. Check conflicts hidden
 * by path case, Windows aliases, file-valued ancestors or descendants. */
export function clearInstallPath(file: string, { prefix, names, ambiguous }: ReturnType<typeof archiveIndex>,
  entries: ReadonlyMap<string, string>): boolean {
  const relative = file.slice(prefix.length);
  if (ambiguous('package.json') || ambiguous(relative)) return false;
  for (let dir = posix.dirname(relative); dir !== '.' && dir !== '/'; dir = posix.dirname(dir)) {
    if (ambiguous(dir) || entries.has(prefix + dir) && entries.get(prefix + dir) !== 'directory') return false;
  }
  const target = relative.toLowerCase(), child = target + '/';
  for (const [name, actual] of names) {
    if (platformAlias(name) || name.startsWith(child)) return false;
    // The archive can imply a directory without an explicit TAR entry.
    const scope = /(^|\/)package\.json\//.exec(name);
    if (scope && target.startsWith(name.slice(0, scope.index + scope[1].length))) return false;
    const modules = /(^|\/)node_modules(?:\/|$)/.exec(name);
    if (!modules) continue;
    const offset = modules.index + modules[1].length;
    if (!target.startsWith(name.slice(0, offset))) continue;
    const local = name.slice(offset);
    if (local.startsWith('node_modules/.bin/') || (local === 'node_modules' || local === 'node_modules/.bin') &&
        entries.get(prefix + actual) !== 'directory') return false;
  }
  return true;
}
