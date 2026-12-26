import { posix } from 'node:path';
import { candidate, rule, violation, Kind, Level, type ScanFinding } from './content-rule.js';
import { localScript } from './install-paths.js';
import { joinedInstallWorker } from './install-worker-flow.js';
import { inspect, type Inspection, type Tokens } from './source-inspection.js';

export const INSTALL_WORKER_RULE = rule('install-background-worker', 'Detached background worker at install time',
  Level.High, Kind.InstallScript,
  'An install hook launches a bundled Node script with detached, ignored stdio and releases its process handle.');

export const hasInstallWorkerCandidate = candidate('require', 'spawn', 'execPath', 'detached', 'stdio', 'unref');

function detached(s: Inspection, open: number, end: number, hidden: boolean) {
  const { code, pairs, id, str } = s, keys = new Set<string>();
  if (!code(open, '{') || pairs.get(open) !== end) return false;
  for (const { start: i, end: next } of s.args(open)) {
    if (i === end) continue;
    const key = id(i) ?? str(i);
    if (!key || keys.has(key) || next !== i + 3 || !code(i + 1, ':')) return false;
    if (key === 'stdio' ? str(i + 2) !== 'ignore' : !['detached', 'windowsHide'].includes(key) || !code(i + 2, 'true')) return false;
    keys.add(key);
  }
  return keys.has('detached') && keys.has('stdio') && (!hidden || keys.has('windowsHide'));
}

/** A prefix accepts only builtin imports. Later launches also require a hidden window and a unique handle. */
function launch(s: Inspection, path: string, i: number, handle: string, modules?: Map<string, string>) {
  const { v, id, code, pairs, str } = s, callee = modules?.get(v(i)) ?? (modules ? '' : 'child_process');
  if (callee !== 'spawn' && !(callee === 'child_process' && code(i + 1, '.', 'spawn'))) return;
  const open = i + (callee === 'spawn' ? 1 : 3), list = open + 5, last = pairs.get(list), end = pairs.get(open);
  if (!code(open, '(', 'process', '.', 'execPath', ',', '[') || last === undefined || end === undefined ||
      !code(last + 1, ',') || !detached(s, last + 2, end - 1, !modules)) return;
  const next = end + (code(end + 1, ';') ? 2 : 1);
  if (!code(next, handle, '.', 'unref', '(', ')')) return;
  let relative = str(list + 1), root = path.split('/', 1)[0];
  if (modules) {
    if (end >= 256 || next + 4 >= 256 || s.tokens.slice(0, end).some((t, j) =>
        t.kind === 'identifier' && !s.global(j, t.value))) return;
    if (last !== list + 2) {
      if (last !== list + 9 || !id(list + 1) || modules.get(v(list + 1)) !== 'path' ||
          !code(list + 2, '.', 'join', '(', '__dirname', ',') || !code(list + 8, ')')) return;
      relative = str(list + 7);
      root = posix.dirname(path);
    }
  } else {
    const args = s.args(list), init = s.init(next, handle);
    if (end - i > 128 || args.length > 8 || args.some(a => s.one(a) === undefined) || !s.enabled(next) ||
        init?.start !== i || init.end !== end + 1) return;
  }
  if (relative && localScript(relative)) return { target: posix.join(root, relative), line: s.line(i, !modules) };
}

function prefix(s: Inspection, path: string) {
  const { code, id, str } = s, modules = new Map<string, string>();
  for (let i = str(0) === 'use strict' ? 1 : 0; i < Math.min(256, s.tokens.length);) {
    if (code(i, ';')) { i++; continue; }
    if (code(i, 'try', '{')) { i += 2; continue; }
    if (!code(i, 'const')) return;
    const destructured = code(i + 1, '{', 'spawn'), alias = destructured && code(i + 3, ':');
    const at = i + (alias ? 4 : destructured ? 2 : 1), name = id(at), expr = at + (destructured ? 3 : 2);
    if (!name || modules.has(name) || ['process', '__dirname', 'require'].includes(name) ||
        destructured && !code(at + 1, '}') || !code(expr - 1, '=')) return;
    if (!code(expr, 'require', '(')) return !destructured && id(expr) ? launch(s, path, expr, name, modules) : undefined;
    const kind = str(expr + 2)?.replace(/^node:/, '');
    if (!code(expr + 3, ')') || kind !== 'child_process' && (kind !== 'path' || destructured)) return;
    modules.set(name, destructured ? 'spawn' : kind);
    i = expr + 4;
  }
}

function later(s: Inspection, path: string) {
  const { v, code, id, global } = s;
  for (const i of s.calls('spawn')) {
    if (!['let', 'const', 'var'].includes(v(i - 3)) || !id(i - 2) || !code(i - 1, '=') || !s.enabled(i) ||
        s.owner(i) !== undefined || !global(i + 4, 'process') || s.moduleAt(i) !== 'child_process') continue;
    const result = launch(s, path, i, v(i - 2));
    if (result) return result;
  }
}

export function findInstallWorker(text: string, path: string, tokens: Tokens): { target: string; finding: ScanFinding } | undefined {
  if (tokens.length > 4096) return;
  const worker = prefix(inspect(text, tokens, ['require', 'process', '__dirname']), path) ??
    (text.includes('windowsHide') && later(inspect(text, tokens, ['require', 'process'], true), path));
  if (worker) return workerFinding(path, worker);
}

/** Only the confirmed entry, once the full archive and its ownership are known. */
export function findJoinedWorker(text: string, path: string, limit?: number) {
  if (!text.includes('__dirname') || !text.includes('join') || !hasInstallWorkerCandidate(text)) return;
  const worker = joinedInstallWorker(text, path, limit);
  if (worker) return workerFinding(path, worker);
}

function workerFinding(path: string, worker: { target: string; line: number }) {
  return { target: worker.target, finding: violation(INSTALL_WORKER_RULE,
    `Install hook entry ${path} launches ${worker.target} detached with ignored stdio and releases the child handle.`,
    'Verify why installation starts a background process and inspect its bundled entry point.',
    { filePath: path, lineNumber: worker.line }) };
}
