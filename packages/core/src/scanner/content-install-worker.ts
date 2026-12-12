import { posix } from 'node:path';
import { localScript } from './install-hook-entries.js';
import { delimiterPairs } from './network-flow-expression.js';
import { topLevelRanges } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import { hostReferenceCheck } from './host-identity-values.js';
import { requiredModuleAt, secretSyntax } from './secret-flow-syntax.js';
import { singleAssignedValue } from './secret-flow-value.js';
import { executablePositions } from './startup-control-flow.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export const INSTALL_WORKER_RULE = {
  id: 'content-install-background-worker', name: 'Detached background worker at install time',
  description: 'An install hook launches a bundled Node script with detached, ignored stdio and releases its process handle.',
  severity: Severity.High, category: FindingCategory.InstallScript,
} as const;

export function hasInstallWorkerCandidate(content: string): boolean {
  return ['require', 'spawn', 'execPath', 'detached', 'stdio', 'unref'].every(part => content.includes(part));
}

function at(tokens: readonly SourceToken[], i: number, ...values: string[]): boolean {
  return values.every((value, offset) => {
    const token = tokens[i + offset];
    return token && (token.kind === 'identifier' || token.kind === 'punctuation') && token.value === value;
  });
}

interface Worker { target: string; line: number }

function detachedOptions(tokens: readonly SourceToken[], pairs: ReadonlyMap<number, number>,
  options: number, last: number, requireHidden = false): boolean {
  if (!at(tokens, options, '{') || pairs.get(options) !== last) return false;
  const properties = new Set<string>();
  for (const { start, end } of topLevelRanges(tokens, pairs, options + 1, last)) {
    if (start === end && end === last) continue;
    if (end !== start + 3 || !at(tokens, start + 1, ':')) return false;
    const key = tokens[start], value = tokens[start + 2];
    if (!['identifier', 'string'].includes(key.kind) || properties.has(key.value)) return false;
    if (key.value === 'stdio' ? value.kind !== 'string' || value.value !== 'ignore' :
      !['detached', 'windowsHide'].includes(key.value) || !at(tokens, start + 2, 'true')) return false;
    properties.add(key.value);
  }
  return properties.has('detached') && properties.has('stdio') && (!requireHidden || properties.has('windowsHide'));
}

/** Later startup statements need scoped bindings and a direct handle match.
 * Ignore ordinary daemon helpers, dynamic argument expressions and other cwd values. */
function laterLaunch(content: string, path: string, tokens: readonly SourceToken[]): Worker | undefined {
  if (tokens.length > 4096 || !content.includes('windowsHide')) return;
  const syntax = secretSyntax(content, tokens);
  const global = hostReferenceCheck(syntax, ['require', 'process']);
  const enabled = executablePositions(syntax);
  const { pairs } = syntax;
  for (let i = 3; i < tokens.length - 8; i++) {
    if (tokens[i].kind !== 'identifier' || !at(tokens, i+1, '.', 'spawn', '(', 'process', '.', 'execPath', ',', '[') ||
        !['let','const','var'].includes(tokens[i-3].value) || tokens[i-2].kind !== 'identifier' ||
        !at(tokens, i-1, '=') || syntax.owner(i) !== undefined || !enabled(i) || !global(i+4, 'process') ||
        requiredModuleAt(syntax, i, 'spawn', global) !== 'child_process') continue;
    const end = pairs.get(i+3), last = pairs.get(i+8);
    if (end === undefined || end-i > 128 || last === undefined || !at(tokens, last+1, ',') ||
        !detachedOptions(tokens, pairs, last+2, end-1, true)) continue;
    const args = topLevelRanges(tokens, pairs, i+9, last);
    if (args.length > 8 || !args.every(a => a.end === a.start+1 && tokens[a.start].kind === 'string')) continue;
    const relative = tokens[i+9].value;
    if (!localScript(relative)) continue;
    const handle = tokens[i-2].value, next = end + (at(tokens, end+1, ';') ? 2 : 1);
    if (!at(tokens, next, handle, '.', 'unref', '(', ')') || !enabled(next)) continue;
    const launch = singleAssignedValue(syntax, handle, next);
    if (launch?.start !== i || launch.end !== end+1) continue;
    return { target: posix.join(path.split('/', 1)[0], relative),
      line: content.slice(0, tokens[i].start).split(/\r\n|[\r\n\u2028\u2029]/).length };
  }
}

/** Recognize a startup statement, not a spawn inside an unused helper or an example string. */
function readLaunch(content: string, path: string, tokens: readonly SourceToken[]): Worker | undefined {
  // This straight-line prefix consists of module bindings and one launch, optionally inside try.
  if (tokens.length > 4096) return;
  const prefix = tokens.slice(0, 256);
  const pairs = delimiterPairs(prefix);
  const modules = new Map<string, string>();
  let i = 0;
  if (prefix[i]?.kind === 'string' && prefix[i].value === 'use strict') i++;
  while (i < prefix.length) {
    if (at(prefix, i, ';')) { i++; continue; }
    if (at(prefix, i, 'try', '{')) { i += 2; continue; }
    if (!at(prefix, i, 'const')) return;
    const destructured = at(prefix, i + 1, '{', 'spawn');
    const alias = destructured && at(prefix, i + 3, ':');
    const binding = prefix[i + (alias ? 4 : destructured ? 2 : 1)];
    if (binding?.kind !== 'identifier' || modules.has(binding.value) ||
      ['process', '__dirname', 'require'].includes(binding.value)) return;
    if (destructured && !at(prefix, i + (alias ? 5 : 3), '}')) return;
    const equals = i + (alias ? 6 : destructured ? 4 : 2);
    if (!at(prefix, equals, '=')) return;
    const expr = equals + 1;
    if (at(prefix, expr, 'require', '(')) {
      const module = prefix[expr + 2];
      if (module?.kind !== 'string' || !at(prefix, expr + 3, ')')) return;
      const kind = module.value.replace(/^node:/, '');
      if (kind !== 'child_process' && (kind !== 'path' || destructured)) return;
      modules.set(binding.value, destructured ? 'spawn' : kind);
      i = expr + 4;
      continue;
    }
    if (destructured || prefix[expr]?.kind !== 'identifier') return;
    const callee = modules.get(prefix[expr].value);
    const open = expr + (callee === 'child_process' ? 3 : 1);
    if (callee !== 'spawn' && !(callee === 'child_process' && at(prefix, expr + 1, '.', 'spawn'))) return;
    if (!at(prefix, open, '(', 'process', '.', 'execPath', ',', '[')) return;
    const argv = open + 5;
    const argvEnd = pairs.get(argv), close = pairs.get(open);
    if (argvEnd === undefined || close === undefined || !at(prefix, argvEnd + 1, ',', '{')) return;
    let target: string;
    if (argvEnd === argv + 2 && prefix[argv + 1].kind === 'string') {
      target = prefix[argv + 1].value;
      if (!localScript(target)) return;
      target = posix.join(path.split('/', 1)[0], target);
    } else {
      const pathBinding = prefix[argv + 1];
      const literal = prefix[argv + 7];
      if (argvEnd !== argv + 9 || pathBinding?.kind !== 'identifier' || modules.get(pathBinding.value) !== 'path' ||
        !at(prefix, argv + 2, '.', 'join', '(', '__dirname', ',') || literal?.kind !== 'string' ||
        !at(prefix, argv + 8, ')') || !localScript(literal.value)) return;
      target = posix.join(posix.dirname(path), literal.value);
    }
    const options = argvEnd + 2;
    if (!detachedOptions(prefix, pairs, options, close - 1)) return;
    const next = close + (at(prefix, close + 1, ';') ? 2 : 1);
    if (!at(prefix, next, binding.value, '.', 'unref', '(', ')')) return;
    const globals = ['require', 'process', '__dirname'];
    const isGlobal = globalReferenceCheck(tokens, delimiterPairs(tokens), globals);
    if (prefix.slice(0, close).some((token, index) => token.kind === 'identifier' && globals.includes(token.value) && !isGlobal(index, token.value))) return;
    return { target, line: content.slice(0, prefix[expr].start).split(/\r?\n/).length };
  }
}

export function findInstallWorker(content: string, path: string, tokens: readonly SourceToken[]): { target: string; finding: ScanFinding } | undefined {
  const worker = readLaunch(content, path, tokens) ?? laterLaunch(content, path, tokens);
  if (!worker) return;
  return { target: worker.target, finding: {
    ruleId: INSTALL_WORKER_RULE.id, ruleName: INSTALL_WORKER_RULE.name,
    severity: INSTALL_WORKER_RULE.severity, category: INSTALL_WORKER_RULE.category,
    filePath: path, lineNumber: worker.line,
    message: `Install hook entry ${path} launches ${worker.target} detached with ignored stdio and releases the child handle.`,
    recommendation: 'Verify why installation starts a background process and inspect its bundled entry point.',
  } };
}
