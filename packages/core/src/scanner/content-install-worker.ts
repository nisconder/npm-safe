import { posix } from 'node:path';
import { localScript } from './install-hook-entries.js';
import { delimiterPairs } from './network-flow-expression.js';
import { topLevelRanges } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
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
    if (pairs.get(options) !== close - 1) return;
    const properties = new Set<string>();
    for (const { start, end } of topLevelRanges(prefix, pairs, options + 1, close - 1)) {
      if (start === end && end === close - 1) continue;
      if (end !== start + 3 || !at(prefix, start + 1, ':')) return;
      const key = prefix[start], value = prefix[start + 2];
      if (!['identifier', 'string'].includes(key.kind) || properties.has(key.value)) return;
      if (key.value === 'stdio' ? value.kind !== 'string' || value.value !== 'ignore' :
        !['detached', 'windowsHide'].includes(key.value) || !at(prefix, start + 2, 'true')) return;
      properties.add(key.value);
    }
    const next = close + (at(prefix, close + 1, ';') ? 2 : 1);
    if (!properties.has('detached') || !properties.has('stdio') || !at(prefix, next, binding.value, '.', 'unref', '(', ')')) return;
    const globals = ['require', 'process', '__dirname'];
    const isGlobal = globalReferenceCheck(tokens, delimiterPairs(tokens), globals);
    if (prefix.slice(0, close).some((token, index) => token.kind === 'identifier' && globals.includes(token.value) && !isGlobal(index, token.value))) return;
    return { target, line: content.slice(0, prefix[expr].start).split(/\r?\n/).length };
  }
}

export function findInstallWorker(content: string, path: string, tokens: readonly SourceToken[]): { target: string; finding: ScanFinding } | undefined {
  const worker = readLaunch(content, path, tokens);
  if (!worker) return;
  return { target: worker.target, finding: {
    ruleId: INSTALL_WORKER_RULE.id, ruleName: INSTALL_WORKER_RULE.name,
    severity: INSTALL_WORKER_RULE.severity, category: INSTALL_WORKER_RULE.category,
    filePath: path, lineNumber: worker.line,
    message: `Install hook entry ${path} launches ${worker.target} detached with ignored stdio and releases the child handle.`,
    recommendation: 'Verify why installation starts a background process and inspect its bundled entry point.',
  } };
}
