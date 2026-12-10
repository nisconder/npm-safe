import { downloadSyntax, literal, type DownloadSyntax, type Range } from './download-syntax.js';
import { secretSyntax, type SecretBinding } from './secret-flow-syntax.js';
import { topLevelRanges } from './source-binding-patterns.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { FindingCategory, Severity, type ScanFinding } from './types.js';

export function hasServicePersistenceCandidate(content: string): boolean {
  return content.includes('systemctl') && content.includes('base64') && content.includes('ExecStart=');
}

/** Read a static literal/template spelling, preserving interpolation as unevaluated text. */
function textAtom(content: string, syntax: DownloadSyntax, range: Range | undefined): string | undefined {
  if (!range || range.end !== range.start + 1) return;
  const token = syntax.tokens[range.start];
  if (!token) return;
  if (token.kind === 'string') return token.value.includes('${') ? undefined : token.value;
  if (token.kind === 'opaque' && token.end - token.start <= 4096 && content[token.start] === '`' && content[token.end - 1] === '`') {
    return content.slice(token.start + 1, token.end - 1);
  }
}

function resolveUnitName(input: string | undefined, strings: ReadonlyMap<string, string>): string | undefined {
  if (!input) return;
  if (/^[\w.@-]+\.service$/.test(input)) return input;
  const variable = /^\$\{([\w$]+)\}\.service$/.exec(input);
  const value = variable && strings.get(variable[1]);
  if (value && /^[\w.@-]+$/.test(value)) return `${value}.service`;
}

type Imported = (name: string, at: number, method?: string) => boolean;

function unitPath(content: string, syntax: DownloadSyntax, valueRange: Range, imported: Imported, dirs: ReadonlySet<string>): string | undefined {
  const call = syntax.call(valueRange.start);
  if (!call || !imported(call.name, call.start, 'join') || syntax.modules.get(call.name) !== 'path' ||
      call.method !== 'join' || call.close !== valueRange.end - 1 || call.args.length > 16) return textAtom(content, syntax, valueRange);
  return call.args.map(part => {
    const token = syntax.tokens[part.start];
    if (part.end === part.start + 1 && token.kind === 'identifier' && dirs.has(token.value)) return 'systemd/user';
    return textAtom(content, syntax, part) ?? '?';
  }).join('/');
}

/** Accept a complete builtin import, preserving which exported function each local name denotes. */
function directImports(syntax: DownloadSyntax, start: number, isGlobal: (index: number, name: string) => boolean): string[] {
  const { tokens, pairs } = syntax;
  const destructured = tokens[start]?.value === '{';
  const end = destructured ? pairs.get(start) : start;
  if (end === undefined) return [];
  const equals = end + 1;
  if (tokens[equals]?.value !== '=' || tokens[equals + 1]?.value !== 'require' || !isGlobal(equals + 1, 'require') ||
      tokens[equals + 2]?.value !== '(' || pairs.get(equals + 2) !== equals + 4 || tokens[equals + 3]?.kind !== 'string') return [];
  const next = tokens[equals + 5];
  if (next && next.value !== ';' && next.value !== 'const') return [];
  const spec = tokens[equals + 3].value.replace(/^node:/, '');
  if (!destructured) {
    const name = tokens[start];
    return name?.kind === 'identifier' && ['path', 'fs', 'child_process'].includes(spec) &&
      syntax.modules.get(name.value) === (spec === 'child_process' ? 'process' : spec) ? [name.value] : [];
  }
  if (spec !== 'child_process') return [];
  const names: string[] = [];
  for (const part of topLevelRanges(tokens, pairs, start + 1, end)) {
    if (part.start === part.end && part.end === end) continue;
    const key = tokens[part.start], local = tokens[part.end - 1];
    if (key?.kind !== 'identifier' || local?.kind !== 'identifier' || !(part.end === part.start + 1 ||
      (part.end === part.start + 3 && tokens[part.start + 1].value === ':'))) return [];
    if (['execSync', 'exec'].includes(key.value) && syntax.modules.get(local.value) === key.value) names.push(local.value);
  }
  return names;
}

function unitProgram(content: string, syntax: DownloadSyntax, data: Range): string | undefined {
  const { tokens, pairs } = syntax;
  let parts = [data];
  if (tokens[data.start].value === '[') {
    const close = pairs.get(data.start);
    if (close === undefined || close + 6 !== data.end || tokens[close + 1].value !== '.' || tokens[close + 2].value !== 'join' ||
        literal(syntax, { start: close + 4, end: close + 5 }) !== '\n') return;
    parts = topLevelRanges(tokens, pairs, data.start + 1, close);
  }
  for (const part of parts) {
    if (tokens[part.start]?.kind !== 'opaque') continue;
    const line = textAtom(content, syntax, part);
    const match = line && /(?:^|\n)\s*ExecStart=[ \t]*(?:[\w./-]+[ \t]+)?["']?\$\{([A-Za-z_$][\w$]*)\}["']?[ \t]*(?:\r?\n|$)/.exec(line);
    if (match) return match[1];
  }
}

function embeddedData(syntax: DownloadSyntax, data: Range, constants: ReadonlySet<string>): boolean {
  const { tokens } = syntax;
  const decoder = syntax.call(data.start);
  if (decoder?.name !== 'Buffer' || decoder.method !== 'from' || decoder.args.length !== 2 || literal(syntax, decoder.args[1]) !== 'base64') return false;
  const arg = decoder.args[0];
  if (arg.end !== arg.start + 1) return false;
  const token = tokens[arg.start];
  const encoded = token.kind === 'string' ? /^[A-Za-z0-9+/]{8,}={0,2}$/.test(token.value) : token.kind === 'identifier' && constants.has(token.value);
  const end = decoder.close + 1;
  if (!encoded || end === data.end) return encoded;
  if (tokens[end]?.value !== '.' || tokens[end + 1]?.value !== 'toString' || tokens[end + 2]?.value !== '(' ||
      syntax.pairs.get(end + 2) !== data.end - 1) return false;
  return end + 4 === data.end || ['utf8', 'utf-8'].includes(literal(syntax, { start: end + 3, end: data.end - 1 }) ?? '');
}

/** Connect both writes and activation in one block. Do not decode the embedded program or run commands. */
export function findServicePersistence(content: string, filePath: string, tokens: readonly SourceToken[]): ScanFinding | undefined {
  const syntax = downloadSyntax(content, tokens);
  // Exclude local Buffer bindings. Only direct Buffer.from uses are supported.
  if (tokens.some((token, i) => token.kind === 'identifier' && token.value === 'Buffer' &&
    (tokens[i + 1]?.value !== '.' || tokens[i + 2]?.value !== 'from'))) return;
  const scopes = secretSyntax(content, tokens);
  const isGlobal = globalReferenceCheck(tokens, syntax.pairs, ['require']);
  const modules = new Set<SecretBinding>();
  const imported: Imported = (name, at, method) => {
    const binding = scopes.binding(name, at);
    return !!binding && modules.has(binding) && !scopes.mutated(name, at, method);
  };
  const constants = new Set<string>(), names = new Set<string>(), unitNames = new Map<string, string>();
  const strings = new Map<string, string>(), unitDirs = new Set<string>();
  const newBlock = () => ({ programs: new Set<string>(), units: new Map<string, string>() });
  const blocks = [newBlock()];
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.kind === 'punctuation' && ['{', '(', '['].includes(token.value)) {
      if (token.value === '{' && tokens[i - 1]?.value === 'try') blocks.push(newBlock());
      else {
        const end = syntax.pairs.get(i);
        if (end === undefined) return;
        i = end;
      }
      continue;
    }
    if (token.kind === 'punctuation' && token.value === '}' && blocks.length > 1) blocks.pop();
    const block = blocks[blocks.length - 1];
    if (token.kind !== 'identifier') continue;
    if (token.value === 'const') {
      for (const name of directImports(syntax, i + 1, isGlobal)) {
        const binding = scopes.binding(name, i);
        if (binding && binding.values.length === (tokens[i + 1].value === '{' ? 0 : 1)) modules.add(binding);
      }
    }
    if (tokens[i - 1]?.value === 'const' && !syntax.ambiguousValues.has(token.value)) {
      const assigned = syntax.assignment(i);
      if (!assigned) continue;
      names.add(token.value);
      const text = literal(syntax, assigned.value);
      if (text) strings.set(token.value, text);
      if (/^[A-Za-z0-9+/]{8,}={0,2}$/.test(text ?? '')) constants.add(token.value);
      const path = unitPath(content, syntax, assigned.value, imported, unitDirs);
      if (path && /(?:^|\/)systemd\/user$/.test(path)) unitDirs.add(token.value);
      const unit = resolveUnitName(path && /(?:^|\/)systemd\/user\/([^/]+)$/.exec(path)?.[1], strings);
      if (unit) unitNames.set(token.value, unit);
    }
    const module = syntax.modules.get(token.value);
    if (!module || ![';', '{', '}'].includes(tokens[i - 1]?.value)) continue;
    const call = syntax.call(i);
    if (!call || !imported(call.name, i, call.method)) continue;
    const [destination, data] = call.args;
    if (module === 'fs' && call.method === 'writeFileSync' && destination && data && destination.end === destination.start + 1 &&
        tokens[destination.start].kind === 'identifier' && data.end - data.start <= 256) {
      const name = tokens[destination.start].value;
      if (!names.has(name)) continue;
      block.programs.delete(name);
      if (embeddedData(syntax, data, constants)) block.programs.add(name);
      const unit = unitNames.get(name);
      const program = unit && unitProgram(content, syntax, data);
      if (unit) block.units.delete(unit);
      if (unit && program && block.programs.has(program)) block.units.set(unit, program);
    }
    const method = module === 'process' ? call.method : !call.method ? module : undefined;
    if (method !== 'execSync' && method !== 'exec') continue;
    const command = textAtom(content, syntax, destination);
    const enable = command && /^(?:\/[\w/-]+\/)?systemctl\s+--user\s+enable\s+(?:--now\s+)?([^\s;&|]+)\s*$/.exec(command);
    const unit = resolveUnitName(enable?.[1], strings);
    if (!unit || !block.programs.has(block.units.get(unit) ?? '')) continue;
    return {
      ruleId: 'content-install-user-service', ruleName: 'Install hook enables an embedded program as a user service',
      category: FindingCategory.InstallScript, severity: Severity.High, filePath,
      lineNumber: content.slice(0, token.start).split(/\r?\n/).length,
      message: 'A direct install entry contains calls to write base64-decoded data, reference its path in a service unit, and request enablement of that unit.',
      recommendation: 'Review the embedded program, service configuration and reason for automatic activation before installation.',
    };
  }
}
