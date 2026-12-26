import type { AnyNode } from 'acorn';
import { rule, violation, Kind, Level } from './content-rule.js';
import type { ExecutableFormat } from './executable-header.js';
import { call, declaration, expression, fixedString, identifier as id, memberBase, required, smallProgram } from './small-commonjs.js';

export const NATIVE_LAUNCH_RULE = rule('install-native-launch', 'Install hook launches a bundled executable',
  Level.High, Kind.InstallScript,
  'A direct install hook requests a bundled executable by literal relative path, without arguments or a conventional binary suffix.');

// Interpret only a single, portable relative path. Do not expand shell
// arguments, PATH, quotes, substitutions, aliases or package-local .bin shims.
export function bareExecutable(value: string | undefined) {
  if (!value || value.length > 256 || !value.startsWith('./')) return;
  const path = value.slice(2);
  if (path.split('/').some(s => !/^\.?[\w-][\w.-]*$/.test(s) || s.endsWith('.') ||
      /^(?:node_modules|tests?|__tests__|fixtures?|examples?|demos?|docs?)$/i.test(s))) return;
  return path;
}

const methods = ['exec', 'execSync', 'execFile', 'execFileSync', 'spawn', 'spawnSync'];
const child = (n?: AnyNode | null) => required(n) === 'child_process';

// Account for every statement before the call. Even a legal local function
// with the right name is insufficient without a direct built-in binding.
function launcher(callee: AnyNode, prefix?: AnyNode) {
  if (!prefix) return methods.find(m => child(memberBase(callee, m)));
  if (prefix.type !== 'VariableDeclaration' || prefix.kind !== 'const') return;
  const binding = declaration(prefix);
  if (!binding?.init) return;
  const name = id(binding.id);
  if (name) {
    if (child(binding.init)) return methods.find(m => id(memberBase(callee, m)) === name);
    if (id(callee) === name) return methods.find(m => child(memberBase(binding.init, m)));
  }
  if (!child(binding.init) || binding.id.type !== 'ObjectPattern' || binding.id.properties.length !== 1) return;
  const field = binding.id.properties[0];
  if (field.type !== 'Property' || field.computed || !id(field.value) || id(field.value) !== id(callee)) return;
  return methods.find(m => id(field.key) === m);
}

export function nativeInvocation(text: string, limit?: number) {
  if (!text.includes('child_process') || !/(?:exec|spawn)/.test(text)) return;
  const body = smallProgram(text, limit, 512);
  if (body?.[0]?.type === 'ExpressionStatement' && body[0].directive === 'use strict') body.shift();
  if (!body?.length || body.length > 2) return;
  const launch = call(expression(body.at(-1)));
  if (!launch) return;
  const method = launcher(launch.callee, body.length === 2 ? body[0] : undefined);
  const [program, ...args] = launch.arguments;
  const path = bareExecutable(fixedString(program));
  if (!method || !path) return;
  if (!/^exec(?:Sync)?$/.test(method) && args[0]?.type === 'ArrayExpression' && !args[0].elements.length)
    args.shift();
  if (args.length && !(args.length === 1 && (method === 'exec' || method === 'execFile') &&
      (args[0].type === 'ArrowFunctionExpression' || args[0].type === 'FunctionExpression'))) return;
  return { path, line: launch.loc?.start.line ?? 1 };
}

export function nativeLaunchFinding(filePath: string, target: string, format: ExecutableFormat, lineNumber?: number) {
  return violation(NATIVE_LAUNCH_RULE,
    'The install hook requests ' + target + ' without arguments. Its executable header matches the ' + format + ' format.',
    'Verify the target and its provenance before allowing the hook. Static inspection cannot confirm a successful launch.',
    { filePath, ...(lineNumber ? { lineNumber } : {}) });
}
