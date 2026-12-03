import { topLevelRanges, type BindingRange } from './source-binding-patterns.js';
import { expressionEnd } from './network-flow-expression.js';
import { globalReferenceCheck } from './source-bindings.js';
import type { SourceToken } from './source-tokens.js';
import { secretSyntax, type SecretBinding, type SecretSyntax } from './secret-flow-syntax.js';
import { assignedValue, ENVIRONMENT_DATA, objectFields, secretValue } from './secret-flow-value.js';

export function hasEnvironmentRequestCandidate(content: string): boolean {
  return content.includes('process') && content.includes('env') &&
    (content.includes('fetch') || content.includes('axios') || content.includes('@logtail/node'));
}

function networkClients(syntax: SecretSyntax, global: ReturnType<typeof globalReferenceCheck>) {
  const { tokens } = syntax;
  const axiosImports = new Set<SecretBinding>();
  const logtailImports = new Set<SecretBinding>();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].value === 'import' && tokens[i + 1]?.kind === 'identifier' &&
      tokens[i + 2]?.value === 'from' && tokens[i + 3]?.kind === 'string' && tokens[i + 3].value === 'axios') {
      const binding = syntax.binding(tokens[i + 1].value, i);
      if (binding) axiosImports.add(binding);
    }
    const esm = tokens[i].value === 'import';
    if ((esm || tokens[i].value === 'const') && tokens[i + 1]?.value === '{' && tokens[i + 2]?.value === 'Logtail') {
      const alias = tokens[i + 3]?.value === (esm ? 'as' : ':') ? i + 4 : i + 2;
      const loader = alias + 3;
      if (tokens[alias]?.kind !== 'identifier' || tokens[alias + 1]?.value !== '}') continue;
      if (esm) {
        if (tokens[alias + 2]?.value !== 'from' || tokens[loader]?.kind !== 'string' ||
          tokens[loader].value !== '@logtail/node') continue;
      } else if (tokens[alias + 2]?.value !== '=' || tokens[loader]?.value !== 'require' ||
        !global(loader, 'require') || tokens[loader + 1]?.value !== '(' || tokens[loader + 2]?.kind !== 'string' ||
        tokens[loader + 2].value !== '@logtail/node' || expressionEnd(tokens, loader, syntax.pairs, syntax.content) !== loader + 4) continue;
      const binding = syntax.binding(tokens[alias].value, i);
      if (binding && !binding.values.length) logtailImports.add(binding);
    }
  }
  const isAxios = (index: number): boolean => {
    const name = tokens[index].value;
    const binding = syntax.binding(name, index);
    if (!binding || syntax.mutated(name, index)) return false;
    if (axiosImports.has(binding) && !binding.values.length) return true;
    const value = assignedValue(syntax, name, index);
    if (!value || value.end !== value.start + 4) return false;
    const at = value.start;
    return tokens[at].value === 'require' && global(at, 'require') && tokens[at + 1].value === '(' &&
      tokens[at + 2].kind === 'string' && tokens[at + 2].value === 'axios' && tokens[at + 3].value === ')';
  };
  const isLogger = (index: number): boolean => {
    if (!logtailImports.size) return false;
    const name = tokens[index].value;
    const client = assignedValue(syntax, name, index);
    if (!client || tokens[client.start].value !== 'new' || tokens[client.start + 2]?.value !== '(' ||
      syntax.pairs.get(client.start + 2) !== client.end - 1 || syntax.mutated(name, index)) return false;
    const constructor = syntax.binding(tokens[client.start + 1].value, client.start);
    return !!constructor && logtailImports.has(constructor);
  };
  return { isAxios, isLogger };
}

/** Follow environment data into the body of an HTTP call or a remote logging context. */
export function findEnvironmentRequest(content: string, tokens: readonly SourceToken[]): SourceToken | undefined {
  const possibleSource = tokens.some((token, index) => token.kind === 'identifier' && token.value === 'process' &&
    tokens[index + 1]?.value === '.' && tokens[index + 2]?.value === 'env' &&
    !['.', '?'].includes(tokens[index + 3]?.value) &&
    (tokens[index + 3]?.value !== '[' || tokens[index + 4]?.concealed));
  if (!possibleSource) return;
  const syntax = secretSyntax(content, tokens);
  const global = globalReferenceCheck(tokens, syntax.pairs, ['require', 'fetch']);
  const clients = networkClients(syntax, global);
  for (let i = 0; i < tokens.length; i++) {
    const token = tokens[i];
    if (token.kind !== 'identifier' || ['.', '?'].includes(tokens[i - 1]?.value)) continue;
    const method = tokens[i + 1]?.value === '.' ? tokens[i + 2]?.value : undefined;
    const logCall = ['info', 'debug', 'warn', 'error'].includes(method ?? '') && clients.isLogger(i);
    if (method && !logCall && !['post', 'put', 'patch', 'request'].includes(method)) continue;
    const open = method ? i + 3 : i + 1;
    if (tokens[open]?.value !== '(') continue;
    const close = syntax.pairs.get(open);
    if (close === undefined || close - i > 512) continue;
    const fetchCall = !method && token.value === 'fetch' && global(i, 'fetch');
    if (!logCall && !fetchCall && !clients.isAxios(i)) continue;
    const [first, second] = topLevelRanges(tokens, syntax.pairs, open + 1, close);
    let url: BindingRange | undefined = first, body: BindingRange | undefined = second;
    if (fetchCall) {
      body = objectFields(syntax, second)?.fields.get('body');
    } else if (!logCall && (!method || method === 'request')) {
      const fields = objectFields(syntax, first)?.fields;
      const verb = fields?.get('method');
      if (!verb || verb.end !== verb.start + 1 || tokens[verb.start].kind !== 'string' ||
        !/^(?:post|put|patch)$/i.test(tokens[verb.start].value)) continue;
      url = fields?.get('url');
      body = fields?.get('data');
    }
    // Passing the data to the HTTP client is observable even if a relative
    // or malformed destination subsequently makes delivery fail.
    if (body && url && url.start < url.end &&
      (secretValue(syntax, body.start, body.end, syntax.owner(i)) & ENVIRONMENT_DATA)) return token;
  }
}
