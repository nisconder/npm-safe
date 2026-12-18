import { candidate } from './content-rule.js';
import { expressionEnd } from './network-flow-expression.js';
import { inspect, type Inspection, type Range, type Tokens } from './source-inspection.js';
import type { SecretBinding } from './secret-flow-syntax.js';
import { ENVIRONMENT_DATA, objectFields, secretValue } from './secret-flow-value.js';

export const hasEnvironmentRequestCandidate = candidate('process', 'env', /fetch|axios|@logtail\/node/);

function networkClients(s: Inspection) {
  const { v, id, is, str, tokens, global } = s, axios = new Set<SecretBinding>(), logtail = new Set<SecretBinding>();
  for (let i = 0; i < tokens.length; i++) {
    const esm = v(i) === 'import';
    if (esm && id(i + 1) && v(i + 2) === 'from' && str(i + 3) === 'axios') {
      const b = s.binding(v(i + 1), i);
      if (b) axios.add(b);
    }
    if ((!esm && v(i) !== 'const') || !is(i + 1, '{', 'Logtail')) continue;
    const alias = v(i + 3) === (esm ? 'as' : ':') ? i + 4 : i + 2, loader = alias + 3;
    if (!id(alias) || v(alias + 1) !== '}') continue;
    if (esm ? v(alias + 2) !== 'from' || str(loader) !== '@logtail/node'
      : !is(alias + 2, '=', 'require', '(') || !global(loader, 'require') || str(loader + 2) !== '@logtail/node' ||
        expressionEnd(tokens, loader, s.pairs, s.content) !== loader + 4) continue;
    const b = s.binding(v(alias), i);
    if (b && !b.values.length) logtail.add(b);
  }
  function isAxios(i: number) {
    const b = s.bound(i);
    if (!b || s.mutated(v(i), i)) return false;
    if (axios.has(b) && !b.values.length) return true;
    const r = s.assigned(i);
    return r && r.end === r.start + 4 && is(r.start, 'require', '(') && global(r.start, 'require') &&
      str(r.start + 2) === 'axios' && v(r.start + 3) === ')';
  }
  function isLogger(i: number) {
    const r = logtail.size && s.assigned(i);
    if (!r || v(r.start) !== 'new' || v(r.start + 2) !== '(' || s.pairs.get(r.start + 2) !== r.end - 1 || s.mutated(v(i), i)) return false;
    const b = s.binding(v(r.start + 1), r.start);
    return b && logtail.has(b);
  }
  return { isAxios, isLogger };
}

/** Inspect the body passed to the client, even when delivery to a relative URL might later fail. */
export function findEnvironmentRequest(content: string, tokens: Tokens) {
  if (!tokens.some((t, i) => t.kind === 'identifier' && t.value === 'process' && tokens[i + 1]?.value === '.' &&
      tokens[i + 2]?.value === 'env' && !['.', '?'].includes(tokens[i + 3]?.value) &&
      (tokens[i + 3]?.value !== '[' || tokens[i + 4]?.concealed))) return;
  const s = inspect(content, tokens, ['require', 'fetch']), { v, id, pairs } = s, clients = networkClients(s);
  for (let i = 0; i < tokens.length; i++) {
    if (!id(i) || ['.', '?'].includes(v(i - 1))) continue;
    const method = v(i + 1) === '.' ? v(i + 2) : '', open = i + (method ? 3 : 1), close = pairs.get(open);
    if (v(open) !== '(' || close === undefined || close - i > 512) continue;
    const log = ['info', 'debug', 'warn', 'error'].includes(method) && clients.isLogger(i);
    if (method && !log && !['post', 'put', 'patch', 'request'].includes(method)) continue;
    const fetch = !method && v(i) === 'fetch' && s.global(i, 'fetch');
    if (!log && !fetch && !clients.isAxios(i)) continue;
    let [url, body]: (Range | undefined)[] = s.args(open);
    if (fetch) body = objectFields(s, body)?.fields.get('body');
    else if (!log && (!method || method === 'request')) {
      const fields = objectFields(s, url)?.fields;
      if (!fields || !/^(?:post|put|patch)$/i.test(s.one(fields.get('method')) ?? '')) continue;
      url = fields.get('url');
      body = fields.get('data');
    }
    if (body && url && url.start < url.end && secretValue(s, body.start, body.end, s.owner(i)) & ENVIRONMENT_DATA) return tokens[i];
  }
}
