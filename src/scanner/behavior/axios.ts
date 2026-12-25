import { combine, empty, fields, symbol, type Value } from './values.js';

type Fields = ReadonlyMap<string, Value>;
const methods = new Set(['common', 'get', 'put', 'post', 'patch', 'delete', 'head', 'options', 'query']);
const address = (value: Value) => value.urlObject?.valid === false ? undefined : value.text ?? value.urlPrefix;

/** Axios combines a base and path by concatenation. URL resolution would let
 * an absolute argument override an explicitly forced local base. */
function endpoint(url: Value, config: Fields): string | undefined {
  const text = address(url);
  if (!text) return;
  const base = config.get('baseURL');
  if (!base || base.truth === false) return text;
  const absolute = /^([a-z][a-z\d+.-]*:)?\/\//i.test(text), allow = config.get('allowAbsoluteUrls');
  if (absolute && (!allow || allow.truth === true || allow.integer !== undefined || allow.text !== undefined)) return text;
  if (!absolute || allow?.boolean === false) return address(base);
}

/** Apply common, method and explicit headers in order. A shadowed value or a
 * different method's defaults cannot be a source for the active request. */
function headers(config: Fields, method: string, form: boolean, url: string | undefined): Value[] {
  const header = config.get('headers'), all = fields(header), values = new Map<string, Value>();
  if (all) for (const group of [all.get('common'), all.get(method), header]) {
    if (!group) continue;
    const pairs = fields(group);
    if (!pairs) return [];
    for (const [key, value] of pairs) {
      if (group === header && methods.has(key) || !/^[!#$%&'*+.^_`|~a-z0-9-]+$/i.test(key)) continue;
      values.set(key.toLowerCase(), value.properties && !value.sequence ? empty : value);
    }
  }
  if (form) values.delete('content-type');
  const auth = config.get('auth');
  if (auth || url && /^https?:\/\/[^/?#]*@/i.test(url)) values.delete('authorization');
  const basic = fields(auth), sent = [...values.values()];
  if (header?.symbol === 'env') sent.push(header);
  if (basic) sent.push(basic.get('username') ?? empty, basic.get('password') ?? empty);
  return sent;
}

const noOptions: Fields = new Map();

// Only known scalar client defaults can be merged without guessing.
function defaults(client: Value): Fields | undefined {
  const settings = fields(client.overrides?.get('defaults'));
  if (settings && [...settings.keys()].every(k => /^(?:baseURL|allowAbsoluteUrls|timeout)$/.test(k))) return settings;
}

export function axiosClient(parent?: Value, options?: Value): Value {
  const inherited = parent ? defaults(parent) : noOptions, initial = options ? fields(options) : noOptions;
  if (!inherited || !initial) return empty;
  const client = symbol('axios'), properties = new Map([...inherited, ...initial]);
  client.overrides!.set('defaults', { properties, truth: true, shape: { complete: true } });
  if (!parent) client.overrides!.set('default', client);
  return defaults(client) ? client : empty;
}

function serializable(value: Value): boolean {
  if (value.searchParams) return value.searchParams.valid;
  if (!value.properties) return true;
  // A spread of the environment is a source even without a closed shape.
  if (!value.properties.size && (value.shape?.env || value.inputs?.some(o => o.kind === 'environment'))) return true;
  return !value.properties.has('toJSON') && (!!fields(value) || value.sequence?.valid === true);
}

/** Interpret a single resolved Axios call. The positional body on write
 * methods replaces config.data. It is never a source of request options. */
export function axiosRequest(callee: Value, args: Value[]): { url?: string; payload: Value } | undefined {
  const name = callee.symbol ?? '';
  const match = /^axios(?:\.(request|get|delete|head|options|(?:post|put|patch)(?:Form)?))?$/.exec(name);
  if (!match) return;
  const [first = empty, second = empty] = args;
  const generic = !match[1] || match[1] === 'request', form = name.endsWith('Form');
  const write = !generic && /^(?:post|put|patch)/.test(match[1]);
  const object = generic && !!first.properties, options = object ? first : args[write ? 2 : 1];
  const client = name === 'axios' ? callee : callee.bound, inherited = client && defaults(client);
  const local = !options || options.truth === false ? noOptions : fields(options);
  if (!inherited || !local) return { payload: write ? combine([second], serializable) : empty };
  const config = inherited.size ? new Map([...inherited, ...local]) : local;
  if (config.has('adapter') || config.has('transport') || config.has('socketPath')) return { payload: empty };

  const method = generic ? (config.has('method') ? config.get('method')?.text?.toLowerCase() ?? '' : 'get')
    : match[1].replace(/Form$/, '');
  const target = object ? config.get('url') ?? empty : first, url = endpoint(target, config);
  const parts: Value[] = [];
  if (!target.properties) parts.push(target.beforeFragment ?? target);
  if (!config.has('transformRequest')) parts.push(...headers(config, method, form, url), write ? second : config.get('data') ?? empty);
  const params = config.get('params');
  if (params && !config.has('paramsSerializer') && (fields(params) || params.searchParams || params.symbol === 'env'))
    parts.push(params);
  return { url, payload: combine(parts, serializable) };
}
