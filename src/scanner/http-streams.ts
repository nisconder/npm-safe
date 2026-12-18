import { inspect, type Tokens, type Range } from './source-inspection.js';

/** Both stream rules require a literal, non-loopback URL and the native client's matching callback. */
export function streams(text: string, tokens: Tokens, kind: 'file' | 'command') {
  const file = kind === 'file', s = inspect(text, tokens, file ? ['require', '__dirname'] : undefined);
  const { v, id, pairs, moduleAt } = s;
  const webGet = (i: number) => v(i + 2) === 'get' && ['http', 'https'].includes(moduleAt(i) ?? '');
  function member(i: number) {
    const end = pairs.get(i + 3), method = id(i + 2);
    if (!s.member(i) || !method || !file && v(i - 1) === '?' || end === undefined ||
        end - i > 1024 || s.mutated(v(i), i, method)) return;
    const args = s.args(i + 3);
    return { i, method, end: end + 1, args: file ? args.filter(r => r.start < r.end) : args };
  }
  const resolve = (r: Range) => file ? s.resolve(r) : r.end === r.start + 1 && id(r.start) ? s.init(r.start) : r;
  function* responses() {
    for (const i of s.calls('get')) {
      const prev = tokens[i - 1];
      if (!file && prev && ![';', '{', '}'].includes(prev.value) &&
          !((id(i - 1) || prev.kind === 'string' || [')', ']'].includes(prev.value)) &&
            /[\r\n\u2028\u2029]/.test(text.slice(prev.end, tokens[i].start)))) continue;
      const get = member(i);
      if (get?.args.length !== 2 || !webGet(i)) continue;
      const url = s.one(resolve(get.args[0]));
      if (!url || file && !/^https?:\/\/[^/\s?#]+(?:[/?#]|$)/i.test(url) || !URL.canParse(url)) continue;
      const endpoint = new URL(url), host = endpoint.hostname;
      if (endpoint.protocol !== moduleAt(i) + ':' || /^(?:localhost|.*\.localhost|127\.[\d.]+|\[::1\]|0\.0\.0\.0)$/i.test(host)
          || !file && /(?:^|\.)localhost\.$/i.test(host)) continue;
      const fn = s.handler(get.args[1]);
      if (fn?.parameters.length === 1 && v(fn.start) === '{') yield { request: i, fn, start: fn.start + 1 };
    }
  }
  return { ...s, memberCall: member, webGet, responses };
}
