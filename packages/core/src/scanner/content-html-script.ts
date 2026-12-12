import { findDynamicExecution, hasDynamicExecutionCandidate } from './content-dynamic-signals.js';
import { boundedSourceLimit, MAX_SOURCE_TOKENS, tokenizeSourceDetailed } from './source-tokens.js';

const RAW_TEXT = new Set(['script', 'style', 'textarea', 'title', 'xmp', 'iframe', 'noembed', 'noframes', 'noscript']);
const SCRIPT_TYPE = /^(?:module|(?:application|text)\/(?:java|ecma)script)(?:\s*;.*)?$/i;

/** Apply JS argument-local evidence and a shared token budget to executable inline code. */
export function findHtmlDynamicExecution(html: string, maxTokens = MAX_SOURCE_TOKENS) {
  const tagName = /<\/?([A-Za-z][A-Za-z0-9:-]*)/y;
  let cursor = 0, truncated = false;
  let remaining = boundedSourceLimit(maxTokens, MAX_SOURCE_TOKENS);
  function inspect(body: string, start: number) {
    if (!hasDynamicExecutionCandidate(body)) return null;
    if (remaining <= 0) { truncated = true; return null; }
    const lexical = tokenizeSourceDetailed(body, { maxTokens: remaining });
    remaining -= lexical.rawTokenCount;
    truncated ||= lexical.truncated;
    const hit = findDynamicExecution(body, lexical.tokens);
    return hit && { ...hit, line: html.slice(0, start).split(/\r?\n/).length - 1 + hit.line };
  }
  while (cursor < html.length) {
    const start = html.indexOf('<', cursor);
    if (start < 0) break;
    if (html.startsWith('<!--', start)) {
      const close = html.indexOf('-->', start + 4);
      cursor = close < 0 ? html.length : close + 3;
      continue;
    }
    tagName.lastIndex = start;
    const tag = tagName.exec(html);
    if (!tag) { cursor = start + 1; continue; }
    const name = tag[1].toLowerCase(), attrStart = tagName.lastIndex;
    let end = attrStart, quote = '';
    for (; end < html.length; end++) {
      const char = html[end];
      if (quote) { if (char === quote) quote = ''; }
      else if (char === '"' || char === "'") quote = char;
      else if (char === '>') break;
    }
    if (end === html.length) { truncated = true; break; }
    cursor = end + 1;
    if (html[start + 1] === '/') continue;
    const attrs = html.slice(attrStart, end);
    let executable = name === 'script';
    for (const attr of attrs.matchAll(/([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
      const key = attr[1].toLowerCase(), value = attr[2] ?? attr[3] ?? attr[4] ?? '';
      if (key === 'src' || (key === 'type' && value.trim() && !SCRIPT_TYPE.test(value.trim()))) executable = false;
      if (key.startsWith('on') && value) {
        const valueStart = attrStart + attr.index + attr[0].length - value.length - (attr[4] === undefined ? 1 : 0);
        const hit = inspect(value, valueStart);
        if (hit) return { match: hit, truncated };
      }
    }
    if (!RAW_TEXT.has(name)) continue;
    const endTag = new RegExp('</' + name + '\\s*>', 'ig');
    endTag.lastIndex = cursor;
    const close = endTag.exec(html);
    if (executable) {
      const hit = inspect(html.slice(cursor, close?.index ?? html.length), cursor);
      if (hit) return { match: hit, truncated };
    }
    cursor = close ? endTag.lastIndex : html.length;
  }
  return { match: null, truncated };
}
