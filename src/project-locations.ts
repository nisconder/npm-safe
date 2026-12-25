import { tokenizer } from 'acorn';
import { isRecord, type JsonObject } from './json.js';

export type PropertyLine = (parent: JsonObject, key: string) => number | undefined;

// Only for location-aware output. Walk the tokens of the very same validated
// JSON that was scanned. Searching for a name in the text confuses aliases,
// escaped keys, nested copies and occurrences in unrelated string fields.
export function propertyLines(text: string, root: JsonObject): PropertyLine {
  const lines = new WeakMap<JsonObject, Map<string, number>>();
  const stack: Array<JsonObject | undefined> = [];
  let key = '', line = 1;
  for (const token of tokenizer(text, { ecmaVersion: 'latest', locations: true })) {
    const parent = stack.at(-1);
    switch (token.type.label) {
      case 'string':
        key = 'value' in token && typeof token.value === 'string' ? token.value : '';
        line = token.loc!.start.line;
        break;
      case ':':
        if (parent) {
          let fields = lines.get(parent);
          if (!fields) lines.set(parent, fields = new Map());
          fields.set(key, line);
        }
        break;
      case '{': {
        const child = stack.length ? parent?.[key] : root;
        stack.push(isRecord(child) ? child : undefined);
        break;
      }
      // Dependency maps are objects. Ignore arrays and everything inside them.
      case '[': stack.push(undefined); break;
      case ']': case '}': stack.pop(); break;
    }
  }
  return (obj, name) => lines.get(obj)?.get(name);
}
