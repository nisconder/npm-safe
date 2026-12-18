import { inspectEncodedField } from './encoded-config.js';
import { AnalysisLimit, type Programs } from './program.js';
import type { Location, StartupFlow } from './types.js';
import { empty, symbol, type Value } from './values.js';

type Document = { kind: 'document'; read: Location; text: string };
type RecordValue = { kind: 'parsed'; source: Document; valid: boolean };
type Decoding = { read: Location; decode: NonNullable<StartupFlow['decode']> };

/** Keep file contents inside the interpreter. Never make the decoded bytes a
 * literal, execute them, or pass them to the command parser. */
export type ConfigValue = Document | RecordValue
  | { kind: 'field'; record: RecordValue; key: string }
  | ({ kind: 'bytes'; valid: boolean } & Decoding)
  | ({ kind: 'text' } & Decoding);

function invalidateConfig(value?: Value): void {
  const data = value?.config;
  if (data?.kind === 'parsed' || data?.kind === 'bytes') data.valid = false;
}

const utf8 = (value?: Value) => /^utf-?8$/i.test(value?.text ?? '');
const mutator = /^(?:write|writeFile|appendFile|createWriteStream|unlink|link|symlink|rename|copyFile|cp|rm|rmdir|truncate|open|chdir)(?:Sync)?$/;

/** An install command starts at the package root. Trust the original archive
 * only up to the first possible directory change or filesystem modification. */
export class ConfigFlow {
  private pristine = true;
  private remaining = 16;
  private characters = 512 * 1024;

  constructor(private readonly programs: Programs) {}

  get unchanged(): boolean { return this.pristine; }

  invalidate(): void { this.pristine = false; }

  mutate(value?: Value): void {
    // Changes through an alias of a global decoder invalidate later lookups too.
    if (value?.symbol && /^(?:JSON|Buffer|Buffer\.prototype|global)$/.test(value.symbol)) this.invalidate();
    invalidateConfig(value);
  }

  possibleMutation(method?: string): void {
    if (!method || mutator.test(method)) this.invalidate();
  }

  observeCall(name: string, receiver: Value | undefined, args: Value[]): void {
    if (/^(?:fs(?:[./]promises)?|process)\./.test(name)) this.possibleMutation(name.split('.').at(-1));
    if (name !== 'buffer.toString') invalidateConfig(receiver);
    if (/^(?:Object\.(?:assign|definePropert(?:y|ies)|setPrototypeOf)|buffer\.copy)$/.test(name)) {
      this.mutate(args[0]);
    }
  }

  read(path: Value, encoding: Value, at: Location): Value {
    if (!this.pristine || !utf8(encoding) || !path.text || path.text.length > 512) return empty;
    const name = path.text.replace(/^\.\//, '');
    if (!/^(?:[\w.-]+\/)*[\w.-]+\.json$/.test(name) ||
        name.split('/').some(part => part.endsWith('.') || /^(?:node_modules|\.git)$/i.test(part))) return empty;
    const text = this.programs.archive.readConfig?.(name);
    return text ? { config: { kind: 'document', read: at, text } } : empty;
  }

  parse(value: Value): Value {
    const source = value.config;
    if (!this.pristine || source?.kind !== 'document') return empty;
    return { config: { kind: 'parsed', source, valid: true } };
  }

  decode(value: Value, encoding: Value, at: Location): Value {
    const field = value.config;
    if (!this.pristine || field?.kind !== 'field' || !field.record.valid || !encoding.text) return empty;
    const { text, read } = field.record.source;
    this.characters -= text.length;
    if (--this.remaining < 0 || this.characters < 0) throw new AnalysisLimit();
    const result = inspectEncodedField(text, field.key, encoding.text);
    if (!result || !result.bytes) return empty;
    return { ...symbol('buffer'), config: { kind: 'bytes', valid: true, read,
      decode: { ...at, encoding: result.encoding } } };
  }

  asText(value: Value | undefined, args: Value[]): Value {
    const data = value?.config;
    if (!this.pristine || data?.kind !== 'bytes' || !data.valid || args.length > 1 ||
        (args.length === 1 && !utf8(args[0]))) return empty;
    return { config: { kind: 'text', read: data.read, decode: data.decode }, truth: true };
  }
}
