import type { AnyNode, ModuleDeclaration, Statement } from 'acorn';
import { AnalysisLimit } from './program.js';
import { empty, object, property, type Scope, type Value } from './values.js';
import type { Location } from './types.js';

export type Entry = Statement | ModuleDeclaration;
export const declarationOf = (n: Entry) =>
  n.type === 'ExportNamedDeclaration' || n.type === 'ExportDefaultDeclaration' ? n.declaration : n;
export const keyOf = (n: AnyNode) => n.type === 'Identifier' ? n.name :
  n.type === 'Literal' && (typeof n.value === 'string' || typeof n.value === 'number') ? String(n.value) : undefined;

/** Star exports never include default or overwrite explicit names. */
export class StaticModule {
  private readonly namespace: Value = { ...object(), overrides: new Map(), namespace: true };
  private readonly stars = new Map<string, Value | null>();
  private incomplete = false;
  private readonly local = new Map<string, string>();
  private readonly stable = new Set<string>();
  private links = 0;

  add(name: string, value: Value): void {
    if (++this.links > 128) throw new AnalysisLimit();
    this.namespace.properties!.set(name, value);
  }
  link(n: Entry, scope: Scope, resolve: (id: string) => Value, loc: Location): void {
    const local = (name: string, field = name) => {
      if (this.local.size >= 128) throw new AnalysisLimit();
      this.local.set(name, field);
    };
    const declare = (name: string) => {
      this.stable.add(name);
      if (n.type === 'ExportNamedDeclaration') local(name);
    };
    const d = declarationOf(n);
    if (d?.type === 'VariableDeclaration' && d.kind === 'const')
      for (const { id } of d.declarations) if (id.type === 'Identifier') declare(id.name);
    if (d?.type === 'FunctionDeclaration' && d.id) declare(d.id.name);
    if (n.type !== 'ImportDeclaration' && n.type !== 'ExportNamedDeclaration' && n.type !== 'ExportAllDeclaration') return;
    const lib = n.source && resolve(String(n.source.value));
    const read = (lib: Value, field?: string) =>
      field === undefined || field === 'default' && lib.symbol ? lib : property(lib, field, loc);
    if (n.type === 'ImportDeclaration' && lib) for (const item of n.specifiers) {
      const field = item.type === 'ImportSpecifier' ? keyOf(item.imported) :
        item.type === 'ImportDefaultSpecifier' ? 'default' : undefined;
      this.stable.add(item.local.name);
      scope.set(item.local.name, lib.symbol !== 'axios' || field === 'default' ? read(lib, field)
        : field === undefined ? { truth: true, properties: new Map([['default', lib]]) } : empty);
    }
    if (n.type === 'ExportNamedDeclaration') for (const item of n.specifiers) {
      const name = keyOf(item.exported), field = keyOf(item.local);
      if (name === undefined || field === undefined) continue;
      if (lib) this.add(name, read(lib, field));
      else local(name, field);
    }
    if (n.type !== 'ExportAllDeclaration' || !lib) return;
    if (n.exported) {
      const name = keyOf(n.exported);
      if (name !== undefined) this.add(name, lib);
    } else if (!lib.namespace || !lib.properties) this.incomplete = true;
    else for (const key of lib.properties.keys()) {
      if (key === 'default') continue;
      if (++this.links > 128) throw new AnalysisLimit();
      const previous = this.stars.get(key);
      this.stars.set(key, previous === undefined || previous === lib ? lib : null);
    }
  }
  finish(scope: Scope): Value {
    for (const [name, field] of this.local) this.add(name, this.stable.has(field) ? scope.lookup(field) : empty);
    if (!this.incomplete) for (const [name, owner] of this.stars) {
      if (owner && !this.namespace.properties!.has(name))
        this.namespace.properties!.set(name, owner.properties!.get(name) ?? empty);
    }
    return this.namespace;
  }
}
