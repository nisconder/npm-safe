import type { AnyNode, ModuleDeclaration, Pattern, Statement } from 'acorn';
import { AnalysisLimit, at, MAX_DEPTH, type Programs } from './program.js';
import { Thrown } from './promises.js';
import { empty, literal, object, property, type Scope, type Value } from './values.js';
import type { Location } from './types.js';

export type Entry = Statement | ModuleDeclaration;
export const declarationOf = (n: Entry) =>
  n.type === 'ExportNamedDeclaration' || n.type === 'ExportDefaultDeclaration' ? n.declaration : n;
export const keyOf = (n: AnyNode) => n.type === 'Identifier' ? n.name :
  n.type === 'Literal' && (typeof n.value === 'string' || typeof n.value === 'number') ? String(n.value) : undefined;

const unresolved = Symbol('unresolved export binding');

/** Compare resolved bindings, not their values or the last module in a
 * re-export chain. Two const aliases can hold the very same function. */
export class StaticModule {
  private readonly bindings = new Map<string, symbol | null>();
  private readonly namespace: Value = { ...object(), overrides: new Map(), namespace: true };
  private readonly stars = new Map<string, { owner: Value; binding: symbol } | null>();
  private incomplete = false;
  private readonly local = new Map<string, string>();
  private readonly declared = new Map<string, { binding: symbol; stable: boolean }>();
  private links = 0;

  add(name: string, value: Value, binding = Symbol()): void {
    if (++this.links > 128) throw new AnalysisLimit();
    this.namespace.properties!.set(name, value);
    this.bindings.set(name, binding);
  }
  link(n: Entry, scope: Scope | undefined, resolve: (id: string) => Value, loc: Location): void {
    const local = (name: string, field = name) => {
      if (this.local.size >= 128) throw new AnalysisLimit();
      this.local.set(name, field);
    };
    // An unstable export still exists. Collect its name without assuming a
    // value, and leave defaults and computed keys to the normal binding walk.
    const d = declarationOf(n);
    const stable = d?.type === 'FunctionDeclaration' || d?.type === 'VariableDeclaration' && d.kind === 'const' ||
      d?.type === 'ClassDeclaration' && n.type === 'ExportDefaultDeclaration';
    const declare = (pattern: Pattern): void => {
      switch (pattern.type) {
        case 'Identifier':
          this.declared.set(pattern.name, { binding: Symbol(), stable });
          if (n.type === 'ExportNamedDeclaration') local(pattern.name);
          break;
        case 'RestElement': return declare(pattern.argument);
        case 'AssignmentPattern': return declare(pattern.left);
        case 'ArrayPattern': for (const p of pattern.elements) if (p) declare(p); break;
        case 'ObjectPattern': for (const p of pattern.properties) declare(p.type === 'RestElement' ? p : p.value);
      }
    };
    if (d?.type === 'VariableDeclaration') for (const { id } of d.declarations) declare(id);
    if ((d?.type === 'FunctionDeclaration' || d?.type === 'ClassDeclaration') && d.id) {
      declare(d.id);
      if (n.type === 'ExportDefaultDeclaration') local('default', d.id.name);
    }
    // The linking pass needs the name even when the default expression has no local identifier.
    if (!scope && n.type === 'ExportDefaultDeclaration' && !this.local.has('default')) this.add('default', empty);
    if (n.type !== 'ImportDeclaration' && n.type !== 'ExportNamedDeclaration' && n.type !== 'ExportAllDeclaration') return;
    const lib = n.source && resolve(String(n.source.value));
    const origin = (lib: Value, field?: string) => {
      const exports = lib.exportBindings;
      if (!exports) return unresolved;
      if (field === undefined) return exports.namespace;
      const binding = exports.names.get(field);
      if (!binding && !exports.incomplete)
        throw new Thrown({ ...object(), properties: new Map([['name', literal('SyntaxError')]]) });
      return binding ?? unresolved;
    };
    const read = (lib: Value, field?: string) =>
      field === undefined || field === 'default' && lib.symbol ? lib : property(lib, field, loc);
    if (n.type === 'ImportDeclaration' && lib) for (const item of n.specifiers) {
      const field = item.type === 'ImportSpecifier' ? keyOf(item.imported) :
        item.type === 'ImportDefaultSpecifier' ? 'default' : undefined;
      this.declared.set(item.local.name, { binding: origin(lib, field), stable: true });
      scope?.set(item.local.name, lib.symbol !== 'axios' || field === 'default' ? read(lib, field)
        : field === undefined ? { truth: true, properties: new Map([['default', lib]]) } : empty);
    }
    if (n.type === 'ExportNamedDeclaration') for (const item of n.specifiers) {
      const name = keyOf(item.exported), field = keyOf(item.local);
      if (name === undefined || field === undefined) continue;
      if (lib) this.add(name, scope ? read(lib, field) : empty, origin(lib, field));
      else local(name, field);
    }
    if (n.type !== 'ExportAllDeclaration' || !lib) return;
    if (n.exported) {
      const name = keyOf(n.exported);
      if (name !== undefined) this.add(name, lib, origin(lib));
      return;
    }
    // A missing star source or a conflicting name stays unresolved when
    // another barrel re-exports this namespace. Explicit names still win.
    if (!lib.exportBindings || lib.exportBindings.incomplete) {
      this.incomplete = true;
      return;
    }
    for (const [key, binding] of lib.exportBindings.names) {
      if (key === 'default') continue;
      if (++this.links > 128) throw new AnalysisLimit();
      const previous = this.stars.get(key);
      if (!binding || previous === null) this.stars.set(key, null);
      // Two external bindings can be aliases. Do not claim either a
      // specific value or a link failure without an origin to compare.
      else if (previous && previous.owner !== lib && (binding === unresolved || previous.binding === unresolved))
        this.stars.set(key, { owner: empty, binding: unresolved });
      else if (previous && previous.binding !== binding) this.stars.set(key, null);
      else this.stars.set(key, { owner: lib, binding });
    }
  }
  finish(scope?: Scope): Value {
    for (const [name, field] of this.local) {
      const declaration = this.declared.get(field);
      this.add(name, declaration?.stable && scope ? scope.lookup(field) : empty, declaration?.binding);
    }
    if (!this.incomplete) for (const [name, star] of this.stars) {
      if (this.namespace.properties!.has(name)) continue;
      if (star) this.namespace.properties!.set(name, star.owner.properties?.get(name) ?? empty);
      this.bindings.set(name, star?.binding ?? null);
    }
    return { ...this.namespace, exportBindings: {
      namespace: Symbol(), names: this.bindings, incomplete: this.incomplete,
    } };
  }
}

/** ESM checks static imports before any initializer runs. Validate known local
 * bindings without populating the evaluated module cache or invoking code.
 * External, CommonJS and cyclic edges may have unknown exports. */
export class ModuleLinker {
  private readonly checked = new Map<string, Value | Thrown>();
  constructor(private readonly programs: Programs) {}

  check(path: readonly string[]): Value {
    const file = path.at(-1)!, cached = this.checked.get(file);
    if (cached instanceof Thrown) throw cached;
    if (cached) return cached;
    const { archive } = this.programs, source = archive.read(file);
    // CommonJS has no ESM link frame. The interpreter checks its depth
    // after consulting the initialized module cache, including require().
    if (source?.format !== 'module') return empty;
    if (path.length > MAX_DEPTH) throw new AnalysisLimit();
    const tree = this.programs.read(file, source);
    if (!tree) return empty;
    const links = new StaticModule();
    const resolve = (spec: string): Value => {
      if (!spec.startsWith('.')) return empty;
      this.programs.step(path.length);
      const target = archive.resolve(file, spec, 'module');
      return target ? this.check([...path, target]) : empty;
    };
    this.checked.set(file, empty);
    try {
      for (const entry of tree.body) links.link(entry, undefined, resolve, at(path, entry));
      const result = links.finish();
      this.checked.set(file, result);
      return result;
    } catch (error) {
      if (error instanceof Thrown) this.checked.set(file, error);
      throw error;
    }
  }
}
