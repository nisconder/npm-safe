import type { ArchiveView } from './program.js';
import type { Pending, StartupPromises } from './promises.js';
import type { StartupPhase } from './types.js';
import { axiosClient } from './axios.js';
import { EnvironmentBindings } from './environment.js';
import { array, empty, literal, missing, object, Scope, symbol, type Value } from './values.js';
import type { NodeCommand } from './node-command.js';

const builtins = new Set(['os','path','fs','fs/promises','child_process','dns','dns/promises',
  'http','https','vm','process','buffer','url','timers','module','util','querystring','stream','stream/promises']);
const clients = new Set(['node-fetch', 'axios', 'undici', 'request', 'express']);
type Path = readonly string[];
type Load = (path: Path, depth: number) => Value;

/** Resolve from the file that owns the loader. A require passed to a helper
 * still refers to the original directory. Never consult Node's host resolver. */
export class StartupLoaders {
  private readonly libraries = new Map<string, Value>();
  private readonly namespaces = new Map<string, Value>();
  private readonly imports = new Map<string, Pending>();
  private main = object(); // A consumer of the package is distinct from its root export.

  constructor(private readonly archive: ArchiveView, private readonly load: Load) {}

  prepare(command: NodeCommand): void {
    if (command.preloads.length) this.main = missing;
    if (command.args) this.library('process').overrides!.set('argv',
      array([symbol('node-executable'),symbol('main-path'),...command.args.map(literal)]));
  }

  scope(): Scope {
    const root = this.library('global'), props = root.overrides!;
    if (!this.initialized) {
      this.initialized = true;
      props.set('global',root).set('globalThis',root);
      for (const name of ['process','Buffer','URL','URLSearchParams','Headers','FormData','Request','JSON','encodeURIComponent',
        'Object','Array','Reflect','Number','Math','Map','Set','Promise','fetch'])
        props.set(name,this.library(name));
    }
    return new Scope(undefined,true,undefined,root);
  }
  private initialized = false;

  library(name: string): Value {
    const cached = this.libraries.get(name);
    if (cached) return cached;
    const key = name === 'buffer' ? 'Buffer' : name === 'url' ? 'URL' : undefined;
    const lib = name === 'axios' ? axiosClient() : name === 'process'
      ? { ...symbol(name), truth:true, environment:new EnvironmentBindings() } : symbol(key ? 'node-' + name : name);
    if (key) lib.overrides!.set('default', lib).set(key, this.library(key));
    if (name === 'url') lib.overrides!.set('URLSearchParams', this.library('URLSearchParams'));
    if (name === 'undici') for (const api of ['Headers','FormData','Request']) lib.overrides!.set(api,this.library(api));
    this.libraries.set(name, lib);
    return lib;
  }

  commonjs(path: Path, module: Value, phase: StartupPhase): Value {
    if (path.length === 1 && phase !== 'module') this.main = module;
    const loader = this.require(path);
    module.properties!.set('require', { ...symbol('module.require'), owner: path, bound: module });
    return loader;
  }

  require(owner: Path): Value {
    const fn = { ...symbol('require'), owner };
    fn.overrides!.set('main', this.main);
    return fn;
  }

  private namespace(key: string, value: Value, builtin: boolean): Value {
    const existing = this.namespaces.get(key);
    if (existing) return existing;
    const ns: Value = { ...object(), overrides: new Map(), namespace: true, builtin: builtin ? value : undefined };
    ns.properties!.set('default', value);
    this.namespaces.set(key, ns);
    return ns;
  }

  dynamic(spec: string, path: Path, depth: number, promises: StartupPromises): Value {
    const key = spec.startsWith('.') ? this.archive.resolve(path.at(-1)!, spec, 'module') : undefined;
    const evaluation = (key ? this.imports.get(key) : undefined) ??
      promises.evaluateImport(() => this.resolve(spec, path, depth, 'dynamic'));
    if (key) this.imports.set(key, evaluation);
    return promises.importResult(evaluation);
  }

  resolve(spec: string, path: Path, depth: number, mode: 'require' | 'import' | 'dynamic' = 'require'): Value {
    const name = spec.replace(/^node:/, ''), builtin = builtins.has(name);
    if (builtin || clients.has(spec)) {
      const lib = this.library(name);
      if (mode === 'dynamic') return this.namespace(name, lib, builtin || name === 'undici');
      return lib;
    }
    if (!spec.startsWith('.')) return empty;
    const from = path.at(-1)!, esm = mode !== 'require';
    const file = this.archive.resolve(from, spec, esm ? 'module' : 'commonjs');
    if (!file) return empty;
    const result = this.load([...path, file], depth + 1);
    if (result === empty || !esm || this.archive.read(file)?.format !== 'commonjs') return result;
    // CommonJS named exports depend on loader heuristics. Only the default is certain.
    return this.namespace(file, result, false);
  }
}
