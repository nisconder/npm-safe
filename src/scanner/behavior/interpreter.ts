import type { AnyNode, AssignmentExpression, CallExpression, Class, Expression, Function as AstFunction, MemberExpression,
  Node, Pattern, SpreadElement, Statement, UpdateExpression } from 'acorn';
import { builtin, objectWrite, StartupFiles } from './calls.js';
import { stringSources } from './serialization.js';
import { fieldValue, preservesField } from './conditions.js';
import { assignEnvironment, captureEnvironment, type EnvironmentCopy } from './environment.js';
import { urlOption } from './parameters.js';
import { outbound } from './outbound.js';
import { destination } from './transport.js';
import type { NodeCommand } from './node-command.js';
import { chunkTransfer, partition } from './chunk-transfer.js';
import { StartupLoaders } from './loaders.js';
import { BrowserContext, cookieQuery } from './browser-cookie.js';
import { encodedLiteral, type Decoding } from './embedded-data.js';
import { EmbeddedActivation, moduleAddress, type ImageWrite } from './embedded.js';
import { ConfigFlow } from './config-flow.js';
import type { FilePayload, FileText } from './file-transfer.js';
import { QueryBatch, queryCall } from './dns-query.js';
import { joinParts, maskedIdentity, normalizedLabel, resolverChoice } from './query-values.js';
import { ModuleLinker, StaticModule, keyOf, declarationOf, type Entry } from './modules.js';
import { StartupJobs } from './jobs.js';
import { StartupPromises, Thrown, synchronous, type Evaluation } from './promises.js';
import { StartupEvidence } from './policy.js';
import { ResponseChecks } from './response-checks.js';
import { AnalysisLimit, at, MAX_DEPTH, Programs } from './program.js';
import { shellTransfer } from './shell-flow.js';
import type { FileBody, Location, StartupFlow, StartupPhase, ReviewReason } from './types.js';
import { advance, entries, equal, iterable, iterator, operator } from './operations.js';
import { array, bool, items, keyOfValue, missing, combine, discardEmbedded, empty, forgetMembers,
  integer, literal, mark, mutableReceiver, mutatesArray, needsReceiver, numeric, paramWrite, object, property, Scope, symbol,
  writeProperty, type Value } from './values.js';

type Path = readonly string[];
type Frame = Readonly<{ scope: Scope; path: Path; depth: number; returns?: { conditional: boolean } }>;
type Loop = Extract<Statement, { type: 'ForStatement' | 'ForOfStatement' | 'ForInStatement' | 'WhileStatement' | 'DoWhileStatement' }>;
const fixedKey = (n: MemberExpression) => !n.computed || n.property.type === 'Literal' ? keyOf(n.property) : undefined;
type Statements = readonly Entry[];
const descend = (f: Frame): Frame => ({ ...f, depth: f.depth + 1 });
const closure = (node: AstFunction, frame: Frame): Value => ({
  truth: true, overrides: new Map(), closure: { node, scope: frame.scope, path: frame.path },
});

function concatenate(values: Value[]): Value {
  const address = (values.some(v => v.embedded?.kind === 'escaped') && moduleAddress(values)) ||
    (values.some(v => v.cookieText) && cookieQuery(values));
  if (address) return address;
  const queryParts = joinParts(values);
  const combined = stringSources(values);
  const hash = values.findIndex(v => v.beforeFragment || v.text?.includes('#'));
  const before = hash < 0 ? undefined : stringSources([...values.slice(0,hash), values[hash].beforeFragment ?? empty]);
  const inputs: Value = { ...combined, ...(before ? { beforeFragment: before } : {}), ...(queryParts ? { queryParts } : {}),
    ...((combined.inputs || combined.truncated || combined.fragment) && values.some(v => v.text !== undefined || v.stringData)
      ? { stringData:true, leading:values[0]?.text?.length ?? values[0]?.leading ?? 0 } : {}) };
  let text = '';
  for (const v of values) {
    if (v.text === undefined || text.length + v.text.length > 2048) {
      // Only a complete static authority, never a partial hostname, can establish an endpoint.
      const prefix = text || (v.urlObject?.valid === false ? undefined : v.urlPrefix);
      return prefix && /^https?:\/\/[^/?#]+[/?#]/i.test(prefix) ? { ...inputs, urlPrefix: prefix } : inputs;
    }
    text += v.text;
  }
  return { ...inputs, ...literal(text) };
}

const skipped: Value = { ...missing }; // short-circuit only within the current optional chain
class Jump { constructor(readonly stop: boolean, readonly label?: string) {} }
const branchComplete = Symbol('branchComplete'), processExited = Symbol('processExited');
type Guard = { readonly test: Expression; readonly occurrence: number; readonly file: boolean };

function nonempty(value: Value): Value['nonemptyTest'] {
  const text = value.responseText ?? value.fileText ?? value.lengthOf;
  return text ? { text, positive: true } : value.nonemptyTest;
}

/** Each activation gets an independent module cache, file history and lexical environment. */
export class StartupInterpreter {
  private readonly modules = new Map<string, Value | Thrown>();
  private readonly loaders: StartupLoaders;
  private readonly linker: ModuleLinker;
  private readonly files = new StartupFiles();
  private readonly configs?: ConfigFlow;
  private readonly embedded?: EmbeddedActivation;
  private readonly browser?: BrowserContext;
  private resolversSeen = false;
  private iteration?: { batch: QueryBatch; index: number };
  private nesting = 0;
  private readonly hoists = new WeakMap<Statements, Pattern[]>();
  private calls = 0;
  private readonly jobs = new StartupJobs();
  private readonly promises = new StartupPromises(this.jobs, (fn, args, self) => this.invoke(fn, args, 0, self));
  private guardsSeen = 0;
  private fileGuardsSeen = 0;
  private guard?: { text: symbol | FileText; location: Location };
  private readonly branches: Guard[] = [];
  private environmentChanged = false;
  defaultSite?: Expression;
  readonly checks: ResponseChecks;

  constructor(private readonly phase: StartupPhase, private readonly programs: Programs,
    private readonly evidence: StartupEvidence, private readonly target?: Guard,
    mode: 'ordinary' | 'installer' | 'browser' = 'ordinary', private readonly replay?: Expression | ResponseChecks) {
    this.checks = replay instanceof ResponseChecks ? replay : new ResponseChecks();
    this.linker = new ModuleLinker(programs);
    this.loaders = new StartupLoaders(programs.archive, (path, depth) => this.load(path, depth));
    if (mode === 'installer' || target?.file) this.configs = new ConfigFlow(programs);
    if (mode === 'browser') this.browser = new BrowserContext();
    else if (!target && phase !== 'bin') this.embedded = new EmbeddedActivation(mode === 'installer');
  }

  // Browser assumptions may only contribute cookie findings, never supersede Node paths.
  static inspectBrowser(file: string, programs: Programs, evidence: StartupEvidence): void {
    const isolated = new StartupEvidence();
    new StartupInterpreter('module', programs, isolated, undefined, 'browser').run(file);
    for (const gap of isolated.deferred) evidence.deferred.add(gap);
    for (const { startupFlow } of isolated.findings.values()) {
      if (!startupFlow?.browserCookie) continue;
      evidence.observe('module', 'external-request');
      evidence.record(startupFlow);
    }
  }

  private gap(reason: ReviewReason, path: Path, node?: Node): Value {
    this.evidence.review({ phase: this.phase, reason, location: at(path, node) });
    return empty;
  }

  run(file: string, command?: NodeCommand): readonly Guard[] {
    try {
      let imported = false;
      if (command) {
        this.loaders.prepare(command);
        for (const preload of command.preloads) {
          if (!imported && preload.mode === 'import') this.jobs.checkpoint(false);
          imported = preload.mode === 'import';
          const source = this.programs.archive.read(preload.file);
          if (!source || !imported && source.format !== 'commonjs') {
            this.gap(source ? 'unparsed-entry' : 'missing-entry',[preload.file]);
            return this.branches;
          }
          this.load([preload.file],0,true,imported);
          if (!this.modules.has(preload.file)) return this.branches;
          if (imported) this.jobs.checkpoint(true);
        }
        if (!imported && command.preloads.length && this.programs.archive.read(file)?.format === 'module')
          this.jobs.checkpoint(false);
      }
      this.load([file],0,false,imported);
      this.jobs.run();
    } catch (error) {
      if (error === branchComplete) return [];
      // A later exit cannot erase conditionally reachable sinks seen earlier.
      if (error === processExited || error instanceof Thrown) return this.branches;
      if (!(error instanceof AnalysisLimit || error instanceof RangeError)) throw error;
      this.gap('analysis-limit', [file]);
    }
    return this.branches;
  }

  // Replay with fresh bindings. Stop before branch-local writes escape into a sibling path.
  private guarded(test: Expression, value: Value, f: Frame): boolean | undefined {
    const condition = nonempty(value);
    if (!condition || this.guard) return;
    const file = typeof condition.text !== 'symbol';
    const occurrence = file ? ++this.fileGuardsSeen : ++this.guardsSeen;
    if (!this.target) {
      const limit = file ? 2 : 4;
      if (occurrence <= limit) this.branches.push({ test, occurrence, file });
      else if (occurrence === limit + 1) this.gap('analysis-limit', f.path, test);
      return;
    }
    if (this.target.file !== file || this.target.test !== test || this.target.occurrence !== occurrence) return;
    this.guard = { text: condition.text, location: at(f.path, test) };
    return condition.positive;
  }

  private load(path: Path, depth: number, preloading = false, imported = false): Value {
    this.programs.step(depth);
    const file = path.at(-1)!, loaded = this.modules.get(file);
    // A cache hit creates no frame. The cached bindings keep their original path.
    if (loaded instanceof Thrown) throw loaded;
    if (loaded) return loaded;
    if (path.length > MAX_DEPTH) throw new AnalysisLimit();
    const source = this.programs.archive.read(file);
    if (!source) {
      if (path.length === 1) this.gap('missing-entry', path);
      return empty;
    }
    const program = this.programs.read(file, source);
    if (!program) return this.gap('unparsed-entry', path);
    if (source.format === 'module') this.linker.check(path);
    if (path.length === 1) this.jobs.start(imported || source.format === 'module');
    const scope = this.loaders.scope();
    this.browser?.bind(scope);
    const module = object();
    this.modules.set(file, empty); // break cycles without trusting a partial export
    if (source.format === 'commonjs') {
      const exports = object(), directory = mark('directory', at(path));
      module.properties!.set('exports', exports);
      scope.set('exports', exports).set('module', module).set('require', this.loaders.commonjs(path, module, preloading ? 'module' : this.phase))
        .set('__dirname', { ...directory, localDirectory: true }).set('__filename', directory);
    }
    const links = source.format === 'module' ? new StaticModule() : undefined;
    let interrupted: Value | undefined;
    try {
      interrupted = this.promises.module(this.statements(program.body, { scope, path, depth: depth + 1 }, true, links));
    } catch (error) {
      // CommonJS retries a failed initializer. ESM importers share its
      // rejection, including a failure after a top-level await.
      if (error instanceof Thrown) {
        if (links) this.modules.set(file, error);
        else this.modules.delete(file);
      }
      throw error;
    }
    const result = links ? (interrupted === undefined ? links.finish(scope) : empty)
      : module.properties!.get('exports') ?? empty;
    this.modules.set(file, result);
    return result;
  }

  // Hoisting touches names only. Defaults and computed keys run at the binding site.
  private *bind(n: Pattern, value: Value, f: Frame, mode: 'init' | 'declare' | 'assign' | 'var' = 'init'): Evaluation<void> {
    this.programs.step(f.depth);
    const next = descend(f), init = mode === 'init' || mode === 'assign';
    const bind = (p: Pattern, v: Value) => this.bind(p, v, next, mode);
    switch (n.type) {
      case 'Identifier':
        if (mode === 'assign') f.scope.assign(n.name, value);
        else if (mode !== 'var' || !f.scope.has(n.name)) f.scope.set(n.name, value);
        break;
      case 'AssignmentPattern':
        return yield* bind(n.left, init && value.nil === 'undefined' ? yield* this.expression(n.right, next) : value);
      case 'RestElement': return yield* bind(n.argument, value);
      case 'ArrayPattern': {
        const seq = init ? iterable(value) : undefined;
        if (init && !n.elements.length && value.iterator?.valid) advance(value.iterator, 'return');
        for (const [i, p] of n.elements.entries()) {
          if (!p) { seq?.next(); continue; }
          if (!init) yield* bind(p, value);
          else if (p.type === 'RestElement') yield* bind(p, seq ? array([...seq]) : empty);
          else if (!seq) yield* bind(p, property(value, String(i), at(f.path, p)));
          else {
            const step = seq.next();
            yield* bind(p, step.done ? missing : step.value);
          }
        }
        seq?.return(undefined);
        break;
      }
      case 'ObjectPattern': {
        const known = init && (value.shape?.complete || !!items(value));
        let excluded = known ? new Set<string>() : undefined;
        for (const p of n.properties) {
          if (!init) yield* bind(p.type === 'RestElement' ? p : p.value, value);
          else if (p.type === 'RestElement') {
            yield* bind(p, excluded ? { truth: true, shape: { complete: true },
              properties: new Map(this.readFields(value, next.depth, excluded)) } : empty);
          } else {
            const key = p.computed ? keyOfValue(yield* this.expression(p.key, next)) : keyOf(p.key);
            if (key === undefined) excluded = undefined;
            else excluded?.add(key);
            yield* bind(p.value, key === undefined ? empty : this.read(property(value, key, at(f.path, p)), value, next.depth));
          }
        }
      }
    }
  }

  private invoke(value: Value, args: Value[], depth: number, receiver = missing): Value {
    if (value.settle) {
      value.settle.run(args[0] ?? missing);
      return missing;
    }
    if (!value.closure) return empty;
    const { node, scope, path, prefix = [], receiver: bound } = value.closure;
    if (node.generator && node.async) return empty;
    if (++this.calls > 192 || ++this.nesting > 12 || prefix.length + args.length > 128) throw new AnalysisLimit();
    const frame = { scope: new Scope(scope, true), path, depth: depth + 1, returns: { conditional: false } };
    try {
      const actual = prefix.concat(args);
      if (node.id) frame.scope.set(node.id.name, value);
      if (node.type !== 'ArrowFunctionExpression') frame.scope.set('this', bound ?? receiver).set('arguments', array(actual));
      for (const param of node.params) synchronous(this.bind(param, empty, frame, 'declare'));
      node.params.forEach((p, i) => synchronous(this.bind(p, p.type === 'RestElement' ? array(actual.slice(i)) : actual[i] ?? missing, frame)));
      if (node.generator && node.body.type === 'BlockStatement') return iterator(this.generate(node.body.body, frame));
      const body = node.body.type === 'BlockStatement'
        ? this.statements(node.body.body, frame, true) : this.expression(node.body, frame);
      if (node.async) return this.promises.start(body, () => frame.returns.conditional);
      const result = synchronous(body);
      return frame.returns.conditional ? empty : result ?? missing;
    } catch (error) {
      if (node.async && error instanceof Thrown) return this.promises.wrap(error.value, true);
      throw error;
    } finally { this.nesting--; }
  }

  // Advance only on a matching iterator's next(). Never visit the suspended tail speculatively.
  private *generate(body: Statement[], f: Frame): Generator<Value, Value | undefined, Value | undefined> {
    this.declare(body, f, true);
    for (const n of body) {
      const d = n.type === 'VariableDeclaration' && n.declarations.length === 1 ? n.declarations[0] : undefined;
      const expr = n.type === 'ExpressionStatement' ? n.expression : d?.init;
      if (expr?.type === 'YieldExpression') {
        const data = expr.argument ? synchronous(this.expression(expr.argument, descend(f))) : missing;
        const child = expr.delegate && iterable(data);
        if (expr.delegate && !child) throw new AnalysisLimit();
        const input = child ? yield* child : yield data;
        if (d) synchronous(this.bind(d.id, input ?? missing, f));
      } else {
        const result = synchronous(this.statement(n, f));
        if (result) return result;
      }
    }
    return missing;
  }

  private resume(owner: Value, method: string, input = missing): Value {
    const it = owner.iterator!;
    if (!it.valid || it.busy) return empty;
    if (++this.calls > 192 || ++this.nesting > 12) throw new AnalysisLimit();
    try {
      if (method === 'throw') { advance(it, 'return'); throw new Thrown(input); }
      const r = advance(it, method === 'next' ? 'next' : 'return', input);
      return { truth: true, shape: { complete: true },
        properties: new Map([['done', bool(!!r.done)], ['value', r.value ?? missing]]) };
    } finally { this.nesting--; }
  }

  private declare(body: Statements, f: Frame, functionScope: boolean, links?: StaticModule): void {
    this.programs.step(f.depth);
    if (functionScope) {
      const names = this.hoists.get(body) ?? [];
      if (!this.hoists.has(body)) {
        for (const statement of body) this.visitScope(statement, f.depth, n => {
          if (n.type === 'VariableDeclaration' && n.kind === 'var') for (const d of n.declarations) names.push(d.id);
        });
        this.hoists.set(body, names);
      }
      for (const pattern of names) synchronous(this.bind(pattern, missing, f, 'var'));
    }
    for (const entry of body) {
      links?.link(entry, f.scope, spec => this.loaders.resolve(spec, f.path, f.depth, 'import'), at(f.path, entry));
      const n = declarationOf(entry);
      if (n?.type === 'FunctionDeclaration' && n.id) f.scope.set(n.id.name, closure(n, f));
      if (n?.type === 'ClassDeclaration' && n.id) f.scope.set(n.id.name, empty);
      if (n?.type === 'VariableDeclaration' && n.kind !== 'var') {
        for (const d of n.declarations) synchronous(this.bind(d.id, empty, f, 'declare'));
      }
    }
  }

  private *statements(body: Statements, f: Frame, functionScope = false, links?: StaticModule): Evaluation<Value | undefined> {
    this.declare(body, f, functionScope, links);
    for (const entry of body) {
      const n = entry.type === 'ExportNamedDeclaration' ? entry.declaration : entry;
      if (!n) continue;
      if (n.type === 'ExportDefaultDeclaration') {
        const d = n.declaration;
        if (d.type === 'FunctionDeclaration') {
          // A named declaration already has its hoisted local binding.
          if (!d.id) links?.add('default', closure(d, f));
        } else if (d.type === 'ClassDeclaration') {
          const value = yield* this.classValue(d, f);
          if (!d.id) links?.add('default', value);
        } else links?.add('default', yield* this.expression(d, descend(f)));
        continue;
      }
      const result = yield* this.statement(n, f);
      if (result !== undefined) return result;
    }
  }

  private *statement(n: Entry, f: Frame, labels: string[] = []): Evaluation<Value | undefined> {
    this.programs.step(f.depth);
    const next = descend(f), block = () => ({ ...next, scope: new Scope(f.scope) });
    switch (n.type) {
      case 'VariableDeclaration':
        for (const d of n.declarations) {
          if (d.init || n.kind !== 'var') yield* this.bind(d.id, d.init ? yield* this.expression(d.init, next) : missing,
            n.kind === 'var' ? { ...next, scope: f.scope.vars() } : next);
        }
        break;
      case 'ExpressionStatement': yield* this.expression(n.expression, next); break;
      case 'BlockStatement': return yield* this.statements(n.body, block());
      case 'ReturnStatement': return n.argument ? yield* this.expression(n.argument, next) : missing;
      case 'ThrowStatement': throw new Thrown(yield* this.expression(n.argument, next));
      case 'ClassDeclaration': yield* this.classValue(n, next); break;
      case 'BreakStatement': case 'ContinueStatement': throw new Jump(n.type === 'BreakStatement', n.label?.name);
      case 'LabeledStatement':
        try { return yield* this.statement(n.body, next, [...labels, n.label.name]); }
        catch (e) { if (!(e instanceof Jump && e.stop && e.label === n.label.name)) throw e; }
        break;
      case 'TryStatement': {
        let result: Value | undefined, pending: unknown;
        try {
          try { result = yield* this.statement(n.block, next); }
          catch (error) {
            if (!(error instanceof Thrown) || !n.handler) throw error;
            const handler = block();
            if (n.handler.param) yield* this.bind(n.handler.param, error.value, handler);
            result = yield* this.statement(n.handler.body, handler);
          }
        } catch (error) {
          if (!(error instanceof Jump || error instanceof Thrown)) throw error;
          pending = error;
        }
        const final = n.finalizer && (yield* this.statement(n.finalizer, next));
        if (final) return final;
        if (pending) throw pending;
        return result;
      }
      case 'IfStatement': {
        const test = yield* this.expression(n.test, next);
        const positive = test.truth ?? this.guarded(n.test, test, f);
        if (positive !== undefined) {
          const branch = positive ? n.consequent : n.alternate;
          const value = branch ? yield* this.statement(branch, next) : undefined;
          if (test.truth === undefined) throw branchComplete;
          return value;
        }
        this.invalidate(n.consequent, next);
        if (n.alternate) this.invalidate(n.alternate, next);
        break;
      }
      case 'SwitchStatement': {
        const key = yield* this.expression(n.discriminant, next);
        let index = n.cases.findIndex(c => !c.test);
        for (const [i, c] of n.cases.entries()) {
          if (!c.test) continue;
          const same = equal(key, yield* this.expression(c.test, next));
          if (same === undefined) return this.invalidate(n, next);
          if (same) { index = i; break; }
        }
        if (index < 0) return;
        try {
          return yield* this.statements(n.cases.slice(index).flatMap(c => c.consequent), block());
        } catch (error) { if (!(error instanceof Jump && error.stop && !error.label)) throw error; }
        break;
      }
      case 'ForStatement': case 'ForOfStatement': case 'ForInStatement':
      case 'DoWhileStatement': case 'WhileStatement':
        return yield* this.loop(n, block(), labels);
    }
  }

  // Visit only concrete iterations. Unknown conditions invalidate possible writes, never choose a branch.
  private *loop(n: Loop, f: Frame, labels: string[]): Evaluation<Value | undefined> {
    const init = n.type === 'ForStatement' && n.init, test = 'test' in n && n.test;
    if (init && init.type === 'VariableDeclaration') yield* this.statement(init, f);
    else if (init) yield* this.expression(init, f);
    const each = 'left' in n && n, source = each && (yield* this.expression(each.right, f));
    if (!this.target && each && each.type === 'ForOfStatement' && source && source.chunks?.valid) {
      const proof = chunkTransfer(each, source, f, this.programs);
      if (proof) {
        this.evidence.observe(this.phase, 'external-request');
        this.evidence.record({ ...proof, phase: this.phase, startupPath: f.path });
        return;
      }
    }
    const seq = source && (each && each.type === 'ForInStatement'
      ? entries(source)?.map(([k]) => literal(k)).values() : iterable(source));
    if (each && !seq) return this.invalidate(n, f);
    const fresh = () => ({ ...f, scope: f.scope.iteration() });
    try {
      for (let i=0; ; i++) {
        this.programs.step(f.depth);
        if (each && seq) {
          const { left } = each, step = seq.next();
          const async = each.type === 'ForOfStatement' && each.await;
          if (step.done) {
            if (async) yield missing;
            return;
          }
          const value = async ? yield step.value : step.value;
          if (left.type === 'VariableDeclaration') {
            f = fresh();
            yield* this.bind(left.declarations[0].id, value, left.kind === 'var' ? { ...f, scope: f.scope.vars() } : f);
          } else yield* this.bind(left, value, f, 'assign');
        } else if (test && (i || n.type !== 'DoWhileStatement')) {
          const run = (yield* this.expression(test, f)).truth;
          if (run === undefined) return this.invalidate(n, f);
          if (!run) return;
        }
        if (i >= 32) throw new AnalysisLimit();
        try {
          const result = yield* this.statement(n.body, f);
          if (result) return result;
        } catch (e) {
          if (!(e instanceof Jump) || e.label && !labels.includes(e.label)) throw e;
          if (e.stop) return;
        }
        if (n.type === 'ForStatement') {
          f = fresh();
          if (n.update) yield* this.expression(n.update, f);
        }
      }
    } finally { if (seq) seq.return?.(undefined); }
  }

  // Walk syntax in one lexical function only. Never evaluate an expression here.
  private visitScope(n: AnyNode, depth: number, visit: (node: AnyNode) => void): void {
    this.programs.step(depth);
    if (/^(?:ArrowFunction|Function|Class)(?:Declaration|Expression)$/.test(n.type)) return;
    visit(n);
    for (const child of Object.values(n)) for (const item of Array.isArray(child) ? child : [child])
      if (typeof item?.type === 'string') this.visitScope(item, depth + 1, visit);
  }
  private invalidateCall({ callee, arguments: args }: CallExpression, f: Frame): void {
    if (callee.type === 'Identifier') f.scope.lookup(callee.name).settle?.invalidate();
    const member = callee.type === 'MemberExpression' && callee;
    const method = member ? fixedKey(member) : callee.type === 'Identifier'
      ? f.scope.lookup(callee.name).symbol?.split('.').at(-1) : undefined;
    if (member || method) {
      this.configs?.possibleMutation(method);
      this.embedded?.possibleMutation(method);
      if (!method || /^(?:writeFile|write|unlink|rename|rm|appendFile|createWriteStream|truncate|chdir|copyFile|cp|open|rmdir)(Sync)?$/.test(method))
        this.files.invalidate();
    }
    if (member) {
      const v = member.object.type !== 'Super' && this.stored(member.object, f);
      if (v) {
        if (v.config || v.resolvers || v.envList || v.embedded || v.stream || v.chunks || v.pending || v.output || v.nodeResponse ||
            v.fetchRequest || v.fetchStream) this.mutate(v);
        if ((v.searchParams || v.headers || v.formData) && (!method || paramWrite.test(method))) this.mutate(v);
        if (v.iterator || v.table && (!method || !/^(?:get|has)$/.test(method))) forgetMembers(v);
        if (v.sequence && (!method || mutatesArray.test(method))) forgetMembers(v);
      }
    }
    for (const arg of args) {
      if (arg.type !== 'Identifier' && arg.type !== 'MemberExpression') continue;
      const v = this.stored(arg, f);
      if (!v) continue;
      if (v.timer && method?.startsWith('clear')) v.timer.active = false;
      this.mutate(v);
      if (!method || /^(?:assign|set|deleteProperty|defineProperty|defineProperties|setPrototypeOf)$/.test(method)) forgetMembers(v);
    }
  }
  private invalidate(n: AnyNode, f: Frame): undefined {
    this.visitScope(n, f.depth, op => {
      if (op.type === 'ReturnStatement' && f.returns) f.returns.conditional = true;
      if (op.type === 'CallExpression') return this.invalidateCall(op, f);
      if (op.type === 'UnaryExpression' && op.operator === 'delete') return this.forgetTarget(op.argument, f);
      if (op.type !== 'AssignmentExpression' && op.type !== 'UpdateExpression') return;
      const target = op.type === 'AssignmentExpression' ? op.left : op.argument;
      if (target.type === 'MemberExpression') this.forgetTarget(target, f, 'write');
      if (target.type !== 'Identifier') return;
      const before = f.scope.lookup(target.name);
      this.browser?.assign(target.name, before);
      // A conditional array reset loses the prefix but permits later unconditional appends.
      const reset = before.sequence?.valid && op.type === 'AssignmentExpression' && op.operator === '=' &&
        op.right.type === 'ArrayExpression' && !op.right.elements.length;
      f.scope.assign(target.name, reset ? { ...array([]), sequence: { length:0, valid:true, partial:true } } : empty);
    });
  }

  private mutate(value: Value): void {
    if (value.symbol === 'env') this.environmentChanged = true;
    if (value.envList) value.envList.valid = false;
    this.browser?.mutate(value);
    this.embedded?.mutate(value);
    discardEmbedded(value);
    if (value.urlObject) value.urlObject.valid = false;
    if (value.fetchRequest) value.fetchRequest.valid = false;
    if (value.fetchStream) value.fetchStream.valid = false;
    for (const list of [value.searchParams, value.headers, value.formData, value.urlObject?.params.searchParams,
      value.fetchRequest?.headers.headers])
      if (list) list.valid = false;
    if (value.resolvers) value.resolvers.valid = false;
    if (value.chunks) value.chunks.valid = false;
    if (value.pending) {
      value.pending.cancelled = true;
      if (value.pending.response.nodeResponse) value.pending.response.nodeResponse.valid = false;
    }
    if (value.output) value.output.valid = false;
    if (value.nodeResponse) value.nodeResponse.valid = false;
    this.configs?.mutate(value);
  }

  // Do not re-evaluate a getter when invalidating a nested write.
  private stored(node: Expression, f: Frame): Value | undefined {
    if (node.type === 'Identifier') return f.scope.lookup(node.name);
    if (node.type === 'ThisExpression') return f.scope.lookup('this');
    if (node.type !== 'MemberExpression' || node.object.type === 'Super') return;
    this.programs.step(f.depth);
    const parent = this.stored(node.object, descend(f));
    if (!parent) return;
    const key = fixedKey(node) ?? (node.property.type === 'Identifier' ? f.scope.lookup(node.property.name).text : undefined);
    if (key === undefined) {
      forgetMembers(parent);
      return;
    }
    if (key === 'env' && (parent.symbol === 'process' || parent.builtin?.symbol === 'process'))
      return property(parent,key,at(f.path,node));
    return parent.properties?.get(key) ?? parent.overrides?.get(key);
  }

  private envSlot(n: MemberExpression, f: Frame): Value['envRead'] {
    const key = fixedKey(n), base = n.object;
    if (!key || (base.type !== 'Identifier' && !(base.type === 'MemberExpression' &&
        base.object.type === 'Identifier' && fixedKey(base) === 'env'))) return;
    const receiver = this.stored(base,f);
    if (receiver?.symbol === 'env' && receiver.environment) return {owner:receiver.environment,key};
  }

  private forgetTarget(target: Expression, f: Frame, mode?: 'delete' | 'write'): void {
    if (target.type !== 'MemberExpression' || target.object.type === 'Super') return;
    const v = this.stored(target.object, f);
    if (!v) return;
    if (!urlOption(v,fixedKey(target))) this.mutate(v);
    if (target.property.type === 'PrivateIdentifier') {
      f.scope.lookup('#' + target.property.name).privateField?.delete(v);
      return;
    }
    const key = fixedKey(target), props = v.properties ?? v.overrides;
    if (v.symbol === 'env') return writeProperty(v,key,empty);
    if (v.shape?.env && key) return writeProperty(v,key,empty);
    if (mode === 'write' && v.sequence) v.sequence.valid = false;
    if (mode === 'write' && props && key) props.set(key, empty);
    else if (key && v.overrides) v.overrides.set(key, empty);
    else if (mode === 'delete' && key && (v.shape?.complete || v.sequence?.valid)) v.properties?.delete(key);
    else {
      forgetMembers(v);
      if (mode === 'write' && target.object.type === 'Identifier') f.scope.assign(target.object.name, empty);
    }
  }

  private *classValue(n: Class, f: Frame): Evaluation<Value> {
    const base = n.superClass ? yield* this.expression(n.superClass, f) : undefined;
    if (base && !base.klass) return empty;
    const proto = object(base?.klass?.proto), scope = new Scope(f.scope), body = n.body.body;
    const type: NonNullable<Value['klass']> = { proto, base, fields: [] };
    const value: Value = { ...object(base), klass: type };
    const statics: typeof type.fields = [];
    value.properties!.set('prototype', proto);
    if (n.id) scope.set(n.id.name, value);
    if (body.length > 128) throw new AnalysisLimit();
    // A private name has a fresh brand on each evaluation. It can never
    // collide with a user-supplied property key or enter an object spread.
    for (const m of body) if ('key' in m && m.key.type === 'PrivateIdentifier') {
      if (m.type !== 'PropertyDefinition') return empty;
      scope.set('#' + m.key.name, { privateField: new WeakMap() });
    }
    for (const m of body) {
      const parent = m.type === 'StaticBlock' || m.static ? base : base?.klass?.proto;
      const env = new Scope(scope, m.type === 'StaticBlock').set('super', parent ?? empty);
      if (m.type === 'StaticBlock') {
        statics.push((self, depth) => synchronous(this.statements(m.body, { scope: env.set('this', self), path: f.path, depth }, true)));
        continue;
      }
      const key = m.key.type === 'PrivateIdentifier' ? '#' + m.key.name :
        m.computed ? keyOfValue(yield* this.expression(m.key, f)) : keyOf(m.key);
      if (key === undefined) return empty;
      if (m.type === 'PropertyDefinition') {
        const field = m.key.type === 'PrivateIdentifier' && scope.lookup(key).privateField;
        (m.static ? statics : type.fields).push((self, depth) => {
          const frame = { scope: new Scope(env).set('this', self), path: f.path, depth };
          const init = m.value ? synchronous(this.expression(m.value, frame)) : missing;
          if (field) field.set(self, init);
          else self.properties?.set(key, init);
        });
      } else {
        const fn = closure(m.value, { ...f, scope: env.set('class', value) });
        if (m.kind === 'constructor') type.init = fn;
        else this.install((m.static ? value : proto).properties!, key, m.kind, fn);
      }
    }
    for (const run of statics) run(value, f.depth + 1);
    if (n.id && n.type === 'ClassDeclaration') f.scope.set(n.id.name, value);
    return value;
  }
  private construct(target: Value, args: Value[], depth: number, self?: Value): Value {
    const type = target.klass, node = target.closure?.node;
    if (!type && (!node || node.type === 'ArrowFunctionExpression' || node.async || node.generator)) return empty;
    this.programs.step(depth);
    let receiver = self ?? object(type?.proto);
    if (type?.base && !type.init) receiver = this.construct(type.base, args, depth + 1, receiver);
    if (type && (!type.base || !type.init)) for (const init of type.fields) init(receiver, depth + 1);
    const ctor = type ? type.init : target;
    if (!ctor) return receiver;
    const result = this.invoke(ctor, args, depth, receiver);
    return result.properties || result.closure || result.table || result.iterator ? result : receiver;
  }

  private install(props: Map<string, Value>, key: string, kind: string, fn: Value): void {
    props.set(key, kind === 'get' || kind === 'set' ? { accessor: { ...props.get(key)?.accessor, [kind]: fn } } : fn);
  }

  private read(value: Value, receiver: Value, depth: number): Value {
    if (value.statusRead) return this.checks.read(value.statusRead);
    const a = value.accessor;
    return !a ? value : a.get ? this.invoke(a.get, [], depth, receiver) : missing;
  }

  // Snapshot only the keys. A getter can remove or replace a later property.
  private *readFields(v: Value, depth: number, skip?: Set<string>): Generator<[string, Value]> {
    for (const key of Object.keys(Object.fromEntries(v.properties!))) {
      const item = v.properties!.get(key);
      if (item && !skip?.has(key)) yield [key, this.read(item, v, depth)];
    }
  }
  private *reference(n: MemberExpression, f: Frame, read = true): Evaluation<{
    value: Value; receiver?: Value; key?: string; field?: WeakMap<Value, Value>; accessor?: Value['accessor'];
  }> {
    if (n.object.type === 'MetaProperty' && n.object.meta.name === 'import' && n.object.property.name === 'meta' &&
        !n.computed && keyOf(n.property) === 'url') return { value: { ...symbol('import-meta-url'), owner: f.path } };
    const source = n.object.type === 'Super' ? f.scope.lookup('super') : yield* this.expression(n.object, f);
    const receiver = n.object.type === 'Super' ? f.scope.lookup('this') : source;
    if (receiver === skipped || n.optional && receiver.nil) return { value: skipped };
    if (n.optional && receiver === empty) {
      if (n.computed) this.invalidate(n.property, f);
      return { value: empty };
    }
    if (n.property.type === 'PrivateIdentifier') {
      const field = f.scope.lookup('#' + n.property.name).privateField;
      return field?.has(receiver) ? { value: field.get(receiver)!, receiver, field } : { value: empty };
    }
    const key = n.computed ? keyOfValue(yield* this.expression(n.property, f)) : keyOf(n.property);
    const slot = key === undefined ? empty : property(source, key, at(f.path, n));
    return { value: read ? this.read(slot, receiver, f.depth) : slot, receiver, key, accessor: slot.accessor };
  }

  private *assignment(n: AssignmentExpression | UpdateExpression, f: Frame): Evaluation<Value> {
    const update = n.type === 'UpdateExpression', op = n.operator, left = update ? n.argument : n.left;
    if (left.type !== 'Identifier' && left.type !== 'MemberExpression') {
      if (update) return empty;
      const value = yield* this.expression(n.right, f);
      yield* this.bind(n.left, value, f, 'assign');
      return value;
    }
    const ref = left.type === 'MemberExpression' ? yield* this.reference(left, f, op !== '=') : { value: f.scope.lookup(left.name) };
    const { receiver, key, value: before, accessor, field } = ref;
    const logical = op === '||=' || op === '&&=' || op === '??=';
    if (logical && (op === '??=' ? before.truth !== undefined && !before.nil : (op === '||=') === before.truth)) return before;
    const uncertain = logical && before.truth === undefined;
    let result: Value;
    if (update) {
      const x = before.integer ?? before.decimal;
      result = x === undefined ? empty : numeric(x + (op === '++' ? 1 : -1));
    } else {
      if (uncertain && left.type === 'Identifier' && fieldValue(before) && n.right.type === 'Literal' &&
          (op === '||=' || op === '??=')) return before;
      if (uncertain) this.invalidate(n.right, f);
      const rhs = uncertain ? empty : yield* this.expression(n.right, f);
      result = op === '=' || logical ? rhs : operator(op.slice(0, -1), before, rhs)
        ?? (op === '+=' ? concatenate([before, rhs]) : empty);
    }
    if (left.type === 'Identifier') {
      this.browser?.assign(left.name, before);
      f.scope.assign(left.name, result);
    } else if (receiver && field) field.set(receiver, result);
    else if (receiver && accessor) {
      if (accessor.set && !uncertain) this.invoke(accessor.set, [result], f.depth, receiver);
      else if (uncertain) forgetMembers(receiver);
    } else if (receiver) {
      if (!urlOption(receiver,key)) this.mutate(receiver);
      writeProperty(receiver, key, result);
    }
    return update && !n.prefix ? before : result;
  }

  private *expand(nodes: readonly (Expression | SpreadElement | null)[], f: Frame): Evaluation<Value[] | undefined> {
    const result: Value[] = [];
    let complete = true;
    for (const arg of nodes) {
      if (arg?.type === 'SpreadElement') {
        const list = iterable(yield* this.expression(arg.argument, f));
        if (list) result.push(...list);
        else complete = false;
      } else if (arg) result.push(yield* this.expression(arg, f));
      else result.length++;
      if (result.length > 128) throw new AnalysisLimit();
    }
    return complete ? result : undefined;
  }

  private *expression(n: Expression, f: Frame): Evaluation<Value> {
    this.programs.step(f.depth);
    const next = descend(f);
    const read = (node: Expression) => this.expression(node, next);
    const loc = at(f.path, n);
    switch (n.type) {
      case 'ThisExpression': return f.scope.lookup('this');
      case 'Identifier': return f.scope.lookup(n.name);
      case 'Literal': {
        if (typeof n.value === 'string') return this.stringLiteral(n.value, loc);
        if (n.value === null) return { nil: 'null', truth: false };
        if (typeof n.value === 'boolean') return bool(n.value);
        return typeof n.value === 'number' ? numeric(n.value) : { truth: !!n.value };
      }
      case 'ClassExpression': return yield* this.classValue(n, next);
      case 'YieldExpression': throw new AnalysisLimit(); // nested suspension needs its own continuation
      case 'FunctionExpression':
      case 'ArrowFunctionExpression': return closure(n, f);
      case 'ObjectExpression': {
        if (n.properties.length > 128) throw new AnalysisLimit();
        const properties = new Map<string, Value>();
        let complete = true;
        let env: EnvironmentCopy | undefined;
        const extra: Value[] = [];
        for (const entry of n.properties) {
          if (entry.type === 'SpreadElement') {
            const spread = yield* read(entry.argument);
            if (!spread.shape?.complete && !spread.nil && !items(spread)) {
              complete = false;
              env = captureEnvironment(spread);
              if (env) properties.clear();
              else for (const k of properties.keys()) properties.set(k, empty);
            }
            if (spread.properties) {
              for (const [k, v] of this.readFields(spread, next.depth)) properties.set(k, v);
            } else extra.push(spread);
          } else {
            const key = entry.computed ? keyOfValue(yield* read(entry.key)) : keyOf(entry.key);
            if (key === undefined || key === '__proto__') complete = false;
            const value = yield* read(entry.value);
            if (key === undefined) {
              env = undefined;
              for (const k of properties.keys()) properties.set(k, empty);
              extra.push(value);
            }
            else this.install(properties, key, entry.kind, value);
          }
          if (properties.size > 128) throw new AnalysisLimit();
        }
        return { properties, shape: { complete, ...(env ? {env} : {}) }, truth: true, ...combine(extra) };
      }
      case 'ArrayExpression': {
        const list = yield* this.expand(n.elements, next);
        return list ? array(list) : empty;
      }
      case 'MemberExpression': return (yield* this.reference(n, next)).value;
      case 'ChainExpression': {
        const value = yield* read(n.expression);
        return value === skipped ? missing : value;
      }
      case 'ParenthesizedExpression': return yield* read(n.expression);
      case 'AwaitExpression': {
        const value = yield* read(n.argument);
        return yield value;
      }
      case 'UnaryExpression': {
        if (n.operator === 'delete') {
          if (n.argument.type !== 'MemberExpression') yield* read(n.argument);
          else this.forgetTarget(n.argument, f, 'delete');
          return empty;
        }
        const value = yield* read(n.argument);
        if (n.operator === '!') {
          const test = nonempty(value);
          if (test) return { nonemptyTest: { text: test.text, positive: !test.positive } };
        }
        if (n.operator === 'void') return missing;
        const num = value.integer ?? value.decimal;
        if (n.operator === '~' && num !== undefined) return integer(~num);
        if (num !== undefined && (n.operator === '-' || n.operator === '+')) return numeric(n.operator === '-' ? -num : num);
        if (n.operator === 'typeof') {
          if (value.nil) return literal(value.nil === 'null' ? 'object' : 'undefined');
          if (value.boolean !== undefined) return literal('boolean');
          const type = this.browser?.typeOf(value);
          if (type) return literal(type);
          if (value.closure || value.klass || value.settle || value.symbol === 'require') return literal('function');
          if (value.promise || value.timer) return literal('object');
          if (value.properties || value.table || value.iterator || value.symbol === 'process' || value.symbol === 'env') return literal('object');
          if (value.text !== undefined) return literal('string');
          if (num !== undefined) return literal('number');
        }
        return n.operator === '!' && value.truth !== undefined ? bool(!value.truth) : empty;
      }
      case 'BinaryExpression': {
        if (n.left.type === 'PrivateIdentifier') return empty;
        const a = yield* read(n.left), b = yield* read(n.right);
        if (a.lengthOf && b.integer === 0 && ['>', '!==', '==='].includes(n.operator)) {
          return { nonemptyTest: { text: a.lengthOf, positive: n.operator !== '===' } };
        }
        const text = a.responseText ?? a.fileText;
        if (text && b.text === '' && ['!==', '==='].includes(n.operator)) {
          return { nonemptyTest: { text, positive: n.operator === '!==' } };
        }
        if (n.operator === 'in') {
          const key = keyOfValue(a);
          if (key !== undefined && entries(b) && !(key in (b.sequence ? Array.prototype : Object.prototype)))
            return bool(b.properties?.has(key));
        }
        return operator(n.operator, a, b) ?? (n.operator === '+' ? concatenate([a, b]) : empty);
      }
      case 'TemplateLiteral': {
        if (!n.expressions.length) return this.stringLiteral(n.quasis[0].value.cooked ?? '', loc);
        const parts: Value[] = [];
        for (const [i, q] of n.quasis.entries()) {
          parts.push(literal(q.value.cooked ?? ''));
          if (i < n.expressions.length) {
            const v = yield* read(n.expressions[i]), key = keyOfValue(v);
            parts.push(v.text === undefined && key !== undefined ? literal(key) : v);
          }
        }
        return concatenate(parts);
      }
      case 'LogicalExpression': {
        const left = yield* read(n.left);
        if (left.setting && !this.environmentChanged && !this.target && this.phase !== 'module' && this.phase !== 'bin' &&
            n.operator !== '&&' && n.right.type === 'Literal' && typeof n.right.value === 'string' &&
            n.right.value.length <= 2048 && destination(n.right.value,false) === 'external') {
          // Only the isolated replay substitutes this literal. The tag must
          // survive to the actual address argument of an HTTP transfer.
          if (this.replay === n) return {...literal(n.right.value),fallback:loc};
          this.defaultSite ??= n;
        }
        if (n.operator === '??') {
          if (left.nil) return yield* read(n.right);
          if (left.truth === undefined) this.invalidate(n.right, next);
          return left;
        }
        if (left.truth === undefined) {
          const positive = this.guarded(n.left, left, f);
          if (positive !== undefined) {
            if ((n.operator === '&&') === positive) yield* read(n.right);
            throw branchComplete;
          }
          if (n.operator === '&&' && preservesField(left,n.right,f.scope,m=>this.envSlot(m,f)))
            return yield* read(n.right);
          this.invalidate(n.right, next);
          // A compound predicate can depend on an unrelated expression.
          if (left.cookieText || n.operator === '&&') return empty;
          if (nonempty(left)) return combine([left]);
          return left;
        }
        return (n.operator === '&&') === left.truth ? yield* read(n.right) : left;
      }
      case 'ConditionalExpression': {
        const test = yield* read(n.test);
        if (test.truth === undefined) {
          const negated = n.test.type === 'UnaryExpression' && n.test.operator === '!' ? n.test : undefined;
          const name = negated?.argument ?? n.test;
          if ((negated ? n.consequent : n.alternate).type === 'Literal') {
            const value = negated ? name.type === 'Identifier' ? f.scope.lookup(name.name) : empty : test;
            const pick = negated ? n.alternate : n.consequent;
            if (preservesField(value,pick,f.scope,m=>this.envSlot(m,f))) return yield* read(pick);
          }
          const positive = this.guarded(n.test, test, f);
          if (positive !== undefined) {
            yield* read(positive ? n.consequent : n.alternate);
            throw branchComplete;
          }
          this.invalidate(n.consequent, next);
          this.invalidate(n.alternate, next);
        }
        if (test.truth === undefined) return this.resolversSeen ? resolverChoice(n, f.scope) ?? empty : empty;
        return yield* read(test.truth ? n.consequent : n.alternate);
      }
      case 'UpdateExpression': case 'AssignmentExpression': return yield* this.assignment(n, next);
      case 'SequenceExpression': {
        let value = empty;
        for (const expr of n.expressions) value = yield* read(expr);
        return value;
      }
      case 'ImportExpression': {
        const source = yield* read(n.source);
        if (n.options) return empty;
        const data = this.embedded?.module(source);
        if (data) this.activate(data, f, loc);
        const spec = source.text;
        if (!spec || source.urlObject) return empty;
        return this.loaders.dynamic(spec, f.path, next.depth, this.promises);
      }
      case 'CallExpression':
      case 'NewExpression': {
        if (n.callee.type === 'Super') {
          const args = yield* this.expand(n.arguments, next);
          const type = f.scope.lookup('class').klass;
          if (!args || !type?.base) return empty;
          const self = this.construct(type.base, args, next.depth, f.scope.lookup('this'));
          f.scope.assign('this', self);
          for (const init of type.fields) init(self, next.depth);
          return self;
        }
        const ref = n.callee.type === 'MemberExpression' ? yield* this.reference(n.callee, next) : { value: yield* read(n.callee) };
        const callee = ref.value;
        if (callee === skipped || n.type === 'CallExpression' && n.optional && callee.nil) return skipped;
        if (n.type === 'CallExpression' && n.optional && callee === empty) {
          for (const arg of n.arguments) this.invalidate(arg, next);
          return empty;
        }
        const args = yield* this.expand(n.arguments, next);
        if (!args) return empty;
        if (n.type === 'CallExpression') {
          if (callee.symbol === 'Reflect.apply' && args[0]?.closure) {
            const list = items(args[2]);
            return list ? this.invoke(args[0], list, next.depth, args[1]) : empty;
          }
          if (callee.bound?.closure && ref.receiver === callee.bound) {
            const fn = callee.bound, closure = fn.closure!;
            if (callee.symbol === 'fn.call') return this.invoke(fn, args.slice(1), next.depth, args[0]);
            if (callee.symbol === 'fn.apply') {
              const list = !args[1] || args[1].nil ? [] : items(args[1]);
              return list ? this.invoke(fn, list, next.depth, args[0]) : empty;
            }
            if (callee.symbol === 'fn.bind') {
              const prefix = (closure.prefix ?? []).concat(args.slice(1));
              if (prefix.length > 128) throw new AnalysisLimit();
              return { truth: true, overrides: new Map(), closure: {
                ...closure, receiver: closure.receiver ?? args[0] ?? missing, prefix,
              } };
            }
          }
        }
        // Nothing after an unconditional exit can launch a command, including queued callbacks.
        if (callee.symbol === 'process.exit' && n.type === 'CallExpression') throw processExited;
        // A detached Response, Buffer or String method has lost its receiver.
        if (needsReceiver(callee.bound) && (n.type !== 'CallExpression' || n.callee.type !== 'MemberExpression')) return empty;
        if (callee.symbol === 'Reflect.get' && args.length === 2 && n.type === 'CallExpression') {
          const key = keyOfValue(args[1]);
          if (key !== undefined && (entries(args[0]) || args[0].symbol === 'env' ||
              args[0].symbol === 'response' && /^(?:statusCode|ok|status)$/.test(key)))
            return this.read(property(args[0], key, loc), args[0], next.depth);
          return empty;
        }
        if (n.type === 'NewExpression' && (callee.klass || callee.closure)) return this.construct(callee, args, next.depth);
        if (callee.klass) return empty;
        if (callee.symbol === 'module.require' && (!callee.owner || ref.receiver !== callee.bound || n.type !== 'CallExpression'))
          return empty;
        if (callee.bound?.promise || callee.bound?.symbol === 'Promise') {
          if (ref.receiver !== callee.bound) return empty;
        }
        if (callee.bound && mutableReceiver(callee.bound)) {
          if (ref.receiver !== callee.bound || n.type !== 'CallExpression') return empty;
        }
        if (!callee.symbol && ref.receiver && mutableReceiver(ref.receiver)) this.mutate(ref.receiver);
        if (callee.bound?.table || callee.bound?.iterator) {
          if (ref.receiver !== callee.bound || n.type !== 'CallExpression') return empty;
          if (callee.bound.iterator) return this.resume(callee.bound, callee.symbol!, args[0]);
        }
        if (callee.closure || callee.settle) return this.invoke(callee, args, next.depth, ref.receiver);
        if (callee.bound?.sequence && ref.receiver !== callee.bound) return empty;
        if (['Object.entries', 'Object.values'].includes(callee.symbol ?? '') && args[0]?.shape?.complete) {
          const source = args[0];
          args[0] = { ...source, properties: new Map(this.readFields(source, next.depth)) };
        }
        if (callee.symbol === 'Object.assign' && n.type === 'CallExpression') {
          const assigned = assignEnvironment(args);
          if (assigned?.symbol === 'env') this.environmentChanged = true;
          if (assigned) return assigned;
        }
        if (callee.symbol === 'Object.assign' && args[0]?.shape?.complete && args.every(v => v.shape?.complete)) {
          const fields = args[0].properties!;
          for (const source of args.slice(1)) for (const [key, data] of this.readFields(source, next.depth)) {
            const setter = fields.get(key)?.accessor;
            if (!setter) fields.set(key, data);
            else if (setter.set) this.invoke(setter.set, [data], next.depth, args[0]);
            if (fields.size > 128) throw new AnalysisLimit();
          }
          return args[0];
        }
        if (callee.bound?.chunks) callee.bound.chunks.valid = false;
        if (callee.bound?.resolvers) callee.bound.resolvers.valid = false;
        for (const arg of args) {
          if (!callee.symbol || callee.symbol.startsWith('Reflect.')) {
            this.mutate(arg);
            forgetMembers(arg);
          }
          else if (arg.resolvers) arg.resolvers.valid = false;
          if (arg.chunks) arg.chunks.valid = false;
        }
        if (n.type === 'CallExpression') {
          if (callee.symbol === 'string.match' && callee.bound && callee.bound === ref.receiver)
            return partition(callee.bound, n, loc);
          if (callee.symbol === 'label.replace' && callee.bound === ref.receiver)
            return normalizedLabel(callee, args, n) ?? maskedIdentity(callee,args,n) ?? empty;
          if (!this.target && callee.symbol && this.lookup(n, f, loc, callee.symbol, args)) return empty;
        }
        const result = this.call(callee, args, loc, next, n.type === 'CallExpression');
        if (result.resolvers) this.resolversSeen = true;
        return result;
      }
      default: return empty;
    }
  }

  private lookup(site: Node, f: Frame, loc: Location, name: string, args: Value[]): boolean {
    const query = queryCall(name, args, this.programs);
    if (!query) return false;
    if (query === 'localhost') return true;
    const phase = this.phase;
    if (query.client !== 'node:dns') this.evidence.observe(phase, 'process-launch');
    this.evidence.observe(phase, 'external-request', 'host-identity');
    const flow: StartupFlow = {
      phase, startupPath: f.path, destination: 'external', sink: { ...loc, kind: 'dns' },
      inputs: query.inputs, dns: { client: query.client, queries: 1 },
    };
    if (this.iteration) this.iteration.batch.add(site, this.iteration.index, query, flow);
    else this.evidence.record(flow);
    return true;
  }

  private sendFile(payload: FilePayload, client: FileBody['client'], sink: Location, f: Frame, request?: symbol,
    fallback?: Location): boolean {
    if (!this.configs?.unchanged) return false;
    if (this.target) {
      if (!this.guard || this.guard.text !== payload.text) return false;
    } else if (payload.text.origin.kind === 'credential') {
      // Unguarded credentials remain covered by the ordinary transfer rule.
      return false;
    }
    const phase = this.phase;
    const inputs = [payload.text.origin];
    if (payload.identity) {
      inputs.push(payload.identity);
      this.evidence.observe(phase, 'host-identity');
    }
    this.evidence.observe(phase, 'external-request');
    this.evidence.record({
      phase, startupPath: f.path, inputs, sink: { ...sink, kind: 'http' }, destination: 'external',
      fileBody: { client, ...(payload.json ? { json: payload.json } : {}) },
      ...(this.guard ? { guard: { ...this.guard.location, kind: 'nonempty-file' } } : {}),
    }, request, fallback);
    return true;
  }

  private stringLiteral(text: string, loc: Location): Value {
    const embedded = this.embedded && encodedLiteral(text, loc);
    return embedded ? { ...literal(text), embedded } : literal(text);
  }

  private activate(data: Decoding, f: Frame, loc: Location, image?: ImageWrite): void {
    const phase = this.phase;
    this.evidence.observe(phase, image ? 'file-write' : 'dynamic-code');
    this.evidence.record({
      phase, startupPath: f.path, destination: 'runtime',
      inputs: [{ ...data.source.at, kind: 'encoded-literal' }],
      decode: { ...data.decode, encoding: 'base64' },
      sink: { ...loc, kind: image ? 'command' : 'dynamic-code' },
      embedded: image ? { format: 'pe', via: 'process', ...(image.rename ? { rename: image.rename } : {}) }
        : { format: 'javascript', via: 'data-import' },
      ...(image ? { write: image.write } : {}),
    });
  }

  private call(callee: Value, args: Value[], loc: Location, f: Frame, directCall: boolean): Value {
    // A mutable URL can carry a stale href, query or target after a write.
    if (this.browser && callee.symbol === 'URL') return empty;
    if (directCall && this.browser) {
      if (args[0] && objectWrite.test(callee.symbol ?? '')) {
        this.browser.mutate(args[0]);
      }
      const flow = this.browser.request(callee, args, f.path, loc);
      if (flow) this.evidence.record(flow);
    }
    const invoke = (fn: Value, params: Value[], receiver?: Value) => this.invoke(fn, params, f.depth, receiver);
    const name = callee.symbol ?? '';
    if (directCall && name === 'module.createRequire') {
      const [url] = args;
      return args.length === 1 && url?.symbol === 'import-meta-url' && url.owner ? this.loaders.require(url.owner) : empty;
    }
    if (/^(?:Promise(?:\.|$)|promise\.)/.test(name)) return this.promises.call(callee, args, directCall, invoke);
    if (directCall && /^(?:(?:timers\.)?(?:set|clear)(?:Immediate|Timeout|Interval)|queueMicrotask|process\.nextTick)$/.test(name))
      return this.jobs.timer(name.replace(/^timers\./, ''), args, invoke);
    const batch = callee.symbol === 'array.forEach' && args[0]?.closure && !args[0].closure.node.async
      ? new QueryBatch(flow => this.evidence.record(flow)) : undefined;
    try {
      return builtin(callee, args, loc, {
        files: this.files, promises: this.promises,
        configs: this.configs,
        embedded: this.embedded,
        direct: directCall,
        launch: image => this.activate(image.bytes, f, loc, image),
        sendFile: directCall && this.configs ? (body,client,request,fallback) =>
          this.sendFile(body,client,loc,f,request,fallback) : undefined,
        defer: job => this.jobs.schedule(job),
        event: emit => this.jobs.event(emit,invoke),
        schedule: (callback, args, ready) => {
          if (!callback.closure && !callback.settle) return;
          const visit = () => this.invoke(callback, args, f.depth);
          this.jobs.schedule(ready ? () => ready(visit) : visit);
        },
        observe: operation => {
          if (!this.target) this.evidence.observe(this.phase, operation);
        },
        invoke: (fn, params, receiver) => {
          const index = params[1]?.integer;
          if (!batch || index === undefined) return invoke(fn, params, receiver);
          const previous = this.iteration;
          this.iteration = { batch, index };
          try { return invoke(fn, params, receiver); } finally { this.iteration = previous; }
        },
        load: spec => this.loaders.resolve(spec, callee.owner ?? f.path, f.depth),
        command: text => {
          if (this.target || !/(?:curl|nslookup)/.test(text)) return;
          this.programs.chargeCommand(text.length);
          const install = this.phase !== 'module' && this.phase !== 'bin';
          // The line-address proof relies on the installer's inherited environment.
          const inherited = name === 'child_process.exec' && (args.length === 1 || args.length === 2 && !!args[1].closure) ||
            name === 'child_process.execSync' && args.length === 1;
          const flow = shellTransfer(text, install && inherited && !this.environmentChanged &&
            this.programs.archive.allowInstallAddress === true);
          if (flow) this.evidence.recordShell(this.phase, f.path, loc, flow);
        },
        emit: (value, kind, destination, write, request, fallback) => {
          if (!this.target && kind === 'http' && destination === 'external' && value.truncated &&
              outbound(value.inputs ?? []) !== 'sensitive') {
            this.evidence.review({ phase:this.phase, reason:'truncated-payload', location:loc, truncated:value.truncated },request);
            return;
          }
          if (value.config?.kind === 'text' && !this.target) {
            this.evidence.record({
              phase: this.phase, startupPath: f.path, destination, sink: { ...loc, kind },
              inputs: [{ ...value.config.read, kind: 'encoded-config' }], decode: value.config.decode,
            });
            return;
          }
          if (this.target) {
            if (!this.guard || this.guard.text !== value.responseText ||
                (kind !== 'command' && kind !== 'dynamic-code')) return;
            this.evidence.observe(this.phase, kind === 'command' ? 'process-launch' : kind);
          }
          this.evidence.record({
            phase: this.phase, startupPath: f.path, inputs: value.inputs ?? [], destination, sink: { ...loc, kind },
            ...(write ? { write } : {}),
            ...(this.guard ? { guard: { ...this.guard.location, kind: 'nonempty-response' } } : {}),
          }, request, fallback);
        },
      });
    } finally {
      batch?.finish();
    }
  }
}
