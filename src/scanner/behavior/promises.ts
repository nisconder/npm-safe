import { type Invoke, type StartupJobs } from './jobs.js';
import { iterable } from './operations.js';
import { AnalysisLimit } from './program.js';
import { array, empty, literal, missing, symbol, type Value } from './values.js';

/** Only throws in the input language become rejections. Limits, process
 * exits and interpreter errors must always escape the simulated promise. */
export class Thrown { constructor(readonly value: Value) {} }
export type Evaluation<T> = Generator<Value, T, Value>;
type Outcome = { value: Value; rejected: boolean };
type Reaction = (outcome: Outcome) => void;
export interface Pending { outcome?: Outcome; listeners: Reaction[] }
type PromiseValue = Value & { promise: Pending };
const isPromise = (value: Value): value is PromiseValue => !!value.promise;

export function synchronous<T>(code: Evaluation<T>): T {
  const result = code.next();
  if (!result.done) throw new AnalysisLimit();
  return result.value;
}

const record = (fields: [string, Value][]): Value =>
  ({ properties: new Map(fields), truth: true, shape: { complete: true } });
const pending = (): PromiseValue => ({ ...symbol('promise'), truth: true, promise: { listeners: [] } });

function sequence(input: Value): Value[] | undefined {
  if (input.oversizedArray) throw new AnalysisLimit();
  const source = iterable(input);
  if (!source) return;
  const values: Value[] = [];
  for (const v of source) {
    if (values.length === 16) throw new AnalysisLimit();
    values.push(v);
  }
  return values;
}

const nonCallable = (x: Value) => x.nil || x.boolean !== undefined || x.text !== undefined ||
  x.integer !== undefined || x.decimal !== undefined || x.promise || x.table || x.iterator ||
  x.properties && !x.closure && !x.klass;

export class StartupPromises {
  private registrations = 128;
  constructor(private readonly jobs: StartupJobs, private readonly invoke: Invoke) {}

  private listen(source: Pending, fn: Reaction): void {
    if (--this.registrations < 0) throw new AnalysisLimit();
    if (source.outcome) this.jobs.microtask(() => fn(source.outcome!));
    else source.listeners.push(fn);
  }

  private finish(target: Pending, value: Value, rejected: boolean): void {
    if (target.outcome) return;
    const result = target.outcome = { value, rejected };
    for (const listener of target.listeners) this.jobs.microtask(() => listener(result));
    target.listeners.length = 0;
  }

  private resolve(target: Pending, value: Value): void {
    if (target === value.promise) return this.finish(target, empty, true);
    if (value.promise) {
      const parent = value.promise;
      this.jobs.microtask(() => this.listen(parent, r => this.finish(target, r.value, r.rejected)));
    } else {
      const then = value.properties?.get('then');
      if (then?.closure) this.jobs.microtask(() => this.executor(target, then, this.invoke, value));
      else if (!then || nonCallable(then)) this.finish(target, value, false);
      // An unresolved then method does not justify either outcome.
    }
  }

  wrap(value: Value, rejected = false): PromiseValue {
    if (!rejected && isPromise(value)) return value;
    const p = pending();
    if (rejected) this.finish(p.promise, value, true);
    else this.resolve(p.promise, value);
    return p;
  }

  // An invalidated I/O operation cannot justify a successful continuation.
  // Return missing for a successful void operation, undefined to stop here.
  later(get: () => Value | undefined): Value {
    const result = pending();
    this.jobs.schedule(() => this.capture(result.promise, get));
    return result;
  }

  import(load: () => Value): Value {
    const result = pending();
    this.jobs.schedule(() => {
      try {
        const ns = load();
        if (ns !== empty) this.resolve(result.promise, ns);
      } catch (e) {
        if (!(e instanceof Thrown)) throw e;
        this.finish(result.promise, e.value, true);
      }
    });
    return result;
  }

  // Each import returns a distinct promise even if evaluation is already under way.
  follow(source: Value): Value {
    const result = pending();
    this.resolve(result.promise, source);
    return result;
  }

  private capture(target: Pending, evaluate: () => Value | undefined): void {
    try {
      const result = evaluate();
      if (result) this.resolve(target,result);
    }
    catch (e) {
      if (!(e instanceof Thrown)) throw e;
      this.finish(target, e.value, true);
    }
  }

  private executor(target: Pending, executor: Value, invoke: Invoke, receiver?: Value): void {
    let used = false;
    const settle = (rejected: boolean) => (v: Value) => {
      if (used) return;
      used = true; // Also locks on adoption of a still pending promise.
      if (rejected) this.finish(target, v, true);
      else this.resolve(target, v);
    };
    const reject = settle(true);
    const invalidate = () => { used = true; };
    const resolver = (fn: (v: Value) => void): Value => ({ truth: true, settle: { run: fn, invalidate } });
    try { invoke(executor, [resolver(settle(false)), resolver(reject)], receiver); }
    catch (e) {
      if (!(e instanceof Thrown)) throw e;
      reject(e.value);
    }
  }

  private chain(source: Pending, method: string, args: Value[], invoke: Invoke): Value {
    const p = pending();
    this.listen(source, ({ value, rejected }) => {
      const last = method === 'promise.finally';
      const handler = last ? args[0] : method === 'promise.catch' ? rejected && args[0] : args[Number(rejected)];
      if (!handler || nonCallable(handler))
        return this.finish(p.promise, value, rejected);
      if (!handler.closure && !handler.settle) return;
      this.capture(p.promise, () => {
        if (!last) return invoke(handler, [value]);
        const cleanup = this.wrap(invoke(handler, [])), pass = pending();
        this.listen(cleanup.promise, r => {
          if (r.rejected) this.finish(pass.promise, r.value, true);
          else this.finish(pass.promise, value, rejected);
        });
        return pass;
      });
    });
    return p;
  }

  private group(name: string, list: Value[] | undefined): Value {
    if (!list) return empty;
    const p = pending(), values = new Array<Value>(list.length);
    let remaining = list.length;
    const done = () => {
      if (name === 'Promise.any') this.finish(p.promise,
        record([['name', literal('AggregateError')], ['errors', array(values)]]), true);
      else if (name !== 'Promise.race') this.finish(p.promise, array(values), false);
    };
    if (!remaining) done();
    list.forEach((v, i) => this.listen(this.wrap(v).promise, ({ value, rejected }) => {
      if (p.promise.outcome) return;
      if (name === 'Promise.race' || name === 'Promise.all' && rejected || name === 'Promise.any' && !rejected)
        return this.finish(p.promise, value, rejected);
      values[i] = name === 'Promise.allSettled'
        ? record([['status', literal(rejected ? 'rejected' : 'fulfilled')], [rejected ? 'reason' : 'value', value]]) : value;
      if (!--remaining) done();
    }));
    return p;
  }

  call(callee: Value, args: Value[], direct: boolean, invoke: Invoke): Value {
    const [first = missing] = args, name = callee.symbol!;
    if (name === 'Promise') {
      if (direct || !first.closure) return empty;
      const result = pending();
      this.executor(result.promise, first, invoke);
      return result;
    }
    if (!direct) return empty;
    if (name === 'Promise.resolve' || name === 'Promise.reject') return this.wrap(first, name === 'Promise.reject');
    if (/^Promise\.(?:all|allSettled|any|race)$/.test(name)) return this.group(name, sequence(first));
    if (callee.bound?.promise && /^promise\.(?:then|catch|finally)$/.test(name))
      return this.chain(callee.bound.promise, name, args, invoke);
    return empty;
  }

  // The generator is the scanner's own AST walk. It yields abstract operands
  // at await sites, preserving scopes and partially evaluated expressions.
  start(code: Evaluation<Value | undefined>, uncertain: () => boolean): Value {
    const p = pending();
    const resume = (input?: Outcome) => {
      try {
        const step = input?.rejected ? code.throw(new Thrown(input.value)) : code.next(input?.value ?? missing);
        if (step.done) this.resolve(p.promise, uncertain() ? empty : step.value ?? missing);
        else this.listen(this.wrap(step.value).promise, resume);
      } catch (e) {
        if (!(e instanceof Thrown)) throw e;
        this.finish(p.promise, e.value, true);
      }
    };
    resume();
    return p;
  }

  // A dependent module cannot continue before a top-level await completes.
  module(code: Evaluation<Value | undefined>): Value | undefined {
    let step = code.next();
    while (!step.done) {
      let ready: Outcome | undefined;
      this.listen(this.wrap(step.value).promise, result => { ready = result; });
      this.jobs.run(() => !!ready);
      if (!ready) throw new AnalysisLimit();
      step = ready.rejected ? code.throw(new Thrown(ready.value)) : code.next(ready.value);
    }
    return step.value;
  }
}
