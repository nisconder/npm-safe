import { type Invoke, type StartupJobs } from './jobs.js';
import { iterable } from './operations.js';
import { AnalysisLimit } from './program.js';
import { array, empty, literal, memberOverride, missing, symbol, type Value } from './values.js';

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
const typeError = () => record([['name', literal('TypeError')]]);
const pending = (): PromiseValue => ({ ...symbol('promise'), truth: true, promise: { listeners: [] } });
const resolver = (run: (value: Value) => void, invalidate: () => void): Value =>
  ({ truth: true, settle: { run, invalidate } });

const nonCallable = (x: Value) => x.nil || x.boolean !== undefined || x.text !== undefined ||
  x.integer !== undefined || x.decimal !== undefined || x.promise || x.table || x.iterator ||
  x.properties && !x.closure && !x.klass;

function thenMember(value: Value): Value | undefined {
  for (let item: Value | undefined = value; item; item = item.parent) {
    const method = memberOverride(item, 'then') ?? item.properties?.get('then');
    if (method) return method;
  }
}

// Invoke(receiver, "then", ...) throws before returning a value if a
// replacement is known to be non-callable. Await uses the internal state.
function replacedThen(value: Value): Value | undefined {
  const method = memberOverride(value, 'then');
  if (method && nonCallable(method)) throw new Thrown(typeError());
  return method;
}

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

  private adopt(target: Pending, parent: Pending): void {
    this.jobs.microtask(() => this.listen(parent, r => this.finish(target, r.value, r.rejected)));
  }

  private resolve(target: Pending, value: Value): void {
    if (target === value.promise) return this.finish(target, empty, true);
    let then = thenMember(value);
    if (then?.accessor) {
      try { then = then.accessor.get ? this.invoke(then.accessor.get, [], value) : missing; }
      catch (error) {
        if (!(error instanceof Thrown)) throw error;
        return this.finish(target, error.value, true);
      }
    }
    if (then?.closure) this.jobs.microtask(() => this.executor(target, then, this.invoke, value));
    else if (!then && value.promise) this.adopt(target, value.promise);
    else if (!then || nonCallable(then)) this.finish(target, value, false);
    // An unresolved then method does not justify either outcome.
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

  // Cache the raw namespace or its evaluation error. A callable export
  // named then belongs to each import resolution, not module evaluation.
  evaluateImport(load: () => Value): Pending {
    const result: Pending = { listeners: [] };
    this.jobs.schedule(() => {
      try {
        const ns = load();
        if (ns !== empty) this.finish(result, ns, false);
      } catch (e) {
        if (!(e instanceof Thrown)) throw e;
        this.finish(result, e.value, true);
      }
    });
    return result;
  }

  // Only the underlying evaluation is shared. Changes to an earlier
  // import promise's public methods do not affect a subsequent import.
  importResult(source: Pending): Value {
    const result = pending();
    this.listen(source, ({ value, rejected }) => {
      if (rejected) this.finish(result.promise, value, true);
      else this.resolve(result.promise, value);
    });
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
    try { invoke(executor, [resolver(settle(false), invalidate), resolver(reject, invalidate)], receiver); }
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
        if (replacedThen(cleanup)) return;
        this.listen(cleanup.promise, r => {
          if (r.rejected) this.finish(pass.promise, r.value, true);
          else this.finish(pass.promise, value, rejected);
        });
        return pass;
      });
    });
    return p;
  }

  private group(name: string, input: Value, resolve?: Value): Value {
    const invalid = () => this.wrap(typeError(), true);
    if (resolve && nonCallable(resolve)) return invalid();
    if (input.oversizedArray) throw new AnalysisLimit();
    const source = iterable(input);
    if (!source) {
      if (input.nil || input.integer !== undefined || input.decimal !== undefined || input.boolean !== undefined ||
          input.shape?.complete && !input.shape.env && !input.parent)
        return invalid();
      return pending();
    }
    const p = pending(), values: Value[] = [];
    // Reserve one slot until iteration finishes. A replacement then may
    // invoke a handler synchronously and even call it more than once.
    let count = 0, remaining = 1, locked = false;
    const lock = () => { locked = true; };
    const settle = (value: Value, rejected: boolean) => {
      if (locked) return;
      lock();
      if (rejected) this.finish(p.promise, value, true);
      else this.resolve(p.promise, value);
    };
    const done = () => {
      if (name === 'Promise.any') settle(record([['name', literal('AggregateError')], ['errors', array(values)]]), true);
      else if (name !== 'Promise.race') settle(array(values), false);
    };
    const collect = (i: number): Reaction => {
      let counted = false;
      return ({ value, rejected }) => {
        if (locked) return;
        if (name === 'Promise.race' || name === 'Promise.all' && rejected || name === 'Promise.any' && !rejected)
          return settle(value, rejected);
        if (counted) return;
        counted = true;
        values[i] = name === 'Promise.allSettled'
          ? record([['status', literal(rejected ? 'rejected' : 'fulfilled')], [rejected ? 'reason' : 'value', value]]) : value;
        if (!--remaining) done();
      };
    };
    try {
      // Resolution reads then synchronously, before the next iterator step.
      for (const v of source) {
        if (count === 16) throw new AnalysisLimit();
        if (resolve) return pending();
        const item = this.wrap(v), then = replacedThen(item), notify = collect(count++);
        remaining++;
        if (!then) this.listen(item.promise, notify);
        else if (then.closure) {
          const handler = (rejected: boolean) => resolver(value => notify({ value, rejected }), lock);
          this.invoke(then, [handler(false), handler(true)], item);
        } else return locked ? p : pending();
      }
      if (!--remaining) done();
    } catch (error) {
      if (!(error instanceof Thrown)) throw error;
      settle(error.value, true);
    }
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
    if (/^Promise\.(?:all|allSettled|any|race)$/.test(name))
      return this.group(name, first, callee.bound && memberOverride(callee.bound, 'resolve'));
    if (callee.bound?.promise && /^promise\.(?:then|catch|finally)$/.test(name)) {
      if (name !== 'promise.then' && replacedThen(callee.bound)) return empty;
      return this.chain(callee.bound.promise, name, args, invoke);
    }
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
