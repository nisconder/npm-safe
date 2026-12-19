import { AnalysisLimit } from './program.js';
import { empty, missing, type Value } from './values.js';

type Job = () => void;
export type Invoke = (fn: Value, args: Value[], receiver?: Value) => Value;
export type Timer = { immediate: boolean; active: boolean };

// A successful I/O completion is one possible event. Never start a host timer,
// import a package, execute JavaScript, or put work on the host event loop.
export class StartupJobs {
  private readonly ticks: Job[] = [];
  private readonly microtasks: Job[] = [];
  private readonly events: Job[] = [];
  private callbacks = 32;
  private emissions = 64;
  private reactions = 128;
  private drainingMicrotasks = false;

  start(module: boolean): void { this.drainingMicrotasks = module; }

  // An ESM preload resumes in a promise reaction. Before the first ESM
  // load, drain ticks and microtasks from synchronous CommonJS preloads.
  checkpoint(imported: boolean): void {
    if (!imported) return this.run(() => !this.ticks.length && !this.microtasks.length);
    this.drainingMicrotasks = true;
    while (this.microtasks.length) this.microtasks.shift()!();
  }

  microtask(job: Job): void {
    if (--this.reactions < 0) throw new AnalysisLimit();
    this.microtasks.push(job);
  }

  schedule(job: Job, kind: 'tick' | 'microtask' | 'event' = 'event'): void {
    if (--this.callbacks < 0) throw new AnalysisLimit();
    if (kind === 'microtask') this.microtask(job);
    else (kind === 'tick' ? this.ticks : this.events).push(job);
  }

  // Event markers can be queued before a listener is attached. Count
  // actual listeners against the same budget as independent callbacks.
  event(emit: (notify: Invoke)=>void, invoke: Invoke): void {
    if (--this.emissions < 0) throw new AnalysisLimit();
    this.events.push(()=>emit((fn,args,receiver)=>{
      if (--this.callbacks < 0) throw new AnalysisLimit();
      return invoke(fn,args,receiver);
    }));
  }

  // A CJS entry starts on the stack. An ESM entry is already in a microtask.
  // Ticks queued by a reaction wait for the current microtask drain to finish.
  run(until?: () => boolean): void {
    while (!until?.()) {
      if (!this.microtasks.length) this.drainingMicrotasks = false;
      if (!this.drainingMicrotasks && this.ticks.length) this.ticks.shift()!();
      else if (this.microtasks.length) {
        this.drainingMicrotasks = true;
        this.microtasks.shift()!();
      } else if (this.events.length) this.events.shift()!();
      else return;
    }
  }

  timer(name: string, args: Value[], invoke: Invoke): Value {
    const [fn = empty] = args, immediate = name.endsWith('Immediate');
    if (name.startsWith('clear')) {
      if (fn.timer?.immediate === immediate) fn.timer.active = false;
      return missing;
    }
    if (!fn.closure && !fn.settle) return empty;
    if (name === 'queueMicrotask' || name === 'process.nextTick') {
      const tick = name === 'process.nextTick';
      this.schedule(() => invoke(fn, tick ? args.slice(1) : []), tick ? 'tick' : 'microtask');
      return missing;
    }
    // Model a single turn of an interval. Cancellation follows handle identity.
    const timer = { immediate, active: true };
    this.schedule(() => { if (timer.active) invoke(fn, args.slice(immediate ? 1 : 2)); });
    return { timer, truth: true };
  }
}
