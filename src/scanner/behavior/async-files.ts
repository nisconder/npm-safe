import type { Calls } from './calls.js';
import type { Reservation } from './file-history.js';
import { AnalysisLimit } from './program.js';
import { startResponse } from './request-events.js';
import type { Location } from './types.js';
import { combine, empty, fields, missing, symbol, type Value } from './values.js';

const success: Value = {truth:false, nil:'null'};
const utf8 = (v?: Value) => /^utf-?8$/i.test(v?.text ?? '');
function normal(options?: Value): boolean {
  if (!options || options.nil || utf8(options)) return true;
  const props = fields(options);
  if (!props) return false;
  for (const [key,value] of props) {
    if (key === 'encoding' && utf8(value) || key === 'mode' && value.integer !== undefined ||
        (key === 'flag' || key === 'flags') && value.text === 'w') continue;
    return false;
  }
  return true;
}

/** Model a successful completion only. Ignore custom descriptors, append
 * flags and ambiguous targets. Never read or write the named path. */
export function writeFile(name: string, args: Value[], at: Location, calls: Calls): Value {
  const [file = empty, body = empty] = args;
  const sync = name === 'fs.writeFileSync', cb = name === 'fs.writeFile' ? args.at(-1) : undefined;
  const n = args.length - Number(!!cb);
  if (!calls.direct || n < 2 || n > 3 || n === 3 && !normal(args[2]) ||
      cb && !cb.closure && !cb.settle || body.embedded || body.symbol === 'response') {
    calls.files.update(file,empty,at);
    return empty;
  }
  calls.observe?.('file-write');
  if (sync) {
    calls.files.update(file,body,at);
    return missing;
  }
  const ticket = calls.files.begin(file);
  if (!ticket) return empty;
  const complete = () => calls.files.complete(ticket,body,at);
  if (cb) {
    calls.schedule?.(cb,[success],visit=>{ if (complete()) visit(); });
    return missing;
  }
  return calls.promises?.later(()=>complete() ? missing : undefined) ?? empty;
}

export interface WriteStream {
  ticket: Reservation; valid: boolean; started: boolean; finished: boolean; closed: boolean;
  listeners: {finish: Value[]; close: Value[]};
}

export function createOutput(args: Value[], at: Location, calls: Calls, original?: Value): Value {
  const [file = empty, options] = args;
  if (!calls.direct || args.length > 2 || !normal(options)) {
    calls.files.update(file,empty,at);
    return original ?? empty;
  }
  const ticket = calls.files.begin(file);
  if (!ticket) return original ?? empty;
  return { ...original ?? symbol('file-stream'), truth:true, output:{ ticket, valid:true, started:false,
    finished:false, closed:false, listeners:{ finish:[],close:[] } } };
}

export function outputMethod(stream: Value, name: string, args: Value[], calls: Calls): Value | undefined {
  const out = stream.output!, [first,second] = args;
  if (name === 'write' || name === 'end') {
    out.valid = false;
    return; // A separate activation model can handle a local embedded image.
  }
  if (!out.valid) return; // Preserve the independent image-stream invalidation rules.
  if (name === 'on' || name === 'once' || name === 'addListener') {
    const event = first?.text;
    if ((event === 'finish' || event === 'close') && (second?.closure || second?.settle)) {
      if (out.listeners[event].length >= 16) throw new AnalysisLimit();
      if (!(event === 'finish' ? out.finished : out.closed)) out.listeners[event].push(second);
    }
    return stream;
  }
  if (name === 'close' && out.finished) {
    if (first) calls.schedule?.(first,[]);
    return missing;
  }
  out.valid = false;
  return empty;
}

/** A listener alone does not start a write. A linked response and a live
 * stream must both survive until the simulated I/O completion. */
export function pipe(callee: Value, args: Value[], at: Location, calls: Calls): Value {
  const direct = callee.symbol === 'response.pipe', callback = callee.symbol === 'stream.pipeline';
  const input = direct ? callee.bound : args[0], target = args[direct ? 0 : 1], out = target?.output;
  const response = input?.nodeResponse, cb = callback && args[2];
  const options = direct && args.length === 2 ? fields(args[1]) : undefined;
  const ordinary = direct ? args.length === 1 || options?.size === 1 && options.get('end')?.boolean === true :
    callback ? args.length === 3 && cb && (cb.closure || cb.settle) : args.length === 2;
  if (!out || !out.valid || !input || !response?.valid || response.done || !ordinary || !calls.direct || out.started) {
    if (out) out.valid = false;
    return empty;
  }
  out.started = true;
  startResponse(input,calls);
  calls.observe?.('file-write');
  const data = combine([input]);
  const finish = () => {
    if (!out.valid || !response.valid || !calls.files.complete(out.ticket,data,at)) return;
    out.finished = true;
    for (const fn of out.listeners.finish) calls.invoke(fn,[],target);
    out.closed = true;
    for (const fn of out.listeners.close) calls.invoke(fn,[],target);
    if (cb) calls.invoke(cb,[missing]);
    return missing;
  };
  if (!direct && !callback) return calls.promises?.later(finish) ?? empty;
  calls.defer?.(finish);
  return target;
}
