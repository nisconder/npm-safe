export type TarRead =
  | { readonly bytes: number; readonly retain: number; readonly allowShort?: boolean }
  | { readonly trailer: true };

const EMPTY = Buffer.alloc(0);

/** Feed the same TAR scanner from an in-memory buffer or a stream of GZIP output. */
export class TarScanInput<Result> {
  private state: IteratorResult<TarRead, Result>;
  private consumed = 0;
  private retained: Buffer = EMPTY;

  constructor(private readonly scan: Generator<TarRead, Result, Buffer>) {
    this.state = scan.next();
  }
  get done() { return !!this.state.done; }
  push(chunk: Buffer) {
    for (let at = 0; at < chunk.length && !this.state.done;) {
      const read = this.state.value, start = this.consumed;
      if ('trailer' in read) {
        if (chunk.subarray(at).some(Boolean)) this.state = this.scan.throw(new Error('tar archive has non-zero trailing data'));
        return;
      }
      const take = Math.min(read.bytes - start, chunk.length - at), keep = Math.min(take, read.retain - start);
      if (keep === read.retain && keep > 0) this.retained = chunk.subarray(at, at + keep);
      else if (keep > 0) {
        if (!start) this.retained = Buffer.allocUnsafe(read.retain);
        chunk.copy(this.retained, start, at, at + keep);
      }
      at += take;
      this.consumed += take;
      if (this.consumed === read.bytes) {
        this.state = this.scan.next(this.retained);
        this.consumed = 0;
        this.retained = EMPTY;
      }
    }
  }
  fail(error: unknown): Result {
    return this.result(this.state.done ? this.state : this.scan.throw(error));
  }

  finish(): Result {
    if (!this.state.done) {
      const request = this.state.value;
      if (!('trailer' in request) && !request.allowShort) return this.fail(new Error('tar entry exceeds archive bounds'));
      this.state = this.scan.next(this.retained.subarray(0, this.consumed));
    }
    return this.result(this.state);
  }
  private result(state: IteratorResult<TarRead, Result>): Result {
    if (!state.done) throw new Error('tar scanner did not finish');
    return state.value;
  }
}
