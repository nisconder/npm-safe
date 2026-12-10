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

  get done(): boolean {
    return this.state.done === true;
  }

  push(chunk: Buffer): void {
    let offset = 0;
    while (offset < chunk.length && !this.state.done) {
      const request = this.state.value;
      if ('trailer' in request) {
        if (chunk.subarray(offset).some(byte => byte !== 0)) {
          this.state = this.scan.throw(new Error('tar archive has non-zero trailing data'));
        }
        return;
      }
      const take = Math.min(request.bytes - this.consumed, chunk.length - offset);
      const keep = Math.min(take, Math.max(0, request.retain - this.consumed));
      if (keep > 0) {
        if (this.consumed === 0 && keep === request.retain) {
          this.retained = chunk.subarray(offset, offset + keep);
        } else {
          if (this.consumed === 0) this.retained = Buffer.allocUnsafe(request.retain);
          chunk.copy(this.retained, this.consumed, offset, offset + keep);
        }
      }
      offset += take;
      this.consumed += take;
      if (this.consumed === request.bytes) {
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
      if (!('trailer' in request) && !request.allowShort) {
        return this.fail(new Error('tar entry exceeds archive bounds'));
      }
      this.state = this.scan.next(this.retained.subarray(0, this.consumed));
    }
    return this.result(this.state);
  }

  private result(state: IteratorResult<TarRead, Result>): Result {
    if (!state.done) throw new Error('tar scanner did not finish');
    return state.value;
  }
}
