/** Continuous-refill FIFO. Set preserves insertion order and makes cancellation independent of queue length. */
type Waiting = { count: number; done: (error?: Error) => void };
const aborted = () => new DOMException("The operation was aborted.", "AbortError");
const disposed = () => new Error("TokenBucket has been disposed");

export class TokenBucket {
  private readonly queue = new Set<Waiting>();
  private available: number;
  private last = Date.now();
  private intervalId: ReturnType<typeof setInterval> | null;
  constructor(private readonly tokensPerSecond = 5, private readonly maxBurst = 10) {
    for (const [name, n] of Object.entries({ tokensPerSecond, maxBurst }))
      if (!Number.isFinite(n) || n <= 0) throw new RangeError(`${name} must be a positive finite number, got: ${n}`);
    this.available = maxBurst;
    this.intervalId = setInterval(() => {
      const now = Date.now(), elapsed = Math.max(0, now - this.last);
      this.last = now;
      this.available = Math.min(maxBurst, this.available + (elapsed / 1000) * tokensPerSecond);
      this.drain();
    }, 100);
    this.intervalId.unref?.();
  }
  private take(n: number) {
    if (n <= this.maxBurst && n > this.available) return false;
    // Preserve the oversized-request contract: allow one request and empty the bucket.
    this.available = Math.max(0, this.available - n);
    return true;
  }
  private drain() {
    for (const item of this.queue) {
      if (this.intervalId !== null && !this.take(item.count)) break;
      this.queue.delete(item);
      item.done(this.intervalId === null ? disposed() : undefined);
    }
    if (!this.queue.size) this.intervalId?.unref?.();
  }
  async consume(count = 1, signal?: AbortSignal): Promise<void> {
    if (signal?.aborted) throw aborted();
    if (this.intervalId === null) throw disposed();
    if (!Number.isFinite(count) || count < 0) throw new RangeError(`count must be a non-negative finite number, got: ${count}`);
    if (this.tryConsume(count)) return;
    return new Promise<void>((resolve, reject) => {
      const item: Waiting = { count, done(error) {
        signal?.removeEventListener("abort", cancel);
        if (error) reject(error); else resolve();
      } };
      const cancel = () => {
        if (!this.queue.delete(item)) return;
        item.done(aborted());
        this.drain();
      };
      this.queue.add(item);
      signal?.addEventListener("abort", cancel, { once: true });
      this.intervalId?.ref?.();
    });
  }
  tryConsume(count = 1): boolean {
    return this.intervalId !== null && Number.isFinite(count) && count >= 0 && (!count || !this.queue.size && this.take(count));
  }
  getStats() { return { available: this.available, maxBurst: this.maxBurst, rate: this.tokensPerSecond }; }
  dispose(): void {
    if (this.intervalId === null) return;
    clearInterval(this.intervalId);
    this.intervalId = null;
    this.drain();
  }
}
