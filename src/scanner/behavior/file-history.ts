import { AnalysisLimit } from './program.js';
import { empty, type Value } from './values.js';
import type { Location } from './types.js';

type Key = string | Value;
export interface FileWrite { readonly data: Value; readonly at: Location }
export interface Reservation { readonly key: Key }

// No real file access. An abstract local path is identified by object
// identity. Only simple, case-preserving literal paths can match by value.
function fileKey(file: Value): Key | undefined {
  if (file.symbol === 'local-path') return file;
  const path = file.text;
  if (path && path.length <= 512 && !path.includes('\0')) return path.replace(/^(?:\.\/)+/,'');
}

export class StartupFiles {
  private readonly writes = new Map<Key, FileWrite>();
  private readonly pending = new Map<Key, Reservation | null>();

  invalidate(): void {
    this.pending.clear();
    this.writes.clear();
  }

  private remember(key: Key, data: Value, at: Location): void {
    if (data.symbol === 'response' || !data.inputs?.some(x=>x.kind === 'remote-response')) return;
    if (this.writes.size >= 64) throw new AnalysisLimit();
    this.writes.set(key,{data,at});
  }

  update(file: Value, data: Value, at: Location): void {
    const key = fileKey(file);
    if (!key) return this.invalidate();
    this.writes.delete(key);
    // An overlapping asynchronous operation might still complete later.
    if (this.pending.has(key)) { this.pending.set(key,null); return; }
    this.remember(key,data,at);
  }

  begin(file: Value): Reservation | undefined {
    const key = fileKey(file);
    if (!key) { this.invalidate(); return; }
    this.writes.delete(key);
    if (this.pending.has(key)) { this.pending.set(key,null); return; }
    if (this.pending.size >= 64) throw new AnalysisLimit();
    const ticket = {key};
    this.pending.set(key,ticket);
    return ticket;
  }

  complete(ticket: Reservation, data: Value, at: Location): boolean {
    if (this.pending.get(ticket.key) !== ticket) return false;
    this.pending.delete(ticket.key);
    this.remember(ticket.key,data,at);
    return true;
  }

  rename(from: Value, to: Value, at: Location): void {
    const old = fileKey(from), next = fileKey(to);
    if (!old || !next) return this.invalidate();
    if (old === next) return;
    const previous = this.writes.get(old);
    this.update(from,empty,at);
    this.update(to,previous?.data ?? empty,previous?.at ?? at);
  }

  lookup(file: Value): FileWrite | undefined {
    const key = fileKey(file);
    if (key) return this.writes.get(key);
  }
}
