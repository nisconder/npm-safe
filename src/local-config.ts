import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { asRecord, type JsonObject } from './json.js';

export const dataPath = (name: string) => join(homedir(), '.npm-safe', name);
export function readSettings(file: string): JsonObject {
  try { return asRecord(JSON.parse(readFileSync(file, 'utf8'))); }
  catch { return {}; }
}
/** User settings are local and private. Keep in-memory updates on a read-only filesystem. */
export function saveSettings(file: string, value: object, privateFile = false): void {
  try {
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify(value, null, 2), { mode: 0o600 });
    if (privateFile) chmodSync(file, 0o600);
  } catch { /* best effort */ }
}
