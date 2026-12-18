export type JsonObject = Record<string, unknown>;
export const isRecord = (v: unknown): v is JsonObject => v !== null && typeof v === 'object' && !Array.isArray(v);
export const asRecord = (v: unknown): JsonObject => isRecord(v) ? v : {};
export const stringEntries = (v: unknown) => Object.entries(asRecord(v)).filter((p): p is [string, string] => typeof p[1] === 'string');
export const errorMessage = (e: unknown) => e instanceof Error ? e.message : String(e);
