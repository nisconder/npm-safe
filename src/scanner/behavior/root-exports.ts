/** Resolve one root export under a declared loading method and target. Undefined
 * inside a condition map means no condition matched, so its parent can try
 * the next key. Null blocks fallback, including unsupported target shapes. */
export function rootExport(exports: unknown, method: 'import' | 'require', platform: 'node' | 'browser' = 'node'): string | undefined {
  let remaining = 128;
  function target(value: unknown, depth: number): string | null | undefined {
    if (depth > 8) return null;
    if (typeof value === 'string') {
      if (value.length > 512 || !value.startsWith('./') ||
          value.slice(2).split('/').some(part => !part || /^(?:\.{1,2}|node_modules)$/i.test(part))) return null;
      return value;
    }
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const map = value as Record<string, unknown>;
    const keys = Object.keys(map);
    if (keys.some(k => k.startsWith('.'))) {
      if (depth || !Object.hasOwn(map, '.') || !keys.every(k => k.startsWith('.'))) return null;
      return target(map['.'], depth + 1);
    }
    remaining -= keys.length;
    if (remaining < 0 || keys.some(k => /^(?:0|[1-9]\d{0,9})$/.test(k) && Number(k) < 4294967295)) return null;
    for (const key of keys) {
      // Support for synchronous ES modules depends on Node version and flags.
      if (platform === 'node' && key === 'module-sync') return null;
      // Build-specific ordering or aliases need a bundler configuration.
      if (platform === 'browser' && ['webpack', 'module', 'production', 'development'].includes(key)) return null;
      if (key !== method && key !== 'default' && key !== platform &&
          !(platform === 'node' && key === 'node-addons')) continue;
      const found = target(map[key], depth + 1);
      if (found !== undefined) return found;
    }
  }
  return target(exports, 0) ?? undefined;
}
