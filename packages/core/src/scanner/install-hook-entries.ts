import { posix } from 'node:path';
import type { ScanFinding } from './types.js';

export const archivePath = (path: string) => posix.normalize(path.replaceAll('\\', '/')).replace(/\/$/, '');
export const localScript = (name: string) => /^(?:\.\/)?[\w][\w ./-]*\.(?:js|cjs|mjs)$/.test(name) &&
  !name.split('/').some(part => part === '..' || part === 'node_modules');

/** Link evidence to direct root npm hooks after all TAR members have been seen. */
export class InstallHookEntries {
  private root?: string;
  private ambiguousRoot = false;
  private readonly entries = new Map<string, 'file' | 'directory' | 'unusable'>();
  private readonly commonJs = new Map<string, boolean>();
  private readonly hooks = new Set<string>();
  private readonly candidates = new Map<string, { finding: ScanFinding; requiredFile?: string }[]>();

  observeEntry(rawPath: string, type: string): void {
    const path = archivePath(rawPath);
    if (path === '.') return;
    const root = path.split('/', 1)[0];
    this.root ??= root;
    if (this.root !== root) this.ambiguousRoot = true;
    const kind = type === '5' ? 'directory' : ['0', '\0', '7'].includes(type) ? 'file' : 'unusable';
    this.entries.set(path, this.entries.has(path) ? 'unusable' : kind);
  }

  readManifest(rawPath: string, content: string): void {
    const path = archivePath(rawPath);
    if (!path.endsWith('/package.json')) return;
    try {
      const manifest = JSON.parse(content);
      this.commonJs.set(path, manifest?.type !== 'module');
      if (path !== `${this.root}/package.json` || typeof manifest?.scripts !== 'object' || !manifest.scripts || Array.isArray(manifest.scripts)) return;
      for (const hook of ['preinstall', 'install', 'postinstall']) {
        const command = manifest.scripts[hook];
        if (typeof command !== 'string') continue;
        const match = /^node[ \t]+(?:"([^"]+)"|'([^']+)'|([^ \t]+))$/.exec(command.trim());
        const target = match && (match[1] ?? match[2] ?? match[3]);
        if (target && localScript(target)) this.hooks.add(posix.join(posix.dirname(path), target));
      }
    } catch { /* Invalid package JSON does not establish a lifecycle entry or module type. */ }
  }

  add(path: string, finding: ScanFinding, requiredFile?: string): void {
    const candidates = this.candidates.get(path) ?? [];
    candidates.push({ finding, requiredFile });
    this.candidates.set(path, candidates);
  }

  private regular(path: string): boolean {
    if (this.entries.get(path) !== 'file') return false;
    for (let dir = posix.dirname(path); dir !== '.'; dir = posix.dirname(dir)) {
      if (this.entries.has(dir) && this.entries.get(dir) !== 'directory') return false;
    }
    return true;
  }

  private commonJsEntry(path: string): boolean {
    if (path.endsWith('.cjs')) return true;
    if (!path.endsWith('.js')) return false;
    for (let dir = posix.dirname(path); dir !== '.'; dir = posix.dirname(dir)) {
      const manifest = posix.join(dir, 'package.json');
      if (this.entries.has(manifest)) return this.regular(manifest) && this.commonJs.get(manifest) === true;
    }
    return false;
  }

  *findings(): Generator<ScanFinding> {
    if (this.ambiguousRoot || !this.root || !this.regular(posix.join(this.root, 'package.json'))) return;
    for (const hook of this.hooks) {
      if (!this.regular(hook) || !this.commonJsEntry(hook)) continue;
      for (const { finding, requiredFile } of this.candidates.get(hook) ?? []) {
        if (!requiredFile || this.regular(requiredFile)) yield finding;
      }
    }
  }
}
