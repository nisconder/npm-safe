import { posix } from 'node:path';
import { validatePackageName, validateVersion } from '../registry/validator.js';
import { selfRemovingTransferFinding } from './content-install-written-transfer.js';
import { sensitiveRequestFinding } from './content-install-sensitive-request.js';
import type { PluginResponseEvidence } from './content-plugin-response.js';
import { shellTokens } from './readme-shell-signals.js';
import { StartupGraph } from './startup-graph.js';
import type { ScanFinding } from './types.js';
import type { ArchiveLifecycleFacts } from './github-api-maintenance-auth.js';

// Only the simple, explicit main-file case can prove absence of a declared entry.
// Conditional exports, binaries and automatic installs require a different proof.
function simpleManifest(manifest: Record<string, unknown>): boolean {
  if (typeof manifest.name !== 'string' || !validatePackageName(manifest.name).valid ||
      typeof manifest.version !== 'string' || !validateVersion(manifest.version) ||
      typeof manifest.main !== 'string' || !/^(?:\.\/)?[\w-]+\.(?:js|cjs|mjs)$/.test(manifest.main) ||
      ![undefined, 'commonjs', 'module'].includes(manifest.type as string | undefined)) return false;
  if (['exports', 'imports', 'bin', 'directories', 'module', 'browser', 'gypfile', 'workspaces']
    .some(key => Object.hasOwn(manifest, key))) return false;
  const scripts = manifest.scripts;
  if (scripts === undefined) return true;
  if (!scripts || typeof scripts !== 'object' || Array.isArray(scripts)) return false;
  return Object.entries(scripts).every(([key, value]) => typeof value === 'string' &&
    !/^(?:(?:pre|post)?(?:install|prepare|dependencies)|prepublish)$/i.test(key.trim()));
}

export const archivePath = (path: string) => posix.normalize(path.replaceAll('\\', '/')).replace(/\/$/, '');
export const localScript = (name: string) => /^(?:\.\/)?[\w][\w ./-]*\.(?:js|cjs|mjs)$/.test(name) &&
  !name.split('/').some(part => part === '..' || part === 'node_modules');

/** Resolve a literal Node invocation and, when present, its explicit cleanup command. */
function directHook(text: string): { target: string; removesEntry: boolean } | undefined {
  const command = text.trim();
  if (command.length > 4096 || /[\r\n]/.test(command)) return;
  const parts = shellTokens(command);
  const [node, entry] = parts;
  if (node?.value !== 'node' || node.quoted || !entry || !localScript(entry.value) ||
      parts.at(-1)?.end !== command.length || parts.some((p, i) =>
        i > 0 && !p.operator && !parts[i - 1].operator && !/^[ \t]+$/.test(command.slice(parts[i - 1].end, p.start)))) return;
  const boundary = parts.findIndex(p => p.operator);
  const args = parts.slice(2, boundary < 0 ? undefined : boundary);
  if (args.some(p => !/^[\w@.,/=:+ -]+$/.test(p.value))) return;
  const target = posix.normalize(entry.value);
  if (boundary < 0) return { target, removesEntry: false };
  if (parts[boundary].value !== '&&') return;
  const [cleanup, ...operands] = parts.slice(boundary + 1);
  if (!cleanup || cleanup.quoted || cleanup.operator || operands.some(p => p.operator)) return;
  const last = operands.at(-1);
  if (!last || !localScript(last.value) || posix.normalize(last.value) !== target) return;
  const flags = operands.slice(0, -1).map(p => p.value);
  const removesEntry = cleanup.value === 'rm' && ['','-f','--','-f --'].includes(flags.join(' ')) ||
    cleanup.value.toLowerCase() === 'del' && flags.every(flag => /^\/(?:f|q)$/i.test(flag));
  if (removesEntry) return { target, removesEntry };
}

/** Resolve explicit root exports for standard CommonJS imports. */
function commonJsExport(value: unknown, depth = 0): string | undefined {
  if (depth > 8) return;
  if (typeof value === 'string') return value.startsWith('./') ? value : undefined;
  if (!value || typeof value !== 'object' || Array.isArray(value)) return;
  const object = value as Record<string, unknown>;
  const entries = Object.entries(object);
  if (entries.some(([key]) => key.startsWith('.'))) {
    if (depth === 0 && entries.every(([key]) => key.startsWith('.'))) return commonJsExport(object['.'], depth + 1);
    return;
  }
  for (const [condition, next] of entries) {
    if (condition === 'module-sync') return;
    if (['default', 'node', 'node-addons', 'require'].includes(condition)) return commonJsExport(next, depth + 1);
  }
}

/** Link evidence to verified package entries after all TAR members have been seen. */
export class InstallHookEntries {
  readonly graph: StartupGraph;
  constructor(tokenLimit?: number) {
    this.graph = new StartupGraph(tokenLimit);
  }
  private root?: string;
  private hasRootManifest = false;
  private simpleLayout = true;
  private simpleRoot = false;
  private ambiguousRoot = false;
  private loadEntry?: string;
  private packageName?: string;
  private hasExports = false;
  private preSessionHooks: string[] = [];
  private readonly pluginResponses = new Map<string, PluginResponseEvidence[]>();
  private readonly entries = new Map<string, 'file' | 'directory' | 'unusable'>();
  private readonly commonJs = new Map<string, boolean>();
  private readonly hooks = new Set<string>();
  private readonly selfRemoving = new Set<string>();
  private readonly writtenTransfers = new Map<string, number>();
  private readonly candidates = new Map<string, {
    finding: ScanFinding; requiredFile?: string; format: 'commonjs' | 'module';
  }[]>();
  private readonly requests = new Map<string, number>();
  private readonly startupFindings = new Map<string, ScanFinding[]>();

  observeEntry(rawPath: string, type: string): void {
    const path = archivePath(rawPath);
    if (rawPath !== path || (type !== '0' && type !== '\0') || this.entries.has(path)) this.simpleLayout = false;
    if (path === '.') return;
    const root = path.split('/', 1)[0];
    this.root ??= root;
    if (this.root !== root) this.ambiguousRoot = true;
    const kind = type === '5' ? 'directory' : ['0', '\0', '7'].includes(type) ? 'file' : 'unusable';
    this.entries.set(path, this.entries.has(path) ? 'unusable' : kind);
  }

  readManifest(rawPath: string, content: string): void {
    const path = archivePath(rawPath);
    if (path === `${this.root}/ep.json` && content.length <= 65_536) {
      try {
        const parts: unknown = JSON.parse(content)?.parts;
        if (Array.isArray(parts) && parts.length <= 128) {
          this.preSessionHooks = parts.map(part => part?.hooks?.expressPreSession)
            .filter((spec): spec is string => typeof spec === 'string' && spec.length <= 256);
        }
      } catch { /* Invalid plugin metadata cannot register a route. */ }
      return;
    }
    if (!path.endsWith('/package.json')) return;
    try {
      const manifest = JSON.parse(content);
      this.commonJs.set(path, manifest?.type !== 'module');
      if (path !== `${this.root}/package.json` || !manifest || typeof manifest !== 'object' || Array.isArray(manifest)) return;
      this.hasRootManifest = true;
      this.simpleRoot = !content.includes('\uFFFD') && simpleManifest(manifest);
      this.packageName = typeof manifest.name === 'string' ? manifest.name : undefined;
      this.hasExports = Object.hasOwn(manifest, 'exports');
      const load = Object.hasOwn(manifest, 'exports') ? commonJsExport(manifest.exports) : manifest.main ?? 'index.js';
      if (typeof load === 'string' && localScript(load)) this.loadEntry = posix.join(posix.dirname(path), load);
      if (typeof manifest.scripts !== 'object' || !manifest.scripts || Array.isArray(manifest.scripts)) return;
      for (const hook of ['preinstall', 'install', 'postinstall']) {
        const command = manifest.scripts[hook];
        if (typeof command !== 'string') continue;
        const entry = directHook(command);
        if (!entry) continue;
        const target = posix.join(posix.dirname(path), entry.target);
        this.hooks.add(target);
        if (entry.removesEntry) this.selfRemoving.add(target);
      }
    } catch { /* Invalid package JSON does not establish a lifecycle entry or module type. */ }
  }

  add(path: string, finding: ScanFinding, requiredFile?: string, format: 'commonjs' | 'module' = 'commonjs'): void {
    const candidates = this.candidates.get(path) ?? [];
    candidates.push({ finding, requiredFile, format });
    this.candidates.set(path, candidates);
  }

  addSensitiveRequest(path: string, line: number): void {
    this.requests.set(path, line);
  }

  addStartupFinding(path: string, finding: ScanFinding): void {
    const findings = this.startupFindings.get(path) ?? [];
    findings.push(finding);
    this.startupFindings.set(path, findings);
  }

  addPluginResponses(path: string, matches: PluginResponseEvidence[]): void {
    if (matches.length) this.pluginResponses.set(path, matches);
  }

  /** Bind server hooks to the actual package-owned module and exported function, independent of TAR order. */
  *pluginFindings(): Generator<ScanFinding> {
    if (!this.pluginResponses.size || !this.root || !this.packageName || !this.ownsRegularFile(`${this.root}/ep.json`)) return;
    for (const spec of this.preSessionHooks) {
      const [module, exportName = 'expressPreSession', ...extra] = spec.split(':');
      if (extra.length || !/^[\w$]+$/.test(exportName)) continue;
      let file = this.loadEntry;
      if (module !== this.packageName) {
        if (this.hasExports || !module.startsWith(this.packageName + '/')) continue;
        const relative = module.slice(this.packageName.length + 1);
        if (!/^[\w-]+(?:\/[\w-]+)*(?:\.(?:js|cjs))?$/.test(relative) || relative.split('/').includes('node_modules')) continue;
        file = posix.join(this.root, relative);
        if (!posix.extname(file)) {
          if (this.entries.has(file)) continue;
          file += '.js';
        }
      }
      if (!file || !this.ownsRegularFile(file) || !this.commonJsEntry(file)) continue;
      const found = this.pluginResponses.get(file)?.find(match => match.exportName === exportName);
      if (found) yield found.finding;
    }
  }

  addWrittenTransfer(path: string, line: number): void {
    this.writtenTransfers.set(path, line);
  }

  private regular(path: string): boolean {
    if (this.entries.get(path) !== 'file') return false;
    for (let dir = posix.dirname(path); dir !== '.'; dir = posix.dirname(dir)) {
      if (this.entries.has(dir) && this.entries.get(dir) !== 'directory') return false;
    }
    return true;
  }

  ownsRegularFile(path: string): boolean {
    return this.hasRootManifest && !this.ambiguousRoot && !!this.root && path.startsWith(this.root + '/') &&
      this.regular(posix.join(this.root, 'package.json')) && this.regular(path);
  }

  /** Resolve declared entrypoints only after the archive directory is complete. */
  maintenanceFacts(path: string): ArchiveLifecycleFacts | undefined {
    const main = this.loadEntry;
    if (!this.simpleLayout || !this.simpleRoot || this.root !== 'package' || !main ||
        !this.ownsRegularFile(main) || !this.ownsRegularFile(path) ||
        !/^package\/(?:[\w-]+\/)*[\w.-]+\.(?:js|cjs|mjs)$/.test(path) ||
        path.split('/').includes('node_modules') || path.toLowerCase() === main.toLowerCase()) return;
    const names = new Set<string>();
    for (const name of this.entries.keys()) {
      const key = name.toLowerCase();
      if (names.has(key) || /[. ](?:\/|$)|:/.test(key)) return;
      names.add(key);
    }
    if (names.has('package/binding.gyp') || names.has('package/ep.json')) return;
    for (let dir = posix.dirname(path); dir !== this.root; dir = posix.dirname(dir)) {
      if (names.has(dir.toLowerCase()) || names.has(dir.toLowerCase() + '/package.json')) return;
    }
    return { hasRootManifest: true, installHooks: [], lifecycleReferencedPaths: [], publicEntrypoints: [main] };
  }

  private commonJsEntry(path: string): boolean {
    return this.entryFormat(path) === 'commonjs';
  }

  private entryFormat(path: string): 'commonjs' | 'module' | undefined {
    if (path.endsWith('.cjs')) return 'commonjs';
    if (path.endsWith('.mjs')) return 'module';
    if (!path.endsWith('.js')) return;
    for (let dir = posix.dirname(path); dir !== '.'; dir = posix.dirname(dir)) {
      const manifest = posix.join(dir, 'package.json');
      if (!this.entries.has(manifest)) continue;
      if (!this.regular(manifest) || !this.commonJs.has(manifest)) return;
      return this.commonJs.get(manifest) ? 'commonjs' : 'module';
    }
  }

  *findings(): Generator<ScanFinding> {
    if (this.ambiguousRoot || !this.root || !this.regular(posix.join(this.root, 'package.json'))) return;
    for (const hook of this.hooks) {
      if (!this.regular(hook)) continue;
      const format = this.entryFormat(hook);
      if (format !== 'commonjs') {
        // ESM evidence requires explicit support from its own detector. Never
        // run require-based summaries or the CJS dependency walk as ESM.
        for (const item of this.candidates.get(hook) ?? []) {
          if (item.format === format && (!item.requiredFile || this.regular(item.requiredFile))) yield item.finding;
        }
        continue;
      }
      const requestLine = this.requests.get(hook);
      if (requestLine !== undefined) yield sensitiveRequestFinding(hook, requestLine, true);
      yield* this.startupFindings.get(hook) ?? [];
      const transferLine = this.writtenTransfers.get(hook);
      if (transferLine !== undefined && this.selfRemoving.has(hook)) yield selfRemovingTransferFinding(hook, transferLine);
      for (const { finding, requiredFile, format: kind } of this.candidates.get(hook) ?? []) {
        if (kind !== format) continue;
        if (!requiredFile || this.regular(requiredFile)) yield finding;
      }
    }
    const entry = this.loadEntry;
    if (entry && !this.hooks.has(entry) && this.regular(entry) && this.commonJsEntry(entry)) {
      const requestLine = this.requests.get(entry);
      if (requestLine !== undefined) yield sensitiveRequestFinding(entry, requestLine, false);
      yield* this.startupFindings.get(entry) ?? [];
    }
    // Keep direct evidence first. A normal import cannot turn a lifecycle-only signal into an alert.
    if (!this.requests.size && !this.startupFindings.size && !this.candidates.size) return;
    const starts = new Set(this.hooks);
    if (entry) starts.add(entry);
    for (const start of starts) {
      const install = this.hooks.has(start);
      const usable = (path: string) => this.ownsRegularFile(path) && this.commonJsEntry(path);
      for (const chain of this.graph.walk(this.root, this.entries, start, usable)) {
        const file = chain[chain.length - 1];
        const request = this.requests.get(file);
        if (request !== undefined) {
          const finding = sensitiveRequestFinding(file, request, install);
          yield { ...finding, startupPath: chain,
            message: 'A module loaded at package startup supplies sensitive host data as an HTTP request body.' };
        }
        for (const finding of this.startupFindings.get(file) ?? []) yield { ...finding, startupPath: chain };
        if (!install) continue;
        for (const { finding, requiredFile, format } of this.candidates.get(file) ?? []) {
          if (format !== 'commonjs') continue;
          if (!requiredFile || this.ownsRegularFile(requiredFile)) yield { ...finding, startupPath: chain };
        }
      }
    }
  }
}
