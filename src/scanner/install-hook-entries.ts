import { isRecord as record } from '../json.js';
import { lineAt } from './source-tokens.js';
import { posix } from 'node:path';
import { validatePackageName, validateVersion } from '../registry/validator.js';
import { selfRemovingTransferFinding } from './content-install-written-transfer.js';
import { findHookSocket } from './content-hook-socket.js';
import { findUnverifiedHttps } from './content-install-unverified-https.js';
import { childRequestsElevation, elevationFinding, installationElevation, type Elevation } from './content-install-elevation.js';
import { findJoinedWorker } from './content-install-worker.js';
import { bareExecutable, nativeInvocation, nativeLaunchFinding } from './content-native-launch.js';
import type { ExecutableFormat } from './executable-header.js';
import { clearInstallPath, directInstallEntry, localScript, platformAlias } from './install-paths.js';
import { HookSources } from './hook-sources.js';
import { EncodedHostCheck } from './content-encoded-host.js';
import { InstallCredentialWriteCheck } from './content-install-credential-write.js';
import { CompanionChannelCheck } from './content-companion-channel.js';
import { BuildEnvironmentCheck, findHookTransfer } from './content-script-transfer.js';
import { InstallProbeCheck } from './content-install-probe.js';
import { findPrivilegedInstall } from './content-privileged-install.js';
import { SESSION_RELAY_RULE, sessionClientAvailable, sessionClientShadowed } from './content-session-relay.js';
import { PROFILE_TABLE_RULE } from './content-profile-table.js';
import { sensitiveRequestFinding } from './content-install-sensitive-request.js';
import type { PluginResponseEvidence } from './content-plugin-response.js';
import type { BrowserEvidence } from './content-browser-disclosure.js';
import { shellTokens } from './readme-shell-signals.js';
import { archiveIndex, StartupGraph, implicitMain } from './startup-graph.js';
import { StartupSources, type BehaviorReport, type ManifestTransfer } from './behavior/archive.js';
import { rootExport } from './behavior/root-exports.js';
import { shellTransfer } from './behavior/shell-flow.js';
import { standalonePublication } from './behavior/publication.js';
import type { StartupPhase } from './behavior/types.js';
import type { ScanFinding } from './types.js';
import type { ArchiveLifecycleFacts } from './github-api-maintenance-auth.js';
import type { Format } from './behavior/program.js';
import { nodeCommand, type NodeCommand } from './behavior/node-command.js';
type FileEvidence = {
  browser?: BrowserEvidence; exportedOutput?: ScanFinding; privatePublication?: ScanFinding;
  request?: number; transfer?: number; plugin?: PluginResponseEvidence[]; startup?: ScanFinding[];
  install?: { finding: ScanFinding; required?: string; format: Format }[];
};
const ancestors = function* (file: string) {
  for (let dir = posix.dirname(file); dir !== '.' && dir !== '/'; dir = posix.dirname(dir)) yield dir;
};
function simpleManifest(pkg: Record<string, unknown>): boolean {
  const { name, version, main, scripts, type } = pkg;
  return typeof name === 'string' && validatePackageName(name).valid && typeof version === 'string' && validateVersion(version) &&
    typeof main === 'string' && /^(?:\.\/)?[\w-]+\.[cm]?js$/.test(main) &&
    (type === undefined || type === 'commonjs' || type === 'module') &&
    !['exports', 'imports', 'bin', 'directories', 'module', 'browser', 'gypfile', 'workspaces'].some(key => Object.hasOwn(pkg, key)) &&
    (scripts === undefined || record(scripts) && Object.entries(scripts).every(([key, value]) => typeof value === 'string' &&
      !/^(?:(?:pre|post)?(?:install|prepare|dependencies)|prepublish)$/i.test(key.trim())));
}
export const archivePath = (path: string) => posix.normalize(path.replaceAll('\\', '/')).replace(/\/$/, '');

function directHook(text: string): { target: string; removesEntry: boolean } | undefined {
  const command = text.trim();
  if (command.length > 4096 || /[\r\n]/.test(command)) return;
  const parts = shellTokens(command), [node, entry] = parts;
  if (node?.value !== 'node' || node.quoted || !entry || !localScript(entry.value) ||
      parts.at(-1)?.end !== command.length || parts.some((p, i) =>
        i > 0 && !p.operator && !parts[i - 1].operator && !/^[ \t]+$/.test(command.slice(parts[i - 1].end, p.start)))) return;
  const boundary = parts.findIndex(p => p.operator), args = parts.slice(2, boundary < 0 ? undefined : boundary);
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
function leadingNodeCommand(text: string): string | undefined {
  if (text.length > 4096 || /[\r\n]/.test(text)) return;
  const redirected = /^([ \t]*node[ \t]+[\w./-]+\.(?:js|cjs|mjs))[ \t]+(?:1?>[ \t]*\/dev\/null(?:[ \t]+2>&1)?|2>[ \t]*\/dev\/null)[ \t]*(?:$|&&|\|\||;)/.exec(text);
  if (redirected) return directHook(redirected[1])?.target;
  const boundary = shellTokens(text).find(p => p.operator);
  if (!boundary || !['&&', '||', ';'].includes(boundary.value)) return;
  return directHook(text.slice(0, boundary.start))?.target;
}

/** Link evidence only after all TAR members have been seen. */
export class InstallHookEntries {
  readonly graph: StartupGraph;
  private readonly sources: StartupSources;
  private readonly hookSources = new HookSources();
  private readonly encodedHost: EncodedHostCheck;
  private readonly credentialWrite: InstallCredentialWriteCheck;
  private readonly companion: CompanionChannelCheck;
  private readonly build: BuildEnvironmentCheck;
  private readonly probe: InstallProbeCheck;
  private readonly phases = new Map<StartupPhase, string>();
  private readonly commands = new Map<StartupPhase, NodeCommand>();
  private readonly directTransfers: ManifestTransfer[] = [];
  private readonly manifestFindings: ScanFinding[] = [];
  private readonly bins = new Set<string>();
  private readonly entries = new Map<string, 'file' | 'directory' | 'unusable'>();
  private index?: ReturnType<typeof archiveIndex>;
  private get directory() { return this.index ??= archiveIndex(this.root!, this.entries); }
  private readonly formats = new Map<string, Format>();
  private readonly hooks = new Map<string, boolean>(); // true when a direct hook also removes its own entry
  private readonly files = new Map<string, FileEvidence>();
  private sessionClient = false;
  private sessionDependency = false;
  private libraryPreinstall?: string;
  private directEntry?: string;
  private nativeEntry?: string;
  private elevation?: Elevation;
  private readonly compatibleClientScopes = new Set<string>();
  private unshadowedSessionClient?: boolean;
  private readonly meta: {
    browser?: (string | undefined)[];
    root?: string; main?: string; implicit?: string; esm?: string; name?: string; preSession?: string[]; first?: StartupPhase;
    exports?: boolean; manifest?: boolean; simple?: boolean; irregular?: boolean; ambiguous?: boolean; unsafeHookTree?: boolean;
  } = {};

  constructor(private readonly limit?: number) {
    const { encoded, credentials, launchers, helpers, builds, probes } = this.hookSources;
    this.encodedHost = new EncodedHostCheck(encoded, limit);
    this.credentialWrite = new InstallCredentialWriteCheck(credentials, limit);
    this.companion = new CompanionChannelCheck(launchers, helpers, limit);
    this.build = new BuildEnvironmentCheck(builds, limit);
    this.probe = new InstallProbeCheck(probes, limit);
    this.graph = new StartupGraph(limit);
    this.sources = new StartupSources(limit);
  }

  observeEntry(raw: string, type: string): void {
    const path = archivePath(raw), duplicate = this.entries.has(path), m = this.meta;
    if (raw !== path || !['0', '\0'].includes(type) || duplicate) {
      m.irregular = true;
      if (duplicate || raw !== path && !(type === '5' && raw === path + '/')) m.unsafeHookTree = true;
    }
    if (path === '.') return;
    const root = path.split('/', 1)[0];
    m.root ??= root;
    if (root !== m.root) m.ambiguous = true;
    const kind = type === '5' ? 'directory' : ['0', '\0', '7'].includes(type) ? 'file' : 'unusable';
    this.entries.set(path, duplicate ? 'unusable' : kind);
    this.index = undefined;
  }

  readManifest(raw: string, content: string): void {
    const path = archivePath(raw), m = this.meta, plugin = path === m.root + '/ep.json' && content.length <= 65536;
    if (raw === path) this.sources.observeConfig(path, content);
    if (!plugin && !path.endsWith('/package.json')) return;
    let pkg: unknown;
    try { pkg = JSON.parse(content); } catch { return; }
    if (plugin) {
      const parts = record(pkg) && pkg.parts;
      if (Array.isArray(parts) && parts.length <= 128) m.preSession = parts.map(p => p?.hooks?.expressPreSession)
        .filter((x): x is string => typeof x === 'string' && x.length <= 256);
      return;
    }
    this.formats.set(path, record(pkg) && pkg.type === 'module' ? 'module' : 'commonjs');
    if (!record(pkg)) return;
    if (path !== m.root + '/package.json') {
      if (raw === path && !content.includes('\uFFFD') && sessionClientAvailable(pkg))
        this.compatibleClientScopes.add(path);
      return;
    }
    const local = (v: unknown) => typeof v === 'string' && localScript(v) ? posix.join(posix.dirname(path), v) : undefined;
    m.manifest = true;
    this.sessionClient = sessionClientAvailable(pkg);
    this.sessionDependency = record(pkg.dependencies) && Object.hasOwn(pkg.dependencies, 'node-fetch');
    m.simple = !content.includes('\uFFFD') && simpleManifest(pkg);
    m.name = typeof pkg.name === 'string' ? pkg.name : undefined;
    m.exports = Object.hasOwn(pkg, 'exports');
    m.main = local(m.exports ? rootExport(pkg.exports, 'require') : pkg.main ?? 'index.js');
    m.implicit = !m.exports && !m.main && typeof pkg.main === 'string' ? pkg.main : undefined;
    if (m.exports) m.esm = local(rootExport(pkg.exports, 'import'));
    // An explicit browser map may replace or disable the entry. Leave aliases
    // unresolved. Do not fall back to Node when a browser choice is blocked.
    if (m.exports) {
      m.browser = Object.hasOwn(pkg, 'browser') ? [] : [
        local(rootExport(pkg.exports, 'require', 'browser')), local(rootExport(pkg.exports, 'import', 'browser')),
      ];
    } else if (Object.hasOwn(pkg, 'browser')) m.browser = [local(pkg.browser)];
    else if (Object.hasOwn(pkg, 'module')) m.browser = [local(pkg.module)];
    for (const v of record(pkg.bin) ? Object.values(pkg.bin) : [pkg.bin]) {
      if (this.bins.size >= 8) break;
      const bin = typeof v === 'string' && v.length <= 512 && local(v);
      if (bin) this.bins.add(bin);
    }
    if (!record(pkg.scripts)) return;
    this.build.read(pkg.scripts, posix.dirname(path));
    const pre = pkg.scripts.preinstall;
    if (typeof pre === 'string' && pre.length <= 512 && m.main && !m.exports &&
        (!Object.hasOwn(pkg, 'directories') || record(pkg.directories) && !Object.hasOwn(pkg.directories, 'bin')) &&
        !['os', 'cpu', 'libc', 'bin', 'gypfile', 'browser', 'module'].some(k => Object.hasOwn(pkg, k))) {
      const target = /^[ \t]*node[ \t]+((?:\.\/)?(?:[\w-]+\/)*[\w][\w.-]*\.c?js)[ \t]*$/.exec(pre)?.[1];
      if (target && !target.startsWith('-') && local(target) === m.main) this.libraryPreinstall = m.main;
    }
    let first = true;
    for (const phase of ['preinstall', 'install', 'postinstall'] as const) {
      const cmd = pkg.scripts[phase];
      if (typeof cmd !== 'string') continue;
      const hook = directHook(cmd), relative = hook?.target ?? leadingNodeCommand(cmd);
      const invocation = nodeCommand(cmd,posix.dirname(path));
      if (first && hook) m.first = phase; // earlier hooks can replace configuration
      if (first) {
        this.nativeEntry = bareExecutable(cmd);
        if (pkg.type === undefined || pkg.type === 'commonjs' || pkg.type === 'module') {
          this.directEntry = directInstallEntry(cmd, posix.dirname(path));
          this.elevation = installationElevation(cmd, phase, path, content, pkg, this.limit);
        }
        this.encodedHost.install(cmd, posix.dirname(path));
        this.credentialWrite.install(cmd, posix.dirname(path), pkg);
        this.probe.install(cmd, posix.dirname(path), pkg);
      }
      first = false;
      if (relative || invocation) {
        const target = invocation?.file ?? posix.join(posix.dirname(path), relative!);
        this.phases.set(phase, target);
        if (invocation) this.commands.set(phase,invocation);
        if (hook) this.hooks.set(target, hook.removesEntry || !!this.hooks.get(target));
      } else {
        const flow = shellTransfer(cmd);
        if (!flow && (cmd.length > 1024 || !/\/dev\/tcp\/|^\s*(?:ping|pwd)\b/i.test(cmd))) continue;
        const encoded = JSON.stringify(cmd), at = content.indexOf(encoded);
        const line = at >= 0 && at === content.lastIndexOf(encoded) ? lineAt(content, at) : 1;
        if (flow) this.directTransfers.push({ phase, line, flow });
        else {
          const finding = findHookSocket(cmd, path, line) ?? findHookTransfer(cmd, path, line);
          if (finding) this.manifestFindings.push(finding);
        }
      }
    }
  }

  observeHookSource(path: string, content: string) { this.hookSources.observe(path, content); }

  observeSource(path: string, content: string): void {
    this.graph.observe(path, content);
    this.sources.observe(path, content);
  }

  private get main() {
    const { main, implicit } = this.meta;
    return main ?? (implicit && this.root ? implicitMain(implicit, this.directory) : undefined);
  }
  private get root() {
    const { root, manifest, ambiguous } = this.meta;
    return root && manifest && !ambiguous && this.regular(root + '/package.json') ? root : undefined;
  }
  private regular(path: string): boolean {
    if (this.entries.get(path) !== 'file') return false;
    for (const dir of ancestors(path)) if (this.entries.has(dir) && this.entries.get(dir) !== 'directory') return false;
    return true;
  }
  ownsRegularFile(path: string): boolean {
    const root = this.root;
    return !!root && path.startsWith(root + '/') && this.regular(path);
  }
  // A nearer manifest can resolve a bare name through its own exports, even
  // when the entry is explicitly .cjs and the root declares the dependency.
  private rootDependencyScope(path: string, compatible?: ReadonlySet<string>): boolean {
    const { prefix, names } = this.directory;
    if (!path.startsWith(prefix)) return false;
    for (const dir of ancestors(path.slice(prefix.length))) {
      const file = dir + '/package.json';
      if (names.has(file.toLowerCase()) && (!compatible?.has(prefix + file) || !this.regular(prefix + file))) return false;
    }
    return true;
  }
  private format(path: string): Format | undefined {
    if (path.endsWith('.cjs')) return 'commonjs';
    if (path.endsWith('.mjs')) return 'module';
    if (!path.endsWith('.js')) return;
    for (const dir of ancestors(path)) {
      const manifest = dir + '/package.json';
      if (this.entries.has(manifest)) return this.regular(manifest) ? this.formats.get(manifest) : undefined;
    }
  }

  analyzeBehavior(): BehaviorReport | undefined {
    const { root, main } = this, { esm, first } = this.meta;
    if (!root) return;
    const starts = [...this.phases], seen = new Set(this.phases.values()), modes = new Map<string, 'import' | 'require'>();
    const format = (file: string) => this.ownsRegularFile(file) ? this.format(file) : undefined;
    // Loading a library and running the same file as a command can take
    // opposite branches of require.main === module. Only deduplicate commands.
    if (main && format(main)) starts.push(['module', main]);
    for (const file of this.bins) if (!seen.has(file) && format(file)) starts.push(['bin', file]);
    if (this.meta.exports && esm !== main) {
      if (main) modes.set(main, 'require');
      // A distinct import can share a file with a command or hook. Preserve its original priority.
      if (esm && format(esm)) { starts.push(['module', esm]); modes.set(esm, 'import'); }
    }
    if (starts.length || this.directTransfers.length) return this.sources.analyze(root, this.entries, starts, format,
      this.directTransfers, first === 'postinstall' && this.entries.has(root + '/binding.gyp') ? undefined : first, modes,
      this.directory, this.commands);
  }

  private evidence(file: string) {
    if (!this.files.has(file)) this.files.set(file, {});
    return this.files.get(file)!;
  }
  add(file: string, finding?: ScanFinding, required?: string, format: Format = 'commonjs') {
    if (finding) (this.evidence(file).install ??= []).push({ finding, required, format });
  }
  addTransfer(file: string, transfer?: number, request?: number) {
    if (transfer !== undefined) this.evidence(file).transfer = transfer;
    if (request !== undefined) this.evidence(file).request = request;
  }
  addStartupFinding(file: string, f?: ScanFinding) { if (f) (this.evidence(file).startup ??= []).push(f); }
  addBrowserFinding(file: string, f?: BrowserEvidence) { if (f) this.evidence(file).browser = f; }
  addExportOutput(file: string, f?: ScanFinding) { if (f) this.evidence(file).exportedOutput = f; }
  addPrivatePublication(file: string, f?: ScanFinding) { if (f) this.evidence(file).privatePublication = f; }
  addPluginResponses(file: string, matches?: PluginResponseEvidence[]) {
    if (matches?.length) this.evidence(file).plugin = matches;
  }

  *pluginFindings(): Generator<ScanFinding> {
    const { name, preSession } = this.meta, { root, main } = this;
    if (!root || !name || !preSession || !this.ownsRegularFile(root + '/ep.json')) return;
    for (const spec of preSession) {
      const [module, exportName = 'expressPreSession', ...extra] = spec.split(':');
      if (extra.length || !/^[\w$]+$/.test(exportName)) continue;
      let file = main;
      if (module !== name) {
        if (this.meta.exports || !module.startsWith(name + '/')) continue;
        const relative = module.slice(name.length + 1);
        if (!/^[\w-]+(?:\/[\w-]+)*(?:\.(?:js|cjs))?$/.test(relative) || relative.split('/').includes('node_modules')) continue;
        file = posix.join(root, relative);
        if (!posix.extname(file)) {
          if (this.entries.has(file)) continue;
          file += '.js';
        }
      }
      if (!file || !this.ownsRegularFile(file) || this.format(file) !== 'commonjs') continue;
      const found = this.files.get(file)?.plugin?.find(match => match.exportName === exportName);
      if (found) yield found.finding;
    }
  }

  maintenanceFacts(path: string): ArchiveLifecycleFacts | undefined {
    const { main, irregular, simple } = this.meta;
    if (irregular || !simple || this.root !== 'package' || !main ||
        !this.ownsRegularFile(main) || !this.ownsRegularFile(path) || path.toLowerCase() === main.toLowerCase() ||
        !/^package\/(?:[\w-]+\/)*[\w.-]+\.(?:js|cjs|mjs)$/.test(path) || path.split('/').includes('node_modules')) return;
    const { names, unique } = this.directory;
    if (!unique || names.has('binding.gyp') || names.has('ep.json')) return;
    for (const name of names.keys()) if (platformAlias(name)) return;
    for (const dir of ancestors(path.slice(this.directory.prefix.length).toLowerCase())) {
      if (names.has(dir) || names.has(dir + '/package.json')) return;
    }
    return { hasRootManifest: true, installHooks: [], lifecycleReferencedPaths: [], publicEntrypoints: [main] };
  }

  standalonePublication(): ScanFinding | undefined {
    if (!this.files.size || !this.root || !this.directory.unique) return;
    for (const [path, { startup }] of this.files) {
      const proof = startup?.find(f => f.publication?.nameSource === 'randomized');
      if (proof && posix.dirname(path) === this.root && this.ownsRegularFile(path) && this.format(path) === 'commonjs')
        return standalonePublication(proof);
    }
  }

  private *forEntry(file: string, install: boolean, linked: boolean): Generator<ScanFinding> {
    const evidence = this.files.get(file);
    if (!evidence || !this.regular(file)) return;
    const { request, transfer, startup } = evidence, format = this.format(file);
    if (format === 'commonjs') {
      if (request !== undefined) {
        const f = sensitiveRequestFinding(file, request, install);
        yield linked ? { ...f, message: 'A module loaded at package startup supplies sensitive host data as an HTTP request body.' } : f;
      }
      for (const item of startup ?? []) {
        if (item.ruleId === SESSION_RELAY_RULE.id || item.ruleId === PROFILE_TABLE_RULE.id) {
          if (item.ruleId === PROFILE_TABLE_RULE.id && !this.sessionDependency) continue;
          if (!this.rootDependencyScope(file, this.compatibleClientScopes)) continue;
          this.unshadowedSessionClient ??= this.sessionClient && !this.meta.irregular && this.directory.safe &&
            !sessionClientShadowed(this.directory.names);
          if (!this.unshadowedSessionClient) continue;
        }
        yield item;
      }
      if (!linked && install && transfer !== undefined && this.hooks.get(file)) yield selfRemovingTransferFinding(file, transfer);
    }
    // Only detectors that explicitly support ESM may use it. Imports cannot activate install-only evidence.
    if (install) for (const item of evidence.install ?? []) {
      if (item.format !== format) continue;
      if (!item.required || (linked ? this.ownsRegularFile(item.required) : this.regular(item.required))) yield item.finding;
    }
  }

  private unambiguousInstallTarget(file: string): boolean {
    return !this.meta.unsafeHookTree && this.ownsRegularFile(file) && this.directory.unique &&
      !this.directory.names.has('binding.gyp') && clearInstallPath(file, this.directory, this.entries);
  }

  private nativeLaunch(files: ReadonlyMap<string, ExecutableFormat>) {
    const root = this.root;
    if (!root || !this.directory.safe || this.meta.irregular) return;
    const script = this.directEntry;
    let file = root + '/package.json', target = this.nativeEntry, line: number | undefined;
    if (script) {
      const source = this.sources.retainedScript(script);
      if (!source || source.length > 16384 || source.includes('\uFFFD') || this.format(script) !== 'commonjs' ||
          !this.unambiguousInstallTarget(script) || !this.rootDependencyScope(script)) return;
      const launch = nativeInvocation(source, this.limit);
      if (!launch) return;
      file = script;
      target = launch.path;
      line = launch.line;
    }
    if (!target) return;
    const path = root + '/' + target, format = files.get(path);
    if (format && this.unambiguousInstallTarget(path)) return nativeLaunchFinding(file, path, format, line);
  }

  *directInstallFindings(nativeFiles?: ReadonlyMap<string, ExecutableFormat>): Generator<ScanFinding> {
    const launch = nativeFiles?.size && this.nativeLaunch(nativeFiles);
    if (launch) yield launch;
    const elevation = this.elevation;
    if (elevation && this.unambiguousInstallTarget(elevation.target) && this.directory.safe) {
      const path = elevation.target;
      if (elevation.subpackage) {
        const child = this.sources.retainedConfig(path);
        const relative = path.slice(this.directory.prefix.length);
        if (child && !this.directory.names.has(posix.dirname(relative).toLowerCase() + '/binding.gyp') &&
            childRequestsElevation(child, this.limit)) yield elevationFinding(elevation);
      } else if (this.format(path) && this.rootDependencyScope(path)) yield elevationFinding(elevation);
    }
    const file = this.directEntry, source = file && this.sources.retainedScript(file);
    if (!file || !source || source.length > 16384 || !source.includes('rejectUnauthorized') && !source.includes('unref') ||
        source.includes('\uFFFD') || this.format(file) !== 'commonjs' || !this.unambiguousInstallTarget(file) ||
        !this.rootDependencyScope(file)) return;
    if (this.directory.safe && source.includes('rejectUnauthorized')) {
      const https = findUnverifiedHttps(source, file, this.limit);
      if (https) yield https;
    }
    const worker = findJoinedWorker(source, file, this.limit);
    if (worker && this.unambiguousInstallTarget(worker.target) && this.rootDependencyScope(worker.target) &&
        this.format(worker.target)) yield worker.finding;
  }

  *findings(): Generator<ScanFinding> {
    if (!this.root) return;
    if (this.manifestFindings.length && this.directory.unique) yield* this.manifestFindings;
    const encoded = this.encodedHost.candidate && !this.meta.irregular && this.encodedHost.finding(this.directory,
      path => this.ownsRegularFile(path) && this.format(path) === 'commonjs');
    if (encoded) yield encoded;
    const write = this.credentialWrite.candidate && !this.meta.irregular && this.directory.unique &&
      this.credentialWrite.finding(path => this.ownsRegularFile(path) && this.format(path) === 'commonjs' &&
        this.rootDependencyScope(path), this.directory.names);
    if (write) yield write;
    const probe = this.probe.candidate && !this.meta.irregular && this.directory.unique &&
      this.probe.finding(path => this.ownsRegularFile(path) && this.format(path) === 'commonjs');
    if (probe) yield probe;
    const lib = this.libraryPreinstall;
    if (lib && !this.meta.irregular && this.directory.safe && this.ownsRegularFile(lib) &&
        !this.directory.names.has('binding.gyp') && this.format(lib) === 'commonjs') {
      const source = this.hookSources.privileged.get(lib);
      const finding = source && findPrivilegedInstall(source, lib, this.limit);
      if (finding) yield finding;
    }
    const build = !this.meta.irregular && this.build.finding(path => this.ownsRegularFile(path) && this.directory.unique);
    if (build) yield build;
    const entry = this.companion.candidate && !this.meta.irregular && this.main;
    const companion = entry && this.ownsRegularFile(entry) && this.format(entry) === 'commonjs' && this.directory.unique &&
      this.companion.finding(entry, path => this.ownsRegularFile(path), this.directory.names);
    if (companion) yield companion;
    if (!this.files.size) return;
    const starts = new Set(this.hooks.keys()), main = this.main;
    if (!this.meta.irregular) for (const [path, evidence] of this.files) {
      if (evidence.privatePublication && posix.dirname(path) === this.root && this.directory.unique &&
          this.ownsRegularFile(path) && this.format(path) === 'commonjs') yield evidence.privatePublication;
    }
    // Browser globals only have meaning at an actual library entry. Do not promote
    // a fixture, a Node-only bin or an installation hook to a browser source.
    const browserEntries = new Set(this.meta.browser ?? [main]);
    for (const file of new Set([main, this.meta.esm, ...browserEntries])) {
      if (!file) continue;
      const evidence = this.files.get(file);
      if (!evidence?.browser && !evidence?.exportedOutput) continue;
      const format = this.ownsRegularFile(file) && this.format(file);
      if (!format || !this.directory.unique) continue;
      if (evidence.browser && browserEntries.has(file) && this.directory.safe &&
          (!evidence.browser.requiresModule || format === 'module')) yield evidence.browser.finding;
      if (evidence.exportedOutput && format === 'commonjs' && (file === main || file === this.meta.esm))
        yield evidence.exportedOutput;
    }
    if (main) starts.add(main);
    for (const file of starts) yield* this.forEntry(file, this.hooks.has(file), false);
    const usable = (path: string) => this.ownsRegularFile(path) && this.format(path) === 'commonjs';
    for (const start of starts) for (const chain of this.graph.walk(this.directory, start, usable)) {
      for (const f of this.forEntry(chain.at(-1)!, this.hooks.has(start), true)) yield { ...f, startupPath: chain };
    }
  }
}
