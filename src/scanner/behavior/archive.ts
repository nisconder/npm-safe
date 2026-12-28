import { posix } from 'node:path';
import { archiveIndex, resolveLocalRequire } from '../startup-graph.js';
import type { ScanFinding } from '../types.js';
import { StartupInterpreter } from './interpreter.js';
import { StartupEvidence } from './policy.js';
import { ResponseChecks } from './response-checks.js';
import { AnalysisLimit, MAX_FILE, Programs, type Format } from './program.js';
import type { ShellFlow } from './shell-flow.js';
import type { StartupAnalysis, StartupPhase } from './types.js';
import type { NodeCommand } from './node-command.js';

export interface BehaviorReport { summary: StartupAnalysis; findings: Iterable<ScanFinding> }
export type ManifestTransfer = Readonly<{ phase: StartupPhase; line: number; flow: ShellFlow }>;

/** Keep bounded source views, not ASTs for the whole tarball. Resolve against the finished
 * directory so an entry cannot be trusted before a duplicate or a link is discovered. */
export class StartupSources {
  private readonly files = new Map<string, string>();
  private readonly configs = new Map<string, string>();
  private configSpace = 512 * 1024;
  private readonly oversized = new Set<string>();
  private retained = 0;
  private browserSource = false;

  constructor(private readonly tokenLimit?: number) {}

  // Only consult retained source after the caller has verified archive ownership.
  retainedScript(path: string): string | undefined { return this.files.get(path); }
  retainedConfig(path: string): string | undefined { return this.configs.get(path); }

  observeConfig(path: string, text: string): void {
    if (this.configs.size >= 64 || text.length > 65_536 || text.length > this.configSpace ||
        text.includes('\uFFFD') || !path.endsWith('.json')) return;
    this.configSpace -= text.length;
    this.configs.set(path, text);
  }

  observe(path: string, text: string): void {
    if (!/\.[cm]?js$/.test(path)) return;
    this.browserSource ||= text.includes('cookie');
    if (text.length > MAX_FILE || this.retained + text.length > 8 * 1024 * 1024) {
      this.oversized.add(path);
      return;
    }
    this.retained += text.length;
    this.files.set(path, text);
  }

  analyze(root: string, directory: ReadonlyMap<string, string>, entries: readonly (readonly [StartupPhase, string])[],
    formatOf: (file: string) => Format | undefined, scripts: readonly ManifestTransfer[] = [],
    configPhase?: StartupPhase, modes?: ReadonlyMap<string, 'import' | 'require'>,
    { prefix, files, ambiguous, safe, protocolTree } = archiveIndex(root, directory),
    commands?: ReadonlyMap<StartupPhase, NodeCommand>): BehaviorReport {
    const conflict = ambiguous('package.json');
    const format = (file: string) => {
      const relative = file.slice(prefix.length);
      if (!file.startsWith(prefix) || relative.length > 512 || ambiguous(relative) || conflict) return;
      return formatOf(file);
    };
    const programs = new Programs({
      // An unquoted HTTP query delimiter can expand only under a directory
      // named for the scheme. Never rely on its absence in an ambiguous TAR.
      allowInstallAddress: safe && !protocolTree,
      readConfig: relative => {
        if (!configPhase || conflict || ambiguous(relative) || directory.get(prefix + relative) !== 'file') return;
        for (let dir = posix.dirname(relative); dir !== '.'; dir = posix.dirname(dir)) {
          const type = directory.get(prefix + dir);
          if (ambiguous(dir) || type && type !== 'directory') return;
        }
        return this.configs.get(prefix + relative);
      },
      read: file => {
        const kind = format(file);
        if (!kind) return;
        if (this.oversized.has(file)) throw new AnalysisLimit();
        const text = this.files.get(file);
        return text === undefined ? undefined : { text, format: kind };
      },
      resolve: (file, spec, kind = 'commonjs') => {
        const from = file.slice(prefix.length);
        let rel: string | undefined;
        if (kind === 'module') {
          if (spec.length > 512 || !/^\.\.?\/[\w@./-]+\.[cm]?js$/.test(spec) ||
              /(?:^|\/)node_modules(?:\/|$)/i.test(spec) || spec.includes('//')) return;
          rel = posix.join(posix.dirname(from), spec);
          if (rel.startsWith('../') || !files.has(rel)) return;
        } else rel = resolveLocalRequire(from, spec, files, ambiguous, true);
        if (!rel) return;
        for (let dir = posix.dirname(rel); dir !== '.'; dir = posix.dirname(dir)) if (ambiguous(dir)) return;
        const actual = format(prefix + rel);
        // A .js file without an explicit module scope may depend on runtime syntax detection.
        if (actual === kind || kind === 'module' && actual === 'commonjs' && rel.endsWith('.cjs')) return prefix + rel;
      },
    }, this.tokenLimit);
    const evidence = new StartupEvidence(modes), filePath = prefix + 'package.json', direct = conflict ? [] : scripts;
    for (const { phase, line, flow } of direct) evidence.recordShell(phase, [filePath], { filePath, line }, flow);
    // Give the original entries and guard replays priority over a distinct import.
    const isImport = ([phase, file]: typeof entries[number]) => phase === 'module' && modes?.get(file) === 'import';
    const defaults: (()=>void)[] = [];
    const statusChecks: (()=>void)[] = [];
    const inspect = (batch: typeof entries) => {
      const branches = batch.flatMap(([phase,file]) => {
        const mode = phase === configPhase ? 'installer' : 'ordinary', cmd = commands?.get(phase);
        const main = new StartupInterpreter(phase,programs,evidence,undefined,mode);
        const result = main.run(file,cmd), site = main.defaultSite;
        for (let i=0; i<main.checks.count && statusChecks.length<4; i++) statusChecks.push(()=>{
          const isolated = new StartupEvidence(), checks = new ResponseChecks(i);
          new StartupInterpreter(phase,programs,isolated,undefined,mode,checks).run(file,cmd);
          checks.collect(isolated,evidence);
        });
        if (site) defaults.push(()=>{
          const isolated = new StartupEvidence();
          new StartupInterpreter(phase,programs,isolated,undefined,mode,site).run(file,cmd);
          for (const review of isolated.reviews) if (review.fallback) evidence.review(review);
        });
        return result.map(target => ({phase,file,target}));
      });
      branches.sort((a, b) => Number(a.target.file) - Number(b.target.file));
      for (const { phase, file, target } of branches)
        new StartupInterpreter(phase, programs, evidence, target).run(file,commands?.get(phase));
      if (programs.browserHint || this.browserSource) for (const [phase, file] of batch)
        if (phase === 'module') StartupInterpreter.inspectBrowser(file, programs, evidence);
    };
    inspect(entries.filter(entry => !isImport(entry)));
    inspect(entries.filter(isImport));
    // One environment-dependent URL per hook. The ordinary analyses run
    // first and retain the full budget. No replay finding or activity escapes.
    for (const replay of defaults) replay();
    // Share the remaining package budget. Ordinary findings always win.
    for (const replay of statusChecks) replay();
    return { findings: evidence.findings.values(),
      summary: { entries: entries.length + direct.length, parsedFiles: programs.parsedFiles,
        deferredRuntimePaths: evidence.deferred.size, reviews: evidence.reviews,
        activities: [...evidence.activities.values()] } };
  }
}
