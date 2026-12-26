import { asRecord as object, stringEntries as scripts } from '../json.js';
import { createHash } from 'node:crypto';
import { validateVersion } from '../registry/validator.js';
import { FindingCategory as Category, Severity, type ScanFinding, type ScanRule,
  type StaticScanReport, type ContentScanSummary } from './types.js';
import type { RuleConfigManager } from './rule-config.js';
import { classifySecurity } from './security-policy.js';
import { SOURCE_REFERENCE_REVISION } from './content-source-reference.js';
import { SDK_REFERENCE_REVISION } from './content-sdk-subscription.js';
import { REPORTED_SESSION_REVISION } from './content-reported-session.js';
import { findEncodedShell } from './readme-shell-signals.js';
import { findExecutableLinks } from './readme-url-signals.js';
import { isUnverifiedDependencySource, MUTABLE_GIT_DEPENDENCY, REMOTE_ARCHIVE_DEPENDENCY,
  runtimeDependencySources } from '../dependency-sources.js';

// Bump whenever scanner semantics, helper implementations or limits change.
export const SCANNER_CACHE_VERSION = '66';
const weight: Record<Severity, number> = { critical: 25, high: 15, medium: 8, low: 3 };
const popularNames = [
  'express', 'lodash', 'react', 'axios', 'chalk', 'commander', 'debug', 'request', 'moment', 'vue',
  'angular', 'webpack', 'typescript', 'jest', 'eslint', 'fs-extra', 'dotenv', 'yargs', 'ramda', 'underscore',
];
const metadata = new Set([
  '_from', '_id', '_nodeVersion', '_npmVersion', '_npmUser', '_npmOperationalInternal', '_resolved',
  '_shasum', '_integrity', '_location', '_phantomChildren', '_requested', '_requiredBy', '_inCache',
]);

// Callers reject candidates outside the edit budget before allocating a row.
function distance(a: string, b: string) {
  let row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 0; i < a.length; i++) {
    const next = [i + 1];
    for (let j = 0; j < b.length; j++) {
      next.push(Math.min(row[j] + Number(a[i] !== b[j]), row[j + 1] + 1, next[j] + 1));
    }
    row = next;
  }
  return row[b.length];
}

function isAdjacentSwap(name: string, reference: string): boolean {
  if (name.length !== reference.length) return false;
  let index = 0;
  while (index < name.length && name[index] === reference[index]) index++;
  return index + 1 < name.length &&
    name[index] === reference[index + 1] && name[index + 1] === reference[index] &&
    name.slice(index + 2) === reference.slice(index + 2);
}

function hasPrivateKey(text: string): boolean {
  for (const header of text.matchAll(/-----BEGIN ((?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY)-----/g)) {
    const start = header.index + header[0].length;
    const excerpt = text.slice(start, start + 512).replace(/\\r\\n|\\[nr]/g, '\n');
    const end = excerpt.indexOf('-----END ' + header[1] + '-----');
    if (end < 0) return true;
    const body = excerpt.slice(0, end).trim();
    const lines = body.split(/\s+/);
    if (!lines.every(line => /^[A-Za-z0-9+/=]*(?:\.{3}|…)$/.test(line)) ||
      body.replace(/[\s.…]/g, '').length > 32) return true;
  }
  return false;
}

function displayDependencyNames(deps: readonly { name: string }[]): string {
  const names = deps.slice(0, 5).map(({ name }) => /^[\w@./~-]{1,214}$/.test(name) ? name : '(invalid name)');
  return names.join(', ') + (deps.length > names.length ? ', …' : '');
}

type Manifest = Record<string, unknown>;
const str = (v: unknown) => typeof v === 'string' ? v : undefined;
type Evidence = Partial<Pick<ScanFinding, 'lineNumber' | 'codeSnippet' | 'severity' | 'filePath'>>;
type Emit = (message: string, recommendation: string, evidence?: Evidence) => void;
type Check = (emit: Emit, readme: string, manifest: Manifest) => void;
const implementations = new WeakMap<ScanRule['match'], Check>();

function rule(id: string, name: string, severity: Severity, category: Category, description: string, check: Check): ScanRule {
  const match: ScanRule['match'] = (readme, manifest = {}) => {
    const found: ScanFinding[] = [];
    check((message, recommendation, evidence) => {
      found.push({ ruleId: id, ruleName: name, severity, category, message, recommendation, ...evidence });
    }, readme, manifest);
    return found;
  };
  implementations.set(match, check);
  return Object.freeze({ id, name, description, severity, category, enabled: true, match });
}

export const BUILTIN_RULES: readonly ScanRule[] = Object.freeze([
  rule('install-script', 'Suspicious install script', Severity.Medium, Category.InstallScript,
    'Install-time lifecycle scripts, with escalation for remote fetch and shell execution.',
    (emit, _, pkg) => {
      for (const [hook, command] of scripts(pkg.scripts)) {
        if (!['preinstall', 'install', 'postinstall'].includes(hook)) continue;
        const title = `Lifecycle script "${hook}"`;
        const fetch = /\b(?:curl|wget)\b/.test(command);
        const ip = /\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(command);
        const pipe = /\|\s*(?:sh|bash|zsh|fish|powershell|pwsh|cmd(?:\.exe)?)\b/i.test(command);
        const exec = /\b(?:child_process|execSync|spawnSync|powershell|pwsh|cmd(?:\.exe)?\s+\/c)\b/i.test(command);
        if (fetch && (ip || pipe)) {
          emit(ip ? title + ' fetches content from a raw IP address.' : title + ' pipes downloaded content directly to a shell.',
            'Do not install until the remote payload and publisher are verified; vendor required assets instead.',
            { severity: Severity.Critical, codeSnippet: command });
        } else if (fetch || exec || /\b[A-Za-z0-9+/]{40,}={0,2}\b/.test(command)) {
          emit(title + (fetch ? ' downloads remote content during installation.' : ' uses process execution or an encoded payload.'),
            'Review the complete script and any invoked files before allowing installation.',
            { severity: Severity.High, codeSnippet: command });
        } else {
          emit(title + ' runs automatically during package installation.',
            'Inspect the script before installation and prefer packages without install-time execution.', { codeSnippet: command });
        }
      }
    }),
  rule('eval-obfuscation', 'eval/Function obfuscation', Severity.High, Category.CodeObfuscation,
    'Use of eval() or Function() with encoded (hex/unicode) string content.',
    (emit, text) => {
      if (!/\b(?:eval|Function)\s*\(/.test(text) || !/\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/.test(text)) return;
      emit('eval() or Function() used alongside hex/unicode-encoded strings, suggesting obfuscation.',
        'Avoid eval/Function; replace with static imports or JSON.parse for trusted data.',
        { lineNumber: text.split(/\r?\n/).findIndex(line => line.includes('eval')) + 1 || undefined });
    }),
  rule('base64-shell', 'Base64-encoded shell payload', Severity.High, Category.CodeObfuscation,
    'Literal base64 decoded into an interpreter or used as an encoded PowerShell command.',
    (emit, text) => {
      const signal = findEncodedShell(text);
      if (signal) emit(
        'A local README command passes literal base64 through a decoder into an interpreter, or supplies an encoded PowerShell command.',
        'Decode and inspect any base64 blobs; remove shell execution from package code.',
        { lineNumber: signal.line, codeSnippet: signal.snippet });
    }),
  rule('binary-links', 'Direct binary download links', Severity.Medium, Category.BinaryDownload,
    'README links pointing directly to executable files (.exe/.sh/.bat/.ps1).',
    (emit, text) => {
      for (const { url, line } of findExecutableLinks(text)) {
        emit('README links directly to an executable: ' + url,
          'Avoid linking to raw executables; publish to a registry or provide source.', { codeSnippet: url, lineNumber: line });
      }
    }),
  rule('typosquatting', 'Typosquatting candidate', Severity.High, Category.Typosquatting,
    'Flags close spellings of popular package names, requiring a single typo for short names.',
    (emit, _, pkg) => {
      const raw = str(pkg.name);
      if (!raw) return;
      const local = /^@[^/\s]+\/([^/\s]+)$/.exec(raw)?.[1];
      const name = (local ?? raw).toLowerCase();
      if (name.length < 3 || popularNames.includes(name)) return;
      for (const ref of popularNames) {
        const limit = Math.min(name.length, ref.length) < 5 ? 1 : 2;
        if (Math.abs(name.length - ref.length) > limit) continue;
        const edits = distance(name, ref);
        if (edits > limit && !isAdjacentSwap(name, ref)) continue;
        const message = local
          ? `The local name "${local}" in "${raw}" is within edit distance ${edits} of the unscoped package "${ref}".`
          : `Package name "${raw}" is within edit distance ${edits} of popular package "${ref}".`;
        return emit(message, `Verify this is the intended package and not a typosquat of "${ref}".`,
          { severity: local && limit === 1 && edits === 1 ? Severity.Medium : Severity.High });
      }
    }),
  rule('secret-exposure', 'Exposed secret', Severity.Critical, Category.SensitiveExposure,
    'npm tokens, AWS keys, or SSH private keys found in README or package.json.',
    (emit, readme, pkg) => {
      for (const [source, text] of [['README', readme], ['package.json', JSON.stringify(pkg)]]) {
        if (/npm_[A-Za-z0-9]{20,}/.test(text)) emit(`npm access token found in ${source}.`,
          'Rotate the token immediately and remove it from the package.');
        if (/AKIA[0-9A-Z]{16}/.test(text)) emit(`AWS access key id found in ${source}.`,
          'Rotate the AWS key immediately and remove it from the package.');
        if (hasPrivateKey(text)) emit(`SSH private key block found in ${source}.`,
          'Remove the private key and regenerate the keypair.');
      }
    }),
  rule('child-process-browser', 'child_process in browser-targeted package', Severity.High, Category.SuspiciousDep,
    'Use of child_process in a package that declares browser targeting.',
    (emit, text, pkg) => {
      const frontend = /\b(?:react|vue|angular|svelte|solid|frontend|client|browser|dom|ui)\b/i;
      if (!Object.hasOwn(pkg, 'browser') && !frontend.test(str(pkg.name) ?? '')) return;
      const child = /(?:require\s*\(\s*['"]child_process['"]\)|\bfrom\s+['"]child_process['"]\b|import\s*\(\s*['"]child_process['"]\s*\))/;
      if (child.test(text) || child.test(scripts(pkg.scripts).map(([, value]) => value).join(' '))) {
        emit('Package appears browser-targeted but references child_process, which is unavailable in browsers.',
          'Remove child_process usage from browser-targeted code paths.');
      }
    }),
  rule('suspicious-build-metadata', 'Suspicious build metadata', Severity.Low, Category.Informational,
    'Non-standard underscore-prefixed metadata fields in package.json.',
    (emit, _, pkg) => {
      for (const key of Object.keys(pkg)) {
        if (!key.startsWith('_') || metadata.has(key)) continue;
        if (key === '_hasShrinkwrap' && typeof pkg[key] === 'boolean') continue;
        emit(`Non-standard metadata field "${key}" present in package.json.`, 'Inspect the field; remove if injected by a build tool.');
      }
    }),
  rule('homograph-attack', 'Homograph attack in package name', Severity.Critical, Category.HomographAttack,
    'Non-ASCII (homograph) characters in the package name that mimic ASCII lookalikes.',
    (emit, _, pkg) => {
      const name = str(pkg.name);
      if (!name) return;
      const leaf = name.startsWith('@') ? name.split('/').pop()! : name;
      const invalid = [...leaf].filter(ch => !/[a-z0-9._-]/i.test(ch));
      if (!leaf || invalid.length) emit(
        `Package name "${name}" contains non-ASCII characters that may be homograph lookalikes: ${invalid.join(', ')}.`,
        'Verify the package name uses only ASCII characters and is the intended package.');
    }),
  rule('registry-mismatch', 'Non-standard publish registry', Severity.Medium, Category.RegistryMismatch,
    'publishConfig.registry points to a registry other than registry.npmjs.org.',
    (emit, _, pkg) => {
      const registry = str(object(pkg.publishConfig).registry);
      if (registry && !/^https:\/\/registry\.npmjs\.org\/?$/.test(registry)) {
        emit('publishConfig.registry is set to a non-standard registry: ' + registry,
          'Confirm the registry is trusted; standard npm packages use https://registry.npmjs.org/.', { codeSnippet: registry });
      }
    }),
  rule(MUTABLE_GIT_DEPENDENCY, 'Unverified Git dependency source', Severity.Low, Category.SuspiciousDep,
    'A direct runtime dependency uses a Git source without a full commit ID.',
    (emit, _, pkg) => {
      const deps = runtimeDependencySources(pkg).filter(dep => dep.git === 'unresolved');
      if (deps.length) emit(`The package declares ${deps.length} Git dependency source(s) without a full commit ID: ` +
        displayDependencyNames(deps) + '. The root archive does not verify the resolved Git revision.',
        'Inspect the dependency revision used by the installer and pin the verified full commit ID.', { filePath: 'package.json' });
    }),
  rule(REMOTE_ARCHIVE_DEPENDENCY, 'Unverified remote dependency archive', Severity.Low, Category.SuspiciousDep,
    'A direct runtime dependency refers to a separate HTTP(S) archive.',
    (emit, _, pkg) => {
      const deps = runtimeDependencySources(pkg).filter(dep => dep.remoteArchive);
      if (deps.length) emit(`The package declares ${deps.length} remote dependency archive(s): ` + displayDependencyNames(deps) +
        '. This scan has no independent integrity or content result for those archives.',
        'Verify the resolved dependency archive and its contents for this installation.', { filePath: 'package.json' });
    }),
  rule('security-holding-package', 'Security holding package', Severity.High, Category.SuspiciousDep,
    'A security prerelease identifies itself as a holding package and cites a removal notice or the npm holder repository.',
    (emit, readme, pkg) => {
      const version = str(pkg.version);
      if (!version || version.length > 80 || !/^\d+\.\d+\.\d+-security(?:\.\d+)?$/.test(version) ||
          !validateVersion(version) || str(pkg.description)?.trim().toLowerCase() !== 'security holding package') return;
      // Publisher-supplied statements cannot authenticate a takedown, identify
      // affected releases or establish executable behavior.
      const repo = str(pkg.repository) ?? str(object(pkg.repository).url) ?? '';
      const holder = /^(?:(?:git\+)?https?:\/\/github\.com\/|git@github\.com:|github:)?npm\/security-holder(?:\.git)?\/?$/i;
      const notice = readme.slice(0, 4096).replace(/\s+/g, ' ');
      if (!holder.test(repo) && !(/\bsecurity holding package\b/i.test(notice) &&
          /\bmalicious code\b/i.test(notice) && /\bremoved from (?:the )?(?:npm )?registry\b/i.test(notice))) return;
      emit('This release describes itself as a security placeholder. The notice alone cannot establish that it contains malicious code.',
        'Verify the registry notice and review previously installed versions and lockfiles before choosing a replacement.',
        { filePath: 'package.json' });
    }),
]);

export const BUILTIN_RULE_IDS: ReadonlySet<string> = new Set(BUILTIN_RULES.map(rule => rule.id));
export interface RuleDescriptor extends Omit<ScanRule, 'match'> { readonly source: 'builtin' | 'plugin' }

export class StaticAnalyzer {
  private revision = 0;
  private defaultFingerprint?: string;
  private reusableReports: boolean;
  private readonly rules: Map<string, ScanRule>;

  constructor(rules?: ScanRule[], private readonly config?: RuleConfigManager) {
    this.reusableReports = rules === undefined;
    this.rules = new Map((rules ?? BUILTIN_RULES).map(rule => [rule.id, rule]));
  }

  registerRule(rule: ScanRule): void {
    this.reusableReports = false;
    this.rules.set(rule.id, rule);
    this.revision++;
  }

  unregisterRule(ruleId: string): boolean {
    if (!this.rules.delete(ruleId)) return false;
    this.revision++;
    return true;
  }

  canReuseReports(): boolean { return this.reusableReports }

  getFingerprint(): string {
    // Only the original, frozen rules have a stable definition. Configured
    // options and third-party rules can change through external references.
    if (this.reusableReports && !this.revision && !this.config?.getConfiguredRuleIds().length)
      return this.defaultFingerprint ??= this.computeFingerprint();
    return this.computeFingerprint();
  }

  private computeFingerprint(): string {
    return createHash('sha256').update(JSON.stringify({
      version: SCANNER_CACHE_VERSION, revision: this.revision,
      sourceReferenceRevision: SOURCE_REFERENCE_REVISION,
      sdkReferenceRevision: SDK_REFERENCE_REVISION,
      reportedSessionRevision: REPORTED_SESSION_REVISION,
      rules: [...this.rules.values()].map(r => ({ ...r, match: (implementations.get(r.match) ?? r.match).toString() })),
      config: this.config?.getConfiguredRuleIds().sort().map(id => [id, this.config!.getRule(id)]),
    })).digest('hex');
  }

  listRules(): RuleDescriptor[] {
    return [...this.rules.values()].map(({ id, name, description, severity, enabled, category }) => ({
      id, name, description, severity: this.config?.getSeverityOverride(id) ?? severity, category,
      enabled: this.config?.isEnabled(id, enabled) ?? enabled, source: BUILTIN_RULE_IDS.has(id) ? 'builtin' : 'plugin',
    }));
  }

  analyze(readme: string, packageJson?: Manifest, supplementalFindings: readonly ScanFinding[] = [],
    contentScan?: ContentScanSummary): StaticScanReport {
    const findings: ScanFinding[] = [];
    let score = 100;
    const add = (item: ScanFinding, severity = item.severity) => {
      findings.push(severity === item.severity ? item : { ...item, severity });
      if (severity !== Severity.Low || !isUnverifiedDependencySource(item.ruleId)) score -= weight[severity];
    };
    for (const rule of this.rules.values()) {
      if (!(this.config?.isEnabled(rule.id, rule.enabled) ?? rule.enabled)) continue;
      const override = this.config?.getSeverityOverride(rule.id);
      for (const item of rule.match(readme, packageJson)) add(item, override);
    }
    for (const item of supplementalFindings) {
      if (this.config?.isEnabled(item.ruleId, true) !== false) add(item, this.config?.getSeverityOverride(item.ruleId));
    }
    score = Math.max(0, Math.min(100, score));
    return {
      scannerFingerprint: this.getFingerprint(), packageName: str(packageJson?.name) ?? '<unknown>',
      version: str(packageJson?.version) ?? '0.0.0', overallLevel: classifySecurity(score, findings, contentScan),
      score, findings, contentScan, scannedAt: new Date().toISOString(),
    };
  }
}
