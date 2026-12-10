/**
 * Static analysis rule engine for npm package security scanning.
 *
 * Pure regex/string analysis — no network calls, no LLM. The engine registers
 * a set of {@link ScanRule} implementations and aggregates their findings into
 * a {@link StaticScanReport} with a numeric score and overall security level.
 */

import {
  FindingCategory,
  ScanFinding,
  ScanRule,
  SecurityLevel,
  Severity,
  StaticScanReport,
  type ContentScanSummary,
} from './types.js';
import { RuleConfigManager } from './rule-config.js';
import { createHash } from 'node:crypto';
import { classifySecurity } from './security-policy.js';
import { SOURCE_REFERENCE_REVISION } from './content-source-reference.js';
import { SDK_REFERENCE_REVISION } from './content-sdk-subscription.js';
import { REPORTED_SESSION_REVISION } from './content-reported-session.js';
import { findEncodedShell } from './readme-shell-signals.js';
import { findExecutableLinks } from './readme-url-signals.js';
import { isUnverifiedDependencySource, MUTABLE_GIT_DEPENDENCY, REMOTE_ARCHIVE_DEPENDENCY, runtimeDependencySources } from '../dependency-sources.js';

// Bump whenever scanner/content semantics change, including policy and limits.
export const SCANNER_CACHE_VERSION = '23';

/** Severity weights subtracted from the base score (100) per finding. */
const SEVERITY_WEIGHT: Readonly<Record<Severity, number>> = {
  [Severity.Critical]: 25,
  [Severity.High]: 15,
  [Severity.Medium]: 8,
  [Severity.Low]: 3,
};

/** Minimum score and maximum score bounds for clamping. */
const MIN_SCORE = 0;
const MAX_SCORE = 100;

/**
 * A small inline list of popular npm package names used as a reference set for
 * typosquatting detection. This is intentionally a compact approximation of the
 * "top-1000" — a full list would require network access, which this engine
 * forbids.
 */
const POPULAR_PACKAGES: readonly string[] = [
  'express',
  'lodash',
  'react',
  'axios',
  'chalk',
  'commander',
  'debug',
  'request',
  'moment',
  'vue',
  'angular',
  'webpack',
  'typescript',
  'jest',
  'eslint',
  'fs-extra',
  'dotenv',
  'yargs',
  'ramda',
  'underscore',
];

/** Standard npm registry URL. Any other registry in publishConfig is flagged. */
const STANDARD_REGISTRY = 'https://registry.npmjs.org/';

/**
 * Compute the Levenshtein edit distance between two strings.
 *
 * Uses the classic dynamic-programming formulation with O(a*b) time and space.
 *
 * @param a - First string.
 * @param b - Second string.
 * @returns Edit distance (number of single-character insertions/deletions/substitutions).
 */
function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  if (m === 0) return n;
  if (n === 0) return m;
  // dp[i][j] = distance between a[0..i) and b[0..j)
  const dp: number[][] = Array.from({ length: m + 1 }, () =>
    new Array<number>(n + 1).fill(0),
  );
  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,
        dp[i][j - 1] + 1,
        dp[i - 1][j - 1] + cost,
      );
    }
  }
  return dp[m][n];
}

/**
 * Split README content into 1-based lines, returning the array of lines
 * (without trailing newline characters).
 *
 * @param readme - Raw README content.
 * @returns Array of lines (1-based index = array index + 1).
 */
function splitLines(readme: string): string[] {
  return readme.split(/\r?\n/);
}

/**
 * Find the 1-based line number of the first line in `readme` containing `needle`,
 * or `undefined` if not found.
 */
function findLineNumber(readme: string, needle: string): number | undefined {
  const lines = splitLines(readme);
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].includes(needle)) return i + 1;
  }
  return undefined;
}

/**
 * Safely read a string-valued field from a parsed package.json object.
 *
 * @param pkg - Parsed package.json (may be undefined).
 * @param key - Top-level key to read.
 * @returns The string value if present and a string, otherwise undefined.
 */
function readStringField(
  pkg: Record<string, unknown> | undefined,
  key: string,
): string | undefined {
  if (!pkg) return undefined;
  const value = pkg[key];
  return typeof value === 'string' ? value : undefined;
}

/**
 * Read a nested object field from a parsed package.json object.
 */
function readObjectField(
  pkg: Record<string, unknown> | undefined,
  key: string,
): Record<string, unknown> | undefined {
  if (!pkg) return undefined;
  const value = pkg[key];
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

/**
 * Read the `scripts` map from package.json as a string-keyed record of string
 * command values.
 */
function readScripts(
  pkg: Record<string, unknown> | undefined,
): Record<string, string> | undefined {
  const scripts = readObjectField(pkg, 'scripts');
  if (!scripts) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(scripts)) {
    if (typeof v === 'string') out[k] = v;
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** Matches an IPv4 address such as 192.168.1.1. */
const IPV4_PATTERN = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;

/** Matches curl or wget invocations. */
const CURL_WGET_PATTERN = /\b(?:curl|wget)\b/;

/** Matches a downloaded payload being piped directly into a command shell. */
const PIPE_TO_SHELL_PATTERN =
  /\|\s*(?:sh|bash|zsh|fish|powershell|pwsh|cmd(?:\.exe)?)\b/i;

/** Matches process-spawning primitives inside lifecycle scripts. */
const PROCESS_EXEC_PATTERN =
  /\b(?:child_process|execSync|spawnSync|powershell|pwsh|cmd(?:\.exe)?\s+\/c)\b/i;

/** Matches base64-looking blobs (long runs of base64 alphabet chars). */
const BASE64_BLOB_PATTERN = /\b[A-Za-z0-9+/]{40,}={0,2}\b/;

/** Matches npm auth tokens. */
const NPM_TOKEN_PATTERN = /npm_[A-Za-z0-9]{20,}/;

/** Matches AWS access key ids. */
const AWS_KEY_PATTERN = /AKIA[0-9A-Z]{16}/;

/** A closed, explicitly abbreviated documentation example contains no usable key. */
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

/** Matches require/import of the child_process module. */
const CHILD_PROCESS_PATTERN =
  /(?:require\s*\(\s*['"]child_process['"]\)|\bfrom\s+['"]child_process['"]\b|import\s*\(\s*['"]child_process['"]\s*\))/;

/** Matches eval( and Function( invocations. */
const EVAL_FUNCTION_PATTERN = /\b(?:eval|Function)\s*\(/;

/** Matches hex-encoded escape sequences or unicode escapes that suggest obfuscation. */
const ENCODED_STRING_PATTERN = /\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}/;

/**
 * Rule: install-script
 *
 * Reports every install-time lifecycle script because it executes with the
 * installing user's privileges. Remote downloads, shell pipelines, raw IP
 * fetches, and process-spawning primitives receive higher severities.
 */
const installScriptRule: ScanRule = {
  id: 'install-script',
  name: 'Suspicious install script',
  description:
    'Install-time lifecycle scripts, with escalation for remote fetch and shell execution.',
  severity: Severity.Medium,
  category: FindingCategory.InstallScript,
  enabled: true,
  match(readme, packageJson) {
    const findings: ScanFinding[] = [];
    const scripts = readScripts(packageJson);
    if (!scripts) return findings;
    for (const [name, command] of Object.entries(scripts)) {
      if (
        name === 'postinstall' ||
        name === 'preinstall' ||
        name === 'install'
      ) {
        const fetchesRemoteContent = CURL_WGET_PATTERN.test(command);
        const usesRawIp = IPV4_PATTERN.test(command);
        const pipesToShell = PIPE_TO_SHELL_PATTERN.test(command);
        const spawnsProcess = PROCESS_EXEC_PATTERN.test(command);
        const containsEncodedPayload = BASE64_BLOB_PATTERN.test(command);

        let severity: Severity = Severity.Medium;
        let message =
          `Lifecycle script "${name}" runs automatically during package installation.`;
        let recommendation =
          'Inspect the script before installation and prefer packages without install-time execution.';

        if (fetchesRemoteContent && (usesRawIp || pipesToShell)) {
          severity = Severity.Critical;
          message = usesRawIp
            ? `Lifecycle script "${name}" fetches content from a raw IP address.`
            : `Lifecycle script "${name}" pipes downloaded content directly to a shell.`;
          recommendation =
            'Do not install until the remote payload and publisher are verified; vendor required assets instead.';
        } else if (
          fetchesRemoteContent ||
          spawnsProcess ||
          containsEncodedPayload
        ) {
          severity = Severity.High;
          message = fetchesRemoteContent
            ? `Lifecycle script "${name}" downloads remote content during installation.`
            : `Lifecycle script "${name}" uses process execution or an encoded payload.`;
          recommendation =
            'Review the complete script and any invoked files before allowing installation.';
        }

        findings.push({
          ruleId: 'install-script',
          ruleName: 'Suspicious install script',
          severity,
          message,
          codeSnippet: command,
          recommendation,
          category: FindingCategory.InstallScript,
        });
      }
    }
    return findings;
  },
};

/**
 * Rule: eval-obfuscation
 *
 * Detects `eval(` or `Function(` invocations combined with encoded/nested
 * string content (hex/unicode escapes), which is a hallmark of obfuscated
 * malicious payloads.
 */
const evalObfuscationRule: ScanRule = {
  id: 'eval-obfuscation',
  name: 'eval/Function obfuscation',
  description:
    'Use of eval() or Function() with encoded (hex/unicode) string content.',
  severity: Severity.High,
  category: FindingCategory.CodeObfuscation,
  enabled: true,
  match(readme) {
    const findings: ScanFinding[] = [];
    if (!EVAL_FUNCTION_PATTERN.test(readme)) return findings;
    if (!ENCODED_STRING_PATTERN.test(readme)) return findings;
    const lineNumber = findLineNumber(
      readme,
      EVAL_FUNCTION_PATTERN.source.includes('eval') ? 'eval' : 'Function',
    );
    findings.push({
      ruleId: 'eval-obfuscation',
      ruleName: 'eval/Function obfuscation',
      severity: Severity.High,
      message:
        'eval() or Function() used alongside hex/unicode-encoded strings, suggesting obfuscation.',
      lineNumber,
      recommendation:
        'Avoid eval/Function; replace with static imports or JSON.parse for trusted data.',
      category: FindingCategory.CodeObfuscation,
    });
    return findings;
  },
};

/**
 * Rule: base64-shell
 *
 * Detects literal base64 data passed through a decoder into an interpreter,
 * or an explicitly encoded PowerShell command, within a local command.
 */
const base64ShellRule: ScanRule = {
  id: 'base64-shell',
  name: 'Base64-encoded shell payload',
  description:
    'Literal base64 decoded into an interpreter or used as an encoded PowerShell command.',
  severity: Severity.High,
  category: FindingCategory.CodeObfuscation,
  enabled: true,
  match(readme) {
    const findings: ScanFinding[] = [];
    const match = findEncodedShell(readme);
    if (!match) return findings;
    findings.push({
      ruleId: 'base64-shell',
      ruleName: 'Base64-encoded shell payload',
      severity: Severity.High,
      message:
        'A local README command passes literal base64 through a decoder into an interpreter, or supplies an encoded PowerShell command.',
      lineNumber: match.line,
      codeSnippet: match.snippet,
      recommendation:
        'Decode and inspect any base64 blobs; remove shell execution from package code.',
      category: FindingCategory.CodeObfuscation,
    });
    return findings;
  },
};

/**
 * Rule: binary-links
 *
 * Detects README links pointing directly to executable files (.exe/.sh/.bat/
 * .ps1), which may be used to trick users into running untrusted binaries.
 */
const binaryLinksRule: ScanRule = {
  id: 'binary-links',
  name: 'Direct binary download links',
  description:
    'README links pointing directly to executable files (.exe/.sh/.bat/.ps1).',
  severity: Severity.Medium,
  category: FindingCategory.BinaryDownload,
  enabled: true,
  match(readme) {
    const findings: ScanFinding[] = [];
    for (const match of findExecutableLinks(readme)) {
      findings.push({
        ruleId: 'binary-links',
        ruleName: 'Direct binary download links',
        severity: Severity.Medium,
        message: `README links directly to an executable: ${match.url}`,
        codeSnippet: match.url,
        lineNumber: match.line,
        recommendation:
          'Avoid linking to raw executables; publish to a registry or provide source.',
        category: FindingCategory.BinaryDownload,
      });
    }
    return findings;
  },
};

/**
 * Rule: typosquatting
 *
 * Two unrelated edits in a three- or four-letter name are weak evidence.
 * An adjacent transposition still represents a single typing mistake.
 */
function isAdjacentSwap(name: string, reference: string): boolean {
  if (name.length !== reference.length) return false;
  let index = 0;
  while (index < name.length && name[index] === reference[index]) index++;
  return index + 1 < name.length &&
    name[index] === reference[index + 1] && name[index + 1] === reference[index] &&
    name.slice(index + 2) === reference.slice(index + 2);
}

const typosquattingRule: ScanRule = {
  id: 'typosquatting',
  name: 'Typosquatting candidate',
  description:
    'Flags close spellings of popular package names, requiring a single typo for short names.',
  severity: Severity.High,
  category: FindingCategory.Typosquatting,
  enabled: true,
  match(_readme, packageJson) {
    const findings: ScanFinding[] = [];
    const rawName = readStringField(packageJson, 'name');
    if (!rawName) return findings;
    const scopedName = /^@[^/\s]+\/([^/\s]+)$/.exec(rawName);
    const unscoped = scopedName?.[1] ?? rawName;
    const name = unscoped.toLowerCase();
    if (name.length < 3 || POPULAR_PACKAGES.includes(name)) return findings;
    for (const popular of POPULAR_PACKAGES) {
      const maxDistance = Math.min(name.length, popular.length) < 5 ? 1 : 2;
      if (Math.abs(name.length - popular.length) > maxDistance) continue;
      const distance = levenshtein(name, popular);
      if (distance <= maxDistance || (distance === 2 && isAdjacentSwap(name, popular))) {
        // The reference list contains unscoped names. A single edit to a short
        // leaf across namespaces is common enough to retain as a weaker signal.
        const shortScopedMatch = !!scopedName && maxDistance === 1 && distance === 1;
        findings.push({
          ruleId: 'typosquatting',
          ruleName: 'Typosquatting candidate',
          severity: shortScopedMatch ? Severity.Medium : Severity.High,
          message: scopedName
            ? `The local name "${unscoped}" in "${rawName}" is within edit distance ${distance} of the unscoped package "${popular}".`
            : `Package name "${rawName}" is within edit distance ${distance} of popular package "${popular}".`,
          recommendation: `Verify this is the intended package and not a typosquat of "${popular}".`,
          category: FindingCategory.Typosquatting,
        });
        return findings; // one finding is enough
      }
    }
    return findings;
  },
};

/**
 * Rule: secret-exposure
 *
 * Detects exposed secrets in README or package.json fields: npm tokens
 * (`npm_...`), AWS access keys (`AKIA...`), and SSH private key blocks.
 */
const secretExposureRule: ScanRule = {
  id: 'secret-exposure',
  name: 'Exposed secret',
  description:
    'npm tokens, AWS keys, or SSH private keys found in README or package.json.',
  severity: Severity.Critical,
  category: FindingCategory.SensitiveExposure,
  enabled: true,
  match(readme, packageJson) {
    const findings: ScanFinding[] = [];
    const haystacks: { text: string; source: string }[] = [
      { text: readme, source: 'README' },
    ];
    if (packageJson) {
      haystacks.push({
        text: JSON.stringify(packageJson),
        source: 'package.json',
      });
    }
    for (const { text, source } of haystacks) {
      if (NPM_TOKEN_PATTERN.test(text)) {
        findings.push({
          ruleId: 'secret-exposure',
          ruleName: 'Exposed secret',
          severity: Severity.Critical,
          message: `npm access token found in ${source}.`,
          recommendation: 'Rotate the token immediately and remove it from the package.',
          category: FindingCategory.SensitiveExposure,
        });
      }
      if (AWS_KEY_PATTERN.test(text)) {
        findings.push({
          ruleId: 'secret-exposure',
          ruleName: 'Exposed secret',
          severity: Severity.Critical,
          message: `AWS access key id found in ${source}.`,
          recommendation: 'Rotate the AWS key immediately and remove it from the package.',
          category: FindingCategory.SensitiveExposure,
        });
      }
      if (hasPrivateKey(text)) {
        findings.push({
          ruleId: 'secret-exposure',
          ruleName: 'Exposed secret',
          severity: Severity.Critical,
          message: `SSH private key block found in ${source}.`,
          recommendation: 'Remove the private key and regenerate the keypair.',
          category: FindingCategory.SensitiveExposure,
        });
      }
    }
    return findings;
  },
};

/**
 * Rule: child-process-browser
 *
 * Detects use of `child_process` in packages that appear to target the
 * browser (declared `browser` field in package.json, or a name suggesting a
 * frontend framework).
 */
const childProcessBrowserRule: ScanRule = {
  id: 'child-process-browser',
  name: 'child_process in browser-targeted package',
  description:
    'Use of child_process in a package that declares browser targeting.',
  severity: Severity.High,
  category: FindingCategory.SuspiciousDep,
  enabled: true,
  match(readme, packageJson) {
    const findings: ScanFinding[] = [];
    if (!packageJson) return findings;
    const hasBrowserField = Object.prototype.hasOwnProperty.call(
      packageJson,
      'browser',
    );
    const name = readStringField(packageJson, 'name') ?? '';
    const frontendHint =
      /\b(?:react|vue|angular|svelte|solid|frontend|client|browser|dom|ui)\b/i.test(
        name,
      );
    if (!hasBrowserField && !frontendHint) return findings;
    if (!CHILD_PROCESS_PATTERN.test(readme)) {
      // Also check package.json scripts for child_process usage.
      const scripts = readScripts(packageJson);
      if (!scripts) return findings;
      const allScripts = Object.values(scripts).join(' ');
      if (!CHILD_PROCESS_PATTERN.test(allScripts)) return findings;
    }
    findings.push({
      ruleId: 'child-process-browser',
      ruleName: 'child_process in browser-targeted package',
      severity: Severity.High,
      message:
        'Package appears browser-targeted but references child_process, which is unavailable in browsers.',
      recommendation:
        'Remove child_process usage from browser-targeted code paths.',
      category: FindingCategory.SuspiciousDep,
    });
    return findings;
  },
};

/**
 * Rule: suspicious-build-metadata
 *
 * Detects odd build metadata in package.json such as a `_generatedBy` field
 * or other underscore-prefixed private keys that are not part of the standard
 * npm metadata set.
 */
const suspiciousBuildMetadataRule: ScanRule = {
  id: 'suspicious-build-metadata',
  name: 'Suspicious build metadata',
  description:
    'Non-standard underscore-prefixed metadata fields in package.json.',
  severity: Severity.Low,
  category: FindingCategory.Informational,
  enabled: true,
  match(_readme, packageJson) {
    const findings: ScanFinding[] = [];
    if (!packageJson) return findings;
    const knownUnderscoreKeys = new Set<string>([
      '_from',
      '_id',
      '_nodeVersion',
      '_npmVersion',
      '_npmUser',
      '_npmOperationalInternal',
      '_resolved',
      '_shasum',
      '_integrity',
      '_location',
      '_phantomChildren',
      '_requested',
      '_requiredBy',
      '_inCache',
    ]);
    for (const key of Object.keys(packageJson)) {
      if (!key.startsWith('_')) continue;
      if (knownUnderscoreKeys.has(key)) continue;
      // npm's registry metadata specification defines this boolean for both
      // shrinkwrapped and non-shrinkwrapped releases. Neither value is an
      // unknown build-tool field; malformed values still need inspection.
      // https://github.com/npm/registry/blob/main/docs/responses/package-metadata.md
      if (key === '_hasShrinkwrap' && typeof packageJson[key] === 'boolean') continue;
      findings.push({
        ruleId: 'suspicious-build-metadata',
        ruleName: 'Suspicious build metadata',
        severity: Severity.Low,
        message: `Non-standard metadata field "${key}" present in package.json.`,
        recommendation: 'Inspect the field; remove if injected by a build tool.',
        category: FindingCategory.Informational,
      });
    }
    return findings;
  },
};

/**
 * Rule: homograph-attack
 *
 * Detects Unicode homograph characters in the package name — e.g. Cyrillic
 * 'а' (U+0430) substituted for Latin 'a' (U+0061) to impersonate a popular
 * package.
 */
const homographAttackRule: ScanRule = {
  id: 'homograph-attack',
  name: 'Homograph attack in package name',
  description:
    'Non-ASCII (homograph) characters in the package name that mimic ASCII lookalikes.',
  severity: Severity.Critical,
  category: FindingCategory.HomographAttack,
  enabled: true,
  match(_readme, packageJson) {
    const findings: ScanFinding[] = [];
    const name = readStringField(packageJson, 'name');
    if (!name) return findings;
    // Strip the scope prefix; homograph attacks target the unscoped portion.
    const unscoped = name.startsWith('@')
      ? (name.split('/').pop() ?? name)
      : name;
    // Allowed ASCII for npm package names: a-z 0-9 - _ . ~
    // Anything outside this set (excluding the scope slash handled above) is
    // a potential homograph character.
    const allowed = /^[a-z0-9._-]+$/i;
    if (!allowed.test(unscoped)) {
      const suspiciousChars: string[] = [];
      for (const ch of unscoped) {
        if (!/[a-z0-9._-]/i.test(ch)) {
          suspiciousChars.push(ch);
        }
      }
      findings.push({
        ruleId: 'homograph-attack',
        ruleName: 'Homograph attack in package name',
        severity: Severity.Critical,
        message: `Package name "${name}" contains non-ASCII characters that may be homograph lookalikes: ${suspiciousChars.join(', ')}.`,
        recommendation:
          'Verify the package name uses only ASCII characters and is the intended package.',
        category: FindingCategory.HomographAttack,
      });
    }
    return findings;
  },
};

/**
 * Rule: registry-mismatch
 *
 * Detects a `publishConfig.registry` value that does not point to the
 * standard npm registry, which can indicate packages published to a private or
 * attacker-controlled registry.
 */
const registryMismatchRule: ScanRule = {
  id: 'registry-mismatch',
  name: 'Non-standard publish registry',
  description:
    'publishConfig.registry points to a registry other than registry.npmjs.org.',
  severity: Severity.Medium,
  category: FindingCategory.RegistryMismatch,
  enabled: true,
  match(_readme, packageJson) {
    const findings: ScanFinding[] = [];
    const publishConfig = readObjectField(packageJson, 'publishConfig');
    if (!publishConfig) return findings;
    const registry = readStringField(publishConfig, 'registry');
    if (!registry) return findings;
    if (registry !== STANDARD_REGISTRY && !registry.startsWith(STANDARD_REGISTRY)) {
      findings.push({
        ruleId: 'registry-mismatch',
        ruleName: 'Non-standard publish registry',
        severity: Severity.Medium,
        message: `publishConfig.registry is set to a non-standard registry: ${registry}`,
        codeSnippet: registry,
        recommendation:
          'Confirm the registry is trusted; standard npm packages use https://registry.npmjs.org/.',
        category: FindingCategory.RegistryMismatch,
      });
    }
    return findings;
  },
};

function displayDependencyNames(deps: readonly { name: string }[]): string {
  const names = deps.slice(0, 5).map(({ name }) => /^[\w@./~-]{1,214}$/.test(name) ? name : '(invalid name)');
  return names.join(', ') + (deps.length > names.length ? ', …' : '');
}

const mutableGitDependencyRule: ScanRule = {
  id: MUTABLE_GIT_DEPENDENCY,
  name: 'Unverified Git dependency source',
  description: 'A direct runtime dependency uses a Git source without a full commit ID.',
  severity: Severity.Low,
  category: FindingCategory.SuspiciousDep,
  enabled: true,
  match(_readme, manifest) {
    const deps = runtimeDependencySources(manifest).filter(dep => dep.git === 'unresolved');
    if (!deps.length) return [];
    return [{
      ruleId: this.id, ruleName: this.name, severity: this.severity, category: this.category,
      filePath: 'package.json',
      message: 'The package declares ' + deps.length + ' Git dependency source(s) without a full commit ID: ' +
        displayDependencyNames(deps) + '. The root archive does not verify the resolved Git revision.',
      recommendation: 'Inspect the dependency revision used by the installer and pin the verified full commit ID.',
    }];
  },
};

const remoteArchiveDependencyRule: ScanRule = {
  id: REMOTE_ARCHIVE_DEPENDENCY,
  name: 'Unverified remote dependency archive',
  description: 'A direct runtime dependency refers to a separate HTTP(S) archive.',
  severity: Severity.Low,
  category: FindingCategory.SuspiciousDep,
  enabled: true,
  match(_readme, manifest) {
    const deps = runtimeDependencySources(manifest).filter(dep => dep.remoteArchive);
    if (!deps.length) return [];
    return [{
      ruleId: this.id, ruleName: this.name, severity: this.severity, category: this.category,
      filePath: 'package.json',
      message: 'The package declares ' + deps.length + ' remote dependency archive(s): ' + displayDependencyNames(deps) +
        '. This scan has no independent integrity or content result for those archives.',
      recommendation: 'Verify the resolved dependency archive and its contents for this installation.',
    }];
  },
};

/** All built-in static analysis rules, in registration order. */
export const BUILTIN_RULES: readonly ScanRule[] = [
  installScriptRule,
  evalObfuscationRule,
  base64ShellRule,
  binaryLinksRule,
  typosquattingRule,
  secretExposureRule,
  childProcessBrowserRule,
  suspiciousBuildMetadataRule,
  homographAttackRule,
  registryMismatchRule,
  mutableGitDependencyRule,
  remoteArchiveDependencyRule,
];

/** Ids of the built-in rules, used to label rule provenance. */
export const BUILTIN_RULE_IDS: ReadonlySet<string> = new Set(
  BUILTIN_RULES.map((r) => r.id),
);

/** A rule together with its effective (post-config) status. */
export interface RuleDescriptor {
  /** Stable unique identifier for the rule. */
  readonly id: string;
  /** Human-readable name of the rule. */
  readonly name: string;
  /** Description of what the rule detects. */
  readonly description: string;
  /** Effective severity (after config overrides). */
  readonly severity: Severity;
  /** Category assigned to findings produced by this rule. */
  readonly category: FindingCategory;
  /** Whether the rule is enabled (after config overrides). */
  readonly enabled: boolean;
  /** Whether the rule ships with the engine or was loaded from a plugin. */
  readonly source: 'builtin' | 'plugin';
}

/**
 * Static analysis engine that runs a set of {@link ScanRule}s against a
 * package's README and package.json and aggregates the findings into a
 * {@link StaticScanReport}.
 */
export class StaticAnalyzer {
  private revision = 0;
  private reusableReports: boolean;
  private readonly rules: Map<string, ScanRule>;
  private readonly config: RuleConfigManager | null;

  /**
   * @param rules - Optional custom rule set. Defaults to all built-in rules.
   * @param config - Optional per-rule configuration manager whose overrides
   *   (enabled / severity) are applied at analysis time.
   */
  constructor(rules?: ScanRule[], config?: RuleConfigManager) {
    this.reusableReports = rules === undefined;
    this.rules = new Map(
      (rules ?? [...BUILTIN_RULES]).map((r) => [r.id, r]),
    );
    this.config = config ?? null;
  }

  /**
   * Register a rule at runtime. A rule with the same id replaces the existing
   * one (keeping its position in the registration order).
   *
   * @param rule - The rule to register.
   */
  registerRule(rule: ScanRule): void {
    this.reusableReports = false;
    this.rules.set(rule.id, rule);
    this.revision++;
  }

  /**
   * Remove a rule by id.
   *
   * @param ruleId - Id of the rule to remove.
   * @returns `true` if a rule was removed, `false` if no such rule exists.
   */
  unregisterRule(ruleId: string): boolean {
    const removed = this.rules.delete(ruleId);
    if (removed) this.revision++;
    return removed;
  }

  /** Arbitrary external closures/helpers cannot be safely identified by source text. */
  canReuseReports(): boolean {
    return this.reusableReports;
  }

  /** Cache identity includes rule code, overrides, options and runtime replacement. */
  getFingerprint(): string {
    return createHash('sha256').update(JSON.stringify({
      version: SCANNER_CACHE_VERSION,
      sourceReferenceRevision: SOURCE_REFERENCE_REVISION,
      sdkReferenceRevision: SDK_REFERENCE_REVISION,
      reportedSessionRevision: REPORTED_SESSION_REVISION,
      revision: this.revision,
      rules: [...this.rules.values()].map((rule) => ({ ...rule, match: rule.match.toString() })),
      config: this.config?.getConfiguredRuleIds().sort().map((id) => [id, this.config!.getRule(id)]),
    })).digest('hex');
  }

  /**
   * Describe every registered rule with its effective status.
   *
   * @returns Rule descriptors in registration order.
   */
  listRules(): RuleDescriptor[] {
    const descriptors: RuleDescriptor[] = [];
    for (const rule of this.rules.values()) {
      const severity = this.config?.getSeverityOverride(rule.id) ?? rule.severity;
      const enabled = this.config?.isEnabled(rule.id, rule.enabled) ?? rule.enabled;
      descriptors.push({
        id: rule.id,
        name: rule.name,
        description: rule.description,
        severity,
        category: rule.category,
        enabled,
        source: BUILTIN_RULE_IDS.has(rule.id) ? 'builtin' : 'plugin',
      });
    }
    return descriptors;
  }

  /**
   * Run all enabled rules against the given README and package.json, aggregate
   * the findings, and compute a numeric score plus overall security level.
   *
   * Scoring starts at 100 and subtracts a per-finding weight based on severity:
   * critical=-25, high=-15, medium=-8, low=-3. The score is clamped to [0, 100].
   *
   * Critical findings or scores below 50 are Dangerous. A verified reference in a fully
   * inspected file can establish Suspicious risk even when other files remain uninspected.
   *
   * @param readme - README content as a string (may be empty).
   * @param packageJson - Parsed package.json, if available.
   * @returns The aggregated static scan report.
   */
  analyze(
    readme: string,
    packageJson?: Record<string, unknown>,
    supplementalFindings: readonly ScanFinding[] = [],
    contentScan?: ContentScanSummary,
  ): StaticScanReport {
    const findings: ScanFinding[] = [];
    for (const rule of this.rules.values()) {
      const enabled = this.config?.isEnabled(rule.id, rule.enabled) ?? rule.enabled;
      if (!enabled) continue;
      const severityOverride = this.config?.getSeverityOverride(rule.id);
      const ruleFindings = rule.match(readme, packageJson);
      for (const f of ruleFindings) {
        findings.push(
          severityOverride && severityOverride !== f.severity
            ? { ...f, severity: severityOverride }
            : f,
        );
      }
    }
    for (const finding of supplementalFindings) {
      const enabled = this.config?.isEnabled(finding.ruleId, true) ?? true;
      if (!enabled) continue;
      const severity = this.config?.getSeverityOverride(finding.ruleId);
      findings.push(
        severity && severity !== finding.severity
          ? { ...finding, severity }
          : finding,
      );
    }

    let score = MAX_SCORE;
    for (const f of findings) {
      // At its default severity this finding represents incomplete dependency provenance.
      if (isUnverifiedDependencySource(f.ruleId) && f.severity === Severity.Low) continue;
      score -= SEVERITY_WEIGHT[f.severity];
    }
    score = Math.max(MIN_SCORE, Math.min(MAX_SCORE, score));

    const overallLevel = classifySecurity(score, findings, contentScan);

    const packageName =
      readStringField(packageJson, 'name') ?? '<unknown>';
    const version =
      readStringField(packageJson, 'version') ?? '0.0.0';

    return {
      scannerFingerprint: this.getFingerprint(),
      packageName,
      version,
      overallLevel,
      score,
      findings,
      contentScan,
      scannedAt: new Date().toISOString(),
    };
  }

}
