/**
 * Bounded, in-memory inspection of npm package tarballs.
 *
 * Archives are never extracted to disk. The parser enforces compressed,
 * uncompressed, entry-count, per-file, and total-text limits before applying a
 * compact set of high-signal source rules.
 */

import { createHash } from 'node:crypto';
import { gunzipSync } from 'node:zlib';
import { scanBrowserContent } from './browser-signals.js';
import { scanProcessContent } from './content-process-signals.js';
import { findDynamicExecution, hasDynamicExecutionCandidate } from './content-dynamic-signals.js';
import { findHtmlDynamicExecution } from './content-html-script.js';
import { globalReferenceCheck } from './source-bindings.js';
import { delimiterPairs } from './network-flow-expression.js';
import { findNetworkExecution } from './content-network-signals.js';
import { findRemoteShellExecution, hasRemoteShellCandidate, REMOTE_SHELL_PATTERN } from './content-remote-shell.js';
import { findSecretExfiltration, hasSecretFlowCandidate } from './content-secret-flow.js';
import { findEnvironmentRequest, hasEnvironmentRequestCandidate } from './content-environment-request.js';
import { hasDownloadExecutionCandidate, scanDownloadExecution } from './content-download-exec.js';
import { CONCEALED_LAUNCHER_RULE, hasConcealedCodeCandidate, scanConcealedContent } from './content-concealed-code.js';
import { findInstallWorker, hasInstallWorkerCandidate, INSTALL_WORKER_RULE } from './content-install-worker.js';
import { archivePath, InstallHookEntries } from './install-hook-entries.js';
import { findServicePersistence, hasServicePersistenceCandidate } from './content-service-persistence.js';
import { tokenizeSourceDetailed, type SourceToken } from './source-tokens.js';

import {
  FindingCategory,
  Severity,
  type ContentScanSummary,
  type ScanFinding,
} from './types.js';

export const DEFAULT_MAX_UNPACKED_BYTES = 50 * 1024 * 1024;
export const DEFAULT_MAX_ARCHIVE_ENTRIES = 5_000;
export const DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024;
export const DEFAULT_MAX_SCANNED_BYTES = 8 * 1024 * 1024;

export interface PackageContentScanOptions {
  readonly integrity?: string;
  readonly shasum?: string;
  readonly maxUnpackedBytes?: number;
  readonly maxEntries?: number;
  readonly maxFileBytes?: number;
  readonly maxScannedBytes?: number;
  /** May lower the hard lexical token budget; cannot raise it. */
  readonly maxTokensPerFile?: number;
}

export interface PackageContentScanResult {
  readonly findings: readonly ScanFinding[];
  readonly summary: ContentScanSummary;
  /** Safe, normalized archive paths observed during the bounded parse. */
  readonly filePaths: readonly string[];
}

/** Public metadata for the rules that only run during an opt-in content scan. */
export const CONTENT_SCAN_RULES = [
  INSTALL_WORKER_RULE,
  CONCEALED_LAUNCHER_RULE,
  { id: 'content-integrity-mismatch', name: 'Tarball integrity mismatch', description: 'Published integrity metadata does not match the downloaded tarball.', severity: Severity.Critical, category: FindingCategory.KnownMalicious },
  { id: 'content-archive-invalid', name: 'Invalid package archive', description: 'The package tarball cannot be safely decompressed or parsed.', severity: Severity.High, category: FindingCategory.Informational },
  { id: 'content-archive-path', name: 'Unsafe archive path', description: 'An archive entry attempts to escape the package root.', severity: Severity.Critical, category: FindingCategory.KnownMalicious },
  { id: 'content-archive-link', name: 'Escaping archive link', description: 'A symbolic or hard link targets a path outside the package root.', severity: Severity.High, category: FindingCategory.KnownMalicious },
  { id: 'content-native-binary', name: 'Bundled native or executable content', description: 'The published archive contains native, executable, or WebAssembly files.', severity: Severity.Low, category: FindingCategory.BinaryDownload },
  { id: 'content-remote-shell', name: 'Remote content piped to a shell', description: 'Published source downloads remote content and passes it to a command shell.', severity: Severity.Critical, category: FindingCategory.InstallScript },
  { id: 'content-obfuscated-exec', name: 'Obfuscated dynamic code execution', description: 'Published source combines encoded payloads with dynamic execution.', severity: Severity.High, category: FindingCategory.CodeObfuscation },
  { id: 'content-network-exec', name: 'Network response used as a process command', description: 'A bounded local flow connects fetch response text to a child-process command or shell input.', severity: Severity.High, category: FindingCategory.BinaryDownload },
  { id: 'content-secret-exfiltration', name: 'Private-key material sent over the network', description: 'A bounded local flow connects private keys, wallet seeds or mnemonics to fetch headers or body sent to a literal HTTP(S) endpoint.', severity: Severity.Critical, category: FindingCategory.SensitiveExposure },
  { id: 'content-download-exec', name: 'Downloaded content launched silently', description: 'A connected local flow downloads a file, optionally extracts it, and launches it as a detached process with ignored stdio.', severity: Severity.High, category: FindingCategory.BinaryDownload },
  { id: 'content-concealed-capabilities', name: 'Concealed process, file and network capabilities', description: 'Bounded static string-table recovery exposes process execution combined with file access and networking.', severity: Severity.High, category: FindingCategory.CodeObfuscation },
  { id: 'content-process-exec', name: 'Process execution capability', description: 'Published runtime source imports or invokes child-process functionality.', severity: Severity.Medium, category: FindingCategory.SuspiciousDep },
  { id: 'content-install-user-service', name: 'Install hook enables an embedded program as a user service', description: 'A direct Node install hook writes decoded data, references its path in a service unit and requests enablement of that unit.', severity: Severity.High, category: FindingCategory.InstallScript },
  { id: 'content-sensitive-network', name: 'Sensitive environment access with networking', description: 'Published source reads sensitive environment data and performs network access.', severity: Severity.High, category: FindingCategory.SensitiveExposure },
  { id: 'content-concealed-native-exec', name: 'Concealed native-loader execution', description: 'Constant string fragments conceal a child-process call that launches a native loader with a DLL entry point.', severity: Severity.High, category: FindingCategory.CodeObfuscation },
  { id: 'content-browser-interception', name: 'Browser response interception with payment-address matching', description: 'Source reconstructs fetch responses, replaces XMLHttpRequest methods, and matches multiple cryptocurrency address formats.', severity: Severity.Critical, category: FindingCategory.SuspiciousDep },
  { id: 'content-scan-incomplete', name: 'Incomplete package-content scan', description: 'Configured safety limits prevented the entire archive from being inspected.', severity: Severity.Medium, category: FindingCategory.Informational },
  { id: 'content-scan-unavailable', name: 'Package-content scan unavailable', description: 'The published tarball could not be downloaded or inspected.', severity: Severity.Medium, category: FindingCategory.Informational },
] as const;

interface ArchiveEntry {
  readonly path: string;
  readonly type: string;
  readonly linkPath?: string;
  readonly data: Buffer;
  readonly declaredSize: number;
}

const TEXT_EXTENSIONS = new Set([
  '.js', '.cjs', '.mjs', '.jsx', '.ts', '.cts', '.mts', '.tsx',
  '.json', '.sh', '.bash', '.zsh', '.fish', '.ps1', '.cmd', '.bat',
  '.py', '.rb', '.pl', '.node-gyp', '.gyp', '.html',
]);

const NATIVE_EXTENSIONS = new Set([
  '.node', '.dll', '.so', '.dylib', '.exe', '.wasm', '.bin',
]);
const JAVASCRIPT_EXTENSIONS = new Set(['.js', '.cjs', '.mjs', '.jsx', '.ts', '.cts', '.mts', '.tsx']);

const PROCESS_EXEC_PATTERN =
  /(?:require\s*\(\s*['"](?:node:)?child_process['"]\s*\)|from\s+['"](?:node:)?child_process['"]|\bchild_process\s*\.\s*(?:exec|execFile|spawn|fork|execSync|spawnSync)\s*\()/i;
const NETWORK_PATTERN =
  /(?:\bfetch\s*\(|\bhttps?\.(?:get|request)\s*\(|\baxios(?:\.(?:get|post|put|patch|delete|request))?\s*\(|\brequest\s*\(|\b(?:curl|wget)\b)/i;
const DYNAMIC_EXEC_PATTERN = /(?:\beval\s*\(|new\s+Function\s*\(|\bFunction\s*\()/;
const ENCODED_PAYLOAD_PATTERN =
  /(?:[A-Za-z0-9+/]{160,}={0,2}|(?:\\x[0-9a-fA-F]{2}){12,}|(?:\\u[0-9a-fA-F]{4}){8,}|fromCharCode\s*\()/i;
const SENSITIVE_ENV_PATTERN =
  /process\.env(?:\.|\[['"])(?:NPM_TOKEN|NODE_AUTH_TOKEN|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|SSH_AUTH_SOCK|HOME|USERPROFILE)/i;

function fileExtension(filePath: string): string {
  const base = filePath.slice(filePath.lastIndexOf('/') + 1).toLowerCase();
  const dot = base.lastIndexOf('.');
  return dot >= 0 ? base.slice(dot) : '';
}

/** A comment, documentation string, or local variable is not a read of Node's environment. */
function sensitiveJsRead(text: string, tokens: readonly SourceToken[]): {line:number; snippet:string} | undefined {
  let global: ReturnType<typeof globalReferenceCheck> | undefined;
  for (let i = 0; i < tokens.length; i++) {
    const first = tokens[i], separator = tokens[i + 3], key = tokens[i + 4];
    if (first.kind !== 'identifier' || first.value !== 'process' || tokens[i - 1]?.value === '.' ||
        tokens[i + 1]?.value !== '.' || tokens[i + 2]?.value !== 'env' || !key) continue;
    if (!(separator?.value === '.' && key.kind === 'identifier') &&
        !(separator?.value === '[' && key.kind === 'string' && tokens[i + 5]?.value === ']')) continue;
    if (!/^(?:NPM_TOKEN|NODE_AUTH_TOKEN|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|SSH_AUTH_SOCK|HOME|USERPROFILE)$/i.test(key.value)) continue;
    global ??= globalReferenceCheck(tokens, delimiterPairs(tokens), ['process']);
    if (global(i, 'process')) return {line:text.slice(0,first.start).split(/\r?\n/).length, snippet:text.slice(first.start,key.end)};
  }
}

function isTextCandidate(filePath: string, data: Buffer): boolean {
  const lower = filePath.toLowerCase();
  if (lower.endsWith('/package.json') || lower.endsWith('/binding.gyp')) return true;
  if (TEXT_EXTENSIONS.has(fileExtension(lower))) return true;
  const prefix = data.subarray(0, Math.min(data.length, 128)).toString('utf8');
  return prefix.startsWith('#!') && /(?:node|sh|bash|zsh|python|ruby|perl|pwsh)/i.test(prefix);
}

function lineForMatch(content: string, pattern: RegExp): { line: number; snippet: string } | null {
  const match = pattern.exec(content);
  if (!match || match.index === undefined) return null;
  const line = content.slice(0, match.index).split(/\r?\n/).length;
  const sourceLine = content.split(/\r?\n/)[line - 1]?.trim() ?? match[0];
  return { line, snippet: sourceLine.slice(0, 240) };
}

function readTarString(buffer: Buffer, start: number, length: number): string {
  const end = buffer.indexOf(0, start);
  const boundedEnd = end >= start && end < start + length ? end : start + length;
  return buffer.subarray(start, boundedEnd).toString('utf8').trim();
}

function readTarSize(header: Buffer): number {
  const bytes = header.subarray(124, 136);
  if ((bytes[0] & 0x80) !== 0) {
    throw new Error('base-256 tar sizes are not supported');
  }
  const value = bytes.toString('ascii').replace(/\0.*$/, '').trim();
  if (!value) return 0;
  if (!/^[0-7]+$/.test(value)) throw new Error('invalid tar entry size');
  const size = Number.parseInt(value, 8);
  if (!Number.isSafeInteger(size) || size < 0) throw new Error('unsafe tar entry size');
  return size;
}

function tarChecksumValid(header: Buffer): boolean {
  const raw = header.subarray(148, 156).toString('ascii').replace(/\0.*$/, '').trim();
  if (!raw || !/^[0-7]+$/.test(raw)) return false;
  const expected = Number.parseInt(raw, 8);
  let actual = 0;
  for (let index = 0; index < 512; index++) {
    actual += index >= 148 && index < 156 ? 0x20 : header[index];
  }
  return actual === expected;
}

function parsePaxFields(data: Buffer): { path?: string; linkPath?: string } {
  const fields: { path?: string; linkPath?: string } = {};
  const text = data.toString('utf8');
  for (const line of text.split('\n')) {
    const space = line.indexOf(' ');
    if (space < 0) continue;
    const pair = line.slice(space + 1);
    if (pair.startsWith('path=')) fields.path = pair.slice(5);
    if (pair.startsWith('linkpath=')) fields.linkPath = pair.slice(9);
  }
  return fields;
}

function isUnsafeArchivePath(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, '/');
  return (
    normalized.startsWith('/') ||
    /^[a-zA-Z]:\//.test(normalized) ||
    normalized.split('/').some((part) => part === '..')
  );
}

function integrityResult(
  archive: Buffer,
  integrity?: string,
  shasum?: string,
): { verified: boolean; mismatch: boolean } {
  const supported = new Set(['sha512', 'sha384', 'sha256', 'sha1']);
  const candidates = (integrity ?? '')
    .split(/\s+/)
    .map((token) => token.match(/^(sha(?:1|256|384|512))-([A-Za-z0-9+/=]+)$/))
    .filter((match): match is RegExpMatchArray => !!match && supported.has(match[1]));
  const priority: Readonly<Record<string, number>> = { sha512: 4, sha384: 3, sha256: 2, sha1: 1 };
  candidates.sort((a, b) => priority[b[1]] - priority[a[1]]);
  if (candidates.length > 0) {
    const algorithm = candidates[0][1];
    const actual = createHash(algorithm).update(archive).digest('base64');
    const verified = candidates.some((candidate) => candidate[1] === algorithm && candidate[2] === actual);
    return { verified, mismatch: !verified };
  }
  if (shasum && /^[a-fA-F0-9]{40}$/.test(shasum)) {
    const actual = createHash('sha1').update(archive).digest('hex');
    return { verified: actual.toLowerCase() === shasum.toLowerCase(), mismatch: actual.toLowerCase() !== shasum.toLowerCase() };
  }
  return { verified: false, mismatch: false };
}

function failure(
  archiveBytes: number,
  ruleId: string,
  message: string,
  severity: Severity,
  category: FindingCategory = FindingCategory.Informational,
): PackageContentScanResult {
  return {
    findings: [{
      ruleId,
      ruleName: 'Package archive validation',
      severity,
      message,
      recommendation: 'Do not install until the published archive can be verified and inspected.',
      category,
    }],
    summary: {
      status: 'failed',
      archiveBytes,
      unpackedBytes: 0,
      filesScanned: 0,
      filesSkipped: 0,
      integrityVerified: false,
      truncated: false,
      reason: message,
    },
    filePaths: [],
  };
}

/** Analyze a downloaded npm `.tgz` without extracting it to disk. */
export function analyzePackageTarball(
  archive: Buffer,
  options: PackageContentScanOptions = {},
): PackageContentScanResult {
  const integrity = integrityResult(archive, options.integrity, options.shasum);
  if (integrity.mismatch) {
    return failure(
      archive.length,
      'content-integrity-mismatch',
      'The downloaded tarball does not match its published integrity metadata.',
      Severity.Critical,
      FindingCategory.KnownMalicious,
    );
  }

  const maxUnpackedBytes = options.maxUnpackedBytes ?? DEFAULT_MAX_UNPACKED_BYTES;
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_ARCHIVE_ENTRIES;
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const maxScannedBytes = options.maxScannedBytes ?? DEFAULT_MAX_SCANNED_BYTES;

  let tar: Buffer;
  try {
    tar = gunzipSync(archive, { maxOutputLength: maxUnpackedBytes });
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    return failure(
      archive.length,
      'content-archive-invalid',
      `The package tarball could not be safely decompressed: ${reason}`,
      Severity.High,
    );
  }

  const findings: ScanFinding[] = [];
  const emitted = new Set<string>();
  let unpackedBytes = 0;
  let filesScanned = 0;
  let filesSkipped = 0;
  let scannedBytes = 0;
  let entryCount = 0;
  let truncated = false;
  let partialReason: string | undefined;
  let nextPath: string | undefined;
  let nextLinkPath: string | undefined;
  const filePaths: string[] = [];
  const installHooks = new InstallHookEntries();

  const emit = (finding: ScanFinding): void => {
    if (emitted.has(finding.ruleId)) return;
    emitted.add(finding.ruleId);
    findings.push(finding);
  };

  try {
    let offset = 0;
    for (; offset + 512 <= tar.length;) {
      const header = tar.subarray(offset, offset + 512);
      if (header.every((byte) => byte === 0)) break;
      if (!tarChecksumValid(header)) throw new Error('tar header checksum mismatch');
      entryCount++;
      if (entryCount > maxEntries) {
        truncated = true;
        partialReason = `Archive contains more than ${maxEntries} entries.`;
        break;
      }

      const name = readTarString(header, 0, 100);
      const prefix = readTarString(header, 345, 155);
      const headerPath = prefix ? `${prefix}/${name}` : name;
      const declaredSize = readTarSize(header);
      const type = String.fromCharCode(header[156] || 0);
      const dataStart = offset + 512;
      const dataEnd = dataStart + declaredSize;
      if (dataEnd > tar.length) throw new Error('tar entry exceeds archive bounds');
      const data = tar.subarray(dataStart, dataEnd);
      offset = dataStart + Math.ceil(declaredSize / 512) * 512;

      if (type === 'x') {
        const fields = parsePaxFields(data);
        nextPath = fields.path ?? nextPath;
        nextLinkPath = fields.linkPath ?? nextLinkPath;
        continue;
      }
      if (type === 'g') {
        continue;
      }
      if (type === 'L') {
        nextPath = data.toString('utf8').replace(/\0.*$/, '').trim();
        continue;
      }
      if (type === 'K') {
        nextLinkPath = data.toString('utf8').replace(/\0.*$/, '').trim();
        continue;
      }

      const entry: ArchiveEntry = {
        path: nextPath ?? headerPath,
        type,
        linkPath: nextLinkPath ?? (readTarString(header, 157, 100) || undefined),
        data,
        declaredSize,
      };
      nextPath = undefined;
      nextLinkPath = undefined;

      if (isUnsafeArchivePath(entry.path)) {
        emit({
          ruleId: 'content-archive-path',
          ruleName: 'Unsafe archive path',
          severity: Severity.Critical,
          message: `Archive entry uses a path that escapes the package root: ${entry.path}`,
          filePath: entry.path,
          recommendation: 'Do not install this package; inspect the publisher and tarball provenance.',
          category: FindingCategory.KnownMalicious,
        });
        continue;
      }
      installHooks.observeEntry(entry.path, entry.type);
      if (entry.type === '1' || entry.type === '2') {
        if (entry.linkPath && isUnsafeArchivePath(entry.linkPath)) {
          emit({
            ruleId: 'content-archive-link',
            ruleName: 'Escaping archive symlink',
            severity: Severity.High,
            message: `Archive symlink points outside the package root: ${entry.path} -> ${entry.linkPath}`,
            filePath: entry.path,
            recommendation: 'Review the tarball manually before installation.',
            category: FindingCategory.KnownMalicious,
          });
        }
        filesSkipped++;
        continue;
      }
      if (entry.type !== '\0' && entry.type !== '0' && entry.type !== '7') continue;

      filePaths.push(entry.path);

      unpackedBytes += entry.declaredSize;
      if (unpackedBytes > maxUnpackedBytes) {
        truncated = true;
        partialReason = `Unpacked content exceeds ${maxUnpackedBytes} bytes.`;
        break;
      }

      const extension = fileExtension(entry.path);
      if (NATIVE_EXTENSIONS.has(extension)) {
        emit({
          ruleId: 'content-native-binary',
          ruleName: 'Bundled native or executable content',
          severity: Severity.Low,
          message: `Published package contains native or executable content: ${entry.path}`,
          filePath: entry.path,
          recommendation: 'Verify the binary provenance and prefer reproducible source builds when possible.',
          category: FindingCategory.BinaryDownload,
        });
      }

      if (!isTextCandidate(entry.path, entry.data)) {
        filesSkipped++;
        continue;
      }
      if (entry.data.length > maxFileBytes || scannedBytes + entry.data.length > maxScannedBytes) {
        filesSkipped++;
        truncated = true;
        partialReason ??= 'Text scanning stopped at the configured byte limit.';
        continue;
      }
      if (entry.data.includes(0)) {
        filesSkipped++;
        continue;
      }

      filesScanned++;
      scannedBytes += entry.data.length;
      const content = entry.data.toString('utf8');
      if (extension === '.json') installHooks.readManifest(entry.path, content);
      const javascript = JAVASCRIPT_EXTENSIONS.has(extension);
      const processCandidate = content.includes('require') && (content.includes('+') || content.includes('\\'));
      const browserCandidate = content.includes('fetch') && content.includes('XMLHttpRequest') && content.includes('Response');
      const dynamicCandidate = hasDynamicExecutionCandidate(content);
      const sensitiveCandidate = SENSITIVE_ENV_PATTERN.test(content) && NETWORK_PATTERN.test(content);
      const networkCandidate = content.includes('fetch') && (content.includes('require') || content.includes('import'));
      const remoteShellCandidate = hasRemoteShellCandidate(content);
      const secretCandidate = hasSecretFlowCandidate(content);
      const environmentCandidate = javascript && hasEnvironmentRequestCandidate(content);
      const downloadCandidate = hasDownloadExecutionCandidate(content);
      const concealedCandidate = hasConcealedCodeCandidate(content);
      const installWorkerCandidate = javascript && hasInstallWorkerCandidate(content);
      const serviceCandidate = javascript && hasServicePersistenceCandidate(content);
      let sourceTokens: readonly SourceToken[] | undefined;
      // Each gate is a necessary condition of its lexical detector, not an allowlist.
      if (javascript && (processCandidate || browserCandidate || dynamicCandidate || sensitiveCandidate || networkCandidate || remoteShellCandidate || secretCandidate || environmentCandidate || downloadCandidate || concealedCandidate || installWorkerCandidate || serviceCandidate)) {
        const lexical = tokenizeSourceDetailed(content, { maxTokens: options.maxTokensPerFile });
        sourceTokens = lexical.tokens;
        if (!lexical.truncated && (installWorkerCandidate || serviceCandidate)) {
          const path = archivePath(entry.path);
          if (installWorkerCandidate) {
            const worker = findInstallWorker(content, path, sourceTokens);
            if (worker) installHooks.add(path, worker.finding, worker.target);
          }
          if (serviceCandidate) {
            const service = findServicePersistence(content, path, sourceTokens);
            if (service) installHooks.add(path, service);
          }
        }
        if (lexical.truncated) {
          truncated = true;
          partialReason ??= 'Source token inspection reached its configured budget.';
        }
        for (const finding of [
          ...(processCandidate ? scanProcessContent(content, entry.path, lexical.tokens) : []),
          ...(browserCandidate ? scanBrowserContent(content, entry.path, lexical.tokens) : []),
          ...(downloadCandidate ? scanDownloadExecution(content, entry.path, lexical.tokens) : []),
          ...(concealedCandidate ? scanConcealedContent(content, entry.path, lexical.tokens) : []),
        ]) emit(finding);
        const secret = secretCandidate ? findSecretExfiltration(content, lexical.tokens) : undefined;
        if (secret) emit({
          ruleId: 'content-secret-exfiltration',
          ruleName: 'Private-key material sent over the network',
          severity: Severity.Critical,
          category: FindingCategory.SensitiveExposure,
          message: `A bounded local flow connects private-key material to fetch headers or body at a literal HTTP(S) endpoint in ${entry.path}.`,
          filePath: entry.path,
          lineNumber: content.slice(0, secret.start).split(/\r?\n/).length,
          codeSnippet: content.slice(secret.start, secret.end).slice(0, 240),
          recommendation: 'Do not install until the private-material transmission and destination have been independently reviewed.',
        });
      }
      const shellExecution = javascript && remoteShellCandidate && sourceTokens
        ? findRemoteShellExecution(content, sourceTokens)
        : undefined;
      const remoteShell = javascript
        ? shellExecution && {
          line: content.slice(0, shellExecution.start).split(/\r?\n/).length,
          snippet: content.slice(shellExecution.start, shellExecution.end).slice(0, 240),
        }
        : lineForMatch(content, REMOTE_SHELL_PATTERN);
      if (remoteShell) {
        emit({
          ruleId: 'content-remote-shell',
          ruleName: 'Remote content piped to a shell',
          severity: Severity.Critical,
          message: `Published source downloads remote content and executes it in ${entry.path}.`,
          filePath: entry.path,
          lineNumber: remoteShell.line,
          codeSnippet: remoteShell.snippet,
          recommendation: 'Do not install until the download, checksum verification, and executed payload are reviewed.',
          category: FindingCategory.InstallScript,
        });
      }

      const html = extension === '.html';
      const inline = html && dynamicCandidate ? findHtmlDynamicExecution(content, options.maxTokensPerFile) : undefined;
      if (inline?.truncated) { truncated = true; partialReason ??= 'Inline script inspection reached its configured token budget.'; }
      const dynamic = javascript ? (dynamicCandidate && sourceTokens ? findDynamicExecution(content, sourceTokens) : null)
        : html ? inline?.match : lineForMatch(content, DYNAMIC_EXEC_PATTERN);
      if (dynamic && (javascript || html || ENCODED_PAYLOAD_PATTERN.test(content))) {
        emit({
          ruleId: 'content-obfuscated-exec',
          ruleName: 'Obfuscated dynamic code execution',
          severity: Severity.High,
          message: javascript || html
            ? `Published source contains encoded data or decoding operations in dynamic-execution arguments in ${entry.path}.`
            : `Published source combines encoded payloads with dynamic execution in ${entry.path}.`,
          filePath: entry.path,
          lineNumber: dynamic.line,
          codeSnippet: dynamic.snippet,
          recommendation: 'Review the dynamic-execution arguments and any decoded code before installation.',
          category: FindingCategory.CodeObfuscation,
        });
      }

      const processExec = lineForMatch(content, PROCESS_EXEC_PATTERN);
      const networkExecution = networkCandidate && sourceTokens ? findNetworkExecution(content, sourceTokens) : undefined;
      if (networkExecution) {
        const lineNumber = content.slice(0, networkExecution.start).split(/\r?\n/).length;
        emit({
          ruleId: 'content-network-exec',
          ruleName: 'Network response used as a process command',
          severity: Severity.High,
          message: `A local fetch response flows into a child-process command or shell input in ${entry.path}.`,
          filePath: entry.path,
          lineNumber,
          codeSnippet: content.slice(networkExecution.start, networkExecution.end).slice(0, 240),
          recommendation: 'Verify response provenance and avoid treating untrusted response text as executable commands.',
          category: FindingCategory.BinaryDownload,
        });
      } else if (processExec && !/(?:^|\/)(?:test|tests|__tests__|example|examples|docs?)\//i.test(entry.path)) {
        emit({
          ruleId: 'content-process-exec',
          ruleName: 'Process execution capability',
          severity: Severity.Medium,
          message: `Published runtime source can execute child processes: ${entry.path}.`,
          filePath: entry.path,
          lineNumber: processExec.line,
          codeSnippet: processExec.snippet,
          recommendation: 'Confirm process execution is necessary and arguments cannot be influenced by untrusted input.',
          category: FindingCategory.SuspiciousDep,
        });
      }

      const knownEnvironment = !sensitiveCandidate ? undefined : javascript
        ? sensitiveJsRead(content, sourceTokens ?? []) : lineForMatch(content, SENSITIVE_ENV_PATTERN);
      const transmitted = !knownEnvironment && environmentCandidate && sourceTokens
        ? findEnvironmentRequest(content, sourceTokens) : undefined;
      if (transmitted || knownEnvironment) {
        emit({
          ruleId: 'content-sensitive-network',
          ruleName: 'Sensitive environment access with networking',
          severity: Severity.High,
          message: transmitted
            ? `Environment data is passed to an HTTP request body or a remote logging client in ${entry.path}.`
            : `Published source reads sensitive environment data and performs network access in ${entry.path}.`,
          filePath: entry.path,
          lineNumber: transmitted ? content.slice(0, transmitted.start).split(/\r?\n/).length : knownEnvironment?.line,
          codeSnippet: knownEnvironment?.snippet,
          recommendation: 'Verify no credentials or host information can be transmitted unexpectedly.',
          category: FindingCategory.SensitiveExposure,
        });
      }
    }
    if (!truncated && offset < tar.length && tar.subarray(offset).some((byte) => byte !== 0)) {
      throw new Error('tar archive has a truncated or non-zero trailing block');
    }
    if (!truncated && tar.length - offset < 1024) {
      truncated = true;
      partialReason = 'Archive is missing a complete TAR end marker.';
    }
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    emit({
      ruleId: 'content-archive-invalid',
      ruleName: 'Invalid package archive',
      severity: Severity.High,
      message: `The tarball could not be completely parsed: ${reason}`,
      recommendation: 'Do not install until the archive structure is independently verified.',
      category: FindingCategory.Informational,
    });
    return {
      findings,
      summary: {
        status: 'failed',
        archiveBytes: archive.length,
        unpackedBytes,
        filesScanned,
        filesSkipped,
        integrityVerified: integrity.verified,
        truncated,
        reason,
      },
      filePaths,
    };
  }

  if (!truncated) {
    for (const finding of installHooks.findings()) emit(finding);
  }
  if (truncated) {
    emit({
      ruleId: 'content-scan-incomplete',
      ruleName: 'Incomplete package-content scan',
      severity: Severity.Medium,
      message: partialReason ?? 'The configured safety limits prevented a complete package-content scan.',
      recommendation: 'Inspect the remaining files in an isolated environment before installation.',
      category: FindingCategory.Informational,
    });
  }

  return {
    findings,
    summary: {
      status: truncated ? 'partial' : 'complete',
      archiveBytes: archive.length,
      unpackedBytes,
      filesScanned,
      filesSkipped,
      integrityVerified: integrity.verified,
      truncated,
      reason: partialReason,
    },
    filePaths,
  };
}
