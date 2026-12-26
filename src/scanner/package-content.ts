import { errorMessage as describe } from '../json.js';
/** Bounded in-memory TAR inspection. No archive member is extracted or executed. */
import { TarNames, extendedHeader, tarSize, checksum, integrityResult } from './tar-headers.js';
import { tokenizer, tokTypes } from 'acorn';
import { isUtf8 } from 'node:buffer';
import { addAbortSignal } from 'node:stream';
import { createGunzip, gunzipSync } from 'node:zlib';
import { scanBrowserContent } from './browser-signals.js';
import { BROWSER_DISCLOSURE_RULE, BROWSER_RESPONSE_RELAY_RULE, findBrowserEvidence, hasBrowserDisclosureCandidate } from './content-browser-disclosure.js';
import { BROWSER_IP_NAVIGATION_RULE } from './browser-disclosure-response.js';
import { scanProcessContent } from './content-process-signals.js';
import { findDynamicExecution, hasDynamicExecutionCandidate } from './content-dynamic-signals.js';
import { findInstallEnvironmentStream, hasEnvironmentStreamCandidate, INSTALL_ENVIRONMENT_STREAM_RULE } from './content-install-environment-stream.js';
import { CREDENTIAL_CHECK_RULE, onlyCredentialGuards } from './credential-guard.js';
import { DYNAMIC_INPUT_RULE, findDynamicInput, hasDynamicInputCandidate } from './content-dynamic-input.js';
import { findHtmlDynamicExecution } from './content-html-script.js';
import { globalReferenceCheck } from './source-bindings.js';
import { delimiterPairs } from './network-flow-expression.js';
import { findPluginHostResponses, hasPluginResponseCandidate, PLUGIN_HOST_RESPONSE_RULE } from './content-plugin-response.js';
import { findStartupHostQuery, hasHostQueryCandidate, STARTUP_HOST_QUERY_RULE } from './content-host-query.js';
import { findScheduledPublication, hasScheduledPublicationCandidate, SCHEDULED_PUBLICATION_RULE } from './content-scheduled-publication.js';
import { findStartupHostDisclosure, hasStartupHostCandidate, STARTUP_HOST_DISCLOSURE_RULE } from './content-startup-host-disclosure.js';
import { findNetworkExecution } from './content-network-signals.js';
import { findStreamCommand, hasStreamCommandCandidate, STARTUP_STREAM_COMMAND_RULE } from './content-stream-command.js';
import { findSocketShell, hasSocketShellCandidate, SOCKET_SHELL_RULE } from './content-socket-shell.js';
import { HOOK_SOCKET_RULE } from './content-hook-socket.js';
import { ENCODED_HOST_RULE } from './content-encoded-host.js';
import { COLLECTOR_PROBE_RULE, STARTUP_TUNNEL_RULE, findCollectorProbe, hasCollectorProbeCandidate } from './content-collector-probe.js';
import { SESSION_RELAY_RULE, findSessionRelay, hasSessionRelayCandidate } from './content-session-relay.js';
import { PROFILE_TABLE_RULE, findProfileTable, hasProfileTableCandidate } from './content-profile-table.js';
import { EXPORT_OUTPUT_RULE, findExportOutput, hasExportOutputCandidate } from './content-export-output.js';
import { INSTALL_UNVERIFIED_HTTPS_RULE } from './content-install-unverified-https.js';
import { INSTALL_ELEVATION_RULE } from './content-install-elevation.js';
import { INSTALL_CREDENTIAL_WRITE_RULE } from './content-install-credential-write.js';
import { COMPANION_CHANNEL_RULE } from './content-companion-channel.js';
import { INSTALL_PROBE_RULE } from './content-install-probe.js';
import { PRIVILEGED_INSTALL_RULE } from './content-privileged-install.js';
import { BUILD_ENVIRONMENT_RULE, HOOK_DNS_RULE, HOOK_OUTSIDE_RULE } from './content-script-transfer.js';
import { PRIVATE_PUBLICATION_RULE, findPrivatePublication, hasPrivatePublicationCandidate } from './content-private-publication.js';
import { findRemoteShellExecution, hasRemoteShellCandidate, REMOTE_SHELL_PATTERN } from './content-remote-shell.js';
import { findSecretExfiltration, hasSecretFlowCandidate } from './content-secret-flow.js';
import { findEnvironmentRequest, hasEnvironmentRequestCandidate } from './content-environment-request.js';
import { hasDownloadExecutionCandidate, scanDownloadExecution } from './content-download-exec.js';
import { CONCEALED_LAUNCHER_RULE, hasConcealedCodeCandidate, scanConcealedContent } from './content-concealed-code.js';
import { concealedConstants } from './concealed-string-table.js';
import { hostFlowTokens } from './host-flow-tokens.js';
import { findInstallWorker, hasInstallWorkerCandidate, INSTALL_WORKER_RULE } from './content-install-worker.js';
import { STARTUP_FLOW_RULES } from './behavior/policy.js';
import { STANDALONE_PUBLICATION_RULE } from './behavior/publication.js';
import { findInstallHistory, hasInstallHistoryCandidate, INSTALL_HISTORY_RULE } from './content-install-history.js';
import { findInstallCommandOutput, hasInstallCommandOutputCandidate, INSTALL_COMMAND_OUTPUT_RULE } from './content-install-command-output.js';
import { findInstallStreamLaunch, hasInstallStreamLaunchCandidate, INSTALL_STREAM_LAUNCH_RULE } from './content-install-stream-launch.js';
import { findWrittenTransfer, hasWrittenTransferCandidate, SELF_REMOVING_TRANSFER_RULE } from './content-install-written-transfer.js';
import { findSourceReference, SOURCE_REFERENCE_RULE } from './content-source-reference.js';
import { findSdkSubscriptionReference, SDK_SUBSCRIPTION_RULE } from './content-sdk-subscription.js';
import { ReportedSessionFiles, REPORTED_SESSION_RULE } from './content-reported-session.js';
import { DependencyPaddingCheck, DEPENDENCY_PADDING_RULE, INVALID_DEPENDENCY_ENTRY_RULE,
  METADATA_COLLECTOR_RULE } from './content-dependency-padding.js';
import { DEPENDENCY_PROBE_RULE, findDependencyProbe, hasDependencyProbeCandidate } from './content-dependency-probe.js';
import { MISSING_ENTRY_RULE } from './content-missing-entry.js';
import { NATIVE_LAUNCH_RULE } from './content-native-launch.js';
import { executableHeader, type ExecutableFormat } from './executable-header.js';
import { CONFIG_CREDENTIAL_RULE, configCredential, credentialConfig } from './content-config-credential.js';
import { findSshAuthorization, hasSshAuthorizationCandidate, SSH_AUTHORIZATION_RULE } from './content-ssh-authorization.js';
import { findSensitiveRequest, hasSensitiveRequestCandidate, INSTALL_SENSITIVE_REQUEST_RULE, LOAD_SENSITIVE_REQUEST_RULE } from './content-install-sensitive-request.js';
import { archivePath, InstallHookEntries } from './install-hook-entries.js';
import { evaluateGitHubApiMaintenanceAuth } from './github-api-maintenance-auth.js';
import { findServicePersistence, hasServicePersistenceCandidate } from './content-service-persistence.js';
import { boundedSourceLimit, lineAt, MAX_SOURCE_TOKENS, tokenizeSourceDetailed, type Tokens } from './source-tokens.js';
import { TarScanInput, type TarRead } from './tar-scan-input.js';
import { FindingCategory as Kind, Severity as Level, type ContentScanSummary,
  type VerifiedSourceReference, type ScanFinding } from './types.js';
import { rule, violation } from './content-rule.js';

export const MAX_PACKAGE_SCAN_TARBALL_BYTES = 32 * 1024 * 1024, DEFAULT_MAX_UNPACKED_BYTES = 96 * 1024 * 1024;
export const DEFAULT_MAX_ARCHIVE_ENTRIES = 5_000, DEFAULT_MAX_FILE_BYTES = 4 * 1024 * 1024;
export const DEFAULT_MAX_SCANNED_BYTES = 8 * 1024 * 1024;

export interface PackageContentScanOptions {
  readonly integrity?: string; readonly shasum?: string; readonly maxUnpackedBytes?: number;
  /** Optional UI evidence for text members skipped during a bounded inspection. */
  readonly onSkippedText?: (path: string, reason: 'byte-limit' | 'unreadable') => void;
  /** Entry and text limits may only reduce the scanner's hard budgets. */
  readonly maxEntries?: number; readonly maxFileBytes?: number; readonly maxScannedBytes?: number;
  /** May lower the hard lexical token budget but cannot raise it. */
  readonly maxTokensPerFile?: number;
}
export interface PackageContentScanResult {
  readonly findings: readonly ScanFinding[]; readonly summary: ContentScanSummary; readonly filePaths: readonly string[];
}

export const CONTENT_SCAN_RULES = [
  DEPENDENCY_PADDING_RULE, INVALID_DEPENDENCY_ENTRY_RULE, METADATA_COLLECTOR_RULE, MISSING_ENTRY_RULE,
  BROWSER_DISCLOSURE_RULE, BROWSER_RESPONSE_RELAY_RULE, BROWSER_IP_NAVIGATION_RULE, INSTALL_COMMAND_OUTPUT_RULE, HOOK_SOCKET_RULE,
  ENCODED_HOST_RULE, COLLECTOR_PROBE_RULE, STARTUP_TUNNEL_RULE, SESSION_RELAY_RULE, PROFILE_TABLE_RULE, EXPORT_OUTPUT_RULE,
  CONFIG_CREDENTIAL_RULE, INSTALL_CREDENTIAL_WRITE_RULE, INSTALL_UNVERIFIED_HTTPS_RULE, INSTALL_ELEVATION_RULE, NATIVE_LAUNCH_RULE,
  PRIVATE_PUBLICATION_RULE, COMPANION_CHANNEL_RULE,
  INSTALL_PROBE_RULE, PRIVILEGED_INSTALL_RULE, BUILD_ENVIRONMENT_RULE, HOOK_DNS_RULE, HOOK_OUTSIDE_RULE,
  ...STARTUP_FLOW_RULES, INSTALL_WORKER_RULE, INSTALL_HISTORY_RULE, INSTALL_STREAM_LAUNCH_RULE, SELF_REMOVING_TRANSFER_RULE,
  SOURCE_REFERENCE_RULE, SDK_SUBSCRIPTION_RULE, REPORTED_SESSION_RULE, DEPENDENCY_PROBE_RULE, SSH_AUTHORIZATION_RULE,
  PLUGIN_HOST_RESPONSE_RULE, STARTUP_HOST_QUERY_RULE, SCHEDULED_PUBLICATION_RULE, STANDALONE_PUBLICATION_RULE,
  STARTUP_HOST_DISCLOSURE_RULE, DYNAMIC_INPUT_RULE, INSTALL_ENVIRONMENT_STREAM_RULE, CREDENTIAL_CHECK_RULE,
  STARTUP_STREAM_COMMAND_RULE, INSTALL_SENSITIVE_REQUEST_RULE, LOAD_SENSITIVE_REQUEST_RULE, CONCEALED_LAUNCHER_RULE, SOCKET_SHELL_RULE,
  rule('integrity-mismatch', 'Tarball integrity mismatch', Level.Critical, Kind.KnownMalicious,
    'Published integrity metadata does not match the downloaded tarball.'),
  rule('archive-invalid', 'Invalid package archive', Level.High, Kind.Informational,
    'The package tarball cannot be safely decompressed or parsed.'),
  rule('archive-path', 'Unsafe archive path', Level.Critical, Kind.KnownMalicious,
    'An archive entry attempts to escape the package root.'),
  rule('archive-link', 'Escaping archive link', Level.High, Kind.KnownMalicious,
    'A symbolic or hard link targets a path outside the package root.'),
  rule('native-binary', 'Bundled native or executable content', Level.Low, Kind.BinaryDownload,
    'The published archive contains native, executable, or WebAssembly files.'),
  rule('remote-shell', 'Downloaded content executed by a shell', Level.Critical, Kind.InstallScript,
    'Published source runs downloaded content in a shell or launches a file written by the download.'),
  rule('obfuscated-exec', 'Obfuscated dynamic code execution', Level.High, Kind.CodeObfuscation,
    'Published source combines encoded payloads with dynamic execution.'),
  rule('network-exec', 'Network response used as a process command', Level.High, Kind.BinaryDownload,
    'A bounded local flow connects fetch response text to a child-process command or shell input.'),
  rule('secret-exfiltration', 'Private-key material sent over the network', Level.Critical, Kind.SensitiveExposure,
    'A bounded local flow connects private keys, wallet seeds or mnemonics to fetch headers or body sent to a literal HTTP(S) endpoint.'),
  rule('download-exec', 'Downloaded content launched silently', Level.High, Kind.BinaryDownload,
    'A connected local flow downloads a file, optionally extracts it, and launches it as a detached process with ignored stdio.'),
  rule('concealed-capabilities', 'Concealed process, file and network capabilities', Level.High, Kind.CodeObfuscation,
    'Bounded static string-table recovery exposes process execution combined with file access and networking.'),
  rule('process-exec', 'Process execution capability', Level.Medium, Kind.SuspiciousDep,
    'Published runtime source imports or invokes child-process functionality.'),
  rule('install-user-service', 'Install hook enables an embedded program as a user service', Level.High, Kind.InstallScript,
    'A direct Node install hook writes decoded data, references its path in a service unit and requests enablement of that unit.'),
  rule('sensitive-network', 'Sensitive environment access with networking', Level.High, Kind.SensitiveExposure,
    'Published source reads sensitive environment data and performs network access.'),
  rule('concealed-native-exec', 'Concealed native-loader execution', Level.High, Kind.CodeObfuscation,
    'Constant string fragments conceal a child-process call that launches a native loader with a DLL entry point.'),
  rule('browser-interception', 'Browser response interception with payment-address matching', Level.Critical, Kind.SuspiciousDep,
    'Source reconstructs fetch responses, replaces XMLHttpRequest methods, and matches multiple cryptocurrency address formats.'),
  rule('scan-incomplete', 'Incomplete package-content scan', Level.Medium, Kind.Informational,
    'A safety limit, incomplete archive or unreadable source prevented full inspection.'),
  rule('scan-unavailable', 'Package-content scan unavailable', Level.Medium, Kind.Informational,
    'The published tarball could not be downloaded or inspected.'),
] as const;

type Rule = typeof CONTENT_SCAN_RULES[number];
const catalog = new Map(CONTENT_SCAN_RULES.map(r => [r.id, r] as const));
const alert = (id: Rule['id'], message: string, recommendation: string, detail?: Partial<ScanFinding>) =>
  violation(catalog.get(id)!, message, recommendation, detail);

const JS = new Set('.js .cjs .mjs .jsx .ts .cts .mts .tsx'.split(' '));
const TEXT = new Set([...JS, ...'.json .sh .bash .zsh .fish .ps1 .cmd .bat .py .rb .pl .node-gyp .gyp .html'.split(' ')]);
const NATIVE = new Set('.node .dll .so .dylib .exe .wasm .bin'.split(' '));
const EMPTY_FILE = Buffer.alloc(0);

// A literal or a comment can legally contain a NUL. Only the rare NUL-bearing
// JS members need this extra lexical pass. Never build an unbounded syntax tree.
function readableText(data: Buffer, extension: string, limit?: number): string | undefined {
  if (!isUtf8(data)) return;
  if (!data.includes(0)) return data.toString('utf8');
  if (!JS.has(extension)) return;
  const text = data.toString('utf8');
  let left = boundedSourceLimit(limit, MAX_SOURCE_TOKENS);
  try {
    const tokens = tokenizer(text, { ecmaVersion: 'latest', sourceType: 'module' });
    while (tokens.getToken().type !== tokTypes.eof) if (--left < 0) return;
    return text;
  } catch { return; }
}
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
function sensitiveJsRead(text: string, tokens: Tokens): {line:number; snippet:string} | undefined {
  let global: ReturnType<typeof globalReferenceCheck> | undefined;
  for (let i = 0; i < tokens.length; i++) {
    const first = tokens[i], separator = tokens[i + 3], key = tokens[i + 4];
    if (first.kind !== 'identifier' || first.value !== 'process' || tokens[i - 1]?.value === '.' ||
        tokens[i + 1]?.value !== '.' || tokens[i + 2]?.value !== 'env' || !key) continue;
    if (!(separator?.value === '.' && key.kind === 'identifier') &&
        !(separator?.value === '[' && key.kind === 'string' && tokens[i + 5]?.value === ']')) continue;
    if (!/^(?:NPM_TOKEN|NODE_AUTH_TOKEN|AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|GITHUB_TOKEN|GH_TOKEN|SSH_AUTH_SOCK|HOME|USERPROFILE)$/i.test(key.value)) continue;
    global ??= globalReferenceCheck(tokens, delimiterPairs(tokens), ['process']);
    if (global(i, 'process')) return { line: lineAt(text, first.start), snippet: text.slice(first.start, key.end) };
  }
}

type Match = { line?: number; snippet?: string };
function lineForMatch(text: string, pattern: RegExp): Match | undefined {
  const m = pattern.exec(text);
  if (!m) return;
  const start = text.lastIndexOf('\n', m.index - 1) + 1, end = text.indexOf('\n', m.index);
  return { line: lineAt(text, m.index), snippet: text.slice(start, end < 0 ? undefined : end).trim().slice(0, 240) };
}
const unsafe = (path: string) => /^(?:[a-z]:)?\/|(?:^|\/)\.\.(?:\/|$)/i.test(path.replaceAll('\\', '/'));
class UnpackedLimit extends Error {
  constructor(max: number) { super(`Unpacked archive exceeds ${max} bytes.`); }
}

export function failedContent(archiveBytes: number, invalid?: string, unavailable = false): PackageContentScanResult {
  const message = invalid ?? 'The downloaded tarball does not match its published integrity metadata.';
  const finding = unavailable ? alert('content-scan-unavailable', message,
    'Treat the result as incomplete and inspect the tarball in an isolated environment.')
    : alert(invalid ? 'content-archive-invalid' : 'content-integrity-mismatch', message,
      'Do not install until the published archive can be verified and inspected.', { ruleName: 'Package archive validation' });
  return {
    findings: [finding],
    summary: { status: 'failed', archiveBytes, unpackedBytes: 0, filesScanned: 0, filesSkipped: 0,
      integrityVerified: false, truncated: false, reason: message }, filePaths: [],
  };
}

function prepare(archive: Buffer, options: PackageContentScanOptions) {
  const integrity = integrityResult(archive, options);
  if (integrity.mismatch) return;
  const bytes = options.maxUnpackedBytes ?? DEFAULT_MAX_UNPACKED_BYTES;
  if (!Number.isSafeInteger(bytes) || bytes < 1) throw new RangeError('Invalid unpacked archive limit');
  return { input: new TarScanInput(scanTar(archive.length, integrity, options)), max: Math.min(bytes, DEFAULT_MAX_UNPACKED_BYTES) };
}
const invalidGzip = (data: Buffer, e: unknown) =>
  failedContent(data.length, `The package tarball could not be safely decompressed: ${describe(e)}`);

export function analyzePackageTarball(archive: Buffer, options: PackageContentScanOptions = {}): PackageContentScanResult {
  const scan = prepare(archive, options);
  if (!scan) return failedContent(archive.length);
  try { scan.input.push(gunzipSync(archive, { maxOutputLength: scan.max })); }
  catch (e) {
    return e instanceof Error && 'code' in e && e.code === 'ERR_BUFFER_TOO_LARGE'
      ? scan.input.fail(new UnpackedLimit(scan.max)) : invalidGzip(archive, e);
  }
  return scan.input.finish();
}

export async function scanPackageTarball(archive: Buffer, options: PackageContentScanOptions = {},
  signal?: AbortSignal): Promise<PackageContentScanResult> {
  signal?.throwIfAborted();
  const scan = prepare(archive, options);
  if (!scan) return failedContent(archive.length);
  const { input, max } = scan, gzip = createGunzip({ chunkSize: 64 * 1024 });
  if (signal) addAbortSignal(signal, gzip);
  gzip.end(archive);
  let remaining = max;
  try {
    for await (const chunk of gzip) {
      if (chunk.length > remaining) {
        input.push(chunk.subarray(0, remaining));
        return input.fail(new UnpackedLimit(max));
      }
      input.push(chunk);
      if (input.done) break;
      remaining -= chunk.length;
    }
  } catch (e) {
    signal?.throwIfAborted();
    return invalidGzip(archive, e);
  }
  signal?.throwIfAborted();
  return input.finish();
}

const block = { bytes: 512, retain: 512, allowShort: true } as const;
const nonzero = (byte: number) => byte !== 0;

function* scanTar(archiveBytes: number, integrity: ReturnType<typeof integrityResult>, options: PackageContentScanOptions):
  Generator<TarRead, PackageContentScanResult, Buffer> {
  const maxEntries = boundedSourceLimit(options.maxEntries, DEFAULT_MAX_ARCHIVE_ENTRIES), limit = options.maxTokensPerFile;
  const maxFileBytes = boundedSourceLimit(options.maxFileBytes, DEFAULT_MAX_FILE_BYTES);
  const maxScannedBytes = boundedSourceLimit(options.maxScannedBytes, DEFAULT_MAX_SCANNED_BYTES);
  const hooks = new InstallHookEntries(limit), sessions = integrity.strong ? new ReportedSessionFiles() : undefined;
  const padding = new DependencyPaddingCheck(maxScannedBytes, limit);
  let nativeFiles: Map<string, ExecutableFormat> | undefined;
  const filePaths: string[] = [], alerts = new Map<string, ScanFinding>(), deferred: [string, ScanFinding][] = [];
  const verifiedSourceReferences: VerifiedSourceReference[] = [];
  let unpackedBytes = 0, filesScanned = 0, filesSkipped = 0, scannedBytes = 0, count = 0;
  let complete = false, unreadable = false, ordinary = integrity.strong, partial: string | undefined;
  const names = new TarNames();
  let review: { path: string; data: Buffer; other?: ScanFinding } | undefined;
  const emit = (f?: ScanFinding) => { if (f && !alerts.has(f.ruleId)) alerts.set(f.ruleId, f); };
  const result = (error?: string, startupAnalysis?: ContentScanSummary['startupAnalysis']): PackageContentScanResult => ({
    filePaths, findings: [...alerts.values()], summary: {
      status: error !== undefined ? 'failed' : partial ? 'partial' : 'complete', truncated: !!partial, reason: error ?? partial,
      archiveBytes, unpackedBytes, filesScanned, filesSkipped, integrityVerified: integrity.verified,
      ...(verifiedSourceReferences.length ? { verifiedSourceReferences } : {}), ...(startupAnalysis ? { startupAnalysis } : {}),
    },
  });

  try {
    while (true) {
      const header = yield block;
      if (!header.some(nonzero)) {
        names.finish();
        // Both full zero blocks and the trailer must be present for whole-archive evidence.
        const end = header.length === 512 ? yield block : header;
        if (end.some(nonzero)) throw new Error('tar archive has non-zero trailing data');
        if (end.length === 512) { yield { trailer: true }; complete = true; }
        else partial ??= 'Archive is missing a complete TAR end marker.';
        break;
      }
      if (header.length < 512) throw new Error('tar archive has a truncated header');
      if (!checksum(header)) throw new Error('tar header checksum mismatch');
      if (++count > maxEntries) { partial = `Archive contains more than ${maxEntries} entries.`; break; }
      const type = String.fromCharCode(header[156]), size = tarSize(header, false);
      const metadata = extendedHeader(type), regular = ['0', '\0', '7'].includes(type);
      if (type !== '0' && type !== '\0') ordinary = false;
      if (metadata && size > 64 * 1024) throw new Error('extended tar metadata is too large');
      const fits = size <= maxFileBytes && scannedBytes + size <= maxScannedBytes;
      const retain = metadata || regular && fits ? size : regular ? Math.min(size, 128) : 0;
      const data = size ? yield { bytes: Math.ceil(size / 512) * 512, retain } : EMPTY_FILE;
      let member;
      try { member = names.member(header, data, size, type); }
      catch (error) {
        // An invalid length cannot establish ownership. Preserve evidence of a possible escaping link.
        if (type === 'x' || type === 'g') for (const m of data.toString().matchAll(/^\d+ (path|linkpath)=(.*)$/gm)) {
          if (unsafe(m[2])) emit(alert(m[1] === 'path' ? 'content-archive-path' : 'content-archive-link',
            'Malformed PAX metadata declares a path outside the package root.', 'Review the tarball manually before installation.'));
        }
        throw error;
      }
      padding.observe(fits && member ? member.path : '', type, size, data);
      if (!member) continue;
      const { path: filePath, link } = member;
      if (unsafe(filePath)) {
        ordinary = false;
        emit(alert('content-archive-path', `Archive entry uses a path that escapes the package root: ${filePath}`,
          'Do not install this package; inspect the publisher and tarball provenance.', { filePath }));
        continue;
      }
      const path = archivePath(filePath), manifest = filePath.includes('package.json');
      hooks.observeEntry(filePath, type);
      if (manifest) sessions?.observeManifest(path);
      if (type === '1' || type === '2') {
        if (link && unsafe(link)) emit(alert('content-archive-link',
          `Archive symlink points outside the package root: ${filePath} -> ${link}`,
          'Review the tarball manually before installation.', { filePath, ruleName: 'Escaping archive symlink' }));
        filesSkipped++;
        continue;
      }
      if (!regular) continue;
      filePaths.push(filePath);
      unpackedBytes += size;
      const ext = fileExtension(filePath);
      if (NATIVE.has(ext)) emit(alert('content-native-binary', `Published package contains native or executable content: ${filePath}`,
        'Verify the binary provenance and prefer reproducible source builds when possible.', { filePath }));
      else if (data.length >= 28) {
        // Reuse the header already retained for shebang inspection. An oversized
        // binary never causes a larger read or extraction. Keep only its label.
        const end = Math.min(4096, maxFileBytes, maxScannedBytes - scannedBytes);
        const format = executableHeader(data, size, end);
        if (format) (nativeFiles ??= new Map()).set(filePath, format);
      }
      const ordinaryText = TEXT.has(ext) || /^#![^]*?(?:node|sh|bash|zsh|python|ruby|perl|pwsh)/i.test(data.subarray(0, 128).toString('utf8'));
      const config = !TEXT.has(ext) && credentialConfig(path);
      if (!ordinaryText && !config) {
        filesSkipped++;
        continue;
      }
      if (!fits) {
        partial ??= 'Text scanning stopped at the configured byte limit.';
        options.onSkippedText?.(filePath, 'byte-limit');
        filesSkipped++;
        continue;
      }
      scannedBytes += data.length;
      const text = readableText(data, ext, limit);
      if (text === undefined) {
        // The member still owns its archive path. Do not infer code from replacement characters.
        unreadable = true;
        options.onSkippedText?.(filePath, 'unreadable');
        ordinary = false;
        filesSkipped++;
        continue;
      }
      filesScanned++;
      if (config) {
        if (!alerts.has(CONFIG_CREDENTIAL_RULE.id)) emit(configCredential(text, config, filePath));
        if (!ordinaryText) continue;
      }
      if (ext === '.json') {
        hooks.readManifest(filePath, text);
        if (manifest) sessions?.readRootManifest(path, text);
      }
      scanFile(filePath, path, data, text, ext, !!config);
    }
  } catch (e) {
    if (e instanceof UnpackedLimit) partial = e.message;
    else {
      emit(alert('content-archive-invalid', `The tarball could not be completely parsed: ${describe(e)}`,
        'Do not install until the archive structure is independently verified.'));
      return result(describe(e));
    }
  }

  if (complete && !partial) emit(padding.finding());
  if (nativeFiles && !alerts.has('content-native-binary')) {
    const [filePath, format] = nativeFiles.entries().next().value!;
    emit(alert('content-native-binary', 'Bundled file has an executable header (' + format + '): ' + filePath,
      'Verify the file provenance. A binary header alone does not establish execution.', { filePath }));
  }
  const behavior = !partial && complete ? hooks.analyzeBehavior() : undefined;
  if (!partial) {
    for (const finding of hooks.findings()) emit(finding);
    if (complete && !alerts.has(SCHEDULED_PUBLICATION_RULE.id)) emit(hooks.standalonePublication());
    if (behavior) for (const finding of behavior.findings) emit(finding);
    if (complete && !unreadable && !alerts.has('content-archive-path') && !alerts.has('content-archive-link')) {
      for (const finding of hooks.directInstallFindings(nativeFiles)) emit(finding);
    }
  }
  if (complete) {
    if (review && ordinary && !partial) {
      const lifecycle = hooks.maintenanceFacts(review.path);
      if (lifecycle && evaluateGitHubApiMaintenanceAuth({
        content: review.data, filePath: review.path, javascript: true, lifecycle,
      }).shouldNarrow) {
        if (review.other) alerts.set(review.other.ruleId, review.other);
        else alerts.delete('content-sensitive-network');
      }
    }
    const session = sessions?.finding(path => hooks.ownsRegularFile(path));
    if (session?.filePath) deferred.push([session.filePath, session]);
    for (const finding of hooks.pluginFindings()) emit(finding);
    const owned = new Map<string, ScanFinding>();
    for (const [path, f] of deferred) {
      if (alerts.has(f.ruleId) || !hooks.ownsRegularFile(path)) continue;
      const prev = owned.get(f.ruleId);
      if (!prev || prev.severity !== Level.Critical && f.severity === Level.Critical) owned.set(f.ruleId, f);
    }
    for (const f of owned.values()) {
      emit(f);
      const ref = f.sourceReference;
      if (integrity.strong && f.filePath && ref?.fileSha256) verifiedSourceReferences.push({
        ruleId: f.ruleId, filePath: f.filePath, fileSha256: ref.fileSha256, referenceSha256: ref.sha256,
      });
    }
  }
  // A skipped file must not discard independent evidence from fully inspected entry points.
  if (unreadable) partial ??= 'A text member contains NUL bytes or invalid UTF-8 and could not be inspected.';
  if (partial) emit(alert('content-scan-incomplete', partial,
    'Inspect the remaining files in an isolated environment before installation.'));
  return result(undefined, behavior?.summary);

  function scanFile(filePath: string, path: string, data: Buffer, text: string, ext: string, redact: boolean) {
    const js = JS.has(ext), html = ext === '.html';
    if (js || ext === '.py' || ext === '.sh' || ext === '.bash') hooks.observeHookSource(path, text);
    const owned = (f?: ScanFinding) => { if (f) deferred.push([path, f]); };
    const location = (m: Match) => ({ filePath, lineNumber: m.line, codeSnippet: redact ? undefined : m.snippet });
    const span = ({ start, end, redact }: { start: number; end: number; redact?: boolean }) =>
      ({ line: lineAt(text, start), snippet: redact ? undefined : text.slice(start, Math.min(end, start + 240)) });
    const sensitive = SENSITIVE_ENV_PATTERN.test(text) && NETWORK_PATTERN.test(text), dynamic = hasDynamicExecutionCandidate(text);
    const child = js && text.includes('require') && /[+\\]/.test(text), download = js && hasDownloadExecutionCandidate(text);
    const browser = js && text.includes('fetch') && text.includes('XMLHttpRequest') && text.includes('Response');
    const fetch = js && text.includes('fetch') && (text.includes('require') || text.includes('import'));
    const hidden = js && hasConcealedCodeCandidate(text), shell = js && hasRemoteShellCandidate(text);
    const secrets = js && hasSecretFlowCandidate(text), environment = js && hasEnvironmentRequestCandidate(text);
    // Only the general signals can use a prefix. Evidence used to activate a hook needs the full token stream.
    const tokenize = () => tokenizeSourceDetailed(text, { maxTokens: limit });
    let lexical = js && (sensitive || dynamic || child || browser || fetch || download || hidden || shell || secrets || environment)
      ? tokenize() : undefined;
    if (js) {
      hooks.observeSource(path, text);
      function check<T>(candidate: (text: string) => boolean, find: (text: string, path: string, t: Tokens) => T, file = path) {
        if (candidate(text) && !(lexical ??= tokenize()).truncated) return find(text, file, lexical.tokens);
      }
      const startup = (f?: ScanFinding) => hooks.addStartupFinding(path, f);
      hooks.addBrowserFinding(path, check(hasBrowserDisclosureCandidate, (s, p, t) => findBrowserEvidence(s, p, t, limit)));
      hooks.addExportOutput(path, check(hasExportOutputCandidate, (s, p, t) => findExportOutput(s, p, t, limit)));
      hooks.addPrivatePublication(path, check(hasPrivatePublicationCandidate, (s, p, t) => findPrivatePublication(s, p, t, limit)));
      startup(check(hasScheduledPublicationCandidate, findScheduledPublication));
      startup(check(hasStartupHostCandidate, findStartupHostDisclosure));
      startup(check(hasStreamCommandCandidate, findStreamCommand));
      startup(check(hasHostQueryCandidate, findStartupHostQuery));
      startup(check(hasDependencyProbeCandidate, findDependencyProbe));
      startup(check(hasSessionRelayCandidate, (s, p, t) => findSessionRelay(s, p, t, limit)));
      startup(check(hasProfileTableCandidate, (s, p, t) => findProfileTable(s, p, t, limit)));
      const collector = check(hasCollectorProbeCandidate, (s, p, t) => findCollectorProbe(s, p, t, limit));
      if (collector?.installOnly) hooks.add(path, collector.finding);
      else startup(collector?.finding);
      hooks.addPluginResponses(path, check(hasPluginResponseCandidate, findPluginHostResponses));
      owned(check(hasSshAuthorizationCandidate, findSshAuthorization));
      const stream = check(hasEnvironmentStreamCandidate, findInstallEnvironmentStream);
      const worker = check(hasInstallWorkerCandidate, findInstallWorker);
      hooks.add(path, stream?.finding, undefined, stream?.format);
      hooks.add(path, worker?.finding, worker?.target);
      hooks.add(path, check(hasServicePersistenceCandidate, findServicePersistence));
      hooks.add(path, check(hasInstallHistoryCandidate, findInstallHistory));
      hooks.add(path, check(hasInstallCommandOutputCandidate, (s, p, t) => findInstallCommandOutput(s, p, t, limit)));
      hooks.add(path, check(hasInstallStreamLaunchCandidate, findInstallStreamLaunch));
      hooks.addTransfer(path, check(hasWrittenTransferCandidate, (s, _, t) => findWrittenTransfer(s, t)),
        check(hasSensitiveRequestCandidate, (s, _, t) => findSensitiveRequest(s, t)));
      owned(check(hasDynamicInputCandidate, (s, p, t) => findDynamicInput(s, p, t, limit)));
      emit(check(hasSocketShellCandidate, findSocketShell, filePath));
    }
    const t = lexical?.tokens;
    if (lexical && t) {
      if (lexical.truncated) partial ??= 'Source token inspection reached its configured budget.';
      const table = hidden && !lexical.truncated && t.length <= 8192 ? concealedConstants(t, text) : undefined;
      if (child) scanProcessContent(text, filePath, t).forEach(emit);
      if (browser) scanBrowserContent(text, filePath, t).forEach(emit);
      if (download) scanDownloadExecution(text, filePath, t).forEach(emit);
      if (hidden) scanConcealedContent(text, filePath, t, table).forEach(emit);
      const view = table && hostFlowTokens(t, table);
      if (view) {
        hooks.addTransfer(path, undefined, findSensitiveRequest(text, view));
        hooks.addStartupFinding(path, findStartupHostQuery(text, path, view));
      }
      const secret = secrets && findSecretExfiltration(text, t);
      if (secret) emit(alert('content-secret-exfiltration',
        `A bounded local flow connects private-key material to fetch headers or body at a literal HTTP(S) endpoint in ${filePath}.`,
        'Do not install until the private-material transmission and destination have been independently reviewed.', location(span(secret))));
    }
    if (js) {
      sessions?.readSource(path, data);
      for (const match of [findSourceReference, findSdkSubscriptionReference]) owned(match(path, data, text, lexical, limit));
    }
    const execution = t && shell && findRemoteShellExecution(text, t);
    const remote = js ? execution && span(execution) : lineForMatch(text, REMOTE_SHELL_PATTERN);
    if (remote) emit(alert('content-remote-shell', `Published source downloads remote content and executes it in ${filePath}.`,
      'Do not install until the download, checksum verification, and executed payload are reviewed.', location(remote)));
    const inline = html && dynamic ? findHtmlDynamicExecution(text, limit) : undefined;
    if (inline?.truncated) partial ??= 'Inline script inspection reached its configured token budget.';
    const encoded = js ? dynamic && t && findDynamicExecution(text, t) : html ? inline?.match : lineForMatch(text, DYNAMIC_EXEC_PATTERN);
    if (encoded && (js || html || ENCODED_PAYLOAD_PATTERN.test(text))) emit(alert('content-obfuscated-exec', js || html
      ? `Published source contains encoded data or decoding operations in dynamic-execution arguments in ${filePath}.`
      : `Published source combines encoded payloads with dynamic execution in ${filePath}.`,
      'Review the dynamic-execution arguments and any decoded code before installation.', location(encoded)));
    const process = lineForMatch(text, PROCESS_EXEC_PATTERN), network = fetch && t && findNetworkExecution(text, t);
    if (network) emit(alert('content-network-exec', `A local fetch response flows into a child-process command or shell input in ${filePath}.`,
      'Verify response provenance and avoid treating untrusted response text as executable commands.', location(span(network))));
    else if (process && !/(?:^|\/)(?:test|tests|__tests__|example|examples|docs?)\//i.test(filePath))
      emit(alert('content-process-exec', `Published runtime source can execute child processes: ${filePath}.`,
        'Confirm process execution is necessary and arguments cannot be influenced by untrusted input.', location(process)));

    const env = sensitive ? js ? sensitiveJsRead(text, t ?? []) : lineForMatch(text, SENSITIVE_ENV_PATTERN) : undefined;
    const guard = env && t && !partial && onlyCredentialGuards(t);
    const transmitted = (!env || guard) && environment && t && findEnvironmentRequest(text, t);
    if (guard && !transmitted) emit(violation(CREDENTIAL_CHECK_RULE,
      'A credential presence check reports a fixed error when configuration is missing.',
      'Verify that these credentials are needed for this package.', { filePath, lineNumber: env.line }));
    else if (transmitted || env) {
      const f = alert('content-sensitive-network', transmitted
        ? `Environment data is passed to an HTTP request body or a remote logging client in ${filePath}.`
        : `Published source reads sensitive environment data and performs network access in ${filePath}.`,
        'Verify no credentials or host information can be transmitted unexpectedly.',
        location({ line: transmitted ? lineAt(text, transmitted.start) : env?.line, snippet: env?.snippet }));
      // A verified maintenance file can only remove the first fallback. Keep the next independent alert.
      if (review) review.other ??= f;
      else if (ordinary && !partial && env && t && data.length <= 16384 && !alerts.has(f.ruleId) && !findEnvironmentRequest(text, t))
        review = { path: filePath, data };
      emit(f);
    }
  }
}
