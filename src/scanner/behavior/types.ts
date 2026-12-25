/** Sanitized facts only. Never include source, endpoint, argument or environment values. */
export type StartupPhase = 'preinstall' | 'install' | 'postinstall' | 'module' | 'bin';
export type InputKind = 'hostname' | 'account' | 'directory' | 'interfaces' | 'environment'
  | 'credential' | 'remote-response' | 'request-input' | 'encoded-config' | 'host-file' | 'encoded-literal'
  | 'browser-cookie';

export interface Location { readonly filePath: string; readonly line: number }
export interface Origin extends Location { readonly kind: InputKind }
export interface ShellTransfer {
  readonly client: 'curl' | 'nslookup'; readonly encoding: 'plain' | 'hex' | 'base64'; readonly readLoop: boolean;
}
/** Two queries require one call site in a single fixed traversal. */
export interface DnsQuery { readonly client: 'node:dns' | 'host' | 'nslookup'; readonly queries: 1 | 2 }
/** Plain text bodies omit the JSON serialization site. */
export interface FileBody { readonly client: 'fetch' | 'node:http' | 'node:https'; readonly json?: Location }
export interface ChunkTransfer {
  readonly split: Location; readonly loop: Location;
  readonly client: FileBody['client']; readonly encoding: 'text' | 'form' | 'json';
}
export interface BrowserCookie {
  readonly client: 'fetch'; readonly field: 'query' | 'body'; readonly encoding: 'plain' | 'uri-component';
}

/** Verified format and activation route. No payload, URL or runtime filename. */
export type EmbeddedCode = { readonly format: 'javascript'; readonly via: 'data-import' }
  | { readonly format: 'pe'; readonly via: 'process'; readonly rename?: Location };

export interface StartupFlow {
  readonly phase: StartupPhase;
  /** Set when import and require resolve different package root targets. */
  readonly moduleLoad?: 'import' | 'require';
  readonly startupPath: readonly string[]; readonly inputs: readonly Origin[];
  readonly sink: Location & { readonly kind: 'http' | 'dns' | 'dynamic-code' | 'command' | 'script-file' };
  /** In-memory provenance of a file write, without the path supplied at runtime. */
  readonly write?: Location;
  /** Transfer within a resolved process invocation, under POSIX shell semantics. */
  readonly shell?: ShellTransfer;
  /** The same read must satisfy this condition to reach the sink. */
  readonly guard?: Location & { readonly kind: 'nonempty-response' | 'nonempty-file' };
  /** One isolated success scenario for the very response used at this sink. */
  readonly responseStatus?: Location & { readonly code: 200 };
  readonly fileBody?: FileBody; readonly embedded?: EmbeddedCode; readonly browserCookie?: BrowserCookie;
  /** Location of the decode. Excludes the field name and the decoded value. */
  readonly decode?: Location & { readonly encoding: 'hex' | 'base64' | 'base64url' };
  /** No query name, account, IP address or resolver value leaves the interpreter. */
  readonly dns?: DnsQuery;
  /** The loop sends every part of one contiguous partition at the same site. */
  readonly chunks?: ChunkTransfer;
  readonly destination: 'external' | 'unresolved' | 'runtime';
}

/** Sources belong to the original string. Their presence in the prefix is uncertain. */
export interface TruncatedPayload {
  readonly cut: Location;
  /** Present for two independently shortened fields, in sources order. */
  readonly secondCut?: Location;
  readonly sources: readonly Origin[];
}
export type ReviewReason = 'unresolved-destination' | 'single-identifier' | 'truncated-payload'
  | 'analysis-limit' | 'unparsed-entry' | 'missing-entry';

export interface StartupReview {
  readonly phase: StartupPhase; readonly reason: ReviewReason; readonly location: Location; readonly flow?: StartupFlow;
  readonly truncated?: TruncatedPayload;
  /** The external target only applies if an environment setting is absent. */
  readonly fallback?: Location;
}

/** A reachable operation alone is evidence for comparison, never an alert. */
export type StartupOperation = 'external-request' | 'process-launch' | 'dynamic-code' |
  'sensitive-file-read' | 'file-write' | 'host-identity';
export interface StartupActivity { readonly phase: StartupPhase; readonly operation: StartupOperation }

/** Coverage is independent from the archive reader's byte-coverage status. */
export interface StartupAnalysis {
  readonly entries: number; readonly parsedFiles: number;
  /** Optional runtime entry paths that exceeded the analysis budget or could not be parsed. */
  readonly deferredRuntimePaths: number;
  readonly reviews: readonly StartupReview[];
  /** Distinct phase/operation pairs. Older scans can lack this field. */
  readonly activities?: readonly StartupActivity[];
}
