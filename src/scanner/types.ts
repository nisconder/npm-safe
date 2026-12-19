/** Public report shapes. Optional fields also keep older stored reports readable. */
export enum SecurityLevel { Safe = 'safe', Suspicious = 'suspicious', Dangerous = 'dangerous', Unknown = 'unknown' }
export enum Severity { Low = 'low', Medium = 'medium', High = 'high', Critical = 'critical' }
export enum ScanType { Static = 'static', Llm = 'llm' }
export enum FindingCategory {
  InstallScript = 'install-script', CodeObfuscation = 'code-obfuscation', BinaryDownload = 'binary-download',
  SensitiveExposure = 'sensitive-exposure', Typosquatting = 'typosquatting', SuspiciousDep = 'suspicious-dependency',
  HomographAttack = 'homograph-attack', RegistryMismatch = 'registry-mismatch',
  KnownMalicious = 'known-malicious', Informational = 'informational',
}

interface Classification { readonly severity: Severity; readonly category: FindingCategory }
export interface ScanFinding extends Classification {
  readonly ruleId: string; readonly ruleName: string; readonly message: string; readonly recommendation?: string;
  /** Archive-relative path and one-based line, if available. */
  readonly filePath?: string; readonly lineNumber?: number; readonly codeSnippet?: string;
  /** Verified startup path and linked evidence. An unverified publication need never run. */
  readonly startupPath?: readonly string[]; readonly startupFlow?: import('./behavior/types.js').StartupFlow;
  readonly publication?: { readonly nameSource: 'randomized'; readonly activation: 'startup' | 'unverified' };
  readonly privatePublication?: { readonly activation: 'unverified'; readonly access: 'public' };
  readonly companionChannel?: { readonly activation: 'conditional'; readonly target: string };
  /** Structural dependency spam evidence. This does not establish execution or compromise. */
  readonly dependencyPadding?: { readonly shape: 'filler-log' | 'test-only' | 'constant-export'; readonly dependencies: number };
  readonly sourceReference?: Readonly<{
    sha256: string; fileSha256?: string; exactFile?: boolean; release: string; advisory: string;
    matchedAnchors: number; totalAnchors: number;
  }>;
  readonly dependencyProbe?: { readonly manifestScope: 'package' | 'ancestor' };
  /** Only categories cross this boundary. Do not retain inputs, code bodies or host identifiers. */
  readonly dynamicInput?: Readonly<{ source: 'request-body' | 'fetch-text' | 'embedded-ciphertext'; sink: 'eval' | 'Function' }>;
  readonly hostDisclosure?: Readonly<{
    channel: 'pre-session-response' | 'url-query' | 'dns-name' | 'http-host' | 'http-path-header';
    fields: readonly ('hostname' | 'os-account' | 'local-directory')[];
  }>;
}

export interface VerifiedSourceReference {
  readonly ruleId: string; readonly filePath: string; readonly fileSha256: string; readonly referenceSha256: string;
}
export interface ContentScanSummary {
  readonly status: 'complete' | 'partial' | 'failed'; readonly truncated: boolean; readonly reason?: string;
  /** Compressed bytes, then the sum of declared regular-file sizes. */
  readonly archiveBytes: number; readonly unpackedBytes: number;
  readonly filesScanned: number; readonly filesSkipped: number; readonly integrityVerified: boolean;
  /** Complete, uniquely owned files of a SHA-256-or-stronger authenticated archive only. */
  readonly verifiedSourceReferences?: readonly VerifiedSourceReference[];
  readonly startupAnalysis?: import('./behavior/types.js').StartupAnalysis;
}
export interface ScanRule extends Classification {
  readonly id: string; readonly name: string; readonly description: string; readonly enabled: boolean;
  match(readme: string, packageJson?: Record<string, unknown>): ScanFinding[];
}

interface Assessment {
  readonly packageName: string; readonly version: string; readonly overallLevel: SecurityLevel; readonly scannedAt: string;
}
export interface StaticScanReport extends Assessment {
  readonly scannerFingerprint?: string; readonly findings: readonly ScanFinding[]; readonly contentScan?: ContentScanSummary;
  /** 0–100, higher is safer. */
  readonly score: number;
}
export interface LlmScanReport {
  readonly enabled: boolean; readonly reason?: string; readonly summary?: string; readonly functionalMatch?: boolean;
  /** 0–100, higher is more suspicious. */
  readonly suspiciousScore?: number; readonly findings?: readonly ScanFinding[]; readonly scannedAt?: string;
}
export interface ScanReport extends Assessment {
  readonly staticScan: StaticScanReport; readonly llmScan?: LlmScanReport; readonly overallScore: number;
}
export interface SecuritySummary {
  readonly packageName: string; readonly latestVersion: string; readonly overallLevel: SecurityLevel; readonly overallScore: number;
  readonly findingCount: number; readonly criticalCount: number; readonly highCount: number;
  readonly mediumCount: number; readonly lowCount: number; readonly lastScanned: string | null; readonly cachedAt: string;
}
