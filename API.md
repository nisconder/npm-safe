# @npm-safe/core API Reference (Phase 1)

This document describes every public export from `@npm-safe/core` in Phase 1. Signatures are copied from the source and reflect the exact runtime behaviour of the code at `src/`.

The current source additionally exports [release-comparison types and helpers](docs/release-diff.md#api).
`NpmSafeEngine.comparePackageVersions(name, fromVersion, toVersion, { signal? })`
returns `Promise<ReleaseDiffReport>` for two exact published versions. See that
reference for evidence matching, manifest fields and incomplete comparisons.

---

## Table of Contents

- [Installation](#installation)
- [Import Notes](#import-notes)
- [NpmSafeEngine](#npmsafeengine)
- [NpmSafeEngineOptions](#npmsafeengineoptions)
- [CheckResult](#checkresult)
- [Installation Risk](#installation-risk)
  - [InstallRiskAssessment](#installriskassessment)
  - [InstallRiskCheck](#installriskcheck)
  - [InstallRiskFinding](#installriskfinding)
- [Enums](#enums)
  - [SecurityLevel](#securitylevel)
  - [Severity](#severity)
  - [ScanType](#scantype)
  - [FindingCategory](#findingcategory)
- [Scanner Types](#scanner-types)
  - [ScanFinding](#scanfinding)
  - [ScanRule](#scanrule)
  - [StaticScanReport](#staticscanreport)
  - [ContentScanSummary](#contentscansummary)
  - [PackageContentScan API](#packagecontentscan-api)
  - [LlmScanReport](#llmscanreport)
  - [ScanReport](#scanreport)
  - [SecuritySummary](#securitysummary)
- [LLM Providers](#llm-providers)
  - [LlmProviderType](#llmprovidertype)
  - [LlmProviderOptions](#llmprovideroptions)
  - [createLlmProvider](#createllmprovider)
  - [OpenAICompatibleLlmProvider](#openaicompatiblellmprovider)
  - [GeminiLlmProvider](#geminillmprovider)
  - [AnthropicLlmProvider](#anthropicllmprovider)
  - [Environment Variables](#environment-variables)
- [Registry Types](#registry-types)
  - [NpmRegistryError](#npmregistryerror)
  - [PackageMetadata](#packagemetadata)
  - [AbbreviatedVersion](#abbreviatedversion)
  - [DistMetadata](#distmetadata)
  - [SearchResult](#searchresult)
  - [ValidationResult](#validationresult)
  - [PackageIdentifier](#packageidentifier)
  - [PackageRepository](#packagerepository)
  - [PackagePerson](#packageperson)
  - [DomainValidationResult](#domainvalidationresult)
- [Internal But Reusable Exports](#internal-but-reusable-exports)
  - [Registry Client](#registry-client)
  - [Static Analyzer](#static-analyzer)
  - [Database Manager](#database-manager)
  - [Cache Manager](#cache-manager)
  - [Rate Limiter (Token Bucket)](#rate-limiter-token-bucket)
  - [Refresh Scheduler](#refresh-scheduler)
  - [Validator Functions](#validator-functions)

---

## Installation

```bash
pnpm add @npm-safe/core
```

Since 2.2.0, the package includes the SQLite declarations used by
`DatabaseManager.getDb()`. The production installation is checked with
TypeScript in strict mode under both NodeNext and Bundler resolution.

## Import Notes

All TypeScript enums in this package are **string enums**. They exist at runtime as values and must be imported with a value import, not a type-only import:

```ts
// Correct — SecurityLevel is a runtime value
import { SecurityLevel } from '@npm-safe/core';

// Incorrect — will not compile
import type { SecurityLevel } from '@npm-safe/core';
```

Interfaces and type aliases may use `import type`:

```ts
import type { CheckResult, ScanFinding } from '@npm-safe/core';
```

The same distinction applies to the LLM provider exports. `LlmProviderType` is
a runtime value, so it must use a value import:

```ts
import { LlmProviderType } from '@npm-safe/core';
```

`LlmProviderOptions` and the other LLM interfaces are types and may use
`import type`.

---

## NpmSafeEngine

The main facade class. Composes the database, cache, registry client, rate limiter, static analyser, and refresh scheduler into a single public API surface.

```ts
class NpmSafeEngine
```

### Constructor

```ts
constructor(options?: NpmSafeEngineOptions)
```

Creates all internal collaborators (DatabaseManager, CacheManager, NpmRegistryClient, TokenBucket, StaticAnalyzer, RefreshScheduler) using the defaults or values provided in `options`.

### Methods

#### checkPackage

```ts
checkPackage(name: string, options?: PackageCheckOptions): Promise<CheckResult>
```

Pass a name or a registry selector such as `@scope/pkg@1.2.3`, `pkg@^2` or
`pkg@next`. Supply the selector inline or in `options.version` only once.
`parseRegistrySpec(spec)` returns `{ name, version? }` and rejects unsupported
sources. The engine returns cached data if still fresh,
otherwise fetches from the registry, runs static analysis, and caches the
result. Set `options.deep` to download, verify, and inspect the selected
version's published tarball. A cached metadata-only result is upgraded on the
first deep check, then the content summary is reused.

```ts
interface PackageCheckOptions {
  readonly version?: string; // exact version, dist-tag, or semver range; default latest
  readonly deep?: boolean; // default false
  readonly localFirst?: boolean; // consult the local malware index and enable deep inspection
  readonly reviewBudget?: SourceReviewBudget; // shared limits, requires localFirst
}
```

A registry 404 normally returns `exists: false` and an unknown security level. With `localFirst: true` and an exact version, an explicit advisory for that version can still be reported when the public registry no longer serves the release. In that case, `unavailableRelease.version` identifies the requested version, `security.overallLevel` is `dangerous`, and `security.malwareAdvisories` supplies the evidence. The selected version is empty and both the static report and registry metadata are null. A verified public registry takedown with only a package-wide warning returns an unknown security level for the requested release. Network failures and timeouts propagate to the caller.

#### registryScope

`engine.registryScope` returns `npm-public` for the official registry and
`custom` for other registry configurations. Nonempty `ci --json` reports
include this additive field. It never contains a private registry address.
A missing field provides no source identity. A file is a user-supplied snapshot,
not authenticated proof of a build or a new policy decision.

#### resolveReleaseVersion

`engine.resolveReleaseVersion(name, selector, { signal? })` resolves a version,
dist-tag or semver range against fresh registry metadata and verifies the manifest
identity. It returns an exact version without downloading either archive. Show
the resolved pair before calling `comparePackageVersions` with those pins.

#### assessInstallRisk

```ts
assessInstallRisk(input: string, profile?: string, targetKind?: InstallRiskTargetKind): Promise<InstallRiskAssessment>
```

Resolve an npm package spec or public GitHub repository and return the data for
a red / amber / green installation risk card. npm tags are resolved to an
exact published version and their tarballs are downloaded, integrity-checked,
and inspected in memory. GitHub refs are resolved to a commit SHA through the
public GitHub API.

The assessment checks install lifecycle scripts, suspicious dependency specs,
and the available static source evidence. GitHub sources also check `prepack`,
`prepare`, and `postpack`, which can run while a git dependency is packaged.
`targetKind` defaults to `auto`:
packages declaring a `dsh` field (including malformed declarations),
`engines.dsh`, the exact `dsh-plugin` keyword, or an
`@deepseek-ai/dsh-tools` peer are classified as DSH plugins. The package name
and npm/GitHub source do not determine its type. Pass `npm` or `dsh-plugin`
to explicitly select the contract; other values are rejected before requests.

Only DSH plugin targets check duplicated host runtime dependencies,
`dsh.bundle.patch`, published patch files, and the `@deepseek-ai/dsh-tools`
peer range. Ordinary npm packages do not fetch the DSH compatibility baseline.
The report's `packageKind` records the selected contract independently of
`sourceKind`. `safeInstallCommand` uses `npm install` for ordinary npm packages
or `dsh plugin --profile ... add` for plugins, always with the resolved immutable
source and `--ignore-scripts` when install lifecycle scripts are present.
The method is advisory and never executes the command or installs a package.
`coverage.status` distinguishes `manifest-only` (GitHub), `unavailable` (no
archive report), `failed`, `partial` and `complete`. Archive coverage, digest
verification and startup coverage are independent. `filesScanned`,
`filesSkipped`, `truncated`, optional `reason`, `startupReviews`,
`deferredRuntimePaths` and `integrityMismatch` describe the available evidence.
When available, `skippedText` lists up to eight text members skipped due to a
byte limit or unreadable encoding. Paths are shortened to 240 characters.
Binary files and links can contribute to `filesSkipped` independently.
`severeFindings` counts all high and critical scanner signals. At most six
scanner rows are shown alongside manifest checks. `omittedFindings` counts the
remaining non-low, non-duplicate rows, which still contribute to the decision.
`profile` defaults to `web` and applies to DSH plugin commands.

```ts
const card = await engine.assessInstallRisk('@scope/dsh-plugin');
console.log(card.riskLevel, card.safeInstallCommand);
const npmCard = await engine.assessInstallRisk('lodash', 'web', 'npm');
console.log(npmCard.packageKind, npmCard.safeInstallCommand);
```

#### checkPackages

```ts
checkPackages(
  names: readonly string[],
  options?: BatchCheckOptions,
): Promise<BatchPackageResult[]>
```

Check multiple names or selectors in parallel with a shared concurrency cap.
Each check consumes one token. Failed checks yield `{ name, ok: false, error }`.
Results stay in input order. In `checkPackages(['lodash@^4', 'lodash@4.17.21'])`,
each row keeps the original selector as `name`. Read the resolved identity
from `result.packageName` and `result.latestVersion`.

```ts
interface BatchCheckOptions {
  readonly concurrency?: number; // default 5
  readonly deep?: boolean; // inspect every selected package tarball
  readonly localFirst?: boolean; // use the local public npm advisory index
  readonly reviewBudget?: SourceReviewBudget; // the same object is used by all workers
  readonly forceRefresh?: boolean; // re-fetch cached package metadata
  readonly onProgress?: (done: number, total: number, entry: BatchPackageResult) => void;
}

interface BatchPackageResult {
  readonly name: string;
  readonly ok: boolean;
  readonly result?: CheckResult;
  readonly error?: string;
}
```

Use `checkPackage` when the raw error must propagate to the caller.

#### searchPackages

```ts
searchPackages(query: string, size?: number): Promise<SearchResult[]>
```

Search the npm registry for packages matching a text query. Delegates to `NpmRegistryClient.searchPackages`. `size` defaults to `20`.

#### getWatchlist

```ts
getWatchlist(): Promise<string[]>
```

Returns the list of package names currently on the watchlist, in insertion order.

#### addToWatchlist

```ts
addToWatchlist(name: string): Promise<void>
```

Add a package to the watchlist. Idempotent: adding a name already watched is a no-op.

#### removeFromWatchlist

```ts
removeFromWatchlist(name: string): Promise<void>
```

Remove a package from the watchlist. No-op if the name was not watched.

#### refreshPackage

```ts
refreshPackage(name: string): Promise<boolean>
```

Refresh a single package: fetch its latest metadata from the registry, re-run static analysis, and persist the results. Per-package failures are surfaced via the scheduler's `refresh:error` event rather than thrown; the returned promise resolves after emitting the error so a failing package does not abort a batch.

#### refreshAll

```ts
refreshAll(): Promise<boolean>
```

Refresh every package whose cached metadata has passed its TTL. Packages are processed sequentially so the rate limiter is respected.

#### startAutoRefresh

```ts
startAutoRefresh(intervalMs?: number): void
```

Start the periodic auto-refresh loop. Returns `void`, not a Promise. The first refresh cycle kicks off immediately in the background; subsequent cycles repeat at `intervalMs`. Defaults to `3_600_000` (1 hour). Calling while already running resets the interval (idempotent restart).

#### stopAutoRefresh

```ts
stopAutoRefresh(): void
```

Stop the periodic auto-refresh loop. Safe to call when the scheduler is not running. Any in-flight refresh continues to completion.

#### getSetting

```ts
getSetting(key: string): Promise<string | null>
```

Retrieve a setting value by key. Returns `null` when the key is unset.

#### setSetting

```ts
setSetting(key: string, value: string): Promise<void>
```

Upsert a setting value by key (INSERT OR REPLACE semantics).

#### recordCheckHistory

```ts
recordCheckHistory(result: CheckResult): Promise<void>
```

Append a successful check to the persistent history table
(`check_history`, newest-first, capped at 1000). No-op when `result.exists`
is `false`. Both the CLI and the desktop extension use this, so history is
shared across frontends.

#### recordHistoryEntry

```ts
recordHistoryEntry(entry: {
  readonly packageName: string;
  readonly version?: string;
  readonly origin?: HistoryOrigin;
  readonly level: string;
  readonly score: number;
  readonly timestamp: string;
}): Promise<void>
```

Append a raw history entry directly (used for legacy `history.json`
migration). Desktop installation checks include an optional `origin` with
`sourceKind` (`npm` or `github`), `targetKind` (`auto`, `npm` or `dsh-plugin`),
and `pinnedSpec`. Registry pins must match the name and exact version. For
GitHub, omit `version` and pass `github:owner/repo#<40 hex characters>`.
The base row stores this locator so older readers cannot silently switch to
a similarly named registry package. The display name and mode are restored
on read. Source rows are inserted atomically and removed on eviction or clear.

#### getCheckHistory

```ts
getCheckHistory(limit?: number): Promise<ReadonlyArray<{
  readonly packageName: string;
  readonly version?: string;
  readonly origin?: HistoryOrigin;
  readonly level: string;
  readonly score: number;
  readonly timestamp: string;
}>>
```

Return the persistent check history, newest first. Entries from older clients
can omit the version. The engine never assigns a current release to an older row.

#### clearCheckHistory

```ts
clearCheckHistory(): Promise<void>
```

Remove every entry from the persistent check history.

#### close

```ts
close(): void
```

Release all resources held by the engine. Stops the auto-refresh scheduler, disposes the rate limiter timer, and closes the database connection. Idempotent. After calling this method the engine instance must not be used for further operations.

#### registerRule

```ts
registerRule(rule: ScanRule): void
```

Register a scan rule at runtime. A rule with the same id replaces the existing one (keeping its position in the registration order).

#### unregisterRule

```ts
unregisterRule(ruleId: string): boolean
```

Remove a scan rule by id. Returns `true` if a rule was removed, `false` if no such rule exists.

#### listRules

```ts
listRules(): RuleDescriptor[]
```

Describe every registered rule with its effective status (enabled state and severity after config overrides, plus `source: 'builtin' | 'plugin'`), in registration order.

#### setRuleEnabled

```ts
setRuleEnabled(ruleId: string, enabled: boolean): void
```

Enable or disable a rule. Persisted in the rules config file (`~/.npm-safe/rules.json` by default).

#### setRuleSeverity

```ts
setRuleSeverity(ruleId: string, severity: Severity | undefined): void
```

Override a rule's severity. Persisted. Pass `undefined` to clear the override and return to the rule's default severity.

#### setRuleOptions

```ts
setRuleOptions(ruleId: string, options: Readonly<Record<string, unknown>>): void
```

Set free-form options for a rule. Persisted. Rule implementations can read these via `RuleConfigManager`.

#### getRuleConfig

```ts
getRuleConfig(): RuleConfigManager
```

Access the rule configuration manager for low-level inspection.

#### loadRulePlugins

```ts
loadRulePlugins(dir?: string): Promise<number>
```

Load third-party rules from a directory of ES module files (`*.mjs` / `*.js`). Each file may export `rule`, `rules`, or `default` holding one or more `ScanRule`s. Files that fail to load are skipped. Defaults to `~/.npm-safe/rules/`. Returns the number of rules loaded. Also invoked automatically at engine startup.

#### getLlmConfig

```ts
getLlmConfig(): LlmConfig
```

Returns the current persisted LLM configuration, including the raw API key. This is useful for programmatic editing; prefer `getLlmStatus()` for display.

#### getLlmStatus

```ts
getLlmStatus(): LlmStatus
```

Returns a masked, display-safe view of the LLM configuration: enabled state, provider, whether an API key is configured, effective model, base URL, and a masked API key.

#### setLlmConfig

```ts
setLlmConfig(update: LlmConfigUpdate): void
```

Update the persisted LLM configuration and recreate the provider. Pass `{ enabled: false }` to disable LLM scanning entirely. The provider is re-evaluated immediately, so the next `checkPackage` or refresh will use the new configuration.

`reasoningEffort` accepts `none`, `low`, `high` or `max`. Omission or `undefined`
preserves the current override; `null` clears it and restores the service default.
The override is sent as `reasoning_effort` only by the OpenAI-compatible provider.
The CLI equivalents are `npm-safe llm set-reasoning-effort none` and
`npm-safe llm set-reasoning-effort default`; `llm status` shows the selection.

#### testLlmConnection

```ts
testLlmConnection(): Promise<boolean>
```

Send a test request to the configured LLM provider. Returns `true` if the provider is enabled, configured, and the test request succeeds. Returns `false` when disabled or unconfigured.

---

## Installation Risk

`InstallRiskTargetKind` is `'auto' | 'npm' | 'dsh-plugin'` and
`InstallRiskPackageKind` is `'npm' | 'dsh-plugin'`. The pure
`classifyInstallRiskPackage(manifest, targetKind?)` and
`analyzeInstallManifest(input)` exports use the same classification as the
engine. `analyzeDshPluginManifest(input)` retains its strict DSH-only behavior
for existing callers, regardless of whether the manifest declares a bundle.

### InstallRiskAssessment

```ts
interface InstallRiskAssessment {
  readonly input: string;
  readonly sourceKind: 'npm' | 'github';
  readonly packageKind: 'npm' | 'dsh-plugin';
  readonly sourceLabel: string;
  readonly sourceUrl: string;
  readonly packageName: string;
  readonly version: string;
  readonly pinnedSpec: string;
  readonly safeInstallCommand: string;
  readonly riskLevel: 'low' | 'medium' | 'high';
  readonly safetyScore: number;
  readonly summary: string;
  readonly checks: readonly InstallRiskCheck[];
  readonly findings: readonly InstallRiskFinding[];
  readonly integrityVerified: boolean | null;
  readonly inspectedAt: string;
}
```

### InstallRiskCheck

```ts
interface InstallRiskCheck {
  readonly id: string;
  readonly label: string;
  readonly status: 'pass' | 'warning' | 'danger' | 'unknown';
  readonly detail: string;
}
```

### InstallRiskFinding

```ts
interface InstallRiskFinding {
  readonly id: string;
  readonly title: string;
  readonly detail: string;
  readonly severity: 'info' | 'warning' | 'danger';
  readonly recommendation: string;
  readonly filePath?: string;
  readonly lineNumber?: number;
}
```

Scanner findings can provide a package-relative display path and a one-based
line. The location fields omit unsafe paths and source snippets.
Treat the location as untrusted text. It may describe an archive member that
has never existed on the local filesystem.

### Build and use the public npm advisory index

From a source checkout, run `python scripts/build-malware-index.py` to build or refresh the index. The installed core package includes the same builder at `scripts/build-malware-index.py`. For an offline build, supply `--archive <npm-all.zip> --sha256 <digest>`. Select a custom database with `--output <path>` and the `NPM_SAFE_MALWARE_INDEX` environment variable.

Pass `{ localFirst: true }` to the SDK or run `npm-safe ci --lockfile --local-first --json`. The result reports local advisory matches under `security.malwareAdvisories`. An index miss describes the coverage of that snapshot.

### Bound source review across a batch

```ts
import { NpmSafeEngine, SourceReviewBudget } from '@npm-safe/core';

const engine = new NpmSafeEngine();
const budget = new SourceReviewBudget({ maxCalls: 0 });
try {
  const results = await engine.checkPackages(['lodash', 'typescript'], {
    localFirst: true, concurrency: 2, reviewBudget: budget,
  });
  console.log(results.map(r => r.result?.security.reviewRoute));
  console.log(budget.usedCalls, budget.usedPromptChars);
} finally {
  engine.close();
}
```

This example prohibits model requests. Registry reads still occur. To permit source
review, configure a provider, enable source review and give the budget a positive
`maxCalls`. Optional `maxPromptChars` counts UTF-16 code units in system and user
prompts, including repeated source. Provider output, request framing, tokens and
billing are separate quantities. Reservations are synchronous. A failed provider
call consumes its reservation. A denied request consumes nothing. Exhausting either
limit sets `security.sourceReview.budgetExhausted` when a request was stopped.
Use a new budget instance for a new allowance.

### Interpret entry-point evidence

With deep inspection, `security.staticScan.contentScan.startupAnalysis` reports
the number of selected entries and parsed files. `reviews` identifies unresolved
evidence. `deferredRuntimePaths` counts optional command or import paths where
parsing or the resource budget prevented analysis. Archive byte coverage and
entry-point coverage are independent.

For a method-specific root export, `startupFlow.moduleLoad` is `'import'` or
`'require'` and `phase` is `'module'`. The optional field describes how the
scanner resolved the root. A shared target or a plain `main` entry omits
it. Distinct targets receive separate lexical environments and share the
archive traversal budget. A command entry can also be an import target, so
`entries` counts selected entry points and `parsedFiles` counts distinct
parsed files. The same method information is available on a review's
optional `flow`.

Some findings describe the published files or a conditional action.
Check these optional properties on a `ScanFinding` before assuming that
installation triggers the behavior.

| Field | Meaning |
|---|---|
| `dependencyPadding.shape` | `filler-log` identifies placeholder output, `test-only` a test with a missing implementation, and `constant-export` a fixed return value under a computation claim. |
| `dependencyPadding.dependencies` | The number of declared runtime dependencies inspected for that structural finding. |
| `privatePublication` | `access: 'public'` records the requested publication access. `activation: 'unverified'` leaves the caller unresolved. |
| `companionChannel` | `target` identifies a bundled helper. `activation: 'conditional'` means the entry invokes it only under a condition. |

These fields are independent of `startupFlow`. For example, a finding
about a mechanically invalid entry does not need a reachable startup path.
See the [entry and publication checks](docs/source-review.md#entry-and-publication-evidence).

A finding's `startupFlow` links input categories and source locations to a sink
and, for a script file, its write location. The phase is one of `preinstall`,
`install`, `postinstall`, `module` or `bin`. A command requires invocation and
a module requires loading. A standalone publication finding with
`publication.activation === 'unverified'` describes bundled logic without claiming
that installation invokes it. See [analysis boundaries](docs/source-review.md#startup-evidence-and-review-limits).

For a supported shell transfer, `startupFlow.shell` has the exported
`ShellTransfer` type. It identifies the client (`curl` or `nslookup`), the
encoding (`plain`, `hex` or `base64`) and the boolean `readLoop`. The location
points to the process call or to the root manifest for a direct lifecycle
script. The manifest location falls back to line 1 when the literal cannot be
located uniquely. A nonempty check on the same fetch text can add
`startupFlow.guard` with `kind: 'nonempty-response'`, `filePath` and `line`.
Both properties are optional. These facts omit command arguments, payloads
and network addresses. Other finding types can still include source excerpts.

An `encoded-config` input identifies a read of bundled JSON from an install
hook. Its optional `startupFlow.decode` records the decoding call's `filePath`,
`line` and `encoding` (`hex`, `base64` or `base64url`). The sink identifies
the interpreter call. These locations point to code. The evidence omits the
JSON path, field name and contents.

An `encoded-literal` input points to a Base64 string in a source file.
For `content-startup-embedded-code`, the exported `EmbeddedCode` type
describes `startupFlow.embedded`. Inspect `format` to distinguish the two routes.

- `javascript` has `via: 'data-import'`. The sink is a dynamic import.
- `pe` has `via: 'process'`. The sink is a process call. The write location
  appears on `startupFlow.write`, and an optional move appears on
  `startupFlow.embedded.rename`.

Both include the `startupFlow.decode` location with `encoding: 'base64'`.
The flow omits the literal, decoded bytes, URL and runtime file paths.
A matching header or parsed module does not prove successful execution.

A `browser-cookie` input records the getter location in a module that can
load in a browser. For `content-startup-browser-cookie`, the exported
`BrowserCookie` type describes `startupFlow.browserCookie`. Its `client`
is `fetch`. The `field` is `query` or `body` and the `encoding` is `plain`
or `uri-component`. The HTTP sink identifies the request site. The flow
omits cookie text, parameter names and URLs. A fixed external host can be
the page's own host. Neither cookie availability nor delivery is verified.

For dynamic DNS evidence, `startupFlow.dns` has the exported `DnsQuery` type.
`client` is `node:dns`, `host` or `nslookup`. A `queries` value of 1 means the
input categories reached one query. A value of 2 means that two iterations
at a single call site contributed different identifiers to the same fixed
suffix. Query names, account values and resolver addresses are omitted.
Use `phase` to distinguish a module or command invocation from an install hook.

For a matched install-time upload, `startupFlow.fileBody` has the exported
`FileBody` type. Its `client` is `fetch`, `node:http` or `node:https`.
The optional `json` location points to serialization. A `host-file` input
represents a UTF-8 read from an absolute path, paired in the same JSON
record with a host or account identifier. The evidence makes no assertion
about the file's contents. A guarded credentials-file upload uses the
existing `credential` input. For either case the optional guard can now have
`kind: 'nonempty-file'`. The sink points to the fetch, write or end call.
All locations refer to package source. The supplied filesystem path, request
address and body are excluded from these fields.

When a flow depends on a successful HTTP response,
`startupFlow.responseStatus` identifies the first status read and the
assumed code `200`. A `startupFlow.chunks` value records where the string
was split and where each part was sent, plus the client and encoding.
The exported `ChunkTransfer` type describes those locations.

An unresolved review can carry `fallback`, the source location of a
default destination. A `truncated-payload` review can carry `truncated`,
with the cut location, an optional `secondCut` and the original sources.
These locations do not establish which fields survived the cut. See
`StartupReview` and `TruncatedPayload` for the optional fields.

With startup coverage, `activities` lists distinct phase and operation pairs.
These observations carry no source values and do not raise the verdict on
their own. `comparePackageVersions(name, from, to)` includes
`startupActivities` with `beforeOnly`, `afterOnly` and `shared` observations.
Check its own `status` even when the overall diff completed. A `limited`
comparison lists its reasons. Missing entry coverage, unverified archives,
incompatible scans or unresolved paths prevent confident comparison.
Even `comparable` only describes what these scans observed.

### Prioritize a bounded local review

Pass deep results and opaque release IDs to the SDK. Keep the ID-to-release
mapping locally. The optional diff must belong to the same release as its
later snapshot. Omit it for single scans.

```ts
import { planEvidenceReview, type CheckResult, type ReleaseDiffReport } from '@npm-safe/core';
import { randomBytes } from 'node:crypto';

function plan(results: { scan: CheckResult, diff?: ReleaseDiffReport }[]) {
  const records = results.map(({scan, diff}) => {
    const content = scan.security.staticScan?.contentScan;
    const id = randomBytes(32).toString('hex');
    return {
      id, level: scan.security.overallLevel, coverage: content?.status ?? ('unavailable' as const),
      startup: content?.startupAnalysis, change: diff?.startupActivities,
    };
  });
  const queue = planEvidenceReview(records, { maxPackages: 8, maxSummaryChars: 12_000 });
  return { queue, idsInInputOrder: records.map(r => r.id) };
}
```

Each ID must be unique and consist of 64 lowercase hexadecimal characters.
Reuse the same IDs when replaying a selection. The planner orders unknowns
first and favors review gaps, comparable new observations and startup
activities. Equal priorities use ascending ID order. `alreadyAlerted`
contains existing alerts outside the budget. `remaining` counts unselected
non-alerts. A summary that exceeds the remaining allowance is skipped.
`summaryChars` counts UTF-16 units of the selected JSON strings only.
`summarizeReviewCandidate(record)` exposes the identical summary and priority
for inspection. Both functions run locally, preserve verdicts and never send
requests. Provider prompts, output tokens and charges require separate limits.

## NpmSafeEngineOptions

Options accepted by the `NpmSafeEngine` constructor. All fields are optional.

```ts
interface NpmSafeEngineOptions {
  readonly dbPath?: string;
  readonly registryUrl?: string;
  readonly malwareIndexPath?: string;
  readonly rateLimit?: number;
  readonly rateLimitBurst?: number;
  readonly cacheTtlMs?: number;
  readonly llm?: LlmProviderOptions;
  readonly llmConfigPath?: string;
  readonly rulesConfigPath?: string;
  readonly rulesDir?: string;
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `dbPath` | `string` | `'./npm-safe.db'` | Filesystem path to the SQLite database file. |
| `malwareIndexPath` | `string` | `NPM_SAFE_MALWARE_INDEX` or `~/.npm-safe/malware-index.sqlite` | Read-only public npm advisory database for local-first checks. |
| `registryUrl` | `string` | `'https://registry.npmjs.org'` | Base URL of the npm registry. |
| `rateLimit` | `number` | `5` | Token bucket refill rate (tokens per second). |
| `rateLimitBurst` | `number` | `10` | Maximum burst size for the token bucket. |
| `cacheTtlMs` | `number` | `3600000` | Cache TTL for package metadata in milliseconds. |
| `llm` | `LlmProviderOptions` | unset | Optional programmatic semantic security scan backed by any supported LLM provider. |
| `sourceReview` | `boolean` | `false` (or persisted switch) | Opt into source review on deep checks using the configured LLM. |
| `llmConfigPath` | `string` | `'~/.npm-safe/llm.json'` | Path to the LLM provider configuration JSON file. |
| `rulesConfigPath` | `string` | `'~/.npm-safe/rules.json'` | Path to the per-rule configuration JSON file. |
| `rulesDir` | `string` | `'~/.npm-safe/rules/'` | Directory scanned for third-party rule plugin files. |

LLM scanning is optional. The engine loads configuration from `~/.npm-safe/llm.json` (or `llmConfigPath`). Each provider also falls back to its conventional environment variable (`OPENAI_API_KEY`, `GEMINI_API_KEY`, or `ANTHROPIC_API_KEY`) when no API key is persisted. Without a key, legacy metadata LLM scanning is disabled and static scanning remains available. An explicitly requested source review instead reports skipped/unknown and cannot clear an otherwise safe combined result.

---

## CheckResult

Returned by `NpmSafeEngine.checkPackage`.

```ts
interface CheckResult {
  readonly packageName: string;
  readonly exists: boolean;
  readonly latestVersion: string;
  readonly unavailableRelease?: { readonly version: string };
  readonly security: {
    readonly overallLevel: SecurityLevel;
    readonly overallScore: number;
    readonly staticScan: StaticScanReport | null;
    readonly llmScan?: LlmScanReport;
    readonly sourceReview?: SourceReviewReport;
    readonly reviewRoute?: LocalReviewRoute;
    readonly malwareAdvisories?: MalwareAdvisoryResult;
  };
  readonly registryInfo: {
    readonly description: string;
    readonly homepage: string;
    readonly repository: string;
  } | null;
  readonly cachedAt: string | null;
}
```

| Field | Description |
|-------|-------------|
| `packageName` | Name of the checked package. |
| `exists` | Whether the selected package release is available on the registry. |
| `latestVersion` | The selected published version, or an empty string when `exists` is `false`. |
| `unavailableRelease.version` | The requested unavailable version to which an explicit local advisory applies. |
| `security.overallLevel` | Overall security level derived from the combined scan. |
| `security.overallScore` | Numeric security score (0-100, higher is safer). |
| `security.staticScan` | Full static scan report, or `null` if one is not available. |
| `security.sourceReview` | Independent source verdict, exact citations, coverage and request accounting. See [source review](docs/source-review.md). |
| `registryInfo.description` | Human-readable description of the package. |
| `registryInfo.homepage` | URL to the package's homepage. |
| `registryInfo.repository` | Repository descriptor as a string (e.g. `"github:user/repo"`). |
| `cachedAt` | ISO-8601 timestamp of when this result was last cached, or `null` when the exact cached-at time is not known. |

---

## Enums

### SecurityLevel

```ts
enum SecurityLevel {
  Safe = 'safe',
  Suspicious = 'suspicious',
  Dangerous = 'dangerous',
  Unknown = 'unknown',
}
```

Overall security classification for a scanned package. String enum, usable in `switch` statements.

### Severity

```ts
enum Severity {
  Low = 'low',
  Medium = 'medium',
  High = 'high',
  Critical = 'critical',
}
```

Severity of an individual scan finding. String enum.

### ScanType

```ts
enum ScanType {
  Static = 'static',
  Llm = 'llm',
}
```

The kind of scan that produced a report or finding. String enum.

### FindingCategory

```ts
enum FindingCategory {
  InstallScript = 'install-script',
  CodeObfuscation = 'code-obfuscation',
  BinaryDownload = 'binary-download',
  SensitiveExposure = 'sensitive-exposure',
  Typosquatting = 'typosquatting',
  SuspiciousDep = 'suspicious-dependency',
  HomographAttack = 'homograph-attack',
  RegistryMismatch = 'registry-mismatch',
  KnownMalicious = 'known-malicious',
  Informational = 'informational',
}
```

Categorisation of what a finding represents. String enum.

---

## Scanner Types

### ScanFinding

A single issue discovered during a security scan. This excerpt shows the
common fields. See [entry-point evidence](#interpret-entry-point-evidence)
for conditional, publication and flow fields, and the
[full interface](src/scanner/types.ts) for all optional properties.

```ts
interface ScanFinding {
  readonly ruleId: string;
  readonly ruleName: string;
  readonly severity: Severity;
  readonly message: string;
  readonly codeSnippet?: string;
  readonly lineNumber?: number;
  readonly filePath?: string;
  readonly recommendation?: string;
  readonly category: FindingCategory;
}
```

| Field | Description |
|-------|-------------|
| `ruleId` | Stable identifier of the rule that produced this finding. |
| `ruleName` | Human-readable name of the rule. |
| `severity` | How severe this finding is. |
| `message` | Human-readable description of the issue. |
| `codeSnippet` | Optional code snippet that triggered the finding. |
| `lineNumber` | Optional 1-based line number where the issue was detected. |
| `filePath` | Optional archive-relative path for a package-content finding. |
| `recommendation` | Optional remediation guidance. |
| `category` | Category classifying the nature of this finding. |

### ScanRule

A rule that inspects package metadata and README content to produce findings.

```ts
interface ScanRule {
  readonly id: string;
  readonly name: string;
  readonly description: string;
  readonly severity: Severity;
  readonly category: FindingCategory;
  readonly enabled: boolean;
  match(readme: string, packageJson?: Record<string, unknown>): ScanFinding[];
}
```

| Field | Description |
|-------|-------------|
| `id` | Stable unique identifier for the rule. |
| `name` | Human-readable name of the rule. |
| `description` | Description of what the rule detects. |
| `severity` | Default severity assigned to findings produced by this rule. |
| `category` | Category assigned to findings produced by this rule. |
| `enabled` | Whether the rule is enabled by default. |
| `match()` | Inspect the given README and/or package.json and return any findings. |

### StaticScanReport

Report produced by a static (non-LLM) scan of a package.

```ts
interface StaticScanReport {
  readonly packageName: string;
  readonly version: string;
  readonly scannerFingerprint?: string;
  readonly overallLevel: SecurityLevel;
  readonly score: number;
  readonly findings: readonly ScanFinding[];
  readonly contentScan?: ContentScanSummary;
  readonly scannedAt: string;
}
```

| Field | Description |
|-------|-------------|
| `packageName` | Name of the scanned package. |
| `version` | Version of the scanned package. |
| `overallLevel` | Overall security level derived from static findings. |
| `scannerFingerprint` | Scanner and rule identity used to check whether a cached report can be reused. |
| `score` | Numeric score from 0 to 100 (higher is safer). |
| `findings` | Findings produced by the static scan. |
| `contentScan` | Deep-scan status and resource counters when content inspection was requested. |
| `scannedAt` | ISO 8601 timestamp of when the scan ran. |

### ContentScanSummary

```ts
interface ContentScanSummary {
  readonly status: 'complete' | 'partial' | 'failed';
  readonly archiveBytes: number;
  readonly unpackedBytes: number;
  readonly filesScanned: number;
  readonly filesSkipped: number;
  readonly integrityVerified: boolean;
  readonly truncated: boolean;
  readonly reason?: string;
  readonly verifiedSourceReferences?: readonly VerifiedSourceReference[];
  readonly startupAnalysis?: StartupAnalysis;
}
```

`partial` means the archive was only partly inspected, for example due to a
file or token limit or an incomplete TAR end marker. A matching verified
source reference can still establish a suspicious finding on a partial scan.
`failed` means download, integrity validation,
decompression, or archive parsing did not complete. `integrityVerified` is
false when neither a supported SRI value nor a valid legacy shasum was present.

### PackageContentScan API

```ts
analyzePackageTarball(
  archive: Buffer,
  options?: PackageContentScanOptions,
): PackageContentScanResult
```

This low-level export verifies and scans an already-downloaded `.tgz` entirely
in memory. Options include `integrity`, `shasum`, `maxUnpackedBytes`,
`maxEntries`, `maxFileBytes`, and `maxScannedBytes`. Default-limit constants
and `CONTENT_SCAN_RULES` are also exported. `NpmRegistryClient.downloadTarball`
enforces the registry origin and a compressed size limit. The client default
is 20 MiB. For static package scans the engine passes 32 MiB explicitly.
Callers that supply a buffer directly handle their own download limits.

### LlmScanReport

Report produced by an LLM-based scan of a package.

```ts
interface LlmScanReport {
  readonly enabled: boolean;
  readonly reason?: string;
  readonly summary?: string;
  readonly functionalMatch?: boolean;
  readonly suspiciousScore?: number;
  readonly findings?: readonly ScanFinding[];
  readonly scannedAt?: string;
}
```

| Field | Description |
|-------|-------------|
| `enabled` | Whether the LLM scan was actually performed. |
| `reason` | Reason the LLM scan was skipped or disabled, if applicable. |
| `summary` | Natural-language summary of the LLM analysis. |
| `functionalMatch` | Whether the package matches its declared functionality per the LLM. |
| `suspiciousScore` | Suspiciousness score assigned by the LLM (0-100, higher is more suspicious). |
| `findings` | Findings produced by the LLM scan. |
| `scannedAt` | ISO 8601 timestamp of when the LLM scan ran. |

### ScanReport

Combined report for a package, including static and optional LLM scans.

```ts
interface ScanReport {
  readonly packageName: string;
  readonly version: string;
  readonly staticScan: StaticScanReport;
  readonly llmScan?: LlmScanReport;
  readonly overallLevel: SecurityLevel;
  readonly overallScore: number;
  readonly scannedAt: string;
}
```

| Field | Description |
|-------|-------------|
| `packageName` | Name of the scanned package. |
| `version` | Version of the scanned package. |
| `staticScan` | Results of the static scan. |
| `llmScan` | Results of the LLM scan, if performed. |
| `overallLevel` | Overall security level combining static and LLM results. |
| `overallScore` | Overall numeric score (0-100, higher is safer). |
| `scannedAt` | ISO 8601 timestamp of when the combined scan ran. |

### SecuritySummary

Aggregated security summary for a package, suitable for storage and display.

```ts
interface SecuritySummary {
  readonly packageName: string;
  readonly latestVersion: string;
  readonly overallLevel: SecurityLevel;
  readonly overallScore: number;
  readonly findingCount: number;
  readonly criticalCount: number;
  readonly highCount: number;
  readonly mediumCount: number;
  readonly lowCount: number;
  readonly lastScanned: string | null;
  readonly cachedAt: string;
}
```

| Field | Description |
|-------|-------------|
| `packageName` | Name of the package. |
| `latestVersion` | Latest known version of the package. |
| `overallLevel` | Overall security level for the package. |
| `overallScore` | Overall numeric score (0-100, higher is safer). |
| `findingCount` | Total number of findings across all scans. |
| `criticalCount` | Number of findings with critical severity. |
| `highCount` | Number of findings with high severity. |
| `mediumCount` | Number of findings with medium severity. |
| `lowCount` | Number of findings with low severity. |
| `lastScanned` | ISO 8601 timestamp of the last scan, or null if never scanned. |
| `cachedAt` | ISO 8601 timestamp of when this summary was cached. |

---

## LLM Providers

The optional semantic scan can run against one of three LLM backends:
OpenAI-compatible chat-completions endpoints, Google Gemini, and Anthropic
Claude. All three are configured through the unified `LlmProviderOptions`
interface and constructed with the `createLlmProvider` factory. The provider
implementations live under `src/llm/` and share the same parsing and
validation helpers (`src/llm/parse.ts`).

### LlmProviderType

String enum identifying a supported LLM backend. This is a runtime value, so
it must use a value import (see [Import Notes](#import-notes)).

```ts
enum LlmProviderType {
  OpenAi = 'openai',
  Gemini = 'gemini',
  Anthropic = 'anthropic',
}
```

### LlmProviderOptions

Unified options accepted by `createLlmProvider` and every concrete provider
constructor. Fields that do not apply to a given backend are ignored by that
backend.

```ts
interface LlmProviderOptions {
  readonly provider?: LlmProviderType;
  readonly apiKey?: string;
  readonly baseUrl?: string;
  readonly model?: string;
  readonly timeoutMs?: number;
  readonly maxInputChars?: number;
  readonly maxTokens?: number;
  readonly reasoningEffort?: LlmReasoningEffort; // 'none' | 'low' | 'high' | 'max'
}
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `provider` | `LlmProviderType` | `LlmProviderType.OpenAi` | Backend to instantiate. |
| `apiKey` | `string` | unset | API key. Falls back to a provider-specific environment variable when omitted. |
| `baseUrl` | `string` | provider default | Base URL of the LLM API endpoint. |
| `model` | `string` | provider default | Model identifier to use for completions. |
| `timeoutMs` | `number` | `30000` | Request timeout in milliseconds. |
| `maxInputChars` | `number` | `12000` | Maximum README characters to send to the model. |
| `maxTokens` | `number` | `4096` | Maximum response tokens for source review on all three providers; also used by OpenAI/Anthropic metadata requests. |
| `reasoningEffort` | `LlmReasoningEffort` | unset | Explicit OpenAI-compatible `reasoning_effort` parameter for metadata, connection tests and source review. Omitted by default; ignored by Gemini/Anthropic. Select a value supported by the chosen service. |

The deprecated alias `OpenAICompatibleLlmOptions` is kept for backward
compatibility and is identical to `LlmProviderOptions`.

### LlmConfig

Persisted LLM configuration read from `~/.npm-safe/llm.json` (or the path
configured via `NpmSafeEngineOptions.llmConfigPath`).

```ts
interface LlmConfig {
  readonly enabled: boolean;
  readonly sourceReview?: boolean; // independent deep-check opt-in, default false
  readonly provider: LlmProviderType;
  readonly apiKey?: string;
  readonly baseUrl?: string;
  readonly model?: string;
  readonly timeoutMs?: number;
  readonly maxInputChars?: number;
  readonly maxTokens?: number;
  readonly reasoningEffort?: LlmReasoningEffort;
}

type LlmConfigUpdate = Omit<Partial<LlmConfig>, 'reasoningEffort'> & {
  readonly reasoningEffort?: LlmReasoningEffort | null;
};
```

### LlmStatus

Display-safe view of the LLM configuration. Returned by
`NpmSafeEngine.getLlmStatus()`.

```ts
interface LlmStatus {
  readonly enabled: boolean;
  readonly sourceReview: boolean;
  readonly provider: LlmProviderType;
  readonly configured: boolean;
  readonly model?: string;
  readonly baseUrl?: string;
  readonly apiKey?: string; // masked, e.g. "sk-****1234"
  readonly reasoningEffort?: LlmReasoningEffort; // absent means service default
}
```

### createLlmProvider

```ts
function createLlmProvider(options?: LlmProviderOptions): LlmScanProvider
```

Constructs an `LlmScanProvider` for the backend selected via
`options.provider`, defaulting to the OpenAI-compatible provider when
`provider` is omitted. The returned provider implements `scan(input)` and
`testConnection()`, plus optional `reviewSource({systemPrompt, prompt, signal})`
returning raw JSON. All built-in providers support it. Exported
`reviewPackageSource(archive, manifest, provider, signal?)` validates evidence
and coordinates one optional supplement, returning a `SourceReviewReport`
independently of the legacy `LlmScanReport`.

### OpenAICompatibleLlmProvider

Talks to any endpoint that implements the `/chat/completions` surface
(OpenAI, Azure OpenAI, local LM Studio / Ollama OpenAI shims). Source:
`src/llm/provider.ts`.

Env-var fallback: `apiKey` defaults to `process.env.OPENAI_API_KEY`. Default
base URL `https://api.openai.com/v1`, default model `gpt-4o-mini`.

Completion diagnostics distinguish output/context limits (`finish_reason=length`),
provider filtering or interrupted generation, reasoning-only replies, and blank
JSON output. A length-limited response is rejected even if it contains parseable
JSON; `reasoning_content` is never used as the final review. Errors include the
configured output limit where relevant, without including reasoning text or API
keys. No automatic retry or output-budget increase is performed. A successful
`testConnection()` requires a nonblank final answer, but does not validate the
source-review JSON schema or prove that a large source request will complete.

### GeminiLlmProvider

Talks to the Google Generative Language API
(`generativelanguage.googleapis.com/v1beta`) using the
`models/<model>:generateContent` surface. Source: `src/llm/gemini.ts`.

Env-var fallback: `apiKey` defaults to `process.env.GEMINI_API_KEY`. Default
base URL `https://generativelanguage.googleapis.com/v1beta`, default model
`gemini-2.0-flash`.

### AnthropicLlmProvider

Talks to the Anthropic Messages API (`/v1/messages`). Source:
`src/llm/anthropic.ts`.

Env-var fallback: `apiKey` defaults to `process.env.ANTHROPIC_API_KEY`.
Default base URL `https://api.anthropic.com`, default model
`claude-3-5-sonnet-latest`. `maxTokens` is required on every request and
defaults to `2000`.

### LlmProviderError

Error thrown when an LLM provider request or response is invalid. Defined in
`src/llm/parse.ts` and re-exported from the provider module for backward
compatibility.

```ts
class LlmProviderError extends Error {
  readonly statusCode?: number;

  constructor(message: string, statusCode?: number);
}
```

### Environment Variables

The engine and CLI resolve LLM configuration from `~/.npm-safe/llm.json`
first, then fall back to provider-specific environment variables. If neither a
persisted key nor an environment variable is present, legacy metadata LLM
scanning is disabled. An explicitly requested source review reports
skipped/unknown; static scanning still runs.

| Variable | Provider | Purpose |
|---|---|---|
| `OPENAI_API_KEY` | OpenAI-compatible | API key. |
| `OPENAI_BASE_URL` | OpenAI-compatible | API endpoint override. |
| `OPENAI_MODEL` | OpenAI-compatible | Model override (default `gpt-4o-mini`). |
| `GEMINI_API_KEY` | Google Gemini | API key. |
| `GEMINI_BASE_URL` | Google Gemini | API endpoint override. |
| `GEMINI_MODEL` | Google Gemini | Model override (default `gemini-2.0-flash`). |
| `ANTHROPIC_API_KEY` | Anthropic Claude | API key. |
| `ANTHROPIC_BASE_URL` | Anthropic Claude | API endpoint override. |
| `ANTHROPIC_MODEL` | Anthropic Claude | Model override (default `claude-3-5-sonnet-latest`). |

---

## Registry Types

### NpmRegistryError

Typed error thrown by registry clients when a request fails or returns a non-success status.

```ts
class NpmRegistryError extends Error {
  readonly statusCode?: number;
  readonly statusText?: string;

  constructor(
    message: string,
    statusCode?: number,
    statusText?: string,
  );
}
```

Carries the HTTP status code and status text when available so callers can branch on specific failure modes. The `name` property is set to `'NpmRegistryError'`.

### PackageMetadata

Full package metadata (packument) as returned by the registry's `GET /{package}` endpoint.

```ts
interface PackageMetadata {
  readonly name: string;
  readonly modified: string;
  readonly 'dist-tags': Readonly<Record<string, string>>;
  readonly versions: Readonly<Record<string, AbbreviatedVersion>>;
  readonly description?: string;
  readonly homepage?: string;
  readonly repository?: PackageRepository;
  readonly keywords?: ReadonlyArray<string>;
  readonly author?: PackagePerson;
  readonly maintainers?: ReadonlyArray<{
    readonly name: string;
    readonly email: string;
  }>;
  readonly license?: string;
  readonly readme?: string;
  readonly readmeFilename?: string;
  readonly time?: Readonly<Record<string, string>>;
}
```

| Field | Description |
|-------|-------------|
| `name` | Package name (scoped names include the leading `@`). |
| `modified` | ISO-8601 timestamp of the most recent modification. |
| `dist-tags` | Distribution tags keyed by tag name (e.g. `latest`) pointing to versions. |
| `versions` | All published versions keyed by semver version string. |
| `description` | Short human-readable description. |
| `homepage` | URL to the package's homepage. |
| `repository` | Source repository descriptor. |
| `keywords` | Search/discoverability keywords. |
| `author` | Original package author. |
| `maintainers` | Current maintainers of the package. |
| `license` | SPDX license identifier or license text. |
| `readme` | Full readme contents. |
| `readmeFilename` | Filename of the readme (e.g. `README.md`). |
| `time` | Publication timestamps keyed by version (plus `created`/`modified`). |

### AbbreviatedVersion

Abbreviated packument for a single published version.

```ts
interface AbbreviatedVersion {
  readonly name: string;
  readonly version: string;
  readonly shasum?: string;
  readonly integrity?: string;
  readonly dependencies?: Readonly<Record<string, string>>;
  readonly devDependencies?: Readonly<Record<string, string>>;
  readonly optionalDependencies?: Readonly<Record<string, string>>;
  readonly peerDependencies?: Readonly<Record<string, string>>;
  readonly bundleDependencies?: ReadonlyArray<string>;
  readonly deprecated?: string;
  readonly hasInstallScript?: boolean;
  readonly hasShrinkwrap?: boolean;
  readonly dist: DistMetadata;
  readonly engines?: Readonly<Record<string, string>>;
  readonly _hasShrinkwrap?: boolean;
  readonly scripts?: Readonly<Record<string, string>>;
  readonly bin?: Readonly<Record<string, string>>;
  readonly directories?: Readonly<Record<string, string>>;
}
```

### DistMetadata

Distribution metadata attached to a published package version.

```ts
interface DistMetadata {
  readonly integrity?: string;
  readonly shasum?: string;
  readonly tarball: string;
  readonly fileCount?: number;
  readonly unpackedSize?: number;
  readonly signatures?: ReadonlyArray<{
    readonly keyid: string;
    readonly sig: string;
  }>;
}
```

| Field | Description |
|-------|-------------|
| `integrity` | Subresource Integrity (SRI) hash, e.g. `sha512-...`. |
| `shasum` | Legacy SHA-1 hex digest of the tarball. |
| `tarball` | Absolute URL to the downloadable `.tgz` tarball. |
| `fileCount` | Number of files contained in the tarball. |
| `unpackedSize` | Unpacked size of the tarball contents in bytes. |
| `signatures` | Cryptographic signatures attached to the tarball. |

### SearchResult

A single hit from the registry's `GET /-/v1/search` endpoint.

```ts
interface SearchResult {
  readonly package: {
    readonly name: string;
    readonly scope: string;
    readonly version: string;
    readonly description?: string;
    readonly keywords?: ReadonlyArray<string>;
    readonly date: string;
    readonly links: {
      readonly npm: string;
      readonly homepage?: string;
      readonly repository?: string;
      readonly bugs?: string;
    };
    readonly publisher: {
      readonly username: string;
      readonly email: string;
    };
    readonly maintainers: ReadonlyArray<{
      readonly username: string;
      readonly email: string;
    }>;
  };
  readonly score: {
    readonly final: number;
    readonly detail: {
      readonly quality: number;
      readonly popularity: number;
      readonly maintenance: number;
    };
  };
  readonly searchScore: number;
}
```

### ValidationResult

Outcome of validating a package identifier or version string.

```ts
interface ValidationResult {
  readonly valid: boolean;
  readonly reason?: string;
}
```

### PackageIdentifier

A parsed package identifier combining name, optional scope, and optional version.

```ts
interface PackageIdentifier {
  readonly name: string;
  readonly version?: string;
  readonly scope?: string;
  readonly fullName: string;
}
```

| Field | Description |
|-------|-------------|
| `name` | Package name without scope prefix. |
| `version` | Semver version string, if specified. |
| `scope` | Scope without the leading `@`, if the package is scoped. |
| `fullName` | Fully-qualified name: `@scope/name` when scoped, otherwise `name`. |

### PackageRepository

Repository descriptor for a package. May be a structured object or a shorthand string.

```ts
type PackageRepository =
  | {
      readonly type: string;
      readonly url: string;
    }
  | string;
```

### PackagePerson

A person or entity associated with a package.

```ts
type PackagePerson =
  | {
      readonly name: string;
      readonly email?: string;
      readonly url?: string;
    }
  | string;
```

### DomainValidationResult

Result returned by `validateDomain`.

```ts
interface DomainValidationResult {
  readonly valid: boolean;
  readonly domain: string;
}
```

| Field | Description |
|-------|-------------|
| `valid` | `true` when the input parsed into a URL with a usable hostname. |
| `domain` | Lowercased hostname extracted from the URL, or empty string on failure. |

---

## Internal But Reusable Exports

The following modules are used internally by `NpmSafeEngine` but are also exported for advanced use cases. Their APIs are stable within Phase 1.

### Registry Client

**Source:** `src/registry/client.ts`

```ts
class NpmRegistryClient
```

HTTP client for the npm registry API v2. Thin wrapper around `fetch` with 10s timeout, exponential backoff retries (up to 3 attempts), and typed error handling.

#### Constructor

```ts
constructor(options?: {
  readonly baseUrl?: string;
  readonly userAgent?: string;
})
```

Defaults: `baseUrl = 'https://registry.npmjs.org'`, `userAgent = '@npm-safe/core (https://npmjs.org)'`.

#### Methods

```ts
getPackageMetadata(name: string): Promise<PackageMetadata>
getVersionManifest(name: string, version: string): Promise<AbbreviatedVersion>
searchPackages(query: string, size?: number): Promise<SearchResult[]>
```

- `getPackageMetadata`: Fetch the full packument for a package (`GET /{name}`).
- `getVersionManifest`: Fetch the abbreviated version manifest (`GET /{name}/{version}`).
- `searchPackages`: Search the registry (`GET /-/v1/search?text={query}&size={size}`). `size` defaults to 20.

All methods throw `NpmRegistryError` on failure.

### Static Analyzer

**Source:** `src/scanner/static-rules.ts`

```ts
class StaticAnalyzer

const BUILTIN_RULES: readonly ScanRule[]
```

The internal `BUILTIN_RULES` array contains 13 metadata rules. These cover install scripts, eval/Function obfuscation, base64-encoded shell payloads, binary download links, typosquatting, secret exposure, child_process in browser packages, suspicious build metadata, homograph attacks, registry mismatches, mutable Git dependencies, remote archive dependencies and security holding packages. Use `engine.listRules()` to inspect the active configuration and content rules.

#### Constructor

```ts
constructor(rules?: ScanRule[])
```

Accepts an optional custom rule array. Defaults to `BUILTIN_RULES`.

#### Methods

```ts
analyze(
  readme: string,
  packageJson?: Record<string, unknown>,
  supplementalFindings?: readonly ScanFinding[],
  contentScan?: ContentScanSummary,
): StaticScanReport
```

Runs enabled rules against the README and manifest and merges any supplied
content findings. The report includes the scanner fingerprint for cache
validation. See [scoring and levels](SCANNER_RULES.md#scoring-and-levels)
for severity weights, exceptions and the order of verdict checks. In
particular, a High finding can make an 85-point result suspicious.
An unresolved review can leave a 100-point result unknown.

### Database Manager

**Source:** `src/store/database.ts`

```ts
class DatabaseManager
class DatabaseManagerError extends Error
```

#### Constructor

```ts
constructor(dbPath: string)
```

Opens (or creates) the SQLite database at `dbPath`, applies WAL-mode pragmas, and runs pending migrations. Throws `DatabaseManagerError` on failure.

#### Methods

```ts
getDb(): Database.Database
close(): void
isOpen(): boolean
```

- `getDb`: Returns the underlying `better-sqlite3` connection. Throws if the connection has been closed.
- `close`: Closes the database connection. Idempotent. Throws `DatabaseManagerError` if closing fails.
- `isOpen`: Returns `true` if the connection has not been closed.

#### DatabaseManagerError

```ts
class DatabaseManagerError extends Error {
  readonly cause?: unknown;

  constructor(message: string, cause?: unknown);
}
```

The `name` property is set to `'DatabaseManagerError'`.

### Cache Manager

**Source:** `src/store/cache-manager.ts`

```ts
class CacheManager

interface CacheManagerOptions {
  readonly cacheTtlMs?: number;
  readonly registryUrl?: string;
}
```

Cache read/write layer backed by a `DatabaseManager` connection. All public methods return Promises for API consistency; the underlying `better-sqlite3` calls are synchronous.

#### Constructor

```ts
constructor(database: DatabaseManager, options?: CacheManagerOptions)
```

`cacheTtlMs` defaults to `3_600_000` (1 hour). The constant `DEFAULT_CACHE_TTL_MS` is also exported.
Use the same `registryUrl` as the registry client. It defaults to
`https://registry.npmjs.org`. Metadata, reports, watches and new check
history are scoped to that registry. Settings remain shared. See
[existing databases](docs/usage.md#registry-isolation-and-old-databases).

#### Methods

```ts
getPackage(name: string): Promise<PackageMetadata | null>
setPackage(meta: PackageMetadata): Promise<void>
getSecurityReport(pkg: string, version: string, meta?: PackageMetadata): Promise<StaticScanReport | null>
setSecurityReport(report: StaticScanReport, meta?: PackageMetadata): Promise<void>
getWatchlist(): Promise<string[]>
addToWatchlist(name: string): Promise<void>
removeFromWatchlist(name: string): Promise<void>
getSetting(key: string): Promise<string | null>
setSetting(key: string, value: string): Promise<void>
getStalePackages(): Promise<string[]>
```

| Method | Description |
|--------|-------------|
| `getPackage` | Returns cached metadata if still fresh (TTL not elapsed), otherwise `null`. |
| `setPackage` | Upserts a packument, stamping a fresh TTL. |
| `getSecurityReport` | With no metadata argument, returns a matching report or `null`. When a caller supplies metadata, a stale report can supply previous coverage, but has no reusable scanner fingerprint. Compare fingerprints before reuse. The level incorporates findings, score and coverage. |
| `setSecurityReport` | Upserts a static scan report (keyed by package_name + version + scan_type). |
| `getWatchlist` | Returns watched package names for the selected registry in insertion order. |
| `addToWatchlist` | Adds a name (INSERT OR IGNORE, idempotent). |
| `removeFromWatchlist` | Removes a name (no-op if absent). |
| `getSetting` | Returns a setting value, or `null` if unset. |
| `setSetting` | Upserts a setting (INSERT OR REPLACE). |
| `getStalePackages` | Returns stale package names eligible for refresh on this registry. |

### Rate Limiter (Token Bucket)

**Source:** `src/scheduler/rate-limiter.ts`

```ts
class TokenBucket
```

Token bucket rate limiter using continuous refill. Tokens accumulate at a configurable rate up to a maximum burst capacity. `consume()` blocks until tokens are available, servicing concurrent callers in FIFO order.

#### Constructor

```ts
constructor(tokensPerSecond: number = 5, maxBurst: number = 10)
```

Both parameters must be positive finite numbers; throws `RangeError` otherwise.

#### Methods

```ts
consume(count?: number): Promise<void>
tryConsume(count?: number): boolean
getStats(): { available: number; maxBurst: number; rate: number }
dispose(): void
```

| Method | Description |
|--------|-------------|
| `consume` | Wait until `count` tokens are available (default: 1). Resolves immediately if tokens suffice, otherwise enqueues until the next refill tick. Rejects if called after disposal. |
| `tryConsume` | Non-blocking variant. Returns `true` if tokens were consumed, `false` otherwise. Returns `false` after disposal. |
| `getStats` | Returns current available tokens, max burst capacity, and refill rate. |
| `dispose` | Stops the refill timer and rejects all pending consumers. Idempotent. |

### Refresh Scheduler

**Source:** `src/scheduler/refresh-scheduler.ts`

```ts
class RefreshScheduler extends EventEmitter
```

Auto-refresh scheduler that periodically polls the npm registry for updated package metadata, re-caches it, and re-runs the static analyzer. Extends `EventEmitter` from `node:events`.

#### Constructor

```ts
constructor(
  client: NpmRegistryClient,
  cache: CacheManager,
  limiter: TokenBucket,
  analyzer: StaticAnalyzer,
)
```

#### Methods

```ts
start(intervalMs?: number): void
stop(): void
refreshPackage(name: string): Promise<boolean>
refreshAll(): Promise<boolean>
```

| Method | Description |
|--------|-------------|
| `start` | Start the periodic refresh loop. Kicks off an immediate background cycle, then repeats at `intervalMs` (default: 1 hour). Idempotent restart. |
| `stop` | Stop the periodic refresh loop. Safe when not running. In-flight refreshes continue to completion. |
| `refreshPackage` | Refresh a single package. Catches per-package errors, emits them as events instead of rejecting, and returns whether the refresh succeeded. |
| `refreshAll` | Refresh every package with stale cache entries, processed sequentially, and returns whether all refreshes succeeded. |

#### Events

| Event | Payload | Description |
|-------|---------|-------------|
| `'refresh:start'` | `RefreshStartPayload` | Emitted before each package refresh begins. |
| `'refresh:complete'` | `RefreshCompletePayload` | Emitted after a package refresh succeeds. |
| `'refresh:error'` | `RefreshErrorPayload` | Emitted when a package refresh fails. The scheduler does not throw on per-package failures; it emits the error and continues. |

#### Event Payload Interfaces

```ts
interface RefreshStartPayload {
  readonly packageName: string;
}

interface RefreshCompletePayload {
  readonly packageName: string;
  readonly report: StaticScanReport;
}

interface RefreshErrorPayload {
  readonly packageName: string;
  readonly error: unknown;
}
```

### Telemetry Manager

**Source:** `src/telemetry/telemetry.ts`

Opt-in, local-only usage telemetry used by the CLI. Disabled by default;
nothing is ever sent anywhere.

```ts
class TelemetryManager {
  constructor(filePath?: string); // default ~/.npm-safe/telemetry.json
  isEnabled(): boolean;
  enable(): void;
  disable(): void;
  record(event: TelemetryEvent): void; // no-op while disabled
  getState(): TelemetryState;
  reset(): void;
}

interface TelemetryEvent {
  readonly event: string;          // e.g. "check", "ci"
  readonly timestamp: string;
  readonly packageCount?: number;
  readonly durationMs?: number;
  readonly levels?: Readonly<Record<string, number>>;
  readonly error?: string;
}

interface TelemetryState {
  readonly enabled: boolean;
  readonly since?: string;
  readonly counts: Readonly<Record<string, number>>;
  readonly totalPackagesScanned: number;
  readonly levelTotals: Readonly<Record<string, number>>;
  readonly totalErrors: number;
  readonly recentEvents: readonly TelemetryEvent[]; // capped at 200
}
```

### Validator Functions

**Source:** `src/registry/validator.ts`

Pure string-parsing validators with no network calls or side effects.

```ts
function validatePackageName(name: string): ValidationResult
function validateVersion(version: string): boolean
function validateDomain(url: string): DomainValidationResult
function isKnownRegistryDomain(domain: string): boolean
```

#### validatePackageName

Validates an npm package name according to the public registry's naming rules.

Rules enforced:
- Must be a non-empty string, maximum 214 characters.
- Must be entirely lowercase.
- Must not contain spaces.
- Must not begin with a dot (`.`) or underscore (`_`).
- Scoped names use `@scope/name` syntax; both segments are validated independently.
- Rejects Unicode homograph look-alikes by restricting to ASCII lowercase letters, digits, hyphen, underscore, and dot.

Returns a `ValidationResult` with `valid: boolean` and an optional `reason` string.

#### validateVersion

Validates a string as a compliant semver 2.0.0 version (`MAJOR.MINOR.PATCH` with optional pre-release and build metadata). Numeric components with leading zeros are rejected. Returns `boolean`.

#### validateDomain

Parses a URL string and extracts its hostname. Prepends `https://` when no scheme is present. Returns a `DomainValidationResult` with `valid: boolean` and `domain: string` (lowercased hostname, or empty string on failure).

#### isKnownRegistryDomain

Checks whether a domain is a known npm registry or source-control host. The whitelist includes `npmjs.com`, `registry.npmjs.org`, `github.com`, `bitbucket.org`, and `gitlab.com`. Comparison is case-insensitive and exact. Returns `boolean`.
