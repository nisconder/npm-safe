# @npm-safe/core Architecture Document

Current architecture | `@npm-safe/core`

---

## 1. Layer Map

The package is composed of five source layers and one supporting module. Each
layer lives in its own directory under `src/` and owns a single concern.

| Layer | Directory | Responsibility | Entry Point |
|-------|-----------|----------------|-------------|
| Registry | `src/registry/` | NPM registry HTTP client. Fetches packuments, manifests, search results, and opt-in tarballs. Tarball downloads are same-origin, redirect-rejecting, and streamed through a compressed-size ceiling. | `client.ts` (class `NpmRegistryClient`) |
| Scanner | `src/scanner/` | Static analysis engine. Runs metadata/README rules and can supplement them with a bounded, in-memory package-content scan that verifies integrity and parses TAR structure without extraction. Produces severity-weighted findings and an aggregate score. | `static-rules.ts` (`StaticAnalyzer`), `package-content.ts` (`analyzePackageTarball`) |
| Scheduler | `src/scheduler/` | Refresh orchestration and rate limiting. A token-bucket rate limiter gates outbound registry calls; the refresh scheduler periodically re-fetches watched packages, re-runs the analyzer, and surfaces progress via three typed events (`refresh:start`, `refresh:complete`, `refresh:error`). | `refresh-scheduler.ts` (class `RefreshScheduler`), `rate-limiter.ts` (class `TokenBucket`) |
| Store | `src/store/` | SQLite persistence. Owns the `better-sqlite3` connection, runs WAL-mode pragmas, applies ordered migrations from DDL defined in `schema.ts`, and provides typed cache accessors (package metadata, security reports, watchlist, settings). | `database.ts` (class `DatabaseManager`), `cache-manager.ts` (class `CacheManager`) |
| Facade | `src/index.ts` | `NpmSafeEngine` — a single class that composes all four layers above. Exposes the full public API: `checkPackage`/`checkPackages`, `searchPackages`, watchlist CRUD, `refreshPackage`/`refreshAll`, `startAutoRefresh`/`stopAutoRefresh`, settings, rule management, LLM configuration, check history, and lifecycle (`close`). | `index.ts` |

**Supporting module: `src/translator/`** — i18n provider interface and skeleton
adapters for DeepL and OpenAI-compatible APIs. Defined in Phase 1 as interface
contracts only; all `translate()` calls throw `TranslationError` with "not yet
implemented" until Phase 5.

---

## 2. Module Dependency Graph

The following Mermaid diagram captures every `import` relationship originating
from `index.ts` and the transitive imports across all layers. Runtime imports
(classes) use solid arrows; type-only imports use dashed arrows.

```mermaid
graph TD
    %% Top-level facade
    Index["src/index.ts<br/>NpmSafeEngine"]

    %% Store layer
    Database["src/store/database.ts<br/>DatabaseManager, DatabaseManagerError"]
    Cache["src/store/cache-manager.ts<br/>CacheManager"]
    Schema["src/store/schema.ts<br/>SCHEMA_SQL, getMigrationList, getInitialMigration"]

    %% Registry layer
    RegistryClient["src/registry/client.ts<br/>NpmRegistryClient"]
    RegistryTypes["src/registry/types.ts<br/>NpmRegistryError, PackageMetadata,<br/>PackageRepository, SearchResult,<br/>AbbreviatedVersion, ValidationResult"]
    Validator["src/registry/validator.ts<br/>validatePackageName, validateVersion,<br/>validateDomain, isKnownRegistryDomain"]

    %% Scheduler layer
    Limiter["src/scheduler/rate-limiter.ts<br/>TokenBucket"]
    Scheduler["src/scheduler/refresh-scheduler.ts<br/>RefreshScheduler"]

    %% Scanner layer
    ScannerTypes["src/scanner/types.ts<br/>SecurityLevel, Severity, ScanFinding,<br/>StaticScanReport, ScanRule, ..."]
    StaticRules["src/scanner/static-rules.ts<br/>StaticAnalyzer, BUILTIN_RULES"]
    PackageContent["src/scanner/package-content.ts<br/>analyzePackageTarball, CONTENT_SCAN_RULES"]

    %% Translator layer
    TranslatorTypes["src/translator/types.ts<br/>TranslatorProviderType, TranslationResult,<br/>TranslationError, ProviderNotConfigured"]
    Provider["src/translator/provider.ts<br/>TranslatorProvider, DeepLAdapter,<br/>OpenAIAdapter, createTranslator"]

    %% Dependencies from index.ts
    Index -->|"DatabaseManager (runtime)"| Database
    Index -->|"CacheManager (runtime)"| Cache
    Index -->|"NpmRegistryClient (runtime)"| RegistryClient
    Index -->|"TokenBucket (runtime)"| Limiter
    Index -->|"StaticAnalyzer (runtime)"| StaticRules
    Index -->|"analyzePackageTarball (runtime)"| PackageContent
    Index -->|"RefreshScheduler (runtime)"| Scheduler
    Index -.->|"types: PackageMetadata,<br/>PackageRepository, SearchResult"| RegistryTypes
    Index -->|"NpmRegistryError<br/>(runtime class)"| RegistryTypes
    Index -.->|"types: StaticScanReport"| ScannerTypes
    Index -->|"SecurityLevel (runtime enum)"| ScannerTypes

    %% Internal store dependencies
    Cache -->|"DatabaseManager (runtime)"| Database
    Cache -.->|"types: PackageMetadata,<br/>PackageRepository"| RegistryTypes
    Cache -->|"SecurityLevel (runtime enum)"| ScannerTypes
    Cache -.->|"types: StaticScanReport,<br/>ScanFinding"| ScannerTypes

    Database -->|"getMigrationList,<br/>getInitialMigration (runtime)"| Schema
    Database -->|"SCHEMA_SQL (unused<br/>in runtime, imported)"| Schema

    %% Internal scheduler dependencies
    Scheduler -.->|"type: NpmRegistryClient"| RegistryClient
    Scheduler -.->|"type: PackageMetadata"| RegistryTypes
    Scheduler -.->|"type: CacheManager"| Cache
    Scheduler -.->|"type: TokenBucket"| Limiter
    Scheduler -.->|"type: StaticAnalyzer"| StaticRules
    Scheduler -.->|"type: StaticScanReport"| ScannerTypes

    %% Internal registry dependencies
    RegistryClient -.->|"types: AbbreviatedVersion,<br/>PackageMetadata, SearchResult"| RegistryTypes
    RegistryClient -->|"NpmRegistryError (runtime)"| RegistryTypes

    Validator -.->|"type: ValidationResult"| RegistryTypes

    %% Internal scanner dependencies
    StaticRules -->|"FindingCategory, SecurityLevel,<br/>Severity (runtime enums)"| ScannerTypes
    StaticRules -.->|"types: ScanFinding, ScanRule,<br/>StaticScanReport"| ScannerTypes
    PackageContent -->|"Severity, FindingCategory"| ScannerTypes

    %% Translator dependencies
    Provider -->|"runtime + types"| TranslatorTypes
```

**Key observations:**

- `ScannerTypes` (`src/scanner/types.ts`) is the most widely imported module —
  4 consumers (index, cache-manager, static-rules, refresh-scheduler).
- `RegistryTypes` (`src/registry/types.ts`) is imported by 5 consumers.
- `rate-limiter.ts` has zero local imports: it is a standalone utility.
- `schema.ts` has zero local imports: it is a pure SQL-string module.
- `refresh-scheduler.ts` imports collaborators as **types only** (constructor
  injection); it never instantiates them directly.

---

## 3. Data Flow, Hot Path: `checkPackage(name)`

`NpmSafeEngine.checkPackage(name, { deep?: boolean })` is the primary read
path. The flow branches on cache hit versus cache miss, then optionally adds a
bounded content scan.

### 3.1. Cache Hit

```
checkPackage("lodash")
    │
    ├─ cache.getPackage("lodash")
    │      SELECT ... FROM packages
    │      WHERE name = ? AND ttl_until >= datetime('now')
    │      ── row found, parse registry_data JSON ──► PackageMetadata
    │
    ├─ latestVersion = meta["dist-tags"].latest
    │
    ├─ cache.getSecurityReport("lodash", latestVersion)
    │      SELECT ... FROM security_reports
    │      WHERE package_name = ? AND version = ? AND scan_type = 'static'
    │      ── row found, parse findings_json and summary, reconstruct level via classifySecurity()
    │      ──► StaticScanReport | null
    │
    ├─ when deep=true and the cached report has no contentScan
    │      downloadTarball() ──► verify SRI/shasum ──► in-memory TAR scan
    │      merge content findings, recompute score, and replace cached report
    │
    └─ buildCheckResult(...)
         return CheckResult {
           exists: true,
           latestVersion,
           security: { overallLevel, overallScore, staticScan },
           registryInfo: { description, homepage, repository },
           cachedAt: null,   // exact timestamp unknown on cache hit
         }
```

### 3.2. Cache Miss (or Stale)

```
checkPackage("lodash")   [cache miss or expired TTL]
    │
    ├─ client.getPackageMetadata("lodash")
    │      GET https://registry.npmjs.org/lodash
    │      ──► PackageMetadata (full packument)
    │
    ├─ latestVersion = meta["dist-tags"].latest
    │
    ├─ cache.setPackage(meta)
    │      INSERT INTO packages (...)
    │      ON CONFLICT(name) DO UPDATE SET ...
    │      TTL = now + cacheTtlMs (default 1 hour)
    │
    ├─ manifest = meta.versions[latestVersion]
    │      ──► AbbreviatedVersion (readonly interface)
    │
    ├─ packageJson = { ...manifest } as unknown as Record<string, unknown>
    │      │  Spread + double-cast: AbbreviatedVersion is readonly,
    │      │  so we must cast through `unknown` to reach a mutable
    │      │  plain-object shape the analyzer can consume.
    │
    ├─ report = analyzer.analyze(readme, packageJson)
    │      │  Runs the enabled metadata rules over README + manifest.
    │      │  Scores findings and records unverified dependency sources.
    │      │  Classifies the result using score, severity and coverage.
    │      ──► StaticScanReport
    │
    ├─ when deep=true
    │      client.downloadTarball(manifest.dist.tarball, MAX_PACKAGE_SCAN_TARBALL_BYTES, signal)
    │      ──► same-origin + 32 MiB compressed limit
    │      scanPackageTarball(archive, digest(manifest), signal)
    │      ──► 96 MiB unpacked, 5,000 entries, 4 MiB/file, 8 MiB text
    │      ──► bounded lexical checks, entry resolution and startup analysis
    │      analyzer merges findings and ContentScanSummary before scoring
    │
    ├─ cache.setSecurityReport(report)
    │      INSERT INTO security_reports (...)
    │      ON CONFLICT(package_name, version, scan_type) DO UPDATE SET ...
    │
    └─ buildCheckResult(...)
         return CheckResult {
           exists: true,
           latestVersion,
           security: { overallLevel, overallScore, staticScan: report },
           registryInfo: { description, homepage, repository },
           cachedAt: new Date().toISOString(),
         }
```

### 3.3. HTTP 404 Path

When `client.getPackageMetadata(name)` throws `NpmRegistryError` with
`statusCode === 404`, the engine catches it and returns a graceful "not found"
result:

```
CheckResult {
  packageName: "non-existent-pkg",
  exists: false,
  latestVersion: "",
  security: { overallLevel: SecurityLevel.Unknown, overallScore: 0, staticScan: null },
  registryInfo: null,
  cachedAt: null,
}
```

All other errors (network failure, timeout, 5xx) propagate to the caller
unwrapped.

---

## 4. Data Flow, Refresh Path

### 4.1. Auto-Refresh Lifecycle

```
engine.startAutoRefresh(intervalMs)
    │
    └─ scheduler.start(intervalMs)
           │
           ├─ clearInterval(previous)   // safe to call when not running
           │
           ├─ void this.refreshWatchlist()   // kick off first cycle immediately
           │
           └─ this.intervalId = setInterval(() => {
                  void this.refreshWatchlist();   // subsequent cycles
              }, intervalMs)
```

### 4.2. Refresh Cycle Detail

```
refreshWatchlist()
    │
    ├─ cache.getWatchlist()
    │      SELECT package_name FROM watchlist ORDER BY added_at ASC
    │      ──► string[]   (package names)
    │
    └─ for each name (sequential):
           │
           └─ refreshPackage(name)
                  │
                  ├─ emit("refresh:start", { packageName: name })
                  │
                  ├─ await limiter.consume(1)     // gate through rate limiter
                  │      │  TokenBucket: refill every 100ms based on wall-clock
                  │      │  elapsed. FIFO queue for concurrent consumers.
                  │
                  ├─ client.getPackageMetadata(name)
                  │      GET https://registry.npmjs.org/{name}
                  │      ──► PackageMetadata
                  │
                  ├─ cache.setPackage(meta)       // persist fresh packument
                  │
                  ├─ manifest = meta.versions[latestVersion]
                  │  packageJson = { ...manifest } as unknown as Record<string, unknown>
                  │  report = analyzer.analyze(readme, packageJson)
                  │      ──► StaticScanReport
                  │
                  ├─ cache.setSecurityReport(report)
                  │
                  └─ emit("refresh:complete", { packageName: name, report })
                         │
                         └─ on error:
                               emit("refresh:error", { packageName: name, error })
                               // never rejects the batch promise
```

### 4.3. Sequential Processing Guarantee

Both `refreshAll()` and `refreshWatchlist()` use `for...of` with `await` inside
the loop. This ensures exactly one in-flight registry call at a time. The rate
limiter's token bucket provides a second gate: even if `refreshAll()` and
`refreshWatchlist()` were called concurrently, the `consume(1)` calls would
serialize through the FIFO queue.

### 4.4. Event Contract

| Event | Payload | When |
|-------|---------|------|
| `refresh:start` | `{ packageName: string }` | Before the rate-limiter gate for each package. |
| `refresh:complete` | `{ packageName: string, report: StaticScanReport }` | After the scan report is persisted. |
| `refresh:error` | `{ packageName: string, error: unknown }` | On any failure. The refresh continues to the next package. |

---

## 5. Database Schema

The current schema has 13 application tables and an internal `_migrations`
ledger. The first seven tables remain readable by 2.1 clients. The
[DDL in `schema.ts`](src/store/schema.ts) defines the constraints and indexes.

### 5.1. Entity-Relationship Diagram

```mermaid
erDiagram
  packages ||--o{ package_versions : contains
  packages ||--o{ security_reports : assesses
  packages ||--o| watchlist : watches
  packages ||--o| public_registry_packages : identifies
  scoped_packages ||--o{ scoped_package_versions : contains
  scoped_packages ||--o{ scoped_security_reports : assesses
  scoped_packages ||--o| scoped_watchlist : watches
```

The two history tables do not depend on cached package rows. Settings and
translations are shared across registries. Each registry retains up to
1,000 check history items.

### 5.2. Key Schema Decisions

**`packages.registry_data`** stores the full packument JSON blob. Scalar
columns (`latest_version`, `description`, `homepage`, `repository`) are
denormalized for cheap listing queries without JSON parsing.

**`package_versions`** stores per-version metadata. The composite primary key
`(package_name, version)` matches the natural access pattern (latest version
first). Deleting a package cascades to its versions.

**`security_reports`** stores the numeric `overall_score` (0-100), findings,
and summary metadata containing content-scan status and scanner fingerprint.
The `SecurityLevel` enum is reconstructed at read time with the shared
`classifySecurity(score, findings, coverage)` policy. The
`scan_type` CHECK constraint restricts values to `'static'` or `'llm'`. A
UNIQUE constraint on `(package_name, version, scan_type)` prevents duplicate
scans of the same type for the same version. Deleting a package cascades to its
reports. A report also records a digest of the selected manifest, package
name, description and README. Changes to a sibling version only invalidate
this report if its own inputs change.

**`watchlist`** references `packages(name)` via a foreign key with
`ON DELETE CASCADE`. Removing a package from the `packages` table
automatically cleans up its watchlist entry.

**`translations`** uses `source_hash` (a hash of `source_text + target_lang +
provider`) as the primary key for idempotent inserts. An index on
`target_lang` supports language-based lookups.

---

## 6. Migration System

### 6.1. Migration Source

| Migration | Changes |
|---|---|
| `001_initial.sql` | Packages, versions, reports, watches, settings, translations and migration tracking |
| `002_check_history.sql` | Shared historical checks and a timestamp index |
| `003_registry_scope.sql` | Public origin markers, an invalidation trigger and five scoped tables for packages, versions, reports, watches and history |

### 6.2. Runner Algorithm

[DatabaseManager](src/store/database.ts) creates the ledger first. For each
entry in the ordered migration map it checks the ledger, obtains an immediate
transaction and checks again. A second process can finish a migration while
the first waits for the write lock. The DDL and ledger insert commit together.
On failure the transaction rolls back and the connection closes.

### 6.3. Registry ownership across upgrades

New public rows keep their original JSON format. A separate row in
`public_registry_packages` records the origin. Updating `registry_data` clears
the marker, including when a 2.1 client writes the row. The 2.2 public client
sets it again inside the same transaction. An unmarked 2.1 row is eligible
for public reuse only when its metadata matches the package and every
published version points to the public npm tarball origin. A mirror that
served public tarball URLs cannot be distinguished from npm in these old rows.

An old row of uncertain origin stays out of background refreshes. Before an
explicit public write would overwrite it, the cache moves its versions,
reports and watch into isolated storage under a reserved key. The public
write and the move are atomic. New custom registries use a digest of the
registry URL in the separate `scoped_*` tables. Old clients cannot enumerate
those new watches or stale package names. The digest keeps the registry URL
out of the key. Stored metadata and reports can still contain private data.

---

## 7. Error Taxonomy

### 7.1. `DatabaseManagerError` (`store/database.ts`)

Thrown when the underlying `better-sqlite3` operation fails: open, pragma
application, migration execution, or close. Wraps the original cause.

```
class DatabaseManagerError extends Error
  name:    "DatabaseManagerError"
  cause:   unknown   // the underlying error (optional)
```

Thrown by:
- `constructor(dbPath)` — open failure
- `applyPragmas()` — pragma execution failure
- `runMigrations()` — migration SQL execution failure
- `getDb()` — connection already closed
- `close()` — underlying close failure

### 7.2. `NpmRegistryError` (`registry/types.ts`)

Thrown by `NpmRegistryClient` when a registry request fails after exhausting
all retry attempts, or returns a non-2xx response. Carries the HTTP status
code and status text for caller-side branching (e.g. 404 handling).

```
class NpmRegistryError extends Error
  name:       "NpmRegistryError"
  statusCode:  number | undefined   // HTTP status code
  statusText:  string | undefined   // HTTP status text
```

Thrown by:
- `NpmRegistryClient.request()` — all attempts exhausted
- `NpmRegistryClient.request()` — timeout (surfaced as `NpmRegistryError`)
- `NpmRegistryClient.request()` — non-2xx response on final attempt

### 7.3. CacheManager Runtime Errors

`CacheManager` does not define a custom error class. Methods that access the
database through `DatabaseManager.getDb()` will throw `DatabaseManagerError`
if the connection has been closed:

```
cache.getPackage(name)      → throws DatabaseManagerError("Database is not open")
cache.setPackage(meta)      → throws DatabaseManagerError("Database is not open")
cache.getSecurityReport(...) → throws DatabaseManagerError("Database is not open")
// etc.
```

### 7.4. TokenBucket Runtime Errors

- `consume()` throws `Error("TokenBucket has been disposed")` when the bucket
  is disposed.
- `tryConsume()` returns `false` when disposed (no throw).
- Constructor throws `RangeError` for invalid `tokensPerSecond` or `maxBurst`
  values (non-positive or non-finite).

### 7.5. Translator Errors (`translator/types.ts` — Phase 1 skeleton)

```
class ProviderNotConfigured extends Error
class TranslationError extends Error
  provider:   string
  statusCode: number | undefined
```

Both throw with "not yet implemented" messages until Phase 5.

---

## 8. Design Decisions, Annotated

### 8.1. ReadonlySet is Type-Only in TypeScript

The `KNOWN_REGISTRY_DOMAINS` set in `validator.ts` is declared as
`ReadonlySet<string>` at the type level but constructed as `new Set(...)`:

```typescript
const KNOWN_REGISTRY_DOMAINS: ReadonlySet<string> = new Set<string>([...]);
```

TypeScript's `ReadonlySet` is a type utility that only prevents mutation
through the type system. At runtime, `new Set()` is used because there is no
`ReadonlySet` constructor in JavaScript. The type annotation signals intent
without requiring a wrapper or frozen proxy.

### 8.2. AbbreviatedVersion Requires Double-Cast for Spread

The npm registry's `PackageMetadata.versions` map contains
`AbbreviatedVersion` objects, which are `readonly` interfaces. When the engine
derives a plain `Record<string, unknown>` for the static analyzer, it cannot
spread a readonly type into a mutable one without an intermediate cast:

```typescript
const packageJson: Record<string, unknown> | undefined = manifest
  ? ({ ...manifest } as unknown as Record<string, unknown>)
  : undefined;
```

The spread (`{ ...manifest }`) creates a new plain object at runtime, but
TypeScript's structural type system still sees the `readonly` modifiers. The
double cast through `unknown` is the idiomatic escape hatch. The spread itself
is safe because `AbbreviatedVersion` contains only primitive and JSON-serializable
nested types — no class instances or getters are copied.

### 8.3. SecurityLevel Is Reconstructed from Evidence

The `security_reports` table persists `overall_score` as an `INTEGER CHECK(0-100)`.
The `SecurityLevel` enum is not stored. On read, `cache-manager.ts` uses the
shared `classifySecurity` function with the score, findings and coverage.
The [classification order](SCANNER_RULES.md#scoring-and-levels) accounts
for High findings, verified references in partial archives, unresolved
startup reviews and dependency sources. CI checks coverage independently
and blocks partial and failed scans even when a verdict is available.

The report fingerprint identifies the scanner revision and effective rules. Changed
identities trigger report re-evaluation. This keeps persisted evidence and
current policy aligned without depending on enum variant ordering.

### 8.4. Sequential Refresh Rather Than Parallel

Both `refreshAll()` and `refreshWatchlist()` iterate with `for...of` and
`await` inside the loop, processing one package at a time. Parallel execution
was considered and rejected because:

- The token bucket rate limiter would serialize concurrent registry calls into
  FIFO order anyway, so parallel dispatch would not improve throughput.
- Sequential processing gives predictable backpressure: each step
  (fetch / persist / analyze / persist) completes before the next begins.
- Error isolation is simpler: a single `try/catch` per iteration with no
  `Promise.allSettled` orchestration.

### 8.5. TypeScript build

Run `pnpm typecheck` and `pnpm build` in the root of this repository.
The standalone `tsconfig.json` compiles `src/` to `dist/`. The desktop
and evaluation clients have their own build and test commands.
See the [repository layout](docs/repositories.md#english-quick-start).

### 8.6. String Enums, Not Numeric Enums

All enum types (`SecurityLevel`, `Severity`, `ScanType`, `FindingCategory`,
`TranslatorProviderType`) are TypeScript string enums, not numeric enums.
String enums provide readable serialization (e.g., `'dangerous'` instead of
`2`) and survive JSON round-trips without a mapping layer. Numeric thresholds
and severity weights are defined as separate `const` values:

```typescript
const SEVERITY_WEIGHT: Readonly<Record<Severity, number>> = {
  [Severity.Critical]: 25,
  [Severity.High]: 15,
  [Severity.Medium]: 8,
  [Severity.Low]: 3,
};
```

This separation means the enum variants can be reordered or extended without
changing the scoring constants, and vice versa.

### 8.7. CacheManager Wraps Synchronous better-sqlite3 in async

All `CacheManager` public methods return `Promise<void>` or
`Promise<T | null>`, even though the underlying `better-sqlite3` calls are
synchronous. This is a deliberate API-surface decision:

- The facade layer (`NpmSafeEngine`) never needs to distinguish sync from
  async call patterns.
- A future migration to an async backing store (e.g., SQLite over HTTP, or a
  separate caching process) would not change any caller's code.

### 8.8. DatabaseManager Owns the Connection Exclusively

`DatabaseManager` is the sole owner of the `better-sqlite3` connection.
`CacheManager` receives a `DatabaseManager` instance and calls `getDb()` to
obtain the raw handle. This indirection lets `DatabaseManager` enforce
lifecycle invariants (e.g., reject operations after `close()`) and keeps
connection-level configuration (WAL pragmas, busy timeout, foreign keys)
centralized.

### 8.9. NpmRegistryClient: No Caching, No Rate Limiting

The `NpmRegistryClient` is intentionally stateless with respect to caching and
rate limiting. It is a thin HTTP wrapper with retry, timeout, and typed errors.
Caching is the responsibility of `CacheManager`; rate limiting is the
responsibility of `TokenBucket`. This separation allows each concern to be
tested, replaced, or configured independently.

### 8.10. Refresh Scheduler: Event-Driven Error Surface

The `RefreshScheduler` extends `EventEmitter` and surfaces per-package outcomes
via three typed events instead of returning aggregated results. This design
lets consumers choose their own aggregation strategy (log, accumulate, alert)
without the scheduler knowing about it. Errors are never thrown from
`refreshPackage()` — the returned promise always resolves, and failures are
emitted as `refresh:error` events.
