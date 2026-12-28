# Changelog

All notable user-facing changes are documented here. The project follows
semantic versioning for `@npm-safe/core`.

## 2.3.0

### Installation checks and version comparison

- Check 13 metadata rules and 74 package-content rules. Use
  `npm-safe rules list` to see which ones are enabled.
- Resolve a tag or range to an exact release with
  `engine.resolveReleaseVersion()` before downloading archives for a comparison.
  New history entries can retain the exact npm version or full GitHub
  commit and the selected installation mode.
- Install assessments distinguish complete, partial and failed archive scans
  and can list up to eight skipped text files. Nonempty CI JSON reports
  include a registry scope without exposing a private registry address.
- Install assessments include a package-relative file and one-based line
  when available. These location fields omit source excerpts.

### New signals and performance

- The metadata scan identifies security holding packages using corroborating
  package information. Verify the release history before assessing prior exposure.
- Deep scans flag manifest-only packages with a missing entry and blank
  dependency ranges, discarded startup requests to fixed TCP tunnels, and
  credential-shaped literals in packaged configuration files. The credential
  finding omits the matched value and surrounding line.
- Deep scans recognize executable headers even without a conventional
  filename extension. A separate finding links a direct install command
  to its bundled executable. Header evidence alone stays low severity.
- Deep scans spend less time tokenizing source, comparing reference windows
  and walking JavaScript scopes. Repeated checks reuse prepared SQLite
  reads and the default rule fingerprint while the policy stays unchanged.
- Deep scans flag two installation risks. One combines disabled HTTPS
  certificate verification with a different Host header. The other requests
  elevated privileges for a bundled script or a qualifying child package.
- The detached-worker check follows local path bindings and directly called
  helpers in a CommonJS install entry. The next check refreshes reports from
  the earlier scanner, preserving their previous depth.

## 2.2.0 - 2026-12-25

### Selected releases and CI reports

- Check a specific release, range or tag with `npm-safe check lodash@4.17.21 "express@^5"`.
  The shorthand command, file lists, SDK batch calls and desktop npm risk
  cards use the selected version. New npm history entries keep that version.
- Use `npm-safe report --batch` to export the saved batch offline, including
  errors and incomplete scans. Previously this command fetched the names
  again. For a fresh export, pass names or `--file`, with optional `--deep`
  or `--local-first` and the same review limits as `check`.
- Use `npm-safe ci --lockfile --sarif > npm-safe.sarif` for code scanning.
  Alerts point to the dependency declaration. JSON reports now include
  per-package `blockingReasons` and up to eight distinct built-in static rule IDs.
  Output format does not change the build decision.

### Upgrading from 2.1.0

- The SDK includes the SQLite types exposed by `DatabaseManager.getDb()`.
  Strict TypeScript projects retain typed statements and transaction methods
  without installing the repository's development dependencies.
- Static reports are checked against the selected version, its metadata and
  the current scanner rules. A refresh preserves valid deep evidence. A
  changed manifest needs a new scan. An unavailable download can be retried
  on the next explicit deep check.
- The local database separates custom registries by URL, including the path.
  Public settings and existing history are preserved. See
  [registry isolation and old databases](docs/usage.md#registry-isolation-and-old-databases)
  before upgrading a database used with a private registry.
- CI checks the identity of an explicit npm lockfile archive before scanning
  and keeps raw URLs out of diagnostics. Incomplete cached deep scans block
  CI even when a later invocation omits `--deep`.

### Deep static inspection

- The scanner checks small, complete archives for dependency padding,
  unusable generated entries and repeated collector lookups in metadata.
  These findings describe what was published. They do not establish that
  the package ran or that a request reached a server.
- Browser checks distinguish supported browser entries from Node-only
  exports. The report can identify readable cookies in a URL or a response
  value used in a frame navigation or beacon.
- New checks connect installation and build commands to the files they
  invoke. They also flag selected host data transfers, credentials-file
  writes, privileged downloads and conditional use of a bundled helper.
- SDK findings can include `dependencyPadding`, `privatePublication` or
  `companionChannel`. See [how to interpret activation and evidence](API.md#interpret-entry-point-evidence).
  Scoring thresholds and the default CI gate are unchanged.
- The startup analyzer follows bounded promise chains, async functions,
  local dynamic imports, Node preloads and literal script arguments. It
  keeps module, command and lifecycle entry points distinct.
- Static local ES module imports are checked before initialization. Named
  bindings survive compatible re-exports. Failed CommonJS initialization
  can be retried. Promise combinators account for rejected iterators,
  modified handlers and asynchronous ordering.
- Unreadable text now produces partial coverage. Ordinary binary assets are
  excluded as before. JavaScript strings and comments can contain NUL bytes.
- Request evidence follows string form fields, URL parameters, headers,
  Fetch Request copies and writes on a single Node HTTP handle. The analysis
  accounts for replacements, listener removal, cancellation and body reuse.
- A runtime flow that depends on a successful HTTP response can include
  `startupFlow.responseStatus`, with the assumed status and the first
  status read on that response.
- The scanner links selected subprocess results, completed asynchronous
  file writes and supported stream transfers to their consumers. A proven
  traversal that sends every part of a string can produce `startupFlow.chunks`.
- The TCP stream rule recognizes scoped constant endpoints and excludes
  additional loopback spellings.
- Environment analysis tracks aliases, writes, complete value and entry
  lists, object copies and selected JSON fields. A constant indicating
  that a field exists no longer counts as that field's contents.
- A partial string or separately shortened hostname and account fields
  in one request can produce a `truncated-payload` review. A transfer
  that depends on a default URL can produce an `unresolved-destination`
  review with a `fallback` location. These reviews keep an otherwise
  negative scan inconclusive. The CLI shows the relevant source locations.
- Existing cached static results are invalidated. See the
  [evidence and coverage limits](docs/source-review.md#startup-evidence-and-review-limits).

## 2.1.0 - 2026-12-18

### What's new

Install the CLI with `npm install -g @npm-safe/core@2.1.0`. The [desktop app](https://github.com/nisconder/npm-safe-desktop/releases) now uses Wails and includes its own copy of the engine. To upgrade the desktop app, extract the full ZIP into a fresh folder and keep the runtime alongside the executable.

- Static startup checks follow additional synchronous calls, iteration, class initialization and unambiguous extensionless main entries.
- Deep scans follow separate `import` and `require` root exports, including fallback after an unmatched nested condition. Findings identify the loading method when the roots differ.
- Deep scans check for a complete script-readable cookie string in supported browser module requests. The CLI and SDK identify the getter, request field and encoding without recording cookie contents or URLs.
- Deep scans link Base64 literals to JavaScript imports and installer writes to subsequent Windows process calls. Evidence includes the source locations and activation method.
- Axios analysis tracks active request parameters, headers, client defaults and replacements. The scanner ignores overwritten fields and distinguishes data arguments from configuration.
- Installation analysis can trace a file read into a request body, including a JSON record with machine details. The CLI and SDK show the read, optional nonempty check and request client.
- Deep scans trace linked host and account identifiers in DNS queries, including pairs sent by a single bounded array traversal. Startup evidence distinguishes one query from two and respects synchronous exits and deferred callbacks.
- Deep scans flag install hooks that pass decoded text from a bundled JSON field to a command or code interpreter. CLI and SDK evidence identifies the read, decode and interpreter call without including the field or payload.
- Deep scans can trace linked host details through supported startup shell commands and follow nonempty fetch text into an interpreter. The SDK and CLI show the transfer or check that connects the input to the action.
- Deep scans now link the published default configuration and protocol files to an advisory-backed subscription finding in one additional release.
- Local-first checks of exact public npm versions retain explicit malware advisories after a release is withdrawn. Lockfile CI shows the affected version, advisory and incomplete scan. A valid takedown notice with only package-wide evidence returns an unknown verdict for the requested version.

### Fixes and migration

- CLI history write failures preserve the scan result and signal failure. Skill removal preserves sibling files. Both archive readers now honor PAX byte counts.
- The CLI and SDK now build at the repository root. Desktop and offline evaluation moved to independent repositories. The package name and CLI command are unchanged. See the [migration guide](docs/repositories.md#english-quick-start).
- Added a paired scanner evaluation and a standalone offline scorer. The historical evaluation reports are maintained [privately](docs/repositories.md#evaluation).

## 2.0.4 - 2026-12-04

- DeepSeek Flash source reviews default to 65,536 output tokens and five
  minutes per request. The desktop review deadline covers both possible
  requests. Saved numeric limits take precedence. Use `npm-safe llm reset-limits`
  to adopt the defaults on an existing configuration.
- Deep scans now detect concealed process imports, percent-encoded dynamic
  code and environment data sent to recognized network clients. The private
  key rule recognizes abbreviated documentation examples. See the [paired
  static evaluation](docs/repositories.md#evaluation).

## 2.0.3 - 2026-12-03

### Fixed

- Deep scans now flag direct Node install hooks that detach a bundled worker
  with ignored output or enable an embedded program as a user service. The
  dynamic-execution rule also recognizes invisible Unicode data in an
  executable argument. See the [static rule evaluation](docs/repositories.md#evaluation).
- Reduce short-name typosquatting false positives. Short names require one
  edit or one adjacent swap. Earlier cached scanner reports are re-evaluated.
- Accept a valid source-review JSON object inside a code fence or short prose.
  If the requested supplement cannot be read, the model can finish its review
  using the original evidence. Repeated quotes with drifted offsets are
  accepted only when the original start offset identifies one occurrence.

### Security

- Update the core HTTP client `undici` to a minimum of 6.29.1. Update the
  desktop build's locked `follow-redirects` to 1.16.3 and `brace-expansion`
  to 1.1.21 to address published dependency advisories.

## 2.0.2 - 2026-11-14

### Fixed

- Run an explicit desktop source review through the same deep-check engine as
  the CLI, with a timeout that covers both bounded model calls and visible
  evidence, coverage, and failure details.
- Allow a final review of the original evidence when the model requests an
  invalid supplementary range; do not read or transmit the rejected source.
- Correct model citation coordinates only when the unchanged quote matches
  uniquely in the same file's supplied excerpts, then apply full validation.
  Preserve every finding and verdict and record coordinate corrections.

### Added

- Optional reasoning-effort configuration for compatible model services in
  the CLI and desktop. Existing token/timeout defaults remain unchanged.

## 2.0.1 - 2026-11-13

### Fixed

- Distinguish ordinary npm packages from DSH plugins during desktop install
  checks. Only plugins require a bundle patch and DSH host compatibility.
- Require executable shell-command evidence for remote-shell findings rather
  than matching scanner signatures, comments or documentation. Keep unrelated
  object assignments and uncalled function bodies out of command bindings.
- Accept npm's standard boolean `_hasShrinkwrap` metadata without a suspicious
  build-field finding. Invalidate older cached scans; retain malformed fields
  and actual process-execution capabilities as separate evidence.
- Use native desktop window borders and controls so edge resizing, maximize,
  restore and the Windows taskbar work correctly.
- Preserve long Windows PATH values and variable references when explicitly
  configuring `gate shell --user` or `--machine`. Recognize PowerShell profile
  wrappers in diagnostics without requiring persistent PATH changes.
- Explain truncated, filtered and empty model responses without accepting
  reasoning-only output as a completed source review.

## 2.0.0 - 2026-11-12

### Added

- Default-off LLM source review for deep checks, enabled separately with
  `llm enable-source`. OpenAI-compatible, Gemini and Anthropic providers can
  inspect bounded source excerpts and request one supplement. Reports preserve
  exact evidence, coverage and uncertainty without clearing static findings or
  changing static scores. Source reviews are not cached; failures cannot count
  as a completed clean result. Selected source is sent to the configured model.

### Fixed

- Require argument-local encoding evidence for JavaScript dynamic-execution
  findings. Lodash global-object probes and template compilation no longer
  inherit an obfuscation alert from unrelated data or comments in the file.
  Invalidate older scan reports so cached results are re-evaluated as well.
- Classify complete scans with High findings as at least `suspicious`, keeping
  the score unchanged. Explain the severity floor and heuristic limits in the
  CLI and documentation; invalidate older cached reports.
- Detect bounded private-key/seed-to-network flows, connected downloads with
  silent process execution, and concealed process/file/network capabilities
  recovered from constant string tables without executing package code.
  Respect later object fields and spreads that overwrite private data, including
  nested serialized payloads and accessor/method overrides.
- Inspect text files up to 4 MiB with a 1,600,000-token lexical budget. Retain
  the 8 MiB aggregate text limit and visible partial results on exhaustion.

### Upgrade notes

- Review consumers of the security level: a complete scan with a High finding
  is now at least `suspicious`, even when its numeric score is 80 or above.
  Severity weights are unchanged. CI still defaults to failing on `dangerous`;
  use `--fail-level suspicious` when High findings should fail the gate.
- Upgrading does not enable LLM source review. New and existing configurations
  default to `sourceReview: false`; an enabled metadata LLM does not opt in to
  source transmission. Enable/configure the provider, then use
  `llm enable-source` and an explicit deep check to opt in.
- Deep checks with source review enabled return an independent
  `security.sourceReview` report. A missing provider, failed request, invalid
  response or unknown model verdict makes an otherwise safe result `unknown`.
  Model findings can raise the combined level but cannot clear static alerts
  or change the static score. Clients should inspect the level and evidence,
  not infer the combined decision from the numeric score alone.
- Source review sends bounded excerpts to the configured model service and
  may make two API calls. Reviews are not cached. See
  [source review](docs/source-review.md) for data transmission, limits and
  [the integration evaluation](docs/repositories.md#evaluation)
  for observed results and remaining misses/false positives.

## 1.1.3 - 2026-11-10

### Fixed

- Keep Commander on the Node.js 20-compatible 14.x line so installations honor
  the documented Node.js 20.12 minimum.
- Preserve failing exit codes in JSON package checks, batches, and saved details.
- Scan the versions, ranges, tags, and npm aliases declared in package.json;
  reject unsupported dependency sources before CI can report a clean result.
- Apply the configured CI package-check rate limit and reject malformed limits.
- Preserve valid npm names ending in punctuation while continuing to reject
  whitespace and unsupported package sources.

- Detect concealed native-loader invocations assembled from quoted string
  fragments and combined browser response interception/payment-address signals.
- Exclude ordinary function syntax and JavaScript comments/string examples from
  dynamic-execution evidence. Report lexical inspection budgets as incomplete.
- Require local decoded-shell commands in README checks, inspect executable URL
  path suffixes, and distinguish response-to-command flow from incidental
  network/process capabilities.
- Reduce deep-scan token allocation with necessary-condition prefilters and a
  faster lexer that preserves token streams, offsets and resource limits.

### Added

- Compare two exact published versions with `npm-safe diff`: static finding
  deltas, registry-manifest changes and complete scan evidence. Incomplete
  inspection remains inconclusive instead of claiming signals were resolved.
- Freeze reproducible family-level evaluation splits, exclude declared observed
  inputs from test selection, and evaluate one split without opening the other.
  A harmless synthetic corpus demonstrates the workflow without new accuracy claims.
- Add regression and benign-behavior tests plus a fixed ten-version control
  challenge to compare detections, false positives, coverage and scan time.

## 1.1.1 - 2026-10-23

### Fixed

- Package desktop releases separately for Windows, Linux, and macOS with a
  bundled Node.js runtime, physical extension, and matching native SQLite
  dependency. Verify the extracted application before publishing it. Existing
  desktop users must download the complete 1.1.1 ZIP to migrate safely.
- Run gated Windows installs exactly once, preserve npm/pnpm/yarn command
  selection, arguments, and exit codes, and prevent shim recursion.
- Resolve explicit package versions, tags, and ranges before scanning and bind
  installs to those inspected versions. Reject unsupported sources and require
  confirmation when a bare install has no resolved installation plan.
- Keep JSON output parseable when confirmation is declined or input ends;
  validate CLI and desktop thresholds as integers from 0 to 100.
- Refresh shell blocks without damaging surrounding configuration and support
  removing machine PATH activation. Make doctor honor the selected database
  and handle unreadable configuration while continuing diagnostics.

### Added

- Add a visual DSH installation preflight to the desktop app for npm package
  names and public GitHub repositories. It checks lifecycle scripts, shared
  runtime dependencies, dependency sources, `dsh.bundle.patch`, published
  patch-file presence, and `@deepseek-ai/dsh-tools` peer compatibility.
- Generate copyable installation commands pinned to an exact npm version or
  immutable GitHub commit. Packages with install-time scripts default to
  `--ignore-scripts`; the risk-card flow never performs installation.

## 1.1.0 - 2026-08-29

### Fixed

- Pin the workspace to pnpm 10 and let GitHub Actions resolve that single
  version source, preserving the advertised Node.js 20.12 CI compatibility.
- Enumerate TypeScript test files in a cross-platform launcher instead of
  relying on shell/Node glob expansion that fails on the Node 20 Linux runner.
- Keep `undici` on the Node 20-compatible 6.x line so the package's declared
  Node.js 20.12 runtime floor is exercised successfully in CI.
- Keep the token-bucket refill timer referenced while consumers are queued so
  Node.js 20 cannot exit with their promises still pending.

### Security

- Add opt-in bounded tarball scanning with same-origin download enforcement,
  streamed compressed-size limits, SRI/shasum verification, safe in-memory TAR
  parsing, path/link checks, and decompression/entry/file/text ceilings.
- Detect remote shell pipelines, encoded dynamic execution, process/network
  combinations, sensitive environment access with networking, and bundled
  native/executable content in published package files. Deep CI scans fail
  closed when inspection is partial or unavailable.

- Redact LLM API keys, proxy credentials, auth tokens, and arbitrary setting
  values before writing CLI arguments to the local command log, and restrict
  the log to the current user (`0600`) where supported.
- Report every install-time lifecycle script and escalate remote downloads,
  shell pipelines, raw-IP fetches, process execution, and encoded payloads.
- Remove the package `postinstall` hook. The bundled AI-agent skill is now
  installed only through an explicit `npm-safe skill install` command.
- Declare the Node.js 20+ runtime requirement in the published package
  manifest, not only at the private workspace root.
- Publish a security reporting policy and an explicit threat model.
- Refuse automated or manual releases when the requested tag/version does not
  match the core and desktop package manifests.

### Added

- Add `--deep` to package checks, batch checks, CI dependency scans, and the
  install gate, with cached content-scan summaries and file/line findings.

- Add root-level `build`, `typecheck`, `test`, `verify`, and package dry-run
  commands for a consistent contributor and CI workflow.
- Cap test-file concurrency to avoid exhausting process and memory limits on
  smaller developer machines and CI runners.
- GitHub Issue forms, pull request template, Code of Conduct, and Dependabot
  configuration.
- Public product roadmap and reusable GitHub Actions example.

### Documentation

- Document the default metadata boundary, opt-in deep content scan, safety
  limits, rule catalogue, and CI failure behavior.
- Align all documented runtime requirements with Node.js 20.12 or later.

## 1.0.5 - 2026-08-13

- Add the desktop application release bundle and automatic resource updates.
- Add CI dependency scanning, report export, local telemetry, shared history,
  install-gate diagnostics, and multi-agent skill installation support.
