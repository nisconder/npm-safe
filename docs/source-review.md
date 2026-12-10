# Optional LLM source review

Available in `@npm-safe/core` 2.0.0 and later. Source review is disabled by
default, including for existing LLM configurations after an upgrade.
It requires an enabled/configured LLM provider and a separate source switch.
It runs on explicit deep checks (`check --deep`, `ci --deep`, or
`engine.checkPackage(name, {deep: true})`). Ordinary checks and background
refresh retain the existing metadata-only behavior.

To upgrade the global CLI to this release, run
`npm install -g @npm-safe/core`. Confirm `npm-safe --version` and
`npm-safe llm status` before opting in. Upgrading alone does not enable source
review or send source to a model. The [2.0.0 upgrade notes](../CHANGELOG.md#200---2026-11-12)
also describe the new High-finding severity floor and CI implications.

```sh
npm-safe llm set-provider openai   # or gemini / anthropic
npm-safe llm set-model <model>
# Supply the provider key via its environment variable or llm set-key.
npm-safe llm enable
npm-safe llm enable-source
npm-safe check lodash --deep --json
npm-safe llm disable-source
```

`llm status` displays the source switch separately. `llm disable` disables the
provider entirely. An enabled source switch with a missing/disabled provider
produces a skipped, unknown source report on deep checks. No source is sent in
that state, and the check cannot be mistaken for a completed clean review.

## Local-first deep checks

The development version offers an opt-in local-first policy for public npm packages.
Build the index once with Python 3.9 or newer. From the repository root, run

```sh
python packages/core/scripts/build-malware-index.py
npm-safe check lodash --local-first --json
npm-safe ci --local-first --fail-level suspicious
```

The core package also ships the builder at `scripts/build-malware-index.py`
inside its installation directory. The builder downloads the official OSV npm
dump, verifies the published object's generation, length and checksum, and
atomically installs the index in `~/.npm-safe/malware-index.sqlite`. Repeat the
build to refresh it. As of the December 2026 measurement, the download was
213 MiB and the generated database was 17 MiB. This preparation takes place
outside individual checks. [OSV data dumps](https://google.github.io/osv.dev/data/)

The builder includes npm MAL records and GitHub-reviewed npm advisories for
embedded malicious code (CWE-506) with a matching official advisory source.
Their explicit versions and affected intervals retain the publisher's scope.

Use `--output <file>` and set `NPM_SAFE_MALWARE_INDEX` to use another location.
For a reproducible offline build, pass `--archive <npm-all.zip> --sha256 <digest>`.
An optional `--as-of <ISO timestamp with timezone>` filters out later publications
and revisions of records in that dump. A historical release of the whole dump
is needed to reconstruct records that have since changed or been withdrawn.
An optional Datadog npm manifest adds a second local source. Pass
`--datadog-manifest <file>` and `--datadog-sha256 <digest>` for a verified copy of
`samples/npm/manifest.json`. A `null` entry applies to all published versions
of that package. An explicit list applies only to the listed versions. When
using `--as-of`, include the pinned snapshot's publication time as
`--datadog-snapshot-at <ISO timestamp>`. [Datadog npm dataset manifest](https://github.com/DataDog/malicious-software-packages-dataset#usage)

The engine matches active npm malware advisories to the resolved version by
explicit version or affected SemVer interval. It also runs the usual bounded
static scan. A match sets the overall level to `dangerous`, including when the
archive is unavailable. A completed local scan with a working index uses the
static verdict. A dangerous static verdict also ends the review locally. Other
cases attempt source review when it is enabled and usable source is available.
A missing index or archive can produce `unknown`. An index miss only describes
coverage of that snapshot. A new or unreported malicious package can receive a
safe static verdict. Use `--deep` with source review enabled to request the
existing model review on complete archives as well.

Programmatic callers pass `{ localFirst: true }` to `checkPackage` or
`checkPackages` and can set the engine's `malwareIndexPath`. Inspect
`security.malwareAdvisories` for `status`, OSV IDs and the input dump's
`sourceSha256`. A Datadog match includes the scope and snapshot digest under
`datadog`. The static score and per-source findings remain available.
An absent `security.sourceReview` means the model supplied no verdict.

The archive scan also checks literal Node lifecycle commands with ordinary
script arguments. A High finding records when the entry writes a shell script
containing an HTTP transfer command and the same lifecycle command schedules
removal of that entry after Node succeeds. It links the write to the regular
CommonJS file in the published archive.

Two further High findings use bounded, local data flow. A completed Node HTTP
request on an explicit dependency-confusion route can expose a package name
during startup. The scanner checks the reachable CommonJS entry and records
`dependencyProbe.manifestScope` as `package` or `ancestor`. The ancestor
case depends on a manifest outside the archive being available at runtime.
A separate finding identifies a package file that can write an embedded
OpenSSH public key into the current user’s login authorization file. It
validates the literal key header, home-relative destination and filesystem
operation, and reports the source line without copying the key.

Two High findings trace host identifiers to a response or an outbound query.
For Etherpad plugins, the scanner resolves the root `ep.json` hook to its
CommonJS export and checks whether a directly registered GET handler returns
the server hostname, operating-system account and local directory together.
Etherpad invokes this hook before its built-in session and authentication
middleware when the host loads the plugin. [Etherpad server hooks](https://etherpad.org/docs/hooksServerSide#expresspresession)

For a CommonJS startup entry, the scanner checks whether the hostname and
either an account identifier or a directory reach a fixed HTTP(S) destination
through URL query parameters. Both findings expose only field categories in
`hostDisclosure.fields`, together with the channel and source location.

Deep scans, including `--local-first`, also compare package-owned JavaScript
and TypeScript files with a bundled catalog of 173 reviewed reference snippets.
The catalog stores hashes and evidence coordinates. Its source files were
verified against both the research labels and a separate OSV or Datadog record.

The matcher checks local windows of 12 normalized tokens. A High finding
requires at least 86% of the reference's 32–64 distinct selected windows to
occur within 1.6 times the reference length in one file. The JSON finding's
`sourceReference` field identifies the reference release, advisory, snippet
SHA-256 and observed window count. This is evidence of structural similarity.
[Research dataset](https://doi.org/10.6084/m9.figshare.31869370)

The rule checks valid UTF-8 files up to 256 KiB and 50,000 raw tokens and
excludes nested `node_modules`. It limits reference comparisons per file to
150,000 matching references across windows. It also checks the final TAR
directory for a valid root manifest and unique regular paths before attributing
a match. The existing scan budgets still apply to the whole archive. Catalog
revisions invalidate cached static reports.

A separate reference set covers reported unsolicited channel subscriptions in
modified Baileys SDK components. The scanner compares an operation site and
nearby code with advisory-identified package files. It requires multiple
distinct matching windows in both locations, including a second contextual
signal. Windows also found in the upstream calibration releases are excluded.
The finding includes the advisory, reference release, file digest, whole-file
match status and matching window counts. A verified whole-file SHA-256 match
at a corroborated location is critical even on a partially scanned archive.
A structural match carries high severity. The rule covers package-owned socket and channel-policy source
files. Review the reported region to determine what the fork does in its host
application. [Upstream Baileys SDK](https://github.com/WhiskeySockets/Baileys)

The archive reader records the SHA-256 of the complete inspected file alongside
its reference digest after verifying the package root, the member's unique
regular path and a SHA-256 or stronger distribution digest. A High advisory
reference with that receipt keeps a partially scanned package suspicious.
Coverage still reads `partial`. The check command exits unsuccessfully, deep
CI fails, and the install gate still requires confirmation. Local-first checks
can report this evidence without a model call when the advisory index is available.

Maintainers can rebuild the catalog with `node scripts/build-source-references.mjs`
from the built core package. The first JSONL record on stdin supplies `dataset`,
`verifiedRecordsSha256` and `advisoryReceiptsSha256`. Each subsequent record
supplies the reviewed `source`, its UTF-8 `sha256`, the exact `release` and the
supporting `advisory`. The builder verifies each snippet digest and writes the
catalog to stdout. Reordering the reference records produces the same catalog.

## Processing and transmission

The engine downloads one same-origin tarball and uses the same bytes for static
scanning and optional source selection. Static scanning accepts up to 32 MiB
compressed and streams up to 96 MiB of TAR data. Source selection has tighter
limits of 20 MiB compressed and 50 MiB unpacked. Published integrity or shasum
is verified when available. Package code is never
extracted, imported or executed. No model tools are enabled. Source comments,
README, paths and strings are untrusted data, not reviewer instructions.

The selector follows literal relative imports from runtime entries and looks
for module-relative reads such as `path.join(__dirname, "data.txt")` and
`new URL("./settings.json", import.meta.url)` passed to file-reading functions.
Referenced text shares the same file and character limits and can be requested
in a supplement. Missing targets, rejected binary data and traversal limits
appear under coverage omissions. If a file read transforms the module URL,
the archive-relative match can be supplied as a candidate and the runtime
target is recorded as unresolved. Coverage describes the supported archive
view. Caller-relative paths, computed filenames and external dependency
implementations can still leave a behavior unresolved.

When a fully shown module reads a bundled UTF-8 file and passes that string
to `Buffer.from(value, 'base64').toString('utf8')`, the reviewer can also
receive a local text preview. The selector recognizes direct reads and single
immutable bindings through a Node filesystem module. Both the caller and the
resource must fit in the original excerpts. The coordinator decodes one layer
of canonical Base64 in memory, accepts valid UTF-8 text, and sends a complete
preview only when it fits. Each text block has an ID mapped to Base64 quartets
in the original file. A model can cite a block by ID, and the coordinator
expands it to a literal original citation for validation.

The initial view contains at most 40,000 UTF-16 source characters from up to
16 files: 8,000 per source file, 2,000 manifest and 1,200 README, plus bounded
manifest context and a source index. The model may request one batch of up to
four indexed ranges, at most 40,000 extra characters and 24,000 per file.
Decoded previews share the initial 40,000-character budget with the original
excerpts and can use up to 6,000 characters left after those excerpts.
The second call includes the initial evidence again: total source transmission
can reach 120,000 characters across two calls. Prompt JSON and instructions
together are capped at 512 KiB per call; model JSON responses at 256 KiB;
HTTP response envelopes at 1 MiB before parsing.

Selected source goes to the configured service. This increases latency and
API use and can send secrets embedded in a package to that service; there is
no automatic source redaction. Configured response-token and timeout limits
apply per call. `maxInputChars` controls the legacy metadata review; source
evidence uses the fixed bounds above.

Starting in 2.0.4, a source-review request for the OpenAI-compatible
`deepseek-flash` model or its `deepseek-v4-flash` aliases defaults to 65,536
output tokens and a five-minute timeout. Other models and metadata checks
default to 4,096 output tokens and 30 seconds. Each explicitly configured
limit takes precedence independently. Older profiles may contain numeric
limits written by an earlier release. Run `npm-safe llm reset-limits` to
restore automatic limits, then `npm-safe llm status` to inspect the effective
source-review budget.

Source review replaces the metadata model call for that deep check. Reviews
are not cached: each enabled deep check performs a new review, even when
metadata is cached. Changing the model, endpoint or switch cannot reuse a
previous source judgment.

## Results and uncertainty

`security.staticScan` remains the original static report.
`security.sourceReview` includes status, verdict, exact quotes and offsets,
coverage/omissions, limitations, archive hash, protocol identity, call count
and character accounting. Characters are not tokens or costs;
`sourceCharsSent` includes retransmitted initial evidence.
`coverage.previewChars` and `previewCharsSent` count derived text separately
when present. The latter includes previews repeated on a second request.

| Source outcome | Combined behavior |
| --- | --- |
| `malicious` with validated High/Critical evidence | Adds findings to level classification; retains static findings and numeric score. |
| `benign` | Cannot clear static alerts or raise the score; applies only to the supplied view. |
| `unknown`, invalid response, failure or skipped requested review | An otherwise safe result becomes unknown; established static suspicious/dangerous results remain. |

Incomplete scans remain unknown unless the scanner establishes danger or
authenticates a High file reference as described above. A score of 100 can accompany a source-based
suspicious/dangerous result because the score describes static findings.
Review level and evidence together. CI fails on unknown; use
`--fail-level suspicious` to fail on High findings too.

Exact quote validation rejects invented locations and altered snippets. It
does not prove the reasoning correct. Omitted files, native code, dependencies
and runtime payloads remain limitations. Confidence is subjective. Both misses
and false positives remain possible; the union cannot remove static false
positives.

If a final review miscounts offsets but its exact quote occurs uniquely in
the already supplied excerpts for the same path, the engine can correct the
coordinates before full validation. It does not use fuzzy matching, search
unprovided source, or change the quote or path. Ambiguous or unverifiable
evidence remains invalid.

When corrections occur, `security.sourceReview.evidenceOffsetCorrections`
records `findingIndex`, `evidenceIndex`, `originalStartOffset`,
`originalEndOffset`, `startOffset`, and `endOffset` in JSON for auditing. The
CLI and desktop show only the correction count. This local correction sends
no additional source and adds no model call or retry; it does not rewrite the
model's verdict or the static score. All evidence still undergoes full
validation, and an invalid final review remains failed/unknown.

## Programmatic use

```ts
const engine = new NpmSafeEngine({
  llm: { provider: LlmProviderType.OpenAi, apiKey: process.env.OPENAI_API_KEY },
  sourceReview: true,
});
try {
  const result = await engine.checkPackage('lodash', { deep: true });
  console.log(result.security.sourceReview);
} finally { engine.close(); }
```

Persisted configuration uses `setLlmConfig({sourceReview: true})`. Custom
providers can implement optional `reviewSource({systemPrompt, prompt, signal})`,
returning raw JSON text. Exported `reviewPackageSource(archive, manifest,
provider, signal?)` runs the same bounded coordinator. Providers without that
method return skipped/unknown. External cancellation propagates.
