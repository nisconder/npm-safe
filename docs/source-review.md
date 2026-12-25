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
python scripts/build-malware-index.py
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
archive is unavailable. A local advisory or an established static alert ends
local-first review. A completed scan with a working index normally uses the
static verdict. A startup review gap keeps a negative result inconclusive. Other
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

### Startup evidence and review limits

The development scanner separates archive coverage, reachability and policy.
It parses inert JavaScript with [Acorn](https://github.com/acornjs/acorn/blob/master/acorn/README.md).
It selects direct Node lifecycle commands, package root entries and up to
eight declared command files. Each entry receives independent bindings and
file history. Recognized CommonJS imports resolve only within the archive.
The scanner follows supported built-ins and explicit relative ES module
imports, including bounded named re-exports, within the archive. It uses
explicit file extensions for these local links and considers the
[package type](https://nodejs.org/api/packages.html#type) for JavaScript files.
See the [Node.js module specifier rules](https://nodejs.org/api/esm.html#import-specifiers).
The scanner can carry evidence through simple local collections and
successful read callbacks when it can establish the relevant bindings.
It never invokes a target module, lifecycle script or shell.

A leading Node command can include a literal script path, a flag terminator,
warning switches, `--enable-source-maps` and up to six explicit relative
[preloads](https://nodejs.org/api/cli.html#--importmodule). The analysis
runs CommonJS preloads first, followed by import preloads and the main
script. These files share one module cache, global object and event queue.
A missing or unparsed prerequisite stops the path. For up to 14 literal
script arguments the scanner can follow `process.argv` without exposing
their values. Flags after the script are arguments. A conditional fallback
command, a bare external preloader or an unsupported option can leave a
launch unmodeled. The scanner never reads the host's `NODE_OPTIONS`.

Supported [dynamic imports](https://nodejs.org/api/esm.html#import-expressions)
resolve on a deferred path. A local specifier must resolve to an unambiguous
JavaScript file inside the archive. The pass follows explicit `.mjs` and
module-scoped `.js` targets, stable star re-exports without collisions, and
the [default export of a `.cjs` module](https://nodejs.org/api/esm.html#commonjs-namespaces).
It never guesses CommonJS named exports. A loader created with
`createRequire(import.meta.url)` retains the directory of that module.
Repeated imports reuse the same initialized bindings. A library and a
direct entry may take different `require.main === module` branches, so
the scanner analyzes those roles separately even when they share one file.
Computed specifiers that cannot be resolved, import attributes, custom
loaders and cyclic initialization can prevent a match.

For [conditional exports](https://nodejs.org/api/packages.html#conditional-exports),
the startup interpreter resolves the package root separately for `require`
and `import`. It follows key order, `node`, `node-addons` and `default`. A
[nested condition](https://nodejs.org/api/packages.html#nested-conditions)
with no applicable key lets the parent continue. An explicit null blocks
fallback. An existing `exports` declaration suppresses `main` guessing.
Only simple relative JavaScript targets qualify. The scanner stops at
arrays, an applicable `module-sync` key, invalid targets and ambiguous
files. It does not enable bundler conditions or user-defined conditions.

Each resolution allows eight levels and 128 condition keys across visited
maps. A target is limited to 512 UTF-16 units. Shared root files are scanned
once for module loading. A distinct import runs after the existing entry
and guard passes, using remaining resources. Its state is independent even
when it shares a file with a command. `startupFlow.moduleLoad` records
the method for a method-specific root. It cannot prove successful loading.

For a resolved [Axios call](https://axios-http.com/docs/api_intro), the
scanner follows the [arguments for that method](https://github.com/axios/axios/blob/v1.x/lib/core/Axios.js).
For example, `post(url, data, config)` can send one identifier in the body
and another in a header. A different call cannot supply the second input.
This uses the existing `content-startup-data-flow` rule. It emits the entry
phase, input kinds, source lines and HTTP sink without including endpoint
strings, header names or payloads.

The supported subset includes the callable client, `request`, `get`, `head`,
`delete`, `options`, `post`, `put`, `patch` and their three form variants.
The analysis selects request-local data, query parameters, basic authentication
fields and active headers. It checks for common and method-specific header
overrides. For [request configuration](https://axios-http.com/docs/req_config)
it considers an explicit `baseURL` and `allowAbsoluteUrls`. Simple instances
may inherit scalar defaults for those two fields and `timeout`. An unresolved
destination can lead to review. A known local destination does not trigger the
outbound flow rule. Custom transports, interceptors, serializers, complex
defaults and mutations can leave a request unmodeled. Library versions and
runtime behavior can differ. The scanner never loads the dependency.

For [URL search parameters](https://nodejs.org/api/url.html#class-urlsearchparams),
string entries in [FormData](https://xhr.spec.whatwg.org/#interface-formdata)
and [Fetch headers](https://fetch.spec.whatwg.org/#headers-class), the scanner
tracks up to 128 entries per list. Appending a value keeps existing entries.
Setting a key replaces them. Deleting a key removes its contribution to the
request. Header names are case insensitive. Query keys are case sensitive.
A URL shares its live query with `url.searchParams`, while a copied list or
a serialized string keeps its earlier contents. The scanner follows simple
query iterators, `get`, `getAll` and `forEach`. It ignores known URL fragments
when collecting request inputs. A possible mutation through an unresolved
key, a conditional write or a changed URL authority can end the trace.
Header iterators use sorted, combined entries, preserving separate
`Set-Cookie` values. A form contributes its string fields as a Fetch
body or through explicit iteration. Its default JSON representation
does not expose the entries. File attachments are outside this model.

Constructing a [Fetch Request](https://fetch.spec.whatwg.org/#request-class)
alone does not establish a transfer. For a supported fixed HTTP(S) URL,
the analyzer takes a snapshot of URL parameters, headers and body fields.
It follows later changes to the request's own headers, copies made with
`clone()`, explicit overrides and one-time body consumption. Stream
operations can invalidate a request. A request with a body and an explicit
`GET` or `HEAD` method cannot establish this flow. The Request constructor
defaults to `GET`. For direct calls to `fetch` with an omitted method the
older rule still tracks data supplied to the call as potential exposure.
This rule does not validate all options or establish successful delivery.

For an installation hook that takes its URL from an environment setting
with a literal HTTP(S) default, the scanner can replay the first such
external default in isolation. This happens after the ordinary analyses
and shares their remaining budget. Only a transfer using that address or
its parsed host can add an `unresolved-destination` review with a
`fallback` location. Findings and unrelated activity from the replay are
discarded. The scanner never reads the user's environment to choose a URL.

For a [Node HTTP request](https://nodejs.org/api/http.html#class-httpclientrequest)
the scanner keeps each request handle separate. It applies header changes
before the first `write`, `flushHeaders` or `end`, then retains the inputs
of earlier writes on that handle. An abort or an unknown mutation stops
the trace. If one write adds an identifier and another completes the
same flow, that request contributes a single alert. A separate request
can still need review. Up to 16 recognized listeners can be registered
on each handle before completion. The model follows the automatic end
of [HTTP GET requests](https://nodejs.org/api/http.html#httpgetoptions-callback),
including callbacks registered through the returned handle. It snapshots
the remaining [event listeners](https://nodejs.org/api/events.html#asynchronous-vs-synchronous)
at emission, after processing removals and prepended listeners. One
emission runs synchronously before queued microtasks. The limit is 64 event
markers per activation. Listeners share the existing callback budget.
For [incoming readable streams](https://nodejs.org/api/stream.html#event-end),
a data listener, `resume()` or a supported pipe starts consumption.
The scanner follows one representative data event followed by completion.
It does not model chunk counts or backpressure.
Error events and network timing are
outside this successful-response model.

If code reads a Node [response status](https://nodejs.org/api/http.html#messagestatuscode)
or a Fetch [status or ok flag](https://fetch.spec.whatwg.org/#dom-response-ok),
the scanner can replay an HTTP 200 outcome for one response at a time.
These runs share the remaining analysis budget after the ordinary checks,
with at most two distinct responses per entry and four runs per package.
The replay can only add a runtime flow from the exact response checked.
It tracks response identity even for repeated calls on the same line.
`startupFlow.responseStatus` records the assumed code and the first read
location. It describes a conditional path. The scanner never contacts
the endpoint or observes the server's actual status.

A [file write](https://nodejs.org/api/fs.html#fswritefilefile-data-options-callback)
can retain the provenance of remote bytes. A synchronous write completes
immediately. A callback or promise write establishes the link only on
its modeled successful completion. For an HTTP response piped into a
file, the analyzer follows a direct [pipe or pipeline](https://nodejs.org/api/stream.html#streampipelinesource-transforms-destination-callback)
to the matching output stream. A registered listener alone proves no
transfer. An interrupted stream, overlapping writes, an ambiguous target
or an unsupported transform can end the trace. The pass holds up to 64
pending and 64 completed file records in memory. It never opens a path.

Each activation tracks up to 128 explicit [environment field writes](https://nodejs.org/api/process.html#processenv)
across aliases, preloads and local modules. Existing copies keep their
earlier sources. An ambiguous write or case-only spelling difference
can invalidate a subsequent read. The scanner models string conversion
of known scalar assignments without consulting the machine's environment.
It separates a [presence check](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Operators/Logical_AND)
that yields a constant from a conditional copy of the field itself.

Complete `Object.values` and [entry lists](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Object/entries)
of the environment can reach a request through serialization or joining.
Key names and array lengths carry no environment values. The scanner
does not enumerate actual names or infer the value at a specific index.
It tracks complete entry-list reconstruction, plain object spreads and
supported `Object.assign` copies. For a JSON property list it checks
the selected fields against the copy that existed at serialization time.
Unknown edits, custom serializers and escaping pairs can end the trace.

The scanner takes a snapshot of visible fields at
[JSON serialization](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/stringify).
It checks array replacers at each object level and skips paths with a
function replacer, custom serializer or active cycle. The built-in
[query string encoder](https://nodejs.org/api/querystring.html#querystringstringifyobj-sep-eq-options)
accepts simple fields and primitive array elements. A nested object alone
does not supply its inner fields to that encoder.

When an external HTTP request uses a fixed, positive-length prefix of
an otherwise sensitive string, the scanner can return a
`truncated-payload` review. The original sources, the cut and the send
location are available under `startupAnalysis.reviews`. The review
contains no payload text. Sources from a partial value cannot complete
an alert with a separate identifier. A negative scan with this gap is
inconclusive. If later writes on the same request independently establish
a full flow, that flow replaces its provisional review.

The same review can identify separate hostname and account prefixes
on one external HTTP request. `truncated.cut` and `truncated.secondCut`
locate the cuts in `sources` order. The model accepts fixed positive
prefix lengths and selected literal replacements that preserve ASCII
letters and digits. It never runs a supplied regular expression. A single
shortened field, repeated copies of it, or prefixes split across separate
requests do not meet this review condition.

For a string split by a recognized global all-character pattern with
a lower bound of one, `startupFlow.chunks` can describe a complete
`for...of` traversal. The analyzer matches pattern syntax without executing
it. Each iteration must use the complete element, directly or as a field
in a JSON or form body, at one fixed external HTTP endpoint. It checks up to
24 straight-line statements and 32 local bindings, including the loop
variable. The client must be `fetch` or a fresh Node HTTP(S) request
that ends inside the loop. A partial read, an early exit, a changed
array or an unrecognized call breaks the proof. The evidence includes
the split and loop locations. Network success is outside the analysis.

For a fixed [child process invocation](https://nodejs.org/api/child_process.html#child_processexeccommand-options-callback),
a successful `exec` or `execFile` callback can complete an outstanding
promise even when the output is unknown. Resolved `util.promisify`
wrappers for those calls keep stdout separate from stderr. Only a small
set of standalone identity, directory and environment queries contribute
source facts. A custom environment can suppress the environment fact.
The pass also follows a promisified `fs.readFile` through its existing
read model. These paths assume successful completion with default Node
behavior. Availability, errors and actual output remain unknown.

For a direct root lifecycle command or a resolved
[process call](https://nodejs.org/api/child_process.html), the scanner can
trace a small POSIX shell subset. It follows assignments, substitutions,
selected stdout encoders and a single line reader into
[curl](https://curl.se/docs/manpage.html) data arguments or an
[nslookup](https://bind9.readthedocs.io/en/latest/manpages.html#nslookup-query-internet-name-servers-interactively)
query. The receiving argument must use the tracked value. A read loop must
use the same binding and have a line-producing input. An isolated identifier
can prompt review. A high finding requires the environment or linked host
identifiers and a fixed external destination or suffix. DNS resolution,
command availability and successful delivery are outside the model.
The scanner assumes POSIX behavior for a default shell. A specified Windows
shell, a custom launcher or unsupported syntax can leave a transfer unseen.

The command parser accepts up to 2,048 UTF-16 units, 128 words, 48 commands,
48 expansions and two substitution levels per string. Candidate process
commands and interpolated DNS queries share a 32,768-unit allowance. The three root hooks
are parsed separately. A direct hook contributes an entry only when a transfer
is recognized, so a manifest-only finding can have zero parsed JavaScript files.

The scanner also follows [OS identity values](https://nodejs.org/api/os.html)
through JavaScript templates and concatenation into selected
[Node DNS calls](https://nodejs.org/api/dns.html) and explicit
[`host` or `nslookup` invocations](https://bind9.readthedocs.io/en/stable/manpages.html).
A tracked value must occupy a whole label before at least two fixed labels
in a nonlocal suffix. The scanner accepts up to 32 literal or dynamic pieces
and 2,048 literal UTF-16 units. A constrained resolver prefix can occupy
one position. It does not count as a host or account identifier.
The OS lookup API can exclude complete
[localhost names](https://www.rfc-editor.org/rfc/rfc6761.html#section-6.3)
from review. This exception excludes direct resolver calls with a potential
custom upstream.

A linked pair of host and account identifiers can occur in one lookup or in
two iterations of one synchronous `forEach` on a known array. Pairing requires
the same syntax node, lookup client, name pattern and resolver argument.
Different calls on the same source line are distinct. A single identifier
can still require review. A query in a module requires loading that module.
The result describes a possible disclosure. Resolver configuration, shell
argument splitting, runtime label validity and delivery remain unverified.

An unconditional [process exit](https://nodejs.org/api/process.html#processexitcode)
ends the current path. An unresolved return can prevent the scanner from
assuming a fixed fallback. Supported timers, file reads, HTTP callbacks and
process completions run after synchronous work. A cancellation must refer
to the same timer handle. The scanner visits at most one interval turn.
It distinguishes [Node ticks and microtasks](https://nodejs.org/api/process.html#when-to-use-queuemicrotask-vs-processnexttick)
at CommonJS and ES module entry. It assumes one possible successful order
for I/O completions and timers. It cannot establish timing or delivery.

The scanner suspends its own syntax walk at an `await` and resumes with
the fulfillment value or a modeled rejection. This preserves local bindings,
previously evaluated arguments and active exception handlers. Supported
[Promise chains](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Promise/then)
include the first settlement of an executor, `then`, `catch`,
[`finally`](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/Promise/finally),
simple thenable objects and the four standard combinators on up to 16
known inputs. A `for await` loop can consume a supported synchronous iterable.
Custom async generators, unknown then methods and arbitrary host events
can leave work unobserved.

Each entry pass permits 32 scheduled callbacks or host completions, 128
promise listeners and 128 microtasks. An exhausted budget or a blocked
top-level await records an analysis gap. A pending promise alone does
not activate a handler. No package code or host event loop is used to
resolve these values.

An external fetch body read as text can reach a code or command interpreter
behind a nonempty check. The startup pass replays up to four such tests per
entry with fresh bindings, after scanning the ordinary entry paths. Only the
same body read can support the finding, including via a supported trim or
case conversion. Replays stop at the branch boundary. A different request,
an arbitrary predicate or a value passed between sibling branches does not
establish this link.

The first direct Node hook can also produce a high-severity
`content-startup-file-transfer` finding. This requires an external
[fetch body](https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API/Using_Fetch#setting_a_body)
or a [request write or end](https://nodejs.org/api/http.html#requestwritechunk-encoding-callback)
on a resolved Node HTTP or HTTPS request with an explicit POST, PUT or PATCH.
Creating the request alone is insufficient. The scanner considers two cases.

- An explicit [UTF-8 file read](https://nodejs.org/api/fs.html#fsreadfilesyncpath-options)
  from an absolute path and a host or account name are sent together as
  direct fields of one [JSON record](https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/stringify).
  The alert asks for a privacy review. An ordinary host file can be public.
- The installer checks that a read of a recognized credentials file returned
  nonempty text and sends that read as text or in JSON. Unconditional
  credential transfers retain the existing data-flow rule.

A file check must use the same read as the transmitted value. Reading the
same path a second time creates a different value. Up to two file checks
per eligible entry can be replayed after the response checks, within the
shared step budget. Only selected plain file paths, UTF-8 reads and simple
request options are supported. A previous install hook, possible filesystem
modification, uncertain serializer, unsupported client or nested condition
can prevent this match. The scanner never opens a host file or contacts
a destination found in a package. It cannot confirm successful delivery.

The first direct Node install hook can also read a packaged JSON file,
parse it and pass a decoded field to a command or code interpreter. The
`content-startup-decoded-config` finding is high severity. Inspect why the
installer needs to interpret that field. Reading a file, decoding a string,
printing text or passing an ordinary argument to a program cannot establish
this link on its own.

The pass resolves explicit UTF-8 reads relative to the
[package root](https://docs.npmjs.com/cli/v11/using-npm/scripts/#working-directory-for-scripts).
It recognizes synchronous, callback and promise forms of
[`readFile`](https://nodejs.org/api/fs.html), a single top-level string key,
and a [Buffer](https://nodejs.org/api/buffer.html#buffers-and-character-encodings)
round trip through hex, base64 or base64url into readable UTF-8. It requires
canonical input even when a decoder could accept part of a string. A file
link, ambiguous name, earlier hook or observed replacement prevents the
scanner from using the corresponding archive value. Unobserved changes,
platform differences, asynchronous ordering and unsupported data transforms
can still affect the result.

Up to 64 JSON files share 512 Ki UTF-16 units, with 65,536 per file,
16,384 per encoded string, 128 per key and 32 nesting levels. Files outside
this allowance cannot contribute evidence. Up to 16 field checks share a
further 512 Ki units of JSON traversal. Exhausting the traversal budget
records an analysis limit. The scanner never interprets the decoded text.

The high-severity `content-startup-embedded-code` finding connects a Base64
literal in package source to an activation attempt. Check why the package
carries this code, how its origin is verified and when the entry point runs.

- A module or installation entry decodes the bytes as UTF-8, escapes the
  resulting text and imports a JavaScript
  [data URL](https://nodejs.org/api/esm.html#data-imports). The scanner
  requires a nonempty module that passes a bounded syntax check. Constructing
  a URL or carrying an encoded asset alone cannot establish an import.
- The first direct Node install hook writes bytes with a Windows
  [PE header](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
  and supplies the same executable path to a process API. The scanner checks
  the signatures, machine and optional header, section table bounds and
  executable flag, and excludes DLLs. These checks cannot validate a complete
  runnable program. It follows a single synchronous write, a successful write
  callback or the [completion callback](https://nodejs.org/api/stream.html#writableendchunk-encoding-callback)
  for a one-chunk stream. It can track one
  [rename](https://nodejs.org/api/fs.html#fsrenameoldpath-newpath-callback).
  Conflicting observed writes invalidate the association. Only fixed paths
  and stable references to simple path expressions are compared.

Both routes require a canonical [Buffer](https://nodejs.org/api/buffer.html#buffers-and-character-encodings)
round trip from 344 to 65,536 Base64 characters and at least 256 decoded
bytes. The PE check requires at least 512 bytes. Each eligible entry has
eight format checks sharing 131,072 encoded characters. Module syntax checks
allow up to 4,096 tokens each. The scanner never imports, writes or runs the
decoded data. Unsupported aliases, mutations, loaders, callback order and
platform path rules can affect results. Legitimate loaders and bundled
installers may also match. Inspect the evidence before deciding to block.

The high-severity `content-startup-browser-cookie` finding tracks the whole
[script-readable cookie string](https://developer.mozilla.org/en-US/docs/Web/API/Document/cookie)
into a [Fetch request](https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API/Using_Fetch)
at module startup. The getter cannot read HttpOnly cookies and may return an
empty string. Check the loading page, recipient, consent and need for the
entire string before acting. A fixed external host can match the page origin.
A static finding cannot establish that a request was delivered.

- A separate browser pass supplies `window`, `document`, `globalThis` and
  native `fetch` bindings for module entries. It can follow simple browser
  guards and local aliases. Installation hooks and command entries stay in
  their original environment. The pass runs last and shares the parser
  cache and remaining traversal budget. Only linked browser findings and
  deferred path counts carry over.
- The getter result may be used directly or encoded with
  `encodeURIComponent`. A query requires a fixed HTTP(S) authority and a
  question mark before the value. A preceding
  [fragment marker](https://developer.mozilla.org/en-US/docs/Web/URI/Reference/Fragment)
  excludes the value. A body requires an explicit POST, PUT or PATCH and
  the value as the complete body. Both routes require a resolved nonlocal
  HTTP(S) address without user information and a narrow set of request
  options. Unknown options, mutable URL objects, custom headers, writes
  alone, individual cookie fields and other clients fall outside this rule.
- Request credentials settings do not remove an explicit string in a URL
  or body. Unresolved conditions, overwritten globals, asynchronous ordering,
  unsupported bundler entry points and browser policies can affect results.

The pass limits each file to 96 Ki UTF-16 units and 16,384 parser tokens, with
at most 12 parsed files, 64,000 tokens, 48,000 traversal steps and six modules
per path. A caller can lower the per-file token limit. Unsupported conditional
paths, dynamic loaders, external dependencies and arbitrary event contracts can
hide behavior. Optional paths that exceed a limit are counted separately.
Complete archive coverage alone gives no guarantee of reachability coverage.

The `startupFlow` evidence contains categories, locations, phases and a bounded
path. It omits argument values, request bodies and network targets. Existing
rules and optional model reviews can still include excerpts. A retained gap
in `startupAnalysis.reviews` keeps an otherwise clean result `unknown`, even
if a model returns benign. Established alerts remain visible. A bundled
randomized publication routine can produce a separate warning even if the
package's own trigger is unknown.

The [R6 paired evaluation](repositories.md#evaluation) separates
previously studied releases, new releases and a check for related code templates.
The [R7 evaluation](repositories.md#evaluation) tests the bundled
JSON rule on another set and reports controls by install and command markers.
The [R8 evaluation](repositories.md#evaluation) separates DNS evidence
on earlier releases from first observations and measures additional review flags.
The [R9 evaluation](repositories.md#evaluation) checks file bodies,
tests controls with installation steps and audits the unchanged review queue
on four separate groups of missed releases and controls.
The [R10 evaluation](repositories.md#evaluation) tests Axios calls
and distinguishes dependency declarations, parsed imports and reached requests.
The [R11 evaluation](repositories.md#evaluation) compares embedded
activation paths and measures cumulative changes since R5 on identical inputs.
The [R12 evaluation](repositories.md#evaluation) distinguishes
cookie reads from complete request paths and tests the limits of ranking
previously missed releases for manual review.
The [R13 evaluation](repositories.md#evaluation) checks loading
methods against Node resolution and reports additional paths that reach
resource limits.

```sh
npm-safe check lodash --local-first --review-calls 0 --json
npm-safe ci --local-first --review-calls 0 --fail-level suspicious
```

Both examples permit registry traffic and prohibit model calls. A positive
`--review-calls` allows the configured source reviewer to examine unresolved
startup flows. The same allowance also covers existing fallback reviews,
supplements and failed attempts. Add `--review-chars` to limit the total
length of both prompts in UTF-16 units. These controls do not enable a provider
or change the default-off source switch. They do not set an output-token or
currency limit. Ordinary `--deep` keeps its original review policy.

The local-first `reviewRoute` values describe what selected the outcome.
`advisory`, `static-alert` and `local-complete` finish locally. `manual-review`
flags a startup gap without an authorized automatic review. `bounded-review`
and `source-fallback` select optional source review, with actual calls recorded
in `sourceReview.calls`. `unresolved` indicates other incomplete evidence.
When the budget denies a dispatch, `budgetExhausted` is true and the model
verdict remains unknown. The [SDK example](../API.md#bound-source-review-across-a-batch)
shows how to share one allowance across concurrent workers.

### Compare startup observations

Deep scans can report distinct phase and operation pairs in
`startupAnalysis.activities`. Each pair describes a reachable operation in
the supported model. Two observations need not share any data. Neither a
new operation nor a missing observation establishes a change in safety.
The release diff marks activity comparisons with gaps as `limited`. Always
check this field independently of the top-level diff status.

The [SDK review planner](../API.md#prioritize-a-bounded-local-review)
ranks non-alerts for local inspection. It caps summary characters and package
count, strips paths, snippets and arguments from each brief and keeps prior
alerts separate. Its order is a triage heuristic. Reviewers still need the
underlying evidence. Keep some capacity for random spot checks to measure
what a deterministic ranking misses. Planning never initiates source review.

### Sample released packages for human review

An index miss and a complete scan can leave a false negative outside the
automatic review path. Raising the call allowance alone will not select it.
The [evaluation repository](repositories.md#evaluation) includes an optional local planner
for reviewing an existing deep CI report. It never opens a package, calls a
model or changes a verdict. Keep the original CI gate and protect both reports
as dependency inventories.

Run these commands from the core root in PowerShell 7 after building the CLI.
The `npm-safe-evaluation` checkout must sit beside `npm-store`. These example limits reserve up to two of eight human review slots
for packages rated safe. The scan can access the registry. The second command
is offline and can run even when CI reports a failure.

```powershell
node dist/cli/cli.js ci --dir ./my-project --local-first --review-calls 0 --json > ci.json
node ../npm-safe-evaluation/scripts/plan-local-review.mjs --input ci.json --limit 8 --sample 2 > manual-review.json
```

- `separate` lists alerts and unavailable releases regardless of the slot cap.
  Keep handling them according to CI policy. `manualReview` lists selected
  unknowns, then spot checks. The remaining counts make the backlog visible.
- Unknowns with unresolved startup evidence come first, followed by incomplete
  scans and other unknowns. Unfilled spot-check slots return to unknowns.
  Extra capacity never silently enlarges the safe sample.
- A fresh 256-bit seed ranks each name and version by HMAC-SHA256. Every
  distinct safe release has the same chance of selection before the seed is
  drawn. The output includes the seed for replay with `--seed HEX64`. Freeze
  the input first and generate a fresh seed for each new review. Do not reroll
  until a preferred sample appears. Reordering rows leaves the selection intact.
- Supply a UTF-8 JSON file up to 64 MiB or pipe the JSON to stdin. The input
  and both slot counts are limited to 100,000. Identical review records for
  the same release share a slot. Contradictory records fail validation.
  Exit codes are 0 for a passing CI report, 2 for a failing one and 1 for an
  invalid input. The planner trusts the report's original gate decision and
  cannot authenticate who created it or establish whether a package is safe.

### Prioritize inspection with a summary budget

After `pnpm build`, the same offline script can rank the non-alerts in a
deep CI report. Select exactly one policy per invocation. Use `--sample` for
uniform spot checks or `--summary-chars` for the evidence planner.

```powershell
node ../npm-safe-evaluation/scripts/plan-local-review.mjs --input ci.json --limit 8 --summary-chars 12000 > evidence-review.json
```

The evidence policy returns schema 2. `separate` still contains alerts and
unavailable releases. Unknowns have priority over releases rated safe.
The planner skips summaries that do not fit, so fewer than eight items may
be selected. A random seed breaks ties by release identity. Reuse the output
seed with `--seed` to reproduce an ordering on the same input. The results
retain the input CI exit status. Neither policy grants permission to install.

The `summaryChars` value counts UTF-16 units in the selected `summary` strings.
It excludes names and versions in the surrounding local report, JSON
escaping, provider instructions and responses. The summaries contain
category tags and opaque IDs. Keep the report private. This step sends
nothing to a model, and a higher priority never changes the static verdict.
See the [paired evaluation](repositories.md#evaluation) for the
effect of a fixed review budget on past misses.

### Entry and publication evidence

The deep scanner checks the published files and their declared entry points.
Each finding describes evidence for review. It cannot establish what ran on a
particular machine. The scanner never imports the package or sends its data to
the destinations it finds.

* **Install and startup.** Checks link literal lifecycle commands to regular
  files, including paired host and account data in requests, credential
  writes, a bundled companion process and a privileged download that is also
  the library entry. The bounded shell analysis tracks the producer and the
  variable consumed by a request. An unquoted query delimiter can depend on
  the installer's actual working directory.
* **Browser use.** The disclosure and response relay checks distinguish a
  browser root export from Node-only choices. They also recognize simple
  browser or module entry fields. Unresolved alias maps and build-specific
  conditions can limit coverage. A numeric HTTP navigation can carry the
  string representation of a response. It does not prove a cross-origin
  request or identify the contents of the response.
* **Other activation paths.** Build hooks, exported operations, browser code
  and private publication scripts can require an additional command, a caller
  or a particular environment. Check the entry and trigger in the finding.
* **Publication quality.** The dependency checks require a complete small
  archive. They distinguish a filler program, a missing implementation
  behind a test, a fixed return value under a contradictory computation
  claim, and a generated entry with multiple invalid bindings. An interaction
  lookup repeated in metadata, documentation and a development dependency
  can also warrant review. These checks establish no code execution or
  network transfer. An unused dependency or a keyword alone is insufficient.

These checks use the existing scan limits and policy. A suspicious verdict
can prompt review without failing the default dangerous-level CI gate.
Incomplete coverage and unknown results still follow their own policy.

### Other bounded lifecycle checks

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
