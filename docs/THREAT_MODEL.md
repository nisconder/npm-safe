# Threat Model

This document explains what npm-safe currently protects, what it trusts, and
how to interpret its output.

## Assets

npm supply-chain attacks can expose developer and CI assets including npm
tokens, source-control credentials, cloud keys, SSH keys, environment
variables, source code, and workstation files.

## Adversaries and Scenarios

npm-safe is designed to surface early warning signals from:

- typosquatting and Unicode homograph packages;
- packages with install-time lifecycle scripts;
- lifecycle scripts that download or execute remote payloads;
- suspicious or obfuscated snippets exposed in package metadata or README
  content;
- leaked secrets and direct binary download links in published metadata;
- registry metadata inconsistencies;
- compromised maintainers publishing a suspicious new version.

## Current Inspection Boundary

The default scan inspects public registry metadata, the selected version's
manifest, and its README. With `--deep`, npm-safe additionally downloads a
same-origin tarball, verifies npm integrity metadata when present, and parses
the archive in bounded chunks. It applies bounded high-confidence text and archive
rules to JavaScript, TypeScript, shell scripts, native files, and binaries.

Deep scanning parses selected files and follows supported local imports
inside the archive. It never writes extracted files to disk, imports the
target into the scanner or observes runtime behavior. Its default
limits are 32 MiB compressed, 96 MiB unpacked, 5,000 entries, 4 MiB per text
file, and 8 MiB total inspected text. Each tarball attempt has 10 seconds for
response headers and up to 60 seconds for a body that keeps making progress.
Ten seconds without body data ends that attempt. Unavailable downloads and limits reached
during inspection are reported in the scan summary. CI deep mode fails the gate
on partial or failed scans.

For JavaScript, `content-obfuscated-exec` looks for encoded quoted literals or
recognized decoder calls inside `eval`'s first argument or `Function`'s body
argument, within a 256-token call boundary. Unrelated encoded assets, comments,
and global-object probes do not establish this signal. This is a lexical
heuristic, not data-flow proof: values passed through bindings, arbitrary
transforms, aliases, templates or larger expressions may be missed; shadowed
names and incidental decoder calls inside arguments may still cause alerts.
Other text formats retain their broader same-file heuristic.

`content-socket-shell` reports a local flow linking a TCP connection to both
input and output of the same spawned shell. It checks the Node module bindings
and the identity of each stream endpoint. The rule covers direct lexical forms
within one file. The [TCP port and host](https://nodejs.org/api/net.html#socketconnectport-host-connectlistener)
can be literals or references through up to six visible `const` initializers.
Loopback addresses and unresolved endpoints are excluded. Private network
peers can be distinct machines. The finding describes published code and
does not establish that the connection was attempted during installation.

`content-install-stream-launch` follows a direct CommonJS install hook through
an HTTP response, the file stream receiving that response, and the stream's
`finish` callback. It reports a launch when the child process receives the same
concrete path and the callback starts it directly. The finding includes the
hook file and launch line so the publisher's download and integrity checks
can be reviewed.

Optional LLM analysis receives a bounded subset of the same README and manifest
data. It is disabled by default and only runs after the user configures a
provider. A separate, default-off `sourceReview` switch opts deep checks into
source review instead of the metadata model call. It sends selected source
excerpts to that configured provider, with at most one bounded supplement.
The model has no tools or package execution capability. Source and model output
remain untrusted: exact quote validation checks evidence locations, not whether
the model's reasoning is correct. Static findings and scores are retained;
model positives can raise the combined level, and an unknown or failed requested
review prevents an otherwise safe combined result. See [source review](source-review.md)
for transmission budgets, limits and uncertainty handling.

## Trust Assumptions

- Registry responses and network transport are trusted to represent the
  requested package metadata and tarball. Integrity checks detect byte-level
  mismatch when the registry publishes an SRI value or legacy shasum.
- The local machine, SQLite database, and npm-safe installation are assumed not
  to be compromised already.
- Configured LLM providers are trusted with the data sent to them.
- Custom rule plugins are trusted local code and run with the CLI's privileges.

## Out of Scope

The current scanner does not guarantee detection of:

- malicious code hidden through semantics that the bounded content rules do
  not recognize;
- dependency vulnerabilities identified by CVE or OSV advisories;
- behavior that appears only after package execution;
- attacks against a compromised registry, network, operating system, or
  package manager;
- every possible typosquat, because the offline popular-package reference set
  is intentionally bounded;
- malicious behavior intentionally concealed from heuristic or LLM analysis.

Use `npm audit`, OSV-Scanner, or another vulnerability database alongside
npm-safe. Run untrusted builds with minimal credentials and privileges.

## Score Interpretation

The score is a triage aid. Read it with the findings and coverage status.
One High finding can produce `suspicious` at 85/100. Unverified dependency
sources or an unresolved startup review can leave a 100/100 result
`unknown`. A verified reference can establish `suspicious` even when the
archive is only partly inspected. CI blocks incomplete scans independently.
See the [classification order](../SCANNER_RULES.md#scoring-and-levels).

A `safe` verdict can still include Medium and Low findings. A structural
warning about a package's dependencies does not establish code execution.
For browser findings, check which entry your bundler selects. Alias maps,
custom export conditions and the page's origin can affect the real behavior.
For a build script or exported operation, check whether your workflow
invokes it. See [entry and publication evidence](source-review.md#entry-and-publication-evidence).

False positives and missed detections are possible. Automated tests verify
the behaviors covered by their cases; passing them does not establish
real-world detection accuracy. See the [evaluation protocol and reports](repositories.md#evaluation)
for sample coverage and remaining limitations.

## Data Flow

By default, npm-safe contacts the configured npm registry for metadata. Deep
mode also fetches the selected tarball from that same origin. Results are
stored locally in `~/.npm-safe/`. It sends no telemetry unless the user
explicitly enables local telemetry collection; that telemetry is still not
transmitted. Enabling an LLM provider sends bounded scan input to that
provider's configured endpoint.
