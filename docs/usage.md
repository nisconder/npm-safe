# Using npm-safe

[Back to npm-safe](../README.md) · [中文](usage_zh.md)

## Deep scan

`--deep` downloads the selected version's tarball from the configured registry,
verifies npm SRI/`shasum` metadata when present, parses the archive entirely in
memory, and reports file paths and line numbers for high-confidence findings.
It never extracts package files or executes package code.

| Limit | Value |
|---|---|
| Compressed archive | 32 MiB |
| Unpacked archive | 96 MiB |
| Archive entries | 5,000 |
| Per text file | 4 MiB |
| Total text inspected | 8 MiB |

Tarball URLs and redirects must remain on the configured registry origin.
A limit or an unreadable text member produces partial coverage. A JavaScript
literal or comment containing a NUL can still be inspected if the file can
be tokenized within budget. Ordinary non-text assets are counted separately.
CI rejects incomplete coverage even on a later metadata check that reuses
an earlier deep result.

```bash
npm-safe check lodash --deep
npm-safe ci --lockfile --deep
npm-safe install axios --deep --dry-run
```

For a model-free CI run, use `npm-safe ci --lockfile --local-first --review-calls 0 --fail-level suspicious`.
Registry access is still needed. The stricter threshold also fails CI on
high-severity findings. Look for `startupFlow` in the deep JSON findings to
distinguish installation from module loading or command invocation. When
conditional exports select different root files, `startupFlow.moduleLoad`
identifies the `import` or `require` route. An observed file read, process
or DNS operation alone does not prove a transfer.
See the [supported flows and limits](source-review.md#startup-evidence-and-review-limits).
Optional source review has separate archive limits of 20 MiB compressed
and 50 MiB unpacked.

### Reading deep findings

With [2.2](../CHANGELOG.md#220---2026-12-25) or later, run
`npm-safe check lodash@4.17.21 --deep --json`. Replace the example with the
release you intend to install.

| Evidence | What to check |
|---|---|
| `content-dependency-padding` | Compare the entry, test and runtime dependencies. If the implementation always returns the same text, can it perform the advertised calculation? |
| `content-browser-ip-navigation` | Does your project load this browser entry? Should the destination receive a string representation of the response? |
| `content-private-publication` | Look for a caller of the publication routine. An `unverified` value for `privatePublication.activation` means the trigger is still unknown. |
| `content-install-unverified-https` | Inspect the install entry at the reported line. Why does it disable certificate checks and set a Host header for a different name? |
| `content-install-elevation` | Review the manifest and bundled target in `startupPath`. The request for sudo can be intentional. Check whether the task needs it and whether you trust the target. |
| `content-install-background-worker` | Check which bundled script starts with its streams ignored and whether it should keep running after installation. |
| `startupAnalysis.reviews` | Look for unresolved entry points, destinations and partial values. A complete archive read can still leave paths to review. |

Version [2.3](../CHANGELOG.md#230) adds the following checks. Run `npm-safe rules list`
to see which rules your installed version supports.

| Finding | What to verify |
|---|---|
| `security-holding-package` | Compare the registry notice with the versions recorded in lockfiles and CI logs. The notice alone cannot identify which releases were affected. |
| `content-missing-dependency-entry` | Confirm whether the publisher intended to ship a dependency collection. The JavaScript entry is missing and every runtime range is blank. |
| `content-config-credential` | Inspect the indicated file and line privately. Revoke or rotate genuine credentials. The scanner does not test them or quote the value. |
| `content-native-binary` and `content-install-native-launch` | Verify the origin of the bundled program. The launch finding also identifies a request to run it during installation. Actual execution remains unverified. |
| `content-startup-tunnel` | Check why loading this module would contact a fixed TCP tunnel and discard its response. The request alone does not establish disclosure of secrets. |

On a complete scan, one High finding generally produces a `suspicious`
verdict. That level alone does not block the default CI gate. To block it,
run `npm-safe ci --deep --fail-level suspicious`. See [scoring and coverage](../SCANNER_RULES.md#scoring-and-levels)
and the [SDK evidence fields](../API.md#interpret-entry-point-evidence).

## LLM analysis and source review

LLM-based semantic scanning is optional and disabled by default; without an
API key, static analysis continues normally. Providers: OpenAI, Gemini,
Anthropic. Configuration persists in `~/.npm-safe/llm.json` and can also come
from `OPENAI_API_KEY`, `GEMINI_API_KEY`, or `ANTHROPIC_API_KEY`.

```bash
npm-safe llm enable
npm-safe llm set-provider openai
npm-safe llm set-key $OPENAI_API_KEY
npm-safe llm set-model gpt-4o-mini
npm-safe llm test-connection
```

**Source review** (2.0) has a separate switch, off by default. On a deep check
it replaces the metadata-only model call: the model reviews bounded source
excerpts from the same verified tarball and must cite exact quotes with
original-file UTF-16 offsets. It may request one supplement; the coordinator
enforces strict schemas, indexed paths, and character budgets. At most two
model calls.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/source-review-dark.svg">
  <img alt="Source review protocol: bounded evidence packet, one optional supplement, verified final review" src="assets/source-review-light.svg">
</picture>

```bash
npm-safe llm enable-source
npm-safe check lodash --deep
```

Only the configured provider receives the selected excerpts; latency and model
charges increase. Reports retain exact evidence, omissions, and `unknown`
outcomes. Model results cannot clear static alerts or raise the static score;
requested review failures make an otherwise safe result `unknown`. Source
reviews are not cached. [Behavior and limits →](source-review.md)

## Install gate

Opt-in and disabled by default. Once enabled, every target package is checked
first; anything scoring **below the threshold (default 85)** requires manual
confirmation before the install proceeds. The inspected version is the
installed version.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/install-gate-dark.svg">
  <img alt="Install gate: check first, confirm below threshold, then install" src="assets/install-gate-light.svg">
</picture>

```bash
npm-safe gate enable            # installs shell wrappers + PATH shims
npm-safe gate set-threshold 90
npm-safe install axios          # gated install (prompts below threshold)
npm-safe install axios --yes    # auto-confirm
npm-safe install axios --dry-run
npm-safe doctor                 # diagnose wrappers / PATH
```

- Wrappers retain your manager and subcommand: `pnpm install` stays an install, `yarn add` stays an add. A bare install scans direct manifest dependencies and always confirms.
- EOF declines confirmation with exit code 3. The enabled gate rejects sources and registry configurations it cannot inspect.
- Put package-manager options after `--` when they overlap gate options (`npm-safe install -- lodash --dry-run`); the gate's own `--yes` must appear before the separator.
- `gate enable` installs PATH shims into `~/.npm-safe/bin` and appends wrapper functions to your shell profile (PowerShell `$PROFILE`, `~/.zshrc`/`~/.bashrc`). Persistent Windows PATH changes require explicit `gate shell --user` or `--machine` (admin); `npm-safe doctor` verifies resolution. Remove everything with `gate shell --remove`.

The gate shares its settings with the desktop GUI, so CLI and GUI toggles stay
in sync. [Full gate reference →](cli.md#install-gate-opt-in)

## CI/CD

`npm-safe ci` scans a project's dependencies and fails the build when any
dependency reaches a configurable security level:

```bash
npm-safe ci --dir .                    # default fail level: dangerous
npm-safe ci --fail-level suspicious    # stricter gate
npm-safe ci --prod                     # skip devDependencies
npm-safe ci --lockfile                 # all lockfile deps (incl. transitive)
npm-safe ci --lockfile --deep          # inspect tarballs; fail closed if incomplete
npm-safe ci --json --rate-limit 50
npm-safe ci --lockfile --sarif > npm-safe.sarif
```

Exit codes: `0` pass · `1` usage/config error · `2` a dependency reached the
fail level or the scan errored. Critical findings always block, even at a high
numerical score; unknown packages and incomplete deep scans fail closed.
Lockfile scans check each distinct name at its exact locked version; production
mode follows dependencies, optional dependencies, and installed peers through
the locked tree. Unsupported local/Git/custom-registry archives stop the scan
with an error instead of substituting the latest public package. A lock may
omit `resolved`. When present it must identify the locked npm tarball, including
the real package name for an alias and its exact version. CI does not print
the rejected URL.

A ready-to-use workflow lives at
[`examples/github-actions/npm-safe.yml`](../examples/github-actions/npm-safe.yml).

### Code scanning

`--sarif` emits SARIF 2.1.0 to stdout. Use it separately from `--json`.
The report points to keys in `package.json` or `package-lock.json` (v1–v3),
including aliases and nested dependencies. A lockfile identity is reported
once at the first selected location. Run from the repository root, using
`--dir` for a subproject. If the directory is outside the working tree,
paths are relative to the scanned project.

Each blocked dependency gets an error. Other non-safe results get a warning.
To see why a package blocked the run, look at `blockingReasons`. SARIF omits
raw errors, source excerpts, model replies and registry URLs. The report
still names dependencies. Review it before sharing. See the
[GitHub Actions example](../examples/github-actions/npm-safe-sarif.yml)
and [upload requirements](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github).

## Rules and plugins

The built-in metadata and opt-in content rules detect install scripts,
obfuscation, typosquatting, secret exposure, unsafe archives, executable
content, process/network combinations, and more. Configuration persists in
`~/.npm-safe/rules.json`:

```bash
npm-safe rules list
npm-safe rules disable install-script
npm-safe rules severity typosquatting critical
```

Third-party plugins are ES module files (`*.mjs` / `*.js`) dropped into
`~/.npm-safe/rules/`, loaded at engine startup; bad files are skipped. Each
file may export `rule`, `rules`, or `default` conforming to `ScanRule`:

```js
// ~/.npm-safe/rules/my-rule.mjs
export const rule = {
  id: "my-rule",
  name: "My rule",
  description: "Detects something bad",
  severity: "high",
  category: "informational",
  enabled: true,
  match(readme, packageJson) {
    return packageJson?.scripts?.postinstall?.includes("wget")
      ? [{ ruleId: "my-rule", ruleName: "My rule", severity: "high",
           message: "postinstall uses wget", category: "informational" }]
      : [];
  },
};
```

The full rule API (`registerRule`, `unregisterRule`, `listRules`,
`setRuleEnabled`, `setRuleSeverity`) is exported from `@npm-safe/core`.
[Rule reference →](../SCANNER_RULES.md)

## Release diff

`npm-safe diff <package> <from> <to> --json` compares two exact published
releases with the same static rules, retaining added, removed, and persisting
evidence, registry-manifest changes, and both deep-scan reports. Incomplete
scans produce an inconclusive comparison instead of claiming a finding
disappeared. [Release diff and exit codes →](release-diff.md)

## Batch, reports, history

```bash
npm-safe check lodash express axios          # concurrent batch (default 5)
npm-safe check lodash@4.17.21 "express@^5" typescript@next
npm-safe check --file deps.txt --concurrency 10
npm-safe check detail 2                      # re-render the 2nd package of the last batch
npm-safe report --format csv lodash express  # JSON/CSV export, stdout or file
npm-safe report --batch --output saved.json
npm-safe report --deep "express@^5" --output fresh.json
```

Use one selector per line in `--file`. Quote ranges in the shell. Check the
resolved release in `latestVersion`. It can differ from the registry's latest
tag. New history entries keep this version. Existing rows remain unversioned.

`report --batch` reads the last saved batch unchanged, including errors and
coverage gaps. It does not access the registry, a model or the database.
Use it with output options only. Pass names or `--file` for a new check.
JSON retains the evidence. CSV includes summary columns only.

Every CLI and desktop check is written to the shared SQLite database
(`~/.npm-safe/npm-safe.db`, `check_history`, newest-first, capped at 1000), so
packages scanned on the command line appear in the desktop dashboard and vice
versa. Programmatic access: `engine.getCheckHistory()`,
`engine.recordCheckHistory()`, `engine.clearCheckHistory()`.

## Proxy, telemetry, command log

- **Proxy** resolution order: `--proxy` flag > persisted `proxy` setting > `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`; `NO_PROXY` bypasses. `npm-safe settings set proxy http://127.0.0.1:7897`.
- **Telemetry** is local and opt-in (disabled by default, nothing is sent anywhere): `npm-safe telemetry enable|status|export|reset`, stored in `~/.npm-safe/telemetry.json`.
- **Command log**: every CLI invocation appends one JSONL line to `~/.npm-safe/commands.jsonl` (`timestamp, command, argv, exitCode, durationMs`). API keys, proxy credentials, and tokens are replaced with `[REDACTED]`; the file is restricted to the current user where supported. Redirect with `NPM_SAFE_COMMAND_LOG`.

## AI skill

The `npm-safe-scan` skill ships with the package but is **never installed
automatically** — installing `@npm-safe/core` runs no postinstall hook and
writes no agent configuration. It lets agents invoke npm-safe as a
"check before you install" safety gate.

```bash
npm-safe skill install                          # generic ~/.agents/skills/
npm-safe skill install --agent codex,claude-code
npm-safe skill status                           # per-agent status
npm-safe skill uninstall
npm-safe skill                                  # interactive wizard
```

| Agent | Install target | Kind |
|---|---|---|
| Generic | `~/.agents/skills/npm-safe-scan/SKILL.md` | skill |
| Claude Code | `~/.claude/skills/npm-safe-scan/SKILL.md` | skill |
| Codex | `~/.codex/AGENTS.md` | instructions |
| Gemini CLI | `~/.gemini/GEMINI.md` | instructions |
| OpenCode | `~/.config/opencode/AGENTS.md` | instructions |
| Trae / Qoder / Zcode | `~/.trae|.qoder|.zcode/skills/npm-safe-scan/SKILL.md` | skill |

## Configuration and data

Everything lives under `~/.npm-safe/`:

| Path | Purpose |
|---|---|
| `npm-safe.db` | SQLite: cache, watchlist, settings, shared check history |
| `llm.json` | LLM provider configuration (keys redacted in logs) |
| `rules.json` | Rule enablement/severity overrides |
| `rules/` | Local rule plugins (`*.mjs` / `*.js`) |
| `telemetry.json` | Opt-in local telemetry |
| `commands.jsonl` | Redacted command log |
| `last-batch.json` | Most recent batch check |
| `bin/` | Install-gate PATH shims |

Environment: `OPENAI_API_KEY` / `GEMINI_API_KEY` / `ANTHROPIC_API_KEY`,
`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`,
`NPM_SAFE_COMMAND_LOG`.

## Registry isolation and old databases

Version 2.2 opens an existing SQLite database in place. Metadata, reports,
watches and new check history are scoped to the registry URL, including its
path. Settings are shared. History created by 2.1 has no origin field and
stays in the original history table. Clearing a custom registry's history
does not clear the original history.

Before 2.2, the cache did not record the registry. An old entry is eligible
for automatic public refresh only if its name matches and all its versions
have public npm tarball URLs. These URLs cannot identify a mirror that
served the same public archives. If you used a private registry, select
that registry and check the intended package before adding it to the
watchlist again. Unknown origins stay local. A subsequent public check of
the same name does not adopt an old private watch.

The first check can renew a previously deep scan when its rules or inputs
changed. A routine background refresh checks metadata only. An unchanged
deep result can be reused. A failed archive download is retried on the next
explicit deep check. A failed integrity check remains evidence.
