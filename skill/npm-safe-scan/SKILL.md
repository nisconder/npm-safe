---
name: npm-safe-scan
description: Automatically scan any npm package for supply-chain security risks BEFORE the user installs it. Trigger this skill whenever the user asks to install, add, or upgrade an npm package or dependency (e.g. "npm install X", "install X", "add X as a dependency", "yarn add X", "pnpm add X", "upgrade X"), or wants to check/search/watch npm packages, scan a project's dependencies, or get a security score for any package name. Invoke the npm-safe CLI to check, search, watch, refresh, configure rules/LLM, run CI scans, and export reports.
---

# npm-safe-scan

This skill invokes the `npm-safe` CLI to inspect npm packages for supply-chain risk signals. Default checks inspect published metadata and README; `--deep` also verifies and statically inspects the shipped tarball within resource limits, in memory, without extracting or executing package code. Static analysis runs locally, with registry requests and a local SQLite cache (default `~/.npm-safe/npm-safe.db`). Optional metadata LLM analysis sends bounded input to the configured provider. Since 2.0.0, source LLM review has a separate switch, disabled by default even for existing LLM configurations, and runs only on explicit deep checks. A clean result is not proof of runtime safety.

## Core rule: check before you install

Whenever the user wants to install, add, or upgrade an npm package (including transitive dependencies of something they install), run a security check FIRST:

1. Identify the package name and version.
2. Preserve the requested version, range or tag in `npm-safe check "name@selector"`. Use a bare name for latest. Add `--refresh` if a cached result may be stale. Use `--deep` when shipped-source inspection is needed or requested. Check existing LLM/source settings before running a deep check if source transmission matters to the user's scope.
3. Interpret the result:
   - **safe** — the selected scan completed without High/Critical findings and with a score of at least 80; Medium/Low findings can remain. Proceed only if the user's normal dependency policy permits it.
   - **suspicious** — mention the findings and recommendations; install only with user consent.
   - **dangerous** or **unknown** — do not install silently. Report the findings (rule, message, recommendation) and ask the user whether to continue.
4. After installing a package the user picked, you may record it: `npm-safe watch add <name>` if they want ongoing monitoring.

Existing explicit authorization and the user's dependency policy take precedence; do not ask again for an action already authorized within that scope. This skill does not authorize enabling a model service, transmitting source or installing a package beyond the user's request.

For a project-wide safety gate (e.g. before committing a lockfile change), run `npm-safe ci --lockfile` and act on the exit code (0 = pass, 2 = findings, errors or inconclusive checks). Add `--deep` to inspect tarballs; use `--fail-level suspicious` when High findings should fail the gate.

When the user runs the install themselves (or the gate is enabled), they can use `npm-safe install <pkg...>` — it checks every package and asks for manual confirmation when a package scores below the threshold (default 85, configurable via `npm-safe gate set-threshold`).

## Prerequisites

- Node.js 20.12.0 or newer.
- pnpm is required only when building the CLI from this repository.
- Build the CLI first from the repository:

  ```
  pnpm install --frozen-lockfile
  pnpm run build
  ```

Two invocation paths are available:

1. **Global binary** (recommended for brevity): after running `npm link` inside the repo, call `npm-safe ...` from anywhere.
2. **Direct from the repository** (no global install needed): from the repo root, call:

   ```
   node dist/cli/cli.js ...
   ```

If the CLI is not found, locate the repository (or the global binary) before running commands. When the agent is running inside a different project directory, use the full repo path or the global binary.

## Commands reference

| Command | Description | Example |
| --- | --- | --- |
| `npm-safe check <package>` | Check a package's security posture (cache-first). | `npm-safe check react` |
| `npm-safe check <name@selector>` | Inspect a selected release, range or tag. Verify the resolved `latestVersion`. | `npm-safe check lodash@4.17.21 "express@^5"` |
| `npm-safe check <package> --deep` | Inspect the shipped tarball; also run source LLM review when separately enabled. | `npm-safe check react --deep` |
| `npm-safe check <pkg1> <pkg2> ...` | Batch check multiple packages at once. | `npm-safe check lodash express axios` |
| `npm-safe check --file deps.txt` | Read package names from a file (one per line, `#` comments). | `npm-safe check --file deps.txt` |
| `npm-safe check detail <n>` | Re-render the full report of the n-th package of the last batch. | `npm-safe check detail 2` |
| `npm-safe <package>` | Shorthand for `check`. | `npm-safe lodash` |
| `npm-safe search <query>` | Search the npm registry. Add `-s/--size <n>` to set result count (default 20). | `npm-safe search aws-sdk -s 10` |
| `npm-safe watch list` | List watched packages. | `npm-safe watch list` |
| `npm-safe watch add <package>` | Add a package to the watchlist. | `npm-safe watch add express` |
| `npm-safe watch remove <package>` | Remove a package from the watchlist. | `npm-safe watch remove express` |
| `npm-safe refresh [package]` | Refresh one watched package, or all watched packages when omitted. | `npm-safe refresh` |
| `npm-safe ci` | Scan a project's direct dependencies; fail the build on severe findings. | `npm-safe ci --fail-level dangerous` |
| `npm-safe ci --lockfile` | Scan every dependency (incl. transitive) in `package-lock.json`. | `npm-safe ci --lockfile` |
| `npm-safe ci --lockfile --deep` | Deep-scan locked dependencies; fail on incomplete scans. | `npm-safe ci --lockfile --deep --fail-level suspicious` |
| `npm-safe ci --sarif` | Emit code scanning alerts and keep the CI exit code. | `npm-safe ci --lockfile --sarif > npm-safe.sarif` |
| `npm-safe report <pkg...>` | Export fresh results as JSON or CSV. Accepts `--file`, `--deep` and `--local-first`. | `npm-safe report lodash@4.17.21 --format csv` |
| `npm-safe report --batch` | Export the last saved batch offline. Do not combine with names, files or scan options. | `npm-safe report --batch --output saved.json` |
| `npm-safe rules list` | List scan rules with effective status. | `npm-safe rules list` |
| `npm-safe rules enable/disable <rule-id>` | Enable or disable a rule (persisted). | `npm-safe rules disable install-script` |
| `npm-safe rules severity <rule-id> <severity>` | Override a rule's severity. | `npm-safe rules severity typosquatting critical` |
| `npm-safe llm status` | Show LLM provider status (optional semantic scan). | `npm-safe llm status` |
| `npm-safe llm enable` | Enable optional LLM scanning. | `npm-safe llm enable` |
| `npm-safe llm disable` | Disable the LLM provider entirely. | `npm-safe llm disable` |
| `npm-safe llm enable-source` | Opt into source review on deep checks; sends selected source to the enabled provider. | `npm-safe llm enable-source` |
| `npm-safe llm disable-source` | Disable source review; preserve other LLM configuration. | `npm-safe llm disable-source` |
| `npm-safe llm set-provider <openai\|gemini\|anthropic>` | Select the LLM provider. | `npm-safe llm set-provider openai` |
| `npm-safe llm set-key <api-key>` | Set the LLM API key. | `npm-safe llm set-key $OPENAI_API_KEY` |
| `npm-safe llm set-model <model>` | Set the LLM model. | `npm-safe llm set-model gpt-4o-mini` |
| `npm-safe llm test-connection` | Verify the LLM provider works. | `npm-safe llm test-connection` |
| `npm-safe settings get <key>` | Read a setting value. | `npm-safe settings get proxy` |
| `npm-safe settings set <key> <val>` | Persist a setting value. | `npm-safe settings set proxy http://127.0.0.1:7897` |
| `npm-safe lang [en\|zh]` | Set output language, or show the current one when omitted. | `npm-safe lang zh` |
| `npm-safe telemetry status` | Show opt-in local telemetry stats. | `npm-safe telemetry status` |
| `npm-safe gate status` | Show the install gate switch and threshold. | `npm-safe gate status` |
| `npm-safe install <pkg...>` | Gated install: checks every package first, requires confirmation below the threshold (default 85) when enabled. | `npm-safe install axios` |
| `npm-safe doctor` | Diagnose the installation (PATH, gate, shims) and print fixes. | `npm-safe doctor` |

Global options apply to every command: `-d/--db <path>` to override the database path (default `~/.npm-safe/npm-safe.db`), `-p/--proxy <url>` to route requests through a proxy for one invocation, `-j/--json` for machine-readable output, and `-v/--version` to print the version.

## Workflows

- **Check a package before installing it** (the primary workflow)

  ```
  npm-safe check <name>
  ```

  or the shorthand form:

  ```
  npm-safe <name>
  ```

- **Check multiple packages in one pass**

  ```
  npm-safe check <name1> <name2> <name3>
  ```

  then drill into one of them:

  ```
  npm-safe check detail 2
  ```

- **Audit a project's dependencies (CI gate)**

  ```
  npm-safe ci --dir <project-dir>
  npm-safe ci --lockfile --fail-level dangerous
  ```

  Exit code 2 means findings, errors or inconclusive checks failed the gate. Report the reason and follow the user's existing policy and authorization.

- **Search the registry to find the right package name**

  ```
  npm-safe search <query>
  ```

- **Watch a package, then refresh it**

  ```
  npm-safe watch add <name>
  npm-safe refresh
  ```

- **Enable optional LLM semantic scanning** (requires an API key)

  Configure or enable a provider when requested by the user or already authorized for the task. Existing configuration can be inspected with `npm-safe llm status`.

  ```
  npm-safe llm enable
  npm-safe llm set-provider openai
  npm-safe llm set-key <api-key>
  npm-safe llm test-connection
  ```

- **Use optional source LLM review (2.0.0+)**

  Keep the separate source switch off unless enabling source transmission is authorized or the user has already enabled it. Reuse that authorization without another confirmation. With an enabled/configured provider:

  ```
  npm-safe llm enable-source
  npm-safe check <name> --deep --json
  npm-safe llm disable-source
  ```

  The last command is available when the user wants source review disabled; it is not a required cleanup step. A deep source review replaces that check's metadata model call and may request one bounded source supplement (at most two model calls). Selected source goes to the configured endpoint, increasing latency and API use; embedded secrets are not automatically redacted. Source reviews are not cached. Neither scanning nor supplement collection installs, imports or executes the inspected package or fetches its payload endpoints.

- **Export a report for an audit**

  ```
  npm-safe report lodash express --format csv --output report.csv
  ```

- **Read and write settings**

  ```
  npm-safe settings get <key>
  npm-safe settings set proxy http://127.0.0.1:7897
  ```

- **Switch output language**

  ```
  npm-safe lang zh
  ```

## Output interpretation

A `check` result reports:

- **Security level**: one of `safe`, `suspicious`, `dangerous`, or `unknown`.
- **Score**: 0 to 100, a weighted signal score rather than a safety probability. Source LLM review can raise the combined risk level while retaining the static score.
- **Findings count**: the number of issues raised against the package.

In JSON mode (`-j`), the relevant fields are:

- `security.overallLevel` — the overall severity level.
- `security.overallScore` — the numeric score (0-100).
- `security.staticScan.findings` — an array of findings; each finding contains:
  - `ruleId` — the rule identifier that fired.
  - `ruleName` — the human-readable rule name.
  - `severity` — the severity of the finding.
  - `message` — what was detected.
  - `recommendation` — how to address it.
  - `category` — the finding category (for example, suspicious script, obfuscation, typosquatting, or secret).
- `security.llmScan` — optional semantic analysis when an LLM provider is configured.
- `security.staticScan.contentScan` — deep scan completeness, integrity status and any resource-limit reason.
- `security.sourceReview` — separate source-review status, verdict (`malicious`, `benign`, `unknown`), exact source evidence, coverage/limitations and call/character accounting. It is present when the source switch and deep mode request this review.

Complete scans with High findings are at least `suspicious`; Critical findings produce `dangerous`. Incomplete scans without established danger are `unknown`. Present `safe` as "no configured high-risk signal detected within the selected scan boundary," not as a guarantee, and still show any Medium/Low findings.

Source-model `benign` cannot clear static alerts or raise the static score. A requested review that is unknown, skipped, invalid or failed makes an otherwise safe combined result `unknown`; established static alerts remain. Exact quote validation confirms source locations, not the correctness of model reasoning. Flag `suspicious` and `dangerous` findings, and never treat `unknown` as evidence of safety. Installation decisions still follow the user's policy and existing explicit authorization.

Metadata, static reports and check history use the shared database. Source judgments are not reused: every enabled deep check makes a new review. Saved batch details can display the earlier report without making another model call.

## Error handling

- **Registry 404**: the package does not exist in the registry. Verify the package name (including scope and case) and suggest the correct name, or a near-match from `npm-safe search`.
- **Network failure**: the registry or metadata fetch failed. Suggest retrying with a proxy:

  ```
  npm-safe check <name> -p http://127.0.0.1:7897
  ```

- **Non-zero exit code**: the command failed. Read the error message on stderr, and consider checking the database path (`-d`) if a local storage error is reported.

## Proxy guidance

On restricted networks, pass the proxy for a single invocation:

```
npm-safe check <name> -p http://127.0.0.1:7897
```

or persist it as a setting so every command uses it:

```
npm-safe settings set proxy http://127.0.0.1:7897
```

Verify the persisted value with `npm-safe settings get proxy`.
