# Reproducible offline scanner evaluation

For new data, use the [frozen split workflow](evaluation-splits.md) to partition
families before tuning, exclude previously observed inputs from the test split,
and run `--split dev` without opening test artifacts. A runnable harmless
synthetic corpus exercises the workflow without claiming real-world accuracy.

The [2026-12-03 static repair and blind evaluation](evaluation/static-blind-2026-12-03.md)
compares the same two scanners on known inputs and 30 prespecified new package
names. Deep alerts increased from 9/22 to 14/22 known malicious versions and
from 3/18 to 4/18 new ones. False positives fell from 1/36 to 0/36 on the known
controls and stayed at 1/12 on the new controls. One new malicious archive
exceeded the preparation size limit and remains in the denominator. The report
also measures the effect of a documented campaign overlap.

The [live LLM source review of the same 30 versions](evaluation/source-live-2026-12-03.md)
tested the configured `deepseek-flash` service. It recovered 3 of 13 completed
static misses, bringing combined alerts to 7/18 malicious versions. The model
raised no alerts on the 12 normal controls and returned valid benign judgments
for 10 of them. The combined result retained one static false positive.

This repository has an evaluation harness, a
[six-version real-source pilot](evaluation/pilot-2026-10-31.md), a
[second-round repair and challenge report](evaluation/round2-2026-10-31.md), and a
[third-round precision and performance report](evaluation/round3-2026-10-31.md).
The pilot's two known misses are now regression cases. The second round keeps
those six versions separate from ten provisional benign challenge versions,
reports remaining false positives and incomplete scans, and is not a
representative final accuracy result. The third round keeps the same inputs,
reports the explicit coverage cost of narrower rules, remaining alerts,
incomplete scans, and a fresh serial timing comparison.
The existing rule tests and harness fixtures are synthetic. Do not describe
passing those tests as malware recall.

The [2026-11-12 repair comparison](evaluation/repairs-2026-11-12.md) adds five
known misses and five matching clean controls, retaining all earlier sixteen
versions. It reports 8/8 malicious alerts, 18/18 complete normal controls with
zero high/critical alerts, and the limits of this observed development corpus.

The subsequent [fresh-package run with unchanged rules](evaluation/fresh-2026-11-12.md)
finds 0/8 malicious samples and raises false positives on 2/12 normal controls,
despite all 20 deep scans reporting complete. It documents source limitations,
sample operational caveats and why the earlier regression result does not
establish accuracy on new inputs. No rules were tuned during this fresh run.

The [static pre-push recheck](evaluation/static-prepush-2026-11-12.md) records a
subsequent object-property overwrite fix and repeats all 46 versions from those
two cohorts. The earlier reports retain their original source fingerprints;
the recheck is observed regression data, not another independent test set.

The pilot, second-round and third-round reports are frozen core 1.1.1
snapshots: their numeric scores, original levels and source fingerprints are
historical measurements. Current source uses the shared security policy
described below; new runs must retain their own version and source identity.
The [post-merge core 1.1.2 check](evaluation/integration-2026-10-31.md) records
the current policy on the same frozen inputs without replacing old measurements.

## Static rules derived from source reviews (2026-12-02)

We used the [frozen LLM source reviews](evaluation/source-integration-2026-11-12.md)
to identify missed behaviors and normal controls to recheck. We replayed the
same published versions with the offline static scanner before and after the
rule changes. The baseline was `40b3e9c`. No model was called during either run.
An alert here means the deep scan classified the package as `suspicious` or
`dangerous`. All scans completed.

| Previously observed package versions | Malicious versions alerted, before → after | Normal versions alerted, before → after |
| --- | ---: | ---: |
| 28 versions with frozen source reviews | 1/9 → 4/9 | 2/19 → 0/19 |
| All 58 regression versions, including those 28 | 6/22 → 9/22 | 4/36 → 1/36 |

The new alerts were a detached install worker in `bip40@1.0.6`, a user
service enabled by the install hook in `@teale.io/eslint-config@1.8.10`, and
invisible Unicode data in a dynamic code argument in `@aifabrix/miso-client@4.7.2`.
Tightening short-name typo matching cleared the alerts on `jose@6.0.11` and
`vm2@3.9.19`. Five of the nine malicious versions in the source-review group
still received no static alert. These development results measure changes on
known inputs. That replay did not measure accuracy on unseen packages.

The 28-version group uses manifests `source-llm-v2-development-regression-20261112`
and `fresh-source-llm-v2-20261112`. The wider regression group also includes
`fresh-fixed-scanner-20261112`, `five-new-malicious-versions-20261112`, and
`matched-benign-controls-20261112`. Each exact package version is counted once.
The harness recorded scanner source fingerprints
`60e9ff6be206157329e0c1b4a8bde0eea749545ee576138230958a939c71f8a3`
before tuning and `db0c20afe8e041083becebfdc76a853a551f53f21b8556b56943f268c5aa1322`
after tuning.

## Run the evaluation

Run with the existing development dependencies; the command does not install
anything, contact the network, extract an archive, import a package artifact,
or execute package/lifecycle code:

```powershell
node scripts/evaluate-scanner.mjs .\local-corpus\dataset.json --output .\evaluation-results.json
node --test scripts/evaluate-scanner.test.mjs
```

The `pnpm evaluate` command runs the scanner evaluation. Run `pnpm evaluate:test`
from the repository root for all evaluation tests. Direct Node commands avoid
package-manager startup behavior such as automatic dependency synchronization
in some pnpm environments.

The output directory must exist and the result file must be new. Exit code 0
means all requested scans completed, 2 means at least one scan was partial or
failed (the result file is still saved), and 1 means a dataset/command/output
error. Misclassifications are report data and do not change the exit code.
The runner loads current TypeScript scanner source through the existing
core-local `tsx`, records its file hashes and combined fingerprint, and does
not use potentially stale `dist` files. It uses default built-in rules with
no cache, user overrides, plugins, or LLM.

## Freeze the data before scanning

Store a manifest with exact versions, frozen registry manifests, frozen
README bytes, and original published `.tgz` bytes. Keep a trusted copy of the
dataset manifest: SHA-256 establishes byte identity against that manifest,
not the truth of a malicious/benign label. Keep artifacts local unless their
redistribution is permitted. The runner has no acquisition functionality.

Example schema (the placeholder hashes must be replaced with actual lowercase
SHA-256 values):

```json
{
  "schemaVersion": 1,
  "id": "npm-corpus-v1",
  "kind": "real",
  "samples": [{
    "id": "reviewed-example-1",
    "name": "example-package",
    "version": "1.2.3",
    "label": "benign",
    "family": "example-project",
    "split": "test",
    "provenance": {
      "sourceUrl": "https://registry.npmjs.org/example-package/1.2.3",
      "labelEvidence": "Independent review record or advisory URL; reviewer, date, rationale and limitations",
      "capturedAt": "2026-10-31T00:00:00Z"
    },
    "artifacts": {
      "manifest": {"path": "example/manifest.json", "sha256": "REPLACE_WITH_64_HEX_DIGITS"},
      "readme": {"path": "example/README.md", "sha256": "REPLACE_WITH_64_HEX_DIGITS"},
      "tarball": {"path": "example/package.tgz", "sha256": "REPLACE_WITH_64_HEX_DIGITS"}
    }
  }]
}
```

Paths are relative to the dataset file, use forward slashes, and must stay
inside its directory after resolving symlinks. The parsed manifest name and
version must match the sample. Preserve `dist.integrity`/`dist.shasum` in the
registry manifest: the source scanner validates these separately from the
evaluation harness's SHA-256. An empty README is a legitimate frozen artifact
and still requires a file and hash. Input caps are 8 MiB per manifest/README
and 20 MiB per tarball; scanner resource limits remain unchanged.

Use `kind: "synthetic"` for constructed examples, never mixed into a real
corpus. For real malicious labels, cite a primary advisory/research disclosure
that identifies the exact affected version, and independently inspect its
behavior. For benign labels, record the review basis and acknowledge that an
absence of advisories does not prove safety. Document artifact provenance,
acquisition failures, missing versions, and selection/exclusion decisions.
Publish the frozen manifest before examining final test results.

Start with a small balanced corpus, then expand deliberately. Include normal
native builds, legitimate downloaders and CLI process execution as controls.
Use `dev` to tune rules/thresholds and reserve `test` for final reporting.
Keep variants from the same malicious campaign or normal project in one
`family`; the runner rejects families crossing splits and duplicate package
versions. Family names are reviewed annotations: automatic checks cannot
discover aliases or shared code. Do not tune on the final set and then call it
held out; create a new version of the corpus after such inspection.

## Interpretation and failure accounting

Every sample produces one metadata row and one deep row. The output preserves
full findings, provenance, status, stage, error/reason, and timing, including
missing files, hash mismatches, parser failures and partial content scans.
Metadata needs its manifest/README only, so a missing tarball does not erase
its result. The output also embeds the complete input sample declarations and
the dataset file's SHA-256.

The summary reports `dev` and `test` separately, with two predeclared policies:

| Policy | Positive | Negative | Abstention |
| --- | --- | --- | --- |
| `highCritical` | At least one high/critical finding, excluding scan-availability/completeness notices | No such finding | Failed/partial scan |
| `productLevel` | `suspicious` or `dangerous` | `safe` | `unknown`, failed or partial scan |

Both matrices are about the independently labeled package, not whether a rule
correctly recognizes a benign capability. Current policy first marks any
Critical finding or score below 50 `dangerous`, even if inspection is
incomplete. Otherwise incomplete inspection or a non-finite score is
`unknown`; complete scans with High findings are at least `suspicious`.
Otherwise complete scores 80–100 are `safe`, and 50–79 are `suspicious`.
One High finding still costs 15 points, but its complete score of 85 is now
`suspicious`. Historical 1.1.1 reports used the prior
score bands, including `unknown` below 20; their saved output is not rewritten.
Retain findings and product outcome separately. The evaluation protocol still
excludes all failed/partial attempts from completed-scan matrices, including
ones with established danger; they never become TN. Such dangerous incomplete
reports remain blocking signals in the product and CI.

For each policy the report includes TP/FP/TN/FN, abstentions by true label,
precision, recall and FPR among evaluable rows, coverage, and end-to-end
recall `TP / all labeled malicious attempts`. Undefined rates are `null`.
Use the latter recall together with coverage so failures cannot inflate the
apparent result by disappearing from its denominator. Partial and failed
attempts also have their own counts and incomplete rate. Mode deltas count
added/lost TP and added/removed FP only on pairs evaluable in both modes and
report excluded pair counts. Do not compare differently filtered denominators.

`scanDurationMs` measures only the scanner call; `wallDurationMs` also includes
artifact reads, hashing and parsing. Each scan runs once, serially; summaries
give nearest-rank p50/p95 and the number of observations for both durations.
Scanner duration is null if input validation prevents calling it. Runtime
version/platform/architecture are recorded. Network acquisition time, process
startup and TypeScript loader startup are excluded. Tiny synthetic examples
and single-run timings are not stable performance benchmarks; use a separate
recorded repeated-run protocol for performance claims.

## Known limits and next report

Do not use the production engine cache to compare modes: reports are validated
against the current scanner/rule fingerprint and scanner cache epoch, but are
still stored by name/version, and a metadata request can reuse an earlier deep report.
The production engine also takes README text from package-level metadata,
which may differ from the pinned version. This harness uses the explicitly
frozen README for both modes and records its hash.

The content scanner combines regular-expression inspection, bounded lexical
checks, and explicitly supported local flow, not AST or complete data-flow
analysis. A complete parse does not mean every binary or unknown
file type was semantically inspected; review `filesSkipped`, inspected byte
counts and integrity status. Single-file co-occurrence can flag legitimate
code and miss cross-file, aliased or encoded behavior. Small, selected and
balanced corpora do not establish registry-wide precision or prevalence.

For the first real report, attach the frozen manifest and raw results, present
both mode matrices and coverage, and explain each FP/FN with the triggered or
missing behavior. Record which malicious behaviors metadata cannot see, what
deep scanning adds, and why each failure/partial scan occurred. Compare rules,
AST or LLM approaches only after fixing this protocol and labeling process.

## Independent source-LLM experiment

The [source-review prototype](../scripts/llm-source/README.md) prepares bounded,
position-preserving source packets for independent model judgments without
changing production decisions. Its [first fresh-cohort report](evaluation/source-llm-2026-11-12.md)
compares the frozen rule baseline, fresh-session model reviews and their
union, retaining preparation failures and unknown responses. This session-model
experiment has no built-in API client and is not a trained classifier or a
registry-wide accuracy benchmark.

The [v2 report](evaluation/source-llm-v2-2026-11-12.md) evaluates improved source
selection, budget refill, and one bounded reviewer-requested supplement.
Previously observed development regressions and a new cohort are reported
separately. Original v1 results and a source snapshot are retained; optional
additional evidence changes the model's budget and is accounted for explicitly.

## Optional production source review

The [source-review integration report](evaluation/source-integration-2026-11-12.md)
separates 28 frozen-response product replays from eight new isolated-session
judgments on previously observed packages. It checks the default-off behavior,
shared archive, exact source evidence, bounded supplement, preserved static
alerts and unknown outcomes. Requests are validated through the real engine
and provider using an offline transport; no paid model API was called. These
regression results are not an unseen-package accuracy benchmark.
