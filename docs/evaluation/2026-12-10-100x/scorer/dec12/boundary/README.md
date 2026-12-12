# Statistical Boundary & Hygiene Verifier (`agy-boundary-r4`)

Lightweight offline Python standard-library CLI to verify whether prospective evaluation evidence satisfies a 100x miss-rate reduction over the fixed `7/18` (`11/18 = 0.61111111` miss rate) baseline using a one-sided 95% Clopper-Pearson upper confidence bound (`<= 11/1800 = 0.00611111`).

## Input File Protection & Strict Parsing (`A6R4`)

- **Named File & Stdin Overwrite Protection**:
  - For named file inputs, if `--out` resolves to or aliases the same underlying file (relative path, case alias, symlink, or hard link), both success and failure branches abort with exit code `2` and structured JSON (`error_type: "output_overwrites_input"`).
  - For standard input (`"-"`), reads `sys.stdin.buffer` with strict `utf-8-sig` decoding (keeping `io.StringIO` compatibility), verifies `os.fstat`/`os.stat`, and opens `--out` exclusively with `"x"`, refusing to overwrite any existing `--out` target on both success and failure paths (`error_type: "output_overwrites_input"`, exit `2`). Writing stdin reports to a brand-new `--out` file works normally.
- **Strict UTF-8 & JSON Parsing**: invalid UTF-8 (`error_type: "invalid_utf8"`), duplicate JSON object keys (`object_pairs_hook`, `error_type: "duplicate_json_key"`), and non-standard JSON constants (`NaN`, `Infinity`, `-Infinity`, `error_type: "invalid_json_constant"`) fail with exit code `2` and structured JSON on stderr.
- **Strict ASCII ISO-8601 Datetime & Timezone Validation**: requires ASCII digits `[0-9]`, explicit time, and a valid non-hybrid timezone offset (`Z`/`z`, `[+-]HH`, `[+-]HH:MM`, `[+-]HHMM`, `[+-]HH:MM:SS`, `[+-]HHMMSS` with `00 <= HH <= 23`, `00 <= MM <= 59`, `00 <= SS <= 59`). Rejects hybrid offsets like `+0159:59`, out-of-range offsets like `+01:96`, full-width digits, date-only strings, and naive datetimes, while handling valid UTC extremes (`0001-01-01T00:00:00+05:00`, `9999-12-31T23:59:59-05:00`) without overflow.

## Evaluation, Deduplication & Conflict Accounting

- **Unique Observation Deduplication & Conflict Exclusion**:
  - All parsed rows are inspected **before** collapsing exact duplicates so anomalies and conflicts are order-independent.
  - Any `id` shared across multiple families or labels, or any `(id, version)` or `(family, version)` conflict blocks `overall_verdict.passed` with explicit failure reasons.
  - Conflicted entries are excluded from clean positive counts and benign FPR denominators while still reporting conflict counts (`excluded_conflicted_positive_families`, `excluded_conflicted_benign_observations`, `excluded_conflicted_benign_family_versions`, `total_conflict_count`) even if those families are also disqualified due to mixed exposure or reused `id`s, without double-counting denominators.
- **Exact Clopper-Pearson Boundary (`alpha = 0.05`)**:
  - `488`: `0.006119991734018059` (`> 11/1800`, fails)
  - `489`: `0.006107514710376324` (`<= 11/1800`, passes; minimum zero-miss independent positive families = `489`)

## Usage

```powershell
python boundary_check.py <input.json>
python boundary_check.py - --out new_report.json < input.json
python -m unittest discover -s . -p "test_*.py" -v
```
