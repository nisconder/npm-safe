# Offline Evaluation Scorer (`agy-eval`)

Independent offline evaluation scorer using only the Python standard library.

## Input Schema

JSON array where each object must contain:

- `panel` (non-empty string)
- `name` (non-empty string)
- `version` (non-empty string)
- `label` (`"malicious"` | `"benign"`)
- `baseline` (non-empty string; scored alongside `candidate` when values are in `malicious|safe|unknown|error`)
- `candidate` (`"malicious"` | `"safe"` | `"unknown"` | `"error"`)
- `origin` (non-empty string)
- `sourceFingerprint` (non-empty string)
- `indexBefore` (boolean)
- `releaseTime` (ISO-8601 date/datetime string)

## Scoring & Deduplication Rules

- **Confusion matrix & misses**:
  - `malicious` + `malicious` -> `TP`
  - `malicious` + `safe` -> `FN`
  - `malicious` + `unknown` -> `FN` (`malicious_undecided`, counted as miss)
  - `malicious` + `error` -> `FN` (`malicious_error`, counted as miss & run failure)
  - `benign` + `malicious` -> `FP`
  - `benign` + `safe` -> `TN`
  - `benign` + `unknown` -> `benign_undecided` (never counted as `TN`)
  - `benign` + `error` -> `benign_error` (never counted as `TN`, counted in `run_failures`)
- **Explicit denominators**: `total_samples`, `malicious_total`, `benign_total`, `predicted_malicious_total`, `decided_benign_total`, `decided_total`.
- **Provenance buckets** (mutually exclusive):
  1. `existing_index`: `indexBefore == true`
  2. `unknown_origin`: `indexBefore == false` and `origin` is `unknown` / `n/a` / `none` / `unattributed`
  3. `same_origin`: `indexBefore == false` and `origin` is explicitly `same`/`same_origin` or matches `--known-origins` (or origins observed with `indexBefore == true` when `--known-origins` is omitted)
  4. `cross_origin`: all remaining `indexBefore == false` known origins
- **Deduplication & overlap**:
  - Within-panel duplicate `(name, version)` rows are collapsed deterministically so duplicate versions are never counted as independent samples.
  - Global metrics deduplicate by `(name, version)` across all panels.
  - Cross-panel and cross-origin overlaps are reported by both `(name, version)` and `sourceFingerprint` (ignoring sentinel `"unknown"`/`"n/a"` fingerprints).

## Usage

```powershell
python score.py fixtures/synthetic_eval.json
python score.py fixtures/synthetic_eval.json --known-origins corpus-seed --out report.json
python -m unittest discover -s . -p "test_*.py" -v
```
