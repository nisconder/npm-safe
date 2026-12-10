#!/usr/bin/env python3
"""Independent offline evaluation scorer for package malware detection panels.

Uses only Python standard library modules. Validates required fields, computes
per-panel and deduplicated global metrics (TP/FP/FN/TN, benign undecided,
run failures, with malicious undecided and errors counted as FN/misses),
distinguishes undecided from safe, reports explicit denominators, classifies
provenance (existing_index, same_origin, cross_origin, unknown_origin), and
flags cross-group overlaps across all raw validated observations by
(name, version) and sourceFingerprint.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

REQUIRED_FIELDS = (
    "panel",
    "name",
    "version",
    "label",
    "baseline",
    "candidate",
    "origin",
    "sourceFingerprint",
    "indexBefore",
    "releaseTime",
)

VALID_LABELS = ("malicious", "benign")
VALID_VERDICTS = ("malicious", "safe", "unknown", "error")

PROVENANCE_BUCKETS = (
    "existing_index",
    "same_origin",
    "cross_origin",
    "unknown_origin",
)

EXPLICIT_UNKNOWN_ORIGINS = frozenset(
    {"unknown", "unknown_origin", "unknown-origin", "unattributed", "unspecified", "n/a", "na", "none"}
)
EXPLICIT_SAME_ORIGINS = frozenset(
    {"same", "same_origin", "same-origin", "in_origin", "in-origin", "in_source", "in-source"}
)
EXPLICIT_CROSS_ORIGINS = frozenset(
    {"cross", "cross_origin", "cross-origin", "out_of_origin", "out-of-origin", "external"}
)
SENTINEL_FINGERPRINTS = frozenset({"unknown", "n/a", "na", "none", "null", "unspecified"})


class ValidationError(ValueError):
    """Raised when input JSON or one or more records fail schema validation."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("; ".join(errors))


def _parse_iso_datetime(value: str) -> tuple[int, str]:
    """Validate an ISO-8601 date/datetime string and return a sortable key."""
    stripped = value.strip()
    if len(stripped) < 10:
        raise ValueError(f"releaseTime too short for ISO-8601 date: {value!r}")
    normalized = stripped[:-1] + "+00:00" if stripped.endswith(("Z", "z")) else stripped
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is not None:
        utc_dt = dt.astimezone(timezone.utc)
        return (1, utc_dt.isoformat())
    return (0, dt.isoformat())


def validate_records(records: Any) -> list[dict[str, Any]]:
    """Validate that input is a JSON array of well-typed evaluation records."""
    if not isinstance(records, list):
        raise ValidationError(["Input JSON root must be an array of objects."])

    errors: list[str] = []
    validated: list[dict[str, Any]] = []

    for idx, row in enumerate(records):
        if not isinstance(row, dict):
            errors.append(f"row[{idx}]: must be a JSON object.")
            continue

        missing = [field for field in REQUIRED_FIELDS if field not in row]
        if missing:
            errors.append(f"row[{idx}]: missing required fields: {', '.join(missing)}.")
            continue

        row_errors: list[str] = []
        for str_field in ("panel", "name", "version", "origin", "sourceFingerprint"):
            val = row[str_field]
            if not isinstance(val, str) or not val.strip():
                row_errors.append(f"{str_field} must be a non-empty string")

        label = row["label"]
        if not isinstance(label, str) or label not in VALID_LABELS:
            row_errors.append(f"label must be one of {VALID_LABELS}, got {label!r}")

        baseline = row["baseline"]
        if not isinstance(baseline, str) or baseline not in VALID_VERDICTS:
            row_errors.append(f"baseline must be one of {VALID_VERDICTS}, got {baseline!r}")

        candidate = row["candidate"]
        if not isinstance(candidate, str) or candidate not in VALID_VERDICTS:
            row_errors.append(f"candidate must be one of {VALID_VERDICTS}, got {candidate!r}")

        index_before = row["indexBefore"]
        if type(index_before) is not bool:
            row_errors.append(f"indexBefore must be a boolean, got {type(index_before).__name__}")

        release_time = row["releaseTime"]
        if not isinstance(release_time, str) or not release_time.strip():
            row_errors.append("releaseTime must be a non-empty ISO-8601 string")
        else:
            try:
                _parse_iso_datetime(release_time)
            except ValueError as exc:
                row_errors.append(f"releaseTime invalid ISO-8601: {exc}")

        if row_errors:
            errors.append(f"row[{idx}]: " + "; ".join(row_errors) + ".")
            continue

        validated.append(
            {
                "panel": row["panel"].strip(),
                "name": row["name"].strip(),
                "version": row["version"].strip(),
                "label": label,
                "baseline": baseline,
                "candidate": candidate,
                "origin": row["origin"].strip(),
                "sourceFingerprint": row["sourceFingerprint"].strip(),
                "indexBefore": index_before,
                "releaseTime": release_time.strip(),
            }
        )

    if errors:
        raise ValidationError(errors)
    return validated


def _sort_key(row: dict[str, Any]) -> tuple[Any, ...]:
    """Total-order sort key so results are strictly repeatable regardless of input order."""
    dt_key = _parse_iso_datetime(row["releaseTime"])
    return (
        row["panel"],
        row["name"],
        row["version"],
        dt_key,
        row["origin"],
        row["sourceFingerprint"],
        row["label"],
        row["candidate"],
        row["baseline"],
        row["indexBefore"],
    )


def _safe_div(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return round(numerator / denominator, 6)


def compute_verdict_metrics(records: Iterable[dict[str, Any]], verdict_field: str = "candidate") -> dict[str, Any]:
    """Compute confusion counts, undecided/failure counts, denominators, and rates."""
    tp = 0
    fp = 0
    fn = 0
    tn = 0
    malicious_safe = 0
    malicious_unknown = 0
    malicious_error = 0
    benign_unknown = 0
    benign_error = 0

    for row in records:
        label = row["label"]
        verdict = row[verdict_field]
        if label == "malicious":
            if verdict == "malicious":
                tp += 1
            elif verdict == "safe":
                malicious_safe += 1
                fn += 1
            elif verdict == "unknown":
                malicious_unknown += 1
                fn += 1
            elif verdict == "error":
                malicious_error += 1
                fn += 1
        elif label == "benign":
            if verdict == "malicious":
                fp += 1
            elif verdict == "safe":
                tn += 1
            elif verdict == "unknown":
                benign_unknown += 1
            elif verdict == "error":
                benign_error += 1

    malicious_total = tp + fn
    benign_total = tn + fp + benign_unknown + benign_error
    total_samples = malicious_total + benign_total
    predicted_malicious_total = tp + fp
    decided_benign_total = tn + fp
    decided_total = tp + fp + tn + malicious_safe
    run_failures = malicious_error + benign_error
    undecided_total = malicious_unknown + benign_unknown

    return {
        "counts": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "benign_undecided": benign_unknown,
            "malicious_undecided": malicious_unknown,
            "undecided_total": undecided_total,
            "benign_error": benign_error,
            "malicious_error": malicious_error,
            "run_failures": run_failures,
            "malicious_misclassified_safe": malicious_safe,
        },
        "denominators": {
            "total_samples": total_samples,
            "malicious_total": malicious_total,
            "benign_total": benign_total,
            "predicted_malicious_total": predicted_malicious_total,
            "decided_benign_total": decided_benign_total,
            "decided_total": decided_total,
        },
        "rates": {
            "recall": _safe_div(tp, malicious_total),
            "fnr": _safe_div(fn, malicious_total),
            "precision": _safe_div(tp, predicted_malicious_total),
            "fpr_all_benign": _safe_div(fp, benign_total),
            "fpr_decided_benign": _safe_div(fp, decided_benign_total),
            "tnr_safe_all_benign": _safe_div(tn, benign_total),
            "benign_undecided_rate": _safe_div(benign_unknown, benign_total),
            "benign_error_rate": _safe_div(benign_error, benign_total),
            "run_failure_rate": _safe_div(run_failures, total_samples),
            "decided_rate": _safe_div(decided_total, total_samples),
        },
    }


def _classify_provenance(row: dict[str, Any], reference_origins: set[str]) -> str:
    if row["indexBefore"]:
        return "existing_index"
    origin = row["origin"]
    norm = origin.lower()
    if norm in EXPLICIT_UNKNOWN_ORIGINS:
        return "unknown_origin"
    if norm in EXPLICIT_SAME_ORIGINS:
        return "same_origin"
    if norm in EXPLICIT_CROSS_ORIGINS:
        return "cross_origin"
    if origin in reference_origins:
        return "same_origin"
    return "cross_origin"


def _deduplicate_records(
    rows: list[dict[str, Any]],
    key_fn: Any,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Deterministically collapse duplicate keys and report duplicates & conflicts."""
    grouped: dict[tuple[str, ...], list[dict[str, Any]]] = defaultdict(list)
    for row in sorted(rows, key=_sort_key):
        grouped[key_fn(row)].append(row)

    deduped: list[dict[str, Any]] = []
    duplicate_groups: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []

    for key, items in sorted(grouped.items()):
        canonical = items[0]
        deduped.append(canonical)
        if len(items) > 1:
            labels = sorted({item["label"] for item in items})
            candidates = sorted({item["candidate"] for item in items})
            duplicate_groups.append(
                {
                    "key": list(key),
                    "row_count": len(items),
                    "dropped_duplicates": len(items) - 1,
                    "panels": sorted({item["panel"] for item in items}),
                    "origins": sorted({item["origin"] for item in items}),
                }
            )
            if len(labels) > 1 or len(candidates) > 1:
                conflicts.append(
                    {
                        "key": list(key),
                        "labels": labels,
                        "candidates": candidates,
                        "selected_candidate": canonical["candidate"],
                        "selected_label": canonical["label"],
                    }
                )
    return deduped, duplicate_groups, conflicts


def _build_overlap_report(raw_validated_rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Detect cross-panel and cross-origin overlaps across all raw validated observations."""
    pkg_panels: dict[tuple[str, str], set[str]] = defaultdict(set)
    pkg_origins: dict[tuple[str, str], set[str]] = defaultdict(set)
    fam_panels: dict[str, set[str]] = defaultdict(set)
    fam_origins: dict[str, set[str]] = defaultdict(set)
    fam_packages: dict[str, set[str]] = defaultdict(set)
    panel_families: dict[tuple[str, str], set[str]] = defaultdict(set)

    for row in raw_validated_rows:
        pkg_key = (row["name"], row["version"])
        pkg_str = f"{row['name']}@{row['version']}"
        panel = row["panel"]
        origin = row["origin"]
        fp = row["sourceFingerprint"]

        pkg_panels[pkg_key].add(panel)
        pkg_origins[pkg_key].add(origin)

        if fp.lower() not in SENTINEL_FINGERPRINTS:
            fam_panels[fp].add(panel)
            fam_origins[fp].add(origin)
            fam_packages[fp].add(pkg_str)
            panel_families[(panel, fp)].add(pkg_str)

    cross_panel_pkg = [
        {
            "name": name,
            "version": version,
            "panels": sorted(panels),
            "origins": sorted(pkg_origins[(name, version)]),
        }
        for (name, version), panels in sorted(pkg_panels.items())
        if len(panels) > 1
    ]

    cross_panel_family = [
        {
            "sourceFingerprint": fp,
            "panels": sorted(panels),
            "packages": sorted(fam_packages[fp]),
            "origins": sorted(fam_origins[fp]),
        }
        for fp, panels in sorted(fam_panels.items())
        if len(panels) > 1
    ]

    cross_origin_pkg = [
        {
            "name": name,
            "version": version,
            "origins": sorted(origins),
            "panels": sorted(pkg_panels[(name, version)]),
        }
        for (name, version), origins in sorted(pkg_origins.items())
        if len(origins) > 1
    ]

    cross_origin_family = [
        {
            "sourceFingerprint": fp,
            "origins": sorted(origins),
            "packages": sorted(fam_packages[fp]),
            "panels": sorted(fam_panels[fp]),
        }
        for fp, origins in sorted(fam_origins.items())
        if len(origins) > 1
    ]

    within_panel_family_clusters = [
        {
            "panel": panel,
            "sourceFingerprint": fp,
            "packages": sorted(pkgs),
        }
        for (panel, fp), pkgs in sorted(panel_families.items())
        if len(pkgs) > 1
    ]

    return {
        "cross_panel_package_version_overlap_count": len(cross_panel_pkg),
        "cross_panel_package_version_overlaps": cross_panel_pkg,
        "cross_panel_source_family_overlap_count": len(cross_panel_family),
        "cross_panel_source_family_overlaps": cross_panel_family,
        "cross_origin_package_version_overlap_count": len(cross_origin_pkg),
        "cross_origin_package_version_overlaps": cross_origin_pkg,
        "cross_origin_source_family_overlap_count": len(cross_origin_family),
        "cross_origin_source_family_overlaps": cross_origin_family,
        "within_panel_shared_source_family_count": len(within_panel_family_clusters),
        "within_panel_shared_source_families": within_panel_family_clusters,
    }


def score_records(
    raw_records: Any,
    known_origins: Iterable[str] | None = None,
) -> dict[str, Any]:
    """Validate and score evaluation records, returning a JSON-serializable report."""
    records = validate_records(raw_records)

    explicit_known = {o.strip() for o in known_origins if o and o.strip()} if known_origins else set()
    indexed_origins = {
        row["origin"]
        for row in records
        if row["indexBefore"] and row["origin"].lower() not in EXPLICIT_UNKNOWN_ORIGINS
    }
    reference_origins = explicit_known if explicit_known else indexed_origins

    annotated = []
    for row in sorted(records, key=_sort_key):
        enriched = dict(row)
        enriched["provenance"] = _classify_provenance(row, reference_origins)
        annotated.append(enriched)

    # Build cross-group overlap inventory from ALL raw validated observations before
    # version deduplication, so distinct fingerprints on duplicate (name, version) rows
    # are never dropped from overlap detection.
    overlap_report = _build_overlap_report(annotated)

    # Map each (panel, name, version) and each (panel) to all raw observed non-sentinel fingerprints
    panel_pkg_all_fingerprints: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    panel_all_fingerprints: dict[str, set[str]] = defaultdict(set)
    global_all_fingerprints: set[str] = set()
    for row in annotated:
        fp = row["sourceFingerprint"]
        if fp.lower() not in SENTINEL_FINGERPRINTS:
            panel_pkg_all_fingerprints[(row["panel"], row["name"], row["version"])].add(fp)
            panel_all_fingerprints[row["panel"]].add(fp)
            global_all_fingerprints.add(fp)

    # Scoring remains strictly deduplicated by (name, version) within-panel and globally.
    panel_deduped, within_panel_dups, within_panel_conflicts = _deduplicate_records(
        annotated,
        key_fn=lambda r: (r["panel"], r["name"], r["version"]),
    )

    global_deduped, cross_or_global_dups, global_conflicts = _deduplicate_records(
        annotated,
        key_fn=lambda r: (r["name"], r["version"]),
    )

    overlapping_pkg_keys = {
        (item["name"], item["version"]) for item in overlap_report["cross_panel_package_version_overlaps"]
    }
    overlapping_families = {
        item["sourceFingerprint"] for item in overlap_report["cross_panel_source_family_overlaps"]
    }

    panels_grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    raw_panel_counts: dict[str, int] = defaultdict(int)
    for row in annotated:
        raw_panel_counts[row["panel"]] += 1
    for row in panel_deduped:
        panels_grouped[row["panel"]].append(row)

    panels_report: dict[str, Any] = {}
    for panel_name in sorted(panels_grouped):
        p_rows = panels_grouped[panel_name]
        by_provenance: dict[str, Any] = {}
        for bucket in PROVENANCE_BUCKETS:
            bucket_rows = [r for r in p_rows if r["provenance"] == bucket]
            by_provenance[bucket] = compute_verdict_metrics(bucket_rows)

        pkg_overlap_rows = [r for r in p_rows if (r["name"], r["version"]) in overlapping_pkg_keys]
        fam_overlap_rows = [
            r
            for r in p_rows
            if panel_pkg_all_fingerprints[(panel_name, r["name"], r["version"])] & overlapping_families
        ]
        unique_to_panel_rows = [
            r
            for r in p_rows
            if (r["name"], r["version"]) not in overlapping_pkg_keys
            and not (panel_pkg_all_fingerprints[(panel_name, r["name"], r["version"])] & overlapping_families)
        ]

        panels_report[panel_name] = {
            "raw_row_count": raw_panel_counts[panel_name],
            "independent_sample_count": len(p_rows),
            "duplicate_rows_collapsed": raw_panel_counts[panel_name] - len(p_rows),
            "unique_source_families": len(panel_all_fingerprints[panel_name]),
            "metrics": compute_verdict_metrics(p_rows, verdict_field="candidate"),
            "baseline_metrics": compute_verdict_metrics(p_rows, verdict_field="baseline"),
            "provenance_breakdown": by_provenance,
            "overlap_markers": {
                "cross_panel_package_version_overlap_samples": len(pkg_overlap_rows),
                "cross_panel_source_family_overlap_samples": len(fam_overlap_rows),
                "non_overlapping_independent_samples": len(unique_to_panel_rows),
                "non_overlapping_metrics": compute_verdict_metrics(unique_to_panel_rows, verdict_field="candidate"),
            },
        }

    global_provenance = {
        bucket: compute_verdict_metrics([r for r in global_deduped if r["provenance"] == bucket])
        for bucket in PROVENANCE_BUCKETS
    }

    baseline_dist: dict[str, int] = defaultdict(int)
    for r in global_deduped:
        baseline_dist[r["baseline"]] += 1

    overall: dict[str, Any] = {
        "raw_row_count": len(annotated),
        "panel_deduplicated_sample_sum": len(panel_deduped),
        "global_independent_sample_count": len(global_deduped),
        "total_duplicate_rows_collapsed_globally": len(annotated) - len(global_deduped),
        "global_unique_source_families": len(global_all_fingerprints),
        "metrics": compute_verdict_metrics(global_deduped, verdict_field="candidate"),
        "baseline_metrics": compute_verdict_metrics(global_deduped, verdict_field="baseline"),
        "provenance_breakdown": global_provenance,
        "baseline_value_counts": dict(sorted(baseline_dist.items())),
    }

    return {
        "schema_version": "1.0",
        "provenance_config": {
            "reference_origins": sorted(reference_origins),
            "source": "explicit_known_origins" if explicit_known else "inferred_from_indexBefore_true",
        },
        "overall": overall,
        "panels": panels_report,
        "overlaps": overlap_report,
        "duplicates": {
            "within_panel_duplicate_groups": within_panel_dups,
            "within_panel_conflicts": within_panel_conflicts,
            "global_duplicate_groups": cross_or_global_dups,
            "global_conflicts": global_conflicts,
        },
    }


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline evaluation scorer for panel package malware detection records."
    )
    parser.add_argument("input", help="Path to JSON array file, or '-' for stdin.")
    parser.add_argument("--out", "-o", help="Optional output path for JSON report.")
    parser.add_argument(
        "--known-origins",
        nargs="*",
        default=None,
        help="Optional list of origin names treated as same-origin reference sources.",
    )
    parser.add_argument(
        "--strict-no-overlap",
        action="store_true",
        help="Exit with code 3 if any cross-panel package/version or source-family overlap is found.",
    )
    args = parser.parse_args(argv)

    try:
        if args.input == "-":
            raw_text = sys.stdin.read()
        else:
            raw_text = Path(args.input).read_text(encoding="utf-8-sig")
        raw_data = json.loads(raw_text)
        report = score_records(raw_data, known_origins=args.known_origins)
    except (OSError, json.JSONDecodeError, ValidationError) as exc:
        err_payload = {"error": str(exc)}
        if isinstance(exc, ValidationError):
            err_payload["validation_errors"] = exc.errors
        print(json.dumps(err_payload, ensure_ascii=False, indent=2), file=sys.stderr)
        return 2

    rendered = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if args.strict_no_overlap:
        ov = report["overlaps"]
        if (
            ov["cross_panel_package_version_overlap_count"] > 0
            or ov["cross_panel_source_family_overlap_count"] > 0
        ):
            return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
