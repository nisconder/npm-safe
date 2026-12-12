#!/usr/bin/env python3
"""Offline statistical boundary & hygiene verifier for 100x miss-rate reduction claims.

Uses only Python standard library modules. Evaluates synthetic evaluation records
against a fixed 7/18 baseline (11/18 miss rate; 100x target <= 11/1800) using a
one-sided 95% Clopper-Pearson upper confidence bound on family-clustered
independent unexposed pre-disclosure malicious families.

Revision A6R4:
- Preserves all R3 named-file protection, strict ASCII ISO-8601 + timezone
  validation, strict JSON parsing, and conflict/exposure audit rules.
- Reads '-' from sys.stdin.buffer with strict utf-8-sig decoding (keeping
  StringIO compatibility for in-process tests), checks fstat/stat and uses
  exclusive creation ('x') for '--out' when reading from stdin so both success
  and failure paths refuse to overwrite existing files.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

BASELINE_DETECTED = 7
BASELINE_TOTAL = 18
BASELINE_MISSED = BASELINE_TOTAL - BASELINE_DETECTED  # 11
BASELINE_MISS_RATE = BASELINE_MISSED / BASELINE_TOTAL  # 11 / 18
REDUCTION_FACTOR = 100
TARGET_MISS_RATE = BASELINE_MISS_RATE / REDUCTION_FACTOR  # 11 / 1800
CONFIDENCE_LEVEL = 0.95
ALPHA = 1.0 - CONFIDENCE_LEVEL  # 0.05

EPOCH_NAIVE = datetime(1970, 1, 1)

# Strict ASCII ISO-8601 datetime with mandatory time and non-hybrid timezone offset.
ISO_DT_TZ_RE = re.compile(
    r"^(?P<year>[0-9]{4})-(?P<month>[0-9]{2})-(?P<day>[0-9]{2})"
    r"[Tt ](?P<hour>[0-9]{2}):(?P<minute>[0-9]{2})"
    r"(?::(?P<second>[0-9]{2})(?:\.(?P<frac>[0-9]{1,6}))?)?"
    r"(?P<tz>[Zz]|(?P<sign>[+-])(?P<tz_hour>[0-9]{2})"
    r"(?::(?P<tz_minute_c>[0-9]{2})(?::(?P<tz_second_c>[0-9]{2}))?"
    r"|(?P<tz_minute_b>[0-9]{2})(?P<tz_second_b>[0-9]{2})?)?)$",
    re.ASCII,
)

VALID_LABELS = frozenset({"malicious", "benign"})
VALID_VERDICTS = frozenset({"dangerous", "suspicious", "safe", "unknown", "error"})
DETECTED_VERDICTS = frozenset({"dangerous", "suspicious"})
REQUIRED_FIELDS = (
    "id",
    "family",
    "version",
    "label",
    "verdict",
    "priorExposure",
    "publishedAt",
    "disclosedAt",
    "detectorFrozenAt",
)


class BoundaryInputError(ValueError):
    """Raised when input file protection, UTF-8 decoding, JSON syntax, or schema root fails."""

    def __init__(self, message: str, error_type: str = "invalid_input") -> None:
        self.error_type = error_type
        super().__init__(message)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise BoundaryInputError(
                f"Duplicate JSON object key {key!r} is forbidden.",
                error_type="duplicate_json_key",
            )
        obj[key] = value
    return obj


def _reject_non_finite_constant(constant: str) -> Any:
    raise BoundaryInputError(
        f"Non-standard JSON constant {constant!r} is forbidden.",
        error_type="invalid_json_constant",
    )


def parse_strict_json(raw_text: str) -> Any:
    """Parse JSON strictly, rejecting duplicate object keys and NaN/Infinity constants."""
    try:
        return json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise BoundaryInputError(f"Invalid JSON syntax: {exc}", error_type="json_decode_error") from exc


def _paths_alias_same_file(in_path: Path, out_path: Path) -> bool:
    """Return True if out_path refers to or aliases the same underlying file as in_path."""
    try:
        if in_path.exists() and out_path.exists() and os.path.samefile(in_path, out_path):
            return True
    except OSError:
        pass
    try:
        in_res = in_path.resolve(strict=False)
        out_res = out_path.resolve(strict=False)
        if os.path.normcase(str(in_res)) == os.path.normcase(str(out_res)):
            return True
        if in_res.exists() and out_res.exists() and os.path.samefile(in_res, out_res):
            return True
    except OSError:
        pass
    return False


def _stdin_aliases_out_or_existing(out_path: Path) -> bool:
    """Return True if out_path already exists/is a symlink or matches stdin's underlying file."""
    if out_path.exists() or out_path.is_symlink():
        return True
    try:
        in_fd = sys.stdin.fileno()
    except (AttributeError, OSError, ValueError):
        return False
    try:
        in_stat = os.fstat(in_fd)
        out_stat = os.stat(out_path)
        if stat.S_ISREG(in_stat.st_mode) and in_stat.st_dev == out_stat.st_dev and in_stat.st_ino == out_stat.st_ino:
            return True
    except OSError:
        pass
    return False


def _read_stdin_text() -> str:
    """Read stdin from sys.stdin.buffer with strict utf-8-sig decoding, falling back for StringIO."""
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        raw_bytes = buffer.read()
        try:
            return raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise BoundaryInputError(
                f"Standard input is not valid UTF-8: {exc}",
                error_type="invalid_utf8",
            ) from exc
    return sys.stdin.read()


def _parse_iso_utc_micros(value: Any) -> int | None:
    """Strictly validate ASCII ISO-8601 datetime components and timezone, returning UTC microseconds."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    match = ISO_DT_TZ_RE.fullmatch(stripped)
    if match is None:
        return None

    year = int(match.group("year"))
    month = int(match.group("month"))
    day = int(match.group("day"))
    hour = int(match.group("hour"))
    minute = int(match.group("minute"))
    second = int(match.group("second") or "0")
    frac = match.group("frac") or ""
    microsecond = int(frac.ljust(6, "0")) if frac else 0

    try:
        naive_local = datetime(year, month, day, hour, minute, second, microsecond)
    except ValueError:
        return None

    tz_str = match.group("tz")
    if tz_str in ("Z", "z"):
        offset = timedelta(0)
    else:
        sign = 1 if match.group("sign") == "+" else -1
        tz_hour = int(match.group("tz_hour"))
        tz_minute = int(match.group("tz_minute_c") or match.group("tz_minute_b") or "0")
        tz_second = int(match.group("tz_second_c") or match.group("tz_second_b") or "0")
        if tz_hour > 23 or tz_minute > 59 or tz_second > 59:
            return None
        offset = sign * timedelta(hours=tz_hour, minutes=tz_minute, seconds=tz_second)

    utc_delta = (naive_local - EPOCH_NAIVE) - offset
    return (utc_delta.days * 86_400 + utc_delta.seconds) * 1_000_000 + utc_delta.microseconds


def clopper_pearson_upper(k: int, n: int, alpha: float = ALPHA) -> float:
    """Exact one-sided (1 - alpha) Clopper-Pearson upper bound for k misses in n trials."""
    if n <= 0:
        return 1.0
    if k < 0 or k > n:
        raise ValueError(f"k must be in [0, n], got k={k}, n={n}")
    if k == n:
        return 1.0
    if k == 0:
        return 1.0 - (alpha ** (1.0 / n))

    log_n_fact = math.lgamma(n + 1)

    def binom_cdf(p: float) -> float:
        if p <= 0.0:
            return 1.0
        if p >= 1.0:
            return 0.0
        log_p = math.log(p)
        log_q = math.log1p(-p)
        total = 0.0
        for i in range(k + 1):
            log_pmf = (
                log_n_fact
                - math.lgamma(i + 1)
                - math.lgamma(n - i + 1)
                + i * log_p
                + (n - i) * log_q
            )
            total += math.exp(log_pmf)
        return total

    lo, hi = 0.0, 1.0
    for _ in range(90):
        mid = 0.5 * (lo + hi)
        if binom_cdf(mid) > alpha:
            lo = mid
        else:
            hi = mid
    return hi


def min_zero_miss_families(target_rate: float = TARGET_MISS_RATE, alpha: float = ALPHA) -> int:
    """Minimum number of independent families with 0 misses so upper bound <= target_rate."""
    return math.ceil(math.log(alpha) / math.log1p(-target_rate))


def _row_canonical_tuple(rec: dict[str, Any]) -> tuple[Any, ...]:
    return (
        rec["id"],
        rec["family"],
        rec["version"],
        rec["label"],
        rec["verdict"],
        rec["priorExposure"],
        rec["pub_utc"],
        rec["disc_utc"],
        rec["frozen_utc"],
    )


def evaluate_boundary(raw_records: Any) -> dict[str, Any]:
    """Audit synthetic evaluation records and verify 100x miss-rate reduction evidence."""
    if not isinstance(raw_records, list):
        raise BoundaryInputError(
            "Input JSON root must be an array of evaluation objects.",
            error_type="invalid_root_type",
        )

    invalid_field_rows: list[dict[str, Any]] = []
    missing_or_invalid_date_rows: list[dict[str, Any]] = []
    parsed_rows: list[dict[str, Any]] = []

    for idx, row in enumerate(raw_records):
        if not isinstance(row, dict):
            invalid_field_rows.append({"index": idx, "reason": "row must be a JSON object"})
            continue

        missing_keys = [k for k in REQUIRED_FIELDS if k not in row]
        if missing_keys:
            non_date_missing = [
                k for k in missing_keys if k not in ("publishedAt", "disclosedAt", "detectorFrozenAt")
            ]
            date_missing = [
                k for k in missing_keys if k in ("publishedAt", "disclosedAt", "detectorFrozenAt")
            ]
            if not non_date_missing and date_missing:
                missing_or_invalid_date_rows.append(
                    {"index": idx, "id": row.get("id"), "family": row.get("family"), "missing_or_invalid": date_missing}
                )
            else:
                invalid_field_rows.append(
                    {"index": idx, "id": row.get("id"), "reason": f"missing keys: {', '.join(missing_keys)}"}
                )
            continue

        field_errs: list[str] = []
        for s_field in ("id", "family", "version"):
            val = row[s_field]
            if not isinstance(val, str) or not val.strip():
                field_errs.append(f"{s_field} must be non-empty string")
        if not isinstance(row["label"], str) or row["label"] not in VALID_LABELS:
            field_errs.append(f"invalid label {row['label']!r}")
        if not isinstance(row["verdict"], str) or row["verdict"] not in VALID_VERDICTS:
            field_errs.append(f"invalid verdict {row['verdict']!r}")
        if type(row["priorExposure"]) is not bool:
            field_errs.append(f"priorExposure must be boolean, got {type(row['priorExposure']).__name__}")

        if field_errs:
            invalid_field_rows.append(
                {"index": idx, "id": row.get("id"), "family": row.get("family"), "reason": "; ".join(field_errs)}
            )
            continue

        pub_utc = _parse_iso_utc_micros(row["publishedAt"])
        disc_utc = _parse_iso_utc_micros(row["disclosedAt"])
        frozen_utc = _parse_iso_utc_micros(row["detectorFrozenAt"])
        bad_dates: list[str] = []
        if pub_utc is None:
            bad_dates.append("publishedAt")
        if disc_utc is None:
            bad_dates.append("disclosedAt")
        if frozen_utc is None:
            bad_dates.append("detectorFrozenAt")
        if bad_dates:
            missing_or_invalid_date_rows.append(
                {
                    "index": idx,
                    "id": row["id"].strip(),
                    "family": row["family"].strip(),
                    "missing_or_invalid": bad_dates,
                }
            )
            continue

        assert pub_utc is not None and disc_utc is not None and frozen_utc is not None
        late_freeze = frozen_utc >= pub_utc
        not_pre_disclosure = pub_utc >= disc_utc
        eligible_row = (not row["priorExposure"]) and (not late_freeze) and (not not_pre_disclosure)

        parsed_rows.append(
            {
                "index": idx,
                "id": row["id"].strip(),
                "family": row["family"].strip(),
                "version": row["version"].strip(),
                "label": row["label"],
                "verdict": row["verdict"],
                "priorExposure": row["priorExposure"],
                "pub_utc": pub_utc,
                "disc_utc": disc_utc,
                "frozen_utc": frozen_utc,
                "late_freeze": late_freeze,
                "not_pre_disclosure": not_pre_disclosure,
                "eligible_row": eligible_row,
            }
        )

    rows_by_id: dict[str, list[dict[str, Any]]] = defaultdict(list)
    rows_by_id_version: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    rows_by_fam_ver: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    by_family_all: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rec in parsed_rows:
        rows_by_id[rec["id"]].append(rec)
        rows_by_id_version[(rec["id"], rec["version"])].append(rec)
        rows_by_fam_ver[(rec["family"], rec["version"])].append(rec)
        by_family_all[rec["family"]].append(rec)

    id_family_conflicts: list[dict[str, Any]] = []
    id_label_conflicts: list[dict[str, Any]] = []
    id_version_field_conflicts: list[dict[str, Any]] = []
    conflicted_ids: set[str] = set()
    conflicted_families_from_ids: set[str] = set()

    for rec_id, grp in sorted(rows_by_id.items()):
        families = sorted({r["family"] for r in grp})
        labels = sorted({r["label"] for r in grp})
        if len(families) > 1:
            conflicted_ids.add(rec_id)
            conflicted_families_from_ids.update(families)
            id_family_conflicts.append({"id": rec_id, "families": families, "row_indices": sorted(r["index"] for r in grp)})
        if len(labels) > 1:
            conflicted_ids.add(rec_id)
            conflicted_families_from_ids.update(families)
            id_label_conflicts.append({"id": rec_id, "labels": labels, "row_indices": sorted(r["index"] for r in grp)})

    for (rec_id, ver), grp in sorted(rows_by_id_version.items()):
        sig_set = {
            (r["family"], r["label"], r["verdict"], r["priorExposure"], r["pub_utc"], r["disc_utc"], r["frozen_utc"])
            for r in grp
        }
        if len(sig_set) > 1:
            conflicted_ids.add(rec_id)
            conflicted_families_from_ids.update(r["family"] for r in grp)
            id_version_field_conflicts.append(
                {
                    "id": rec_id,
                    "version": ver,
                    "families": sorted({r["family"] for r in grp}),
                    "labels": sorted({r["label"] for r in grp}),
                    "verdicts": sorted({r["verdict"] for r in grp}),
                    "prior_exposures": sorted({r["priorExposure"] for r in grp}),
                    "row_indices": sorted(r["index"] for r in grp),
                }
            )

    family_version_conflicts: list[dict[str, Any]] = []
    conflicted_family_versions: set[tuple[str, str]] = set()
    conflicted_families_from_fv: set[str] = set()
    for (fam, ver), grp in sorted(rows_by_fam_ver.items()):
        sig_set = {
            (r["label"], r["verdict"], r["priorExposure"], r["pub_utc"], r["disc_utc"], r["frozen_utc"])
            for r in grp
        }
        if len(sig_set) > 1:
            conflicted_family_versions.add((fam, ver))
            conflicted_families_from_fv.add(fam)
            family_version_conflicts.append(
                {
                    "family": fam,
                    "version": ver,
                    "labels": sorted({r["label"] for r in grp}),
                    "ids": sorted({r["id"] for r in grp}),
                    "verdicts": sorted({r["verdict"] for r in grp}),
                    "prior_exposures": sorted({r["priorExposure"] for r in grp}),
                    "row_indices": sorted(r["index"] for r in grp),
                }
            )

    seen_exact: dict[tuple[Any, ...], dict[str, Any]] = {}
    exact_duplicate_rows: list[dict[str, Any]] = []
    unique_observations: list[dict[str, Any]] = []

    for rec in sorted(parsed_rows, key=lambda r: (_row_canonical_tuple(r), r["index"])):
        key = _row_canonical_tuple(rec)
        if key in seen_exact:
            exact_duplicate_rows.append(
                {
                    "index": rec["index"],
                    "duplicate_of_index": seen_exact[key]["index"],
                    "id": rec["id"],
                    "family": rec["family"],
                    "version": rec["version"],
                    "label": rec["label"],
                }
            )
            continue
        seen_exact[key] = rec
        unique_observations.append(rec)

    duplicate_id_groups = [
        {"id": rec_id, "row_indices": sorted(r["index"] for r in grp)}
        for rec_id, grp in sorted(rows_by_id.items())
        if len(grp) > 1
    ]
    duplicate_family_version_groups = [
        {
            "family": fam,
            "version": ver,
            "labels": sorted({r["label"] for r in grp}),
            "ids": sorted({r["id"] for r in grp}),
            "row_indices": sorted(r["index"] for r in grp),
        }
        for (fam, ver), grp in sorted(rows_by_fam_ver.items())
        if len({r["id"] for r in grp}) > 1
    ]

    excluded_conflicted_positive_families: set[str] = set()
    excluded_conflicted_benign_obs_count = 0
    excluded_conflicted_benign_fv_keys: set[tuple[str, str]] = set()
    for rec in unique_observations:
        is_conflicted_rec = (
            rec["id"] in conflicted_ids
            or rec["family"] in conflicted_families_from_ids
            or (rec["family"], rec["version"]) in conflicted_family_versions
        )
        if not is_conflicted_rec:
            continue
        if rec["label"] == "malicious":
            excluded_conflicted_positive_families.add(rec["family"])
        elif rec["label"] == "benign":
            excluded_conflicted_benign_obs_count += 1
            excluded_conflicted_benign_fv_keys.add((rec["family"], rec["version"]))

    mixed_prior_exposure_families: list[str] = []
    mixed_temporal_families: list[str] = []
    mixed_label_families: list[str] = []
    prior_exposure_only_families: list[str] = []
    late_freeze_only_families: list[str] = []
    post_disclosure_only_families: list[str] = []

    unique_by_family: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for rec in unique_observations:
        unique_by_family[rec["family"]].append(rec)

    eligible_positive_families: dict[str, list[dict[str, Any]]] = {}
    eligible_benign_observations: list[dict[str, Any]] = []

    for fam in sorted(by_family_all):
        all_rows = by_family_all[fam]
        labels = {r["label"] for r in all_rows}
        if len(labels) > 1:
            mixed_label_families.append(fam)

        has_prior = any(r["priorExposure"] for r in all_rows)
        has_unexposed = any(not r["priorExposure"] for r in all_rows)
        if has_prior and has_unexposed:
            mixed_prior_exposure_families.append(fam)
            continue
        if has_prior and not has_unexposed:
            prior_exposure_only_families.append(fam)
            continue

        has_eligible = any(r["eligible_row"] for r in all_rows)
        has_ineligible_time = any(not r["eligible_row"] for r in all_rows)
        if has_eligible and has_ineligible_time:
            mixed_temporal_families.append(fam)
            continue
        if not has_eligible:
            if any(r["late_freeze"] for r in all_rows):
                late_freeze_only_families.append(fam)
            if any(r["not_pre_disclosure"] for r in all_rows):
                post_disclosure_only_families.append(fam)
            continue

        if fam in conflicted_families_from_ids or len(labels) > 1:
            continue

        dedup_rows = unique_by_family[fam]
        mal_rows = [r for r in dedup_rows if r["label"] == "malicious"]
        ben_rows = [r for r in dedup_rows if r["label"] == "benign"]
        if mal_rows and not ben_rows:
            if fam in conflicted_families_from_fv:
                continue
            eligible_positive_families[fam] = mal_rows
        elif ben_rows and not mal_rows:
            for r in ben_rows:
                if (r["family"], r["version"]) not in conflicted_family_versions and r["id"] not in conflicted_ids:
                    eligible_benign_observations.append(r)

    benign_dedup_by_fv: dict[tuple[str, str], dict[str, Any]] = {}
    for r in sorted(eligible_benign_observations, key=lambda x: (_row_canonical_tuple(x), x["index"])):
        fv_key = (r["family"], r["version"])
        if fv_key not in benign_dedup_by_fv:
            benign_dedup_by_fv[fv_key] = r
    unique_eligible_benign = list(benign_dedup_by_fv.values())
    eligible_benign_families = {r["family"] for r in unique_eligible_benign}

    detected_families = 0
    missed_families = 0
    failed_family_details: list[dict[str, Any]] = []
    positive_verdict_row_counts: Counter[str] = Counter()
    eligible_positive_obs_count = 0

    for fam, mal_rows in sorted(eligible_positive_families.items()):
        eligible_positive_obs_count += len(mal_rows)
        miss_reasons: list[dict[str, Any]] = []
        for r in mal_rows:
            positive_verdict_row_counts[r["verdict"]] += 1
            if r["verdict"] not in DETECTED_VERDICTS:
                miss_reasons.append({"id": r["id"], "version": r["version"], "verdict": r["verdict"]})
        if miss_reasons:
            missed_families += 1
            failed_family_details.append({"family": fam, "missed_rows": miss_reasons})
        else:
            detected_families += 1

    n_pos_families = len(eligible_positive_families)
    cp_upper = clopper_pearson_upper(missed_families, n_pos_families, alpha=ALPHA)
    min_n_zero = min_zero_miss_families(TARGET_MISS_RATE, alpha=ALPHA)
    meets_statistical_target = n_pos_families > 0 and cp_upper <= TARGET_MISS_RATE

    benign_verdict_counts: Counter[str] = Counter(r["verdict"] for r in unique_eligible_benign)
    benign_total = len(unique_eligible_benign)
    benign_safe = benign_verdict_counts["safe"]
    benign_fp_dangerous = benign_verdict_counts["dangerous"]
    benign_fp_suspicious = benign_verdict_counts["suspicious"]
    benign_fp_total = benign_fp_dangerous + benign_fp_suspicious
    benign_unknown = benign_verdict_counts["unknown"]
    benign_error = benign_verdict_counts["error"]
    benign_decided = benign_safe + benign_fp_total

    benign_family_fp = 0
    benign_family_unknown = 0
    for fam in sorted(eligible_benign_families):
        fam_rows = [r for r in unique_eligible_benign if r["family"] == fam]
        if any(r["verdict"] in DETECTED_VERDICTS for r in fam_rows):
            benign_family_fp += 1
        elif any(r["verdict"] == "unknown" for r in fam_rows):
            benign_family_unknown += 1

    late_freeze_row_count = sum(1 for r in parsed_rows if r["late_freeze"])
    not_pre_disclosure_row_count = sum(1 for r in parsed_rows if r["not_pre_disclosure"])
    prior_exposure_row_count = sum(1 for r in parsed_rows if r["priorExposure"])

    no_usable_positive_samples = n_pos_families == 0
    total_conflict_count = (
        len(id_family_conflicts)
        + len(id_label_conflicts)
        + len(id_version_field_conflicts)
        + len(family_version_conflicts)
    )
    has_identity_or_verdict_conflicts = total_conflict_count > 0
    has_blocking_data_defects = (
        len(raw_records) == 0
        or len(invalid_field_rows) > 0
        or len(missing_or_invalid_date_rows) > 0
        or no_usable_positive_samples
        or has_identity_or_verdict_conflicts
    )
    has_contamination_warnings = (
        len(exact_duplicate_rows) > 0
        or len(duplicate_id_groups) > 0
        or len(duplicate_family_version_groups) > 0
        or len(mixed_prior_exposure_families) > 0
        or len(mixed_temporal_families) > 0
        or len(mixed_label_families) > 0
    )

    overall_passed = meets_statistical_target and (not has_blocking_data_defects)

    return {
        "schema_version": "1.3",
        "overall_verdict": {
            "passed": overall_passed,
            "statistical_target_met": meets_statistical_target,
            "clean_hygiene_without_anomalies": (not has_blocking_data_defects) and (not has_contamination_warnings),
            "failure_reasons": [
                reason
                for cond, reason in (
                    (len(raw_records) == 0, "empty_input_dataset"),
                    (no_usable_positive_samples, "no_usable_unexposed_positive_families"),
                    (len(invalid_field_rows) > 0, "invalid_field_rows_present"),
                    (len(missing_or_invalid_date_rows) > 0, "missing_or_invalid_date_rows_present"),
                    (len(id_family_conflicts) > 0, "id_family_conflicts_present"),
                    (len(id_label_conflicts) > 0, "id_label_conflicts_present"),
                    (len(id_version_field_conflicts) > 0, "id_version_field_or_verdict_conflicts_present"),
                    (len(family_version_conflicts) > 0, "family_version_field_or_verdict_conflicts_present"),
                    (
                        (not no_usable_positive_samples) and (not meets_statistical_target),
                        "clopper_pearson_upper_bound_exceeds_100x_target",
                    ),
                )
                if cond
            ],
        },
        "statistical_benchmark": {
            "baseline": {
                "detected": BASELINE_DETECTED,
                "total": BASELINE_TOTAL,
                "missed": BASELINE_MISSED,
                "miss_rate": round(BASELINE_MISS_RATE, 8),
                "target_reduction_factor": REDUCTION_FACTOR,
                "target_miss_rate_max": round(TARGET_MISS_RATE, 8),
            },
            "observed_positive_families": {
                "eligible_independent_families": n_pos_families,
                "eligible_positive_unique_observations": eligible_positive_obs_count,
                "excluded_conflicted_positive_families": len(excluded_conflicted_positive_families),
                "detected_families": detected_families,
                "missed_families": missed_families,
                "empirical_family_miss_rate": round(missed_families / n_pos_families, 8) if n_pos_families > 0 else None,
                "one_sided_95_clopper_pearson_upper_bound": round(cp_upper, 8),
                "min_zero_miss_families_required": min_n_zero,
                "positive_observation_verdict_counts": dict(sorted(positive_verdict_row_counts.items())),
                "failed_families": failed_family_details,
            },
        },
        "benign_evaluation": {
            "denominators": {
                "eligible_benign_unique_observations": benign_total,
                "eligible_benign_families": len(eligible_benign_families),
                "decided_benign_unique_observations": benign_decided,
                "raw_benign_rows": sum(1 for r in parsed_rows if r["label"] == "benign"),
                "excluded_conflicted_benign_observations": excluded_conflicted_benign_obs_count,
                "excluded_conflicted_benign_family_versions": len(excluded_conflicted_benign_fv_keys),
            },
            "observation_counts": {
                "safe_tn": benign_safe,
                "false_positive_total": benign_fp_total,
                "false_positive_dangerous": benign_fp_dangerous,
                "false_positive_suspicious": benign_fp_suspicious,
                "unknown": benign_unknown,
                "error": benign_error,
            },
            "family_counts": {
                "false_positive_families": benign_family_fp,
                "unknown_only_families": benign_family_unknown,
            },
            "rates": {
                "false_positive_rate_all_eligible": round(benign_fp_total / benign_total, 8)
                if benign_total > 0
                else None,
                "false_positive_rate_decided": round(benign_fp_total / benign_decided, 8)
                if benign_decided > 0
                else None,
                "unknown_rate": round(benign_unknown / benign_total, 8) if benign_total > 0 else None,
                "error_rate": round(benign_error / benign_total, 8) if benign_total > 0 else None,
                "safe_rate": round(benign_safe / benign_total, 8) if benign_total > 0 else None,
            },
        },
        "sampling_and_representativeness_assumptions": {
            "observed_counts_summary": {
                "raw_input_rows": len(raw_records),
                "parsed_valid_date_rows": len(parsed_rows),
                "unique_observations_after_dedup": len(unique_observations),
                "distinct_families_raw": len(by_family_all),
                "eligible_positive_families": n_pos_families,
                "eligible_positive_unique_observations": eligible_positive_obs_count,
                "eligible_benign_families": len(eligible_benign_families),
                "eligible_benign_unique_observations": benign_total,
            },
            "required_assumptions_for_bound": [
                "Family-cluster independence: each distinct family represents an independent malware/benign origin with no shared hidden campaign or repackaged ancestor.",
                "Prospective post-freeze representativeness: eligible samples (priorExposure=false and detectorFrozenAt < publishedAt < disclosedAt) are drawn without survivorship or selection bias from the target deployment distribution.",
                "Baseline comparability: the 11/18 (7/18 detected) baseline miss rate applies to the same underlying distribution as the evaluated prospective families.",
                "Conservative uncertainty accounting: unknown and error verdicts on malicious samples count as misses, and any single missed sample within a family fails that family.",
            ],
        },
        "hygiene_and_anomalies": {
            "raw_row_count": len(raw_records),
            "unique_observation_count": len(unique_observations),
            "invalid_field_row_count": len(invalid_field_rows),
            "invalid_field_rows": invalid_field_rows,
            "missing_or_invalid_date_row_count": len(missing_or_invalid_date_rows),
            "missing_or_invalid_date_rows": missing_or_invalid_date_rows,
            "exact_duplicate_row_count": len(exact_duplicate_rows),
            "exact_duplicate_rows": exact_duplicate_rows,
            "duplicate_id_groups": duplicate_id_groups,
            "duplicate_family_version_groups": duplicate_family_version_groups,
            "total_conflict_count": total_conflict_count,
            "conflicted_id_count": len(conflicted_ids),
            "conflicted_family_version_count": len(conflicted_family_versions),
            "id_family_conflicts": id_family_conflicts,
            "id_label_conflicts": id_label_conflicts,
            "id_version_field_conflicts": id_version_field_conflicts,
            "family_version_conflicts": family_version_conflicts,
            "excluded_conflicted_positive_families": sorted(excluded_conflicted_positive_families),
            "excluded_conflicted_benign_family_versions": [
                list(k) for k in sorted(excluded_conflicted_benign_fv_keys)
            ],
            "prior_exposure_row_count": prior_exposure_row_count,
            "late_freeze_row_count": late_freeze_row_count,
            "not_pre_disclosure_row_count": not_pre_disclosure_row_count,
            "mixed_prior_exposure_families": mixed_prior_exposure_families,
            "prior_exposure_only_families": prior_exposure_only_families,
            "mixed_temporal_families": mixed_temporal_families,
            "late_freeze_only_families": late_freeze_only_families,
            "post_disclosure_only_families": post_disclosure_only_families,
            "mixed_label_families": mixed_label_families,
            "no_usable_positive_samples": no_usable_positive_samples,
        },
    }


def evaluate_json_text(raw_text: str) -> dict[str, Any]:
    """Parse JSON strictly and run evaluate_boundary."""
    raw_data = parse_strict_json(raw_text)
    return evaluate_boundary(raw_data)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _write_out_exclusively_if_stdin(out_path: Path, content: str, is_stdin: bool) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if is_stdin:
        with out_path.open("x", encoding="utf-8") as f:
            f.write(content)
    else:
        out_path.write_text(content, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify 100x miss-rate reduction statistical boundary and dataset hygiene offline."
    )
    parser.add_argument("input", help="Path to synthetic evaluation JSON array, or '-' for stdin.")
    parser.add_argument("--out", "-o", help="Optional output path for JSON report.")
    args = parser.parse_args(argv)

    is_stdin = args.input == "-"
    out_path = Path(args.out) if args.out else None
    same_file_collision = False

    try:
        if out_path is not None:
            if is_stdin:
                if _stdin_aliases_out_or_existing(out_path):
                    same_file_collision = True
                    raise BoundaryInputError(
                        f"Refusing to overwrite existing or stdin-aliased file with --out ({out_path}).",
                        error_type="output_overwrites_input",
                    )
            else:
                in_path = Path(args.input)
                if _paths_alias_same_file(in_path, out_path):
                    same_file_collision = True
                    raise BoundaryInputError(
                        f"Refusing to overwrite input file with --out ({out_path} aliases {in_path}).",
                        error_type="output_overwrites_input",
                    )

        if is_stdin:
            raw_text = _read_stdin_text()
        else:
            raw_bytes = Path(args.input).read_bytes()
            try:
                raw_text = raw_bytes.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise BoundaryInputError(
                    f"Input file is not valid UTF-8: {exc}",
                    error_type="invalid_utf8",
                ) from exc

        report = evaluate_json_text(raw_text)
    except (OSError, BoundaryInputError) as exc:
        if isinstance(exc, FileExistsError) and is_stdin:
            same_file_collision = True
            err_type = "output_overwrites_input"
            err_msg = f"Refusing to overwrite existing output file when reading stdin ({out_path})."
        else:
            err_type = exc.error_type if isinstance(exc, BoundaryInputError) else "io_error"
            err_msg = str(exc)
        err_payload = {
            "schema_version": "1.3",
            "ok": False,
            "overall_verdict": {
                "passed": False,
                "statistical_target_met": False,
                "clean_hygiene_without_anomalies": False,
                "failure_reasons": [err_type],
            },
            "error_type": err_type,
            "error": err_msg,
        }
        rendered_err = json.dumps(err_payload, ensure_ascii=False, indent=2) + "\n"
        if out_path is not None and not same_file_collision:
            try:
                _write_out_exclusively_if_stdin(out_path, rendered_err, is_stdin)
            except FileExistsError:
                pass
        sys.stderr.write(rendered_err)
        return 2

    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if out_path is not None:
        try:
            _write_out_exclusively_if_stdin(out_path, rendered, is_stdin)
        except FileExistsError:
            err_payload = {
                "schema_version": "1.3",
                "ok": False,
                "overall_verdict": {
                    "passed": False,
                    "statistical_target_met": False,
                    "clean_hygiene_without_anomalies": False,
                    "failure_reasons": ["output_overwrites_input"],
                },
                "error_type": "output_overwrites_input",
                "error": f"Refusing to overwrite existing output file when reading stdin ({out_path}).",
            }
            sys.stderr.write(json.dumps(err_payload, ensure_ascii=False, indent=2) + "\n")
            return 2
    else:
        sys.stdout.write(rendered)

    return 0 if report["overall_verdict"]["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
