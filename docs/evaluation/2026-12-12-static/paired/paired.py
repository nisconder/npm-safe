#!/usr/bin/env python3
"""Independent offline paired static regression scorer using only Python stdlib.

Revision A11R1:
- Emits explicit UTF-8 JSON to stdout.buffer / stderr.buffer so non-ASCII IDs and
  error messages never depend on Windows console code pages (e.g. GBK / cp936).
- Splits JSONL strictly on LF / CRLF rather than str.splitlines(), preserving valid
  in-string Unicode characters such as U+2028 and U+2029 on the same record line.
- Structurally rejects invalid UTF-8 bytes and unpaired UTF-16 surrogates (raw or
  decoded from \\uD800..\\uDFFF escapes) with exit code 2.

Usage:
    python paired.py INPUT.jsonl
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

LABELS = ("malicious", "benign")
VERDICTS = ("safe", "unknown", "suspicious", "dangerous", "error")
ALERT_VERDICTS = frozenset({"suspicious", "dangerous"})
NON_ALERT_VERDICTS = frozenset({"safe", "unknown", "error"})
COVERAGES = ("complete", "partial", "unavailable")
REQUIRED_FIELDS = ("id", "label", "base", "candidate", "baseCoverage", "candidateCoverage")


class PairedInputError(ValueError):
    """Raised when input JSONL syntax, keys, encoding, or uniqueness validation fails."""

    def __init__(self, message: str, error_type: str = "invalid_input") -> None:
        self.error_type = error_type
        super().__init__(message)


def _contains_surrogate(text: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in text)


def _validate_no_surrogates(value: Any, line_no: int) -> None:
    if isinstance(value, str):
        if _contains_surrogate(value):
            raise PairedInputError(
                f"Line {line_no}: unpaired UTF-16 surrogate in JSON string is forbidden.",
                error_type="unpaired_surrogate",
            )
    elif isinstance(value, list):
        for item in value:
            _validate_no_surrogates(item, line_no)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and _contains_surrogate(key):
                raise PairedInputError(
                    f"Line {line_no}: unpaired UTF-16 surrogate in JSON key is forbidden.",
                    error_type="unpaired_surrogate",
                )
            _validate_no_surrogates(item, line_no)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise PairedInputError(
                f"Duplicate JSON object key {key!r} is forbidden.",
                error_type="duplicate_json_key",
            )
        obj[key] = value
    return obj


def _reject_non_finite_constant(constant: str) -> Any:
    raise PairedInputError(
        f"Non-standard JSON constant {constant!r} is forbidden.",
        error_type="invalid_json_constant",
    )


def _split_jsonl_lines(raw_text: str) -> list[str]:
    """Split JSONL strictly by CRLF/LF without breaking on U+2028 or U+2029."""
    normalized = raw_text.replace("\r\n", "\n")
    lines = normalized.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def parse_jsonl_records(raw_text: str) -> list[dict[str, Any]]:
    """Parse strict JSONL text and validate every row, encoding, and ID uniqueness."""
    if _contains_surrogate(raw_text):
        raise PairedInputError(
            "Input text contains unpaired UTF-16 surrogate code point.",
            error_type="unpaired_surrogate",
        )

    if not raw_text or not raw_text.strip():
        raise PairedInputError("Input JSONL is empty.", error_type="empty_input")

    lines = _split_jsonl_lines(raw_text)
    records: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for line_no, raw_line in enumerate(lines, start=1):
        if not raw_line.strip():
            raise PairedInputError(
                f"Blank line at line {line_no} is not allowed.",
                error_type="blank_line",
            )
        try:
            obj = json.loads(
                raw_line,
                object_pairs_hook=_reject_duplicate_keys,
                parse_constant=_reject_non_finite_constant,
            )
        except json.JSONDecodeError as exc:
            raise PairedInputError(
                f"Invalid JSON on line {line_no}: {exc}",
                error_type="json_decode_error",
            ) from exc

        _validate_no_surrogates(obj, line_no)

        if not isinstance(obj, dict):
            raise PairedInputError(
                f"Line {line_no}: JSON value must be an object.",
                error_type="invalid_row_type",
            )

        missing = [field for field in REQUIRED_FIELDS if field not in obj]
        if missing:
            raise PairedInputError(
                f"Line {line_no}: missing required fields: {', '.join(missing)}.",
                error_type="missing_fields",
            )

        raw_id = obj["id"]
        if not isinstance(raw_id, str) or not raw_id.strip():
            raise PairedInputError(
                f"Line {line_no}: id must be a non-empty string.",
                error_type="invalid_id",
            )
        rec_id = raw_id.strip()
        if rec_id in seen_ids:
            raise PairedInputError(
                f"Line {line_no}: duplicate id {rec_id!r}.",
                error_type="duplicate_id",
            )
        seen_ids.add(rec_id)

        label = obj["label"]
        if not isinstance(label, str) or label not in LABELS:
            raise PairedInputError(
                f"Line {line_no}: label must be one of {LABELS}, got {label!r}.",
                error_type="invalid_label",
            )

        base = obj["base"]
        if not isinstance(base, str) or base not in VERDICTS:
            raise PairedInputError(
                f"Line {line_no}: base must be one of {VERDICTS}, got {base!r}.",
                error_type="invalid_verdict",
            )

        candidate = obj["candidate"]
        if not isinstance(candidate, str) or candidate not in VERDICTS:
            raise PairedInputError(
                f"Line {line_no}: candidate must be one of {VERDICTS}, got {candidate!r}.",
                error_type="invalid_verdict",
            )

        base_cov = obj["baseCoverage"]
        if not isinstance(base_cov, str) or base_cov not in COVERAGES:
            raise PairedInputError(
                f"Line {line_no}: baseCoverage must be one of {COVERAGES}, got {base_cov!r}.",
                error_type="invalid_coverage",
            )

        cand_cov = obj["candidateCoverage"]
        if not isinstance(cand_cov, str) or cand_cov not in COVERAGES:
            raise PairedInputError(
                f"Line {line_no}: candidateCoverage must be one of {COVERAGES}, got {cand_cov!r}.",
                error_type="invalid_coverage",
            )

        records.append(
            {
                "id": rec_id,
                "label": label,
                "base": base,
                "candidate": candidate,
                "baseCoverage": base_cov,
                "candidateCoverage": cand_cov,
            }
        )

    if not records:
        raise PairedInputError("Input JSONL contains zero records.", error_type="empty_input")
    return records


def _empty_5x5() -> dict[str, dict[str, int]]:
    return {b: {c: 0 for c in VERDICTS} for b in VERDICTS}


def _empty_3x3() -> dict[str, dict[str, int]]:
    return {b: {c: 0 for c in COVERAGES} for b in COVERAGES}


def _summarize_class(rows: list[dict[str, Any]], label: str) -> dict[str, Any]:
    verdict_matrix = _empty_5x5()
    coverage_matrix = _empty_3x3()

    base_verdict_counts = {v: 0 for v in VERDICTS}
    cand_verdict_counts = {v: 0 for v in VERDICTS}
    base_cov_counts = {c: 0 for c in COVERAGES}
    cand_cov_counts = {c: 0 for c in COVERAGES}

    base_alerts = 0
    cand_alerts = 0
    gained_alerts = 0
    lost_alerts = 0
    unchanged_alerts = 0
    unchanged_non_alerts = 0

    cov_rank = {"unavailable": 0, "partial": 1, "complete": 2}
    cov_upgraded = 0
    cov_unchanged = 0
    cov_degraded = 0
    complete_to_non_complete = 0
    non_complete_to_complete = 0

    for row in rows:
        b = row["base"]
        c = row["candidate"]
        bc = row["baseCoverage"]
        cc = row["candidateCoverage"]

        verdict_matrix[b][c] += 1
        coverage_matrix[bc][cc] += 1

        base_verdict_counts[b] += 1
        cand_verdict_counts[c] += 1
        base_cov_counts[bc] += 1
        cand_cov_counts[cc] += 1

        b_alert = b in ALERT_VERDICTS
        c_alert = c in ALERT_VERDICTS
        if b_alert:
            base_alerts += 1
        if c_alert:
            cand_alerts += 1
        if not b_alert and c_alert:
            gained_alerts += 1
        elif b_alert and not c_alert:
            lost_alerts += 1
        elif b_alert and c_alert:
            unchanged_alerts += 1
        else:
            unchanged_non_alerts += 1

        if cov_rank[cc] > cov_rank[bc]:
            cov_upgraded += 1
        elif cov_rank[cc] < cov_rank[bc]:
            cov_degraded += 1
        else:
            cov_unchanged += 1

        if bc == "complete" and cc != "complete":
            complete_to_non_complete += 1
        elif bc != "complete" and cc == "complete":
            non_complete_to_complete += 1

    total = len(rows)

    def _side_breakdown(counts: dict[str, int]) -> dict[str, int]:
        if label == "malicious":
            detected = counts["suspicious"] + counts["dangerous"]
            undetected = counts["safe"] + counts["unknown"] + counts["error"]
            return {
                "detected_total": detected,
                "undetected_total": undetected,
                "safe": counts["safe"],
                "unknown_counted_undetected": counts["unknown"],
                "error_counted_undetected": counts["error"],
                "suspicious": counts["suspicious"],
                "dangerous": counts["dangerous"],
            }
        fp_alerts = counts["suspicious"] + counts["dangerous"]
        return {
            "safe": counts["safe"],
            "alert_false_positive_total": fp_alerts,
            "suspicious": counts["suspicious"],
            "dangerous": counts["dangerous"],
            "unknown": counts["unknown"],
            "error": counts["error"],
        }

    return {
        "total": total,
        "verdict_transition_5x5": verdict_matrix,
        "base_verdict_counts": base_verdict_counts,
        "candidate_verdict_counts": cand_verdict_counts,
        "base_outcome_breakdown": _side_breakdown(base_verdict_counts),
        "candidate_outcome_breakdown": _side_breakdown(cand_verdict_counts),
        "alert_changes": {
            "base_alerts": base_alerts,
            "candidate_alerts": cand_alerts,
            "net_alert_delta": cand_alerts - base_alerts,
            "non_alert_to_alert": gained_alerts,
            "alert_to_non_alert": lost_alerts,
            "alert_to_alert": unchanged_alerts,
            "non_alert_to_non_alert": unchanged_non_alerts,
        },
        "coverage": {
            "base_counts": base_cov_counts,
            "candidate_counts": cand_cov_counts,
            "transition_3x3": coverage_matrix,
            "upgraded": cov_upgraded,
            "unchanged": cov_unchanged,
            "degraded": cov_degraded,
            "complete_to_non_complete": complete_to_non_complete,
            "non_complete_to_complete": non_complete_to_complete,
        },
    }


def score_paired_records(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute paired static regression statistics for validated records."""
    mal_rows = [r for r in records if r["label"] == "malicious"]
    ben_rows = [r for r in records if r["label"] == "benign"]

    mal_alert_to_non_alert_ids = sorted(
        r["id"] for r in mal_rows if r["base"] in ALERT_VERDICTS and r["candidate"] in NON_ALERT_VERDICTS
    )
    ben_non_alert_to_alert_ids = sorted(
        r["id"] for r in ben_rows if r["base"] in NON_ALERT_VERDICTS and r["candidate"] in ALERT_VERDICTS
    )
    ben_safe_to_unknown_or_error_ids = sorted(
        r["id"] for r in ben_rows if r["base"] == "safe" and r["candidate"] in ("unknown", "error")
    )
    any_complete_to_non_complete_ids = sorted(
        r["id"] for r in records if r["baseCoverage"] == "complete" and r["candidateCoverage"] != "complete"
    )

    return {
        "schema_version": "1.0",
        "total_records": len(records),
        "by_label": {
            "malicious": _summarize_class(mal_rows, "malicious"),
            "benign": _summarize_class(ben_rows, "benign"),
        },
        "flagged_ids": {
            "malicious_alert_to_non_alert": mal_alert_to_non_alert_ids,
            "benign_non_alert_to_alert": ben_non_alert_to_alert_ids,
            "benign_safe_to_unknown_or_error": ben_safe_to_unknown_or_error_ids,
            "any_complete_to_non_complete": any_complete_to_non_complete_ids,
        },
    }


def _read_input_text(input_arg: str) -> str:
    if input_arg == "-":
        buffer = getattr(sys.stdin, "buffer", None)
        if buffer is not None:
            raw_bytes = buffer.read()
            try:
                return raw_bytes.decode("utf-8-sig")
            except UnicodeDecodeError as exc:
                raise PairedInputError(f"Standard input is not valid UTF-8: {exc}", error_type="invalid_utf8") from exc
        return sys.stdin.read()

    raw_bytes = Path(input_arg).read_bytes()
    try:
        return raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise PairedInputError(f"Input file is not valid UTF-8: {exc}", error_type="invalid_utf8") from exc


def _write_utf8_json(stream: Any, payload: dict[str, Any]) -> None:
    """Write UTF-8 JSON bytes directly to stream.buffer to bypass code-page limits."""
    serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    encoded = serialized.encode("utf-8", errors="backslashreplace")
    buffer = getattr(stream, "buffer", None)
    if buffer is not None:
        stream.flush()
        buffer.write(encoded)
        buffer.flush()
        return
    stream.write(serialized)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Offline paired static regression scorer for JSONL evaluation records."
    )
    parser.add_argument("input", help="Path to INPUT.jsonl (or '-' for stdin).")
    args = parser.parse_args(argv)

    try:
        raw_text = _read_input_text(args.input)
        records = parse_jsonl_records(raw_text)
        report = score_paired_records(records)
    except (OSError, PairedInputError) as exc:
        err_type = exc.error_type if isinstance(exc, PairedInputError) else "io_error"
        err_payload = {"error_type": err_type, "error": str(exc)}
        _write_utf8_json(sys.stderr, err_payload)
        return 2

    _write_utf8_json(sys.stdout, report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
