#!/usr/bin/env python3
"""Exhaustive offline regression suite for A11 paired.py using only Python stdlib.

Designed to run co-located with A11's paired.py (same directory), or in its own
isolated task directory where it resolves PAIRED_PY_PATH or ../agy-paired/paired.py
without modifying any A11 files.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

LABELS = ("malicious", "benign")
VERDICTS = ("safe", "unknown", "suspicious", "dangerous", "error")
ALERT_VERDICTS = frozenset({"suspicious", "dangerous"})
NON_ALERT_VERDICTS = frozenset({"safe", "unknown", "error"})
COVERAGES = ("complete", "partial", "unavailable")
COV_RANK = {"unavailable": 0, "partial": 1, "complete": 2}
FORBIDDEN_VERDICT_KEYS = frozenset(
    {"verdict", "pass", "passed", "fail", "failed", "status", "conclusion", "decision", "ok"}
)


def resolve_paired_py() -> Path:
    """Locate paired.py preferring co-location in the same directory."""
    env_override = os.environ.get("PAIRED_PY_PATH")
    if env_override:
        candidate = Path(env_override).resolve()
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(f"PAIRED_PY_PATH does not exist: {candidate}")

    colocated = Path(__file__).resolve().with_name("paired.py")
    if colocated.is_file():
        return colocated

    sibling = Path(__file__).resolve().parent.parent / "agy-paired" / "paired.py"
    if sibling.is_file():
        return sibling

    raise FileNotFoundError(
        f"Cannot find paired.py in {colocated.parent} or {sibling.parent}"
    )


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run_paired_cli(
    paired_py: Path,
    input_arg: str | Path,
    *,
    stdin_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, str(paired_py), str(input_arg)],
        input=stdin_bytes,
        capture_output=True,
        check=False,
    )


def independent_oracle(rows: list[dict[str, str]]) -> dict[str, Any]:
    """Independent reference implementation derived solely from spec rules."""

    def summarize(label: str) -> dict[str, Any]:
        subset = [r for r in rows if r["label"] == label]
        v5 = {b: {c: 0 for c in VERDICTS} for b in VERDICTS}
        c3 = {b: {c: 0 for c in COVERAGES} for b in COVERAGES}
        b_v = {v: 0 for v in VERDICTS}
        c_v = {v: 0 for v in VERDICTS}
        b_c = {cov: 0 for cov in COVERAGES}
        c_c = {cov: 0 for cov in COVERAGES}

        base_alerts = 0
        cand_alerts = 0
        non_alert_to_alert = 0
        alert_to_non_alert = 0
        alert_to_alert = 0
        non_alert_to_non_alert = 0

        upgraded = 0
        unchanged = 0
        degraded = 0
        complete_to_non = 0
        non_to_complete = 0

        for r in subset:
            b, c = r["base"], r["candidate"]
            bc, cc = r["baseCoverage"], r["candidateCoverage"]
            v5[b][c] += 1
            c3[bc][cc] += 1
            b_v[b] += 1
            c_v[c] += 1
            b_c[bc] += 1
            c_c[cc] += 1

            ba = b in ALERT_VERDICTS
            ca = c in ALERT_VERDICTS
            if ba:
                base_alerts += 1
            if ca:
                cand_alerts += 1
            if not ba and ca:
                non_alert_to_alert += 1
            elif ba and not ca:
                alert_to_non_alert += 1
            elif ba and ca:
                alert_to_alert += 1
            else:
                non_alert_to_non_alert += 1

            if COV_RANK[cc] > COV_RANK[bc]:
                upgraded += 1
            elif COV_RANK[cc] < COV_RANK[bc]:
                degraded += 1
            else:
                unchanged += 1

            if bc == "complete" and cc != "complete":
                complete_to_non += 1
            elif bc != "complete" and cc == "complete":
                non_to_complete += 1

        def breakdown(counts: dict[str, int]) -> dict[str, int]:
            if label == "malicious":
                det = counts["suspicious"] + counts["dangerous"]
                undet = counts["safe"] + counts["unknown"] + counts["error"]
                return {
                    "detected_total": det,
                    "undetected_total": undet,
                    "safe": counts["safe"],
                    "unknown_counted_undetected": counts["unknown"],
                    "error_counted_undetected": counts["error"],
                    "suspicious": counts["suspicious"],
                    "dangerous": counts["dangerous"],
                }
            return {
                "safe": counts["safe"],
                "alert_false_positive_total": counts["suspicious"] + counts["dangerous"],
                "suspicious": counts["suspicious"],
                "dangerous": counts["dangerous"],
                "unknown": counts["unknown"],
                "error": counts["error"],
            }

        return {
            "total": len(subset),
            "verdict_transition_5x5": v5,
            "base_verdict_counts": b_v,
            "candidate_verdict_counts": c_v,
            "base_outcome_breakdown": breakdown(b_v),
            "candidate_outcome_breakdown": breakdown(c_v),
            "alert_changes": {
                "base_alerts": base_alerts,
                "candidate_alerts": cand_alerts,
                "net_alert_delta": cand_alerts - base_alerts,
                "non_alert_to_alert": non_alert_to_alert,
                "alert_to_non_alert": alert_to_non_alert,
                "alert_to_alert": alert_to_alert,
                "non_alert_to_non_alert": non_alert_to_non_alert,
            },
            "coverage": {
                "base_counts": b_c,
                "candidate_counts": c_c,
                "transition_3x3": c3,
                "upgraded": upgraded,
                "unchanged": unchanged,
                "degraded": degraded,
                "complete_to_non_complete": complete_to_non,
                "non_complete_to_complete": non_to_complete,
            },
        }

    return {
        "schema_version": "1.0",
        "total_records": len(rows),
        "by_label": {
            "malicious": summarize("malicious"),
            "benign": summarize("benign"),
        },
        "flagged_ids": {
            "malicious_alert_to_non_alert": sorted(
                r["id"]
                for r in rows
                if r["label"] == "malicious"
                and r["base"] in ALERT_VERDICTS
                and r["candidate"] in NON_ALERT_VERDICTS
            ),
            "benign_non_alert_to_alert": sorted(
                r["id"]
                for r in rows
                if r["label"] == "benign"
                and r["base"] in NON_ALERT_VERDICTS
                and r["candidate"] in ALERT_VERDICTS
            ),
            "benign_safe_to_unknown_or_error": sorted(
                r["id"]
                for r in rows
                if r["label"] == "benign"
                and r["base"] == "safe"
                and r["candidate"] in ("unknown", "error")
            ),
            "any_complete_to_non_complete": sorted(
                r["id"]
                for r in rows
                if r["baseCoverage"] == "complete" and r["candidateCoverage"] != "complete"
            ),
        },
    }


def build_450_combinations() -> list[dict[str, str]]:
    """Generate all 2 x 5 x 5 x 3 x 3 = 450 synthetic paired combinations."""
    rows: list[dict[str, str]] = []
    for idx, (label, base, cand, bc, cc) in enumerate(
        itertools.product(LABELS, VERDICTS, VERDICTS, COVERAGES, COVERAGES)
    ):
        rows.append(
            {
                "id": f"combo-{idx:03d}-{label[0]}-{base}-{cand}-{bc}-{cc}",
                "label": label,
                "base": base,
                "candidate": cand,
                "baseCoverage": bc,
                "candidateCoverage": cc,
            }
        )
    assert len(rows) == 450
    return rows


def assert_no_verdict_keys(obj: Any) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k.lower() in FORBIDDEN_VERDICT_KEYS:
                raise AssertionError(f"Unexpected pass/fail verdict key found: {k!r}")
            assert_no_verdict_keys(v)
    elif isinstance(obj, list):
        for item in obj:
            assert_no_verdict_keys(item)


class PairedExhaustiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.paired_py = resolve_paired_py()

    def _run_ok(self, rows: list[dict[str, str]], *, use_bom: bool = False) -> dict[str, Any]:
        payload = "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n"
        encoding = "utf-8-sig" if use_bom else "utf-8"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            # Run paired.py in a co-located staging directory so same-dir behavior is also verified.
            staged_paired = tmp_path / "paired.py"
            staged_paired.write_bytes(self.paired_py.read_bytes())
            jsonl_path = tmp_path / "input.jsonl"
            jsonl_path.write_bytes(payload.encode(encoding))
            proc = run_paired_cli(staged_paired, jsonl_path)
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"Expected exit 0, got {proc.returncode}, stderr={proc.stderr.decode('utf-8', 'replace')}",
            )
            self.assertEqual(proc.stderr, b"")
            return json.loads(proc.stdout.decode("utf-8"))

    def _run_expect_exit2(
        self,
        raw_bytes: bytes | None,
        *,
        use_stdin: bool = False,
        missing_path: bool = False,
    ) -> dict[str, Any]:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            staged_paired = tmp_path / "paired.py"
            staged_paired.write_bytes(self.paired_py.read_bytes())
            if missing_path:
                proc = run_paired_cli(staged_paired, tmp_path / "does_not_exist.jsonl")
            elif use_stdin:
                proc = run_paired_cli(staged_paired, "-", stdin_bytes=raw_bytes)
            else:
                assert raw_bytes is not None
                jsonl_path = tmp_path / "bad.jsonl"
                jsonl_path.write_bytes(raw_bytes)
                proc = run_paired_cli(staged_paired, jsonl_path)
            self.assertEqual(
                proc.returncode,
                2,
                msg=f"Expected exit 2, got {proc.returncode}, stdout={proc.stdout!r}, stderr={proc.stderr!r}",
            )
            self.assertEqual(proc.stdout, b"")
            err = json.loads(proc.stderr.decode("utf-8"))
            self.assertIn("error_type", err)
            self.assertIn("error", err)
            return err

    def test_exhaustive_450_combinations_and_reverse_order(self) -> None:
        rows = build_450_combinations()
        expected = independent_oracle(rows)

        forward_report = self._run_ok(rows)
        reverse_report = self._run_ok(list(reversed(rows)))

        assert_no_verdict_keys(forward_report)
        self.assertEqual(forward_report, expected)
        self.assertEqual(reverse_report, forward_report)

        # Explicit sanity checks on 450 exhaustive invariants
        self.assertEqual(forward_report["total_records"], 450)
        for label in LABELS:
            cls_rep = forward_report["by_label"][label]
            self.assertEqual(cls_rep["total"], 225)
            for b in VERDICTS:
                self.assertEqual(cls_rep["base_verdict_counts"][b], 45)
                self.assertEqual(cls_rep["candidate_verdict_counts"][b], 45)
                for c in VERDICTS:
                    self.assertEqual(cls_rep["verdict_transition_5x5"][b][c], 9)
            for bc in COVERAGES:
                self.assertEqual(cls_rep["coverage"]["base_counts"][bc], 75)
                self.assertEqual(cls_rep["coverage"]["candidate_counts"][bc], 75)
                for cc in COVERAGES:
                    self.assertEqual(cls_rep["coverage"]["transition_3x3"][bc][cc], 25)
            self.assertEqual(cls_rep["alert_changes"]["base_alerts"], 90)
            self.assertEqual(cls_rep["alert_changes"]["candidate_alerts"], 90)
            self.assertEqual(cls_rep["alert_changes"]["net_alert_delta"], 0)
            self.assertEqual(cls_rep["alert_changes"]["non_alert_to_alert"], 54)
            self.assertEqual(cls_rep["alert_changes"]["alert_to_non_alert"], 54)
            self.assertEqual(cls_rep["alert_changes"]["alert_to_alert"], 36)
            self.assertEqual(cls_rep["alert_changes"]["non_alert_to_non_alert"], 81)
            self.assertEqual(cls_rep["coverage"]["upgraded"], 75)
            self.assertEqual(cls_rep["coverage"]["unchanged"], 75)
            self.assertEqual(cls_rep["coverage"]["degraded"], 75)
            self.assertEqual(cls_rep["coverage"]["complete_to_non_complete"], 50)
            self.assertEqual(cls_rep["coverage"]["non_complete_to_complete"], 50)

        self.assertEqual(len(forward_report["flagged_ids"]["malicious_alert_to_non_alert"]), 54)
        self.assertEqual(len(forward_report["flagged_ids"]["benign_non_alert_to_alert"]), 54)
        self.assertEqual(len(forward_report["flagged_ids"]["benign_safe_to_unknown_or_error"]), 18)
        self.assertEqual(len(forward_report["flagged_ids"]["any_complete_to_non_complete"]), 100)

    def test_empty_classes_skewed_net_deltas_and_non_ascii_ids(self) -> None:
        # Case A: malicious-only (empty benign class), positive net_alert_delta, non-ASCII IDs
        mal_only = [
            {
                "id": "样本-α-01",
                "label": "malicious",
                "base": "safe",
                "candidate": "dangerous",
                "baseCoverage": "partial",
                "candidateCoverage": "complete",
            },
            {
                "id": "тест-é-🔥-02",
                "label": "malicious",
                "base": "suspicious",
                "candidate": "unknown",
                "baseCoverage": "complete",
                "candidateCoverage": "partial",
            },
            {
                "id": "ケース-ß-03",
                "label": "malicious",
                "base": "error",
                "candidate": "suspicious",
                "baseCoverage": "unavailable",
                "candidateCoverage": "partial",
            },
        ]
        rep_mal = self._run_ok(mal_only, use_bom=True)
        self.assertEqual(rep_mal, independent_oracle(mal_only))
        self.assertEqual(self._run_ok(list(reversed(mal_only))), rep_mal)
        self.assertEqual(rep_mal["by_label"]["malicious"]["total"], 3)
        self.assertEqual(rep_mal["by_label"]["malicious"]["alert_changes"]["net_alert_delta"], 1)
        self.assertEqual(rep_mal["by_label"]["benign"]["total"], 0)
        self.assertEqual(rep_mal["by_label"]["benign"]["alert_changes"]["net_alert_delta"], 0)
        self.assertEqual(rep_mal["flagged_ids"]["malicious_alert_to_non_alert"], ["тест-é-🔥-02"])
        self.assertEqual(rep_mal["flagged_ids"]["benign_non_alert_to_alert"], [])
        self.assertEqual(rep_mal["flagged_ids"]["benign_safe_to_unknown_or_error"], [])
        self.assertEqual(rep_mal["flagged_ids"]["any_complete_to_non_complete"], ["тест-é-🔥-02"])

        # Case B: benign-only (empty malicious class), negative & positive transitions, non-ASCII sorting
        ben_only = [
            {
                "id": "良性-Ω-03",
                "label": "benign",
                "base": "safe",
                "candidate": "unknown",
                "baseCoverage": "complete",
                "candidateCoverage": "unavailable",
            },
            {
                "id": "良性-α-01",
                "label": "benign",
                "base": "safe",
                "candidate": "error",
                "baseCoverage": "partial",
                "candidateCoverage": "partial",
            },
            {
                "id": "良性-β-02",
                "label": "benign",
                "base": "dangerous",
                "candidate": "safe",
                "baseCoverage": "complete",
                "candidateCoverage": "complete",
            },
            {
                "id": "良性-γ-04",
                "label": "benign",
                "base": "unknown",
                "candidate": "suspicious",
                "baseCoverage": "complete",
                "candidateCoverage": "partial",
            },
        ]
        rep_ben = self._run_ok(ben_only)
        self.assertEqual(rep_ben, independent_oracle(ben_only))
        self.assertEqual(self._run_ok(list(reversed(ben_only))), rep_ben)
        self.assertEqual(rep_ben["by_label"]["malicious"]["total"], 0)
        self.assertEqual(rep_ben["by_label"]["benign"]["total"], 4)
        self.assertEqual(rep_ben["by_label"]["benign"]["alert_changes"]["net_alert_delta"], 0)
        self.assertEqual(
            rep_ben["flagged_ids"]["benign_safe_to_unknown_or_error"],
            ["良性-Ω-03", "良性-α-01"],
        )
        self.assertEqual(rep_ben["flagged_ids"]["benign_non_alert_to_alert"], ["良性-γ-04"])
        self.assertEqual(
            rep_ben["flagged_ids"]["any_complete_to_non_complete"],
            ["良性-Ω-03", "良性-γ-04"],
        )

    def test_duplicate_keys_and_invalid_inputs_exit_2(self) -> None:
        valid = {
            "id": "ok-1",
            "label": "malicious",
            "base": "safe",
            "candidate": "dangerous",
            "baseCoverage": "complete",
            "candidateCoverage": "complete",
        }
        valid_line = json.dumps(valid)

        # Duplicate JSON keys (same key repeated on one row)
        dup_key_cases = [
            b'{"id":"a","id":"b","label":"malicious","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete"}\n',
            b'{"id":"a","label":"benign","base":"safe","candidate":"safe","candidate":"dangerous","baseCoverage":"complete","candidateCoverage":"complete"}\n',
            b'{"id":"a","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete","meta":1,"meta":2}\n',
        ]
        for raw in dup_key_cases:
            err = self._run_expect_exit2(raw)
            self.assertEqual(err["error_type"], "duplicate_json_key")

        # Empty / whitespace / blank-line inputs
        for raw, expected_err in [
            (b"", "empty_input"),
            (b"   \n\t\r\n", "empty_input"),
            ((valid_line + "\n\n" + valid_line.replace("ok-1", "ok-2") + "\n").encode("utf-8"), "blank_line"),
        ]:
            err = self._run_expect_exit2(raw)
            self.assertEqual(err["error_type"], expected_err)

        # Syntax, row type, non-finite constants, UTF-8, missing file
        for raw, expected_err in [
            (b"{not-json}\n", "json_decode_error"),
            (b'["array-row"]\n', "invalid_row_type"),
            (b"null\n", "invalid_row_type"),
            (
                b'{"id":"a","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete","score":NaN}\n',
                "invalid_json_constant",
            ),
            (
                b'{"id":"a","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete","score":Infinity}\n',
                "invalid_json_constant",
            ),
            (b"\xff\xfe\xfd\n", "invalid_utf8"),
        ]:
            err = self._run_expect_exit2(raw)
            self.assertEqual(err["error_type"], expected_err)

        self.assertEqual(self._run_expect_exit2(b"\xff\xfe\n", use_stdin=True)["error_type"], "invalid_utf8")
        self.assertEqual(self._run_expect_exit2(None, missing_path=True)["error_type"], "io_error")

        # Missing each required field one by one
        for field in ("id", "label", "base", "candidate", "baseCoverage", "candidateCoverage"):
            row = dict(valid)
            del row[field]
            err = self._run_expect_exit2((json.dumps(row) + "\n").encode("utf-8"))
            self.assertEqual(err["error_type"], "missing_fields")

        # Invalid field values
        invalid_value_cases = [
            ({**valid, "id": ""}, "invalid_id"),
            ({**valid, "id": "   \t  "}, "invalid_id"),
            ({**valid, "id": 123}, "invalid_id"),
            ({**valid, "label": "other"}, "invalid_label"),
            ({**valid, "label": "MALICIOUS"}, "invalid_label"),
            ({**valid, "base": "warning"}, "invalid_verdict"),
            ({**valid, "candidate": "SAFE"}, "invalid_verdict"),
            ({**valid, "baseCoverage": "full"}, "invalid_coverage"),
            ({**valid, "candidateCoverage": None}, "invalid_coverage"),
        ]
        for bad_row, expected_err in invalid_value_cases:
            err = self._run_expect_exit2((json.dumps(bad_row) + "\n").encode("utf-8"))
            self.assertEqual(err["error_type"], expected_err)

        # Duplicate IDs across lines (exact and stripped collision)
        dup_id_exact = "\n".join(
            [json.dumps(valid), json.dumps({**valid, "base": "dangerous"})]
        ).encode("utf-8")
        self.assertEqual(self._run_expect_exit2(dup_id_exact)["error_type"], "duplicate_id")

        dup_id_stripped = "\n".join(
            [json.dumps(valid), json.dumps({**valid, "id": " ok-1 "})]
        ).encode("utf-8")
        self.assertEqual(self._run_expect_exit2(dup_id_stripped)["error_type"], "duplicate_id")


if __name__ == "__main__":
    unittest.main()
