#!/usr/bin/env python3
"""Synthetic unit and CLI tests for paired.py using only Python stdlib."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import paired  # noqa: E402


def row(
    rec_id: str,
    label: str,
    base: str,
    candidate: str,
    base_cov: str = "complete",
    cand_cov: str = "complete",
) -> dict[str, str]:
    return {
        "id": rec_id,
        "label": label,
        "base": base,
        "candidate": candidate,
        "baseCoverage": base_cov,
        "candidateCoverage": cand_cov,
    }


class PairedScorerTests(unittest.TestCase):
    def test_hand_calculated_matrices_denominators_and_flagged_ids(self) -> None:
        rows = [
            # Malicious (6 records):
            # m1: dangerous -> dangerous, complete -> complete (alert unchanged)
            row("m1", "malicious", "dangerous", "dangerous", "complete", "complete"),
            # m2: suspicious -> safe, complete -> partial (alert->non-alert AND complete->non-complete!)
            row("m2", "malicious", "suspicious", "safe", "complete", "partial"),
            # m3: dangerous -> unknown, complete -> unavailable (alert->non-alert, unknown=undetected, complete->non-complete!)
            row("m3", "malicious", "dangerous", "unknown", "complete", "unavailable"),
            # m4: suspicious -> error, partial -> partial (alert->non-alert, error=undetected)
            row("m4", "malicious", "suspicious", "error", "partial", "partial"),
            # m5: safe -> suspicious, unavailable -> complete (non-alert->alert, cov upgraded)
            row("m5", "malicious", "safe", "suspicious", "unavailable", "complete"),
            # m6: unknown -> error, partial -> unavailable (non-alert->non-alert, cov degraded)
            row("m6", "malicious", "unknown", "error", "partial", "unavailable"),
            # Benign (7 records):
            # b1: safe -> safe, complete -> complete
            row("b1", "benign", "safe", "safe", "complete", "complete"),
            # b2: safe -> suspicious, complete -> complete (non-alert->alert)
            row("b2", "benign", "safe", "suspicious", "complete", "complete"),
            # b3: unknown -> dangerous, partial -> complete (non-alert->alert, cov upgraded)
            row("b3", "benign", "unknown", "dangerous", "partial", "complete"),
            # b4: error -> safe, unavailable -> partial (cov upgraded)
            row("b4", "benign", "error", "safe", "unavailable", "partial"),
            # b5: safe -> unknown, complete -> partial (safe->unknown AND complete->non-complete!)
            row("b5", "benign", "safe", "unknown", "complete", "partial"),
            # b6: safe -> error, partial -> partial (safe->error)
            row("b6", "benign", "safe", "error", "partial", "partial"),
            # b7: dangerous -> safe, complete -> complete (alert->non-alert)
            row("b7", "benign", "dangerous", "safe", "complete", "complete"),
        ]

        script = Path(__file__).resolve().parent / "paired.py"
        with tempfile.TemporaryDirectory() as tmpdir:
            in_path = Path(tmpdir) / "sample.jsonl"
            in_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(script), str(in_path)],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        report = json.loads(proc.stdout)

        # No fixed pass/fail conclusion
        self.assertNotIn("passed", report)
        self.assertNotIn("overall_verdict", report)
        self.assertEqual(report["total_records"], 13)

        mal = report["by_label"]["malicious"]
        self.assertEqual(mal["total"], 6)
        self.assertEqual(mal["verdict_transition_5x5"]["dangerous"]["dangerous"], 1)
        self.assertEqual(mal["verdict_transition_5x5"]["suspicious"]["safe"], 1)
        self.assertEqual(mal["verdict_transition_5x5"]["dangerous"]["unknown"], 1)
        self.assertEqual(mal["verdict_transition_5x5"]["suspicious"]["error"], 1)
        self.assertEqual(mal["verdict_transition_5x5"]["safe"]["suspicious"], 1)
        self.assertEqual(mal["verdict_transition_5x5"]["unknown"]["error"], 1)
        # Sum of all 25 cells == 6
        self.assertEqual(sum(sum(v.values()) for v in mal["verdict_transition_5x5"].values()), 6)

        # Malicious base: detected=4 (m1,m2,m3,m4), undetected=2 (m5 safe, m6 unknown)
        self.assertEqual(mal["base_outcome_breakdown"]["detected_total"], 4)
        self.assertEqual(mal["base_outcome_breakdown"]["undetected_total"], 2)
        # Malicious candidate: detected=2 (m1,m5), undetected=4 (m2 safe, m3 unknown, m4 error, m6 error)
        self.assertEqual(mal["candidate_outcome_breakdown"]["detected_total"], 2)
        self.assertEqual(mal["candidate_outcome_breakdown"]["undetected_total"], 4)
        self.assertEqual(mal["candidate_outcome_breakdown"]["unknown_counted_undetected"], 1)
        self.assertEqual(mal["candidate_outcome_breakdown"]["error_counted_undetected"], 2)
        self.assertEqual(
            mal["alert_changes"],
            {
                "base_alerts": 4,
                "candidate_alerts": 2,
                "net_alert_delta": -2,
                "non_alert_to_alert": 1,
                "alert_to_non_alert": 3,
                "alert_to_alert": 1,
                "non_alert_to_non_alert": 1,
            },
        )
        self.assertEqual(mal["coverage"]["transition_3x3"]["complete"]["complete"], 1)
        self.assertEqual(mal["coverage"]["transition_3x3"]["complete"]["partial"], 1)
        self.assertEqual(mal["coverage"]["transition_3x3"]["complete"]["unavailable"], 1)
        self.assertEqual(mal["coverage"]["transition_3x3"]["unavailable"]["complete"], 1)
        self.assertEqual(mal["coverage"]["upgraded"], 1)
        self.assertEqual(mal["coverage"]["unchanged"], 2)
        self.assertEqual(mal["coverage"]["degraded"], 3)
        self.assertEqual(mal["coverage"]["complete_to_non_complete"], 2)
        self.assertEqual(mal["coverage"]["non_complete_to_complete"], 1)

        ben = report["by_label"]["benign"]
        self.assertEqual(ben["total"], 7)
        self.assertEqual(sum(sum(v.values()) for v in ben["verdict_transition_5x5"].values()), 7)
        # Benign base: safe=4 (b1,b2,b5,b6), alert_fp=1 (b7), unknown=1 (b3), error=1 (b4)
        self.assertEqual(ben["base_outcome_breakdown"]["safe"], 4)
        self.assertEqual(ben["base_outcome_breakdown"]["alert_false_positive_total"], 1)
        self.assertEqual(ben["base_outcome_breakdown"]["unknown"], 1)
        self.assertEqual(ben["base_outcome_breakdown"]["error"], 1)
        # Benign candidate: safe=3 (b1,b4,b7), alert_fp=2 (b2,b3), unknown=1 (b5), error=1 (b6)
        self.assertEqual(ben["candidate_outcome_breakdown"]["safe"], 3)
        self.assertEqual(ben["candidate_outcome_breakdown"]["alert_false_positive_total"], 2)
        self.assertEqual(ben["candidate_outcome_breakdown"]["unknown"], 1)
        self.assertEqual(ben["candidate_outcome_breakdown"]["error"], 1)
        self.assertEqual(
            ben["alert_changes"],
            {
                "base_alerts": 1,
                "candidate_alerts": 2,
                "net_alert_delta": 1,
                "non_alert_to_alert": 2,
                "alert_to_non_alert": 1,
                "alert_to_alert": 0,
                "non_alert_to_non_alert": 4,
            },
        )
        self.assertEqual(ben["coverage"]["complete_to_non_complete"], 1)
        self.assertEqual(ben["coverage"]["non_complete_to_complete"], 1)

        flagged = report["flagged_ids"]
        self.assertEqual(flagged["malicious_alert_to_non_alert"], ["m2", "m3", "m4"])
        self.assertEqual(flagged["benign_non_alert_to_alert"], ["b2", "b3"])
        self.assertEqual(flagged["benign_safe_to_unknown_or_error"], ["b5", "b6"])
        self.assertEqual(flagged["any_complete_to_non_complete"], ["b5", "m2", "m3"])

    def test_rejects_invalid_empty_duplicate_id_duplicate_keys_and_bad_utf8_with_exit_2(self) -> None:
        script = Path(__file__).resolve().parent / "paired.py"
        valid_line = json.dumps(row("r1", "benign", "safe", "safe"))
        dup_id_line = json.dumps(row("r1", "malicious", "dangerous", "dangerous"))
        dup_key_line = (
            '{"id":"r2","label":"benign","base":"safe","base":"dangerous",'
            '"candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete"}'
        )
        bad_label_line = json.dumps(row("r3", "unknown_label", "safe", "safe"))
        bad_verdict_line = json.dumps(row("r4", "benign", "maybe", "safe"))
        bad_cov_line = json.dumps(row("r5", "benign", "safe", "safe", base_cov="full"))
        missing_field_line = '{"id":"r6","label":"benign"}'
        nan_line = '{"id":NaN}'

        bad_payloads = [
            ("empty.jsonl", b""),
            ("whitespace.jsonl", b"   \n\n"),
            ("blank_middle.jsonl", (valid_line + "\n\n" + json.dumps(row("r2", "benign", "safe", "safe")) + "\n").encode("utf-8")),
            ("dup_id.jsonl", (valid_line + "\n" + dup_id_line + "\n").encode("utf-8")),
            ("dup_key.jsonl", (dup_key_line + "\n").encode("utf-8")),
            ("bad_label.jsonl", (bad_label_line + "\n").encode("utf-8")),
            ("bad_verdict.jsonl", (bad_verdict_line + "\n").encode("utf-8")),
            ("bad_cov.jsonl", (bad_cov_line + "\n").encode("utf-8")),
            ("missing_field.jsonl", (missing_field_line + "\n").encode("utf-8")),
            ("nan.jsonl", (nan_line + "\n").encode("utf-8")),
            ("bad_utf8.jsonl", b'{"id":"\xff\xfe"}\n'),
        ]

        with tempfile.TemporaryDirectory() as tmpdir:
            for fname, content in bad_payloads:
                p = Path(tmpdir) / fname
                p.write_bytes(content)
                proc = subprocess.run(
                    [sys.executable, str(script), str(p)],
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, msg=f"{fname} did not exit 2: {proc.stdout} {proc.stderr}")
                self.assertEqual(proc.stdout, b"")
                err = json.loads(proc.stderr.decode("utf-8"))
                self.assertIn("error_type", err)


if __name__ == "__main__":
    unittest.main(verbosity=2)
