#!/usr/bin/env python3
"""Unit and end-to-end tests for revised score.py using only Python stdlib."""

from __future__ import annotations

import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score  # noqa: E402


def make_row(**overrides):
    row = {
        "panel": "p1",
        "name": "pkg-a",
        "version": "1.0.0",
        "label": "benign",
        "baseline": "safe",
        "candidate": "safe",
        "origin": "seed-corpus",
        "sourceFingerprint": "fp-1",
        "indexBefore": False,
        "releaseTime": "2026-10-01T00:00:00Z",
    }
    row.update(overrides)
    return row


class ScorerTests(unittest.TestCase):
    def test_validation_rejects_missing_and_invalid_fields(self) -> None:
        with self.assertRaises(score.ValidationError):
            score.score_records({"not": "a list"})

        bad_missing = make_row()
        del bad_missing["releaseTime"]
        with self.assertRaises(score.ValidationError):
            score.score_records([bad_missing])

        with self.assertRaises(score.ValidationError):
            score.score_records([make_row(label="unknown")])

        with self.assertRaises(score.ValidationError):
            score.score_records([make_row(candidate="benign")])

        with self.assertRaises(score.ValidationError):
            score.score_records([make_row(indexBefore="true")])

        with self.assertRaises(score.ValidationError):
            score.score_records([make_row(indexBefore=1)])

        with self.assertRaises(score.ValidationError):
            score.score_records([make_row(releaseTime="not-a-date")])

        with self.assertRaises(score.ValidationError):
            score.score_records([make_row(origin="   ")])

    def test_rejects_invalid_baseline_with_exit_code_2(self) -> None:
        rows = [make_row(baseline="maybe")]
        with self.assertRaises(score.ValidationError):
            score.score_records(rows)

        script = Path(__file__).resolve().parent / "score.py"
        with tempfile.TemporaryDirectory() as tmpdir:
            bad_path = Path(tmpdir) / "bad_baseline.json"
            bad_path.write_text(json.dumps(rows), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(script), str(bad_path)],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 2)
        err_payload = json.loads(proc.stderr)
        self.assertIn("baseline", err_payload["error"])

    def test_hand_calculated_metrics_and_undecided_vs_safe(self) -> None:
        """Verify TP/FP/FN/TN, benign undecided != TN, malicious undecided/error -> FN, and denominators."""
        rows = [
            make_row(name="m1", label="malicious", candidate="malicious"),
            make_row(name="m2", label="malicious", candidate="safe"),
            make_row(name="m3", label="malicious", candidate="unknown"),
            make_row(name="m4", label="malicious", candidate="error"),
            make_row(name="b1", label="benign", candidate="safe"),
            make_row(name="b2", label="benign", candidate="malicious"),
            make_row(name="b3", label="benign", candidate="unknown"),
            make_row(name="b4", label="benign", candidate="unknown"),
            make_row(name="b5", label="benign", candidate="error"),
        ]

        report = score.score_records(rows)
        p1 = report["panels"]["p1"]["metrics"]
        c = p1["counts"]
        d = p1["denominators"]
        r = p1["rates"]

        self.assertEqual(c["tp"], 1)
        self.assertEqual(c["fp"], 1)
        self.assertEqual(c["fn"], 3)
        self.assertEqual(c["tn"], 1)
        self.assertEqual(c["benign_undecided"], 2)
        self.assertEqual(c["malicious_undecided"], 1)
        self.assertEqual(c["undecided_total"], 3)
        self.assertEqual(c["benign_error"], 1)
        self.assertEqual(c["malicious_error"], 1)
        self.assertEqual(c["run_failures"], 2)
        self.assertEqual(c["malicious_misclassified_safe"], 1)

        self.assertEqual(d["total_samples"], 9)
        self.assertEqual(d["malicious_total"], 4)
        self.assertEqual(d["benign_total"], 5)
        self.assertEqual(d["predicted_malicious_total"], 2)
        self.assertEqual(d["decided_benign_total"], 2)
        self.assertEqual(d["decided_total"], 4)

        self.assertEqual(r["recall"], 0.25)
        self.assertEqual(r["fnr"], 0.75)
        self.assertEqual(r["precision"], 0.5)
        self.assertEqual(r["fpr_all_benign"], 0.2)
        self.assertEqual(r["fpr_decided_benign"], 0.5)
        self.assertEqual(r["tnr_safe_all_benign"], 0.2)
        self.assertEqual(r["benign_undecided_rate"], 0.4)
        self.assertEqual(r["benign_error_rate"], 0.2)

    def test_distinguishes_all_unknown_from_safe(self) -> None:
        rows = [
            make_row(name="b1", label="benign", candidate="unknown"),
            make_row(name="b2", label="benign", candidate="unknown"),
        ]
        m = score.score_records(rows)["panels"]["p1"]["metrics"]
        self.assertEqual(m["counts"]["tn"], 0)
        self.assertEqual(m["counts"]["benign_undecided"], 2)
        self.assertEqual(m["rates"]["tnr_safe_all_benign"], 0.0)
        self.assertEqual(m["rates"]["benign_undecided_rate"], 1.0)
        self.assertEqual(m["denominators"]["decided_benign_total"], 0)
        self.assertIsNone(m["rates"]["fpr_decided_benign"])

    def test_duplicate_versions_are_not_counted_as_independent_samples(self) -> None:
        rows = [
            make_row(panel="p1", name="dup-mal", version="1.0.0", label="malicious", candidate="malicious"),
            make_row(panel="p1", name="dup-mal", version="1.0.0", label="malicious", candidate="malicious"),
            make_row(panel="p1", name="dup-mal", version="1.0.0", label="malicious", candidate="malicious"),
            make_row(panel="p1", name="uniq-benign", version="2.0.0", label="benign", candidate="safe"),
        ]
        report = score.score_records(rows)
        p1 = report["panels"]["p1"]
        self.assertEqual(p1["raw_row_count"], 4)
        self.assertEqual(p1["independent_sample_count"], 2)
        self.assertEqual(p1["duplicate_rows_collapsed"], 2)
        self.assertEqual(p1["metrics"]["counts"]["tp"], 1)
        self.assertEqual(p1["metrics"]["counts"]["tn"], 1)
        self.assertEqual(p1["metrics"]["denominators"]["total_samples"], 2)

    def test_raw_observations_detect_fingerprint_overlap_on_duplicate_version_and_strict_exits_3(self) -> None:
        """Duplicate name@version in reference panel with fingerprints A and B; holdout has another pkg with B."""
        rows = [
            make_row(
                panel="reference",
                name="ref-pkg",
                version="1.0.0",
                label="malicious",
                baseline="malicious",
                candidate="malicious",
                origin="origin-ref",
                sourceFingerprint="A",
                indexBefore=True,
                releaseTime="2026-10-01T00:00:00Z",
            ),
            make_row(
                panel="reference",
                name="ref-pkg",
                version="1.0.0",
                label="malicious",
                baseline="malicious",
                candidate="malicious",
                origin="origin-ref",
                sourceFingerprint="B",
                indexBefore=True,
                releaseTime="2026-10-01T01:00:00Z",
            ),
            make_row(
                panel="holdout",
                name="holdout-pkg",
                version="2.0.0",
                label="malicious",
                baseline="safe",
                candidate="malicious",
                origin="origin-holdout",
                sourceFingerprint="B",
                indexBefore=False,
                releaseTime="2026-10-02T00:00:00Z",
            ),
        ]

        report = score.score_records(rows)
        # Scoring still deduplicates strictly by (name, version) -> 2 independent samples total
        self.assertEqual(report["overall"]["raw_row_count"], 3)
        self.assertEqual(report["overall"]["global_independent_sample_count"], 2)
        self.assertEqual(report["panels"]["reference"]["independent_sample_count"], 1)
        self.assertEqual(report["panels"]["holdout"]["independent_sample_count"], 1)

        # Fingerprint/origin overlap inventory uses all raw validated observations so B is preserved
        ov = report["overlaps"]
        self.assertEqual(ov["cross_panel_package_version_overlap_count"], 0)
        self.assertEqual(ov["cross_panel_source_family_overlap_count"], 1)
        self.assertEqual(ov["cross_panel_source_family_overlaps"][0]["sourceFingerprint"], "B")
        self.assertEqual(ov["cross_panel_source_family_overlaps"][0]["panels"], ["holdout", "reference"])
        self.assertEqual(ov["cross_origin_source_family_overlap_count"], 1)
        self.assertEqual(ov["cross_origin_source_family_overlaps"][0]["sourceFingerprint"], "B")
        self.assertEqual(ov["cross_origin_source_family_overlaps"][0]["origins"], ["origin-holdout", "origin-ref"])
        self.assertEqual(
            report["panels"]["reference"]["overlap_markers"]["cross_panel_source_family_overlap_samples"], 1
        )
        self.assertEqual(
            report["panels"]["holdout"]["overlap_markers"]["cross_panel_source_family_overlap_samples"], 1
        )

        script = Path(__file__).resolve().parent / "score.py"
        with tempfile.TemporaryDirectory() as tmpdir:
            in_path = Path(tmpdir) / "overlap_b.json"
            in_path.write_text(json.dumps(rows), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(script), str(in_path), "--strict-no-overlap"],
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(proc.returncode, 3)

    def test_provenance_and_cross_group_overlaps(self) -> None:
        fixture_path = Path(__file__).resolve().parent / "fixtures" / "synthetic_eval.json"
        rows = json.loads(fixture_path.read_text(encoding="utf-8"))
        report = score.score_records(rows)

        self.assertEqual(report["provenance_config"]["reference_origins"], ["corpus-seed"])

        alpha = report["panels"]["panel-alpha"]
        self.assertEqual(alpha["raw_row_count"], 9)
        self.assertEqual(alpha["independent_sample_count"], 8)
        self.assertEqual(alpha["duplicate_rows_collapsed"], 1)
        self.assertEqual(alpha["metrics"]["counts"], {
            "tp": 1,
            "fp": 1,
            "fn": 3,
            "tn": 1,
            "benign_undecided": 1,
            "malicious_undecided": 1,
            "undecided_total": 2,
            "benign_error": 1,
            "malicious_error": 1,
            "run_failures": 2,
            "malicious_misclassified_safe": 1,
        })

        prov = alpha["provenance_breakdown"]
        self.assertEqual(prov["existing_index"]["counts"]["tp"], 1)
        self.assertEqual(prov["same_origin"]["counts"]["fn"], 1)
        self.assertEqual(prov["same_origin"]["counts"]["tn"], 1)
        self.assertEqual(prov["cross_origin"]["counts"]["fn"], 1)
        self.assertEqual(prov["cross_origin"]["counts"]["fp"], 1)
        self.assertEqual(prov["cross_origin"]["counts"]["benign_undecided"], 1)
        self.assertEqual(prov["unknown_origin"]["counts"]["fn"], 1)
        self.assertEqual(prov["unknown_origin"]["counts"]["benign_error"], 1)

        ov = report["overlaps"]
        self.assertEqual(ov["cross_panel_package_version_overlap_count"], 1)
        self.assertEqual(ov["cross_panel_package_version_overlaps"][0]["name"], "synth-mal-tp")
        self.assertEqual(ov["cross_panel_source_family_overlap_count"], 2)
        overlap_fams = {x["sourceFingerprint"] for x in ov["cross_panel_source_family_overlaps"]}
        self.assertEqual(overlap_fams, {"fam-alpha-01", "fam-alpha-02"})

        overall = report["overall"]
        self.assertEqual(overall["raw_row_count"], 12)
        self.assertEqual(overall["panel_deduplicated_sample_sum"], 11)
        self.assertEqual(overall["global_independent_sample_count"], 10)
        self.assertEqual(overall["metrics"]["counts"]["tp"], 2)
        self.assertEqual(overall["metrics"]["counts"]["tn"], 2)
        self.assertEqual(overall["metrics"]["denominators"]["total_samples"], 10)

    def test_repeatability_across_shuffled_input_order(self) -> None:
        fixture_path = Path(__file__).resolve().parent / "fixtures" / "synthetic_eval.json"
        rows = json.loads(fixture_path.read_text(encoding="utf-8"))
        baseline_report = score.score_records(rows)

        rng = random.Random(42)
        for _ in range(5):
            shuffled = list(rows)
            rng.shuffle(shuffled)
            self.assertEqual(score.score_records(shuffled), baseline_report)

    def test_cli_end_to_end(self) -> None:
        root = Path(__file__).resolve().parent
        script = root / "score.py"
        fixture = root / "fixtures" / "synthetic_eval.json"
        proc = subprocess.run(
            [sys.executable, str(script), str(fixture)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertEqual(payload["overall"]["global_independent_sample_count"], 10)

        strict_proc = subprocess.run(
            [sys.executable, str(script), str(fixture), "--strict-no-overlap"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(strict_proc.returncode, 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
