#!/usr/bin/env python3
"""Unit and CLI boundary tests for revised boundary_check.py (A6R4) using only Python stdlib."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import boundary_check as bc  # noqa: E402


def make_clean_rows(
    count: int,
    *,
    label: str = "malicious",
    verdict: str = "dangerous",
    prefix: str = "fam",
) -> list[dict[str, object]]:
    return [
        {
            "id": f"{prefix}-id-{i}",
            "family": f"{prefix}-{i}",
            "version": "1.0.0",
            "label": label,
            "verdict": verdict,
            "priorExposure": False,
            "detectorFrozenAt": "2026-10-01T00:00:00Z",
            "publishedAt": "2026-10-02T00:00:00Z",
            "disclosedAt": "2026-10-03T00:00:00Z",
        }
        for i in range(count)
    ]


class BoundaryCheckTests(unittest.TestCase):
    def test_exact_clopper_pearson_boundaries_0_488_0_489_1_489(self) -> None:
        self.assertEqual(bc.min_zero_miss_families(), 489)

        r488 = bc.evaluate_boundary(make_clean_rows(488))
        self.assertFalse(r488["overall_verdict"]["passed"])
        self.assertFalse(r488["overall_verdict"]["statistical_target_met"])
        self.assertEqual(r488["statistical_benchmark"]["observed_positive_families"]["eligible_independent_families"], 488)
        self.assertGreater(
            r488["statistical_benchmark"]["observed_positive_families"]["one_sided_95_clopper_pearson_upper_bound"],
            bc.TARGET_MISS_RATE,
        )

        r489 = bc.evaluate_boundary(make_clean_rows(489))
        self.assertTrue(r489["overall_verdict"]["passed"])
        self.assertTrue(r489["overall_verdict"]["statistical_target_met"])
        self.assertEqual(r489["statistical_benchmark"]["observed_positive_families"]["eligible_independent_families"], 489)
        self.assertLessEqual(
            r489["statistical_benchmark"]["observed_positive_families"]["one_sided_95_clopper_pearson_upper_bound"],
            bc.TARGET_MISS_RATE,
        )

        for miss_verdict in ("safe", "unknown", "error"):
            rows_1_489 = make_clean_rows(488) + make_clean_rows(1, verdict=miss_verdict, prefix="miss")
            r_miss = bc.evaluate_boundary(rows_1_489)
            self.assertFalse(r_miss["overall_verdict"]["passed"])
            self.assertFalse(r_miss["overall_verdict"]["statistical_target_met"])
            obs = r_miss["statistical_benchmark"]["observed_positive_families"]
            self.assertEqual(obs["missed_families"], 1)
            self.assertGreater(obs["one_sided_95_clopper_pearson_upper_bound"], bc.TARGET_MISS_RATE)

    def test_empty_and_late_freeze_and_missing_dates_fail_visibly(self) -> None:
        empty_report = bc.evaluate_boundary([])
        self.assertFalse(empty_report["overall_verdict"]["passed"])
        self.assertTrue(empty_report["hygiene_and_anomalies"]["no_usable_positive_samples"])
        self.assertIn("empty_input_dataset", empty_report["overall_verdict"]["failure_reasons"])

        late_rows = make_clean_rows(489)
        for row in late_rows:
            row["detectorFrozenAt"] = "2026-10-02T00:00:00Z"
        late_report = bc.evaluate_boundary(late_rows)
        self.assertFalse(late_report["overall_verdict"]["passed"])
        self.assertEqual(
            late_report["statistical_benchmark"]["observed_positive_families"]["eligible_independent_families"], 0
        )
        self.assertEqual(late_report["hygiene_and_anomalies"]["late_freeze_row_count"], 489)

        rows_missing_date = make_clean_rows(489) + [
            {
                "id": "bad-date-1",
                "family": "bad-date-fam",
                "version": "1.0.0",
                "label": "malicious",
                "verdict": "dangerous",
                "priorExposure": False,
                "detectorFrozenAt": "2026-10-01T00:00:00Z",
                "publishedAt": None,
                "disclosedAt": "2026-10-03T00:00:00Z",
            }
        ]
        missing_report = bc.evaluate_boundary(rows_missing_date)
        self.assertFalse(missing_report["overall_verdict"]["passed"])
        self.assertEqual(missing_report["hygiene_and_anomalies"]["missing_or_invalid_date_row_count"], 1)
        self.assertIn("missing_or_invalid_date_rows_present", missing_report["overall_verdict"]["failure_reasons"])

    def test_duplicate_rows_and_overlapping_or_mixed_exposure_families(self) -> None:
        rows_dup_family = make_clean_rows(488) + [
            {
                "id": "extra-version-id",
                "family": "fam-0",
                "version": "1.0.1",
                "label": "malicious",
                "verdict": "dangerous",
                "priorExposure": False,
                "detectorFrozenAt": "2026-10-01T00:00:00Z",
                "publishedAt": "2026-10-02T00:00:00Z",
                "disclosedAt": "2026-10-03T00:00:00Z",
            }
        ]
        dup_fam_report = bc.evaluate_boundary(rows_dup_family)
        self.assertFalse(dup_fam_report["overall_verdict"]["passed"])
        self.assertEqual(
            dup_fam_report["statistical_benchmark"]["observed_positive_families"]["eligible_independent_families"], 488
        )

        rows_family_miss = make_clean_rows(488) + [
            {
                "id": "fam-last-v1",
                "family": "fam-last",
                "version": "1.0.0",
                "label": "malicious",
                "verdict": "dangerous",
                "priorExposure": False,
                "detectorFrozenAt": "2026-10-01T00:00:00Z",
                "publishedAt": "2026-10-02T00:00:00Z",
                "disclosedAt": "2026-10-03T00:00:00Z",
            },
            {
                "id": "fam-last-v2",
                "family": "fam-last",
                "version": "1.0.1",
                "label": "malicious",
                "verdict": "unknown",
                "priorExposure": False,
                "detectorFrozenAt": "2026-10-01T00:00:00Z",
                "publishedAt": "2026-10-02T00:00:00Z",
                "disclosedAt": "2026-10-03T00:00:00Z",
            },
        ]
        fam_miss_report = bc.evaluate_boundary(rows_family_miss)
        self.assertFalse(fam_miss_report["overall_verdict"]["passed"])
        self.assertEqual(fam_miss_report["statistical_benchmark"]["observed_positive_families"]["missed_families"], 1)

        rows_mixed_exp = make_clean_rows(489) + [
            {
                "id": "exposed-mix",
                "family": "fam-0",
                "version": "0.9.0",
                "label": "malicious",
                "verdict": "dangerous",
                "priorExposure": True,
                "detectorFrozenAt": "2026-10-01T00:00:00Z",
                "publishedAt": "2026-10-02T00:00:00Z",
                "disclosedAt": "2026-10-03T00:00:00Z",
            }
        ]
        mixed_report = bc.evaluate_boundary(rows_mixed_exp)
        self.assertFalse(mixed_report["overall_verdict"]["passed"])
        self.assertEqual(mixed_report["hygiene_and_anomalies"]["mixed_prior_exposure_families"], ["fam-0"])
        self.assertEqual(
            mixed_report["statistical_benchmark"]["observed_positive_families"]["eligible_independent_families"], 488
        )

        rows_exact_dup = make_clean_rows(488) + [dict(make_clean_rows(1)[0])]
        exact_dup_report = bc.evaluate_boundary(rows_exact_dup)
        self.assertEqual(exact_dup_report["hygiene_and_anomalies"]["exact_duplicate_row_count"], 1)
        self.assertEqual(
            exact_dup_report["statistical_benchmark"]["observed_positive_families"]["eligible_independent_families"], 488
        )

    def test_benign_reports_false_positives_and_unknown_separately_and_cli_exit_codes(self) -> None:
        rows = (
            make_clean_rows(489, verdict="suspicious", prefix="pos")
            + make_clean_rows(2, label="benign", verdict="safe", prefix="ben-safe")
            + make_clean_rows(1, label="benign", verdict="dangerous", prefix="ben-fp-d")
            + make_clean_rows(1, label="benign", verdict="suspicious", prefix="ben-fp-s")
            + make_clean_rows(2, label="benign", verdict="unknown", prefix="ben-unk")
            + make_clean_rows(1, label="benign", verdict="error", prefix="ben-err")
        )
        script = Path(__file__).resolve().parent / "boundary_check.py"
        with tempfile.TemporaryDirectory() as tmpdir:
            ok_path = Path(tmpdir) / "pass_489.json"
            ok_path.write_text(json.dumps(rows), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, str(script), str(ok_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["overall_verdict"]["passed"])
            ben = report["benign_evaluation"]
            self.assertEqual(ben["denominators"]["eligible_benign_unique_observations"], 7)
            self.assertEqual(ben["observation_counts"]["safe_tn"], 2)
            self.assertEqual(ben["observation_counts"]["false_positive_total"], 2)
            self.assertEqual(ben["observation_counts"]["false_positive_dangerous"], 1)
            self.assertEqual(ben["observation_counts"]["false_positive_suspicious"], 1)
            self.assertEqual(ben["observation_counts"]["unknown"], 2)
            self.assertEqual(ben["observation_counts"]["error"], 1)

            fail_path = Path(tmpdir) / "fail_488.json"
            fail_path.write_text(json.dumps(make_clean_rows(488)), encoding="utf-8")
            fail_proc = subprocess.run(
                [sys.executable, str(script), str(fail_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fail_proc.returncode, 1)

    def test_shared_id_across_families_and_all_489_same_id_rejected(self) -> None:
        rows_488_ids = make_clean_rows(488) + [
            {
                "id": "fam-id-0",
                "family": "fam-488",
                "version": "1.0.0",
                "label": "malicious",
                "verdict": "dangerous",
                "priorExposure": False,
                "detectorFrozenAt": "2026-10-01T00:00:00Z",
                "publishedAt": "2026-10-02T00:00:00Z",
                "disclosedAt": "2026-10-03T00:00:00Z",
            }
        ]
        for ordered_rows in (rows_488_ids, list(reversed(rows_488_ids))):
            rep = bc.evaluate_boundary(ordered_rows)
            self.assertFalse(rep["overall_verdict"]["passed"])
            self.assertIn("id_family_conflicts_present", rep["overall_verdict"]["failure_reasons"])
            self.assertEqual(len(rep["hygiene_and_anomalies"]["id_family_conflicts"]), 1)

        rows_single_id_489 = make_clean_rows(489)
        for row in rows_single_id_489:
            row["id"] = "shared-id-only"
        rep_all_same = bc.evaluate_boundary(rows_single_id_489)
        self.assertFalse(rep_all_same["overall_verdict"]["passed"])
        self.assertIn("id_family_conflicts_present", rep_all_same["overall_verdict"]["failure_reasons"])
        self.assertEqual(
            rep_all_same["statistical_benchmark"]["observed_positive_families"]["eligible_independent_families"], 0
        )

    def test_exact_duplicate_benign_does_not_dilute_fpr_and_order_is_invariant(self) -> None:
        fp_row = make_clean_rows(1, label="benign", verdict="dangerous", prefix="ben-fp")[0]
        tn_row = make_clean_rows(1, label="benign", verdict="safe", prefix="ben-tn")[0]
        rows = make_clean_rows(489) + [fp_row, tn_row, dict(tn_row)]

        rep_fwd = bc.evaluate_boundary(rows)
        rep_rev = bc.evaluate_boundary(list(reversed(rows)))
        self.assertEqual(rep_fwd["overall_verdict"], rep_rev["overall_verdict"])
        self.assertEqual(rep_fwd["statistical_benchmark"], rep_rev["statistical_benchmark"])
        self.assertEqual(rep_fwd["benign_evaluation"], rep_rev["benign_evaluation"])
        self.assertTrue(rep_fwd["overall_verdict"]["passed"])
        ben = rep_fwd["benign_evaluation"]
        self.assertEqual(ben["denominators"]["raw_benign_rows"], 3)
        self.assertEqual(ben["denominators"]["eligible_benign_unique_observations"], 2)
        self.assertEqual(ben["rates"]["false_positive_rate_all_eligible"], 0.5)

    def test_same_id_conflicts_in_forward_and_reverse_order_block_passing(self) -> None:
        base_489 = make_clean_rows(489)
        label_conflict = [
            make_clean_rows(1, label="malicious", verdict="dangerous", prefix="c")[0],
            make_clean_rows(1, label="benign", verdict="safe", prefix="c")[0],
        ]
        verdict_conflict = [
            make_clean_rows(1, label="malicious", verdict="dangerous", prefix="vc")[0],
            make_clean_rows(1, label="malicious", verdict="safe", prefix="vc")[0],
        ]
        exposure_conflict = [
            make_clean_rows(1, label="malicious", verdict="dangerous", prefix="ec")[0],
            {**make_clean_rows(1, label="malicious", verdict="dangerous", prefix="ec")[0], "priorExposure": True},
        ]

        for conflict_pair, expected_reason in (
            (label_conflict, "id_label_conflicts_present"),
            (verdict_conflict, "id_version_field_or_verdict_conflicts_present"),
            (exposure_conflict, "id_version_field_or_verdict_conflicts_present"),
        ):
            for pair in (conflict_pair, list(reversed(conflict_pair))):
                rep = bc.evaluate_boundary(base_489 + pair)
                self.assertFalse(rep["overall_verdict"]["passed"])
                self.assertIn(expected_reason, rep["overall_verdict"]["failure_reasons"])

    def test_rejects_hybrid_tz_fullwidth_digits_and_handles_utc_extremes(self) -> None:
        for bad_ts in (
            "2025-01-02T00:00:00+0159:59",
            "2025-01-02T00:00:00+01:5959",
            "2025-01-02T00:00:00+01:96",
            "2025-01-02T00:00:00+24:00",
            "2025-01-02T00:00:00-00:60",
            "２０２６-１０-０２T００:００:００Z",
            "2026-10-01",
            "2026-10-01T00:00:00",
        ):
            rows = make_clean_rows(489) + [{**make_clean_rows(1, prefix="badtz")[0], "publishedAt": bad_ts}]
            rep = bc.evaluate_boundary(rows)
            self.assertFalse(rep["overall_verdict"]["passed"], msg=f"Should reject {bad_ts!r}")
            self.assertEqual(rep["hygiene_and_anomalies"]["missing_or_invalid_date_row_count"], 1)

        extreme_rows = make_clean_rows(489) + [
            {
                "id": "extreme-benign",
                "family": "extreme-benign-fam",
                "version": "1.0.0",
                "label": "benign",
                "verdict": "safe",
                "priorExposure": False,
                "detectorFrozenAt": "0001-01-01T00:00:00+05:00",
                "publishedAt": "5000-01-01T00:00:00Z",
                "disclosedAt": "9999-12-31T23:59:59-05:00",
            }
        ]
        rep_ext = bc.evaluate_boundary(extreme_rows)
        self.assertTrue(rep_ext["overall_verdict"]["passed"])
        self.assertEqual(rep_ext["benign_evaluation"]["observation_counts"]["safe_tn"], 1)

    def test_rejects_duplicate_json_keys_non_finite_constants_and_invalid_utf8(self) -> None:
        script = Path(__file__).resolve().parent / "boundary_check.py"
        clean_489_json = json.dumps(make_clean_rows(489))[:-1]

        dup_key_objects = [
            '{"id":"dup-k-1","family":"dup-k-fam","version":"1.0.0","label":"malicious","verdict":"safe","verdict":"dangerous","priorExposure":false,"detectorFrozenAt":"2026-10-01T00:00:00Z","publishedAt":"2026-10-02T00:00:00Z","disclosedAt":"2026-10-03T00:00:00Z"}',
            '{"id":"dup-k-1","family":"dup-k-fam","version":"1.0.0","label":"malicious","verdict":"dangerous","verdict":"safe","priorExposure":false,"detectorFrozenAt":"2026-10-01T00:00:00Z","publishedAt":"2026-10-02T00:00:00Z","disclosedAt":"2026-10-03T00:00:00Z"}',
            '{"id":"dup-k-2","family":"dup-k-fam2","version":"1.0.0","label":"malicious","verdict":"dangerous","priorExposure":true,"priorExposure":false,"detectorFrozenAt":"2026-10-01T00:00:00Z","publishedAt":"2026-10-02T00:00:00Z","disclosedAt":"2026-10-03T00:00:00Z"}',
            '{"id":"fam-id-0","id":"dup-k-3","family":"dup-k-fam3","version":"1.0.0","label":"malicious","verdict":"dangerous","priorExposure":false,"detectorFrozenAt":"2026-10-01T00:00:00Z","publishedAt":"2026-10-02T00:00:00Z","disclosedAt":"2026-10-03T00:00:00Z"}',
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            for idx, obj_json in enumerate(dup_key_objects):
                p = Path(tmpdir) / f"dup_{idx}.json"
                p.write_text(f"{clean_489_json},{obj_json}]", encoding="utf-8")
                proc = subprocess.run(
                    [sys.executable, str(script), str(p)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                err = json.loads(proc.stderr)
                self.assertFalse(err["ok"])
                self.assertEqual(err["error_type"], "duplicate_json_key")

            for bad_const in ("NaN", "Infinity", "-Infinity"):
                p = Path(tmpdir) / f"const_{bad_const}.json"
                p.write_text(f"[{bad_const}]", encoding="utf-8")
                proc = subprocess.run(
                    [sys.executable, str(script), str(p)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                err = json.loads(proc.stderr)
                self.assertFalse(err["ok"])
                self.assertEqual(err["error_type"], "invalid_json_constant")

            bad_utf8 = Path(tmpdir) / "bad_utf8.json"
            bad_utf8.write_bytes(b'[{"id": "\xff\xfe\x80"}]')
            proc_utf8 = subprocess.run(
                [sys.executable, str(script), str(bad_utf8)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_utf8.returncode, 2)
            err_utf8 = json.loads(proc_utf8.stderr)
            self.assertFalse(err_utf8["ok"])
            self.assertEqual(err_utf8["error_type"], "invalid_utf8")

    def test_mixed_exposure_with_conflict_and_reused_id_still_reports_conflict_counts_without_double_count(self) -> None:
        ben_clean_fp = make_clean_rows(1, label="benign", verdict="dangerous", prefix="clean-fp")[0]
        ben_clean_tn = make_clean_rows(1, label="benign", verdict="safe", prefix="clean-tn")[0]
        mix_conf_a = {
            "id": "fam-id-0",
            "family": "mix-conf-fam",
            "version": "1.0.0",
            "label": "benign",
            "verdict": "dangerous",
            "priorExposure": False,
            "detectorFrozenAt": "2026-10-01T00:00:00Z",
            "publishedAt": "2026-10-02T00:00:00Z",
            "disclosedAt": "2026-10-03T00:00:00Z",
        }
        mix_conf_b = {
            "id": "mix-conf-id-b",
            "family": "mix-conf-fam",
            "version": "1.0.0",
            "label": "benign",
            "verdict": "safe",
            "priorExposure": True,
            "detectorFrozenAt": "2026-10-01T00:00:00Z",
            "publishedAt": "2026-10-02T00:00:00Z",
            "disclosedAt": "2026-10-03T00:00:00Z",
        }

        rows = make_clean_rows(489) + [ben_clean_fp, ben_clean_tn, mix_conf_a, mix_conf_b]
        rep_fwd = bc.evaluate_boundary(rows)
        rep_rev = bc.evaluate_boundary(list(reversed(rows)))

        for rep in (rep_fwd, rep_rev):
            self.assertFalse(rep["overall_verdict"]["passed"])
            ben = rep["benign_evaluation"]
            self.assertEqual(ben["denominators"]["eligible_benign_unique_observations"], 2)
            self.assertEqual(ben["rates"]["false_positive_rate_all_eligible"], 0.5)
            self.assertEqual(ben["denominators"]["excluded_conflicted_benign_observations"], 2)
            self.assertEqual(ben["denominators"]["excluded_conflicted_benign_family_versions"], 1)
            self.assertEqual(rep["hygiene_and_anomalies"]["mixed_prior_exposure_families"], ["mix-conf-fam"])
            self.assertGreaterEqual(rep["hygiene_and_anomalies"]["total_conflict_count"], 2)
            self.assertEqual(
                rep["statistical_benchmark"]["observed_positive_families"]["excluded_conflicted_positive_families"], 1
            )

    def test_same_file_out_protection_success_and_failure_branches_preserve_input(self) -> None:
        script = Path(__file__).resolve().parent / "boundary_check.py"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            pass_file = tmp / "pass.json"
            pass_bytes = json.dumps(make_clean_rows(489)).encode("utf-8")
            pass_file.write_bytes(pass_bytes)
            out_targets: list[Path] = [pass_file, Path(".") / "pass.json"]
            if os.name == "nt":
                out_targets.append(tmp / "PASS.JSON")

            pass_hardlink = tmp / "pass_hardlink.json"
            try:
                os.link(pass_file, pass_hardlink)
            except OSError:
                pass_hardlink = None
            if pass_hardlink is not None:
                out_targets.append(pass_hardlink)

            for out_target in out_targets:
                proc = subprocess.run(
                    [sys.executable, str(script), str(pass_file), "--out", str(out_target)],
                    cwd=str(tmp),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                err = json.loads(proc.stderr)
                self.assertEqual(err["error_type"], "output_overwrites_input")
                self.assertEqual(pass_file.read_bytes(), pass_bytes)

            fail_file = tmp / "fail.json"
            fail_bytes = json.dumps(make_clean_rows(488)).encode("utf-8")
            fail_file.write_bytes(fail_bytes)
            bad_json_file = tmp / "bad.json"
            bad_json_bytes = b'{"broken": NaN}'
            bad_json_file.write_bytes(bad_json_bytes)
            bad_utf8_file = tmp / "bad_utf8.json"
            bad_utf8_bytes = b'[{"id": "\xff\xfe"}]'
            bad_utf8_file.write_bytes(bad_utf8_bytes)

            for target_file, orig_bytes in (
                (fail_file, fail_bytes),
                (bad_json_file, bad_json_bytes),
                (bad_utf8_file, bad_utf8_bytes),
            ):
                proc = subprocess.run(
                    [sys.executable, str(script), str(target_file), "--out", str(target_file)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2)
                err = json.loads(proc.stderr)
                self.assertEqual(err["error_type"], "output_overwrites_input")
                self.assertEqual(target_file.read_bytes(), orig_bytes)

            symlink_path = tmp / "pass_symlink.json"
            try:
                symlink_path.symlink_to(pass_file)
            except OSError:
                symlink_path = None
            if symlink_path is not None:
                proc_sym = subprocess.run(
                    [sys.executable, str(script), str(pass_file), "--out", str(symlink_path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc_sym.returncode, 2)
                self.assertEqual(pass_file.read_bytes(), pass_bytes)

            alias_path = tmp / "alias_other_name.json"
            alias_path.write_bytes(b"placeholder")
            with mock.patch.object(os.path, "samefile", return_value=True):
                self.assertTrue(bc._paths_alias_same_file(pass_file, alias_path))
                rc = bc.main([str(pass_file), "--out", str(alias_path)])
                self.assertEqual(rc, 2)
                self.assertEqual(alias_path.read_bytes(), b"placeholder")

    def test_stdin_dash_redirect_protection_utf8_and_new_file_output(self) -> None:
        script = Path(__file__).resolve().parent / "boundary_check.py"
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)

            # 1) Valid input redirected to stdin with --out pointing to the same file -> must refuse & preserve
            pass_file = tmp / "stdin_pass.json"
            pass_bytes = json.dumps(make_clean_rows(489)).encode("utf-8")
            pass_file.write_bytes(pass_bytes)
            with pass_file.open("rb") as f_in:
                proc_same = subprocess.run(
                    [sys.executable, str(script), "-", "--out", str(pass_file)],
                    stdin=f_in,
                    capture_output=True,
                    text=True,
                    check=False,
                )
            self.assertEqual(proc_same.returncode, 2)
            err_same = json.loads(proc_same.stderr)
            self.assertEqual(err_same["error_type"], "output_overwrites_input")
            self.assertEqual(pass_file.read_bytes(), pass_bytes)

            # 2) Invalid UTF-8 redirected to stdin with --out pointing to the same file -> must refuse & preserve
            bad_utf8_file = tmp / "stdin_bad_utf8.json"
            bad_utf8_bytes = b'[{"id": "\xff\xfe\x80"}]'
            bad_utf8_file.write_bytes(bad_utf8_bytes)
            with bad_utf8_file.open("rb") as f_in:
                proc_bad_same = subprocess.run(
                    [sys.executable, str(script), "-", "--out", str(bad_utf8_file)],
                    stdin=f_in,
                    capture_output=True,
                    text=True,
                    check=False,
                )
            self.assertEqual(proc_bad_same.returncode, 2)
            err_bad_same = json.loads(proc_bad_same.stderr)
            self.assertEqual(err_bad_same["error_type"], "output_overwrites_input")
            self.assertEqual(bad_utf8_file.read_bytes(), bad_utf8_bytes)

            # 3) Invalid UTF-8 via stdin to stdout -> structured invalid_utf8 error (exit 2)
            proc_bad_stdout = subprocess.run(
                [sys.executable, str(script), "-"],
                input=bad_utf8_bytes,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc_bad_stdout.returncode, 2)
            err_bad_stdout = json.loads(proc_bad_stdout.stderr.decode("utf-8"))
            self.assertEqual(err_bad_stdout["error_type"], "invalid_utf8")

            # 4) Valid UTF-8-SIG via stdin to a brand-new --out file still works (exit 0)
            new_out = tmp / "new_report.json"
            bom_bytes = b"\xef\xbb\xbf" + pass_bytes
            proc_new = subprocess.run(
                [sys.executable, str(script), "-", "--out", str(new_out)],
                input=bom_bytes,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc_new.returncode, 0, msg=proc_new.stderr.decode("utf-8", errors="replace"))
            written = json.loads(new_out.read_text(encoding="utf-8"))
            self.assertTrue(written["overall_verdict"]["passed"])

            # 5) StringIO in-process compatibility for sys.stdin
            fake_out = io.StringIO()
            with mock.patch.object(sys, "stdin", io.StringIO(json.dumps(make_clean_rows(489)))), mock.patch.object(
                sys, "stdout", fake_out
            ):
                rc = bc.main(["-"])
            self.assertEqual(rc, 0)
            self.assertTrue(json.loads(fake_out.getvalue())["overall_verdict"]["passed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
