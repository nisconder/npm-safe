#!/usr/bin/env python3
"""Unit & analytical boundary tests for binom_check.py (Python stdlib only)."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import binom_check as bc  # noqa: E402

BINOM_PY = HERE / "binom_check.py"


def exact_fraction_cdf_le(errors: int, total: int, prob: Fraction) -> Fraction:
    """Independent exact rational binomial CDF sum_{i=0..k} C(n, i) p^i (1-p)^(n-i)."""
    q = Fraction(1) - prob
    acc = Fraction(0)
    for i in range(errors + 1):
        acc += math.comb(total, i) * (prob**i) * (q ** (total - i))
    return acc


def run_cli(*args: str, gbk_mode: bool = False) -> subprocess.CompletedProcess[bytes]:
    env = dict(os.environ)
    if gbk_mode:
        env["PYTHONIOENCODING"] = "gbk"
        env["PYTHONUTF8"] = "0"
    else:
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
    return subprocess.run(
        [sys.executable, str(BINOM_PY), *args],
        capture_output=True,
        env=env,
        check=False,
    )


class BinomialCheckTests(unittest.TestCase):
    def test_analytical_closed_form_boundaries_and_exact_cdf(self) -> None:
        # 1) Zero trial errors closed form: p_upper = 1 - alpha^(1/n)
        self.assertAlmostEqual(bc.clopper_pearson_upper(0, 4, "0.9375"), 0.5, places=15)
        self.assertAlmostEqual(
            bc.clopper_pearson_upper(0, 10, "0.95"),
            1.0 - (0.05 ** 0.1),
            places=14,
        )

        # 2) k = n - 1 closed form: p_upper = confidence^(1/n)
        self.assertAlmostEqual(bc.clopper_pearson_upper(1, 2, "0.25"), 0.5, places=15)
        self.assertAlmostEqual(bc.clopper_pearson_upper(2, 3, "0.125"), 0.5, places=15)
        self.assertAlmostEqual(bc.clopper_pearson_upper(3, 4, "0.1296"), 0.6, places=15)

        # 3) Symmetric interior closed form: n=3, k=1, conf=0.5 => P(Bin(3, 0.5) <= 1) = (1+3)/8 = 0.5
        self.assertAlmostEqual(bc.clopper_pearson_upper(1, 3, "0.5"), 0.5, places=13)
        self.assertEqual(exact_fraction_cdf_le(1, 3, Fraction(1, 2)), Fraction(1, 2))

        # 4) Cross-check intermediate points against independent exact rational CDF
        for k, n, conf_str in [(2, 12, "0.95"), (5, 25, "0.99"), (0, 20, "0.9"), (9, 10, "0.95")]:
            p_up = bc.clopper_pearson_upper(k, n, conf_str)
            alpha = 1.0 - float(conf_str)
            cdf_at_p_up = float(exact_fraction_cdf_le(k, n, Fraction(p_up)))
            self.assertAlmostEqual(cdf_at_p_up, alpha, places=11)

    def test_rounding_boundary_counterexamples(self) -> None:
        # Counterexample A: exact required n = ln(0.0624)/ln(0.5) = 4.00231...
        # Naive round(4.00231) == 4 falsely passes, yet at n=4, p_upper = 0.500200... > 0.5.
        res_n4 = bc.evaluate_comparative_trial(
            baseline_errors=1,
            baseline_total=1,
            improvement_factor="2",
            confidence="0.9376",
            trial_errors=0,
            trial_total=4,
        )
        self.assertEqual(res_n4["target_error_rate"], 0.5)
        self.assertEqual(res_n4["min_zero_error_trials"], 5)
        self.assertGreater(res_n4["one_sided_upper_bound"], 0.5)
        self.assertFalse(res_n4["supports_target"])

        res_n5 = bc.evaluate_comparative_trial(
            baseline_errors=1,
            baseline_total=1,
            improvement_factor="2",
            confidence="0.9376",
            trial_errors=0,
            trial_total=5,
        )
        self.assertLess(res_n5["one_sided_upper_bound"], 0.5)
        self.assertTrue(res_n5["supports_target"])

        # Counterexample B: exact integer boundary (1 - 0.5)^4 == 0.0625 == 1 - 0.9375
        # Must NOT drift to n_min = 5 due to IEEE-754 log/float rounding.
        res_exact = bc.evaluate_comparative_trial(
            baseline_errors=1,
            baseline_total=1,
            improvement_factor="2",
            confidence="0.9375",
            trial_errors=0,
            trial_total=4,
        )
        self.assertEqual(res_exact["min_zero_error_trials"], 4)
        self.assertAlmostEqual(res_exact["one_sided_upper_bound"], 0.5, places=15)
        self.assertAlmostEqual(res_exact["p_value_at_target"], 0.0625, places=15)
        self.assertTrue(res_exact["supports_target"])

        # Counterexample C: target=0.2, conf=0.95 => ln(0.05)/ln(0.8) = 13.4251...
        # round() gives 13 (fails since 1 - 0.05^(1/13) = 0.20588 > 0.2); Rule-of-Three gives 15; exact is 14.
        res_c13 = bc.evaluate_comparative_trial(
            baseline_errors=2,
            baseline_total=5,
            improvement_factor="2",
            confidence="0.95",
            trial_errors=0,
            trial_total=13,
        )
        self.assertEqual(res_c13["min_zero_error_trials"], 14)
        self.assertFalse(res_c13["supports_target"])

        res_c14 = bc.evaluate_comparative_trial(
            baseline_errors=2,
            baseline_total=5,
            improvement_factor="2",
            confidence="0.95",
            trial_errors=0,
            trial_total=14,
        )
        self.assertTrue(res_c14["supports_target"])

    def test_zero_samples_all_errors_confidences_and_invalid_inputs(self) -> None:
        # All trial errors (k == n) => upper bound = 1.0, supports_target = False
        res_all_fail = bc.evaluate_comparative_trial(
            baseline_errors=10,
            baseline_total=100,
            improvement_factor="2",
            confidence="0.95",
            trial_errors=12,
            trial_total=12,
        )
        self.assertEqual(res_all_fail["one_sided_upper_bound"], 1.0)
        self.assertFalse(res_all_fail["supports_target"])

        # Zero baseline errors => target_error_rate = 0.0, unreachable min_zero_error_trials = None
        res_zero_base = bc.evaluate_comparative_trial(
            baseline_errors=0,
            baseline_total=50,
            improvement_factor="2",
            confidence="0.95",
            trial_errors=0,
            trial_total=50,
        )
        self.assertEqual(res_zero_base["target_error_rate"], 0.0)
        self.assertIsNone(res_zero_base["min_zero_error_trials"])
        self.assertFalse(res_zero_base["supports_target"])

        # Extreme valid confidences
        low_conf = bc.clopper_pearson_upper(0, 10, "0.001")
        high_conf = bc.clopper_pearson_upper(0, 10, "0.9999")
        self.assertLess(low_conf, high_conf)

        # Invalid inputs must raise ValidationError
        invalid_kwargs_list: list[dict[str, Any]] = [
            # Zero sample counts
            {"baseline_errors": 0, "baseline_total": 0, "improvement_factor": 2, "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 2, "confidence": 0.95, "trial_errors": 0, "trial_total": 0},
            # Negative / out-of-range counts
            {"baseline_errors": -1, "baseline_total": 10, "improvement_factor": 2, "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 11, "baseline_total": 10, "improvement_factor": 2, "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 2, "confidence": 0.95, "trial_errors": -1, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 2, "confidence": 0.95, "trial_errors": 11, "trial_total": 10},
            # Invalid improvement factors / target > 1
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 0, "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": -2, "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": float("nan"), "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": float("inf"), "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 9, "baseline_total": 10, "improvement_factor": "0.5", "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
            # Invalid confidences
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 2, "confidence": 0.0, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 2, "confidence": 1.0, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 2, "confidence": -0.5, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 2, "confidence": 1.2, "trial_errors": 0, "trial_total": 10},
            {"baseline_errors": 1, "baseline_total": 10, "improvement_factor": 2, "confidence": "NaN", "trial_errors": 0, "trial_total": 10},
            # Boolean masquerading as int
            {"baseline_errors": True, "baseline_total": 10, "improvement_factor": 2, "confidence": 0.95, "trial_errors": 0, "trial_total": 10},
        ]
        for kwargs in invalid_kwargs_list:
            with self.assertRaises(bc.ValidationError, msg=f"Did not reject {kwargs!r}"):
                bc.evaluate_comparative_trial(**kwargs)

    def test_synthetic_non_iid_and_subgroup_counterexamples(self) -> None:
        # Counterexample 1: Clustered clones (10 independent clusters x 10 duplicates = 100 rows, 0 errors).
        # Treating correlated clones as n=100 i.i.d. claims upper bound ~2.95%, whereas effective independent
        # cluster count n_eff=10 actually permits up to ~25.89% cluster-level error rate!
        clustered_rows = [{"cluster": c, "copy": j, "error": 0} for c in range(10) for j in range(10)]
        nominal_upper = bc.clopper_pearson_upper(
            sum(r["error"] for r in clustered_rows), len(clustered_rows), "0.95"
        )
        cluster_upper = bc.clopper_pearson_upper(0, len({r["cluster"] for r in clustered_rows}), "0.95")
        self.assertLess(nominal_upper, 0.03)
        self.assertGreater(cluster_upper, 0.25)

        # Counterexample 2: Pooled benchmark hides subgroup failure (90 easy @ 0 err + 10 hard @ 3 err).
        pooled_upper = bc.clopper_pearson_upper(3, 100, "0.95")
        hard_subgroup_upper = bc.clopper_pearson_upper(3, 10, "0.95")
        self.assertLess(pooled_upper, 0.08)
        self.assertGreater(hard_subgroup_upper, 0.60)

        res = bc.evaluate_comparative_trial(
            baseline_errors=10,
            baseline_total=100,
            improvement_factor="2",
            confidence="0.95",
            trial_errors=0,
            trial_total=59,
        )
        notice = res["assumptions_and_scope_limits"].lower()
        self.assertIn("i.i.d.", notice)
        self.assertIn("subgroup", notice)
        self.assertIn("prospective", notice)

    def test_cli_utf8_gbk_and_exit_codes(self) -> None:
        for gbk_mode in (False, True):
            proc_ok = run_cli(
                "--baseline-errors", "10",
                "--baseline-total", "100",
                "--improvement-factor", "2",
                "--confidence", "0.95",
                "--trial-errors", "0",
                "--trial-total", "59",
                gbk_mode=gbk_mode,
            )
            self.assertEqual(proc_ok.returncode, 0, msg=proc_ok.stderr.decode("utf-8", "replace"))
            payload = json.loads(proc_ok.stdout.decode("utf-8"))
            self.assertEqual(payload["min_zero_error_trials"], 59)
            self.assertTrue(payload["supports_target"])
            self.assertLessEqual(payload["one_sided_upper_bound"], payload["target_error_rate"])

            proc_bad = run_cli(
                "--baseline-errors", "1",
                "--baseline-total", "0",
                "--improvement-factor", "2",
                "--confidence", "0.95",
                "--trial-errors", "0",
                "--trial-total", "10",
                gbk_mode=gbk_mode,
            )
            self.assertEqual(proc_bad.returncode, 2)
            err = json.loads(proc_bad.stderr.decode("utf-8"))
            self.assertEqual(err["error_type"], "zero_or_negative_total")


if __name__ == "__main__":
    unittest.main()
