"""Failure modes for the aggregate checker. Uses no source archives."""
import copy
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import verify


class EvaluationTest(unittest.TestCase):
    def test_recorded_summary_and_no_double_counting(self):
        result = verify.summarize()
        self.assertEqual(result, verify.read("summary.json"))
        groups = result["panels"]
        self.assertEqual((groups["screened"]["registered"], groups["screened"]["scored"]), (116, 111))
        self.assertEqual(groups["original-malicious"]["candidate"]["unknown"], 1)
        self.assertEqual(groups["fresh"]["scored"], 4)
        self.assertEqual(result["oldReview"]["maximumCallsAtRecordedCost"], 1)

    def test_tampered_input_fails_before_recount(self):
        evidence = verify.read("evidence.json")
        evidence["panels"]["history"]["sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "input digest"):
            verify.compare_panels(evidence, verify.read("candidate-lock.json"))

    def test_empty_build_is_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, "runtime"):
                verify.verify_sources(verify.read("evidence.json"), Path(folder))

    def test_unavailable_inputs_are_not_paired_but_unknown_is_a_miss(self):
        pair = {"id": "one", "label": "malicious", "base": "suspicious", "candidate": "unknown",
                "baseCoverage": "complete", "candidateCoverage": "partial", "status": "verified"}
        other = {"id": "two", "label": "malicious", "status": "http-404"}
        result = verify.score([pair, other])
        self.assertEqual((result["registered"], result["scored"]), (2, 1))
        self.assertEqual(result["lostAlerts"], ["one"])
        self.assertEqual(result["coverageLosses"], ["one"])
        self.assertEqual(result["candidate"]["alerts"], 0)
        self.assertEqual(result["candidate"]["safe"], 0)

    def test_independent_matrix_rejects_a_changed_scorer(self):
        rows = [{"id": "normal", "label": "benign", "base": "safe", "candidate": "unknown",
                 "baseCoverage": "complete", "candidateCoverage": "complete", "status": "verified"}]
        use = verify.paired.score_paired_records

        def broken(records):
            result = copy.deepcopy(use(records))
            result["by_label"]["benign"]["verdict_transition_5x5"]["safe"]["unknown"] = 0
            return result

        with mock.patch.object(verify.paired, "score_paired_records", side_effect=broken):
            with self.assertRaisesRegex(ValueError, "verdict migration"):
                verify.score(rows)

    def test_missing_information_never_becomes_a_positive_observation(self):
        rows = [{"candidate": "safe", "candidateRules": ["b", "a"]},
                {"candidate": "safe", "candidateRules": []}, {"status": "unavailable"}]
        other = [{"candidate": "safe", "candidateRules": ["a", "b"]},
                 {"candidate": "unknown", "candidateRules": []}]
        result = verify.compare_signals(rows, other)
        self.assertEqual(result["missedSafe"], 2)
        self.assertEqual(result["sharedWithControls"], 1)
        self.assertEqual(result["maxAdditionalAlertsWithNoLostClearances"], 1)


if __name__ == "__main__":
    unittest.main()
