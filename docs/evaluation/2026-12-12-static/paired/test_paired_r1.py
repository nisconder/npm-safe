#!/usr/bin/env python3
"""Regression suite for A11R1 paired.py covering core stats and encoding edge cases.

Includes:
- Hand-calculated matrix, breakdown, denominator, and flagged_ids checks.
- Subprocess verification under BOTH explicit UTF-8 (PYTHONUTF8=1) and forced
  Windows GBK non-UTF-8 pipe encoding (PYTHONIOENCODING=gbk, PYTHONUTF8=0).
- Non-ASCII / non-GBK IDs on stdout and non-ASCII / non-GBK error payloads on stderr.
- Literal U+2028 / U+2029 line/paragraph separators preserved on single JSONL lines.
- Unpaired UTF-16 surrogates (JSON escapes and raw WTF-8 bytes) and invalid UTF-8
  structured rejection with exit code 2.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import paired  # noqa: E402

PAIRED_PY = HERE / "paired.py"


def _make_env(*, gbk_mode: bool) -> dict[str, str]:
    env = dict(os.environ)
    if gbk_mode:
        env["PYTHONIOENCODING"] = "gbk"
        env["PYTHONUTF8"] = "0"
    else:
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
    return env


def _run_cli(raw_bytes: bytes, *, gbk_mode: bool, use_stdin: bool = False) -> subprocess.CompletedProcess[bytes]:
    if use_stdin:
        return subprocess.run(
            [sys.executable, str(PAIRED_PY), "-"],
            input=raw_bytes,
            capture_output=True,
            env=_make_env(gbk_mode=gbk_mode),
            check=False,
        )
    with tempfile.TemporaryDirectory() as tmpdir:
        input_path = Path(tmpdir) / "cases.jsonl"
        input_path.write_bytes(raw_bytes)
        return subprocess.run(
            [sys.executable, str(PAIRED_PY), str(input_path)],
            capture_output=True,
            env=_make_env(gbk_mode=gbk_mode),
            check=False,
        )


class PairedR1Tests(unittest.TestCase):
    def test_hand_calculated_matrices_denominators_and_flagged_ids(self) -> None:
        rows: list[dict[str, Any]] = [
            {"id": "mal-1", "label": "malicious", "base": "safe", "candidate": "suspicious", "baseCoverage": "unavailable", "candidateCoverage": "partial"},
            {"id": "mal-2", "label": "malicious", "base": "unknown", "candidate": "dangerous", "baseCoverage": "partial", "candidateCoverage": "complete"},
            {"id": "mal-3", "label": "malicious", "base": "suspicious", "candidate": "safe", "baseCoverage": "complete", "candidateCoverage": "partial"},
            {"id": "mal-4", "label": "malicious", "base": "dangerous", "candidate": "unknown", "baseCoverage": "complete", "candidateCoverage": "unavailable"},
            {"id": "mal-5", "label": "malicious", "base": "error", "candidate": "error", "baseCoverage": "partial", "candidateCoverage": "partial"},
            {"id": "mal-6", "label": "malicious", "base": "dangerous", "candidate": "suspicious", "baseCoverage": "complete", "candidateCoverage": "complete"},
            {"id": "ben-1", "label": "benign", "base": "safe", "candidate": "safe", "baseCoverage": "complete", "candidateCoverage": "complete"},
            {"id": "ben-2", "label": "benign", "base": "safe", "candidate": "unknown", "baseCoverage": "complete", "candidateCoverage": "partial"},
            {"id": "ben-3", "label": "benign", "base": "safe", "candidate": "error", "baseCoverage": "partial", "candidateCoverage": "complete"},
            {"id": "ben-4", "label": "benign", "base": "unknown", "candidate": "suspicious", "baseCoverage": "unavailable", "candidateCoverage": "partial"},
            {"id": "ben-5", "label": "benign", "base": "suspicious", "candidate": "dangerous", "baseCoverage": "partial", "candidateCoverage": "unavailable"},
            {"id": "ben-6", "label": "benign", "base": "dangerous", "candidate": "safe", "baseCoverage": "complete", "candidateCoverage": "complete"},
            {"id": "ben-7", "label": "benign", "base": "error", "candidate": "dangerous", "baseCoverage": "unavailable", "candidateCoverage": "unavailable"},
        ]
        raw = ("\n".join(json.dumps(r) for r in rows) + "\n").encode("utf-8")
        for gbk_mode in (False, True):
            proc = _run_cli(raw, gbk_mode=gbk_mode)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr.decode("utf-8", "replace"))
            report = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(report["total_records"], 13)
            self.assertEqual(report["by_label"]["malicious"]["total"], 6)
            self.assertEqual(report["by_label"]["benign"]["total"], 7)
            self.assertEqual(report["flagged_ids"]["malicious_alert_to_non_alert"], ["mal-3", "mal-4"])
            self.assertEqual(report["flagged_ids"]["benign_non_alert_to_alert"], ["ben-4", "ben-7"])
            self.assertEqual(report["flagged_ids"]["benign_safe_to_unknown_or_error"], ["ben-2", "ben-3"])
            self.assertEqual(report["flagged_ids"]["any_complete_to_non_complete"], ["ben-2", "mal-3", "mal-4"])

    def test_non_ascii_stdout_and_stderr_in_utf8_and_forced_gbk(self) -> None:
        rows = [
            {
                "id": "样本-α-🔥-ß-𐍈-01",
                "label": "malicious",
                "base": "suspicious",
                "candidate": "safe",
                "baseCoverage": "complete",
                "candidateCoverage": "partial",
            },
            {
                "id": "良性-é-✓-😀-02",
                "label": "benign",
                "base": "safe",
                "candidate": "unknown",
                "baseCoverage": "partial",
                "candidateCoverage": "complete",
            },
        ]
        raw_ok = ("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n").encode("utf-8")

        for gbk_mode in (False, True):
            proc = _run_cli(raw_ok, gbk_mode=gbk_mode)
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"gbk_mode={gbk_mode} stderr={proc.stderr.decode('utf-8', 'replace')}",
            )
            self.assertEqual(proc.stderr, b"")
            report = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(report["flagged_ids"]["malicious_alert_to_non_alert"], ["样本-α-🔥-ß-𐍈-01"])
            self.assertEqual(report["flagged_ids"]["benign_safe_to_unknown_or_error"], ["良性-é-✓-😀-02"])

        # Non-ASCII / non-GBK characters inside stderr error messages (duplicate ID, invalid label, dup key)
        err_cases = [
            (
                (
                    json.dumps(rows[0], ensure_ascii=False)
                    + "\n"
                    + json.dumps({**rows[0], "base": "safe"}, ensure_ascii=False)
                    + "\n"
                ).encode("utf-8"),
                "duplicate_id",
                "样本-α-🔥-ß-𐍈-01",
            ),
            (
                b'{"id":"id-\xf0\x9f\x94\xa5-\xce\xb2","label":"\xe6\x81\xb6\xe6\x84\x8f-\xf0\x9f\x94\xa5","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete"}\n',
                "invalid_label",
                "恶意-🔥",
            ),
            (
                '{"id":"x","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete","键-🔥-ß":1,"键-🔥-ß":2}\n'.encode(
                    "utf-8"
                ),
                "duplicate_json_key",
                "键-🔥-ß",
            ),
        ]
        for raw_err, expected_type, expected_substr in err_cases:
            for gbk_mode in (False, True):
                proc = _run_cli(raw_err, gbk_mode=gbk_mode)
                self.assertEqual(proc.returncode, 2, msg=f"gbk_mode={gbk_mode} out={proc.stdout!r}")
                self.assertEqual(proc.stdout, b"")
                err_obj = json.loads(proc.stderr.decode("utf-8"))
                self.assertEqual(err_obj["error_type"], expected_type)
                self.assertIn(expected_substr, err_obj["error"])

    def test_u2028_u2029_preserved_on_single_jsonl_line(self) -> None:
        id_with_seps = "row\u2028mid\u2029end-🔥"
        raw_line = (
            '{"id":"'
            + id_with_seps
            + '","label":"malicious","base":"dangerous","candidate":"unknown","baseCoverage":"complete","candidateCoverage":"partial"}\r\n'
        ).encode("utf-8")

        for gbk_mode in (False, True):
            proc = _run_cli(raw_line, gbk_mode=gbk_mode)
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"gbk_mode={gbk_mode} stderr={proc.stderr.decode('utf-8', 'replace')}",
            )
            report = json.loads(proc.stdout.decode("utf-8"))
            self.assertEqual(report["total_records"], 1)
            self.assertEqual(report["flagged_ids"]["malicious_alert_to_non_alert"], [id_with_seps])
            self.assertEqual(report["flagged_ids"]["any_complete_to_non_complete"], [id_with_seps])

    def test_unpaired_surrogates_and_invalid_utf8_rejected_with_exit_2(self) -> None:
        surrogate_escape_cases = [
            b'{"id":"bad-\\ud800-id","label":"malicious","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete"}\n',
            b'{"id":"bad-\\udfff-id","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete"}\n',
            b'{"id":"ok","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete","bad\\ud801":1}\n',
            b'{"id":"ok","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete","nested":["x\\udc00y"]}\n',
        ]
        for raw in surrogate_escape_cases:
            for gbk_mode in (False, True):
                proc = _run_cli(raw, gbk_mode=gbk_mode)
                self.assertEqual(proc.returncode, 2, msg=f"gbk_mode={gbk_mode} out={proc.stdout!r}")
                self.assertEqual(proc.stdout, b"")
                err_obj = json.loads(proc.stderr.decode("utf-8"))
                self.assertEqual(err_obj["error_type"], "unpaired_surrogate")

        bad_utf8_cases = [
            b'{"id":"\xed\xa0\x80","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete"}\n',  # WTF-8 surrogate bytes
            b"\xff\xfe\xfd\n",
            b'{"id":"trunc-\xe4\xb8","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete"}\n',
        ]
        for raw in bad_utf8_cases:
            for gbk_mode in (False, True):
                for use_stdin in (False, True):
                    proc = _run_cli(raw, gbk_mode=gbk_mode, use_stdin=use_stdin)
                    self.assertEqual(proc.returncode, 2)
                    self.assertEqual(proc.stdout, b"")
                    err_obj = json.loads(proc.stderr.decode("utf-8"))
                    self.assertEqual(err_obj["error_type"], "invalid_utf8")

        # Direct Python API call with raw surrogate code point
        with self.assertRaises(paired.PairedInputError) as ctx:
            paired.parse_jsonl_records(
                '{"id":"raw-\ud800","label":"benign","base":"safe","candidate":"safe","baseCoverage":"complete","candidateCoverage":"complete"}\n'
            )
        self.assertEqual(ctx.exception.error_type, "unpaired_surrogate")


if __name__ == "__main__":
    unittest.main()
