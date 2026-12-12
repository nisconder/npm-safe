"""Offline validator for A10 benign npm control metadata (controls.jsonl)."""

import datetime
import json
import os
import re
import unittest

DIR = os.path.dirname(os.path.abspath(__file__))
JSONL_PATH = os.path.join(DIR, "controls.jsonl")

REQUIRED_KEYS = {
    "name",
    "version",
    "time",
    "source",
    "integrity",
    "tarball",
    "hasInstallScripts",
    "hasBin",
    "repository",
}
CUTOFF_UTC = datetime.datetime(2026, 11, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)
XYZ_RE = re.compile(r"^\d+\.\d+\.\d+$")
UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


class TestControlsJsonl(unittest.TestCase):
    def test_controls_schema_and_acceptance_thresholds(self):
        with open(JSONL_PATH, "rb") as fb:
            raw_bytes = fb.read()
        self.assertFalse(raw_bytes.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM is forbidden")
        text = raw_bytes.decode("utf-8")
        lines = [line for line in text.splitlines() if line.strip() != ""]

        seen_names = set()
        install_count = 0
        bin_count = 0

        for idx, line in enumerate(lines, start=1):
            obj = json.loads(line)
            self.assertEqual(set(obj.keys()), REQUIRED_KEYS, f"Line {idx} keys mismatch")

            name = obj["name"]
            version = obj["version"]
            ts = obj["time"]
            source = obj["source"]
            integrity = obj["integrity"]
            tarball = obj["tarball"]
            has_install = obj["hasInstallScripts"]
            has_bin = obj["hasBin"]
            repo = obj["repository"]

            self.assertIsInstance(name, str)
            self.assertTrue(name)
            self.assertNotIn(name, seen_names, f"Duplicate package name: {name}")
            seen_names.add(name)

            self.assertIsInstance(version, str)
            self.assertRegex(version, XYZ_RE, f"Invalid x.y.z version on {name}: {version}")

            self.assertIsInstance(ts, str)
            self.assertRegex(ts, UTC_ISO_RE, f"Timestamp not UTC Z format on {name}: {ts}")
            dt = datetime.datetime.fromisoformat(ts[:-1] + "+00:00")
            self.assertLess(dt, CUTOFF_UTC, f"Publish time >= 2026-11-01 UTC on {name}: {ts}")

            self.assertIsInstance(source, str)
            self.assertTrue(source.startswith("https://registry.npmjs.org/"), f"Non-official source on {name}: {source}")
            self.assertTrue(source.endswith(f"/{version}"), f"Source URL missing version suffix on {name}: {source}")

            self.assertIsInstance(integrity, str)
            self.assertTrue(integrity.startswith("sha512-"), f"Integrity must start with sha512- on {name}")

            self.assertIsInstance(tarball, str)
            self.assertTrue(tarball.startswith("https://registry.npmjs.org/"), f"Non-official tarball URL on {name}")
            self.assertTrue(tarball.endswith(".tgz"))

            self.assertIn(has_install, (True, False, None))
            self.assertIn(has_bin, (True, False, None))
            self.assertTrue(has_install is True or has_bin is True, f"Expected install hook or bin on {name}")

            if has_install is True:
                install_count += 1
            if has_bin is True:
                bin_count += 1

            self.assertTrue(repo is None or (isinstance(repo, str) and bool(repo.strip())))

        self.assertGreaterEqual(len(seen_names), 32, f"Need >= 32 packages, got {len(seen_names)}")
        self.assertGreaterEqual(install_count, 8, f"Need >= 8 install hook packages, got {install_count}")
        self.assertGreaterEqual(bin_count, 12, f"Need >= 12 bin packages, got {bin_count}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
