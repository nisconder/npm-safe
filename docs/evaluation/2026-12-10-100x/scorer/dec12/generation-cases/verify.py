"""Exercise the committed CLI against the original synthetic vectors, offline."""
import hashlib
import io
import json
from contextlib import closing, redirect_stdout
from pathlib import Path
import runpy
import sqlite3
import tempfile
import unittest
from unittest.mock import Mock, patch


HERE = Path(__file__).resolve().parent
BUILDER = HERE.parents[5] / "packages/core/scripts/build-malware-index.py"


class SnapshotCheck(unittest.TestCase):
    def test_original_vectors(self):
        program = runpy.run_path(str(BUILDER))
        handoff = json.loads((HERE / "handoff.json").read_bytes())
        expected = {f["path"]: f["sha256"] for f in handoff["files"]}
        raw = (HERE / "cases.jsonl").read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), expected["cases.jsonl"])
        cases = [json.loads(row) for row in raw.splitlines()]
        self.assertEqual(len(cases), 28)
        self.assertEqual(len({r["id"] for r in cases}), len(cases))
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / "fixture #1.sqlite"
            with closing(sqlite3.connect(output)) as db:
                db.executescript("""
                    PRAGMA application_id=0x4E534D49;
                    PRAGMA user_version=1;
                    CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT);
                    CREATE TABLE versions(name, version, id);
                    CREATE TABLE ranges(name, id, events);
                """)
            for row in cases:
                with self.subTest(row=row["id"]):
                    with closing(sqlite3.connect(output)) as db, db:
                        db.execute("DELETE FROM metadata")
                        values = dict(row["local"], schema="1")
                        db.executemany("INSERT INTO metadata VALUES(?, ?)", values.items())
                    before = output.read_bytes()
                    response = io.BytesIO(json.dumps(row["remote"]).encode())
                    client = Mock(return_value=response)
                    stdout = io.StringIO()
                    args = ["builder", "--check-updates", "--output", str(output)]
                    with patch.dict(program["main"].__globals__, {"urlopen": client}), patch("sys.argv", args):
                        with self.assertRaises(SystemExit) as exit_status, redirect_stdout(stdout):
                            program["main"]()
                    self.assertEqual(json.loads(stdout.getvalue())["status"], row["expected"])
                    self.assertEqual(exit_status.exception.code, {"current": 0, "error": 1}.get(row["expected"], 3))
                    self.assertEqual(output.read_bytes(), before)
                    if client.called:
                        client.assert_called_once_with(program["OBJECT"], timeout=40)


if __name__ == "__main__":
    unittest.main()
