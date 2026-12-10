#!/usr/bin/env python3
"""Tests for verify_git_blobs.py using an isolated temporary synthetic Git repo."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_git_blobs as vgb  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=vgb._git_env(),
        check=True,
    )
    return proc.stdout.strip()


def _create_two_version_repo(repo: Path) -> dict[str, object]:
    """Create a synthetic Git repo with two committed versions using LF bytes."""
    _git(repo, "init")
    _git(repo, "config", "user.name", "Synthetic Tester")
    _git(repo, "config", "user.email", "tester@example.invalid")
    _git(repo, "config", "core.autocrlf", "false")

    nested = repo / "src" / "tool.py"
    nested.parent.mkdir(parents=True, exist_ok=True)

    v1_tool_bytes = b"def version():\n    return 'v1'\n"
    v1_note_bytes = b"release-1\n"
    nested.write_bytes(v1_tool_bytes)
    (repo / "README.txt").write_bytes(v1_note_bytes)
    _git(repo, "add", "src/tool.py", "README.txt")
    _git(repo, "commit", "-m", "v1")
    commit_v1 = _git(repo, "rev-parse", "HEAD")

    v2_tool_bytes = b"def version():\n    return 'v2'\n"
    nested.write_bytes(v2_tool_bytes)
    _git(repo, "add", "src/tool.py")
    _git(repo, "commit", "-m", "v2")
    commit_v2 = _git(repo, "rev-parse", "HEAD")

    return {
        "v1": commit_v1,
        "v2": commit_v2,
        "v1_tool_sha": hashlib.sha256(v1_tool_bytes).hexdigest(),
        "v1_note_sha": hashlib.sha256(v1_note_bytes).hexdigest(),
        "v2_tool_sha": hashlib.sha256(v2_tool_bytes).hexdigest(),
        "v2_tool_bytes": v2_tool_bytes,
    }


class GitBlobVerifierTests(unittest.TestCase):
    def test_verifies_two_versions_and_ignores_dirty_crlf_working_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir) / "repo"
            repo.mkdir()
            info = _create_two_version_repo(repo)

            # Dirty working tree with uncommitted CRLF modification and untracked file
            (repo / "src" / "tool.py").write_bytes(b"def version():\r\n    return 'dirty-uncommitted'\r\n")
            (repo / "UNTRACKED.txt").write_bytes(b"temp\r\n")
            status_before = _git(repo, "status", "--porcelain")
            head_before = _git(repo, "rev-parse", "HEAD")

            manifest = [
                {"commit": info["v1"], "path": "src/tool.py", "sha256": info["v1_tool_sha"]},
                {"commit": info["v1"], "path": "README.txt", "sha256": info["v1_note_sha"]},
                {"commit": info["v2"], "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
            ]
            manifest_path = Path(tmpdir) / "manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parent / "verify_git_blobs.py"),
                    "--repo",
                    str(repo),
                    "--manifest",
                    str(manifest_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["ok"])
            self.assertEqual(report["summary"]["total_entries"], 3)
            self.assertEqual(report["summary"]["passed_count"], 3)
            self.assertEqual(report["summary"]["failed_count"], 0)

            # Ensure read-only execution never modified repo HEAD or working tree
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), head_before)
            self.assertEqual(_git(repo, "status", "--porcelain"), status_before)

            # Also verify CRLF hash of committed LF blob is rejected
            crlf_bytes = info["v2_tool_bytes"].replace(b"\n", b"\r\n")
            crlf_sha = hashlib.sha256(crlf_bytes).hexdigest()
            crlf_report = vgb.verify_manifest(
                repo,
                [{"commit": info["v2"], "path": "src/tool.py", "sha256": crlf_sha}],
            )
            self.assertFalse(crlf_report["ok"])
            self.assertEqual(crlf_report["items"][0]["status"], "sha256_mismatch")

    def test_rejects_cross_version_sha_unknown_object_duplicates_and_bad_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir) / "repo"
            repo.mkdir()
            info = _create_two_version_repo(repo)
            blob_oid = _git(repo, "rev-parse", f"{info['v2']}:src/tool.py")

            manifest = [
                # 0: SHA copied from v1 onto v2 path -> mismatch
                {"commit": info["v2"], "path": "src/tool.py", "sha256": info["v1_tool_sha"]},
                # 1: Unknown 40-hex commit object
                {"commit": "deadbeef" * 5, "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
                # 2: Valid blob OID passed instead of commit OID -> rejected as non-commit
                {"commit": blob_oid, "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
                # 3: Short SHA / ref rejected
                {"commit": str(info["v2"])[:12], "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
                # 4 & 5: Valid entry followed by duplicate (commit, path)
                {"commit": info["v1"], "path": "README.txt", "sha256": info["v1_note_sha"]},
                {"commit": info["v1"], "path": "README.txt", "sha256": info["v1_note_sha"]},
                # 6: Unix absolute path
                {"commit": info["v2"], "path": "/etc/passwd", "sha256": info["v2_tool_sha"]},
                # 7: Windows drive absolute path
                {"commit": info["v2"], "path": "C:/Windows/win.ini", "sha256": info["v2_tool_sha"]},
                # 8: Traversal out-of-bounds path
                {"commit": info["v2"], "path": "../outside.py", "sha256": info["v2_tool_sha"]},
                # 9: Nested traversal
                {"commit": info["v2"], "path": "src/../../outside.py", "sha256": info["v2_tool_sha"]},
            ]
            manifest_path = Path(tmpdir) / "bad_manifest.json"
            manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parent / "verify_git_blobs.py"),
                    "--repo",
                    str(repo),
                    "--manifest",
                    str(manifest_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            report = json.loads(proc.stdout)
            self.assertFalse(report["ok"])
            statuses = [item["status"] for item in report["items"]]
            self.assertEqual(
                statuses,
                [
                    "sha256_mismatch",
                    "unknown_commit",
                    "unknown_commit",
                    "invalid_commit_id",
                    "verified",
                    "duplicate_entry",
                    "invalid_path",
                    "invalid_path",
                    "invalid_path",
                    "invalid_path",
                ],
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
