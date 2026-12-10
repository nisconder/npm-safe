#!/usr/bin/env python3
"""Tests for revised verify_git_blobs.py using isolated temporary synthetic Git repos."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_git_blobs as vgb  # noqa: E402


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env if env is not None else vgb._git_env(),
        check=True,
    )
    return proc.stdout.strip()


def _create_two_version_repo(repo: Path, object_format: str = "sha1") -> dict[str, object]:
    """Create a synthetic Git repo with two committed versions using LF bytes."""
    init_args = ["init"]
    if object_format != "sha1":
        init_args.append(f"--object-format={object_format}")
    _git(repo, *init_args)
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
            self.assertEqual(report["object_format"], "sha1")
            self.assertEqual(report["commit_oid_length"], 40)
            self.assertEqual(report["summary"]["passed_count"], 3)
            self.assertEqual(_git(repo, "rev-parse", "HEAD"), head_before)
            self.assertEqual(_git(repo, "status", "--porcelain"), status_before)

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
                {"commit": info["v2"], "path": "src/tool.py", "sha256": info["v1_tool_sha"]},
                {"commit": "deadbeef" * 5, "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
                {"commit": blob_oid, "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
                {"commit": str(info["v2"])[:12], "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
                {"commit": info["v1"], "path": "README.txt", "sha256": info["v1_note_sha"]},
                {"commit": info["v1"], "path": "README.txt", "sha256": info["v1_note_sha"]},
                {"commit": info["v2"], "path": "/etc/passwd", "sha256": info["v2_tool_sha"]},
                {"commit": info["v2"], "path": "C:/Windows/win.ini", "sha256": info["v2_tool_sha"]},
                {"commit": info["v2"], "path": "../outside.py", "sha256": info["v2_tool_sha"]},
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
            self.assertEqual(
                [item["status"] for item in report["items"]],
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

    def test_ignores_local_replace_refs_and_rejects_spoofed_or_cross_version_sha(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir) / "repo"
            repo.mkdir()
            info = _create_two_version_repo(repo)

            # Create a spoofed blob in Git and attach a local replace ref onto v2's blob
            spoof_file = Path(tmpdir) / "spoof.bin"
            spoof_bytes = b"def version():\n    return 'spoofed-by-replace-ref'\n"
            spoof_file.write_bytes(spoof_bytes)
            spoof_blob = _git(repo, "hash-object", "-w", str(spoof_file))
            orig_v2_blob = _git(repo, "rev-parse", f"{info['v2']}:src/tool.py")
            _git(repo, "replace", orig_v2_blob, spoof_blob)

            # Sanity check: without --no-replace-objects, git cat-file shows the spoofed bytes
            spoofed_read = subprocess.run(
                ["git", "-C", str(repo), "cat-file", "blob", orig_v2_blob],
                capture_output=True,
                env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull),
                check=True,
            ).stdout
            self.assertEqual(spoofed_read, spoof_bytes)

            # Original valid objects across both versions still verify against true raw bytes
            ok_report = vgb.verify_manifest(
                repo,
                [
                    {"commit": info["v1"], "path": "src/tool.py", "sha256": info["v1_tool_sha"]},
                    {"commit": info["v2"], "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
                ],
            )
            self.assertTrue(ok_report["ok"])
            self.assertEqual(ok_report["summary"]["passed_count"], 2)

            # Cross-version SHA and spoofed-replace SHA are both rejected
            bad_report = vgb.verify_manifest(
                repo,
                [
                    {"commit": info["v2"], "path": "src/tool.py", "sha256": info["v1_tool_sha"]},
                    {
                        "commit": info["v2"],
                        "path": "README.txt",
                        "sha256": hashlib.sha256(spoof_bytes).hexdigest(),
                    },
                ],
            )
            self.assertFalse(bad_report["ok"])
            self.assertEqual([x["status"] for x in bad_report["items"]], ["sha256_mismatch", "sha256_mismatch"])

    def test_ignores_inherited_git_dir_and_object_env_overrides(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo_a = Path(tmpdir) / "repo_a"
            repo_b = Path(tmpdir) / "repo_b"
            repo_a.mkdir()
            repo_b.mkdir()
            info_a = _create_two_version_repo(repo_a)
            _create_two_version_repo(repo_b)

            manifest_path = Path(tmpdir) / "manifest_a.json"
            manifest_path.write_text(
                json.dumps([{"commit": info_a["v2"], "path": "src/tool.py", "sha256": info_a["v2_tool_sha"]}]),
                encoding="utf-8",
            )

            poisoned_env = dict(os.environ)
            poisoned_env.update(
                {
                    "GIT_DIR": str(repo_b / ".git"),
                    "GIT_WORK_TREE": str(repo_b),
                    "GIT_OBJECT_DIRECTORY": str(repo_b / ".git" / "objects"),
                    "GIT_ALTERNATE_OBJECT_DIRECTORIES": str(repo_b / ".git" / "objects"),
                    "GIT_CONFIG_PARAMETERS": "'core.autocrlf=true'",
                    "GIT_CONFIG_COUNT": "1",
                    "GIT_CONFIG_KEY_0": "core.autocrlf",
                    "GIT_CONFIG_VALUE_0": "true",
                }
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parent / "verify_git_blobs.py"),
                    "--repo",
                    str(repo_a),
                    "--manifest",
                    str(manifest_path),
                ],
                capture_output=True,
                text=True,
                env=poisoned_env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["ok"])
            self.assertEqual(report["items"][0]["commit"], info_a["v2"])

    def test_sha256_repo_enforces_64_hex_oid_and_rejects_40_hex_prefix(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            repo = Path(tmpdir) / "repo256"
            repo.mkdir()
            info = _create_two_version_repo(repo, object_format="sha256")
            self.assertEqual(len(str(info["v2"])), 64)

            ok_report = vgb.verify_manifest(
                repo,
                [
                    {"commit": info["v1"], "path": "src/tool.py", "sha256": info["v1_tool_sha"]},
                    {"commit": info["v2"], "path": "src/tool.py", "sha256": info["v2_tool_sha"]},
                ],
            )
            self.assertTrue(ok_report["ok"])
            self.assertEqual(ok_report["object_format"], "sha256")
            self.assertEqual(ok_report["commit_oid_length"], 64)

            # 40-char prefix of the valid 64-char SHA-256 commit OID must be rejected
            prefix40 = str(info["v2"])[:40]
            bad_report = vgb.verify_manifest(
                repo,
                [{"commit": prefix40, "path": "src/tool.py", "sha256": info["v2_tool_sha"]}],
            )
            self.assertFalse(bad_report["ok"])
            self.assertEqual(bad_report["items"][0]["status"], "invalid_commit_id")


if __name__ == "__main__":
    unittest.main(verbosity=2)
