#!/usr/bin/env python3
"""Read-only Git blob SHA-256 verifier using only the Python standard library.

Reads regular-file blobs directly from a local Git repository's object database
at immutable full commit object IDs without checking out, consulting replace
refs, performing lazy fetches, or modifying the repository.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Any

HEX_CHARS_RE = re.compile(r"^[0-9a-fA-F]+$")
SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
REGULAR_BLOB_MODES = frozenset({"100644", "100755"})
OBJECT_FORMAT_LENGTHS = {"sha1": 40, "sha256": 64}

STRIPPED_GIT_ENV_VARS = frozenset(
    {
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_COMMON_DIR",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_QUARANTINE_PATH",
        "GIT_NAMESPACE",
        "GIT_SUPER_PREFIX",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
        "GIT_CONFIG_ENV",
        "GIT_EXEC_PATH",
        "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE",
        "GIT_IMPLICIT_WORK_TREE",
    }
)


class VerifierInputError(ValueError):
    """Raised when CLI arguments, repository path, or manifest root are invalid."""


def _git_env() -> dict[str, str]:
    """Build a sanitized read-only Git environment independent of inherited repo/config overrides."""
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in STRIPPED_GIT_ENV_VARS and not k.startswith(("GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"))
    }
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_CONFIG_GLOBAL"] = os.devnull
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_NO_REPLACE_OBJECTS"] = "1"
    env["GIT_NO_LAZY_FETCH"] = "1"
    return env


def _run_git_bytes(repo: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [
            "git",
            "--no-pager",
            "--no-replace-objects",
            "--no-lazy-fetch",
            "--literal-pathspecs",
            "-C",
            str(repo),
            *args,
        ],
        capture_output=True,
        text=False,
        env=_git_env(),
        check=False,
    )


def detect_repo_object_format(repo: Path) -> tuple[str, int]:
    """Validate that repo is a Git repository and return (storage_object_format, hex_len)."""
    if not repo.exists() or not repo.is_dir():
        raise VerifierInputError(f"Repository directory does not exist: {repo}")
    proc = _run_git_bytes(repo, ["rev-parse", "--git-dir"])
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", errors="replace").strip()
        raise VerifierInputError(f"Not a valid Git repository ({repo}): {msg}")

    fmt_proc = _run_git_bytes(repo, ["rev-parse", "--show-object-format=storage"])
    if fmt_proc.returncode != 0:
        fmt_proc = _run_git_bytes(repo, ["rev-parse", "--show-object-format"])
    if fmt_proc.returncode != 0:
        msg = fmt_proc.stderr.decode("utf-8", errors="replace").strip()
        raise VerifierInputError(f"Failed to determine storage object format ({repo}): {msg}")

    obj_format = fmt_proc.stdout.decode("utf-8", errors="replace").strip().lower()
    if obj_format not in OBJECT_FORMAT_LENGTHS:
        raise VerifierInputError(f"Unsupported Git storage object format: {obj_format!r}")
    return obj_format, OBJECT_FORMAT_LENGTHS[obj_format]


def validate_git_relpath(path: Any) -> str | None:
    """Return an error reason if path is not a safe repo-relative Git path, else None."""
    if not isinstance(path, str) or not path:
        return "path must be a non-empty string"
    if "\x00" in path:
        return "path must not contain null bytes"
    if path.startswith(("/", "\\", "~")):
        return "absolute or home-prefixed paths are forbidden"
    if len(path) >= 2 and path[0].isalpha() and path[1] == ":":
        return "drive-prefixed absolute paths are forbidden"
    if "\\" in path:
        return "backslashes are forbidden in Git relative paths"
    segments = path.split("/")
    for seg in segments:
        if seg in ("", ".", ".."):
            return f"invalid or out-of-bounds path segment {seg!r}"
    return None


def _is_valid_commit_object(repo: Path, commit_oid: str) -> tuple[bool, str | None]:
    proc = _run_git_bytes(repo, ["cat-file", "-t", commit_oid])
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return False, err or f"unknown Git object: {commit_oid}"
    obj_type = proc.stdout.decode("utf-8", errors="replace").strip()
    if obj_type != "commit":
        return False, f"object {commit_oid} has type {obj_type!r}, expected 'commit'"
    return True, None


def _lookup_regular_blob(
    repo: Path, commit_oid: str, relpath: str
) -> tuple[str | None, str | None, str | None, str | None]:
    """Return (mode, blob_oid, status, error) for relpath inside commit_oid."""
    proc = _run_git_bytes(repo, ["ls-tree", "--full-tree", "-z", commit_oid, "--", relpath])
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return None, None, "ls_tree_error", err or "git ls-tree failed"

    entries = [chunk for chunk in proc.stdout.split(b"\x00") if chunk]
    matched: tuple[str, str, str] | None = None
    for raw_entry in entries:
        header, sep, raw_name = raw_entry.partition(b"\t")
        if not sep:
            continue
        decoded_name = raw_name.decode("utf-8", errors="surrogateescape")
        if decoded_name != relpath:
            continue
        parts = header.decode("ascii", errors="replace").split()
        if len(parts) != 3:
            continue
        matched = (parts[0], parts[1], parts[2])
        break

    if matched is None:
        return None, None, "missing_blob", f"path {relpath!r} not found in commit {commit_oid}"

    mode, obj_type, obj_id = matched
    if obj_type != "blob" or mode not in REGULAR_BLOB_MODES:
        return (
            mode,
            obj_id,
            "non_regular_blob",
            f"expected regular file blob (100644/100755), got mode={mode} type={obj_type}",
        )
    return mode, obj_id, None, None


def verify_manifest(repo: Path, manifest_data: Any) -> dict[str, Any]:
    """Verify every manifest item against raw Git blob bytes in repo."""
    obj_format, expected_oid_len = detect_repo_object_format(repo)
    if not isinstance(manifest_data, list) or len(manifest_data) == 0:
        raise VerifierInputError("Manifest JSON root must be a non-empty array of objects.")

    seen_keys: set[tuple[str, str]] = set()
    commit_cache: dict[str, tuple[bool, str | None]] = {}
    results: list[dict[str, Any]] = []

    for idx, entry in enumerate(manifest_data):
        if not isinstance(entry, dict):
            results.append(
                {
                    "index": idx,
                    "commit": None,
                    "path": None,
                    "expected_sha256": None,
                    "actual_sha256": None,
                    "blob_oid": None,
                    "git_mode": None,
                    "byte_length": None,
                    "ok": False,
                    "status": "invalid_schema",
                    "error": "entry must be a JSON object",
                }
            )
            continue

        raw_commit = entry.get("commit")
        raw_path = entry.get("path")
        raw_sha = entry.get("sha256")

        base_record: dict[str, Any] = {
            "index": idx,
            "commit": raw_commit if isinstance(raw_commit, str) else None,
            "path": raw_path if isinstance(raw_path, str) else None,
            "expected_sha256": raw_sha.lower() if isinstance(raw_sha, str) else None,
            "actual_sha256": None,
            "blob_oid": None,
            "git_mode": None,
            "byte_length": None,
            "ok": False,
        }

        if (
            not isinstance(raw_commit, str)
            or len(raw_commit) != expected_oid_len
            or not HEX_CHARS_RE.fullmatch(raw_commit)
        ):
            base_record["status"] = "invalid_commit_id"
            base_record["error"] = (
                f"commit must be a full {expected_oid_len}-hex {obj_format} OID, got {raw_commit!r}"
            )
            results.append(base_record)
            continue

        commit_norm = raw_commit.lower()
        base_record["commit"] = commit_norm

        path_err = validate_git_relpath(raw_path)
        if path_err is not None:
            base_record["status"] = "invalid_path"
            base_record["error"] = path_err
            results.append(base_record)
            continue
        assert isinstance(raw_path, str)

        if not isinstance(raw_sha, str) or not SHA256_HEX_RE.fullmatch(raw_sha):
            base_record["status"] = "invalid_sha256"
            base_record["error"] = f"sha256 must be a 64-char hex digest, got {raw_sha!r}"
            results.append(base_record)
            continue
        expected_sha = raw_sha.lower()
        base_record["expected_sha256"] = expected_sha

        dup_key = (commit_norm, raw_path)
        if dup_key in seen_keys:
            base_record["status"] = "duplicate_entry"
            base_record["error"] = f"duplicate entry for commit={commit_norm} path={raw_path!r}"
            results.append(base_record)
            continue
        seen_keys.add(dup_key)

        if commit_norm not in commit_cache:
            commit_cache[commit_norm] = _is_valid_commit_object(repo, commit_norm)
        commit_ok, commit_err = commit_cache[commit_norm]
        if not commit_ok:
            base_record["status"] = "unknown_commit"
            base_record["error"] = commit_err
            results.append(base_record)
            continue

        mode, blob_oid, lookup_status, lookup_err = _lookup_regular_blob(repo, commit_norm, raw_path)
        base_record["git_mode"] = mode
        base_record["blob_oid"] = blob_oid
        if lookup_status is not None:
            base_record["status"] = lookup_status
            base_record["error"] = lookup_err
            results.append(base_record)
            continue
        assert blob_oid is not None

        blob_proc = _run_git_bytes(repo, ["cat-file", "blob", blob_oid])
        if blob_proc.returncode != 0:
            base_record["status"] = "blob_read_error"
            base_record["error"] = blob_proc.stderr.decode("utf-8", errors="replace").strip()
            results.append(base_record)
            continue

        raw_bytes = blob_proc.stdout
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        base_record["actual_sha256"] = actual_sha
        base_record["byte_length"] = len(raw_bytes)

        if actual_sha != expected_sha:
            base_record["status"] = "sha256_mismatch"
            base_record["error"] = f"expected {expected_sha}, got {actual_sha}"
            results.append(base_record)
            continue

        base_record["ok"] = True
        base_record["status"] = "verified"
        base_record["error"] = None
        results.append(base_record)

    passed_count = sum(1 for item in results if item["ok"])
    failed_count = len(results) - passed_count
    status_counts = dict(sorted(Counter(item["status"] for item in results).items()))

    return {
        "schema_version": "1.1",
        "repo": str(repo),
        "object_format": obj_format,
        "commit_oid_length": expected_oid_len,
        "ok": failed_count == 0 and len(results) > 0,
        "summary": {
            "total_entries": len(results),
            "passed_count": passed_count,
            "failed_count": failed_count,
            "status_counts": status_counts,
        },
        "items": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only Git commit blob SHA-256 verifier (no checkout, no replace refs, no lazy fetch)."
    )
    parser.add_argument("--repo", required=True, help="Path to local Git repository.")
    parser.add_argument("--manifest", required=True, help="Path to JSON array manifest [{commit, path, sha256}].")
    parser.add_argument("--out", "-o", help="Optional output path for machine-readable JSON summary.")
    args = parser.parse_args(argv)

    try:
        manifest_text = Path(args.manifest).read_text(encoding="utf-8-sig")
        manifest_data = json.loads(manifest_text)
        report = verify_manifest(Path(args.repo), manifest_data)
    except (OSError, json.JSONDecodeError, VerifierInputError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False, indent=2), file=sys.stderr)
        return 2

    rendered = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
