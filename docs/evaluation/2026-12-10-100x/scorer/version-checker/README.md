# Read-Only Git Blob Verifier (`agy-version-r1`)

Lightweight Python stdlib tool to verify delivered file SHA-256 digests against exact raw Git blob bytes at immutable full commit OIDs without checking out, consulting replace refs, performing lazy fetches, or modifying the repository.

## Guarantees & Input Rules

- **Storage Object Format Enforcement**: queries `git rev-parse --show-object-format=storage` and enforces full 40-hex commit OIDs for `sha1` repos and full 64-hex commit OIDs for `sha256` repos (rejecting 40-hex prefixes on `sha256` repos, short SHAs, refs, and non-commit objects).
- **Replace Refs & Lazy Fetch Disabled**: passes `--no-replace-objects`, `--no-lazy-fetch`, `GIT_NO_REPLACE_OBJECTS=1`, and `GIT_NO_LAZY_FETCH=1` on all Git object operations.
- **Environment Isolation**: targets `-C <repo>` exclusively after stripping inherited `GIT_DIR`, `GIT_WORK_TREE`, `GIT_INDEX_FILE`, `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_CONFIG*`, and related override variables.
- **Safe Repo-Relative Paths**: rejects absolute paths, drive prefixes, backslashes, empty segments, `.` / `..` traversal, duplicates `(commit, path)`, and non-regular blobs.

## Usage

```powershell
python verify_git_blobs.py --repo <path-to-git-repo> --manifest <manifest.json>
python verify_git_blobs.py --repo <path-to-git-repo> --manifest <manifest.json> --out report.json
python -m unittest discover -s . -p "test_*.py" -v
```

Exit codes: `0` if all manifest entries verify against exact Git blob bytes; `1` on any verification mismatch or manifest entry rejection; `2` on invalid CLI arguments, non-repository path, or malformed JSON root.
