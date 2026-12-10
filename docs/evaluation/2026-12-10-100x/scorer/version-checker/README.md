# Read-Only Git Blob Verifier (`agy-version`)

Lightweight Python stdlib tool to verify delivered file SHA-256 digests against exact raw Git blob bytes at immutable full commit OIDs without checking out, modifying the repository, or accessing the network.

## Manifest Format

JSON array of objects, each with:

- `commit`: full 40- or 64-hex Git commit object ID (short SHAs, refs, and non-commit objects are rejected)
- `path`: safe repo-relative Git path using `/` (rejects absolute paths, drive prefixes, backslashes, `.` / `..` segments, duplicates, and non-regular blobs)
- `sha256`: 64-hex SHA-256 digest of the expected raw file bytes

## Usage

```powershell
python verify_git_blobs.py --repo <path-to-git-repo> --manifest <manifest.json>
python verify_git_blobs.py --repo <path-to-git-repo> --manifest <manifest.json> --out report.json
python -m unittest discover -s . -p "test_*.py" -v
```

Exit codes: `0` if all manifest entries verify against exact Git blob bytes; `1` on any verification mismatch or manifest entry rejection; `2` on invalid CLI arguments, non-repository path, or malformed JSON root.
