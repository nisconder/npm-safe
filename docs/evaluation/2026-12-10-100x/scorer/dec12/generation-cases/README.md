# A8 Offline Black-Box Test Vectors (`npm/all.zip` Generation Verification)

- **Format**: UTF-8 JSONL (`cases.jsonl`, 28 cases, no BOM). Each line contains `{ id, remote, local, expected }`.
- **Data Provenance**: Uses only public GCS JSON API schema (`osv-vulnerabilities` / `npm/all.zip`, `https://storage.googleapis.com/storage/v1/b/osv-vulnerabilities/o/npm%2Fall.zip`) and self-built synthetic harmless values. Contains no package names, no private index data, and no implementation code.
- **Coverage**:
  - `current` (2): Exact generation match beyond JS `Number.MAX_SAFE_INTEGER` (`9007199254740992`) with empty `cutoff`; exact `512 MiB` (`536870912` bytes) size boundary.
  - `different` (3): Adjacent generations beyond JS `Number.MAX_SAFE_INTEGER` (`9007199254740992` vs `9007199254740993`, both directions) and a 19-digit adjacent pair (`1765432109876543210` vs `1765432109876543211`).
  - `filtered` (2): Valid non-empty UTC and offset ISO-8601 `cutoff` timestamps.
  - `unverifiable` (1): `local.generation === "local"` with valid metadata and empty `cutoff`.
  - `error` (20): Same generation with wrong `local.source` (wrong bucket, HTTP, wrong object), wrong `remote.name` / `remote.bucket`, non-standard `md5Hash` (URL-safe, unpadded, 15-byte, 17-byte), invalid `size` (`0`, negative, `536870913` > 512 MiB, non-decimal), invalid `sha256` (uppercase, 63 chars, non-hex, empty), invalid `generation` (`"0"`, `"unknown-gen"`), and invalid `cutoff`.
