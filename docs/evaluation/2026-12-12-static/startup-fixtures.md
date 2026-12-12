# A9 Synthetic CommonJS Relative Path Resolution Vectors

- **Format**: UTF-8 JSONL (`cases.jsonl`, 41 cases, no BOM). Each line contains `{ id, from, request, files, expected }`.
- **Conventions Covered**:
  - `from` is an ordinary POSIX package-relative path present in `files`; no real source code, no `package.json` directory fallbacks, and no `node_modules` paths are included.
  - Only `./` and `../` requests are eligible; normalization must not escape package root (`expected: null`).
  - Resolution priority: exact `.js`/`.cjs` file -> `<target>.js` -> `<target>.json` / `<target>.node` blocker (conservatively `null`) -> `<target>/index.js`.
  - No implicit `.cjs` extension guessing and no `index.cjs` directory fallback (`null`).
  - Rejects non-code exact files (`.json`, `.node`, `.txt`, `.mjs`), missing targets, bare/missing-`./`/absolute/empty requests, same-name prefix traps, case mismatches, backslashes (`\`), colons (`:`), `?`, `#`, `%`, NUL (`\u0000`), and non-ASCII characters (`expected: null`).
