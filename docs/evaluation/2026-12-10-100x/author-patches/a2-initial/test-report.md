# Task A2 Delivery & Offline Verification Report

## Scope & Source Baseline
- **Repo Baseline Commit**: `37225bfca6ae` (coordinator-provided baseline for `packages/core`)
- **Target Public Package Reference**: `fastify@5.12.8` (public tarball SHA-256 `459048aabd9311309f4f95b36e8ca065e3a4613ded292bcf50442926931e4748`, per coordinator facts; no local package installation or execution performed; no DeepSeek calls)
- **Verification Scope**: Local verification was performed **offline against synthetic harmless fixtures only** (approved by coordinator due to sandbox file/network access boundaries). Real archive integration & compilation in the full repository will be performed in C2.

## Delivered Artifacts
- `fastify-auth.patch`: Unified `git diff` adding:
  - `packages/core/src/scanner/github-api-maintenance-auth.ts`
  - `packages/core/test/github-api-maintenance-auth.test.ts`
- `packages/core/src/scanner/github-api-maintenance-auth.ts`: Standalone zero-dependency TypeScript static analyzer (`evaluateGitHubApiMaintenanceAuth`) that conservatively narrows `content-sensitive-network` only when all preconditions hold:
  1. Valid non-empty `filePath`, `javascript === true`, `lifecycle.hasRootManifest === true`, explicit empty install hooks (`installHooks: []` / `hasInstallHooks === false`), and `filePath` not referenced in `lifecycleReferencedPaths`.
  2. Only `GITHUB_TOKEN` is read from `process.env` (directly or via a pure getter wrapper), and every reference to the token variable/getter is confined to truthy/type/length guards and a single `Authorization` header (`token ...` or `Bearer ...`).
  3. All `fetch` calls target fixed `https://api.github.com/...` paths (with `encodeURIComponent(...)` path segments), use explicit read-only methods (`HEAD` or `GET`), send no request body, use static non-auth headers (such as a fixed `User-Agent`, never exempting by specific `User-Agent` value, script name, or package name), and have no other network clients, child processes, sensitive file reads, or dynamic/obfuscated constructs.
- `packages/core/test/github-api-maintenance-auth.test.ts`: `node:test` suite covering positive synthetic maintenance scripts, script/User-Agent invariance, missing/unknown manifest or lifecycle facts, install hooks, extra env/credential reads, token leakage, non-GitHub/insecure/mutating requests, and alternative network/process/syntax error negative cases.

## Commands & Observed Results
1. Type-check with `NodeNext` resolution (`tsc` v7.0.2, `--strict --noEmit`):
   - `tsc --strict --module NodeNext --moduleResolution NodeNext --target ES2022 --skipLibCheck --noEmit <src> <test> <tmp/node-test-shim.d.ts>` -> exit 0 (0 errors; note `node-test-shim.d.ts` was used only in `scratch/tmp` for `node:test`/`node:assert/strict` types because `@types/node` is not installed in `scratch`).
2. Compile ESM & execute `node:test` (`Node.js v24.22.3`):
   - `tsc --strict --module ES2022 --moduleResolution bundler --target ES2022 --skipLibCheck --outDir <tmp/dist> --rootDir <agy-auth/packages/core> <src> <test> <tmp/node-test-shim.d.ts>`
   - `node --test <tmp/dist/test/github-api-maintenance-auth.test.js>`
   - Result: `tests 8, pass 8, fail 0, skipped 0` in `187.9235ms`.
3. Patch applicability check (`git apply`):
   - `git -C <tmp/git-test> apply --check fastify-auth.patch` -> exit 0
   - `git -C <tmp/git-test> apply fastify-auth.patch` -> exit 0 (cleanly creates both files).
