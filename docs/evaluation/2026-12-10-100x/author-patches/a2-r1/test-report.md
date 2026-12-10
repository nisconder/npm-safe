# Task A2R1 Delivery & Offline Verification Report

## Scope & Source Baseline
- **Repo Baseline Commit**: `37225bfca6ae` (coordinator-provided baseline for `packages/core`)
- **Target Public Package Reference**: `fastify@5.12.8` (public tarball SHA-256 `459048aabd9311309f4f95b36e8ca065e3a4613ded292bcf50442926931e4748`, per coordinator facts; no local package installation or execution performed; no DeepSeek or model API calls)
- **Verification Scope**: Local verification was performed **offline against synthetic harmless fixtures only**; full repository integration and real archive verification are performed in C2.

## Changes in A2R1 Revision
1. **`require('undici')` / `import { fetch } from 'undici'`**: Allows `const { fetch } = require('undici')` (or `let { fetch } = require('undici')` if un-reassigned) and `import { fetch } from 'undici'`, while rejecting any other `undici` export/namespace (`request`, `Agent`, `Pool`, etc.).
2. **`RegExp.exec` support**: Removed `'exec'` from unconditional sink ban; allows `.exec(...)` strictly on inline `RegExp` literals (`/re/.exec(...)`) or `const` static `RegExp` bindings (`RE.exec(...)` / `new RegExp('...', 'g')`), while keeping bare `exec(...)`, `child_process`, and non-`RegExp` `.exec(...)` receivers rejected. Also allows `encodeURIComponent(match[1])` numeric group indexing for regex-extracted path segments.
3. **Mandatory `lifecycle.lifecycleReferencedPaths`**: Missing or non-array `lifecycleReferencedPaths` now fails closed (`missing-lifecycle-referenced-paths`).
4. **Mutable request options, URL, headers & shadowing guards**:
   - Rejects mutating or escaping `options` (`opts.method = ...`, `opts.body = ...`) and `url` (`url.hostname = ...`) bindings, plus `headers` mutations after `fetch` or on non-`Authorization` keys.
   - Rejects shadowing of `fetch` (outside the single `undici` `{ fetch }` import), `encodeURIComponent`, `Boolean`, `URL`, `Headers`, and `RegExp`, as well as `defineProperty` / `setPrototypeOf`.
5. **Bounded work budget & truncation checks**:
   - Explicit `budgets` (`maxSourceChars=131072`, `maxTokens=16384`, `maxTemplateDepth=8`, `maxSteps=100000` by default) with linear `O(N)` `closeMap` / `constsByName` indexing.
   - Truncated source, unterminated tokens, trailing incomplete statements, or exceeded budgets fail closed (`keep-alert`).

## Explicit Generalization Scope
- **Narrows (`decision: 'narrow'`)** only when: valid non-empty `filePath`, `javascript === true`, `hasRootManifest === true`, explicit empty `installHooks`, explicit `lifecycleReferencedPaths` not containing `filePath`, only `GITHUB_TOKEN` read from `process.env` (direct or pure 0-arg getter), token used only in truthy/length/trim guards and one `Authorization` header (`token ...` or `Bearer ...`), all network calls use `fetch` (global, `globalThis.fetch`, or `{ fetch }` from `undici`) targeting fixed `https://api.github.com/...` (`literal`, `encodeURIComponent(...)` segment template, or `new URL(..., 'https://api.github.com')`) with explicit `HEAD` or `GET`, immutable options, static non-auth headers, and no forbidden sinks/modules/truncation/budget overflow.
- **Generalizes across**: arbitrary package names, arbitrary non-lifecycle script paths, arbitrary static `User-Agent` values, `HEAD` or `GET`, `token` or `Bearer` auth scheme, `RegExp.exec` on static regexes, and `node:fs`/`node:path` non-write/non-sensitive-path local reads.

## Commands & Observed Results
1. Type-check (`tsc` v7.0.2, `NodeNext` strict, using temporary `scratch/tmp/node-test-shim.d.ts` only for `node:test`/`node:assert/strict` types):
   - `tsc --strict --module NodeNext --moduleResolution NodeNext --target ES2022 --skipLibCheck --noEmit <src> <test> <tmp/node-test-shim.d.ts>` -> exit 0
2. Compile ESM & execute `node:test` (`Node.js v24.22.3`):
   - `tsc --strict --module ES2022 --moduleResolution bundler --target ES2022 --skipLibCheck --outDir <tmp/dist> --rootDir <agy-auth/packages/core> <src> <test> <tmp/node-test-shim.d.ts>` -> exit 0
   - `node --test <tmp/dist/test/github-api-maintenance-auth.test.js>` -> `tests 10, pass 10, fail 0 (154.1105ms)`
3. Patch applicability check (`git apply` in isolated temp repo):
   - `git apply --check fastify-auth.patch` -> exit 0
   - `git apply fastify-auth.patch` -> exit 0 (restored files match delivered SHA-256 hashes identically)
