# Contributing to npm-safe core

This repository develops `@npm-safe/core`. The CLI, engine, TypeScript SDK,
catalog builders and optional agent skill ship together. Desktop features
and benchmark work belong in their respective repositories. See the
[repository map](docs/repositories.md#english-quick-start).

## Setup

Use Node.js 24 for development and pnpm 10.34.5 as pinned in `package.json`.
Run these commands here, at the root of the core repository.

```sh
pnpm install --frozen-lockfile
pnpm verify
python -I -B test/malware-index-builder.py
pnpm run pack:check
```

Run `pnpm run lint` to check the published SDK and CLI entry points against TypeScript sources before building. This is included in `pnpm verify`. The production SDK check still exercises declarations after deployment.

Run `node dist/cli/cli.js --help` to exercise the local build. Use `npm link`
only if you want to register the development CLI globally.

## Project structure

- `src/` contains the scanner, SDK, storage, integrations and CLI.
- `test/` contains the core tests and fixtures.
- `scripts/` contains catalog builders and the core test runner.
- `skill/` contains the explicit, opt-in agent installation assets.
- [API](API.md), [architecture](ARCHITECTURE.md) and [rules](SCANNER_RULES.md)
  document the public contract and implementation.

## Code Conventions

- **Strict TypeScript, no `any`.** Every function and interface is fully
  typed. The project compiles with `--strict` and zero implicit `any`.
- **250-LOC ceiling per module.** Keep each file focused and reviewable. The
  facade (`index.ts`) is the only module that modestly exceeds this limit due
  to its composition responsibilities.
- **ESM-only with `.js` import specifiers.** The packages are
  `"type": "module"`; all imports must use `.js` specifiers as required by
  native ESM.
- **Formal documentation, zero emoji.** Keep code comments, READMEs, and other
  docs formal and professional.
- **Test new behavior.** Add or update tests alongside any change; test files
  live in `test/` and mirror the module they cover.

The full set of design constraints is documented in
[ARCHITECTURE.md](ARCHITECTURE.md) (layer map and annotated
design decisions).

## Testing

`pnpm verify` runs type checking, the build and the core tests. For a focused
rerun, use `pnpm test` or `node --import tsx --test test/static-rules.test.ts`.
CI also checks dependencies. Run the desktop tests when changing the
engine interface, and run the evaluation suite when changing detections.
If an integration depends on a new core revision, commit the core first
and update the consumer's `core-revision.txt` in its own change.

## Adding a Scan Rule

Built-in rules live in `src/scanner/static-rules.ts` and are
documented in [SCANNER_RULES.md](SCANNER_RULES.md). Each rule
documents its category, severity, detection logic (regex patterns), and
mitigation recommendations.

Two ways to add a rule:

1. **As a built-in rule**: implement the `ScanRule` interface in
   `static-rules.ts`, register it, and cover it with tests in
   `test/static-rules.test.ts`.
2. **As a plugin**: drop an ES module file (`*.mjs` / `*.js`) into
   `~/.npm-safe/rules/` on a user's machine. Plugin files are loaded at engine
   startup; each file may export `rule`, `rules`, or `default` holding one or
   more `ScanRule` objects. Bad files are skipped. Example:

   ```js
   // ~/.npm-safe/rules/my-rule.mjs
   export const rule = {
     id: "my-rule",
     name: "My rule",
     description: "Detects something bad",
     severity: "high",
     category: "informational",
     enabled: true,
     match(readme, packageJson) {
       return packageJson?.scripts?.postinstall?.includes("wget")
         ? [{ ruleId: "my-rule", ruleName: "My rule", severity: "high",
              message: "postinstall uses wget", category: "informational" }]
         : [];
     },
   };
   ```

The full rule API (`registerRule`, `unregisterRule`, `listRules`,
`setRuleEnabled`, `setRuleSeverity`) is exported from `@npm-safe/core`.

## Publishing

The core repository retains the `nisconder/npm-safe` npm trusted publisher.
The `publish.yml` workflow checks the package version, runs `pnpm verify`
and inspects the package before publishing with provenance. A matching
`vX.Y.Z` tag or an explicit workflow dispatch can trigger publication.
Desktop releases are managed independently in `npm-safe-desktop`.

### Verifying a published version

If a Huawei Cloud npm mirror is configured in a local `.npmrc`, `npm view`
may return stale or mirror-cached data. Verify against the official registry
instead:

```bash
npm view @npm-safe/core --registry https://registry.npmjs.org
```

## License

By contributing, you agree that your contributions are licensed under the
[Apache-2.0](LICENSE) license.
