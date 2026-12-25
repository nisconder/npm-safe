<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-dark.svg">
  <img alt="npm-safe — scan before you install" src="docs/assets/banner-light.svg" width="880">
</picture>

# npm-safe

**Check an npm package before installing it. Compare releases before upgrading.**

[中文](README_zh.md) · [User guide](docs/usage.md) · [CLI reference](docs/cli.md) · [npm package](https://www.npmjs.com/package/@npm-safe/core)

</div>

## Check a package

Use Node.js 20.12 or later. Replace `lodash` with the package you want to inspect.

```sh
npx @npm-safe/core check lodash --deep
```

On the first run, `npx` may ask to download the scanner. The `check` command never installs the target package or runs its scripts. The `--deep` option downloads the published archive and inspects files and startup behavior in memory. Omit it for a quicker look at registry metadata, the manifest and the README.

## Read your result

Check the version first, then read the risk level and findings. Higher scores usually mean fewer risk signals in the material inspected. A severe finding can still change the verdict at a high score.

| Result | What to do next |
|---|---|
| `safe` | Review any remaining notices, particularly install scripts. Static checks can miss risks. |
| `suspicious` | Open the reported file and line. Does that behavior fit the purpose of the package? |
| `dangerous` | Pause installation. Check the evidence or inspect a trusted earlier version. |
| `unknown` | Check availability and scan coverage. Resolve gaps before deciding whether to install. |

For example, if an upgrade adds an install script, use `diff` below to see which files, commands and network operations changed.

### Reading deep scan findings

Check what would trigger the behavior. An install hook, a browser entry and an exported function can run under different conditions. For `content-dependency-padding`, compare the published entry, tests and runtime dependencies with the advertised feature. This structural finding alone cannot establish execution or data transfer. [See examples](docs/usage.md#reading-deep-findings) · [Changes in 2.2](CHANGELOG.md#220---2026-12-25)

## Use npm-safe regularly

Install the CLI once to run `npm-safe` directly.

```sh
npm install -g @npm-safe/core
```

| Task | Command |
|---|---|
| Check several packages | `npm-safe check lodash express axios --deep` |
| Compare two exact releases | `npm-safe diff lodash 4.17.20 4.17.21` |
| Check the current project's direct dependencies | `npm-safe ci` |
| Include transitive dependencies in `package-lock.json` | `npm-safe ci --lockfile --deep` |
| Check a version and a range | `npm-safe check lodash@4.17.21 "express@^5"` |
| Export the saved batch offline | `npm-safe report --batch --output checks.json` |
| Generate code scanning alerts | `npm-safe ci --lockfile --sarif > npm-safe.sarif` |
| Export a CSV for review | `npm-safe report lodash express --format csv --output report.csv` |
| List available commands | `npm-safe --help` |

The `ci` command exits with `0` on success, `1` for usage or configuration errors and `2` for a blocking result or incomplete scan. Run `npm-safe ci --fail-level suspicious` to block suspicious packages too. Check `--help` for the commands supported by your installed version.

## Where your data goes

Package lookups contact the npm registry. Static analysis runs locally without a model account. The CLI and desktop app share history in `~/.npm-safe/npm-safe.db`. Model analysis and source review are off by default. Enabling source review allows selected code excerpts to be sent to your configured provider. [See what is shared](docs/source-review.md)

## More ways to use npm-safe

- [Inspect a package in the desktop app](https://github.com/nisconder/npm-safe-desktop)
- [Install checks, batch reports and AI assistants](docs/usage.md)
- [Check dependencies with GitHub Actions](examples/github-actions/npm-safe.yml)
- [Release comparison and exit codes](docs/release-diff.md) · [Rules](SCANNER_RULES.md) · [Coverage and limitations](docs/THREAT_MODEL.md)
- [Use the SDK from Node.js](API.md) · [Release notes](CHANGELOG.md) · [Report a security issue privately](SECURITY.md)

## Acknowledgements

Weifang Leimingyun Network Technology Co., Ltd. provided the AI automatic
promotion tool Bizbot (http://bizbot.zvo.cn) for this project.

For questions and collaboration, contact 1031402408@qq.com.

## License

Apache-2.0. See [LICENSE](LICENSE).
