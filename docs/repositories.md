# npm-safe 仓库导航

[English quick start](#english-quick-start) · [桌面端](#desktop) · [评测与历史报告](#evaluation) · [拆分前的版本](#archive)

扫描器、SDK 和 CLI 沿用 `nisconder/npm-safe` 及其公开 Git 历史。单独开发核心时只需要这一个仓库。要联调桌面或跑评测，把相应仓库放到核心旁边。三个目录各有自己的 Git、依赖锁和测试入口。

| 本地目录 | 代码归属 | 在目录内执行 |
|---|---|---|
| `npm-store/` | `@npm-safe/core`、`src/`、`test/`、`scripts/` 离线索引工具、`skill/` | `pnpm verify` |
| `npm-safe-desktop/` | Wails、Neutralino、`resources/`、桌面测试和打包 | `pnpm test`、`pnpm run build` |
| `npm-safe-evaluation/`（私有） | `scripts/` 评测工具、语料协议、历史报告 | `pnpm test`、`pnpm run demo` |

可用 VS Code 打开 [npm-safe.code-workspace](../npm-safe.code-workspace) 同时查看三仓。提交前用 `git status` 确认所在仓库。修改引擎时先提交核心，再让用到新版本的下游仓库更新 `core-revision.txt` 并运行各自的测试。该文件记录 CI 检出的完整核心提交号，本地联调使用旁边工作目录的实际代码。

## Core

核心根目录即原来的 `packages/core/`。建议开发使用 Node.js 24 和 pnpm 10.34.5。核心 CI 配置也包含 Node.js 20.12 兼容下限。原生 SQLite 扩展需与当前 Node.js 的平台和 ABI 一致。

```sh
pnpm install --frozen-lockfile
pnpm verify
python -I -B test/malware-index-builder.py
pnpm run pack:check
```

无需 Go、WebView 或评测数据。切换历史分支后，按相应分支的锁文件重新安装依赖。

## Desktop

[桌面端的中文使用指南](https://github.com/nisconder/npm-safe-desktop/blob/main/README_zh.md)介绍便携版和风险卡。[开发说明](https://github.com/nisconder/npm-safe-desktop/blob/main/CONTRIBUTING_zh.md)列出了 Go、WebView 和构建依赖。

需要联调时，在同一父目录下检出两个仓库。核心的本地目录名为 `npm-store`，便于桌面端使用 `link:../npm-store` 加载本地引擎。

```sh
git clone https://github.com/nisconder/npm-safe.git npm-store
git clone https://github.com/nisconder/npm-safe-desktop.git
cd npm-safe-desktop
pnpm --dir ../npm-store install --frozen-lockfile
pnpm --dir ../npm-store run build
pnpm install --frozen-lockfile
pnpm test
```

桌面构建和发布由桌面仓库负责。核心仓库的发布工作流只处理 npm 包。

## Evaluation

评测仓库为私有。使用命令行、SDK、桌面应用或运行公开测试均无需访问权限。持有权限的维护者可以将评测工具放到 `npm-store` 旁边，按其使用指南运行离线演示和历史回放。旧指纹中的 `packages/core/` 对应现在的核心根目录。

The evaluation tools and reports are maintained privately. No evaluation access is needed to run the public products or their tests.

## Archive

拆分后继续使用原项目的公开 `main`。本地拆分前的实验提交、原始评测记录和归档标签不随本次公开提交推送。复现历史报告需要原始归档及相应数据。

## English quick start

Use the [core commands](#core) for a standalone checkout. To develop the [desktop app](https://github.com/nisconder/npm-safe-desktop), use the [two-checkout layout](#desktop) and the [desktop build guide](https://github.com/nisconder/npm-safe-desktop/blob/main/CONTRIBUTING.md). Local integration reads the adjacent core working tree. CI pins an exact core revision in `core-revision.txt`.
