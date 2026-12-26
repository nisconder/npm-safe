# npm-safe 使用指南

[返回首页](../README_zh.md) · [English](usage.md)

## 深度扫描

`--deep` 从配置的注册表下载所选版本的 tarball，存在 npm SRI 或 `shasum` 元数据时先行校验。扫描器在内存中解压和解析归档，不把目标文件写入磁盘，也不运行目标包的代码。能定位的发现会附带文件路径和行号。

| 限额 | 数值 |
|---|---|
| 压缩归档 | 32 MiB |
| 解压归档 | 96 MiB |
| 归档条目 | 5,000 |
| 单文本文件 | 4 MiB |
| 检查文本总量 | 8 MiB |

tarball 地址与重定向必须和配置的注册表同源。超限或遇到无法读取的文本文件时，扫描会标为部分完成。JavaScript 的字符串或注释可以包含空字符，扫描器会在预算内尝试分词。图片等普通二进制资源另计。CI 会阻断部分完成或失败的检查，包括没有指定 `--deep` 时读到的深扫缓存。

```bash
npm-safe check lodash --deep
npm-safe ci --lockfile --deep
npm-safe install axios --deep --dry-run
```

CI 中可运行 `npm-safe ci --lockfile --local-first --review-calls 0 --fail-level suspicious`，禁止模型调用，遇到高危告警也让检查失败。这个命令仍需访问注册表。深度扫描的 JSON 结果中可查看 `startupFlow`，区分安装、模块加载和命令入口。条件导出指向不同文件时，可用 `startupFlow.moduleLoad` 判断命中的是 `import` 还是 `require` 路径。单独观察到文件读取、进程或 DNS 操作，无法证明发生了数据传输。[规则说明](source-review.md#startup-evidence-and-review-limits)列出了支持的行为和分析边界。可选的源码复核另有上限，压缩归档为 20 MiB，解压后为 50 MiB。

### 判读深扫结果

使用 [2.2](../CHANGELOG.md#220---2026-12-25) 或更高版本时，运行 `npm-safe check lodash@4.17.21 --deep --json`，把示例换成你准备安装的包和版本。

| 看到的证据 | 应当核对什么 |
|---|---|
| `content-dependency-padding` | 对照入口、测试和依赖。若函数对所有输入都返回同一段文字，检查它是否真的完成了文档承诺的计算。 |
| `content-browser-ip-navigation` | 确认项目是否加载这个浏览器入口，核实导航目标是否应收到响应的字符串表示。 |
| `content-private-publication` | 查找发布例程的调用方。`privatePublication.activation` 为 `unverified` 时，扫描器尚未确认它如何触发。 |
| `content-install-unverified-https` | 到报告标注的安装脚本行查看请求，核实为什么关闭证书校验，以及 Host 请求头为何使用不同的主机名。 |
| `content-install-elevation` | 沿 `startupPath` 检查清单和包内目标，确认该任务是否需要 sudo、目标是否可信。告警只说明脚本请求了提权，不能证明提权成功。 |
| `content-install-background-worker` | 检查安装脚本在忽略标准输入输出的情况下启动了哪个包内程序，确认它是否需要在安装结束后继续运行。 |
| `startupAnalysis.reviews` | 查看尚未解析的入口、目标或数据片段。归档读取完整也可能有待复核的路径。 |

[2.3 版](../CHANGELOG.md#230) 增加了以下检查。运行 `npm-safe rules list` 可以确认本机版本支持哪些规则。

| 看到的证据 | 应当核对什么 |
|---|---|
| `security-holding-package` | 对照注册表公告、锁文件和 CI 日志，确认曾经安装的版本。仅凭占位声明无法确定受影响的版本。 |
| `content-missing-dependency-entry` | 核实发布者是否有意只提供一组依赖。包内缺少声明的 JavaScript 入口，所有运行依赖的版本范围都留空。 |
| `content-config-credential` | 在本地查看提示的文件和行号，确认凭据真实有效后及时撤销或轮换。扫描器不会联网验证凭据，告警也不附带原文。 |
| `content-native-binary` 和 `content-install-native-launch` | 核实包内程序的来源。后者还说明安装入口请求启动它，是否运行成功仍需另行确认。 |
| `content-startup-tunnel` | 核实为什么加载模块时要访问固定 TCP 隧道并丢弃响应。仅凭这次请求无法认定凭据已外泄。 |

完整扫描中，单条高危发现通常会给出 `suspicious`。默认 CI 不会仅凭这一等级阻断。需要阻断可疑结果时使用 `npm-safe ci --deep --fail-level suspicious`。[分级与覆盖规则](../SCANNER_RULES.md#scoring-and-levels) · [SDK 证据字段](../API.md#interpret-entry-point-evidence)

## LLM 分析与源码复核

基于 LLM 的语义扫描可选、默认关闭；未配置 API key 时静态分析照常运行。提供方：OpenAI、Gemini、Anthropic。配置持久化在 `~/.npm-safe/llm.json`，也可来自环境变量 `OPENAI_API_KEY`、`GEMINI_API_KEY`、`ANTHROPIC_API_KEY`。

```bash
npm-safe llm enable
npm-safe llm set-provider openai
npm-safe llm set-key $OPENAI_API_KEY
npm-safe llm set-model gpt-4o-mini
npm-safe llm test-connection
```

**源码复核**（2.0）使用独立开关、默认关闭。深度检查时它取代仅元数据的模型调用：模型复核同一份已校验 tarball 中的受限源码摘录，且必须引用带原始文件 UTF-16 偏移的精确原文。模型可请求一次补充材料；协调器强制执行严格 schema、索引内路径与字符预算。最多两次模型调用。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/source-review-zh-dark.svg">
  <img alt="源码复核协议：受限证据包、一次可选补充、经校验的最终复核" src="assets/source-review-zh-light.svg">
</picture>

```bash
npm-safe llm enable-source
npm-safe check lodash --deep
```

只有所配置的提供方会收到所选摘录；延迟与模型费用会增加。报告保留精确证据、遗漏与 `unknown` 结果。模型结论不能消除静态告警或抬高静态分数；被请求的复核失败会使原本 safe 的结果变为 `unknown`。源码复核不缓存。[行为与限制 →](source-review.md)

## 安装门禁

可选、默认关闭。启用后每个目标包都会先被检查；**低于阈值（默认 85）**的包需人工确认后才继续安装。被检查的版本即被安装的版本。

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/install-gate-zh-dark.svg">
  <img alt="安装门禁：先检查，低于阈值需确认，然后安装" src="assets/install-gate-zh-light.svg">
</picture>

```bash
npm-safe gate enable            # 安装 shell 包装器 + PATH shim
npm-safe gate set-threshold 90
npm-safe install axios          # 受门禁保护的安装（低于阈值时询问）
npm-safe install axios --yes    # 自动确认
npm-safe install axios --dry-run
npm-safe doctor                 # 诊断包装器 / PATH
```

- 包装器保留你的包管理器与子命令：`pnpm install` 仍是 install，`yarn add` 仍是 add。裸安装扫描清单直接依赖并一律要求确认。
- EOF 拒绝确认，退出码 3。启用后的门禁会拒绝它无法检查的来源与注册表配置。
- 包管理器选项与门禁选项重叠时放在 `--` 之后（`npm-safe install -- lodash --dry-run`）；门禁自己的 `--yes` 必须出现在分隔符之前。
- `gate enable` 将 PATH shim 安装到 `~/.npm-safe/bin`，并向 shell 配置追加包装函数（PowerShell `$PROFILE`、`~/.zshrc`/`~/.bashrc`）。Windows 持久 PATH 变更需显式 `gate shell --user` 或 `--machine`（管理员）；`npm-safe doctor` 验证解析顺序。`gate shell --remove` 移除全部。

门禁与桌面 GUI 共享设置，CLI 与 GUI 开关保持同步。[完整门禁参考 →](cli.md#install-gate-opt-in)

## CI/CD

`npm-safe ci` 扫描项目依赖，任一依赖达到可配置的安全等级即令构建失败：

```bash
npm-safe ci --dir .                    # 默认失败等级：dangerous
npm-safe ci --fail-level suspicious    # 更严格的门禁
npm-safe ci --prod                     # 跳过 devDependencies
npm-safe ci --lockfile                 # 锁文件全部依赖（含传递）
npm-safe ci --lockfile --deep          # 检查 tarball；不完整即失败关闭
npm-safe ci --json --rate-limit 50
npm-safe ci --lockfile --sarif > npm-safe.sarif
```

退出码：`0` 通过 · `1` 用法/配置错误 · `2` 有依赖达到失败等级或扫描出错。Critical 发现即使分数很高也一律阻断；未知包与不完整深度扫描失败关闭。锁文件扫描按每个不同包名的精确锁定版本检查；生产模式沿锁树跟踪 dependencies、optionalDependencies 与已安装 peers。遇到不支持的本地、Git 或自定义注册表归档时，扫描会停止。锁文件可以省略 `resolved`。填写时，归档必须对应实际包名和精确版本，别名按它指向的包名检查。错误消息会隐藏原始地址。

开箱即用的工作流：[`examples/github-actions/npm-safe.yml`](../examples/github-actions/npm-safe.yml)。

### 代码扫描

`--sarif` 将 SARIF 2.1.0 输出到标准输出，与 `--json` 二选一。请从仓库根目录运行，子项目用 `--dir` 指定。告警指向 `package.json` 或 `package-lock.json`（v1 至 v3）的声明行，支持别名和嵌套依赖。锁文件内重复的同名同版本包只报告第一次选中的位置。扫描工作目录以外的项目时，路径相对于被扫描项目。

触发拦截的依赖显示为错误，其余非 `safe` 结果显示为警告。`blockingReasons` 会列出拦截原因。SARIF 省略原始报错、源码片段、模型答复和注册表地址，仍包含依赖名称，分享前请核对。[GitHub Actions 示例](../examples/github-actions/npm-safe-sarif.yml) · [上传要求](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/uploading-a-sarif-file-to-github)

## 规则与插件

内置元数据规则与可选内容规则检测安装脚本、混淆、仿冒包名、密钥泄露、不安全归档、可执行内容、进程与网络操作等。配置保存在 `~/.npm-safe/rules.json`。

```bash
npm-safe rules list
npm-safe rules disable install-script
npm-safe rules severity typosquatting critical
```

第三方插件是放入 `~/.npm-safe/rules/` 的 ES 模块文件（`*.mjs` / `*.js`），引擎启动时加载，坏文件被跳过。每个文件可导出符合 `ScanRule` 的 `rule`、`rules` 或 `default`：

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

完整规则 API（`registerRule`、`unregisterRule`、`listRules`、`setRuleEnabled`、`setRuleSeverity`）由 `@npm-safe/core` 导出。[规则参考 →](../SCANNER_RULES.md)

## 版本对比

`npm-safe diff <package> <from> <to> --json` 用同一套静态规则对比两个精确的已发布版本，保留新增/消失/持续的证据、注册表清单变化与两份深度扫描报告。不完整的扫描给出不确定结论，而不是声称某发现已消失。[版本对比与退出码 →](release-diff.md)

## 批量、报告与历史

```bash
npm-safe check lodash express axios          # 并发批量（默认 5）
npm-safe check lodash@4.17.21 "express@^5" typescript@next
npm-safe check --file deps.txt --concurrency 10
npm-safe check detail 2                      # 重新渲染上次批量的第 2 个包
npm-safe report --format csv lodash express  # JSON/CSV 导出，标准输出或文件
npm-safe report --batch --output saved.json
npm-safe report --deep "express@^5" --output fresh.json
```

`--file` 文件中每行写一个包，可带版本号、范围或标签。命令行里的版本范围建议加引号。`latestVersion` 表示实际选中的版本，可能和注册表的最新版不同。新检查会记录这个版本，旧历史保留原样。

`report --batch` 直接导出上次保存的批量结果，包括失败项和覆盖缺口，不查询注册表、模型或数据库。它只接受输出选项。需要重新检查时请传包名或 `--file`。JSON 保留证据，CSV 只列摘要。

每次 CLI 与桌面端检查都写入共享 SQLite 数据库（`~/.npm-safe/npm-safe.db`，`check_history`，最新优先，上限 1000），命令行扫过的包会出现在桌面仪表盘，反之亦然。编程接口：`engine.getCheckHistory()`、`engine.recordCheckHistory()`、`engine.clearCheckHistory()`。

## 代理、遥测与命令日志

- **代理**解析顺序：`--proxy` 参数 > 持久化 `proxy` 设置 > `HTTPS_PROXY`/`HTTP_PROXY`/`ALL_PROXY`；`NO_PROXY` 绕过。`npm-safe settings set proxy http://127.0.0.1:7897`。
- **遥测**本地、可选（默认关闭，不向任何地方发送）：`npm-safe telemetry enable|status|export|reset`，存于 `~/.npm-safe/telemetry.json`。
- **命令日志**：每次 CLI 调用向 `~/.npm-safe/commands.jsonl` 追加一行 JSONL（`timestamp, command, argv, exitCode, durationMs`）。API key、代理凭据与令牌替换为 `[REDACTED]`；平台支持时文件仅限当前用户。可用 `NPM_SAFE_COMMAND_LOG` 重定向。

## AI 技能

`npm-safe-scan` 技能随包附带但**绝不自动安装**——安装 `@npm-safe/core` 不运行 postinstall 钩子、不写入任何助手配置。它让 AI 助手把 npm-safe 当作"先检查再安装"的安全门禁。

```bash
npm-safe skill install                          # 通用 ~/.agents/skills/
npm-safe skill install --agent codex,claude-code
npm-safe skill status                           # 各助手安装状态
npm-safe skill uninstall
npm-safe skill                                  # 交互式向导
```

| 助手 | 安装目标 | 类型 |
|---|---|---|
| 通用 | `~/.agents/skills/npm-safe-scan/SKILL.md` | skill |
| Claude Code | `~/.claude/skills/npm-safe-scan/SKILL.md` | skill |
| Codex | `~/.codex/AGENTS.md` | instructions |
| Gemini CLI | `~/.gemini/GEMINI.md` | instructions |
| OpenCode | `~/.config/opencode/AGENTS.md` | instructions |
| Trae / Qoder / Zcode | `~/.trae|.qoder|.zcode/skills/npm-safe-scan/SKILL.md` | skill |

## 配置与数据

全部位于 `~/.npm-safe/`：

| 路径 | 用途 |
|---|---|
| `npm-safe.db` | SQLite：缓存、关注列表、设置、共享检查历史 |
| `llm.json` | LLM 提供方配置（日志中密钥脱敏） |
| `rules.json` | 规则启用/严重性覆盖 |
| `rules/` | 本地规则插件（`*.mjs` / `*.js`） |
| `telemetry.json` | 可选本地遥测 |
| `commands.jsonl` | 脱敏命令日志 |
| `last-batch.json` | 最近一次批量检查 |
| `bin/` | 安装门禁 PATH shim |

环境变量：`OPENAI_API_KEY` / `GEMINI_API_KEY` / `ANTHROPIC_API_KEY`、`HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` / `NO_PROXY`、`NPM_SAFE_COMMAND_LOG`。

## 注册表隔离与旧数据库

2.2 会就地升级 SQLite 数据库。元数据、报告、关注列表和新增的检查历史按注册表地址隔离，同一域名下的不同路径也会分开保存。设置仍然共享。2.1 留下的历史没有来源字段，保留在原来的历史表。清空私有注册表的新历史不会清空原表。

2.1 没有记录每条缓存来自哪个注册表。只有包名相符且所有版本的归档都指向 npm 官方源时，旧缓存才会参与公共源的自动刷新。如果镜像返回相同的官方归档地址，旧记录无法区分两者。之前使用私服的用户可以选定原注册表，核对目标包后重新关注。来源不明的记录会留在本地，之后检查同名公共包也不会把旧的私服关注项转给公共源。

规则或输入有变化时，首次检查可能重新执行之前做过的深扫。后台刷新只获取元数据。未变化的深扫报告可以复用。下载失败后，下次显式深扫会重试。完整性校验失败仍作为风险证据保留。
