<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/banner-zh-dark.svg">
  <img alt="npm-safe — 先扫描，再安装" src="docs/assets/banner-zh-light.svg" width="880">
</picture>

# npm-safe

**安装前检查 npm 包，升级前对比两个版本。**

[English](README.md) · [使用指南](docs/usage_zh.md) · [命令速查](docs/cli.md) · [npm 包](https://www.npmjs.com/package/@npm-safe/core)

</div>

## 检查一个包

需要 Node.js 20.12 或更高版本。在终端运行下面的命令，把 `lodash` 换成你准备安装的包名。

```sh
npx @npm-safe/core check lodash --deep
```

首次运行时，`npx` 可能询问是否下载扫描工具。`check` 只检查目标包，不会安装它或执行它的脚本。`--deep` 会下载发布包，在内存中检查文件和启动行为。去掉这个选项可以快速查看注册表元数据、清单和 README。

## 拿到结果后怎么做

先确认扫描的是你准备使用的版本，再看风险等级和具体发现。分数越高，已检查内容中发现的风险信号通常越少。即使得分很高，一条严重告警也可能改变结论。

| 结果 | 建议 |
|---|---|
| `safe` | 看一眼剩余提示，尤其是安装脚本。静态检查仍可能漏掉风险。 |
| `suspicious` | 打开报告中的文件和行号，判断行为是否符合这个包的用途。 |
| `dangerous` | 暂停安装，核对告警证据，或检查一个可信的旧版本。 |
| `unknown` | 查看包是否可获取、扫描是否完整。先解决缺失的信息，再决定是否安装。 |

例如，升级后出现了新的安装脚本，可以用下文的 `diff` 对比两个发布版本，查看新增的文件、命令和网络访问证据。

### 如何看深扫告警

先确认代码何时会运行。安装钩子、浏览器入口和需要手动调用的导出函数，触发条件各不相同。遇到 `content-dependency-padding` 时，请对照入口实现、测试和运行依赖，核实包是否提供了声称的功能。这类结构告警本身不能证明代码已经执行或数据已经外发。[查看判读示例](docs/usage_zh.md#判读深扫结果) · [2.2 更新记录](CHANGELOG.md#220---2026-12-25)

## 经常用的话

全局安装一次，以后可直接使用 `npm-safe`。

```sh
npm install -g @npm-safe/core
npm-safe lang zh
```

| 你想做什么 | 命令 |
|---|---|
| 一次检查多个包 | `npm-safe check lodash express axios --deep` |
| 检查指定版本或范围 | `npm-safe check lodash@4.17.21 "express@^5"` |
| 离线导出上一次批量检查的结果 | `npm-safe report --batch --output checks.json` |
| 为代码扫描生成 SARIF 报告 | `npm-safe ci --lockfile --sarif > npm-safe.sarif` |
| 比较两个精确版本 | `npm-safe diff lodash 4.17.20 4.17.21` |
| 检查当前项目的直接依赖 | `npm-safe ci` |
| 检查 `package-lock.json` 中的依赖，包括间接依赖 | `npm-safe ci --lockfile --deep` |
| 导出 CSV 供同事复核 | `npm-safe report lodash express --format csv --output report.csv` |
| 查看可用命令 | `npm-safe --help` |

`ci` 返回 `0` 表示通过，`1` 表示参数或配置错误，`2` 表示触发拦截或扫描未能完成。希望可疑依赖也阻止构建时，使用 `npm-safe ci --fail-level suspicious`。不同发行版支持的命令可能有差异，请以本机 `--help` 为准。

## 数据会发到哪里

检查包时需要访问 npm 注册表。默认的静态分析在本机完成，无需模型账号。CLI 和桌面应用共用 `~/.npm-safe/npm-safe.db` 中的检查历史。模型分析和源码复核默认关闭。手动开启源码复核后，所选代码片段会发送给你配置的模型服务。[查看发送范围与限制](docs/source-review.md)

## 更多用法

- [用桌面版查看安装风险卡](https://github.com/nisconder/npm-safe-desktop/blob/main/README_zh.md)
- [安装前自动检查、批量报告和 AI 助手](docs/usage_zh.md)
- [在 GitHub Actions 中检查依赖](examples/github-actions/npm-safe.yml)
- [版本差异和退出码](docs/release-diff.md) · [扫描规则](SCANNER_RULES.md) · [检查范围与局限](docs/THREAT_MODEL.md)
- [在 Node.js 项目中调用 SDK](API.md) · [更新记录](CHANGELOG.md) · [私下报告安全问题](SECURITY.md)

## 致谢

潍坊雷铭云网络科技有限公司为本项目提供了 AI 自动推广工具 Bizbot（http://bizbot.zvo.cn）。

问题与合作请联系 1031402408@qq.com。

## 许可证

Apache-2.0。见 [LICENSE](LICENSE)。
