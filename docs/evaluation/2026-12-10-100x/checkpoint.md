# npm-safe 本地评测暂停点

本轮可用的产品提交是 `37225bfca6ae`。本地分支为 `codex/npm-safe-100x-20261210`，暂停标签为 `bench/npm-safe-20261210/pause-1`。正式版本仍为 `v2.0.4`。已有未提交代码的起点保存在 `bench/npm-safe-20261210/baseline`。

| 已落地 | 核验结果 |
|---|---|
| 默认配置证据、已下架精确版本公告、注册表整包撤回处理 | 三个提交依次为 `99cb332616f4`、`4709fc0eccce`、`37225bfca6ae`。核心测试通过 1,061 项、跳过 2 项，评测测试通过 68 项。 |
| 原始 30 包 | 固定输入、预建公告索引、七次全新进程，中位 2.575 秒，相对原批次为 136.4 倍。18 个恶意版本均由公告命中，12 个正常包均放行，模型调用为零。 |
| 正常包与未知来源 | 304 个正常对照中有 5 个误报、101 个未知、198 个放行。两组后续恶意归档分别检出 14/79 和 18/29。未知威胁漏检率改善 100 倍仍缺独立证据。 |
| AGY 离线评分器 | 原版 `e652fa160233`，原作者修订 `b980719233ec`，独立验收 `7a468f5d72fd`。 |
| AGY 的 RogueOne 版本清单 | 原件 `6fa1d8a23eda`。674 行含 41 组恶意标签。在固定的四份当前 npm 归档中，纯静态深扫均判安全。启用历史索引后，仅 `ng-ui-library@1.0.987` 命中既有公告。当前归档与历史事件原件的字节身份待核。 |
| AGY 的 Git 版本校验器 | 原件 `6196a254a68e`。它核准 10 项真实 Git 文件记录并拒绝 6 个错误版本或路径。独立复核发现三项 Git 环境兼容性问题，原作者修订版已保存在 `675caacbb4c2`。 |

## 恢复位置

- **Fastify 误报**。AGY 初稿在 `20bdfdeeaf4b`，独立失败回执在 `28a0566d2840`。首次测试把正常 HTTP 客户端和 Markdown 正则误判，初稿未进入扫描器。原作者修订已保存至 `50dd7873c623`。Codex 的四文件接入草稿可应用至上面的产品提交，尚待与修订后的匹配器一同编译、复测归档完整性与扫描入口并回放固定面板。[接入草稿](./author-patches/codex-integration-draft/integration.patch)
- **RogueOne 来源核验**。原作者 A3B 已确认暂停。主线独立核对停在注册表清单的 230/349 个包，版本对的家族去重和历史原件身份仍待核实。[跑前选样](./corpus/acceptance/replay-freeze.json) · [四份归档结果](./corpus/acceptance/four-release-results.json)
- **Git 工具返工**。A5R1 待独立验收，包括替换引用、SHA-256 仓库的完整提交长度以及继承的 Git 环境变量。恢复后可从已保存的 10 条真实清单和 6 条错误清单重放。[真实文件](./scorer/version-checker/acceptance/real-author-manifest.json) · [错误对照](./scorer/version-checker/acceptance/real-negative-manifest.json)

三个 AGY 会话均已收到暂停指令。其中两位原作者在暂停前交付修订，协调者已核对文件散列，独立验收留待恢复。正常面板的回放程序使用原评测工作区中的本地归档与固定索引，草稿未运行该面板。[文件散列与提交映射](./scorer/checkpoint/snapshot.json) · [已运行的基线和条件](./measurements.json)
