# npm-safe 静态规则修复与新包盲测

2026 年 12 月 3 日，修复后的扫描器在 22 个已知恶意版本中多检出 5 个，在 18 个预先选定的新恶意版本中多检出 1 个。盲测的端到端检出率为 **4/18（22.2%）**，12 个正常对照中有 1 个触发告警。

## 同一批输入的修复前后结果

表中箭头为旧版 → 修复版。分母包括全部预选版本。深度扫描以完整扫描给出的 `suspicious` 或 `dangerous` 为告警，只读元数据时使用清单和 README。单独按 High/Critical 告警复算，四行结果均相同。

| 样本 | 扫描范围 | 恶意版本检出 | 正常对照误报 | 完成数 |
| --- | --- | ---: | ---: | ---: |
| 已知回归集 | 元数据 | 0/22 → 0/22 | 1/36 → 0/36 | 58/58 |
| 已知回归集 | 元数据及包内容 | 9/22 → 14/22 | 1/36 → 0/36 | 58/58 |
| 新包盲测 | 元数据 | 2/18 → 2/18 | 0/12 → 0/12 | 30/30 |
| 新包盲测 | 元数据及包内容 | 3/18 → 4/18 | 1/12 → 1/12 | 29/30 |

## 已知漏报修复

- `@0xengine/xmlrpc@1.3.18` 和 `nodelogic@1.0.0` 现在因混淆代码导入子进程启动函数而告警。
- `deezcord.js@1.0.0` 现在因动态代码参数含密集的百分号编码而告警。
- `crypto-encrypt-ts@5.4.5` 和 `csbchalk-next@6.1.5` 现在会报告环境数据进入远程日志或 HTTP 请求参数。后一版本的目标地址有误，扫描结果只能说明数据传给了请求客户端。
- `dotenv@16.5.0` 的 README 展示了一把显式省略的示例私钥。这一误报已消除，规则仍会报告有实质密钥内容的示例和不完整的私钥标记。

回归集中还有 8 个恶意版本未告警，分别为 `@gluestack-ui/utils`、`solana-spl-sdk`、`windows-confirm`、`node-ipc`、`@rspack/core`、`ethereumvulncontracthandler`、`slf4j-api-js` 和 `xlsx-to-json-lh`。每个版本的分数、命中规则和位置均可查阅。[逐包结果](static-blind-2026-12-03.results.json)

## 盲测如何取样

北京时间 22:24 固定名单，并排除先前评测及本地元数据扫描记录中的 268 个包名。恶意样本取自 Datadog 人工标注的 `malicious_intent` 目录，按固定种子和归档路径排序，从 2024 年 4 至 12 月每月选取两个不同归档日期的包。12 个正常对照预先选自网络、密码学、存储和开发工具，使用 npm 官方版本。它们是暂定正常对照。事后按精确版本向 OSV 查询，18 个恶意样本中有 16 个匹配恶意软件公告，12 个对照均无匹配。Datadog 的收集方式和对照的人工选择都限制了结果对整个 npm 生态的代表性。[冻结的取样清单](static-blind-2026-12-03.selection.json) · [Datadog 数据集及标注说明](https://github.com/DataDog/malicious-software-packages-dataset)

基线为 `1799344`。22:44 固定修复版源码和评测器指纹后才打开新包内容，22:47 对同一批输入完成两版扫描。17 份研究 ZIP 验证成员字节后转为扫描器支持的 tgz，12 份对照使用 npm 原始 tarball。评测仅静态读取数据，全程未安装或执行样本，未调用模型。时间和哈希记录由同一操作者在本地生成。[源码冻结记录](static-blind-2026-12-03.freeze.json)

## 新包检出、漏报和误报

唯一新增检出为 `web3-toekn@1.0.6`，由混淆代码导入子进程启动函数的规则命中。其余三个检出版本分别是 `tyk-developer-portal@1.0.0`、`com.db.gtb.ppe.rtp-authjs@10.0.0` 和 `ethersscan-api@0.0.2`。[web3-toekn 安全公告](https://github.com/advisories/GHSA-rrw3-72qw-h8qg) · [Socket 调查](https://socket.dev/blog/massive-npm-malware-campaign-leverages-ethereum-smart-contracts)

修复版完整扫描后仍漏报 13 个恶意版本。其中 4 个没有触发任何规则，9 个只触发中等严重性的安装脚本或进程调用提示。另一个恶意版本 `duckc2-v5.5.5@5.5.5` 的 ZIP 声明展开后为 88,828,771 字节，超过样本准备阶段的 64 MiB 上限。该版本保留在 18 次尝试的分母中，仅完成元数据扫描。若只看完整深扫，检出率为 4/17（23.5%）。正常对照中，`isomorphic-git@1.30.1` 的打包代码和 HTML 体积报告在两版中均触发误报，误报率为 1/12（8.3%）。[逐包判定与扫描状态](static-blind-2026-12-03.results.json)

盲测按包名独立。29 个可完整扫描的新归档与 58 个回归归档之间，在受检范围内未发现相同的运行时文件。事后核对发现，`ethersscan-api` 与开发集的 `passports-js` 都属于 Contagious Interview 活动。移除这一已知同家族版本后，两版检出分别为 **2/17 和 3/17**。另有 5 个盲测样本被 Amazon Inspector 标为疑似同一 tea.xyz 奖励活动，其中两个共享一个运行时文件。这批结果能衡量对新包名的表现，对新攻击家族的检出率仍有不确定性。[Datadog 活动调查](https://securitylabs.datadoghq.com/articles/tenacious-pungsan-dprk-threat-actor-contagious-interview/) · [ethersscan-api 公告](https://api.osv.dev/v1/vulns/MAL-2024-8847) · [tea.xyz 样本公告](https://api.osv.dev/v1/vulns/MAL-2025-135509)

## 离线复核

在装有项目开发依赖且保留原始采集目录的仓库根目录运行以下命令。脚本核对名单、冻结记录、原始归档、扫描输入和源码指纹，然后用对应版本逐包重算分数、规则和两种告警口径的统计。仓库中的 JSON 足以查阅所有逐包结果，原始样本归档保存在本地评测目录。

```powershell
node docs/evaluation/replay-static-blind-2026-12-03.mjs .npm-safe/static-audit-20261203/blind
```
