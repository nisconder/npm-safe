# npm-safe core 协作

- 这里维护 CLI、引擎、SDK 和索引工具。桌面 UI、离线基准和 DSH 插件各有自己的仓库。改公共接口时核对 `src/index.ts`、CLI、声明和对应示例。
- 对检测结果的变更，用隔离的无害样本覆盖应命中与不应命中的情况。保留证据来源，区分未检查、不可用和未发现问题。不在真实用户目录中测试安装或改写包管理器配置。
- 按 CONTRIBUTING.md 使用项目固定的 pnpm。先运行 `pnpm run lint` 校验发布入口，再运行相关测试与 `pnpm verify`。涉及 SDK 时在构建后执行 `pnpm run check:sdk-types`，打包范围变动另看 `pnpm run pack:check`。
- 发布、改标签和跨仓更新分别处理。不要把本地扫描结果、凭据或缓存纳入包。
