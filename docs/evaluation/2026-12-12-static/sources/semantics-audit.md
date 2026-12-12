# A16 — 公开官方 API 语义、适用范围与执行推断边界核查

> **核查范围与声明**：仅审阅 Node.js（v26.15.0 在线文档与官方 JSON）、npm CLI（v10 `package.json` 文档）、WHATWG Fetch 规范及 `request/request` 官方仓库 `README.md` 公开文字；未下载任何代码包或样本，未编写可操作/攻击样例或操作指引，未查阅任何私有工程或分析结果。下文严格区分**上游文档事实**与**静态/行为推断边界**。

---

## 1. CommonJS 模块解析与加载（`Node.js Modules` / `npm package.json`）

- **上游官方链接**：
  - Node.js 解析总算法：`https://nodejs.org/api/modules.html#all-together`
  - Node.js 文件模块：`https://nodejs.org/api/modules.html#file-modules`
  - Node.js 目录模块：`https://nodejs.org/api/modules.html#folders-as-modules`
  - Node.js 模块缓存：`https://nodejs.org/api/modules.html#caching`
  - Node.js `"main"` 入口：`https://nodejs.org/api/packages.html#main`
  - npm `package.json`（`main`/`exports`/`scripts`/`bin`）：`https://docs.npmjs.com/cli/v10/configuring-npm/package-json#main`
- **上游文档事实（API 语义与适用范围）**：
  1. `require(X)` 按明确算法查找模块：核心模块 -> 以 `/`、`/`+`./`+`../` 开头的文件或目录路径 -> `#` 包内 imports / 包自引用 / `node_modules` 查找。
  2. 文件解析按精确名、`.js`、`.json`、`.node` 顺序尝试；其中 **`.json` 仅按 JSON 文本解析为数据对象**，`.node` 通过 `process.dlopen()` 加载编译扩展，路径不存在则抛 `MODULE_NOT_FOUND`。
  3. 目录作为模块时优先读取目录下 `package.json` 的 `"main"`（在按包名引入时 `"exports"` 优先级高于 `"main"`），缺失或无法解析时回退 `index.js` / `index.node`。
  4. 模块首次加载后按**解析后的真实文件名**缓存在 `require.cache`，后续同路径 `require()` 直接返回同一缓存对象而不重复执行顶层代码（注意大小写敏感/不敏感文件系统下路径拼写差异 caveats）。
  5. `npm` `package.json` 的 `"main"`/`"exports"`/`"bin"`/`"scripts"` 属于包元数据声明，各自决定模块入口、CLI 可执行映射与生命周期脚本定义。
- **推断与边界（哪些正常情况不应被推为执行行为）**：
  - 仅出现 `require('./config.json')` 加载纯 JSON 数据、跨子目录相对路径导入本地辅助模块（如 `../lib/util`）、或在正常条件分支中声明但未触发的 `require(...)`、以及 `package.json` 声明正常 `"main"`/`"bin"` 字段，**属于静态模块组织或数据读取**，不应仅凭调用 `require()` 或包含相对路径就推断为恶意代码/命令执行。

---

## 2. `dns.lookup` / `dns.resolve` 与 `dns.promises`

- **上游官方链接**：
  - `dns.lookup`：`https://nodejs.org/api/dns.html#dnslookuphostname-options-callback`
  - `dns.resolve`：`https://nodejs.org/api/dns.html#dnsresolvehostname-rrtype-callback`
  - `dns.promises` 总览：`https://nodejs.org/api/dns.html#dns-promises-api`
  - `dnsPromises.lookup`：`https://nodejs.org/api/dns.html#dnspromiseslookuphostname-options`
  - `dnsPromises.resolve`：`https://nodejs.org/api/dns.html#dnspromisesresolvehostname-rrtype`
- **上游文档事实（API 语义与适用范围）**：
  1. `dns.lookup(hostname[, options], callback)` 调用操作系统 `getaddrinfo(3)`（运行于 libuv 线程池）将主机名解析为首个 `A` 或 `AAAA` 记录，返回 `(err, address, family)`（`{ all: true }` 时返回 `[{ address, family }, ...]`）。文档明确指出它**不一定走网络 DNS 协议**，而是遵循 OS 的 `/etc/hosts`、`nsswitch.conf`、`resolv.conf` 等系统配置。
  2. `dns.resolve(hostname[, rrtype], callback)` 与之实现机制不同：**始终异步通过网络直接发起 DNS 查询**（不经 libuv 线程池，不读 `/etc/hosts`），默认 `rrtype = 'A'`，回调 `(err, records)` 返回资源记录数组（如 `A`/`AAAA`/`CNAME`/`NS`/`PTR` 返回 `<string>[]`，`TXT` 返回 `<string>[][]`，`MX`/`SRV`/`SOA`/`CAA` 等返回对象数组/对象）。
  3. `dns.promises`（`node:dns/promises`）提供对应的异步 Promise 形式（`dnsPromises.lookup` / `dnsPromises.resolve`），成功时 resolve 与回调版等价的解析结果或记录数组，失败时 reject 含 `err.code` 的 `Error`。
- **推断与边界（哪些正常情况不应被推为执行行为）**：
  - 正常服务发现（如查询 `SRV` 记录）、邮箱域或域名验证（查询 `MX`/`TXT`）、连接预检/健康探测、或对静态配置域名、`localhost`、`.invalid` 保留域调用 `dns.lookup` / `dns.resolve` / `dnsPromises.*`，**仅属于名称解析网络行为**；若无将本地敏感数据编码进动态子域名的污点数据流，也无将解析结果传入执行 sink，不应推断为命令执行或外泄执行行为。

---

## 3. `request` 回调正文位置（`request/request` 官方仓库文档）

- **上游官方链接**：
  - 仓库说明首页（含 Deprecated 公告与基础签名）：`https://github.com/request/request/blob/master/README.md#super-simple-to-use`
  - 流式模式说明：`https://github.com/request/request/blob/master/README.md#streaming`
  - 回调与选项说明（`encoding`/`gzip`/`json`）：`https://github.com/request/request/blob/master/README.md#requestoptions-callback`
  - 原文 Markdown：`https://raw.githubusercontent.com/request/request/master/README.md`
- **上游文档事实（API 语义与适用范围）**：
  1. `request` 官方仓库声明自 `2020-02-11` 起已完全 **Deprecated**（不再接收功能更新）。
  2. 其缓冲回调签名为 `request(options, function (error, response, body) { ... })`：HTTP 响应正文位于**第 3 个回调参数 `body`**；第 2 个参数 `response` 是 `http.IncomingMessage` 实例（承载 `statusCode`、`headers` 等，并在缓冲场景下带有 `response.body`）。
  3. `encoding` 默认（`undefined`）等同按 `utf8` 转为字符串；`encoding: null` 时 `body` 返回 `Buffer`；`json: true` 时自动按 JSON 解析响应正文；若采用 `.pipe()` / `.on('response', ...)` 流式模式，则不通过第 3 参数一次性缓冲返回，且启用 `gzip: true` 时自动解压仅作用于 `request` 流和回调 `body`，不作用于原始 `response` 事件流。
- **推断与边界（哪些正常情况不应被推为执行行为）**：
  - 在 `request` 回调中读取第 3 参数 `body`、`response.statusCode` 或 `response.body` 仅属于被动 HTTP 响应消费（如 REST 接口调用、Webhook 回执检查、状态轮询、配置 JSON 拉取）。**除非有确凿控制流将该 `body` 送入动态求值（如 `eval`、`new Function`）、模块加载或系统命令执行**，否则不能将“接收或读取 HTTP 响应 `body`”直接推断为远端代码执行。

---

## 4. `fetch` 的文本转换（Node.js Global `fetch` / WHATWG Fetch）

- **上游官方链接**：
  - Node.js 全局 `fetch`：`https://nodejs.org/api/globals.html#fetch`
  - Node.js `Response` 类：`https://nodejs.org/api/globals.html#class-response`
  - WHATWG Fetch `Body.text()` 规范：`https://fetch.spec.whatwg.org/#dom-body-text`
- **上游文档事实（API 语义与适用范围）**：
  1. Node.js 全局 `fetch()` 基于内置 `undici` 实现浏览器兼容语义，返回 `Promise<Response>`。
  2. `Response` 的载荷为只能消费一次的体流（body stream）；按照 WHATWG Fetch `Body.text()` 规范，`response.text()` 执行 `consume body` 并进行 **UTF-8 解码**（忽略 `Content-Type` 头本身），返回 `Promise<string>`（另有 `response.json()` 消费并做 JSON 解析、`response.textStream()` 返回 UTF-8 `TextDecoderStream`）。
- **推断与边界（哪些正常情况不应被推为执行行为）**：
  - 正常客户端调用 `await response.text()` 或 `await response.json()` 仅完成 HTTP 字节流到 `string`/JSON 对象的反序列化（常用于读取 API 报错信息、纯文本响应、配置或公开元数据），**本身不含代码求值语义**；未连接至动态执行或脚本落盘执行链路时，不应将 `fetch` + `.text()` 推断为载荷执行行为。

---

## 5. `crypto` `decipher.update` / `decipher.final` 输出类型（Node.js `node:crypto`）

- **上游官方链接**：
  - `Decipheriv` 类：`https://nodejs.org/api/crypto.html#class-decipheriv`
  - `createDecipheriv`：`https://nodejs.org/api/crypto.html#cryptocreatedecipherivalgorithm-key-iv-options`
  - `decipher.update`：`https://nodejs.org/api/crypto.html#decipherupdatedata-inputencoding-outputencoding`
  - `decipher.final`：`https://nodejs.org/api/crypto.html#decipherfinaloutputencoding`
- **上游文档事实（API 语义与适用范围）**：
  1. `decipher.update(data[, inputEncoding][, outputEncoding])` 返回 `{Buffer|string}`：**若未提供 `outputEncoding`，返回 `Buffer`；若指定了 `outputEncoding`（如 `'utf8'`），返回对应编码的 `string`**，且同一实例多次调用时 `outputEncoding` 须保持一致。
  2. 若 `data` 为字符串须显式给出 `inputEncoding`，否则 `data` 须为 `Buffer` / `TypedArray` / `DataView`（此时忽略 `inputEncoding`）；部分分组/认证模式（如 CCM、CBC-CTS、XTS、AES key wrap、SIV、GCM-SIV）要求整段密文在单次 `update()` 中传入；且对于认证加密模式，在调用 `decipher.final()` 之前仅凭 `update()` 的输出尚不能确认数据真实性与完整性。
  3. `decipher.final([outputEncoding])` 同样返回 `{Buffer|string}`：**指定 `outputEncoding` 返回 `string`，未指定则返回 `Buffer`**；一旦调用 `final()`（包括失败尝试），该 `Decipheriv` 实例即终止生命周期，再次调用 `update()` 或 `final()` 会抛出错误。
- **推断与边界（哪些正常情况不应被推为执行行为）**：
  - 正常应用调用 `createDecipheriv` + `decipher.update()` + `decipher.final()` 解密本地密钥库、配置字段、会话令牌（如 JWE/AES-GCM 密文）或授权响应体，**产物仅仅是明文 `Buffer` 或 `string` 数据**，属于密码学数据解码。只要解密结果未流入代码执行/动态加载/shell 调用点，就不应将对称解密 API 的使用直接等价于恶意载荷解密执行。
