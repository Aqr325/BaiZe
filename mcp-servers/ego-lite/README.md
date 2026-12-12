# ego-lite MCP server

把 **ego lite 浏览器**（`ego-browser` CLI，chromium 内核）包装成 MCP 工具，
供白泽（ARTEX）的 agent 通过 MCP 通道驱动真实浏览器做渗透测试 / 取证采集。

- **协议**：MCP stdio（newline-delimited JSON-RPC 2.0），与白泽 `norma` stdio
  客户端（BaaRai/Norma v0.4.13 `mcp/mcp.go`）完全兼容。
- **实现**：纯 Python 标准库（**零第三方依赖**），无需 `pip install` / venv，
  服务账户（SYSTEM）友好。
- **入口**：`ego_lite_mcp.py`（stdio 服务器，`initialize`/`ping`/`tools/list`/
  `tools/call`）。

## 工具

23 个，命名空间 `mcp__ego-lite__<tool>`。能力最强、应逐个征求用户批准的：
`ego_eval`（页面上下文任意 JS）、`ego_cdp`（原始 CDP）、`ego_fetch`（带页面
session 的请求）、`ego_upload`（本地文件注入）、`ego_download`（任意下载）。

| 类别 | 工具 |
|---|---|
| 会话 | `ego_space_open` `ego_spaces` `ego_space_close` `ego_pages` `ego_new_page` `ego_close_page` |
| 导航/观察 | `ego_navigate` `ego_snapshot` `ego_screenshot` `ego_info` |
| 交互 | `ego_click` `ego_fill` `ego_type` `ego_press` `ego_hover` `ego_select` `ego_upload` |
| 等待/高级 | `ego_wait` `ego_eval` `ego_fetch` `ego_download` `ego_cdp` `ego_handoff` |

## 部署要求

1. **ego lite 已安装**且 `ego-browser` 在 PATH；或设置环境变量 `EGO_BROWSER_PATH`
   指向 `ego-browser` 可执行（`C:\Program Files\Citro Labs\ego lite\Application\...`）。
2. **ego lite 桌面 app 需处于活跃状态**——`ego-browser nodejs` 依赖其 Node 运行时
   bridge。若报 `NodeRuntime disconnected`，按本节「连接失败诊断」处理。这是 CLI
   依赖桌面 app 的固有行为，非 MCP 缺陷。
3. **白泽以 SYSTEM 运行时**：若 ego lite 装在用户目录（非 Program Files），SYSTEM
   账户可能读不到 shim——在 MCP 配置 `env` 里设 `EGO_BROWSER_PATH` 为绝对路径。

### 连接失败诊断（`NodeRuntime disconnected`）

`ego-browser` 通过 `ego.mojom.EgoCliBootstrap` / `EgoCliBridge`（Chromium mojo）连
到桌面 app 的 node runtime。连不上时 CLI 输出 `NodeRuntime disconnected`，本服务
会把它翻译成带处置建议的错误返回（不会只甩一句裸错误）。按顺序排查：

1. **桌面 app 未运行 / 未初始化** —— 打开 ego lite，确认出现主窗口（标题含 ego）
   再重试。若以「浏览器服务模式」运行，主进程应带 `--startup-ego-browser-service`。
2. **从 agent 沙箱运行**（最常被忽略） —— CLI 内嵌提示：
   `ego-browser cannot connect to the ego_cli bootstrap from the default agent
   sandbox. Retry with Full Access or run ego-browser outside the agent sandbox.`
   AI agent 的命令沙箱会隔离 mojo 命名管道，CLI 连不到 bootstrap。需用 Full Access
   权限，或在**真实桌面终端**（脱离 agent 沙箱）运行。
3. **首次运行未完成 onboarding** —— 在 ego lite 窗口内完成首次引导后重试。
4. **真实桌面终端仍失败** —— 完全退出 ego lite（`taskkill /f /im ego.exe`）后重新
   打开，再执行 `ego-browser skill` 确认 CLI 正常。

## 真实端到端验证

协议层（`initialize` / `tools/list` / 23 个 `inputSchema`）在纯 Python 下即可全量
验证。真实浏览器链路依赖 ego lite 桌面 app + 桌面终端，**在 agent 沙箱内必然报
`NodeRuntime disconnected`**（见上），请在真实桌面终端执行：

```bat
:: 1) 确认 CLI 连通（应打印 node 版本）
ego-browser nodejs -e "console.log('ego-browser ready')"
:: 2) 直接冒烟：MCP 侧走 stdio 调真实浏览器
python _tools\ego_lite_e2e.py
```

## 接入白泽

`db/db.go` 的 `seedPojunMCPServers` 已预置 `ego-lite` 条目（默认 **disabled**，
`ON CONFLICT DO NOTHING`），首次启动即出现在 MCP 界面列表，与 `playwright` 并列。
启用后白泽 agent 即可看到 `mcp__ego-lite__*` 工具。

> 与内置 `browser`（Playwright）MCP 的差异：两者都是浏览器 MCP，白泽的流量捕获
> 代理联动（`syncBrowserMCPProxy`）目前只接 `browser`（Playwright）。ego-lite 走
> 独立通道，不受该联动影响；如需让 ego 走白泽抓包代理，见下文「代理注入（后续）」。

## 使用要点（供 agent）

- **一个目标/一次操作流程开一个空间**：`ego_space_open(name, url)` 返回
  `spaceId` 与 `page` label，后续工具传 `space_id` 复用会话（ego 的 TaskSpace /
  Page 跨调用持久）。
- **观察优先用语义快照**：`ego_snapshot` 给选择器/文本基准；视觉确认才用
  `ego_screenshot`（传 `save_path`，返回路径而非 base64，避免超 MCP 单行 8MB 上限）。
- **遇到登录 / CAPTCHA / 2FA**：`ego_handoff` 交回用户，等用户处理后用
  `ego_space_open` 以原 `space_id` 接管（内部会 `claimTaskSpace`/`takeOverTaskSpace`）。
- **收尾**：`ego_space_close(space_id, keep_pages=[])`；要保留结果页给用户时
  传 `keep_pages=["p2"]`。

## 代理注入（后续增强点）

白泽开启流量捕获时，`syncBrowserMCPProxy` 会给 `browser`（Playwright）MCP 注入
`--proxy-server` 与 `NODE_EXTRA_CA_CERTS`。ego-lite 版本可通过环境变量
`EGO_LITE_PROXY` / `EGO_LITE_CA_CERT` 透传（本版 `ego_lite_mcp.py` 已预留读取位，
暂不生效），需按 ego lite 的 profile 代理配置方式接线。当前版先暴露原始浏览器
能力，流量录制请用内置 `browser`（Playwright）MCP。

## 测试

```bash
# 语法 + 握手 + 工具列表
python -m py_compile ego_lite_mcp.py
printf '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"norma","version":"0.2"}}}\n{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}\n' | python ego_lite_mcp.py
```
