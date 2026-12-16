<div align="center">

<img src="web/public/logo.svg" width="96" alt="白泽 BaiZe logo" />

# 白泽 · BaiZe

**LLM 多 Agent 自主渗透测试系统 · Autonomous penetration testing that keeps its receipts.**

给一句话目标，它自动完成「目标拆解 → 侦察 → 漏洞挖掘 → 验证 → 报告」全流程；人随时可以对话纠偏、暂停意图、人工审批。每一项发现都锚定在证明它的资产与流量证据上。

[![Release](https://img.shields.io/github/v/release/Aqr325/BaiZe?label=release&color=6b34db)](https://github.com/Aqr325/BaiZe/releases)
[![License](https://img.shields.io/github/license/Aqr325/BaiZe?color=6b34db)](LICENSE)
[![Go](https://img.shields.io/github/go-mod/go-version/Aqr325/BaiZe?color=6b34db)](go.mod)

[⚡ 一行命令安装](#-linux-一行命令安装amd64--最快) · [快速开始](#快速开始) · [3 分钟上手](#3-分钟上手) · [核心工作流](#核心工作流) · [内置任务模板](#内置任务模板) · [漏洞库驱动挖洞](#漏洞库驱动挖洞-v0358) · [界面](#界面速览) · [配置](#配置详解) · [安全边界与合规](#安全边界与合规)

</div>

---

白泽是一套**自托管、LLM 驱动**的渗透测试平台。它不是包在扫描器外面的聊天壳：一个 **planner** 把目标拆成意图，多个 **worker** 用真实工具执行，结果写回**两张相互咬合的图**——一张是"关于目标你知道了什么"（资产图），一张是"测试推进到哪了"（探索图）。每一项发现都能携带证明它的请求与响应，每一次自主行动都要穿过**范围规则、审批闸门与预算**。

- **它探索，它不闲聊。** 目标拆解 → 意图派发 → worker 执行 → 写回，形成不断推进的闭环，直到目标被证明。
- **双图，一条审计链。** 资产图说*有什么*；探索图说*试了什么、产出什么、为什么*。锚点把两者缝合。
- **带证据的发现。** 记录型 MITM 代理 + 浏览器扩展捕获真实流量；发现、证据引用与复测绑定到确切的请求/响应。
- **带刹车的自主性。** 人在环路审批、argv 前缀规则、scope/deny 闸门、token 与回合预算、目标噪声治理、工具输出的提示注入框架。
- **自托管、模型无关。** 一个 Go 单二进制（前端内嵌）+ PostgreSQL，接你自己的 Anthropic / OpenAI 兼容端点，或本地 Ollama。

---

> ⚠️ **合规红线**：白泽仅供**个人学习、代码研究与本地隔离环境技术验证**使用，**严禁对任何线上系统或网站发起实际测试**（无论是否获得授权、是否为自有资产）。使用者须自行遵守所在国家/地区法律法规。详见[安全边界与合规](#安全边界与合规)。

---

## 快速开始

依赖 **PostgreSQL**；探索需配置 **LLM**（`ANTHROPIC_API_KEY` / `OPENAI_API_KEY`，或在 UI「系统配置 → LLM」里配）。

### ⚡ Linux 一行命令安装（amd64 · 最快）

一台干净的 Linux（amd64）上，一条命令装完并启动（二进制 + skills + PostgreSQL + systemd 全包）：

```bash
curl -fsSL https://raw.githubusercontent.com/Aqr325/BaiZe/main/install-online.sh | sudo bash
```

脚本会：下载最新 Release **zip 并校验 SHA256** → 解压 `artex` → 从源码提取内置 **skills**（发布包不含）→ 用 Docker 起 `postgres:16-alpine`（或复用你设的 `ARTEX_PG_DSN`）→ 写 `config.json`(0600) → 装 systemd 服务并启动 → 轮询 `/api/health`。首次访问 `/setup`，setup token 从启动日志取（脚本会打印取法）。

安装前想先看它要干什么：`bash install-online.sh --dry-run`（不联网、不改系统）。常用可调项：`BAIZE_VERSION=v0.3.60`（固定版本）、`BAIZE_DIR=/opt/baize`（安装目录）、`BAIZE_ADDR=127.0.0.1:8787`（监听地址）、`BAIZE_PG=external` + `ARTEX_PG_DSN=...`（用外部库）、`BAIZE_SKIP_SYSTEMD=1`（不用 systemd）。**arm64 暂无预编译包**，走[源码编译](#方式一源码编译推荐--已实测)。

> 安全建议：`curl | bash` 前可先下载审阅再执行——
> `curl -fsSL <上面的URL> -o install-online.sh && less install-online.sh && sudo bash install-online.sh`

> 📖 **详细教程**：[`docs/白泽安装教程.md`](docs/白泽安装教程.md)（全平台 · 4 种方式 · 验证清单）· [`docs/白泽Linux命令行安装启动教程.md`](docs/白泽Linux命令行安装启动教程.md)（Linux 服务器 · 依赖→建库→配置→systemd 常驻→验证，命令可直接复制）

### 本分支安装路径现状

| 方式 | 状态 | 说明 |
|---|---|---|
| **⚡ 一行命令 `install-online.sh`** | ✅ Linux amd64 | `curl ... \| sudo bash`，二进制+skills+PG+systemd 全包，非交互 |
| **源码编译** | ✅ 已实测 | `go build -tags embedui -o baize ./cmd/baize`，已实测跑通 |
| **Release 程序包** | ✅ 已实测 | `artex-<ver>-<os>-<arch>.zip`，包内 `artex`（可改名 `baize`），两种名字都能启动 |
| **Docker Compose** | ✅ 已修复 | `build.sh` 已指向 `./cmd/baize`（本机未跑 Docker 实测） |
| **一键脚本 `install.sh`** | ✅ 已修复 | Linux/macOS 一键；①全 Docker ②本地编译两条路，产物 `./baize` |
| **一键脚本 `install.bat`** | ✅ 已提供 | Windows 双击；UAC 提权 → `install.ps1` 找二进制/建库/写配置/起服务/健康自检 |

> **fork 遗留命名说明**：入口已从 `cmd/artex` 改为 `cmd/baize`，`install.sh` / `update.sh` 编译产物为 `baize`。但 **Release 程序包与页面一键更新仍沿用 `artex-` 命名**（详见[方式二](#方式二预编译程序包-releases--已实测)与[常见运维](#常见运维)），这是刻意保留的：发布链与更新链共用同一个资产名，改一处就要同步改 CI 和 `selfupdate`。
>
> `start.sh` / `start.bat` 同时接受 `baize` 与 `artex` 两种可执行文件名（优先 `baize`），所以 Release 包解压出来不重命名也能跑。
>
> ⚠️ 不要再对脚本做通杀 `artex`→`baize` 的 `sed`：`docker-compose.yml` 的服务名 `artex` / `artex-runner` / `artex-worker` / `artex-egress-proxy`、Release 资产名 `artex-<ver>-...`、以及 `selfupdate` 的包内提取目标 `artex` 都必须原样保留，否则会同时打断 Docker 部署和在线更新。

### 方式一：源码编译（推荐 · 已实测）

```bash
git clone https://github.com/Aqr325/BaiZe.git baize && cd baize
# 1) 前端静态导出
cd web && npm ci && npm run build:static && cd ..
# 2) 填充内嵌目录（缺这一步编译出的二进制没有 UI，打开是白屏）
mkdir -p server/webui/dist && cp -r web/out/. server/webui/dist
# 3) 编译（-tags embedui 才内嵌前端；本 fork 入口是 ./cmd/baize）
CGO_ENABLED=0 go build -tags embedui -o baize ./cmd/baize
```

> 💡 **本仓库自带 Go 工具链**：仓库内 `.toolchain/go/bin/go.exe`（Windows）。若裸机上 `go` 不在 PATH（未装或未配置），先
> `export PATH="$PWD/.toolchain/go/bin:$PATH"`（Linux/macOS）或 `set PATH=%CD%\.toolchain\go\bin;%PATH%`（Windows），
> 再执行上面的 `go build`，否则第一步就 `command not found`。

### 方式二：预编译程序包（Releases · 已实测）

到 [Releases](https://github.com/Aqr325/BaiZe/releases) 下载对应平台的 `artex-<版本>-<os>-<arch>.zip`（版本不带 `v` 前缀；提供 linux/darwin 的 amd64/arm64 与 windows-amd64），连同 **`SHA256SUMS`** 一起下载并校验：

```bash
# Linux 示例（把 0.3.60 换成实际发布版本）
curl -fsSLO https://github.com/Aqr325/BaiZe/releases/download/v0.3.60/artex-0.3.60-linux-amd64.zip
curl -fsSLO https://github.com/Aqr325/BaiZe/releases/download/v0.3.60/SHA256SUMS
sha256sum -c SHA256SUMS 2>&1 | grep 'artex-0.3.60-linux-amd64.zip'   # → OK
unzip artex-0.3.60-linux-amd64.zip && cd artex-0.3.60-linux-amd64
cp config.example.json config.json  # 填好 database 连接
./start.sh                          # 守护循环拉起；也可直接 ./baize -addr 127.0.0.1:8787 -proxy ""
```

包内二进制名为 `artex`（Windows 为 `artex.exe`）；`start.sh` / `start.bat` 同时接受 `artex` 与 `baize`，**不重命名也能直接跑**。想要本地编译产物同名 `baize` 时，手动 `mv artex baize` 即可。

> ✅ **生产环境推荐用包内 `start.sh` / `start.bat`**：它们带异常退出的自动重启循环，并且是页面一键更新后能把进程拉回来的官方入口（更新会以退出码 `75` 请求重启）。直接跑裸二进制的话，在线更新暂存完成后没人重新拉起，需要你手动启动。
>
> ⚠️ 校验和只覆盖 zip。解压后请把 `SHA256SUMS` 与 zip 留作核对；卸载/换版本时一并清理。

### 方式三：Docker Compose（✅ 构建路径已指向 `./cmd/baize`）

```bash
git clone https://github.com/Aqr325/BaiZe.git baize && cd baize
cp .env.example .env          # 填 POSTGRES_PASSWORD，可选 ANTHROPIC_API_KEY
docker compose up -d          # → http://localhost:8787
```

镜像含常用工具（ripgrep/curl/vim/npm/nmap…），`./skills` 与 `./data` 绑定挂载持久化，支持 `linux/amd64` 与 `linux/arm64`。**注意**：Docker 部署是唯一的**非特权执行者隔离**支持路径（`-exec-uid/-exec-gid`），承载真实目标的部署应优先选它。

### 方式四：一键安装脚本（✅ 已修复）

**Linux / macOS**

```bash
git clone https://github.com/Aqr325/BaiZe.git baize && cd baize
./install.sh        # ① 全部 Docker  ② 本地编译运行
```

选 ② 时会自动：探测 PostgreSQL → 建库 → 生成 `config.json`（0600）→ `npm run build:static` → 同步 `web/out` 到 `server/webui/dist` → `go build -tags embedui -o baize ./cmd/baize` → 启动。

**Windows**

双击 **`install.bat`**（请求 UAC）。它调用 `install.ps1`：

1. 依次在 `.\`、`dist\windows\`、`dist\amd64\`、`dist\` 下找最新的 `baize*.exe`，跳过 `.bad-*` / `.pre-*` 回滚残留；
2. 二进制 < 10MB 直接拒绝安装（多半是坏的产物），< 30MB 提示"未内嵌前端，打开是白屏"；
3. 复用已有 `config.json`（**绝不覆盖**），否则提示输入 DSN 并自动 `CREATE DATABASE`；
4. 生成的 `config.json` 用 ACL 收敛到当前用户；
5. 有 `start.bat` 就借它起（带异常退出的自动重启循环），否则直接后台拉起；
6. 轮询 `http://127.0.0.1:8787/api/health` 最多 30 秒，拿到任意 HTTP 响应（含 401）即判为服务已起。**不是 `/healthz`**——该路径并不存在，SPA fallback 会假返回 200，误报"安装成功"。

可选开关：`install.bat -Autostart`（写 Startup 快捷方式开机自启）、`-SkipDb`（不动 PostgreSQL）、`-Binary "C:\path\to\baize.exe"`。

### 关键运行参数

| 参数 | 默认 | 说明 |
|---|---|---|
| `-addr` | `:8787` | HTTP 监听地址（UI + REST API + SSE） |
| `-data` | `data/`（可执行文件同级） | SQLite 存储目录（jwt.key / 探索图 / 证据等） |
| `-proxy` | `127.0.0.1:8788` | 流量记录代理地址，`""` 关闭 |

> 默认监听 `:8787` 即绑定**所有网卡**。请确认已启用 HTTP Basic Auth 并设强密码，或改用 `-addr 127.0.0.1:8787`，**勿直接暴露公网**（用 Nginx/Caddy 终止 TLS 反代）。

---

## 3 分钟上手

1. 浏览器打开 `http://<host>:8787` → 首次进入 **`/setup`**：填入启动日志里的一次性 **setup token**（`journalctl -u baize.service | grep -i setup`），用户名 **`ARTEX`**，设 ≥12 位管理员密码；
2. 「系统配置 → LLM」配模型通道（Anthropic / OpenAI / 兼容网关；**≥2 通道 + 轮询更稳**）；
3. 新建任务，给一句话目标（如「测试 example.com 的外网暴露面」）；
4. 人随时可对话纠偏、暂停意图、人工审批——agent 只推它该推的方向。

---

## 核心工作流

### 一句话目标 → 可交付报告

```
给目标 → set_goals（每条带 criteria 可核验标准）
   ↓ planner 唯一意图生成者：跨唤醒共享 todolist，按依赖逐步派发
   ↓ worker 执行一条意图 → 写回双图 → 自动唤醒 planner（事件驱动闭环）
   ↓ 侦察 → 漏洞挖掘 → 验证（对抗式自检：换身份/参数/客户端复现）
   ↓ 证据绑定（baseline/proof/verification/supporting 四类流量证据，sha256 快照）
   ↓ prove_goal 目标被证明
   ↓ 报告导出（Word 封面·目录·页眉页脚·严重度着色·复测记录·流量证据·修复路线图 / Markdown / 批量一漏洞一 docx）
```

### 关键机制速览

| 机制 | 说明 |
|---|---|
| **多 Agent 自主推进** | planner 唯一意图生成者 + worker 做完一条即停 + mainagent 接管对话/报告/即时任务；人在环路可随时纠偏 |
| **目标闸门** | 还有目标未 `met` 时收官被拒；只有全部达成才落 `done`，否则终态一律 `timeout` 且三处如实标注 `x/y 目标` |
| **双图架构** | 资产图（全局共享六类节点真值库 + 公司归属 + task_scope 授权边界）与探索图（goal→intent→fact/finding 推进链，五种边构成血缘）靠 `exploration_anchors` 缝合 |
| **三层审批闸门** | `deny`（明令禁止，不调模型直接拒）/ `judge`（命中走模型裁决）/ `ask`（平台能力边界变更转人工审批）；规则级 timeout 真生效，裁判输入刻意收窄防注入 |
| **漏洞去重合并** | 多键去重（cve/root/endpoint/param 强键 + asset_class/name 弱键），`merge_count` 计数、来源进 `finding_updates` 时间线、证据并集保留；跨任务默认不重复打扰（可关） |
| **写回守卫** | `record_fact`/`report_finding` 锚定非本任务自有范围资产时直接拒绝（own/source/foreign 三分类） |
| **成本闸** | 单意图共享成本预算，超限即停；LLM 单次调用超时保护 + 可配置重试 |
| **成本精简（lean）** | `BAIZE_LEAN=1` 开启（`BAIZE_LEAN=0` 回退完整模式）：工具白名单 / 输出截断 / 态势 overview 精简 / 目标直落免 LLM / 规划节流 / 报告不自动触发，同一样本 LLM token 降 77.4% 且不降解题能力 |

---

## 内置任务模板

「任务」页新建任务时可一键套用 **17 个内置 Playbook**，不用对着空白目标发呆。目标结构里的 `{{占位符}}` 建任务时替换成实际对象即可。

| 类别 | 模板 | 适用 |
|---|---|---|
| Web 全流程（5） | Web 全流程渗透 / 内网域渗透 / APP 逆向 + API 渗透 / 纯侦察·资产盘点 / 微信小程序渗透 | 单域名 Web、已有立足点、移动端、只要资产清单、wxapkg 解包 |
| 专项（10） | API 安全全流程 / Java 中间件 / 云与 K8s / 代码审计 / 支付与业务逻辑 / 前端·JS 供应链 / 网络设备与 IoT / AI·LLM 应用 / 数据泄露取证 / SRC 报告验收 | 按技术栈或目标类型点选 |
| 专项（1） | 境外博彩/黑灰产平台取证与评估 | 定性→同源→证据链 |
| 靶场（1） | **CTF 夺旗赛（授权靶场）** | DVWA / VulnHub / HTB / CTFtime 赛题；含 flag 提交与 writeup 流程 |

> **来源**：前 16 个复刻自 [`chu0119/Pojun`](https://github.com/chu0119/Pojun) 的 `task_playbook_seed*.go`，`goal` 原文一字未改，自带【授权范围】/【边界】纪律段；CTF 模板为白泽新增。`intercept_rules` 一律留空——Playbook 只管目标结构，操作约束由任务 scope 决定。

**种子语义**：内置模板由 `settings` 批次 flag（`task_playbooks_v1`）控制，**首次启动插入一次，之后跳过**。用户删除或改名过的模板不会在重启后被"复活"，也不会因改名产生重复。新增批次须用新 flag 名（破军 V1/V2/V4 同款做法）。

> ⚠️ CTF / 渗透模板仅用于**本人拥有或已获书面授权的靶场、CTF 平台与自用靶机**。模板里的授权声明是提示词约束，真正的边界靠任务 scope 与命令拦截闸门执行——详见[安全边界与合规](#安全边界与合规)。

---

## 漏洞库驱动挖洞（v0.3.58）

白泽内置**双层漏洞情报架构**，让 agent 从"凭记忆挖"升级为"**按漏洞库挖**"——先查库，再打洞，每一条 CVE 都有离线快照兜底、实时库兜新。

### 双层数据

| 层 | 载体 | 说明 |
|---|---|---|
| **离线内嵌（兜底）** | `vulndb/data/kev.json`（Go embed，1.1MB） | **1814 条 CISA KEV 真实在野 CVE** 快照，无需联网、不可被 DB 覆盖 |
| **实时同步（兜新）** | `vuln_intel` 表，`POST /api/vuln-intel/sync` | 拉取 NVD + CISA KEV + GitHub GHSA 写入 PG；`days` 窗口、`source=all/offline/live` |

**漏洞情报页**（侧边栏 → 漏洞情报）：可视化配置同步源与窗口、手动触发同步、查看统计。NVD API 无 Key 时限速严格（5 请求 / 30 秒），建议在页内填入 Key——输入框旁的「获取 API Key」直跳 [NVD 官方申请页](https://nvd.nist.gov/developers/request-an-api-key)。配置落 `settings`，重启保留。

### Agent 工具

| 工具 | 说明 |
|---|---|
| `vuln_lookup` | 合并离线 KEV 与实时 DB 检索（**fail-open**：离线可用即不阻塞），参数 `layer=all/offline/live` |
| `knowledge_lookup` | 知识库检索（CWE / WSTG / 渗透方法论） |

> 两个工具经 `BuiltinToolSeeds()` 播种并绑定 planner / worker / mainagent / pentest，旧库重启自动补齐。提示词尾块"漏洞库驱动挖洞"为**代码拥有**（DB 编辑删不掉），仅 pentest 角色获取。`bench/solver.py` 支持 `SOLVER_VULN_LIBRARY`（默认 1）注入指令，dry-run 显示「漏洞库: 注入」。

### 闭环

```
agent 拿意图 → vuln_lookup 查 XXE / CVE → 命中库 → 构造 payload → 靶机验证 → report_finding 带证据
```

手册见 [`docs/漏洞库驱动挖洞.md`](docs/漏洞库驱动挖洞.md)。

---

## 界面速览

| 页面 | 路径 | 用途 |
|---|---|---|
| 仪表盘 | `/` | 任务 / 发现 / Token 消耗 / 活动流一屏总览 |
| 任务列表 / 详情 | `/tasks` | 新建任务、查看推进、对话纠偏、意图暂停取消、人工审批 |
| 资产 | `/assets` | 资产图（root_domain/subdomain/ip/service/app/endpoint 六类），含公司归属 + 授权边界 |
| 发现 | `/findings` | 跨任务漏洞汇总，按严重度统计；手动复测发起 |
| 漏洞情报 | `/vuln-intel` | NVD / KEV / GHSA / EPSS / GitHub PoC 聚合；同步源与窗口配置、统计、NVD API Key 入口 |
| 渗透报告 | `/report` | 按任务生成 HTML / Markdown 交付报告 |
| 数据洞察 | `/insights` | 任务 / 发现 / Token 时间趋势 |
| 任务对比 | `/compare` | 基线 vs 复测，修复 / 新增 / 复现 |
| 子代理 | `/subagents` | `delegate_task` 拆分 / 调度 / 汇总台账 |
| 群聊 | `/rooms` | 多 Bot 共享房间，串行发言与 @ 提及 |
| 记忆库 | `/memory` | Agent 共享长期记忆，全局 / 企业 / 任务三级沉淀 |
| 命令拦截 | `/intercept` | 工具执行前拦截规则（`rm -rf`/`mkfs`/`dd` 等禁用） |
| 系统配置 | `/system/settings` | LLM 通道、领域工具开关、版本与更新、MCP、Basic Auth |

| 仪表盘 | 数据洞察 |
| :---: | :---: |
| ![白泽 仪表盘总览](screenshots/dashboard.png) | ![白泽 数据洞察](screenshots/insights.png) |

| 渗透报告 | MCP 工具服务器 |
| :---: | :---: |
| ![白泽 渗透报告](screenshots/report.png) | ![白泽 MCP](screenshots/mcp.png) |

| 任务对比 / 复盘 | Obsidian 知识库 |
| :---: | :---: |
| ![白泽 任务对比](screenshots/compare.png) | ![白泽 Obsidian 知识库](screenshots/obsidian.png) |

> 其余界面截图见 [`screenshots/`](screenshots/)（记忆库 / 群聊 / 子代理等）；所有截图均为白泽实际运行界面。

---

## 配置详解

### config.json

优先级：**环境变量 > 配置文件**。配置文件仅含 `database` 与 `skill_dir`；LLM 等其余配置走环境变量或应用内设置。

```jsonc
{
  "database": {
    "host": "127.0.0.1", "port": 5432,
    "user": "artex", "password": "", "dbname": "artex", "sslmode": "disable"
  },
  // 或完整 DSN（dsn 非空时忽略分字段）：
  // "database": { "dsn": "postgres://user:pass@host:5432/artex?sslmode=require" },
  "skill_dir": "/opt/baize/skills"
}
```

| 项 | 优先级 |
|---|---|
| PostgreSQL 连接 | 环境变量 `ARTEX_PG_DSN` > 配置文件 `database` |
| Skill 根目录 | 环境变量 `ARTEX_SKILL_DIR` > 配置文件 `skill_dir` > 默认（可执行文件同级 `skills/`） |
| 配置文件路径 | 环境变量 `ARTEX_CONFIG` > 默认 `config.json` |

### LLM 配置（多通道 + 角色路由）

「系统配置 → LLM」配 Anthropic / OpenAI / DeepSeek 等 OpenAI 兼容端点（`base_url` + `key` + `model`）。**≥2 通道 + 开启轮询 = 实战推荐**（熔断 + 故障转移 + 用量归因，免费限流通道也能跑完任务）。

**角色路由**（`internal/llmrole`）：把 LLM 流量按用途分成 `chat` / `task` / `agent` 三角色，解析分层且 **fail-open**。建议分工：planner 强推理 / worker 中推理 / judge 便宜档。

- API：`GET/PUT /api/llm/roles`；Profile：`POST /api/llm/profiles`；
- 环境变量（无库部署直接生效）：`ARTEX_LLM_ROLE_{CHAT,TASK,AGENT}_PROFILE_ID`；
- 解析优先序：`pin（会话显式选择）→ agent 绑定 → 角色绑定 → 全局 active`。

### 沙箱与围栏

| 机制 | 载体 | 说明 |
|---|---|---|
| 出网白名单 | settings `egress_allowlist` | webfetch 抓取前对 URL host 校验；**空白名单 = 关闭**，非空才限制 |
| landlock | env `BAZE_SANDBOX_LANDLOCK` | `auto`/`strict`/`off`；self-reexec `__sandbox__` 注入 |
| 降 uid | env `BAZE_SANDBOX_UID` / `BAZE_SANDBOX_GID` | 子进程 exec 前不可逆降权；未设=不降权 |
| 可写目录 | env `BAZE_SANDBOX_DIRS` | 沙箱可写目录（含 PoC 目录） |
| scope 冻结 | DB `add_task_scope` | 刻意扩 scope 接入资产闸门，与 `insert_assets` 同一套 block/allow 规则 |
| 成本预算闸 | settings | 单意图共享成本预算，超限即停 |

> ⚠️ 当把白泽当**攻击 Agent** 接入 TSecBench 等平台时，出网白名单会拦掉平台/靶场 host。评测态应关闭围栏或放行，详见 `tools/tsecbench/fence_off.sh`（一键全关 + 自检）。

---

## 内置资产清单

**技能库**（`skills/`）：`pentest-assistant`（渗透方法学）、`src-vuln-scanner`（源码漏洞扫描）、`api-recon`（API 侦察）、`scopesentry`（资产测绘）、`playwright-cli`（浏览器自动化）、`anthropic-cybersecurity`（818 个结构化子技能，覆盖 29 安全域，映射 MITRE ATT&CK / NIST CSF 2.0 / ATLAS / D3FEND / AI RMF / F3 六大框架）、`agentic-detections`（11 个 agentic 攻击框架检测规则库）、`evidence-chain`（证据链方法论）、`red-team-ops`（红队作战）。

**领域工具**：`http_request`（原生 HTTP 执行器，自动过 MITM 留痕）· `session_login`（五形态登录 + 任务级 cookie jar）· `record_fact` / `report_finding` / `insert_assets` · `set_goals` / `prove_goal` · `search_all_worker_traces` · `save_memory` / `recall_memories` · `delegate_task` · `record_intelligence` · `add_task_scope` · **`vuln_lookup` / `knowledge_lookup`（漏洞库驱动挖洞）**。

---

## 常见运维

```bash
curl -s http://127.0.0.1:8787/api/health     # → {"ok":true}
curl -s -H "Authorization: Bearer <token>" http://127.0.0.1:8787/api/version   # 需鉴权
```

### 升级与回滚

升级只换程序、不动数据（Postgres 数据卷、`./data`、`./keys`、`./skills` 保留）。数据库迁移无需手动执行——每次启动幂等重跑 `schema.sql`。注意：内置 Playbook 模板由 `task_playbooks_v1` 批次 flag 门控，**只插入一次**，用户删除/改名的模板不会被升级"复活"（见[内置任务模板](#内置任务模板)）。

**两条更新链路，按部署方式二选一：**

| 部署方式 | 更新入口 | 实际动作 |
|---|---|---|
| Release 程序包 / 本地二进制（裸机） | **页面一键更新**：系统配置 → 版本与更新 → 检查更新 / 立即更新 | 后端查 `Aqr325/BaiZe` 最新 Release → 下载 `artex-<ver>-<os>-<arch>.zip` → 比对 `SHA256SUMS` → `-h` 冒烟测试 → 暂存 `<当前exe名>.new` → 进程以 `75` 退出 → `start.sh`/`start.bat` 重拉 → 启动时换装 |
| 源码 checkout | **`./update.sh`**（或 `git pull` 后 `docker compose up -d --build`） | 先 `git pull --ff-only` → ①重建 Docker 镜像并重建 `artex`/`artex-runner` 容器，或 ②`npm ci` + 前端静态导出 + `go build -tags embedui -o baize ./cmd/baize` |

**页面一键更新的关键点**（逻辑全在 `selfupdate/`，守护脚本只按退出码重启）：

- **资产命名**：固定找 `artex-<版本>-<os>-<arch>.zip`（不带 `v`），zip 内取 `artex`/`artex.exe`，按当前可执行文件名暂存为 `baize.new` / `baize.new.exe`；校验文件固定为 `SHA256SUMS`。当前版本带后缀（`dev`、`git describe` 结果）时**禁用**一键更新，避免正式版覆盖开发构建。
- **三次启动完成换装**：①旧版下载校验、暂存、退出 `75`；②守护脚本重拉旧版，启动时校验+冒烟+换装（当前版备份为 `baize.old`），再退 `75`；③重拉已是新版，稳定运行 30 秒后清除 `baize.upgrade.json` 标记。
- **自动回滚**：换装后连续 3 次启动失败，自动把 `baize.old` 换回；也可在「版本与更新」点手动回滚（前提是存在 `baize.old`）。暂存件校验/冒烟不过则直接丢弃，继续跑旧版。
- **Docker 例外**：容器内换装写的是容器可写层，`docker compose up -d` 重建容器会退回镜像内版本——这是预期行为，此时用 `./update.sh` 拉新镜像即可。前端会据此提示。
- **守护脚本退出码**：`0`=用户正常停止（退出循环）、`75`=请求重拉（不计崩溃退避）、其余=异常退出（指数退避重启，上限 60 秒）。所以**必须经 `start.sh`/`start.bat` 启动**在线更新才能闭环。

**真机验证（Linux）**：`tools/verify-landlock/verify-landlock.sh`（内核 ≥5.13 landlock 检查）；`tools/tsecbench/fence_off.sh`（围栏一键全关 + 自检回读）；`tools/tsecbench/tsec_probe.py`（TSecBench 链路探针）；`tools/tsecbench/bench_orchestrate.py`（VPN 重连 + 容器上限管理跑分编排）；`tools/tsecbench/build-linux.sh`（静态交叉编译）。

---

## 安全边界与合规

- **目标闸门**：只有全部目标达成才允许收官；未完成如实标注，绝不假装跑完；
- **证据闸门**：critical/high 必须附可机械复现证据；换身份/换参数顺序/换客户端复现——「确认了才报」；
- **写回守卫**：`record_fact`/`report_finding` 锚定非本任务自有范围资产时直接拒绝；
- **审批闸门**：`deny` 明令禁止 / `judge` 模型裁决 / `ask` 人工确认，规则级 timeout 真生效；
- **成本闸**：单意图共享成本预算，超限即停；
- **授权边界**：task_scope 挂资产图，agent 只在授权范围内推进。

> **合规红线**：白泽仅供**个人学习、代码研究与本地隔离环境技术验证**使用，**严禁对任何线上系统或网站发起实际测试**。使用者须自行遵守所在国家/地区法律法规（中国大陆包括《网络安全法》《数据安全法》《个人信息保护法》）。**AGPL-3.0**：若你修改本项目并通过网络向用户提供服务，须向用户公开对应完整源码。

---

## FAQ

| 问题 | 处理 |
|---|---|
| 首次访问没有 `/setup` | 检查是否已初始化管理员密码；若已初始化，直接登录页 |
| 任务不推进 | 确认 LLM 通道已配置且能连通；看任务详情的 activity 是否有模型报错 |
| Agent 连不上目标 | 检查出网白名单 `egress_allowlist`（空白=关闭）；目标是否在 `task_scope` 授权内 |
| 想要多模型分工 | 用角色路由：`chat`/`task`/`agent` 各绑不同 profile（`PUT /api/llm/roles`） |
| Token 消耗过快 | 开启多通道轮询 + 单意图成本预算闸；用便宜模型跑侦察；需要极致省成本时开 `BAIZE_LEAN=1` |
| 想对照 lean 模式排障 | 设 `BAIZE_LEAN=0` 一键回退全量工具/全量输出/LLM 目标拆解，复现完整模式（同一样本 20 次调用 / 459,205 tok） |
| 更新后起不来 | 看启动日志的 `[update]` 行：连续 3 次失败会自动回滚到 `baize.old`；没回滚就手动把 `baize.old` 改回 `baize`。确认是经 `start.sh` 启动（退出码 `75` 才能触发重拉换装） |
| 页面点了更新没反应 / 提示"非正式版本" | 当前版本是 `dev` 或带后缀的构建（源码直接编译），一键更新被刻意禁用；改用 `./update.sh` 或 Release 包重装 |
| 页面一键更新报"程序目录不可写" | 二进制放在系统目录或非 root 运行。给目录写权限，或改用 `./update.sh` 手动升级 |
| 局域网其他机器能访问后台 | 默认绑 `:8787` 全网卡，请启用 Basic Auth 或改 `-addr 127.0.0.1:8787` |
| 要参加 TSecBench 评测 | 用 `tools/tsecbench/fence_off.sh` 关围栏 → `tsec_probe.py all` 验链路 → `bench_orchestrate.py` 跑分 |

---

## 文档索引

- **安装教程（全平台）**：[`docs/白泽安装教程.md`](docs/白泽安装教程.md)
- **Linux 命令行安装 + systemd 常驻**：[`docs/白泽Linux命令行安装启动教程.md`](docs/白泽Linux命令行安装启动教程.md)
- 使用教程：`docs/白泽使用教程-2026-12-04.md`
- 漏洞库驱动挖洞：`docs/漏洞库驱动挖洞.md`
- 单域名渗透操作动线：`docs/白泽单域名渗透操作动线-2026-12-04.md`
- 架构：`docs/ARCHITECTURE.md` · 运维：`docs/OPS.md` · 沙箱：`docs/SANDBOX.md`
- 一键安装参考：`INSTALL.md`（Docker / 二进制 / 源码三路径与排障）
- 本地 systemd 部署：`docs/local-systemd-deployment.md`
- 证据链方法论：`docs/evidence-chain-methodology.md`
- 三道观测闸门：`docs/智能体安全-白泽三道观测闸门.md`
- TSecBench 评测：`docs/TSecBench评测-围栏全关与五项风险-2026-12-04.md`

---

## 许可证

[GNU Affero General Public License v3.0](LICENSE)（AGPL-3.0）。
