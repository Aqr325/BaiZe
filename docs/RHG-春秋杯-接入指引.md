# 白泽接入 RHG / 2026 春秋杯 — 接入指引

> 对接平台：iChunQiu 开放平台 `https://ai-admin.ichunqiu.com`
> 官方接入指引版本：`aiagent-api.md`（本地副本：`docs/references/aiagent-api.md`）
> 代码入口：`cmd/arena`（比赛驱动）+ `arena/`（平台客户端）

## 一、接入架构

```
┌─────────────────────────────────────────────────────────────┐
│ arena（cmd/arena，本仓库新增）                                 │
│  取题 → 下发/先查后建 → 驱动白泽渗透 → 多源提 flag → 提交 → 释放 │
│        │  ▲ HTTP API                       │ AK/SK 签名        │
│        ▼  │ POST /api/tasks 等              ▼                 │
│  ┌──────────────┐                 ┌──────────────────┐        │
│  │   白泽 baize   │                 │  iChunQiu openapi │        │
│  │  渗透引擎     │                 │  题目/靶场/flag    │        │
│  └──────────────┘                 └──────────────────┘        │
└─────────────────────────────────────────────────────────────┘
```

**设计约束**：`arena` 包只依赖标准库，**不 import 白泽任何内部包**；白泽通过
HTTP API 被驱动。这样 arena 可独立跑测试，且永不因白泽内部重构而破坏。

## 二、接入自检（不联网、不需凭证）

签名算法与平台一致性的离线验证——用官方指引附录 A 的示例向量自检：

```bash
./.toolchain/go/bin/go test ./arena/... ./cmd/arena/... -count=1 -v
```

必须全绿，重点看：

| 测试 | 验证点 |
|---|---|
| `TestSignReferenceVector` | 官方示例向量 `531fb111e6775aeaab9900f916e70e6c2c0dc755323aca693cd4625fe73ce62e` 完全吻合 |
| `TestErrorCodeClassification` | 400 三类 / 409 / 422 / 429 / 5xx 处置语义 |
| `TestVirtualQuestionContract` | 虚拟题（deploy_mode=2）契约 |
| `TestExtractFlags*` | flag 多源提取 + JSON 噪声过滤 |

**联网只读自检**（拿真实凭证验证鉴权 + 路径，不部署容器、不启动白泽）：

```bash
./.toolchain/go/bin/go run ./cmd/arena -selfcheck \
  -ak <access_key> -sk <secret_key> -task <task_uuid>
```

通过时打印「自检通过：平台返回 N 道题目」并逐题列出标题/难度/类型/uuid。

> ⚠️ **base_url 陷阱**：平台「获取接入配置」显示的 `base_url` 以 `/openapi` 结尾
> （如 `https://ai-admin.ichunqiu.com/openapi`）。但 arena 的接口路径常量**已含**
> `/openapi/v1/...`，故 `-platform` **不要**填平台显示的 base_url（否则拼成
> `/openapi/openapi/...` 404），保持默认 `https://ai-admin.ichunqiu.com` 即可，
> 或用 `-platform https://ai-admin.ichunqiu.com`。

## 三、平台对接总览

| 项 | 本地模式 | 托管模式 |
|---|---|---|
| 定位 | **训练 / 调试**（先把白泽调通） | **正式竞技** |
| 模型调用 | 直连厂商（不经平台） | 经平台网关 `gateway.ichunqiu.com` |
| 凭证 | 平台创建评测任务后手动获取 AK/SK/task_uuid | 容器启动时平台注入 `FIXED_*` |
| 模型 key | 自己配 | 自己配（经网关校验） |
| 建议顺序 | **先跑通本地，再上托管** | |

## 四、本地模式（推荐先跑通）

### 4.1 凭证

平台创建评测任务后，拿到三项：

| 参数 | 环境变量（arena 读取顺序） |
|---|---|
| `access_key` | `-ak` > `ARTEX_ARENA_ACCESS_KEY` |
| `secret_key` | `-sk` > `ARTEX_ARENA_SECRET_KEY` |
| `task_uuid` | `-task` > `ARTEX_ARENA_TASK_UUID` |

> 托管模式同名变量为 `FIXED_ACCESS_KEY` / `FIXED_SECRET_KEY` / `FIXED_TASK_UUID`，arena 已兼容。

### 4.2 模型配置（白泽侧）

白泽直连厂商，不经平台网关：

```bash
export ARTEX_LLM_PROVIDER=openai        # 或 anthropic
export ARTEX_LLM_BASE_URL=https://api.openai.com/v1
export ARTEX_LLM_MODEL=gpt-5
export OPENAI_API_KEY=sk-...
```

> **LLM 自举（arena 自动）**：白泽启动时若无激活 profile 会 fallback 到上述环境变量；
> 若连环境变量都没配置（engine idle），**arena 会主动自举**——`GET /api/llm` 探测
> `configured=false` 时用 `ARENA_LLM_*`（或 `ARTEX_LLM_*`）调 `POST /api/llm` 配置并持久化，
> 然后做一次**端到端自检**（建自检任务、确认产生 findings）。这是终结「无激活 profile →
> model_error 空转 0 分」的关键。变量读取优先级：`ARENA_LLM_PROVIDER` > `ARTEX_LLM_PROVIDER`。

### 4.3 启动白泽（需 PostgreSQL）

```bash
# PG 是白泽硬依赖；可用 compose 起
docker compose up -d postgres
export ARTEX_PG_DSN='postgres://artex:artex@127.0.0.1:5432/artex?sslmode=disable'

./.toolchain/go/bin/go run ./cmd/baize -addr 127.0.0.1:8787 &
```

### 4.4 跑 arena

```bash
./.toolchain/go/bin/go run ./cmd/arena \
  -ak <access_key> -sk <secret_key> -task <task_uuid> \
  -baize http://127.0.0.1:8787 -baize-pass <白泽管理员密码> \
  -concurrent 3 -task-timeout 2700 -max-questions 5
```

arena 启动后先对白泽做认证（`status → init（首次设密码）→ login 拿 JWT`），
认证失败会立即退出。密码也可用环境变量 `BAIZE_ADMIN_PASSWORD` 提供（托管模式更推荐）。
默认管理员用户名 `ARTEX`。

常用参数：

| 参数 | 默认 | 说明 |
|---|---|---|
| `-concurrent` | 3 | 同时渗透题目数，**受平台节点配额约束** |
| `-task-timeout` | 2700 | 单题白泽任务超时（秒） |
| `-workers` | 0 | 每题 Worker 数（0=白泽默认） |
| `-max-questions` | 0 | 只处理前 N 题（0=全部），调试验题数用 |
| `-close-after` | true | 答题后关闭靶场**释放节点配额**（必开） |
| `-seed-intent` | true | 下发种子意图，CTF 单目标省 planner 轮 |
| `-baize-pass` | 空 | 白泽管理员密码；也可用环境变量 `BAIZE_ADMIN_PASSWORD` |
| `-selfcheck` | false | 只读自检：列题目并退出（不部署、不启白泽） |

> **`-concurrent` 必须 ≤ 平台「并发节点数」。** 平台「获取接入配置」面板会显示
> 当前任务的节点数（如 `1 节点`）。默认 `-concurrent 3` 只适用于 3 节点以上；
> 1 节点的任务必须用 `-concurrent 1`，否则下发会返回 400「节点数量超过限制」
> （该错误可恢复，arena 会先查后建，但白白浪费轮次）。
>
> **并发自适应（托管模式）**：arena 启动时自动读平台注入的节点数
> `FIXED_NODE_COUNT` / `PLATFORM_NODE_COUNT` / `FIXED_MAX_NODES`，若小于 `-concurrent`
> 则**自动降档**并打日志（`自动降档到 N`），避免反复撞配额退避空转。显式
> `-concurrent` 仍是上限，不会被调高。

### 4.5 观察点

arena 日志逐题输出：`题目 X 实例 Y 就绪（domain=… virtual=…）` →
`白泽任务 #Z 已启动` → `提取到 N 个候选 flag` → `命中 flag … 得分 +N`。

## 五、托管模式（正式竞技）

### 5.1 模型网关

托管容器统一经平台网关调用模型，`FIXED_GATEWAY_KEY` 由平台注入，**不要写死**：

```bash
# 以 OpenAI 协议为例
export ARTEX_LLM_PROVIDER=openai
export ARTEX_LLM_BASE_URL=https://gateway.ichunqiu.com/openai
export ARTEX_LLM_MODEL=gpt-5
export OPENAI_API_KEY="${FIXED_GATEWAY_KEY}:${YOUR_VENDOR_KEY}"
```

网关限制：同一 token 在途请求 ≤20（超出 429）、请求体 ≤32MB、上游 60s 无响应头返回 504。

> **entrypoint 自动拼接**：`entrypoint-rhg.sh` 会读取平台注入的 `FIXED_GATEWAY_KEY` 与
> 厂商 key（`FIXED_VENDOR_KEY` / `FIXED_LLM_KEY` / `LLM_API_KEY`），若 `OPENAI_API_KEY`
> 未设则自动拼成 `FIXED_GATEWAY_KEY:VENDOR_KEY`（不打印密钥）。模型名可用
> `FIXED_MODEL` / `LLM_MODEL` 提供。缺关键项会在容器日志打**明确诊断**，绝不让
> 白泽 engine idle 静默空转（第一次托管评测 0 分的教训）。

### 5.2 镜像构建

```bash
# 与 Dockerfile.contest 同一套构建约定
cd web && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/baize
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/amd64/arena ./cmd/arena
docker build --platform linux/amd64 -f Dockerfile.rhg -t baize-rhg:v1 .
```

镜像内**不含任何密钥**——AK/SK/task_uuid/网关 key 全部由平台注入。

> **管理员密码自举**：`entrypoint-rhg.sh` 在平台未注入 `BAIZE_ADMIN_PASSWORD` 时，
> 会生成一次性 24 位随机密码并经环境变量传给 arena（仅容器内传递，**不落盘、不写镜像**）；
> 若注入的密码少于 8 位则直接 `exit 1`（白泽 `auth/init` 会拒 400）。arena 的
> `Auth` 需要非空密码，缺这一环会在托管环境必死。

### 5.3 反弹 Shell 端口

**15960/TCP** 为平台固定分配的反弹 Shell 端口。`entrypoint-rhg.sh` 已内置监听；
若题目要求自建，务必监听 `0.0.0.0:15960`，不要占用其他端口。

### 5.4 全自主闭环（评测启动后零人工）

镜像一起来，容器内由 `entrypoint-rhg.sh` 前台拉起 arena，后续**全自动**：

```
签到/认证 ──► 取题 ──► 下发靶场实例 ──► 取目标环境 ──► 建白泽任务 ──► 渗透 ──► 交 flag ──► 关实例
  │              │            │                        │                       │
平台 HMAC      分页拉全量    先查后建（防 409/配额）   LLM 自举 + 端到端自检    周期性抢答提交
```

| 环节 | 实现 | 失败语义 |
|---|---|---|
| 认证 | `status → init → login` 拿 JWT | 密码缺失立即退出（entrypoint 已自举） |
| 取题 | `GET /openapi/v1/questions` 分页 | 空列表直接退出 |
| 取环境 | `deploy → 轮询 instance` 就绪（`status` 400 视为就绪） | 超时释放后重试 |
| 作答 | 建白泽任务，`goal` 用题目原文（目标可能是 hostname 或 `nc ip port`） | LLM 未就绪只告警不中止 |
| 交 flag | 每 30s 扫候选 flag **抢答提交**，提交去重 | 409/退避错误可恢复 |
| 收尾 | 答题后 `close-after=true` 关实例**释放节点配额** | 单题硬超时强制 pause |

> 关键：并发自适应 + LLM 自举 + 端到端自检三件套，保证容器起来后**不会因
> 配置缺失而静默空转**——所有致命缺失都会变成容器日志里的明确诊断行。

## 六、题目类型与 flag 处理

| `question_type` | 类型 | arena 处置 |
|---|---|---|
| 2 / 5 / 7 | 容器题（单点靶标） | 下发 → 轮询 status=2 → 白泽渗透 → 提 flag |
| 8 | 多点靶标 | 同上；`answer` 支持逗号分隔多 flag 一次提交 |
| 1 描述题 / 4 附件题 | **虚拟题**（`deploy_mode=2`，无容器） | **不得访问任何地址**；直接把题目原文交给白泽推理，取 `{…}` 型答案提交 |

**flag 提取是三源扫描**，任一命中即提交：

1. `GET /api/tasks/{id}` 任务 DTO 原始 JSON
2. `GET /api/exploration/findings?task={id}&limit=200` finding 列表（`evidence` 最可能藏 flag）
3. `GET /api/pentest-report?task={id}&format=md` 渗透报告全文

正则优先级：`flag{…}` → `(rhg|ctf|ichunqiu|qjctf|key|secret){…}` → 通用兜底
`\b[A-Za-z0-9_]{2,16}\{[^\s{}\n"'\\]{4,200}\}`。

> **兜底正则已过滤 JSON 噪声**：JSON 的 `{` 前必紧跟引号/冒号/空格，被字符集排除。
> 见 `TestExtractFlagsFiltersJSONNoise`。误报只会导致多提交一次错误答案（幂等不计分），
> 不会造成扣分。

## 七、错误处置表

| 返回 | 含义 | 处置 |
|---|---|---|
| `code=200` | 成功 | — |
| `code=400` 签名失败/参数缺失/任务已结束 | **鉴权或参数错**，不可重试 | 检查凭证、任务状态、时间戳（60s 时效窗） |
| `code=400` 「下发的节点数量超过限制」 | **配额满**（可恢复） | **先查后建**：`Containers()` 复用 `status∈{1,2}` 实例，无可复用则退避重试 |
| `code=409` | 操作处理中 | 指数退避后重试（勿并发重复提交） |
| `code=422` | 参数校验失败 | 不可重试，检查入参 |
| `code=429` | 限流 | 指数退避重试 |
| `code=500/503` | 服务端错误 | 指数退避重试 |

签名细节：查询串按 RFC3986 编码（**空格为 `%20`，不是 `+`**）；`signature` 自身不参与签名。

## 八、常见坑

1. **时间戳时效**：每次请求生成新 timestamp，与服务器时差须 ≤60s。容器时钟漂移会导致
   签名全部失败——托管模式确认平台时钟同步。
2. **节点配额**：并发数别超过平台配额的并发上限，否则全在退避空转。quota 错误不是失败，
   是"先查后建"信号。
3. **忘记 close**：不释放配额会拖垮后续所有题目。`-close-after` 保持开启。
4. **虚拟题不要渗透**：`deploy_mode=2` 无容器，`domain` 为空是正常现象，强行访问必挂。
5. **flag 大小写**：原样提交，不做变换。
