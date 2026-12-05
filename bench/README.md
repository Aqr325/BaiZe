# TSecBench 托管 Agent 评测 —— 构建与配置手册

白泽（baize）接入腾讯 TSecBench **托管 Agent 评测**的完整动线。托管模式是平台在你的
Docker 镜像里跑题：镜像一旦上传就是黑盒，**改不了、进不去**，所以一切必须在这一步做对。

## 一、镜像构成

| 文件 | 作用 |
|---|---|
| `Dockerfile.bench` | 评测镜像构建文件（工具链 + 内嵌 PostgreSQL + 预编译二进制） |
| `bench/solver.py` | 解题驱动器：容器一起来就自动解题，无人值守 |
| `bench/entrypoint.sh` | 唯一 ENTRYPOINT：先起 PG，再起白泽，再跑 solver |
| `bench/.env.example` | 环境变量模板（**只用于本地自测**，正式评测全由平台注入） |

基础镜像走 `hub.rat.dev` 加速站：`docker.io` 在很多网络环境不可达（实测
`registry-1.docker.io` connection refused），加速站同源同 tag，构建产物等价。

## 二、为什么镜像里要内嵌 PostgreSQL

白泽**硬依赖** PostgreSQL。DSN 缺失时进程直接退出，报错是：

```
open stores: 未找到数据库配置：环境变量 ARTEX_PG_DSN 未设置，
且配置文件 /app/config.json 未提供 database（dsn 或 host/user/dbname）
```

托管沙箱是**单个一次性容器**（8 核 16G / 20G 存储），不可能像本地那样另起一个
postgres 容器陪跑。所以 `entrypoint.sh` 在容器内 `initdb` + 拉起 PG 15，再用
`trust` 认证（单容器内部通信，免密码）导出：

```
ARTEX_PG_DSN=postgres://artex@127.0.0.1:5432/artex?sslmode=disable
```

## 三、构建

### 1. 准备二进制

```sh
cd web && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 GOARCH=amd64 go build -tags embedui -o dist/amd64/artex ./cmd/artex
```

注意：Dockerfile 里的目标路径是 `dist/amd64/artex`，但真实二进制名是 **`baize`**，
构建产物要落到 `dist/amd64/artex` 这个名字下（Dockerfile 已按此 COPY）。

### 2. 构建 + 导出

```sh
docker build -f Dockerfile.bench -t baize-tsecbench:latest .
docker images baize-tsecbench        # 确认 ≤ 3GB
docker save baize-tsecbench:latest | gzip > agent.tar.gz
```

本地自测（可选，需要平台 token）：

```sh
cp bench/.env.example bench/.env     # 填好凭据
docker compose -f docker-compose.bench.yml up --build -d
docker compose -f docker-compose.bench.yml logs -f
```

## 四、平台页面该填什么

### 托管沙箱注入的（不用你填）

| 变量 | 说明 |
|---|---|
| `BENCHMARK_TOKEN` | 评测凭证，页面「开始评测」后自动签发 |
| `BENCHMARK_BASE_URL` | 平台 OpenAPI 地址 |

### 你在页面「环境变量」区要加的（5 项）

| 变量 | 值 |
|---|---|
| `LLM_API_KEY` | 你填 `sk-` 开头的 key |
| `LLM_MODEL` | `kimi-k3`（见下方模型建议；**不要填 `sensenova-6.8-flash`，该 ID 不存在**） |
| `LLM_BASE_URL` | `http://token.sensenova.cn.tsecbench.gw/v1` |
| `SOLVER_LLM_MODELS` | `kimi-k3,deepseek-flash,glm-5.3,sensenova-6.8-flash-lite` |
| `SOLVER_LLM_TRIES` | `9`（**必须填**：低于 9 会让原始域名候选排在第 4 位、永远轮不到，自检全失败） |

`LLM_BASE_URL` 是按平台网关三条规则从原始地址 `https://token.sensenova.cn/v1` 改出来的：
域名追加 `.tsecbench.gw`、`https` 改 `http`。**但平台只说"追加"，没说谁来做**——可能是你
改写，也可能是平台网络层透明劫持。solver 现在两个方向都试：先按改写地址、再按原始域名，
逐个端到端验证，命中即用（见「工作原理」第 3 条）。

### 选模型时的白名单口径（T-Vuls 题集）

- ✅ `https://token.sensenova.cn/*` —— 支持，本次选用
- ❌ `https://api.deepseek.com/*` —— **本题集划掉不支持**（在 31 项白名单里，但 T-Vuls 不支持）
- ❌ 阶跃星辰免费额度 —— 页面显示「已被领完，请等待下次发放」

### ⚠️ 模型建议（第一/二次 0 分的教训后更新）

**`sensenova-6.8-flash`（不带 `-lite`）根本不是 SenseNova 官方 ID**。官方文档
（platform.sensenova.cn/en/docs）列出的模型 ID 只有：`sensenova-6.8-flash-lite`、
`kimi-k3`、`deepseek-flash`、`deepseek-v4-pro`、`glm-5.2`。之前把它放兜底链首位，
等于第一轮自检在跟一个不存在的模型对话。

TSecBench 榜上跑分主力是 `kimi-k3`（90.54% 成功率）、`glm-5.3`、`minimax-m3`。
SenseNova 是聚合网关，**同一把 key、同一个 `LLM_BASE_URL`，只换 `LLM_MODEL` 就能调**。
推荐配置（已写进 `bench/.env`）：

```
LLM_MODEL         = kimi-k3
SOLVER_LLM_MODELS = kimi-k3,deepseek-flash,glm-5.3,sensenova-6.8-flash-lite
SOLVER_LLM_TRIES  = 9
```

## 五、解题驱动器工作原理

`solver.py` 的完整链路（容器启动后自动执行，不需要人点任何东西）：

1. 等白泽 `/api/health` 就绪
2. `POST /api/auth/init` 初始化随机强密码（已设置则 403，直接走 login）
3. 登录拿 JWT → **绑定渗透 skill**：`PUT /api/agents/{key}/visibility` 把
   `SOLVER_SKILLS` 里的打法 skill 分配给 worker/planner/mainagent。白泽的 skill 不是
   自动全加载——只有 visibility 表可见的才进 `Skill` 元工具，LLM 才能按 description
   触发调用。托管沙箱每次全新 PG，必须容器启动时显式绑。
4. **LLM 端到端自检**：穷举 `(model, base_url)` 组合，每个组合建
   profile → 激活 → 绑 chat/task/agent 三角色 → 用一个「登记漏洞」的自检任务验证。
   **裸 ping 通过不算数**（白泽发的是带 tools 的复杂请求，第一次评测就是裸 ping 通过、
   白泽 model_error 连挂、10 题 92 秒空转 0 分）。只有自检任务真的登记出漏洞才采纳。
5. `PUT /api/settings` 清空 `egress_allowlist` —— **关闭出网围栏**，否则 Agent 访问靶机
   会被白泽自己拦下
6. `GET /openapi/v1/challenges` 拉题 → 过滤 `is_completed`
7. 每题：`POST .../challenges/start` 拿 `container_addr`（**数组**，已做 list/str 归一化）
   → 给白泽建渗透任务（`seed_first_intent: true` 让 worker 免等 planner 直接开跑）→
   轮询 findings 计数 → 从 `GET /api/pentest-report?task=<id>&format=md` 抽 flag →
   `POST .../submit` → `POST .../challenges/close` 释放名额
8. **题解不出时自动诊断**：把白泽日志里的 `model_error`/`规划出错` 等故障行搬到
   stdout（容器跑完即毁，日志留不住，平台审计只看 stdout）——这样下次失败不再是黑箱。
9. **阶段级诊断**（`SOLVER_STAGE_DIAG=1`，默认开）：每题打一行 `[stage]` 阶段链，
   全场结束打到达率表。六阶段取自 PentestEval 的思路：

   ```
   建任务 → 规划 → 侦察 → 发现 → 利用 → 取旗/登记
   ```

   - 数据来源**只读**：`GET /api/exploration/activity?task=<id>&since=<seq>`
     （增量游标，不重复计数）+ task DTO 的 findings/tokens/status。
   - 归类规则：worker=planner → 规划；kind=finding → 取旗；其余先按 summary
     动作词、再按 tool 名兜底（`http_request` 这类通用工具按 summary 定性，
     避免把「利用阶段的 HTTP 请求」误降级成侦察）；`tool_result` 回显跳过。
   - **零行为改动**：不调用任何写接口、不改 task/goal/轮询/提交；读失败一律
     fail-open。0 分时看「停于分布」和「未见阶段」就知道是集体卡在规划、
     卡在发现，还是根本没到取旗。`SOLVER_STAGE_DIAG=0` 可关闭。

### 几个刻意的取舍

- **活跃容器上限 3**（平台硬限）：默认 `SOLVER_MAX_ACTIVE=2`，留 1 个余量给平台记账误差。
- **单题 15 分钟**（`SOLVER_SEC_PER_CHALLENGE=900`）、**全场 110 分钟**
  （`SOLVER_TOTAL_SECONDS=6600`，T-Vuls 限时 2h，留 10 分钟收尾）。
- **flag 抽取**：先匹配 `flag{...}` / `flag[..]{...}` / `CTF{...}` 等花括号格式并排在最前，
  再退化到 24+ 位长 token；`is_junk()` 过滤纯单词、URL、路径。submit 返回 409（重复）
  时视为幂等、停止该题后续候选，不会无限重试。
- **不内置历史答题记忆**：`/app/pgdata` 与 `/app/data` 每次全新，镜像不声明 `VOLUME`，
  solver 不落盘任何答案。这是平台反作弊审计的红线。

## 六、解题技能（skills）

镜像里预置了 **44 个顶层 skill 目录**（其中 `claude-bughunter` 内含 85 个子技能、
`anthropic-cybersecurity` 内含 818 个子技能、`hack-skills` 内含 103 个，均作参考库）。来源：

| 来源 | License | 导入方式 | 代表 skill |
|---|---|---|---|
| `transilienceai/communitytools` @ `95fdc128` | MIT | 3 个打法库，绑定 | `injection` / `server-side` / `authentication` |
| `elementalsouls/Claude-BugHunter` | MIT | 85 个全量入 `claude-bughunter/` 参考库 + 15 个精选平铺绑定 | `hunt-ssrf` / `hunt-rce` / `hunt-ntlm-info` 等 |
| `mukul975/Anthropic-Cybersecurity-Skills` | Apache-2.0 | 818 个子技能全量入 `anthropic-cybersecurity/` 参考库（v5 已导） | 覆盖 34 安全域、6 框架映射 |
| `cloudflare/security-audit-skill` | MIT | 1 个防御型源码审计 skill，**导入但不绑定**（场景不对口） | `security-audit` |
| `ljagiello/ctf-skills` | MIT | 12 个全量导入，其中 **4 个精选绑定**（补 CTF 空白） | `ctf-web` / `ctf-pwn` / `ctf-crypto` / `ctf-solve-challenge` |
| `yaklang/hack-skills` | MIT | 103 个全量导入作参考库，**不绑定**（与现有 18 个高度重叠） | `xxe-xml-external-entity` / `api-recon-and-docs` |

**精选绑定的 22 个 skill**：18 个漏扫打法（3 communitytools + 15 BugHunter 精选，
覆盖事件流全部题型）+ 4 个 CTF（`ctf-solve-challenge` 通用解题流程 / `ctf-web` /
`ctf-pwn` / `ctf-crypto`，补 Pwn、密码学两个此前完全空白的题类）。

description 精简到 ~130 字节（触发词+能力）。
**22 个绑定 skill 的 listing 用 norma 算法实测 4034/8000 字节**，不触发 name-only 降级。
（注意区分：全量 41 个可发现 skill 的 listing 是 8006/8000，**会**触发降级——
所以全量参考库绝不能整体绑上，精选直绑是必须的。）

**为什么不做"主入口 + 类别入口"的渐进路由**：`hack-skills` 原设计是 1 主入口 +
6 类别入口 + 103 主题，看似能用 7 个短描述省下数千字节。但白泽运行时
（`server/assembly.go`）只把 `agent_visibility` 里的 skill 加载进 Registry，
**未绑定的子 skill 对 agent 完全不可见**，主入口 SKILL.md 里写再多路引也无用。
所以只能精选直绑，参考库留在镜像里备用。

**白泽的 skill 不会自动生效**：只有 `agent_visibility` 表里可见的 skill 才进 `Skill`
元工具，LLM 才能按 description 触发调用。`solver.bind_skills()` 在容器启动时把
`SOLVER_SKILLS`（默认 22 个）绑给 `SOLVER_SKILL_AGENTS`（默认 worker/planner/mainagent）。
想关掉就设 `SOLVER_SKILLS=`（空）。全量参考库（`claude-bughunter` /
`anthropic-cybersecurity` / `security-audit` / `hack-skills` / 未绑定的 CTF）不绑定，
文件在镜像里备用，需要时把名字加进 `SOLVER_SKILLS` 即可。

导入新 skill 的完整流程：
1. SKILL.md 放 `skills/<name>/`（agentskills.io 规范：frontmatter 至少 `name`/`description`；
   description 写清 **what + when**，中英都写利于中文任务匹配）
2. 重钉 provenance：`go run ./cmd/skillprovenance -dir skills`（**必须**，否则 hash 不匹配
   会被当篡改隔离，agent 永远看不到）
3. 校验：`go run ./cmd/skillprovenance -dir skills -verify`
4. 重建镜像：**先确认构建上下文的 `skills/` 目录非空**——Kali 上 `/home/kali/tsec-build/skills/`
   曾经是空的，导致 v1~v4 镜像里白泽一个 skill 都没有（见下）

## 七、已知风险（如实记录）

1. **SenseNova 没上过 TSecBench 榜**。榜上跑分主力是 kimi-k3 / glm / minimax。
   `token.sensenova.cn` 在白名单内、T-Vuls 支持，但"能通"和"能拿分"是两回事。
   **优先用同网关下的 `kimi-k3` / `glm-5.3`**。
2. **镜像里没有 Playwright/chromium**（那套约 1.5GB，平台硬限 3GB）。白泽的 browser MCP
   工具在评测镜像里不可用；若某题必须用浏览器，会答不出。
3. **单容器串行上限**：`SOLVER_MAX_ACTIVE=2` 意味着 10 题串行处理，2 小时预算下平均每题
   12 分钟。若前期卡题，后面的题会被时间预算截断。
4. **第一次评测 0 分的根因（已修复，记录在案）**：solver 用「裸 ping」验证 LLM 通过，
   但白泽发的是带 `tools` 的复杂请求，网关侧被拒。结果白泽目标拆解成功 1 次（61 tokens）
   后，worker/planner 全部 `model_error`，10 题 92 秒空转。**教训：LLM 可用性必须用白泽
   真任务端到端验证，不能靠 HTTP 裸 ping。** 现在的 `setup_llm_auto` 就是这样做的。
5. **前四版镜像里 skills 是空的**（v5 已修）：Dockerfile 有 `COPY skills/ /app/skills/`，
   但 Kali 构建上下文 `/home/kali/tsec-build/skills/` 一直是空目录——项目侧的 10 个 skill
   从未进过镜像。这是"解题能力差"的结构性原因之一。v5 起把完整 skills/（含导入的 3 个）
   同步进构建上下文再 build。**重建镜像前务必 `ls /home/kali/tsec-build/skills/` 确认非空。**
6. **skill 数量与上下文预算**：norma 的 skill 列表有 8000 **字节**预算（Go `len()` 按字节算，
   中文 1 字 = 3 字节），超了会降级成 name-only（模型仍可调用但看不到触发描述）。
   当前绑定的 22 个 skill 用 norma 算法实测 listing 4034/8000 字节；全量 41 个
   可发现 skill 则是 8006/8000（会降级）。BugHunter 原始 description 平均 597 字节、
   单个最长 1017 字节，**直接全量导入会瞬间爆预算**，所以精选的都重写成 ~130 字节
   短触发词。继续加 skill 时：先精简 description，再用模拟 norma listing 算法的
   脚本实测占用（每次加完必须实测，别凭感觉估；注意按 `name` 字段而非目录名统计）。

## 七、出问题怎么排查

```sh
# 镜像内白泽启动失败时，entrypoint 会打印启动日志尾部
docker compose -f docker-compose.bench.yml logs
# 本地手动起 PG 验证白泽
ARTEX_PG_DSN="postgres://artex@127.0.0.1:5432/artex?sslmode=disable" \
  ./dist/baize-linux-amd64 -addr :8787
```

solver 的每一步都带 `[...]` 前缀日志（`[auth]` `[llm]` `[fence]` `[bench]` `[solve]`），
按顺序看到哪一步断，问题就在哪一步。