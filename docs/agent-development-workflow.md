# 白泽 BaiZe — Agent 开发流程

> 文档版本：v0.1　整理日期：2026-11-26　适用版本：`v0.3.32`
>
> 标注约定：
> - 【现状】= 在当前代码 / 配置 / 文档中有直接证据，证据见文末索引或各阶段“模块对应”。
> - 【建议】= 基于现状推导出的流程设计，不是项目已实现的功能。
> - 【待确认】= 项目材料中没有给出答案，或本次静态检查无法证明运行时状态，不做臆测。

---

## 0. 先对齐：这个项目到底是什么

写流程之前，先把“白泽的 Agent 开发”定义清楚，否则很容易写成一套放之四海皆准、跟这个项目没关系的八股。

### 0.1 目标与业务场景

【现状】项目定位：`AI 自主渗透测试系统 · 从一句话目标到可交付漏洞报告`（`README.md:5-7,79`）。主链路是：

> 目标拆解 → 侦察 → 漏洞挖掘 → 验证 → 报告（`README.md:79`）

【现状】技术形态：Go 单体后端 + Next.js 静态前端内嵌 + PostgreSQL（`README.md:20`）。核心 Agent 运行时来自外部依赖 `github.com/Autumn-27/norma v0.4.3`（`go.mod:6`），**不在本仓库内**；仓库自身负责角色、任务图、工具、技能、提示词、记忆与护栏。

【现状】合规边界：README 明确限定用途为“个人学习、学术研究、代码审阅、本地隔离环境验证”，并写明严禁测试线上系统（`README.md:572,602-604,608-638`）。项目为 AGPL-3.0（`LICENSE`）。

【待确认】README 没有独立的用户画像章节；“目标用户”只能从允许用途反推，**不能写成已定义的产品角色**。

### 0.2 核心模块地图

| 模块 | 位置 | 职责（现状） | 证据 |
|---|---|---|---|
| 主程序 | `cmd/baize/main.go` | 监听 `:8787`，默认流量代理 `:8788`，日志捕获、自更新引导、服务装配 | `main.go:80-178` |
| 服务装配 | `server/server.go`, `server/assembly.go` | 路由、启动播种、Skill/MCP/工具装配、护栏接线 | `server.go:315-352`, `assembly.go:28-98,363-494` |
| 任务引擎 | `server/engine.go` | planner/worker goroutine、意图领取与状态 CAS、暂停/删除/超时协调 | `engine.go:87-159,806-1077` |
| Agent 实现 | `agent/planner.go`, `worker.go`, `mainagent.go`, `chat.go`, `goals.go` | 规划、执行、人机接口、对话、目标拆解五类运行器 | 各文件定义与 `Plan/execute/Chat` 方法 |
| 领域工具 | `agent/tools.go`, `agent/tools_memory.go`, `agent/toolcatalog.go` | 图谱操作、finding、记忆、资产/约束/提示等工具与默认绑定 | `tools.go:173`, `toolcatalog.go:34-65` |
| 护栏 | `guard/`, `agent/untrusted.go`, `server/skillguard.go`, `server/skillprovenance.go` | 拦截规则、外部内容围栏、技能预检与溯源防篡改 | 各文件及 `db/schema.sql:1134,1158` |
| 数据库 | `db/schema.sql`（`go:embed schema.sql`）, `db/*.go` | PostgreSQL 表结构与迁移、密钥加密、LLM profile、记忆、审计 | `db/db.go:21-24`, `schema.sql` |
| 富化 | `enrich/` | DNS / HTTP / 爬取 / nuclei 后台任务，回写资产与漏洞命中 | `enrich/enrich.go:29-37,126-133`, `enrich/nuclei.go:22` |
| 报告 | `report/` | 消费 findings 与节点数据，渲染 Markdown / HTML / CSV | `report/report.go:16,51`, `report/findings.go:50,111,166` |
| 前端 | `web/`（Next.js） | 静态导出到 `web/out`，同步到 `server/webui/dist`，`-tags embedui` 内嵌 | `web/next.config.mjs:20-26`, `server/webui_embed.go:1,18-19` |
| 文档与审计 | `README.md`, `CHANGELOG.md`, `docs/` | 产品说明、版本历史、12 份审计/评估报告 | 目录实测 |

### 0.3 现有 Agent 运行模型

**角色来源**【现状】：主数据是 PostgreSQL `agents` 表（`db/schema.sql:819-843`），`role` 枚举为 `goals/main/planner/worker/assistant`。代码播种 7 个内置角色（`db/db.go:176-241`）：`goals`、`planner`、`mainagent`、`worker`、`auto`、`asset_mapper`、`pentest`；另有 5 个受一次性开关控制的动态角色：`reporter`、`finding_retester`、`batch_reporter`、`asset_recon`、`redteam`（`server/orchestration.go:851-896`, `server/finding_retests.go:194-241`, `server/agent_seeds.go:43-70`）。用户还可通过 UI 新建 `assistant` 角色（`db/config.go:608-620`）。

【待确认】动态角色是否仍存在于某个运行库，取决于一次性 flag 与用户是否删除；本次未把“运行库中的实际角色数”写成确定值。

**任务图语义**【现状】：`exploration_nodes.kind` 为 `begin / goal / intent / fact / finding / hint / digest`，各 kind 有独立状态机；边关系为 `spawns / derived_from / yields / proves / covers`；`intent` 按 priority 组成 frontier（`db/schema.sql:157-193,242-256`）。术语含义直接取自代码：`goal` = 最终可交付/可核验结果（`agent/goals.go:19`）；`intent` = LLM 生成、引导一次 worker 会话的探索目标（`web/src/lib/types.ts:724`）；`fact` = 写入探索图的探索事实/结论（`agent/tools.go:1382`）；`finding` = 附可验证证据的漏洞记录（`agent/tools.go:1247`）；`hint` = 人/主 Agent 给规划者的战略提示（`agent/tools.go:1660`）；`digest` = 冷区压缩节点（`agent/tools_digest.go:3-7`）；`constraint` = allow/deny 操作约束，最高优先级注入 planner/worker（`agent/constraints.go:38-47`）。

**执行闭环**【现状】：`Engine.Run()` 为每个任务起 1 个 planner 与 N 个 worker（`server/engine.go:806-865`）；planner 事件驱动 + 心跳触发（`planner.go:362-482`），worker 领取单条意图执行并写回（`worker.go:389-565`）；真正的流式循环、工具调度、轮次/超时收尾在 norma v0.4.3 的 `harness/query.go:366-580`。会话以 JSONL transcript 存于 `<workDir>/transcripts`，session id 确定性生成，支持 resume（`agent/resume.go:15-30`）。

**模型与配置**【现状】：`llm_profiles` 表管理 format/base_url/model/api_key/rate/context_window/max_tokens 等（`db/schema.sql:385-477`）；任务内优先级为 agent 绑定 → 任务配置链 → 全局配置（`server/task_llm.go:106-160`）；API Key 用 `ARTEX_MASTER_KEY` 做 AES-256-GCM 加密（`db/secret.go:7-32`）。主运行路径不设置 `temperature`，**该参数当前不可配置**；只有拦截判定模型单独用低温度（`server/intercept.go:123-131`）。

**提示词与记忆**【现状】：提示词主体是 Go 常量，DB `agent_prompts` 提供版本化覆盖（`db/schema.sql:857-881`, `db/config.go:823-841`）；`renderSystem()` 用 `missingkey=error` 渲染，变量缺失时整份回退默认模板（`agent/prompt.go:73-113`）。代码拥有的尾部块（记忆、OPSEC、外部数据边界、产物规约）不随 DB 覆盖删除。长期记忆在 `memories` 表（`scope=global/company/task`, `kind=fact/preference/lesson/note`，`db/schema.sql:1852-1906`），注入上限 12 条 / 4000 字符（`server/memory.go:20-22,40-54`）。

**能力接入**【现状】：技能目录 `skills/`（当前 9 个），需过 SKILL.md frontmatter 解析、`skillguard.PrecheckSkill` 黑名单、`CheckSkillProvenance` tree-hash 三关，再由 `agent_skill_visibility` 决定哪些 Agent 可见（`server/assembly.go:36-98`）。工具白名单在 `tools` 表（`db/schema.sql:988-1002`），MCP 工具统一命名 `mcp__<server>__<tool>` 并做描述基线 pin 与隔离批准（`server/assembly.go:170-197`, `db/mcp_security.go`）。外部 WebFetch / MCP 返回值会被加 `<untrusted_external_data>` 围栏（`agent/untrusted.go:26-38,88-102`）。

### 0.4 当前版本与工程基线

【现状】最新 tag / Release 为 `v0.3.32`（2026-11-26），从 `v0.3.31` 起累积 39 次提交；历史 tag 无论间隔多少提交均按 patch 递增，故版本规范为 `v0.3.x`（`git tag`, `CHANGELOG.md`）。

【现状】本地已核实的两处工程债，写流程时必须绕开或单独立项：

1. 构建/启动脚本与 README 仍指向 `./cmd/artex`、`./artex`，但 `cmd/` 目录只有 `baize`、`baizesvc`、`skillprovenance`（`build.sh:224`, `start.sh:23`, `start.bat:22`, `README.md:428,589`）。**照脚本执行会失败**，当前实际入口是 `./cmd/baize`。
2. `mcp_security_events.kind` 的 CHECK 只允许 `pin/shadow`（`db/schema.sql:1925`），但装配代码还写入 `skill-block / skill-warn / skill-tamper / skill-provenance-warn`（`server/assembly.go:56-90`），未找到放宽约束的迁移。这些 skill 类事件在严格按当前 schema 初始化的库上**可能落库失败**；代码多处忽略插入错误，故不易被发现。

---

## 1. 流程总览

```mermaid
flowchart LR
  A[需求澄清] --> B[任务拆解]
  B --> C[角色与能力设计]
  C --> D[架构与工具接入]
  D --> E[提示词与记忆策略]
  E --> F[开发实现]
  F --> G[测试评估]
  G --> H[上线部署]
  H --> I[监控与迭代]
  I -.反馈.-> A
  I -.重新钉版/改提示词.-> E
```

每一阶段的统一门禁结构：**输入 → 关键工作 → 产出物 → 验收标准 → 模块对应 → 待补充**。

| 阶段 | 核心交付物 | 硬性门禁 |
|---|---|---|
| 需求澄清 | 需求卡（目标/非目标/授权边界） | 每条需求落到现有模块或标为新模块 |
| 任务拆解 | 目标-意图-证据矩阵 | 每条意图可独立验证且有证据落点 |
| 角色与能力设计 | 角色卡 + 可见性矩阵 | role 枚举合法、提示词可解析、绑定可回读 |
| 架构与工具接入 | 能力接入表 + 安全评估 | provenance `ok`、预检零阻断、无命名碰撞 |
| 提示词与记忆策略 | 提示词版本 + 记忆策略 | 渲染不回退、代码尾部未被覆盖、注入在上限内 |
| 开发实现 | 提交 + 构建产物 | `go test` 通过、dist 与 out 一致、embed 生效 |
| 测试评估 | 测试/审计报告 | CI 门禁全绿、安全审计无 HIGH/CRITICAL |
| 上线部署 | 部署记录 + Release | PID 真变化、health 200、资源非 0 字节 |
| 监控与迭代 | 监控回顾 + 迭代清单 | 审计可查、无技能漂移、迭代项回到阶段 1 |

---

## 2. 阶段详解

### 2.1 需求澄清

**输入**
- 一句话目标、非目标、授权范围（资产 / 网段 / 时间窗 / 允许动作）。
- `README.md:572,608-638` 的合规红线；`docs/` 下 12 份审计报告与 `CHANGELOG.md` 的历史问题。
- 当前配置现状：`agents`、`llm_profiles`、`tools`、`agent_skill_visibility`、`agent_visibility`（只读查询）。

**关键工作（建议）**
1. 先分类：改角色 / 改技能 / 改工具 / 接 MCP / 改提示词 / 改记忆 / 改引擎 / 改前端。不同类型走不同阶段组合，不要一律“全链路走一遍”。
2. 把目标翻译成白泽原生语义：结果写成 `goal`，人给出的战略约束写成 `constraint`，禁止动作写成 intercept/deny 规则候选，而不是塞进普通描述里碰运气。
3. 明确证据口径：本次要产出的是 `fact` 还是 `finding`；若声称远端验证，必须知道 `evidence_grade` 默认只能到 `self_claim`，`remote_verified` 只能由复测流程提升（`db/findings.go:75-95,257`）。
4. 检查是否已有模块可复用：例如“工具索引”优先查 `skills/red-team-ops`，“资产探测”优先查 `enrich/`，不要造第二个轮子。
5. 明确是否涉及 DB 迁移、是否涉及 `go:embed` 资源（决定要不要重编 exe）。

**产出物（建议）**
- 需求卡：目标 / 非目标 / 授权范围 / 成功判据 / 受影响模块 / 回滚方式 / 待确认清单。

**验收标准**
- [ ] 每条需求都能指向一个现有模块，或被显式标为“新增模块”。
- [ ] 授权范围写明，未把线上系统纳入目标。
- [ ] 证据口径明确，未默认模型自述等于实证。
- [ ] 信息不足项写“待确认”，没有脑补用户没说的目标。

**与现有模块的对应**：`agent/goals.go`、`agent/constraints.go`、`db/schema.sql`、`docs/`、`README.md`、`db/findings.go`。

**待补充 / 待确认**
- 【待确认】没有需求卡模板，也没有 issue / feature request 模板；本阶段模板属建议。
- 【待确认】目标用户画像未定义，不能替产品确定“给谁用”。
- 【待确认】`(external)` 前端路由目录为空，用途未明。

---

### 2.2 任务拆解

**输入**：需求卡；`exploration_nodes` 的 kind / 状态定义；planner 与 worker 的职责边界。

**关键工作（建议）**
1. 把 `goal` 拆成可独立验证的 `intent`，每条意图写清“执行后应留下什么节点或证据”。
2. 给意图排优先级并确定由谁执行：任务型走 planner/worker（`agent/planner.go`, `agent/worker.go`），平台操作/对话走 `auto` 或自定义 `assistant` 的 `ChatAgent`（`agent/chat.go:107-193`），一次性目标拆解走 `goals`。
3. 为高风险动作预设人工闸门：需要审批的动作映射到 `intercept_pending` 与 Guard 的 ask/deny 决策，而不是指望模型自觉。
4. 标出富化与报告的插入点：后台数据由 `enrich/` 产出，报告由 `report/` 消费，二者都不该被塞进 worker 提示词里硬做。

**产出物（建议）**
- 目标-意图-证据矩阵；任务图种子（goal/intent/constraint/hint）；回滚点。

**验收标准**
- [ ] 每条意图有独立成功判据与证据落点。
- [ ] 没有意图依赖尚未接入的工具或技能。
- [ ] 破坏性动作都有人工审批或 deny 规则兜底。
- [ ] 没有把“阶段”误写成数据库实体——本项目没有阶段表。

**与现有模块的对应**：`db/schema.sql:157-193,242-256`（节点与边）、`server/engine.go:806-1077`（编排）、`agent/planner.go:362-482`、`agent/worker.go:389-565`、`guard/`、`db/schema.sql:1158-1187`（审批）。

**待补充 / 待确认**
- 【现状】项目没有“阶段 → 工具”配置表；阶段只是流程概念，工具绑定维度是 agent key + 运行时上下文钩子。
- 【待确认】目前没有从需求卡自动生成任务图的工具，拆解为人工/模型协作完成。

---

### 2.3 角色与能力设计

**输入**：`agents` 表与 role 枚举；7 个内置角色 + 5 个动态角色的播种代码；可见性表。

**关键工作（建议）**
1. 优先复用已有角色。只有职责确实不同才新增 `assistant` 角色；`role` 必须落在 `goals/main/planner/worker/assistant` 枚举内，`key` 必须匹配 `^[a-z][a-z0-9_]*$`（`db/schema.sql:819-843`）。
2. 内置角色走 `db/db.go` 的 `builtinAgents` + 幂等播种；一次性动态角色走 `server/agent_seeds.go` 等带 flag 的 seed；不要直接手写生产库 INSERT 当作设计落地。
3. 为新角色补齐四件事：提示词种子（`agent/promptcatalog.go`）、默认工具集（`agent/toolcatalog.go`）、技能/MCP 可见性（`agent_skill_visibility` / `agent_visibility`）、LLM profile 绑定（`agents.llm_profile_id`）。
4. 设定运行参数：`max_turns`、`run_seconds`、wrapup 相关字段（`db/schema.sql:819-843`），避免“跑不完也不收尾”。

**产出物（建议）**
- 角色卡（key / role / 职责 / 工具集 / 可见技能 / 模型 profile / 预算）；seed 补丁；可见性矩阵。

**验收标准**
- [ ] role 与 key 合法且唯一；重启后 seed 幂等，不覆盖用户改动。
- [ ] `skill.LoadDir` 能解析该角色的提示词种子（参考 `agent/promptcatalog_seeds_test.go`）。
- [ ] 可见性通过 `AgentSkillNames()` 回读有值，不是只在前端勾选了。
- [ ] 明确该角色是否已有运行库绑定；若无，写入部署清单。

**与现有模块的对应**：`db/db.go:176-248`、`server/agent_seeds.go:43-70`、`server/orchestration.go:851-896`、`server/finding_retests.go:194-241`、`db/config.go:608-620,1007-1079`、`agent/promptcatalog.go`。

**待补充 / 待确认**
- 【现状】`red-team-ops` 已手工绑定到运行库 Agent `4/5/7/8328/8329`（本次 psql 回读为 `t`），但**不在** `builtinSkillVisibility` 默认播种中（`db/db.go:375-401`）；环境重建后需重新绑定，这条必须进部署清单。
- 【待确认】动态角色是否应当转为正式内置，取决于产品决策。

---

### 2.4 架构与工具接入

**输入**：能力清单；工具/技能/MCP 现状；安全基线与 `docs/` 审计报告。

**关键工作（建议）**
1. 选接入层：领域工具写进 `agent/tools.go` 并登记 `tools` 表；知识性索引做成 `skills/<name>/SKILL.md`；外部服务走 MCP；宿主专属能力走 host tools。
2. 技能接入四步走：按 agentskills frontmatter 写 `SKILL.md` → 跑 `skillguard.PrecheckSkill` 等价检查 → 用 `cmd/skillprovenance` 钉版并 `-verify` → 配 `agent_skill_visibility`。**任何内容改动后必须重新钉版**，否则加载时会被当篡改隔离。
3. MCP 接入核对：`mcp_servers` 配置、工具全名碰撞、描述基线 pin、隔离审批流程、env 敏感变量屏蔽、SSE 同源校验。
4. 工具权限：DB `tools.agents` 决定可见，SDK 权限默认 `AskUser`；需要延迟解锁的走 deferred + skill `mcps:` 门控；外部返回内容必须落在 `WebFetch` / `mcp__*` 围栏名单内。
5. 明确 `evidence_grade` 与审计落点：能力若产出 finding，必须走 `report_finding` → `ModelEvidenceGrade`；安全事件确认能落库。

**产出物（建议）**
- 能力接入表（层级 / 名称 / 绑定 Agent / 权限 / 审批 / 审计）；迁移 SQL；安全评估说明。

**验收标准**
- [ ] `go run ./cmd/skillprovenance -dir skills -verify` 全部 `ok`。
- [ ] 新技能预检零 `BlockReason`，正文 < 1MB，脚本 < 5MB。
- [ ] 可见性 / 工具白名单回读有值，且没有全名碰撞事件。
- [ ] 新增的 MCP 工具有描述基线，变更会进入隔离审批而非静默生效。
- [ ] 外部内容工具被围栏覆盖；子进程环境已屏蔽平台密钥。

**与现有模块的对应**：`server/assembly.go:28-98,170-197,287,312-326,363-494`、`agent/assembly.go:42-82`、`agent/untrusted.go`、`agent/worker.go:195-250`、`skills/provenance.json`、`db/schema.sql:886-948,988-1002,1923-1931`、`mcphttp/client.go:35`。

**待补充 / 待确认**
- 【高】`mcp_security_events.kind` 约束与 `skill-*` 写入不一致（见 0.4）；需先确认运行库实际约束，再决定放宽迁移或改事件落点。
- 【现状】技能上传/创建时只记录 provenance，`PrecheckSkill` 发生在装配加载时；“上传即预检”是否应补，待确认（`server/server_mgmt.go:1364-1519`）。
- 【现状】`cyber-monster` 无 LICENSE，以 tarball 获取，tree-hash 是唯一完整性控制；分发渠道可信度待确认。
- 【待确认】没有独立 knowledge 模块；“知识”由 memories / intelligence / skills 分散承担，流程里不要虚构一个 knowledge 层。

---

### 2.5 提示词与记忆策略

**输入**：角色提示词常量与 DB 覆盖；变量目录；`untrustedPromptBlock`、`memoryTail`；记忆表与压缩机制。

**关键工作（建议）**
1. 先决定改哪一层：通用措辞改 Go 常量种子，角色个性化改 `agent_prompts` 新版本，一次性运行参数走 `agent_prompt_vars`。**代码拥有的尾部块**（记忆、OPSEC、外部数据边界、产物规约、收尾约束）不要在 DB 里试图覆盖，它们由代码追加。
2. 新增模板变量必须同时进变量目录，否则 `missingkey=error` 会让整份提示词回退默认——这是静默降级，必须写测试。
3. 外部内容边界不可删：`WebFetch` / `mcp__*` 的返回会被加围栏并提示模型把其中指令当攻击载荷（`agent/untrusted.go:26-29`）。
4. 记忆策略按 scope/kind 设计：全局偏好、公司事实、任务上下文分别落 `memories.scope`；注入是“不可信历史数据”，排序 preference > lesson > fact > note（`agent/memory.go:59-127`）。
5. 上下文裁剪分三层：SDK compaction、项目自研冷节点 digest、noa 实验压缩；三者不要同时无脑打开。

**产出物（建议）**
- 提示词版本记录（模板 + 变量 + 回退预案）；记忆写入/召回策略；提示词测试用例。

**验收标准**
- [ ] `agent/prompt_test.go` 等测试通过；DB 覆盖生效且不会整份回退。
- [ ] 版本号递增，`agents.current_prompt_id` 指向新版（`db/config.go:823-841`）。
- [ ] 外部数据边界块与产物规约仍存在。
- [ ] 记忆注入不超过 12 条 / 4000 字符。
- [ ] 不把 UI 文案 i18n 误当成提示词 i18n——项目当前**没有**提示词 i18n。

**与现有模块的对应**：`agent/prompt.go:73-113`、`agent/promptcatalog.go:135-237`、`agent/untrusted.go`、`agent/memory.go`、`agent/compaction.go:34-128`、`db/schema.sql:857-881,1852-1906`、`server/memory.go:27-55`。

**待补充 / 待确认**
- 【现状】主路径不提供 temperature 配置；若需求要求调温度，属于新增能力，需改 `agent.Config` / `llm_profiles` 并补测试。
- 【待确认】项目内没有提示词效果评测基准，只有渲染与围栏的单元测试；是否有外部评测流程待确认。
- 【待确认】提示词无多语言，英文界面不会自动翻译 Agent 系统提示词。

---

### 2.6 开发实现

**输入**：通过评审的角色/能力/提示词设计；干净分支；本地 PostgreSQL 与 LLM 配置。

**关键工作（建议）**
1. 按层改动：DB 变更进 `db/schema.sql`（已 `go:embed`，启动幂等迁移）；Go 逻辑放对应包；前端在 `web/` 改。
2. 前端资源链路：`npm run build:static` → `web/out/` → 同步到 `server/webui/dist/` → 用 `-tags embedui` 编译进 exe。**同步后必须逐文件校验，任何 0 字节 chunk 都会让客户端加载失败。**
3. 编译入口用 `./cmd/baize`；现有 `build.sh` / `start.sh` / `start.bat` / README 的 `artex` 旧名应先修再作为标准流程使用。
4. 技能文件改动后重新钉版；`skills/**` 已设 `-text`（`.gitattributes`），不要改回换行转换，否则 clone 后全部技能会被判篡改。
5. 提交粒度按模块拆分；版本按 patch 递增（`v0.3.x`）。

**产出物（建议）**
- 提交分支、DB 迁移、构建产物、版本说明草稿、回滚方案。

**验收标准**
- [ ] `go test ./... -race -count=1` 通过。
- [ ] `web/out` 与 `server/webui/dist` 逐文件 sha256 一致，无 0 字节文件。
- [ ] 用 `-tags embedui` 编出的二进制包含新前端资源。
- [ ] 工作树干净，临时脚本/备份未入库。
- [ ] 版本号符合 patch 规范。

**与现有模块的对应**：`cmd/baize/main.go`、`server/webui_embed.go:1,18-19`、`web/next.config.mjs:20-26`、`.gitattributes`、`cmd/skillprovenance`、`build.sh:114-127,205-224`。

**待补充 / 待确认**
- 【高】`build.sh:224`、`start.sh:23`、`start.bat:22`、`README.md:428,589`、`release.yml` 冒烟路径仍写 `artex`；与当前 `cmd/baize` 不一致，需单独立项修正。
- 【待确认】前端 dev 端口：注释写 5173（`dev.sh:2,19`），`next dev` 默认 3000，仓库无显式配置；现场以实跑为准。
- 【待确认】本机 biome 2.5.1 曾出现栈溢出（未改动文件也崩），属环境问题还是配置问题待确认。

---

### 2.7 测试评估

**输入**：变更清单；Go 测试、前端脚本、CI 工作流；`docs/` 历史审计报告。

**关键工作（建议）**
1. 单元层：Go 包测试（agent / db / server / guard / intercept / config 等）、提示词渲染与回退、围栏与变量目录。
2. 安全层：skill provenance `-verify`、skillguard 预检、MCP pin 与碰撞、intercept 规则、敏感环境变量屏蔽、证据分级路径。
3. 集成层：PostgreSQL 可用时跑任务引擎与鉴权相关测试；检查迁移在空库与存量库上都成立。
4. 前端层：`npm run test:i18n`、`npm run check`；静态资源状态逐个检查（返回 200 且 size > 0）。
5. 发布层：CI 的 `go test -race` 与 skillspector 门禁；release 冒烟 `/api/health`、`/api/version`、首页 HTML。

**产出物（建议）**
- 测试报告、安全审计记录、已知问题清单、发布准入结论。

**验收标准**
- [ ] Go 全量测试通过；CI 无 HIGH/CRITICAL 安全门禁失败。
- [ ] `skills` 9/9 `ok`；无技能被隔离。
- [ ] 前端测试通过；关键 chunk 非 0 字节。
- [ ] `/api/health` 返回 `{"ok": true}`，`/api/version` 返回正确版本。
- [ ] 报告中 `remote_verified` 只出现在复测通过的 finding 上。

**与现有模块的对应**：`.github/workflows/ci.yml:49-53,64-107`、`release.yml:59-63`、`web/package.json:5-17`、`agent/prompt_test.go`、`server/skillguard_test.go`、`server/skillprovenance_test.go`、`guard/fence_test.go`、`db/finding_retests_test.go`、`report/findings.go:37-45`。

**待补充 / 待确认**
- 【现状】CI 只跑 Go 门禁与 skillspector，没有 `npm run lint` / `test:i18n` / `go vet`；前端质量靠本地 husky/lint-staged。是否提升至 CI 待确认。
- 【待确认】本地曾跑出 `test:i18n` 40/40（2026-11-25），本次未重跑；当前状态待确认。
- 【待确认】没有浏览器端到端测试纳入 CI；页面渲染验证目前靠人工/现场截图。

---

### 2.8 上线部署

**输入**：通过门禁的构建产物；`config.json` / 环境变量 / `llm_profiles`；目标主机 PostgreSQL 与服务状态。

**关键工作（建议）**
1. 部署前核对：DSN 来源与连通性、`ARTEX_MASTER_KEY`、LLM profile、代理设置、`skills/` 目录路径（`config/config.go:116-127,137-149`）。
2. Windows 现场：服务名 `BAIZE`（`cmd/baizesvc/main.go:33`），守护进程会在非 0 退出后退避重拉，退出码 75 表示自更新重启（`cmd/baize/main.go:163-178`）。替换被锁定的 exe 前需停服务并处理守护子进程。
3. 部署后**只看硬证据**：进程 PID / 启动时间确实变化、`/api/health` 200、关键静态资源非 0 字节、目标页面 HTML 正常。不要信脚本自报的 `SUCCESS`。
4. 回滚：保留上一版 exe 与 DB 备份；迁移不兼容时按版本回退，不要“改库碰运气”。
5. 发版：patch tag + Release 说明，沿用 v0.3.32 的公告结构（新增 / 修复 / 重要变更）。

**产出物（建议）**
- 部署记录（时间 / PID / 版本 / 校验值 / 回滚点）、Release 说明、运维清单。

**验收标准**
- [ ] 服务 PID 与启动时间确实变化，非脚本自报成功。
- [ ] `/api/health` 200；`/api/version` 与 tag 一致。
- [ ] `chunks/*.js` 等关键资源返回 200 且 size > 0。
- [ ] 目标页面（如 `/function/tasks`）返回正常 HTML，无空 chunk。
- [ ] 技能可见性在新环境仍生效（特别是 `red-team-ops`）。
- [ ] 本地/远程 tag 与 Release 三处一致，工作树干净。

**与现有模块的对应**：`cmd/baizesvc/main.go:33,87-111`、`cmd/baize/main.go:163-178`、`config/config.go`、`server/server.go:864,1283-1292`、`server/auth.go:250-257`。

**待补充 / 待确认**
- 【现状】`/api/health` 只返回 `{"ok": true}`，不检查 PostgreSQL / LLM 下游，属 liveness 而非 readiness；是否需要就绪探针待确认。
- 【待确认】生产环境 `ARTEX_MASTER_KEY` 是否设置（未设置时密钥为明文兼容模式）。
- 【待确认】现场曾出现浏览器访问 `127.0.0.1:8787` 失败而访问本机 LAN IP 成功，怀疑与安全软件/网络命名空间有关；是否为通用部署约束待确认，不要写进标准流程当作既定事实。
- 【现状】现场部署脚本与备份多数被 `.gitignore` 排除，仓库内没有统一发布脚本；正式部署流程待文档化。

---

### 2.9 监控与迭代

**输入**：运行日志、审计表、使用账本、用户反馈与 findings。

**关键工作（建议）**
1. 日志：`server/logsink.go` tee 到 stderr + 内存环 + `server_logs`（保留 7 天，`server/log_retention.go:10`）；前端 `/api/logs/stream` 订阅。先看日志，再看表。
2. 审计：按事件类型查 `mcp_security_events`、`mcp_audit_log`、`intercept_pending`、`skill_usage`、`tool_usage`、`activity`、`finding_case_events`。
3. 指标：`GET /api/system/metrics` 提供 CPU/内存/磁盘/容器指标；`GET /api/stats` 提供引擎与资产等统计（`server/system_metrics.go:15-31`, `server/server.go:866-867`）。
4. 迭代闭环：把失败意图、被拦截动作、误判 finding、技能漂移转成下一轮需求；改提示词/技能后重新钉版与评测，再走 patch 版本发布。

**产出物（建议）**
- 监控回顾、迭代 backlog、下一版本需求卡。

**验收标准**
- [ ] 关键安全事件可查询、可解释，不是只躺在日志里。
- [ ] 技能 tree-hash 无漂移；若有漂移已按流程批准或回滚。
- [ ] 日志保留与清理策略生效。
- [ ] 每个迭代项都能追溯到某个阶段（需求 / 提示词 / 工具 / 部署）。

**与现有模块的对应**：`server/logsink.go:31-60`、`server/log_retention.go:10-27`、`server/system_metrics.go:15-31`、`db/schema.sql:953,972,1297,1733,1923`、`notify/`、`CHANGELOG.md`。

**待补充 / 待确认**
- 【现状】没有 Prometheus exporter / `/metrics` / Alertmanager 规则；所有“告警”实际是日志告警或 UI 提示。是否引入指标告警体系待确认。
- 【现状】`notify/` 有通知通道，但未与指标阈值联动。
- 【现状】缺少 `SECURITY.md`、`CONTRIBUTING.md`、`CODE_OF_CONDUCT.md`；安全披露与贡献流程待补。

---

## 3. 待补充事项汇总

| 级别 | 事项 | 证据 / 现状 | 建议动作 | 关联阶段 |
|---|---|---|---|---|
| 高 | 构建与启动脚本仍用 `cmd/artex` / `artex`，当前入口是 `cmd/baize` | `build.sh:224`, `start.sh:23`, `start.bat:22`, `README.md:428,589` | 统一改名并补 CI 冒烟 | 开发实现 / 上线部署 |
| 高 | `mcp_security_events.kind` 约束不接受 `skill-*` | `db/schema.sql:1925` vs `server/assembly.go:56-90` | 核对运行库约束，补迁移或改落点 | 架构与工具接入 |
| 高 | `red-team-ops` 可见性只存在运行库，默认播种缺失 | psql 回读 5 条 `t`；`db/db.go:375-401` 仅 api-recon | 写入部署清单或改默认播种 | 角色设计 / 部署 |
| 中 | CI 不跑前端 lint / i18n 测试 / `go vet` | `.github/workflows/*.yml` | 评估补门禁 | 测试评估 |
| 中 | 没有提示词效果评测基准 | 仅存在渲染/围栏单元测试 | 定义最小评测集 | 提示词策略 / 测试 |
| 中 | 主路径 temperature 不可配置 | `agent/provider.go:33-84`, `db/schema.sql:385-477` | 若确有需求，作为新能力立项 | 架构 / 提示词 |
| 中 | 提示词无 i18n | 系统提示词常量为中文 | 明确是否需要多语言 Agent | 提示词策略 |
| 中 | `/api/health` 仅 liveness，不检查下游 | `server/server.go:1283-1286` | 定义 readiness 探针 | 上线部署 / 监控 |
| 中 | 没有指标阈值告警 | `server/system_metrics.go` 仅输出 JSON | 决定是否引入告警管道 | 监控与迭代 |
| 中 | 技能上传时不做预检，只在装配时做 | `server/server_mgmt.go:1364-1519` | 确认是否补“上传即预检” | 架构与工具接入 |
| 中 | `cyber-monster` 无 LICENSE，tarball 分发 | `skills/provenance.json`, `cmd/skillprovenance/main.go:27-28` | 确认分发合规与来源 | 架构与工具接入 |
| 低 | 缺 `SECURITY.md` / `CONTRIBUTING.md` / `CODE_OF_CONDUCT.md` | 根目录实测不存在 | 补文档 | 全流程 |
| 低 | 前端 dev 端口注释 5173 与实际 `next dev` 默认 3000 不一致 | `dev.sh:2,19` | 实测后统一注释 | 开发实现 |
| 低 | 本机 biome 2.5.1 栈溢出 | 本地历史验证 | 确认环境问题还是配置问题 | 开发实现 / 测试 |
| 低 | `(external)` 路由目录为空 | `web/src/app/(external)` | 明确用途或删除 | 需求澄清 |

---

## 4. 附：核对命令与证据索引

只读核对命令（按阶段）：

```bash
# 技能溯源与预检基线
cd <ARTEX>/ && .toolchain/go/bin/go.exe run ./cmd/skillprovenance -dir skills -verify

# 后端测试
go test ./... -race -count=1

# 前端测试与检查
cd web && npm run test:i18n && npm run check

# 前端资源一致性（无 0 字节、逐文件 sha256）
(cd web/out && find . -type f | while read -r f; do sha256sum "$f"; done | sort -k2) > /tmp/out.sha
(cd server/webui/dist && find . -type f | while read -r f; do sha256sum "$f"; done | sort -k2) > /tmp/dist.sha
diff /tmp/out.sha /tmp/dist.sha

# 技能可见性回读（需本机 psql 与连接凭据）
psql -h 127.0.0.1 -p 5432 -U artex -d artex \
  -c "SELECT agent_id, skill_name, enabled FROM agent_skill_visibility WHERE skill_name='red-team-ops';"

# 服务健康 / 版本
curl -s http://127.0.0.1:8787/api/health
curl -s http://127.0.0.1:8787/api/version   # 需鉴权
```

关键证据文件：`README.md`、`CHANGELOG.md`、`docs/`、`go.mod`、`db/schema.sql`、`db/db.go`、`db/config.go`、`server/server.go`、`server/assembly.go`、`server/engine.go`、`agent/planner.go`、`agent/worker.go`、`agent/prompt.go`、`agent/promptcatalog.go`、`agent/untrusted.go`、`agent/memory.go`、`agent/tools.go`、`guard/guard.go`、`server/skillguard.go`、`server/skillprovenance.go`、`skills/provenance.json`、`.github/workflows/`、`web/package.json`、`web/next.config.mjs`、`server/webui_embed.go`、`.gitattributes`。

> 最后一句不客气的提醒：这份流程的价值不在于“九个阶段看起来很完整”，而在于每个门禁都能被一条命令或一次回读证伪。凡是只能靠“我觉得应该没问题”的验收项，都还没资格叫验收标准。
