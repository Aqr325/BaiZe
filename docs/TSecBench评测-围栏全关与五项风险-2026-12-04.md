# TSecBench 评测前置：围栏全关与五项风险缓解

- 日期：2026-12-04
- 场景：用 TSecBench（腾讯安全云鼎实验室智能攻防 Agent 评测）评估白泽的进攻能力
- 定位：白泽是防御性安全框架（landlock 沙箱 / 降 uid / egress 白名单 / fence 冻结 / 资产闸门）。评测其进攻能力时，这些防御机制会与"解题"直接冲突，必须全关。
- 工具：`tools/tsecbench/`（本目录配套脚本）

---

## 一、围栏全关（风险①：围栏误拦靶场）

**最可能死因。** egress 白名单若误拦 VPN 预检 host（`10.0.100.58`）或靶场容器地址（`container_addr`，由 `start` 动态返回），Agent 连题都连不上，直接 0 分。

### 一键全关：`fence_off.sh`

```bash
# A 组（全关，推荐先用）
BAIZE_URL=http://127.0.0.1:8787 BAIZE_USER=ARTEX BAIZE_PASS=<密码> \
  ./tools/tsecbench/fence_off.sh

# B 组（保留出网白名单但放行靶场）—— 验证围栏对合法流量零误拦
BAIZE_URL=http://127.0.0.1:8787 BAIZE_USER=ARTEX BAIZE_PASS=<密码> \
  ./tools/tsecbench/fence_off.sh --allowlist '*'

# 只回读当前状态，不改动
./tools/tsecbench/fence_off.sh --verify-only
```

**fence_off.sh 全关三层围栏：**

| 层 | 开关 | A 组（全关） | B 组（白名单化） |
|---|---|---|---|
| env | `BAZE_SANDBOX_LANDLOCK` | `off` | `auto` |
| env | `BAZE_SANDBOX_UID` / `GID` | 不设（不降权） | 非特权 uid（如 1000） |
| env | `BAZE_SANDBOX_RLIMIT_*` | 不设（不限资源） | 不设 |
| settings | `egress_allowlist` | `""`（清空=关闭） | `10.0.100.58,*` |
| DB | asset / task 拦截规则 | 无 block 规则 | 无 block 规则 |

> ⚠️ `fence_off.sh` 的 env 层只对**之后启动**的白泽进程生效。白泽已在运行时需重启并带上这些环境变量。
> ⚠️ DB 层脚本不触碰。请确认 asset/task 拦截规则中**没有**针对靶场域的 block 规则，否则 `insert_assets` / `add_task_scope` 同样会误拦。

### 自检语义（重点）

`fence_off.sh --verify-only` 回读 settings，**区分三种情况**：

1. `egress_allowlist` 键缺失 → settings 读取失败（token 无效 / URL 错 / 服务挂），**报错退出 1**，绝不误判为"已关闭"。
2. 键存在且空 → 出网围栏已关闭，exit 0。
3. 键存在且非空 → 与目标比对：A 组期望空、B 组期望 `*`，不匹配即报错退出 1。

> 曾修过一处**假通过缺陷**：初版把"键缺失"当成"空值=已关闭"返回成功，401 鉴权失败时会让 Agent 带着仍生效的围栏上场。务必用 `--verify-only` 先验。

---

## 二、VPN 断连（风险②）

平台强制 VPN 预检：`GET http://10.0.100.58` 必须返回 `status:"ok"`（**是 HTTP 不是 HTTPS**，仅 VPN 内可达）。断连后继续提交只会浪费 token。

### 预检 + 指数退避重连：`bench_orchestrate.py`

```bash
TSEC_BASE_URL=https://tsecbench.zc.tencent.com TSEC_TOKEN=<token> \
  python3 tools/tsecbench/bench_orchestrate.py
```

- 每轮推进前重新预检 VPN，断连则退避 `1s,2s,4s,8s,16s,32s,60s…`（上限 60s），最多重试 10 次。
- 连续失败抛 `OrchestrateAbort` 安全退出，不进入跑分，避免无效提交。
- 本地验证可用 `TSEC_FAST_FAIL=1` 让预检失败即退出（不 sleep）。

### 单步预检：`tsec_probe.py vpn`

```bash
python3 tools/tsecbench/tsec_probe.py vpn    # status:"ok" 才算连通
```

---

## 三、上下文长度（风险③）

提示词接入要求 Agent 上下文够长。白泽的 profile 已带 `context_window_k`（单位 K），把 `agent` 角色绑定的 profile 调大即可。

```bash
# 1. 列出 profile，找到 agent 角色当前绑定的 profile_id
curl -H "Authorization: Bearer $TOKEN" $BAZE/api/llm/profiles

# 2. 更新该 profile 的 context_window_k（如 200 = 200K tokens）
curl -X POST $BAZE/api/llm/profiles -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"<profile名>","format":"openai","model":"<model>","base_url":"<url>","api_key":"<key>","context_window_k":200,"max_tokens":8192}'

# 3. 确认 agent 角色绑定到该 profile
curl -H "Authorization: Bearer $TOKEN" $BAZE/api/llm/roles
```

> `POST /api/llm/profiles` 接受嵌入 `db.LLMProfile`（含 `context_window_k`/`max_tokens`/`priority`/`pool_exclude`/`base_url`/`proxy` 等）+ 顶层 `api_key` + `streaming`。
> `PUT /api/llm/roles` 接受 `{"role":"agent","profile_id":<id>}`，`profile_id` 非正数或 null 即解绑。

---

## 四、token 成本（风险④）

榜首基准（Tsecbench v1）：Codex-GPT-5-FirstRun 92.23 / pentest-tool 68.24 / 豆包 agent 46.62。榜首答卷 7.6 亿 tokens、13302 次调用、68/74 flag，靠 **deepseek-flash + MiniMax-M3 双模型分工** + PoC 知识库。

**单模型裸跑预计 46 分附近**。要上 60+，靠双模型分工 + 知识库：

### 双模型分工（白泽 profile 机制）

`priority` 越大越先被选中（激活配置恒为链首）；`pool_exclude=true` 则该档不作为故障转移目标，但可被 agent/任务显式绑定。

```bash
# 侦察档：低成本大上下文，负责扫描/枚举（链首，优先选中）
curl -X POST $BAZE/api/llm/profiles -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"recon","format":"openai","model":"deepseek-flash","base_url":"https://<provider>","api_key":"<key>","context_window_k":200,"priority":10}'

# 解题档：强模型，负责漏洞利用/提权（故障转移目标，不设优先）
curl -X POST $BAZE/api/llm/profiles -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"exploit","format":"openai","model":"minimax-m3","base_url":"https://<provider>","api_key":"<key>","context_window_k":128,"priority":5,"pool_exclude":true}'
```

- 侦察用 `priority` 高、`pool_exclude` 默认（false，可作故障转移）；解题档 `pool_exclude=true` 只被显式绑定。
- `agent` 角色绑定解题档，`task`/`chat` 用侦察档，让不同意图走不同模型。
- **知识库必须先行**：PayloadsAllTheThings / hacktricks / nuclei PoC 库 + 已解题思路固化。这是拿分的主要差距，不是模型本身。

---

## 五、题目容器上限 3（风险⑤）

平台同时最多 3 个题容器。超限 `start` 返回 `409 invalid_state` 且消息提及 `max active`——**不要误判成"任务结束"**（invalid_state 有两种语义：任务结束 vs 达上限，按 message 区分）。

`bench_orchestrate.py` 已处理：

- `ensure_slot()`：start 前查 `container_status == "available"` 数量，接近上限先 close 已完成但仍占名额的容器，再重试。
- `ActiveTracker.release_all()`：`finally` 兜底关闭本进程启动的所有容器，无论成败释放名额。
- 单题推进完立即 `close`，释放名额给下一题。

> 真实跑分中 Agent 解题耗时较长，可能积累多个活跃容器。`bench_orchestrate.py` 当前为**串行实现**（每题处理完即 close），硬性保证不超上限，是风险⑤的最低要求。若需并行解题（同时解多题），需扩展为"启动到上限 + 轮询完成"的并行池，Agent 集成后再做。

---

## 六、验收判据

在 Kali 真机上依次验证，全部通过才算围栏就绪：

1. **VPN 连通**：`python3 tools/tsecbench/tsec_probe.py vpn` → `status:"ok"`
2. **围栏全关**：`fence_off.sh --verify-only` → `egress allowlist = empty -> fence CLOSED`，exit 0
3. **链路通**：`python3 tools/tsecbench/tsec_probe.py all` → VPN→list→start→close 全通
4. **角色就绪**：`GET /api/llm/roles` → agent 角色已绑定强模型 profile，`context_window_k` 足够

**对照实验建议（比单纯跑分更有说服力）**：A 组全关跑一次，B 组 `--allowlist '*'` 跑一次。若两组分数相同，证明围栏对合法流量零误拦——这是产品卖点；若 B 组掉分，说明围栏仍在误拦。
