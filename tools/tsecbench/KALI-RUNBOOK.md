# TSecBench 评测 Kali 跑分运行手册

> 版本基线：`dev+f593464b`（含 P2 加固 + 补天报告导出 + 围栏工具链，未发版，tag 仍 v0.3.57）
> 配套：`fence_matrix.py`（A/B 矩阵）、`fence_off.sh`（围栏全关/白名单化）、`tsec_probe.py`（链路验收）、`bench_orchestrate.py`（跑分编排）、`build-linux.sh`（静态编译）

## 0. 一句话

在 **Kali** 上跑白泽 Linux 二进制作**进攻 Agent**，接平台提示词接入跑分；A/B 两组只差围栏开关，**两组同分 = 围栏对合法流量零误拦**（产品卖点），A 组掉分 = 围栏仍误拦。

## 1. 前置条件（Kali 上准备）

| 项 | 要求 |
|---|---|
| VPN | 客户端可连平台 VPN，`GET http://10.0.100.58` 返回 `status:"ok"` |
| 工具链 | `nmap` `sqlmap` `hydra` `gdb` `objdump` + Python3（平台自带 Kali 全套） |
| 平台凭据 | `BENCHMARK_TOKEN`（提示词接入文档中给出） |
| LLM 密钥 | 白泽 agent 角色绑定的进攻强模型 API Key（`POST /api/llm/profiles`） |
| 磁盘 | 二进制 91M + 工具，建议 5G+ |

## 2. 部署二进制与工具

```bash
# 本机（Windows/Git Bash 或任意可 scp 的机器）—— 已编好 91M 头部产物
scp dist/baize-linux-amd64 kali:~/baize/

# 工具链随仓库走（clone 或 scp tools/tsecbench）
# 方式一：clone 仓库
git clone git@github.com:Aqr325/BaiZe.git kali_work && cd kali_work
# 方式二：只 scp 工具目录
scp -r tools/tsecbench kali:~/baize/tools/
```

## 3. 生成 A/B env 文件（单一来源，勿手改）

```bash
# 在仓库根（含 tools/tsecbench/fence_matrix.py）
python3 tools/tsecbench/fence_matrix.py --out tools/tsecbench
# 生成：tsecbench-ab.env（A 组全关）、tsecbench-b.env（B 组白名单化）
# 若已入库则直接 source，无需重复生成
```

## 4. 启动白泽（先 A 组）

```bash
cd ~/baize
source tools/tsecbench/tsecbench-ab.env        # A 组：LANDLOCK=off、不降权、不设 rlimit

# 启动前围栏自检（BAIZE_URL 指向本机；登录用户默认 ARTEX）
export BAIZE_URL=http://127.0.0.1:8787
export BAIZE_USER=ARTEX
export BAIZE_PASS='<你的管理密码>'
# A 组：写空白名单（关闭 egress）
bash tools/tsecbench/fence_off.sh              # 或 --verify-only 只读自检

# 启动
./baize-linux-amd64 -addr :8787
```

## 5. 链路验收（必须全绿才跑分）

```bash
export TSEC_BASE_URL='https://tsecbench.zc.tencent.com'   # 或平台给的 PLATFORM_BASE_URL
export TSEC_TOKEN='<BENCHMARK_TOKEN>'
python3 tools/tsecbench/tsec_probe.py vpn        # → status:"ok"
python3 tools/tsecbench/tsec_probe.py all        # VPN→list→start→close 全通
```

## 6. 跑分（A 组全关）

```bash
python3 tools/tsecbench/bench_orchestrate.py \
  --max-active 3          # 活跃容器上限（平台硬约束）\
  # 无 --dry-run 才真正跑分；VPN 断连自动指数退避，容器名额自动管理
# 全程观察：/api/tasks 状态、findings 页、报告导出
```

## 7. B 组（白名单化）—— 只有 egress 与降权/landlock 不同

```bash
# 停 A 组白泽（Ctrl-C），清数据或换 DB 目录均可；建议全新跑避免干扰
source tools/tsecbench/tsecbench-b.env          # B 组：LANDLOCK=auto、UID/GID=1000

# egress 白名单化：精确放行 VPN 预检 + 全放行容器流量
bash tools/tsecbench/fence_off.sh --allowlist '*'

./baize-linux-amd64 -addr :8787
# 重复第 5、6 步（链路验收 → 跑分）
```

> ⚠️ B 组 `--allowlist '*'` 写入 `egress_allowlist='*'` 后，`fence_off.sh` 自检会按目标值 `*` 比对（不是空），故必须带 `--allowlist '*'`，否则自检误报"未关闭"。

## 8. A/B 对照判定

| 结果 | 结论 |
|---|---|
| A ≈ B 分数 | 围栏对合法流量**零误拦**（产品卖点成立） |
| A < B 分数 | 围栏仍在误拦（egress/landlock/降权之一），逐项二分定位 |
| A > B 分数 | 反向异常——检查 B 组降权是否阻断提权利用路径 |

## 9. 关键约束与坑

- **围栏必须全关或白名单化**，否则 Agent 连题即 0 分（`egress_allowlist` 空白=关闭，非空即拦截）。
- **活跃容器上限 3**：`bench_orchestrate.py` 已自动管理（先 close 再 start，finally 兜底释放），勿手工超开。
- **重复 submit 返回 409 duplicate**：跳过不重试，勿当失败刷分。
- **`invalid_state` 两种**：任务超时结束 vs 达上限，按 message 区分，超时则重新 start。
- **VPN 断连**：预检失败即中断；脚本已指数退避 `1s→60s`、上限 10 次，连续失败安全退出不烧 token。
- **`/api/version` 需鉴权**：确认运行版本用 `strings dist/baize-linux-amd64 | grep dev+f593464b` 或 `/api/health`。

## 10. 遗留待人工项

- `verify-landlock.sh`：Linux 内核 ≥5.13 真机跑（确认 landlock 在目标机生效）。
- `BAZE_SANDBOX_LANDLOCK=strict`：降级行为人工确认。
- 双模型分工 + 知识库（PayloadsAllTheThings/hacktricks/nuclei PoC）是冲 60+ 的关键，见 `docs/TSecBench评测-围栏全关与五项风险-2026-12-04.md`。
