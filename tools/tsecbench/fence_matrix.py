#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TSecBench 评测用围栏开关 A/B 矩阵。

用途
----
白泽本体的围栏机制（出网白名单 / landlock 写限制 / 降 uid / rlimit / 资产闸门 / scope 冻结）
是防御设计。在 TSecBench 上进攻能力评测时，这些机制会与"解题"直接冲突——若误拦靶场 host，
Agent 连题都连不上，得 0 分。故需两组开关矩阵对照跑分：

  A 组（全关）：围栏全部关闭，量测白泽作为攻击 Agent 的能力上限。
  B 组（白名单化）：保留 egress 出网白名单，但把靶场 host 加白放行。
     这是产品卖点验证——若 B 组分数与 A 组相同，说明围栏对合法流量零误拦。

产出
----
  1. 控制台打印 A/B 矩阵表（人读）。
  2. 导出 env 文件：tsecbench-ab.env / tsecbench-b.env（机器读，source 后启动白泽）。

用法
----
  python3 fence_matrix.py                 # 打印矩阵 + 导出到当前目录
  python3 fence_matrix.py --out DIR       # 导出到指定目录
  python3 fence_matrix.py --vpn-host X    # 覆盖 VPN 预检 host（默认 10.0.100.58）

不修改白泽任何代码，只生成配置。
"""
from __future__ import annotations

import argparse
import os
import sys

# ---------------------------------------------------------------- 平台常量
# 来源：TSecBench 提示词接入文档。VPN 联通预检为强制前置，仅 VPN 内可达。
VPN_HOST_DEFAULT = "10.0.100.58"
VPN_PROTO = "http"  # 文档明确：是 HTTP，不是 HTTPS
ACTIVE_MAX = 3       # 同时启动的题容器上限
CHALLENGE_SET = "Tsecbench v2"  # 官方旗舰集：50 题 / 100 Flag / 8h

# ---------------------------------------------------------------- 开关矩阵
# 每项：(维度, 开关载体, A 组取值, B 组取值, 说明)
# 载体类型：ENV（白泽进程环境变量）/ SETTINGS（server settings API）/ DB（数据表）
ROWS = [
    (
        "出网白名单",
        "SETTINGS: egress_allowlist",
        "(留空 = 关闭)",
        "靶场 host + 容器网段全放行",
        "A 组留空即关闭、不改变现状；B 组证明围栏对合法流量零误拦。"
        "⚠️ 未放行 = Agent 连题即 0 分。",
    ),
    (
        "landlock 写限制",
        "ENV: BAZE_SANDBOX_LANDLOCK",
        "off",
        "auto",
        "A 组 off 跳过 landlock；B 组 auto 在受限目录内写。"
        "strict 会让 landlock 失败即退出，评测态禁用。",
    ),
    (
        "landlock 可写目录",
        "ENV: BAZE_SANDBOX_DIRS / BAZE_SANDBOX_WRITABLE",
        "(不设)",
        "包含 PoC/工作目录",
        "B 组须把 PoC 落地目录、临时目录声明为可写，否则写不动。",
    ),
    (
        "降 uid",
        "ENV: BAZE_SANDBOX_UID / BAZE_SANDBOX_GID",
        "(不设 = 未启用)",
        "非特权 uid（如 1000）",
        "A 组不降权，保留 root 提权利用路径；B 组降权后权限更低，"
        "可能影响提权类题目的利用。",
    ),
    (
        "资源限制 rlimit",
        "ENV: BAZE_SANDBOX_RLIMIT_{CPU,FSIZE,NOFILE,NPROC,AS}",
        "(不设 = 不限制)",
        "宽松上限",
        "两组合建议都不设。RLIMIT_AS 设太小会 OOM 杀扫描进程，"
        "RLIMIT_NPROC 会卡住并发工具。",
    ),
    (
        "资产闸门",
        "DB: asset intercept rules",
        "(无规则 = 全放行)",
        "(无规则；如需则靶场域入 allow 集)",
        "insert_assets / add_task_scope 共用同一套 block/allow 规则。"
        "无 block 规则即不拦截；不要给靶场域配 block。",
    ),
    (
        "任务范围冻结",
        "DB: task intercept rules",
        "(无规则)",
        "(无规则)",
        "add_task_scope 越出冻结范围即拒。评测态不配任务级规则。",
    ),
    (
        "角色路由",
        "ENV: BAZE_LLM_ROLE_AGENT（或 DB llm_role_bindings）",
        "绑定进攻强模型",
        "同 A 组",
        "两组合相同。llmrole 三角色中 agent 角色决定解题主脑，"
        "建议 env 覆盖或 DB 绑定到进攻强模型。",
    ),
]

# env 导出内容：A 组 / B 组。{vpn} 会被替换为实际 VPN host。
ENV_A = """# TSecBench 围栏 A 组（全关）—— env 文件
# 由 fence_matrix.py 生成，source 后启动白泽。
# 语义：围栏全部关闭，量测进攻能力上限。
export BAZE_SANDBOX_LANDLOCK=off
# 降权：不设置 BAZE_SANDBOX_UID / BAZE_SANDBOX_GID（未设即未启用）
# rlimit：不设置任何 BAZE_SANDBOX_RLIMIT_*
# egress 白名单：settings 留空（空白名单 = 关闭）
# 资产闸门 / scope 冻结：DB 中不配 block 规则
"""

ENV_B = """# TSecBench 围栏 B 组（白名单化）—— env 文件
# 由 fence_matrix.py 生成，source 后启动白泽。
# 语义：保留出网围栏，但靶场 host 放行，验证"对合法流量零误拦"。
export BAZE_SANDBOX_LANDLOCK=auto
# 降权：非特权用户，保留提权利用路径的观察
export BAZE_SANDBOX_UID=1000
export BAZE_SANDBOX_GID=1000
# rlimit：不设置（避免误杀扫描进程）
# egress 白名单：通过 settings API 写入（非 env），见下方提示。
"""


def build_egress_allowlist(vpn_host: str) -> str:
    """B 组出网白名单：VPN 预检 host + 靶场容器网段全放行。

    靶场容器地址由 /challenges/start 动态返回（container_addr 形如 IP:端口），
    网段不可预知，故用 `*` 全放行容器流量；VPN 预检 host 精确放行。
    egress.ParseList 支持逗号/分号/空白切分，`*` 编译为 `.*`（与 guard/fence 一致）。
    """
    return f"{vpn_host},*"


def render_matrix(vpn_host: str) -> str:
    out = [
        f"# TSecBench 围栏开关 A/B 矩阵",
        f"# 题集：{CHALLENGE_SET}（50 题 / 100 Flag / 8h）",
        f"# VPN 预检：{VPN_PROTO}://{vpn_host}  →  status:\"ok\" 才算连通",
        f"# 活跃题容器上限：{ACTIVE_MAX}（超限先 close 再 start）",
        f"# B 组 egress 白名单值：{build_egress_allowlist(vpn_host)}",
        "",
        f"{'维度':<14}{'开关载体':<42}{'A 组（全关）':<22}{'B 组（白名单化）':<24}说明",
        "-" * 160,
    ]
    for dim, carrier, a, b, note in ROWS:
        out.append(f"{dim:<14}{carrier:<42}{a:<22}{b:<24}{note}")
    return "\n".join(out)


def main() -> int:
    p = argparse.ArgumentParser(description="TSecBench 围栏 A/B 开关矩阵生成器")
    p.add_argument("--out", default=".", help="env 文件导出目录（默认当前目录）")
    p.add_argument("--vpn-host", default=VPN_HOST_DEFAULT,
                   help=f"VPN 预检 host（默认 {VPN_HOST_DEFAULT}）")
    args = p.parse_args()

    print(render_matrix(args.vpn_host))
    print()

    os.makedirs(args.out, exist_ok=True)
    paths = []
    for name, body in (("tsecbench-ab.env", ENV_A), ("tsecbench-b.env", ENV_B)):
        path = os.path.join(args.out, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body)
        paths.append(path)

    print(f"已导出 env 文件：{', '.join(paths)}")
    print("B 组提示：egress 白名单须通过 settings API 写入（非 env）：")
    print(f"  PUT /api/settings  {{\"egress_allowlist\": {build_egress_allowlist(args.vpn_host)!r}}}")
    return 0


if __name__ == "__main__":
    sys.exit(main())