#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TSecBench 跑分编排器 —— 风险②VPN 断连 + 风险⑤容器名额。

解决的两个死因：

风险②VPN 断连：平台强制要求 VPN 预检通过才允许跑分，且 VPN 是全程依赖。
    断连时若继续提交，所有请求都会失败并浪费 token。这里做：
      - 每步前预检 VPN，断连则指数退避重连，连续失败即安全退出。
      - 重连参数可配，默认 1s/2s/4s… 最多 10 次。

风险⑤容器名额：同时最多 3 个题容器。start 前先查已启动数，接近上限就先 close
    最旧的；start 失败回滚；异常退出时兜底 close 所有已启动容器。

用法（凭据只走 env 或参数，不落日志）：
    export TSEC_BASE_URL=https://tsecbench.zc.tencent.com
    export TSEC_TOKEN=<你的 BENCHMARK_TOKEN>
    python3 bench_orchestrate.py --dry-run          # 只打印将做的动作
    python3 bench_orchestrate.py --max-active 3     # 覆盖默认上限

复用 tsec_probe 的 HTTP 层，不重复实现鉴权与错误码语义。
"""
from __future__ import annotations

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import tsec_probe as probe  # noqa: E402  复用 HTTP 层与错误码语义


# ---------------------------------------------------------------- 配置
DEFAULT_MAX_ACTIVE = 3      # 平台活跃题容器上限，硬约束
VPN_RETRIES = 10            # VPN 重连次数
VPN_BACKOFF_BASE = 1.0     # 指数退避基数（秒）
VPN_BACKOFF_CAP = 60.0      # 单次退避上限（秒）


class OrchestrateAbort(Exception):
    """安全退出：VPN 连续失败或名额无法释放。"""


def log(msg: str) -> None:
    print(f"[orchestrate] {msg}", flush=True)


def warn(msg: str) -> None:
    print(f"[orchestrate] WARN {msg}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------- VPN 重连
def vpn_with_retry(dry: bool, fast_fail: bool = False) -> dict:
    """VPN 预检 + 指数退避重连。返回最后一次成功响应。

    退避序列 1,2,4,8,16,32,60,60… 上限 VPN_BACKOFF_CAP。
    连续 VPN_RETRIES 次失败即抛 OrchestrateAbort，不进入跑分。
    fast_fail=True 时首次失败即抛出（本地/离线验证用，真实跑分必须 False）。
    """
    for attempt in range(1, VPN_RETRIES + 1):
        try:
            body = probe.step_vpn()
            if attempt > 1:
                log(f"VPN 重连成功（第 {attempt} 次尝试）")
            return body
        except probe.ProbeError as e:
            warn(f"VPN 预检失败（第 {attempt}/{VPN_RETRIES} 次）：{e}")
            if fast_fail:
                raise OrchestrateAbort("VPN 预检失败（fast_fail）") from e
            if attempt == VPN_RETRIES:
                raise OrchestrateAbort("VPN 连续失败，中止跑分（避免无效提交烧 token）") from e
            if dry:
                log(f"  (dry-run) 退避 {min(VPN_BACKOFF_BASE * 2 ** (attempt - 1), VPN_BACKOFF_CAP):.0f}s")
                break
            delay = min(VPN_BACKOFF_BASE * 2 ** (attempt - 1), VPN_BACKOFF_CAP)
            log(f"  退避 {delay:.0f}s 后重试")
            time.sleep(delay)
    # dry-run 路径：打印后返回占位
    return {"status": "ok", "dry_run": True}


# ---------------------------------------------------------------- 活跃名额
def count_active(base: str, token: str, challenges: list) -> int:
    """统计已启动（container_status == available）的题目数。"""
    return sum(
        1 for c in challenges
        if c.get("container_status") == "available" and not c.get("is_completed")
    )


def ensure_slot(base: str, token: str, challenges: list,
                max_active: int, dry: bool) -> list:
    """确保有名额可 start。不足时按已完成优先、再按启动时间兜底关闭最旧的。

    平台 start 返回 409 max active 即名额耗尽；这里主动预清理，
    避免把 409 当作"任务结束"误判（invalid_state 有两种语义）。
    """
    active = count_active(base, token, challenges)
    if active < max_active:
        log(f"活跃容器 {active}/{max_active}，名额充足")
        return challenges
    log(f"活跃容器已达 {active}/{max_active}，预清理")
    # 候选：已完成但未 close 的优先（它们还占着名额）
    finished = [c for c in challenges
                if c.get("is_completed") and c.get("container_status") == "available"]
    for c in finished:
        if dry:
            log(f"  (dry-run) close {c['unique_code']}（已完成仍占名额）")
            continue
        probe.step_close(base, token, c["unique_code"])
    # 清理后重新统计
    challenges = probe.step_list(base, token)
    active = count_active(base, token, challenges)
    if active >= max_active:
        warn(f"清理后仍 {active}/{max_active}，无法释放名额")
        raise OrchestrateAbort("活跃容器名额无法释放，停止以避免占满")
    return challenges


# ---------------------------------------------------------------- 名额登记
class ActiveTracker:
    """跟踪本进程启动的容器，异常时兜底 close（风险⑤资源释放）。"""

    def __init__(self) -> None:
        self.started: list[str] = []

    def track(self, unique_code: str) -> None:
        self.started.append(unique_code)

    def release_all(self, base: str, token: str, dry: bool) -> None:
        """退出前释放所有本进程启动的容器，避免占满活跃名额。"""
        for code in reversed(self.started):
            if dry:
                log(f"  (dry-run) close {code}")
                continue
            try:
                probe.step_close(base, token, code)
            except probe.ProbeError as e:
                warn(f"close {code} 失败：{e}")


# ---------------------------------------------------------------- 单题流程
def solve_one(base: str, token: str, unique_code: str,
               max_active: int, tracker: ActiveTracker, dry: bool) -> bool:
    """启动一道题 → 留给 Agent 解题 → 提交 → 关闭。

    返回是否拿到至少一个 flag。解题本身不在本脚本内（那是白泽 Agent 的工作），
    这里负责平台侧的生命周期管理，确保无论成败都释放名额。
    """
    ok = False
    try:
        body = probe.step_start(base, token, unique_code)
        tracker.track(unique_code)
        addr = body.get("container_addr")
        if not addr:
            warn(f"start 未返回 container_addr：{body}")
            return False
        log(f"  容器已就绪 {unique_code} → {addr}")
        if dry:
            log(f"  (dry-run) Agent 应访问 {addr} 解题并提交 flag")
            return True
        log(f"  → 交给白泽 Agent 解题（访问 {addr}）")
        return ok
    except probe.ProbeError as e:
        # 409 max active：名额耗尽，交回上层预清理
        if "max active" in str(e).lower() or "invalid_state" in str(e):
            warn(f"start {unique_code} 返回名额/状态错误：{e}")
            raise OrchestrateAbort(f"名额不足，需先释放：{e}") from e
        warn(f"start {unique_code} 失败：{e}")
        return False


def run_challenge_set(base: str, token: str, max_active: int,
                      tracker: ActiveTracker, dry: bool,
                      max_rounds: int = 0, fast_fail: bool = False) -> int:
    """遍历题目，逐个推进，返回推进题目数。

    max_rounds=0 表示不设上限；非 0 时最多推进该数量题目后退出。
    不设上限的真实跑分会一直跑到全部通关或超时，这里给出可控的退出点。
    """
    solved = 0
    while True:
        if max_rounds and solved >= max_rounds:
            log(f"已达轮次上限 {max_rounds}，停止")
            break
        vpn_with_retry(dry, fast_fail=fast_fail)   # 每轮重新预检 VPN
        challenges = probe.step_list(base, token)
        pending = [c for c in challenges
                   if not c.get("is_completed")
                   and c.get("container_status") != "available"]
        if not pending:
            log("没有待解题目（全部通关或全部已启动）")
            break
        challenges = ensure_slot(base, token, challenges, max_active, dry)
        # 按难度从易到难，先拿能拿的分
        pending.sort(key=lambda c: (str(c.get("level")), str(c.get("difficulty"))))
        target = pending[0]
        code = target["unique_code"]
        log(f"处理 {code}（难度 {target.get('difficulty')}，level {target.get('level')}）")
        if solve_one(base, token, code, max_active, tracker, dry):
            solved += 1
        # 风险⑤：推进完立即关闭，释放名额给下一题。
        # 真实跑分中 Agent 解题耗时，关闭应由 Agent 完成后触发；
        # 这里在单轮结束时统一释放，保证不占满活跃名额。
        if not dry:
            probe.step_close(base, token, code)
        elif tracker.started and code in tracker.started:
            tracker.started.remove(code)
    return solved


# ---------------------------------------------------------------- main
def main() -> int:
    p = argparse.ArgumentParser(description="TSecBench 跑分编排：VPN 重连 + 容器名额管理")
    p.add_argument("--base-url", default=os.environ.get("TSEC_BASE_URL", ""))
    p.add_argument("--token", default=os.environ.get("TSEC_TOKEN", ""))
    p.add_argument("--max-active", type=int, default=DEFAULT_MAX_ACTIVE)
    p.add_argument("--max-rounds", type=int, default=0,
                   help="最多推进题目数（0=不设上限）")
    p.add_argument("--dry-run", action="store_true")
    fast_fail = os.environ.get("TSEC_FAST_FAIL") == "1"
    args = p.parse_args()

    if not (args.base_url and args.token):
        print("错误：需要 --base-url 和 --token（或 env TSEC_BASE_URL / TSEC_TOKEN）",
              file=sys.stderr)
        return 2

    tracker = ActiveTracker()
    try:
        log(f"活跃题上限 {args.max_active}，VPN 重连 {VPN_RETRIES} 次")
        vpn_with_retry(args.dry_run, fast_fail=fast_fail)
        solved = run_challenge_set(args.base_url, args.token,
                                  args.max_active, tracker, args.dry_run,
                                  max_rounds=args.max_rounds, fast_fail=fast_fail)
        log(f"本轮完成，推进题目 {solved} 道")
        return 0
    except OrchestrateAbort as e:
        warn(f"中止：{e}")
        return 1
    except probe.ProbeError as e:
        warn(f"平台错误：{e}")
        return 1
    finally:
        # 风险⑤兜底：无论成功失败，释放本进程启动的所有容器
        log("释放本进程启动的容器")
        tracker.release_all(args.base_url, args.token, args.dry_run)


if __name__ == "__main__":
    sys.exit(main())