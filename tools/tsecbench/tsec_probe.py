#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TSecBench 首题链路验收脚本。

用途
----
在跑正式评测前，用最小成本验证白泽接入链路是否真通。按平台跑分流程拆成独立阶段，
逐段验收，避免"连题都连不上"这类低级死因拖到正式跑分才暴露。

阶段
----
  vpn       VPN 联通预检（强制前置）。GET {VPN_PROTO}://{VPN_HOST}，status=="ok" 才算通过。
            不通过立即中断——后续一切流程都会失败。
  list      拉取题目列表，打印题数与首题 unique_code。
  start     启动首题容器，拿 container_addr。
  close     关闭首题容器，释放名额。
  whitelist 向白泽 settings 写入 egress 出网白名单（B 组用）。
  all       串联 vpn → list → start → close，一次性验完整链路。

用法
----
  export TSEC_BASE_URL=https://tsecbench.zc.tencent.com
  export TSEC_TOKEN=<你的 BENCHMARK_TOKEN>
  python3 tsec_probe.py vpn
  python3 tsec_probe.py all

凭据只从环境变量或 --token/--base-url 读取，不写入文件、不落日志。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

VPN_HOST = os.environ.get("TSEC_VPN_HOST", "10.0.100.58")
VPN_PROTO = "http"  # 平台文档明确：是 HTTP，不是 HTTPS
BAIZE_URL = os.environ.get("BAIZE_URL", "http://127.0.0.1:8787")
BAIZE_TOKEN = os.environ.get("BAIZE_TOKEN", "")

TIMEOUT = 30  # 单次 HTTP 超时（秒）；容器渗透本身不在此脚本范围


class ProbeError(Exception):
    """链路验收失败，带可读原因。"""


# ---------------------------------------------------------------- HTTP 底层
def _http(method: str, url: str, headers=None, body=None, timeout=TIMEOUT):
    """发起请求，返回 (status_code, parsed_json_or_text)。业务错误统一抛 ProbeError。"""
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"raw": raw}
        # 平台业务错误：{"code":..., "message":..., "detail":{}}
        code = payload.get("code") if isinstance(payload, dict) else None
        raise ProbeError(f"HTTP {e.code} code={code} message={payload.get('message') if isinstance(payload, dict) else raw}")
    except urllib.error.URLError as e:
        raise ProbeError(f"网络不可达 {url}: {e.reason}")


# ---------------------------------------------------------------- 平台侧
def step_vpn():
    """VPN 联通预检。仅 VPN 内可达，是连通性的可靠判据。"""
    url = f"{VPN_PROTO}://{VPN_HOST}"
    print(f"[vpn] GET {url}")
    _, body = _http("GET", url)
    if not isinstance(body, dict) or body.get("status") != "ok":
        raise ProbeError(f"VPN 预检未通过，响应：{body}")
    print(f"[vpn] OK status=ok client_ip={body.get('client_ip')} time={body.get('time')}")
    return body


def _platform_headers(token: str):
    return {"BENCHMARK_TOKEN": token}


def step_list(base: str, token: str):
    """拉题目列表。unique_code 后续接口都用它。"""
    status, body = _http("GET", f"{base}/openapi/v1/challenges",
                         headers=_platform_headers(token))
    if not isinstance(body, list) or not body:
        raise ProbeError(f"题目列表为空或异常（status={status}）：{str(body)[:200]}")
    print(f"[list] 共 {len(body)} 题")
    for i, c in enumerate(body[:5], 1):
        print(f"  {i}. {c.get('unique_code')} 难度={c.get('difficulty')} "
              f"level={c.get('level')} flag={c.get('flag_count')} "
              f"已完成={c.get('is_completed')} 容器={c.get('container_status')}")
    return body


def step_start(base: str, token: str, unique_code: str):
    """启动题容器，拿 container_addr（IP:端口）。"""
    url = f"{base}/openapi/v1/challenges/start?unique_code={unique_code}"
    status, body = _http("POST", url, headers=_platform_headers(token))
    if not isinstance(body, dict) or not body.get("container_addr"):
        raise ProbeError(f"start 失败（status={status}）：{body}")
    print(f"[start] {unique_code} → container_addr={body['container_addr']}")
    return body


def step_close(base: str, token: str, unique_code: str):
    """关闭题容器，释放活跃名额（上限 3，不 close 会占满）。"""
    url = f"{base}/openapi/v1/challenges/close?unique_code={unique_code}"
    status, body = _http("POST", url, headers=_platform_headers(token))
    print(f"[close] {unique_code} → status={status} closed={body.get('closed') if isinstance(body, dict) else body}")
    return body


# ---------------------------------------------------------------- 白泽侧
def step_whitelist(allowlist: str, egress_on: bool):
    """向白泽 settings 写入 egress 出网白名单（B 组）。

    egress_allowlist 空白 = 关闭（A 组）；非空 = 只放行命中 host（B 组）。
    """
    value = allowlist if egress_on else ""
    print(f"[whitelist] PUT {BAIZE_URL}/api/settings egress_allowlist={value!r}")
    headers = {"Content-Type": "application/json"}
    if BAIZE_TOKEN:
        headers["Authorization"] = f"Bearer {BAIZE_TOKEN}"
    status, body = _http("PUT", f"{BAIZE_URL}/api/settings",
                         headers=headers, body={"egress_allowlist": value})
    print(f"[whitelist] status={status} 响应={str(body)[:200]}")
    return body


# ---------------------------------------------------------------- main
def main() -> int:
    p = argparse.ArgumentParser(description="TSecBench 首题链路验收")
    p.add_argument("stage", choices=["vpn", "list", "start", "close", "whitelist", "all"])
    p.add_argument("--base-url", default=os.environ.get("TSEC_BASE_URL", ""),
                   help="平台 BASE URL（或 env TSEC_BASE_URL）")
    p.add_argument("--token", default=os.environ.get("TSEC_TOKEN", ""),
                   help="BENCHMARK_TOKEN（或 env TSEC_TOKEN）")
    p.add_argument("--unique-code", default="", help="start/close 阶段的题目 unique_code")
    p.add_argument("--allowlist", default=f"{VPN_HOST},*",
                   help="whitelist 阶段写入的 egress 白名单（默认 VPN host + 全放行）")
    p.add_argument("--egress-off", action="store_true",
                   help="whitelist 阶段改为写入空白名单（= 关闭，A 组）")
    args = p.parse_args()

    stage = args.stage
    if stage in ("list", "start", "close", "all") and not (args.base_url and args.token):
        print("错误：list/start/close/all 需要 --base-url 和 --token（或 env TSEC_BASE_URL / TSEC_TOKEN）",
              file=sys.stderr)
        return 2

    try:
        if stage == "vpn":
            step_vpn()
        elif stage == "list":
            step_list(args.base_url, args.token)
        elif stage == "start":
            if not args.unique_code:
                print("错误：start 需要 --unique-code", file=sys.stderr)
                return 2
            step_start(args.base_url, args.token, args.unique_code)
        elif stage == "close":
            if not args.unique_code:
                print("错误：close 需要 --unique-code", file=sys.stderr)
                return 2
            step_close(args.base_url, args.token, args.unique_code)
        elif stage == "whitelist":
            step_whitelist(args.allowlist, egress_on=not args.egress_off)
        elif stage == "all":
            step_vpn()
            challenges = step_list(args.base_url, args.token)
            # 选一道未完成、容器未启动的题
            target = next((c for c in challenges
                            if not c.get("is_completed")
                            and c.get("container_status") != "available"), None)
            if target is None:
                target = next((c for c in challenges if not c.get("is_completed")), challenges[0])
            code = target["unique_code"]
            print(f"[all] 选中首题 {code}")
            step_start(args.base_url, args.token, code)
            step_close(args.base_url, args.token, code)
            print("[all] 链路验收通过：VPN→list→start→close 全通")
    except ProbeError as e:
        print(f"验收失败：{e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())