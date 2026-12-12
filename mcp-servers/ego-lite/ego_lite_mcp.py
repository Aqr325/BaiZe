#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ego-lite MCP server — 把 ego lite 浏览器（ego-browser CLI）暴露为一组 MCP 工具。

零第三方依赖（仅 Python 标准库），通过 newline-delimited JSON-RPC 2.0 实现
MCP stdio 传输，与白泽（ARTEX）的 norma stdio 客户端完全兼容。

协议要点（与 norma/mcp Client 对齐，见 BaaRai/Norma v0.4.13 mcp/mcp.go）：
  - 传输：每行一个 JSON 消息（客户端用 bufio.Scanner 读，单行上限 8MB）。
  - initialize  -> 响应 {protocolVersion, capabilities, serverInfo}
  - notifications/initialized -> 不响应（客户端忽略 id==0 / 无 id 帧）
  - tools/list   -> 响应 {tools:[{name,description,inputSchema}]}
  - tools/call   -> 响应 {content:[{type:"text",text}], isError}
  - ping         -> 响应 {}
  客户端只认 id != 0 的响应，result 只取 content[].text 拼接。

ego-browser 说明（关键）：
  - 每次 `ego-browser nodejs` 都是新 Node 进程，但 TaskSpace / Page 标签跨调用
    持久（同 spaceId 可继续操作同一页面）；JavaScript 变量不持久。
  - Windows 下推荐写 .mjs 文件 + `ego-browser nodejs -e "await import('file:///...')"`，
    避免 shell 引号破坏（本服务器用临时 .mjs 文件，杜绝引号地狱）。
  - 本服务器在内存里记住每个空间，工具间通过 space_id + page_label 复用会话。

部署要求：
  - ego lite 已安装且 `ego-browser` 在 PATH；或设置环境变量 EGO_BROWSER_PATH。
  - 白泽以 SYSTEM 运行时，确保 SYSTEM 账户能访问 ego-browser（Program Files
    全局安装一般可读；若装在用户目录，需在 MCP 配置 env 里设 EGO_BROWSER_PATH
    为绝对路径，或让 MCP 进程以交互用户运行）。
  - 白泽流量捕获开启时若要路由 ego 走抓包代理，后续版本通过环境变量
    EGO_LITE_PROXY / EGO_LITE_CA_CERT 注入（见 README，本版先暴露原始能力）。

安全：
  - 这是渗透测试平台：ego_eval / ego_cdp / ego_fetch / ego_upload 能力很强，
    白泽 MCP 工具默认逐个征求用户批准（norma 的 AskUser 权限），不建议放进
    任何 alwaysAllow 白名单。
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

SERVER_NAME = "ego-lite"
VERSION = "1.0.0"
# norma 客户端 initialize 发的 protocolVersion；服务器声明同值即兼容。
PROTOCOL = "2024-11-05"
# 单次 ego-browser 调用的超时（秒）。goto 可能较慢，给足。
EGO_TIMEOUT = 120
# tools/call 文本结果上限（字节）。norma scanner 单行上限 8MB，留余量。
MAX_RESULT_BYTES = 6 * 1024 * 1024

# ---------------------------------------------------------------------------
# ego-browser 定位
# ---------------------------------------------------------------------------

_EGO_CACHE = None


def find_ego_browser():
    """解析 ego-browser 可执行路径。返回 str 或 None。"""
    global _EGO_CACHE
    if _EGO_CACHE:
        return _EGO_CACHE
    # 1) 显式环境变量
    env = os.environ.get("EGO_BROWSER_PATH")
    if env and Path(env).exists():
        _EGO_CACHE = env
        return _EGO_CACHE
    # 2) PATH
    which = shutil.which("ego-browser")
    if which:
        _EGO_CACHE = which
        return _EGO_CACHE
    # 3) 常见安装位置（Windows shim 与 Program Files 全局安装）
    candidates = [
        Path.home() / ".local/share/ego/active_version_dir/ego-browser",
        Path("C:/Program Files/Citro Labs/ego lite/Application"),
    ]
    for c in candidates:
        if c.is_file():
            _EGO_CACHE = str(c)
            return _EGO_CACHE
        if c.is_dir():
            try:
                vers = sorted(
                    (p for p in c.iterdir() if p.is_dir()),
                    key=lambda p: p.name,
                )
                for v in reversed(vers):
                    for name in ("ego-browser.exe", "ego-browser"):
                        exe = v / name
                        if exe.exists():
                            _EGO_CACHE = str(exe)
                            return _EGO_CACHE
            except Exception:
                pass
    return None


# ---------------------------------------------------------------------------
# ego-browser 执行
# ---------------------------------------------------------------------------

class EgoError(RuntimeError):
    """ego-browser 执行失败（进程错误、脚本错误、结果缺失）。"""


# 连接类失败的标志（ego-browser CLI 内嵌 node runtime 连不上桌面 app 的
# ego_cli bootstrap 时会打印这些）。白泽 agent 应据此给出可操作的处置建议。
_CONN_FAIL_MARKERS = (
    "NodeRuntime disconnected",
    "ego_cli bootstrap",
    "Failed to connect to ego_cli bootstrap",
    "NodeRuntime",
)


def _conn_fail_advice():
    return (
        "\n\n连接失败诊断：ego-browser 连不上 ego lite 的 node runtime。"
        "按顺序排查：\n"
        "  1) ego lite 桌面 app 未运行或未初始化 —— 打开 ego lite，确认出现"
        "主窗口（标题含 ego）后再重试；必要时用 --startup-ego-browser-service"
        " 启动（browser service 模式）。\n"
        "  2) 从 agent 沙箱运行 —— ego-browser 无法从默认 agent 沙箱连接"
        " ego_cli bootstrap。请改用 Full Access 权限，或在真实桌面终端"
        "（脱离 agent 沙箱）运行，见 README「真实端到端验证」。\n"
        "  3) 首次运行未完成 onboarding —— 在 ego lite 窗口内完成首次引导后"
        " 重试。\n"
        "  4) 若在真实桌面终端仍失败 —— 完全退出 ego lite 后重新打开，"
        " 再执行 ego-browser skill 确认 CLI 正常。\n"
    )


def _run_ego_script(js_body):
    """写临时 .mjs 并调 `ego-browser nodejs`。返回 (exit_code, stdout, stderr)。"""
    ego = find_ego_browser()
    if not ego:
        raise EgoError(
            "找不到 ego-browser：请安装 ego lite，或设置环境变量 EGO_BROWSER_PATH"
            "（白泽以 SYSTEM 运行时尤其需要绝对路径）。"
        )
    # 一次性生成完整脚本：import 入口 + 主体
    script = js_body
    work = Path(tempfile.gettempdir()) / f"ego_lite_{uuid.uuid4().hex}.mjs"
    try:
        work.write_text(script, encoding="utf-8")
        # file:// URL：正斜杠
        url = work.resolve().as_uri()
        entry = "await import('{}')".format(url)
        cmd = [ego, "nodejs", "-e", entry]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=EGO_TIMEOUT,
                encoding="utf-8",
                errors="replace",
            )
        except subprocess.TimeoutExpired:
            raise EgoError("ego-browser 调用超时（{}s）".format(EGO_TIMEOUT))
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    finally:
        try:
            work.unlink()
        except Exception:
            pass


_JSON_LINE_RE = re.compile(r"\{.*\}", re.DOTALL)


def _extract_json(stdout):
    """取 stdout 里最后一个完整 JSON 对象（工具统一用 console.log(JSON.stringify())）。"""
    # 逐行逆序找 json 行
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if not line:
            continue
        try:
            return json.loads(line)
        except Exception:
            continue
    return None


def ego_call(js_body, want_data=True):
    """执行一段 JS 主体，返回其 console.log 的 JSON data（dict）。

    js_body 是完整的 JS 源（已含 console.log(JSON.stringify(...))）。
    出错抛 EgoError，信息含 ego-browser 的 stderr/stdout 尾部。
    """
    code, out, err = _run_ego_script(js_body)
    if code != 0:
        combined = "{}\n{}".format(err or "", out or "")
        if any(m in combined for m in _CONN_FAIL_MARKERS):
            tail = (err or "").strip()[-400:]
            raise EgoError(
                "ego-browser 连接 node runtime 失败（退出码 {}）\n"
                "CLI 输出：{}\n{}".format(code, tail, _conn_fail_advice())
            )
        tail = (err or "").strip()[-1500:]
        raise EgoError("ego-browser 退出码 {}\n{}".format(code, tail or out[-1500:]))
    payload = _extract_json(out)
    if payload is None:
        raise EgoError("ego-browser 未返回可解析的 JSON 结果\nstdout: {}".format(out[-800:]))
    if payload.get("ok") is False:
        raise EgoError(str(payload.get("error", "未知 ego 错误")))
    if want_data:
        return payload.get("data")
    return payload


# ---------------------------------------------------------------------------
# JS 脚本构造辅助：把 Python 值安全注入 JS 字面量（JSON 是 JS 子集，
# ensure_ascii 转义所有非 ASCII，杜绝注入 / 破坏）。
# ---------------------------------------------------------------------------

def js(v):
    return json.dumps(v, ensure_ascii=True)


# 每个脚本开头都要恢复空间的公共前缀。space_id 为 None 时新建（仅 open 用）。
def _space_prefix(space_id=None, space_name="ego-lite"):
    if space_id is None:
        return (
            "const task = await taskSpace({});\n".format(js(space_name))
        )
    return (
        "const _entry = (await listTaskSpaces()).find(s => s.id === {});\n"
        "if (!_entry) throw new Error('space not found: ' + {});\n"
        "const task = _entry.ownership === 'user' ? await claimTaskSpace({})\n"
        "  : _entry.ownership === 'agentDelegatedToUser' ? await takeOverTaskSpace({})\n"
        "  : await taskSpace({});\n".format(
            js(space_id), js(space_id), js(space_id), js(space_id), js(space_id)
        )
    )


def _page_ref(prefix, label=None):
    """在空间前缀后取页面的公共段。label 为 None 时取第一个 managed Page。"""
    if label is None:
        return (
            prefix
            + "const page = (await task.pages())[0] ?? "
            + "(await task.adopt((await task.tabs())[0].page));\n"
        )
    return prefix + "const page = task.page({});\n".format(js(label))


# ---------------------------------------------------------------------------
# MCP 协议：JSON-RPC 2.0 over stdio
# ---------------------------------------------------------------------------

class MCPTool:
    def __init__(self, name, description, params, handler):
        self.name = name
        self.description = description
        self.params = params  # list of (field, type, desc, required)
        self.handler = handler

    def input_schema(self):
        props = {}
        required = []
        for field, ftype, desc, req in self.params:
            props[field] = {"type": ftype, "description": desc}
            if req:
                required.append(field)
        schema = {"type": "object", "properties": props}
        if required:
            schema["required"] = required
        return schema


def _tool(name, description, params, fn):
    return MCPTool(name, description, params, fn)


# ---------------------------------------------------------------------------
# 工具实现（每个返回一个 JSON-serializable 的 data）
# ---------------------------------------------------------------------------

def _arg(args, name, default=None):
    return args.get(name, default) if isinstance(args, dict) else default


def t_space_open(args):
    name = _arg(args, "name", "ego-lite")
    url = _arg(args, "url")
    body = (
        "const task = await taskSpace({});\n".format(js(name))
        + "let page = (await task.pages())[0];\n"
        "if (!page) page = await task.newPage();\n"
    )
    if url:
        body += "await page.goto({});\n".format(js(url))
    body += (
        "console.log(JSON.stringify({ok:true,data:{spaceId:task.spaceId,"
        "name:task.name,page:page.label,url:await page.url()}}));\n"
    )
    return ego_call(body)


def t_spaces(args):
    body = (
        "const spaces = await listTaskSpaces();\n"
        "console.log(JSON.stringify({ok:true,data:spaces.map(s=>({id:s.id,name:s.name,"
        "ownership:s.ownership}))}));\n"
    )
    return ego_call(body)


def t_space_close(args):
    sid = _arg(args, "space_id")
    keep = _arg(args, "keep_pages", [])
    body = (
        "const task = await taskSpace({});\n".format(js(sid))
        + "await task.finish({{keep:{}}});\n".format(js(keep if isinstance(keep, list) else [keep]))
        + "console.log(JSON.stringify({ok:true,data:{closed:true}}));\n"
    )
    return ego_call(body)


def t_pages(args):
    sid = _arg(args, "space_id")
    body = (
        _space_prefix(sid)
        + "const tabs = await task.tabs();\n"
        "console.log(JSON.stringify({ok:true,data:tabs.map(t=>({label:t.label||null,"
        "targetId:t.targetId,title:t.title||'',url:t.url||'',active:t.active,"
        "openedBy:t.openedBy}))}));\n"
    )
    return ego_call(body)


def t_navigate(args):
    sid = _arg(args, "space_id")
    url = _arg(args, "url")
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.goto({});\n".format(js(url))
        + "console.log(JSON.stringify({ok:true,data:{url:await page.url(),"
        "title:await page.title()}}));\n"
    )
    return ego_call(body)


def t_snapshot(args):
    sid = _arg(args, "space_id")
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "const snap = await page.snapshot();\n"
        "console.log(JSON.stringify({ok:true,data:{url:await page.url(),"
        "snapshot:snap}}));\n"
    )
    data = ego_call(body)
    # 保底：快照过大时截断（norma 单行 8MB 上限）
    if isinstance(data, dict) and isinstance(data.get("snapshot"), str):
        if len(data["snapshot"]) > MAX_RESULT_BYTES:
            data["snapshot"] = data["snapshot"][:MAX_RESULT_BYTES]
            data["truncated"] = True
    return data


def t_screenshot(args):
    sid = _arg(args, "space_id")
    label = _arg(args, "page_label")
    save_path = _arg(args, "save_path")
    if not save_path:
        raise EgoError("ego_screenshot 需要 save_path（避免 base64 超过 MCP 单行上限）")
    # 注意：不能把含 JS 花括号的字面量与带 .format() 的字面量相邻拼接（Python
    # 会先合并相邻字面量再 format，导致 KeyError）。故 saved 用显式字符串拼接，
    # 完全避开 str.format 的花括号解析。
    suffix = "saved:" + js(save_path) + "}}));\n"
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.screenshot({{path:{}}});\n".format(js(save_path))
        + "console.log(JSON.stringify({ok:true,data:{url:await page.url(),"
        + suffix
    )
    return ego_call(body)


def t_info(args):
    sid = _arg(args, "space_id")
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "console.log(JSON.stringify({ok:true,data:{url:await page.url(),"
        "title:await page.title(),info:await page.info()}}));\n"
    )
    return ego_call(body)


def t_click(args):
    sid = _arg(args, "space_id")
    sel = _arg(args, "selector")
    label = _arg(args, "page_label")
    action = _arg(args, "action_label", "click")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.click({}, {{label:{}}});\n".format(js(sel), js(action))
        + "console.log(JSON.stringify({ok:true,data:{clicked:true}}));\n"
    )
    return ego_call(body)


def t_fill(args):
    sid = _arg(args, "space_id")
    sel = _arg(args, "selector")
    val = _arg(args, "value", "")
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.fill({}, {});\n".format(js(sel), js(val))
        + "console.log(JSON.stringify({ok:true,data:{filled:true}}));\n"
    )
    return ego_call(body)


def t_type(args):
    sid = _arg(args, "space_id")
    sel = _arg(args, "selector")
    text = _arg(args, "text", "")
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.type({}, {});\n".format(js(sel), js(text))
        + "console.log(JSON.stringify({ok:true,data:{typed:true}}));\n"
    )
    return ego_call(body)


def t_press(args):
    sid = _arg(args, "space_id")
    key = _arg(args, "key")
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.press({});\n".format(js(key))
        + "console.log(JSON.stringify({ok:true,data:{pressed:true}}));\n"
    )
    return ego_call(body)


def t_hover(args):
    sid = _arg(args, "space_id")
    sel = _arg(args, "selector")
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.hover({}, {{label:'hover'}});\n".format(js(sel))
        + "console.log(JSON.stringify({ok:true,data:{hovered:true}}));\n"
    )
    return ego_call(body)


def t_select(args):
    sid = _arg(args, "space_id")
    sel = _arg(args, "selector")
    val = _arg(args, "value")
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.selectOption({}, {});\n".format(js(sel), js(val))
        + "console.log(JSON.stringify({ok:true,data:{selected:true}}));\n"
    )
    return ego_call(body)


def t_upload(args):
    sid = _arg(args, "space_id")
    sel = _arg(args, "selector")
    paths = _arg(args, "file_paths", [])
    label = _arg(args, "page_label")
    if not isinstance(paths, list):
        paths = [paths]
    body = (
        _page_ref(_space_prefix(sid), label)
        + "await page.setInputFiles({}, {});\n".format(js(sel), js(paths))
        + "console.log(JSON.stringify({ok:true,data:{uploaded:true}}));\n"
    )
    return ego_call(body)


def t_wait(args):
    sid = _arg(args, "space_id")
    kind = _arg(args, "kind", "selector")
    target = _arg(args, "target")
    label = _arg(args, "page_label")
    timeout = _arg(args, "timeout_ms", 10000)
    body = _page_ref(_space_prefix(sid), label)
    if kind == "selector":
        body += "await page.waitForSelector({}, {{timeout:{}}});\n".format(js(target), js(timeout))
    elif kind == "url":
        body += "await page.waitForURL({}, {{timeout:{}}});\n".format(js(target), js(timeout))
    elif kind == "load":
        body += "await page.waitForLoadState({}, {{timeout:{}}});\n".format(js(target or "load"), js(timeout))
    elif kind == "timeout":
        body += "await page.waitForTimeout({});\n".format(js(target or timeout))
    elif kind == "function":
        body += "await page.waitForFunction({}, undefined, {{timeout:{}}});\n".format(js(target), js(timeout))
    else:
        raise EgoError("unknown wait kind: " + str(kind))
    body += "console.log(JSON.stringify({ok:true,data:{waited:true}}));\n"
    return ego_call(body)


def t_eval(args):
    sid = _arg(args, "space_id")
    expression = _arg(args, "expression")
    label = _arg(args, "page_label")
    argument = _arg(args, "argument")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "const _res = await page.evaluate({}, {});\n".format(js(expression), js(argument))
        + "console.log(JSON.stringify({ok:true,data:_res}));\n"
    )
    return ego_call(body)


def t_fetch(args):
    sid = _arg(args, "space_id")
    url = _arg(args, "url")
    method = _arg(args, "method", "GET")
    headers = _arg(args, "headers", {})
    body = _arg(args, "body")
    save_as = _arg(args, "save_as")
    label = _arg(args, "page_label")
    prefix = _page_ref(_space_prefix(sid), label)
    opts = {"method": method}
    if headers:
        opts["headers"] = headers
    if body is not None:
        opts["body"] = body
    if save_as:
        opts["saveAs"] = save_as
    body_js = (
        prefix
        + "const _resp = await page.fetch({}, {});\n".format(js(url), js(opts))
        + "console.log(JSON.stringify({ok:true,data:{status:_resp.status,"
        "statusText:_resp.statusText,url:_resp.url,headers:_resp.headers,"
        "body:(_resp.body||'').slice(0,200000)}}));\n"
    )
    return ego_call(body_js)


def t_download(args):
    sid = _arg(args, "space_id")
    click_selector = _arg(args, "click_selector")
    save_path = _arg(args, "save_path")
    wait_selector = _arg(args, "wait_selector")
    label = _arg(args, "page_label")
    if not save_path:
        raise EgoError("ego_download 需要 save_path")
    body = _page_ref(_space_prefix(sid), label)
    body += "const _dl = page.waitForEvent('download', {timeout:30000});\n"
    if wait_selector:
        body += "const _wr = page.waitForSelector({}, {{timeout:30000}});\n".format(js(wait_selector))
    body += "await page.click({});\n".format(js(click_selector))
    body += "const download = await _dl;\n"
    body += "await download.saveAs({});\n".format(js(save_path))
    # saved 用显式字符串拼接，避开 str.format 的花括号解析与相邻字面量合并坑
    suffix = ("suggestedFilename:download.suggestedFilename(),"
              "saved:" + js(save_path) + "}}));\n")
    body += "console.log(JSON.stringify({ok:true,data:{url:download.url()," + suffix
    return ego_call(body)


def t_cdp(args):
    sid = _arg(args, "space_id")
    method = _arg(args, "method")
    params = _arg(args, "params", {})
    label = _arg(args, "page_label")
    body = (
        _page_ref(_space_prefix(sid), label)
        + "const _cdp = await page.cdp({}, {});\n".format(js(method), js(params))
        + "console.log(JSON.stringify({ok:true,data:_cdp}));\n"
    )
    return ego_call(body)


def t_handoff(args):
    sid = _arg(args, "space_id")
    body = (
        _space_prefix(sid)
        + "await task.handOff();\n"
        "console.log(JSON.stringify({ok:true,data:{handedOff:true}}));\n"
    )
    return ego_call(body)


def t_new_page(args):
    sid = _arg(args, "space_id")
    url = _arg(args, "url")
    body = (
        _space_prefix(sid)
        + "const page = await task.newPage();\n"
    )
    if url:
        body += "await page.goto({});\n".format(js(url))
    body += (
        "console.log(JSON.stringify({ok:true,data:{label:page.label,"
        "url:await page.url()}}));\n"
    )
    return ego_call(body)


def t_close_page(args):
    sid = _arg(args, "space_id")
    label = _arg(args, "page_label")
    body = (
        _space_prefix(sid)
        + "const page = task.page({});\n".format(js(label))
        + "await page.close();\n"
        "console.log(JSON.stringify({ok:true,data:{closed:true}}));\n"
    )
    return ego_call(body)


# ---------------------------------------------------------------------------
# 工具注册表
# ---------------------------------------------------------------------------

def build_tools():
    return [
        _tool("ego_space_open",
              "新建一个 ego lite 任务空间（一个目标/一次操作流程一个空间），可选打开 URL。返回 spaceId 与初始页面 label，后续工具用它定位会话。",
              [("name", "string", "空间名（建议：目标或任务描述）", False),
               ("url", "string", "初始导航 URL（可选）", False)],
              t_space_open),
        _tool("ego_spaces",
              "列出所有 ego lite 任务空间（id/name/ownership）。用于找回或排查已有会话。",
              [], t_spaces),
        _tool("ego_space_close",
              "收尾一个空间（关闭其页面）。keep_pages 传页面 label 列表则保留这些页面给用户。",
              [("space_id", "integer", "任务空间 id", True),
               ("keep_pages", "array", "保留的页面 label 列表（默认空=全关）", False)],
              t_space_close),
        _tool("ego_pages",
              "列出空间内的所有页面/标签（label/url/title/active/openedBy）。",
              [("space_id", "integer", "任务空间 id", True)], t_pages),
        _tool("ego_navigate",
              "在指定页面导航到 URL。返回实际 URL 与标题。",
              [("space_id", "integer", "任务空间 id", True),
               ("url", "string", "目标 URL", True),
               ("page_label", "string", "页面 label（默认第一个管理页）", False)],
              t_navigate),
        _tool("ego_snapshot",
              "取页面语义快照（可访问性树/文本/选择器），是决定下一步动作的依据。可能被截断（>6MB 时标记 truncated）。",
              [("space_id", "integer", "任务空间 id", True),
               ("page_label", "string", "页面 label", False)],
              t_snapshot),
        _tool("ego_screenshot",
              "截图并保存到绝对路径 save_path（返回路径而非 base64，避免超 MCP 单行上限）。",
              [("space_id", "integer", "任务空间 id", True),
               ("save_path", "string", "绝对路径（如 D:/artex-workspace/xxx.png）", True),
               ("page_label", "string", "页面 label", False)],
              t_screenshot),
        _tool("ego_info",
              "取页面 url/title/info（轻量状态，比快照便宜）。",
              [("space_id", "integer", "任务空间 id", True),
               ("page_label", "string", "页面 label", False)],
              t_info),
        _tool("ego_click",
              "点击 selector 命中的元素。action_label 供 agent 游标旁显示动作描述（3-6 词）。",
              [("space_id", "integer", "任务空间 id", True),
               ("selector", "string", "CSS 选择器", True),
               ("page_label", "string", "页面 label", False),
               ("action_label", "string", "动作描述（3-6 词）", False)],
              t_click),
        _tool("ego_fill",
              "在 selector 输入框填入 value。",
              [("space_id", "integer", "任务空间 id", True),
               ("selector", "string", "CSS 选择器", True),
               ("value", "string", "填入的值", True),
               ("page_label", "string", "页面 label", False)],
              t_fill),
        _tool("ego_type",
              "在 selector 上逐键输入 text（键盘模拟，用于需要逐字输入的场合）。",
              [("space_id", "integer", "任务空间 id", True),
               ("selector", "string", "CSS 选择器", True),
               ("text", "string", "输入文本", True),
               ("page_label", "string", "页面 label", False)],
              t_type),
        _tool("ego_press",
              "在页面焦点上按键（如 Enter、Tab、Escape）。",
              [("space_id", "integer", "任务空间 id", True),
               ("key", "string", "按键名（Enter/Escape/Tab…）", True),
               ("page_label", "string", "页面 label", False)],
              t_press),
        _tool("ego_hover",
              "悬停到 selector。",
              [("space_id", "integer", "任务空间 id", True),
               ("selector", "string", "CSS 选择器", True),
               ("page_label", "string", "页面 label", False)],
              t_hover),
        _tool("ego_select",
              "在 <select> 上选择值。",
              [("space_id", "integer", "任务空间 id", True),
               ("selector", "string", "CSS 选择器", True),
               ("value", "string", "选项值", True),
               ("page_label", "string", "页面 label", False)],
              t_select),
        _tool("ego_upload",
              "给文件输入框设置文件（绝对路径列表）。",
              [("space_id", "integer", "任务空间 id", True),
               ("selector", "string", "文件输入选择器", True),
               ("file_paths", "array", "绝对路径列表", True),
               ("page_label", "string", "页面 label", False)],
              t_upload),
        _tool("ego_wait",
              "等待条件：kind=selector/url/load/timeout/function。target 为选择器或 URL 或等待毫秒数。",
              [("space_id", "integer", "任务空间 id", True),
               ("kind", "string", "等待类型", True),
               ("target", "string", "选择器/URL/毫秒（视 kind）", True),
               ("page_label", "string", "页面 label", False),
               ("timeout_ms", "integer", "超时毫秒（默认 10000）", False)],
              t_wait),
        _tool("ego_eval",
              "在页面上下文执行 JS 表达式（power 工具：可读 window/document、发任意请求）。expression 为函数体字符串，argument 为传入的 JSON 参数。能力很强，白泽应逐个征求批准。",
              [("space_id", "integer", "任务空间 id", True),
               ("expression", "string", "页面内执行的 JS（函数体，如 () => document.title）", True),
               ("page_label", "string", "页面 label", False),
               ("argument", "any", "传给表达式的 JSON 参数（可选）", False)],
              t_eval),
        _tool("ego_fetch",
              "用页面的 fetch（带该页面 cookie/session/service worker）发请求。用于已登录上下文内的接口调用。可 save_as 存二进制。",
              [("space_id", "integer", "任务空间 id", True),
               ("url", "string", "请求 URL", True),
               ("method", "string", "HTTP 方法（默认 GET）", False),
               ("headers", "object", "请求头", False),
               ("body", "string", "请求体", False),
               ("save_as", "string", "保存二进制的绝对路径（可选）", False),
               ("page_label", "string", "页面 label", False)],
              t_fetch),
        _tool("ego_download",
              "触发并保存浏览器下载：先 click click_selector，等下载事件，saveAs 到 save_path。可先等 wait_selector 出现。",
              [("space_id", "integer", "任务空间 id", True),
               ("click_selector", "string", "触发下载的点击目标", True),
               ("save_path", "string", "保存绝对路径", True),
               ("wait_selector", "string", "下载前等待的选择器（可选）", False),
               ("page_label", "string", "页面 label", False)],
              t_download),
        _tool("ego_cdp",
              "对页面发原始 CDP 命令（Runtime/DOM/Network/Input 等）。低层通道，用于诊断或未封装操作。",
              [("space_id", "integer", "任务空间 id", True),
               ("method", "string", "CDP 方法名", True),
               ("params", "object", "CDP 参数", False),
               ("page_label", "string", "页面 label", False)],
              t_cdp),
        _tool("ego_handoff",
              "把空间交还给用户（遇到登录/CAPTCHA/2FA/人工验证时用）。交回后 agent 不应再操作，等用户确认后可用 ego_space_open 以 id 接管。",
              [("space_id", "integer", "任务空间 id", True)], t_handoff),
        _tool("ego_new_page",
              "在空间内新开一个页面（label 自动分配），可选导航 URL。",
              [("space_id", "integer", "任务空间 id", True),
               ("url", "string", "初始 URL（可选）", False)],
              t_new_page),
        _tool("ego_close_page",
              "关闭空间内指定页面。",
              [("space_id", "integer", "任务空间 id", True),
               ("page_label", "string", "页面 label", True)],
              t_close_page),
    ]


# ---------------------------------------------------------------------------
# JSON-RPC 分发
# ---------------------------------------------------------------------------

_TOOLS = None


def tools():
    global _TOOLS
    if _TOOLS is None:
        _TOOLS = {t.name: t for t in build_tools()}
    return _TOOLS


def _response(msg_id, result=None, error=None):
    resp = {"jsonrpc": "2.0"}
    if msg_id is not None:
        resp["id"] = msg_id
    if error is not None:
        resp["error"] = error
    else:
        resp["result"] = result
    return resp


def _write(obj):
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def handle_message(line):
    """处理一行 JSON-RPC 输入，返回要写回的消息（或 None）。"""
    try:
        msg = json.loads(line)
    except Exception:
        # 解析失败：返回 -32700（无 id 时客户端会忽略）
        return _response(None, error={"code": -32700, "message": "parse error"})

    msg_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params") or {}

    if method == "initialize":
        return _response(msg_id, result={
            "protocolVersion": PROTOCOL,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": VERSION},
        })
    if method in ("notifications/initialized", "initialized"):
        return None  # notification，不响应
    if method == "ping":
        return _response(msg_id, result={})
    if method == "tools/list":
        return _response(msg_id, result={
            "tools": [
                {"name": t.name, "description": t.description, "inputSchema": t.input_schema()}
                for t in tools().values()
            ]
        })
    if method == "tools/call":
        name = (params or {}).get("name")
        args = (params or {}).get("arguments") or {}
        t = tools().get(name)
        if not t:
            return _response(msg_id, result={
                "content": [{"type": "text", "text": "未知工具: " + str(name)}],
                "isError": True,
            })
        try:
            data = t.handler(args)
            text = json.dumps(data, ensure_ascii=False)
            # 保底：超长截断（norma 单行 8MB 上限）
            if len(text.encode("utf-8", "replace")) > MAX_RESULT_BYTES:
                text = text[:MAX_RESULT_BYTES] + "...[truncated]"
            return _response(msg_id, result={
                "content": [{"type": "text", "text": text}],
                "isError": False,
            })
        except EgoError as e:
            return _response(msg_id, result={
                "content": [{"type": "text", "text": "ego-lite: " + str(e)}],
                "isError": True,
            })
        except Exception as e:
            return _response(msg_id, result={
                "content": [{"type": "text", "text": "ego-lite 内部错误: {!r}".format(e)}],
                "isError": True,
            })
    if method in ("shutdown", "exit"):
        return _response(msg_id, result=None)
    return _response(msg_id, error={"code": -32601, "message": "method not found: " + str(method)})


def main():
    # stdin 逐行读（newline-delimited JSON）
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = handle_message(line)
        if resp is not None:
            _write(resp)
    # EOF：正常退出
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
