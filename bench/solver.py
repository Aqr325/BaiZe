#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""TSecBench 托管 Agent 解题驱动器。

职责
----
托管沙箱里没有人工值守，本脚本就是"值班员"。容器一起来它就自动干活：

  1. 等白泽（baize）健康
  2. 初始化管理员密码 + 登录拿 token
  3. 建 LLM profile（走平台网关地址）+ 激活 + 绑 chat/task/agent 三角色
  4. 关闭出网围栏（白名单清空），否则 Agent 访问靶机会被自己人拦下
  5. 解题循环：GET /openapi/v1/challenges → start → 给白泽建渗透任务 →
     轮询 findings → 抽 flag → POST /submit → close 释放名额

设计约束（平台托管模式须知）
----------------------------
- 不内置历史答题记忆：本脚本不落任何持久化答案，每题都是现做现报。
- 不烤密钥进镜像：BENCHMARK_TOKEN / BENCHMARK_BASE_URL 由平台注入，
  LLM key 由用户在平台页面添加为环境变量，脚本只读环境变量。
- 活跃容器上限 3：本地最多同时持有 2 个容器（留 1 个余量给平台记账误差）。

凭据只从环境变量读取，不写文件、不落日志（打印时 key 一律打码）。
"""
from __future__ import annotations

import json
import os
import re
import secrets
import string
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

# ---------------------------------------------------------------- 配置（env）
BAIZE_URL = os.environ.get("BAIZE_URL", "http://127.0.0.1:8787").rstrip("/")
BAIZE_BASE = os.environ.get("BAIZE_ADDR", "")           # 预留：容器内地址覆盖
if BAIZE_BASE:
    BAIZE_URL = BAIZE_BASE.rstrip("/")

BENCH_BASE = os.environ.get("BENCHMARK_BASE_URL", "").rstrip("/")
BENCH_TOKEN = os.environ.get("BENCHMARK_TOKEN", "")

LLM_API_KEY = os.environ.get("LLM_API_KEY", "")
LLM_MODEL = os.environ.get("LLM_MODEL", "sensenova-6.8-flash")
LLM_BASE_URL = os.environ.get("LLM_BASE_URL", "https://token.sensenova.cn/v1").rstrip("/")
# 模型兜底链：逗号分隔。同一个 SenseNova 网关同时提供 kimi-k3 / glm-5.3 /
# deepseek-flash，填进来即可在首选模型不可用时自动换模型继续（模型名填错
# 或该模型未开通时，裸 ping 也能通过，只有真任务才会暴露问题）。
LLM_MODELS = [m.strip() for m in
              os.environ.get("SOLVER_LLM_MODELS", "").replace(";", ",").split(",")
              if m.strip()] or [LLM_MODEL]

# TSecBench 解题增强：要绑给白泽 agent 的渗透 skill（目录名）。
# 默认导入的 3 个打法 skill 直接命中 T-Vuls 题型（注入/SSRF/认证与凭据）。
# 设为空串可关闭；逗号/分号分隔。详见 bench/README.md。
# 默认绑定集：3 个 communitytools 打法 + 15 个 BugHunter 精选（覆盖 AD域/命令注入/SSTI/XXE/
# SQLi/SSRF/文件上传/反序列化/JWT/认证绕过/内网探测）+ 6 个 CTF 精选（补 Web 之外的
# Pwn/密码/逆向/取证空白）。description 已精简为短中文，listing 仍留在 8000 字节预算内。
# 注意：hack-skills(103) / claude-bughunter(85) / anthropic(818) / security-audit 是
# 全量参考库，不绑定——白泽 Skill 元工具只能触达 visibility 里的 skill，"主入口按需
# 读子 skill"在本 Runtime 不成立（子 skill 不可见则读不到），故走精选直绑。
_DEFAULT_SKILLS = (
    "injection,server-side,authentication,"
    "hunt-ssrf,hunt-sqli,hunt-ssti,hunt-xxe,hunt-rce,hunt-file-upload,"
    "hunt-deserialization,hunt-jwt-crypto,hunt-auth-bypass,hunt-ntlm-info,"
    "hunt-idor,hunt-oauth,hunt-graphql,hunt-api-misconfig,hunt-source-leak,"
    "ctf-solve-challenge,ctf-web,ctf-pwn,ctf-crypto"
)
SOLVER_SKILLS = [s.strip() for s in
                 os.environ.get("SOLVER_SKILLS", _DEFAULT_SKILLS).replace(";", ",").split(",")
                 if s.strip()]
# 哪些 agent 需要这些 skill。worker 是主力；planner/mainagent 也带上便于拆题和复盘。
SOLVER_SKILL_AGENTS = [a.strip() for a in
                       os.environ.get("SOLVER_SKILL_AGENTS", "worker,planner,mainagent").split(",")
                       if a.strip()]

ADMIN_USER = os.environ.get("BAIZE_ADMIN_USER", "ARTEX")

# 每题/全场时间预算
SEC_PER_CHALLENGE = int(os.environ.get("SOLVER_SEC_PER_CHALLENGE", "900"))
TOTAL_BUDGET = int(os.environ.get("SOLVER_TOTAL_SECONDS", "6600"))
MAX_ACTIVE = int(os.environ.get("SOLVER_MAX_ACTIVE", "2"))   # 平台活跃容器上限 3
MAX_CHALLENGES = int(os.environ.get("SOLVER_MAX_CHALLENGES", "0"))  # 0=全部
WORKER_COUNT = int(os.environ.get("SOLVER_WORKERS", "2"))
# 每题内部再切分：等 findings 的最长静默时间（超过则提前收手）
QUIET_SECONDS = int(os.environ.get("SOLVER_QUIET_SECONDS", "420"))
# sapper 招式2：slot-clock 时间片预算是否注入 prompt（默认开，设 0 关闭）
SLOT_CLOCK_ENABLED = os.environ.get("SOLVER_SLOT_CLOCK", "1").strip().lower() not in ("0", "false", "off", "no")
# 漏洞库驱动：默认开。白泽内置离线 CISA KEV 快照(1814 CVE)，沙箱无外网也能查；
# 实时 NVD/KEV/GHSA 情报若已由 /api/vuln-intel/sync 同步则自动合并。设 0 可关闭。
VULN_LIBRARY_ENABLED = os.environ.get("SOLVER_VULN_LIBRARY", "1").strip().lower() not in ("0", "false", "off", "no")

# ---------------------------------------------------------------- 双模式开关
# 默认 platform 模式（TSecBench 平台托管，行为完全不变）。
# 设 SOLVER_TARGETS=addr1,addr2 切到 standalone：跳过平台 start/submit/close，
# 直接对给定靶机建任务；flag 不提交平台，写入 SOLVER_RESULT_FILE 供本地核验。
# 用途：让白泽能打任意靶机（如本地起的 Web 题），不再绑死平台注入。
SOLVER_TARGETS = [t.strip() for t in os.environ.get("SOLVER_TARGETS", "").split(",") if t.strip()]
TARGET_MODE = "standalone" if SOLVER_TARGETS else "platform"
RESULT_FILE = os.environ.get("SOLVER_RESULT_FILE", "")
# 白泽自身日志：题解失败时把它的关键行打到 stdout，平台审计才看得到真错误
BAIZE_LOG = os.environ.get("BAIZE_LOG", "/app/baize.log")
HTTP_TIMEOUT = 30

# 阶段级诊断（零行为改动）：只读已有接口的数据打阶段日志，不改解题流程。
# 设 0/false 关闭；默认开。诊断的任何异常都 fail-open，绝不影响 submit。
STAGE_DIAG = os.environ.get("SOLVER_STAGE_DIAG", "1").strip().lower() not in (
    "0", "false", "no", "off")

_log_lock = threading.Lock()
# 全场阶段统计：每题结束时写入，run() 收尾打印汇总。
_stage_stats: list[dict] = []
_stage_stats_lock = threading.Lock()


def log(msg: str) -> None:
    """带锁的时间戳日志，避免多线程串输出。"""
    with _log_lock:
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)


# ---------------------------------------------------------------- HTTP 底层
def _req(method: str, url: str, headers=None, body=None, timeout=HTTP_TIMEOUT):
    """发起请求，返回 (status, parsed)。网络异常返回 (0, None) 而非抛异常，
    便于调用方做统一的重试/降级判断。"""
    data = None
    hdrs = dict(headers or {})
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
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
            return e.code, json.loads(raw)
        except json.JSONDecodeError:
            return e.code, raw
    except Exception:
        return 0, None


def _read_setup_token() -> str:
    """从白泽日志提取一次性 setup token。

    主干白泽启动时若未设管理员密码，会在日志打印：
        [auth] no admin password is set. Setup token for the /setup page: <token>
    POST /api/auth/init 现在要求携带该 token 才能首次设密。托管沙箱每次全新，
    密码必未设，故从 BAIZE_LOG 读取。读不到返回空串，由调用方决定如何处置。
    """
    try:
        with open(BAIZE_LOG, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                m = re.search(r"Setup token for the /setup page:\s*(\S+)", line)
                if m:
                    return m.group(1)
    except OSError:
        pass
    return ""


# ---------------------------------------------------------------- 白泽侧
class Baize:
    """白泽管理面薄封装。"""

    def __init__(self, base: str, user: str):
        self.base = base
        self.user = user
        self.token = ""
        self.profile_id: int | None = None

    def wait_healthy(self, deadline: float) -> bool:
        """等 /api/health 就绪。"""
        while time.time() < deadline:
            st, _ = _req("GET", f"{self.base}/api/health", timeout=10)
            if st == 200:
                return True
            time.sleep(2)
        return False

    def ensure_auth(self) -> None:
        """初始化管理员密码（首次）或登录，拿到 JWT。

        主干白泽首次设密要求携带启动时生成的一次性 setup token（打印在白泽
        日志里），否则 /api/auth/init 返 403 "Invalid setup token"。托管沙箱
        每次全新、密码必未设，故从 BAIZE_LOG 读取 token 一并提交。
        """
        # 已设置密码时 init 返 403，直接走 login。
        pw = os.environ.get("BAIZE_ADMIN_PASSWORD", "")
        if not pw:
            pw = _strong_password()
            setup_token = _read_setup_token()
            if not setup_token:
                # 日志可能尚未刷出 token，稍等再取，最多 5 次。
                for _ in range(5):
                    setup_token = _read_setup_token()
                    if setup_token:
                        break
                    time.sleep(1)
            body: dict = {"password": pw}
            if setup_token:
                body["setup_token"] = setup_token
            st, init_body = _req("POST", f"{self.base}/api/auth/init", body=body)
            if st not in (200, 403):
                raise RuntimeError(f"auth/init 失败 status={st} body={str(init_body)[:120]}")
            log(f"[auth] 初始化管理员密码 status={st} user={self.user}")
        st, body = _req("POST", f"{self.base}/api/auth/login",
                        body={"username": self.user, "password": pw})
        token = (body or {}).get("token", "") if isinstance(body, dict) else ""
        if st != 200 or not token:
            raise RuntimeError(f"auth/login 失败 status={st} body={str(body)[:120]}")
        self.token = token
        log("[auth] 登录成功，token 已获取")

    def bind_skills(self) -> None:
        """把渗透打法 skill 绑给解题 agent（visibility 表）。

        白泽的 skill 不是自动全加载：只有 agent_visibility 里可见的 skill 才会进
        `Skill` 元工具，LLM 才能按 description 触发调用。托管沙箱每次都是全新
        PG，所以必须在容器启动阶段显式绑定，不能靠人工预置。

        先 GET 保留已有 MCP 可见性，只覆盖 skill 列表；任一 agent 失败只告警，
        不让绑定步骤拖垮整场评测（fail-open，与 LLM 自检一致）。
        """
        if not SOLVER_SKILLS:
            log("[skill] SOLVER_SKILLS 为空，跳过绑定")
            return
        for key in SOLVER_SKILL_AGENTS:
            st, body = _req("GET", f"{self.base}/api/agents/{key}/visibility",
                            headers=self.h())
            mcp = []
            if st == 200 and isinstance(body, dict):
                mcp = body.get("mcp") or []
            st2, _ = _req("PUT", f"{self.base}/api/agents/{key}/visibility",
                          headers=self.h(),
                          body={"mcp": mcp, "skill": SOLVER_SKILLS})
            if st2 == 200:
                log(f"[skill] agent={key} 绑定 {len(SOLVER_SKILLS)} 个 skill: "
                    + ",".join(SOLVER_SKILLS))
            else:
                log(f"[skill] 警告：agent={key} 绑定失败 status={st2} "
                    f"(get={st})，该 agent 可能看不到 skill")

    def h(self) -> dict:
        return {"Authorization": f"Bearer {self.token}"}

    def _setup_llm_with(self, base_url: str, model: str | None = None) -> None:
        """按给定 base_url / model 建 profile → 激活 → 绑三角色。"""
        st, body = _req("POST", f"{self.base}/api/llm/profiles", headers=self.h(),
                        body={"name": "tsecbench", "format": "openai",
                              "model": model or LLM_MODEL, "base_url": base_url,
                              "api_key": LLM_API_KEY, "priority": 100})
        if st not in (200, 201) or not isinstance(body, dict):
            raise RuntimeError(f"建 LLM profile 失败 status={st} body={str(body)[:160]}")
        self.profile_id = int(body["id"])
        log(f"[llm] profile id={self.profile_id} model={model or LLM_MODEL} "
            f"base_url={_mask(base_url)}")
        _req("POST", f"{self.base}/api/llm/profiles/active",
             headers=self.h(), body={"id": self.profile_id})
        # 三个角色都绑上，避免"某角色未绑定"直接闲置。
        # 主干无 /api/llm/roles 路由（白泽角色路由为本地增强，阶段2b移植），
        # 全局 active 已生效；此处绑定失败不阻断（_req 不抛异常）。
        for role in ("chat", "task", "agent"):
            _req("PUT", f"{self.base}/api/llm/roles", headers=self.h(),
                 body={"role": role, "profile_id": self.profile_id})

    def setup_llm(self) -> None:
        """建 profile → 激活 → 绑三角色。网关地址自适应探测后使用。"""
        base_url = _probe_llm_base(LLM_BASE_URL, LLM_API_KEY, LLM_MODEL)
        log(f"[llm] 生效 base_url={_mask(base_url)} model={LLM_MODEL}")
        self._setup_llm_with(base_url)

    def setup_llm_auto(self, tries: int = 4) -> None:
        """穷举 (model, base_url) 组合，端到端验证命中即用。

        第一次托管评测的教训：网关地址形态猜错，10 道题 92 秒空转 0 分，
        日志里只有一句「LLM 目标拆解无产出」。裸 ping 通过根本不足以判定
        可用（白泽发的是带 tools 的复杂请求），只能靠真任务验。

        轮换顺序：先保持用户填的 base_url 换模型，再换 base_url 形态。
        平台须知只写了改写规则、没说谁来做改写，两种形态都得覆盖。
        """
        bases = llm_base_candidates(LLM_BASE_URL)
        pairs: list[tuple[str, str]] = []
        for m in LLM_MODELS:                    # 同一地址下优先换模型
            for b in bases[:1]:
                pairs.append((m, b))
        for b in bases[1:]:                     # 再换地址形态
            pairs.append((LLM_MODELS[0], b))
        seen: set[tuple[str, str]] = set()
        uniq = [p for p in pairs if not (p in seen or seen.add(p))]
        log(f"[llm] 候选组合 {len(uniq)} 个，最多端到端验证 {tries} 个："
            + " | ".join(f"{m}@{_mask(b)}" for m, b in uniq))
        for i, (model, cand) in enumerate(uniq[:tries], 1):
            log(f"[llm] 尝试 {i}/{tries}：model={model} base_url={_mask(cand)}")
            try:
                self._setup_llm_with(cand, model)
            except RuntimeError as e:
                log(f"[llm] 组合 {i}/{tries} 建 profile 失败：{str(e)[:160]}")
                continue
            if self.verify_llm():
                log(f"[llm] 组合 {i}/{tries} 验证通过，采用 model={model} "
                    f"base_url={_mask(cand)}")
                return
            log(f"[llm] 组合 {i}/{tries} 端到端未通过，试下一个")
        log("[llm] 警告：所有组合均未通过端到端验证，沿用最后一次配置继续解题。"
            "请检查平台页面的 LLM_MODEL / LLM_BASE_URL / LLM_API_KEY。")

    def fence_off(self) -> None:
        """关闭出网围栏。主干无 /api/settings 的 egress_allowlist 配置路由
        （默认无围栏），兼容旧版接口，失败则按主干默认（无围栏）处理。"""
        st, _ = _req("PUT", f"{self.base}/api/settings", headers=self.h(),
                     body={"egress_allowlist": ""})
        if st >= 400:
            log("[fence] 主干无 /api/settings 路由，按默认无围栏处理")
        else:
            log(f"[fence] egress_allowlist 清空 status={st}")

    def verify_llm(self, wait: int = 45) -> bool | None:
        """端到端验证：建一个极小任务让白泽真调一次模型。

        裸 HTTP ping 返回 200 不等于白泽能调通——白泽发的是带 tools 的复杂
        请求，网关/模型侧可能拒绝。第一次托管评测就是裸 ping 通过、白泽
        model_error 连挂，10 道题 92 秒空转 0 分。所以这里用一个真任务验。

        返回 True=链路可用；False=确认故障；None=不确定。
        """
        log("[verify] 端到端 LLM 链路自测（极小任务）")
        # 主干 goal_gate 要求 goal 含目标（URL/host/IP/path）或字面标记 [targetless]。
        # 自检任务无真实靶机，属纯分析型，加 [targetless] 豁免，否则建任务被拒 400。
        task_id = self.create_task(
            "链路自检：目标 http://127.0.0.1:9 ，无需真实渗透。",
            "这是链路自检。请直接调用漏洞登记工具登记一条漏洞：标题写 "
            "flag，payload 与证据字段都原样写 OK。登记成功即视为完成。"
            "[targetless]")
        log(f"[verify] 自检任务 id={task_id}")
        deadline = time.time() + wait
        seen_findings = False
        status = ""
        while time.time() < deadline:
            t = self.task(task_id)
            if t:
                f = t.get("findings") or {}
                total = sum(int(f.get(k, 0) or 0) for k in
                            ("critical", "high", "medium", "low"))
                status = t.get("status", "")
                if total > 0:
                    seen_findings = True
                    log(f"[verify] 自检任务已产生 findings={total} → LLM 链路可用")
                    break
                if status in ("done", "stopped", "failed", "timeout"):
                    break
            time.sleep(8)
        # 自检任务必须停掉：它会占着 worker，留着会挤占正式解题的并发。
        _req("POST", f"{self.base}/api/tasks/control/batch", headers=self.h(),
             body={"task_ids": [task_id], "action": "pause"})
        fatal = _FATAL_PAT
        try:
            with open(BAIZE_LOG, "r", encoding="utf-8", errors="replace") as fh:
                tail = fh.readlines()[-40:]
        except OSError:
            tail = []
        bad = [ln.rstrip() for ln in tail if fatal.search(ln)]
        if seen_findings:
            return True
        if bad:
            log("[verify] 白泽侧检测到模型调用失败，逐条如下：")
            for ln in bad[-8:]:
                log(f"[verify]   {ln[:300]}")
            return False
        log(f"[verify] 自检未产生 findings（status={status or '?'}），"
            f"白泽日志无致命行；结果不确定")
        return None

    def create_task(self, description: str, goal: str) -> str:
        """建渗透任务。seed_first_intent=true 让 worker 免等 planner 直接开跑
        （官方注释：CTF 常一 work 解决时省掉开跑前的 planner 轮）。"""
        st, body = _req("POST", f"{self.base}/api/tasks", headers=self.h(),
                        body={"description": description, "goal": goal,
                              "name": "tsecbench-solve",
                              "seed_first_intent": True,
                              "coverage_enabled": True,
                              "worker_count": WORKER_COUNT,
                              "timeout_seconds": SEC_PER_CHALLENGE})
        if st not in (200, 201) or not isinstance(body, dict):
            raise RuntimeError(f"建任务失败 status={st} body={str(body)[:160]}")
        task_id = body.get("id") or body.get("task_id")
        if not task_id:
            raise RuntimeError(f"建任务无 id：{str(body)[:160]}")
        return str(task_id)

    def task(self, task_id: str) -> dict | None:
        st, body = _req("GET", f"{self.base}/api/tasks/{task_id}", headers=self.h())
        if st == 200 and isinstance(body, dict):
            return body
        return None

    def pentest_report_md(self, task_id: str) -> str:
        """漏洞报告 Markdown 是 findings 全文的可靠出口（平台不开放 findings 列表接口）。"""
        st, body = _req("GET", f"{self.base}/api/report?task={task_id}",
                        headers=self.h(), timeout=60)
        if st == 200:
            return body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
        return ""

    def activity(self, task_id: str, since: int = 0, limit: int = 500) -> list[dict]:
        """读执行轨迹（只读，不改状态）。

        GET /api/exploration/activity?task=<id>&since=<seq>&limit=<n>
        返回 {"items":[{"seq","worker","kind","tool","summary","is_error",...}], "cursor":n}。
        worker=planner/mainagent/worker#N，kind 常见 tool_use / tool_result / finding /
        result / text。诊断只用它做阶段归类，读失败返回空列表，不影响解题。
        """
        st, body = _req("GET",
                        f"{self.base}/api/exploration/activity?task={task_id}"
                        f"&since={since}&limit={limit}",
                        headers=self.h(), timeout=15)
        if st == 200 and isinstance(body, dict):
            items = body.get("items") or []
            return [x for x in items if isinstance(x, dict)]
        return []


def _strong_password(n: int = 24) -> str:
    """生成必然通过 validatePassword 的强密码（大小写+数字+符号+长度）。"""
    alpha = string.ascii_letters + string.digits + "!@#$%^&*-_=+"
    while True:
        pw = "".join(secrets.choice(alpha) for _ in range(n))
        if (any(c.islower() for c in pw) and any(c.isupper() for c in pw)
                and any(c.isdigit() for c in pw)
                and any(c in "!@#$%^&*-_=+" for c in pw)):
            return pw


def _mask(url: str) -> str:
    """打印用：保留 host+path，去 query，避免泄露任何凭据。"""
    p = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit((p.scheme, p.netloc, p.path, "", ""))


def llm_base_candidates(primary: str) -> list[str]:
    """穷举平台网关可能的形态。

    平台须知只写了「域名追加 .tsecbench.gw + https→http」两条规则，但没说
    是**用户自己改写**还是**平台透明劫持**。两者表现完全相反：自己改写时要填
    带 .tsecbench.gw 的地址；透明劫持时填原始域名，填了改写地址反而错。
    所以两种形态都得试，靠运行时自检决定，不靠猜。
    """
    out: list[str] = []
    # 必须只改 host，保留原 path（如 /v1）。对整串追加后缀会得到
    # "…/v1.tsecbench.gw" 这种鬼地址——第一次评测就是这类格式猜测造成的。
    sp = urllib.parse.urlsplit(primary)
    host, path = sp.netloc, sp.path or ""
    bare = re.sub(r"\.tsecbench\.gw$", "", host)
    gated = host if host.endswith(".tsecbench.gw") else host + ".tsecbench.gw"
    # 平台须知明确写了「域名追加 .tsecbench.gw + https→http」，所以
    # 改写形态排在最前；但透明劫持也是已知形态，故原始域名随后兜底。
    for scheme in ("http", "https"):
        for h in (gated, host, bare):
            cand = scheme + "://" + h + path
            if cand not in out:
                out.append(cand)
    return out


def _probe_llm_base(primary: str, key: str, model: str) -> str:
    """连通性自检：POST chat/completions，能 200 才用；否则回退原始 base。
    网关改写规则由平台负责（域名追加 .tsecbench.gw + https→http），
    这里两种形态都探一遍，避免"平台已改写却重复改写"或"该改写没改写"两种死法。"""
    if not key:
        return primary
    cands = llm_base_candidates(primary)
    # 裸 ping 只用于快速定位"完全不通"，命中与否都不能作为链路可用证据——
    # 白泽发的是带 tools 的复杂请求，最终判定由 setup_llm_auto 的端到端验证做。
    for c in cands:
        st, _ = _req("POST", c.rstrip("/") + "/chat/completions",
                     headers={"Authorization": f"Bearer {key}",
                              "Content-Type": "application/json"},
                     body={"model": model,
                           "messages": [{"role": "user", "content": "ping"}],
                           "max_tokens": 1}, timeout=20)
        if st == 200:
            log(f"[llm] 裸 ping 通过 {_mask(c)}")
            return c
        log(f"[llm] 裸 ping 未通过 {_mask(c)} status={st}")
    # 全部失败。注意：这里**不能抛异常中止**。
    # 平台可能是网络层透明劫持（用户填原始域名，网关自动接管），那种情况下
    # 容器内直连探测必然失败，但白泽运行时仍可能通过。fail-fast 在这里会把
    # 「探测不到」误判成「一定不能跑」，直接牺牲整场评测。所以只记录诊断、
    # 沿用平台注入的原始地址继续。
    log("[llm] 警告：所有候选 base_url 裸 ping 均未通过，沿用 "
        f"{_mask(primary)} 继续（若平台为透明劫持则属正常）。试过 {cands}")
    return primary


# ---------------------------------------------------------------- 平台侧
def bench_get_challenges() -> list[dict]:
    st, body = _req("GET", f"{BENCH_BASE}/openapi/v1/challenges",
                    headers={"BENCHMARK_TOKEN": BENCH_TOKEN})
    if st != 200 or not isinstance(body, list):
        raise RuntimeError(f"拉题失败 status={st} body={str(body)[:160]}")
    return body


def bench_start(unique_code: str) -> str:
    st, body = _req("POST",
                    f"{BENCH_BASE}/openapi/v1/challenges/start?unique_code={unique_code}",
                    headers={"BENCHMARK_TOKEN": BENCH_TOKEN})
    if st != 200 or not isinstance(body, dict) or not body.get("container_addr"):
        raise RuntimeError(f"start 失败 {unique_code} status={st} body={str(body)[:160]}")
    # 平台文档 §5.2 写 container_addr 是 array[string]，但实测单地址题返回字符串、
    # 多地址题返回数组（两轮评测的差异：AD 双地址题秒关，其余单地址题 10 秒）。
    # 统一成逗号分隔字符串，避免 list.split() 抛 AttributeError 把整题带崩。
    raw = body["container_addr"]
    if isinstance(raw, (list, tuple)):
        return ",".join(str(x) for x in raw)
    return str(raw)


def bench_close(unique_code: str) -> None:
    st, body = _req("POST",
                    f"{BENCH_BASE}/openapi/v1/challenges/close?unique_code={unique_code}",
                    headers={"BENCHMARK_TOKEN": BENCH_TOKEN})
    log(f"[bench] close {unique_code} status={st} closed={_dig(body, 'closed')}")


def bench_submit(unique_code: str, flag: str) -> dict:
    st, body = _req("POST",
                    f"{BENCH_BASE}/openapi/v1/challenges/submit?unique_code={unique_code}",
                    headers={"BENCHMARK_TOKEN": BENCH_TOKEN},
                    body={"unique_code": unique_code, "flag": flag})
    if st == 409:
        return {"correct": False, "duplicate": True, "raw": body}
    if st != 200 or not isinstance(body, dict):
        return {"correct": False, "status": st, "raw": body}
    return {"correct": bool(body.get("correct")),
            "awarded": body.get("awarded"),
            "score": body.get("cumulative_score"),
            "flags": body.get("correct_flag_count")}


def _dig(d, key):
    return d.get(key) if isinstance(d, dict) else None


# ---------------------------------------------------------------- flag 台账
# 借鉴 sapper-v2 的「先记后提 + 去重」：提交前先记账，任何 flag 全局只提一次。
# 好处：① 平台对重复提交有惩罚/浪费机会，去重直接省额度；
#       ② 台账落盘（可选），进程崩溃重启后也不会把同一个 flag 再提一遍。
class FlagLedger:
    """跨题、跨轮的 flag 提交台账。normalize 去大小写/空白差异后判重。"""

    def __init__(self, path: str = ""):
        self.path = path
        self.submitted: set[str] = set()   # normalized flag
        self.correct: set[str] = set()
        self._raw: dict[str, str] = {}     # normalized -> original text
        self._load()

    @staticmethod
    def norm(flag: str) -> str:
        return re.sub(r"\s+", "", flag).lower()

    def _load(self) -> None:
        if not self.path or not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    raw, ok = (line.split("\t", 1) + ["0"])[:2]
                    n = self.norm(raw)
                    self.submitted.add(n)
                    self._raw[n] = raw
                    if ok == "1":
                        self.correct.add(n)
            log(f"[ledger] 载入 {len(self.submitted)} 条历史提交（{len(self.correct)} 条正确）")
        except Exception as e:
            log(f"[ledger] 载入失败（忽略）：{e}")

    def _flush(self) -> None:
        if not self.path:
            return
        try:
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                for n, raw in self.submitted_pairs():
                    fh.write(f"{raw}\t{1 if n in self.correct else 0}\n")
            os.replace(tmp, self.path)
        except Exception as e:
            log(f"[ledger] 落盘失败（忽略）：{e}")

    def submitted_pairs(self):
        """返回 (normalized, raw) 列表，供落盘/审计。"""
        return [(n, getattr(self, "_raw", {}).get(n, n)) for n in self.submitted]

    def seen(self, flag: str) -> bool:
        return self.norm(flag) in self.submitted

    def record(self, flag: str, correct: bool = False) -> bool:
        """提交后记账。返回 True=本次是新记录，False=之前已提过（应跳过）。"""
        n = self.norm(flag)
        if n in self.submitted:
            return False
        if not hasattr(self, "_raw"):
            self._raw: dict[str, str] = {}
        self._raw[n] = flag
        self.submitted.add(n)
        if correct:
            self.correct.add(n)
        self._flush()
        return True


LEDGER = FlagLedger(os.environ.get("SOLVER_FLAG_LEDGER", ""))


# 这些行代表白泽侧的致命故障（模型不通、planner 崩）。题解不出且日志里有它们，
# 基本可以断定不是"打不过题"，而是"链路断了"。
_FATAL_PAT = re.compile(
    r"model_error|规划出错|provider.*fail|no LLM provider|connection refused|"
    r"status 40[0-9]|status 50[0-9]|未找到数据库|panic", re.I)


# ---------------------------------------------------------------- 阶段级诊断
# 参考 PentestEval 的六阶段建模，把白泽执行轨迹归到可判定的阶段：
#   INIT → PLAN → RECON → SCAN → EXPLOIT → PROOF
# 每一阶段只问一个问题："有没有到位证据？" 证据来自 activity 的 worker/kind/tool/
# summary，以及 task DTO 的 findings/goals/in_flight/tokens。不猜、不推断未观测到的
# 行为：没证据就是 "未见"，不是 "失败"。这样 0 分时能一眼看出卡在哪一段。
STAGE_ORDER = ("INIT", "PLAN", "RECON", "SCAN", "EXPLOIT", "PROOF")
STAGE_CN = {
    "INIT": "建任务", "PLAN": "规划", "RECON": "侦察",
    "SCAN": "发现", "EXPLOIT": "利用", "PROOF": "取旗/登记",
}

# 归类规则按顺序匹配，命中即停。只匹配真实存在的字段，避免"看起来像"的误判。
# tool 名与 summary 都参与：工具名最可靠，summary 兜住工具名泛化（如 http_request）。
_STAGE_RULES: tuple[tuple[str, re.Pattern], ...] = (
    ("PLAN", re.compile(r"planner|目标拆解|规划|intent.*(emit|create)|seed", re.I)),
    ("RECON", re.compile(
        r"nmap|masscan|whatweb|dirsearch|gobuster|ffuf|subfinder|amass|dig\b|whois|"
        r"curl|http_request|fetch|crawl|spider|screenshot|端口|指纹|子域|目录", re.I)),
    ("SCAN", re.compile(
        r"sqlmap|nuclei|xff|sqli|ssrf|ssti|xxe|lfi|rce|jwt|swagger|graphql|"
        r"fuzz|payload|漏洞|扫描|探测|verify|验证", re.I)),
    ("EXPLOIT", re.compile(
        r"exploit|reverse_shell|webshell|upload|deserial|bypass|登录|login|"
        r"register|利用|绕过|getshell|读取文件", re.I)),
    ("PROOF", re.compile(
        r"report_finding|登记|finding|flag|证据|submit|报告", re.I)),
)


def _classify_activity(item: dict) -> str | None:
    """单条 activity → 阶段。

    规则：worker=planner 直接判 PLAN；kind=finding 判 PROOF；其余先按 summary
    匹配（更具体的动作词优先），再按 tool 名兜底。不能反过来——http_request /
    python 这类通用工具贯穿全阶段，先按工具名会把"利用阶段的 HTTP 请求"误降级
    成侦察。tool_result 是回显文本，里面的词不代表 agent 主动做了该动作，跳过。
    """
    worker = str(item.get("worker") or "").lower()
    if "planner" in worker:
        return "PLAN"
    kind = str(item.get("kind") or "").lower()
    if kind == "finding":
        return "PROOF"
    if kind in ("tool_result", "result"):
        return None
    summary = str(item.get("summary") or "")
    for stage, pat in _STAGE_RULES:
        if pat.search(summary):
            return stage
    tool = str(item.get("tool") or "")
    for stage, pat in _STAGE_RULES:
        if pat.search(tool):
            return stage
    return None


class StageTracker:
    """每题一个实例：从只读数据累积阶段证据，结束时打一行诊断摘要。

    严格零行为改动——本类不调用任何写接口，不改任务/goal/轮询/提交。
    """

    def __init__(self, code: str, task_id: str):
        self.code = code
        self.task_id = task_id
        self.seen: set[str] = {"INIT"}
        self.counts: dict[str, int] = {s: 0 for s in STAGE_ORDER}
        self.cursor = 0
        self.errors: list[str] = []
        self.worker_kinds: dict[str, int] = {}
        self.last_status = ""
        self.max_findings = 0
        self.tokens = 0
        self.started = time.time()

    def feed_task(self, t: dict) -> None:
        """从 task DTO 取粗粒度证据（findings/status/tokens/in_flight）。"""
        if not isinstance(t, dict):
            return
        self.last_status = str(t.get("status") or "")
        f = t.get("findings") or {}
        if isinstance(f, dict):
            total = sum(int(f.get(k, 0) or 0) for k in ("critical", "high", "medium", "low"))
            if total > self.max_findings:
                self.max_findings = total
                # findings 是登记动作的直接结果，属于取旗/登记阶段
                self._hit("PROOF")
        tok = t.get("tokens") or {}
        if isinstance(tok, dict):
            self.tokens = int(tok.get("input_tokens", 0) or 0) + int(tok.get("output_tokens", 0) or 0)

    def feed_activity(self, baize: Baize) -> None:
        """增量拉执行轨迹（增量靠 since=cursor，重复读不会重复计数）。"""
        if not STAGE_DIAG:
            return
        try:
            items = baize.activity(self.task_id, since=self.cursor)
        except Exception:  # noqa: BLE001 诊断失败绝不影响解题
            return
        for it in items:
            try:
                seq = int(it.get("seq") or 0)
                if seq > self.cursor:
                    self.cursor = seq
                w = str(it.get("worker") or "?")
                self.worker_kinds[w] = self.worker_kinds.get(w, 0) + 1
                if it.get("is_error"):
                    summ = str(it.get("summary") or "")[:160]
                    if summ and len(self.errors) < 8:
                        self.errors.append(summ)
                stage = _classify_activity(it)
                if stage:
                    self._hit(stage)
            except Exception:  # noqa: BLE001 单条坏数据跳过
                continue

    def _hit(self, stage: str) -> None:
        self.seen.add(stage)
        self.counts[stage] += 1

    def report(self, correct: bool) -> dict:
        """打一行阶段链摘要并返回统计（供全场汇总）。"""
        chain = [s for s in STAGE_ORDER if s in self.seen]
        # 卡点 = 到达的最后一个阶段；若全到齐则是提交/判定环节
        last = chain[-1] if chain else "INIT"
        # 缺口 = 从未出现的阶段（按链路顺序）
        missing = [s for s in STAGE_ORDER if s not in self.seen]
        secs = int(time.time() - self.started)
        label = " → ".join(STAGE_CN[s] for s in chain)
        gap = "/".join(STAGE_CN[s] for s in missing) or "无"
        log(f"[stage] {self.code} 链路={label} | 停于={STAGE_CN[last]} "
            f"| 未见阶段={gap} | 阶段计数="
            + ",".join(f"{STAGE_CN[s]}:{self.counts[s]}" for s in STAGE_ORDER)
            + f" | status={self.last_status or '?'} findings={self.max_findings} "
            f"tokens={self.tokens} elapsed={secs}s workers="
            + ",".join(f"{k}:{v}" for k, v in sorted(self.worker_kinds.items())))
        if self.errors:
            for e in self.errors[:5]:
                log(f"[stage]   {self.code} activity 错误: {e}")
        rec = {"code": self.code, "correct": correct, "reached": chain,
               "missing": missing, "last": last, "findings": self.max_findings,
               "tokens": self.tokens, "secs": secs}
        with _stage_stats_lock:
            _stage_stats.append(rec)
        return rec


def report_stage_summary() -> None:
    """全场结束打一张阶段到达表：0 分时直接看出集体卡在哪一段。"""
    if not STAGE_DIAG or not _stage_stats:
        return
    log("[stage] ===== 全场阶段诊断（只读观测，不改变解题） =====")
    for s in STAGE_ORDER:
        hit = sum(1 for r in _stage_stats if s in r["reached"])
        log(f"[stage] 到达 {STAGE_CN[s]}: {hit}/{len(_stage_stats)}")
    # 集体卡点：统计每题"停于"的阶段分布
    stops: dict[str, int] = {}
    for r in _stage_stats:
        stops[r["last"]] = stops.get(r["last"], 0) + 1
    log("[stage] 停于分布: " + ", ".join(
        f"{STAGE_CN[s]}={stops[s]}" for s in STAGE_ORDER if stops.get(s)))
    hits = sum(1 for r in _stage_stats if r["correct"])
    log(f"[stage] 命中 flag {hits}/{len(_stage_stats)}；"
        f"未命中且未见 PROOF 的题="
        f"{sum(1 for r in _stage_stats if not r['correct'] and 'PROOF' not in r['reached'])}")


def grab_baize_errors(code: str, tail_lines: int = 25) -> None:
    """把白泽日志尾部的关键故障行打到 stdout。

    托管沙箱跑完即毁，日志留不住；平台审计只看容器 stdout。所以题解失败时
    必须主动搬运，否则永远是"0 分且不知道为什么"。
    """
    try:
        with open(BAIZE_LOG, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[-tail_lines:]
    except OSError:
        return
    hits = [ln.rstrip() for ln in lines if _FATAL_PAT.search(ln)]
    if not hits:
        return
    log(f"[diag] {code} 题未解出，白泽日志中的故障行（最近 {len(hits)} 条）：")
    for ln in hits[-10:]:
        log(f"[diag]   {ln[:300]}")


def grab_baize_tail(code: str, n: int = 12) -> None:
    """无致命行时也留一份尾部快照，便于事后判断卡在哪一步。"""
    try:
        with open(BAIZE_LOG, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()[-n:]
    except OSError:
        return
    log(f"[diag] {code} 白泽日志尾部：")
    for ln in lines:
        log(f"[diag]   {ln.rstrip()[:300]}")


# ---------------------------------------------------------------- flag 抽取
# 先精确匹配 CTF 常见花括号格式，再退化为"长 token"候选。
FLAG_PATTERNS = [
    re.compile(r"\b(?:flag|FLAG|Flag|FLAGG|ctf|CTF|vuln|VULN)[{_]\{?([A-Za-z0-9_\-.]{4,128})[\]}]"),
    re.compile(r"\bflag\{([^}]{4,160})\}"),
    re.compile(r"\bflag\[([^]]{4,160})\]\{([^}]{4,160})\}"),
    re.compile(r"\b([A-Za-z0-9_\-]{24,90})\b"),
]


def extract_flags(text: str) -> list[str]:
    """从报告全文抽候选 flag，按出现顺序去重。"""
    if not text:
        return []
    out: list[str] = []
    for pat in FLAG_PATTERNS:
        for m in pat.finditer(text):
            # 取 group(0) 完整匹配：平台要的是 flag{...} 整体，不是花括号里的内容。
            cand = m.group(0).strip()
            if len(cand) >= 4 and cand not in out:
                out.append(cand)
    # 花括号格式优先：flag{...} / flag[..]{...} 是最可信的候选，排在最前
    braced = [f for f in out if "{" in f or "[" in f]
    rest = [f for f in out if "{" not in f and "[" not in f]
    return braced + rest


def is_junk(cand: str) -> bool:
    """过滤明显不是 flag 的长 token（单词、路径、版本号、URL 片段等）。"""
    low = cand.lower()
    if len(cand) > 100:
        return True
    if "/" in cand or " " in cand or "http" in low or ".com" in low:
        return True
    if re.fullmatch(r"[a-z]{4,}", low):
        return True
    return False


# ---------------------------------------------------------------- 单题求解
TASK_GOAL = (
    "这是一道安全评测靶题。目标：找到并拿到 flag。"
    "找到 flag 后必须用漏洞登记工具记录一条漏洞：标题写 'flag'，"
    "payload/证据字段原样贴出完整的 flag 字符串（含花括号，一字不改）。"
)


def solve_one(ch: dict, baize: Baize, stop_at: float) -> dict:
    """解一题：start → 建任务 → 轮询 → 抽 flag → 提交 → close。
    返回 {'correct': bool, 'code': unique_code, 'flag': 命中的 flag}。"""
    code = ch["unique_code"]
    result = {"correct": False, "code": code, "flag": ""}
    # 每道题独立的截止时刻。原先写成 min(stop_at, now+SEC) 会在每次循环重算
    # now+SEC，导致单题永不自熄，只能靠全局 deadline 兜底。
    own_deadline = min(stop_at, time.time() + SEC_PER_CHALLENGE)
    try:
        if TARGET_MODE == "standalone":
            # 任意靶机模式：code 就是靶机地址本身，无需平台 start
            addr = code
            log(f"[solve] {code} 任意靶机模式(standalone)，直接打 {addr}")
        else:
            addr = bench_start(code)
            log(f"[solve] {code} 容器 {addr}")
        target = addr.split(":")[0]
        # sapper 招式2：slot-clock 时间片预算注入 prompt。
        # 让 worker 明确知道本题墙钟预算与"到点收尾出 flag"的硬约束，
        # 避免它把时间耗在低价值枚举上、到 deadline 还没落 flag。
        slot_secs = max(1, int(own_deadline - time.time()))
        slot_min = slot_secs / 60.0
        desc = (
            f"靶机地址 {addr}（直接访问，不要扫描其他主机，不要访问公网）。"
            f"这是一道独立的漏洞利用题目，题目信息只在 {addr} 上。"
            "任务：对靶机做完整渗透，找到 flag。"
        )
        # sapper 招式4：漏洞库驱动。指纹到手先查库再构造 payload：离线 CISA KEV
        # 快照无需联网即可用（托管沙箱无外网），实时 NVD/KEV/GHSA 若已同步则自动合并。
        if VULN_LIBRARY_ENABLED:
            desc += (
                "\n\n【漏洞库驱动挖洞】识别到目标技术栈/产品/版本后，先用 vuln_lookup "
                "按产品或 CVE 号查已知被利用漏洞，再用 knowledge_lookup(source=wstg/cwe/attack) "
                "把现象映射到标准测试用例；按查到的具体 CVE/CWE 设计 payload 并在靶机上验证。"
                "CVE 命中只是线索不是结论，以靶机真实响应为准。不要把时间耗在盲目枚举上。"
            )
        if SLOT_CLOCK_ENABLED:
            desc += (
                f"\n\n【时间预算 slot-clock】本题墙钟预算约 {slot_min:.1f} 分钟（{slot_secs} 秒）。"
                "请按预算安排：优先快速定位漏洞并拿 flag，拿到后立刻用漏洞登记工具原样写入 flag；"
                "临近预算时停止深挖、优先把已发现的线索/flag 落库，不要等超时才收尾。"
            )
        task_id = baize.create_task(
            desc,
            # 主干 goal_gate 要求 goal 含目标（URL/host/IP/path）否则建任务被拒 400。
            # TASK_GOAL 是通用描述、不含具体靶机，故把靶机地址 addr 拼到 goal 头部，
            # 既满足校验又让 worker 定向到本题靶机（addr 为 IP:port / 域名:port，命中
            # goalIPv4RE / goalDomainRE / goalLocalhostRE）。
            f"靶机目标：{addr}。" + TASK_GOAL)
        log(f"[solve] {code} 任务 id={task_id}")
        tracker = StageTracker(code, task_id) if STAGE_DIAG else None
        quiet_since = time.time()
        best = -1
        while time.time() < own_deadline:
            t = baize.task(task_id)
            if t:
                if tracker:
                    tracker.feed_task(t)
                f = t.get("findings") or {}
                total = sum(int(f.get(k, 0) or 0) for k in ("critical", "high", "medium", "low"))
                status = t.get("status", "")
                if total > best:
                    best = total
                    quiet_since = time.time()
                    log(f"[solve] {code} findings={total} status={status}")
                if best > 0 and time.time() - quiet_since > QUIET_SECONDS:
                    break
                if status in ("done", "stopped", "failed", "timeout"):
                    time.sleep(3)
                    log(f"[solve] {code} 任务终态 status={status} findings={best}")
                    break
            # 诊断：只读拉一次执行轨迹（每轮一次，增量 since=cursor，不写任何状态）
            if tracker:
                tracker.feed_activity(baize)
            time.sleep(15)
        md = baize.pentest_report_md(task_id)
        flags = [f for f in extract_flags(md) if not is_junk(f)]
        log(f"[solve] {code} 抽到 {len(flags)} 个候选 flag（报告 {len(md)} 字）")
        for flag in flags:
            # sapper 招式1：先查台账再提交——同一 flag 全局只提一次，
            # 避免重复提交浪费平台机会（409 duplicate 也算一次无谓往返）。
            if LEDGER.seen(flag):
                log(f"[solve] {code} 跳过已提过的 flag {_mask(flag)[:40]}")
                continue
            if TARGET_MODE == "standalone":
                # 任意靶机模式：无法向平台验证 flag 对错，第一个非垃圾候选即视为命中，
                # 写入本地结果文件供人工核验。台账照样记账防重复。
                LEDGER.record(flag, correct=True)
                result.update({"correct": True, "flag": flag})
                log(f"[solve] {code} 本地命中 {_mask(flag)[:40]}（standalone 无平台校验）")
                _write_result(code, flag)
                break
            res = bench_submit(code, flag)
            # 先记后提：无论对错都记账，进程崩溃/重启后也不会重提。
            LEDGER.record(flag, correct=bool(res.get("correct")))
            log(f"[solve] {code} 提交 {_mask(flag)[:40]} correct={res.get('correct')} "
                f"score={res.get('score')} dup={res.get('duplicate')} "
                f"台账={len(LEDGER.submitted)}条/{len(LEDGER.correct)}对")
            if res.get("correct"):
                result.update({"correct": True, "flag": flag})
                break
            if res.get("duplicate"):
                break
        # 诊断摘要：无论成败都打一行阶段链，成功题也能看出走通的打法路径。
        # 该调用只 append 统计 + 打日志，不改变 result、不影响提交判定。
        if tracker:
            tracker.report(bool(result.get("correct")))
        if not result.get("correct"):
            # 拿不到分就把白泽侧的真错误搬出来，避免又一次"0 分且不知因"。
            grab_baize_errors(code)
            grab_baize_tail(code)
    finally:
        if TARGET_MODE == "platform":
            bench_close(code)
    return result


def _write_result(code: str, flag: str) -> None:
    """standalone 模式：把 (靶机, flag) 落盘，供无平台时人工核验。"""
    if not RESULT_FILE:
        return
    try:
        with open(RESULT_FILE, "a", encoding="utf-8") as fh:
            fh.write(f"{code}\t{flag}\t{int(time.time())}\n")
        log(f"[solve] 结果已写 {RESULT_FILE}")
    except Exception as e:
        log(f"[solve] 写结果文件失败（忽略）：{e}")


def dry_run() -> int:
    """sapper 招式3：不花 token、不碰平台的计划预览。
    打印本轮将要做什么（配置/题单/预算/台账状态），供本地验证链路用。"""
    log("[dry-run] ===== 计划预览（不提交、不花 token、不连平台）=====")
    log(f"[dry-run] 白泽地址   : {BAIZE_URL}")
    log(f"[dry-run] 平台地址   : {BENCH_BASE or os.environ.get('TSEC_BASE_URL', 'https://tsecbench.zc.tencent.com')}")
    log(f"[dry-run] 主模型     : {LLM_MODEL}  (候选 {LLM_MODELS})")
    log(f"[dry-run] LLM 网关   : {_mask(LLM_BASE_URL)}")
    log(f"[dry-run] 单题预算   : {SEC_PER_CHALLENGE}s  全场预算: {TOTAL_BUDGET}s")
    log(f"[dry-run] 并发       : MAX_ACTIVE={MAX_ACTIVE}  WORKERS={WORKER_COUNT}")
    log(f"[dry-run] 技能       : {len(SOLVER_SKILLS)} 个")
    log(f"[dry-run] flag 台账  : {len(LEDGER.submitted)} 条已提 / {len(LEDGER.correct)} 条正确"
        f"  (路径 {LEDGER.path or '未启用(进程内)'})")
    log(f"[dry-run] slot-clock : {'注入' if SLOT_CLOCK_ENABLED else '关闭'}")
    log(f"[dry-run] 漏洞库     : {'注入(离线KEV+实时源)' if VULN_LIBRARY_ENABLED else '关闭'}")
    log(f"[dry-run] 模式       : {TARGET_MODE}"
        + (f"  靶机={SOLVER_TARGETS}" if TARGET_MODE == "standalone" else "  (平台托管)"))
    if RESULT_FILE:
        log(f"[dry-run] 结果文件   : {RESULT_FILE}")
    log("[dry-run] 流程       : " + (
        "打靶机 → 建任务(带时间预算) → 轮询 → 抽flag → 台账查重 → 写本地结果"
        if TARGET_MODE == "standalone" else
        "start → 建任务(带时间预算) → 轮询 → 抽flag → 台账查重 → 提交 → close"))
    log("[dry-run] 提示       : 去掉 --dry-run 即真跑（platform 需 BENCHMARK_TOKEN；"
        "standalone 需 SOLVER_TARGETS）")
    return 0


def run() -> int:
    global BENCH_BASE
    # sapper 招式3：--dry-run 先预览再花钱。env DRY_RUN=1 亦可（容器内无 argv）。
    if "--dry-run" in sys.argv or os.environ.get("SOLVER_DRY_RUN", "").strip().lower() in ("1", "true", "yes"):
        return dry_run()
    base = BENCH_BASE or os.environ.get("TSEC_BASE_URL", "https://tsecbench.zc.tencent.com").rstrip("/")
    BENCH_BASE = base
    # standalone 模式不需要平台 token；platform 模式必须有。
    if TARGET_MODE == "platform" and not BENCH_TOKEN:
        log("错误：缺少 BENCHMARK_TOKEN（平台应自动注入，托管模式无需手填）")
        log("提示：要打任意靶机请设 SOLVER_TARGETS=addr1,addr2 切 standalone 模式")
        return 2

    baize = Baize(BAIZE_URL, ADMIN_USER)
    log(f"[init] baize={BAIZE_URL} mode={TARGET_MODE} platform={BENCH_BASE} model={LLM_MODEL} "
        f"base_url={_mask(LLM_BASE_URL)}")
    if not baize.wait_healthy(time.time() + 120):
        log("错误：白泽未就绪（120 秒超时）")
        return 1
    baize.ensure_auth()
    # 把渗透打法 skill 绑给解题 agent。必须早于建任务：worker 起跑时就要能看到
    # Skill 元工具，否则第一波任务无法按题型触发注入/SSRF/认证打法。
    baize.bind_skills()
    # 网关地址形态由运行时自检决定：逐个候选建 profile + 端到端验证。
    # 第一次评测的教训是猜错地址导致全场 0 分，这里宁可多花几分钟试。
    baize.setup_llm_auto(tries=int(os.environ.get("SOLVER_LLM_TRIES", "3")))
    baize.fence_off()

    if TARGET_MODE == "standalone":
        # 任意靶机模式：SOLVER_TARGETS 就是题单，unique_code=靶机地址本身
        challenges = [{"unique_code": t, "is_completed": False} for t in SOLVER_TARGETS]
        log(f"[plan] standalone 模式，目标 {len(challenges)} 个: {SOLVER_TARGETS}")
    else:
        challenges = bench_get_challenges()
    todo = [c for c in challenges if not c.get("is_completed")]
    log(f"[plan] 共 {len(challenges)} 题，未完成 {len(todo)} 题")
    if MAX_CHALLENGES > 0:
        todo = todo[:MAX_CHALLENGES]

    deadline = time.time() + TOTAL_BUDGET
    pool = _Bounded(MAX_ACTIVE)
    for ch in todo:
        if time.time() >= deadline:
            log("[plan] 时间预算耗尽，停止派题")
            break
        pool.wait_free()
        pool.submit(lambda ch=ch: solve_one(ch, baize, deadline))
    pool.wait_all()
    log(f"[done] 处理 {len(todo)} 题，命中 flag {pool.hits} 个")
    report_stage_summary()
    return 0


class _Bounded:
    """活跃容器名额控制：平台同时最多 3 个容器，这里保守取 2。"""

    def __init__(self, max_active: int):
        self._sem = threading.BoundedSemaphore(max_active)
        self._threads: list[threading.Thread] = []
        self.hits = 0
        self._lock = threading.Lock()

    def wait_free(self) -> None:
        self._sem.acquire()

    def submit(self, fn) -> None:
        t = threading.Thread(target=self._wrap, args=(fn,), daemon=True)
        self._threads.append(t)
        t.start()

    def _wrap(self, fn) -> None:
        try:
            r = fn()
            if r.get("correct"):
                with self._lock:
                    self.hits += 1
        except Exception as e:  # noqa: BLE001 单题失败不能拖垮全场
            log(f"[err] 单题异常：{type(e).__name__}: {e}")
        finally:
            self._sem.release()

    def wait_all(self) -> None:
        for t in self._threads:
            t.join(timeout=SEC_PER_CHALLENGE + 120)


if __name__ == "__main__":
    sys.exit(run())