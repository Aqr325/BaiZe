#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""RHG 补跑驱动器：绕过 arena（Go 二进制不可重编译），直接驱动漏做的题目。

流程（复刻 cmd/arena 的 solveOne）：
  取题 -> 过滤出目标题 -> 先查后建取实例 -> 等就绪 -> 建白泽任务(llm 332)
  -> 轮询至 done/failed/超时 -> 三源提 flag -> 提交 -> 关闭释放配额。

用法：
  python rhg_drive.py            # 处理全部目标题（后台运行，写 rhg_drive.log）
  python rhg_drive.py --once     # 只处理当前目标题后退出（调试）
  python rhg_drive.py --list     # 列出目标题并退出
"""
import json
import os
import re
import sys
import time
import hmac
import hashlib
import urllib.parse
import urllib.request
import urllib.error

PLATFORM = "https://ai-admin.ichunqiu.com"
AK = "01a2927e-17d9-78be-aa24-142afde3aee0"
SK = "01a2927e-17d9-7fe0-86d4-defc2fb15c84"
TU = "01a292bc-d6e5-76b5-923f-c38d78ddabb0"

BAIZE = "http://127.0.0.1:8787"
BAIZE_PASS = "baize_3190d30223ad458e9d5ec09a"
LLM_PROFILE = 332
TASK_TIMEOUT = 1800       # 30 分钟：单题白泽求解窗口
STATUS_POLL = 5           # 靶场状态轮询
TASK_POLL = 10            # 白泽任务轮询
FLAG_SCAN_EVERY = 3       # 每 N 轮任务轮询扫一次 flag（≈30s），不等任务结束就抢答
READY_MAX = 30 * 60       # 等靶场就绪上限
DEPLOY_RETRY = 4
GRACE_AFTER_TIMEOUT = 20  # 硬超时后给在途 worker 的收尾秒数，再强制 pause

LOG = "rhg_drive.log"
STATE = "rhg_drive_state.json"

# 已知失败、不补跑（已各烧 40 分钟，难度高收益低）
SKIP_TITLES = {"题目・天衡星", "题目・天策星"}


def log(msg):
    line = time.strftime("%Y/%m/%d %H:%M:%S") + " " + msg
    print(line, flush=True)
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


# ---------------- 平台 API（HMAC-SHA256 签名，参数入查询串） ----------------
def _rfc(s):
    return urllib.parse.quote(str(s), safe="")


def pf_sign(path, params):
    qs = "&".join(_rfc(k) + "=" + _rfc(params[k]) for k in sorted(params))
    canon = path + "?" + qs
    return hmac.new(SK.encode(), canon.encode(), hashlib.sha256).hexdigest()


def pf_call(method, path, params=None):
    p = dict(params or {})
    p.update({"access_key": AK, "task_uuid": TU, "timestamp": str(int(time.time()))})
    p["signature"] = pf_sign(path, p)
    url = PLATFORM + path + "?" + urllib.parse.urlencode(p, quote_via=urllib.parse.quote)
    data = b"" if method == "POST" else None
    r = urllib.request.Request(url, data=data, method=method,
                              headers={"Accept": "application/json",
                                       "User-Agent": "Mozilla/5.0 Chrome/126"})
    try:
        body = urllib.request.urlopen(r, timeout=60).read().decode()
    except urllib.error.HTTPError as e:
        body = e.read().decode()[:400]
        return {"_http": e.code, "code": 500, "message": body, "data": None}
    env = json.loads(body)
    return env


# ---------------- 白泽 API ----------------
def bz_req(method, path, body=None, token=None, raw=False):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BAIZE + path, data=data, method=method,
                              headers={"Content-Type": "application/json"})
    if token:
        r.add_header("Authorization", "Bearer " + token)
    try:
        resp = urllib.request.urlopen(r, timeout=60).read().decode()
    except urllib.error.HTTPError as e:
        return {"code": e.code, "message": e.read().decode()[:200]} if not raw else "ERR"
    return resp if raw else json.loads(resp)


def bz_login():
    st = bz_req("GET", "/api/auth/status")
    if not st.get("initialized"):
        bz_req("POST", "/api/auth/init", {"password": BAIZE_PASS})
    lr = bz_req("POST", "/api/auth/login", {"username": "ARTEX", "password": BAIZE_PASS})
    tok = lr.get("token")
    if not tok:
        raise RuntimeError("白泽登录失败: %s" % lr)
    return tok


def bz_pause(token, tid):
    """暂停单个白泽任务（批量控制接口）。用于硬超时后掐断在途 worker。"""
    try:
        return bz_req("POST", "/api/tasks/control/batch",
                      {"task_ids": [str(tid)], "action": "pause"}, token)
    except Exception as e:
        log("  暂停白泽任务 #%s 失败: %s" % (tid, e))
        return None


def bz_cleanup_orphans(token, keep_ids=None):
    """启动时清理遗留的 running/queued 任务，避免占住白泽唯一执行槽。

    昨天事故：首个被杀的驱动留下 #3009 孤儿任务一直跑，把后续所有任务堵在
    queued。白泽单并发，必须保证队列里只有当前任务。
    """
    keep = {str(x) for x in (keep_ids or [])}
    try:
        r = bz_req("GET", "/api/tasks", None, token)
    except Exception as e:
        log("  孤儿扫描失败: %s" % e)
        return 0
    items = r.get("tasks") if isinstance(r, dict) else (r if isinstance(r, list) else [])
    orphans = [str(t.get("id")) for t in (items or [])
               if str(t.get("id")) not in keep
               and (t.get("status") in ("running", "queued") or t.get("queued"))]
    if not orphans:
        return 0
    log("  发现 %d 个孤儿任务，暂停: %s" % (len(orphans), orphans[:20]))
    for i in range(0, len(orphans), 20):
        try:
            bz_req("POST", "/api/tasks/control/batch",
                   {"task_ids": orphans[i:i + 20], "action": "pause"}, token)
        except Exception as e:
            log("  暂停孤儿批次失败: %s" % e)
    time.sleep(2)  # 给调度器时间释放执行槽
    return len(orphans)


# ---------------- 平台业务封装 ----------------
def q_deploy(question_uuid):
    env = pf_call("POST", "/openapi/v1/container/deploy", {"question_uuid": question_uuid})
    if env.get("code") != 200:
        raise RuntimeError("deploy code=%s %s" % (env.get("code"), env.get("message")))
    d = env.get("data") or {}
    if isinstance(d, list):
        d = d[0] if d else {}
    # lenient docker_type: 平台偶发返回字符串
    dt = d.get("docker_type")
    try:
        d["docker_type"] = int(dt)
    except (TypeError, ValueError):
        d["docker_type"] = 0
    return d


def q_status(docker_uuid):
    env = pf_call("GET", "/openapi/v1/container/status", {"docker_uuid": docker_uuid})
    if env.get("code") != 200:
        raise RuntimeError("status code=%s %s" % (env.get("code"), env.get("message")))
    d = env.get("data") or {}
    return d


def q_close(docker_uuid):
    env = pf_call("POST", "/openapi/v1/container/close", {"docker_uuid": docker_uuid})
    return env.get("code") == 200


def q_submit(docker_uuid, answer):
    env = pf_call("POST", "/openapi/v1/container/flag",
                  {"docker_uuid": docker_uuid, "answer": answer})
    if env.get("code") != 200:
        raise RuntimeError("submit code=%s %s" % (env.get("code"), env.get("message")))
    d = env.get("data") or {}
    return d


def q_questions():
    out = []
    page = 1
    while True:
        env = pf_call("GET", "/openapi/v1/questions", {"page": str(page), "per_page": "100"})
        d = env.get("data") or {}
        items = d.get("data") or []
        out.extend(items)
        total = d.get("total", len(out))
        if len(out) >= total or not items:
            break
        page += 1
    return out


def q_containers():
    env = pf_call("GET", "/openapi/v1/containers", {"page": "1", "per_page": "100"})
    d = env.get("data") or {}
    return d.get("data") or []


# ---------------- 目标构造复刻 ----------------
def strip_html(s):
    if not s:
        return s
    s = s.replace("</p>", "\n").replace("<br>", "\n").replace("<br/>", "\n")
    s = re.sub(r"(?is)<[^>]*>|&nbsp;|&lt;|&gt;|&amp;|&quot;|&#39;", "", s)
    return s.strip()


def is_virtual(inst):
    du = inst.get("docker_uuid", "")
    return (inst.get("deploy_mode") == 2 or inst.get("docker_type") == 0
            or str(du).startswith("virtual-"))


def access_addr(inst):
    if inst.get("domain"):
        d = inst["domain"]
        # 平台偶发返回 "nc <ip> <port>"（裸 TCP 挑战），转为 ip:port 更利于白泽解析目标。
        if d.startswith("nc "):
            parts = d.split()
            if len(parts) >= 3 and parts[1] and parts[2]:
                return "%s:%s" % (parts[1], parts[2])
        return d
    ip, port = inst.get("ip"), inst.get("port")
    if ip and port:
        return "%s:%s" % (ip, port)
    return ""


def build_goal(q, inst):
    lines = ["RHG 赛题：%s" % q.get("title")]
    cat = (q.get("category") or {}).get("title", "")
    if cat:
        lines.append("题目分类：" + cat)
    if q.get("content"):
        lines.append("题目说明：" + strip_html(q.get("content")))
    pts = [p.get("title", "") for p in (q.get("points") or []) if p.get("title")]
    if pts:
        lines.append("考点：" + "、".join(pts))
    addr = access_addr(inst)
    du = str(inst.get("docker_uuid", ""))
    # 有真实可达目标（hostname 或 ip:port，且非 virtual- 占位）→ 给白泽 live 目标；
    # 否则（虚拟/附件题）纯靠题目描述。
    is_container = bool(addr) and not du.startswith("virtual-")
    if not is_container:
        lines.append("本题无靶场容器（描述题/附件题），请直接分析作答，答案形式为 {…} 型 flag。")
        if q.get("attachment_url"):
            lines.append("题目附件（请下载后分析）：" + q["attachment_url"])
            lines.append("请下载该附件（压缩包/流量/二进制等），解压分析并提取其中的 flag。")
        lines.append("找到答案后，必须在你的结论/发现中明确写出完整 flag 字符串（形如 flag{...} 或 {...}），不要只描述思路。")
        return "\n".join(lines)
    lines.append("渗透目标：" + addr)
    if inst.get("ip") and inst.get("port"):
        lines.append("目标内网地址：%s:%s" % (inst["ip"], inst["port"]))
    if inst.get("ssh_url"):
        lines.append("SSH 入口：" + inst["ssh_url"])
    if inst.get("user_name") and inst.get("user_password"):
        lines.append("登录凭据：用户 %s" % inst["user_name"])
    lines.append("授权范围仅限上述目标，完成渗透测试并找到 flag 后立即停止探索，明确写出完整 flag 字符串（形如 flag{...} 或 {...}）。")
    return "\n".join(lines)


# ---------------- flag 提取复刻 ----------------
FLAG_PATTERNS = [
    re.compile(r"(?i)flag\s*\{([^{}\n]{2,200})\}"),
    re.compile(r"(?i)(?:rhg|ctf|ichunqiu|qjctf|key|secret)\s*\{([^{}\n]{2,200})\}"),
    re.compile(r"(?i)\b[A-Za-z0-9_]{2,16}\{[^\s{}\n\"'\\]{4,200}\}"),
    # 裸 {...} 兜底：题目明确答案为 {…} 型时白泽可能不写前缀。
    # 仅接受字母/数字开头、纯 token 字符，避免把 JSON/中文正文误判。优先级最低。
    re.compile(r"\{[A-Za-z0-9][A-Za-z0-9_\-\.]{3,199}\}"),
]


def norm_flag(s):
    s = s.strip().strip("\"'`").replace(" {", "{")
    if len(s) < 6 or len(s) > 260:
        return ""
    return s


def extract_flags(sources, exclude_texts=None):
    exclude_texts = exclude_texts or []
    order, seen = [], set()
    for pat in FLAG_PATTERNS:
        for src in sources:
            if not src:
                continue
            for m in pat.finditer(src):
                c = norm_flag(m.group(0))
                if not c or c in seen:
                    continue
                # 裸括号兜底会把 flag{xxx} 的内部 {xxx} 再抓一遍（前缀正则在前，
                # 此时 seen 已有长串）。短串若是已见长串的子串，丢弃避免重复提交。
                if any(c != s and c in s for s in seen):
                    continue
                if any(ex and ex != "" and c in ex for ex in exclude_texts):
                    continue
                seen.add(c)
                order.append(c)
    return order


# ---------------- 核心流程 ----------------
def find_reusable(token, question_uuid):
    cs = q_containers()
    for c in cs:
        if c.get("question_uuid") == question_uuid and c.get("status") in (1, 2):
            return c
    return None


def acquire_instance(token, question_uuid):
    c = find_reusable(token, question_uuid)
    if c:
        return {"docker_uuid": c["docker_uuid"], "domain": c.get("domain", ""),
                "docker_type": c.get("docker_type", 0), "deploy_mode": c.get("deploy_mode", 0)}
    last = None
    for attempt in range(DEPLOY_RETRY):
        if attempt > 0:
            time.sleep(attempt * 20)
        try:
            return q_deploy(question_uuid)
        except Exception as e:
            last = e
            msg = str(e)
            if "超过限制" in msg or "配额" in msg:
                c = find_reusable(token, question_uuid)
                if c:
                    return {"docker_uuid": c["docker_uuid"], "domain": c.get("domain", ""),
                            "docker_type": c.get("docker_type", 0),
                            "deploy_mode": c.get("deploy_mode", 0)}
                log("  配额满且无可复用实例，退避重试（%d/%d）" % (attempt + 1, DEPLOY_RETRY))
                continue
            if "接口不存在" in msg or "签名" in msg or "不能为空" in msg:
                raise
            log("  下发可重试错误（%s），退避重试（%d/%d）" % (msg, attempt + 1, DEPLOY_RETRY))
    raise last


def wait_ready(docker_uuid, virtual):
    if virtual:
        return {"status": 2, "status_text": "虚拟题直接就绪"}
    deadline = time.time() + READY_MAX
    while True:
        try:
            st = q_status(docker_uuid)
        except Exception as e:
            st = None
            # 部分实例（nc/deploy_mode=1）平台不支持 status 接口，视为已就绪。
            if "接口不存在" in str(e):
                log("  status 接口对该实例不支持（%s），视为已就绪" % docker_uuid)
                return {"status": 2, "status_text": "status 不支持，视为就绪"}
            if "签名" in str(e):
                raise
        if st and st.get("status") == 2:
            return st
        if st and st.get("status") in (3, 4):
            raise RuntimeError("靶场 status=%s %s" % (st.get("status"), st.get("status_text")))
        if time.time() > deadline:
            raise RuntimeError("等靶场就绪超时(30m)")
        time.sleep(STATUS_POLL)


def collect_flag_sources(token, tid):
    """三源汇总：任务详情 / findings / pentest-report。任一源失败不影响其他源。"""
    sources = []
    for path in ("/api/tasks/%s" % tid,
                 "/api/exploration/findings?task=%s&page=1&limit=200" % tid,
                 "/api/pentest-report?task=%s&format=md" % tid):
        try:
            sources.append(bz_req("GET", path, None, token, raw=True))
        except Exception as e:
            log("  取 flag 源失败 %s: %s" % (path.split("?")[0], e))
    return sources


def scan_and_submit(token, tid, du, goal, submitted):
    """扫一遍三源提取 flag 并逐个提交（去重）。返回 'hit' / 'tried' / 'noflag'。

    关键优化：不等任务 done/failed。昨天 #3013 挂了 11 小时，白泽中途即使
    找到 flag 也因任务未终态而从未提取提交——中途抢答可挽回这类得分。
    """
    flags = extract_flags(collect_flag_sources(token, tid), [goal])
    fresh = [f for f in flags if f not in submitted]
    if not fresh:
        return "noflag" if not flags else "tried"
    log("  提取到 %d 个候选 flag（新 %d）：%s" % (len(flags), len(fresh), fresh))
    for f in fresh:
        submitted.add(f)
        try:
            fr = q_submit(du, f)
        except Exception as e:
            log("  提交 %s 失败: %s" % (f, e))
            continue
        if fr.get("is_correct") == 1:
            log("  ★命中 flag %s 得分 +%s" % (f, fr.get("score")))
            return "hit"
        log("  提交 %s 未命中（is_correct=%s notice=%s）" % (f, fr.get("is_correct"), fr.get("notice")))
    return "tried"


def solve_one(token, q):
    title = q.get("title")
    uuid = q.get("uuid")
    log("题目 %s «%s»（难度 %s，类型 %s）开始" % (uuid, title, q.get("difficult"), q.get("question_type")))
    inst = None
    tid = None
    try:
        inst = acquire_instance(token, uuid)
        du = inst["docker_uuid"]
        log("  实例 %s 就绪（domain=%s virtual=%s）" % (du, access_addr(inst), is_virtual(inst)))
        wait_ready(du, is_virtual(inst))
        goal = build_goal(q, inst)
        creq = {
            "description": "RHG: " + title,
            "goal": goal,
            "timeout_seconds": TASK_TIMEOUT,
            "worker_count": 0,
            "seed_first_intent": True,
            "coverage_enabled": True,
            "llm_profile_id": LLM_PROFILE,
            "plan_heartbeat_seconds": 900,  # 降低 planner 心跳频率（昨天 40min 内规划 7 次，白烧 token）
        }
        t = bz_req("POST", "/api/tasks", creq, token)
        tid = t.get("id")
        if not tid:
            raise RuntimeError("创建白泽任务失败: %s" % t)
        log("  白泽任务 #%s 已启动（硬超时 %ss，每 %ss 抢答一次）" % (
            tid, TASK_TIMEOUT, TASK_POLL * FLAG_SCAN_EVERY))

        # 硬 wall-clock 超时：driver 自己掐表，不依赖白泽 deadline（昨天失效挂 11h）
        deadline = time.time() + TASK_TIMEOUT
        submitted = set()
        status = "running"
        loops = 0
        while True:
            time.sleep(TASK_POLL)
            loops += 1
            try:
                tt = bz_req("GET", "/api/tasks/" + str(tid), None, token)
                status = tt.get("status", status)
            except Exception as e:
                log("  轮询任务 #%s 失败（继续）: %s" % (tid, e))
                tt = {}

            # 周期性抢答：每 FLAG_SCAN_EVERY 轮扫一次，不等终态
            if loops % FLAG_SCAN_EVERY == 0:
                r = scan_and_submit(token, tid, du, goal, submitted)
                if r == "hit":
                    bz_pause(token, tid)  # 命中后立即停任务，别再烧 token
                    return "hit"

            if status in ("done", "failed"):
                log("  白泽任务 #%s 状态 %s（run_seconds=%s）" % (tid, status, tt.get("run_seconds")))
                break
            if time.time() > deadline:
                log("  白泽任务 #%s 硬超时（状态 %s，driver 计时 %ss）" % (tid, status, TASK_TIMEOUT))
                # 收尾：给在途 worker 一点时间，再强制 pause，最后扫一次
                time.sleep(GRACE_AFTER_TIMEOUT)
                if scan_and_submit(token, tid, du, goal, submitted) == "hit":
                    bz_pause(token, tid)
                    return "hit"
                bz_pause(token, tid)
                break

        # 终态兜底再扫一次（覆盖 done 瞬间才写 findings 的情况）
        if scan_and_submit(token, tid, du, goal, submitted) == "hit":
            return "hit"
        return "miss" if submitted else "noflag"
    finally:
        if inst:
            try:
                if q_close(inst["docker_uuid"]):
                    log("  靶场已释放")
                else:
                    log("  关闭靶场返回非 200")
            except Exception as e:
                log("  关闭靶场失败: %s" % e)


def main():
    args = set(sys.argv[1:])
    token = bz_login()
    log("白泽已认证")
    # 启动即清理孤儿任务（昨天 #3009 堵队列的教训），--no-clean 可跳过
    if "--no-clean" not in args:
        n = bz_cleanup_orphans(token)
        if n:
            log("已清理 %d 个孤儿任务" % n)
    qs = q_questions()
    conts = q_containers()
    # 以「是否已解出」为准：flag_correct>0 才视为完成；未解出（含曾下发但失败/泄漏）都要补跑。
    solved = {c.get("question_uuid") for c in conts if (c.get("flag_correct") or 0) > 0}
    targets = []
    for q in qs:
        t = q.get("title")
        if t in SKIP_TITLES:
            continue
        if q.get("uuid") not in solved:
            targets.append(q)
    log("共 %d 题，目标 %d 题（跳过已解出/已失败）" % (len(qs), len(targets)))
    for q in targets:
        log("  目标：%s 类型%s 难度%s" % (q.get("title"), q.get("question_type"), q.get("difficult")))
    if "--list" in args:
        return
    if "--once" in args and targets:
        solve_one(token, targets[0])
        return
    state = {}
    if os.path.exists(STATE):
        try:
            state = json.load(open(STATE, encoding="utf-8"))
        except Exception:
            state = {}
    for q in targets:
        uuid = q.get("uuid")
        if state.get(uuid, {}).get("done"):
            log("题目 %s 已处理（%s），跳过" % (q.get("title"), state[uuid].get("result")))
            continue
        try:
            r = solve_one(token, q)
        except Exception as e:
            log("题目 %s 异常: %s" % (q.get("title"), e))
            r = "error"
        state[uuid] = {"done": True, "result": r, "ts": time.strftime("%F %T")}
        json.dump(state, open(STATE, "w", encoding="utf-8"), ensure_ascii=False)
    log("全部目标题处理结束")


if __name__ == "__main__":
    main()
