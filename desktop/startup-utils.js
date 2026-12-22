// Baize 桌面端启动诊断的纯函数集合（不依赖 electron，可单独测试）
//
// 背景（issue #1）：双击没反应时，旧逻辑只会等满 15s 再弹一句「启动超时」，
// 真实原因（端口被别的程序占用 / 内嵌 baize.exe 被拦或秒退）全被吞掉。
// 这里集中三件事：端口占用探测、备用端口选择、失败原因描述。
"use strict";

const net = require("net");

// 端口是否可绑定。
// 不能沿用 /api/health 判断占用：8787 被非 baize 的程序占着时 health 探测是
// false，旧逻辑会误判为空闲，spawn 的 baize 绑定失败立刻退出，用户只看到超时。
function isPortFree(port, host = "127.0.0.1", timeoutMs = 1000) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    let settled = false;
    const done = (free) => {
      if (settled) {
        return;
      }
      settled = true;
      try {
        srv.close();
      } catch (_) {
        /* 未监听时 close 会抛，忽略 */
      }
      resolve(free);
    };
    srv.once("error", () => done(false));
    srv.once("listening", () => done(true));
    const timer = setTimeout(() => done(false), timeoutMs);
    timer.unref?.();
    srv.listen({ port: Number(port), host, exclusive: true });
  });
}

// 依次找第一个可绑定的端口；全都占用时退回最后一个（交给 baize 报真实错误）。
async function pickFreePort(candidates, host = "127.0.0.1") {
  for (const p of candidates) {
    if (await isPortFree(p, host)) {
      return p;
    }
  }
  return candidates[candidates.length - 1];
}

// 取字符串末尾 n 行，用于错误对话框里的 stderr 摘要。
function tailLines(text, n = 20) {
  if (!text) {
    return "";
  }
  const lines = String(text).replace(/\r\n/g, "\n").split("\n").filter((l) => l.trim() !== "");
  return lines.slice(-n).join("\n");
}

// 把子进程的失败状态翻译成用户能行动的一段话。
// timedOut：进程还活着但没就绪，与「秒退」是两种不同的故障，不能混为一谈。
// platform：默认取当前平台，测试里可显式指定以覆盖两平台分支。
function describeStartupFailure({
  exe,
  error,
  code,
  signal,
  stderrTail,
  target,
  timedOut,
  timeoutMs = 15000,
  platform = process.platform,
} = {}) {
  const lines = [];
  if (timedOut) {
    lines.push(`${exe} 已启动，但 ${timeoutMs / 1000}s 内未就绪（进程仍在运行，可能是数据库连不上或启动很慢）`);
  } else if (error) {
    lines.push(`${exe} 无法启动：${error.code ? `${error.code} ` : ""}${error.message || error}`);
  } else {
    lines.push(`${exe} 启动后立即退出（${signal ? `signal=${signal}` : `exit code=${code}`}）`);
  }
  if (target) {
    lines.push(`目标地址：${target}`);
  }
  const tail = tailLines(stderrTail);
  if (tail) {
    lines.push(`stderr（末尾 20 行）：\n${tail}`);
  }
  if (platform === "win32" && !timedOut) {
    // 被安全软件拦截时 spawn 常表现为 EPERM/EACCES/ENOENT，或进程非 0 秒退。
    const blocked = error && ["EPERM", "EACCES", "ENOENT"].includes(error.code);
    if (blocked || (!error && code !== 0 && code !== null)) {
      lines.push(
        "若为 Windows Defender 拦截（HackTool 误报），请为解压目录和 baize.exe 添加排除项后重试，详见 desktop/README.md。"
      );
    }
  }
  return lines.join("\n");
}

module.exports = { isPortFree, pickFreePort, tailLines, describeStartupFailure };
