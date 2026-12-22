// 桌面壳启动诊断的单元测试（node --test，不依赖 electron/图形环境）
// 覆盖 issue #1 的两个根因：端口占用误判、失败原因被吞。
"use strict";
const test = require("node:test");
const assert = require("node:assert");
const net = require("net");
const { isPortFree, pickFreePort, tailLines, describeStartupFailure } = require("./startup-utils");

test("isPortFree: 占用中的端口返回 false，释放后返回 true", async () => {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  try {
    assert.equal(await isPortFree(port), false);
  } finally {
    await new Promise((r) => srv.close(r));
  }
  assert.equal(await isPortFree(port), true);
});

test("pickFreePort: 跳过被占用的端口，返回第一个可用端口", async () => {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  const { port } = srv.address();
  const probe = await isPortFree(port + 1);
  try {
    const picked = await pickFreePort([port, ...(probe ? [port + 1] : [])]);
    assert.notEqual(picked, port);
  } finally {
    await new Promise((r) => srv.close(r));
  }
});

test("tailLines: 取末尾 n 个非空行并规整 CRLF", () => {
  assert.equal(tailLines("a\r\nb\r\n\r\nc\r\nd", 2), "c\nd");
  assert.equal(tailLines("", 5), "");
  assert.equal(tailLines(undefined), "");
});

test("describeStartupFailure: spawn 失败带错误码与 Defender 提示（win32）", () => {
  const err = Object.assign(new Error("spawn baize.exe EACCES"), { code: "EACCES" });
  const msg = describeStartupFailure({
    exe: "baize.exe",
    error: err,
    target: "http://127.0.0.1:8787",
    platform: "win32",
  });
  assert.match(msg, /EACCES/);
  assert.match(msg, /127\.0\.0\.1:8787/);
  assert.match(msg, /Defender/);
});

test("describeStartupFailure: 非 Windows 不给 Defender 提示", () => {
  const err = Object.assign(new Error("spawn baize EACCES"), { code: "EACCES" });
  const msg = describeStartupFailure({ exe: "baize", error: err, platform: "linux" });
  assert.match(msg, /EACCES/);
  assert.doesNotMatch(msg, /Defender/);
});

test("describeStartupFailure: 非零退出带 exit code 与 stderr 末尾", () => {
  const stderr = "config.json not found\nfailed to open database\n";
  const msg = describeStartupFailure({
    exe: "baize.exe",
    code: 1,
    signal: null,
    stderrTail: stderr,
    target: "http://127.0.0.1:8787",
  });
  assert.match(msg, /exit code=1/);
  assert.match(msg, /failed to open database/);
});

test("describeStartupFailure: 超时（进程活着但没就绪）不误判为崩溃", () => {
  const msg = describeStartupFailure({
    exe: "baize.exe",
    timedOut: true,
    stderrTail: "",
    target: "http://127.0.0.1:8787",
  });
  assert.match(msg, /15s 内未就绪/);
  assert.doesNotMatch(msg, /立即退出/);
  assert.doesNotMatch(msg, /Defender/);
});
