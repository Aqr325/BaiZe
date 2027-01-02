"use client";

import * as React from "react";

import { RefreshCwIcon, ShieldCheckIcon, ShieldXIcon, ZapIcon, ZapOffIcon } from "lucide-react";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { api } from "@/lib/api";
import type { AuditChainStatus, AuditVerifyReport, KillSwitchStatus, Task } from "@/lib/types";

// 安全审计页（2027-01-02）：D-21 审计链验证 + 独立带外熔断开关的前端接线。
//
// 设计要点：
//  - 审计验证是【只读】操作（重算哈希不落盘），可以随便点；链路状态只读展示，
//    不提供任何"修复"按钮——链坏了就是坏了，修复只能靠运维去查文件，UI 里给
//    一个"一键修复"只会制造虚假的安全感。
//  - 熔断触发是高危操作：弹 AlertDialog 二次确认，原因默认填"操作员手动熔断"；
//    复位同样是高危（恢复一个刚被熔断的智能体的执行权），也走二次确认。
//  - 触发/复位后立刻刷新状态；trip 返回的 file_error（内存态已生效但带外文件
//    没写成）必须原样展示——那是"重启后熔断会失效"的明确信号，吞掉它等于骗人。
export default function SecurityPage() {
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskID, setTaskID] = React.useState<string>("");
  const [report, setReport] = React.useState<AuditVerifyReport | null>(null);
  const [chain, setChain] = React.useState<AuditChainStatus | null>(null);
  const [verifying, setVerifying] = React.useState(false);

  const [ks, setKs] = React.useState<KillSwitchStatus | null>(null);
  const [tripOpen, setTripOpen] = React.useState(false);
  const [resetOpen, setResetOpen] = React.useState(false);
  const [tripReason, setTripReason] = React.useState("操作员手动熔断");
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    api
      .tasks()
      .then((r) => {
        setTasks(r.tasks);
        if (r.active) setTaskID(r.active);
        else if (r.tasks.length > 0) setTaskID(r.tasks[0].id);
      })
      .catch(() => {
        // 任务列表加载失败不致命：可手输 task id 验证全局账本。静默即可。
      });
    api
      .killswitch()
      .then(setKs)
      .catch(() => setKs({ tripped: false, configured: false }));
  }, []);

  async function verify() {
    setVerifying(true);
    try {
      const r = await api.auditVerify(taskID || undefined);
      setReport(r.report);
      setChain(r.chain);
    } catch (e) {
      setReport(null);
      setChain(null);
      toast.error(`审计验证失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setVerifying(false);
    }
  }

  async function refreshKs() {
    try {
      setKs(await api.killswitch());
    } catch {
      /* 保持旧值 */
    }
  }

  async function trip() {
    setBusy(true);
    try {
      const st = await api.killswitchTrip(tripReason.trim());
      setKs(st);
      if (st.file_error) {
        toast.warning(`熔断已生效，但带外文件写入失败：${st.file_error}`);
      } else {
        toast.success("熔断已触发：下一笔工具调用将被硬拒");
      }
    } catch (e) {
      toast.error(`熔断触发失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
      setTripOpen(false);
    }
  }

  async function reset() {
    setBusy(true);
    try {
      await api.killswitchReset();
      toast.success("熔断已复位");
    } catch (e) {
      toast.error(`复位失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusy(false);
      setResetOpen(false);
      await refreshKs();
    }
  }

  return (
    <div className="flex flex-col gap-4 p-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ShieldCheckIcon className="h-5 w-5" />
            审计链验证（D-21）
          </CardTitle>
          <CardDescription>
            对任务账本从文件头到尾重算每条哈希并校验链接；尾部锚点比对可检出截断与「尾条改写+链重算」。只读操作，可放心点击。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex flex-wrap items-end gap-3">
            <div className="flex min-w-56 flex-col gap-1.5">
              <Label htmlFor="audit-task">任务</Label>
              <Select value={taskID} onValueChange={setTaskID}>
                <SelectTrigger id="audit-task">
                  <SelectValue placeholder={tasks.length ? "选择任务" : "（无任务，留空验证全局）"} />
                </SelectTrigger>
                <SelectContent>
                  {tasks.map((t) => (
                    <SelectItem key={t.id} value={t.id}>
                      {t.name || t.description || t.id}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <Button onClick={verify} disabled={verifying}>
              <RefreshCwIcon className={`mr-1 h-4 w-4${verifying ? "animate-spin" : ""}`} />
              {verifying ? "验证中…" : "验证"}
            </Button>
          </div>

          {report && (
            <div className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant={report.valid ? "default" : "destructive"}>{report.valid ? "链完整" : "链损坏"}</Badge>
                <Badge variant="outline">条目 {report.entries}</Badge>
                {report.truncated && <Badge variant="destructive">尾部截断</Badge>}
                {report.anchor_present ? (
                  <Badge variant="outline">锚点 seq {report.anchor_seq}</Badge>
                ) : (
                  <Badge variant="secondary">无锚点（截断不可判定）</Badge>
                )}
                {(report.anchor_lag ?? 0) > 0 && <Badge variant="secondary">锚点滞后 {report.anchor_lag} 条</Badge>}
                {report.broken_seq ? <Badge variant="destructive">断点 seq {report.broken_seq}</Badge> : null}
              </div>
              {report.message && <p className="text-muted-foreground text-sm">{report.message}</p>}
              <Separator />
              <dl className="grid grid-cols-1 gap-2 text-sm md:grid-cols-2">
                <div>
                  <dt className="text-muted-foreground">账本路径</dt>
                  <dd className="break-all font-mono">{report.path || "-"}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">链尾哈希</dt>
                  <dd className="break-all font-mono">{report.head || "-"}</dd>
                </div>
                <div>
                  <dt className="text-muted-foreground">锚点哈希</dt>
                  <dd className="break-all font-mono">{report.anchor_hash || "-"}</dd>
                </div>
              </dl>
            </div>
          )}

          {chain && (
            <div className="text-muted-foreground text-sm">
              运行时链头 seq {chain.seq}；落盘失败 {chain.failures ?? 0} 次、锚点写失败 {chain.anchor_failures ?? 0} 次
              {chain.error ? `；最近落盘错误：${chain.error}` : ""}
              {chain.anchor_error ? `；最近锚点错误：${chain.anchor_error}` : ""}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <ZapIcon className="h-5 w-5" />
            熔断开关（带外）
          </CardTitle>
          <CardDescription>
            独立带外熔断：触发后下一笔工具调用立即被 guard 硬拒。带外标志文件在控制台/API 全挂时依然生效（宿主机{" "}
            <code className="font-mono">touch {ks?.path || "&lt;dataDir&gt;/KILL_SWITCH"}</code>）。
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex flex-wrap items-center gap-2">
            {ks?.tripped ? (
              <>
                <Badge variant="destructive">
                  <ShieldXIcon className="mr-1 h-3 w-3" />
                  已熔断
                </Badge>
                <Badge variant="outline">来源 {ks.source === "file" ? "带外文件" : "API"}</Badge>
                {ks.since ? <Badge variant="outline">{new Date(ks.since * 1000).toLocaleString()}</Badge> : null}
              </>
            ) : (
              <Badge variant="default">
                <ZapOffIcon className="mr-1 h-3 w-3" />
                正常
              </Badge>
            )}
            {ks && ks.configured === false && <Badge variant="secondary">未配置（纯内存开关不可用）</Badge>}
          </div>
          {ks?.tripped && (ks.reason || ks.path) && (
            <div className="text-sm">
              {ks.reason && <p>原因：{ks.reason}</p>}
              {ks.path && <p className="break-all font-mono text-muted-foreground">标志文件：{ks.path}</p>}
            </div>
          )}
          {ks?.file_error && <p className="text-destructive text-sm">带外文件错误：{ks.file_error}</p>}
          <div className="flex gap-2">
            <Button variant="destructive" onClick={() => setTripOpen(true)} disabled={ks?.tripped}>
              触发熔断
            </Button>
            <Button variant="outline" onClick={() => setResetOpen(true)} disabled={!ks?.tripped}>
              复位
            </Button>
          </div>
        </CardContent>
      </Card>

      <AlertDialog open={tripOpen} onOpenChange={setTripOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认触发熔断？</AlertDialogTitle>
            <AlertDialogDescription>
              触发后所有任务的下一笔工具调用将被立即硬拒（执行中的步骤会中断）。这是最高等级的紧急停车，确认你了解后果。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="trip-reason">原因（会写入带外标志文件）</Label>
            <Input id="trip-reason" value={tripReason} onChange={(e) => setTripReason(e.target.value)} />
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={trip} disabled={busy}>
              确认熔断
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={resetOpen} onOpenChange={setResetOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>确认复位熔断开关？</AlertDialogTitle>
            <AlertDialogDescription>
              复位后智能体恢复执行权。如果熔断是因为未知异常触发的，请先确认风险已排除再复位。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction onClick={reset} disabled={busy}>
              确认复位
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
