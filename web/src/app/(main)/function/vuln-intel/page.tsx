"use client";
import * as React from "react";

import {
  Bug,
  Database,
  FileCode2,
  Gauge,
  PlugZap,
  RefreshCw,
  Save,
  ShieldAlert,
  TestTube2,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { VulnIntel, VulnIntelConfig, VulnIntelStats } from "@/lib/types";

const DEFAULT_CONFIG: VulnIntelConfig = {
  sync_enabled: false,
  interval_mins: 360,
  nvd_api_key: "",
  github_token: "",
  proxy: "",
  backfill_days: 7,
  run_limit_mins: 30,
  epss_daily: false,
  aggregate_poc: false,
};

const SEVERITY_META: Record<string, { label: string; cls: string }> = {
  critical: { label: "严重", cls: "bg-red-500/15 text-red-600" },
  high: { label: "高", cls: "bg-orange-500/15 text-orange-600" },
  medium: { label: "中", cls: "bg-yellow-500/15 text-yellow-700" },
  low: { label: "低", cls: "bg-emerald-500/15 text-emerald-600" },
  none: { label: "无", cls: "bg-muted text-muted-foreground" },
};

const SOURCE_META: Record<string, string> = {
  nvd: "NVD",
  kev: "KEV",
  ghsa: "GHSA",
  poc: "PoC",
};

function fmt(t?: string) {
  if (!t) return "-";
  return new Date(t).toLocaleString();
}

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function statCard(
  title: string,
  value: number | undefined,
  sub: string,
  icon: React.ReactNode,
  loading: boolean,
) {
  return (
    <Card>
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="text-sm font-medium text-muted-foreground">{title}</CardTitle>
        {icon}
      </CardHeader>
      <CardContent>
        {loading ? (
          <Skeleton className="h-8 w-20" />
        ) : (
          <div className="text-2xl font-bold tabular-nums">{value?.toLocaleString() ?? 0}</div>
        )}
        <p className="text-muted-foreground text-xs">{sub}</p>
      </CardContent>
    </Card>
  );
}

export default function VulnIntelPage() {
  const [stats, setStats] = React.useState<VulnIntelStats | null>(null);
  const [items, setItems] = React.useState<VulnIntel[]>([]);
  const [config, setConfig] = React.useState<VulnIntelConfig>(DEFAULT_CONFIG);
  const [loading, setLoading] = React.useState(true);
  const [syncing, setSyncing] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [source, setSource] = React.useState("");
  const [severity, setSeverity] = React.useState("");

  const load = React.useCallback(() => {
    setLoading(true);
    Promise.all([
      api.vulnIntelStats(),
      api.vulnIntelList({ source: source || undefined, severity: severity || undefined, limit: 100 }),
      api.vulnIntelConfig(),
    ])
      .then(([st, list, cfg]) => {
        setStats(st);
        setItems(list.items);
        setConfig(cfg);
      })
      .catch((e) => toast.error("加载失败：" + errMsg(e)))
      .finally(() => setLoading(false));
  }, [source, severity]);

  React.useEffect(() => {
    load();
  }, [load]);

  const setCfg = <K extends keyof VulnIntelConfig>(k: K, v: VulnIntelConfig[K]) =>
    setConfig((c) => ({ ...c, [k]: v }));

  const sync = async () => {
    setSyncing(true);
    try {
      const r = await api.vulnIntelSync({ source: "all", days: config.backfill_days });
      const summary = r.results.map((x) => `${x.source} +${x.upserted}`).join("  ");
      toast.success(`同步完成（${summary || "无结果"}）`);
      load();
    } catch (e) {
      toast.error("同步失败：" + errMsg(e));
    } finally {
      setSyncing(false);
    }
  };

  const test = async () => {
    setTesting(true);
    try {
      const r = await api.vulnIntelTest();
      const parts = Object.entries(r).map(([k, v]) => `${k}:${v.ok ? "OK" : "FAIL"}`);
      toast.info(`连通性  ${parts.join("  ")}`);
    } catch (e) {
      toast.error("测试失败：" + errMsg(e));
    } finally {
      setTesting(false);
    }
  };

  const save = async () => {
    setSaving(true);
    try {
      const r = await api.vulnIntelSaveConfig(config);
      setConfig(r.saved);
      toast.success("配置已保存");
    } catch (e) {
      toast.error("保存失败：" + errMsg(e));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="p-4 md:p-6">
      {/* 标题 + 操作 */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="font-semibold text-xl">漏洞情报</h1>
          {config.sync_enabled && (
            <Badge className="bg-emerald-500/15 text-emerald-600">同步开启</Badge>
          )}
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" disabled={testing} onClick={test}>
            <TestTube2 className="mr-1 h-4 w-4" />
            {testing ? "测试中…" : "测试连通性"}
          </Button>
          <Button size="sm" disabled={syncing} onClick={sync}>
            <PlugZap className="mr-1 h-4 w-4" />
            {syncing ? "同步中…" : "立即同步"}
          </Button>
          <Button variant="outline" size="sm" disabled={loading} onClick={load}>
            <RefreshCw className={`mr-1 h-4 w-4 ${loading ? "animate-spin" : ""}`} />
            刷新
          </Button>
        </div>
      </div>

      {/* 统计卡片 */}
      <div className="mb-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {statCard("CVE 记录", stats?.total, `NVD ${stats?.nvd ?? 0} · GHSA ${stats?.ghsa ?? 0}`, <Database className="text-muted-foreground h-4 w-4" />, loading)}
        {statCard("KEV 在野利用", stats?.kev, "CISA 已知被利用漏洞", <ShieldAlert className="text-muted-foreground h-4 w-4" />, loading)}
        {statCard("PoC 仓库", stats?.poc, "GitHub PoC 聚合", <FileCode2 className="text-muted-foreground h-4 w-4" />, loading)}
        {statCard("EPSS 已评分", stats?.epss_scored, `覆盖率 ${((stats?.epss_coverage ?? 0) * 100).toFixed(1)}%（分母 ${stats?.total ?? 0}）`, <Gauge className="text-muted-foreground h-4 w-4" />, loading)}
      </div>

      {/* 同步配置 */}
      <Card className="mb-4">
        <CardHeader>
          <CardTitle className="text-base">同步配置</CardTitle>
          <CardDescription>凭据只写不读：留空表示保持当前值不变。改完点「保存配置」，下一轮同步生效。</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <div className="text-sm font-medium">开启定时同步</div>
              <div className="text-muted-foreground text-xs">定时同步每 {config.interval_mins} 分钟一轮，启动后约 90 秒跑第一轮</div>
            </div>
            <Switch checked={config.sync_enabled} onCheckedChange={(v) => setCfg("sync_enabled", v)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="interval">定时周期（分钟）</Label>
            <Input id="interval" type="number" min={5} value={config.interval_mins}
              onChange={(e) => setCfg("interval_mins", Number(e.target.value) || 360)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="nvdkey">NVD API Key（可选，提速限流）</Label>
            <Input id="nvdkey" type="password" placeholder="未配置"
              value={config.nvd_api_key} onChange={(e) => setCfg("nvd_api_key", e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ghtoken">GitHub Token（可选，PoC 聚合限速）</Label>
            <Input id="ghtoken" type="password" placeholder="留空=匿名（PoC 聚合会限速）"
              value={config.github_token} onChange={(e) => setCfg("github_token", e.target.value)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="proxy">同步专用代理（留空=直连）</Label>
            <Input id="proxy" placeholder="http://proxy.example:3128"
              value={config.proxy} onChange={(e) => setCfg("proxy", e.target.value)} />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="backfill">首次回填天数</Label>
              <Input id="backfill" type="number" min={1} max={90} value={config.backfill_days}
                onChange={(e) => setCfg("backfill_days", Number(e.target.value) || 7)} />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="runlimit">单轮上限（分钟）</Label>
              <Input id="runlimit" type="number" min={1} value={config.run_limit_mins}
                onChange={(e) => setCfg("run_limit_mins", Number(e.target.value) || 30)} />
            </div>
          </div>
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <div className="text-sm font-medium">同步 EPSS 每日评分</div>
              <div className="text-muted-foreground text-xs">只更新库内已有 CVE，用于排序（KEV &gt; EPSS &gt; 版本区间 &gt; CVSS）</div>
            </div>
            <Switch checked={config.epss_daily} onCheckedChange={(v) => setCfg("epss_daily", v)} />
          </div>
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <div className="text-sm font-medium">聚合 GitHub PoC 仓库</div>
              <div className="text-muted-foreground text-xs">对回填窗口内 CVE 搜索 PoC 仓库入库</div>
            </div>
            <Switch checked={config.aggregate_poc} onCheckedChange={(v) => setCfg("aggregate_poc", v)} />
          </div>
          <div className="flex justify-end md:col-span-2">
            <Button disabled={saving} onClick={save}>
              <Save className="mr-1 h-4 w-4" />
              {saving ? "保存中…" : "保存配置"}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* 情报列表 */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <CardTitle className="text-base">情报时间流</CardTitle>
          <div className="flex gap-2">
            <Select value={source} onValueChange={setSource}>
              <SelectTrigger className="w-28">
                <SelectValue placeholder="全部来源" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="">全部来源</SelectItem>
                <SelectItem value="nvd">NVD</SelectItem>
                <SelectItem value="kev">KEV</SelectItem>
                <SelectItem value="ghsa">GHSA</SelectItem>
                <SelectItem value="poc">PoC</SelectItem>
              </SelectContent>
            </Select>
            <Select value={severity} onValueChange={setSeverity}>
              <SelectTrigger className="w-28">
                <SelectValue placeholder="全部严重度" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="">全部严重度</SelectItem>
                <SelectItem value="critical">严重</SelectItem>
                <SelectItem value="high">高</SelectItem>
                <SelectItem value="medium">中</SelectItem>
                <SelectItem value="low">低</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>CVE</TableHead>
                <TableHead>来源</TableHead>
                <TableHead>严重度</TableHead>
                <TableHead>CVSS</TableHead>
                <TableHead>EPSS</TableHead>
                <TableHead>发布时间</TableHead>
                <TableHead className="max-w-[300px]">标题 / 描述</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                Array.from({ length: 6 }).map((_, i) => (
                  <TableRow key={i}>
                    {Array.from({ length: 7 }).map((_, j) => (
                      <TableCell key={j}><Skeleton className="h-4 w-full" /></TableCell>
                    ))}
                  </TableRow>
                ))
              ) : items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground py-8 text-center">
                    暂无情报。点击「立即同步」从 NVD/KEV/GHSA 拉取。
                  </TableCell>
                </TableRow>
              ) : (
                items.map((it) => {
                  const sev = SEVERITY_META[it.severity] ?? SEVERITY_META.none;
                  return (
                    <TableRow key={it.id}>
                      <TableCell className="font-mono text-xs">{it.cve_id}</TableCell>
                      <TableCell>
                        <Badge variant="outline">{SOURCE_META[it.source] ?? it.source}</Badge>
                      </TableCell>
                      <TableCell>
                        <Badge className={sev.cls}>{sev.label}</Badge>
                      </TableCell>
                      <TableCell className="tabular-nums">{it.cvss > 0 ? it.cvss.toFixed(1) : "-"}</TableCell>
                      <TableCell className="tabular-nums">{it.epss_score > 0 ? `${(it.epss_score * 100).toFixed(1)}%` : "-"}</TableCell>
                      <TableCell className="text-muted-foreground text-xs">{fmt(it.published)}</TableCell>
                      <TableCell className="max-w-[300px] truncate text-xs">
                        {it.title || it.description}
                      </TableCell>
                    </TableRow>
                  );
                })
              )}
            </TableBody>
          </Table>
        </CardContent>
      </Card>
    </div>
  );
}
