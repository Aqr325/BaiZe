"use client";
import * as React from "react";

import {
  Bug,
  Database,
  ExternalLink,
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
import { useUITranslation } from "@/i18n/use-ui-translation";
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

const SEVERITY_META: Record<string, { labelKey: string; cls: string }> = {
  critical: { labelKey: "vulnintel.severityCritical", cls: "bg-red-500/15 text-red-600" },
  high: { labelKey: "vulnintel.severityHigh", cls: "bg-orange-500/15 text-orange-600" },
  medium: { labelKey: "vulnintel.severityMedium", cls: "bg-yellow-500/15 text-yellow-700" },
  low: { labelKey: "vulnintel.severityLow", cls: "bg-emerald-500/15 text-emerald-600" },
  none: { labelKey: "vulnintel.severityNone", cls: "bg-muted text-muted-foreground" },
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

function statCard(title: string, value: number | undefined, sub: string, icon: React.ReactNode, loading: boolean) {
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
  const { ui } = useUITranslation();
  const [stats, setStats] = React.useState<VulnIntelStats | null>(null);
  const [items, setItems] = React.useState<VulnIntel[]>([]);
  const [config, setConfig] = React.useState<VulnIntelConfig>(DEFAULT_CONFIG);
  const [loading, setLoading] = React.useState(true);
  const [syncing, setSyncing] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [source, setSource] = React.useState("");
  const [severity, setSeverity] = React.useState("");

  // biome-ignore lint/correctness/useExhaustiveDependencies: ui is locale-stable; error text need not retrigger the loader.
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
      .catch((e) => toast.error(ui("vulnintel.loadFailed", { v0: errMsg(e) })))
      .finally(() => setLoading(false));
  }, [source, severity]);

  React.useEffect(() => {
    load();
  }, [load]);

  const setCfg = <K extends keyof VulnIntelConfig>(k: K, v: VulnIntelConfig[K]) => setConfig((c) => ({ ...c, [k]: v }));

  const sync = async () => {
    setSyncing(true);
    try {
      const r = await api.vulnIntelSync({ source: "all", days: config.backfill_days });
      const summary = r.results.map((x) => `${x.source} +${x.upserted}`).join("  ");
      toast.success(ui("vulnintel.syncDone", { v0: summary || ui("vulnintel.noResults") }));
      load();
    } catch (e) {
      toast.error(ui("vulnintel.syncFailed", { v0: errMsg(e) }));
    } finally {
      setSyncing(false);
    }
  };

  const test = async () => {
    setTesting(true);
    try {
      const r = await api.vulnIntelTest();
      const parts = Object.entries(r).map(([k, v]) => `${k}:${v.ok ? "OK" : "FAIL"}`);
      toast.info(ui("vulnintel.testResult", { v0: parts.join("  ") }));
    } catch (e) {
      toast.error(ui("vulnintel.testFailed", { v0: errMsg(e) }));
    } finally {
      setTesting(false);
    }
  };

  const save = async () => {
    setSaving(true);
    try {
      const r = await api.vulnIntelSaveConfig(config);
      setConfig(r.saved);
      toast.success(ui("vulnintel.saved"));
    } catch (e) {
      toast.error(ui("vulnintel.saveFailed", { v0: errMsg(e) }));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="p-4 md:p-6">
      {/* 标题 + 操作 */}
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <h1 className="font-semibold text-xl">{ui("vulnintel.title")}</h1>
          {config.sync_enabled && (
            <Badge className="bg-emerald-500/15 text-emerald-600">{ui("vulnintel.syncOn")}</Badge>
          )}
        </div>
        <div className="flex gap-2">
          <Button variant="outline" size="sm" disabled={testing} onClick={test}>
            <TestTube2 className="mr-1 h-4 w-4" />
            {testing ? ui("vulnintel.testing") : ui("vulnintel.testConnection")}
          </Button>
          <Button size="sm" disabled={syncing} onClick={sync}>
            <PlugZap className="mr-1 h-4 w-4" />
            {syncing ? ui("vulnintel.syncing") : ui("vulnintel.syncNow")}
          </Button>
          <Button variant="outline" size="sm" disabled={loading} onClick={load}>
            <RefreshCw className={`mr-1 h-4 w-4 ${loading ? "animate-spin" : ""}`} />
            {ui("vulnintel.refresh")}
          </Button>
        </div>
      </div>

      {/* 统计卡片 */}
      <div className="mb-4 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {statCard(
          ui("vulnintel.cveRecords"),
          stats?.total,
          ui("vulnintel.cveBreakdown", { v0: stats?.nvd ?? 0, v1: stats?.ghsa ?? 0 }),
          <Database className="text-muted-foreground h-4 w-4" />,
          loading,
        )}
        {statCard(
          ui("vulnintel.kevActive"),
          stats?.kev,
          ui("vulnintel.kevNote"),
          <ShieldAlert className="text-muted-foreground h-4 w-4" />,
          loading,
        )}
        {statCard(
          ui("vulnintel.pocRepos"),
          stats?.poc,
          ui("vulnintel.pocNote"),
          <FileCode2 className="text-muted-foreground h-4 w-4" />,
          loading,
        )}
        {statCard(
          ui("vulnintel.epssScored"),
          stats?.epss_scored,
          ui("vulnintel.epssCoverage", { v0: ((stats?.epss_coverage ?? 0) * 100).toFixed(1), v1: stats?.total ?? 0 }),
          <Gauge className="text-muted-foreground h-4 w-4" />,
          loading,
        )}
      </div>

      {/* 同步配置 */}
      <Card className="mb-4">
        <CardHeader>
          <CardTitle className="text-base">{ui("vulnintel.syncConfig")}</CardTitle>
          <CardDescription>{ui("vulnintel.credentialNote")}</CardDescription>
        </CardHeader>
        <CardContent className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <div className="text-sm font-medium">{ui("vulnintel.enableSync")}</div>
              <div className="text-muted-foreground text-xs">
                {ui("vulnintel.syncEveryPrefix")}
                {config.interval_mins} {ui("vulnintel.syncEverySuffix")}
              </div>
            </div>
            <Switch checked={config.sync_enabled} onCheckedChange={(v) => setCfg("sync_enabled", v)} />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="interval">{ui("vulnintel.interval")}</Label>
            <Input
              id="interval"
              type="number"
              min={5}
              value={config.interval_mins}
              onChange={(e) => setCfg("interval_mins", Number(e.target.value) || 360)}
            />
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center justify-between gap-2">
              <Label htmlFor="nvdkey">{ui("vulnintel.nvdKey")}</Label>
              <a
                href="https://nvd.nist.gov/developers/request-an-api-key"
                target="_blank"
                rel="noreferrer noopener"
                className="inline-flex shrink-0 items-center gap-1 text-xs text-muted-foreground underline-offset-4 hover:text-primary hover:underline"
              >
                {ui("vulnintel.nvdKeyLink")}
                <ExternalLink className="size-3" />
              </a>
            </div>
            <Input
              id="nvdkey"
              type="password"
              placeholder={ui("vulnintel.notConfigured")}
              value={config.nvd_api_key}
              onChange={(e) => setCfg("nvd_api_key", e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="ghtoken">{ui("vulnintel.ghToken")}</Label>
            <Input
              id="ghtoken"
              type="password"
              placeholder={ui("vulnintel.ghPlaceholder")}
              value={config.github_token}
              onChange={(e) => setCfg("github_token", e.target.value)}
            />
          </div>
          <div className="space-y-1.5">
            <Label htmlFor="proxy">{ui("vulnintel.proxy")}</Label>
            <Input
              id="proxy"
              placeholder="http://proxy.example:3128"
              value={config.proxy}
              onChange={(e) => setCfg("proxy", e.target.value)}
            />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <Label htmlFor="backfill">{ui("vulnintel.backfill")}</Label>
              <Input
                id="backfill"
                type="number"
                min={1}
                max={90}
                value={config.backfill_days}
                onChange={(e) => setCfg("backfill_days", Number(e.target.value) || 7)}
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="runlimit">{ui("vulnintel.runLimit")}</Label>
              <Input
                id="runlimit"
                type="number"
                min={1}
                value={config.run_limit_mins}
                onChange={(e) => setCfg("run_limit_mins", Number(e.target.value) || 30)}
              />
            </div>
          </div>
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <div className="text-sm font-medium">{ui("vulnintel.epss")}</div>
              <div className="text-muted-foreground text-xs">{ui("vulnintel.epssNote")}</div>
            </div>
            <Switch checked={config.epss_daily} onCheckedChange={(v) => setCfg("epss_daily", v)} />
          </div>
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <div className="text-sm font-medium">{ui("vulnintel.poc")}</div>
              <div className="text-muted-foreground text-xs">{ui("vulnintel.pocNote")}</div>
            </div>
            <Switch checked={config.aggregate_poc} onCheckedChange={(v) => setCfg("aggregate_poc", v)} />
          </div>
          <div className="flex justify-end md:col-span-2">
            <Button disabled={saving} onClick={save}>
              <Save className="mr-1 h-4 w-4" />
              {saving ? ui("vulnintel.saving") : ui("vulnintel.saveConfig")}
            </Button>
          </div>
        </CardContent>
      </Card>

      {/* 情报列表 */}
      <Card>
        <CardHeader className="flex flex-row items-center justify-between space-y-0">
          <CardTitle className="text-base">{ui("vulnintel.timeline")}</CardTitle>
          <div className="flex gap-2">
            <Select value={source} onValueChange={setSource}>
              <SelectTrigger className="w-28">
                <SelectValue placeholder={ui("vulnintel.allSources")} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="">{ui("vulnintel.allSources")}</SelectItem>
                <SelectItem value="nvd">NVD</SelectItem>
                <SelectItem value="kev">KEV</SelectItem>
                <SelectItem value="ghsa">GHSA</SelectItem>
                <SelectItem value="poc">PoC</SelectItem>
              </SelectContent>
            </Select>
            <Select value={severity} onValueChange={setSeverity}>
              <SelectTrigger className="w-28">
                <SelectValue placeholder={ui("vulnintel.allSeverities")} />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="">{ui("vulnintel.allSeverities")}</SelectItem>
                <SelectItem value="critical">{ui("vulnintel.severityCritical")}</SelectItem>
                <SelectItem value="high">{ui("vulnintel.severityHigh")}</SelectItem>
                <SelectItem value="medium">{ui("vulnintel.severityMedium")}</SelectItem>
                <SelectItem value="low">{ui("vulnintel.severityLow")}</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>CVE</TableHead>
                <TableHead>{ui("vulnintel.source")}</TableHead>
                <TableHead>{ui("vulnintel.severity")}</TableHead>
                <TableHead>CVSS</TableHead>
                <TableHead>EPSS</TableHead>
                <TableHead>{ui("vulnintel.published")}</TableHead>
                <TableHead className="max-w-[300px]">{ui("vulnintel.titleDesc")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {loading ? (
                Array.from({ length: 6 }).map((_, i) => (
                  <TableRow key={i}>
                    {Array.from({ length: 7 }).map((_, j) => (
                      <TableCell key={j}>
                        <Skeleton className="h-4 w-full" />
                      </TableCell>
                    ))}
                  </TableRow>
                ))
              ) : items.length === 0 ? (
                <TableRow>
                  <TableCell colSpan={7} className="text-muted-foreground py-8 text-center">
                    {ui("vulnintel.empty")}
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
                        <Badge className={sev.cls}>{ui(sev.labelKey)}</Badge>
                      </TableCell>
                      <TableCell className="tabular-nums">{it.cvss > 0 ? it.cvss.toFixed(1) : "-"}</TableCell>
                      <TableCell className="tabular-nums">
                        {it.epss_score > 0 ? `${(it.epss_score * 100).toFixed(1)}%` : "-"}
                      </TableCell>
                      <TableCell className="text-muted-foreground text-xs">{fmt(it.published)}</TableCell>
                      <TableCell className="max-w-[300px] truncate text-xs">{it.title || it.description}</TableCell>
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
