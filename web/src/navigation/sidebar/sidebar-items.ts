import {
  Activity,
  Ban,
  BellRing,
  Bot,
  Brain,
  BrainCircuit,
  Bug,
  CalendarClock,
  ClipboardList,
  FolderOpen,
  FolderSync,
  LayoutDashboard,
  type LucideIcon,
  MessageSquare,
  Network,
  NotebookPen,
  Plug,
  Radio,
  Repeat,
  ScrollText,
  Settings2,
  ShieldAlert,
  ShieldX,
  Sparkles,
  Target,
  Terminal,
  Users,
  Workflow,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "功能",
    items: [
      { id: "dashboard", title: "仪表盘", url: "/dashboard", icon: LayoutDashboard },
      { id: "chat", title: "对话", url: "/chat", icon: MessageSquare },
      { id: "tasks", title: "任务", url: "/function/tasks", icon: Target },
      { id: "schedules", title: "计划任务", url: "/function/schedules", icon: CalendarClock },
      { id: "findings", title: "发现", url: "/function/findings", icon: Bug },
      { id: "vuln-intel", title: "漏洞情报", url: "/function/vuln-intel", icon: ShieldAlert },
      { id: "traffic", title: "流量", url: "/function/traffic", icon: Activity },
      { id: "repeater", title: "请求重发", url: "/function/repeater", icon: Repeat },
      { id: "commands", title: "工具执行", url: "/function/commands", icon: Terminal },
      { id: "llm-records", title: "LLM 录制", url: "/function/llm-records", icon: Radio },
      { id: "assets", title: "资产", url: "/function/assets", icon: Network },
      { id: "reports", title: "渗透报告", url: "/function/reports", icon: ScrollText },
      { id: "subagents", title: "子代理", url: "/function/subagents", icon: Workflow },
      { id: "groups", title: "群聊", url: "/function/groups", icon: Users },
      { id: "insights", title: "数据洞察", url: "/function/insights", icon: Activity },
      { id: "compare", title: "任务对比", url: "/function/compare", icon: Repeat },
      { id: "sync", title: "资产同步", url: "/function/sync", icon: FolderSync },
      { id: "workspace", title: "工作空间", url: "/function/workspace", icon: FolderOpen },
    ],
  },
  {
    id: 2,
    label: "系统",
    items: [
      { id: "llm", title: "LLM", url: "/system/llm", icon: Brain },
      { id: "agents", title: "Agent", url: "/system/agents", icon: Bot },
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skill", url: "/system/skills", icon: Sparkles },
      { id: "memories", title: "记忆库", url: "/system/memories", icon: BrainCircuit },
      { id: "obsidian", title: "Obsidian", url: "/system/obsidian", icon: NotebookPen },
      { id: "tools", title: "工具", url: "/system/tools", icon: Wrench },
      { id: "notify", title: "通知推送", url: "/system/notify", icon: BellRing },
      { id: "intercept", title: "拦截规则", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "资产拦截", url: "/system/intercept/assets", icon: Ban },
      { id: "approvals", title: "审批记录", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "logs", title: "日志", url: "/system/logs", icon: ScrollText },
      { id: "security", title: "安全审计", url: "/system/security", icon: ShieldX },
      { id: "settings", title: "系统配置", url: "/system/settings", icon: Settings2 },
    ],
  },
];

// Rebuild display labels when the active language changes; IDs and URLs stay stable.
export function getSidebarItems(t: (key: string) => string): NavGroup[] {
  return sidebarItems.map((group) => ({
    ...group,
    label: t(group.id === 1 ? "nav.features" : "nav.system"),
    items: group.items.map((item) => ({
      ...item,
      title: t(`nav.${item.id}`),
      ...(item.subItems ? { subItems: item.subItems.map((sub) => ({ ...sub, title: t(`nav.${sub.id}`) })) } : {}),
    })),
  }));
}
