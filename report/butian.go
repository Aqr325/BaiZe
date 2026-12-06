package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ButianMeta carries the asset/vendor resolution the Butian submission export
// needs beyond the finding payload. The server resolves it from the asset graph
// and companies (best-effort); absent entries fall back to <...> placeholders.
type ButianMeta struct {
	VendorName string // 厂商名称（专属 SRC 填企业全称）
	Target     string // 域名或 IP
	VulnURL    string // 漏洞 URL（http(s):// 开头）
}

// ButianInput is what the Butian submission export needs. Findings are
// *db.DBFinding (richer than the exploration Node: carries asset_ids and the
// four evidence-chain fields).
type ButianInput struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	Findings    []*db.DBFinding
	// Meta maps a finding ID to its asset/vendor resolution. Absent = placeholders.
	Meta map[int64]ButianMeta
}

// butianSeverity maps BaiZe severity onto Butian's Chinese levels.
var butianSeverity = map[string]string{
	"critical": "严重",
	"high":     "高危",
	"medium":   "中危",
	"low":      "低危",
}

// butianSeverityRank orders findings from most to least severe in the export.
var butianSeverityRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// butianStatusSkip excludes findings that should not be submitted (false
// positives / explicitly ignored). Only confirmed or resolved findings export.
func butianStatusSkip(f *db.DBFinding) bool {
	switch f.Status {
	case "false_positive", "ignored":
		return true
	}
	return false
}

// butianMeta returns the resolved meta for a finding, or a zero ButianMeta.
func butianMeta(in ButianInput, id int64) ButianMeta {
	if m, ok := in.Meta[id]; ok {
		return m
	}
	return ButianMeta{}
}

// butianVendor renders 厂商名称; empty → placeholder.
func butianVendor(m ButianMeta) string {
	if strings.TrimSpace(m.VendorName) == "" {
		return "【请补填厂商名称；专属 SRC 务必填准确企业全称】"
	}
	return m.VendorName
}

// butianTarget renders 域名或 IP; empty → placeholder.
func butianTarget(m ButianMeta) string {
	if strings.TrimSpace(m.Target) == "" {
		return "【请补填域名或 IP】"
	}
	return m.Target
}

// butianURL renders 漏洞 URL; empty → placeholder.
func butianURL(m ButianMeta) string {
	if strings.TrimSpace(m.VulnURL) == "" {
		return "【请补填漏洞 URL，以 http:// 或 https:// 开头；可追加多条】"
	}
	return m.VulnURL
}

// butianTitle renders 漏洞标题：单位名称+漏洞类型，如「某单位存在SQL注入漏洞」。
func butianTitle(m ButianMeta, f *db.DBFinding) string {
	vendor := butianVendor(m)
	vtype := strings.TrimSpace(f.Name)
	if vtype == "" {
		vtype = strings.TrimSpace(f.VulnClass)
	}
	if vtype == "" {
		vtype = "漏洞"
	}
	return fmt.Sprintf("%s存在%s漏洞", vendor, vtype)
}

// butianLevel renders 漏洞等级（中文）。
func butianLevel(sev string) string {
	if s, ok := butianSeverity[strings.ToLower(sev)]; ok {
		return s
	}
	return "低危"
}

// Butian renders every confirmed finding as a Butian (补天) submission draft.
// Each finding is one independent submission; the submitter copies the fields
// into the Butian web form. Fields the system cannot resolve stay as <...>
// placeholders for the operator to fill, per the official template.
func Butian(in ButianInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 补天漏洞提交稿 — %s\n\n", nz(in.Title, "未命名任务"))
	if in.Goal != "" {
		fmt.Fprintf(&b, "**任务目标**：%s\n", in.Goal)
	}
	fmt.Fprintf(&b, "**生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "> 每个「漏洞 N」是一份独立的补天提交。把「值」列复制到补天表单即可；\n")
	fmt.Fprintf(&b, "> 系统已尽量从资产图/公司归属解析字段；`【...】` 为需人工补填项（平台要求人工核对，请勿跳过）。\n\n")

	// keep only submittable findings, most severe first.
	fs := make([]*db.DBFinding, 0, len(in.Findings))
	for _, f := range in.Findings {
		if f == nil || butianStatusSkip(f) {
			continue
		}
		fs = append(fs, f)
	}
	sort.SliceStable(fs, func(i, j int) bool {
		return butianSeverityRank[strings.ToLower(fs[i].Severity)] < butianSeverityRank[strings.ToLower(fs[j].Severity)]
	})

	if len(fs) == 0 {
		b.WriteString("_本次没有可提交的已确认漏洞。_\n\n")
		return b.String()
	}

	for i, f := range fs {
		m := butianMeta(in, f.ID)
		if i > 0 {
			b.WriteString("\n---\n\n")
		}
		fmt.Fprintf(&b, "## 漏洞 %d：%s\n\n", i+1, butianTitle(m, f))

		b.WriteString("| 补天字段 | 值 |\n")
		b.WriteString("| --- | --- |\n")
		fmt.Fprintf(&b, "| 厂商名称 | %s |\n", butianVendor(m))
		fmt.Fprintf(&b, "| 域名或 IP | %s |\n", butianTarget(m))
		b.WriteString("| 漏洞类别 | Web（如为 IoT 请改选 IoT） |\n")
		fmt.Fprintf(&b, "| 漏洞标题 | %s |\n", butianTitle(m, f))
		fmt.Fprintf(&b, "| 漏洞 URL | %s |\n", butianURL(m))
		fmt.Fprintf(&b, "| 漏洞等级 | %s |\n", butianLevel(f.Severity))
		b.WriteString("| 所属行业 / 行业分类 / 所属地区 | 【请补填：行业 + 分类 + 省市区三级】 |\n")
		b.WriteString("| 简要描述 | 见下（勿在描述里放 URL 等具体漏洞信息） |\n")
		b.WriteString("| 附件 | 仅压缩包 zip/rar 且 ≤50M：组件 / 固件 / 视频 |\n")
		b.WriteString("\n")

		// 简要描述
		fmt.Fprintf(&b, "### 简要描述\n\n")
		fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, "【请补填漏洞概况与影响，勿填 URL 等具体漏洞信息】"))

		// 详细细节
		fmt.Fprintf(&b, "### 详细细节（复制进补天「详细细节」框）\n\n")
		b.WriteString("1、漏洞概况与测试/复现过程\n")
		fmt.Fprintf(&b, "目标资产：%s\n", butianTarget(m))
		fmt.Fprintf(&b, "漏洞入口：%s\n", butianURL(m))
		b.WriteString("测试环境：【请补填：浏览器 / 工具 / 版本】\n")
		b.WriteString("复现步骤：\n")
		if strings.TrimSpace(f.ReproConditions) != "" {
			fmt.Fprintf(&b, "  前置条件：%s\n", f.ReproConditions)
		}
		if strings.TrimSpace(f.TriggerPoint) != "" {
			fmt.Fprintf(&b, "  触发点：%s\n", f.TriggerPoint)
		}
		if strings.TrimSpace(f.DataFlow) != "" {
			fmt.Fprintf(&b, "  数据流：%s\n", f.DataFlow)
		}
		if strings.TrimSpace(f.Evidence) != "" {
			fmt.Fprintf(&b, "  关键证据：%s\n", f.Evidence)
		}
		b.WriteString("  【请补全逐步复现步骤 ①②③】\n")
		fmt.Fprintf(&b, "影响范围：%s\n\n", nz(f.Impact, "【请补填可读取 / 篡改 / 执行的范围，是否可进一步扩大】"))

		b.WriteString("2、证明材料截图（本地上传，勿复制粘贴）\n")
		b.WriteString("  ① 漏洞完整复现过程截图：【请插入】\n")
		b.WriteString("  ② 厂商归属证明截图：【请插入】\n")
		b.WriteString("  （视频材料可通过附件补充）\n\n")

		b.WriteString("3、利用过程所用组件（如有）\n")
		b.WriteString("  组件名称：【请补填：组态软件 / 远程调试工具 等】\n")
		b.WriteString("  下载链接：【请补填】 或 已在附件上传\n\n")

		b.WriteString("4、PoC / Exploit（语言不限，思路清晰、可读性强、易于复现）\n")
		if strings.TrimSpace(f.Evidence) != "" {
			fmt.Fprintf(&b, "```\n%s\n```\n", f.Evidence)
		} else {
			b.WriteString("【请补填 PoC 代码 / 请求包 / 关键响应】\n")
		}
		b.WriteString("\n")

		// 修复方案
		fmt.Fprintf(&b, "### 修复方案\n\n")
		b.WriteString("1. 临时缓解：【请补填：如访问控制、关闭暴露接口、WAF 规则等】\n")
		b.WriteString("2. 根本修复：【请补填：如参数校验、预编译查询、权限校验、固件升级等】\n")
		b.WriteString("3. 验证方式：【请补填：修复后如何复测确认】\n\n")
	}

	// 提交前自查
	fmt.Fprintf(&b, "---\n\n## 提交前自查清单\n\n")
	b.WriteString("- [ ] 漏洞类别选对（Web / IoT，其他暂不接收）\n")
	b.WriteString("- [ ] 漏洞标题符合「单位名称+漏洞类型」格式\n")
	b.WriteString("- [ ] 漏洞 URL 以 http(s):// 开头\n")
	b.WriteString("- [ ] 简要描述里没有放 URL 等具体漏洞信息\n")
	b.WriteString("- [ ] 详细细节写了完整复现过程 + 影响范围\n")
	b.WriteString("- [ ] 两张截图齐全：复现过程截图 + 厂商归属证明截图\n")
	b.WriteString("- [ ] 利用组件已给下载链接或已放附件\n")
	b.WriteString("- [ ] PoC/EXP 思路清晰、易复现\n")
	b.WriteString("- [ ] 附件是 zip/rar 且 ≤50M\n")
	b.WriteString("- [ ] 漏洞详情在「详细细节」框内，没传成附件\n")
	b.WriteString("- [ ] 修复方案已填写\n")
	b.WriteString("- [ ] 所属行业 / 行业分类 / 所属地区三级已选\n")
	b.WriteString("- [ ] 想拿奖励的活动 / 任务已勾选\n")
	b.WriteString("- [ ] 匿名提交与用户协议勾选确认\n")

	return b.String()
}
